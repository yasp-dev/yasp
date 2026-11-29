//! The probe's main loop: enroll once, long-poll assignments, run checks, upload results.
//!
//! - Results are numbered, queued and uploaded every 5 s, or at once when a monitor's outcome
//!   changes, in batches of up to 500. Failed uploads back off exponentially (1 s to 60 s,
//!   with jitter) while checks keep running and results keep queueing.
//! - A revoked probe stops and exits non-zero. An incompatible protocol keeps the probe
//!   buffering and retrying every 5 minutes, so an upgrade of either side heals it.
//! - On shutdown the queue is flushed once (best effort, 5 s).

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use yasp_proto::{AssignmentSet, CheckResult};

use crate::client::{CenterClient, ClientError};
use crate::outbox::Outbox;
use crate::scheduler::{Finished, RealChecker, Scheduler};
use crate::state::{self, Credential, SeqGen};

/// Results kept while the center is unreachable (in memory until the disk buffer lands).
const OUTBOX_CAP: usize = 50_000;

/// Agent settings.
#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Center base URL.
    pub center: String,
    /// Where the credential and seq floor live.
    pub data_dir: PathBuf,
    /// One-time enrollment token, used only if there is no credential yet.
    pub token: Option<String>,
    /// Extra trusted CA for the center.
    pub ca_file: Option<PathBuf>,
    /// Start checks immediately instead of after their jitter.
    pub no_jitter: bool,
}

/// Why the agent stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    /// Asked to shut down.
    Shutdown,
    /// Revoked by an admin.
    Revoked,
}

fn now_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Exponential backoff with ±25 % jitter.
#[derive(Debug)]
struct Backoff {
    current: Duration,
}

impl Backoff {
    const MIN: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(60);

    fn new() -> Self {
        Self { current: Self::MIN }
    }

    fn next(&mut self) -> Duration {
        let d = self.current;
        self.current = (self.current * 2).min(Self::MAX);
        let spread = d.as_millis() as u64 / 4;
        let jitter = (now_ms() as u64 % (2 * spread + 1)).saturating_sub(spread);
        d + Duration::from_millis(jitter)
    }

    fn reset(&mut self) {
        self.current = Self::MIN;
    }
}

async fn enroll(
    client: &CenterClient,
    cfg: &AgentConfig,
    shutdown: &CancellationToken,
) -> anyhow::Result<Option<Credential>> {
    let token = cfg.token.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "not enrolled: pass --token (from the dashboard or `yasp probe create`); \
             no credential in {}",
            cfg.data_dir.display()
        )
    })?;
    let hostname = std::env::var("HOSTNAME").ok();
    let mut backoff = Backoff::new();
    loop {
        match client.enroll(token, hostname.clone()).await {
            Ok(res) => {
                let cred = Credential {
                    center: cfg.center.clone(),
                    probe_id: res.probe_id,
                    credential: res.credential,
                };
                state::save_credential(&cfg.data_dir, &cred)?;
                tracing::info!(probe = %cred.probe_id, "enrolled; credential saved");
                return Ok(Some(cred));
            }
            Err(e) if e.is_transient() => {
                let wait = backoff.next();
                tracing::warn!(error = %e, retry_in_s = wait.as_secs(), "enrollment failed; retrying");
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = shutdown.cancelled() => return Ok(None),
                }
            }
            Err(e) => anyhow::bail!("enrollment failed: {e}"),
        }
    }
}

/// Whether the center turns the saved credential away (revoked, or replaced). Network
/// trouble counts as "not refused": the credential is kept.
async fn credential_refused(
    cfg: &AgentConfig,
    caps: &[yasp_proto::Capability],
    cred: &Credential,
) -> bool {
    let Ok(client) = CenterClient::new(&cfg.center, cfg.ca_file.as_deref(), caps.to_vec()) else {
        return false;
    };
    let client = client.with_credential(&cred.credential);
    match client.assignments(None).await {
        Err(ClientError::Revoked) => true,
        Err(ClientError::Rejected { status, .. }) => status.as_u16() == 401,
        _ => false,
    }
}

/// Runs until shutdown or revocation.
///
/// # Errors
/// Fatal problems: no credential and no token, a refused enrollment, an unwritable data dir.
pub async fn run(cfg: AgentConfig, shutdown: CancellationToken) -> anyhow::Result<Exit> {
    let caps = yasp_checks::capabilities();
    let client = CenterClient::new(&cfg.center, cfg.ca_file.as_deref(), caps.clone())?;
    let cred = match state::load_credential(&cfg.data_dir)? {
        // given a token too: if the center no longer takes the saved credential (an admin
        // gave this probe new credentials, or revoked it), enroll again with the token
        Some(c) if cfg.token.is_some() && credential_refused(&cfg, &caps, &c).await => {
            tracing::warn!("the center refused the saved credential; enrolling with the token");
            match enroll(&client, &cfg, &shutdown).await? {
                Some(c) => c,
                None => return Ok(Exit::Shutdown),
            }
        }
        Some(c) => c,
        None => match enroll(&client, &cfg, &shutdown).await? {
            Some(c) => c,
            None => return Ok(Exit::Shutdown),
        },
    };
    if cred.center.trim_end_matches('/') != cfg.center.trim_end_matches('/') {
        tracing::warn!(enrolled_with = %cred.center, center = %cfg.center, "center URL differs from the one used at enrollment");
    }
    let client = std::sync::Arc::new(
        CenterClient::new(&cfg.center, cfg.ca_file.as_deref(), caps)?
            .with_credential(&cred.credential),
    );
    tracing::info!(probe = %cred.probe_id, center = %cfg.center, version = crate::VERSION, "probe starting");

    let (results_tx, mut results_rx) = mpsc::channel::<Finished>(1024);
    let mut scheduler = Scheduler::new(RealChecker, results_tx);
    if cfg.no_jitter {
        scheduler = scheduler.without_jitter();
    }
    let (sets_tx, mut sets_rx) = mpsc::channel::<Result<AssignmentSet, Exit>>(4);
    let poller = tokio::spawn(poll_assignments(
        std::sync::Arc::clone(&client),
        sets_tx,
        shutdown.clone(),
    ));

    let mut seq = SeqGen::load(&cfg.data_dir, now_ms());
    let mut outbox = Outbox::new(OUTBOX_CAP);
    let mut backoff = Backoff::new();
    let mut next_flush = Instant::now() + yasp_proto::FLUSH_INTERVAL;
    let exit = loop {
        tokio::select! {
            () = shutdown.cancelled() => break Exit::Shutdown,
            set = sets_rx.recv() => match set {
                Some(Ok(set)) => {
                    run_tests(&client, &set);
                    scheduler.apply(&set);
                }
                Some(Err(exit)) => break exit,
                None => break Exit::Shutdown,
            },
            Some(done) = results_rx.recv() => {
                let r = CheckResult {
                    monitor_id: done.monitor_id,
                    assignment_rev: done.assignment_rev,
                    seq: seq.issue(),
                    started_at: done.output.started_at,
                    duration_ms: done.output.duration_ms,
                    outcome: done.output.outcome,
                    error_kind: done.output.error_kind,
                    message: done.output.message,
                    http_status: done.output.http_status,
                    cert_expires_at: done.output.cert_expires_at,
                };
                if outbox.push(r) {
                    next_flush = next_flush.min(Instant::now());
                }
            }
            () = tokio::time::sleep_until(next_flush) => {
                match flush(&client, &mut outbox, &seq).await {
                    Ok(()) => {
                        backoff.reset();
                        next_flush = Instant::now() + yasp_proto::FLUSH_INTERVAL;
                    }
                    Err(ClientError::Revoked) => break Exit::Revoked,
                    Err(e) => {
                        let wait = backoff.next();
                        tracing::warn!(error = %e, queued = outbox.len(), retry_in_s = wait.as_secs(), "uploading results failed");
                        next_flush = Instant::now() + wait;
                    }
                }
            }
        }
    };
    scheduler.shutdown();
    poller.abort();
    if exit == Exit::Shutdown && !outbox.is_empty() {
        match tokio::time::timeout(Duration::from_secs(5), flush(&client, &mut outbox, &seq)).await
        {
            Ok(Ok(())) => tracing::info!("flushed queued results before exiting"),
            _ => tracing::warn!(
                lost = outbox.len(),
                "could not flush queued results before exiting"
            ),
        }
    }
    if exit == Exit::Revoked {
        tracing::error!("this probe was revoked by an admin; stopping");
    }
    Ok(exit)
}

/// Runs the set's one-off tests in the background, once each, and reports them. Canaries
/// are left out: a test shows what the check itself saw.
fn run_tests(client: &std::sync::Arc<CenterClient>, set: &AssignmentSet) {
    if set.tests.is_empty() {
        return;
    }
    let ctx = yasp_checks::Context {
        policy: std::sync::Arc::new(yasp_checks::Policy::from(&set.network_policy)),
        canaries: Vec::new(),
    };
    for t in set.tests.iter().take(10).cloned() {
        let (client, ctx) = (std::sync::Arc::clone(client), ctx.clone());
        tokio::spawn(async move {
            let schedule = yasp_model::Schedule {
                timeout_ms: t.timeout_ms.clamp(1_000, 60_000),
                retries: 0,
                ..yasp_model::Schedule::default()
            };
            let out = yasp_checks::run(&t.check, &schedule, &ctx).await;
            tracing::info!(test = %t.id, outcome = %out.outcome, "ran a test from the dashboard");
            let result = yasp_proto::TestResult {
                id: t.id,
                outcome: out.outcome,
                duration_ms: out.duration_ms,
                error_kind: out.error_kind,
                message: out.message,
                http_status: out.http_status,
                cert_expires_at: out.cert_expires_at,
            };
            if let Err(e) = client.post_test(&result).await {
                tracing::warn!(error = %e, "reporting a test failed");
            }
        });
    }
}

async fn flush(
    client: &CenterClient,
    outbox: &mut Outbox,
    seq: &SeqGen,
) -> Result<(), ClientError> {
    while let Some(batch) = outbox.batch() {
        let ack = client.post_results(&batch).await?;
        outbox.ack(ack.acked_seq, batch.gaps.len());
        if let Err(e) = seq.persist() {
            tracing::warn!(error = %e, "persisting the sequence floor failed");
        }
        if batch.results.len() < yasp_proto::MAX_BATCH {
            break;
        }
    }
    Ok(())
}

async fn poll_assignments(
    client: std::sync::Arc<CenterClient>,
    out: mpsc::Sender<Result<AssignmentSet, Exit>>,
    shutdown: CancellationToken,
) {
    let mut rev = None;
    let mut backoff = Backoff::new();
    loop {
        let res = tokio::select! {
            r = client.assignments(rev) => r,
            () = shutdown.cancelled() => return,
        };
        let wait = match res {
            Ok(Some(set)) => {
                backoff.reset();
                rev = Some(set.rev);
                if out.send(Ok(set)).await.is_err() {
                    return;
                }
                continue;
            }
            Ok(None) => {
                backoff.reset();
                continue;
            }
            Err(ClientError::Revoked) => {
                let _ = out.send(Err(Exit::Revoked)).await;
                return;
            }
            Err(ClientError::Incompatible(i)) => {
                tracing::error!(min = i.min, max = i.max, message = %i.message, "the center needs a different probe version; checks keep running");
                Duration::from_secs(300)
            }
            Err(e) => {
                let wait = backoff.next();
                tracing::warn!(error = %e, retry_in_s = wait.as_secs(), "fetching assignments failed");
                wait
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = shutdown.cancelled() => return,
        }
    }
}
