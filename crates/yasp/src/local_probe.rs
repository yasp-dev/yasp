//! The embedded "local" probe (plan §1 A3): the probe scheduler running inside `yasp`, so a
//! single-box install works without a second binary. It uses the same assignment building
//! and result ingest as the HTTP probe API, with no HTTP and no clock offset. Only the
//! leader runs it, so checks never run twice.

use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::probes::{self, Contact, NewProbe};
use yasp_model::{ProbeId, ProbeStatus};
use yasp_probe::scheduler::{RealChecker, Scheduler};
use yasp_proto::{Canary, CheckResult};

/// Slug of the embedded probe's row.
pub const SLUG: &str = "local";

/// How often the leader re-checks the local probe's assignment revision.
const POLL: Duration = Duration::from_secs(2);

/// Ensures the local probe's row exists and advertises this build's capabilities.
///
/// # Errors
/// Database errors.
pub async fn ensure(db: &DatabaseConnection) -> yasp_db::Result<ProbeId> {
    let probe = match probes::get_by_slug(db, SLUG).await? {
        Some(p) => {
            // earlier versions named it after where it runs, which read oddly on status pages
            if p.name == "Local (same host)" || p.location.as_deref() == Some("same host as yasp") {
                let name = if p.name == "Local (same host)" {
                    "This server"
                } else {
                    p.name.as_str()
                };
                let location = p.location.as_deref().filter(|l| *l != "same host as yasp");
                probes::update_details(db, p.id, name, location).await?;
            }
            p
        }
        None => {
            probes::create(
                db,
                NewProbe {
                    slug: SLUG.into(),
                    name: "This server".into(),
                    location: None,
                    is_local: true,
                },
                yasp_db::now_ms(),
            )
            .await?
        }
    };
    probes::record_contact(
        db,
        probe.id,
        &Contact {
            at: yasp_db::now_ms(),
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: yasp_proto::PROTOCOL_VERSION,
            clock_offset_ms: Some(0),
            rtt_ms: Some(0),
            capabilities: Some(yasp_probe::capabilities()),
        },
    )
    .await?;
    Ok(probe.id)
}

/// Runs the local probe whenever this instance is the leader.
pub async fn run(
    db: DatabaseConnection,
    keyring: Keyring,
    canaries: Vec<Canary>,
    mut leader: watch::Receiver<bool>,
    shutdown: CancellationToken,
    no_jitter: bool,
) {
    let id = match ensure(&db).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "cannot set up the local probe");
            return;
        }
    };
    loop {
        tokio::select! {
            ok = until(&mut leader, true) => if !ok { return },
            () = shutdown.cancelled() => return,
        }
        tracing::info!("local probe running");
        lead(
            &db,
            &keyring,
            &canaries,
            id,
            &mut leader,
            &shutdown,
            no_jitter,
        )
        .await;
        if shutdown.is_cancelled() {
            return;
        }
        tracing::info!("local probe paused (not the leader)");
    }
}

/// Waits until the leader flag equals `want`. Returns `false` if the sender is gone.
async fn until(rx: &mut watch::Receiver<bool>, want: bool) -> bool {
    rx.wait_for(|l| *l == want).await.is_ok()
}

async fn lead(
    db: &DatabaseConnection,
    keyring: &Keyring,
    canaries: &[Canary],
    id: ProbeId,
    leader: &mut watch::Receiver<bool>,
    shutdown: &CancellationToken,
    no_jitter: bool,
) {
    let (tx, mut rx) = mpsc::channel(256);
    let mut scheduler = Scheduler::new(RealChecker, tx);
    if no_jitter {
        scheduler = scheduler.without_jitter();
    }
    let mut rev: Option<u64> = None;
    let mut seq = u64::try_from(yasp_db::now_ms()).unwrap_or(0) * 1000;
    let mut tick = tokio::time::interval(POLL);
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = until(leader, false) => return,
            _ = tick.tick() => {
                let Ok(Some(probe)) = probes::get(db, id).await else { continue };
                if probe.status == ProbeStatus::Revoked || rev == Some(probe.assignment_rev) {
                    if probe.status == ProbeStatus::Revoked && rev.is_some() {
                        scheduler.shutdown();
                        rev = None;
                    }
                    continue;
                }
                match yasp_web::probe_api::build_assignments(db, keyring, &probe, canaries, yasp_db::now_ms()).await {
                    Ok(set) => {
                        rev = Some(set.rev);
                        scheduler.apply(&set);
                    }
                    Err(e) => tracing::warn!(error = %e, "loading local probe assignments failed"),
                }
            }
            Some(done) = rx.recv() => {
                seq = seq.max(u64::try_from(yasp_db::now_ms()).unwrap_or(0) * 1000) + 1;
                let r = CheckResult {
                    monitor_id: done.monitor_id,
                    assignment_rev: done.assignment_rev,
                    seq,
                    started_at: done.output.started_at,
                    duration_ms: done.output.duration_ms,
                    outcome: done.output.outcome,
                    error_kind: done.output.error_kind,
                    message: done.output.message,
                    http_status: done.output.http_status,
                    cert_expires_at: done.output.cert_expires_at,
                };
                if let Err(e) = yasp_web::probe_api::ingest(db, id, 0, &[r], yasp_db::now_ms()).await {
                    tracing::warn!(error = %e, "storing a local probe result failed");
                }
            }
        }
    }
}
