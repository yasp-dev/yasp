//! Check executors used by `yasp-probe` and the embedded local probe.
//!
//! [`run`] executes one *run* of a check (plan §7.1): up to `1 + retries` attempts with
//! `retry_interval` between them; the first success ends the run. The outcome is:
//! - `up`, or `degraded` if the successful attempt was slower than `degraded_ms`;
//! - `down` if every attempt failed;
//! - `inconclusive` if the failure is on the probe's side: a local network error, or no
//!   canary answering either.
//!
//! The reported duration is that of the final attempt (for ICMP, the average round trip), so
//! retry waits never show up as response time.

mod attempt;
mod cert;
mod database;
mod dns;
mod domain;
mod http;
mod icmp;
mod net;
pub mod policy;
mod process;
mod smtp;
mod statuspage;
mod tcp;
mod tls;

use std::sync::Arc;
use std::time::Duration;

use yasp_model::{CheckSpec, ErrorKind, Outcome, Schedule, UnixMs};
use yasp_proto::{Canary, Capability};

pub use cert::not_after as cert_not_after;
pub use policy::Policy;

use crate::attempt::Attempt;

/// What this build can always run. ICMP depends on the host; see [`capabilities`].
pub const CAPABILITIES: &[Capability] = &[
    Capability::Http,
    Capability::Tcp,
    Capability::Dns,
    Capability::Tls,
    Capability::Statuspage,
    Capability::StatusFeeds,
    Capability::Domain,
    Capability::CustomDns,
    Capability::Tests,
    Capability::Smtp,
    Capability::Database,
];

/// What this process can run: [`CAPABILITIES`], plus ICMP when a ping socket opens (an
/// unprivileged datagram socket, allowed by `net.ipv4.ping_group_range`, or a raw socket
/// with `CAP_NET_RAW`). Needs a tokio runtime.
#[must_use]
pub fn capabilities() -> Vec<Capability> {
    let mut caps = CAPABILITIES.to_vec();
    if icmp::available() {
        caps.push(Capability::Icmp);
    }
    if process::available() {
        caps.push(Capability::Process);
    }
    caps
}

/// How long each canary gets.
const CANARY_TIMEOUT: Duration = Duration::from_secs(3);

/// Installs the process-wide rustls crypto provider (`ring`) once. reqwest is built without a
/// provider of its own.
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Where checks may connect, and how to tell a dead target from a dead probe network.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// Network policy.
    pub policy: Arc<Policy>,
    /// Canaries consulted before reporting `down`. Empty: never inconclusive by canary.
    pub canaries: Vec<Canary>,
}

/// One finished run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    /// Wall-clock start (probe clock).
    pub started_at: UnixMs,
    /// Duration of the whole run, retries included.
    pub duration_ms: u32,
    /// Outcome.
    pub outcome: Outcome,
    /// Failure kind.
    pub error_kind: Option<ErrorKind>,
    /// Failure detail (truncated to the protocol limit).
    pub message: Option<String>,
    /// Final HTTP status.
    pub http_status: Option<u16>,
    /// When what the check watches expires: the certificate (HTTPS and TLS checks) or the
    /// domain registration (domain checks).
    pub cert_expires_at: Option<UnixMs>,
}

async fn attempt_once(spec: &CheckSpec, timeout: Duration, ctx: &Context) -> Attempt {
    match spec {
        CheckSpec::Http(c) => http::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Tcp(c) => tcp::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Dns(c) => dns::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Icmp(c) => icmp::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Tls(c) => tls::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Statuspage(c) => statuspage::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Domain(c) => domain::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Process(c) => process::attempt(c, timeout).await,
        CheckSpec::Smtp(c) => smtp::attempt(c, timeout, &ctx.policy).await,
        CheckSpec::Database(c) => database::attempt(c, timeout, &ctx.policy).await,
    }
}

fn now_ms() -> UnixMs {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// Executes one run of `spec`.
pub async fn run(spec: &CheckSpec, schedule: &Schedule, ctx: &Context) -> RunOutput {
    let started_at = now_ms();
    let timeout = Duration::from_millis(u64::from(schedule.timeout_ms));
    let mut last = attempt_once(spec, timeout, ctx).await;
    for _ in 0..schedule.retries {
        if last.ok
            || matches!(
                last.error_kind,
                Some(ErrorKind::Blocked | ErrorKind::Unsupported)
            )
        {
            break; // retrying can't change a policy or capability refusal
        }
        tokio::time::sleep(Duration::from_secs(u64::from(schedule.retry_interval_s))).await;
        last = attempt_once(spec, timeout, ctx).await;
    }

    let (outcome, error_kind, message) = if let (true, Some((kind, msg))) = (last.ok, &last.warning)
    {
        (Outcome::Degraded, Some(*kind), Some(msg.clone()))
    } else if last.ok {
        let slow = schedule
            .degraded_ms
            .is_some_and(|d| last.elapsed > Duration::from_millis(u64::from(d)));
        if slow {
            (
                Outcome::Degraded,
                None,
                Some(format!(
                    "took {} ms (degraded above {} ms)",
                    millis(last.elapsed),
                    schedule.degraded_ms.unwrap_or(0)
                )),
            )
        } else {
            (Outcome::Up, None, None)
        }
    } else if last.inconclusive || matches!(last.error_kind, Some(ErrorKind::Unsupported)) {
        (Outcome::Inconclusive, last.error_kind, last.message.clone())
    } else if last.local {
        (
            Outcome::Inconclusive,
            Some(ErrorKind::ProbeNetwork),
            last.message.clone(),
        )
    } else if !ctx.canaries.is_empty()
        && !matches!(last.error_kind, Some(ErrorKind::Blocked))
        && !tcp::any_canary_reachable(&ctx.canaries, CANARY_TIMEOUT).await
    {
        (
            Outcome::Inconclusive,
            Some(ErrorKind::ProbeNetwork),
            Some(format!(
                "no canary reachable either; the probe's network looks down ({})",
                last.message.as_deref().unwrap_or("check failed")
            )),
        )
    } else {
        (Outcome::Down, last.error_kind, last.message.clone())
    };
    RunOutput {
        started_at,
        duration_ms: millis(last.elapsed),
        outcome,
        error_kind,
        message: message.map(|m| yasp_proto::truncate_message(&m)),
        http_status: last.http_status,
        cert_expires_at: last.cert_expires_at,
    }
}

/// An HTTP client for center-side outbound calls (webhooks, chat hooks) that obeys `policy`:
/// every resolved address is filtered, there is no proxy, and redirects are not followed.
/// Pair it with [`check_url`] for IP-literal URLs, which skip DNS.
///
/// # Errors
/// The client couldn't be built.
pub fn guarded_client(policy: Arc<Policy>, timeout: Duration) -> Result<reqwest::Client, String> {
    install_crypto_provider();
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(net::PolicyResolver {
            policy,
            version: yasp_model::IpVersion::Any,
            server: None,
        }))
        .user_agent(concat!("yasp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// Checks an outbound URL against `policy` before sending: scheme, and IP literals (names
/// are checked by [`guarded_client`]'s resolver at connect time).
///
/// # Errors
/// Why the URL is refused.
pub fn check_url(policy: &Policy, url: &str) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|e| format!("bad URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("only http(s) URLs are allowed".into());
    }
    let ip = match u.host() {
        Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
        _ => None,
    };
    match ip {
        Some(ip) if !policy.allows(None, ip) => {
            Err(format!("{ip} is not allowed by the network policy"))
        }
        _ => Ok(()),
    }
}

/// Whether an error from [`guarded_client`] was the network policy refusing the destination.
#[must_use]
pub fn is_policy_refusal(e: &(dyn std::error::Error + 'static)) -> bool {
    matches!(attempt::classify(e, false).0, ErrorKind::Blocked)
}
