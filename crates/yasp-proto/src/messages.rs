//! Request and response bodies.

use std::fmt;

use serde::{Deserialize, Serialize};
use yasp_model::{
    CheckSpec, ErrorKind, MonitorId, MonitorKind, Outcome, ProbeId, Schedule, UnixMs,
};

use crate::{MAX_BATCH, MAX_MESSAGE_CHARS};

/// What a probe can run. Advertised at enrollment and on every assignments poll, so the
/// center only assigns checks the probe can execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// HTTP(S) checks.
    Http,
    /// TCP checks.
    Tcp,
    /// DNS checks.
    Dns,
    /// ICMP checks (only when a ping socket could be opened).
    Icmp,
    /// TLS checks.
    Tls,
    /// Third-party status page checks.
    Statuspage,
    /// Third-party status in formats other than Statuspage (status.io, AWS, Google Cloud,
    /// Azure, Slack, Stripe).
    StatusFeeds,
    /// Domain registration expiry checks (RDAP).
    Domain,
    /// HTTP, TCP, TLS and ping checks through a given DNS server instead of the system's.
    CustomDns,
    /// Process checks on the probe's own host (Linux and macOS).
    Process,
    /// Mail server (SMTP) checks.
    Smtp,
    /// Database readiness checks (Postgres, MySQL, Redis).
    Database,
    /// Runs one-off tests the dashboard asks for (`AssignmentSet::tests`).
    Tests,
    /// A capability this build doesn't know (from a newer probe).
    #[serde(other)]
    Other,
}

impl Capability {
    /// The capability a check needs, or `None` for kinds no probe runs (heartbeat).
    #[must_use]
    pub const fn for_kind(kind: MonitorKind) -> Option<Self> {
        match kind {
            MonitorKind::Http => Some(Self::Http),
            MonitorKind::Tcp => Some(Self::Tcp),
            MonitorKind::Dns => Some(Self::Dns),
            MonitorKind::Icmp => Some(Self::Icmp),
            MonitorKind::Tls => Some(Self::Tls),
            MonitorKind::Statuspage => Some(Self::Statuspage),
            MonitorKind::Domain => Some(Self::Domain),
            MonitorKind::Process => Some(Self::Process),
            MonitorKind::Smtp => Some(Self::Smtp),
            MonitorKind::Database => Some(Self::Database),
            MonitorKind::Heartbeat | MonitorKind::Alerts => None,
        }
    }

    /// The capability running `spec` needs: as [`Self::for_kind`], except that status pages
    /// in a format other than Statuspage need [`Self::StatusFeeds`], which older probes lack.
    #[must_use]
    pub const fn for_spec(spec: &yasp_model::CheckSpec) -> Self {
        match spec {
            yasp_model::CheckSpec::Statuspage(c)
                if !matches!(c.provider, yasp_model::StatusProvider::Statuspage) =>
            {
                Self::StatusFeeds
            }
            yasp_model::CheckSpec::Http(_) => Self::Http,
            yasp_model::CheckSpec::Tcp(_) => Self::Tcp,
            yasp_model::CheckSpec::Dns(_) => Self::Dns,
            yasp_model::CheckSpec::Icmp(_) => Self::Icmp,
            yasp_model::CheckSpec::Tls(_) => Self::Tls,
            yasp_model::CheckSpec::Statuspage(_) => Self::Statuspage,
            yasp_model::CheckSpec::Domain(_) => Self::Domain,
            yasp_model::CheckSpec::Process(_) => Self::Process,
            yasp_model::CheckSpec::Smtp(_) => Self::Smtp,
            yasp_model::CheckSpec::Database(_) => Self::Database,
        }
    }
}

impl Capability {
    /// Everything a probe needs to run `spec`: [`Self::for_spec`], plus [`Self::CustomDns`]
    /// when the check names its own DNS server.
    #[must_use]
    pub fn required(spec: &yasp_model::CheckSpec) -> Vec<Self> {
        use yasp_model::CheckSpec as S;
        let custom_dns = match spec {
            S::Http(c) => c.resolver.is_some(),
            S::Tcp(c) => c.resolver.is_some(),
            S::Tls(c) => c.resolver.is_some(),
            S::Icmp(c) => c.resolver.is_some(),
            _ => false,
        };
        let mut v = vec![Self::for_spec(spec)];
        if custom_dns {
            v.push(Self::CustomDns);
        }
        v
    }

    /// Whether a probe with `caps` can run `spec`.
    #[must_use]
    pub fn can_run(caps: &[Self], spec: &yasp_model::CheckSpec) -> bool {
        Self::required(spec).iter().all(|c| caps.contains(c))
    }
}

/// `POST /probe/v1/enroll`: trade a one-time token for a credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The one-time enrollment token (`yasp_enr_…`).
    pub token: String,
    /// Probe build version.
    pub version: String,
    /// Protocol version the probe speaks.
    pub protocol: u16,
    /// What the probe can run.
    pub capabilities: Vec<Capability>,
    /// Host name, shown in the dashboard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &"<redacted>")
            .field("version", &self.version)
            .field("protocol", &self.protocol)
            .field("capabilities", &self.capabilities)
            .field("hostname", &self.hostname)
            .finish()
    }
}

/// Response to a successful enrollment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// The probe's id.
    pub probe_id: ProbeId,
    /// Long-lived bearer credential (`yasp_prb_…`). The center keeps only its hash.
    pub credential: String,
}

impl fmt::Debug for EnrollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollResponse")
            .field("probe_id", &self.probe_id)
            .field("credential", &"<redacted>")
            .finish()
    }
}

/// Response to `POST /probe/v1/rotate`. The old credential stays valid for 5 minutes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateResponse {
    /// The new credential.
    pub credential: String,
}

impl fmt::Debug for RotateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateResponse")
            .field("credential", &"<redacted>")
            .finish()
    }
}

/// The probe's full set of work. Sent whole (not as a diff), so applying it is idempotent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentSet {
    /// Revision; the probe sends it back as `?rev=` to long-poll for changes.
    pub rev: u64,
    /// Where checks may connect (enforced at connect time, including redirects).
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    /// Targets checked before reporting `down`; if they fail too, the outcome becomes
    /// `inconclusive`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canaries: Vec<Canary>,
    /// One entry per assigned monitor.
    pub assignments: Vec<Assignment>,
    /// The center asks the probe to rotate its credential on this poll.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotate_credential: bool,
    /// One-off tests to run once now and report to [`crate::path::TESTS`] (only for probes
    /// that advertise [`Capability::Tests`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<TestRequest>,
}

/// A check the dashboard wants run once, now, on this probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestRequest {
    /// Test id, echoed in the result.
    pub id: uuid::Uuid,
    /// What to run.
    pub check: CheckSpec,
    /// Timeout for the single attempt.
    pub timeout_ms: u32,
}

/// `POST /probe/v1/tests` body: how a test went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestResult {
    /// The test.
    pub id: uuid::Uuid,
    /// Result.
    pub outcome: Outcome,
    /// How long it took.
    pub duration_ms: u32,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ErrorKind>,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Final HTTP status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Certificate or registration expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at: Option<UnixMs>,
}

/// One monitor to run. Sensitive values (headers) arrive in clear text over TLS; the probe
/// keeps them in memory only, never logs them, and never writes them to its buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    /// The monitor.
    pub monitor_id: MonitorId,
    /// What to run.
    pub check: CheckSpec,
    /// How often and how patiently.
    #[serde(flatten)]
    pub schedule: Schedule,
}

/// Outbound connection policy for a probe (plan §9.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Refuse loopback, private, link-local, CGNAT, ULA, multicast and unspecified
    /// addresses.
    #[serde(default = "yes")]
    pub deny_private: bool,
    /// Exceptions to `deny_private`: CIDRs (`10.1.0.0/16`) or host names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            deny_private: true,
            allow: Vec::new(),
        }
    }
}

/// A TCP target used to tell "target down" from "probe's network down".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Canary {
    /// Host name or IP.
    pub host: String,
    /// Port.
    pub port: u16,
}

/// One finished check run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// The monitor.
    pub monitor_id: MonitorId,
    /// Assignment revision the run used.
    pub assignment_rev: u64,
    /// Per-probe, strictly increasing, persisted across restarts. Dedupe key with the probe
    /// id.
    pub seq: u64,
    /// Start time on the probe's clock (the center corrects it by the clock offset).
    pub started_at: UnixMs,
    /// Run duration, including in-run retries.
    pub duration_ms: u32,
    /// Result.
    pub outcome: Outcome,
    /// Why it failed or was inconclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ErrorKind>,
    /// Short detail, at most [`MAX_MESSAGE_CHARS`]. Internal only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// HTTP status of the final response, for HTTP checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Leaf certificate expiry, for HTTPS and TLS checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at: Option<UnixMs>,
}

/// `POST /probe/v1/results` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultBatch {
    /// Results, ordered by `seq`.
    pub results: Vec<CheckResult>,
    /// Seq ranges the probe dropped because its buffer hit its cap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<Gap>,
}

/// A range of results the probe discarded without sending.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// First dropped seq.
    pub first_seq: u64,
    /// Last dropped seq (inclusive).
    pub last_seq: u64,
}

/// A batch broke a protocol limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchError {
    /// More than [`MAX_BATCH`] results.
    TooLarge(usize),
    /// A message longer than [`MAX_MESSAGE_CHARS`].
    MessageTooLong {
        /// Seq of the offending result.
        seq: u64,
    },
    /// Seqs not strictly increasing.
    OutOfOrder {
        /// The first seq that wasn't larger than its predecessor.
        seq: u64,
    },
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "batch has {n} results; the limit is {MAX_BATCH}"),
            Self::MessageTooLong { seq } => write!(
                f,
                "result {seq}: message longer than {MAX_MESSAGE_CHARS} characters"
            ),
            Self::OutOfOrder { seq } => write!(f, "result {seq}: seqs must strictly increase"),
        }
    }
}

impl std::error::Error for BatchError {}

impl ResultBatch {
    /// Checks the protocol limits. The center rejects a batch that fails with HTTP 400.
    ///
    /// # Errors
    /// The first broken limit.
    pub fn validate(&self) -> Result<(), BatchError> {
        if self.results.len() > MAX_BATCH {
            return Err(BatchError::TooLarge(self.results.len()));
        }
        let mut prev: Option<u64> = None;
        for r in &self.results {
            if prev.is_some_and(|p| r.seq <= p) {
                return Err(BatchError::OutOfOrder { seq: r.seq });
            }
            prev = Some(r.seq);
            if r.message
                .as_ref()
                .is_some_and(|m| m.chars().count() > MAX_MESSAGE_CHARS)
            {
                return Err(BatchError::MessageTooLong { seq: r.seq });
            }
        }
        Ok(())
    }
}

/// Response to `POST results`: everything up to and including `acked_seq` is stored, and the
/// probe may delete it from its buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultAck {
    /// Highest stored seq.
    pub acked_seq: u64,
}

/// Machine-readable error code in an [`ErrorBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Missing or wrong credential (401).
    Unauthorized,
    /// The probe was revoked (401). The probe stops and exits non-zero; it does not retry.
    Revoked,
    /// The enrollment token was already used (409).
    AlreadyEnrolled,
    /// The enrollment token expired (401).
    TokenExpired,
    /// The enrollment token is unknown (401).
    InvalidToken,
    /// Malformed request (400).
    BadRequest,
    /// Too many requests (429); honour `Retry-After`.
    RateLimited,
    /// A code this build doesn't know.
    #[serde(other)]
    Other,
}

/// Error response body for every non-2xx answer except 426.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Code.
    pub error: ErrorCode,
    /// Human-readable detail.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// HTTP 426 body: the probe's protocol version is outside what the center supports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incompatible {
    /// Oldest supported protocol.
    pub min: u16,
    /// Newest supported protocol.
    pub max: u16,
    /// Human-readable instruction, e.g. "upgrade yasp-probe to ≥ 1.2".
    pub message: String,
}

/// Truncates a check message to [`MAX_MESSAGE_CHARS`] characters, on a character boundary,
/// adding `…` when it cut something.
#[must_use]
pub fn truncate_message(s: &str) -> String {
    match s.char_indices().nth(MAX_MESSAGE_CHARS) {
        None => s.to_owned(),
        Some(_) => {
            let keep = s
                .char_indices()
                .nth(MAX_MESSAGE_CHARS - 1)
                .map_or(s.len(), |(i, _)| i);
            format!("{}…", &s[..keep])
        }
    }
}

const fn yes() -> bool {
    true
}
