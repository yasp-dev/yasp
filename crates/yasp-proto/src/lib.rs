//! yasp probe ⇄ command center wire protocol, version 1 (plan §3).
//!
//! HTTPS + JSON. The probe enrolls once, then long-polls `GET assignments` and POSTs result
//! batches. Every request carries [`header::PROTOCOL`] and [`header::VERSION`]; every response
//! carries [`header::SERVER_TIME`] so the probe can estimate its clock offset ([`clock`]).
//!
//! Compatibility rule for all of v1: additions are optional fields only. Readers ignore
//! unknown fields, and enums received across the wire have an `Other` catch-all.

pub mod clock;
mod messages;

pub use messages::*;

/// The probe id inside a credential `yasp_prb_<probe-id>_<secret>`, or `None` if it isn't
/// shaped like one. The id only selects the row to compare hashes against.
#[must_use]
pub fn credential_probe_id(credential: &str) -> Option<yasp_model::ProbeId> {
    let rest = credential.strip_prefix(CREDENTIAL_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    if secret.is_empty() {
        return None;
    }
    id.parse().ok()
}

use std::ops::RangeInclusive;
use std::time::Duration;

/// The protocol version this build speaks.
pub const PROTOCOL_VERSION: u16 = 1;

/// Protocol versions a center of this build accepts. Probes outside it get HTTP 426 with an
/// [`Incompatible`] body.
pub const SUPPORTED_PROTOCOLS: RangeInclusive<u16> = 1..=1;

/// Endpoint paths.
pub mod path {
    /// `POST` [`EnrollRequest`](crate::EnrollRequest) → [`EnrollResponse`](crate::EnrollResponse).
    pub const ENROLL: &str = "/probe/v1/enroll";
    /// `GET ?rev=N` → 200 [`AssignmentSet`](crate::AssignmentSet), or 304 after the long-poll
    /// window when nothing changed.
    pub const ASSIGNMENTS: &str = "/probe/v1/assignments";
    /// `POST` [`ResultBatch`](crate::ResultBatch) → [`ResultAck`](crate::ResultAck).
    pub const RESULTS: &str = "/probe/v1/results";
    /// `POST` (empty body) → [`RotateResponse`](crate::RotateResponse).
    pub const ROTATE: &str = "/probe/v1/rotate";
    /// `POST`: the result of a one-off test.
    pub const TESTS: &str = "/probe/v1/tests";
}

/// Header names (lowercase, ready for `HeaderName::from_static`).
pub mod header {
    /// Request: protocol version the probe speaks.
    pub const PROTOCOL: &str = "yasp-probe-protocol";
    /// Request: probe build version (semver).
    pub const VERSION: &str = "yasp-probe-version";
    /// Request: the probe's current clock-offset estimate in ms.
    pub const CLOCK_OFFSET: &str = "yasp-clock-offset-ms";
    /// Request: round-trip time of the sample behind that estimate, in ms.
    pub const RTT: &str = "yasp-rtt-ms";
    /// Request: comma-separated capabilities (`http,tcp`), so upgrades take effect without
    /// re-enrolling.
    pub const CAPABILITIES: &str = "yasp-probe-capabilities";
    /// Response: center wall-clock time, unix ms.
    pub const SERVER_TIME: &str = "yasp-server-time";
}

/// Prefix of one-time enrollment tokens.
pub const ENROLL_TOKEN_PREFIX: &str = "yasp_enr_";
/// Prefix of long-lived probe credentials (`yasp_prb_<probe-id>_<secret>`).
pub const CREDENTIAL_PREFIX: &str = "yasp_prb_";

/// Most results in one `POST results`.
pub const MAX_BATCH: usize = 500;
/// Longest `CheckResult::message`, in characters.
pub const MAX_MESSAGE_CHARS: usize = 512;
/// How long the center holds an unchanged assignments request before answering 304.
pub const LONG_POLL: Duration = Duration::from_secs(25);
/// How often the probe flushes buffered results (it also flushes on any outcome change).
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Formats capabilities for the [`header::CAPABILITIES`] header.
#[must_use]
pub fn format_capabilities(caps: &[Capability]) -> String {
    caps.iter()
        .filter_map(|c| serde_json::to_value(c).ok()?.as_str().map(str::to_owned))
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses the [`header::CAPABILITIES`] header. Unknown names become [`Capability::Other`].
#[must_use]
pub fn parse_capabilities(header: &str) -> Vec<Capability> {
    header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            serde_json::from_value(serde_json::Value::String(s.to_owned()))
                .unwrap_or(Capability::Other)
        })
        .collect()
}

/// Whether a center of this build accepts `protocol`.
#[must_use]
pub fn is_supported(protocol: u16) -> bool {
    SUPPORTED_PROTOCOLS.contains(&protocol)
}
