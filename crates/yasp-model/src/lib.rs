//! Domain types shared by the yasp command center and probe: ids, statuses, impacts, check
//! specs, schedules and damping thresholds.
//!
//! This crate does no IO. Everything is plain data with serde support. Enums that are stored
//! as `TEXT` in the database or sent on the wire have a stable string form (`as_str`,
//! `FromStr`, serde), and tests pin that form.

#[macro_use]
mod macros;

pub mod check;
pub mod id;
pub mod monitor;
pub mod status;

pub use check::{
    CheckSpec, DatabaseCheck, DbEngine, DnsCheck, DnsRecordType, DomainCheck, HttpCheck,
    HttpHeader, HttpMethod, IcmpCheck, IpVersion, ProcessCheck, SmtpCheck, SmtpTls, SpecError,
    StatusCodes, StatusProvider, StatuspageCheck, TcpCheck, TlsCheck,
};
pub use id::{ComponentId, IncidentId, MonitorId, PageId, ProbeId, UserId};
pub use monitor::{MonitorKind, Quorum, Schedule, Thresholds};
pub use status::{
    AutoIncident, Combine, ComponentStatus, DownAs, ErrorKind, Impact, IncidentKind,
    IncidentStatus, Indicator, MaintenanceStatus, MonitorState, Outcome, ProbeStatus, Role,
    StatusSource,
};

/// Milliseconds since the Unix epoch, UTC. Every timestamp in yasp uses this.
pub type UnixMs = i64;

/// A string did not name a variant of a yasp enum.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} {value:?}")]
pub struct ParseEnumError {
    /// Name of the enum, for the error message.
    pub kind: &'static str,
    /// The rejected input.
    pub value: String,
}
