//! yasp-probe library: scheduler, center client, result outbox and the agent loop.
//!
//! Kept as a library so the command center can embed a "local" probe.

pub mod agent;
pub mod client;
pub mod outbox;
pub mod scheduler;
pub mod state;

/// Version string reported to the command center.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Capabilities this process advertises to the center (ICMP only when it can open a ping
/// socket). Call it inside a tokio runtime.
#[must_use]
pub fn capabilities() -> Vec<yasp_proto::Capability> {
    yasp_checks::capabilities()
}
