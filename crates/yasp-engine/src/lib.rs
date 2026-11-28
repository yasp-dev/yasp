//! The yasp state engine: pure, deterministic, and free of IO (plan §7).
//!
//! No tokio, no database, no wall clock. Every function takes the current time as an argument.
//! The center's engine actor feeds inputs in and persists the outputs, all in one transaction.
//!
//! - [`damping`]: one probe's view of one monitor. Consecutive-outcome thresholds turn noisy
//!   check results into a state.
//! - [`monitor`]: combines the probes' views using freshness, probe liveness and quorum.
//! - [`component`]: component status precedence (override > incident > maintenance >
//!   monitors) and how monitors combine.
//! - [`banner`]: the page-level headline and Statuspage indicator.
//! - [`uptime`]: per-day status breakdowns, uptime percentages and bar colours.

pub mod banner;
pub mod component;
pub mod damping;
pub mod monitor;
pub mod uptime;

pub use banner::Banner;
pub use component::{ComponentEval, ComponentInputs, MonitorInput};
pub use damping::{ProbeTrack, Streaks};
pub use monitor::{
    Agreement, Evaluation, Monitor, MonitorConfig, Observation, Recorded, Transition,
};
pub use uptime::{Breakdown, Interval, PartialWeight, Uptime};
