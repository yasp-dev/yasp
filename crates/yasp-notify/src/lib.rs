//! Notifications (plan §4): outbox events fan out into deliveries, and workers send them.
//!
//! - [`dispatch::fan_out`] turns new events into deliveries, one per (event, target), so it can
//!   be re-run after a crash without duplicates. Operator alerts for monitors under an
//!   in-progress maintenance window are muted.
//! - [`worker::Worker::work`] claims due deliveries, sends them, and records the outcome:
//!   `sent`, `retry` with exponential backoff ([`retry`]), `failed` (permanent), or `dead`.
//! - Transports: [`email`] (SMTP via lettre, rustls), [`webhook`] (signed JSON) and [`push`]
//!   (Web Push with VAPID). Subscriber messages live in [`subscriber`]; their links carry
//!   stateless [`tokens`].

pub mod chat;
pub mod dispatch;
pub mod email;
pub mod markdown;
pub mod message;
pub mod push;
pub mod retry;
pub mod subscriber;
pub mod tokens;
pub mod webhook;
pub mod worker;

/// What happened to one send attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Delivered; with the response code if there is one.
    Ok(Option<i32>),
    /// Failed; may succeed later. `retry_after_ms` honours the server's hint (HTTP 429).
    Transient {
        /// What went wrong.
        error: String,
        /// Response code, if any.
        code: Option<i32>,
        /// Server-requested delay.
        retry_after_ms: Option<i64>,
    },
    /// Failed; retrying won't help (bad address, 4xx, policy refusal).
    Permanent {
        /// What went wrong.
        error: String,
        /// Response code, if any.
        code: Option<i32>,
    },
}
