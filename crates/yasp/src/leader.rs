//! Keeps (or waits for) the single-active-instance lease (plan §1 A5) and publishes whether
//! this instance is the leader. Leader-only work (engine, scheduler, delivery workers) watches
//! the flag and runs only while it is `true`.

use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use yasp_db::{DatabaseConnection, lease};

/// Lease timing.
#[derive(Clone, Copy, Debug)]
pub struct LeaseTiming {
    /// How long a lease lasts without renewal.
    pub ttl: Duration,
    /// How often to renew or retry.
    pub renew_every: Duration,
}

impl Default for LeaseTiming {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(30),
            renew_every: Duration::from_secs(10),
        }
    }
}

/// Starts the lease loop. On shutdown it releases the lease so a standby takes over at its
/// next attempt instead of waiting for expiry.
pub fn spawn(
    db: DatabaseConnection,
    holder: String,
    timing: LeaseTiming,
    shutdown: CancellationToken,
) -> (watch::Receiver<bool>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut last_renewed: Option<Instant> = None;
        loop {
            let leader = match lease::try_acquire(&db, lease::ENGINE, &holder, timing.ttl).await {
                Ok(held) => {
                    if held {
                        last_renewed = Some(Instant::now());
                    }
                    held
                }
                Err(e) => {
                    // Keep leading only while the last renewal is surely still valid; step down
                    // with a safety margin so two leaders never overlap.
                    let still_valid =
                        last_renewed.is_some_and(|t| t.elapsed() < timing.ttl.mul_f32(2.0 / 3.0));
                    tracing::warn!(error = %e, still_valid, "renewing the leader lease failed");
                    still_valid
                }
            };
            tx.send_if_modified(|current| {
                if *current == leader {
                    return false;
                }
                if leader {
                    tracing::info!(%holder, "acquired the leader lease; this instance is the leader");
                } else {
                    tracing::warn!(%holder, "not the leader; serving read-only");
                }
                *current = leader;
                true
            });
            tokio::select! {
                () = tokio::time::sleep(timing.renew_every) => {}
                () = shutdown.cancelled() => break,
            }
        }
        if *tx.borrow() {
            if let Err(e) = lease::release(&db, lease::ENGINE, &holder).await {
                tracing::warn!(error = %e, "releasing the leader lease failed; it will expire");
            }
            tx.send_replace(false);
        }
    });
    (rx, task)
}
