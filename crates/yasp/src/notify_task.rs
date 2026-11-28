//! Runs notification fan-out and delivery workers whenever this instance is the leader.

use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use yasp_db::DatabaseConnection;
use yasp_notify::dispatch::fan_out;
use yasp_notify::worker::Worker;

/// Polling interval for new events and due deliveries.
const TICK: Duration = Duration::from_secs(1);

/// Runs until shutdown, active only while `leader` is true.
pub async fn run(
    db: DatabaseConnection,
    worker: Worker,
    mut leader: watch::Receiver<bool>,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            ok = until(&mut leader, true) => if !ok { return },
            () = shutdown.cancelled() => return,
        }
        tracing::info!("notifications running");
        let mut tick = tokio::time::interval(TICK);
        let mut last_purge = 0;
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = until(&mut leader, false) => break,
                _ = tick.tick() => {
                    let now = yasp_db::now_ms();
                    if let Err(e) = fan_out(&db, now).await {
                        tracing::warn!(error = %e, "notification fan-out failed");
                    }
                    if let Err(e) = worker.work(now).await {
                        tracing::warn!(error = %e, "delivery worker failed");
                    }
                    if let Err(e) = yasp_notify::dispatch::escalate(&db, now).await {
                        tracing::warn!(error = %e, "escalation check failed");
                    }
                    if now - last_purge > 600_000 {
                        last_purge = now;
                        if let Ok(r) = yasp_db::repo::retention::get(&db).await {
                            match yasp_db::repo::retention::purge(&db, &r, now).await {
                                Ok(p) if p.results + p.deliveries + p.events + p.audit > 0 => {
                                    tracing::info!(results = p.results, deliveries = p.deliveries, events = p.events, audit = p.audit, "deleted data past its retention");
                                }
                                Ok(_) => {}
                                Err(e) => tracing::warn!(error = %e, "retention cleanup failed"),
                            }
                        }
                        match yasp_db::repo::subscribers::purge_unconfirmed(&db, now).await {
                            Ok(0) => {}
                            Ok(n) => tracing::info!(removed = n, "purged unconfirmed subscribers"),
                            Err(e) => tracing::warn!(error = %e, "purging unconfirmed subscribers failed"),
                        }
                    }
                }
            }
        }
    }
}

async fn until(rx: &mut watch::Receiver<bool>, want: bool) -> bool {
    rx.wait_for(|l| *l == want).await.is_ok()
}
