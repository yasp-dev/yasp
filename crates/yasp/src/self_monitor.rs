//! External dead-man's switch (plan §1 A2): while this instance leads and the database
//! answers, ping `self_monitor.heartbeat_url` every minute. If every instance dies, or none
//! can lead, the pings stop and the external service (healthchecks.io, Cronitor, Uptime
//! Kuma push…) alerts: yasp can't report its own death.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

const EVERY: Duration = Duration::from_secs(60);

/// Runs until `stop`.
pub async fn run(
    db: yasp_db::DatabaseConnection,
    url: String,
    leader: watch::Receiver<bool>,
    stop: CancellationToken,
) {
    // the URL comes from the operator's config file, so private addresses are fine
    let policy = Arc::new(yasp_checks::Policy::from(&yasp_proto::NetworkPolicy {
        deny_private: false,
        allow: Vec::new(),
    }));
    let client = match yasp_checks::guarded_client(policy, Duration::from_secs(10)) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "self-monitor heartbeat disabled: no HTTP client");
            return;
        }
    };
    let mut failing = false;
    loop {
        if *leader.borrow() {
            let healthy = tokio::time::timeout(Duration::from_secs(5), db.ping())
                .await
                .is_ok_and(|r| r.is_ok());
            if healthy {
                match client.get(&url).send().await.and_then(reqwest_ok) {
                    Ok(()) => {
                        if failing {
                            tracing::info!("self-monitor heartbeat is getting through again");
                        }
                        failing = false;
                    }
                    Err(e) => {
                        if !failing {
                            tracing::warn!(error = %e, "self-monitor heartbeat failed");
                        }
                        failing = true;
                    }
                }
            }
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(EVERY) => {}
        }
    }
}

fn reqwest_ok(r: reqwest::Response) -> Result<(), reqwest::Error> {
    r.error_for_status().map(|_| ())
}
