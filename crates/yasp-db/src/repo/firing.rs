//! Alerts a monitoring tool reported firing on an alert monitor, until it reports them
//! resolved. The monitor is down while any alert fires (degraded when they are all warnings).

use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use yasp_model::{MonitorId, Outcome, UnixMs};

use crate::Result;
use crate::entity::alert_firing;

/// One alert as a monitoring tool reported it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertEvent {
    /// The tool's id for the alert (fingerprint, alarm name, issue id…).
    pub key: String,
    /// What it says.
    pub title: String,
    /// Firing (`true`) or resolved.
    pub firing: bool,
    /// A warning: degrades rather than takes down.
    pub degraded: bool,
}

/// A firing alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Firing {
    /// The tool's id for it.
    pub key: String,
    /// What it says.
    pub title: String,
    /// Only a warning.
    pub degraded: bool,
    /// When yasp first heard it fire.
    pub started_at: UnixMs,
}

/// Most alerts kept per monitor; a tool that sends more is likely misconfigured.
const MAX_FIRING: usize = 500;

/// Applies reported alerts.
///
/// # Errors
/// Database errors.
pub async fn apply<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    events: &[AlertEvent],
    now: UnixMs,
) -> Result<()> {
    use alert_firing::Column as Col;
    for e in events {
        let key: String = e.key.chars().take(200).collect();
        if e.firing {
            if list(db, monitor).await?.len() >= MAX_FIRING {
                continue;
            }
            alert_firing::Entity::insert(alert_firing::ActiveModel {
                monitor_id: Set(monitor.uuid()),
                key: Set(key),
                title: Set(e.title.chars().take(300).collect()),
                degraded: Set(e.degraded),
                started_at: Set(now),
            })
            .on_conflict(
                OnConflict::columns([Col::MonitorId, Col::Key])
                    .update_columns([Col::Title, Col::Degraded])
                    .to_owned(),
            )
            .exec(db)
            .await?;
        } else {
            alert_firing::Entity::delete_many()
                .filter(Col::MonitorId.eq(monitor.uuid()))
                .filter(Col::Key.eq(key))
                .exec(db)
                .await?;
        }
    }
    Ok(())
}

/// The alerts firing on a monitor, oldest first.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C, monitor: MonitorId) -> Result<Vec<Firing>> {
    Ok(alert_firing::Entity::find()
        .filter(alert_firing::Column::MonitorId.eq(monitor.uuid()))
        .order_by_asc(alert_firing::Column::StartedAt)
        .order_by_asc(alert_firing::Column::Key)
        .all(db)
        .await?
        .into_iter()
        .map(|m| Firing {
            key: m.key,
            title: m.title,
            degraded: m.degraded,
            started_at: m.started_at,
        })
        .collect())
}

/// Forgets every firing alert (an admin's "mark resolved", for a tool that never sent the
/// resolution).
///
/// # Errors
/// Database errors.
pub async fn clear<C: ConnectionTrait>(db: &C, monitor: MonitorId) -> Result<()> {
    alert_firing::Entity::delete_many()
        .filter(alert_firing::Column::MonitorId.eq(monitor.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// The monitor's outcome for its firing alerts, and a summary for the result message.
#[must_use]
pub fn outcome(firing: &[Firing]) -> (Outcome, Option<String>) {
    if firing.is_empty() {
        return (Outcome::Up, None);
    }
    let outcome = if firing.iter().all(|f| f.degraded) {
        Outcome::Degraded
    } else {
        Outcome::Down
    };
    let mut titles: Vec<&str> = firing.iter().map(|f| f.title.as_str()).take(3).collect();
    titles.dedup();
    let more = firing.len().saturating_sub(3);
    let mut msg = titles.join("; ");
    if more > 0 {
        msg.push_str(&format!(" (and {more} more)"));
    }
    (outcome, Some(msg.chars().take(500).collect()))
}
