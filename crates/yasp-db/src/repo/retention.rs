//! Data retention: how long raw check results, the delivery log, the event outbox and the
//! audit log are kept. A job deletes older rows in small batches so the database is never
//! locked for long. Status history (the 90-day bars and reports) is kept forever; it's one
//! row per status change.

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use serde::{Deserialize, Serialize};
use yasp_model::UnixMs;

use crate::Result;
use crate::entity::{audit_log, check_results, deliveries, events};

/// Settings key.
pub const KEY: &str = "retention";
const DAY: i64 = 86_400_000;
const BATCH: u64 = 5_000;

/// Days to keep each kind of data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Raw check results (response-time charts need 30 days).
    pub results_days: u32,
    /// The delivery log (alerts and subscriber messages sent).
    pub deliveries_days: u32,
    /// The audit log.
    pub audit_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            results_days: 35,
            deliveries_days: 90,
            audit_days: 400,
        }
    }
}

impl Retention {
    /// Checks the limits are sensible.
    ///
    /// # Errors
    /// [`crate::Error::Invalid`].
    pub fn validate(&self) -> Result<()> {
        let ok = (7..=3650).contains(&self.results_days)
            && (7..=3650).contains(&self.deliveries_days)
            && (30..=3650).contains(&self.audit_days);
        if ok {
            Ok(())
        } else {
            Err(crate::Error::Invalid {
                field: "retention",
                reason: "keep results and the delivery log 7-3650 days, the audit log 30-3650"
                    .into(),
            })
        }
    }
}

/// The configured limits (defaults if unset).
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C) -> Result<Retention> {
    Ok(super::settings::get::<_, Retention>(db, KEY)
        .await?
        .unwrap_or_default())
}

/// What one run deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Purged {
    /// Check results.
    pub results: u64,
    /// Deliveries.
    pub deliveries: u64,
    /// Events (only those whose deliveries are gone).
    pub events: u64,
    /// Audit entries.
    pub audit: u64,
}

async fn delete_ids<C: ConnectionTrait, E: EntityTrait>(
    db: &C,
    ids: Vec<i64>,
    col: E::Column,
) -> Result<u64>
where
    E::Column: ColumnTrait,
{
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(E::delete_many()
        .filter(col.is_in(ids))
        .exec(db)
        .await?
        .rows_affected)
}

/// Deletes one batch of each kind of expired data. Call repeatedly until it returns zeros.
///
/// # Errors
/// Database errors.
pub async fn purge<C: ConnectionTrait>(db: &C, r: &Retention, now: UnixMs) -> Result<Purged> {
    let cut = |days: u32| now - i64::from(days) * DAY;
    let ids: Vec<i64> = check_results::Entity::find()
        .select_only()
        .column(check_results::Column::Id)
        .filter(check_results::Column::StartedAt.lt(cut(r.results_days)))
        .limit(BATCH)
        .into_tuple()
        .all(db)
        .await?;
    let results =
        delete_ids::<_, check_results::Entity>(db, ids, check_results::Column::Id).await?;
    let ids: Vec<i64> = deliveries::Entity::find()
        .select_only()
        .column(deliveries::Column::Id)
        .filter(deliveries::Column::CreatedAt.lt(cut(r.deliveries_days)))
        .filter(deliveries::Column::Status.is_in(["sent", "failed", "dead", "cancelled"]))
        .limit(BATCH)
        .into_tuple()
        .all(db)
        .await?;
    let delivered = delete_ids::<_, deliveries::Entity>(db, ids, deliveries::Column::Id).await?;
    // events are kept as long as the delivery log, and only once fanned out
    let ids: Vec<i64> = events::Entity::find()
        .select_only()
        .column(events::Column::Id)
        .filter(events::Column::CreatedAt.lt(cut(r.deliveries_days)))
        .filter(events::Column::FannedOutAt.is_not_null())
        .limit(BATCH)
        .into_tuple()
        .all(db)
        .await?;
    let evs = delete_ids::<_, events::Entity>(db, ids, events::Column::Id).await?;
    let ids: Vec<i64> = audit_log::Entity::find()
        .select_only()
        .column(audit_log::Column::Id)
        .filter(audit_log::Column::At.lt(cut(r.audit_days)))
        .limit(BATCH)
        .into_tuple()
        .all(db)
        .await?;
    let audit = delete_ids::<_, audit_log::Entity>(db, ids, audit_log::Column::Id).await?;
    // used sign-in links, and view counts and metric points older than about a year
    super::email_logins::prune(db, now).await?;
    super::probe_tests::prune(db, now).await?;
    super::used_once::prune(db, now).await?;
    super::page_views::prune(db, now - 400 * DAY).await?;
    super::metrics::prune(db, now - 400 * DAY).await?;
    Ok(Purged {
        results,
        deliveries: delivered,
        events: evs,
        audit,
    })
}
