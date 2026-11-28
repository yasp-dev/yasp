//! Single-active-instance lease (plan §1 A5).
//!
//! One portable upsert: insert the lease, or take it over when it has expired or we already
//! hold it. `rows_affected == 1` means we hold the lease until `now + ttl`.

use std::time::Duration;

use sea_orm::sea_query::{Expr, ExprTrait, OnConflict, Query};
use sea_orm::{ConnectionTrait, DatabaseConnection};

use crate::migrations::LeaderLease;
use crate::{Result, now_ms};

/// Lease used by the command center for the engine, scheduler and workers.
pub const ENGINE: &str = "engine";

/// Try to acquire or renew `name` for `holder`. Returns true if `holder` now holds it.
pub async fn try_acquire(
    db: &DatabaseConnection,
    name: &str,
    holder: &str,
    ttl: Duration,
) -> Result<bool> {
    try_acquire_at(db, name, holder, ttl, now_ms()).await
}

/// [`try_acquire`] with an explicit clock, for tests.
pub async fn try_acquire_at(
    db: &DatabaseConnection,
    name: &str,
    holder: &str,
    ttl: Duration,
    now: i64,
) -> Result<bool> {
    let expires = now.saturating_add(i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX));
    let stmt = Query::insert()
        .into_table(LeaderLease::Table)
        .columns([
            LeaderLease::Name,
            LeaderLease::Holder,
            LeaderLease::ExpiresAt,
        ])
        .values([name.into(), holder.into(), expires.into()])?
        .on_conflict(
            OnConflict::column(LeaderLease::Name)
                .update_columns([LeaderLease::Holder, LeaderLease::ExpiresAt])
                .action_and_where(
                    Expr::col((LeaderLease::Table, LeaderLease::ExpiresAt))
                        .lt(now)
                        .or(Expr::col((LeaderLease::Table, LeaderLease::Holder)).eq(holder)),
                )
                .to_owned(),
        )
        .to_owned();
    let res = db.execute(&stmt).await?;
    Ok(res.rows_affected() == 1)
}

/// Release `name` if `holder` holds it (graceful shutdown hands over immediately).
pub async fn release(db: &DatabaseConnection, name: &str, holder: &str) -> Result<()> {
    let stmt = Query::delete()
        .from_table(LeaderLease::Table)
        .and_where(Expr::col(LeaderLease::Name).eq(name))
        .and_where(Expr::col(LeaderLease::Holder).eq(holder))
        .to_owned();
    db.execute(&stmt).await?;
    Ok(())
}
