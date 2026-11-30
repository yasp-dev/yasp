//! Single-active-instance lease.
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

/// The time leases are measured against. On Postgres it's the database's clock, so
/// instances whose own clocks drift still agree on when a lease runs out; SQLite only ever
/// has one machine, so its clock is used.
///
/// # Errors
/// Database errors.
pub async fn clock(db: &DatabaseConnection) -> Result<i64> {
    if db.get_database_backend() != sea_orm::DatabaseBackend::Postgres {
        return Ok(now_ms());
    }
    let row = db
        .query_one_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Postgres,
            "SELECT (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint AS now",
        ))
        .await?;
    Ok(row
        .and_then(|r| r.try_get::<i64>("", "now").ok())
        .unwrap_or_else(now_ms))
}

/// Try to acquire or renew `name` for `holder`, measured by [`clock`]. Returns true if
/// `holder` now holds it.
///
/// # Errors
/// Database errors.
pub async fn try_acquire(
    db: &DatabaseConnection,
    name: &str,
    holder: &str,
    ttl: Duration,
) -> Result<bool> {
    let now = clock(db).await?;
    try_acquire_at(db, name, holder, ttl, now).await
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
