//! Keys that may be used once, until they expire (SAML sign-in attempts). Shared through
//! the database, so every instance agrees.

use sea_orm::ConnectionTrait;
use sea_orm::sea_query::{Alias, Expr, ExprTrait, OnConflict, Query};
use yasp_model::UnixMs;

use crate::Result;

/// Records `key` as used until `expires_at`. Returns `false` if it was already used.
///
/// # Errors
/// Database errors.
pub async fn claim<C: ConnectionTrait>(db: &C, key: &str, expires_at: UnixMs) -> Result<bool> {
    let stmt = Query::insert()
        .into_table(Alias::new("used_once"))
        .columns([Alias::new("key"), Alias::new("expires_at")])
        .values_panic([key.into(), expires_at.into()])
        .on_conflict(
            OnConflict::column(Alias::new("key"))
                .do_nothing()
                .to_owned(),
        )
        .to_owned();
    let res = db.execute(&stmt).await?;
    Ok(res.rows_affected() == 1)
}

/// Forgets keys that have expired. Returns how many.
///
/// # Errors
/// Database errors.
pub async fn prune<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    let stmt = Query::delete()
        .from_table(Alias::new("used_once"))
        .and_where(Expr::col(Alias::new("expires_at")).lt(now))
        .to_owned();
    Ok(db.execute(&stmt).await?.rows_affected())
}
