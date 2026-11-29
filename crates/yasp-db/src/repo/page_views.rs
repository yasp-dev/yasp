//! Anonymous page views: a count per page and hour. Nothing about the visitor is kept: no
//! address, cookie, user agent or visitor id.

use sea_orm::sea_query::{Expr, ExprTrait, OnConflict};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use yasp_model::{PageId, UnixMs};

use crate::Result;
use crate::entity::page_views;

/// One hour in milliseconds.
pub const HOUR_MS: i64 = 3_600_000;

/// Adds views: `(page, hour start, count)`.
///
/// # Errors
/// Database errors.
pub async fn add<C: ConnectionTrait>(db: &C, counts: &[(PageId, UnixMs, i64)]) -> Result<()> {
    use page_views::Column as Col;
    for (page, hour, n) in counts {
        // a page deleted since the views were counted
        if crate::entity::pages::Entity::find_by_id(page.uuid())
            .one(db)
            .await?
            .is_none()
        {
            continue;
        }
        page_views::Entity::insert(page_views::ActiveModel {
            page_id: Set(page.uuid()),
            hour: Set(hour - hour.rem_euclid(HOUR_MS)),
            views: Set(*n),
        })
        .on_conflict(
            OnConflict::columns([Col::PageId, Col::Hour])
                .value(
                    Col::Views,
                    Expr::col((page_views::Entity, Col::Views)).add(Expr::cust("excluded.views")),
                )
                .to_owned(),
        )
        .exec(db)
        .await?;
    }
    Ok(())
}

/// Views per hour for a page in `[from, to)`, oldest first; hours without views are absent.
///
/// # Errors
/// Database errors.
pub async fn hourly<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<(UnixMs, i64)>> {
    Ok(page_views::Entity::find()
        .filter(page_views::Column::PageId.eq(page.uuid()))
        .filter(page_views::Column::Hour.gte(from))
        .filter(page_views::Column::Hour.lt(to))
        .order_by_asc(page_views::Column::Hour)
        .all(db)
        .await?
        .into_iter()
        .map(|m| (m.hour, m.views))
        .collect())
}

/// Deletes counts older than `before`.
///
/// # Errors
/// Database errors.
pub async fn prune<C: ConnectionTrait>(db: &C, before: UnixMs) -> Result<u64> {
    Ok(page_views::Entity::delete_many()
        .filter(page_views::Column::Hour.lt(before))
        .exec(db)
        .await?
        .rows_affected)
}
