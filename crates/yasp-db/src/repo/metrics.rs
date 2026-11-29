//! Public metrics: numbers shown as charts on a status page, e.g. API response time or
//! queue depth. A metric's points are pushed through the API, or come from a monitor's
//! response times.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;
use yasp_model::{MonitorId, PageId, UnixMs};

use crate::entity::{metric_points, metrics};
use crate::{Error, Result};

/// Where a metric's numbers come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Pushed to `POST /api/v1/metrics/{id}/points`.
    Push,
    /// A monitor's response time, in milliseconds.
    Monitor(MonitorId),
}

/// A metric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metric {
    /// Id.
    pub id: Uuid,
    /// The page it's shown on.
    pub page_id: PageId,
    /// Name, e.g. "API response time".
    pub name: String,
    /// Unit shown after values, e.g. "ms" (may be empty).
    pub unit: String,
    /// Decimal places shown.
    pub decimals: u8,
    /// Where its numbers come from.
    pub source: Source,
    /// Order on the page.
    pub position: i32,
}

/// What a person sets on a metric.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricDef {
    /// Name.
    pub name: String,
    /// Unit.
    pub unit: String,
    /// Decimal places, 0–4.
    pub decimals: u8,
    /// Source.
    pub source: Source,
}

/// Most metrics per page.
pub const MAX_PER_PAGE: usize = 20;

fn decode(m: metrics::Model) -> Metric {
    Metric {
        id: m.id,
        page_id: m.page_id.into(),
        name: m.name,
        unit: m.unit,
        decimals: u8::try_from(m.decimals.clamp(0, 4)).unwrap_or(0),
        source: match (m.source.as_str(), m.monitor_id) {
            ("monitor", Some(id)) => Source::Monitor(id.into()),
            _ => Source::Push,
        },
        position: m.position,
    }
}

fn validate(d: &MetricDef) -> Result<()> {
    let bad = |field: &'static str, reason: &str| {
        Err(Error::Invalid {
            field,
            reason: reason.to_owned(),
        })
    };
    if d.name.trim().is_empty() || d.name.chars().count() > 80 {
        return bad("name", "1 to 80 characters");
    }
    if d.unit.chars().count() > 12 || d.unit.chars().any(char::is_control) {
        return bad("unit", "up to 12 characters");
    }
    if d.decimals > 4 {
        return bad("decimals", "0 to 4");
    }
    Ok(())
}

/// Adds a metric to a page.
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    d: &MetricDef,
    now: UnixMs,
) -> Result<Metric> {
    validate(d)?;
    let existing = list(db, page).await?;
    if existing.len() >= MAX_PER_PAGE {
        return Err(Error::Invalid {
            field: "metrics",
            reason: format!("at most {MAX_PER_PAGE} per page"),
        });
    }
    let position = existing.iter().map(|m| m.position + 1).max().unwrap_or(0);
    let (source, monitor) = match d.source {
        Source::Push => ("push", None),
        Source::Monitor(m) => ("monitor", Some(m.uuid())),
    };
    let row = metrics::ActiveModel {
        id: Set(Uuid::now_v7()),
        page_id: Set(page.uuid()),
        name: Set(d.name.trim().to_owned()),
        unit: Set(d.unit.trim().to_owned()),
        decimals: Set(i32::from(d.decimals)),
        source: Set(source.into()),
        monitor_id: Set(monitor),
        position: Set(position),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await?;
    Ok(decode(row))
}

/// Changes a metric's name, unit, decimals and source.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    d: &MetricDef,
    now: UnixMs,
) -> Result<()> {
    validate(d)?;
    let (source, monitor) = match d.source {
        Source::Push => ("push", None),
        Source::Monitor(m) => ("monitor", Some(m.uuid())),
    };
    let res = metrics::Entity::update_many()
        .col_expr(metrics::Column::Name, Expr::value(d.name.trim()))
        .col_expr(metrics::Column::Unit, Expr::value(d.unit.trim()))
        .col_expr(
            metrics::Column::Decimals,
            Expr::value(i32::from(d.decimals)),
        )
        .col_expr(metrics::Column::Source, Expr::value(source))
        .col_expr(metrics::Column::MonitorId, Expr::value(monitor))
        .col_expr(metrics::Column::UpdatedAt, Expr::value(now))
        .filter(metrics::Column::Id.eq(id))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("metric"));
    }
    Ok(())
}

/// Deletes a metric and its points.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(metrics::Entity::delete_by_id(id)
        .exec(db)
        .await?
        .rows_affected
        > 0)
}

/// One metric.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Metric>> {
    Ok(metrics::Entity::find_by_id(id).one(db).await?.map(decode))
}

/// A page's metrics, in order.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C, page: PageId) -> Result<Vec<Metric>> {
    Ok(metrics::Entity::find()
        .filter(metrics::Column::PageId.eq(page.uuid()))
        .order_by_asc(metrics::Column::Position)
        .order_by_asc(metrics::Column::CreatedAt)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// Every metric, for the API.
///
/// # Errors
/// Database errors.
pub async fn all<C: ConnectionTrait>(db: &C) -> Result<Vec<Metric>> {
    Ok(metrics::Entity::find()
        .order_by_asc(metrics::Column::PageId)
        .order_by_asc(metrics::Column::Position)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// Most points accepted in one push.
pub const MAX_PUSH: usize = 1000;

/// Stores points `(at, value)`; a point at an existing time replaces it.
///
/// # Errors
/// [`Error::Invalid`] (not finite, too many, too far in the future) or database errors.
pub async fn push<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    points: &[(UnixMs, f64)],
    now: UnixMs,
) -> Result<usize> {
    if points.len() > MAX_PUSH {
        return Err(Error::Invalid {
            field: "points",
            reason: format!("at most {MAX_PUSH} at once"),
        });
    }
    for (at, v) in points {
        if !v.is_finite() {
            return Err(Error::Invalid {
                field: "value",
                reason: "must be a finite number".into(),
            });
        }
        if *at > now + 300_000 {
            return Err(Error::Invalid {
                field: "timestamp",
                reason: "can't be in the future".into(),
            });
        }
    }
    use metric_points::Column as Col;
    for (at, v) in points {
        metric_points::Entity::insert(metric_points::ActiveModel {
            metric_id: Set(id),
            at: Set(*at),
            value: Set(*v),
        })
        .on_conflict(
            OnConflict::columns([Col::MetricId, Col::At])
                .update_column(Col::Value)
                .to_owned(),
        )
        .exec(db)
        .await?;
    }
    Ok(points.len())
}

/// A metric's pushed points in `[from, to)`, oldest first.
///
/// # Errors
/// Database errors.
pub async fn points<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<(UnixMs, f64)>> {
    Ok(metric_points::Entity::find()
        .filter(metric_points::Column::MetricId.eq(id))
        .filter(metric_points::Column::At.gte(from))
        .filter(metric_points::Column::At.lt(to))
        .order_by_asc(metric_points::Column::At)
        .all(db)
        .await?
        .into_iter()
        .map(|m| (m.at, m.value))
        .collect())
}

/// Deletes points older than `before`.
///
/// # Errors
/// Database errors.
pub async fn prune<C: ConnectionTrait>(db: &C, before: UnixMs) -> Result<u64> {
    Ok(metric_points::Entity::delete_many()
        .filter(metric_points::Column::At.lt(before))
        .exec(db)
        .await?
        .rows_affected)
}
