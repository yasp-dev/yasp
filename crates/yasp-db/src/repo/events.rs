//! The notification outbox (plan §4.1). Domain changes append an event in the same
//! transaction; the dispatcher fans pending events out into deliveries.

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
};
use yasp_model::{IncidentId, MonitorId, UnixMs};

use super::narrow;
use crate::entity::events;
use crate::{Error, Result};

/// An event to append.
#[derive(Clone, Debug, PartialEq)]
pub struct NewEvent {
    /// Kind, e.g. `monitor.down` or `incident.published`.
    pub kind: String,
    /// Ids plus a rendered snapshot, so later edits don't change queued messages.
    pub payload: serde_json::Value,
    /// Related incident.
    pub incident_id: Option<IncidentId>,
    /// Related monitor.
    pub monitor_id: Option<MonitorId>,
    /// Fan out to subscribers (public events only).
    pub notify_subscribers: bool,
}

/// A stored event.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Outbox id (monotonic).
    pub id: i64,
    /// The event.
    pub event: NewEvent,
    /// Appended.
    pub created_at: UnixMs,
}

/// Appends an event and returns its id.
///
/// # Errors
/// Database errors.
pub async fn append<C: ConnectionTrait>(db: &C, e: NewEvent, now: UnixMs) -> Result<i64> {
    let saved = events::ActiveModel {
        kind: Set(e.kind),
        payload: Set(e.payload),
        incident_id: Set(e.incident_id.map(IncidentId::uuid)),
        monitor_id: Set(e.monitor_id.map(MonitorId::uuid)),
        notify_subscribers: Set(e.notify_subscribers),
        created_at: Set(now),
        fanned_out_at: Set(None),
        recipients_count: Set(None),
        ..Default::default()
    }
    .insert(db)
    .await?;
    Ok(saved.id)
}

/// Events not yet fanned out, oldest first.
///
/// # Errors
/// Database errors.
pub async fn pending<C: ConnectionTrait>(db: &C, limit: u64) -> Result<Vec<Event>> {
    Ok(events::Entity::find()
        .filter(events::Column::FannedOutAt.is_null())
        .order_by_asc(events::Column::Id)
        .limit(limit)
        .all(db)
        .await?
        .into_iter()
        .map(|m| Event {
            id: m.id,
            created_at: m.created_at,
            event: NewEvent {
                kind: m.kind,
                payload: m.payload,
                incident_id: m.incident_id.map(Into::into),
                monitor_id: m.monitor_id.map(Into::into),
                notify_subscribers: m.notify_subscribers,
            },
        })
        .collect())
}

/// Marks an event as fanned out to `recipients` deliveries.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn mark_fanned_out<C: ConnectionTrait>(
    db: &C,
    id: i64,
    recipients: u32,
    now: UnixMs,
) -> Result<()> {
    let recipients: i32 = narrow("recipients", recipients)?;
    let res = events::Entity::update_many()
        .col_expr(events::Column::FannedOutAt, Expr::value(now))
        .col_expr(events::Column::RecipientsCount, Expr::value(recipients))
        .filter(events::Column::Id.eq(id))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("event"));
    }
    Ok(())
}

/// One event.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: i64) -> Result<Option<Event>> {
    Ok(events::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(|m| Event {
            id: m.id,
            created_at: m.created_at,
            event: NewEvent {
                kind: m.kind,
                payload: m.payload,
                incident_id: m.incident_id.map(Into::into),
                monitor_id: m.monitor_id.map(Into::into),
                notify_subscribers: m.notify_subscribers,
            },
        }))
}
