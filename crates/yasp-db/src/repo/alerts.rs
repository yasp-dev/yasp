//! Alert episodes and escalation. A monitor going down opens an episode; recovering closes
//! it. Anyone can acknowledge an episode (dashboard, link in the alert, API). If a monitor
//! has an escalation rule and nobody acknowledges within its delay, the escalation
//! channels are alerted too, once.

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
};
use uuid::Uuid;
use yasp_model::{MonitorId, UnixMs, UserId};

use super::{from_json, to_json, widen};
use crate::entity::{alert_episodes as e, monitor_escalation as x};
use crate::{Error, Result};

/// One down period of a monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Episode {
    /// Id (used in acknowledge links).
    pub id: Uuid,
    /// The monitor.
    pub monitor_id: MonitorId,
    /// When it went down.
    pub started_at: UnixMs,
    /// When someone acknowledged it.
    pub acked_at: Option<UnixMs>,
    /// Who.
    pub acked_by: Option<UserId>,
    /// How (`dashboard`, `api`, `link`).
    pub acked_via: Option<String>,
    /// When the escalation channels were alerted.
    pub escalated_at: Option<UnixMs>,
    /// When it recovered.
    pub resolved_at: Option<UnixMs>,
}

fn decode(m: e::Model) -> Episode {
    Episode {
        id: m.id,
        monitor_id: m.monitor_id.into(),
        started_at: m.started_at,
        acked_at: m.acked_at,
        acked_by: m.acked_by.map(Into::into),
        acked_via: m.acked_via,
        escalated_at: m.escalated_at,
        resolved_at: m.resolved_at,
    }
}

/// The open episode of `monitor`, or a new one. Returns its id.
///
/// # Errors
/// Database errors.
pub async fn open<C: ConnectionTrait>(db: &C, monitor: MonitorId, now: UnixMs) -> Result<Uuid> {
    if let Some(m) = e::Entity::find()
        .filter(e::Column::MonitorId.eq(monitor.uuid()))
        .filter(e::Column::ResolvedAt.is_null())
        .one(db)
        .await?
    {
        return Ok(m.id);
    }
    let id = Uuid::now_v7();
    e::ActiveModel {
        id: Set(id),
        monitor_id: Set(monitor.uuid()),
        started_at: Set(now),
        acked_at: Set(None),
        acked_by: Set(None),
        acked_via: Set(None),
        escalated_at: Set(None),
        resolved_at: Set(None),
    }
    .insert(db)
    .await?;
    Ok(id)
}

/// Closes the open episode of `monitor`. Returns its id.
///
/// # Errors
/// Database errors.
pub async fn resolve<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    now: UnixMs,
) -> Result<Option<Uuid>> {
    let Some(m) = e::Entity::find()
        .filter(e::Column::MonitorId.eq(monitor.uuid()))
        .filter(e::Column::ResolvedAt.is_null())
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    let id = m.id;
    e::Entity::update_many()
        .col_expr(e::Column::ResolvedAt, Expr::value(now))
        .filter(e::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(Some(id))
}

/// Acknowledges an episode (stops its escalation). Returns false if it was already acknowledged.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn ack<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    by: Option<UserId>,
    via: &str,
    now: UnixMs,
) -> Result<bool> {
    if e::Entity::find_by_id(id).one(db).await?.is_none() {
        return Err(Error::NotFound("alert"));
    }
    let res = e::Entity::update_many()
        .col_expr(e::Column::AckedAt, Expr::value(now))
        .col_expr(e::Column::AckedBy, Expr::value(by.map(UserId::uuid)))
        .col_expr(e::Column::AckedVia, Expr::value(via))
        .filter(e::Column::Id.eq(id))
        .filter(e::Column::AckedAt.is_null())
        .exec(db)
        .await?;
    Ok(res.rows_affected > 0)
}

/// One episode.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Episode>> {
    Ok(e::Entity::find_by_id(id).one(db).await?.map(decode))
}

/// Open episodes first, then the most recent closed ones.
///
/// # Errors
/// Database errors.
pub async fn recent<C: ConnectionTrait>(db: &C, limit: u64) -> Result<Vec<Episode>> {
    let mut out: Vec<Episode> = e::Entity::find()
        .filter(e::Column::ResolvedAt.is_null())
        .order_by_desc(e::Column::StartedAt)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect();
    out.extend(
        e::Entity::find()
            .filter(e::Column::ResolvedAt.is_not_null())
            .order_by_desc(e::Column::StartedAt)
            .limit(limit)
            .all(db)
            .await?
            .into_iter()
            .map(decode),
    );
    Ok(out)
}

/// A monitor's escalation rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Escalation {
    /// Wait this long for an acknowledgement.
    pub after_s: u32,
    /// Then alert these channels.
    pub channels: Vec<Uuid>,
}

/// The escalation rule of `monitor`, if it has one.
///
/// # Errors
/// Database errors.
pub async fn escalation<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
) -> Result<Option<Escalation>> {
    match x::Entity::find_by_id(monitor.uuid()).one(db).await? {
        Some(m) => Ok(Some(Escalation {
            after_s: widen("monitor_escalation", "after_s", m.after_s)?,
            channels: from_json("monitor_escalation", "channels", m.channels)?,
        })),
        None => Ok(None),
    }
}

/// Sets (or, with `None` or no channels, removes) the escalation rule of `monitor`.
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn set_escalation<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    rule: Option<&Escalation>,
) -> Result<()> {
    match rule.filter(|r| !r.channels.is_empty()) {
        None => {
            x::Entity::delete_many()
                .filter(x::Column::MonitorId.eq(monitor.uuid()))
                .exec(db)
                .await?;
        }
        Some(r) => {
            if !(60..=86_400).contains(&r.after_s) {
                return Err(Error::Invalid {
                    field: "after_s",
                    reason: "between 1 minute and 1 day".into(),
                });
            }
            x::Entity::insert(x::ActiveModel {
                monitor_id: Set(monitor.uuid()),
                after_s: Set(i32::try_from(r.after_s).unwrap_or(900)),
                channels: Set(to_json("channels", &r.channels)?),
            })
            .on_conflict(
                OnConflict::column(x::Column::MonitorId)
                    .update_columns([x::Column::AfterS, x::Column::Channels])
                    .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
        }
    }
    Ok(())
}

/// Episodes whose escalation is due: open, unacknowledged, not yet escalated, and older
/// than their monitor's delay. With the rule.
///
/// # Errors
/// Database errors.
pub async fn due<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<Vec<(Episode, Escalation)>> {
    let open = e::Entity::find()
        .filter(e::Column::ResolvedAt.is_null())
        .filter(e::Column::AckedAt.is_null())
        .filter(e::Column::EscalatedAt.is_null())
        .all(db)
        .await?;
    let mut out = Vec::new();
    for m in open {
        let ep = decode(m);
        if let Some(rule) = escalation(db, ep.monitor_id).await?
            && now - ep.started_at >= i64::from(rule.after_s) * 1000
        {
            out.push((ep, rule));
        }
    }
    Ok(out)
}

/// Marks an episode as escalated.
///
/// # Errors
/// Database errors.
pub async fn mark_escalated<C: ConnectionTrait>(db: &C, id: Uuid, now: UnixMs) -> Result<()> {
    e::Entity::update_many()
        .col_expr(e::Column::EscalatedAt, Expr::value(now))
        .filter(e::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}
