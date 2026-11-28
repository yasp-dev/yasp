//! The delivery queue, which doubles as the send log (plan §4.3).
//!
//! Workers claim with one portable statement:
//! `UPDATE … WHERE id IN (SELECT … ORDER BY run_at LIMIT n [FOR UPDATE SKIP LOCKED]) AND status
//! IN (queued, retry) RETURNING id`. The spike proved it hands out each row exactly once on both
//! backends. Rows stuck in `sending` past their lock are requeued (crash recovery). Semantics are
//! at-least-once.

use sea_orm::sea_query::{Expr, ExprTrait, LockBehavior, LockType, OnConflict, Order, Query};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;
use yasp_model::UnixMs;

use crate::Result;
use crate::entity::deliveries;

/// Delivery lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Waiting for its `run_at`.
    Queued,
    /// Failed transiently; waiting for the next attempt.
    Retry,
    /// Claimed by a worker.
    Sending,
    /// Delivered.
    Sent,
    /// Failed permanently (e.g. 4xx, SMTP 5xx); not retried.
    Failed,
    /// Gave up after too many attempts.
    Dead,
    /// Cancelled before sending (hold-and-cancel).
    Cancelled,
}

impl Status {
    /// Stored string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Retry => "retry",
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::Dead => "dead",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A delivery to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDelivery {
    /// Outbox event.
    pub event_id: i64,
    /// `channel`, `subscriber` or `user_push`.
    pub target_kind: &'static str,
    /// Target row id.
    pub target_id: Uuid,
    /// `email`, `webhook`, …
    pub transport: String,
    /// Earliest send time (now, or later for hold-and-cancel).
    pub run_at: UnixMs,
}

/// A claimed or listed delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Id.
    pub id: i64,
    /// Outbox event.
    pub event_id: i64,
    /// Target kind.
    pub target_kind: String,
    /// Target id.
    pub target_id: Uuid,
    /// Transport.
    pub transport: String,
    /// Status string.
    pub status: String,
    /// Attempts so far (including the current one when claimed).
    pub attempts: u32,
    /// When it's due.
    pub run_at: UnixMs,
    /// Last error.
    pub last_error: Option<String>,
    /// Last response code (HTTP or SMTP).
    pub response_code: Option<i32>,
    /// When delivered.
    pub sent_at: Option<UnixMs>,
    /// Created.
    pub created_at: UnixMs,
}

fn decode(m: deliveries::Model) -> Delivery {
    Delivery {
        id: m.id,
        event_id: m.event_id,
        target_kind: m.target_kind,
        target_id: m.target_id,
        transport: m.transport,
        status: m.status,
        attempts: u32::try_from(m.attempts).unwrap_or(0),
        run_at: m.run_at,
        last_error: m.last_error,
        response_code: m.response_code,
        sent_at: m.sent_at,
        created_at: m.created_at,
    }
}

/// Queues deliveries; ones already queued for the same event, target and transport are
/// skipped, so fan-out can be re-run after a crash. Returns how many were new.
///
/// # Errors
/// Database errors.
pub async fn enqueue<C: ConnectionTrait>(
    db: &C,
    items: &[NewDelivery],
    now: UnixMs,
) -> Result<u64> {
    let mut n = 0;
    for chunk in items.chunks(500) {
        let rows = chunk.iter().map(|d| deliveries::ActiveModel {
            id: sea_orm::NotSet,
            event_id: Set(d.event_id),
            target_kind: Set(d.target_kind.to_owned()),
            target_id: Set(d.target_id),
            transport: Set(d.transport.clone()),
            status: Set(Status::Queued.as_str().to_owned()),
            attempts: Set(0),
            run_at: Set(d.run_at),
            locked_until: Set(None),
            last_error: Set(None),
            response_code: Set(None),
            sent_at: Set(None),
            created_at: Set(now),
        });
        n += deliveries::Entity::insert_many(rows)
            .on_conflict(
                OnConflict::columns([
                    deliveries::Column::EventId,
                    deliveries::Column::TargetKind,
                    deliveries::Column::TargetId,
                    deliveries::Column::Transport,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    Ok(n)
}

/// Claims up to `limit` due deliveries for `lock_ms`, marking them `sending`.
///
/// # Errors
/// Database errors.
pub async fn claim<C: ConnectionTrait>(
    db: &C,
    limit: u64,
    now: UnixMs,
    lock_ms: i64,
) -> Result<Vec<Delivery>> {
    use deliveries::Column as C;
    let due = [Status::Queued.as_str(), Status::Retry.as_str()];
    let pick = Query::select()
        .column(C::Id)
        .from(deliveries::Entity)
        .and_where(Expr::col(C::Status).is_in(due))
        .and_where(Expr::col(C::RunAt).lte(now))
        .order_by(C::RunAt, Order::Asc)
        .order_by(C::Id, Order::Asc)
        .limit(limit)
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .to_owned();
    let update = Query::update()
        .table(deliveries::Entity)
        .value(C::Status, Status::Sending.as_str())
        .value(C::LockedUntil, now + lock_ms)
        .value(C::Attempts, Expr::col(C::Attempts).add(1))
        .and_where(Expr::col(C::Id).in_subquery(pick))
        .and_where(Expr::col(C::Status).is_in(due))
        .returning_col(C::Id)
        .to_owned();
    let ids: Vec<i64> = db
        .query_all(&update)
        .await?
        .iter()
        .filter_map(|r| r.try_get::<i64>("", "id").ok())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(deliveries::Entity::find()
        .filter(C::Id.is_in(ids))
        .order_by_asc(C::RunAt)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

async fn finish<C: ConnectionTrait>(
    db: &C,
    id: i64,
    status: Status,
    run_at: Option<UnixMs>,
    error: Option<&str>,
    code: Option<i32>,
    now: UnixMs,
) -> Result<()> {
    use deliveries::Column as C;
    let mut q = deliveries::Entity::update_many()
        .col_expr(C::Status, Expr::value(status.as_str()))
        .col_expr(C::LockedUntil, Expr::value(Option::<i64>::None))
        .col_expr(
            C::LastError,
            Expr::value(error.map(|e| e.chars().take(500).collect::<String>())),
        )
        .col_expr(C::ResponseCode, Expr::value(code));
    if let Some(r) = run_at {
        q = q.col_expr(C::RunAt, Expr::value(r));
    }
    if status == Status::Sent {
        q = q.col_expr(C::SentAt, Expr::value(now));
    }
    q.filter(C::Id.eq(id)).exec(db).await?;
    Ok(())
}

/// Marks a delivery sent.
///
/// # Errors
/// Database errors.
pub async fn mark_sent<C: ConnectionTrait>(
    db: &C,
    id: i64,
    code: Option<i32>,
    now: UnixMs,
) -> Result<()> {
    finish(db, id, Status::Sent, None, None, code, now).await
}

/// Schedules another attempt at `run_at`.
///
/// # Errors
/// Database errors.
pub async fn mark_retry<C: ConnectionTrait>(
    db: &C,
    id: i64,
    run_at: UnixMs,
    error: &str,
    code: Option<i32>,
    now: UnixMs,
) -> Result<()> {
    finish(db, id, Status::Retry, Some(run_at), Some(error), code, now).await
}

/// Ends a delivery as `failed` (permanent) or `dead` (gave up).
///
/// # Errors
/// Database errors.
pub async fn mark_final<C: ConnectionTrait>(
    db: &C,
    id: i64,
    status: Status,
    error: &str,
    code: Option<i32>,
    now: UnixMs,
) -> Result<()> {
    finish(db, id, status, None, Some(error), code, now).await
}

/// Puts deliveries stuck in `sending` past their lock back in the queue (a worker crashed).
/// Returns how many.
///
/// # Errors
/// Database errors.
pub async fn requeue_stale<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    use deliveries::Column as C;
    Ok(deliveries::Entity::update_many()
        .col_expr(C::Status, Expr::value(Status::Retry.as_str()))
        .col_expr(C::LockedUntil, Expr::value(Option::<i64>::None))
        .filter(C::Status.eq(Status::Sending.as_str()))
        .filter(C::LockedUntil.lt(now))
        .exec(db)
        .await?
        .rows_affected)
}

/// Requeues a failed or dead delivery for one more try (the send log's "retry" button).
///
/// # Errors
/// Database errors.
pub async fn retry_now<C: ConnectionTrait>(db: &C, id: i64, now: UnixMs) -> Result<bool> {
    use deliveries::Column as C;
    let res = deliveries::Entity::update_many()
        .col_expr(C::Status, Expr::value(Status::Queued.as_str()))
        .col_expr(C::RunAt, Expr::value(now))
        .col_expr(C::Attempts, Expr::value(0))
        .filter(C::Id.eq(id))
        .filter(C::Status.is_in([Status::Failed.as_str(), Status::Dead.as_str()]))
        .exec(db)
        .await?;
    Ok(res.rows_affected == 1)
}

/// The newest deliveries (send log).
///
/// # Errors
/// Database errors.
pub async fn recent<C: ConnectionTrait>(db: &C, limit: u64) -> Result<Vec<Delivery>> {
    Ok(deliveries::Entity::find()
        .order_by_desc(deliveries::Column::Id)
        .limit(limit)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// Deliveries of one event.
///
/// # Errors
/// Database errors.
pub async fn of_event<C: ConnectionTrait>(db: &C, event_id: i64) -> Result<Vec<Delivery>> {
    Ok(deliveries::Entity::find()
        .filter(deliveries::Column::EventId.eq(event_id))
        .order_by_asc(deliveries::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// Cancels subscriber sends for `incident` that haven't gone out yet (hold-and-cancel), and
/// stops events not yet fanned out from reaching subscribers. Returns how many sends were
/// cancelled.
///
/// # Errors
/// Database errors.
pub async fn cancel_subscriber_sends<C: ConnectionTrait>(
    db: &C,
    incident: yasp_model::IncidentId,
    now: UnixMs,
) -> Result<u64> {
    use crate::entity::events;
    events::Entity::update_many()
        .col_expr(events::Column::NotifySubscribers, Expr::value(false))
        .filter(events::Column::IncidentId.eq(incident.uuid()))
        .filter(events::Column::FannedOutAt.is_null())
        .exec(db)
        .await?;
    let ids: Vec<i64> = events::Entity::find()
        .select_only()
        .column(events::Column::Id)
        .filter(events::Column::IncidentId.eq(incident.uuid()))
        .into_tuple()
        .all(db)
        .await?;
    if ids.is_empty() {
        return Ok(0);
    }
    Ok(deliveries::Entity::update_many()
        .col_expr(
            deliveries::Column::Status,
            Expr::value(Status::Cancelled.as_str()),
        )
        .col_expr(
            deliveries::Column::LastError,
            Expr::value("cancelled by an editor"),
        )
        .col_expr(deliveries::Column::SentAt, Expr::value(Option::<i64>::None))
        .col_expr(deliveries::Column::LockedUntil, Expr::value(Some(now)))
        .filter(deliveries::Column::EventId.is_in(ids))
        .filter(deliveries::Column::TargetKind.eq("subscriber"))
        .filter(deliveries::Column::Status.eq(Status::Queued.as_str()))
        .exec(db)
        .await?
        .rows_affected)
}

/// Subscriber sends for `incident` still waiting to go out, the earliest send time, and
/// whether an event that will reach subscribers hasn't been fanned out yet.
///
/// # Errors
/// Database errors.
pub async fn held_subscriber_sends<C: ConnectionTrait>(
    db: &C,
    incident: yasp_model::IncidentId,
) -> Result<(u64, Option<UnixMs>, bool)> {
    use crate::entity::events;
    let unsent = events::Entity::find()
        .filter(events::Column::IncidentId.eq(incident.uuid()))
        .filter(events::Column::FannedOutAt.is_null())
        .filter(events::Column::NotifySubscribers.eq(true))
        .one(db)
        .await?
        .is_some();
    let ids: Vec<i64> = events::Entity::find()
        .select_only()
        .column(events::Column::Id)
        .filter(events::Column::IncidentId.eq(incident.uuid()))
        .into_tuple()
        .all(db)
        .await?;
    if ids.is_empty() {
        return Ok((0, None, unsent));
    }
    let rows = deliveries::Entity::find()
        .filter(deliveries::Column::EventId.is_in(ids))
        .filter(deliveries::Column::TargetKind.eq("subscriber"))
        .filter(deliveries::Column::Status.eq(Status::Queued.as_str()))
        .all(db)
        .await?;
    Ok((
        u64::try_from(rows.len()).unwrap_or(u64::MAX),
        rows.iter().map(|r| r.run_at).min(),
        unsent,
    ))
}
