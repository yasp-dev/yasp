//! Raw check results (kept 14 days, then rolled up into `monitor_daily`).

use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use yasp_model::{ErrorKind, MonitorId, Outcome, ProbeId, UnixMs};

use super::{narrow, parse, widen};
use crate::Result;
use crate::entity::check_results;

const T: &str = "check_results";

/// Rows per INSERT. 13 columns × 500 stays far below SQLite's 32 766-parameter limit.
const CHUNK: usize = 500;

/// One check result to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewResult {
    /// Monitor.
    pub monitor_id: MonitorId,
    /// Probe, if it came from one.
    pub probe_id: Option<ProbeId>,
    /// Probe sequence number (dedupe key with `probe_id`).
    pub seq: Option<u64>,
    /// Start, corrected to center time.
    pub started_at: UnixMs,
    /// Arrival at the center.
    pub received_at: UnixMs,
    /// Duration.
    pub duration_ms: u32,
    /// Outcome.
    pub outcome: Outcome,
    /// Failure kind.
    pub error_kind: Option<ErrorKind>,
    /// Detail (internal only).
    pub message: Option<String>,
    /// HTTP status.
    pub http_status: Option<u16>,
    /// Certificate expiry.
    pub cert_expires_at: Option<UnixMs>,
    /// Arrived too late to drive state.
    pub late: bool,
}

/// A stored result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredResult {
    /// Row id.
    pub id: i64,
    /// The result.
    pub result: NewResult,
}

fn encode(r: &NewResult) -> Result<check_results::ActiveModel> {
    use sea_orm::Set;
    Ok(check_results::ActiveModel {
        id: sea_orm::NotSet,
        monitor_id: Set(r.monitor_id.uuid()),
        probe_id: Set(r.probe_id.map(ProbeId::uuid)),
        seq: Set(r.seq.map(|s| narrow("seq", s)).transpose()?),
        started_at: Set(r.started_at),
        received_at: Set(r.received_at),
        duration_ms: Set(narrow("duration_ms", r.duration_ms)?),
        outcome: Set(r.outcome.as_str().to_owned()),
        error_kind: Set(r.error_kind.map(|k| k.as_str().to_owned())),
        message: Set(r.message.clone()),
        http_status: Set(r.http_status.map(i32::from)),
        cert_expires_at: Set(r.cert_expires_at),
        late: Set(r.late),
    })
}

fn decode(m: check_results::Model) -> Result<StoredResult> {
    Ok(StoredResult {
        id: m.id,
        result: NewResult {
            monitor_id: m.monitor_id.into(),
            probe_id: m.probe_id.map(Into::into),
            seq: m.seq.map(|s| widen(T, "seq", s)).transpose()?,
            started_at: m.started_at,
            received_at: m.received_at,
            duration_ms: widen(T, "duration_ms", m.duration_ms)?,
            outcome: parse(T, "outcome", &m.outcome)?,
            // Kinds this build doesn't know read back as `other`, like on the wire.
            error_kind: m.error_kind.map(|k| k.parse().unwrap_or(ErrorKind::Other)),
            message: m.message,
            http_status: m
                .http_status
                .map(|s| widen(T, "http_status", s))
                .transpose()?,
            cert_expires_at: m.cert_expires_at,
            late: m.late,
        },
    })
}

/// Stores a batch. Results whose `(probe_id, seq)` is already stored are skipped, so a probe
/// retrying a batch after a lost ack creates no duplicates. Returns how many were new.
///
/// # Errors
/// Database errors, or a value out of the storable range.
pub async fn insert_batch<C: ConnectionTrait>(db: &C, results: &[NewResult]) -> Result<u64> {
    let mut inserted = 0;
    for chunk in results.chunks(CHUNK) {
        let rows = chunk.iter().map(encode).collect::<Result<Vec<_>>>()?;
        inserted += check_results::Entity::insert_many(rows)
            .on_conflict(
                OnConflict::columns([check_results::Column::ProbeId, check_results::Column::Seq])
                    .do_nothing()
                    .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    Ok(inserted)
}

/// The newest results of a monitor, newest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn latest<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    limit: u64,
) -> Result<Vec<StoredResult>> {
    check_results::Entity::find()
        .filter(check_results::Column::MonitorId.eq(monitor.uuid()))
        .order_by_desc(check_results::Column::StartedAt)
        .order_by_desc(check_results::Column::Id)
        .limit(limit)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Results with an id above `cursor`, oldest first: the engine's input stream.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn after<C: ConnectionTrait>(
    db: &C,
    cursor: i64,
    limit: u64,
) -> Result<Vec<StoredResult>> {
    check_results::Entity::find()
        .filter(check_results::Column::Id.gt(cursor))
        .order_by_asc(check_results::Column::Id)
        .limit(limit)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// The results with these ids that exist now, oldest first. The engine uses it to pick up
/// rows that committed after rows with higher ids (see `engine_task`).
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn by_ids<C: ConnectionTrait>(db: &C, ids: &[i64]) -> Result<Vec<StoredResult>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    check_results::Entity::find()
        .filter(check_results::Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(check_results::Column::Id)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// The highest result id, or 0.
///
/// # Errors
/// Database errors.
pub async fn max_id<C: ConnectionTrait>(db: &C) -> Result<i64> {
    Ok(check_results::Entity::find()
        .order_by_desc(check_results::Column::Id)
        .one(db)
        .await?
        .map_or(0, |m| m.id))
}

/// One result, reduced to what charts need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Start time.
    pub started_at: UnixMs,
    /// Duration.
    pub duration_ms: u32,
    /// Outcome.
    pub outcome: Outcome,
    /// Probe, if any.
    pub probe_id: Option<ProbeId>,
}

/// Results of a monitor in `[from, to)`, oldest first, with only the columns charts use.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn samples<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<Sample>> {
    use check_results::Column as Col;
    let rows: Vec<(i64, i32, String, Option<uuid::Uuid>)> = check_results::Entity::find()
        .select_only()
        .column(Col::StartedAt)
        .column(Col::DurationMs)
        .column(Col::Outcome)
        .column(Col::ProbeId)
        .filter(Col::MonitorId.eq(monitor.uuid()))
        .filter(Col::StartedAt.gte(from))
        .filter(Col::StartedAt.lt(to))
        .order_by_asc(Col::StartedAt)
        .into_tuple()
        .all(db)
        .await?;
    rows.into_iter()
        .map(|(started_at, d, o, p)| {
            Ok(Sample {
                started_at,
                duration_ms: widen(T, "duration_ms", d)?,
                outcome: parse(T, "outcome", &o)?,
                probe_id: p.map(Into::into),
            })
        })
        .collect()
}

/// Per-monitor counts for one time bucket, computed in the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rollup {
    /// Monitor.
    pub monitor_id: MonitorId,
    /// Bucket index from the window start.
    pub bucket: i64,
    /// All checks.
    pub checks: i64,
    /// Up or degraded checks.
    pub ok: i64,
    /// Down checks.
    pub down: i64,
    /// Sum of durations of the ok checks.
    pub ok_ms: i64,
}

impl Rollup {
    /// Average response time of the ok checks.
    #[must_use]
    pub fn avg_ms(&self) -> Option<i64> {
        (self.ok > 0).then(|| self.ok_ms / self.ok)
    }
}

/// Every monitor's results in `[from, to)` counted per `step`-wide bucket, in one grouped
/// query, so dashboards never load raw rows for many monitors.
///
/// # Errors
/// Database errors.
pub async fn rollup<C: ConnectionTrait>(
    db: &C,
    from: UnixMs,
    to: UnixMs,
    step: i64,
) -> Result<Vec<Rollup>> {
    use check_results::Column as Col;
    use sea_orm::sea_query::Expr;
    let step = step.max(1);
    // integers we computed: safe to inline
    let bucket = || Expr::cust(format!("(started_at - {from}) / {step}"));
    let rows: Vec<(uuid::Uuid, i64, i64, i64, i64, i64)> = check_results::Entity::find()
        .select_only()
        .column(Col::MonitorId)
        .column_as(bucket(), "b")
        .column_as(Expr::cust("COUNT(*)"), "n")
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome IN ('up','degraded') THEN 1 ELSE 0 END)"),
            "ok",
        )
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome = 'down' THEN 1 ELSE 0 END)"),
            "dn",
        )
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome IN ('up','degraded') THEN duration_ms ELSE 0 END)"),
            "ms",
        )
        .filter(Col::StartedAt.gte(from))
        .filter(Col::StartedAt.lt(to))
        .group_by(Col::MonitorId)
        .group_by(bucket())
        .into_tuple()
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(m, bucket, checks, ok, down, ok_ms)| Rollup {
            monitor_id: m.into(),
            bucket,
            checks,
            ok,
            down,
            ok_ms,
        })
        .collect())
}

/// Counts for one (monitor, probe) pair over a window: what each region saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeRollup {
    /// Monitor.
    pub monitor_id: MonitorId,
    /// Probe.
    pub probe_id: ProbeId,
    /// All checks.
    pub checks: i64,
    /// Up or degraded checks.
    pub ok: i64,
    /// Down checks.
    pub down: i64,
    /// Sum of durations of the ok checks.
    pub ok_ms: i64,
}

impl ProbeRollup {
    /// Average response time of the ok checks.
    #[must_use]
    pub fn avg_ms(&self) -> Option<i64> {
        (self.ok > 0).then(|| self.ok_ms / self.ok)
    }
}

/// Every probe's results per monitor in `[from, to)`, in one grouped query (heartbeat
/// results, which have no probe, are left out).
///
/// # Errors
/// Database errors.
pub async fn by_probe<C: ConnectionTrait>(
    db: &C,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<ProbeRollup>> {
    use check_results::Column as Col;
    use sea_orm::sea_query::Expr;
    let rows: Vec<(uuid::Uuid, uuid::Uuid, i64, i64, i64, i64)> = check_results::Entity::find()
        .select_only()
        .column(Col::MonitorId)
        .column(Col::ProbeId)
        .column_as(Expr::cust("COUNT(*)"), "n")
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome IN ('up','degraded') THEN 1 ELSE 0 END)"),
            "ok",
        )
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome = 'down' THEN 1 ELSE 0 END)"),
            "dn",
        )
        .column_as(
            Expr::cust("SUM(CASE WHEN outcome IN ('up','degraded') THEN duration_ms ELSE 0 END)"),
            "ms",
        )
        .filter(Col::StartedAt.gte(from))
        .filter(Col::StartedAt.lt(to))
        .filter(Col::ProbeId.is_not_null())
        .group_by(Col::MonitorId)
        .group_by(Col::ProbeId)
        .into_tuple()
        .all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(m, p, checks, ok, down, ok_ms)| ProbeRollup {
            monitor_id: m.into(),
            probe_id: p.into(),
            checks,
            ok,
            down,
            ok_ms,
        })
        .collect())
}
