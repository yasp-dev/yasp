//! Engine state: per-probe tracks, monitor and component status, and their transition
//! intervals. The engine calls these inside one transaction per input, so state, intervals
//! and outbox events commit together.

use std::collections::BTreeMap;

use sea_orm::sea_query::{Expr, ExprTrait, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter,
    QueryOrder,
};
use yasp_engine::{ComponentEval, Interval, ProbeTrack, Streaks, Transition};
use yasp_model::{
    ComponentId, ComponentStatus, MonitorId, MonitorState, ProbeId, StatusSource, UnixMs,
};

use super::{Db, narrow, parse, widen};
use crate::Result;
use crate::entity::{
    component_status, component_status_intervals, monitor_probe_state, monitor_state,
    monitor_state_intervals,
};

const TRACKS: &str = "monitor_probe_state";

/// Every probe track of a monitor.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn load_tracks<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
) -> Result<BTreeMap<ProbeId, ProbeTrack>> {
    let rows = monitor_probe_state::Entity::find()
        .filter(monitor_probe_state::Column::MonitorId.eq(monitor.uuid()))
        .all(db)
        .await?;
    rows.into_iter()
        .map(|r| {
            let track = ProbeTrack {
                state: parse(TRACKS, "state", &r.state)?,
                streaks: Streaks {
                    down: widen(TRACKS, "streak_down", r.streak_down)?,
                    non_down: widen(TRACKS, "streak_non_down", r.streak_non_down)?,
                    up: widen(TRACKS, "streak_up", r.streak_up)?,
                    degraded: widen(TRACKS, "streak_degraded", r.streak_degraded)?,
                },
                last_seq: r
                    .last_seq
                    .map(|s| widen(TRACKS, "last_seq", s))
                    .transpose()?,
                last_result_at: r.last_result_at,
            };
            Ok((ProbeId::from(r.probe_id), track))
        })
        .collect()
}

/// Inserts or replaces one probe track.
///
/// # Errors
/// Database errors.
pub async fn save_track<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    probe: ProbeId,
    track: &ProbeTrack,
    now: UnixMs,
) -> Result<()> {
    use monitor_probe_state::Column as C;
    let row = monitor_probe_state::Model {
        monitor_id: monitor.uuid(),
        probe_id: probe.uuid(),
        state: track.state.as_str().to_owned(),
        streak_down: i32::from(track.streaks.down),
        streak_non_down: i32::from(track.streaks.non_down),
        streak_up: i32::from(track.streaks.up),
        streak_degraded: i32::from(track.streaks.degraded),
        last_seq: track.last_seq.map(|s| narrow("last_seq", s)).transpose()?,
        last_result_at: track.last_result_at,
        updated_at: now,
    };
    monitor_probe_state::Entity::insert(row.into_active_model().reset_all())
        .on_conflict(
            OnConflict::columns([C::MonitorId, C::ProbeId])
                .update_columns([
                    C::State,
                    C::StreakDown,
                    C::StreakNonDown,
                    C::StreakUp,
                    C::StreakDegraded,
                    C::LastSeq,
                    C::LastResultAt,
                    C::UpdatedAt,
                ])
                .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    Ok(())
}

/// A monitor's persisted aggregate state and when it was entered.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn load_monitor_state<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
) -> Result<Option<(MonitorState, UnixMs)>> {
    monitor_state::Entity::find_by_id(monitor.uuid())
        .one(db)
        .await?
        .map(|r| Ok((parse("monitor_state", "state", &r.state)?, r.since)))
        .transpose()
}

/// Persists a monitor transition: the new state, and the interval log (close the open
/// interval, open a new one at the same instant, so there are no gaps or overlaps).
///
/// # Errors
/// Database errors.
pub async fn record_monitor_transition<C: Db>(
    db: &C,
    monitor: MonitorId,
    t: &Transition,
) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    use monitor_state::Column as C;
    let row = monitor_state::Model {
        monitor_id: monitor.uuid(),
        state: t.to.as_str().to_owned(),
        since: t.at,
        episode_id: None,
        last_alert_at: None,
    };
    monitor_state::Entity::insert(row.into_active_model().reset_all())
        .on_conflict(
            OnConflict::column(C::MonitorId)
                .update_columns([C::State, C::Since])
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await?;
    monitor_state_intervals::Entity::update_many()
        .col_expr(monitor_state_intervals::Column::EndAt, Expr::value(t.at))
        .filter(monitor_state_intervals::Column::MonitorId.eq(monitor.uuid()))
        .filter(monitor_state_intervals::Column::EndAt.is_null())
        .exec(&txn)
        .await?;
    monitor_state_intervals::ActiveModel {
        monitor_id: sea_orm::Set(monitor.uuid()),
        state: sea_orm::Set(t.to.as_str().to_owned()),
        start_at: sea_orm::Set(t.at),
        end_at: sea_orm::Set(None),
        ..Default::default()
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;
    Ok(())
}

/// A monitor's state intervals overlapping `[from, to)`, oldest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn monitor_intervals<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<(MonitorState, UnixMs, Option<UnixMs>)>> {
    use monitor_state_intervals::Column as C;
    monitor_state_intervals::Entity::find()
        .filter(C::MonitorId.eq(monitor.uuid()))
        .filter(C::StartAt.lt(to))
        .filter(C::EndAt.is_null().or(C::EndAt.gt(from)))
        .order_by_asc(C::StartAt)
        .order_by_asc(C::Id)
        .all(db)
        .await?
        .into_iter()
        .map(|r| {
            Ok((
                parse("monitor_state_intervals", "state", &r.state)?,
                r.start_at,
                r.end_at,
            ))
        })
        .collect()
}

/// A component's persisted status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredComponentStatus {
    /// Public status.
    pub status: ComponentStatus,
    /// What decided it.
    pub source: StatusSource,
    /// Since when.
    pub since: UnixMs,
    /// What the monitors say.
    pub auto_status: ComponentStatus,
}

/// A component's persisted status.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn load_component_status<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
) -> Result<Option<StoredComponentStatus>> {
    const T: &str = "component_status";
    component_status::Entity::find_by_id(component.uuid())
        .one(db)
        .await?
        .map(|r| {
            Ok(StoredComponentStatus {
                status: parse(T, "status", &r.status)?,
                source: parse(T, "source", &r.source)?,
                since: r.since,
                auto_status: parse(T, "auto_status", &r.auto_status)?,
            })
        })
        .transpose()
}

/// Persists an evaluation. When the public status or its source changes, `since` moves and
/// the interval log gets a new row. When only `auto_status` changes, just that is updated.
/// Returns whether the public status or source changed.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn record_component_status<C: Db>(
    db: &C,
    component: ComponentId,
    eval: &ComponentEval,
    at: UnixMs,
) -> Result<bool> {
    let txn = crate::migrate::begin_write(db).await?;
    let current = load_component_status(&txn, component).await?;
    let changed = current.is_none_or(|c| c.status != eval.status || c.source != eval.source);
    let since = match current {
        Some(c) if !changed => c.since,
        _ => at,
    };
    if !changed && current.is_some_and(|c| c.auto_status == eval.auto_status) {
        return Ok(false);
    }
    use component_status::Column as Col;
    let row = component_status::Model {
        component_id: component.uuid(),
        status: eval.status.as_str().to_owned(),
        source: eval.source.as_str().to_owned(),
        since,
        auto_status: eval.auto_status.as_str().to_owned(),
    };
    component_status::Entity::insert(row.into_active_model().reset_all())
        .on_conflict(
            OnConflict::column(Col::ComponentId)
                .update_columns([Col::Status, Col::Source, Col::Since, Col::AutoStatus])
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await?;
    if changed {
        open_component_interval(&txn, component, Some((eval.status, eval.source)), at).await?;
    }
    txn.commit().await?;
    Ok(changed)
}

/// Records a "no data" gap starting at `at` (for example after the center was down longer
/// than it can vouch for, plan §7.8). The next status change closes it.
///
/// # Errors
/// Database errors.
pub async fn record_component_gap<C: Db>(db: &C, component: ComponentId, at: UnixMs) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    open_component_interval(&txn, component, None, at).await?;
    txn.commit().await?;
    Ok(())
}

async fn open_component_interval<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
    status: Option<(ComponentStatus, StatusSource)>,
    at: UnixMs,
) -> Result<()> {
    use component_status_intervals::Column as C;
    component_status_intervals::Entity::update_many()
        .col_expr(C::EndAt, Expr::value(at))
        .filter(C::ComponentId.eq(component.uuid()))
        .filter(C::EndAt.is_null())
        .exec(db)
        .await?;
    component_status_intervals::ActiveModel {
        component_id: sea_orm::Set(component.uuid()),
        status: sea_orm::Set(status.map(|(s, _)| s.as_str().to_owned())),
        source: sea_orm::Set(status.map(|(_, s)| s.as_str().to_owned())),
        start_at: sea_orm::Set(at),
        end_at: sea_orm::Set(None),
        ..Default::default()
    }
    .insert(db)
    .await?;
    Ok(())
}

/// A component's status intervals overlapping `[from, to)`, oldest first, ready for
/// [`yasp_engine::Breakdown::of`].
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn component_intervals<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<Interval>> {
    use component_status_intervals::Column as C;
    component_status_intervals::Entity::find()
        .filter(C::ComponentId.eq(component.uuid()))
        .filter(C::StartAt.lt(to))
        .filter(C::EndAt.is_null().or(C::EndAt.gt(from)))
        .order_by_asc(C::StartAt)
        .order_by_asc(C::Id)
        .all(db)
        .await?
        .into_iter()
        .map(|r| {
            Ok(Interval {
                status: r
                    .status
                    .map(|s| parse("component_status_intervals", "status", &s))
                    .transpose()?,
                start: r.start_at,
                end: r.end_at,
            })
        })
        .collect()
}

/// Every monitor's per-probe state: (monitor, probe, state, last fresh result).
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn all_probe_states<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<(MonitorId, ProbeId, MonitorState, Option<UnixMs>)>> {
    monitor_probe_state::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|r| {
            Ok((
                MonitorId::from(r.monitor_id),
                ProbeId::from(r.probe_id),
                parse(TRACKS, "state", &r.state)?,
                r.last_result_at,
            ))
        })
        .collect()
}
