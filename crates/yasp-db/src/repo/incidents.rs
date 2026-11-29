//! Incidents and maintenance windows (one table, plan §6) with their timeline of updates.
//!
//! Every public change appends an outbox event in the same transaction. The event payload
//! is a rendered snapshot (title, status, impact, body, component names), so later edits
//! don't change messages already queued. The `notify` flag says whether subscribers hear
//! about it. Editing an update's text never re-notifies.

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;
use yasp_model::{
    ComponentId, ComponentStatus, Impact, IncidentId, IncidentKind, IncidentStatus,
    MaintenanceStatus, UnixMs, UserId,
};

use super::{Db, events, parse};
use crate::entity::{
    components, incident_components, incident_update_components, incident_updates, incidents,
};
use crate::{Error, Result};

const T: &str = "incidents";

/// Where an incident or maintenance is in its lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// An incident's status.
    Incident(IncidentStatus),
    /// A maintenance window's status.
    Maintenance(MaintenanceStatus),
}

impl Phase {
    /// Stored string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incident(s) => s.as_str(),
            Self::Maintenance(s) => s.as_str(),
        }
    }

    /// Resolved, completed or cancelled.
    #[must_use]
    pub const fn is_over(self) -> bool {
        matches!(
            self,
            Self::Incident(IncidentStatus::Resolved)
                | Self::Maintenance(MaintenanceStatus::Completed | MaintenanceStatus::Cancelled)
        )
    }

    fn kind(self) -> IncidentKind {
        match self {
            Self::Incident(_) => IncidentKind::Incident,
            Self::Maintenance(_) => IncidentKind::Maintenance,
        }
    }

    fn parse(kind: IncidentKind, s: &str) -> Result<Self> {
        Ok(match kind {
            IncidentKind::Incident => Self::Incident(parse(T, "status", s)?),
            IncidentKind::Maintenance => Self::Maintenance(parse(T, "status", s)?),
        })
    }
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How an incident came to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Dashboard.
    Manual,
    /// Auto-created from monitors.
    Auto,
    /// Break-glass CLI.
    Cli,
    /// REST API.
    Api,
}

impl Source {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
            Self::Cli => "cli",
            Self::Api => "api",
        }
    }
}

/// An incident or maintenance window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    /// Id.
    pub id: IncidentId,
    /// Incident or maintenance.
    pub kind: IncidentKind,
    /// Public title.
    pub title: String,
    /// Lifecycle status.
    pub phase: Phase,
    /// Impact.
    pub impact: Impact,
    /// When it started (incidents; maintenance once in progress).
    pub started_at: Option<UnixMs>,
    /// When it ended.
    pub resolved_at: Option<UnixMs>,
    /// Planned start (maintenance).
    pub scheduled_start: Option<UnixMs>,
    /// Planned end (maintenance).
    pub scheduled_end: Option<UnixMs>,
    /// Start automatically at `scheduled_start`.
    pub auto_start: bool,
    /// Complete automatically at `scheduled_end`.
    pub auto_complete: bool,
    /// `None` while a draft.
    pub published_at: Option<UnixMs>,
    /// Edited by a human (auto-incidents then stop auto-resolving).
    pub human_edited: bool,
    /// Created by monitoring (auto-incident) rather than a person.
    pub auto: bool,
    /// Recorded after the fact.
    pub backfilled: bool,
    /// Affected components and the status this incident sets on each (`None`: no change).
    pub components: Vec<(ComponentId, Option<ComponentStatus>)>,
    /// Created.
    pub created_at: UnixMs,
    /// Last changed.
    pub updated_at: UnixMs,
}

/// One timeline entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    /// Id.
    pub id: Uuid,
    /// Status set by this update.
    pub status: String,
    /// Markdown body.
    pub body_md: String,
    /// Shown time (may be backdated).
    pub display_at: UnixMs,
    /// Subscribers were notified.
    pub notify: bool,
    /// Edited after posting (shown as "edited").
    pub edited_at: Option<UnixMs>,
}

/// Fields to declare an incident.
#[derive(Clone, Debug)]
pub struct NewIncident {
    /// Title.
    pub title: String,
    /// Impact.
    pub impact: Impact,
    /// Initial status.
    pub status: IncidentStatus,
    /// First update's body.
    pub body_md: String,
    /// Affected components and their incident-scoped status.
    pub components: Vec<(ComponentId, Option<ComponentStatus>)>,
    /// Publish now (otherwise a draft).
    pub publish: bool,
    /// Notify subscribers when published.
    pub notify: bool,
    /// Backdated start for postmortem records.
    pub started_at: Option<UnixMs>,
    /// Author.
    pub created_by: Option<UserId>,
    /// Origin.
    pub source: Source,
}

/// Fields to schedule maintenance.
#[derive(Clone, Debug)]
pub struct NewMaintenance {
    /// Title.
    pub title: String,
    /// Announcement body.
    pub body_md: String,
    /// Planned start.
    pub scheduled_start: UnixMs,
    /// Planned end.
    pub scheduled_end: UnixMs,
    /// Covered components.
    pub components: Vec<ComponentId>,
    /// Start automatically.
    pub auto_start: bool,
    /// Complete automatically.
    pub auto_complete: bool,
    /// Notify subscribers of the schedule.
    pub notify: bool,
    /// Author.
    pub created_by: Option<UserId>,
}

/// A follow-up update.
#[derive(Clone, Debug)]
pub struct NewUpdate {
    /// New status (`investigating`… for incidents, `in_progress`… for maintenance).
    pub status: String,
    /// Body.
    pub body_md: String,
    /// Component statuses to set (replaces the incident's component list when non-empty).
    pub components: Vec<(ComponentId, Option<ComponentStatus>)>,
    /// Notify subscribers.
    pub notify: bool,
    /// Author.
    pub created_by: Option<UserId>,
}

fn validate_text(title: &str, body: &str) -> Result<()> {
    if title.trim().is_empty() || title.chars().count() > 200 {
        return Err(Error::Invalid {
            field: "title",
            reason: "must be 1-200 characters".into(),
        });
    }
    if body.chars().count() > 20_000 {
        return Err(Error::Invalid {
            field: "body",
            reason: "must be at most 20 000 characters".into(),
        });
    }
    Ok(())
}

async fn decode<C: ConnectionTrait>(db: &C, m: incidents::Model) -> Result<Incident> {
    let kind: IncidentKind = parse(T, "kind", &m.kind)?;
    let components = incident_components::Entity::find()
        .filter(incident_components::Column::IncidentId.eq(m.id))
        .order_by_asc(incident_components::Column::ComponentId)
        .all(db)
        .await?
        .into_iter()
        .map(|c| {
            Ok((
                ComponentId::from(c.component_id),
                c.current_status
                    .map(|s| parse("incident_components", "current_status", &s))
                    .transpose()?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Incident {
        id: m.id.into(),
        kind,
        phase: Phase::parse(kind, &m.status)?,
        impact: parse(T, "impact", &m.impact)?,
        title: m.title,
        started_at: m.started_at,
        resolved_at: m.resolved_at,
        scheduled_start: m.scheduled_start,
        scheduled_end: m.scheduled_end,
        auto_start: m.auto_start,
        auto_complete: m.auto_complete,
        published_at: m.published_at,
        human_edited: m.human_edited,
        auto: m.source == Source::Auto.as_str(),
        backfilled: m.backfilled,
        components,
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

async fn set_components<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    comps: &[(ComponentId, Option<ComponentStatus>)],
) -> Result<()> {
    incident_components::Entity::delete_many()
        .filter(incident_components::Column::IncidentId.eq(id))
        .exec(db)
        .await?;
    if comps.is_empty() {
        return Ok(());
    }
    let rows = comps.iter().map(|(c, s)| incident_components::ActiveModel {
        incident_id: Set(id),
        component_id: Set(c.uuid()),
        current_status: Set(s.map(|s| s.as_str().to_owned())),
    });
    incident_components::Entity::insert_many(rows)
        .exec_without_returning(db)
        .await
        .map_err(|e| match e.sql_err() {
            Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => Error::NotFound("component"),
            Some(sea_orm::SqlErr::UniqueConstraintViolation(_)) => Error::Invalid {
                field: "components",
                reason: "a component is listed twice".into(),
            },
            _ => Error::Db(e),
        })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn insert_update<C: ConnectionTrait>(
    db: &C,
    incident: Uuid,
    status: &str,
    body: &str,
    comps: &[(ComponentId, Option<ComponentStatus>)],
    notify: bool,
    by: Option<UserId>,
    display_at: UnixMs,
    now: UnixMs,
) -> Result<Update> {
    let id = Uuid::now_v7();
    incident_updates::ActiveModel {
        id: Set(id),
        incident_id: Set(incident),
        status: Set(status.to_owned()),
        body_md: Set(body.to_owned()),
        display_at: Set(display_at),
        notify: Set(notify),
        created_by: Set(by.map(UserId::uuid)),
        created_at: Set(now),
        edited_at: Set(None),
        deleted_at: Set(None),
    }
    .insert(db)
    .await?;
    let rows: Vec<_> = comps
        .iter()
        .filter_map(|(c, s)| s.map(|s| (c, s)))
        .map(|(c, s)| incident_update_components::ActiveModel {
            update_id: Set(id),
            component_id: Set(c.uuid()),
            status: Set(s.as_str().to_owned()),
        })
        .collect();
    if !rows.is_empty() {
        incident_update_components::Entity::insert_many(rows)
            .exec_without_returning(db)
            .await?;
    }
    Ok(Update {
        id,
        status: status.to_owned(),
        body_md: body.to_owned(),
        display_at,
        notify,
        edited_at: None,
    })
}

/// Appends the outbox event for a public change, with a rendered snapshot.
async fn emit<C: ConnectionTrait>(
    db: &C,
    kind: &str,
    inc: &Incident,
    body: &str,
    notify: bool,
    now: UnixMs,
) -> Result<()> {
    let mut names = Vec::new();
    for (c, _) in &inc.components {
        if let Some(m) = components::Entity::find_by_id(c.uuid()).one(db).await? {
            names.push(m.name);
        }
    }
    events::append(
        db,
        events::NewEvent {
            kind: kind.into(),
            payload: serde_json::json!({
                "incident_id": inc.id,
                "kind": inc.kind,
                "title": inc.title,
                "status": inc.phase.as_str(),
                "impact": inc.impact,
                "body_md": body,
                "components": names,
                "component_ids": inc.components.iter().map(|(c, _)| c.to_string()).collect::<Vec<_>>(),
                "scheduled_start": inc.scheduled_start,
                "scheduled_end": inc.scheduled_end,
            }),
            incident_id: Some(inc.id),
            monitor_id: None,
            notify_subscribers: notify,
        },
        now,
    )
    .await?;
    Ok(())
}

/// Declares an incident (published or as a draft) with its first update.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] (a component), or database errors.
pub async fn create_incident<C: Db>(db: &C, n: NewIncident, now: UnixMs) -> Result<Incident> {
    validate_text(&n.title, &n.body_md)?;
    if n.status == IncidentStatus::Resolved && !n.started_at.is_some_and(|s| s < now) {
        return Err(Error::Invalid {
            field: "status",
            reason: "only backfilled incidents can start resolved".into(),
        });
    }
    let txn = crate::migrate::begin_write(db).await?;
    let id = Uuid::now_v7();
    let started = n.started_at.unwrap_or(now);
    incidents::ActiveModel {
        id: Set(id),
        kind: Set(IncidentKind::Incident.as_str().into()),
        title: Set(n.title.trim().to_owned()),
        status: Set(n.status.as_str().into()),
        impact: Set(n.impact.as_str().into()),
        started_at: Set(Some(started)),
        resolved_at: Set((n.status == IncidentStatus::Resolved).then_some(now)),
        scheduled_start: Set(None),
        scheduled_end: Set(None),
        auto_start: Set(false),
        auto_complete: Set(false),
        published_at: Set(n.publish.then_some(now)),
        source: Set(n.source.as_str().into()),
        human_edited: Set(n.source != Source::Auto),
        backfilled: Set(n.started_at.is_some()),
        created_by: Set(n.created_by.map(UserId::uuid)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    set_components(&txn, id, &n.components).await?;
    insert_update(
        &txn,
        id,
        n.status.as_str(),
        &n.body_md,
        &n.components,
        n.notify && n.publish,
        n.created_by,
        started,
        now,
    )
    .await?;
    let inc = get(&txn, id.into())
        .await?
        .ok_or(Error::NotFound("incident"))?;
    if n.publish {
        emit(&txn, "incident.published", &inc, &n.body_md, n.notify, now).await?;
    }
    txn.commit().await?;
    Ok(inc)
}

/// Schedules (and announces) a maintenance window.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] (a component), or database errors.
pub async fn schedule_maintenance<C: Db>(
    db: &C,
    n: NewMaintenance,
    now: UnixMs,
) -> Result<Incident> {
    validate_text(&n.title, &n.body_md)?;
    if n.scheduled_end <= n.scheduled_start {
        return Err(Error::Invalid {
            field: "scheduled_end",
            reason: "must be after the start".into(),
        });
    }
    let txn = crate::migrate::begin_write(db).await?;
    let id = Uuid::now_v7();
    incidents::ActiveModel {
        id: Set(id),
        kind: Set(IncidentKind::Maintenance.as_str().into()),
        title: Set(n.title.trim().to_owned()),
        status: Set(MaintenanceStatus::Scheduled.as_str().into()),
        impact: Set(Impact::None.as_str().into()),
        started_at: Set(None),
        resolved_at: Set(None),
        scheduled_start: Set(Some(n.scheduled_start)),
        scheduled_end: Set(Some(n.scheduled_end)),
        auto_start: Set(n.auto_start),
        auto_complete: Set(n.auto_complete),
        published_at: Set(Some(now)),
        source: Set(Source::Manual.as_str().into()),
        human_edited: Set(true),
        backfilled: Set(false),
        created_by: Set(n.created_by.map(UserId::uuid)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    let comps: Vec<_> = n.components.iter().map(|c| (*c, None)).collect();
    set_components(&txn, id, &comps).await?;
    insert_update(
        &txn,
        id,
        MaintenanceStatus::Scheduled.as_str(),
        &n.body_md,
        &[],
        n.notify,
        n.created_by,
        now,
        now,
    )
    .await?;
    let inc = get(&txn, id.into())
        .await?
        .ok_or(Error::NotFound("incident"))?;
    emit(
        &txn,
        "maintenance.scheduled",
        &inc,
        &n.body_md,
        n.notify,
        now,
    )
    .await?;
    txn.commit().await?;
    Ok(inc)
}

/// Posts an update: new status, body, and optionally new component statuses.
///
/// # Errors
/// [`Error::Invalid`] (bad status for the kind, or already over), [`Error::NotFound`], or
/// database errors.
pub async fn add_update<C: Db>(
    db: &C,
    id: IncidentId,
    u: NewUpdate,
    now: UnixMs,
) -> Result<Update> {
    validate_text("x", &u.body_md)?;
    let txn = crate::migrate::begin_write(db).await?;
    let current = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
    let phase = Phase::parse(current.kind, &u.status).map_err(|_| Error::Invalid {
        field: "status",
        reason: format!("{:?} is not a valid {} status", u.status, current.kind),
    })?;
    if current.phase.is_over() {
        return Err(Error::Invalid {
            field: "status",
            reason: format!("this {} is already over", current.kind),
        });
    }
    if !u.components.is_empty() {
        set_components(&txn, id.uuid(), &u.components).await?;
    }
    let mut update = incidents::Entity::update_many()
        .col_expr(incidents::Column::Status, Expr::value(phase.as_str()))
        .col_expr(incidents::Column::UpdatedAt, Expr::value(now))
        .col_expr(
            incidents::Column::HumanEdited,
            Expr::value(u.created_by.is_some() || current.human_edited),
        );
    if phase.is_over() {
        update = update.col_expr(incidents::Column::ResolvedAt, Expr::value(now));
    }
    if phase == Phase::Maintenance(MaintenanceStatus::InProgress) && current.started_at.is_none() {
        update = update.col_expr(incidents::Column::StartedAt, Expr::value(now));
    }
    update
        .filter(incidents::Column::Id.eq(id.uuid()))
        .exec(&txn)
        .await?;
    let published = current.published_at.is_some();
    let posted = insert_update(
        &txn,
        id.uuid(),
        phase.as_str(),
        &u.body_md,
        &u.components,
        u.notify && published,
        u.created_by,
        now,
        now,
    )
    .await?;
    if published {
        let after = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
        let kind = match phase {
            Phase::Incident(IncidentStatus::Resolved) => "incident.resolved",
            Phase::Incident(_) => "incident.updated",
            Phase::Maintenance(MaintenanceStatus::InProgress) => "maintenance.started",
            Phase::Maintenance(MaintenanceStatus::Completed) => "maintenance.completed",
            Phase::Maintenance(MaintenanceStatus::Cancelled) => "maintenance.cancelled",
            Phase::Maintenance(_) => "maintenance.updated",
        };
        emit(&txn, kind, &after, &u.body_md, u.notify, now).await?;
    }
    txn.commit().await?;
    Ok(posted)
}

/// Publishes a draft.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] if already published, or database errors.
pub async fn publish<C: Db>(db: &C, id: IncidentId, notify: bool, now: UnixMs) -> Result<Incident> {
    let txn = crate::migrate::begin_write(db).await?;
    let inc = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
    if inc.published_at.is_some() {
        return Err(Error::Invalid {
            field: "published_at",
            reason: "already published".into(),
        });
    }
    incidents::Entity::update_many()
        .col_expr(incidents::Column::PublishedAt, Expr::value(now))
        .col_expr(incidents::Column::UpdatedAt, Expr::value(now))
        .filter(incidents::Column::Id.eq(id.uuid()))
        .exec(&txn)
        .await?;
    let inc = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
    let body = updates(&txn, id)
        .await?
        .last()
        .map(|u| u.body_md.clone())
        .unwrap_or_default();
    emit(&txn, "incident.published", &inc, &body, notify, now).await?;
    txn.commit().await?;
    Ok(inc)
}

/// Corrects an update's text without notifying anyone (shown as "edited").
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] or database errors.
pub async fn edit_update<C: ConnectionTrait>(
    db: &C,
    update: Uuid,
    body_md: &str,
    now: UnixMs,
) -> Result<()> {
    validate_text("x", body_md)?;
    let res = incident_updates::Entity::update_many()
        .col_expr(incident_updates::Column::BodyMd, Expr::value(body_md))
        .col_expr(incident_updates::Column::EditedAt, Expr::value(now))
        .filter(incident_updates::Column::Id.eq(update))
        .filter(incident_updates::Column::DeletedAt.is_null())
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("update"));
    }
    Ok(())
}

/// One incident.
///
/// # Errors
/// Changes an incident's impact (severity): it sets the banner and badge colour on the status
/// page from now on. Marks the incident as edited by a person, so monitoring stops resolving
/// it on its own.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn set_impact<C: ConnectionTrait>(
    db: &C,
    id: IncidentId,
    impact: Impact,
    now: UnixMs,
) -> Result<()> {
    let res = incidents::Entity::update_many()
        .col_expr(incidents::Column::Impact, Expr::value(impact.as_str()))
        .col_expr(incidents::Column::HumanEdited, Expr::value(true))
        .col_expr(incidents::Column::UpdatedAt, Expr::value(now))
        .filter(incidents::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("incident"));
    }
    Ok(())
}

/// Database errors or corrupt rows.
pub async fn get<C: ConnectionTrait>(db: &C, id: IncidentId) -> Result<Option<Incident>> {
    match incidents::Entity::find_by_id(id.uuid()).one(db).await? {
        Some(m) => decode(db, m).await.map(Some),
        None => Ok(None),
    }
}

/// An incident's timeline, oldest first (deleted updates left out).
///
/// # Errors
/// Database errors.
pub async fn updates<C: ConnectionTrait>(db: &C, id: IncidentId) -> Result<Vec<Update>> {
    Ok(incident_updates::Entity::find()
        .filter(incident_updates::Column::IncidentId.eq(id.uuid()))
        .filter(incident_updates::Column::DeletedAt.is_null())
        .order_by_asc(incident_updates::Column::DisplayAt)
        .order_by_asc(incident_updates::Column::CreatedAt)
        .all(db)
        .await?
        .into_iter()
        .map(|m| Update {
            id: m.id,
            status: m.status,
            body_md: m.body_md,
            display_at: m.display_at,
            notify: m.notify,
            edited_at: m.edited_at,
        })
        .collect())
}

async fn decode_all<C: ConnectionTrait>(
    db: &C,
    rows: Vec<incidents::Model>,
) -> Result<Vec<Incident>> {
    let mut out = Vec::with_capacity(rows.len());
    for m in rows {
        out.push(decode(db, m).await?);
    }
    Ok(out)
}

/// Published incidents that aren't resolved, and maintenance that is scheduled or running,
/// newest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn open<C: ConnectionTrait>(db: &C) -> Result<Vec<Incident>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::PublishedAt.is_not_null())
        .filter(incidents::Column::ResolvedAt.is_null())
        .order_by_desc(incidents::Column::CreatedAt)
        .all(db)
        .await?;
    decode_all(db, rows).await
}

/// Unpublished drafts, newest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn drafts<C: ConnectionTrait>(db: &C) -> Result<Vec<Incident>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::PublishedAt.is_null())
        .order_by_desc(incidents::Column::CreatedAt)
        .all(db)
        .await?;
    decode_all(db, rows).await
}

/// Published incidents and maintenance whose time span overlaps `[from, to)`, newest first.
/// An incident spans `started_at`..`resolved_at` (open: until now); maintenance spans its
/// schedule (or actual times once known).
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn between<C: ConnectionTrait>(
    db: &C,
    from: UnixMs,
    to: UnixMs,
) -> Result<Vec<Incident>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::PublishedAt.is_not_null())
        .order_by_desc(incidents::Column::CreatedAt)
        .all(db)
        .await?;
    let all = decode_all(db, rows).await?;
    Ok(all
        .into_iter()
        .filter(|i| {
            let start = i.started_at.or(i.scheduled_start).unwrap_or(i.created_at);
            let end = i.resolved_at.or(i.scheduled_end).unwrap_or(UnixMs::MAX);
            start < to && end > from
        })
        .collect())
}

/// Maintenance windows whose automatic start or completion is due at `now`.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn maintenance_due<C: ConnectionTrait>(
    db: &C,
    now: UnixMs,
) -> Result<Vec<(Incident, MaintenanceStatus)>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::Kind.eq(IncidentKind::Maintenance.as_str()))
        .filter(incidents::Column::ResolvedAt.is_null())
        .filter(incidents::Column::PublishedAt.is_not_null())
        .all(db)
        .await?;
    let mut due = Vec::new();
    for i in decode_all(db, rows).await? {
        match i.phase {
            Phase::Maintenance(MaintenanceStatus::Scheduled)
                if i.auto_start && i.scheduled_start.is_some_and(|s| s <= now) =>
            {
                due.push((i, MaintenanceStatus::InProgress));
            }
            Phase::Maintenance(MaintenanceStatus::InProgress | MaintenanceStatus::Verifying)
                if i.auto_complete && i.scheduled_end.is_some_and(|e| e <= now) =>
            {
                due.push((i, MaintenanceStatus::Completed));
            }
            _ => {}
        }
    }
    Ok(due)
}

impl Incident {
    /// The kind this phase belongs to (always equals `kind`).
    #[must_use]
    pub fn phase_kind(&self) -> IncidentKind {
        self.phase.kind()
    }
}

// ---------------------------------------------------------------- auto-incidents ---

/// Unresolved incidents that monitoring created and no person has touched, newest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn open_auto<C: ConnectionTrait>(db: &C) -> Result<Vec<Incident>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::Kind.eq(IncidentKind::Incident.as_str()))
        .filter(incidents::Column::Source.eq(Source::Auto.as_str()))
        .filter(incidents::Column::HumanEdited.eq(false))
        .filter(incidents::Column::ResolvedAt.is_null())
        .order_by_desc(incidents::Column::CreatedAt)
        .all(db)
        .await?;
    decode_all(db, rows).await
}

/// The newest auto-incident affecting `component` that was resolved at or after `since`.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn resolved_auto_since<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
    since: UnixMs,
) -> Result<Option<Incident>> {
    let rows = incidents::Entity::find()
        .filter(incidents::Column::Kind.eq(IncidentKind::Incident.as_str()))
        .filter(incidents::Column::Source.eq(Source::Auto.as_str()))
        .filter(incidents::Column::ResolvedAt.gte(since))
        .order_by_desc(incidents::Column::ResolvedAt)
        .all(db)
        .await?;
    Ok(decode_all(db, rows)
        .await?
        .into_iter()
        .find(|i| i.components.iter().any(|(c, _)| *c == component)))
}

/// Adds a component to an incident's affected list (no status of its own), if missing.
///
/// # Errors
/// Database errors.
pub async fn attach<C: ConnectionTrait>(
    db: &C,
    id: IncidentId,
    component: ComponentId,
    now: UnixMs,
) -> Result<()> {
    use sea_orm::sea_query::OnConflict;
    incident_components::Entity::insert(incident_components::ActiveModel {
        incident_id: Set(id.uuid()),
        component_id: Set(component.uuid()),
        current_status: Set(None),
    })
    .on_conflict(
        OnConflict::columns([
            incident_components::Column::IncidentId,
            incident_components::Column::ComponentId,
        ])
        .do_nothing()
        .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    incidents::Entity::update_many()
        .col_expr(incidents::Column::UpdatedAt, Expr::value(now))
        .filter(incidents::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// Reopens a resolved incident: back to `investigating` with an update saying why.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] if it isn't resolved, or database errors.
pub async fn reopen<C: Db>(
    db: &C,
    id: IncidentId,
    body: &str,
    notify: bool,
    now: UnixMs,
) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    let current = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
    if current.phase != Phase::Incident(IncidentStatus::Resolved) {
        return Err(Error::Invalid {
            field: "status",
            reason: "only a resolved incident can be reopened".into(),
        });
    }
    incidents::Entity::update_many()
        .col_expr(
            incidents::Column::Status,
            Expr::value(IncidentStatus::Investigating.as_str()),
        )
        .col_expr(
            incidents::Column::ResolvedAt,
            Expr::value(Option::<i64>::None),
        )
        .col_expr(incidents::Column::UpdatedAt, Expr::value(now))
        .filter(incidents::Column::Id.eq(id.uuid()))
        .exec(&txn)
        .await?;
    let published = current.published_at.is_some();
    insert_update(
        &txn,
        id.uuid(),
        IncidentStatus::Investigating.as_str(),
        body,
        &[],
        notify && published,
        None,
        now,
        now,
    )
    .await?;
    if published {
        let after = get(&txn, id).await?.ok_or(Error::NotFound("incident"))?;
        emit(&txn, "incident.updated", &after, body, notify, now).await?;
    }
    txn.commit().await?;
    Ok(())
}

/// Deletes an unpublished draft. Published incidents are history and stay.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] if it was published, or database errors.
pub async fn delete_draft<C: ConnectionTrait>(db: &C, id: IncidentId) -> Result<()> {
    let current = get(db, id).await?.ok_or(Error::NotFound("incident"))?;
    if current.published_at.is_some() {
        return Err(Error::Invalid {
            field: "incident",
            reason: "published incidents can't be deleted; resolve them instead".into(),
        });
    }
    incidents::Entity::delete_by_id(id.uuid()).exec(db).await?;
    Ok(())
}
