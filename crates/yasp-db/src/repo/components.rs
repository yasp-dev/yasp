//! Components and the monitors that drive them.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, IntoActiveModel,
    QueryFilter, QueryOrder,
};
use yasp_model::{
    AutoIncident, Combine, ComponentId, ComponentStatus, DownAs, IncidentKind, IncidentStatus,
    MaintenanceStatus, MonitorId, UnixMs,
};

use super::{Db, narrow, parse, validate_name, validate_slug, widen};
use crate::entity::{
    component_monitors, component_overrides, components, incident_components, incidents,
};
use crate::{Error, Result, conflict};

const T: &str = "components";

/// Everything an editor sets on a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentDef {
    /// Stable identifier.
    pub slug: String,
    /// Public name.
    pub name: String,
    /// Public description.
    pub description: Option<String>,
    /// How monitors combine.
    pub combine: Combine,
    /// What a monitor-detected outage does.
    pub auto_incident: AutoIncident,
    /// Show the uptime percentage publicly.
    pub show_uptime: bool,
    /// Show a response-time chart on the public page.
    pub show_response_time: bool,
    /// Show each probe region's status and response time on the public page.
    pub show_regions: bool,
    /// Uptime target in hundredths of a percent (9990 = 99.90%), for reports.
    pub sla_target: Option<u16>,
    /// Bars before this day (`yyyymmdd`) show "no data".
    pub visible_from_day: Option<u32>,
    /// Identity-provider groups that may see it; empty: everyone. Restricted components show
    /// only to signed-in members of those groups (and admins), never in public feeds, APIs or
    /// subscriber messages.
    pub audience: Vec<String>,
}

impl ComponentDef {
    /// A component with default settings (worst-of, draft auto-incidents, uptime shown).
    #[must_use]
    pub fn new(slug: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            name: name.into(),
            description: None,
            combine: Combine::default(),
            auto_incident: AutoIncident::default(),
            show_uptime: true,
            show_response_time: false,
            show_regions: false,
            sla_target: None,
            visible_from_day: None,
            audience: Vec::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        validate_slug(&self.slug)?;
        validate_name(&self.name)?;
        if let Some(day) = self.visible_from_day {
            let (m, d) = ((day / 100) % 100, day % 100);
            if !(19_700_101..=99_991_231).contains(&day)
                || !(1..=12).contains(&m)
                || !(1..=31).contains(&d)
            {
                return Err(Error::Invalid {
                    field: "visible_from_day",
                    reason: "must be a date as yyyymmdd".into(),
                });
            }
        }
        if self.audience.len() > 50
            || self
                .audience
                .iter()
                .any(|g| g.trim().is_empty() || g.len() > 200)
        {
            return Err(Error::Invalid {
                field: "audience",
                reason: "up to 50 group names".into(),
            });
        }
        Ok(())
    }
}

/// A stored component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    /// Id.
    pub id: ComponentId,
    /// Definition.
    pub def: ComponentDef,
    /// Created.
    pub created_at: UnixMs,
    /// Last changed.
    pub updated_at: UnixMs,
}

fn encode(
    id: ComponentId,
    def: &ComponentDef,
    created_at: UnixMs,
    updated_at: UnixMs,
) -> Result<components::Model> {
    Ok(components::Model {
        id: id.uuid(),
        slug: def.slug.clone(),
        name: def.name.clone(),
        description: def.description.clone(),
        combine: def.combine.as_str().to_owned(),
        auto_incident: def.auto_incident.as_str().to_owned(),
        show_uptime: def.show_uptime,
        show_response_time: def.show_response_time,
        show_regions: def.show_regions,
        audience: if def.audience.is_empty() {
            None
        } else {
            Some(super::to_json("audience", &def.audience)?)
        },
        sla_target: def.sla_target.map(i32::from),
        visible_from_day: def
            .visible_from_day
            .map(|d| narrow("visible_from_day", d))
            .transpose()?,
        created_at,
        updated_at,
    })
}

fn decode(m: components::Model) -> Result<Component> {
    Ok(Component {
        id: m.id.into(),
        def: ComponentDef {
            combine: parse(T, "combine", &m.combine)?,
            auto_incident: parse(T, "auto_incident", &m.auto_incident)?,
            visible_from_day: m
                .visible_from_day
                .map(|d| widen(T, "visible_from_day", d))
                .transpose()?,
            slug: m.slug,
            name: m.name,
            description: m.description,
            show_uptime: m.show_uptime,
            show_response_time: m.show_response_time,
            show_regions: m.show_regions,
            audience: m
                .audience
                .map(|v| super::from_json(T, "audience", v))
                .transpose()?
                .unwrap_or_default(),
            sla_target: m
                .sla_target
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v <= 10_000),
        },
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

/// Creates a component.
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] on a taken slug, or a database error.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    def: ComponentDef,
    now: UnixMs,
) -> Result<Component> {
    def.validate()?;
    let saved = encode(ComponentId::new(), &def, now, now)?
        .into_active_model()
        .reset_all()
        .insert(db)
        .await
        .map_err(conflict(&format!("component {:?}", def.slug)))?;
    decode(saved)
}

/// One component.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get<C: ConnectionTrait>(db: &C, id: ComponentId) -> Result<Option<Component>> {
    components::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// All components, by name.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Component>> {
    components::Entity::find()
        .order_by_asc(components::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Replaces a component's definition.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`], [`Error::Conflict`] or a database error.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: ComponentId,
    def: ComponentDef,
    now: UnixMs,
) -> Result<Component> {
    def.validate()?;
    let existing = components::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .ok_or(Error::NotFound("component"))?;
    let saved = encode(id, &def, existing.created_at, now)?
        .into_active_model()
        .reset_all()
        .update(db)
        .await
        .map_err(|e| match e {
            DbErr::RecordNotUpdated => Error::NotFound("component"),
            e => conflict(&format!("component {:?}", def.slug))(e),
        })?;
    decode(saved)
}

/// Deletes a component (cascades to its links, status and history). Returns whether it
/// existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: ComponentId) -> Result<bool> {
    let res = components::Entity::delete_by_id(id.uuid()).exec(db).await?;
    Ok(res.rows_affected == 1)
}

/// Replaces the monitors linked to a component.
///
/// # Errors
/// [`Error::NotFound`] if the component or a monitor doesn't exist, or a database error.
pub async fn set_monitors<C: Db>(
    db: &C,
    id: ComponentId,
    links: &[(MonitorId, DownAs)],
) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    component_monitors::Entity::delete_many()
        .filter(component_monitors::Column::ComponentId.eq(id.uuid()))
        .exec(&txn)
        .await?;
    if links.is_empty() {
        txn.commit().await?;
        return Ok(());
    }
    let rows = links.iter().map(|(m, down_as)| {
        component_monitors::Model {
            component_id: id.uuid(),
            monitor_id: m.uuid(),
            down_as: down_as.as_str().to_owned(),
        }
        .into_active_model()
        .reset_all()
    });
    component_monitors::Entity::insert_many(rows)
        .exec_without_returning(&txn)
        .await
        .map_err(|e| match e.sql_err() {
            Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => {
                Error::NotFound("component or monitor")
            }
            Some(sea_orm::SqlErr::UniqueConstraintViolation(_)) => Error::Invalid {
                field: "monitors",
                reason: "a monitor is listed twice".into(),
            },
            _ => Error::Db(e),
        })?;
    txn.commit().await?;
    Ok(())
}

/// Monitors linked to a component, with what their outage means.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn monitors_of<C: ConnectionTrait>(
    db: &C,
    id: ComponentId,
) -> Result<Vec<(MonitorId, DownAs)>> {
    component_monitors::Entity::find()
        .filter(component_monitors::Column::ComponentId.eq(id.uuid()))
        .order_by_asc(component_monitors::Column::MonitorId)
        .all(db)
        .await?
        .into_iter()
        .map(|r| {
            Ok((
                r.monitor_id.into(),
                parse("component_monitors", "down_as", &r.down_as)?,
            ))
        })
        .collect()
}

/// Components a monitor feeds: the ones to re-evaluate when it changes state.
///
/// # Errors
/// Database errors.
pub async fn of_monitor<C: ConnectionTrait>(
    db: &C,
    monitor: MonitorId,
) -> Result<Vec<ComponentId>> {
    Ok(component_monitors::Entity::find()
        .filter(component_monitors::Column::MonitorId.eq(monitor.uuid()))
        .order_by_asc(component_monitors::Column::ComponentId)
        .all(db)
        .await?
        .into_iter()
        .map(|r| r.component_id.into())
        .collect())
}

/// Everything besides monitors that decides a component's status (plan §7.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    /// Active manual override.
    pub override_status: Option<ComponentStatus>,
    /// Statuses set by unresolved, published incidents.
    pub incident_statuses: Vec<ComponentStatus>,
    /// An in-progress maintenance window covers the component.
    pub in_maintenance: bool,
}

/// Loads the override, incident and maintenance inputs for a component at `now`.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn context<C: ConnectionTrait>(db: &C, id: ComponentId, now: UnixMs) -> Result<Context> {
    use sea_orm::QuerySelect;
    let override_status = component_overrides::Entity::find()
        .filter(component_overrides::Column::ComponentId.eq(id.uuid()))
        .filter(component_overrides::Column::ClearedAt.is_null())
        .order_by_desc(component_overrides::Column::CreatedAt)
        .limit(10)
        .all(db)
        .await?
        .into_iter()
        .find(|o| o.expires_at.is_none_or(|e| e > now))
        .map(|o| parse("component_overrides", "status", &o.status))
        .transpose()?;
    let links = incident_components::Entity::find()
        .filter(incident_components::Column::ComponentId.eq(id.uuid()))
        .all(db)
        .await?;
    let mut ctx = Context {
        override_status,
        ..Context::default()
    };
    if links.is_empty() {
        return Ok(ctx);
    }
    let found = incidents::Entity::find()
        .filter(incidents::Column::Id.is_in(links.iter().map(|l| l.incident_id)))
        .all(db)
        .await?;
    for inc in found {
        let kind: IncidentKind = parse("incidents", "kind", &inc.kind)?;
        match kind {
            IncidentKind::Incident => {
                let open = inc.published_at.is_some()
                    && parse::<IncidentStatus>("incidents", "status", &inc.status)?
                        != IncidentStatus::Resolved;
                let status = links
                    .iter()
                    .find(|l| l.incident_id == inc.id)
                    .and_then(|l| l.current_status.as_deref());
                if let (true, Some(s)) = (open, status) {
                    ctx.incident_statuses
                        .push(parse("incident_components", "current_status", s)?);
                }
            }
            IncidentKind::Maintenance => {
                let status: MaintenanceStatus = parse("incidents", "status", &inc.status)?;
                if matches!(
                    status,
                    MaintenanceStatus::InProgress | MaintenanceStatus::Verifying
                ) {
                    ctx.in_maintenance = true;
                }
            }
        }
    }
    Ok(ctx)
}

// -------------------------------------------------------------------- overrides ---

/// A status an editor set by hand (plan §7.6). It wins over incidents, maintenance and
/// monitors until it expires or is cleared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    /// The status shown.
    pub status: ComponentStatus,
    /// Why, for other editors.
    pub reason: Option<String>,
    /// Set.
    pub created_at: UnixMs,
    /// When it lapses on its own.
    pub expires_at: Option<UnixMs>,
}

/// The override in force on `component` at `now`, if any.
///
/// # Errors
/// Database errors or a corrupt row.
pub async fn active_override<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
    now: UnixMs,
) -> Result<Option<Override>> {
    use sea_orm::QuerySelect;
    component_overrides::Entity::find()
        .filter(component_overrides::Column::ComponentId.eq(component.uuid()))
        .filter(component_overrides::Column::ClearedAt.is_null())
        .order_by_desc(component_overrides::Column::CreatedAt)
        .limit(10)
        .all(db)
        .await?
        .into_iter()
        .find(|o| o.expires_at.is_none_or(|e| e > now))
        .map(|o| {
            Ok(Override {
                status: parse("component_overrides", "status", &o.status)?,
                reason: o.reason,
                created_at: o.created_at,
                expires_at: o.expires_at,
            })
        })
        .transpose()
}

/// Sets a manual status (clearing any earlier one).
///
/// # Errors
/// [`Error::Invalid`] (reason too long, expiry in the past), [`Error::NotFound`] or database errors.
pub async fn set_override<C: Db>(
    db: &C,
    component: ComponentId,
    status: ComponentStatus,
    reason: Option<&str>,
    expires_at: Option<UnixMs>,
    by: Option<yasp_model::UserId>,
    now: UnixMs,
) -> Result<()> {
    if reason.is_some_and(|r| r.chars().count() > 500) {
        return Err(Error::Invalid {
            field: "reason",
            reason: "keep it under 500 characters".into(),
        });
    }
    if expires_at.is_some_and(|e| e <= now) {
        return Err(Error::Invalid {
            field: "expires",
            reason: "pick a time in the future".into(),
        });
    }
    let txn = sea_orm::TransactionTrait::begin(db).await?;
    if get(&txn, component).await?.is_none() {
        return Err(Error::NotFound("component"));
    }
    clear_override(&txn, component, by, now).await?;
    sea_orm::ActiveModelTrait::insert(
        component_overrides::ActiveModel {
            id: sea_orm::Set(uuid::Uuid::now_v7()),
            component_id: sea_orm::Set(component.uuid()),
            status: sea_orm::Set(status.as_str().to_owned()),
            reason: sea_orm::Set(reason.map(str::to_owned)),
            created_by: sea_orm::Set(by.map(yasp_model::UserId::uuid)),
            created_at: sea_orm::Set(now),
            expires_at: sea_orm::Set(expires_at),
            cleared_at: sea_orm::Set(None),
            cleared_by: sea_orm::Set(None),
        },
        &txn,
    )
    .await?;
    txn.commit().await?;
    Ok(())
}

/// Clears the manual status; monitors, incidents and maintenance decide again.
///
/// # Errors
/// Database errors.
pub async fn clear_override<C: ConnectionTrait>(
    db: &C,
    component: ComponentId,
    by: Option<yasp_model::UserId>,
    now: UnixMs,
) -> Result<()> {
    component_overrides::Entity::update_many()
        .col_expr(
            component_overrides::Column::ClearedAt,
            sea_orm::sea_query::Expr::value(now),
        )
        .col_expr(
            component_overrides::Column::ClearedBy,
            sea_orm::sea_query::Expr::value(by.map(yasp_model::UserId::uuid)),
        )
        .filter(component_overrides::Column::ComponentId.eq(component.uuid()))
        .filter(component_overrides::Column::ClearedAt.is_null())
        .exec(db)
        .await?;
    Ok(())
}
