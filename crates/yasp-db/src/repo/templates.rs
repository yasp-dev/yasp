//! Incident templates: a saved title, message, status, impact and component list that the
//! composer fills in with one click ("Database failover", "Scheduled upgrade").

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;
use yasp_model::{ComponentId, Impact, IncidentKind, UnixMs};

use super::{from_json, parse, to_json, validate_name, validate_slug};
use crate::entity::incident_templates as t;
use crate::{Error, Result, conflict};

const T: &str = "incident_templates";

/// What an editor saves in a template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateDef {
    /// Stable identifier.
    pub slug: String,
    /// Name in the template picker.
    pub name: String,
    /// Incident or maintenance.
    pub kind: IncidentKind,
    /// Title it fills in.
    pub title: String,
    /// Message it fills in (Markdown).
    pub body_md: String,
    /// Status it selects.
    pub status: String,
    /// Impact it selects.
    pub impact: Impact,
    /// Components it marks as affected.
    pub components: Vec<ComponentId>,
}

/// A stored template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    /// Id.
    pub id: Uuid,
    /// The template.
    pub def: TemplateDef,
}

fn decode(m: t::Model) -> Result<Template> {
    Ok(Template {
        id: m.id,
        def: TemplateDef {
            kind: parse(T, "kind", &m.kind)?,
            impact: parse(T, "impact", &m.impact)?,
            components: from_json(T, "component_ids", m.component_ids)?,
            slug: m.slug,
            name: m.name,
            title: m.title,
            body_md: m.body_md,
            status: m.status,
        },
    })
}

fn validate(d: &TemplateDef) -> Result<()> {
    validate_slug(&d.slug)?;
    validate_name(&d.name)?;
    if d.title.trim().is_empty() || d.title.chars().count() > 200 {
        return Err(Error::Invalid {
            field: "title",
            reason: "must be 1-200 characters".into(),
        });
    }
    if d.body_md.len() > 20_000 {
        return Err(Error::Invalid {
            field: "body",
            reason: "is too long".into(),
        });
    }
    Ok(())
}

/// All templates, by name.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Template>> {
    t::Entity::find()
        .order_by_asc(t::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// One template.
///
/// # Errors
/// Database errors or a corrupt row.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Template>> {
    t::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// Saves a new template (`id: None`) or replaces one.
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] (slug taken), [`Error::NotFound`] or database errors.
pub async fn save<C: ConnectionTrait>(
    db: &C,
    id: Option<Uuid>,
    d: TemplateDef,
    now: UnixMs,
) -> Result<Template> {
    validate(&d)?;
    let am = t::ActiveModel {
        id: Set(id.unwrap_or_else(Uuid::now_v7)),
        slug: Set(d.slug.clone()),
        name: Set(d.name.clone()),
        kind: Set(d.kind.to_string()),
        title: Set(d.title.clone()),
        body_md: Set(d.body_md.clone()),
        status: Set(d.status.clone()),
        impact: Set(d.impact.to_string()),
        component_ids: Set(to_json("components", &d.components)?),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let saved = match id {
        None => am
            .insert(db)
            .await
            .map_err(conflict("a template with this ID"))?,
        Some(i) => {
            let Some(existing) = t::Entity::find_by_id(i).one(db).await? else {
                return Err(Error::NotFound("template"));
            };
            let mut am = am;
            am.created_at = Set(existing.created_at);
            am.update(db)
                .await
                .map_err(conflict("a template with this ID"))?
        }
    };
    decode(saved)
}

/// Deletes a template. Returns whether it existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(t::Entity::delete_many()
        .filter(t::Column::Id.eq(id))
        .exec(db)
        .await?
        .rows_affected
        > 0)
}
