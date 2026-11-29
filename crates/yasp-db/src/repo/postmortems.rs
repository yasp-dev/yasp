//! Postmortems: one write-up per incident, kept as a draft until published. A published
//! postmortem shows on the incident's public page and in the Statuspage API.

use sea_orm::sea_query::OnConflict;
use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set};
use yasp_model::{IncidentId, UnixMs, UserId};

use crate::entity::incident_postmortems as pm;
use crate::{Error, Result};

/// A postmortem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Postmortem {
    /// The incident it belongs to.
    pub incident_id: IncidentId,
    /// Markdown.
    pub body_md: String,
    /// `None` while a draft.
    pub published_at: Option<UnixMs>,
    /// Last edit.
    pub updated_at: UnixMs,
}

const MAX_LEN: usize = 100_000;

fn decode(m: pm::Model) -> Postmortem {
    Postmortem {
        incident_id: IncidentId::from(m.incident_id),
        body_md: m.body_md,
        published_at: m.published_at,
        updated_at: m.updated_at,
    }
}

/// An incident's postmortem, draft or published.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, incident: IncidentId) -> Result<Option<Postmortem>> {
    Ok(pm::Entity::find_by_id(incident.uuid())
        .one(db)
        .await?
        .map(decode))
}

/// Saves the text, publishing it (`publish: true`, keeping the first publish time) or keeping
/// it a draft (`publish: false` on a draft; a published one stays published).
///
/// # Errors
/// [`Error::Invalid`] for an empty or too long text, [`Error::NotFound`] for an unknown
/// incident, or database errors.
pub async fn save<C: ConnectionTrait>(
    db: &C,
    incident: IncidentId,
    body_md: &str,
    publish: bool,
    by: Option<UserId>,
    now: UnixMs,
) -> Result<Postmortem> {
    let body = body_md.trim();
    if body.is_empty() || body.len() > MAX_LEN {
        return Err(Error::Invalid {
            field: "body",
            reason: "write the postmortem (up to 100,000 characters)".into(),
        });
    }
    let existing = get(db, incident).await?;
    let published_at = match (existing.as_ref().and_then(|p| p.published_at), publish) {
        (Some(t), _) => Some(t),
        (None, true) => Some(now),
        (None, false) => None,
    };
    pm::Entity::insert(pm::ActiveModel {
        incident_id: Set(incident.uuid()),
        body_md: Set(body.to_owned()),
        published_at: Set(published_at),
        updated_by: Set(by.map(|u| u.uuid())),
        updated_at: Set(now),
    })
    .on_conflict(
        OnConflict::column(pm::Column::IncidentId)
            .update_columns([
                pm::Column::BodyMd,
                pm::Column::PublishedAt,
                pm::Column::UpdatedBy,
                pm::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(|e| match e.sql_err() {
        Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => Error::NotFound("incident"),
        _ => Error::Db(e),
    })?;
    Ok(Postmortem {
        incident_id: incident,
        body_md: body.to_owned(),
        published_at,
        updated_at: now,
    })
}

/// Takes a published postmortem back to a draft.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn unpublish<C: ConnectionTrait>(
    db: &C,
    incident: IncidentId,
    now: UnixMs,
) -> Result<()> {
    let Some(m) = pm::Entity::find_by_id(incident.uuid()).one(db).await? else {
        return Err(Error::NotFound("postmortem"));
    };
    let mut a: pm::ActiveModel = m.into();
    a.published_at = Set(None);
    a.updated_at = Set(now);
    a.update(db).await?;
    Ok(())
}

/// Published postmortems among `incidents`, by incident.
///
/// # Errors
/// Database errors.
pub async fn published_for<C: ConnectionTrait>(
    db: &C,
    incidents: &[IncidentId],
) -> Result<std::collections::HashMap<IncidentId, Postmortem>> {
    use sea_orm::{ColumnTrait, QueryFilter};
    if incidents.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    Ok(pm::Entity::find()
        .filter(pm::Column::IncidentId.is_in(incidents.iter().map(|i| i.uuid())))
        .filter(pm::Column::PublishedAt.is_not_null())
        .all(db)
        .await?
        .into_iter()
        .map(|m| (IncidentId::from(m.incident_id), decode(m)))
        .collect())
}
