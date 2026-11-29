//! Probes: remote `yasp-probe` instances and the embedded local probe.
//!
//! Enrollment and credential columns are written by the enrollment flow (issue #10). This
//! module covers the probe record, contact bookkeeping and assignment revisions.

use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter,
    QueryOrder,
};
use yasp_model::{ProbeId, ProbeStatus, UnixMs};
use yasp_proto::{Capability, NetworkPolicy};

use super::{Db, from_json, narrow, parse, to_json, validate_name, validate_slug, widen};
use crate::entity::{monitor_probe_state, probes};
use crate::{Error, Result, conflict};

const T: &str = "probes";

/// Fields to create a probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProbe {
    /// Stable identifier.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Location label, e.g. "Frankfurt".
    pub location: Option<String>,
    /// The embedded probe inside `yasp`. It needs no enrollment and starts active.
    pub is_local: bool,
}

/// A probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// Id.
    pub id: ProbeId,
    /// Stable identifier.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Location label.
    pub location: Option<String>,
    /// Lifecycle state.
    pub status: ProbeStatus,
    /// Build version it last reported.
    pub version: Option<String>,
    /// Protocol version it last spoke.
    pub protocol: Option<u16>,
    /// What it can run.
    pub capabilities: Vec<Capability>,
    /// Last request from it.
    pub last_seen_at: Option<UnixMs>,
    /// Its clock offset (center minus probe), ms.
    pub clock_offset_ms: Option<i64>,
    /// Round trip of the offset sample, ms.
    pub rtt_ms: Option<u32>,
    /// Bumped whenever its assignments change.
    pub assignment_rev: u64,
    /// Where its checks may connect.
    pub network_policy: NetworkPolicy,
    /// The embedded local probe.
    pub is_local: bool,
    /// Created.
    pub created_at: UnixMs,
}

/// The result of [`complete_enrollment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Enrollment {
    /// The token was valid; the probe is now active with the new credential.
    Enrolled(Box<Probe>),
    /// No probe has this token.
    InvalidToken,
    /// The token's 24 hours are up.
    Expired,
    /// The token was already used.
    AlreadyEnrolled,
}

/// Stored credential state, for authenticating probe requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    /// Lifecycle state.
    pub status: ProbeStatus,
    /// SHA-256 of the current credential.
    pub cred_hash: Option<String>,
    /// SHA-256 of the previous credential, valid until `prev_valid_until` (rotation grace).
    pub prev_hash: Option<String>,
    /// End of the rotation grace period.
    pub prev_valid_until: Option<UnixMs>,
}

/// What the center learns from each probe request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// When.
    pub at: UnixMs,
    /// Build version header.
    pub version: String,
    /// Protocol header.
    pub protocol: u16,
    /// Reported clock offset.
    pub clock_offset_ms: Option<i64>,
    /// Reported round trip.
    pub rtt_ms: Option<u32>,
    /// Reported capabilities, if the probe sent them.
    pub capabilities: Option<Vec<Capability>>,
}

fn decode(m: probes::Model) -> Result<Probe> {
    Ok(Probe {
        id: m.id.into(),
        status: parse(T, "status", &m.status)?,
        protocol: m.protocol.map(|p| widen(T, "protocol", p)).transpose()?,
        capabilities: from_json(T, "capabilities", m.capabilities)?,
        rtt_ms: m.rtt_ms.map(|r| widen(T, "rtt_ms", r)).transpose()?,
        assignment_rev: widen(T, "assignment_rev", m.assignment_rev)?,
        network_policy: from_json(T, "network_policy", m.network_policy)?,
        slug: m.slug,
        name: m.name,
        location: m.location,
        version: m.version,
        last_seen_at: m.last_seen_at,
        clock_offset_ms: m.clock_offset_ms,
        is_local: m.is_local,
        created_at: m.created_at,
    })
}

/// Creates a probe. Remote probes start `pending`; the local probe starts `active`.
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] on a taken slug, or a database error.
pub async fn create<C: ConnectionTrait>(db: &C, new: NewProbe, now: UnixMs) -> Result<Probe> {
    validate_slug(&new.slug)?;
    validate_name(&new.name)?;
    let location = clean_location(new.location.as_deref())?;
    let model = probes::Model {
        id: ProbeId::new().uuid(),
        slug: new.slug.clone(),
        name: new.name.trim().to_owned(),
        location,
        status: if new.is_local {
            ProbeStatus::Active
        } else {
            ProbeStatus::Pending
        }
        .as_str()
        .to_owned(),
        enroll_hash: None,
        enroll_expires_at: None,
        cred_hash: None,
        cred_prev_hash: None,
        cred_prev_valid_until: None,
        version: None,
        protocol: None,
        capabilities: to_json("capabilities", &Vec::<Capability>::new())?,
        last_seen_at: None,
        clock_offset_ms: None,
        rtt_ms: None,
        assignment_rev: 0,
        network_policy: to_json("network_policy", &NetworkPolicy::default())?,
        is_local: new.is_local,
        created_at: now,
    };
    let saved = model
        .into_active_model()
        .reset_all()
        .insert(db)
        .await
        .map_err(conflict(&format!("probe {:?}", new.slug)))?;
    decode(saved)
}

/// One probe.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get<C: ConnectionTrait>(db: &C, id: ProbeId) -> Result<Option<Probe>> {
    probes::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// All probes, by name.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Probe>> {
    probes::Entity::find()
        .order_by_asc(probes::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Deletes a probe, its monitor assignments (by cascade) and its engine state.
/// Returns whether it existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: Db>(db: &C, id: ProbeId) -> Result<bool> {
    let txn = crate::migrate::begin_write(db).await?;
    monitor_probe_state::Entity::delete_many()
        .filter(monitor_probe_state::Column::ProbeId.eq(id.uuid()))
        .exec(&txn)
        .await?;
    let res = probes::Entity::delete_by_id(id.uuid()).exec(&txn).await?;
    txn.commit().await?;
    Ok(res.rows_affected == 1)
}

/// Sets the lifecycle state.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn set_status<C: ConnectionTrait>(
    db: &C,
    id: ProbeId,
    status: ProbeStatus,
) -> Result<()> {
    let res = probes::Entity::update_many()
        .col_expr(probes::Column::Status, Expr::value(status.as_str()))
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("probe"));
    }
    Ok(())
}

/// Records a request from the probe: last seen, version, protocol and clock data.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn record_contact<C: ConnectionTrait>(db: &C, id: ProbeId, c: &Contact) -> Result<()> {
    let rtt: Option<i32> = c.rtt_ms.map(|r| narrow("rtt_ms", r)).transpose()?;
    let mut update = probes::Entity::update_many();
    if let Some(caps) = &c.capabilities {
        update = update.col_expr(
            probes::Column::Capabilities,
            Expr::value(to_json("capabilities", caps)?),
        );
    }
    let res = update
        .col_expr(probes::Column::LastSeenAt, Expr::value(c.at))
        .col_expr(probes::Column::Version, Expr::value(c.version.clone()))
        .col_expr(probes::Column::Protocol, Expr::value(i32::from(c.protocol)))
        .col_expr(
            probes::Column::ClockOffsetMs,
            Expr::value(c.clock_offset_ms),
        )
        .col_expr(probes::Column::RttMs, Expr::value(rtt))
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("probe"));
    }
    Ok(())
}

/// Replaces a probe's network policy and bumps its assignment revision.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn set_network_policy<C: ConnectionTrait>(
    db: &C,
    id: ProbeId,
    policy: &NetworkPolicy,
) -> Result<()> {
    let res = probes::Entity::update_many()
        .col_expr(
            probes::Column::NetworkPolicy,
            Expr::value(to_json("network_policy", policy)?),
        )
        .col_expr(
            probes::Column::AssignmentRev,
            Expr::col(probes::Column::AssignmentRev).add(1),
        )
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("probe"));
    }
    Ok(())
}

/// Bumps the assignment revision of each probe, waking their long-polls.
///
/// # Errors
/// Database errors.
pub async fn bump_revs<C: ConnectionTrait>(db: &C, ids: &[ProbeId]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    probes::Entity::update_many()
        .col_expr(
            probes::Column::AssignmentRev,
            Expr::col(probes::Column::AssignmentRev).add(1),
        )
        .filter(probes::Column::Id.is_in(ids.iter().map(|p| p.uuid())))
        .exec(db)
        .await?;
    Ok(())
}

/// Stores a fresh enrollment token (by hash) for a pending probe, replacing any earlier one.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] if the probe isn't pending, or a database error.
pub async fn set_enrollment<C: ConnectionTrait>(
    db: &C,
    id: ProbeId,
    token_hash: &str,
    expires_at: UnixMs,
) -> Result<()> {
    let p = get(db, id).await?.ok_or(Error::NotFound("probe"))?;
    if p.status != ProbeStatus::Pending {
        return Err(Error::Invalid {
            field: "status",
            reason: "only pending probes get enrollment tokens".into(),
        });
    }
    probes::Entity::update_many()
        .col_expr(probes::Column::EnrollHash, Expr::value(token_hash))
        .col_expr(probes::Column::EnrollExpiresAt, Expr::value(expires_at))
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// Starts a probe over with new credentials: its current credential stops working at once,
/// it goes back to pending with a fresh enrollment token, and keeps its name, monitors,
/// allowlist and history. For a rebuilt machine, a lost data directory, or a revoked probe
/// that should come back.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] for the built-in probe, or database errors.
pub async fn reset_credentials<C: ConnectionTrait>(
    db: &C,
    id: ProbeId,
    token_hash: &str,
    expires_at: UnixMs,
) -> Result<()> {
    let p = get(db, id).await?.ok_or(Error::NotFound("probe"))?;
    if p.is_local {
        return Err(Error::Invalid {
            field: "probe",
            reason: "the built-in probe has no credentials".into(),
        });
    }
    probes::Entity::update_many()
        .col_expr(
            probes::Column::Status,
            Expr::value(ProbeStatus::Pending.as_str()),
        )
        .col_expr(
            probes::Column::CredHash,
            Expr::value(Option::<String>::None),
        )
        .col_expr(
            probes::Column::CredPrevHash,
            Expr::value(Option::<String>::None),
        )
        .col_expr(
            probes::Column::CredPrevValidUntil,
            Expr::value(Option::<i64>::None),
        )
        .col_expr(probes::Column::EnrollHash, Expr::value(token_hash))
        .col_expr(probes::Column::EnrollExpiresAt, Expr::value(expires_at))
        .col_expr(
            probes::Column::AssignmentRev,
            Expr::col(probes::Column::AssignmentRev).add(1),
        )
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// Trades an enrollment token (by hash) for a credential (by hash). Single use: the token's
/// hash stays on the row so a second attempt is recognised as "already enrolled".
///
/// # Errors
/// Database errors.
pub async fn complete_enrollment<C: Db>(
    db: &C,
    token_hash: &str,
    cred_hash: &str,
    contact: &Contact,
) -> Result<Enrollment> {
    let txn = crate::migrate::begin_write(db).await?;
    let Some(row) = probes::Entity::find()
        .filter(probes::Column::EnrollHash.eq(token_hash))
        .one(&txn)
        .await?
    else {
        return Ok(Enrollment::InvalidToken);
    };
    let status: ProbeStatus = parse(T, "status", &row.status)?;
    if status != ProbeStatus::Pending {
        return Ok(Enrollment::AlreadyEnrolled);
    }
    if row.enroll_expires_at.is_none_or(|e| e <= contact.at) {
        return Ok(Enrollment::Expired);
    }
    probes::Entity::update_many()
        .col_expr(
            probes::Column::Status,
            Expr::value(ProbeStatus::Active.as_str()),
        )
        .col_expr(probes::Column::CredHash, Expr::value(cred_hash))
        .filter(probes::Column::Id.eq(row.id))
        .exec(&txn)
        .await?;
    record_contact(&txn, row.id.into(), contact).await?;
    let probe = get(&txn, row.id.into())
        .await?
        .ok_or(Error::NotFound("probe"))?;
    txn.commit().await?;
    Ok(Enrollment::Enrolled(Box::new(probe)))
}

/// Credential state for authentication.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn credentials<C: ConnectionTrait>(db: &C, id: ProbeId) -> Result<Option<Credentials>> {
    probes::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(|m| {
            Ok(Credentials {
                status: parse(T, "status", &m.status)?,
                cred_hash: m.cred_hash,
                prev_hash: m.cred_prev_hash,
                prev_valid_until: m.cred_prev_valid_until,
            })
        })
        .transpose()
}

/// The probe an enrollment token (by hash) belongs to, if any. [`complete_enrollment`]
/// re-validates everything; this only lets the caller build a credential containing the id.
///
/// # Errors
/// Database errors.
pub async fn enrolling_probe<C: ConnectionTrait>(
    db: &C,
    token_hash: &str,
) -> Result<Option<ProbeId>> {
    Ok(probes::Entity::find()
        .filter(probes::Column::EnrollHash.eq(token_hash))
        .one(db)
        .await?
        .map(|m| m.id.into()))
}

/// One probe by slug.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get_by_slug<C: ConnectionTrait>(db: &C, slug: &str) -> Result<Option<Probe>> {
    probes::Entity::find()
        .filter(probes::Column::Slug.eq(slug))
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// Longest location a probe may have; it labels the region in charts and on status pages.
pub const MAX_LOCATION: usize = 80;

/// Trims a location, treating blank as none, and checks its length.
fn clean_location(location: Option<&str>) -> Result<Option<String>> {
    let location = location.map(str::trim).filter(|l| !l.is_empty());
    if location.is_some_and(|l| l.chars().count() > MAX_LOCATION) {
        return Err(Error::Invalid {
            field: "location",
            reason: format!("at most {MAX_LOCATION} characters"),
        });
    }
    Ok(location.map(str::to_owned))
}

/// Renames a probe and sets where it runs (`None` clears the location).
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update_details<C: ConnectionTrait>(
    db: &C,
    id: ProbeId,
    name: &str,
    location: Option<&str>,
) -> Result<()> {
    validate_name(name)?;
    let location = clean_location(location)?;
    let res = probes::Entity::update_many()
        .col_expr(
            probes::Column::Name,
            sea_orm::sea_query::Expr::value(name.trim().to_owned()),
        )
        .col_expr(
            probes::Column::Location,
            sea_orm::sea_query::Expr::value(location),
        )
        .filter(probes::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("probe"));
    }
    Ok(())
}
