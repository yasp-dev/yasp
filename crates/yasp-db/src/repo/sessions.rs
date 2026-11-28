//! Dashboard sessions (plan §9.1). The cookie carries 32 random bytes; only their SHA-256 is
//! stored, so a database leak can't be replayed as sessions.

use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use yasp_model::{PageId, Role, UnixMs, UserId};

use super::parse;
use crate::Result;
use crate::entity::{sessions, users};

/// A session row.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    /// SHA-256 (hex) of the cookie value.
    pub id_hash: String,
    /// Owner.
    pub user_id: UserId,
    /// Role computed at login.
    pub role: Role,
    /// Per-session CSRF secret.
    pub csrf_secret: Vec<u8>,
    /// Set for page-scoped sessions on private custom domains.
    pub page_id: Option<PageId>,
    /// Created.
    pub created_at: UnixMs,
    /// Last request.
    pub last_seen_at: UnixMs,
    /// Ends after this much inactivity.
    pub idle_expires_at: UnixMs,
    /// Ends at this time regardless of activity.
    pub abs_expires_at: UnixMs,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("abs_expires_at", &self.abs_expires_at)
            .finish_non_exhaustive()
    }
}

/// Lifetimes for a new session.
#[derive(Clone, Copy, Debug)]
pub struct Lifetimes {
    /// Inactivity limit, ms.
    pub idle_ms: i64,
    /// Absolute limit, ms.
    pub absolute_ms: i64,
}

impl Default for Lifetimes {
    /// 12 hours idle, 7 days absolute.
    fn default() -> Self {
        Self {
            idle_ms: 12 * 3_600_000,
            absolute_ms: 7 * 24 * 3_600_000,
        }
    }
}

fn decode(m: sessions::Model) -> Result<Session> {
    Ok(Session {
        role: parse("sessions", "role", &m.role)?,
        user_id: m.user_id.into(),
        page_id: m.page_id.map(Into::into),
        id_hash: m.id_hash,
        csrf_secret: m.csrf_secret,
        created_at: m.created_at,
        last_seen_at: m.last_seen_at,
        idle_expires_at: m.idle_expires_at,
        abs_expires_at: m.abs_expires_at,
    })
}

/// Stores a new session.
///
/// # Errors
/// Database errors.
#[allow(clippy::too_many_arguments)]
pub async fn create<C: ConnectionTrait>(
    db: &C,
    id_hash: &str,
    user: UserId,
    role: Role,
    csrf_secret: &[u8],
    page: Option<PageId>,
    life: Lifetimes,
    now: UnixMs,
) -> Result<Session> {
    let abs = now + life.absolute_ms;
    let row = sessions::ActiveModel {
        id_hash: Set(id_hash.to_owned()),
        user_id: Set(user.uuid()),
        role: Set(role.as_str().to_owned()),
        csrf_secret: Set(csrf_secret.to_vec()),
        page_id: Set(page.map(PageId::uuid)),
        created_at: Set(now),
        last_seen_at: Set(now),
        idle_expires_at: Set(std::cmp::min(now + life.idle_ms, abs)),
        abs_expires_at: Set(abs),
    };
    sessions::Entity::insert(row)
        .exec_without_returning(db)
        .await?;
    sessions::Entity::find_by_id(id_hash)
        .one(db)
        .await?
        .ok_or(crate::Error::NotFound("session"))
        .and_then(decode)
}

/// The session for `id_hash` if it exists, hasn't expired, and its user isn't disabled.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get_valid<C: ConnectionTrait>(
    db: &C,
    id_hash: &str,
    now: UnixMs,
) -> Result<Option<Session>> {
    let Some(row) = sessions::Entity::find_by_id(id_hash).one(db).await? else {
        return Ok(None);
    };
    if now >= row.idle_expires_at || now >= row.abs_expires_at {
        return Ok(None);
    }
    let active = users::Entity::find_by_id(row.user_id)
        .one(db)
        .await?
        .is_some_and(|u| !u.disabled);
    if !active {
        return Ok(None);
    }
    decode(row).map(Some)
}

/// Extends the idle deadline after activity (capped at the absolute deadline).
///
/// # Errors
/// Database errors.
pub async fn touch<C: ConnectionTrait>(
    db: &C,
    s: &Session,
    life: Lifetimes,
    now: UnixMs,
) -> Result<()> {
    sessions::Entity::update_many()
        .col_expr(sessions::Column::LastSeenAt, Expr::value(now))
        .col_expr(
            sessions::Column::IdleExpiresAt,
            Expr::value(std::cmp::min(now + life.idle_ms, s.abs_expires_at)),
        )
        .filter(sessions::Column::IdHash.eq(&s.id_hash))
        .exec(db)
        .await?;
    Ok(())
}

/// Ends one session.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id_hash: &str) -> Result<()> {
    sessions::Entity::delete_by_id(id_hash).exec(db).await?;
    Ok(())
}

/// Ends every session of a user.
///
/// # Errors
/// Database errors.
pub async fn delete_for_user<C: ConnectionTrait>(db: &C, user: UserId) -> Result<u64> {
    Ok(sessions::Entity::delete_many()
        .filter(sessions::Column::UserId.eq(user.uuid()))
        .exec(db)
        .await?
        .rows_affected)
}

/// Deletes expired sessions. Returns how many.
///
/// # Errors
/// Database errors.
pub async fn purge_expired<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    Ok(sessions::Entity::delete_many()
        .filter(
            sessions::Column::IdleExpiresAt
                .lte(now)
                .or(sessions::Column::AbsExpiresAt.lte(now)),
        )
        .exec(db)
        .await?
        .rows_affected)
}
