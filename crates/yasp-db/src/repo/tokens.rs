//! API tokens for scripts, CI and integrations. The secret is shown once; only its SHA-256
//! is stored. Each token has a role (viewer, editor, admin), may expire, and can be revoked.

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;
use yasp_model::{Role, UnixMs, UserId};

use super::{parse, validate_name};
use crate::entity::api_tokens as t;
use crate::{Error, Result};

/// Every token starts with this, so leaked tokens are easy to spot in logs and scanners.
pub const PREFIX: &str = "yasp_api_";

/// A token (never the secret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiToken {
    /// Id.
    pub id: Uuid,
    /// What it's for.
    pub name: String,
    /// The first characters, to tell tokens apart.
    pub prefix: String,
    /// What it may do.
    pub role: Role,
    /// Who made it.
    pub created_by: Option<UserId>,
    /// Made.
    pub created_at: UnixMs,
    /// Stops working after this.
    pub expires_at: Option<UnixMs>,
    /// Last request.
    pub last_used_at: Option<UnixMs>,
    /// Revoked.
    pub revoked_at: Option<UnixMs>,
}

impl ApiToken {
    /// Whether it can be used at `now`.
    #[must_use]
    pub fn usable(&self, now: UnixMs) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > now)
    }
}

fn decode(m: t::Model) -> Result<ApiToken> {
    Ok(ApiToken {
        id: m.id,
        role: parse("api_tokens", "role", &m.role)?,
        created_by: m.created_by.map(Into::into),
        name: m.name,
        prefix: m.prefix,
        created_at: m.created_at,
        expires_at: m.expires_at,
        last_used_at: m.last_used_at,
        revoked_at: m.revoked_at,
    })
}

/// Makes a token. Returns it and the secret, which is never stored or shown again.
///
/// # Errors
/// [`Error::Invalid`], or crypto and database errors.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    name: &str,
    role: Role,
    expires_at: Option<UnixMs>,
    by: Option<UserId>,
    now: UnixMs,
) -> Result<(ApiToken, String)> {
    validate_name(name)?;
    let secret = yasp_crypto::token::random_token(PREFIX).map_err(|e| Error::Invalid {
        field: "token",
        reason: e.to_string(),
    })?;
    let secret = secret.to_string();
    let m = t::ActiveModel {
        id: Set(Uuid::now_v7()),
        name: Set(name.trim().to_owned()),
        token_hash: Set(yasp_crypto::token::sha256_hex(secret.as_bytes())),
        prefix: Set(secret.chars().take(PREFIX.len() + 6).collect()),
        role: Set(role.as_str().to_owned()),
        created_by: Set(by.map(UserId::uuid)),
        created_at: Set(now),
        expires_at: Set(expires_at),
        last_used_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(db)
    .await?;
    Ok((decode(m)?, secret))
}

/// The usable token for a presented secret. Updates its last-used time (at most once a minute).
///
/// # Errors
/// Database errors.
pub async fn verify<C: ConnectionTrait>(
    db: &C,
    presented: &str,
    now: UnixMs,
) -> Result<Option<ApiToken>> {
    if !presented.starts_with(PREFIX) || presented.len() > 200 {
        return Ok(None);
    }
    let hash = yasp_crypto::token::sha256_hex(presented.as_bytes());
    let Some(m) = t::Entity::find()
        .filter(t::Column::TokenHash.eq(hash))
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    let tok = decode(m)?;
    if !tok.usable(now) {
        return Ok(None);
    }
    if tok.last_used_at.is_none_or(|l| now - l > 60_000) {
        t::Entity::update_many()
            .col_expr(t::Column::LastUsedAt, Expr::value(now))
            .filter(t::Column::Id.eq(tok.id))
            .exec(db)
            .await?;
    }
    Ok(Some(tok))
}

/// All tokens, newest first.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<ApiToken>> {
    t::Entity::find()
        .order_by_desc(t::Column::CreatedAt)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Revokes a token; it stops working immediately.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn revoke<C: ConnectionTrait>(db: &C, id: Uuid, now: UnixMs) -> Result<()> {
    let res = t::Entity::update_many()
        .col_expr(t::Column::RevokedAt, Expr::value(now))
        .filter(t::Column::Id.eq(id))
        .filter(t::Column::RevokedAt.is_null())
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("token"));
    }
    Ok(())
}
