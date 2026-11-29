//! One-time sign-in links sent by email: for the dashboard (`page_id` empty) or for one
//! private status page. Only a SHA-256 of the token is stored; a link works once, for 15
//! minutes.

use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};
use yasp_model::{PageId, UnixMs};

use crate::entity::email_logins;
use crate::{Error, Result};

/// How long a link works.
pub const TTL_MS: i64 = 15 * 60 * 1000;
/// Links one address may be sent per hour.
pub const PER_HOUR: u64 = 5;

/// A sign-in link's facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailLogin {
    /// The address it was sent to (lowercase).
    pub email: String,
    /// The private page it signs in to; `None`: the dashboard.
    pub page_id: Option<PageId>,
    /// Where to go afterwards.
    pub return_to: String,
}

fn hash(token: &str) -> String {
    yasp_crypto::token::sha256_hex(token.as_bytes())
}

/// Makes a link token for `email`. Returns `None` when the address already had
/// [`PER_HOUR`] links in the last hour.
///
/// # Errors
/// Random-source or database errors.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    email: &str,
    page: Option<PageId>,
    return_to: &str,
    now: UnixMs,
) -> Result<Option<String>> {
    let email = email.trim().to_ascii_lowercase();
    let recent = email_logins::Entity::find()
        .filter(email_logins::Column::Email.eq(email.as_str()))
        .filter(email_logins::Column::CreatedAt.gt(now - 3_600_000))
        .count(db)
        .await?;
    if recent >= PER_HOUR {
        return Ok(None);
    }
    let bytes = yasp_crypto::token::random_bytes::<32>().map_err(Error::Crypto)?;
    let token = data_encoding::BASE64URL_NOPAD.encode(&bytes);
    email_logins::Entity::insert(email_logins::ActiveModel {
        id: Set(uuid::Uuid::now_v7()),
        token_hash: Set(hash(&token)),
        email: Set(email),
        page_id: Set(page.map(PageId::uuid)),
        return_to: Set(return_to.to_owned()),
        created_at: Set(now),
        expires_at: Set(now + TTL_MS),
        used_at: Set(None),
    })
    .exec(db)
    .await?;
    Ok(Some(token))
}

fn decode(m: email_logins::Model) -> EmailLogin {
    EmailLogin {
        email: m.email,
        page_id: m.page_id.map(PageId::from),
        return_to: m.return_to,
    }
}

/// The link's facts if it is unused and unexpired, without using it up (the confirmation
/// page shows where it leads).
///
/// # Errors
/// Database errors.
pub async fn peek<C: ConnectionTrait>(
    db: &C,
    token: &str,
    now: UnixMs,
) -> Result<Option<EmailLogin>> {
    Ok(email_logins::Entity::find()
        .filter(email_logins::Column::TokenHash.eq(hash(token)))
        .filter(email_logins::Column::UsedAt.is_null())
        .filter(email_logins::Column::ExpiresAt.gt(now))
        .one(db)
        .await?
        .map(decode))
}

/// Uses the link up. `None` if it was already used, expired or never existed.
///
/// # Errors
/// Database errors.
pub async fn consume<C: ConnectionTrait>(
    db: &C,
    token: &str,
    now: UnixMs,
) -> Result<Option<EmailLogin>> {
    let res = email_logins::Entity::update_many()
        .col_expr(email_logins::Column::UsedAt, Expr::value(now))
        .filter(email_logins::Column::TokenHash.eq(hash(token)))
        .filter(email_logins::Column::UsedAt.is_null())
        .filter(email_logins::Column::ExpiresAt.gt(now))
        .exec(db)
        .await?;
    if res.rows_affected != 1 {
        return Ok(None);
    }
    Ok(email_logins::Entity::find()
        .filter(email_logins::Column::TokenHash.eq(hash(token)))
        .one(db)
        .await?
        .map(decode))
}

/// Deletes links older than a day.
///
/// # Errors
/// Database errors.
pub async fn prune<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<u64> {
    Ok(email_logins::Entity::delete_many()
        .filter(email_logins::Column::CreatedAt.lt(now - 86_400_000))
        .exec(db)
        .await?
        .rows_affected)
}
