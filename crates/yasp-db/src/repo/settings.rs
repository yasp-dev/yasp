//! Instance settings edited in the dashboard (plan §10.1: only bootstrap settings live in the
//! config file). Each key holds JSON plus an optional encrypted secret.

use sea_orm::sea_query::OnConflict;
use sea_orm::{ConnectionTrait, EntityTrait, Set};
use serde::{Deserialize, Serialize};
use yasp_crypto::Keyring;
use yasp_model::UnixMs;

use super::{Db, from_json, secrets, to_json};
use crate::entity::settings;
use crate::{Error, Result};

/// Key of the SMTP settings.
pub const SMTP: &str = "smtp";

/// How to talk TLS to the SMTP relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Plain connection upgraded with STARTTLS (port 587). Required, not opportunistic.
    #[default]
    Starttls,
    /// TLS from the first byte (port 465).
    Tls,
    /// No TLS. Only for a relay on localhost or a trusted network.
    None,
}

/// SMTP relay settings (the password is stored encrypted, separately).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smtp {
    /// Relay host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// TLS mode.
    #[serde(default)]
    pub tls: SmtpTls,
    /// Username, if the relay needs authentication.
    #[serde(default)]
    pub username: Option<String>,
    /// From address, e.g. `yasp <status@example.com>`.
    pub from: String,
}

/// Reads a JSON setting.
///
/// # Errors
/// Database errors or corrupt values.
pub async fn get<C: ConnectionTrait, T: serde::de::DeserializeOwned>(
    db: &C,
    key: &'static str,
) -> Result<Option<T>> {
    settings::Entity::find_by_id(key)
        .one(db)
        .await?
        .map(|m| from_json("settings", key, m.value))
        .transpose()
}

/// Writes a JSON setting. `secret`: `Some(Some(v))` stores or replaces the secret,
/// `Some(None)` removes it, `None` keeps whatever is stored.
///
/// # Errors
/// Crypto or database errors.
pub async fn set<C: Db, T: Serialize>(
    db: &C,
    keyring: &Keyring,
    key: &'static str,
    value: &T,
    secret: Option<Option<&str>>,
    now: UnixMs,
) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    let existing = settings::Entity::find_by_id(key)
        .one(&txn)
        .await?
        .and_then(|m| m.secret_id);
    let secret_id = match (secret, existing) {
        (None, keep) => keep,
        (Some(None), old) => {
            secrets::delete(&txn, &old.into_iter().collect::<Vec<_>>()).await?;
            None
        }
        (Some(Some(v)), Some(old)) => {
            secrets::replace(&txn, keyring, old, v.as_bytes(), now).await?;
            Some(old)
        }
        (Some(Some(v)), None) => Some(secrets::put(&txn, keyring, key, v.as_bytes(), now).await?),
    };
    settings::Entity::insert(settings::ActiveModel {
        key: Set(key.to_owned()),
        value: Set(to_json(key, value)?),
        secret_id: Set(secret_id),
        updated_at: Set(now),
    })
    .on_conflict(
        OnConflict::column(settings::Column::Key)
            .update_columns([
                settings::Column::Value,
                settings::Column::SecretId,
                settings::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(&txn)
    .await?;
    txn.commit().await?;
    Ok(())
}

/// The secret attached to a setting, decrypted.
///
/// # Errors
/// Crypto or database errors.
pub async fn secret<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    key: &'static str,
) -> Result<Option<String>> {
    let Some(id) = settings::Entity::find_by_id(key)
        .one(db)
        .await?
        .and_then(|m| m.secret_id)
    else {
        return Ok(None);
    };
    let plain = secrets::get(db, keyring, id).await?;
    String::from_utf8(plain.to_vec())
        .map(Some)
        .map_err(|_| Error::Corrupt {
            table: "secrets",
            column: "ciphertext",
            value: "not UTF-8".into(),
        })
}

/// Whether a secret is stored for a setting (without decrypting it).
///
/// # Errors
/// Database errors.
pub async fn has_secret<C: ConnectionTrait>(db: &C, key: &'static str) -> Result<bool> {
    Ok(settings::Entity::find_by_id(key)
        .one(db)
        .await?
        .is_some_and(|m| m.secret_id.is_some()))
}
