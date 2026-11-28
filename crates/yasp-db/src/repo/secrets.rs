//! Encrypted secrets (plan §9.5) and the key-check value.
//!
//! Each row is one XChaCha20-Poly1305 envelope. The associated data binds the row id and the
//! purpose label, so a ciphertext copied to another row or reused for another purpose won't
//! decrypt. Backups contain only ciphertext: restoring needs the same keys.

use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter,
};
use uuid::Uuid;
use yasp_crypto::{Keyring, Purpose, Sealed};
use yasp_model::UnixMs;
use zeroize::Zeroizing;

use crate::entity::{meta, secrets};
use crate::{Error, Result};

const T: &str = "secrets";
const KEY_CHECK: &str = "key_check";

fn context(id: Uuid, purpose: &str) -> Vec<u8> {
    let mut c = id.as_bytes().to_vec();
    c.extend_from_slice(purpose.as_bytes());
    c
}

fn crypto(e: yasp_crypto::Error) -> Error {
    Error::Crypto(e)
}

fn seal_row(
    keyring: &Keyring,
    id: Uuid,
    purpose: &str,
    plaintext: &[u8],
    created_at: UnixMs,
    now: UnixMs,
) -> Result<secrets::Model> {
    let sealed = keyring
        .seal(Purpose::Secrets, &context(id, purpose), plaintext)
        .map_err(crypto)?;
    Ok(secrets::Model {
        id,
        purpose: purpose.to_owned(),
        key_id: sealed.key_id,
        nonce: sealed.nonce.to_vec(),
        ciphertext: sealed.ciphertext,
        created_at,
        updated_at: now,
    })
}

/// Encrypts and stores a new secret. `purpose` is a short label such as
/// `monitor.header` or `smtp.password`, bound into the ciphertext.
///
/// # Errors
/// Crypto or database errors.
pub async fn put<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    purpose: &str,
    plaintext: &[u8],
    now: UnixMs,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    seal_row(keyring, id, purpose, plaintext, now, now)?
        .into_active_model()
        .reset_all()
        .insert(db)
        .await?;
    Ok(id)
}

/// Replaces the plaintext of an existing secret (new nonce, primary key).
///
/// # Errors
/// [`Error::NotFound`], crypto or database errors.
pub async fn replace<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    id: Uuid,
    plaintext: &[u8],
    now: UnixMs,
) -> Result<()> {
    let row = secrets::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(Error::NotFound("secret"))?;
    seal_row(keyring, id, &row.purpose, plaintext, row.created_at, now)?
        .into_active_model()
        .reset_all()
        .update(db)
        .await?;
    Ok(())
}

/// Decrypts a secret.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Crypto`] (unknown key, tampering), or database errors.
pub async fn get<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    id: Uuid,
) -> Result<Zeroizing<Vec<u8>>> {
    let row = secrets::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(Error::NotFound("secret"))?;
    open_row(keyring, &row)
}

fn open_row(keyring: &Keyring, row: &secrets::Model) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = Sealed {
        key_id: row.key_id.clone(),
        nonce: row
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| Error::Corrupt {
                table: T,
                column: "nonce",
                value: format!("{} bytes", row.nonce.len()),
            })?,
        ciphertext: row.ciphertext.clone(),
    };
    keyring
        .open(Purpose::Secrets, &context(row.id, &row.purpose), &sealed)
        .map_err(crypto)
}

/// Deletes secrets. Missing ids are ignored.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, ids: &[Uuid]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    secrets::Entity::delete_many()
        .filter(secrets::Column::Id.is_in(ids.iter().copied()))
        .exec(db)
        .await?;
    Ok(())
}

/// Re-encrypts every secret not sealed under the primary key, in batches of `batch`.
/// After it returns, older keys can be removed from config (`yasp keys rotate`).
/// Returns how many secrets were re-encrypted.
///
/// # Errors
/// Crypto (a secret under a key that's no longer configured) or database errors.
pub async fn rotate_all<C: ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    batch: u64,
    now: UnixMs,
) -> Result<u64> {
    use sea_orm::{QueryOrder, QuerySelect};
    let mut done = 0;
    loop {
        let rows = secrets::Entity::find()
            .filter(secrets::Column::KeyId.ne(keyring.primary_id()))
            .order_by_asc(secrets::Column::Id)
            .limit(batch.max(1))
            .all(db)
            .await?;
        if rows.is_empty() {
            return Ok(done);
        }
        for row in rows {
            let plain = open_row(keyring, &row)?;
            seal_row(keyring, row.id, &row.purpose, &plain, row.created_at, now)?
                .into_active_model()
                .reset_all()
                .update(db)
                .await?;
            done += 1;
        }
    }
}

/// Startup check: stores a key-check value on first run, and afterwards refuses a keyring
/// that can't decrypt it (plan §1 A6). Returns `true` if the value was created now.
///
/// # Errors
/// [`Error::Crypto`] with [`yasp_crypto::Error::WrongKey`] or
/// [`yasp_crypto::Error::UnknownKey`], or database errors.
pub async fn ensure_key_check<C: ConnectionTrait>(db: &C, keyring: &Keyring) -> Result<bool> {
    if let Some(row) = meta::Entity::find_by_id(KEY_CHECK).one(db).await? {
        keyring.verify_key_check(&row.value).map_err(crypto)?;
        return Ok(false);
    }
    let row = meta::Model {
        key: KEY_CHECK.to_owned(),
        value: keyring.key_check().map_err(crypto)?,
    };
    // Two instances starting at once: the first insert wins, and the loser verifies it.
    meta::Entity::insert(row.into_active_model().reset_all())
        .on_conflict(
            OnConflict::column(meta::Column::Key)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    let stored = meta::Entity::find_by_id(KEY_CHECK)
        .one(db)
        .await?
        .ok_or(Error::NotFound("meta.key_check"))?;
    keyring.verify_key_check(&stored.value).map_err(crypto)?;
    Ok(true)
}

/// Rewrites the key-check value under the primary key. Call after [`rotate_all`].
///
/// # Errors
/// Crypto or database errors.
pub async fn refresh_key_check<C: ConnectionTrait>(db: &C, keyring: &Keyring) -> Result<()> {
    let row = meta::Model {
        key: KEY_CHECK.to_owned(),
        value: keyring.key_check().map_err(crypto)?,
    };
    meta::Entity::insert(row.into_active_model().reset_all())
        .on_conflict(
            OnConflict::column(meta::Column::Key)
                .update_column(meta::Column::Value)
                .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    Ok(())
}
