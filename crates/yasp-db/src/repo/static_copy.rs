//! Static copies of status pages in S3-compatible storage (AWS S3, Cloudflare R2, Backblaze
//! B2, MinIO): where each page is published, and how the last publish went. Secret access keys
//! are encrypted in `secrets`; everything else lives in the `static_copy` setting.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yasp_crypto::Keyring;
use yasp_model::{PageId, UnixMs};

use super::{secrets, settings};
use crate::{Error, Result};

const KEY: &str = "static_copy";

/// Where one page is published.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Publishing is on.
    pub enabled: bool,
    /// The S3 endpoint, like `https://s3.eu-central-1.amazonaws.com` or
    /// `https://<account>.r2.cloudflarestorage.com`.
    pub endpoint: String,
    /// Signing region (`auto` for R2).
    pub region: String,
    /// Bucket.
    pub bucket: String,
    /// Folder inside the bucket (empty: its root).
    #[serde(default)]
    pub prefix: String,
    /// Access key id.
    pub access_key: String,
    /// Address the bucket in the path (`endpoint/bucket/key`) instead of the host name.
    #[serde(default)]
    pub path_style: bool,
    /// The encrypted secret access key.
    #[serde(default)]
    pub secret_id: Option<Uuid>,
    /// Publish at the next chance, even if nothing changed.
    #[serde(default)]
    pub requested: bool,
    /// How the last publish went.
    #[serde(default)]
    pub last: Option<LastRun>,
}

/// The result of a publish.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastRun {
    /// When.
    pub at: UnixMs,
    /// Files uploaded (changed since the last publish).
    pub uploaded: u32,
    /// Files in the copy.
    pub files: u32,
    /// What went wrong, if anything.
    pub error: Option<String>,
}

impl Target {
    fn validate(&self) -> Result<()> {
        let bad = |field: &'static str, reason: &str| Error::Invalid {
            field,
            reason: reason.into(),
        };
        if !self.enabled {
            return Ok(());
        }
        let url = url::Url::parse(&self.endpoint)
            .map_err(|_| bad("endpoint", "the endpoint's address, starting with https://"))?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err(bad(
                "endpoint",
                "the endpoint's address, starting with https://",
            ));
        }
        let bucket_ok = (3..=63).contains(&self.bucket.len())
            && self
                .bucket
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.');
        if !bucket_ok {
            return Err(bad(
                "bucket",
                "a bucket name: 3-63 lowercase letters, digits, dots and dashes",
            ));
        }
        if self.region.trim().is_empty() || self.access_key.trim().is_empty() {
            return Err(bad("access_key", "enter the region and access key id"));
        }
        if self.prefix.contains("..") || self.prefix.starts_with('/') {
            return Err(bad(
                "prefix",
                "a folder name like status or status/eu, without a leading slash",
            ));
        }
        Ok(())
    }
}

/// Every page's target.
///
/// # Errors
/// Database errors.
pub async fn all<C: sea_orm::ConnectionTrait>(db: &C) -> Result<BTreeMap<String, Target>> {
    Ok(settings::get(db, KEY).await?.unwrap_or_default())
}

/// One page's target.
///
/// # Errors
/// Database errors.
pub async fn get<C: sea_orm::ConnectionTrait>(db: &C, page: PageId) -> Result<Option<Target>> {
    Ok(all(db).await?.remove(&page.to_string()))
}

/// Saves a page's target. `secret`: `None` keeps the stored secret key, `Some` replaces it.
///
/// # Errors
/// [`Error::Invalid`] (including a missing secret key when publishing is on), or database
/// errors.
pub async fn save<C: super::Db>(
    db: &C,
    keyring: &Keyring,
    page: PageId,
    mut target: Target,
    secret: Option<&str>,
    now: UnixMs,
) -> Result<()> {
    target.validate()?;
    let mut map = all(db).await?;
    let old = map.remove(&page.to_string());
    target.secret_id = old.as_ref().and_then(|o| o.secret_id);
    target.last = old.and_then(|o| o.last);
    match (secret.filter(|s| !s.is_empty()), target.secret_id) {
        (Some(s), Some(id)) => secrets::replace(db, keyring, id, s.as_bytes(), now).await?,
        (Some(s), None) => {
            target.secret_id =
                Some(secrets::put(db, keyring, "static_copy", s.as_bytes(), now).await?);
        }
        (None, _) => {}
    }
    if target.enabled && target.secret_id.is_none() {
        return Err(Error::Invalid {
            field: "secret",
            reason: "enter the secret access key".into(),
        });
    }
    map.insert(page.to_string(), target);
    settings::set(db, keyring, KEY, &map, None, now).await
}

/// The secret access key of a page's target.
///
/// # Errors
/// Database or decryption errors.
pub async fn secret<C: sea_orm::ConnectionTrait>(
    db: &C,
    keyring: &Keyring,
    target: &Target,
) -> Result<Option<String>> {
    let Some(id) = target.secret_id else {
        return Ok(None);
    };
    let plain = secrets::get(db, keyring, id).await?;
    Ok(String::from_utf8(plain.to_vec()).ok())
}

/// Asks for a publish at the next chance.
///
/// # Errors
/// Database errors.
pub async fn request<C: super::Db>(
    db: &C,
    keyring: &Keyring,
    page: PageId,
    now: UnixMs,
) -> Result<()> {
    let mut map = all(db).await?;
    if let Some(t) = map.get_mut(&page.to_string()) {
        t.requested = true;
        settings::set(db, keyring, KEY, &map, None, now).await?;
    }
    Ok(())
}

/// Records how a publish went (and clears a pending request).
///
/// # Errors
/// Database errors.
pub async fn record<C: super::Db>(
    db: &C,
    keyring: &Keyring,
    page: PageId,
    run: LastRun,
    now: UnixMs,
) -> Result<()> {
    let mut map = all(db).await?;
    if let Some(t) = map.get_mut(&page.to_string()) {
        t.requested = false;
        t.last = Some(run);
        settings::set(db, keyring, KEY, &map, None, now).await?;
    }
    Ok(())
}
