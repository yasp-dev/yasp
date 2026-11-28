//! Uploaded images (logo, favicon), stored in the database so backups are complete
//! (plan §1 A19).

use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set};
use uuid::Uuid;
use yasp_model::UnixMs;

use crate::entity::assets;
use crate::{Error, Result};

/// Largest accepted upload.
pub const MAX_BYTES: usize = 512 * 1024;

/// A stored asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    /// Id (a new id per upload, so URLs can be cached forever).
    pub id: Uuid,
    /// MIME type.
    pub content_type: String,
    /// SHA-256 hex.
    pub sha256: String,
    /// Content.
    pub bytes: Vec<u8>,
}

/// The image type of `bytes`, judged by content (not the client's claim).
#[must_use]
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
        let t = head.trim_start_matches('\u{feff}').trim_start();
        (t.starts_with("<svg") || (t.starts_with("<?xml") && head.contains("<svg")))
            .then_some("image/svg+xml")
    }
}

/// Stores an image.
///
/// # Errors
/// [`Error::Invalid`] for unknown types or oversize files, or database errors.
pub async fn put<C: ConnectionTrait>(db: &C, bytes: Vec<u8>, now: UnixMs) -> Result<Asset> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err(Error::Invalid {
            field: "file",
            reason: format!("images must be 1 byte to {} KB", MAX_BYTES / 1024),
        });
    }
    let content_type = sniff(&bytes)
        .ok_or_else(|| Error::Invalid {
            field: "file",
            reason: "use a PNG, JPEG, GIF, WebP or SVG image".into(),
        })?
        .to_owned();
    let sha256 = yasp_crypto::token::sha256_hex(&bytes);
    let id = Uuid::now_v7();
    assets::ActiveModel {
        id: Set(id),
        content_type: Set(content_type.clone()),
        sha256: Set(sha256.clone()),
        bytes: Set(bytes.clone()),
        created_at: Set(now),
    }
    .insert(db)
    .await?;
    Ok(Asset {
        id,
        content_type,
        sha256,
        bytes,
    })
}

/// One asset.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Asset>> {
    Ok(assets::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(|m| Asset {
            id: m.id,
            content_type: m.content_type,
            sha256: m.sha256,
            bytes: m.bytes,
        }))
}

/// Deletes an asset.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<()> {
    assets::Entity::delete_by_id(id).exec(db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn sniffing() {
        assert_eq!(super::sniff(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(
            super::sniff(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            Some("image/svg+xml")
        );
        assert_eq!(
            super::sniff(b"<?xml version='1.0'?><svg/>"),
            Some("image/svg+xml")
        );
        assert_eq!(super::sniff(b"<html><script>"), None);
        assert_eq!(super::sniff(b"MZ\x90\x00"), None);
    }
}
