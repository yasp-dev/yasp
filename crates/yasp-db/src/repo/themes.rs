//! Installed status page themes (theme specification, section 10). The theme has already been
//! validated and rewritten by `yasp-theme`; this stores the result. Built-in themes aren't
//! stored: they're compiled in ([`super::pages::THEMES`]).

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
    sea_query::Expr,
};
use yasp_model::{UnixMs, UserId};

use super::Db;
use super::pages::THEMES;
use crate::entity::{pages, theme_files, themes};
use crate::{Error, Result};

/// An installed theme.
#[derive(Clone, Debug, PartialEq)]
pub struct Installed {
    /// Its id, also its folder name.
    pub id: String,
    /// Its own version, from `theme.toml`.
    pub version: String,
    /// Display name.
    pub name: String,
    /// One sentence.
    pub description: String,
    /// Where it came from: `file` (uploaded) or `gallery`.
    pub source: String,
    /// SHA-256 (hex) of what was uploaded.
    pub sha256: String,
    /// Its `[layout]`, as the page's `data-y-*` values.
    pub layout: serde_json::Value,
    /// The stylesheet's name among its files.
    pub css_file: String,
    /// Who installed it.
    pub installed_by: Option<UserId>,
    /// When.
    pub installed_at: UnixMs,
    /// Why it may no longer be used, if it was revoked.
    pub revoked: Option<String>,
    /// A warning from the gallery that doesn't stop it being used.
    pub notice: Option<String>,
}

/// A theme to store.
#[derive(Clone, Debug)]
pub struct NewTheme {
    /// Id, version, name and description, from the validated theme.
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    /// `file` or `gallery`.
    pub source: &'static str,
    pub sha256: String,
    /// The original `theme.toml`.
    pub manifest: String,
    pub layout: serde_json::Value,
    pub css_file: String,
    pub installed_by: Option<UserId>,
    /// Every built file, the stylesheet included: (name, content type, bytes).
    pub files: Vec<(String, String, Vec<u8>)>,
}

fn decode(m: themes::Model) -> Installed {
    Installed {
        id: m.id,
        version: m.version,
        name: m.name,
        description: m.description,
        source: m.source,
        sha256: m.sha256,
        layout: m.layout,
        css_file: m.css_file,
        installed_by: m.installed_by.map(Into::into),
        installed_at: m.installed_at,
        revoked: m.revoked,
        notice: m.notice,
    }
}

/// Stores a theme, replacing an installed one with the same id. Pages using it switch to the
/// new version.
///
/// # Errors
/// [`Error::Invalid`] when the id is a built-in theme's, or database errors.
pub async fn install<C: Db>(db: &C, t: NewTheme, now: UnixMs) -> Result<Installed> {
    if THEMES.contains(&t.id.as_str()) {
        return Err(Error::Invalid {
            field: "theme",
            reason: format!(
                "{} is a built-in theme's id; rename the theme's folder",
                t.id
            ),
        });
    }
    if !t.files.iter().any(|(n, _, _)| *n == t.css_file) {
        return Err(Error::Invalid {
            field: "theme",
            reason: "the stylesheet is missing".into(),
        });
    }
    let txn = crate::migrate::begin_write(db).await?;
    theme_files::Entity::delete_many()
        .filter(theme_files::Column::ThemeId.eq(&t.id))
        .exec(&txn)
        .await?;
    themes::Entity::delete_by_id(t.id.clone())
        .exec(&txn)
        .await?;
    let row = themes::ActiveModel {
        id: Set(t.id.clone()),
        version: Set(t.version),
        name: Set(t.name),
        description: Set(t.description),
        source: Set(t.source.to_owned()),
        sha256: Set(t.sha256),
        manifest: Set(t.manifest),
        layout: Set(t.layout),
        css_file: Set(t.css_file),
        installed_by: Set(t.installed_by.map(UserId::uuid)),
        installed_at: Set(now),
        revoked: Set(None),
        notice: Set(None),
    }
    .insert(&txn)
    .await?;
    for (name, content_type, bytes) in t.files {
        theme_files::ActiveModel {
            theme_id: Set(t.id.clone()),
            name: Set(name),
            content_type: Set(content_type),
            bytes: Set(bytes),
        }
        .insert(&txn)
        .await?;
    }
    txn.commit().await?;
    Ok(decode(row))
}

/// Every installed theme, by name.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Installed>> {
    Ok(themes::Entity::find()
        .order_by_asc(themes::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// One installed theme.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: &str) -> Result<Option<Installed>> {
    Ok(themes::Entity::find_by_id(id.to_owned())
        .one(db)
        .await?
        .map(decode))
}

/// A file of an installed theme: (content type, bytes).
///
/// # Errors
/// Database errors.
pub async fn file<C: ConnectionTrait>(
    db: &C,
    id: &str,
    name: &str,
) -> Result<Option<(String, Vec<u8>)>> {
    Ok(
        theme_files::Entity::find_by_id((id.to_owned(), name.to_owned()))
            .one(db)
            .await?
            .map(|f| (f.content_type, f.bytes)),
    )
}

/// Removes an installed theme. Pages using it go back to the default theme. Returns whether
/// it existed.
///
/// # Errors
/// Database errors.
pub async fn delete<C: Db>(db: &C, id: &str, now: UnixMs) -> Result<bool> {
    let txn = crate::migrate::begin_write(db).await?;
    pages::Entity::update_many()
        .col_expr(pages::Column::Theme, Expr::value(THEMES[0]))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Theme.eq(id))
        .exec(&txn)
        .await?;
    let gone = themes::Entity::delete_by_id(id.to_owned())
        .exec(&txn)
        .await?
        .rows_affected
        > 0;
    txn.commit().await?;
    Ok(gone)
}

/// Whether a page may use `id`: a built-in theme, or an installed one that isn't revoked.
///
/// # Errors
/// Database errors.
pub async fn usable<C: ConnectionTrait>(db: &C, id: &str) -> Result<bool> {
    if THEMES.contains(&id) {
        return Ok(true);
    }
    Ok(get(db, id).await?.is_some_and(|t| t.revoked.is_none()))
}

/// Revokes an installed theme: it can't be picked again, and pages using it go back to the
/// default theme. Returns the pages switched.
///
/// # Errors
/// Database errors.
pub async fn revoke<C: Db>(db: &C, id: &str, reason: &str, now: UnixMs) -> Result<u64> {
    let txn = crate::migrate::begin_write(db).await?;
    let moved = pages::Entity::update_many()
        .col_expr(pages::Column::Theme, Expr::value(THEMES[0]))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Theme.eq(id))
        .exec(&txn)
        .await?
        .rows_affected;
    themes::Entity::update_many()
        .col_expr(themes::Column::Revoked, Expr::value(reason))
        .filter(themes::Column::Id.eq(id))
        .exec(&txn)
        .await?;
    txn.commit().await?;
    Ok(moved)
}

/// Sets (or clears) the gallery's warning about an installed theme.
///
/// # Errors
/// Database errors.
pub async fn set_notice<C: ConnectionTrait>(db: &C, id: &str, notice: Option<&str>) -> Result<()> {
    themes::Entity::update_many()
        .col_expr(themes::Column::Notice, Expr::value(notice))
        .filter(themes::Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}
