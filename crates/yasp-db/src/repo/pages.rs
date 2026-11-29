//! Status pages. v0.1 has a single default page showing every component; multiple pages,
//! custom domains and branding arrive in v0.4.

use sea_orm::sea_query::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use yasp_model::{PageId, UnixMs};

use super::validate_name;
use crate::entity::pages;
use crate::{Error, Result};

/// A status page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Id.
    pub id: PageId,
    /// Slug.
    pub slug: String,
    /// Public name, shown as the page title.
    pub name: String,
    /// Public description.
    pub description: Option<String>,
    /// IANA timezone that splits the daily bars (default UTC).
    pub timezone: String,
    /// Language tag.
    pub language: String,
    /// Seconds subscriber notifications are held before sending.
    pub hold_seconds: u32,
    /// Brand accent colour, `#rrggbb`.
    pub accent: Option<String>,
    /// Logo asset id.
    pub logo_asset: Option<uuid::Uuid>,
    /// Visitors may subscribe to updates.
    pub allow_subscribe: bool,
    /// Only signed-in dashboard users may see the page.
    pub private: bool,
    /// Search engines may index the page.
    pub indexable: bool,
    /// Title in search results and link previews (defaults to the name).
    pub seo_title: Option<String>,
    /// Browser tab icon asset.
    pub favicon_asset: Option<uuid::Uuid>,
    /// Link-preview image asset.
    pub og_asset: Option<uuid::Uuid>,
    /// The main page (shows every component; served at `/`).
    pub is_default: bool,
    /// Its own host name, e.g. `status.acme.com`.
    pub custom_domain: Option<String>,
    /// Identity-provider groups that may see it when private (empty: anyone who can sign in).
    pub allowed_groups: Vec<String>,
    /// Visual theme of the public page (`brutalist`, `minimal`, `glass`…).
    pub theme: String,
}

/// The themes a page can use, by id. The first is the default.
pub const THEMES: &[&str] = &[
    "brutalist",
    "minimal",
    "constructivism",
    "glass",
    "neumorphism",
    "clay",
    "skeuomorphism",
    "material",
    "bento",
];

/// Accepts `#rgb`/`#rrggbb` only, so the value is safe to put in CSS.
#[must_use]
pub fn valid_accent(s: &str) -> bool {
    let h = s.strip_prefix('#').unwrap_or("");
    matches!(h.len(), 3 | 6) && h.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode(m: pages::Model) -> Page {
    let accent = m
        .branding
        .get("accent")
        .and_then(|v| v.as_str())
        .filter(|a| valid_accent(a))
        .map(str::to_owned);
    let seo_title = m
        .branding
        .get("seo_title")
        .and_then(|v| v.as_str())
        .filter(|t| !t.trim().is_empty())
        .map(str::to_owned);
    Page {
        accent,
        seo_title,
        indexable: m.robots != "noindex",
        favicon_asset: m.favicon_asset,
        og_asset: m.og_asset,
        is_default: m.is_default,
        custom_domain: m.custom_domain.clone(),
        allowed_groups: serde_json::from_value(m.allowed_groups.clone()).unwrap_or_default(),
        allow_subscribe: m.allow_subscribe,
        private: m.visibility == "private",
        logo_asset: m.logo_asset,
        id: m.id.into(),
        slug: m.slug,
        name: m.name,
        description: m.description,
        timezone: m.timezone,
        language: m.language,
        theme: if THEMES.contains(&m.theme.as_str()) {
            m.theme.clone()
        } else {
            THEMES[0].to_owned()
        },
        hold_seconds: u32::try_from(m.hold_seconds).unwrap_or(30),
    }
}

/// The default page, if one exists.
///
/// # Errors
/// Database errors.
pub async fn default_page<C: ConnectionTrait>(db: &C) -> Result<Option<Page>> {
    Ok(pages::Entity::find()
        .filter(pages::Column::IsDefault.eq(true))
        .one(db)
        .await?
        .map(decode))
}

/// Returns the default page, creating "Status" (UTC, English) on first start.
///
/// # Errors
/// Database errors.
pub async fn ensure_default<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<Page> {
    if let Some(p) = default_page(db).await? {
        return Ok(p);
    }
    let m = pages::ActiveModel {
        id: Set(PageId::new().uuid()),
        slug: Set("status".into()),
        name: Set("Status".into()),
        description: Set(None),
        custom_domain: Set(None),
        is_default: Set(true),
        visibility: Set("public".into()),
        allowed_groups: Set(serde_json::json!([])),
        language: Set("en".into()),
        timezone: Set("UTC".into()),
        theme: Set("brutalist".into()),
        branding: Set(serde_json::json!({})),
        branding_draft: Set(None),
        robots: Set("index".into()),
        email_from: Set(None),
        reply_to: Set(None),
        footer_links: Set(serde_json::json!([])),
        custom_css: Set(None),
        logo_asset: Set(None),
        favicon_asset: Set(None),
        og_asset: Set(None),
        hold_seconds: Set(30),
        created_at: Set(now),
        updated_at: Set(now),
        allow_subscribe: Set(true),
    };
    match m.insert(db).await {
        Ok(row) => Ok(decode(row)),
        // another instance created it at the same moment
        Err(e) if e.sql_err().is_some() => default_page(db).await?.ok_or(Error::NotFound("page")),
        Err(e) => Err(e.into()),
    }
}

/// Edits the page's name, description and timezone.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update_basics<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    name: &str,
    description: Option<&str>,
    timezone: &str,
    now: UnixMs,
) -> Result<()> {
    validate_name(name)?;
    if jiff::tz::TimeZone::get(timezone).is_err() {
        return Err(Error::Invalid {
            field: "timezone",
            reason: format!("unknown timezone {timezone:?}"),
        });
    }
    let res = pages::Entity::update_many()
        .col_expr(pages::Column::Name, Expr::value(name))
        .col_expr(
            pages::Column::Description,
            Expr::value(description.map(str::to_owned)),
        )
        .col_expr(pages::Column::Timezone, Expr::value(timezone))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("page"));
    }
    Ok(())
}

/// Sets the brand accent (`None` clears it) and, when `logo` is `Some`, the logo asset
/// (`Some(None)` removes it).
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update_branding<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    accent: Option<&str>,
    logo: Option<Option<uuid::Uuid>>,
    now: UnixMs,
) -> Result<()> {
    if let Some(a) = accent
        && !valid_accent(a)
    {
        return Err(Error::Invalid {
            field: "accent",
            reason: "use a colour like #1f6feb".into(),
        });
    }
    let mut branding = pages::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(|m| m.branding)
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    branding["accent"] = serde_json::json!(accent);
    let mut q = pages::Entity::update_many()
        .col_expr(pages::Column::Branding, Expr::value(branding))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now));
    if let Some(l) = logo {
        q = q.col_expr(pages::Column::LogoAsset, Expr::value(l));
    }
    let res = q.filter(pages::Column::Id.eq(id.uuid())).exec(db).await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("page"));
    }
    Ok(())
}

/// Longest hold before subscriber notifications go out.
pub const MAX_HOLD_SECONDS: u32 = 120;

/// Edits who can see the page and how subscriptions work.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update_access<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    private: bool,
    allow_subscribe: bool,
    hold_seconds: u32,
    now: UnixMs,
) -> Result<()> {
    if hold_seconds > MAX_HOLD_SECONDS {
        return Err(Error::Invalid {
            field: "hold_seconds",
            reason: format!("at most {MAX_HOLD_SECONDS} seconds"),
        });
    }
    let res = pages::Entity::update_many()
        .col_expr(
            pages::Column::Visibility,
            Expr::value(if private { "private" } else { "public" }),
        )
        .col_expr(pages::Column::AllowSubscribe, Expr::value(allow_subscribe))
        .col_expr(
            pages::Column::HoldSeconds,
            Expr::value(i32::try_from(hold_seconds).unwrap_or(30)),
        )
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("page"));
    }
    Ok(())
}

/// One page by id.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, id: PageId) -> Result<Option<Page>> {
    Ok(pages::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(decode))
}

/// Which page image an upload replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Image {
    /// Browser tab icon.
    Favicon,
    /// Link-preview image (Open Graph).
    Social,
}

/// Sets or removes (`None`) the favicon or link-preview image. Returns the replaced asset.
///
/// # Errors
/// [`Error::NotFound`] or database errors.
pub async fn set_image<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    which: Image,
    asset: Option<uuid::Uuid>,
    now: UnixMs,
) -> Result<Option<uuid::Uuid>> {
    let Some(m) = pages::Entity::find_by_id(id.uuid()).one(db).await? else {
        return Err(Error::NotFound("page"));
    };
    let (col, old) = match which {
        Image::Favicon => (pages::Column::FaviconAsset, m.favicon_asset),
        Image::Social => (pages::Column::OgAsset, m.og_asset),
    };
    pages::Entity::update_many()
        .col_expr(col, Expr::value(asset))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(old)
}

/// Sets whether search engines may index the page and its title in results.
/// Sets a page's visual theme.
///
/// # Errors
/// [`Error::Invalid`] for an unknown theme, [`Error::NotFound`] or database errors.
pub async fn set_theme<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    theme: &str,
    now: UnixMs,
) -> Result<()> {
    if !THEMES.contains(&theme) {
        return Err(Error::Invalid {
            field: "theme",
            reason: "pick one of the themes".into(),
        });
    }
    let res = pages::Entity::update_many()
        .col_expr(pages::Column::Theme, Expr::value(theme))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("page"));
    }
    Ok(())
}

///
/// # Errors
/// [`Error::Invalid`] (title too long), [`Error::NotFound`] or database errors.
pub async fn update_seo<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    indexable: bool,
    seo_title: Option<&str>,
    now: UnixMs,
) -> Result<()> {
    if seo_title.is_some_and(|t| t.chars().count() > 120) {
        return Err(Error::Invalid {
            field: "seo_title",
            reason: "keep it under 120 characters".into(),
        });
    }
    let Some(m) = pages::Entity::find_by_id(id.uuid()).one(db).await? else {
        return Err(Error::NotFound("page"));
    };
    let mut branding = if m.branding.is_object() {
        m.branding
    } else {
        serde_json::json!({})
    };
    branding["seo_title"] = serde_json::json!(seo_title.map(str::trim).filter(|t| !t.is_empty()));
    pages::Entity::update_many()
        .col_expr(
            pages::Column::Robots,
            Expr::value(if indexable { "index" } else { "noindex" }),
        )
        .col_expr(pages::Column::Branding, Expr::value(branding))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

// ------------------------------------------------------------------ several pages ---

/// Every page, the main one first.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Page>> {
    use sea_orm::QueryOrder;
    Ok(pages::Entity::find()
        .order_by_desc(pages::Column::IsDefault)
        .order_by_asc(pages::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// The page with this slug.
///
/// # Errors
/// Database errors.
pub async fn by_slug<C: ConnectionTrait>(db: &C, slug: &str) -> Result<Option<Page>> {
    Ok(pages::Entity::find()
        .filter(pages::Column::Slug.eq(slug))
        .one(db)
        .await?
        .map(decode))
}

/// The page served on this host name.
///
/// # Errors
/// Database errors.
pub async fn by_domain<C: ConnectionTrait>(db: &C, host: &str) -> Result<Option<Page>> {
    Ok(pages::Entity::find()
        .filter(pages::Column::CustomDomain.eq(host.to_ascii_lowercase()))
        .one(db)
        .await?
        .map(decode))
}

/// Adds a page (with the main page's timezone and language).
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] (slug taken) or database errors.
pub async fn create<C: ConnectionTrait>(
    db: &C,
    name: &str,
    slug: &str,
    now: UnixMs,
) -> Result<Page> {
    validate_name(name)?;
    super::validate_slug(slug)?;
    if slug == "p" || slug == "admin" {
        return Err(Error::Invalid {
            field: "slug",
            reason: "that ID is reserved".into(),
        });
    }
    let main = ensure_default(db, now).await?;
    let m = pages::ActiveModel {
        id: Set(PageId::new().uuid()),
        slug: Set(slug.to_owned()),
        name: Set(name.trim().to_owned()),
        description: Set(None),
        custom_domain: Set(None),
        is_default: Set(false),
        visibility: Set("public".into()),
        allowed_groups: Set(serde_json::json!([])),
        language: Set(main.language),
        timezone: Set(main.timezone),
        theme: Set(main.theme),
        branding: Set(serde_json::json!({})),
        branding_draft: Set(None),
        robots: Set("index".into()),
        email_from: Set(None),
        reply_to: Set(None),
        footer_links: Set(serde_json::json!([])),
        custom_css: Set(None),
        logo_asset: Set(None),
        favicon_asset: Set(None),
        og_asset: Set(None),
        hold_seconds: Set(30),
        created_at: Set(now),
        updated_at: Set(now),
        allow_subscribe: Set(true),
    };
    let row = m
        .insert(db)
        .await
        .map_err(crate::conflict(&format!("a page with the ID {slug:?}")))?;
    Ok(decode(row))
}

/// Deletes a page (never the main one). Its subscribers go with it.
///
/// # Errors
/// [`Error::Invalid`] for the main page, or database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: PageId) -> Result<bool> {
    let Some(p) = get(db, id).await? else {
        return Ok(false);
    };
    if p.is_default {
        return Err(Error::Invalid {
            field: "page",
            reason: "the main page can't be deleted".into(),
        });
    }
    Ok(pages::Entity::delete_by_id(id.uuid())
        .exec(db)
        .await?
        .rows_affected
        > 0)
}

/// Sets a page's slug and custom domain (`None` removes it).
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] or database errors.
pub async fn update_address<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    slug: &str,
    domain: Option<&str>,
    now: UnixMs,
) -> Result<()> {
    super::validate_slug(slug)?;
    let domain = domain
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    if let Some(d) = &domain {
        let ok = d.len() <= 253
            && d.contains('.')
            && d.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !l.starts_with('-')
                    && !l.ends_with('-')
            });
        if !ok {
            return Err(Error::Invalid {
                field: "custom_domain",
                reason: "a host name like status.example.com".into(),
            });
        }
    }
    pages::Entity::update_many()
        .col_expr(pages::Column::Slug, Expr::value(slug))
        .col_expr(pages::Column::CustomDomain, Expr::value(domain))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await
        .map_err(crate::conflict("that ID or domain"))?;
    Ok(())
}

/// Sets a page's language: a language tag (`de`, `pt-BR`) or `auto` (each visitor's).
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn set_language<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    language: &str,
    now: UnixMs,
) -> Result<()> {
    let ok = !language.is_empty()
        && language.len() <= 16
        && language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !ok {
        return Err(Error::Invalid {
            field: "language",
            reason: "a language like en, de or pt-BR, or auto".into(),
        });
    }
    pages::Entity::update_many()
        .col_expr(pages::Column::Language, Expr::value(language))
        .col_expr(pages::Column::UpdatedAt, Expr::value(now))
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// Sets the groups allowed to see a private page.
///
/// # Errors
/// Database errors.
pub async fn set_allowed_groups<C: ConnectionTrait>(
    db: &C,
    id: PageId,
    groups: &[String],
) -> Result<()> {
    pages::Entity::update_many()
        .col_expr(
            pages::Column::AllowedGroups,
            Expr::value(serde_json::json!(groups)),
        )
        .filter(pages::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// The components a page shows: every component on the main page, the chosen ones elsewhere.
///
/// # Errors
/// Database errors.
pub async fn component_ids<C: ConnectionTrait>(
    db: &C,
    page: &Page,
) -> Result<Vec<yasp_model::ComponentId>> {
    if page.is_default {
        return Ok(super::components::list(db)
            .await?
            .into_iter()
            .map(|c| c.id)
            .collect());
    }
    Ok(super::groups::layout(db, page.id)
        .await?
        .into_keys()
        .collect())
}

/// Chooses which components a (non-main) page shows, keeping order and groups of those
/// that stay.
///
/// # Errors
/// Database errors.
pub async fn set_components<C: super::Db>(
    db: &C,
    page: PageId,
    ids: &[yasp_model::ComponentId],
) -> Result<()> {
    use crate::entity::page_components as pc;
    let txn = sea_orm::TransactionTrait::begin(db).await?;
    let keep: Vec<uuid::Uuid> = ids.iter().map(|c| c.uuid()).collect();
    pc::Entity::delete_many()
        .filter(pc::Column::PageId.eq(page.uuid()))
        .filter(pc::Column::ComponentId.is_not_in(keep.clone()))
        .exec(&txn)
        .await?;
    let have: std::collections::HashSet<uuid::Uuid> = pc::Entity::find()
        .filter(pc::Column::PageId.eq(page.uuid()))
        .all(&txn)
        .await?
        .into_iter()
        .map(|r| r.component_id)
        .collect();
    for (n, c) in keep.iter().enumerate() {
        if !have.contains(c) {
            pc::Entity::insert(pc::ActiveModel {
                page_id: Set(page.uuid()),
                component_id: Set(*c),
                group_id: Set(None),
                position: Set(10_000 + i32::try_from(n).unwrap_or(0)),
            })
            .exec_without_returning(&txn)
            .await?;
        }
    }
    txn.commit().await?;
    Ok(())
}
