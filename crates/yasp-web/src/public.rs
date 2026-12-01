//! Public status pages: server-rendered, fast, and complete without JavaScript.
//!
//! - `/`: banner, active incidents, upcoming maintenance, components with 90-day bars and
//!   uptime, and the past 7 days.
//! - `/incidents/{id}`: permalink with the full timeline (incidents and maintenance).
//! - `/history?month=YYYY-MM`: monthly archive.
//! - `/components/{slug}/{yyyy-mm-dd}`: what each bar links to, so the bars work without JS
//!   and on touch screens.
//!
//! Responses carry a strong `ETag` and `Cache-Control: public, max-age=15,
//! stale-while-revalidate=60`. Internal data (monitor names, targets, error messages) never
//! appears here.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};
use serde::Deserialize;
use yasp_db::repo::components::{self, Component};
use yasp_db::repo::incidents::{self, Incident, Phase};
use yasp_db::repo::pages::{self, Page};
use yasp_db::repo::state;
use yasp_engine::{Banner, Breakdown, PartialWeight};
use yasp_model::{ComponentStatus, Impact, IncidentKind, MaintenanceStatus, UnixMs};

use crate::AppState;
use crate::filters;
use crate::i18n;

const CSS: &str = include_str!("../templates/public/style.css");

include!(concat!(env!("OUT_DIR"), "/themes.rs"));

/// A theme's layout options (specification section 5), as the words the templates and the
/// `data-y-*` attributes on the page use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThemeLayout {
    pub(crate) width: &'static str,
    pub(crate) header: &'static str,
    pub(crate) banner: &'static str,
    pub(crate) components: &'static str,
    pub(crate) legend: &'static str,
    pub(crate) footer: &'static str,
    /// Order of the sections under the banner and active incidents.
    pub(crate) sections: [&'static str; 4],
}

impl ThemeLayout {
    pub(crate) const DEFAULT: Self = Self {
        width: "default",
        header: "bar",
        banner: "block",
        components: "rows",
        legend: "bottom",
        footer: "row",
        sections: ["maintenance", "components", "metrics", "recent"],
    };
}

const DAYS: i64 = 90;
const DAY_MS: i64 = 86_400_000;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(index))
        .route("/incidents/{id}", get(incident_page))
        .route("/history", get(history))
        .route("/robots.txt", get(robots))
        .route("/sitemap.xml", get(sitemap))
        .route("/components/{slug}/{date}", get(day))
        .route("/assets/{id}", get(asset))
}

// ------------------------------------------------------------------- view helpers ---

/// Shared layout fields.
pub(crate) struct Layout {
    pub(crate) lang: String,
    pub(crate) page_name: String,
    pub(crate) description: Option<String>,
    pub(crate) updated_iso: String,
    pub(crate) updated_text: String,
    pub(crate) css: &'static str,
    /// The page's theme id, and its stylesheet (empty for the default).
    pub(crate) skin: String,
    pub(crate) skin_css: &'static str,
    /// An installed theme's stylesheet, served as a file (`None` for built-in themes).
    pub(crate) skin_href: Option<String>,
    /// The theme's layout options.
    pub(crate) y: ThemeLayout,
    /// `--brand:#rrggbb` (validated) or empty.
    pub(crate) brand_css: String,
    pub(crate) logo: Option<String>,
    /// Asset version for `/static/…?v=`.
    pub(crate) v: &'static str,
    /// Show the "Get updates" link.
    pub(crate) allow_subscribe: bool,
    /// Private page: no feeds.
    pub(crate) private: bool,
    /// Ask search engines not to index.
    pub(crate) noindex: bool,
    /// Title for search results and link previews.
    pub(crate) seo_title: String,
    /// Absolute base URL of this page, for canonical links and previews.
    pub(crate) base: String,
    /// Path prefix for links on this page (`/p/{slug}` or empty).
    pub(crate) root: String,
    /// Absolute link-preview image URL.
    pub(crate) og_image: Option<String>,
    /// Favicon URL.
    pub(crate) favicon: String,
    /// The page's own CSS (validated not to close the style element).
    pub(crate) custom_css: String,
    /// The page's header and footer HTML, sanitised.
    pub(crate) header_html: Option<String>,
    pub(crate) footer_html: Option<String>,
    /// A demo install: show the "this is a demo" bar.
    pub(crate) demo: bool,
}

/// Admin-written header or footer HTML, cleaned: text, links, lists, images and simple
/// formatting stay; scripts, styles, forms and event handlers go. Images and links must be
/// http(s) (images are further limited by the page's CSP).
pub(crate) fn clean_custom_html(raw: &str) -> String {
    let tags: std::collections::HashSet<&str> = [
        "a", "abbr", "b", "br", "code", "div", "em", "h2", "h3", "h4", "hr", "i", "img", "li",
        "ol", "p", "small", "span", "strong", "sub", "sup", "u", "ul", "nav",
    ]
    .into();
    ammonia::Builder::default()
        .tags(tags)
        .add_generic_attributes(["class", "title"])
        .add_tag_attributes("img", ["src", "alt", "width", "height"])
        .link_rel(Some("noopener nofollow"))
        .url_schemes(["http", "https", "mailto"].into())
        .clean(raw)
        .to_string()
}

fn tz_of(page: &Page) -> TimeZone {
    TimeZone::get(&page.timezone).unwrap_or(TimeZone::UTC)
}

fn zoned(ms: UnixMs, tz: &TimeZone) -> ZonedDateTime {
    Timestamp::from_millisecond(ms)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(tz.clone())
}

fn iso(ms: UnixMs) -> String {
    Timestamp::from_millisecond(ms)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_string()
}

/// "2026-11-20 14:03 UTC" in the page timezone: readable without JavaScript.
fn text(ms: UnixMs, tz: &TimeZone) -> String {
    zoned(ms, tz).strftime("%Y-%m-%d %H:%M %Z").to_string()
}

static PUBLIC_BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Records the public base URL once (from the router's state).
pub(crate) fn set_public_base(base: &str) {
    let _ = PUBLIC_BASE.set(base.trim_end_matches('/').to_owned());
}

/// Whether pages are served over HTTPS (cookies then get `Secure` and `__Host-`).
pub(crate) fn page_base_is_https() -> bool {
    public_base().starts_with("https://")
}

fn public_base() -> &'static str {
    PUBLIC_BASE.get().map_or("", String::as_str)
}

pub(crate) fn layout(page: &Page, now: UnixMs) -> Layout {
    let tz = tz_of(page);
    // Minute precision, like the visible text: within a minute an unchanged page renders
    // byte-identically, so ETags (and 304s) actually work.
    let now = now - now.rem_euclid(60_000);
    // a built-in theme, an installed one, or (when it's gone) the default
    let builtin = yasp_db::repo::pages::THEMES.contains(&page.theme.as_str());
    let installed = (!builtin)
        .then(|| crate::installed::cached(&page.theme))
        .flatten();
    let skin = if builtin || installed.is_some() {
        page.theme.clone()
    } else {
        yasp_db::repo::pages::THEMES[0].to_owned()
    };
    Layout {
        v: crate::assets::VERSION.as_str(),
        allow_subscribe: page.allow_subscribe && !page.private,
        private: page.private,
        noindex: page.private || !page.indexable,
        seo_title: page.seo_title.clone().unwrap_or_else(|| page.name.clone()),
        base: page_base(page),
        root: current()
            .filter(|c| c.page.id == page.id)
            .map(|c| c.root)
            .unwrap_or_default(),
        og_image: page
            .og_asset
            .map(|id| format!("{}/assets/{id}", public_base())),
        favicon: page.favicon_asset.map_or_else(
            || {
                format!(
                    "/static/favicon-operational.svg?v={}",
                    *crate::assets::VERSION
                )
            },
            |id| format!("/assets/{id}"),
        ),
        lang: i18n::current().to_owned(),
        page_name: page.name.clone(),
        description: page.description.clone(),
        updated_iso: iso(now),
        updated_text: text(now, &tz),
        css: CSS,
        skin: skin.clone(),
        skin_css: theme_css(&skin),
        skin_href: installed.as_ref().map(|i| i.href.clone()),
        y: installed.map_or_else(|| theme_layout(&skin), |i| i.y),
        brand_css: page
            .accent
            .as_deref()
            .map(|a| format!("--brand:{a}"))
            .unwrap_or_default(),
        logo: page.logo_asset.map(|id| format!("/assets/{id}")),
        custom_css: page
            .custom_css
            .clone()
            .filter(|c| !c.contains('<'))
            .unwrap_or_default(),
        header_html: page.header_html.as_deref().map(clean_custom_html),
        footer_html: page.footer_html.as_deref().map(clean_custom_html),
        demo: current().is_some_and(|c| c.demo),
    }
}

/// (class, text). The class draws a coloured square next to the words: status is never
/// conveyed by colour alone.
fn status_view(s: ComponentStatus) -> (&'static str, &'static str) {
    match s {
        ComponentStatus::Operational => ("o", i18n::t("Operational")),
        ComponentStatus::DegradedPerformance => ("d", i18n::t("Degraded performance")),
        ComponentStatus::PartialOutage => ("p", i18n::t("Partial outage")),
        ComponentStatus::MajorOutage => ("m", i18n::t("Major outage")),
        ComponentStatus::UnderMaintenance => ("w", i18n::t("Under maintenance")),
    }
}

pub(crate) fn banner_text(b: Banner) -> &'static str {
    match b {
        Banner::Operational => i18n::t("All systems operational"),
        Banner::Maintenance => i18n::t("Under maintenance"),
        Banner::Degraded => i18n::t("Degraded performance"),
        Banner::PartialOutage => i18n::t("Partial outage"),
        Banner::MajorOutage => i18n::t("Major outage"),
    }
}

fn phase_text(p: Phase) -> &'static str {
    use yasp_model::IncidentStatus as I;
    match p {
        Phase::Incident(I::Investigating) => i18n::t("Investigating"),
        Phase::Incident(I::Identified) => i18n::t("Identified"),
        Phase::Incident(I::Monitoring) => i18n::t("Monitoring"),
        Phase::Incident(I::Resolved) => i18n::t("Resolved"),
        Phase::Maintenance(MaintenanceStatus::Scheduled) => i18n::t("Scheduled"),
        Phase::Maintenance(MaintenanceStatus::InProgress) => i18n::t("In progress"),
        Phase::Maintenance(MaintenanceStatus::Verifying) => i18n::t("Verifying"),
        Phase::Maintenance(MaintenanceStatus::Completed) => i18n::t("Completed"),
        Phase::Maintenance(MaintenanceStatus::Cancelled) => i18n::t("Cancelled"),
    }
}

fn status_word(status: &str) -> String {
    let s = status.replace('_', " ");
    let mut c = s.chars();
    c.next()
        .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

/// Markdown to sanitised HTML (a small allowlist, links get `rel=noopener nofollow`).
#[must_use]
/// Markdown as plain text (for calendars).
pub(crate) fn markdown_text(md: &str) -> String {
    yasp_notify::markdown::to_text(md).trim().to_owned()
}

pub fn markdown(md: &str) -> String {
    render_markdown(md, &[])
}

/// [`markdown`] for documents (postmortems): also section headings and rules. A top-level
/// `#` heading becomes a section heading too, since the page has its own title.
pub fn markdown_doc(md: &str) -> String {
    render_markdown(md, &["h2", "h3", "h4", "hr"])
}

fn render_markdown(md: &str, extra: &[&'static str]) -> String {
    let parser = pulldown_cmark::Parser::new_ext(md, pulldown_cmark::Options::ENABLE_STRIKETHROUGH)
        .map(|ev| match ev {
            // `#` is the page title's level; demote to a section heading
            pulldown_cmark::Event::Start(pulldown_cmark::Tag::Heading {
                level: pulldown_cmark::HeadingLevel::H1,
                id,
                classes,
                attrs,
            }) => pulldown_cmark::Event::Start(pulldown_cmark::Tag::Heading {
                level: pulldown_cmark::HeadingLevel::H2,
                id,
                classes,
                attrs,
            }),
            pulldown_cmark::Event::End(pulldown_cmark::TagEnd::Heading(
                pulldown_cmark::HeadingLevel::H1,
            )) => pulldown_cmark::Event::End(pulldown_cmark::TagEnd::Heading(
                pulldown_cmark::HeadingLevel::H2,
            )),
            other => other,
        });
    let mut raw = String::new();
    pulldown_cmark::html::push_html(&mut raw, parser);
    let mut tags: std::collections::HashSet<&str> = [
        "p",
        "a",
        "strong",
        "em",
        "code",
        "pre",
        "ul",
        "ol",
        "li",
        "blockquote",
        "br",
        "del",
    ]
    .into();
    tags.extend(extra);
    ammonia::Builder::default()
        .tags(tags)
        .link_rel(Some("noopener nofollow"))
        .url_schemes(["http", "https", "mailto"].into())
        .clean(&raw)
        .to_string()
}

/// Responds with `html`, a strong ETag, and 304 when the client already has it.
fn cached(req: &HeaderMap, html: String) -> Response {
    let tag = format!(
        "\"{}\"",
        &yasp_crypto::token::sha256_hex(html.as_bytes())[..32]
    );
    let fresh = req
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == tag || t.trim() == "*"));
    let mut res = if fresh {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response()
    };
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&tag) {
        h.insert(header::ETAG, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=15, stale-while-revalidate=60"),
    );
    res
}

fn render(t: &impl Template) -> Result<String, Response> {
    t.render().map_err(crate::auth::internal_error)
}

pub(crate) fn not_found() -> Response {
    crate::pages::page(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing here. <a href=\"/\">Back to the status page</a>.",
    )
}

/// The page a public request is for, and the path prefix its links need (`/p/{slug}`, or
/// nothing for the main page and custom domains).
#[derive(Clone, Debug)]
pub(crate) struct PageCtx {
    pub(crate) page: Page,
    pub(crate) root: String,
    /// A public read-only demo install (`[demo]`): a banner, and no subscriptions.
    pub(crate) demo: bool,
}

tokio::task_local! {
    static CTX: PageCtx;
}

/// The page this request resolved to, if a page route is being served.
pub(crate) fn current() -> Option<PageCtx> {
    CTX.try_with(Clone::clone).ok()
}

/// Resolves the page from the host name (custom domain) or a `/p/{slug}` path, else the
/// main page, and makes it available to the handler.
pub(crate) async fn with_page(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path().to_owned(), |o| o.0.path().to_owned());
    // HTTP/1.1 sends a Host header; HTTP/2 puts the host in the :authority (the URI)
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| {
            req.uri()
                .authority()
                .map(axum::http::uri::Authority::as_str)
        })
        .map(|h| {
            h.rsplit_once(':')
                .map_or(h, |(name, port)| {
                    if port.chars().all(|c| c.is_ascii_digit()) {
                        name
                    } else {
                        h
                    }
                })
                .to_ascii_lowercase()
        });
    let mut ctx = match resolve(&st, host.as_deref(), &path).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !yasp_db::repo::pages::THEMES.contains(&ctx.page.theme.as_str()) {
        crate::installed::load(&st, &ctx.page.theme).await;
    }
    if st.auth.as_ref().is_some_and(|a| a.demo) {
        // visitors could otherwise make the demo email or call any address they like
        ctx.demo = true;
        ctx.page.allow_subscribe = false;
    }
    // the page's language, or the visitor's when the page is set to `auto`
    let auto = ctx.page.language == "auto";
    let lang = if auto {
        i18n::negotiate(
            req.headers()
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
        )
    } else {
        i18n::supported(&ctx.page.language).unwrap_or("en")
    };
    let page_id = ctx.page.id;
    let last = path.rsplit('/').next().unwrap_or("");
    let counted = req.method() == axum::http::Method::GET
        && !path.contains("/assets/")
        && !path.contains("/api/")
        && !last.contains('.');
    let req_headers = counted.then(|| req.headers().clone());
    let mut res = i18n::scope(lang, CTX.scope(ctx, next.run(req))).await;
    // a page someone read: HTML, served fresh or from their cache
    if let Some(h) = req_headers
        && (res.status().is_success() || res.status() == StatusCode::NOT_MODIFIED)
        && (res.status() == StatusCode::NOT_MODIFIED
            || res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("text/html")))
    {
        crate::views::hit(page_id, &h, yasp_db::now_ms());
    }
    if auto {
        res.headers_mut().append(
            header::VARY,
            axum::http::HeaderValue::from_static("accept-language"),
        );
    }
    res
}

async fn resolve(st: &AppState, host: Option<&str>, path: &str) -> Result<PageCtx, Response> {
    let err = crate::auth::internal_error;
    if let Some(h) = host
        && let Some(page) = pages::by_domain(&st.db, h).await.map_err(err)?
    {
        return Ok(PageCtx {
            page,
            root: String::new(),
            demo: false,
        });
    }
    if let Some(rest) = path.strip_prefix("/p/") {
        let slug = rest.split('/').next().unwrap_or_default();
        return match pages::by_slug(&st.db, slug).await.map_err(err)? {
            Some(page) => Ok(PageCtx {
                root: format!("/p/{}", page.slug),
                page,
                demo: false,
            }),
            None => Err(not_found()),
        };
    }
    Ok(PageCtx {
        page: pages::ensure_default(&st.db, yasp_db::now_ms())
            .await
            .map_err(err)?,
        root: String::new(),
        demo: false,
    })
}

/// The absolute address of a page: its custom domain, or the base URL plus `/p/{slug}`.
pub fn page_base(page: &Page) -> String {
    let base = public_base();
    match (&page.custom_domain, page.is_default) {
        (Some(d), _) => {
            let scheme = if base.starts_with("http://") {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{d}")
        }
        (None, true) => base.to_owned(),
        (None, false) => format!("{base}/p/{}", page.slug),
    }
}

/// What a page shows to one viewer: its components, minus those limited to groups the viewer
/// isn't in. `None` from [`members`] means everything (the main page, nothing restricted).
#[derive(Clone, Debug)]
pub(crate) struct Visible {
    ids: std::collections::HashSet<yasp_model::ComponentId>,
    /// Incidents that name no component show here (the main page).
    general: bool,
}

impl Visible {
    pub(crate) fn contains(&self, id: &yasp_model::ComponentId) -> bool {
        self.ids.contains(id)
    }
}

/// A signed-in visitor, for audience-specific components.
#[derive(Clone, Debug, Default)]
pub(crate) struct Viewer {
    admin: bool,
    groups: Vec<String>,
}

impl Viewer {
    /// Whether this viewer may see a component limited to `audience` (empty: everyone).
    pub(crate) fn sees(&self, audience: &[String]) -> bool {
        audience.is_empty() || self.admin || audience.iter().any(|g| self.groups.contains(g))
    }
}

/// The signed-in visitor, if any (dashboard sign-in; groups from the identity provider).
pub(crate) async fn viewer(st: &AppState, headers: &HeaderMap) -> Option<Viewer> {
    let auth = st.auth.as_ref()?;
    let user = crate::auth::session::current_user(st, auth, headers)
        .await
        .ok()??;
    if user.demo {
        return None; // sees what anonymous visitors see
    }
    let groups = yasp_db::repo::users::groups(&st.db, user.user_id)
        .await
        .unwrap_or_default();
    Some(Viewer {
        admin: user.role == yasp_model::Role::Admin,
        groups,
    })
}

/// The components a page shows to anonymous visitors (feeds, APIs, badges, subscribers).
pub(crate) async fn members(st: &AppState, page: &Page) -> yasp_db::Result<Option<Visible>> {
    members_for(st, page, None).await
}

/// The components a page shows to `viewer` (`None`: anonymous).
pub(crate) async fn members_for(
    st: &AppState,
    page: &Page,
    viewer: Option<&Viewer>,
) -> yasp_db::Result<Option<Visible>> {
    let all = components::list(&st.db).await?;
    let hidden: std::collections::HashSet<_> = all
        .iter()
        .filter(|c| !viewer.cloned().unwrap_or_default().sees(&c.def.audience))
        .map(|c| c.id)
        .collect();
    if page.is_default {
        if hidden.is_empty() {
            return Ok(None);
        }
        return Ok(Some(Visible {
            ids: all
                .iter()
                .map(|c| c.id)
                .filter(|c| !hidden.contains(c))
                .collect(),
            general: true,
        }));
    }
    Ok(Some(Visible {
        ids: pages::component_ids(&st.db, page)
            .await?
            .into_iter()
            .filter(|c| !hidden.contains(c))
            .collect(),
        general: false,
    }))
}

/// Whether a page has components some visitors can't see (its responses then depend on who
/// is looking, so they mustn't be shared by caches).
pub(crate) async fn has_restricted(st: &AppState, page: &Page) -> yasp_db::Result<bool> {
    let mine = if page.is_default {
        None
    } else {
        Some(pages::component_ids(&st.db, page).await?)
    };
    Ok(components::list(&st.db)
        .await?
        .iter()
        .any(|c| !c.def.audience.is_empty() && mine.as_ref().is_none_or(|m| m.contains(&c.id))))
}

/// Whether an incident appears on a page: on the main page, those that name no component or
/// a visible one; elsewhere, those that affect one of its (visible) components.
pub(crate) fn shows(members: Option<&Visible>, i: &Incident) -> bool {
    members.is_none_or(|m| {
        (m.general && i.components.is_empty()) || i.components.iter().any(|(c, _)| m.contains(c))
    })
}

pub(crate) async fn load_page(state: &AppState) -> Result<Page, Response> {
    if let Some(c) = current() {
        return Ok(c.page);
    }
    pages::ensure_default(&state.db, yasp_db::now_ms())
        .await
        .map_err(crate::auth::internal_error)
}

// --------------------------------------------------------------------- index page ---

struct DayCell {
    date: String,
    class: &'static str,
    label: String,
    /// Hover card: "Mon 16 Nov 2026".
    long_date: String,
    word: &'static str,
    uptime: String,
    parts: Vec<Part>,
    incidents: Vec<String>,
    /// Inline `background` splitting the bar by time in each status; empty when the day was
    /// one status throughout (the class paints it).
    fill: String,
}

/// The least share of a bar a status gets when it happened at all, so short problems show.
const MIN_SHARE: f64 = 0.12;

/// A day's bar split by time in each status, best at the bottom and worst on top: `background`
/// layers sized to each share. Empty when one status filled the day. Time without data is left
/// out (today's bar covers only the elapsed part of the day).
fn bar_fill(b: &Breakdown) -> String {
    let segs = [
        ("var(--y-status-operational)", b.operational),
        ("var(--y-status-degraded)", b.degraded),
        ("var(--y-status-maintenance)", b.maintenance),
        ("var(--pfill)", b.partial),
        ("var(--y-status-major)", b.major),
    ];
    let total: i64 = segs.iter().map(|(_, ms)| *ms).sum();
    if total <= 0 || segs.iter().filter(|(_, ms)| *ms > 0).count() < 2 {
        return String::new();
    }
    #[allow(clippy::cast_precision_loss)] // shares of a day; precision far beyond a pixel
    let raw = |ms: i64| ms as f64 / total as f64;
    // problems get at least MIN_SHARE each; operational takes what's left
    let mut shares: Vec<f64> = segs
        .iter()
        .enumerate()
        .map(|(i, (_, ms))| match (i, *ms) {
            (_, 0) => 0.0,
            (0, ms) => raw(ms),
            (_, ms) => raw(ms).max(MIN_SHARE),
        })
        .collect();
    let problems: f64 = shares[1..].iter().sum();
    if problems >= 1.0 {
        shares[0] = 0.0;
        for s in &mut shares[1..] {
            *s /= problems;
        }
    } else {
        shares[0] = if b.operational > 0 {
            1.0 - problems
        } else {
            0.0
        };
        let sum: f64 = shares.iter().sum();
        for s in &mut shares {
            *s /= sum;
        }
    }
    let mut bottom = 0.0;
    let mut layers = Vec::new();
    for ((paint, _), share) in segs.iter().zip(shares) {
        if share <= 0.0 {
            continue;
        }
        // background-position y% aligns that point of the layer with the same point of the
        // bar, so a layer `share` tall whose top sits at 1 - bottom - share needs this:
        let y = if share >= 1.0 {
            0.0
        } else {
            ((1.0 - bottom - share) / (1.0 - share) * 100.0).clamp(0.0, 100.0)
        };
        let y = if y < 0.005 { 0.0 } else { y }; // no "-0.00%"
        let image = if paint.starts_with("var(--pfill") {
            (*paint).to_owned()
        } else {
            format!("linear-gradient({paint},{paint})")
        };
        layers.push(format!(
            "{image} 0 {y:.2}%/100% {:.2}% no-repeat",
            share * 100.0
        ));
        bottom += share;
    }
    format!("background:{}", layers.join(","))
}

/// Time a component spent in one non-operational state on a day.
struct Part {
    class: &'static str,
    label: &'static str,
    duration: String,
}

/// "2h 05m", "40m", "under 1m".
fn duration(ms: i64) -> String {
    let m = ms / 60_000;
    match m {
        0 => i18n::t("under 1m").into(),
        1..=59 => format!("{m}m"),
        _ => format!("{}h {:02}m", m / 60, m % 60),
    }
}

struct ComponentRow {
    /// Response time over the last 24 h, when the component shows it.
    latency: Option<Latency>,
    /// Each probe region's status and response, when the component shows them.
    regions: Vec<RegionCell>,
    name: String,
    slug: String,
    description: Option<String>,
    class: &'static str,
    status_text: &'static str,
    uptime: Option<String>,
    days: Vec<DayCell>,
}

/// One probe region under a component: its status and average response.
struct RegionCell {
    label: String,
    /// o up, d degraded, m down, n no data.
    class: &'static str,
    word: &'static str,
    avg: String,
}

/// What the regions strip needs, loaded once per page.
struct RegionData {
    probes: std::collections::HashMap<yasp_model::ProbeId, (String, bool)>,
    states: std::collections::HashMap<
        (yasp_model::MonitorId, yasp_model::ProbeId),
        yasp_model::MonitorState,
    >,
    avg: std::collections::HashMap<(yasp_model::MonitorId, yasp_model::ProbeId), (i64, i64)>,
}

async fn region_data(state: &AppState, now: UnixMs) -> yasp_db::Result<RegionData> {
    let probes = yasp_db::repo::probes::list(&state.db)
        .await?
        .into_iter()
        .filter(|p| p.status == yasp_model::ProbeStatus::Active)
        .map(|p| {
            let online = p.is_local || p.last_seen_at.is_some_and(|t| now - t <= 90_000);
            let label = p
                .location
                .clone()
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| p.name.clone());
            (p.id, (label, online))
        })
        .collect();
    let mut states = std::collections::HashMap::new();
    for (m, p, s, _) in state::all_probe_states(&state.db).await? {
        states.insert((m, p), s);
    }
    let mut avg = std::collections::HashMap::new();
    for r in yasp_db::repo::results::by_probe(&state.db, now - DAY_MS, now).await? {
        avg.insert((r.monitor_id, r.probe_id), (r.ok, r.ok_ms));
    }
    Ok(RegionData {
        probes,
        states,
        avg,
    })
}

/// Per probe across a component's monitors: the worst state and the average response.
async fn regions_of(
    state: &AppState,
    mons: &[yasp_model::MonitorId],
    d: &RegionData,
) -> yasp_db::Result<Vec<RegionCell>> {
    use yasp_model::MonitorState as S;
    let mut acc: std::collections::BTreeMap<String, (u8, i64, i64, bool)> =
        std::collections::BTreeMap::new();
    for m in mons {
        for p in yasp_db::repo::monitors::probes_of(&state.db, *m).await? {
            let Some((label, online)) = d.probes.get(&p) else {
                continue;
            };
            let rank = if *online {
                match d.states.get(&(*m, p)).copied().unwrap_or(S::Unknown) {
                    S::Down => 3,
                    S::Degraded => 2,
                    S::Up => 1,
                    S::Unknown => 0,
                }
            } else {
                0
            };
            let (ok, ms) = d.avg.get(&(*m, p)).copied().unwrap_or((0, 0));
            let e = acc.entry(label.clone()).or_insert((0, 0, 0, false));
            e.0 = e.0.max(rank);
            e.1 += ok;
            e.2 += ms;
            e.3 |= *online;
        }
    }
    Ok(acc
        .into_iter()
        .map(|(label, (rank, ok, ms, online))| {
            let (class, word) = match rank {
                3 => ("m", i18n::t("Major outage")),
                2 => ("d", i18n::t("Degraded")),
                1 => ("o", i18n::t("Operational")),
                _ => ("n", i18n::t("No data")),
            };
            let avg = if online && ok > 0 {
                crate::stats::ms(u32::try_from(ms / ok).ok())
            } else {
                String::new()
            };
            RegionCell {
                label,
                class,
                word,
                avg,
            }
        })
        .collect())
}

/// A component's response-time chart.
struct Latency {
    svg: String,
    cols: Vec<LatCol>,
    avg: String,
    top: String,
}

struct LatCol {
    title: String,
    value: String,
}

const LAT_BUCKETS: i64 = 48;
const LAT_STEP: i64 = 1_800_000;

/// Response time per 30-minute bucket over the last 24 h, averaged over every check
/// (except heartbeats, which have no response time) of the component's monitors.
fn latency_view(
    monitors: &[yasp_model::MonitorId],
    roll: &std::collections::HashMap<yasp_model::MonitorId, Vec<yasp_db::repo::results::Rollup>>,
    from: UnixMs,
    tz: &TimeZone,
) -> Latency {
    let n = usize::try_from(LAT_BUCKETS).unwrap_or(48);
    let (mut sum, mut cnt) = (vec![0i64; n], vec![0i64; n]);
    for m in monitors {
        for r in roll.get(m).into_iter().flatten() {
            if let Ok(i) = usize::try_from(r.bucket)
                && i < n
            {
                sum[i] += r.ok_ms;
                cnt[i] += r.ok;
            }
        }
    }
    let points: Vec<Option<u32>> = (0..n)
        .map(|i| (cnt[i] > 0).then(|| u32::try_from(sum[i] / cnt[i]).unwrap_or(u32::MAX)))
        .collect();
    let (all_sum, all_cnt): (i64, i64) = (sum.iter().sum(), cnt.iter().sum());
    let peak = points.iter().flatten().copied().max().unwrap_or(0);
    let top = crate::stats::nice_max(peak);
    let cols = points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let start = from + i64::try_from(i).unwrap_or(0) * LAT_STEP;
            LatCol {
                title: format!(
                    "{}–{}",
                    i18n::weekday_time(&zoned(start, tz)),
                    zoned(start + LAT_STEP, tz).strftime("%H:%M")
                ),
                value: p.map_or_else(
                    || i18n::t("no data").into(),
                    |v| i18n::tf("{0} average", &[&crate::stats::ms(Some(v))]),
                ),
            }
        })
        .collect();
    Latency {
        svg: crate::stats::area_svg(&points, top),
        cols,
        avg: crate::stats::ms(
            (all_cnt > 0).then(|| u32::try_from(all_sum / all_cnt).unwrap_or(u32::MAX)),
        ),
        top: crate::stats::ms(Some(top)),
    }
}

/// Ungrouped components, or one group with its heading.
struct Section {
    group: Option<GroupHead>,
    rows: Vec<ComponentRow>,
}

struct GroupHead {
    name: String,
    class: &'static str,
    status_text: &'static str,
    /// Rendered open: not collapsed by default, or a member has a problem.
    open: bool,
}

/// Severity order for a group's combined status.
fn severity(s: ComponentStatus) -> u8 {
    match s {
        ComponentStatus::Operational => 0,
        ComponentStatus::UnderMaintenance => 1,
        ComponentStatus::DegradedPerformance => 2,
        ComponentStatus::PartialOutage => 3,
        ComponentStatus::MajorOutage => 4,
    }
}

pub(crate) struct IncidentCard {
    id: String,
    title: String,
    class: &'static str,
    tag_text: &'static str,
    status_text: &'static str,
    when_iso: String,
    when_text: String,
    components: String,
    latest_html: Option<String>,
}

#[derive(Template)]
#[template(path = "public/index.html")]
struct IndexTpl {
    /// Where to sign in to see restricted components (anonymous visitors only).
    sign_in: Option<String>,
    l: Layout,
    banner_class: &'static str,
    banner_text: &'static str,
    active: Vec<IncidentCard>,
    upcoming: Vec<IncidentCard>,
    sections: Vec<Section>,
    component_count: usize,
    recent: Vec<IncidentCard>,
    overall_uptime: Option<String>,
    /// Public metrics, and the range they show (`day`, `week`, `month`).
    metrics: Vec<MetricCard>,
    metric_range: &'static str,
}

/// One public metric's chart.
pub(crate) struct MetricCard {
    name: String,
    /// Latest value with its unit, or a dash.
    current: String,
    avg: String,
    peak: String,
    /// The chart's top value, labelled on the axis.
    top: String,
    svg: String,
    empty: bool,
}

/// A value with the metric's decimals and unit.
fn metric_value(v: f64, decimals: u8, unit: &str) -> String {
    let n = format!("{v:.prec$}", prec = usize::from(decimals));
    match unit {
        "" => n,
        "%" => format!("{n}%"),
        u => format!("{n} {u}"),
    }
}

/// Averages `(at, value)` points into `n` equal buckets over `[from, to)`.
fn metric_buckets(
    points: &[(UnixMs, f64)],
    from: UnixMs,
    to: UnixMs,
    n: usize,
) -> Vec<Option<f64>> {
    let mut sums = vec![(0.0_f64, 0_u32); n];
    let span = (to - from).max(1);
    for (at, v) in points {
        if *at < from || *at >= to {
            continue;
        }
        let i = usize::try_from((at - from) * i64::try_from(n).unwrap_or(1) / span)
            .unwrap_or(0)
            .min(n - 1);
        sums[i].0 += v;
        sums[i].1 += 1;
    }
    sums.into_iter()
        .map(|(s, c)| (c > 0).then(|| s / f64::from(c)))
        .collect()
}

/// A filled line for a metric: buckets drawn between 0 (or the lowest negative value) and
/// `top`; gaps break the line.
fn metric_svg(points: &[Option<f64>], low: f64, top: f64) -> String {
    use std::fmt::Write as _;
    let n = points.len().max(1);
    let range = (top - low).max(f64::EPSILON);
    let mut svg = format!(
        r#"<svg viewBox="0 0 {n} 40" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    let mut run: Vec<(f64, f64)> = Vec::new();
    let flush = |run: &mut Vec<(f64, f64)>, svg: &mut String| {
        if let (Some(first), Some(last)) = (run.first(), run.last()) {
            let line: String = run.iter().map(|(x, y)| format!("{x:.1},{y:.2} ")).collect();
            let _ = write!(
                svg,
                r#"<polygon class="la" points="{:.1},40 {line}{:.1},40"/><polyline class="ll" points="{}"/>"#,
                first.0 - 0.5,
                last.0 + 0.5,
                line.trim_end()
            );
        }
        run.clear();
    };
    for (i, p) in points.iter().enumerate() {
        match p {
            #[allow(clippy::cast_precision_loss)]
            Some(v) => run.push((
                i as f64 + 0.5,
                39.0 - ((v - low) / range).clamp(0.0, 1.0) * 37.0,
            )),
            None => flush(&mut run, &mut svg),
        }
    }
    flush(&mut run, &mut svg);
    svg.push_str("</svg>");
    svg
}

/// A round number at or above `v`, for the chart's top.
fn nice_top(v: f64) -> f64 {
    if v <= 0.0 {
        return 1.0;
    }
    let mag = 10f64.powf(v.log10().floor());
    [1.0, 2.0, 2.5, 5.0, 10.0]
        .iter()
        .map(|m| m * mag)
        .find(|t| *t >= v)
        .unwrap_or(10.0 * mag)
}

/// The page's metrics over the chosen range.
async fn metric_cards(
    st: &AppState,
    page: &Page,
    range: &str,
    now: UnixMs,
) -> yasp_db::Result<Vec<MetricCard>> {
    use yasp_db::repo::metrics::{self, Source};
    let list = metrics::list(&st.db, page.id).await?;
    if list.is_empty() {
        return Ok(Vec::new());
    }
    let (span, n) = match range {
        "week" => (7 * DAY_MS, 168),
        "month" => (30 * DAY_MS, 120),
        _ => (DAY_MS, 96),
    };
    let step = span / i64::try_from(n).unwrap_or(96);
    let to = now - now.rem_euclid(step) + step;
    let from = to - span;
    let needs_rollup = list.iter().any(|m| matches!(m.source, Source::Monitor(_)));
    let roll = if needs_rollup {
        yasp_db::repo::results::rollup(&st.db, from, to, step).await?
    } else {
        Vec::new()
    };
    let mut out = Vec::with_capacity(list.len());
    for m in list {
        let (buckets, latest) = match m.source {
            Source::Push => {
                let pts = metrics::points(&st.db, m.id, from, to).await?;
                let latest = pts.last().map(|p| p.1);
                (metric_buckets(&pts, from, to, n), latest)
            }
            Source::Monitor(mid) => {
                let mut b = vec![None; n];
                for r in roll.iter().filter(|r| r.monitor_id == mid && r.ok > 0) {
                    if let Some(slot) = usize::try_from(r.bucket).ok().and_then(|i| b.get_mut(i)) {
                        #[allow(clippy::cast_precision_loss)]
                        let avg = r.ok_ms as f64 / r.ok as f64;
                        *slot = Some(avg);
                    }
                }
                let latest = b.iter().rev().find_map(|v| *v);
                (b, latest)
            }
        };
        let vals: Vec<f64> = buckets.iter().flatten().copied().collect();
        let empty = vals.is_empty();
        #[allow(clippy::cast_precision_loss)]
        let avg = (!empty).then(|| vals.iter().sum::<f64>() / vals.len() as f64);
        let peak = vals
            .iter()
            .copied()
            .fold(None, |a: Option<f64>, v| Some(a.map_or(v, |a| a.max(v))));
        let low = vals.iter().copied().fold(0.0_f64, f64::min);
        let top = nice_top(peak.unwrap_or(0.0).max(0.0));
        let fmt = |v: Option<f64>| {
            v.map_or_else(|| "–".to_owned(), |v| metric_value(v, m.decimals, &m.unit))
        };
        out.push(MetricCard {
            current: fmt(latest),
            avg: fmt(avg),
            peak: fmt(peak),
            top: metric_value(top, 0, &m.unit),
            svg: metric_svg(&buckets, low, top),
            empty,
            name: m.name,
        });
    }
    Ok(out)
}

/// `[start, end)` of each of the last `n` days in `tz`, oldest first, with the date.
fn day_windows(now: UnixMs, tz: &TimeZone, n: i64) -> Vec<(Date, UnixMs, UnixMs)> {
    let today = zoned(now, tz).date();
    (0..n)
        .rev()
        .filter_map(|i| {
            let d = today.checked_sub(jiff::Span::new().days(i)).ok()?;
            let start = d.to_zoned_datetime(tz.clone()).ok()?.start_of_day().ok()?;
            let end = d
                .tomorrow()
                .ok()?
                .to_zoned_datetime(tz.clone())
                .ok()?
                .start_of_day()
                .ok()?;
            Some((
                d,
                start.timestamp().as_millisecond(),
                end.timestamp().as_millisecond(),
            ))
        })
        .collect()
}

fn yyyymmdd(d: Date) -> u32 {
    u32::try_from(i32::from(d.year()) * 10_000 + i32::from(d.month()) * 100 + i32::from(d.day()))
        .unwrap_or(0)
}

async fn component_row(
    state: &AppState,
    c: &Component,
    windows: &[(Date, UnixMs, UnixMs)],
    window_incidents: &[Incident],
    now: UnixMs,
) -> yasp_db::Result<(ComponentRow, Breakdown)> {
    let from = windows.first().map_or(now - DAYS * DAY_MS, |w| w.1);
    let intervals = state::component_intervals(&state.db, c.id, from, now).await?;
    let current = state::load_component_status(&state.db, c.id)
        .await?
        .map_or(ComponentStatus::Operational, |s| s.status);
    let mut total = Breakdown::default();
    let days = windows
        .iter()
        .map(|(d, start, end)| {
            let date = d.to_string();
            let long_date = i18n::long_date(*d);
            let hidden = c.def.visible_from_day.is_some_and(|v| yyyymmdd(*d) < v);
            let b = if hidden {
                Breakdown::default()
            } else {
                Breakdown::of(&intervals, *start, *end, now)
            };
            total += b;
            let up = b.uptime(PartialWeight::DEFAULT);
            let incidents: Vec<String> = window_incidents
                .iter()
                .filter(|i| i.components.iter().any(|(id, _)| *id == c.id))
                .filter(|i| {
                    let s0 = i.started_at.or(i.scheduled_start).unwrap_or(i.created_at);
                    let e0 = i.resolved_at.or(i.scheduled_end).unwrap_or(now);
                    s0 < *end && e0 > *start
                })
                .take(3)
                .map(|i| i.title.clone())
                .collect();
            let parts: Vec<Part> = [
                ("d", i18n::t("Degraded"), b.degraded),
                ("p", i18n::t("Partial outage"), b.partial),
                ("m", i18n::t("Major outage"), b.major),
                ("w", i18n::t("Maintenance"), b.maintenance),
            ]
            .into_iter()
            .filter(|(_, _, ms)| *ms > 0)
            .map(|(class, label, ms)| Part {
                class,
                label,
                duration: duration(ms),
            })
            .collect();
            let (class, word) = match b.worst() {
                None => ("n", i18n::t("No data")),
                Some(s) => status_view(s),
            };
            let mut label = format!("{date}: {word}");
            if let Some(u) = up {
                label.push_str(&format!(", {}", i18n::tf("{0} uptime", &[&u.to_string()])));
            }
            for t in &incidents {
                label.push_str(&format!(", {}", i18n::tf("incident: {0}", &[t])));
            }
            DayCell {
                date,
                class,
                label,
                long_date,
                word,
                uptime: up.map(|u| u.to_string()).unwrap_or_default(),
                parts,
                incidents,
                fill: if hidden { String::new() } else { bar_fill(&b) },
            }
        })
        .collect();
    let (class, status_text) = status_view(current);
    let row = ComponentRow {
        latency: None,
        regions: Vec::new(),
        name: c.def.name.clone(),
        slug: c.def.slug.clone(),
        description: c.def.description.clone(),
        class,
        status_text,
        uptime: c
            .def
            .show_uptime
            .then(|| total.uptime(PartialWeight::DEFAULT))
            .flatten()
            .map(|u| u.to_string()),
        days,
    };
    Ok((row, total))
}

pub(crate) async fn card(
    state: &AppState,
    i: &Incident,
    tz: &TimeZone,
    all: &[Component],
) -> yasp_db::Result<IncidentCard> {
    let updates = incidents::updates(&state.db, i.id).await?;
    let latest = updates.last();
    let names: Vec<&str> = i
        .components
        .iter()
        .filter_map(|(id, _)| {
            all.iter()
                .find(|c| c.id == *id)
                .map(|c| c.def.name.as_str())
        })
        .collect();
    let when = match (i.kind, i.phase) {
        (IncidentKind::Maintenance, Phase::Maintenance(MaintenanceStatus::Scheduled)) => {
            i.scheduled_start.unwrap_or(i.created_at)
        }
        _ => latest.map_or(i.created_at, |u| u.display_at),
    };
    Ok(IncidentCard {
        id: i.id.to_string(),
        title: i.title.clone(),
        class: match (i.kind, i.impact) {
            (IncidentKind::Maintenance, _) => "maint",
            (_, Impact::Critical) => "critical",
            (_, Impact::Major) => "major",
            (_, Impact::Minor) => "minor",
            (_, Impact::None) => "",
        },
        tag_text: match (i.kind, i.impact) {
            (IncidentKind::Maintenance, _) => i18n::t("Maintenance"),
            (_, Impact::Critical) => i18n::t("Critical"),
            (_, Impact::Major) => i18n::t("Major"),
            (_, Impact::Minor) => i18n::t("Minor"),
            (_, Impact::None) => "",
        },
        status_text: phase_text(i.phase),
        when_iso: iso(when),
        when_text: text(when, tz),
        components: names.join(", "),
        latest_html: latest.map(|u| markdown(&u.body_md)),
    })
}

/// The viewer, when the page has components only some visitors can see (otherwise who is
/// looking doesn't matter, and nothing is looked up), and whether that's the case.
async fn who(state: &AppState, page: &Page, headers: &HeaderMap) -> (Option<Viewer>, bool) {
    if !has_restricted(state, page).await.unwrap_or(false) {
        return (None, false);
    }
    (viewer(state, headers).await, true)
}

/// Marks a response that depends on who's looking: a signed-in viewer's page is never stored
/// by shared caches, and anonymous copies vary by cookie.
fn per_viewer(mut res: Response, signed_in: bool, restricted: bool) -> Response {
    if !restricted {
        return res;
    }
    let h = res.headers_mut();
    h.insert(header::VARY, HeaderValue::from_static("Cookie"));
    if signed_in {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        h.remove(header::ETAG);
    }
    res
}

#[derive(Deserialize)]
pub(crate) struct IndexQuery {
    /// Preview another theme (`?look=glass`), for the theme picker; never cached.
    look: Option<String>,
    /// The range public metrics show: `day` (default), `week` or `month`.
    metrics: Option<String>,
}

pub(crate) async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IndexQuery>,
) -> Response {
    let mut page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut preview = q.look;
    if let Some(l) = preview.clone()
        && !yasp_db::repo::pages::THEMES.contains(&l.as_str())
        && crate::installed::load(&state, &l).await.is_none()
    {
        preview = None;
    }
    if let Some(l) = &preview {
        page.theme.clone_from(l);
    }
    let (viewer, restricted) = who(&state, &page, &headers).await;
    let range: &'static str = match q.metrics.as_deref() {
        Some("week") => "week",
        Some("month") => "month",
        _ => "day",
    };
    let built = async {
        let mut t = build_index(&state, &page, viewer.as_ref(), restricted).await?;
        t.metrics = metric_cards(&state, &page, range, yasp_db::now_ms()).await?;
        t.metric_range = range;
        Ok::<_, yasp_db::Error>(t)
    };
    match built.await {
        Ok(t) => match render(&t) {
            Ok(html) if preview.is_some() => {
                let mut r = cached(&headers, html);
                r.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                );
                r.headers_mut().remove(header::ETAG);
                // the dashboard's theme picker shows previews in a frame on this server
                r.headers_mut().insert(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(
                        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                         img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; \
                         base-uri 'none'; form-action 'self'",
                    ),
                );
                r
            }
            Ok(html) => per_viewer(cached(&headers, html), viewer.is_some(), restricted),
            Err(r) => r,
        },
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn build_index(
    state: &AppState,
    page: &Page,
    viewer: Option<&Viewer>,
    restricted: bool,
) -> yasp_db::Result<IndexTpl> {
    // anonymous visitors to a page with restricted components are told they can sign in
    let sign_in = (restricted && viewer.is_none() && state.auth.is_some()).then(|| {
        let back = format!("{}/", current().map(|c| c.root).unwrap_or_default());
        format!(
            "/admin/login?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("return_to", &back)
                .finish()
        )
    });
    let now = yasp_db::now_ms();
    let tz = tz_of(page);
    let windows = day_windows(now, &tz, DAYS);
    let mut all = components::list(&state.db).await?;
    let mem = members_for(state, page, viewer).await?;
    if let Some(m) = &mem {
        all.retain(|c| m.contains(&c.id));
    }
    let lay = yasp_db::repo::groups::layout(&state.db, page.id).await?;
    yasp_db::repo::groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
    let mut rows = Vec::with_capacity(all.len());
    let mut statuses = Vec::with_capacity(all.len());
    let lat_from = now - LAT_BUCKETS * LAT_STEP;
    let mut roll: std::collections::HashMap<
        yasp_model::MonitorId,
        Vec<yasp_db::repo::results::Rollup>,
    > = std::collections::HashMap::new();
    let mut heartbeats = std::collections::HashSet::new();
    if all.iter().any(|c| c.def.show_response_time) {
        for r in yasp_db::repo::results::rollup(&state.db, lat_from, now, LAT_STEP).await? {
            roll.entry(r.monitor_id).or_default().push(r);
        }
        for m in yasp_db::repo::monitors::list(&state.db).await? {
            if m.def.kind.is_push() {
                heartbeats.insert(m.id);
            }
        }
    }
    let groups = yasp_db::repo::groups::list(&state.db, page.id).await?;
    let mut overall = Breakdown::default();
    let window_start = windows.first().map_or(now - DAYS * DAY_MS, |w| w.1);
    let mut window_incidents = incidents::between(&state.db, window_start, now).await?;
    window_incidents.retain(|i| shows(mem.as_ref(), i));
    let region_data = if all.iter().any(|c| c.def.show_regions) {
        Some(region_data(state, now).await?)
    } else {
        None
    };
    for c in &all {
        let (mut row, b) = component_row(state, c, &windows, &window_incidents, now).await?;
        if let (true, Some(d)) = (c.def.show_regions, &region_data) {
            let mons: Vec<_> = components::monitors_of(&state.db, c.id)
                .await?
                .into_iter()
                .map(|(m, _)| m)
                .filter(|m| !heartbeats.contains(m))
                .collect();
            row.regions = regions_of(state, &mons, d).await?;
        }
        if c.def.show_response_time {
            let mons: Vec<_> = components::monitors_of(&state.db, c.id)
                .await?
                .into_iter()
                .map(|(m, _)| m)
                .filter(|m| !heartbeats.contains(m))
                .collect();
            if !mons.is_empty() {
                row.latency = Some(latency_view(&mons, &roll, lat_from, &tz));
            }
        }
        if c.def.show_uptime {
            overall += b;
        }
        let st = state::load_component_status(&state.db, c.id)
            .await?
            .map_or(ComponentStatus::Operational, |s| s.status);
        statuses.push(st);
        rows.push((c.id, st, row));
    }
    let component_count = rows.len();
    // sections follow the page's one order: runs of ungrouped components and groups,
    // interleaved; groups without visible members are left out
    let ids: Vec<_> = all.iter().map(|c| c.id).collect();
    let mut by_id: std::collections::HashMap<_, _> = rows
        .into_iter()
        .map(|(id, st, row)| (id, (st, row)))
        .collect();
    let mut sections: Vec<Section> = Vec::new();
    for item in yasp_db::repo::groups::arrange(&groups, &ids, &lay) {
        match item {
            yasp_db::repo::groups::Placed::Component(id) => {
                let Some((_, row)) = by_id.remove(&id) else {
                    continue;
                };
                match sections.last_mut() {
                    Some(Section { group: None, rows }) => rows.push(row),
                    _ => sections.push(Section {
                        group: None,
                        rows: vec![row],
                    }),
                }
            }
            yasp_db::repo::groups::Placed::Group(gid, members) => {
                let Some(g) = groups.iter().find(|g| g.id == gid) else {
                    continue;
                };
                let mut head = GroupHead {
                    name: g.name.clone(),
                    class: "o",
                    status_text: i18n::t("Operational"),
                    open: !g.collapsed,
                };
                let mut worst = 0;
                let mut rows = Vec::new();
                for id in members {
                    let Some((st, row)) = by_id.remove(&id) else {
                        continue;
                    };
                    if severity(st) >= worst {
                        worst = severity(st);
                        (head.class, head.status_text) = status_view(st);
                    }
                    if st != ComponentStatus::Operational {
                        head.open = true;
                    }
                    rows.push(row);
                }
                if !rows.is_empty() {
                    sections.push(Section {
                        group: Some(head),
                        rows,
                    });
                }
            }
        }
    }
    let mut open = incidents::open(&state.db).await?;
    open.retain(|i| shows(mem.as_ref(), i));
    let in_progress = open.iter().any(|i| {
        matches!(
            i.phase,
            Phase::Maintenance(MaintenanceStatus::InProgress | MaintenanceStatus::Verifying)
        )
    });
    let impacts: Vec<Impact> = open
        .iter()
        .filter(|i| i.kind == IncidentKind::Incident)
        .map(|i| i.impact)
        .collect();
    let banner = Banner::compute(&statuses, in_progress, &impacts);

    let mut active = Vec::new();
    let mut upcoming = Vec::new();
    for i in &open {
        let c = card(state, i, &tz, &all).await?;
        if i.kind == IncidentKind::Incident {
            active.push(c)
        } else {
            upcoming.push(c)
        }
    }
    let mut recent = Vec::new();
    for i in incidents::between(&state.db, now - 7 * DAY_MS, now)
        .await?
        .into_iter()
        .filter(|i| shows(mem.as_ref(), i))
    {
        if i.phase.is_over() {
            recent.push(card(state, &i, &tz, &all).await?);
        }
    }
    let mut l = layout(page, now);
    // the logo's square is the status light: the default favicon follows the banner
    if page.favicon_asset.is_none() {
        let square = match banner {
            Banner::Operational => "operational",
            Banner::Degraded => "degraded",
            Banner::Maintenance => "maintenance",
            Banner::PartialOutage | Banner::MajorOutage => "outage",
        };
        l.favicon = format!("/static/favicon-{square}.svg?v={}", *crate::assets::VERSION);
    }
    Ok(IndexTpl {
        sign_in,
        l,
        banner_class: banner.as_str(),
        banner_text: banner_text(banner),
        active,
        upcoming,
        sections,
        component_count,
        recent,
        overall_uptime: overall
            .uptime(PartialWeight::DEFAULT)
            .map(|u| u.to_string()),
        metrics: Vec::new(),
        metric_range: "day",
    })
}

// ---------------------------------------------------------------- incident page ---

struct UpdateView {
    status_text: String,
    when_iso: String,
    when_text: String,
    edited: bool,
    html: String,
}

#[derive(Template)]
#[template(path = "public/incident.html")]
struct IncidentTpl {
    l: Layout,
    title: String,
    class: &'static str,
    tag_text: &'static str,
    kind_text: &'static str,
    status_text: &'static str,
    components: String,
    schedule: Option<String>,
    updates: Vec<UpdateView>,
    /// A published postmortem: (HTML, published, ISO time).
    postmortem: Option<(String, String, String)>,
}

async fn incident_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::Id { id }): Path<crate::params::Id>,
) -> Response {
    let Ok(id) = id.parse() else {
        return not_found();
    };
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (viewer, restricted) = who(&state, &page, &headers).await;
    let result: yasp_db::Result<Option<IncidentTpl>> = async {
        let mem = members_for(&state, &page, viewer.as_ref()).await?;
        let Some(i) = incidents::get(&state.db, id)
            .await?
            .filter(|i| i.published_at.is_some() && shows(mem.as_ref(), i))
        else {
            return Ok(None);
        };
        let tz = tz_of(&page);
        let all = components::list(&state.db).await?;
        // only components this viewer may see are named
        let all: Vec<_> = all
            .into_iter()
            .filter(|c| mem.as_ref().is_none_or(|m| m.contains(&c.id)))
            .collect();
        let c = card(&state, &i, &tz, &all).await?;
        let mut updates: Vec<UpdateView> = incidents::updates(&state.db, i.id)
            .await?
            .into_iter()
            .map(|u| UpdateView {
                status_text: i18n::tr(&status_word(&u.status)).to_owned(),
                when_iso: iso(u.display_at),
                when_text: text(u.display_at, &tz),
                edited: u.edited_at.is_some(),
                html: markdown(&u.body_md),
            })
            .collect();
        updates.reverse(); // newest first
        let schedule = match (i.scheduled_start, i.scheduled_end) {
            (Some(s), Some(e)) => Some(format!("{} – {}", text(s, &tz), text(e, &tz))),
            _ => None,
        };
        let postmortem = yasp_db::repo::postmortems::get(&state.db, i.id)
            .await?
            .and_then(|p| {
                Some((
                    markdown_doc(&p.body_md),
                    text(p.published_at?, &tz),
                    iso(p.published_at?),
                ))
            });
        Ok(Some(IncidentTpl {
            postmortem,
            l: layout(&page, yasp_db::now_ms()),
            title: i.title.clone(),
            class: c.class,
            tag_text: c.tag_text,
            kind_text: if i.kind == IncidentKind::Incident {
                i18n::t("Incident")
            } else {
                i18n::t("Maintenance")
            },
            status_text: phase_text(i.phase),
            components: c.components,
            schedule,
            updates,
        }))
    }
    .await;
    match result {
        Ok(Some(t)) => match render(&t) {
            Ok(html) => per_viewer(cached(&headers, html), viewer.is_some(), restricted),
            Err(r) => r,
        },
        Ok(None) => not_found(),
        Err(e) => crate::auth::internal_error(e),
    }
}

// ------------------------------------------------------------------- history page ---

#[derive(Template)]
#[template(path = "public/history.html")]
struct HistoryTpl {
    l: Layout,
    month_text: String,
    prev: String,
    next: Option<String>,
    incidents: Vec<IncidentCard>,
}

#[derive(Deserialize)]
struct MonthQuery {
    month: Option<String>,
}

async fn history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<MonthQuery>,
) -> Response {
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (viewer, restricted) = who(&state, &page, &headers).await;
    let tz = tz_of(&page);
    let now = yasp_db::now_ms();
    let this_month = zoned(now, &tz).date().first_of_month();
    let month = match q.month.as_deref() {
        None => this_month,
        Some(m) => match format!("{m}-01").parse::<Date>() {
            Ok(d) if d <= this_month => d,
            _ => return not_found(),
        },
    };
    let result: yasp_db::Result<HistoryTpl> = async {
        let start = month
            .to_zoned_datetime(tz.clone())
            .map(|z| z.timestamp().as_millisecond())
            .unwrap_or(0);
        let next_month = month
            .checked_add(jiff::Span::new().months(1))
            .unwrap_or(month);
        let end = next_month
            .to_zoned_datetime(tz.clone())
            .map(|z| z.timestamp().as_millisecond())
            .unwrap_or(now);
        let all = components::list(&state.db).await?;
        let mem = members_for(&state, &page, viewer.as_ref()).await?;
        // only components this viewer may see are named
        let all: Vec<_> = all
            .into_iter()
            .filter(|c| mem.as_ref().is_none_or(|m| m.contains(&c.id)))
            .collect();
        let mut cards = Vec::new();
        for i in incidents::between(&state.db, start, end)
            .await?
            .into_iter()
            .filter(|i| shows(mem.as_ref(), i))
        {
            cards.push(card(&state, &i, &tz, &all).await?);
        }
        let prev = month
            .checked_sub(jiff::Span::new().months(1))
            .unwrap_or(month);
        Ok(HistoryTpl {
            l: layout(&page, now),
            month_text: i18n::month_year(month),
            prev: prev.strftime("%Y-%m").to_string(),
            next: (next_month <= this_month).then(|| next_month.strftime("%Y-%m").to_string()),
            incidents: cards,
        })
    }
    .await;
    match result {
        Ok(t) => match render(&t) {
            Ok(html) => per_viewer(cached(&headers, html), viewer.is_some(), restricted),
            Err(r) => r,
        },
        Err(e) => crate::auth::internal_error(e),
    }
}

// ---------------------------------------------------------------------- day page ---

struct SpanView {
    class: &'static str,
    status_text: &'static str,
    from: String,
    to: String,
}

#[derive(Template)]
#[template(path = "public/day.html")]
struct DayTpl {
    l: Layout,
    component: String,
    date: String,
    uptime: Option<String>,
    spans: Vec<SpanView>,
    incidents: Vec<IncidentCard>,
}

async fn day(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(crate::params::SlugDate { slug, date }): Path<crate::params::SlugDate>,
) -> Response {
    let Ok(d) = date.parse::<Date>() else {
        return not_found();
    };
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (viewer, restricted) = who(&state, &page, &headers).await;
    let tz = tz_of(&page);
    let now = yasp_db::now_ms();
    let result: yasp_db::Result<Option<DayTpl>> = async {
        let all = components::list(&state.db).await?;
        let mem = members_for(&state, &page, viewer.as_ref()).await?;
        let Some(c) = all
            .iter()
            .find(|c| c.def.slug == slug && mem.as_ref().is_none_or(|m| m.contains(&c.id)))
        else {
            return Ok(None);
        };
        let (Ok(start), Ok(end)) = (
            d.to_zoned_datetime(tz.clone()),
            d.tomorrow().and_then(|t| t.to_zoned_datetime(tz.clone())),
        ) else {
            return Ok(None);
        };
        let (start, end) = (
            start.timestamp().as_millisecond(),
            end.timestamp().as_millisecond(),
        );
        if start > now || c.def.visible_from_day.is_some_and(|v| yyyymmdd(d) < v) {
            return Ok(None);
        }
        let intervals = state::component_intervals(&state.db, c.id, start, end).await?;
        let b = Breakdown::of(&intervals, start, end, now);
        let fmt = |ms: UnixMs| zoned(ms, &tz).strftime("%H:%M %Z").to_string();
        let spans = intervals
            .iter()
            .filter_map(|iv| {
                let (class, word) = status_view(iv.status?);
                Some(SpanView {
                    class,
                    status_text: word,
                    from: fmt(iv.start.max(start)),
                    to: fmt(iv.end.unwrap_or(now).min(end).min(now)),
                })
            })
            .collect();
        let mut cards = Vec::new();
        for i in incidents::between(&state.db, start, end).await? {
            if i.components.iter().any(|(id, _)| *id == c.id) {
                cards.push(card(&state, &i, &tz, &all).await?);
            }
        }
        Ok(Some(DayTpl {
            l: layout(&page, now),
            component: c.def.name.clone(),
            date: d.to_string(),
            uptime: c
                .def
                .show_uptime
                .then(|| b.uptime(PartialWeight::DEFAULT))
                .flatten()
                .map(|u| u.to_string()),
            spans,
            incidents: cards,
        }))
    }
    .await;
    match result {
        Ok(Some(t)) => match render(&t) {
            Ok(html) => per_viewer(cached(&headers, html), viewer.is_some(), restricted),
            Err(r) => r,
        },
        Ok(None) => not_found(),
        Err(e) => crate::auth::internal_error(e),
    }
}

/// Uploaded images. Each upload gets a new id, so they're cached forever. SVGs are served
/// sandboxed so a malicious upload can't run script on the page's origin.
async fn asset(
    State(state): State<AppState>,
    Path(crate::params::Id { id }): Path<crate::params::Id>,
) -> Response {
    let Ok(id) = id.parse() else {
        return not_found();
    };
    match yasp_db::repo::assets::get(&state.db, id).await {
        Ok(Some(a)) => {
            let mut res = (StatusCode::OK, a.bytes).into_response();
            let h = res.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&a.content_type) {
                h.insert(header::CONTENT_TYPE, v);
            }
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            if a.content_type == "image/svg+xml" {
                h.insert(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(
                        "sandbox; default-src 'none'; style-src 'unsafe-inline'",
                    ),
                );
            }
            res
        }
        Ok(None) => not_found(),
        Err(e) => crate::auth::internal_error(e),
    }
}

/// `robots.txt`: everything allowed with a sitemap, or nothing when the page is hidden
/// from search engines (or private).
async fn robots(State(state): State<AppState>) -> Response {
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body = if page.private || !page.indexable {
        "User-agent: *\nDisallow: /\n".to_owned()
    } else {
        format!(
            "User-agent: *\nDisallow: /admin\nDisallow: /s/\nAllow: /\nSitemap: {}/sitemap.xml\n",
            public_base()
        )
    };
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

/// `sitemap.xml`: the page, its history and the last 90 days of incident permalinks.
async fn sitemap(State(state): State<AppState>) -> Response {
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if page.private || !page.indexable {
        return not_found();
    }
    let now = yasp_db::now_ms();
    let base = page_base(&page);
    let mut urls = vec![format!("{base}/"), format!("{base}/history")];
    let mem = members(&state, &page).await.ok().flatten();
    if let Ok(mut list) = incidents::between(&state.db, now - DAYS * DAY_MS, now).await {
        list.retain(|i| shows(mem.as_ref(), i));
        urls.extend(list.iter().map(|i| format!("{base}/incidents/{}", i.id)));
    }
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for u in urls {
        xml.push_str(&format!(
            "<url><loc>{}</loc></url>\n",
            u.replace('&', "&amp;")
        ));
    }
    xml.push_str("</urlset>\n");
    (
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        xml,
    )
        .into_response()
}

#[cfg(test)]
mod bar_tests {
    use super::*;

    const H: i64 = 3_600_000;

    #[test]
    fn bars_split_by_time_with_problems_on_top() {
        let one = Breakdown {
            operational: 24 * H,
            ..Breakdown::default()
        };
        assert_eq!(bar_fill(&one), "", "one status: the class paints it");
        let day = Breakdown {
            operational: 19 * H,
            degraded: 5 * H,
            ..Breakdown::default()
        };
        // 5 of 24 hours slow: green 79.17% at the bottom, yellow 20.83% on top
        assert_eq!(
            bar_fill(&day),
            "background:linear-gradient(var(--y-status-operational),var(--y-status-operational)) 0 100.00%/100% 79.17% no-repeat,linear-gradient(var(--y-status-degraded),var(--y-status-degraded)) 0 0.00%/100% 20.83% no-repeat"
        );
        let blip = Breakdown {
            operational: 24 * H - 300_000,
            major: 300_000,
            ..Breakdown::default()
        };
        assert!(
            bar_fill(&blip).contains("var(--y-status-major)) 0 0.00%/100% 12.00%"),
            "a five-minute outage still shows: {}",
            bar_fill(&blip)
        );
        let partial = Breakdown {
            operational: 12 * H,
            partial: 12 * H,
            ..Breakdown::default()
        };
        assert!(bar_fill(&partial).contains("var(--pfill) 0 0.00%/100% 50.00%"));
    }
}

#[cfg(test)]
mod layout_tests {
    use askama::Template;

    use super::*;

    fn layout(y: ThemeLayout) -> Layout {
        Layout {
            lang: "en".into(),
            page_name: "Acme status".into(),
            description: None,
            updated_iso: String::new(),
            updated_text: String::new(),
            css: "",
            skin: "brutalist".into(),
            skin_css: "",
            skin_href: None,
            y,
            brand_css: String::new(),
            logo: None,
            v: "1",
            allow_subscribe: true,
            private: false,
            noindex: false,
            seo_title: "Acme status".into(),
            base: "https://status.example".into(),
            root: String::new(),
            og_image: None,
            favicon: String::new(),
            custom_css: String::new(),
            header_html: None,
            footer_html: None,
            demo: false,
        }
    }

    fn card(title: &str) -> IncidentCard {
        IncidentCard {
            id: title.to_lowercase(),
            title: title.into(),
            class: "maint",
            tag_text: "Maintenance",
            status_text: "Scheduled",
            when_iso: String::new(),
            when_text: String::new(),
            components: String::new(),
            latest_html: None,
        }
    }

    fn render(y: ThemeLayout) -> String {
        IndexTpl {
            sign_in: None,
            l: layout(y),
            banner_class: "operational",
            banner_text: "All systems operational",
            active: Vec::new(),
            upcoming: vec![card("Upcoming window")],
            sections: Vec::new(),
            component_count: 0,
            recent: vec![card("Last week's outage")],
            overall_uptime: None,
            metrics: Vec::new(),
            metric_range: "day",
        }
        .render()
        .expect("render")
    }

    fn at(html: &str, needle: &str) -> usize {
        html.find(needle)
            .unwrap_or_else(|| panic!("`{needle}` not in the page"))
    }

    #[test]
    fn built_in_themes_have_a_layout_for_every_section() {
        let original = [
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
        for id in yasp_db::repo::pages::THEMES {
            let l = theme_layout(id);
            let mut s = l.sections;
            s.sort_unstable();
            assert_eq!(
                s,
                ["components", "maintenance", "metrics", "recent"],
                "{id}"
            );
            // the themes from before layout options keep the layout they were designed for
            if original.contains(id) {
                assert_eq!(l, ThemeLayout::DEFAULT, "{id}");
            }
        }
        assert!(yasp_db::repo::pages::THEMES.len() >= 19);
    }

    #[test]
    fn options_reach_the_page_as_attributes() {
        let y = ThemeLayout {
            width: "wide",
            header: "centered",
            banner: "card",
            components: "grid",
            legend: "top",
            footer: "stacked",
            ..ThemeLayout::DEFAULT
        };
        let html = render(y);
        for attr in [
            "data-y-width=\"wide\"",
            "data-y-header=\"centered\"",
            "data-y-banner=\"card\"",
            "data-y-components=\"grid\"",
            "data-y-legend=\"top\"",
            "data-y-footer=\"stacked\"",
        ] {
            assert!(html.contains(attr), "{attr}");
        }
        let html = render(ThemeLayout::DEFAULT);
        assert!(
            html.contains("data-y-width=\"default\"") && html.contains("data-y-banner=\"block\"")
        );
    }

    #[test]
    fn sections_follow_the_theme_order() {
        let html = render(ThemeLayout::DEFAULT);
        assert!(
            at(&html, "id=\"h-maint\"") < at(&html, "id=\"h-comp\"")
                && at(&html, "id=\"h-comp\"") < at(&html, "id=\"h-recent\"")
        );
        let html = render(ThemeLayout {
            sections: ["recent", "metrics", "components", "maintenance"],
            ..ThemeLayout::DEFAULT
        });
        assert!(
            at(&html, "id=\"h-recent\"") < at(&html, "id=\"h-comp\"")
                && at(&html, "id=\"h-comp\"") < at(&html, "id=\"h-maint\"")
        );
        // every section appears exactly once, whatever the order
        for id in ["h-maint", "h-comp", "h-recent"] {
            assert_eq!(html.matches(&format!("id=\"{id}\"")).count(), 1, "{id}");
        }
    }

    #[test]
    fn legend_goes_above_or_below_the_components() {
        let below = render(ThemeLayout::DEFAULT);
        assert!(at(&below, "No components yet.") < at(&below, "class=\"legend"));
        let above = render(ThemeLayout {
            legend: "top",
            ..ThemeLayout::DEFAULT
        });
        assert!(at(&above, "class=\"legend") < at(&above, "No components yet."));
        assert_eq!(above.matches("class=\"legend").count(), 1);
    }

    #[test]
    fn minimal_header_moves_its_links_to_the_footer() {
        let bar = render(ThemeLayout::DEFAULT);
        assert!(bar.contains("class=\"y-nav\""));
        assert!(at(&bar, "data-theme-cycle") < at(&bar, "<footer"));
        let minimal = render(ThemeLayout {
            header: "minimal",
            ..ThemeLayout::DEFAULT
        });
        assert!(!minimal.contains("class=\"y-nav\""));
        let footer = &minimal[at(&minimal, "<footer")..];
        assert!(
            footer.contains("data-theme-cycle"),
            "the light/dark switch stays reachable"
        );
        assert!(footer.contains("/subscribe"), "so does Get updates");
        assert!(footer.contains("/history") && footer.contains("/feed.rss"));
    }
}
