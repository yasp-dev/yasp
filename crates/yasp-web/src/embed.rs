//! Status badges and embeds, for putting a page's status somewhere else:
//!
//! - `/badge.svg`: the page's overall status, as a small SVG for READMEs and wikis.
//! - `/components/{slug}/badge.svg` and `/components/{slug}/uptime.svg`: one component's
//!   status, or its 90-day uptime (when the component shows uptime).
//! - `/embed`: a compact status card made to sit in an `<iframe>` on another site.
//! - `/embed.js`: a script for other sites that shows a small notice while an incident or
//!   maintenance is under way, and nothing otherwise. It reads the public Statuspage API.
//!
//! All of them work per page (`/p/{slug}/…` and custom domains), show only public data, and
//! 404 on private pages. Badges use the status colours and nothing else.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use yasp_db::repo::components::{self, Component};
use yasp_db::repo::incidents::{self, Phase};
use yasp_db::repo::pages::Page;
use yasp_db::repo::state;
use yasp_engine::{Banner, Breakdown, PartialWeight};
use yasp_model::{ComponentStatus, IncidentKind, MaintenanceStatus};

use crate::AppState;
use crate::filters;
use crate::i18n;

const DAY_MS: i64 = 86_400_000;
const EMBED_JS: &str = include_str!("../templates/public/embed.js");

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/badge.svg", get(page_badge))
        .route("/components/{slug}/badge.svg", get(component_badge))
        .route("/components/{slug}/uptime.svg", get(uptime_badge))
        .route("/embed", get(embed_page))
        .route("/embed.js", get(embed_script))
}

/// How a badge's value is painted: one of the status colours, or partial outage's hatching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fill {
    Operational,
    Degraded,
    Partial,
    Major,
    Maintenance,
    NoData,
}

impl Fill {
    const fn of(s: ComponentStatus) -> Self {
        match s {
            ComponentStatus::Operational => Self::Operational,
            ComponentStatus::DegradedPerformance => Self::Degraded,
            ComponentStatus::PartialOutage => Self::Partial,
            ComponentStatus::MajorOutage => Self::Major,
            ComponentStatus::UnderMaintenance => Self::Maintenance,
        }
    }

    const fn of_banner(b: Banner) -> Self {
        match b {
            Banner::Operational => Self::Operational,
            Banner::Degraded => Self::Degraded,
            Banner::PartialOutage => Self::Partial,
            Banner::MajorOutage => Self::Major,
            Banner::Maintenance => Self::Maintenance,
        }
    }

    /// The design system's status colours (as on the status page).
    const fn colour(self) -> &'static str {
        match self {
            Self::Operational => "#18C964",
            Self::Degraded => "#FFC400",
            Self::Partial | Self::Major => "#FF3B1F",
            Self::Maintenance => "#3D76FF",
            Self::NoData => "#C9C8C0",
        }
    }

    /// The class the status page uses for this status (`o`, `d`, `p`, `m`, `w`, `n`).
    const fn class(self) -> &'static str {
        match self {
            Self::Operational => "o",
            Self::Degraded => "d",
            Self::Partial => "p",
            Self::Major => "m",
            Self::Maintenance => "w",
            Self::NoData => "n",
        }
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// At most `max` characters, with an ellipsis when cut.
fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}

/// A two-part badge: the label on ink, the value on its status colour. Text is monospace at
/// 11 px (6.6 px per character), with `textLength` so any fallback font fits the box.
pub(crate) fn badge_svg(label: &str, value: &str, fill: Fill) -> String {
    const CH: f32 = 6.6;
    const PAD: f32 = 7.0;
    let (label, value) = (clip(label, 48), clip(value, 32));
    #[allow(clippy::cast_precision_loss)] // badge text is short
    let width = |s: &str| (s.chars().count() as f32 * CH).ceil();
    let (lt, vt) = (width(&label), width(&value));
    let (lw, vw) = (lt + 2.0 * PAD, vt + 2.0 * PAD);
    let total = lw + vw;
    let (le, ve) = (xml_escape(&label), xml_escape(&value));
    let paint = if fill == Fill::Partial {
        "url(#h)"
    } else {
        fill.colour()
    };
    // on hatching, a halo in the status colour keeps the ink text legible
    let halo = if fill == Fill::Partial {
        r##" stroke="#FF3B1F" stroke-width="3" paint-order="stroke""##
    } else {
        ""
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" viewBox="0 0 {total} 20" role="img" aria-label="{le}: {ve}"><title>{le}: {ve}</title><defs><pattern id="h" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="#FF3B1F"/><rect x="5" width="2" height="7" fill="#161616"/></pattern></defs><rect width="{lw}" height="20" fill="#161616"/><rect x="{lw}" width="{vw}" height="20" fill="{paint}"/><g font-family="'IBM Plex Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="11" font-weight="600"><text x="{PAD}" y="14" fill="#F6F5F0" textLength="{lt}" lengthAdjust="spacingAndGlyphs">{le}</text><text x="{vx}" y="14" fill="#161616" textLength="{vt}" lengthAdjust="spacingAndGlyphs"{halo}>{ve}</text></g></svg>"##,
        vx = lw + PAD,
    )
}

fn svg_response(svg: String) -> Response {
    let mut r = svg.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    // READMEs proxy and cache images; keep them short-lived so the badge stays current
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, s-maxage=60"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
    );
    r
}

/// The page, unless it's private (badges and embeds are public by nature).
async fn public_page(st: &AppState) -> Result<Page, Response> {
    let page = crate::public::load_page(st).await?;
    if page.private {
        return Err(crate::public_not_found());
    }
    Ok(page)
}

/// The components a page shows.
async fn page_components(st: &AppState, page: &Page) -> yasp_db::Result<Vec<Component>> {
    let mut all = components::list(&st.db).await?;
    if let Some(m) = crate::public::members(st, page).await? {
        all.retain(|c| m.contains(&c.id));
    }
    let lay = yasp_db::repo::groups::layout(&st.db, page.id).await?;
    yasp_db::repo::groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
    Ok(all)
}

/// A page's banner, computed as on the page itself.
async fn page_banner(st: &AppState, page: &Page, comps: &[Component]) -> yasp_db::Result<Banner> {
    let mut statuses = Vec::new();
    for c in comps {
        statuses.push(current_status(st, c).await?);
    }
    let mem = crate::public::members(st, page).await?;
    let open: Vec<_> = incidents::open(&st.db)
        .await?
        .into_iter()
        .filter(|i| crate::public::shows(mem.as_ref(), i))
        .collect();
    let maint = open.iter().any(|i| {
        matches!(
            i.phase,
            Phase::Maintenance(MaintenanceStatus::InProgress | MaintenanceStatus::Verifying)
        )
    });
    let impacts: Vec<_> = open
        .iter()
        .filter(|i| i.kind == IncidentKind::Incident)
        .map(|i| i.impact)
        .collect();
    Ok(Banner::compute(&statuses, maint, &impacts))
}

async fn current_status(st: &AppState, c: &Component) -> yasp_db::Result<ComponentStatus> {
    Ok(state::load_component_status(&st.db, c.id)
        .await?
        .map_or(ComponentStatus::Operational, |s| s.status))
}

/// The word the status page uses for a component status.
fn status_word(s: ComponentStatus) -> &'static str {
    match s {
        ComponentStatus::Operational => i18n::t("Operational"),
        ComponentStatus::DegradedPerformance => i18n::t("Degraded performance"),
        ComponentStatus::PartialOutage => i18n::t("Partial outage"),
        ComponentStatus::MajorOutage => i18n::t("Major outage"),
        ComponentStatus::UnderMaintenance => i18n::t("Under maintenance"),
    }
}

fn banner_status(b: Banner) -> ComponentStatus {
    match b {
        Banner::Operational => ComponentStatus::Operational,
        Banner::Degraded => ComponentStatus::DegradedPerformance,
        Banner::PartialOutage => ComponentStatus::PartialOutage,
        Banner::MajorOutage => ComponentStatus::MajorOutage,
        Banner::Maintenance => ComponentStatus::UnderMaintenance,
    }
}

#[derive(Deserialize)]
struct BadgeQuery {
    /// Overrides the label (the page or component name).
    label: Option<String>,
}

async fn page_badge(State(st): State<AppState>, Query(q): Query<BadgeQuery>) -> Response {
    let page = match public_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let built = async {
        let comps = page_components(&st, &page).await?;
        page_banner(&st, &page, &comps).await
    }
    .await;
    match built {
        Ok(b) => svg_response(badge_svg(
            q.label.as_deref().unwrap_or(&page.name),
            status_word(banner_status(b)),
            Fill::of_banner(b),
        )),
        Err(e) => crate::auth::internal_error(e),
    }
}

/// A component on this page, by slug.
async fn find_component(st: &AppState, page: &Page, slug: &str) -> Result<Component, Response> {
    let comps = page_components(st, page)
        .await
        .map_err(crate::auth::internal_error)?;
    comps
        .into_iter()
        .find(|c| c.def.slug == slug)
        .ok_or_else(crate::public_not_found)
}

async fn component_badge(
    State(st): State<AppState>,
    Path(crate::params::Slug { slug }): Path<crate::params::Slug>,
    Query(q): Query<BadgeQuery>,
) -> Response {
    let page = match public_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let c = match find_component(&st, &page, &slug).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match current_status(&st, &c).await {
        Ok(s) => svg_response(badge_svg(
            q.label.as_deref().unwrap_or(&c.def.name),
            status_word(s),
            Fill::of(s),
        )),
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn uptime_badge(
    State(st): State<AppState>,
    Path(crate::params::Slug { slug }): Path<crate::params::Slug>,
    Query(q): Query<BadgeQuery>,
) -> Response {
    let page = match public_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let c = match find_component(&st, &page, &slug).await {
        Ok(c) if c.def.show_uptime => c,
        Ok(_) => return crate::public_not_found(),
        Err(r) => return r,
    };
    let now = yasp_db::now_ms();
    let from = now - 90 * DAY_MS;
    let intervals = match state::component_intervals(&st.db, c.id, from, now).await {
        Ok(i) => i,
        Err(e) => return crate::auth::internal_error(e),
    };
    let uptime = Breakdown::of(&intervals, from, now, now).uptime(PartialWeight::DEFAULT);
    let (value, fill) = match uptime {
        None => (i18n::t("No data").to_owned(), Fill::NoData),
        Some(u) => {
            let fill = match u.hundredths() {
                9_990.. => Fill::Operational,
                9_900.. => Fill::Degraded,
                _ => Fill::Major,
            };
            (i18n::tf("{0} uptime", &[&u.to_string()]), fill)
        }
    };
    svg_response(badge_svg(
        q.label.as_deref().unwrap_or(&c.def.name),
        &value,
        fill,
    ))
}

#[derive(Deserialize)]
struct EmbedQuery {
    /// `light` or `dark`; otherwise the viewer's system setting.
    theme: Option<String>,
    /// List the components under the overall status.
    components: Option<String>,
}

struct EmbedRow {
    name: String,
    class: &'static str,
    word: &'static str,
}

#[derive(Template)]
#[template(path = "public/embed.html")]
struct EmbedTpl {
    lang: &'static str,
    theme: &'static str,
    page_name: String,
    page_url: String,
    class: &'static str,
    headline: &'static str,
    rows: Vec<EmbedRow>,
}

async fn embed_page(State(st): State<AppState>, Query(q): Query<EmbedQuery>) -> Response {
    let page = match public_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let built: yasp_db::Result<EmbedTpl> = async {
        let comps = page_components(&st, &page).await?;
        let banner = page_banner(&st, &page, &comps).await?;
        let with_rows = q
            .components
            .as_deref()
            .is_some_and(|v| v != "0" && v != "false");
        let mut rows = Vec::new();
        if with_rows {
            for c in comps.iter().take(30) {
                let s = current_status(&st, c).await?;
                rows.push(EmbedRow {
                    name: c.def.name.clone(),
                    class: Fill::of(s).class(),
                    word: status_word(s),
                });
            }
        }
        Ok(EmbedTpl {
            lang: i18n::current(),
            theme: match q.theme.as_deref() {
                Some("light") => "light",
                Some("dark") => "dark",
                _ => "",
            },
            page_name: page.name.clone(),
            page_url: crate::public::page_base(&page),
            class: Fill::of_banner(banner).class(),
            headline: crate::public::banner_text(banner),
            rows,
        })
    }
    .await;
    let tpl = match built {
        Ok(t) => t,
        Err(e) => return crate::auth::internal_error(e),
    };
    let html = match tpl.render() {
        Ok(h) => h,
        Err(e) => return crate::auth::internal_error(e),
    };
    let mut r = axum::response::Html(html).into_response();
    let h = r.headers_mut();
    // made to be framed by any site; nothing on it runs script
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; frame-ancestors *; base-uri 'none'",
        ),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=30"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("unsafe-none"),
    );
    r
}

async fn embed_script(State(st): State<AppState>) -> Response {
    let page = match public_page(&st).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let base = crate::public::page_base(&page);
    let js = EMBED_JS
        .replace(
            "__YASP_BASE__",
            &serde_json::to_string(&base).unwrap_or_default(),
        )
        .replace(
            "__YASP_LABELS__",
            &serde_json::json!({
                "maintenance": i18n::t("Under maintenance"),
                "view": i18n::t("View status page"),
                "close": i18n::t("Close"),
            })
            .to_string(),
        );
    let mut r = js.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badges_escape_and_size_their_text() {
        let svg = badge_svg("A&B <status>", "Operational", Fill::Operational);
        assert!(svg.contains("A&amp;B &lt;status&gt;"));
        assert!(!svg.contains("<status>"));
        assert!(svg.contains(r##"fill="#18C964""##));
        // 12 + 11 characters at 6.6 px, plus 7 px padding on each side of each half
        assert!(svg.contains(r#"width="181""#), "{svg}");
        let partial = badge_svg("API", "Partial outage", Fill::Partial);
        assert!(partial.contains(r#"fill="url(#h)""#) && partial.contains("paint-order"));
        let long = badge_svg(&"x".repeat(100), "Operational", Fill::Operational);
        assert!(long.contains('…'));
    }
}
