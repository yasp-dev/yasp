//! Public status pages (plan §8): server-rendered, fast, and complete without JavaScript.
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
//! appears here (plan §1 A7).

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

fn public_base() -> &'static str {
    PUBLIC_BASE.get().map_or("", String::as_str)
}

pub(crate) fn layout(page: &Page, now: UnixMs) -> Layout {
    let tz = tz_of(page);
    // Minute precision, like the visible text: within a minute an unchanged page renders
    // byte-identically, so ETags (and 304s) actually work.
    let now = now - now.rem_euclid(60_000);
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
        brand_css: page
            .accent
            .as_deref()
            .map(|a| format!("--brand:{a}"))
            .unwrap_or_default(),
        logo: page.logo_asset.map(|id| format!("/assets/{id}")),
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

fn banner_text(b: Banner) -> &'static str {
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

/// Markdown to sanitised HTML (plan §5: a small allowlist, links get `rel=noopener nofollow`).
#[must_use]
pub fn markdown(md: &str) -> String {
    let parser = pulldown_cmark::Parser::new_ext(md, pulldown_cmark::Options::ENABLE_STRIKETHROUGH);
    let mut raw = String::new();
    pulldown_cmark::html::push_html(&mut raw, parser);
    ammonia::Builder::default()
        .tags(
            [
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
            .into(),
        )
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
    let ctx = match resolve(&st, host.as_deref(), &path).await {
        Ok(c) => c,
        Err(r) => return r,
    };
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
    let mut res = i18n::scope(lang, CTX.scope(ctx, next.run(req))).await;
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
        });
    }
    if let Some(rest) = path.strip_prefix("/p/") {
        let slug = rest.split('/').next().unwrap_or_default();
        return match pages::by_slug(&st.db, slug).await.map_err(err)? {
            Some(page) => Ok(PageCtx {
                root: format!("/p/{}", page.slug),
                page,
            }),
            None => Err(not_found()),
        };
    }
    Ok(PageCtx {
        page: pages::ensure_default(&st.db, yasp_db::now_ms())
            .await
            .map_err(err)?,
        root: String::new(),
    })
}

/// The absolute address of a page: its custom domain, or the base URL plus `/p/{slug}`.
pub(crate) fn page_base(page: &Page) -> String {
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

/// The components a page shows (`None`: all of them, on the main page).
pub(crate) async fn members(
    st: &AppState,
    page: &Page,
) -> yasp_db::Result<Option<std::collections::HashSet<yasp_model::ComponentId>>> {
    if page.is_default {
        return Ok(None);
    }
    Ok(Some(
        pages::component_ids(&st.db, page)
            .await?
            .into_iter()
            .collect(),
    ))
}

/// Whether an incident appears on a page: everything on the main page; elsewhere, those
/// that affect one of its components.
pub(crate) fn shows(
    members: Option<&std::collections::HashSet<yasp_model::ComponentId>>,
    i: &Incident,
) -> bool {
    members.is_none_or(|m| i.components.iter().any(|(c, _)| m.contains(c)))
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
    l: Layout,
    banner_class: &'static str,
    banner_text: &'static str,
    active: Vec<IncidentCard>,
    upcoming: Vec<IncidentCard>,
    sections: Vec<Section>,
    component_count: usize,
    recent: Vec<IncidentCard>,
    overall_uptime: Option<String>,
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

pub(crate) async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    match build_index(&state, &page).await {
        Ok(t) => match render(&t) {
            Ok(html) => cached(&headers, html),
            Err(r) => r,
        },
        Err(e) => crate::auth::internal_error(e),
    }
}

async fn build_index(state: &AppState, page: &Page) -> yasp_db::Result<IndexTpl> {
    let now = yasp_db::now_ms();
    let tz = tz_of(page);
    let windows = day_windows(now, &tz, DAYS);
    let mut all = components::list(&state.db).await?;
    let mem = members(state, page).await?;
    if let Some(m) = &mem {
        all.retain(|c| m.contains(&c.id));
    }
    let lay = yasp_db::repo::groups::layout(&state.db, page.id).await?;
    yasp_db::repo::groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
    let mut rows = Vec::with_capacity(all.len());
    let mut statuses = Vec::with_capacity(all.len());
    let placed = yasp_db::repo::groups::placements(&state.db, page.id).await?;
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
            if m.def.kind == yasp_model::MonitorKind::Heartbeat {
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
    let mut sections = vec![Section {
        group: None,
        rows: Vec::new(),
    }];
    let mut grouped: Vec<(GroupHead, Vec<ComponentRow>, u8)> = groups
        .iter()
        .map(|g| {
            (
                GroupHead {
                    name: g.name.clone(),
                    class: "o",
                    status_text: i18n::t("Operational"),
                    open: !g.collapsed,
                },
                Vec::new(),
                0,
            )
        })
        .collect();
    for (id, st, row) in rows {
        match placed
            .get(&id)
            .and_then(|gid| groups.iter().position(|g| g.id == *gid))
        {
            Some(i) => {
                let (head, members, worst) = &mut grouped[i];
                if severity(st) >= *worst {
                    *worst = severity(st);
                    (head.class, head.status_text) = status_view(st);
                }
                if st != ComponentStatus::Operational {
                    head.open = true;
                }
                members.push(row);
            }
            None => sections[0].rows.push(row),
        }
    }
    sections.extend(grouped.into_iter().filter(|(_, m, _)| !m.is_empty()).map(
        |(head, rows, _)| Section {
            group: Some(head),
            rows,
        },
    ));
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
}

async fn incident_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Ok(id) = id.parse() else {
        return not_found();
    };
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let result: yasp_db::Result<Option<IncidentTpl>> = async {
        let mem = members(&state, &page).await?;
        let Some(i) = incidents::get(&state.db, id)
            .await?
            .filter(|i| i.published_at.is_some() && shows(mem.as_ref(), i))
        else {
            return Ok(None);
        };
        let tz = tz_of(&page);
        let all = components::list(&state.db).await?;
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
        Ok(Some(IncidentTpl {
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
            Ok(html) => cached(&headers, html),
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
        let mem = members(&state, &page).await?;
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
            Ok(html) => cached(&headers, html),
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
    Path((slug, date)): Path<(String, String)>,
) -> Response {
    let Ok(d) = date.parse::<Date>() else {
        return not_found();
    };
    let page = match load_page(&state).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let tz = tz_of(&page);
    let now = yasp_db::now_ms();
    let result: yasp_db::Result<Option<DayTpl>> = async {
        let all = components::list(&state.db).await?;
        let mem = members(&state, &page).await?;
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
            Ok(html) => cached(&headers, html),
            Err(r) => r,
        },
        Ok(None) => not_found(),
        Err(e) => crate::auth::internal_error(e),
    }
}

/// Uploaded images. Each upload gets a new id, so they're cached forever. SVGs are served
/// sandboxed so a malicious upload can't run script on the page's origin.
async fn asset(State(state): State<AppState>, Path(id): Path<String>) -> Response {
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
