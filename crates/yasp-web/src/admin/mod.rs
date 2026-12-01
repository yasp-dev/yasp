//! The dashboard (`/admin`). Server-rendered askama pages whose forms work without
//! JavaScript: they POST with the CSRF token, then redirect.
//!
//! Roles: viewers read everything; editors manage incidents, maintenance, monitors and
//! components; admins also manage probes.

mod alerts;
mod audit;
mod components;
mod configio;
mod incidents;
mod insights;
mod monitors;
mod notifications;
mod oncall;
mod page;
mod probe_test;
mod probes;
mod recurring;
mod regions;
mod reports;
mod subscribers;
mod templates;
mod themes;
mod tokens;
mod users;

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequest, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;
use yasp_db::repo::{
    components as comp_repo, incidents as inc_repo, monitors as mon_repo, probes as probe_repo,
    state,
};
use yasp_model::{MonitorState, Role, UnixMs};

use crate::AppState;
use crate::auth::{self, CurrentUser};
use crate::filters;

/// All `/admin` routes, behind the CSRF guard.
pub(crate) fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(overview))
        .route("/palette.json", get(palette))
        .merge(monitors::routes())
        .merge(components::routes())
        .merge(incidents::routes())
        .merge(recurring::routes())
        .merge(probes::routes())
        .merge(notifications::routes())
        .merge(oncall::routes())
        .merge(page::routes())
        .merge(subscribers::routes())
        .merge(templates::routes())
        .merge(themes::routes())
        .merge(alerts::routes())
        .merge(reports::routes())
        .merge(insights::routes())
        .merge(users::routes())
        .merge(tokens::routes())
        .merge(configio::routes())
        .merge(audit::routes())
        .merge(auth::routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), audit::record))
        .layer(middleware::from_fn_with_state(state, auth::csrf_guard))
}

/// Layout data for every dashboard page.
pub(crate) struct Nav {
    links: &'static [(&'static str, &'static str, &'static str, &'static str)],
    active: &'static str,
    who: String,
    role: Role,
    csrf: String,
    notice: Option<String>,
    /// Asset version for `/static/…?v=`.
    v: &'static str,
    /// First letter of the user's name or email, for the avatar.
    initial: char,
    /// A visitor in the read-only demo: a banner, and no screens that list people or show
    /// where messages go.
    demo: bool,
}

impl Nav {
    pub(crate) fn new(user: &CurrentUser, active: &'static str, notice: Option<String>) -> Self {
        Self {
            links: &[
                ("/admin", "Overview", "overview", "overview"),
                ("/admin/alerts", "Alerts", "alerts", "zap"),
                ("/admin/oncall", "On-call", "oncall", "users"),
                ("/admin/incidents", "Incidents", "incidents", "alert"),
                ("/admin/monitors", "Monitors", "monitors", "pulse"),
                ("/admin/components", "Components", "components", "blocks"),
                ("/admin/probes", "Probes", "probes", "radar"),
                ("/admin/reports", "Reports", "reports", "activity"),
                ("/admin/insights", "Insights", "insights", "eye"),
                ("/admin/subscribers", "Subscribers", "subscribers", "users"),
                (
                    "/admin/notifications",
                    "Notifications",
                    "notifications",
                    "bell",
                ),
                ("/admin/pages", "Status pages", "page", "sliders"),
                ("/admin/users", "Users", "users", "user"),
                ("/admin/audit", "Audit log", "audit", "history"),
                ("/admin/tokens", "API", "tokens", "key"),
                ("/admin/config", "Configuration", "config", "file"),
                ("/", "Public page", "public", "globe"),
            ],
            active,
            who: user
                .email
                .clone()
                .or_else(|| user.name.clone())
                .unwrap_or_else(|| "you".into()),
            role: user.role,
            csrf: user.csrf_token.clone(),
            notice: notice.filter(|n| !n.is_empty() && n.len() <= 200),
            v: crate::assets::VERSION.as_str(),
            initial: user
                .name
                .as_deref()
                .or(user.email.as_deref())
                .and_then(|s| s.chars().find(|c| c.is_alphanumeric()))
                .unwrap_or('?'),
            demo: user.demo,
        }
    }
}

/// `?ok=…` notice shown after a redirect.
#[derive(Deserialize, Default)]
pub(crate) struct Notice {
    ok: Option<String>,
    /// Chart range on pages that have one.
    range: Option<String>,
    /// The status page a screen is arranging (components and groups).
    page: Option<String>,
    /// One probe (region) to chart on a monitor's page.
    probe: Option<String>,
}

/// URL-encoded form body that keeps repeated keys (checkbox lists).
pub(crate) struct FormData(Vec<(String, String)>);

impl FormData {
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    /// Trimmed, `None` if empty.
    pub(crate) fn text(&self, key: &str) -> Option<String> {
        self.get(key)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    }
    pub(crate) fn all(&self, key: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub(crate) fn checked(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|v| v == "on" || v == "true" || v == "1")
    }
}

impl<S: Send + Sync> FromRequest<S> for FormData {
    type Rejection = Response;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self(
            url::form_urlencoded::parse(&bytes).into_owned().collect(),
        ))
    }
}

pub(crate) fn render(t: &impl Template) -> Response {
    match t.render() {
        Ok(html) => (
            StatusCode::OK,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "no-store"),
            ],
            html,
        )
            .into_response(),
        Err(e) => auth::internal_error(e),
    }
}

/// Re-renders a form with a 422 (validation failed).
pub(crate) fn render_invalid(t: &impl Template) -> Response {
    let mut r = render(t);
    *r.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    r
}

pub(crate) fn done(path: &str, notice: &str) -> Response {
    let q: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("ok", notice)
        .finish();
    Redirect::to(&format!("{path}?{q}")).into_response()
}

pub(crate) fn when(ms: UnixMs) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| t.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

pub(crate) fn ago(ms: Option<UnixMs>, now: UnixMs) -> String {
    match ms {
        None => "never".into(),
        Some(t) => format!("{} ago", lasting(t, now)),
    }
}

/// How long since `t`, for "Up for 23 h".
pub(crate) fn lasting(t: UnixMs, now: UnixMs) -> String {
    let s = (now - t).max(0) / 1000;
    match s {
        0..=59 => format!("{s} s"),
        60..=3_599 => format!("{} min", s / 60),
        3_600..=86_399 => format!("{} h", s / 3_600),
        _ => format!("{} d", s / 86_400),
    }
}

/// A database error for a page: validation problems become a message, the rest a 500.
pub(crate) fn user_error(e: yasp_db::Error) -> Result<String, Response> {
    match e {
        yasp_db::Error::Invalid { .. }
        | yasp_db::Error::Conflict(_)
        | yasp_db::Error::NotFound(_) => Ok(e.to_string()),
        other => Err(auth::internal_error(other)),
    }
}

/// The icon for a monitor kind.
pub(crate) fn kind_icon(k: yasp_model::MonitorKind) -> &'static str {
    use yasp_model::MonitorKind as K;
    match k {
        K::Http => "globe",
        K::Tcp => "plug",
        K::Tls => "lock",
        K::Statuspage => "layers",
        K::Dns => "dns",
        K::Icmp => "zap",
        K::Domain => "calendar",
        K::Process => "activity",
        K::Smtp => "mail",
        K::Database => "server",
        K::Heartbeat => "refresh",
        K::Alerts => "bell",
    }
}

/// What a monitor kind is called in the dashboard.
pub(crate) fn kind_label(k: yasp_model::MonitorKind) -> &'static str {
    use yasp_model::MonitorKind as K;
    match k {
        K::Http => "Website or API",
        K::Tcp => "Server port",
        K::Tls => "SSL certificate",
        K::Statuspage => "Third-party service",
        K::Dns => "DNS record",
        K::Icmp => "Ping",
        K::Domain => "Domain expiry",
        K::Process => "Process",
        K::Smtp => "Mail server",
        K::Database => "Database",
        K::Heartbeat => "Scheduled job",
        K::Alerts => "Alerts from your monitoring",
    }
}

// ----------------------------------------------------------------------- overview ---

struct MonitorLine {
    id: String,
    name: String,
    kind_icon: &'static str,
    state: MonitorState,
    since: String,
    spark: String,
    strip: Vec<&'static str>,
    uptime: String,
    avg: String,
    /// Probes that disagree with the monitor's state.
    agree: Option<String>,
}

struct ComponentLine {
    id: String,
    name: String,
    status: String,
}

struct ProbeLine {
    name: String,
    status: String,
    seen: String,
    online: bool,
}

struct IncidentLine {
    id: String,
    title: String,
    status: String,
    draft: bool,
}

#[derive(Template)]
#[template(path = "admin/overview.html")]
struct OverviewTpl {
    nav: Nav,
    monitors: Vec<MonitorLine>,
    components: Vec<ComponentLine>,
    probes: Vec<ProbeLine>,
    incidents: Vec<IncidentLine>,
    up: usize,
    down: usize,
    probes_online: usize,
    checks_24h: i64,
    uptime_24h: String,
    updated: String,
}

const SPARK_BUCKETS: i64 = 48;
const SPARK_STEP: i64 = 1_800_000;

async fn overview(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(n): Query<Notice>,
) -> Response {
    let built: yasp_db::Result<OverviewTpl> = async {
        let now = yasp_db::now_ms();
        let from = now - SPARK_BUCKETS * SPARK_STEP;
        let mut roll: std::collections::HashMap<
            yasp_model::MonitorId,
            Vec<Option<yasp_db::repo::results::Rollup>>,
        > = std::collections::HashMap::new();
        let (mut fleet_ok, mut fleet_down, mut checks_24h) = (0, 0, 0);
        for r in yasp_db::repo::results::rollup(&st.db, from, now, SPARK_STEP).await? {
            let Ok(i) = usize::try_from(r.bucket) else {
                continue;
            };
            if let Some(slot) = roll
                .entry(r.monitor_id)
                .or_insert_with(|| vec![None; 48])
                .get_mut(i)
            {
                *slot = Some(r);
            }
            fleet_ok += r.ok;
            fleet_down += r.down;
            checks_24h += r.checks;
        }
        let mut monitors = Vec::new();
        let regions = regions::regions(&yasp_db::repo::probes::list(&st.db).await?, now);
        let mut tracks = regions::tracks_by_monitor(&st.db).await?;
        for m in mon_repo::list(&st.db).await? {
            let (s, since) = state::load_monitor_state(&st.db, m.id)
                .await?
                .unwrap_or((MonitorState::Unknown, m.created_at));
            let cells = roll.remove(&m.id).unwrap_or_else(|| vec![None; 48]);
            let (ok, down, ms) = cells
                .iter()
                .flatten()
                .fold((0, 0, 0), |a, r| (a.0 + r.ok, a.1 + r.down, a.2 + r.ok_ms));
            #[allow(clippy::cast_precision_loss)]
            let uptime = (ok + down > 0).then(|| ok as f64 / (ok + down) as f64);
            let agree =
                regions::disagreement(s, &tracks.remove(&m.id).unwrap_or_default(), &regions);
            monitors.push(MonitorLine {
                agree,
                id: m.id.to_string(),
                name: m.def.name,
                kind_icon: kind_icon(m.def.kind),
                state: s,
                since: lasting(since, now),
                spark: crate::stats::spark_svg(
                    &cells
                        .iter()
                        .map(|c| c.and_then(|r| r.avg_ms()))
                        .collect::<Vec<_>>(),
                ),
                strip: cells
                    .iter()
                    .map(|c| match c {
                        Some(r) if r.down > 0 => "m",
                        Some(r) if r.ok > 0 => "o",
                        _ => "n",
                    })
                    .collect(),
                uptime: crate::stats::percent(uptime),
                avg: crate::stats::ms((ok > 0).then(|| u32::try_from(ms / ok).unwrap_or(u32::MAX))),
            });
        }
        let rank = |s: MonitorState| match s {
            MonitorState::Down => 0,
            MonitorState::Degraded => 1,
            MonitorState::Unknown => 2,
            MonitorState::Up => 3,
        };
        monitors.sort_by(|a, b| {
            rank(a.state)
                .cmp(&rank(b.state))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let mut components = Vec::new();
        for c in comp_repo::list(&st.db).await? {
            let s = state::load_component_status(&st.db, c.id)
                .await?
                .map_or("operational".into(), |s| s.status.to_string());
            components.push(ComponentLine {
                id: c.id.to_string(),
                name: c.def.name,
                status: s,
            });
        }
        let probes: Vec<ProbeLine> = probe_repo::list(&st.db)
            .await?
            .into_iter()
            .map(|p| ProbeLine {
                online: p.status == yasp_model::ProbeStatus::Active
                    && (p.is_local || p.last_seen_at.is_some_and(|t| now - t < 90_000)),
                name: p.name,
                status: p.status.to_string(),
                seen: if p.is_local {
                    "same host".into()
                } else {
                    ago(p.last_seen_at, now)
                },
            })
            .collect();
        let mut incidents: Vec<IncidentLine> = inc_repo::drafts(&st.db)
            .await?
            .into_iter()
            .map(|i| IncidentLine {
                id: i.id.to_string(),
                title: i.title,
                status: i.phase.to_string(),
                draft: true,
            })
            .collect();
        incidents.extend(
            inc_repo::open(&st.db)
                .await?
                .into_iter()
                .map(|i| IncidentLine {
                    id: i.id.to_string(),
                    title: i.title,
                    status: i.phase.to_string(),
                    draft: false,
                }),
        );
        let up = monitors
            .iter()
            .filter(|m| m.state == MonitorState::Up)
            .count();
        let down = monitors
            .iter()
            .filter(|m| m.state == MonitorState::Down)
            .count();
        let probes_online = probes.iter().filter(|p: &&ProbeLine| p.online).count();
        Ok(OverviewTpl {
            nav: Nav::new(&user, "overview", n.ok),
            monitors,
            components,
            probes,
            incidents,
            up,
            down,
            probes_online,
            checks_24h,
            #[allow(clippy::cast_precision_loss)]
            uptime_24h: crate::stats::percent(
                (fleet_ok + fleet_down > 0)
                    .then(|| fleet_ok as f64 / (fleet_ok + fleet_down) as f64),
            ),
            updated: jiff::Timestamp::from_millisecond(now)
                .map(|t| t.strftime("%H:%M:%S UTC").to_string())
                .unwrap_or_default(),
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => auth::internal_error(e),
    }
}

// ------------------------------------------------------------------ command palette ---

#[derive(serde::Serialize)]
struct PaletteItem {
    /// Title.
    t: String,
    /// Link.
    h: String,
    /// Group.
    g: &'static str,
    /// Icon.
    i: &'static str,
    /// Status class, shown as a pill.
    #[serde(skip_serializing_if = "Option::is_none")]
    s: Option<String>,
    /// Extra search words.
    #[serde(skip_serializing_if = "str::is_empty")]
    k: &'static str,
}

/// Everything the command palette can jump to, beyond the sidebar links.
async fn palette(State(st): State<AppState>, user: CurrentUser) -> Response {
    let built: yasp_db::Result<Vec<PaletteItem>> = async {
        let item = |t: &str, h: String, g, i, s: Option<String>, k| PaletteItem {
            t: t.to_owned(),
            h,
            g,
            i,
            s,
            k,
        };
        let mut out = Vec::new();
        if user.role >= Role::Editor {
            out.push(item(
                "New incident",
                "/admin/incidents/new".into(),
                "Create",
                "megaphone",
                None,
                "post report outage",
            ));
            out.push(item(
                "Schedule maintenance",
                "/admin/maintenance/new".into(),
                "Create",
                "calendar",
                None,
                "planned window",
            ));
            out.push(item(
                "Add monitor",
                "/admin/monitors/new".into(),
                "Create",
                "plus",
                None,
                "check http tcp dns ping cert heartbeat",
            ));
            out.push(item(
                "Add component",
                "/admin/components/new".into(),
                "Create",
                "blocks",
                None,
                "service",
            ));
        }
        if user.role >= Role::Admin {
            out.push(item(
                "Add probe",
                "/admin/probes#add".into(),
                "Create",
                "radar",
                None,
                "location enroll",
            ));
        }
        for i in inc_repo::drafts(&st.db).await? {
            out.push(item(
                &i.title,
                format!("/admin/incidents/{}", i.id),
                "Incidents",
                "alert",
                Some("draft".into()),
                "",
            ));
        }
        for i in inc_repo::open(&st.db).await? {
            out.push(item(
                &i.title,
                format!("/admin/incidents/{}", i.id),
                "Incidents",
                "alert",
                Some(i.phase.to_string()),
                "",
            ));
        }
        for m in mon_repo::list(&st.db).await? {
            let s = state::load_monitor_state(&st.db, m.id)
                .await?
                .map_or(MonitorState::Unknown, |(s, _)| s);
            out.push(item(
                &m.def.name,
                format!("/admin/monitors/{}", m.id),
                "Monitors",
                "pulse",
                Some(s.to_string()),
                "",
            ));
        }
        for c in comp_repo::list(&st.db).await? {
            let s = state::load_component_status(&st.db, c.id)
                .await?
                .map_or("operational".into(), |s| s.status.to_string());
            out.push(item(
                &c.def.name,
                format!("/admin/components/{}", c.id),
                "Components",
                "blocks",
                Some(s),
                "",
            ));
        }
        for p in probe_repo::list(&st.db).await? {
            out.push(item(
                &p.name,
                "/admin/probes".into(),
                "Probes",
                "radar",
                Some(p.status.to_string()),
                "",
            ));
        }
        Ok(out)
    }
    .await;
    match built {
        Ok(items) => ([("cache-control", "no-store")], axum::Json(items)).into_response(),
        Err(e) => auth::internal_error(e),
    }
}

/// `MonitorState` as words for titles: "up", "degraded", "down", "unknown".
pub(crate) fn human_state(s: yasp_model::MonitorState) -> &'static str {
    match s {
        yasp_model::MonitorState::Up => "up",
        yasp_model::MonitorState::Degraded => "degraded",
        yasp_model::MonitorState::Down => "down",
        yasp_model::MonitorState::Unknown => "unknown",
    }
}
