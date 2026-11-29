//! Probes (admin only for changes): list, create with an enrollment token, re-issue a token,
//! edit the network allowlist, revoke.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::probes::{self, NewProbe, Probe};
use yasp_model::{ProbeId, ProbeStatus, Role};
use yasp_proto::NetworkPolicy;

use super::{FormData, Nav, Notice, ago, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/probes", get(list).post(create))
        .route("/probes/{id}/token", post(token))
        .route("/probes/{id}/policy", post(policy))
        .route("/probes/{id}/details", post(details))
        .route("/probes/{id}/revoke", post(revoke))
        .route("/probes/{id}/reset", post(reset))
        .route("/probes/{id}/delete", post(delete))
}

struct Line {
    id: String,
    name: String,
    location: String,
    status: ProbeStatus,
    version: String,
    seen: String,
    offset: String,
    /// Round trip to this server.
    rtt: String,
    allow: String,
    local: bool,
}

fn line(p: Probe, now: i64) -> Line {
    Line {
        id: p.id.to_string(),
        location: p.location.unwrap_or_default(),
        status: p.status,
        version: p.version.unwrap_or_else(|| "-".into()),
        seen: if p.is_local {
            "same host".into()
        } else {
            ago(p.last_seen_at, now)
        },
        offset: p
            .clock_offset_ms
            .map_or("-".into(), |o| format!("{o:+} ms")),
        rtt: if p.is_local {
            "-".into()
        } else {
            p.rtt_ms.map_or("-".into(), |r| format!("{r} ms"))
        },
        allow: p.network_policy.allow.join("\n"),
        local: p.is_local,
        name: p.name,
    }
}

#[derive(Template)]
#[template(path = "admin/probes.html")]
struct ListTpl {
    nav: Nav,
    probes: Vec<Line>,
    /// Monitors × probes: what each region sees.
    grid: Option<Grid>,
    is_admin: bool,
    error: Option<String>,
}

async fn list_tpl(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<ListTpl> {
    let now = yasp_db::now_ms();
    let all = probes::list(&st.db).await?;
    let grid = grid(st, &all, now).await?;
    Ok(ListTpl {
        nav: Nav::new(user, "probes", notice),
        grid,
        probes: all.into_iter().map(|p| line(p, now)).collect(),
        is_admin: user.role >= Role::Admin,
        error,
    })
}

/// One cell of the regions grid.
struct Cell {
    /// State class (up, degraded, down, unknown), or "" when the probe doesn't run it.
    class: &'static str,
    /// Average response over 24 hours.
    avg: String,
    title: String,
}

struct GridRow {
    id: String,
    name: String,
    cells: Vec<Cell>,
}

/// What each probe sees for each monitor: its current verdict and its average response.
struct Grid {
    /// Column heads: (label, online).
    regions: Vec<(String, bool)>,
    rows: Vec<GridRow>,
}

async fn grid(st: &AppState, all: &[Probe], now: i64) -> yasp_db::Result<Option<Grid>> {
    use std::collections::HashMap;
    use yasp_model::MonitorState;
    let regions = super::regions::regions(all, now);
    let cols: Vec<&Probe> = all
        .iter()
        .filter(|p| p.status == ProbeStatus::Active)
        .collect();
    if cols.is_empty() {
        return Ok(None);
    }
    let mut avg: HashMap<(yasp_model::MonitorId, ProbeId), (i64, i64, i64)> = HashMap::new();
    for r in yasp_db::repo::results::by_probe(&st.db, now - 86_400_000, now).await? {
        avg.insert(
            (r.monitor_id, r.probe_id),
            (r.checks, r.down, r.avg_ms().unwrap_or(-1)),
        );
    }
    let mut states: HashMap<(yasp_model::MonitorId, ProbeId), MonitorState> = HashMap::new();
    for (m, p, s, _) in yasp_db::repo::state::all_probe_states(&st.db).await? {
        states.insert((m, p), s);
    }
    let mut rows = Vec::new();
    for m in yasp_db::repo::monitors::list(&st.db).await? {
        if m.def.kind.is_push() || !m.def.enabled {
            continue;
        }
        let assigned = yasp_db::repo::monitors::probes_of(&st.db, m.id).await?;
        let cells = cols
            .iter()
            .map(|p| {
                if !assigned.contains(&p.id) {
                    return Cell {
                        class: "",
                        avg: String::new(),
                        title: "Doesn't run here".into(),
                    };
                }
                let online = regions.get(&p.id).is_some_and(|r| r.online);
                let s = states
                    .get(&(m.id, p.id))
                    .copied()
                    .unwrap_or(MonitorState::Unknown);
                let class = match (online, s) {
                    (false, _) | (_, MonitorState::Unknown) => "unknown",
                    (_, MonitorState::Up) => "up",
                    (_, MonitorState::Degraded) => "degraded",
                    (_, MonitorState::Down) => "down",
                };
                let (checks, down, ms) = avg.get(&(m.id, p.id)).copied().unwrap_or((0, 0, -1));
                let avg = if ms >= 0 {
                    format!("{ms} ms")
                } else {
                    "-".into()
                };
                let label = regions.get(&p.id).map_or("", |r| r.label.as_str());
                let title = if online {
                    format!(
                        "{label}: {}, {checks} checks in 24 h, {down} failed",
                        super::human_state(s)
                    )
                } else {
                    format!("{label}: probe offline")
                };
                Cell { class, avg, title }
            })
            .collect();
        rows.push(GridRow {
            id: m.id.to_string(),
            name: m.def.name,
            cells,
        });
    }
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(Grid {
        regions: cols
            .iter()
            .map(|p| {
                regions
                    .get(&p.id)
                    .map_or((p.name.clone(), false), |r| (r.label.clone(), r.online))
            })
            .collect(),
        rows,
    }))
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    match list_tpl(&st, &user, n.ok, None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

#[derive(Template)]
#[template(path = "admin/probe_token.html")]
struct TokenTpl {
    nav: Nav,
    name: String,
    token: String,
    center: String,
    /// New credentials for a probe that was enrolled before.
    reset: bool,
}

async fn issue(st: &AppState, user: &CurrentUser, p: &Probe) -> Response {
    issue_with(st, user, p, false).await
}

/// A fresh enrollment token for `p` and the page with commands to start it. `reset`: also
/// for an enrolled or revoked probe, whose current credential stops working.
async fn issue_with(st: &AppState, user: &CurrentUser, p: &Probe, reset: bool) -> Response {
    let token = match yasp_crypto::token::random_token(yasp_proto::ENROLL_TOKEN_PREFIX) {
        Ok(t) => t,
        Err(e) => return internal_error(e),
    };
    let expires = yasp_db::now_ms() + 24 * 3_600_000;
    let hash = yasp_crypto::token::sha256_hex(token.as_bytes());
    let stored = if reset {
        probes::reset_credentials(&st.db, p.id, &hash, expires).await
    } else {
        probes::set_enrollment(&st.db, p.id, &hash, expires).await
    };
    if let Err(e) = stored {
        return match user_error(e) {
            Ok(msg) => done("/admin/probes", &msg),
            Err(r) => r,
        };
    }
    render(&TokenTpl {
        nav: Nav::new(user, "probes", None),
        name: p.name.clone(),
        token: token.to_string(),
        center: st.probe_api.base_url.clone(),
        reset,
    })
}

/// New credentials: the probe stops until it is started again with the new token.
async fn reset(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match find(&st, &id).await {
        Ok(p) => issue_with(&st, &user, &p, true).await,
        Err(r) => r,
    }
}

/// Deletes a probe. Its monitors stay (they run on the probes left, or on none); its
/// results stay in their history.
async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match find(&st, &id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if p.is_local {
        return done("/admin/probes", "The built-in probe can't be deleted");
    }
    match probes::delete(&st.db, p.id).await {
        Ok(_) => done("/admin/probes", &format!("{} deleted", p.name)),
        Err(e) => internal_error(e),
    }
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let new = NewProbe {
        slug: form
            .text("slug")
            .unwrap_or_else(|| yasp_db::repo::slugify(form.get("name").unwrap_or_default())),
        name: form.text("name").unwrap_or_default(),
        location: form.text("location"),
        is_local: false,
    };
    match probes::create(&st.db, new, yasp_db::now_ms()).await {
        Ok(p) => issue(&st, &user, &p).await,
        Err(e) => match user_error(e) {
            Err(r) => r,
            Ok(msg) => match list_tpl(&st, &user, None, Some(msg)).await {
                Ok(t) => render_invalid(&t),
                Err(e) => internal_error(e),
            },
        },
    }
}

async fn find(st: &AppState, id: &str) -> Result<Probe, Response> {
    let id: ProbeId = id.parse().map_err(|_| crate::public_not_found())?;
    probes::get(&st.db, id)
        .await
        .map_err(internal_error)?
        .ok_or_else(crate::public_not_found)
}

async fn token(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match find(&st, &id).await {
        Ok(p) => issue(&st, &user, &p).await,
        Err(r) => r,
    }
}

async fn details(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match find(&st, &id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let name = form.text("name").unwrap_or_default();
    match probes::update_details(&st.db, p.id, &name, form.text("location").as_deref()).await {
        Ok(()) => done("/admin/probes", "Probe saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => match list_tpl(&st, &user, None, Some(msg)).await {
                Ok(t) => render_invalid(&t),
                Err(e) => internal_error(e),
            },
            Err(r) => r,
        },
    }
}

async fn policy(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match find(&st, &id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let allow: Vec<String> = form
        .get("allow")
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let policy = NetworkPolicy {
        deny_private: true,
        allow,
    };
    match probes::set_network_policy(&st.db, p.id, &policy).await {
        Ok(()) => done("/admin/probes", "Network allowlist saved"),
        Err(e) => internal_error(e),
    }
}

async fn revoke(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let p = match find(&st, &id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let result = async {
        probes::set_status(&st.db, p.id, ProbeStatus::Revoked).await?;
        probes::bump_revs(&st.db, &[p.id]).await
    }
    .await;
    match result {
        Ok(()) => done("/admin/probes", &format!("{} revoked", p.name)),
        Err(e) => internal_error(e),
    }
}
