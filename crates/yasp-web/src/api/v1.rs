//! REST API v1. JSON in and out, API tokens for auth, every change audited.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::{Value, json};
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::incidents::{self, Incident, NewIncident, NewMaintenance, NewUpdate, Source};
use yasp_db::repo::monitors::{self, Monitor, MonitorDef};
use yasp_db::repo::{audit, pages, state, subscribers};
use yasp_model::{
    CheckSpec, ComponentId, ComponentStatus, IncidentId, MonitorId, MonitorKind, MonitorState,
    ProbeId, Role,
};

use super::{Caller, db_error, error, iso, ok, parse_time};
use crate::AppState;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/openapi.json", get(super::openapi::spec))
        .route("/me", get(me))
        .route("/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/monitors/{id}",
            get(get_monitor).patch(patch_monitor).delete(delete_monitor),
        )
        .route("/components", get(list_components).post(create_component))
        .route(
            "/components/{id}",
            get(get_component)
                .patch(patch_component)
                .delete(delete_component),
        )
        .route(
            "/components/{id}/status",
            put(set_status).delete(clear_status),
        )
        .route("/incidents", get(list_incidents).post(create_incident))
        .route("/incidents/{id}", get(get_incident))
        .route("/incidents/{id}/updates", post(post_update))
        .route("/incidents/{id}/publish", post(publish))
        .route("/maintenance", post(create_maintenance))
        .route("/subscribers", get(list_subscribers))
        .route(
            "/subscribers/{id}",
            axum::routing::delete(delete_subscriber),
        )
        .route("/audit", get(list_audit))
        .route("/alerts", get(list_alerts))
        .route("/alerts/{id}/ack", post(ack_alert))
        .route("/metrics", get(list_metrics))
        .route("/metrics/{id}/points", post(push_points))
}

fn body<T: serde::de::DeserializeOwned>(b: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(b).map_err(|e| {
        error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_json",
            e.to_string(),
        )
    })
}

fn id<T: std::str::FromStr>(s: &str) -> Result<T, Response> {
    s.parse()
        .map_err(|_| error(StatusCode::NOT_FOUND, "not_found", "no such id"))
}

async fn me(c: Caller) -> Response {
    ok(json!({
        "token": { "id": c.token.id, "name": c.token.name, "prefix": c.token.prefix, "role": c.token.role, "expires_at": c.token.expires_at.map(iso) },
    }))
}

// ----------------------------------------------------------------------- monitors ---

async fn monitor_json(st: &AppState, m: &Monitor) -> yasp_db::Result<Value> {
    let (s, since) = state::load_monitor_state(&st.db, m.id)
        .await?
        .unwrap_or((MonitorState::Unknown, m.created_at));
    let probes = monitors::probes_of(&st.db, m.id).await?;
    Ok(json!({
        "id": m.id,
        "slug": m.def.slug,
        "name": m.def.name,
        "kind": m.def.kind,
        "enabled": m.def.enabled,
        "state": s,
        "state_since": iso(since),
        "check": m.def.spec,
        "schedule": m.def.schedule,
        "thresholds": m.def.thresholds,
        "quorum": m.def.quorum.to_string(),
        "probes": probes,
        "created_at": iso(m.created_at),
    }))
}

async fn list_monitors(State(st): State<AppState>, c: Caller) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    let mut out = Vec::new();
    match monitors::list(&st.db).await {
        Ok(all) => {
            for m in &all {
                match monitor_json(&st, m).await {
                    Ok(v) => out.push(v),
                    Err(e) => return db_error(e),
                }
            }
            ok(json!({ "monitors": out }))
        }
        Err(e) => db_error(e),
    }
}

async fn get_monitor(State(st): State<AppState>, c: Caller, Path(raw): Path<String>) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    let id: MonitorId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match monitors::get(&st.db, id).await {
        Ok(Some(m)) => match monitor_json(&st, &m).await {
            Ok(v) => ok(v),
            Err(e) => db_error(e),
        },
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "no such monitor"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct MonitorIn {
    name: Option<String>,
    slug: Option<String>,
    /// For heartbeat monitors: `"heartbeat"`; otherwise taken from `check`.
    kind: Option<MonitorKind>,
    check: Option<CheckSpec>,
    interval_s: Option<u32>,
    timeout_ms: Option<u32>,
    retries: Option<u8>,
    degraded_ms: Option<u32>,
    enabled: Option<bool>,
    probes: Option<Vec<ProbeId>>,
    quorum: Option<String>,
    down_after: Option<u16>,
    up_after: Option<u16>,
}

fn apply(def: &mut MonitorDef, m: &MonitorIn) -> Result<(), Response> {
    if let Some(n) = &m.name {
        n.clone_into(&mut def.name);
    }
    if let Some(s) = &m.slug {
        s.clone_into(&mut def.slug);
    }
    if let Some(v) = m.interval_s {
        def.schedule.interval_s = v;
    }
    if let Some(v) = m.timeout_ms {
        def.schedule.timeout_ms = v;
    }
    if let Some(v) = m.retries {
        def.schedule.retries = v;
    }
    if m.degraded_ms.is_some() {
        def.schedule.degraded_ms = m.degraded_ms;
    }
    if let Some(v) = m.enabled {
        def.enabled = v;
    }
    if let Some(v) = m.down_after {
        def.thresholds.down_after = v;
    }
    if let Some(v) = m.up_after {
        def.thresholds.up_after = v;
    }
    if let Some(q) = &m.quorum {
        def.quorum = q.parse().map_err(|_| {
            error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "quorum: majority, any, all or n:2",
            )
        })?;
    }
    Ok(())
}

async fn create_monitor(State(st): State<AppState>, c: Caller, b: Bytes) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let m: MonitorIn = match body(&b) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(name) = m.name.clone() else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "name is required",
        );
    };
    let slug = m
        .slug
        .clone()
        .unwrap_or_else(|| yasp_db::repo::slugify(&name));
    let mut def = match (&m.check, m.kind) {
        (Some(spec), _) => MonitorDef::new(&slug, &name, spec.clone()),
        (None, Some(MonitorKind::Heartbeat)) => {
            MonitorDef::heartbeat(&slug, &name, m.interval_s.unwrap_or(300))
        }
        (None, Some(MonitorKind::Alerts)) => MonitorDef::alerts(&slug, &name),
        _ => {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "send a check (http, tcp, dns, icmp, tls, statuspage, domain, process, smtp, database), or kind: heartbeat or alerts",
            );
        }
    };
    if let Err(r) = apply(&mut def, &m) {
        return r;
    }
    let created = match monitors::create(&st.db, &st.keyring, def, yasp_db::now_ms()).await {
        Ok(x) => x,
        Err(e) => return db_error(e),
    };
    let probes = match &m.probes {
        Some(p) => p.clone(),
        None => yasp_db::repo::probes::list(&st.db)
            .await
            .map(|ps| {
                ps.into_iter()
                    .filter(|p| p.status == yasp_model::ProbeStatus::Active)
                    .map(|p| p.id)
                    .collect()
            })
            .unwrap_or_default(),
    };
    if !created.def.kind.is_push()
        && let Err(e) = monitors::set_probes(&st.db, created.id, &probes).await
    {
        return db_error(e);
    }
    c.audit(
        &st,
        "monitor.create",
        "monitor",
        Some(created.id.to_string()),
        Some(json!({ "name": created.def.name })),
    )
    .await;
    match monitor_json(&st, &created).await {
        Ok(v) => (StatusCode::CREATED, axum::Json(v)).into_response(),
        Err(e) => db_error(e),
    }
}

async fn patch_monitor(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: MonitorId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let m: MonitorIn = match body(&b) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Ok(Some(existing)) = monitors::get(&st.db, id).await else {
        return error(StatusCode::NOT_FOUND, "not_found", "no such monitor");
    };
    let mut def = existing.def.clone();
    if let Some(spec) = &m.check {
        if spec.kind() != def.kind {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "a monitor can't change its kind; make a new one",
            );
        }
        def.spec = Some(spec.clone());
    }
    if let Err(r) = apply(&mut def, &m) {
        return r;
    }
    let saved = match monitors::update(&st.db, &st.keyring, id, def, yasp_db::now_ms()).await {
        Ok(x) => x,
        Err(e) => return db_error(e),
    };
    if let Some(p) = &m.probes
        && let Err(e) = monitors::set_probes(&st.db, id, p).await
    {
        return db_error(e);
    }
    c.audit(
        &st,
        "monitor.update",
        "monitor",
        Some(id.to_string()),
        serde_json::from_slice(&b).ok(),
    )
    .await;
    match monitor_json(&st, &saved).await {
        Ok(v) => ok(v),
        Err(e) => db_error(e),
    }
}

async fn delete_monitor(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: MonitorId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match monitors::delete(&st.db, id).await {
        Ok(true) => {
            c.audit(&st, "monitor.delete", "monitor", Some(id.to_string()), None)
                .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "not_found", "no such monitor"),
        Err(e) => db_error(e),
    }
}

// --------------------------------------------------------------------- components ---

async fn component_json(st: &AppState, c: &components::Component) -> yasp_db::Result<Value> {
    let cur = state::load_component_status(&st.db, c.id).await?;
    let ovr = components::active_override(&st.db, c.id, yasp_db::now_ms()).await?;
    let mons = components::monitors_of(&st.db, c.id).await?;
    Ok(json!({
        "id": c.id,
        "slug": c.def.slug,
        "name": c.def.name,
        "description": c.def.description,
        "status": cur.map_or(ComponentStatus::Operational, |s| s.status),
        "status_source": cur.map(|s| s.source.to_string()),
        "monitors_say": cur.map(|s| s.auto_status),
        "manual_status": ovr.map(|o| json!({ "status": o.status, "reason": o.reason, "expires_at": o.expires_at.map(iso) })),
        "monitors": mons.iter().map(|(m, d)| json!({ "id": m, "down_as": d })).collect::<Vec<_>>(),
        "combine": c.def.combine,
        "auto_incident": c.def.auto_incident,
        "show_uptime": c.def.show_uptime,
        "show_response_time": c.def.show_response_time,
        "show_regions": c.def.show_regions,
        "sla_target": c.def.sla_target.map(|t| f64::from(t) / 100.0),
    }))
}

async fn list_components(State(st): State<AppState>, c: Caller) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    match components::list(&st.db).await {
        Ok(all) => {
            let mut out = Vec::new();
            for x in &all {
                match component_json(&st, x).await {
                    Ok(v) => out.push(v),
                    Err(e) => return db_error(e),
                }
            }
            ok(json!({ "components": out }))
        }
        Err(e) => db_error(e),
    }
}

async fn get_component(State(st): State<AppState>, c: Caller, Path(raw): Path<String>) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    let id: ComponentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match components::get(&st.db, id).await {
        Ok(Some(x)) => match component_json(&st, &x).await {
            Ok(v) => ok(v),
            Err(e) => db_error(e),
        },
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "no such component"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct ComponentIn {
    name: Option<String>,
    slug: Option<String>,
    description: Option<String>,
    combine: Option<yasp_model::Combine>,
    auto_incident: Option<yasp_model::AutoIncident>,
    show_uptime: Option<bool>,
    show_response_time: Option<bool>,
    show_regions: Option<bool>,
    /// Percent, e.g. 99.9.
    sla_target: Option<f64>,
    monitors: Option<Vec<MonitorId>>,
}

fn apply_component(d: &mut ComponentDef, x: &ComponentIn) {
    if let Some(v) = &x.name {
        v.clone_into(&mut d.name);
    }
    if let Some(v) = &x.slug {
        v.clone_into(&mut d.slug);
    }
    if x.description.is_some() {
        d.description = x.description.clone().filter(|s| !s.is_empty());
    }
    if let Some(v) = x.combine {
        d.combine = v;
    }
    if let Some(v) = x.auto_incident {
        d.auto_incident = v;
    }
    if let Some(v) = x.show_uptime {
        d.show_uptime = v;
    }
    if let Some(v) = x.show_response_time {
        d.show_response_time = v;
    }
    if let Some(v) = x.show_regions {
        d.show_regions = v;
    }
    if let Some(v) = x.sla_target {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let h = (v.clamp(0.0, 100.0) * 100.0).round() as u16;
        d.sla_target = (h > 0).then_some(h);
    }
}

async fn create_component(State(st): State<AppState>, c: Caller, b: Bytes) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let x: ComponentIn = match body(&b) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(name) = x.name.clone() else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "name is required",
        );
    };
    let mut d = ComponentDef::new(
        x.slug
            .clone()
            .unwrap_or_else(|| yasp_db::repo::slugify(&name)),
        &name,
    );
    apply_component(&mut d, &x);
    let created = match components::create(&st.db, d, yasp_db::now_ms()).await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    if let Some(ms) = &x.monitors {
        let links: Vec<_> = ms
            .iter()
            .map(|m| (*m, yasp_model::DownAs::MajorOutage))
            .collect();
        if let Err(e) = components::set_monitors(&st.db, created.id, &links).await {
            return db_error(e);
        }
    }
    c.audit(
        &st,
        "component.create",
        "component",
        Some(created.id.to_string()),
        Some(json!({ "name": created.def.name })),
    )
    .await;
    match component_json(&st, &created).await {
        Ok(v) => (StatusCode::CREATED, axum::Json(v)).into_response(),
        Err(e) => db_error(e),
    }
}

async fn patch_component(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: ComponentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let x: ComponentIn = match body(&b) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(existing)) = components::get(&st.db, id).await else {
        return error(StatusCode::NOT_FOUND, "not_found", "no such component");
    };
    let mut d = existing.def.clone();
    apply_component(&mut d, &x);
    let saved = match components::update(&st.db, id, d, yasp_db::now_ms()).await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    if let Some(ms) = &x.monitors {
        let links: Vec<_> = ms
            .iter()
            .map(|m| (*m, yasp_model::DownAs::MajorOutage))
            .collect();
        if let Err(e) = components::set_monitors(&st.db, id, &links).await {
            return db_error(e);
        }
    }
    c.audit(
        &st,
        "component.update",
        "component",
        Some(id.to_string()),
        serde_json::from_slice(&b).ok(),
    )
    .await;
    match component_json(&st, &saved).await {
        Ok(v) => ok(v),
        Err(e) => db_error(e),
    }
}

async fn delete_component(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: ComponentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match components::delete(&st.db, id).await {
        Ok(true) => {
            c.audit(
                &st,
                "component.delete",
                "component",
                Some(id.to_string()),
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "not_found", "no such component"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct StatusIn {
    status: ComponentStatus,
    reason: Option<String>,
    /// Seconds until it lapses; omit for "until cleared".
    expires_in_s: Option<i64>,
}

async fn set_status(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: ComponentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let s: StatusIn = match body(&b) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let now = yasp_db::now_ms();
    let expires = s.expires_in_s.map(|e| now + e * 1000);
    match components::set_override(
        &st.db,
        id,
        s.status,
        s.reason.as_deref(),
        expires,
        None,
        now,
    )
    .await
    {
        Ok(()) => {
            c.audit(
                &st,
                "component.override",
                "component",
                Some(id.to_string()),
                Some(json!({ "status": s.status, "reason": s.reason })),
            )
            .await;
            ok(
                json!({ "status": s.status, "expires_at": expires.map(iso), "note": "the status page updates within seconds" }),
            )
        }
        Err(e) => db_error(e),
    }
}

async fn clear_status(State(st): State<AppState>, c: Caller, Path(raw): Path<String>) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: ComponentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match components::clear_override(&st.db, id, None, yasp_db::now_ms()).await {
        Ok(()) => {
            c.audit(
                &st,
                "component.override-clear",
                "component",
                Some(id.to_string()),
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => db_error(e),
    }
}

// ---------------------------------------------------------------------- incidents ---

pub(crate) async fn incident_json(
    st: &AppState,
    i: &Incident,
    with_updates: bool,
) -> yasp_db::Result<Value> {
    let mut v = json!({
        "id": i.id,
        "kind": i.kind,
        "title": i.title,
        "status": i.phase.as_str(),
        "impact": i.impact,
        "draft": i.published_at.is_none(),
        "automatic": i.auto,
        "components": i.components.iter().map(|(c, s)| json!({ "id": c, "status": s })).collect::<Vec<_>>(),
        "started_at": i.started_at.map(iso),
        "resolved_at": i.resolved_at.map(iso),
        "scheduled_start": i.scheduled_start.map(iso),
        "scheduled_end": i.scheduled_end.map(iso),
        "published_at": i.published_at.map(iso),
        "created_at": iso(i.created_at),
        "updated_at": iso(i.updated_at),
        "url": format!("{}/incidents/{}", st.probe_api.base_url, i.id),
    });
    if with_updates {
        let ups = incidents::updates(&st.db, i.id).await?;
        v["updates"] = ups
            .iter()
            .map(|u| json!({ "id": u.id, "status": u.status, "body": u.body_md, "notified": u.notify, "at": iso(u.display_at), "edited_at": u.edited_at.map(iso) }))
            .collect();
    }
    Ok(v)
}

#[derive(Deserialize)]
struct IncidentsQuery {
    /// `open` (default), `drafts`, or `recent` (last 30 days).
    state: Option<String>,
}

async fn list_incidents(
    State(st): State<AppState>,
    c: Caller,
    Query(q): Query<IncidentsQuery>,
) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    let now = yasp_db::now_ms();
    let list = match q.state.as_deref().unwrap_or("open") {
        "drafts" => incidents::drafts(&st.db).await,
        "recent" => incidents::between(&st.db, now - 30 * 86_400_000, now).await,
        _ => incidents::open(&st.db).await,
    };
    match list {
        Ok(all) => {
            let mut out = Vec::new();
            for i in &all {
                match incident_json(&st, i, false).await {
                    Ok(v) => out.push(v),
                    Err(e) => return db_error(e),
                }
            }
            ok(json!({ "incidents": out }))
        }
        Err(e) => db_error(e),
    }
}

async fn get_incident(State(st): State<AppState>, c: Caller, Path(raw): Path<String>) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    let id: IncidentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match incidents::get(&st.db, id).await {
        Ok(Some(i)) => match incident_json(&st, &i, true).await {
            Ok(v) => ok(v),
            Err(e) => db_error(e),
        },
        Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "no such incident"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct CompStatusIn {
    id: ComponentId,
    status: Option<ComponentStatus>,
}

#[derive(Deserialize)]
struct IncidentIn {
    title: String,
    body: String,
    #[serde(default = "investigating")]
    status: yasp_model::IncidentStatus,
    #[serde(default = "minor")]
    impact: yasp_model::Impact,
    #[serde(default)]
    components: Vec<CompStatusIn>,
    #[serde(default = "yes")]
    publish: bool,
    #[serde(default = "yes")]
    notify: bool,
}

const fn investigating() -> yasp_model::IncidentStatus {
    yasp_model::IncidentStatus::Investigating
}
const fn minor() -> yasp_model::Impact {
    yasp_model::Impact::Minor
}
const fn yes() -> bool {
    true
}

async fn create_incident(State(st): State<AppState>, c: Caller, b: Bytes) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let x: IncidentIn = match body(&b) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let n = NewIncident {
        title: x.title,
        impact: x.impact,
        status: x.status,
        body_md: x.body,
        components: x.components.iter().map(|c| (c.id, c.status)).collect(),
        publish: x.publish,
        notify: x.notify,
        started_at: None,
        created_by: None,
        source: Source::Api,
    };
    match incidents::create_incident(&st.db, n, yasp_db::now_ms()).await {
        Ok(i) => {
            c.audit(
                &st,
                "incident.create",
                "incident",
                Some(i.id.to_string()),
                Some(json!({ "title": i.title, "published": i.published_at.is_some() })),
            )
            .await;
            match incident_json(&st, &i, true).await {
                Ok(v) => (StatusCode::CREATED, axum::Json(v)).into_response(),
                Err(e) => db_error(e),
            }
        }
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct UpdateIn {
    status: String,
    body: String,
    #[serde(default = "yes")]
    notify: bool,
    #[serde(default)]
    components: Vec<CompStatusIn>,
}

async fn post_update(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: IncidentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let x: UpdateIn = match body(&b) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let u = NewUpdate {
        status: x.status.clone(),
        body_md: x.body,
        components: x.components.iter().map(|c| (c.id, c.status)).collect(),
        notify: x.notify,
        created_by: None,
    };
    match incidents::add_update(&st.db, id, u, yasp_db::now_ms()).await {
        Ok(_) => {
            c.audit(
                &st,
                "incident.updates",
                "incident",
                Some(id.to_string()),
                Some(json!({ "status": x.status })),
            )
            .await;
            match incidents::get(&st.db, id).await {
                Ok(Some(i)) => match incident_json(&st, &i, true).await {
                    Ok(v) => ok(v),
                    Err(e) => db_error(e),
                },
                Ok(None) => error(StatusCode::NOT_FOUND, "not_found", "no such incident"),
                Err(e) => db_error(e),
            }
        }
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct PublishIn {
    #[serde(default = "yes")]
    notify: bool,
}

async fn publish(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: IncidentId = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let x: PublishIn = if b.is_empty() {
        PublishIn { notify: true }
    } else {
        match body(&b) {
            Ok(x) => x,
            Err(r) => return r,
        }
    };
    match incidents::publish(&st.db, id, x.notify, yasp_db::now_ms()).await {
        Ok(i) => {
            c.audit(
                &st,
                "incident.publish",
                "incident",
                Some(id.to_string()),
                None,
            )
            .await;
            match incident_json(&st, &i, true).await {
                Ok(v) => ok(v),
                Err(e) => db_error(e),
            }
        }
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct MaintenanceIn {
    title: String,
    #[serde(default)]
    body: String,
    starts_at: Value,
    ends_at: Value,
    #[serde(default)]
    components: Vec<ComponentId>,
    #[serde(default = "yes")]
    auto_start: bool,
    #[serde(default = "yes")]
    auto_complete: bool,
    #[serde(default = "yes")]
    notify: bool,
}

async fn create_maintenance(State(st): State<AppState>, c: Caller, b: Bytes) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let x: MaintenanceIn = match body(&b) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (Some(start), Some(end)) = (parse_time(&x.starts_at), parse_time(&x.ends_at)) else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "starts_at and ends_at: RFC 3339 times or unix milliseconds",
        );
    };
    let n = NewMaintenance {
        title: x.title,
        body_md: x.body,
        scheduled_start: start,
        scheduled_end: end,
        components: x.components,
        auto_start: x.auto_start,
        auto_complete: x.auto_complete,
        notify: x.notify,
        created_by: None,
    };
    match incidents::schedule_maintenance(&st.db, n, yasp_db::now_ms()).await {
        Ok(i) => {
            c.audit(
                &st,
                "maintenance.create",
                "incident",
                Some(i.id.to_string()),
                Some(json!({ "title": i.title })),
            )
            .await;
            match incident_json(&st, &i, true).await {
                Ok(v) => (StatusCode::CREATED, axum::Json(v)).into_response(),
                Err(e) => db_error(e),
            }
        }
        Err(e) => db_error(e),
    }
}

// ------------------------------------------------------------- subscribers, audit ---

#[derive(Deserialize)]
struct SubscribersQuery {
    /// A status page's slug; the main page if left out.
    page: Option<String>,
}

async fn list_subscribers(
    State(st): State<AppState>,
    c: Caller,
    Query(q): Query<SubscribersQuery>,
) -> Response {
    if let Err(r) = c.require(Role::Admin) {
        return r;
    }
    let page = match q.page.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => pages::ensure_default(&st.db, yasp_db::now_ms()).await,
        Some(slug) => match pages::by_slug(&st.db, slug).await {
            Ok(Some(p)) => Ok(p),
            Ok(None) => return error(StatusCode::NOT_FOUND, "not_found", "no such page"),
            Err(e) => Err(e),
        },
    };
    let page = match page {
        Ok(p) => p,
        Err(e) => return db_error(e),
    };
    let result = async {
        let counts = subscribers::counts(&st.db, page.id).await?;
        let all = subscribers::list(&st.db, page.id, None, 100_000, 0).await?;
        Ok::<_, yasp_db::Error>(json!({
            "page": page.slug,
            "counts": { "email": counts.email, "push": counts.push, "pending": counts.pending, "suppressed": counts.suppressed },
            "subscribers": all.iter().map(|s| json!({
                "id": s.id,
                "kind": s.kind.as_str(),
                "email": s.email,
                "confirmed": s.confirmed_at.is_some(),
                "suppressed": s.suppressed_at.is_some(),
                "components": s.components,
                "created_at": iso(s.created_at),
            })).collect::<Vec<_>>(),
        }))
    }
    .await;
    match result {
        Ok(v) => ok(v),
        Err(e) => db_error(e),
    }
}

async fn delete_subscriber(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
) -> Response {
    if let Err(r) = c.require(Role::Admin) {
        return r;
    }
    let id: uuid::Uuid = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match subscribers::delete(&st.db, id).await {
        Ok(true) => {
            c.audit(
                &st,
                "subscriber.delete",
                "subscriber",
                Some(id.to_string()),
                None,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "not_found", "no such subscriber"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct AuditQ {
    before: Option<i64>,
    limit: Option<u64>,
}

async fn list_audit(State(st): State<AppState>, c: Caller, Query(q): Query<AuditQ>) -> Response {
    if let Err(r) = c.require(Role::Admin) {
        return r;
    }
    let f = audit::Filter {
        before: q.before,
        ..audit::Filter::default()
    };
    match audit::list(&st.db, &f, q.limit.unwrap_or(100).min(1000)).await {
        Ok(all) => ok(json!({
            "entries": all.iter().map(|e| json!({
                "id": e.id, "at": iso(e.at), "actor_kind": e.actor_kind, "actor_id": e.actor_id,
                "action": e.action, "entity_type": e.entity_type, "entity_id": e.entity_id, "detail": e.detail, "ip": e.ip,
            })).collect::<Vec<_>>(),
        })),
        Err(e) => db_error(e),
    }
}

async fn list_alerts(State(st): State<AppState>, c: Caller) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    match yasp_db::repo::alerts::recent(&st.db, 50).await {
        Ok(all) => ok(json!({
            "alerts": all.iter().map(|e| json!({
                "id": e.id, "monitor_id": e.monitor_id, "started_at": iso(e.started_at),
                "acknowledged_at": e.acked_at.map(iso), "escalated_at": e.escalated_at.map(iso), "resolved_at": e.resolved_at.map(iso),
            })).collect::<Vec<_>>(),
        })),
        Err(e) => db_error(e),
    }
}

async fn ack_alert(State(st): State<AppState>, c: Caller, Path(raw): Path<String>) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: uuid::Uuid = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match yasp_db::repo::alerts::ack(&st.db, id, None, "api", yasp_db::now_ms()).await {
        Ok(first) => {
            c.audit(&st, "alert.ack", "alert", Some(id.to_string()), None)
                .await;
            ok(json!({ "acknowledged": true, "already": !first }))
        }
        Err(e) => db_error(e),
    }
}

// ------------------------------------------------------------------------ metrics ---

fn metric_json(m: &yasp_db::repo::metrics::Metric) -> Value {
    use yasp_db::repo::metrics::Source;
    json!({
        "id": m.id,
        "page_id": m.page_id,
        "name": m.name,
        "unit": m.unit,
        "decimals": m.decimals,
        "source": match m.source { Source::Push => "push", Source::Monitor(_) => "monitor" },
        "monitor_id": match m.source { Source::Monitor(id) => Some(id), Source::Push => None },
    })
}

async fn list_metrics(State(st): State<AppState>, c: Caller) -> Response {
    if let Err(r) = c.require(Role::Viewer) {
        return r;
    }
    match yasp_db::repo::metrics::all(&st.db).await {
        Ok(all) => ok(json!({ "metrics": all.iter().map(metric_json).collect::<Vec<_>>() })),
        Err(e) => db_error(e),
    }
}

/// One point: `{"value": 12.5}` (now), or with `"timestamp"` (RFC 3339 or Unix ms).
#[derive(Deserialize)]
struct PointIn {
    value: f64,
    #[serde(default)]
    timestamp: Option<Value>,
}

/// A body: one point, or `{"points": [...]}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum PointsIn {
    Many { points: Vec<PointIn> },
    One(PointIn),
}

fn point_time(v: Option<&Value>, now: i64) -> Result<i64, Response> {
    match v {
        None | Some(Value::Null) => Ok(now),
        Some(v) => parse_time(v).ok_or_else(|| {
            error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                "timestamp: RFC 3339, or Unix milliseconds",
            )
        }),
    }
}

async fn push_points(
    State(st): State<AppState>,
    c: Caller,
    Path(raw): Path<String>,
    b: Bytes,
) -> Response {
    if let Err(r) = c.require(Role::Editor) {
        return r;
    }
    let id: uuid::Uuid = match id(&raw) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let metric = match yasp_db::repo::metrics::get(&st.db, id).await {
        Ok(Some(m)) => m,
        Ok(None) => return error(StatusCode::NOT_FOUND, "not_found", "no such metric"),
        Err(e) => return db_error(e),
    };
    if metric.source != yasp_db::repo::metrics::Source::Push {
        return error(
            StatusCode::CONFLICT,
            "conflict",
            "this metric shows a monitor's response time; it doesn't take points",
        );
    }
    let input: PointsIn = match body(&b) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = yasp_db::now_ms();
    let raw_points = match input {
        PointsIn::Many { points } => points,
        PointsIn::One(p) => vec![p],
    };
    let mut points = Vec::with_capacity(raw_points.len());
    for p in &raw_points {
        match point_time(p.timestamp.as_ref(), now) {
            Ok(t) => points.push((t, p.value)),
            Err(r) => return r,
        }
    }
    match yasp_db::repo::metrics::push(&st.db, id, &points, now).await {
        Ok(n) => (StatusCode::ACCEPTED, axum::Json(json!({ "accepted": n }))).into_response(),
        Err(e) => db_error(e),
    }
}
