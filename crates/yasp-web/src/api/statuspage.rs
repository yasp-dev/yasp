//! The Atlassian Statuspage-compatible public API (v2): same paths, field names and enum
//! values, so existing clients, aggregators and browser extensions read a yasp page as-is.
//! Only public data; nothing on a private page.

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};
use yasp_db::repo::incidents::{self, Incident, Phase};
use yasp_db::repo::pages::Page;
use yasp_db::repo::{components, groups, state};
use yasp_engine::Banner;
use yasp_model::{ComponentStatus, Impact, IncidentKind, MaintenanceStatus};

use super::iso;
use crate::AppState;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/summary.json", get(summary))
        .route("/status.json", get(status))
        .route("/components.json", get(components_json))
        .route("/incidents.json", get(incidents_all))
        .route("/incidents/unresolved.json", get(incidents_unresolved))
        .route("/scheduled-maintenances.json", get(maint_all))
        .route("/scheduled-maintenances/upcoming.json", get(maint_upcoming))
        .route("/scheduled-maintenances/active.json", get(maint_active))
}

fn respond(v: Value) -> Response {
    let mut r = axum::Json(v).into_response();
    let h = r.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=30"),
    );
    r
}

struct Snapshot {
    page: Page,
    components: Vec<Value>,
    statuses: Vec<ComponentStatus>,
    open: Vec<Incident>,
    recent: Vec<Incident>,
}

async fn snapshot(st: &AppState) -> Result<Snapshot, Response> {
    let page = crate::public::load_page(st).await?;
    if page.private {
        return Err(crate::public_not_found());
    }
    let built: yasp_db::Result<Snapshot> = async {
        let pid = page.id.to_string();
        let mut all = components::list(&st.db).await?;
        let mem = crate::public::members(st, &page).await?;
        if let Some(m) = &mem {
            all.retain(|c| m.contains(&c.id));
        }
        let lay = groups::layout(&st.db, page.id).await?;
        groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
        let mut out = Vec::new();
        let mut statuses = Vec::new();
        for (pos, c) in all.iter().enumerate() {
            let cur = state::load_component_status(&st.db, c.id).await?;
            let s = cur.map_or(ComponentStatus::Operational, |s| s.status);
            statuses.push(s);
            out.push(json!({
                "id": c.id, "name": c.def.name, "status": s,
                "created_at": iso(c.created_at), "updated_at": iso(cur.map_or(c.updated_at, |s| s.since)),
                "position": pos + 1, "description": c.def.description, "showcase": true, "start_date": null,
                "group_id": lay.get(&c.id).and_then(|(g, _)| *g), "page_id": pid, "group": false, "only_show_if_degraded": false,
            }));
        }
        for g in groups::list(&st.db, page.id).await? {
            let members: Vec<_> = all.iter().filter(|c| lay.get(&c.id).and_then(|(gid, _)| *gid) == Some(g.id)).collect();
            if members.is_empty() {
                continue;
            }
            let worst = out
                .iter()
                .filter(|v| v["group_id"] == json!(g.id))
                .filter_map(|v| v["status"].as_str())
                .max_by_key(|s| match *s {
                    "major_outage" => 4,
                    "partial_outage" => 3,
                    "degraded_performance" => 2,
                    "under_maintenance" => 1,
                    _ => 0,
                })
                .unwrap_or("operational")
                .to_owned();
            out.push(json!({
                "id": g.id, "name": g.name, "status": worst, "created_at": null, "updated_at": null,
                "position": g.position, "description": null, "showcase": false, "start_date": null,
                "group_id": null, "page_id": pid, "group": true, "only_show_if_degraded": false,
                "components": members.iter().map(|c| c.id).collect::<Vec<_>>(),
            }));
        }
        let now = yasp_db::now_ms();
        Ok(Snapshot {
            components: out,
            statuses,
            open: incidents::open(&st.db).await?.into_iter().filter(|i| crate::public::shows(mem.as_ref(), i)).collect(),
            recent: incidents::between(&st.db, now - 90 * 86_400_000, now).await?.into_iter().filter(|i| crate::public::shows(mem.as_ref(), i)).collect(),
            page: page.clone(),
        })
    }
    .await;
    built.map_err(crate::auth::internal_error)
}

fn page_json(_st: &AppState, p: &Page) -> Value {
    json!({
        "id": p.id, "name": p.name, "url": crate::public::page_base(p),
        "time_zone": p.timezone, "updated_at": iso(yasp_db::now_ms()),
    })
}

fn status_json(s: &Snapshot) -> Value {
    let maint = s.open.iter().any(|i| {
        matches!(
            i.phase,
            Phase::Maintenance(MaintenanceStatus::InProgress | MaintenanceStatus::Verifying)
        )
    });
    let impacts: Vec<Impact> = s
        .open
        .iter()
        .filter(|i| i.kind == IncidentKind::Incident)
        .map(|i| i.impact)
        .collect();
    let banner = Banner::compute(&s.statuses, maint, &impacts);
    let description = match banner {
        Banner::Operational => "All Systems Operational",
        Banner::Maintenance => "Service Under Maintenance",
        Banner::Degraded => "Minor Service Outage",
        Banner::PartialOutage => "Partial System Outage",
        Banner::MajorOutage => "Major System Outage",
    };
    json!({ "indicator": banner.indicator(), "description": description })
}

async fn incident_json(st: &AppState, page: &Page, i: &Incident) -> Value {
    let ups = incidents::updates(&st.db, i.id).await.unwrap_or_default();
    let names: Vec<Value> = {
        let mut v = Vec::new();
        let visible = crate::public::members(st, page).await.ok().flatten();
        for (c, _) in &i.components {
            if visible.as_ref().is_some_and(|m| !m.contains(c)) {
                continue; // limited to an audience: never in the public API
            }
            if let Ok(Some(x)) = components::get(&st.db, *c).await {
                v.push(json!({ "id": x.id, "name": x.def.name, "status": state::load_component_status(&st.db, x.id).await.ok().flatten().map_or(ComponentStatus::Operational, |s| s.status) }));
            }
        }
        v
    };
    let monitoring_at = ups
        .iter()
        .find(|u| u.status == "monitoring")
        .map(|u| iso(u.display_at));
    let mut v = json!({
        "id": i.id, "name": i.title, "status": i.phase.as_str(),
        "created_at": iso(i.created_at), "updated_at": iso(i.updated_at),
        "monitoring_at": monitoring_at, "resolved_at": i.resolved_at.map(iso),
        "impact": i.impact, "shortlink": format!("{}/incidents/{}", crate::public::page_base(page), i.id),
        "started_at": iso(i.started_at.or(i.scheduled_start).unwrap_or(i.created_at)), "page_id": page.id,
        "incident_updates": ups.iter().rev().map(|u| json!({
            "id": u.id, "status": u.status, "body": u.body_md, "incident_id": i.id,
            "created_at": iso(u.display_at), "updated_at": iso(u.edited_at.unwrap_or(u.display_at)), "display_at": iso(u.display_at),
            "affected_components": null,
        })).collect::<Vec<_>>(),
        "components": names,
    });
    if i.kind == IncidentKind::Incident {
        let pm = yasp_db::repo::postmortems::get(&st.db, i.id)
            .await
            .ok()
            .flatten()
            .filter(|p| p.published_at.is_some());
        v["postmortem_body"] = json!(pm.as_ref().map(|p| p.body_md.clone()));
        v["postmortem_published_at"] = json!(pm.as_ref().and_then(|p| p.published_at).map(iso));
        if pm.is_some() && i.phase.is_over() {
            v["status"] = json!("postmortem");
        }
    }
    if i.kind == IncidentKind::Maintenance {
        v["scheduled_for"] = json!(i.scheduled_start.map(iso));
        v["scheduled_until"] = json!(i.scheduled_end.map(iso));
    }
    v
}

async fn list_json(st: &AppState, page: &Page, list: &[Incident]) -> Vec<Value> {
    let mut out = Vec::new();
    for i in list {
        out.push(incident_json(st, page, i).await);
    }
    out
}

async fn summary(State(st): State<AppState>) -> Response {
    let s = match snapshot(&st).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let unresolved: Vec<Incident> = s
        .open
        .iter()
        .filter(|i| i.kind == IncidentKind::Incident)
        .cloned()
        .collect();
    let maint: Vec<Incident> = s
        .open
        .iter()
        .filter(|i| i.kind == IncidentKind::Maintenance)
        .cloned()
        .collect();
    respond(json!({
        "page": page_json(&st, &s.page),
        "components": s.components,
        "incidents": list_json(&st, &s.page, &unresolved).await,
        "scheduled_maintenances": list_json(&st, &s.page, &maint).await,
        "status": status_json(&s),
    }))
}

async fn status(State(st): State<AppState>) -> Response {
    match snapshot(&st).await {
        Ok(s) => respond(json!({ "page": page_json(&st, &s.page), "status": status_json(&s) })),
        Err(r) => r,
    }
}

async fn components_json(State(st): State<AppState>) -> Response {
    match snapshot(&st).await {
        Ok(s) => respond(json!({ "page": page_json(&st, &s.page), "components": s.components })),
        Err(r) => r,
    }
}

async fn incidents_view(
    st: &AppState,
    pick: impl Fn(&Snapshot) -> Vec<Incident>,
    key: &str,
) -> Response {
    match snapshot(st).await {
        Ok(s) => {
            let list = pick(&s);
            let items = list_json(st, &s.page, &list).await;
            respond(json!({ "page": page_json(st, &s.page), key: items }))
        }
        Err(r) => r,
    }
}

async fn incidents_all(State(st): State<AppState>) -> Response {
    incidents_view(
        &st,
        |s| {
            s.recent
                .iter()
                .filter(|i| i.kind == IncidentKind::Incident)
                .cloned()
                .collect()
        },
        "incidents",
    )
    .await
}

async fn incidents_unresolved(State(st): State<AppState>) -> Response {
    incidents_view(
        &st,
        |s| {
            s.open
                .iter()
                .filter(|i| i.kind == IncidentKind::Incident)
                .cloned()
                .collect()
        },
        "incidents",
    )
    .await
}

async fn maint_all(State(st): State<AppState>) -> Response {
    incidents_view(
        &st,
        |s| {
            s.recent
                .iter()
                .chain(&s.open)
                .filter(|i| i.kind == IncidentKind::Maintenance)
                .cloned()
                .fold(Vec::new(), |mut v: Vec<Incident>, i| {
                    if !v.iter().any(|x| x.id == i.id) {
                        v.push(i);
                    }
                    v
                })
        },
        "scheduled_maintenances",
    )
    .await
}

async fn maint_upcoming(State(st): State<AppState>) -> Response {
    incidents_view(
        &st,
        |s| {
            s.open
                .iter()
                .filter(|i| i.phase == Phase::Maintenance(MaintenanceStatus::Scheduled))
                .cloned()
                .collect()
        },
        "scheduled_maintenances",
    )
    .await
}

async fn maint_active(State(st): State<AppState>) -> Response {
    incidents_view(
        &st,
        |s| {
            s.open
                .iter()
                .filter(|i| {
                    matches!(
                        i.phase,
                        Phase::Maintenance(
                            MaintenanceStatus::InProgress | MaintenanceStatus::Verifying
                        )
                    )
                })
                .cloned()
                .collect()
        },
        "scheduled_maintenances",
    )
    .await
}
