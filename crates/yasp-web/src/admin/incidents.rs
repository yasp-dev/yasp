//! Incidents and maintenance: list, compose, update, publish drafts, schedule maintenance.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::incidents::{self, Incident, NewIncident, NewMaintenance, NewUpdate, Source};
use yasp_db::repo::{components, pages};
use yasp_model::{
    ComponentId, ComponentStatus, Impact, IncidentId, IncidentKind, IncidentStatus,
    MaintenanceStatus, Role, UnixMs,
};

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/incidents", get(list).post(create_incident))
        .route("/incidents/new", get(new_incident))
        .route("/incidents/{id}", get(detail))
        .route("/incidents/{id}/updates", post(post_update))
        .route("/incidents/{id}/publish", post(publish))
        .route("/incidents/{id}/reopen", post(reopen))
        .route("/incidents/{id}/postmortem", post(save_postmortem))
        .route("/incidents/{id}/cancel-sends", post(cancel_sends))
        .route("/incidents/{id}/delete", post(delete_draft))
        .route(
            "/incidents/{id}/updates/{uid}/edit",
            get(edit_update_form).post(edit_update),
        )
        .route("/maintenance", post(create_maintenance))
        .route("/maintenance/new", get(new_maintenance))
}

/// A component row in the composer: its select value (`""` = not affected).
pub(crate) struct CompPick {
    id: String,
    name: String,
    value: String,
}

const STATUS_CHOICES: &[(&str, &str)] = &[
    ("", "Not affected"),
    ("affected", "Affected (no status change)"),
    ("operational", "Operational"),
    ("degraded_performance", "Degraded performance"),
    ("partial_outage", "Partial outage"),
    ("major_outage", "Major outage"),
];

async fn comp_picks(
    st: &AppState,
    current: &[(ComponentId, Option<ComponentStatus>)],
) -> yasp_db::Result<Vec<CompPick>> {
    Ok(components::list(&st.db)
        .await?
        .into_iter()
        .map(|c| {
            let value = match current.iter().find(|(id, _)| *id == c.id) {
                None => String::new(),
                Some((_, None)) => "affected".into(),
                Some((_, Some(s))) => s.to_string(),
            };
            CompPick {
                id: c.id.to_string(),
                name: c.def.name,
                value,
            }
        })
        .collect())
}

fn picks_from(form: &FormData) -> Vec<(ComponentId, Option<ComponentStatus>)> {
    form.0
        .iter()
        .filter_map(|(k, v)| {
            let id: ComponentId = k.strip_prefix("comp_")?.parse().ok()?;
            match v.as_str() {
                "" => None,
                "affected" => Some((id, None)),
                s => Some((id, Some(s.parse().ok()?))),
            }
        })
        .collect()
}

/// Templates of one kind for the composer's picker: (id, name).
async fn template_choices(
    st: &AppState,
    kind: IncidentKind,
) -> yasp_db::Result<Vec<(String, String)>> {
    Ok(yasp_db::repo::templates::list(&st.db)
        .await?
        .into_iter()
        .filter(|t| t.def.kind == kind)
        .map(|t| (t.id.to_string(), t.def.name))
        .collect())
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct TemplateQuery {
    template: Option<uuid::Uuid>,
}

// ------------------------------------------------------------------------- list ---

struct Line {
    id: String,
    title: String,
    kind: String,
    status: String,
    when: String,
}

fn line(i: &Incident) -> Line {
    Line {
        id: i.id.to_string(),
        title: i.title.clone(),
        kind: i.kind.to_string(),
        status: i.phase.to_string(),
        when: when(i.scheduled_start.or(i.started_at).unwrap_or(i.created_at)),
    }
}

#[derive(Template)]
#[template(path = "admin/incidents.html")]
struct ListTpl {
    nav: Nav,
    drafts: Vec<Line>,
    open: Vec<Line>,
    recent: Vec<Line>,
    can_edit: bool,
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    let built: yasp_db::Result<ListTpl> = async {
        let now = yasp_db::now_ms();
        let recent = incidents::between(&st.db, now - 30 * 86_400_000, now)
            .await?
            .iter()
            .filter(|i| i.phase.is_over())
            .map(line)
            .collect();
        Ok(ListTpl {
            nav: Nav::new(&user, "incidents", n.ok),
            drafts: incidents::drafts(&st.db).await?.iter().map(line).collect(),
            open: incidents::open(&st.db).await?.iter().map(line).collect(),
            recent,
            can_edit: user.role >= Role::Editor,
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

// --------------------------------------------------------------------- composer ---

#[derive(Template)]
#[template(path = "admin/incident_form.html")]
struct IncidentFormTpl {
    nav: Nav,
    title: String,
    impact: String,
    status: String,
    body: String,
    comps: Vec<CompPick>,
    choices: &'static [(&'static str, &'static str)],
    publish: bool,
    notify: bool,
    error: Option<String>,
    templates: Vec<(String, String)>,
}

async fn new_incident(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<TemplateQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let tpl = match q.template {
        Some(id) => yasp_db::repo::templates::get(&st.db, id)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    if let Some(t) = tpl {
        let current: Vec<_> = t.def.components.iter().map(|c| (*c, None)).collect();
        return match comp_picks(&st, &current).await {
            Ok(comps) => render(&IncidentFormTpl {
                templates: template_choices(&st, IncidentKind::Incident)
                    .await
                    .unwrap_or_default(),
                nav: Nav::new(&user, "incidents", None),
                title: t.def.title,
                impact: t.def.impact.to_string(),
                status: t.def.status,
                body: t.def.body_md,
                comps,
                choices: STATUS_CHOICES,
                publish: true,
                notify: true,
                error: None,
            }),
            Err(e) => internal_error(e),
        };
    }
    match comp_picks(&st, &[]).await {
        Ok(comps) => render(&IncidentFormTpl {
            templates: template_choices(&st, IncidentKind::Incident)
                .await
                .unwrap_or_default(),
            nav: Nav::new(&user, "incidents", None),
            title: String::new(),
            impact: "minor".into(),
            status: "investigating".into(),
            body: String::new(),
            comps,
            choices: STATUS_CHOICES,
            publish: true,
            notify: true,
            error: None,
        }),
        Err(e) => internal_error(e),
    }
}

async fn create_incident(
    State(st): State<AppState>,
    user: CurrentUser,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    if form.text("body").is_none() {
        return match comp_picks(&st, &picks_from(&form)).await {
            Ok(comps) => render_invalid(&IncidentFormTpl {
                templates: template_choices(&st, IncidentKind::Incident)
                    .await
                    .unwrap_or_default(),
                nav: Nav::new(&user, "incidents", None),
                title: form.get("title").unwrap_or_default().to_owned(),
                impact: form.get("impact").unwrap_or("minor").to_owned(),
                status: form.get("status").unwrap_or("investigating").to_owned(),
                body: String::new(),
                comps,
                choices: STATUS_CHOICES,
                publish: form.checked("publish"),
                notify: form.checked("notify"),
                error: Some("Write a message: it is what visitors and subscribers read.".into()),
            }),
            Err(e) => internal_error(e),
        };
    }
    let picks = picks_from(&form);
    let n = NewIncident {
        title: form.text("title").unwrap_or_default(),
        impact: form
            .get("impact")
            .and_then(|v| v.parse().ok())
            .unwrap_or(Impact::Minor),
        status: form
            .get("status")
            .and_then(|v| v.parse().ok())
            .unwrap_or(IncidentStatus::Investigating),
        body_md: form.get("body").unwrap_or_default().trim().to_owned(),
        components: picks.clone(),
        publish: form.checked("publish"),
        notify: form.checked("notify"),
        started_at: None,
        created_by: Some(user.user_id),
        source: Source::Manual,
    };
    match incidents::create_incident(&st.db, n, yasp_db::now_ms()).await {
        Ok(i) => done(
            &format!("/admin/incidents/{}", i.id),
            if i.published_at.is_some() {
                "Incident published"
            } else {
                "Draft saved"
            },
        ),
        Err(e) => match user_error(e) {
            Err(r) => r,
            Ok(msg) => match comp_picks(&st, &picks).await {
                Ok(comps) => render_invalid(&IncidentFormTpl {
                    templates: template_choices(&st, IncidentKind::Incident)
                        .await
                        .unwrap_or_default(),
                    nav: Nav::new(&user, "incidents", None),
                    title: form.get("title").unwrap_or_default().to_owned(),
                    impact: form.get("impact").unwrap_or("minor").to_owned(),
                    status: form.get("status").unwrap_or("investigating").to_owned(),
                    body: form.get("body").unwrap_or_default().to_owned(),
                    comps,
                    choices: STATUS_CHOICES,
                    publish: form.checked("publish"),
                    notify: form.checked("notify"),
                    error: Some(msg),
                }),
                Err(e) => internal_error(e),
            },
        },
    }
}

// ----------------------------------------------------------------------- detail ---

struct UpdateLine {
    id: String,
    status: String,
    when: String,
    html: String,
    notified: bool,
    edited: bool,
}

#[derive(Template)]
#[template(path = "admin/incident.html")]
struct DetailTpl {
    nav: Nav,
    id: String,
    title: String,
    kind: String,
    phase: String,
    draft: bool,
    over: bool,
    schedule: Option<String>,
    updates: Vec<UpdateLine>,
    statuses: Vec<(&'static str, bool)>,
    comps: Vec<CompPick>,
    choices: &'static [(&'static str, &'static str)],
    can_edit: bool,
    error: Option<String>,
    /// Subscriber sends waiting out the hold: (how many, unix ms when they go).
    held: Option<(u64, i64)>,
    /// Opened by monitoring.
    auto: bool,
    /// Current impact (`none`, `minor`, `major`, `critical`).
    impact: String,
    /// A postmortem can be written: a published incident that's over.
    pm_open: bool,
    /// The postmortem's text, or an outline to fill in.
    pm_body: String,
    /// When the postmortem was published, if it is.
    pm_published: Option<String>,
    /// A draft is saved.
    pm_draft: bool,
}

/// The outline a new postmortem starts from.
const PM_OUTLINE: &str = "## Summary\n\nWhat happened, in two or three sentences.\n\n## Impact\n\nWho was affected, how, and for how long.\n\n## Timeline\n\n- 14:05 UTC: …\n\n## Root cause\n\n…\n\n## What we're changing\n\n- …\n";

fn next_statuses(i: &Incident) -> Vec<(&'static str, bool)> {
    let current = i.phase.as_str();
    let all: Vec<&'static str> = match i.kind {
        IncidentKind::Incident => IncidentStatus::ALL.iter().map(|s| s.as_str()).collect(),
        IncidentKind::Maintenance => MaintenanceStatus::ALL
            .iter()
            .filter(|s| **s != MaintenanceStatus::Scheduled)
            .map(|s| s.as_str())
            .collect(),
    };
    all.into_iter().map(|s| (s, s == current)).collect()
}

async fn detail_tpl(
    st: &AppState,
    user: &CurrentUser,
    id: IncidentId,
    notice: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<Option<DetailTpl>> {
    let Some(i) = incidents::get(&st.db, id).await? else {
        return Ok(None);
    };
    let mut updates: Vec<UpdateLine> = incidents::updates(&st.db, id)
        .await?
        .into_iter()
        .map(|u| UpdateLine {
            id: u.id.to_string(),
            status: u.status,
            when: when(u.display_at),
            html: crate::public::markdown(&u.body_md),
            notified: u.notify,
            edited: u.edited_at.is_some(),
        })
        .collect();
    updates.reverse();
    let held = match yasp_db::repo::deliveries::held_subscriber_sends(&st.db, id).await? {
        (n, Some(at), _) if n > 0 => Some((n, at)),
        (_, _, true) => {
            let page = yasp_db::repo::pages::ensure_default(&st.db, yasp_db::now_ms()).await?;
            let c = yasp_db::repo::subscribers::counts(&st.db, page.id).await?;
            let n = c.email + c.push;
            (n > 0).then(|| (n, yasp_db::now_ms() + i64::from(page.hold_seconds) * 1000))
        }
        _ => None,
    };
    let pm = yasp_db::repo::postmortems::get(&st.db, id).await?;
    Ok(Some(DetailTpl {
        pm_open: i.kind == IncidentKind::Incident && i.phase.is_over() && i.published_at.is_some(),
        pm_body: pm
            .as_ref()
            .map_or_else(|| PM_OUTLINE.to_owned(), |p| p.body_md.clone()),
        pm_published: pm.as_ref().and_then(|p| p.published_at).map(when),
        pm_draft: pm.as_ref().is_some_and(|p| p.published_at.is_none()),
        auto: i.auto,
        impact: i.impact.to_string(),
        held,
        nav: Nav::new(user, "incidents", notice),
        id: id.to_string(),
        title: i.title.clone(),
        kind: i.kind.to_string(),
        phase: i.phase.to_string(),
        draft: i.published_at.is_none(),
        over: i.phase.is_over(),
        schedule: match (i.scheduled_start, i.scheduled_end) {
            (Some(s), Some(e)) => Some(format!("{} – {}", when(s), when(e))),
            _ => None,
        },
        updates,
        statuses: next_statuses(&i),
        comps: comp_picks(st, &i.components).await?,
        choices: STATUS_CHOICES,
        can_edit: user.role >= Role::Editor,
        error,
    }))
}

async fn detail(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    Query(n): Query<Notice>,
) -> Response {
    let Ok(id) = id.parse() else {
        return crate::public_not_found();
    };
    match detail_tpl(&st, &user, id, n.ok, None).await {
        Ok(Some(t)) => render(&t),
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

/// Reopens a resolved incident as Investigating, with a new update.
async fn reopen(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    let Some(body) = form.text("body") else {
        return match detail_tpl(
            &st,
            &user,
            id,
            None,
            Some("Write a message: it is what visitors and subscribers read.".to_owned()),
        )
        .await
        {
            Ok(Some(t)) => render_invalid(&t),
            Ok(None) => crate::public_not_found(),
            Err(e) => internal_error(e),
        };
    };
    let notify = form.get("notify").is_some();
    match incidents::reopen(&st.db, id, &body, notify, yasp_db::now_ms()).await {
        Ok(()) => done(&format!("/admin/incidents/{id}"), "Incident reopened"),
        Err(yasp_db::Error::Invalid { reason, .. }) => {
            match detail_tpl(
                &st,
                &user,
                id,
                None,
                Some(format!("Can't reopen: {reason}.")),
            )
            .await
            {
                Ok(Some(t)) => render_invalid(&t),
                Ok(None) => crate::public_not_found(),
                Err(e) => internal_error(e),
            }
        }
        Err(yasp_db::Error::NotFound(_)) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

async fn post_update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    let missing = if form.text("status").is_none() {
        Some("Choose the new status.")
    } else if form.text("body").is_none() {
        Some("Write a message: it is what visitors and subscribers read.")
    } else {
        None
    };
    if let Some(msg) = missing {
        return match detail_tpl(&st, &user, id, None, Some(msg.to_owned())).await {
            Ok(Some(t)) => render_invalid(&t),
            Ok(None) => crate::public_not_found(),
            Err(e) => internal_error(e),
        };
    }
    let now = yasp_db::now_ms();
    // a changed severity applies before the update, so its notifications carry it
    if let Some(impact) = form.get("impact").and_then(|v| v.parse::<Impact>().ok()) {
        let current = incidents::get(&st.db, id)
            .await
            .ok()
            .flatten()
            .map(|i| i.impact);
        if current.is_some_and(|c| c != impact)
            && let Err(e) = incidents::set_impact(&st.db, id, impact, now).await
        {
            return internal_error(e);
        }
    }
    let u = NewUpdate {
        status: form.get("status").unwrap_or_default().to_owned(),
        body_md: form.get("body").unwrap_or_default().trim().to_owned(),
        components: picks_from(&form),
        notify: form.checked("notify"),
        created_by: Some(user.user_id),
    };
    match incidents::add_update(&st.db, id, u, now).await {
        Ok(_) => done(&format!("/admin/incidents/{id}"), "Update posted"),
        Err(e) => match user_error(e) {
            Err(r) => r,
            Ok(msg) => match detail_tpl(&st, &user, id, None, Some(msg)).await {
                Ok(Some(t)) => render_invalid(&t),
                Ok(None) => crate::public_not_found(),
                Err(e) => internal_error(e),
            },
        },
    }
}

async fn publish(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    match incidents::publish(&st.db, id, form.checked("notify"), yasp_db::now_ms()).await {
        Ok(_) => done(&format!("/admin/incidents/{id}"), "Incident published"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&format!("/admin/incidents/{id}"), &msg),
            Err(r) => r,
        },
    }
}

#[derive(Template)]
#[template(path = "admin/update_edit.html")]
struct EditUpdateTpl {
    nav: Nav,
    incident: String,
    title: String,
    update: String,
    status: String,
    body: String,
    error: Option<String>,
}

async fn edit_update_tpl(
    st: &AppState,
    user: &CurrentUser,
    id: IncidentId,
    uid: uuid::Uuid,
    body: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<Option<EditUpdateTpl>> {
    let Some(i) = incidents::get(&st.db, id).await? else {
        return Ok(None);
    };
    let Some(u) = incidents::updates(&st.db, id)
        .await?
        .into_iter()
        .find(|u| u.id == uid)
    else {
        return Ok(None);
    };
    Ok(Some(EditUpdateTpl {
        nav: Nav::new(user, "incidents", None),
        incident: id.to_string(),
        title: i.title,
        update: uid.to_string(),
        status: u.status,
        body: body.unwrap_or(u.body_md),
        error,
    }))
}

async fn edit_update_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Path((id, uid)): Path<(String, uuid::Uuid)>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    match edit_update_tpl(&st, &user, id, uid, None, None).await {
        Ok(Some(t)) => render(&t),
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

async fn edit_update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path((id, uid)): Path<(String, uuid::Uuid)>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    let body = form.get("body").unwrap_or_default().trim().to_owned();
    match incidents::edit_update(&st.db, uid, &body, yasp_db::now_ms()).await {
        Ok(()) => done(
            &format!("/admin/incidents/{id}"),
            "Update edited; nobody was notified again",
        ),
        Err(e) => match user_error(e) {
            Err(r) => r,
            Ok(msg) => match edit_update_tpl(&st, &user, id, uid, Some(body), Some(msg)).await {
                Ok(Some(t)) => render_invalid(&t),
                Ok(None) => crate::public_not_found(),
                Err(e) => internal_error(e),
            },
        },
    }
}

async fn delete_draft(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    match incidents::delete_draft(&st.db, id).await {
        Ok(()) => done("/admin/incidents", "Draft deleted"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&format!("/admin/incidents/{id}"), &msg),
            Err(r) => r,
        },
    }
}

async fn cancel_sends(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    match yasp_db::repo::deliveries::cancel_subscriber_sends(&st.db, id, yasp_db::now_ms()).await {
        Ok(n) => done(
            &format!("/admin/incidents/{id}"),
            &if n == 1 {
                "Cancelled 1 notification; the update stays posted".to_owned()
            } else {
                format!("Cancelled {n} notifications; the update stays posted")
            },
        ),
        Err(e) => internal_error(e),
    }
}

// ------------------------------------------------------------------ maintenance ---

#[derive(Template)]
#[template(path = "admin/maintenance_form.html")]
struct MaintenanceFormTpl {
    nav: Nav,
    title: String,
    body: String,
    start: String,
    end: String,
    tz: String,
    comps: Vec<CompPick>,
    error: Option<String>,
    templates: Vec<(String, String)>,
}

async fn new_maintenance(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<TemplateQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let tz = pages::default_page(&st.db)
        .await
        .ok()
        .flatten()
        .map_or_else(|| "UTC".into(), |p| p.timezone);
    let tpl = match q.template {
        Some(id) => yasp_db::repo::templates::get(&st.db, id)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let current: Vec<_> = tpl
        .as_ref()
        .map(|t| t.def.components.iter().map(|c| (*c, None)).collect())
        .unwrap_or_default();
    match comp_picks(&st, &current).await {
        Ok(comps) => render(&MaintenanceFormTpl {
            templates: template_choices(&st, IncidentKind::Maintenance)
                .await
                .unwrap_or_default(),
            nav: Nav::new(&user, "incidents", None),
            title: tpl
                .as_ref()
                .map(|t| t.def.title.clone())
                .unwrap_or_default(),
            body: tpl
                .as_ref()
                .map(|t| t.def.body_md.clone())
                .unwrap_or_default(),
            start: String::new(),
            end: String::new(),
            tz,
            comps,
            error: None,
        }),
        Err(e) => internal_error(e),
    }
}

/// `2026-12-01T02:00` in `tz` → unix ms (DST-aware).
pub(super) fn local_to_ms(value: &str, tz: &str) -> Result<UnixMs, String> {
    let zone = jiff::tz::TimeZone::get(tz).map_err(|_| format!("unknown timezone {tz:?}"))?;
    let dt: jiff::civil::DateTime = value
        .trim()
        .parse()
        .map_err(|_| format!("{value:?} is not a date and time"))?;
    dt.to_zoned_datetime(zone)
        .map(|z| z.timestamp().as_millisecond())
        .map_err(|e| e.to_string())
}

async fn create_maintenance(
    State(st): State<AppState>,
    user: CurrentUser,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let tz = form.text("tz").unwrap_or_else(|| "UTC".into());
    let comps: Vec<ComponentId> = picks_from(&form).into_iter().map(|(c, _)| c).collect();
    let parsed = local_to_ms(form.get("start").unwrap_or_default(), &tz)
        .and_then(|s| local_to_ms(form.get("end").unwrap_or_default(), &tz).map(|e| (s, e)));
    let result = match parsed {
        Err(msg) => Err(Ok(msg)),
        Ok((start, end)) => incidents::schedule_maintenance(
            &st.db,
            NewMaintenance {
                title: form.text("title").unwrap_or_default(),
                body_md: form.get("body").unwrap_or_default().trim().to_owned(),
                scheduled_start: start,
                scheduled_end: end,
                components: comps,
                auto_start: form.checked("auto_start"),
                auto_complete: form.checked("auto_complete"),
                notify: form.checked("notify"),
                created_by: Some(user.user_id),
            },
            yasp_db::now_ms(),
        )
        .await
        .map_err(user_error),
    };
    match result {
        Ok(m) => done(
            &format!("/admin/incidents/{}", m.id),
            "Maintenance scheduled",
        ),
        Err(Err(r)) => r,
        Err(Ok(msg)) => match comp_picks(&st, &picks_from(&form)).await {
            Ok(comps) => render_invalid(&MaintenanceFormTpl {
                templates: Vec::new(),
                nav: Nav::new(&user, "incidents", None),
                title: form.get("title").unwrap_or_default().to_owned(),
                body: form.get("body").unwrap_or_default().to_owned(),
                start: form.get("start").unwrap_or_default().to_owned(),
                end: form.get("end").unwrap_or_default().to_owned(),
                tz,
                comps,
                error: Some(msg),
            }),
            Err(e) => internal_error(e),
        },
    }
}

/// Saves, publishes or unpublishes an incident's postmortem.
async fn save_postmortem(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(id) = id.parse::<IncidentId>() else {
        return crate::public_not_found();
    };
    let now = yasp_db::now_ms();
    let back = format!("/admin/incidents/{id}");
    let res = match form.get("action") {
        Some("unpublish") => yasp_db::repo::postmortems::unpublish(&st.db, id, now)
            .await
            .map(|()| "Postmortem taken off the status page"),
        action => {
            let publish = action == Some("publish");
            yasp_db::repo::postmortems::save(
                &st.db,
                id,
                form.get("body").unwrap_or_default(),
                publish,
                Some(user.user_id),
                now,
            )
            .await
            .map(|p| match (publish, p.published_at.is_some()) {
                (true, _) => "Postmortem published",
                (false, true) => "Postmortem updated",
                (false, false) => "Draft saved",
            })
        }
    };
    match res {
        Ok(msg) => done(&back, msg),
        Err(e) => match user_error(e) {
            Ok(msg) => match detail_tpl(&st, &user, id, None, Some(msg)).await {
                Ok(Some(t)) => render_invalid(&t),
                Ok(None) => crate::public_not_found(),
                Err(e) => internal_error(e),
            },
            Err(r) => r,
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_times_respect_dst() {
        // Berlin is UTC+1 in winter and UTC+2 in summer.
        let winter = super::local_to_ms("2026-01-15T10:00", "Europe/Berlin").unwrap_or(0);
        let summer = super::local_to_ms("2026-07-15T10:00", "Europe/Berlin").unwrap_or(0);
        assert_eq!(winter, 1_768_467_600_000);
        assert_eq!(summer, 1_784_102_400_000);
        assert!(super::local_to_ms("tomorrow", "UTC").is_err());
        assert!(super::local_to_ms("2026-01-15T10:00", "Mars/Base").is_err());
    }
}
