//! Incident and maintenance templates (editors): saved titles, messages, statuses and
//! components that the composers fill in with one click.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use uuid::Uuid;
use yasp_db::repo::components;
use yasp_db::repo::templates::{self, TemplateDef};
use yasp_model::{ComponentId, Impact, IncidentKind, Role};

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/templates", get(list).post(create))
        .route("/templates/new", get(new_form))
        .route("/templates/{id}", get(edit_form).post(update))
        .route("/templates/{id}/delete", post(delete))
}

struct Line {
    id: String,
    name: String,
    kind: String,
    title: String,
}

#[derive(Template)]
#[template(path = "admin/templates.html")]
struct ListTpl {
    nav: Nav,
    lines: Vec<Line>,
}

struct Pick {
    id: String,
    name: String,
    checked: bool,
}

#[derive(Template)]
#[template(path = "admin/template_form.html")]
struct FormTpl {
    nav: Nav,
    id: Option<String>,
    name: String,
    kind: String,
    title: String,
    body: String,
    status: String,
    impact: String,
    comps: Vec<Pick>,
    error: Option<String>,
}

async fn picks(st: &AppState, chosen: &[ComponentId]) -> yasp_db::Result<Vec<Pick>> {
    Ok(components::list(&st.db)
        .await?
        .into_iter()
        .map(|c| Pick {
            checked: chosen.contains(&c.id),
            id: c.id.to_string(),
            name: c.def.name,
        })
        .collect())
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match templates::list(&st.db).await {
        Ok(all) => render(&ListTpl {
            nav: Nav::new(&user, "incidents", n.ok),
            lines: all
                .into_iter()
                .map(|t| Line {
                    id: t.id.to_string(),
                    name: t.def.name,
                    kind: t.def.kind.to_string(),
                    title: t.def.title,
                })
                .collect(),
        }),
        Err(e) => internal_error(e),
    }
}

#[derive(serde::Deserialize)]
struct KindQ {
    kind: Option<String>,
}

async fn new_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<KindQ>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let maintenance = q.kind.as_deref() == Some("maintenance");
    match picks(&st, &[]).await {
        Ok(comps) => render(&FormTpl {
            nav: Nav::new(&user, "incidents", None),
            id: None,
            name: String::new(),
            kind: if maintenance {
                "maintenance"
            } else {
                "incident"
            }
            .into(),
            title: String::new(),
            body: String::new(),
            status: if maintenance {
                "scheduled"
            } else {
                "investigating"
            }
            .into(),
            impact: if maintenance { "none" } else { "minor" }.into(),
            comps,
            error: None,
        }),
        Err(e) => internal_error(e),
    }
}

async fn edit_form(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let built: yasp_db::Result<Option<FormTpl>> = async {
        let Some(t) = templates::get(&st.db, id).await? else {
            return Ok(None);
        };
        Ok(Some(FormTpl {
            nav: Nav::new(&user, "incidents", None),
            id: Some(id.to_string()),
            comps: picks(&st, &t.def.components).await?,
            name: t.def.name,
            kind: t.def.kind.to_string(),
            title: t.def.title,
            body: t.def.body_md,
            status: t.def.status,
            impact: t.def.impact.to_string(),
            error: None,
        }))
    }
    .await;
    match built {
        Ok(Some(t)) => render(&t),
        Ok(None) => crate::public_not_found(),
        Err(e) => internal_error(e),
    }
}

fn def_from(form: &FormData) -> TemplateDef {
    let name = form.text("name").unwrap_or_default();
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    TemplateDef {
        slug: if slug.is_empty() {
            "template".into()
        } else {
            slug.chars().take(64).collect()
        },
        name,
        kind: form
            .get("kind")
            .and_then(|k| k.parse().ok())
            .unwrap_or(IncidentKind::Incident),
        title: form.text("title").unwrap_or_default(),
        body_md: form.get("body").unwrap_or_default().trim().to_owned(),
        status: form
            .text("status")
            .unwrap_or_else(|| "investigating".into()),
        impact: form
            .get("impact")
            .and_then(|i| i.parse().ok())
            .unwrap_or(Impact::Minor),
        components: form
            .all("component")
            .iter()
            .filter_map(|c| c.parse().ok())
            .collect(),
    }
}

async fn save(st: &AppState, user: &CurrentUser, id: Option<Uuid>, form: &FormData) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let d = def_from(form);
    match templates::save(&st.db, id, d.clone(), yasp_db::now_ms()).await {
        Ok(_) => done("/admin/templates", "Template saved"),
        Err(e) => match user_error(e) {
            Err(r) => r,
            Ok(msg) => match picks(st, &d.components).await {
                Ok(comps) => render_invalid(&FormTpl {
                    nav: Nav::new(user, "incidents", None),
                    id: id.map(|i| i.to_string()),
                    name: d.name,
                    kind: d.kind.to_string(),
                    title: d.title,
                    body: d.body_md,
                    status: d.status,
                    impact: d.impact.to_string(),
                    comps,
                    error: Some(msg),
                }),
                Err(e) => internal_error(e),
            },
        },
    }
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    save(&st, &user, None, &form).await
}

async fn update(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    form: FormData,
) -> Response {
    save(&st, &user, Some(id), &form).await
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match templates::delete(&st.db, id).await {
        Ok(_) => done("/admin/templates", "Template deleted"),
        Err(e) => internal_error(e),
    }
}
