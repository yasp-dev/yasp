//! Subscribers (editors read, admins manage): counts, search, export, removal, and the
//! subscription settings (whether visitors may subscribe, and the hold before sends).

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use uuid::Uuid;
use yasp_db::repo::subscribers::{self, Counts, Kind};
use yasp_db::repo::{components, pages};
use yasp_model::Role;

use super::{FormData, Nav, ago, done, render, user_error};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/subscribers", get(list))
        .route("/subscribers.csv", get(export))
        .route("/subscribers/settings", post(settings))
        .route("/subscribers/{id}/delete", post(delete))
        .route("/subscribers/{id}/unsuppress", post(unsuppress))
}

const PAGE: u64 = 100;

struct Line {
    id: String,
    who: String,
    push: bool,
    state: &'static str,
    follows: String,
    since: String,
    last: String,
}

#[derive(Template)]
#[template(path = "admin/subscribers.html")]
struct ListTpl {
    nav: Nav,
    counts: Counts,
    lines: Vec<Line>,
    q: String,
    allow: bool,
    hold: u32,
    is_admin: bool,
    more: bool,
}

#[derive(Deserialize, Default)]
struct ListQuery {
    ok: Option<String>,
    q: Option<String>,
    all: Option<String>,
}

async fn list(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let built: yasp_db::Result<ListTpl> = async {
        let now = yasp_db::now_ms();
        let page = pages::ensure_default(&st.db, now).await?;
        let names: std::collections::HashMap<_, _> = components::list(&st.db)
            .await?
            .into_iter()
            .map(|c| (c.id, c.def.name))
            .collect();
        let limit = if q.all.is_some() { 10_000 } else { PAGE + 1 };
        let mut subs = subscribers::list(&st.db, page.id, q.q.as_deref(), limit, 0).await?;
        let more = q.all.is_none() && subs.len() > usize::try_from(PAGE).unwrap_or(100);
        if more {
            subs.truncate(usize::try_from(PAGE).unwrap_or(100));
        }
        let lines = subs
            .into_iter()
            .map(|s| Line {
                id: s.id.to_string(),
                push: s.kind == Kind::Push,
                who: match s.kind {
                    Kind::Email => s.email.unwrap_or_default(),
                    Kind::Push => s
                        .push
                        .as_ref()
                        .and_then(|p| url::Url::parse(&p.endpoint).ok())
                        .and_then(|u| u.host_str().map(|h| format!("Browser via {h}")))
                        .unwrap_or_else(|| "Browser".into()),
                },
                state: if s.suppressed_at.is_some() {
                    "suppressed"
                } else if s.confirmed_at.is_some() {
                    "confirmed"
                } else {
                    "pending"
                },
                follows: if s.components.is_empty() {
                    "Everything".into()
                } else {
                    let n: Vec<&str> = s
                        .components
                        .iter()
                        .filter_map(|c| names.get(c).map(String::as_str))
                        .collect();
                    n.join(", ")
                },
                since: ago(Some(s.created_at), now),
                last: s
                    .last_success_at
                    .map_or_else(|| "–".into(), |t| ago(Some(t), now)),
            })
            .collect();
        Ok(ListTpl {
            nav: Nav::new(&user, "subscribers", q.ok),
            counts: subscribers::counts(&st.db, page.id).await?,
            lines,
            q: q.q.unwrap_or_default(),
            allow: page.allow_subscribe,
            hold: page.hold_seconds,
            is_admin: user.role >= Role::Admin,
            more,
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

fn csv_field(s: &str) -> String {
    // quote, and defuse spreadsheet formulas
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

async fn export(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let built: yasp_db::Result<String> = async {
        let page = pages::ensure_default(&st.db, yasp_db::now_ms()).await?;
        let names: std::collections::HashMap<_, _> = components::list(&st.db)
            .await?
            .into_iter()
            .map(|c| (c.id, c.def.name))
            .collect();
        let mut out = String::from("kind,email,status,follows,created_at,confirmed_at\n");
        for s in subscribers::list(&st.db, page.id, None, 1_000_000, 0).await? {
            let follows: Vec<&str> = s
                .components
                .iter()
                .filter_map(|c| names.get(c).map(String::as_str))
                .collect();
            out.push_str(&format!(
                "{},{},{},{},{},{}\n",
                s.kind.as_str(),
                csv_field(s.email.as_deref().unwrap_or("")),
                if s.suppressed_at.is_some() {
                    "suppressed"
                } else if s.confirmed_at.is_some() {
                    "confirmed"
                } else {
                    "pending"
                },
                csv_field(&follows.join("; ")),
                super::when(s.created_at),
                s.confirmed_at.map(super::when).unwrap_or_default(),
            ));
        }
        Ok(out)
    }
    .await;
    match built {
        Ok(body) => (
            [
                ("content-type", "text/csv; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"subscribers.csv\"",
                ),
                ("cache-control", "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(e) => internal_error(e),
    }
}

async fn settings(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let page = match pages::ensure_default(&st.db, now).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let hold = form
        .get("hold")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(page.hold_seconds);
    match pages::update_access(
        &st.db,
        page.id,
        page.private,
        form.checked("allow"),
        hold,
        now,
    )
    .await
    {
        Ok(()) => done("/admin/subscribers", "Subscription settings saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => done("/admin/subscribers", &msg),
            Err(r) => r,
        },
    }
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match subscribers::delete(&st.db, id).await {
        Ok(_) => done("/admin/subscribers", "Subscriber removed"),
        Err(e) => internal_error(e),
    }
}

async fn unsuppress(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match subscribers::unsuppress(&st.db, id).await {
        Ok(()) => done("/admin/subscribers", "Sending to this subscriber again"),
        Err(e) => internal_error(e),
    }
}
