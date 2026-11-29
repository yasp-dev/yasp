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
    /// Every status page: (id, name, the one shown).
    pages: Vec<(String, String, bool)>,
    page_id: String,
    /// `?page=…` for links that stay on this page (empty on the main page).
    page_q: String,
    /// The page's sign-up form.
    signup: String,
}

/// `?page=` for a non-main page, so links and redirects stay on it.
fn page_query(page: &pages::Page) -> String {
    if page.is_default {
        String::new()
    } else {
        format!("?page={}", page.id)
    }
}

#[derive(Deserialize, Default)]
struct ListQuery {
    ok: Option<String>,
    page: Option<String>,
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
        let page = super::components::chosen_page(&st, q.page.as_deref()).await?;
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
                    Kind::Push => s
                        .push
                        .as_ref()
                        .and_then(|p| url::Url::parse(&p.endpoint).ok())
                        .and_then(|u| u.host_str().map(|h| format!("Browser via {h}")))
                        .unwrap_or_else(|| "Browser".into()),
                    Kind::Slack => "Slack channel".into(),
                    Kind::Teams => "Microsoft Teams channel".into(),
                    Kind::Webhook => s
                        .hook_url
                        .as_deref()
                        .and_then(|u| url::Url::parse(u).ok())
                        .and_then(|u| u.host_str().map(|h| format!("Webhook to {h}")))
                        .unwrap_or_else(|| "Webhook".into()),
                    Kind::Email => s.email.clone().unwrap_or_default(),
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
            pages: pages::list(&st.db)
                .await?
                .into_iter()
                .map(|p| (p.id.to_string(), p.name, p.id == page.id))
                .collect(),
            page_id: page.id.to_string(),
            page_q: page_query(&page),
            signup: if page.is_default {
                "/subscribe".into()
            } else {
                format!("/p/{}/subscribe", page.slug)
            },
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

async fn export(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let built: yasp_db::Result<String> = async {
        let page = super::components::chosen_page(&st, q.page.as_deref()).await?;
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
    let page = match super::components::chosen_page(&st, form.get("page")).await {
        Ok(p) => p,
        Err(e) => return internal_error(e),
    };
    let back = format!("/admin/subscribers{}", page_query(&page));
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
        Ok(()) => done(&back, "Subscription settings saved"),
        Err(e) => match user_error(e) {
            Ok(msg) => done(&back, &msg),
            Err(r) => r,
        },
    }
}

async fn delete(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let back = back_for(&st, id).await;
    match subscribers::delete(&st.db, id).await {
        Ok(_) => done(&back, "Subscriber removed"),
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
    let back = back_for(&st, id).await;
    match subscribers::unsuppress(&st.db, id).await {
        Ok(()) => done(&back, "Sending to this subscriber again"),
        Err(e) => internal_error(e),
    }
}

/// The subscribers list of the page `subscriber` belongs to.
async fn back_for(st: &AppState, subscriber: Uuid) -> String {
    let page = match subscribers::get(&st.db, subscriber).await {
        Ok(Some(s)) => pages::get(&st.db, s.page_id).await.ok().flatten(),
        _ => None,
    };
    format!(
        "/admin/subscribers{}",
        page.as_ref().map(page_query).unwrap_or_default()
    )
}
