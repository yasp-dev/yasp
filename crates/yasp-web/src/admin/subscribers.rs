//! Subscribers (editors read, admins manage): counts, search, export, removal, and the
//! subscription settings (whether visitors may subscribe, and the hold before sends).

use askama::Template;
use axum::Router;
use axum::extract::{Multipart, Path, Query, State};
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
        .route("/subscribers/import", post(import))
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
    if let Err(r) = user.require(Role::Editor).and_then(|()| user.not_in_demo()) {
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
    if let Err(r) = user.require(Role::Admin).and_then(|()| user.not_in_demo()) {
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

/// Splits CSV text into rows of fields (RFC 4180: quoted fields, doubled quotes, newlines
/// inside quotes).
pub(crate) fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) if field.is_empty() => quoted = true,
            (',' | ';' | '\t', false) => row.push(std::mem::take(&mut field)),
            ('\r', false) => {}
            ('\n', false) => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.trim().is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            (c, _) => field.push(c),
        }
    }
    row.push(field);
    if row.iter().any(|f| !f.trim().is_empty()) {
        rows.push(row);
    }
    rows
}

/// The addresses (and followed component names) in a subscriber CSV: yasp's own export,
/// Statuspage's, or a plain list. The email column is the one headed "email", else the
/// first that holds an address; components come from a "follows" or "components" column.
pub(crate) fn csv_subscribers(text: &str) -> Vec<(String, Vec<String>)> {
    let rows = parse_csv(text);
    let Some(first) = rows.first() else {
        return Vec::new();
    };
    let lower: Vec<String> = first
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let header = !first.iter().any(|f| f.contains('@'));
    let email_col = lower
        .iter()
        .position(|h| h == "email" || h == "email address" || h == "e-mail")
        .or_else(|| {
            rows.iter()
                .find_map(|r| r.iter().position(|f| f.contains('@')))
        })
        .unwrap_or(0);
    let comp_col = header
        .then(|| {
            lower
                .iter()
                .position(|h| h == "follows" || h == "components" || h == "component")
        })
        .flatten();
    rows.iter()
        .skip(usize::from(header))
        .filter_map(|r| {
            let email = r.get(email_col)?.trim().trim_start_matches('\'').to_owned();
            let comps = comp_col
                .and_then(|c| r.get(c))
                .map(|v| {
                    v.split(['|', ';', ','])
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            Some((email, comps))
        })
        .collect()
}

/// Imports email subscribers from a CSV file.
async fn import(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<ListQuery>,
    mut multipart: Multipart,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let mut text = None;
    let mut confirmed = false;
    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("file") => match field.bytes().await {
                Ok(b) => text = Some(String::from_utf8_lossy(&b).into_owned()),
                Err(_) => {
                    return done("/admin/subscribers", "The file must be at most 1 MB");
                }
            },
            Some("confirmed") => confirmed = true,
            _ => {}
        }
    }
    let result: yasp_db::Result<(usize, usize, usize, usize)> = async {
        let page = super::components::chosen_page(&st, q.page.as_deref()).await?;
        let comps = components::list(&st.db).await?;
        let rows = csv_subscribers(text.as_deref().unwrap_or(""));
        let now = yasp_db::now_ms();
        let lang = if page.language == "auto" {
            "en"
        } else {
            page.language.as_str()
        };
        let (mut added, mut pending, mut existed, mut invalid) = (0, 0, 0, 0);
        let txn = yasp_db::migrate::begin_write(&st.db).await?;
        let mut confirm_ids = Vec::new();
        for (email, names) in rows.iter().take(50_000) {
            let ids: Vec<yasp_model::ComponentId> = names
                .iter()
                .filter_map(|n| {
                    comps
                        .iter()
                        .find(|c| c.def.name.eq_ignore_ascii_case(n) || c.def.slug == *n)
                        .map(|c| c.id)
                })
                .collect();
            match subscribers::import_email(&txn, page.id, email, &ids, confirmed, lang, now)
                .await?
            {
                subscribers::Imported::Confirmed => added += 1,
                subscribers::Imported::Pending(id) => {
                    pending += 1;
                    confirm_ids.push(id);
                }
                subscribers::Imported::Exists => existed += 1,
                subscribers::Imported::Invalid => invalid += 1,
            }
        }
        for id in confirm_ids {
            yasp_db::repo::events::append(
                &txn,
                yasp_db::repo::events::NewEvent {
                    kind: "subscriber.confirm".into(),
                    payload: serde_json::json!({ "subscriber_id": id }),
                    incident_id: None,
                    monitor_id: None,
                    notify_subscribers: false,
                },
                now,
            )
            .await?;
        }
        txn.commit().await?;
        Ok((added, pending, existed, invalid))
    }
    .await;
    let back = format!(
        "/admin/subscribers{}",
        q.page
            .as_deref()
            .map(|p| format!("?page={p}"))
            .unwrap_or_default()
    );
    match result {
        Ok((0, 0, 0, 0)) => done(&back, "No addresses found in that file"),
        Ok((added, pending, existed, invalid)) => {
            let mut parts = Vec::new();
            if added > 0 {
                parts.push(format!("{added} added"));
            }
            if pending > 0 {
                parts.push(format!("{pending} sent a confirmation link"));
            }
            if existed > 0 {
                parts.push(format!("{existed} already subscribed"));
            }
            if invalid > 0 {
                parts.push(format!("{invalid} not valid addresses"));
            }
            done(&back, &format!("Import done: {}", parts.join(", ")))
        }
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod csv_tests {
    use super::csv_subscribers;

    #[test]
    fn reads_exports_and_plain_lists() {
        let yasp = "kind,email,status,follows,created_at,confirmed_at\nemail,\"ana@acme.com\",confirmed,\"API; Web\",x,y\n";
        assert_eq!(
            csv_subscribers(yasp),
            vec![("ana@acme.com".into(), vec!["API".into(), "Web".into()])]
        );
        let plain = "bo@acme.com\r\ncy@acme.com\r\n\r\n";
        assert_eq!(csv_subscribers(plain).len(), 2);
        let statuspage =
            "\u{feff}Email,Created At,Components\n\"dee@x.io\",2024,\"Login|Search\"\n";
        assert_eq!(
            csv_subscribers(statuspage),
            vec![("dee@x.io".into(), vec!["Login".into(), "Search".into()])]
        );
        assert!(csv_subscribers("").is_empty());
    }
}
