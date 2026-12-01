//! The audit log: a middleware records every successful change made in the dashboard, and
//! `/admin/audit` (admins) lists them with filters and a CSV export.
//!
//! The action is derived from the route (`POST /admin/monitors/{id}/delete` is
//! `monitor.delete`), so new routes are covered without extra code. Submitted form values
//! are kept for context, except fields whose names look secret.

use std::collections::HashMap;

use askama::Template;
use axum::Router;
use axum::body::Body;
use axum::extract::{MatchedPath, Query, Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use yasp_db::repo::audit::{self, ActorKind, Filter, NewEntry};
use yasp_model::Role;

use super::{Nav, ago, render, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/audit", get(list))
        .route("/audit.csv", get(export))
}

const PLURALS: &[(&str, &str)] = &[
    ("monitors", "monitor"),
    ("components", "component"),
    ("incidents", "incident"),
    ("probes", "probe"),
    ("channels", "channel"),
    ("deliveries", "delivery"),
    ("subscribers", "subscriber"),
    ("templates", "template"),
    ("groups", "group"),
    ("users", "user"),
    ("tokens", "token"),
    ("reports", "report"),
    ("pages", "page"),
    ("themes", "theme"),
];

fn looks_like_id(s: &str) -> bool {
    s.len() >= 32 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// `(action, entity type, entity id)` for a change at `matched` (the route pattern).
fn describe(matched: &str, path: &str, location: Option<&str>) -> (String, String, Option<String>) {
    let pat: Vec<&str> = matched
        .trim_start_matches("/admin")
        .trim_matches('/')
        .split('/')
        .collect();
    let real: Vec<&str> = path
        .trim_start_matches("/admin")
        .trim_matches('/')
        .split('/')
        .collect();
    let first = pat.first().copied().unwrap_or("");
    let entity = PLURALS
        .iter()
        .find(|(p, _)| *p == first)
        .map_or(first, |(_, s)| *s)
        .to_owned();
    let mut id = pat
        .iter()
        .zip(&real)
        .find(|(p, _)| p.starts_with('{'))
        .map(|(_, r)| (*r).to_owned());
    let verbs: Vec<&str> = pat
        .iter()
        .skip(1)
        .filter(|p| !p.starts_with('{'))
        .copied()
        .collect();
    let verb = if verbs.is_empty() {
        if id.is_some() {
            "update".to_owned()
        } else {
            "create".to_owned()
        }
    } else {
        verbs.join("-")
    };
    if id.is_none() && verb == "create" {
        // the redirect after creating something names it
        id = location
            .and_then(|l| l.split('?').next())
            .and_then(|l| l.trim_end_matches('/').rsplit('/').next())
            .filter(|s| looks_like_id(s))
            .map(str::to_owned);
    }
    (format!("{entity}.{verb}"), entity, id)
}

/// Records successful dashboard changes. Runs after the CSRF guard, which identifies the user.
pub(crate) async fn record(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let matched = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned());
    let user = req.extensions().get::<CurrentUser>().cloned();
    let ip = crate::client::ip(
        req.headers(),
        req.extensions(),
        &st.probe_api.trusted_proxies,
    )
    .map(|i| i.to_string());
    let path = req.uri().path().to_owned();
    let is_form = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    let (req, detail) = if is_form {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, crate::BODY_LIMIT).await else {
            return (axum::http::StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
        };
        let mut fields = serde_json::Map::new();
        for (k, v) in url::form_urlencoded::parse(&bytes) {
            if k == "_csrf" || audit::is_secret_field(&k) || v.is_empty() {
                continue;
            }
            let v: String = v.chars().take(160).collect();
            match fields.get_mut(k.as_ref()) {
                Some(serde_json::Value::Array(a)) => a.push(v.into()),
                Some(existing) => *existing = serde_json::json!([existing.clone(), v]),
                None => {
                    fields.insert(k.into_owned(), v.into());
                }
            }
        }
        (
            Request::from_parts(parts, Body::from(bytes)),
            (!fields.is_empty()).then_some(serde_json::Value::Object(fields)),
        )
    } else {
        (req, None)
    };
    let res = next.run(req).await;
    let ok = res.status().is_success() || res.status().is_redirection();
    if let (true, Some(m), Some(u)) = (ok, matched, user) {
        let location = res
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        let (action, entity_type, entity_id) = describe(&m, &path, location);
        let entry = NewEntry {
            actor_kind: ActorKind::User,
            actor_id: Some(u.user_id.to_string()),
            entity_id: if action == "logout.create" {
                Some(u.user_id.to_string())
            } else {
                entity_id
            },
            entity_type: if action == "logout.create" {
                "user".into()
            } else {
                entity_type
            },
            action: if action == "logout.create" {
                "user.logout".into()
            } else {
                action
            },
            detail,
            ip,
        };
        if let Err(e) = audit::record(&st.db, entry, yasp_db::now_ms()).await {
            tracing::warn!(error = %e, "could not write the audit log");
        }
    }
    res
}

/// "updated", "deleted", … for an action's verb.
fn phrase(verb: &str) -> String {
    match verb {
        "create" => "created".into(),
        "update" => "changed".into(),
        "delete" => "deleted".into(),
        "publish" => "published".into(),
        "toggle" => "switched on or off".into(),
        "test" => "sent a test through".into(),
        "revoke" => "revoked".into(),
        "token" => "made an enrollment token for".into(),
        "policy" => "changed the network allowlist of".into(),
        "override" => "set the status of".into(),
        "override-clear" => "cleared the manual status of".into(),
        "move" => "moved".into(),
        "retry" => "retried".into(),
        "cancel-sends" => "cancelled the notifications for".into(),
        "unsuppress" => "resumed sending to".into(),
        "updates" => "posted an update to".into(),
        "updates-edit" => "edited an update on".into(),
        "probes" => "changed which probes run".into(),
        "channels" => "changed where alerts go for".into(),
        "heartbeat-token" => "made a new ping URL for".into(),
        "login" => "signed in".into(),
        "logout" => "signed out".into(),
        "role" => "changed the role of".into(),
        "disable" => "disabled".into(),
        "enable" => "enabled".into(),
        "sessions" => "signed out everywhere".into(),
        "auto-open" => "opened, because monitors detected an outage,".into(),
        "auto-group" => "added another failing component to".into(),
        "auto-reopen" => "reopened, because the problem came back,".into(),
        "auto-resolve" => "resolved, after everything recovered,".into(),
        "auto-drop" => "dropped a draft that recovered on its own,".into(),
        other => other.replace('-', " "),
    }
}

struct Line {
    when: String,
    exact: String,
    who: String,
    initial: char,
    did: String,
    what: String,
    link: Option<String>,
    detail: Vec<(String, String)>,
    ip: String,
}

#[derive(Template)]
#[template(path = "admin/audit.html")]
struct ListTpl {
    nav: Nav,
    lines: Vec<Line>,
    people: Vec<(String, String)>,
    types: Vec<&'static str>,
    q: AuditQuery,
    next: Option<i64>,
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct AuditQuery {
    #[serde(default)]
    who: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    q: String,
    before: Option<i64>,
}

const TYPES: &[&str] = &[
    "monitor",
    "component",
    "incident",
    "maintenance",
    "probe",
    "channel",
    "subscriber",
    "template",
    "group",
    "page",
    "settings",
    "user",
    "token",
];

/// Names for the people and things entries mention.
async fn names(
    st: &AppState,
) -> yasp_db::Result<(HashMap<String, String>, HashMap<String, String>)> {
    let mut people = HashMap::new();
    for u in yasp_db::repo::users::list(&st.db).await? {
        people.insert(
            u.id.to_string(),
            u.email.or(u.name).unwrap_or_else(|| "someone".into()),
        );
    }
    let mut things = HashMap::new();
    for m in yasp_db::repo::monitors::list(&st.db).await? {
        things.insert(m.id.to_string(), m.def.name);
    }
    for c in yasp_db::repo::components::list(&st.db).await? {
        things.insert(c.id.to_string(), c.def.name);
    }
    for p in yasp_db::repo::probes::list(&st.db).await? {
        things.insert(p.id.to_string(), p.name);
    }
    for c in yasp_db::repo::channels::list(&st.db).await? {
        things.insert(c.id.to_string(), c.name);
    }
    for t in yasp_db::repo::templates::list(&st.db).await? {
        things.insert(t.id.to_string(), t.def.name);
    }
    Ok((people, things))
}

fn link_for(entity: &str, id: &str) -> Option<String> {
    match entity {
        "monitor" | "component" | "incident" | "template" => Some(format!("/admin/{entity}s/{id}")),
        "probe" => Some("/admin/probes".into()),
        "channel" | "delivery" | "settings" => Some("/admin/notifications".into()),
        "subscriber" => Some("/admin/subscribers".into()),
        "group" | "layout" => Some("/admin/components".into()),
        "page" => Some("/admin/page".into()),
        "user" => Some("/admin/users".into()),
        _ => None,
    }
}

async fn build(
    st: &AppState,
    q: &AuditQuery,
    limit: u64,
) -> yasp_db::Result<(Vec<Line>, Option<i64>, HashMap<String, String>)> {
    let (people, things) = names(st).await?;
    let f = Filter {
        actor_id: Some(q.who.clone()).filter(|s| !s.is_empty()),
        entity_type: Some(q.kind.clone()).filter(|s| !s.is_empty()),
        text: Some(q.q.clone()).filter(|s| !s.is_empty()),
        before: q.before,
        ..Filter::default()
    };
    let entries = audit::list(&st.db, &f, limit + 1).await?;
    let now = yasp_db::now_ms();
    let more = entries.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    let next = if more {
        entries.get(entries.len().saturating_sub(2)).map(|e| e.id)
    } else {
        None
    };
    let lines = entries
        .into_iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|e| {
            let who = match e.actor_kind.as_str() {
                "user" => e
                    .actor_id
                    .as_ref()
                    .and_then(|i| people.get(i))
                    .cloned()
                    .unwrap_or_else(|| "A removed user".into()),
                "api" => format!("API token {}", e.actor_id.as_deref().unwrap_or("")),
                "cli" => "Command line".into(),
                "scim" => "Directory sync".into(),
                _ => "yasp".into(),
            };
            let verb = e
                .action
                .split_once('.')
                .map_or(e.action.as_str(), |(_, v)| v);
            let name = e.entity_id.as_ref().and_then(|i| things.get(i)).cloned();
            let what = match (&name, &e.entity_id) {
                (Some(n), _) => format!("{} “{n}”", e.entity_type),
                (None, Some(i)) if e.entity_type == "user" => {
                    people.get(i).cloned().unwrap_or_else(|| "a user".into())
                }
                (None, Some(i)) => format!("{} {}", e.entity_type, &i[..i.len().min(8)]),
                (None, None) => match e.entity_type.as_str() {
                    "settings" | "layout" | "page" => {
                        format!("the {}", e.entity_type)
                    }
                    t => format!("a {t}"),
                },
            };
            let detail = e
                .detail
                .as_ref()
                .and_then(|d| d.as_object())
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| {
                            let v = match v {
                                serde_json::Value::String(s) => s.clone(),
                                serde_json::Value::Array(a) => a
                                    .iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                other => other.to_string(),
                            };
                            (k.replace('_', " "), v)
                        })
                        .collect()
                })
                .unwrap_or_default();
            Line {
                when: ago(Some(e.at), now),
                exact: when(e.at),
                initial: who
                    .chars()
                    .find(|c| c.is_alphanumeric())
                    .unwrap_or('?')
                    .to_ascii_uppercase(),
                who,
                did: phrase(verb),
                link: e
                    .entity_id
                    .as_deref()
                    .and_then(|i| link_for(&e.entity_type, i))
                    .or_else(|| link_for(&e.entity_type, "")),
                what,
                detail,
                ip: e.ip.unwrap_or_default(),
            }
        })
        .collect();
    Ok((lines, next, people))
}

async fn list(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Admin).and_then(|()| user.not_in_demo()) {
        return r;
    }
    match build(&st, &q, 50).await {
        Ok((lines, next, people)) => {
            let mut people: Vec<(String, String)> = people.into_iter().collect();
            people.sort_by(|a, b| a.1.cmp(&b.1));
            render(&ListTpl {
                nav: Nav::new(&user, "audit", None),
                lines,
                people,
                types: TYPES.to_vec(),
                q,
                next,
            })
        }
        Err(e) => internal_error(e),
    }
}

fn csv(s: &str) -> String {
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
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Admin).and_then(|()| user.not_in_demo()) {
        return r;
    }
    match build(&st, &q, 100_000).await {
        Ok((lines, _, _)) => {
            let mut out = String::from("time,who,action,target,detail,ip\n");
            for l in lines {
                let detail: Vec<String> =
                    l.detail.iter().map(|(k, v)| format!("{k}={v}")).collect();
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv(&l.exact),
                    csv(&l.who),
                    csv(&l.did),
                    csv(&l.what),
                    csv(&detail.join("; ")),
                    csv(&l.ip)
                ));
            }
            (
                [
                    ("content-type", "text/csv; charset=utf-8"),
                    (
                        "content-disposition",
                        "attachment; filename=\"audit-log.csv\"",
                    ),
                    ("cache-control", "no-store"),
                ],
                out,
            )
                .into_response()
        }
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::describe;

    #[test]
    fn actions_come_from_routes() {
        let id = "01a22302-a3a9-7079-9ea6-66de1923af31";
        assert_eq!(
            describe(
                "/admin/monitors/{id}/delete",
                &format!("/admin/monitors/{id}/delete"),
                None
            ),
            ("monitor.delete".into(), "monitor".into(), Some(id.into()))
        );
        assert_eq!(
            describe(
                "/admin/monitors/{id}",
                &format!("/admin/monitors/{id}"),
                None
            )
            .0,
            "monitor.update"
        );
        assert_eq!(
            describe(
                "/admin/monitors",
                "/admin/monitors",
                Some(&format!("/admin/monitors/{id}?ok=Saved"))
            ),
            ("monitor.create".into(), "monitor".into(), Some(id.into()))
        );
        assert_eq!(
            describe(
                "/admin/settings/smtp",
                "/admin/settings/smtp",
                Some("/admin/notifications?ok=x")
            ),
            ("settings.smtp".into(), "settings".into(), None)
        );
        assert_eq!(
            describe(
                "/admin/incidents/{id}/updates/{uid}/edit",
                &format!("/admin/incidents/{id}/updates/{id}/edit"),
                None
            )
            .0,
            "incident.updates-edit"
        );
    }
}
