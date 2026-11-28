//! Alerts: open and recent down periods, acknowledging them (which stops escalation), and
//! the acknowledge links that alert messages carry.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use uuid::Uuid;
use yasp_db::repo::{alerts, channels, monitors, users};
use yasp_model::Role;

use super::{FormData, Nav, Notice, ago, done, render, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/alerts", get(list))
        .route("/alerts/{id}", get(show))
        .route("/alerts/{id}/ack", post(ack))
        .route("/monitors/{id}/escalation", post(set_escalation))
}

struct Line {
    id: String,
    monitor: String,
    monitor_id: String,
    started: String,
    started_exact: String,
    duration: String,
    open: bool,
    acked: Option<String>,
    escalated: bool,
}

#[derive(Template)]
#[template(path = "admin/alerts.html")]
struct ListTpl {
    nav: Nav,
    open: Vec<Line>,
    closed: Vec<Line>,
    can_ack: bool,
}

fn dur(ms: i64) -> String {
    let m = ms / 60_000;
    match m {
        0 => "under a minute".into(),
        1..=59 => format!("{m} min"),
        _ => format!("{} h {} min", m / 60, m % 60),
    }
}

async fn lines(st: &AppState) -> yasp_db::Result<Vec<Line>> {
    let now = yasp_db::now_ms();
    let names: std::collections::HashMap<_, _> = monitors::list(&st.db)
        .await?
        .into_iter()
        .map(|m| (m.id, m.def.name))
        .collect();
    let people: std::collections::HashMap<_, _> = users::list(&st.db)
        .await?
        .into_iter()
        .map(|u| (u.id, u.email.or(u.name).unwrap_or_default()))
        .collect();
    Ok(alerts::recent(&st.db, 50)
        .await?
        .into_iter()
        .map(|e| Line {
            id: e.id.to_string(),
            monitor: names
                .get(&e.monitor_id)
                .cloned()
                .unwrap_or_else(|| "A deleted monitor".into()),
            monitor_id: e.monitor_id.to_string(),
            started: ago(Some(e.started_at), now),
            started_exact: when(e.started_at),
            duration: dur(e.resolved_at.unwrap_or(now) - e.started_at),
            open: e.resolved_at.is_none(),
            acked: e.acked_at.map(|t| {
                let who = e
                    .acked_by
                    .and_then(|u| people.get(&u).cloned())
                    .unwrap_or_else(|| e.acked_via.clone().unwrap_or_default());
                format!("{who}, {}", ago(Some(t), now))
            }),
            escalated: e.escalated_at.is_some(),
        })
        .collect())
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    match lines(&st).await {
        Ok(all) => {
            let (open, closed) = all.into_iter().partition(|l| l.open);
            render(&ListTpl {
                nav: Nav::new(&user, "alerts", n.ok),
                open,
                closed,
                can_ack: user.role >= Role::Editor,
            })
        }
        Err(e) => internal_error(e),
    }
}

/// Where the acknowledge link in an alert lands: the alert with an Acknowledge button (a
/// GET never acknowledges, so link previews and mail scanners can't).
async fn show(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    match lines(&st).await {
        Ok(all) => match all.into_iter().find(|l| l.id == id.to_string()) {
            Some(l) => render(&ListTpl {
                nav: Nav::new(&user, "alerts", None),
                open: if l.open { vec![l] } else { Vec::new() },
                closed: Vec::new(),
                can_ack: user.role >= Role::Editor,
            }),
            None => crate::public_not_found(),
        },
        Err(e) => internal_error(e),
    }
}

async fn ack(State(st): State<AppState>, user: CurrentUser, Path(id): Path<Uuid>) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    match alerts::ack(
        &st.db,
        id,
        Some(user.user_id),
        "dashboard",
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(true) => done("/admin/alerts", "Acknowledged; escalation stopped"),
        Ok(false) => done("/admin/alerts", "Someone already acknowledged it"),
        Err(e) => internal_error(e),
    }
}

async fn set_escalation(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Ok(mid) = id.parse::<yasp_model::MonitorId>() else {
        return crate::public_not_found();
    };
    let after: u32 = form.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let chans: Vec<Uuid> = form
        .all("escalate")
        .iter()
        .filter_map(|c| c.parse().ok())
        .collect();
    let known: Vec<Uuid> = match channels::list(&st.db).await {
        Ok(cs) => cs.into_iter().map(|c| c.id).collect(),
        Err(e) => return internal_error(e),
    };
    let chans: Vec<Uuid> = chans.into_iter().filter(|c| known.contains(c)).collect();
    let rule = (after > 0 && !chans.is_empty()).then(|| alerts::Escalation {
        after_s: after * 60,
        channels: chans,
    });
    match alerts::set_escalation(&st.db, mid, rule.as_ref()).await {
        Ok(()) => done(
            &format!("/admin/monitors/{mid}"),
            if rule.is_some() {
                "Escalation saved"
            } else {
                "Escalation turned off"
            },
        ),
        Err(e) => internal_error(e),
    }
}
