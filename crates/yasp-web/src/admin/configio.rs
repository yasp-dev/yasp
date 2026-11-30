//! Configuration export and import in the dashboard (admins): download the JSON, upload a
//! file to preview what it would change, then apply it.

use askama::Template;
use axum::Router;
use axum::extract::{Multipart, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use yasp_db::repo::config::{self, Change, Config};
use yasp_model::Role;

use super::{FormData, Nav, Notice, done, render, render_invalid};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/config", get(page))
        .route("/config.json", get(download))
        .route("/config/preview", post(preview))
        .route("/config/apply", post(apply))
        .route("/config/retention", post(save_retention))
        .route("/privacy/export", post(privacy_export))
        .route("/privacy/erase", post(privacy_erase))
}

#[derive(Template)]
#[template(path = "admin/config.html")]
struct PageTpl {
    nav: Nav,
    error: Option<String>,
    /// After an upload: the planned changes, warnings, and the JSON to apply.
    plan: Option<(Vec<Change>, Vec<String>, String)>,
    counts: (usize, usize, usize, usize),
    retention: yasp_db::repo::retention::Retention,
}

async fn counts(st: &AppState) -> (usize, usize, usize, usize) {
    match config::export(&st.db, yasp_db::now_ms()).await {
        Ok(c) => (
            c.monitors.len(),
            c.components.len(),
            c.templates.len(),
            c.channels.len(),
        ),
        Err(_) => (0, 0, 0, 0),
    }
}

async fn page(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    render(&PageTpl {
        nav: Nav::new(&user, "config", n.ok),
        error: None,
        plan: None,
        counts: counts(&st).await,
        retention: yasp_db::repo::retention::get(&st.db)
            .await
            .unwrap_or_default(),
    })
}

async fn download(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Admin).and_then(|()| user.not_in_demo()) {
        return r;
    }
    match config::export(&st.db, yasp_db::now_ms()).await {
        Ok(c) => {
            let day = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
            (
                [
                    ("content-type", "application/json; charset=utf-8".to_owned()),
                    (
                        "content-disposition",
                        format!("attachment; filename=\"yasp-config-{day}.json\""),
                    ),
                    ("cache-control", "no-store".to_owned()),
                ],
                serde_json::to_string_pretty(&c).unwrap_or_default(),
            )
                .into_response()
        }
        Err(e) => internal_error(e),
    }
}

async fn fail(st: &AppState, user: &CurrentUser, msg: String) -> Response {
    render_invalid(&PageTpl {
        nav: Nav::new(user, "config", None),
        error: Some(msg),
        plan: None,
        counts: counts(st).await,
        retention: yasp_db::repo::retention::get(&st.db)
            .await
            .unwrap_or_default(),
    })
}

async fn preview(State(st): State<AppState>, user: CurrentUser, mut mp: Multipart) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let mut text = None;
    while let Ok(Some(f)) = mp.next_field().await {
        if f.name() == Some("file") {
            text = f.text().await.ok();
        }
    }
    let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
        return fail(&st, &user, "Choose a configuration file to upload.".into()).await;
    };
    let cfg: Config = match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            return fail(
                &st,
                &user,
                format!("That isn't a yasp configuration file: {e}"),
            )
            .await;
        }
    };
    match config::import(&st.db, &st.keyring, &cfg, true, yasp_db::now_ms()).await {
        Ok(r) => render(&PageTpl {
            nav: Nav::new(&user, "config", None),
            error: None,
            plan: Some((r.changes, r.warnings, text)),
            counts: counts(&st).await,
            retention: yasp_db::repo::retention::get(&st.db)
                .await
                .unwrap_or_default(),
        }),
        Err(e) => fail(&st, &user, e.to_string()).await,
    }
}

async fn apply(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(text) = form.get("config") else {
        return fail(&st, &user, "Upload the file again.".into()).await;
    };
    let cfg: Config = match serde_json::from_str(text) {
        Ok(c) => c,
        Err(e) => return fail(&st, &user, e.to_string()).await,
    };
    match config::import(&st.db, &st.keyring, &cfg, false, yasp_db::now_ms()).await {
        Ok(r) => {
            let n = r.changes.iter().filter(|c| c.action != "unchanged").count();
            done(
                "/admin/config",
                &format!(
                    "Configuration applied: {n} change{}",
                    if n == 1 { "" } else { "s" }
                ),
            )
        }
        Err(e) => {
            fail(
                &st,
                &user,
                format!("Import stopped: {e}. Changes before this point were applied."),
            )
            .await
        }
    }
}

async fn save_retention(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let num = |k: &str, d: u32| form.get(k).and_then(|v| v.trim().parse().ok()).unwrap_or(d);
    let def = yasp_db::repo::retention::Retention::default();
    let r = yasp_db::repo::retention::Retention {
        results_days: num("results_days", def.results_days),
        deliveries_days: num("deliveries_days", def.deliveries_days),
        audit_days: num("audit_days", def.audit_days),
    };
    if let Err(e) = r.validate() {
        return fail(&st, &user, e.to_string()).await;
    }
    match yasp_db::repo::settings::set(
        &st.db,
        &st.keyring,
        yasp_db::repo::retention::KEY,
        &r,
        None,
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(()) => done(
            "/admin/config",
            "Retention saved; older data is removed within the hour",
        ),
        Err(e) => internal_error(e),
    }
}

/// Everything stored about one email address, as JSON (a data subject access request).
async fn privacy_export(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let email = form.text("email").unwrap_or_default();
    let subs = match yasp_db::repo::subscribers::find_by_email(&st.db, &email).await {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let staff = yasp_db::repo::users::find_by_email(&st.db, &email)
        .await
        .unwrap_or_default();
    let body = serde_json::json!({
        "email": email,
        "exported_at": jiff::Timestamp::now().to_string(),
        "subscriptions": subs.iter().map(|s| serde_json::json!({
            "id": s.id, "kind": s.kind.as_str(), "confirmed_at": s.confirmed_at, "components": s.components,
            "created_at": s.created_at, "last_success_at": s.last_success_at, "suppressed_at": s.suppressed_at,
        })).collect::<Vec<_>>(),
        "dashboard_account": staff.iter().map(|u| serde_json::json!({
            "id": u.id, "name": u.name, "role": u.claim_role.max(u.local_role), "last_login_at": u.last_login_at, "created_at": u.created_at,
        })).collect::<Vec<_>>(),
    });
    (
        [
            ("content-type", "application/json; charset=utf-8"),
            (
                "content-disposition",
                "attachment; filename=\"personal-data.json\"",
            ),
            ("cache-control", "no-store"),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
        .into_response()
}

/// Deletes every subscription of one email address.
async fn privacy_erase(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let email = form.text("email").unwrap_or_default();
    let subs = match yasp_db::repo::subscribers::find_by_email(&st.db, &email).await {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    for s in &subs {
        if let Err(e) = yasp_db::repo::subscribers::delete(&st.db, s.id).await {
            return internal_error(e);
        }
    }
    done(
        "/admin/config",
        &if subs.is_empty() {
            "No subscriptions with that address".to_owned()
        } else {
            format!(
                "Erased {} subscription{}",
                subs.len(),
                if subs.len() == 1 { "" } else { "s" }
            )
        },
    )
}
