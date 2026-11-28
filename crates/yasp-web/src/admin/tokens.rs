//! API tokens (admins): create (the secret is shown once), see when each was last used,
//! revoke. The page also shows how to call the API.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::tokens;
use yasp_model::Role;

use super::{FormData, Nav, Notice, ago, done, render, user_error, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/tokens", get(list).post(create))
        .route("/tokens/{id}/revoke", post(revoke))
}

struct Line {
    id: String,
    name: String,
    prefix: String,
    role: Role,
    created: String,
    used: String,
    expires: String,
    state: &'static str,
}

#[derive(Template)]
#[template(path = "admin/tokens.html")]
struct ListTpl {
    nav: Nav,
    lines: Vec<Line>,
    /// A token just made: (name, secret), shown once.
    fresh: Option<(String, String)>,
    base: String,
    error: Option<String>,
}

async fn tpl(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    fresh: Option<(String, String)>,
    error: Option<String>,
) -> yasp_db::Result<ListTpl> {
    let now = yasp_db::now_ms();
    Ok(ListTpl {
        nav: Nav::new(user, "tokens", notice),
        lines: tokens::list(&st.db)
            .await?
            .into_iter()
            .map(|t| Line {
                state: if t.revoked_at.is_some() {
                    "revoked"
                } else if t.expires_at.is_some_and(|e| e <= now) {
                    "expired"
                } else {
                    "active"
                },
                id: t.id.to_string(),
                name: t.name,
                prefix: t.prefix,
                role: t.role,
                created: ago(Some(t.created_at), now),
                used: ago(t.last_used_at, now),
                expires: t.expires_at.map_or_else(|| "never".into(), when),
            })
            .collect(),
        fresh,
        base: st.probe_api.base_url.clone(),
        error,
    })
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match tpl(&st, &user, n.ok, None, None).await {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn create(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let now = yasp_db::now_ms();
    let role = form
        .get("role")
        .and_then(|r| r.parse().ok())
        .unwrap_or(Role::Viewer);
    let expires = match form.get("expires") {
        Some("30") => Some(now + 30 * 86_400_000),
        Some("90") => Some(now + 90 * 86_400_000),
        Some("365") => Some(now + 365 * 86_400_000),
        _ => None,
    };
    let name = form.text("name").unwrap_or_default();
    match tokens::create(&st.db, &name, role, expires, Some(user.user_id), now).await {
        // shown on this response only; never stored or shown again
        Ok((t, secret)) => match tpl(&st, &user, None, Some((t.name, secret)), None).await {
            Ok(t) => render(&t),
            Err(e) => internal_error(e),
        },
        Err(e) => match user_error(e) {
            Ok(msg) => match tpl(&st, &user, None, None, Some(msg)).await {
                Ok(t) => super::render_invalid(&t),
                Err(e) => internal_error(e),
            },
            Err(r) => r,
        },
    }
}

async fn revoke(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<uuid::Uuid>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match tokens::revoke(&st.db, id, yasp_db::now_ms()).await {
        Ok(()) => done(
            "/admin/tokens",
            "Token revoked; it stopped working immediately",
        ),
        Err(e) => internal_error(e),
    }
}
