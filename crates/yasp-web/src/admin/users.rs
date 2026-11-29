//! People who can sign in (admins): their role, where it comes from, disabling them, and
//! signing them out everywhere. Roles come from the identity provider's groups; a role
//! granted here adds to that (the higher one wins).

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use yasp_db::repo::{sessions, users};
use yasp_model::{Role, UserId};

use super::{FormData, Nav, Notice, ago, done};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/users", get(list))
        .route("/users/invite", post(invite))
        .route("/users/{id}/role", post(set_role))
        .route("/users/{id}/disable", post(disable))
        .route("/users/{id}/enable", post(enable))
        .route("/users/{id}/sessions", post(sign_out))
}

struct Line {
    id: String,
    name: String,
    email: String,
    initial: char,
    role: Option<Role>,
    claim: Option<Role>,
    local: String,
    seen: String,
    disabled: bool,
    me: bool,
    /// IdP groups (sign-in claim and SCIM).
    groups: String,
    scim: bool,
    /// Signs in with emailed links.
    by_email: bool,
}

#[derive(Template)]
#[template(path = "admin/users.html")]
struct ListTpl {
    nav: Nav,
    lines: Vec<Line>,
    /// `[email_login]` is on: people can be invited by email.
    email_login: bool,
}

async fn list(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Admin).and_then(|()| user.not_in_demo()) {
        return r;
    }
    let now = yasp_db::now_ms();
    match users::list(&st.db).await {
        Ok(all) => {
            let mut groups = std::collections::HashMap::new();
            for u in &all {
                match users::groups(&st.db, u.id).await {
                    Ok(g) => groups.insert(u.id, g.join(", ")),
                    Err(e) => return internal_error(e),
                };
            }
            let mut lines: Vec<Line> = all
                .into_iter()
                .map(|u| {
                    let label = u
                        .name
                        .clone()
                        .or_else(|| u.email.clone())
                        .unwrap_or_else(|| u.subject.clone());
                    Line {
                        me: u.id == user.user_id,
                        id: u.id.to_string(),
                        initial: label
                            .chars()
                            .find(|c| c.is_alphanumeric())
                            .unwrap_or('?')
                            .to_ascii_uppercase(),
                        name: label,
                        email: u.email.unwrap_or_default(),
                        role: u.claim_role.max(u.local_role),
                        claim: u.claim_role,
                        local: u.local_role.map(|r| r.to_string()).unwrap_or_default(),
                        seen: ago(u.last_login_at, now),
                        disabled: u.disabled,
                        groups: groups.remove(&u.id).unwrap_or_default(),
                        scim: u.scim_managed,
                        by_email: u.issuer == users::EMAIL_ISSUER,
                    }
                })
                .collect();
            lines.sort_by(|a, b| {
                a.disabled
                    .cmp(&b.disabled)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            super::render(&ListTpl {
                nav: Nav::new(&user, "users", n.ok),
                lines,
                email_login: st.auth.as_ref().is_some_and(|a| a.email),
            })
        }
        Err(e) => internal_error(e),
    }
}

/// Invites someone to sign in with emailed links, and mails them a first link.
async fn invite(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    if st.auth.as_ref().is_none_or(|a| !a.email) {
        return done("/admin/users", "Turn on [email_login] in yasp.toml first");
    }
    let email = form.text("email").unwrap_or_default().to_ascii_lowercase();
    let Some(role) = form.get("role").and_then(|r| r.parse::<Role>().ok()) else {
        return done("/admin/users", "Pick a role");
    };
    let now = yasp_db::now_ms();
    let invited = match users::invite_email(&st.db, &email, role, now).await {
        Ok(u) => u,
        Err(yasp_db::Error::Invalid { reason, .. }) => return done("/admin/users", &reason),
        Err(e) => return internal_error(e),
    };
    let smtp = yasp_notify::worker::smtp_configured(&st.db)
        .await
        .unwrap_or(false);
    if !smtp {
        return done(
            "/admin/users",
            &format!(
                "Invited {email}. Set up email delivery (Notifications) so they can get sign-in links"
            ),
        );
    }
    let token = match yasp_db::repo::email_logins::create(&st.db, &email, None, "/admin", now).await
    {
        Ok(Some(t)) => t,
        Ok(None) => {
            return done(
                "/admin/users",
                &format!("Invited {email}; they had too many links this hour, so none was sent"),
            );
        }
        Err(e) => return internal_error(e),
    };
    let url = format!(
        "{}/signin/link/{token}",
        st.probe_api.base_url.trim_end_matches('/')
    );
    let mail = crate::auth::invite_mail(&url, &invited.email.unwrap_or_default());
    match yasp_notify::worker::send_direct(
        &st.db,
        &st.keyring,
        &st.probe_api.base_url,
        &email,
        &mail,
    )
    .await
    {
        Ok(yasp_notify::Sent::Ok(_)) => done(
            "/admin/users",
            &format!("Invited {email}; a sign-in link is on its way"),
        ),
        Ok(
            yasp_notify::Sent::Transient { error, .. } | yasp_notify::Sent::Permanent { error, .. },
        ) => done(
            "/admin/users",
            &format!("Invited {email}, but the email failed: {error}"),
        ),
        Err(e) => internal_error(e),
    }
}

fn parse(id: &str) -> Option<UserId> {
    id.parse().ok()
}

async fn set_role(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(id) = parse(&id) else {
        return crate::public_not_found();
    };
    let role = form.get("role").and_then(|r| r.parse::<Role>().ok());
    if id == user.user_id && role != Some(Role::Admin) {
        // only the identity provider can take admin away from you; never lock yourself out
        if let Ok(Some(me)) = users::get(&st.db, id).await
            && me.claim_role != Some(Role::Admin)
        {
            return done(
                "/admin/users",
                "You can't remove your own admin role; ask another admin",
            );
        }
    }
    match users::set_local_role(&st.db, id, role).await {
        Ok(()) => done(
            "/admin/users",
            "Role saved; it applies at their next sign-in",
        ),
        Err(e) => internal_error(e),
    }
}

async fn disable(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(id) = parse(&id) else {
        return crate::public_not_found();
    };
    if id == user.user_id {
        return done("/admin/users", "You can't disable yourself");
    }
    match users::set_disabled(&st.db, id, true).await {
        Ok(()) => done("/admin/users", "Disabled and signed out everywhere"),
        Err(e) => internal_error(e),
    }
}

async fn enable(State(st): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(id) = parse(&id) else {
        return crate::public_not_found();
    };
    match users::set_disabled(&st.db, id, false).await {
        Ok(()) => done("/admin/users", "Enabled; they can sign in again"),
        Err(e) => internal_error(e),
    }
}

async fn sign_out(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(id) = parse(&id) else {
        return crate::public_not_found();
    };
    match sessions::delete_for_user(&st.db, id).await {
        Ok(n) => done(
            "/admin/users",
            &format!("Ended {n} session{}", if n == 1 { "" } else { "s" }),
        ),
        Err(e) => internal_error(e),
    }
}
