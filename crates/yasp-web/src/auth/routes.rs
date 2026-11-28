//! `/admin/login`, `/admin/auth/callback` and `/admin/logout`.

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use yasp_crypto::{Purpose, Sealed};
use yasp_db::repo::{sessions, users};

use super::Auth;
use super::roles::{Identity, claim_values};
use super::session::{
    CurrentUser, LOGIN, SESSION, clear_cookie, internal, read_cookie, set_cookie,
};
use crate::AppState;
use crate::pages::{self, esc, page};

/// How long a started login stays valid.
const LOGIN_TTL_MS: i64 = 10 * 60 * 1000;

/// The auth routes (mounted under `/admin`).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/logout", post(logout))
}

#[derive(Serialize, Deserialize)]
struct LoginState {
    state: String,
    nonce: String,
    pkce: String,
    return_to: String,
    exp: i64,
}

/// Only same-site dashboard and status-page paths; anything else (absolute URLs, `//host`, backslashes)
/// falls back to `/admin`, so the login flow can't be used as an open redirect.
fn safe_return_to(r: Option<&str>) -> String {
    match r {
        Some(p)
            if (p.starts_with("/admin")
                || p == "/"
                || p.starts_with("/?")
                || p.starts_with("/incidents/")
                || p.starts_with("/history")
                || p.starts_with("/components/"))
                && !p.contains("//")
                && !p.contains('\\')
                && !p.chars().any(char::is_control) =>
        {
            p.to_owned()
        }
        _ => "/admin".to_owned(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
}

async fn login(State(state): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let begin = match auth.oidc.begin().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "cannot start login");
            return page(
                StatusCode::BAD_GATEWAY,
                "Identity provider unreachable",
                "yasp couldn't reach the identity provider. If it is down, post updates with \
                 the break-glass CLI on the server (`yasp incident …`).",
            );
        }
    };
    let ls = LoginState {
        state: begin.state,
        nonce: begin.nonce,
        pkce: begin.pkce_verifier,
        return_to: safe_return_to(q.return_to.as_deref()),
        exp: yasp_db::now_ms() + LOGIN_TTL_MS,
    };
    let sealed = match serde_json::to_vec(&ls)
        .map_err(|e| e.to_string())
        .and_then(|j| {
            auth.keyring
                .seal(Purpose::Sessions, b"login", &j)
                .map_err(|e| e.to_string())
        }) {
        Ok(s) => s.to_compact(),
        Err(e) => return internal(e),
    };
    let mut res = Redirect::to(&begin.url).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(
            &auth,
            &auth.cookie_name(LOGIN),
            &sealed,
            LOGIN_TTL_MS / 1000,
        ),
    );
    res
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn restart(auth: &Auth, title: &str, msg: &str, status: StatusCode) -> Response {
    let mut res = page(
        status,
        title,
        &format!("{} <a href=\"/admin/login\">Sign in again</a>.", esc(msg)),
    );
    res.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(auth, &auth.cookie_name(LOGIN)),
    );
    res
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    if let Some(err) = q.error {
        tracing::info!(error = %err, description = ?q.error_description, "IdP refused the login");
        return restart(
            &auth,
            "Sign-in cancelled",
            "The identity provider did not sign you in.",
            StatusCode::UNAUTHORIZED,
        );
    }
    let ls: Option<LoginState> = read_cookie(&headers, &auth.cookie_name(LOGIN))
        .and_then(|c| Sealed::from_compact(c).ok())
        .and_then(|s| auth.keyring.open(Purpose::Sessions, b"login", &s).ok())
        .and_then(|j| serde_json::from_slice(&j).ok());
    let Some(ls) = ls.filter(|ls| ls.exp > yasp_db::now_ms()) else {
        return restart(
            &auth,
            "Sign-in expired",
            "This sign-in attempt expired or came from another browser.",
            StatusCode::BAD_REQUEST,
        );
    };
    let state_ok = q
        .state
        .as_deref()
        .is_some_and(|s| yasp_crypto::token::ct_eq(s.as_bytes(), ls.state.as_bytes()));
    let (true, Some(code)) = (state_ok, q.code) else {
        return restart(
            &auth,
            "Sign-in failed",
            "The sign-in response didn't match this browser's request.",
            StatusCode::BAD_REQUEST,
        );
    };

    let verified = match auth.oidc.finish(&code, &ls.pkce, &ls.nonce).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "login failed");
            return restart(
                &auth,
                "Sign-in failed",
                "yasp couldn't verify the sign-in with the identity provider.",
                StatusCode::BAD_GATEWAY,
            );
        }
    };
    let values = claim_values(&verified.payload, &auth.roles.claim);
    let email_verified = verified.email_verified;
    let claim_role = auth.roles.role_for(&Identity {
        claim_values: &values,
        email: verified.email.as_deref(),
        email_verified: verified.email_verified,
    });
    let now = yasp_db::now_ms();
    let user = match users::record_login(
        &state.db,
        &users::Login {
            issuer: verified.issuer,
            subject: verified.subject,
            email: verified.email,
            name: verified.name,
            claim_role,
            groups: values.clone(),
            email_verified,
        },
        now,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return internal(e),
    };
    // groups pushed by SCIM map to roles like the groups claim does
    let user = match yasp_db::repo::scim::groups_of(&state.db, user.id).await {
        Ok(extra) if !extra.is_empty() => {
            let mut all = values.clone();
            all.extend(extra);
            let role = auth.roles.role_for(&Identity {
                claim_values: &all,
                email: user.email.as_deref(),
                email_verified,
            });
            if role == user.claim_role {
                user
            } else {
                match users::set_claim_role(&state.db, user.id, role).await {
                    Ok(()) => users::User {
                        claim_role: role,
                        ..user
                    },
                    Err(e) => return internal(e),
                }
            }
        }
        Ok(_) => user,
        Err(e) => return internal(e),
    };
    let who = user.email.clone().unwrap_or_else(|| user.subject.clone());
    let role = match (user.disabled, user.role()) {
        (false, Some(r)) => r,
        (true, _) => {
            return restart(
                &auth,
                "Account disabled",
                &format!("{who} is disabled in yasp."),
                StatusCode::FORBIDDEN,
            );
        }
        (false, None) => {
            return restart(
                &auth,
                "No access",
                &format!(
                    "{who} has no yasp role. Ask an admin to grant one, or to map one of your groups."
                ),
                StatusCode::FORBIDDEN,
            );
        }
    };

    let (token, csrf) = match (
        yasp_crypto::token::random_bytes::<32>(),
        yasp_crypto::token::random_bytes::<32>(),
    ) {
        (Ok(t), Ok(c)) => (BASE64URL_NOPAD.encode(&t), c),
        _ => return internal("random number generator failed"),
    };
    let hash = yasp_crypto::token::sha256_hex(token.as_bytes());
    if let Err(e) = sessions::create(
        &state.db,
        &hash,
        user.id,
        role,
        &csrf,
        None,
        auth.lifetimes,
        now,
    )
    .await
    {
        return internal(e);
    }
    tracing::info!(user = %user.id, %role, "signed in");
    let entry = yasp_db::repo::audit::NewEntry {
        actor_kind: yasp_db::repo::audit::ActorKind::User,
        actor_id: Some(user.id.to_string()),
        action: "user.login".into(),
        entity_type: "user".into(),
        entity_id: Some(user.id.to_string()),
        detail: Some(serde_json::json!({ "role": role.as_str() })),
        ip: None,
    };
    if let Err(e) = yasp_db::repo::audit::record(&state.db, entry, now).await {
        tracing::warn!(error = %e, "could not write the audit log");
    }
    let mut res = Redirect::to(&ls.return_to).into_response();
    let h = res.headers_mut();
    h.append(
        header::SET_COOKIE,
        clear_cookie(&auth, &auth.cookie_name(LOGIN)),
    );
    h.append(
        header::SET_COOKIE,
        set_cookie(
            &auth,
            &auth.cookie_name(SESSION),
            &token,
            auth.lifetimes.absolute_ms / 1000,
        ),
    );
    res
}

async fn logout(State(state): State<AppState>, user: CurrentUser) -> Response {
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    if let Err(e) = sessions::delete(&state.db, &user.session_hash).await {
        return internal(e);
    }
    let mut res = page(
        StatusCode::OK,
        "Signed out",
        "You have been signed out. <a href=\"/admin\">Sign in</a>.",
    );
    res.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(&auth, &auth.cookie_name(SESSION)),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::safe_return_to;

    #[test]
    fn return_to_is_never_an_open_redirect() {
        assert_eq!(
            safe_return_to(Some("/admin/monitors?x=1")),
            "/admin/monitors?x=1"
        );
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/admin//evil",
            "/\\evil",
            "/public",
            "/admin\n",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/admin", "{bad:?}");
        }
        assert_eq!(safe_return_to(None), "/admin");
    }
}
