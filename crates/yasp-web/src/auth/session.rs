//! Session cookies, the [`CurrentUser`] extractor and the CSRF guard.

use axum::body::Body;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use data_encoding::BASE64URL_NOPAD;
use yasp_db::repo::{sessions, users};
use yasp_model::{Role, UserId};

use super::Auth;
use crate::AppState;
use crate::pages::{self, page};

pub(crate) const SESSION: &str = "yasp_session";
pub(crate) const LOGIN: &str = "yasp_login";

/// The signed-in user. Use as a handler argument; unauthenticated GETs are redirected to
/// login, other requests get 401.
#[derive(Clone, Debug)]
pub struct CurrentUser {
    /// User id.
    pub user_id: UserId,
    /// Effective role for this session.
    pub role: Role,
    /// Email at login.
    pub email: Option<String>,
    /// Name at login.
    pub name: Option<String>,
    /// Token forms and htmx requests must send back.
    pub csrf_token: String,
    /// A visitor in the read-only demo (`[demo]`): may look at everything, change nothing.
    pub demo: bool,
    pub(crate) session_hash: String,
}

impl CurrentUser {
    /// 403 for demo visitors: screens that show real people (accounts, the audit log).
    ///
    /// # Errors
    /// A ready-made 403 response.
    pub fn not_in_demo(&self) -> Result<(), Response> {
        if self.demo {
            Err(page(
                StatusCode::FORBIDDEN,
                "Not shown in the demo",
                "This shows people's details or where alerts are sent, so the demo leaves it \
                 out. <a href=\"/admin\">Back to the dashboard</a>.",
            ))
        } else {
            Ok(())
        }
    }

    /// 403 unless the user has at least `role`.
    ///
    /// # Errors
    /// A ready-made 403 response.
    pub fn require(&self, role: Role) -> Result<(), Response> {
        if self.role >= role {
            Ok(())
        } else {
            Err(page(
                StatusCode::FORBIDDEN,
                "Not allowed",
                &format!("This needs the {role} role; you have {}.", self.role),
            ))
        }
    }
}

/// Reads one cookie from the `Cookie` headers.
pub(crate) fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// A `Set-Cookie` value: HttpOnly, SameSite=Lax, path `/`, Secure over HTTPS.
pub(crate) fn set_cookie(auth: &Auth, name: &str, value: &str, max_age_s: i64) -> HeaderValue {
    let secure = if auth.secure { "; Secure" } else { "" };
    let v = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}{secure}");
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub(crate) fn clear_cookie(auth: &Auth, name: &str) -> HeaderValue {
    set_cookie(auth, name, "", 0)
}

/// Looks up the session from the cookie, refreshing its idle deadline at most once a minute.
pub(crate) async fn current_user(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
) -> Result<Option<CurrentUser>, Response> {
    let Some(token) = read_cookie(headers, &auth.cookie_name(SESSION)) else {
        return Ok(None);
    };
    let hash = yasp_crypto::token::sha256_hex(token.as_bytes());
    let now = yasp_db::now_ms();
    let session = sessions::get_valid(&state.db, &hash, now)
        .await
        .map_err(internal)?;
    let Some(session) = session else {
        return Ok(None);
    };
    if now - session.last_seen_at > 60_000 {
        sessions::touch(&state.db, &session, auth.lifetimes, now)
            .await
            .map_err(internal)?;
    }
    let user = users::get(&state.db, session.user_id)
        .await
        .map_err(internal)?;
    let demo = user
        .as_ref()
        .is_some_and(|u| u.issuer == users::DEMO_ISSUER);
    // turning the demo off ends demo sessions; they must never act as a real admin
    if demo && !auth.demo {
        return Ok(None);
    }
    // the session keeps the role it signed in with, but never more than the user has now:
    // a demotion or a disable (from the dashboard or SCIM) applies on the next request
    let Some(current) = user
        .as_ref()
        .filter(|u| !u.disabled)
        .and_then(users::User::role)
    else {
        return Ok(None);
    };
    Ok(Some(CurrentUser {
        user_id: session.user_id,
        role: session.role.min(current),
        email: user.as_ref().and_then(|u| u.email.clone()),
        name: user.and_then(|u| u.name),
        csrf_token: BASE64URL_NOPAD.encode(&session.csrf_secret),
        demo,
        session_hash: hash,
    }))
}

pub(crate) fn internal<E: std::fmt::Display + 'static>(e: E) -> Response {
    // a record that doesn't exist (a stale link, an edited ID) is the visitor's 404, not ours
    if let Some(yasp_db::Error::NotFound(what)) =
        (&e as &dyn std::any::Any).downcast_ref::<yasp_db::Error>()
    {
        return page(
            StatusCode::NOT_FOUND,
            "Not found",
            &format!("There's no such {what}. It may have been deleted."),
        );
    }
    tracing::error!(error = %e, "request failed");
    page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        "The error has been logged.",
    )
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(u) = parts.extensions.get::<Self>() {
            return Ok(u.clone());
        }
        let Some(auth) = state.auth.as_ref() else {
            return Err(pages::dashboard_disabled());
        };
        match current_user(state, auth, &parts.headers).await? {
            Some(u) => Ok(u),
            None if parts.method == Method::GET || parts.method == Method::HEAD => {
                // Inside the nested `/admin` router `parts.uri` has the prefix stripped.
                let uri = parts
                    .extensions
                    .get::<axum::extract::OriginalUri>()
                    .map_or(&parts.uri, |o| &o.0);
                let return_to = uri.path_and_query().map_or("/admin", |p| p.as_str());
                let q: String = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("return_to", return_to)
                    .finish();
                Err(Redirect::to(&format!("/admin/login?{q}")).into_response())
            }
            None => Err((StatusCode::UNAUTHORIZED, "sign in first\n").into_response()),
        }
    }
}

fn forbidden(reason: &str) -> Response {
    tracing::info!(reason, "CSRF check failed");
    page(
        StatusCode::FORBIDDEN,
        "Request blocked",
        "The request didn't come from this dashboard. Reload the page and try again.",
    )
}

/// What a demo visitor gets instead of a change.
fn demo_refusal(headers: &HeaderMap) -> Response {
    if headers.contains_key("x-yasp-test") {
        // "Test now" shows this in place of a result
        return axum::response::Html(
            "<p class=\"testres warn\">Tests are turned off in the read-only demo. \
             Install yasp to run checks from your own probes.</p>",
        )
        .into_response();
    }
    // back where they were, with a notice; the banner already says why
    let back = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .map(|u| u.path().to_owned())
        .filter(|p| p.starts_with("/admin") && !p.contains("//") && !p.contains('\\'))
        .unwrap_or_else(|| "/admin".into());
    // admin.js shows "nothing was changed" for this on any screen
    Redirect::to(&format!("{back}?demo=readonly")).into_response()
}

/// Middleware for `/admin`: unsafe methods need same-origin evidence and the session's CSRF
/// token. On success the [`CurrentUser`] is passed on, so handlers don't look it up again.
pub async fn csrf_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let Some(auth) = state.auth.clone() else {
        return pages::dashboard_disabled();
    };
    let headers = req.headers();
    let same_origin = match headers.get("sec-fetch-site") {
        Some(site) => site.as_bytes() == b"same-origin",
        None => headers
            .get(header::ORIGIN)
            .is_some_and(|o| o.as_bytes() == auth.origin.as_bytes()),
    };
    if !same_origin {
        return forbidden("cross-origin or missing Origin");
    }
    let user = match current_user(&state, &auth, headers).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "sign in first\n").into_response(),
        Err(r) => return r,
    };
    // the demo is read-only: every change is refused, only signing out goes through
    if user.demo && req.uri().path() != "/logout" {
        return demo_refusal(headers);
    }

    let header_token = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/x-www-form-urlencoded"));
    let (mut req, token) = match header_token {
        Some(t) => (req, Some(t)),
        None if is_form => {
            let (parts, body) = req.into_parts();
            let Ok(bytes) = axum::body::to_bytes(body, crate::BODY_LIMIT).await else {
                return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n").into_response();
            };
            let token = url::form_urlencoded::parse(&bytes)
                .find(|(k, _)| k == "_csrf")
                .map(|(_, v)| v.into_owned());
            (Request::from_parts(parts, Body::from(bytes)), token)
        }
        // File uploads can't be read here without buffering whole files, so multipart forms
        // carry the token in the query string (`?_csrf=`).
        None if req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("multipart/form-data")) =>
        {
            let token = req.uri().query().and_then(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .find(|(k, _)| k == "_csrf")
                    .map(|(_, v)| v.into_owned())
            });
            (req, token)
        }
        None => (req, None),
    };
    let ok =
        token.is_some_and(|t| yasp_crypto::token::ct_eq(t.as_bytes(), user.csrf_token.as_bytes()));
    if !ok {
        return forbidden("missing or wrong CSRF token");
    }
    req.extensions_mut().insert(user);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; yasp_session=abc; b=2"),
        );
        h.append(header::COOKIE, HeaderValue::from_static("c=3"));
        assert_eq!(read_cookie(&h, "yasp_session"), Some("abc"));
        assert_eq!(read_cookie(&h, "c"), Some("3"));
        assert_eq!(read_cookie(&h, "yasp"), None);
    }
}
