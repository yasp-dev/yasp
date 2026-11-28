//! Machine APIs.
//!
//! - `/api/v1`: the REST API for automation (monitors, components, incidents, maintenance,
//!   subscribers, audit log), authenticated with API tokens (`Authorization: Bearer
//!   yasp_api_…`). Every change is audited. Described by `/api/v1/openapi.json`.
//! - `/api/v2/*.json`: the Atlassian Statuspage-compatible public read API, so existing
//!   Statuspage clients and aggregators read a yasp page as-is. Open CORS, no auth.

mod openapi;
mod statuspage;
mod v1;

use axum::Router;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use yasp_db::repo::audit::{self, ActorKind, NewEntry};
use yasp_db::repo::tokens::{self, ApiToken};
use yasp_model::{Role, UnixMs};

use crate::AppState;

pub(crate) fn router() -> Router<AppState> {
    Router::new().nest("/api/v1", v1::router())
}

/// The Statuspage-compatible API, served per page (`/api/v2/…` and `/p/{slug}/api/v2/…`).
pub(crate) fn page_router() -> Router<AppState> {
    Router::new().nest("/api/v2", statuspage::router())
}

/// A JSON error: `{"error": {"code", "message"}}`.
pub(crate) fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let mut r = (
        status,
        axum::Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Maps repository errors to API errors.
pub(crate) fn db_error(e: yasp_db::Error) -> Response {
    match e {
        yasp_db::Error::Invalid { field, reason } => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            format!("{field}: {reason}"),
        ),
        yasp_db::Error::NotFound(what) => error(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{what} not found"),
        ),
        yasp_db::Error::Conflict(what) => error(
            StatusCode::CONFLICT,
            "conflict",
            format!("{what} already exists"),
        ),
        other => {
            tracing::error!(error = %other, "API request failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "something went wrong; see the server log",
            )
        }
    }
}

pub(crate) fn ok(v: Value) -> Response {
    let mut r = axum::Json(v).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) fn iso(ms: UnixMs) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

/// Parses an RFC 3339 time or unix milliseconds.
pub(crate) fn parse_time(v: &Value) -> Option<UnixMs> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s
            .parse::<jiff::Timestamp>()
            .ok()
            .map(jiff::Timestamp::as_millisecond),
        _ => None,
    }
}

/// The token behind a request.
#[derive(Clone, Debug)]
pub(crate) struct Caller {
    pub(crate) token: ApiToken,
    pub(crate) ip: Option<String>,
}

impl Caller {
    pub(crate) fn require(&self, role: Role) -> Result<(), Response> {
        if self.token.role >= role {
            Ok(())
        } else {
            Err(error(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("this token is a {}; this needs {role}", self.token.role),
            ))
        }
    }

    /// Records a change made through the API.
    pub(crate) async fn audit(
        &self,
        st: &AppState,
        action: &str,
        entity: &str,
        id: Option<String>,
        detail: Option<Value>,
    ) {
        let entry = NewEntry {
            actor_kind: ActorKind::Api,
            actor_id: Some(format!("{} ({})", self.token.name, self.token.prefix)),
            action: action.into(),
            entity_type: entity.into(),
            entity_id: id,
            detail,
            ip: self.ip.clone(),
        };
        if let Err(e) = audit::record(&st.db, entry, yasp_db::now_ms()).await {
            tracing::warn!(error = %e, "could not write the audit log");
        }
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let presented = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        let Some(presented) = presented else {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "send an API token: Authorization: Bearer yasp_api_…",
            ));
        };
        let now = yasp_db::now_ms();
        let token = match tokens::verify(&st.db, presented, now).await {
            Ok(Some(t)) => t,
            Ok(None) => {
                return Err(error(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "the token is unknown, revoked or expired",
                ));
            }
            Err(e) => return Err(db_error(e)),
        };
        if !crate::client::allow(&format!("api:{}", token.id), 600, 60_000, now) {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "at most 600 requests a minute per token",
            ));
        }
        let ip = crate::client::ip(
            &parts.headers,
            &parts.extensions,
            &st.probe_api.trusted_proxies,
        )
        .map(|i| i.to_string());
        Ok(Self { token, ip })
    }
}
