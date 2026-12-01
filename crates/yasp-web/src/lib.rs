//! yasp HTTP layer: public status pages, the dashboard under `/admin`, the REST and
//! Statuspage-compatible APIs, the probe API, health checks and metrics.

// Handlers return early responses as `Result<_, Response>`, the usual axum idiom.
#![allow(clippy::result_large_err)]

mod access;
mod admin;
mod alert_hooks;
mod api;
mod assets;
pub mod auth;
mod client;
mod embed;
mod feeds;
pub(crate) mod filters;
// the dashboard screen and daily check that use it come next; off until signing keys exist
#[allow(dead_code)]
pub mod gallery;
mod health;
mod heartbeat;
pub mod i18n;
mod installed;
mod metrics;
pub mod pages;
mod params;
mod private;
pub mod probe_api;
pub mod public;
mod scim;
mod stats;
mod subscribe;
pub mod views;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use tokio::sync::watch;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use yasp_db::DatabaseConnection;

pub use metrics::Metrics;

/// Largest request body accepted anywhere (uploads get their own, larger limit later).
pub(crate) const BODY_LIMIT: usize = 1024 * 1024;
/// Longest any request may take. Long-polls stay well below it (25 s).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared state for every handler. Cheap to clone.
#[derive(Clone, Debug)]
pub struct AppState {
    /// Database pool.
    pub db: DatabaseConnection,
    /// Whether this instance holds the leader lease (runs the engine and workers).
    pub leader: watch::Receiver<bool>,
    /// Prometheus registry and instruments.
    pub metrics: Arc<Metrics>,
    /// SHA-256 (hex) of the bearer token `/metrics` requires, if one is configured.
    pub metrics_token_sha256: Option<String>,
    /// Dashboard sign-in; `None` when `[oidc]` isn't configured (the dashboard is disabled).
    pub auth: Option<Arc<auth::Auth>>,
    /// Encryption keys (decrypting secrets for probe assignments).
    pub keyring: yasp_crypto::Keyring,
    /// Probe API settings.
    pub probe_api: Arc<probe_api::ProbeApiConfig>,
    /// Notification sender, for "send test" buttons (`None` in tests that don't need it).
    pub notifier: Option<yasp_notify::worker::Worker>,
}

/// Installs the process-wide rustls crypto provider (`ring`, shared with sqlx) once.
/// reqwest is built without a provider of its own, so this must run before any client.
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A plain 404 page.
pub(crate) fn public_not_found() -> axum::response::Response {
    pages::page(
        axum::http::StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing here. <a href=\"/\">Back to the status page</a>.",
    )
}

/// Adds the security headers every response carries, unless a handler set its own.
async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let mut set = |name: header::HeaderName, value: &'static str| {
        if !h.contains_key(&name) {
            h.insert(name, HeaderValue::from_static(value));
        }
    };
    set(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::REFERRER_POLICY, "strict-origin-when-cross-origin");
    set(
        header::HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    set(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    res
}

/// Everything a status page serves (the page, history, feeds, subscriptions, the
/// Statuspage API), for the main page at `/`, any page at `/p/{slug}/`, and custom domains.
fn page_routes(state: &AppState) -> Router<AppState> {
    page_layers(
        state,
        public::router()
            .merge(feeds::router())
            .merge(subscribe::router())
            .merge(api::page_router())
            .merge(embed::router())
            .merge(access::router()),
    )
}

/// `/p/{slug}/` (with the slash) is the same page as `/p/{slug}`.
fn page_home(state: &AppState) -> Router<AppState> {
    page_layers(state, Router::new().route("/p/{page}/", get(public::index)))
}

fn page_layers(state: &AppState, r: Router<AppState>) -> Router<AppState> {
    r.route_layer(axum::middleware::from_fn_with_state(
        state.clone(),
        private::guard,
    ))
    .route_layer(axum::middleware::from_fn_with_state(
        state.clone(),
        public::with_page,
    ))
}

/// A browser that gets one of the framework's plain-text client errors (a malformed query,
/// an ID that isn't one) sees an error page with a way back instead. Other clients keep the
/// text.
async fn friendly_errors(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::header;
    let browser = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));
    let res = next.run(req).await;
    let status = res.status();
    let plain = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("text/plain"));
    if !browser || !plain || !matches!(status.as_u16(), 400 | 404 | 405 | 413 | 415 | 422) {
        return res;
    }
    let text = axum::body::to_bytes(res.into_body(), 4096)
        .await
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .unwrap_or_default();
    let title = if status == StatusCode::NOT_FOUND {
        "Not found"
    } else {
        "That address isn't right"
    };
    pages::page(
        status,
        title,
        &format!(
            "{}<br><br><a href=\"/\">Go to the status page</a>",
            pages::esc(&text)
        ),
    )
}

/// The full router with middleware applied.
pub fn router(state: AppState) -> Router {
    public::set_public_base(&state.probe_api.base_url);
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route("/metrics", get(metrics::handler))
        .nest("/admin", admin::router(state.clone()))
        .nest("/probe/v1", probe_api::router())
        .route("/probe/install.sh", get(probe_api::install_script))
        .nest("/hb", heartbeat::router())
        .nest("/hooks", alert_hooks::router())
        .merge(api::router())
        .nest("/scim/v2", scim::router())
        .merge(auth::saml_routes())
        .merge(auth::email_routes())
        .merge(assets::router())
        .merge(installed::router())
        .merge(page_routes(&state))
        .nest("/p/{page}", page_routes(&state))
        .merge(page_home(&state))
        .layer(axum::middleware::from_fn(friendly_errors))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            metrics::track,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .with_state(state)
}
