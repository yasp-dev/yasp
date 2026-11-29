//! Heartbeat receiver (plan §7.3): `GET|POST|HEAD /hb/{token}` records a ping and
//! `/hb/{token}/fail` records an explicit failure. Each becomes a `check_results` row that the
//! engine consumes like any probe result. Pings are limited to one per second per token.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use yasp_db::repo::monitors;
use yasp_db::repo::results::{self, NewResult};
use yasp_model::{ErrorKind, MonitorId, Outcome};

use crate::AppState;

const MIN_INTERVAL: Duration = Duration::from_secs(1);

static LAST_PING: LazyLock<Mutex<HashMap<MonitorId, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// `true` if this monitor may record a ping now (in-memory, per instance).
fn allow(id: MonitorId) -> bool {
    let Ok(mut map) = LAST_PING.lock() else {
        return true;
    };
    let now = Instant::now();
    if map.len() > 10_000 {
        map.retain(|_, t| now.duration_since(*t) < Duration::from_secs(10));
    }
    match map.get(&id) {
        Some(t) if now.duration_since(*t) < MIN_INTERVAL => false,
        _ => {
            map.insert(id, now);
            true
        }
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/{token}", get(ping).post(ping).head(ping))
        .route("/{token}/fail", get(fail).post(fail).head(fail))
}

async fn ping(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    record(&state, &token, Outcome::Up).await
}

async fn fail(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    record(&state, &token, Outcome::Down).await
}

async fn record(state: &AppState, token: &str, outcome: Outcome) -> Response {
    let monitor = match monitors::find_by_heartbeat_token(&state.db, token).await {
        Ok(Some(m)) if m.def.kind == yasp_model::MonitorKind::Heartbeat => m,
        Ok(_) => return (StatusCode::NOT_FOUND, "unknown heartbeat token\n").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "heartbeat lookup failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "error\n").into_response();
        }
    };
    if !allow(monitor.id) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "1")],
            "slow down: at most one ping per second\n",
        )
            .into_response();
    }
    let now = yasp_db::now_ms();
    let row = NewResult {
        monitor_id: monitor.id,
        probe_id: None,
        seq: None,
        started_at: now,
        received_at: now,
        duration_ms: 0,
        outcome,
        error_kind: (outcome == Outcome::Down).then_some(ErrorKind::Other),
        message: (outcome == Outcome::Down).then(|| "the job reported a failure".to_owned()),
        http_status: None,
        cert_expires_at: None,
        late: false,
    };
    match results::insert_batch(&state.db, &[row]).await {
        Ok(_) => (StatusCode::OK, "ok\n").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "storing a heartbeat failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "error\n").into_response()
        }
    }
}
