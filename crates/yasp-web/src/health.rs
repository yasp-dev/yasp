//! Liveness and readiness (plan §10.7).
//!
//! - `/healthz`: the process is up. Never touches the database, so a slow DB can't get a
//!   healthy process restarted by an orchestrator.
//! - `/readyz`: the database answers. Migrations always finish before the server starts
//!   listening. Leadership is reported but doesn't affect readiness: a standby instance still
//!   serves pages.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Serialize;

use crate::AppState;

const DB_PING_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) async fn healthz() -> &'static str {
    "ok\n"
}

#[derive(Serialize)]
struct Ready {
    status: &'static str,
    database: &'static str,
    leader: bool,
}

pub(crate) async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = matches!(
        tokio::time::timeout(DB_PING_TIMEOUT, state.db.ping()).await,
        Ok(Ok(()))
    );
    let body = Ready {
        status: if db_ok { "ok" } else { "unavailable" },
        database: if db_ok { "ok" } else { "error" },
        leader: *state.leader.borrow(),
    };
    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body))
}
