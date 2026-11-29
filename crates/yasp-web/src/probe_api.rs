//! The probe API, `/probe/v1/*` (plan §3).
//!
//! Every response carries `yasp-server-time` for the probe's clock estimate. Requests must
//! name a supported protocol version or get 426 with the supported range. All endpoints
//! except `enroll` need `Authorization: Bearer yasp_prb_<id>_<secret>`. Only the SHA-256 of
//! credentials is stored, and comparisons are constant-time.
//!
//! Assignment building and result ingest are public, so the embedded local probe uses the
//! same code without HTTP.

use std::collections::HashMap;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::monitors;
use yasp_db::repo::probes::{self, Contact, Enrollment, Probe};
use yasp_db::repo::results::{self, NewResult};
use yasp_engine::MonitorConfig;
use yasp_model::{ProbeId, ProbeStatus, Schedule, UnixMs};
use yasp_proto::{
    Assignment, AssignmentSet, Canary, Capability, CheckResult, EnrollRequest, EnrollResponse,
    ErrorBody, ErrorCode, Incompatible, ResultAck, ResultBatch, SUPPORTED_PROTOCOLS, header as h,
};

use crate::AppState;

/// Probe API settings.
#[derive(Clone, Debug)]
pub struct ProbeApiConfig {
    /// How long an unchanged assignments request is held before 304.
    pub long_poll: Duration,
    /// How often a held request re-checks the assignment revision.
    pub poll_every: Duration,
    /// Canaries sent to every probe.
    pub canaries: Vec<Canary>,
    /// Public base URL (heartbeat and enrollment instructions).
    pub base_url: String,
    /// Reverse proxies whose `X-Forwarded-For` is believed (rate limits use the client address).
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl ProbeApiConfig {
    /// Defaults for a center at `base_url`: the center itself and a public anycast address
    /// as canaries, a 25 s long-poll re-checked every second.
    #[must_use]
    pub fn for_base_url(base_url: &str) -> Self {
        let mut canaries = Vec::new();
        if let Ok(u) = url::Url::parse(base_url)
            && let (Some(host), Some(port)) = (u.host_str(), u.port_or_known_default())
        {
            canaries.push(Canary {
                host: host.to_owned(),
                port,
            });
        }
        canaries.push(Canary {
            host: "1.1.1.1".into(),
            port: 443,
        });
        Self {
            long_poll: yasp_proto::LONG_POLL,
            poll_every: Duration::from_secs(1),
            canaries,
            base_url: base_url.trim_end_matches('/').to_owned(),
            trusted_proxies: Vec::new(),
        }
    }
}

fn error(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            error: code,
            message: message.into(),
        }),
    )
        .into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "probe API request failed");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Other,
        "internal error",
    )
}

fn incompatible() -> Response {
    (
        StatusCode::UPGRADE_REQUIRED,
        Json(Incompatible {
            min: *SUPPORTED_PROTOCOLS.start(),
            max: *SUPPORTED_PROTOCOLS.end(),
            message: format!(
                "this yasp speaks probe protocol {}-{}; upgrade yasp-probe",
                SUPPORTED_PROTOCOLS.start(),
                SUPPORTED_PROTOCOLS.end()
            ),
        }),
    )
        .into_response()
}

/// The `/probe/v1` routes.
pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/enroll", post(enroll))
        .route("/assignments", get(assignments))
        .route("/results", post(post_results))
        .route("/tests", post(post_test))
        .layer(middleware::from_fn(protocol_and_time))
}

/// Rejects unsupported protocol versions and stamps the server time on every response.
async fn protocol_and_time(req: Request, next: Next) -> Response {
    let protocol = req
        .headers()
        .get(h::PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u16>().ok());
    let mut res = match protocol {
        None => error(
            StatusCode::BAD_REQUEST,
            ErrorCode::BadRequest,
            format!("missing or invalid {} header", h::PROTOCOL),
        ),
        Some(p) if !yasp_proto::is_supported(p) => incompatible(),
        Some(_) => next.run(req).await,
    };
    if let Ok(v) = HeaderValue::from_str(&yasp_db::now_ms().to_string()) {
        res.headers_mut().insert(h::SERVER_TIME, v);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn contact(headers: &HeaderMap, now: UnixMs) -> Contact {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    Contact {
        at: now,
        version: get(h::VERSION)
            .unwrap_or("unknown")
            .chars()
            .take(64)
            .collect(),
        protocol: get(h::PROTOCOL).and_then(|v| v.parse().ok()).unwrap_or(0),
        clock_offset_ms: get(h::CLOCK_OFFSET).and_then(|v| v.parse().ok()),
        rtt_ms: get(h::RTT).and_then(|v| v.parse().ok()),
        capabilities: get(h::CAPABILITIES).map(yasp_proto::parse_capabilities),
    }
}

async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Response {
    if !yasp_proto::is_supported(req.protocol) {
        return incompatible();
    }
    if !req.token.starts_with(yasp_proto::ENROLL_TOKEN_PREFIX) {
        return error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::InvalidToken,
            "not an enrollment token",
        );
    }
    let token_hash = yasp_crypto::token::sha256_hex(req.token.as_bytes());
    let probe_id = match probes::enrolling_probe(&state.db, &token_hash).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return error(
                StatusCode::UNAUTHORIZED,
                ErrorCode::InvalidToken,
                "unknown enrollment token",
            );
        }
        Err(e) => return internal(e),
    };
    let secret = match yasp_crypto::token::random_token("") {
        Ok(s) => s,
        Err(e) => return internal(e),
    };
    let credential = format!(
        "{}{probe_id}_{}",
        yasp_proto::CREDENTIAL_PREFIX,
        secret.as_str()
    );
    let cred_hash = yasp_crypto::token::sha256_hex(credential.as_bytes());
    let mut c = contact(&headers, yasp_db::now_ms());
    c.version = req.version.chars().take(64).collect();
    c.protocol = req.protocol;
    c.capabilities = Some(req.capabilities.clone());
    match probes::complete_enrollment(&state.db, &token_hash, &cred_hash, &c).await {
        Ok(Enrollment::Enrolled(p)) => {
            tracing::info!(probe = %p.id, name = %p.name, version = %c.version, "probe enrolled");
            Json(EnrollResponse {
                probe_id: p.id,
                credential,
            })
            .into_response()
        }
        Ok(Enrollment::InvalidToken) => error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::InvalidToken,
            "unknown enrollment token",
        ),
        Ok(Enrollment::Expired) => error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::TokenExpired,
            "the enrollment token expired; create a new one",
        ),
        Ok(Enrollment::AlreadyEnrolled) => error(
            StatusCode::CONFLICT,
            ErrorCode::AlreadyEnrolled,
            "this token was already used; the probe is enrolled (its credential file holds the secret)",
        ),
        Err(e) => internal(e),
    }
}

/// An authenticated probe request.
#[derive(Debug)]
pub(crate) struct ProbeAuth {
    probe: Probe,
    offset_ms: i64,
}

impl FromRequestParts<AppState> for ProbeAuth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let unauthorized = || {
            error(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "missing or invalid credential",
            )
        };
        let credential = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(unauthorized)?;
        let id: ProbeId = yasp_proto::credential_probe_id(credential).ok_or_else(unauthorized)?;
        let creds = probes::credentials(&state.db, id)
            .await
            .map_err(internal)?
            .ok_or_else(unauthorized)?;
        if creds.status == ProbeStatus::Revoked {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Revoked,
                "this probe was revoked by an admin",
            ));
        }
        let now = yasp_db::now_ms();
        let presented = yasp_crypto::token::sha256_hex(credential.as_bytes());
        let matches = |stored: &Option<String>| {
            stored
                .as_deref()
                .is_some_and(|s| yasp_crypto::token::ct_eq(s.as_bytes(), presented.as_bytes()))
        };
        let current = matches(&creds.cred_hash);
        let previous =
            creds.prev_valid_until.is_some_and(|until| until > now) && matches(&creds.prev_hash);
        if creds.status != ProbeStatus::Active || !(current || previous) {
            return Err(unauthorized());
        }
        let c = contact(&parts.headers, now);
        probes::record_contact(&state.db, id, &c)
            .await
            .map_err(internal)?;
        let probe = probes::get(&state.db, id)
            .await
            .map_err(internal)?
            .ok_or_else(unauthorized)?;
        Ok(Self {
            probe,
            offset_ms: c.clock_offset_ms.unwrap_or(0),
        })
    }
}

/// The probe's full assignment set: enabled, unpaused monitors it can run, with sensitive
/// values decrypted (in memory only).
///
/// # Errors
/// Database or decryption errors.
pub async fn build_assignments(
    db: &DatabaseConnection,
    keyring: &Keyring,
    probe: &Probe,
    canaries: &[Canary],
    now: UnixMs,
) -> yasp_db::Result<AssignmentSet> {
    let mut assignments = Vec::new();
    for m in monitors::assigned_to(db, probe.id).await? {
        let runnable = m.def.enabled
            && m.def.paused_until.is_none_or(|p| p <= now)
            && !m.def.kind.is_push()
            && m.def
                .spec
                .as_ref()
                .is_some_and(|s| Capability::can_run(&probe.capabilities, s));
        if !runnable {
            continue;
        }
        let Some(check) = monitors::reveal(db, keyring, m.id).await? else {
            continue;
        };
        assignments.push(Assignment {
            monitor_id: m.id,
            check,
            schedule: m.def.schedule,
        });
    }
    // the built-in probe's tests run in the dashboard's own process
    let tests = if !probe.is_local && probe.capabilities.contains(&Capability::Tests) {
        yasp_db::repo::probe_tests::take_pending(db, keyring, probe.id, now).await?
    } else {
        Vec::new()
    };
    Ok(AssignmentSet {
        rev: probe.assignment_rev,
        network_policy: probe.network_policy.clone(),
        canaries: canaries.to_vec(),
        assignments,
        rotate_credential: false,
        tests,
    })
}

#[derive(Deserialize)]
struct RevQuery {
    rev: Option<u64>,
}

async fn assignments(
    State(state): State<AppState>,
    auth: ProbeAuth,
    Query(q): Query<RevQuery>,
) -> Response {
    let cfg = &state.probe_api;
    let mut probe = auth.probe;
    if q.rev == Some(probe.assignment_rev) {
        let deadline = tokio::time::Instant::now() + cfg.long_poll;
        loop {
            if tokio::time::Instant::now() + cfg.poll_every > deadline {
                tokio::time::sleep_until(deadline).await;
                return StatusCode::NOT_MODIFIED.into_response();
            }
            tokio::time::sleep(cfg.poll_every).await;
            match probes::get(&state.db, probe.id).await {
                Ok(Some(p)) if p.assignment_rev != probe.assignment_rev => {
                    probe = p;
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    return error(
                        StatusCode::UNAUTHORIZED,
                        ErrorCode::Unauthorized,
                        "probe deleted",
                    );
                }
                Err(e) => return internal(e),
            }
        }
    }
    match build_assignments(
        &state.db,
        &state.keyring,
        &probe,
        &cfg.canaries,
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(set) => Json(set).into_response(),
        Err(e) => internal(e),
    }
}

/// Stores results from `probe`: timestamps corrected by its clock offset, late results
/// flagged, results for monitors it isn't assigned dropped, duplicates (same seq) skipped.
/// Returns how many were new.
///
/// # Errors
/// Database errors.
pub async fn ingest(
    db: &DatabaseConnection,
    probe: ProbeId,
    offset_ms: i64,
    batch: &[CheckResult],
    received_at: UnixMs,
) -> yasp_db::Result<u64> {
    let assigned: HashMap<_, Schedule> = monitors::assigned_to(db, probe)
        .await?
        .into_iter()
        .map(|m| (m.id, m.def.schedule))
        .collect();
    let rows: Vec<NewResult> = batch
        .iter()
        .filter_map(|r| {
            let schedule = assigned.get(&r.monitor_id)?;
            let started_at = yasp_proto::clock::correct(r.started_at, offset_ms, received_at);
            let late_after = MonitorConfig {
                schedule: *schedule,
                ..MonitorConfig::default()
            }
            .late_after_ms();
            Some(NewResult {
                monitor_id: r.monitor_id,
                probe_id: Some(probe),
                seq: Some(r.seq),
                started_at,
                received_at,
                duration_ms: r.duration_ms,
                outcome: r.outcome,
                error_kind: r.error_kind,
                message: r.message.as_deref().map(yasp_proto::truncate_message),
                http_status: r.http_status,
                cert_expires_at: r.cert_expires_at,
                late: received_at - started_at > late_after,
            })
        })
        .collect();
    let dropped = batch.len() - rows.len();
    if dropped > 0 {
        tracing::debug!(%probe, dropped, "results for unassigned monitors dropped");
    }
    results::insert_batch(db, &rows).await
}

/// A probe reports how a one-off test went.
async fn post_test(
    State(state): State<AppState>,
    auth: ProbeAuth,
    Json(mut result): Json<yasp_proto::TestResult>,
) -> Response {
    result.message = result.message.map(|m| yasp_proto::truncate_message(&m));
    match yasp_db::repo::probe_tests::finish(&state.db, auth.probe.id, &result, yasp_db::now_ms())
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => internal(e),
    }
}

async fn post_results(
    State(state): State<AppState>,
    auth: ProbeAuth,
    Json(batch): Json<ResultBatch>,
) -> Response {
    if let Err(e) = batch.validate() {
        return error(
            StatusCode::BAD_REQUEST,
            ErrorCode::BadRequest,
            e.to_string(),
        );
    }
    for gap in &batch.gaps {
        tracing::warn!(probe = %auth.probe.id, first = gap.first_seq, last = gap.last_seq, "probe dropped buffered results (buffer full)");
    }
    let acked_seq = batch.results.iter().map(|r| r.seq).max().unwrap_or(0);
    match ingest(
        &state.db,
        auth.probe.id,
        auth.offset_ms,
        &batch.results,
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(_) => Json(ResultAck { acked_seq }).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /probe/install.sh`: installs `yasp-probe` from this version's GitHub release on a
/// Linux machine (checking the release's SHA256SUMS), as a systemd service enrolled with
/// this server. Run as `curl -fsSL …/probe/install.sh | sudo sh -s -- yasp_enr_…`. The script
/// holds no secret; the token is its argument.
pub(crate) async fn install_script(State(state): State<AppState>) -> Response {
    let center = state.probe_api.base_url.trim_end_matches('/');
    let version = env!("CARGO_PKG_VERSION");
    let script = INSTALL_SH
        .replace("@CENTER@", center)
        .replace("@VERSION@", version);
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/x-shellscript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
        ],
        script,
    )
        .into_response()
}

const INSTALL_SH: &str = r#"#!/bin/sh
# Installs yasp-probe @VERSION@ as a systemd service, enrolled with @CENTER@.
# Usage: curl -fsSL @CENTER@/probe/install.sh | sudo sh -s -- <enrollment token>
set -eu
CENTER="@CENTER@"
VERSION="@VERSION@"
TOKEN="${1:-}"
die() { echo "yasp-probe install: $*" >&2; exit 1; }
[ -n "$TOKEN" ] || die "pass the enrollment token from the dashboard: sh -s -- yasp_enr_..."
case "$TOKEN" in yasp_enr_*) ;; *) die "that doesn't look like an enrollment token (yasp_enr_...)" ;; esac
[ "$(uname -s)" = Linux ] || die "this installer is for Linux; elsewhere run the binary or the Docker image"
[ "$(id -u)" = 0 ] || die "run it as root (sudo sh -s -- ...)"
command -v systemctl >/dev/null 2>&1 || die "systemd not found; run: yasp-probe --center $CENTER --token <token>"
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "no build for $(uname -m); use the Docker image or build from source" ;;
esac
FILE="yasp-probe-$ARCH-unknown-linux-musl"
BASE="https://github.com/Akshit-WTF/yasp/releases/download/v$VERSION"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else die "needs curl or wget"; fi
}
echo "Downloading $FILE $VERSION..."
fetch "$BASE/$FILE" "$TMP/$FILE" || die "download failed: $BASE/$FILE"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || die "download failed: $BASE/SHA256SUMS"
(cd "$TMP" && grep "  $FILE\$" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum mismatch: not installing"
install -m 0755 "$TMP/$FILE" /usr/local/bin/yasp-probe
mkdir -p /etc/yasp-probe
(umask 077; printf 'YASP_PROBE_CENTER=%s\nYASP_PROBE_TOKEN=%s\nYASP_LOG_FORMAT=pretty\n' "$CENTER" "$TOKEN" > /etc/yasp-probe/env)
cat > /etc/systemd/system/yasp-probe.service <<'UNIT'
[Unit]
Description=yasp probe
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/yasp-probe/env
ExecStart=/usr/local/bin/yasp-probe --data-dir /var/lib/yasp-probe
DynamicUser=yes
StateDirectory=yasp-probe
# ping checks need a raw socket
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable yasp-probe >/dev/null 2>&1
systemctl restart yasp-probe
echo "yasp-probe $VERSION is running and enrolling with $CENTER."
echo "Logs: journalctl -u yasp-probe -f"
"#;
