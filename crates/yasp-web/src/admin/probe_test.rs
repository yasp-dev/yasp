//! "Test now": runs a check once from a chosen probe and shows what it saw, from the monitor
//! form (before saving) or a monitor's page. The built-in probe runs it right here; other
//! probes get it with their next assignments poll, and the request waits for the answer.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use yasp_db::repo::{monitors, probe_tests, probes};
use yasp_model::{CheckSpec, Outcome, ProbeStatus, Role, UnixMs};
use yasp_proto::{Capability, TestResult};

use super::FormData;
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::pages::esc;

/// How long the dashboard waits for a remote probe's answer.
const WAIT: Duration = Duration::from_secs(24);
/// The longest a test attempt may take.
const MAX_TIMEOUT_MS: u32 = 20_000;

fn reply(headers: &HeaderMap, status: StatusCode, html: String) -> Response {
    // the page's script asks for a fragment; without it, a whole page
    let body = if headers.contains_key("x-yasp-test") {
        html
    } else {
        format!(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Test result · yasp</title><link rel=\"stylesheet\" href=\"/static/admin.css?v={}\"><main class=\"card\" style=\"max-width:44rem;margin:3rem auto\"><h1>Test result</h1>{html}<p><a href=\"javascript:history.back()\">Back</a></p></main></html>",
            *crate::assets::VERSION
        )
    };
    let mut r = (status, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn note(headers: &HeaderMap, text: &str) -> Response {
    reply(
        headers,
        StatusCode::OK,
        format!("<p class=\"testres warn\">{}</p>", esc(text)),
    )
}

fn view(probe: &str, r: &TestResult) -> String {
    let word = match r.outcome {
        Outcome::Up => "Up",
        Outcome::Degraded => "Degraded",
        Outcome::Down => "Down",
        Outcome::Inconclusive => "Inconclusive",
    };
    let mut facts = vec![format!("{} ms", r.duration_ms)];
    if let Some(s) = r.http_status {
        facts.push(format!("HTTP {s}"));
    }
    if let Some(t) = r.cert_expires_at {
        facts.push(format!("expires {}", super::when(t)));
    }
    let mut html = format!(
        "<p class=\"testres\"><span class=\"s {}\">{word}</span> from <b>{}</b> · {}</p>",
        r.outcome,
        esc(probe),
        esc(&facts.join(" · "))
    );
    if let Some(m) = &r.message {
        let kind = r.error_kind.map(|k| format!("{k}: ")).unwrap_or_default();
        html.push_str(&format!(
            "<p class=\"testmsg\">{}{}</p>",
            esc(&kind),
            esc(m)
        ));
    }
    html
}

/// The secret header value the form left blank (meaning "keep the stored one") comes from
/// the saved monitor.
async fn keep_secrets(st: &AppState, monitor: yasp_model::MonitorId, spec: &mut CheckSpec) {
    let (CheckSpec::Http(h), Ok(Some(CheckSpec::Http(saved)))) =
        (spec, monitors::reveal(&st.db, &st.keyring, monitor).await)
    else {
        return;
    };
    for hd in h
        .headers
        .iter_mut()
        .filter(|x| x.sensitive && x.value.is_empty())
    {
        if let Some(old) = saved
            .headers
            .iter()
            .find(|o| o.sensitive && o.name == hd.name)
        {
            hd.value.clone_from(&old.value);
        }
    }
}

async fn run(
    st: &AppState,
    headers: &HeaderMap,
    probe: Option<&str>,
    spec: CheckSpec,
    timeout_ms: u32,
) -> Response {
    if let Err(e) = spec.validate() {
        return note(headers, &e.to_string());
    }
    let probe = match probe.and_then(|p| p.parse().ok()) {
        Some(id) => match probes::get(&st.db, id).await {
            Ok(Some(p)) => p,
            Ok(None) => return note(headers, "That probe no longer exists."),
            Err(e) => return internal_error(e),
        },
        None => return note(headers, "Pick a probe to test from."),
    };
    if probe.status != ProbeStatus::Active {
        return note(headers, &format!("{} isn't active.", probe.name));
    }
    if !Capability::can_run(&probe.capabilities, &spec) {
        return note(
            headers,
            &format!(
                "{} can't run this check: it doesn't support {}. Upgrade the probe, or pick another.",
                probe.name,
                Capability::required(&spec)
                    .iter()
                    .filter(|c| !probe.capabilities.contains(c))
                    .map(|c| format!("{c:?}").to_lowercase())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let timeout_ms = timeout_ms.clamp(1_000, MAX_TIMEOUT_MS);
    if probe.is_local {
        let ctx = yasp_checks::Context {
            policy: Arc::new(yasp_checks::Policy::from(&probe.network_policy)),
            canaries: Vec::new(),
        };
        let schedule = yasp_model::Schedule {
            timeout_ms,
            retries: 0,
            ..yasp_model::Schedule::default()
        };
        let out = yasp_checks::run(&spec, &schedule, &ctx).await;
        let r = TestResult {
            id: uuid::Uuid::nil(),
            outcome: out.outcome,
            duration_ms: out.duration_ms,
            error_kind: out.error_kind,
            message: out.message,
            http_status: out.http_status,
            cert_expires_at: out.cert_expires_at,
        };
        return reply(headers, StatusCode::OK, view(&probe.name, &r));
    }
    if !probe.capabilities.contains(&Capability::Tests) {
        return note(
            headers,
            &format!(
                "{} runs an older yasp-probe that can't run tests. Upgrade it to test from there.",
                probe.name
            ),
        );
    }
    let now: UnixMs = yasp_db::now_ms();
    if probe.last_seen_at.is_none_or(|t| now - t > 120_000) {
        return note(
            headers,
            &format!(
                "{} looks offline (last seen {}), so it can't run the test.",
                probe.name,
                super::ago(probe.last_seen_at, now)
            ),
        );
    }
    let id = match probe_tests::create(&st.db, &st.keyring, probe.id, &spec, timeout_ms, now).await
    {
        Ok(id) => id,
        Err(e) => return internal_error(e),
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match probe_tests::state(&st.db, id, yasp_db::now_ms()).await {
            Ok(Some(probe_tests::State::Done(r))) => {
                return reply(headers, StatusCode::OK, view(&probe.name, &r));
            }
            Ok(Some(probe_tests::State::Missed) | None) => {
                return note(headers, &format!("{} didn't pick the test up.", probe.name));
            }
            Ok(Some(_)) => {}
            Err(e) => return internal_error(e),
        }
        if tokio::time::Instant::now() >= deadline {
            return note(
                headers,
                &format!(
                    "No answer from {} yet. It may be busy or have lost its connection; try again.",
                    probe.name
                ),
            );
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

/// Tests the check described by the monitor form, saved or not.
pub(super) async fn from_form(
    State(st): State<AppState>,
    user: CurrentUser,
    headers: HeaderMap,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let def = match super::monitors::def_from(&form) {
        Ok(d) => d,
        Err(msg) => return note(&headers, &msg),
    };
    let Some(mut spec) = def.spec else {
        return note(
            &headers,
            "Heartbeat and alert monitors have nothing to test: they wait for messages.",
        );
    };
    if let Some(mid) = form.get("monitor").and_then(|m| m.parse().ok()) {
        keep_secrets(&st, mid, &mut spec).await;
    }
    run(
        &st,
        &headers,
        form.get("test_probe"),
        spec,
        def.schedule.timeout_ms,
    )
    .await
}

/// Tests a saved monitor's check.
pub(super) async fn saved(
    State(st): State<AppState>,
    user: CurrentUser,
    headers: HeaderMap,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Editor) {
        return r;
    }
    let Some(id) = id.parse().ok() else {
        return crate::public_not_found();
    };
    let m = match monitors::get(&st.db, id).await {
        Ok(Some(m)) => m,
        Ok(None) => return crate::public_not_found(),
        Err(e) => return internal_error(e),
    };
    let spec = match monitors::reveal(&st.db, &st.keyring, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return note(&headers, "This monitor has nothing to test."),
        Err(e) => return internal_error(e),
    };
    run(
        &st,
        &headers,
        form.get("test_probe"),
        spec,
        m.def.schedule.timeout_ms,
    )
    .await
}
