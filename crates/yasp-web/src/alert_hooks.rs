//! Alerts from monitoring tools: `POST /hooks/alerts/{token}` takes the webhook of
//! Prometheus Alertmanager, Grafana, Datadog, New Relic, Amazon CloudWatch (through SNS) or a
//! plain JSON body, and drives an alert monitor. The monitor is down while any alert fires,
//! degraded while only warnings fire, and up once everything is resolved. Each change becomes
//! a `check_results` row the engine consumes like any other result, so components, incidents
//! and alerts follow as they do for checks.

use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::Value;
use yasp_db::repo::firing::{self, AlertEvent};
use yasp_db::repo::monitors;
use yasp_db::repo::results::{self, NewResult};
use yasp_model::{ErrorKind, MonitorKind, Outcome};

use crate::AppState;

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/alerts/{token}", post(receive))
}

/// What a webhook body asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    /// Alerts firing or resolved.
    Events(Vec<AlertEvent>),
    /// Amazon SNS wants the subscription confirmed by fetching this URL.
    ConfirmSns(String),
    /// Nothing to act on (a test notification, `INSUFFICIENT_DATA`…).
    Nothing,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

/// Text or number as text (ids arrive as either).
fn id(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Severity words that mean "warning", not "outage".
fn is_warning(sev: &str) -> bool {
    matches!(
        sev.trim().to_ascii_lowercase().as_str(),
        "warning" | "warn" | "minor" | "low" | "medium" | "moderate" | "info" | "p3" | "p4" | "p5"
    )
}

/// Reads a webhook body, whichever tool sent it.
pub(crate) fn parse(v: &Value) -> Result<Parsed, String> {
    // Alertmanager and Grafana: {"alerts": [{status, labels, annotations, fingerprint}]}
    if let Some(alerts) = v.get("alerts").and_then(Value::as_array) {
        let events = alerts
            .iter()
            .map(|a| {
                let labels = a.get("labels").cloned().unwrap_or(Value::Null);
                let ann = a.get("annotations").cloned().unwrap_or(Value::Null);
                let key = s(a, "fingerprint").map_or_else(
                    || {
                        // a stable key from the labels (they arrive sorted by name)
                        labels
                            .as_object()
                            .map(|o| {
                                o.iter()
                                    .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .unwrap_or_default()
                    },
                    str::to_owned,
                );
                let title = s(&ann, "summary")
                    .or_else(|| s(&ann, "title"))
                    .or_else(|| s(&labels, "alertname"))
                    .or_else(|| s(&ann, "description"))
                    .unwrap_or("Alert")
                    .to_owned();
                AlertEvent {
                    key,
                    title,
                    firing: s(a, "status").is_none_or(|st| st != "resolved"),
                    degraded: s(&labels, "severity").is_some_and(is_warning),
                }
            })
            .collect();
        return Ok(Parsed::Events(events));
    }
    // Amazon SNS (CloudWatch alarms)
    match s(v, "Type") {
        Some("SubscriptionConfirmation") => {
            return s(v, "SubscribeURL")
                .map(|u| Parsed::ConfirmSns(u.to_owned()))
                .ok_or_else(|| "SubscribeURL is missing".to_owned());
        }
        Some("UnsubscribeConfirmation") => return Ok(Parsed::Nothing),
        Some("Notification") => {
            let msg: Value = s(v, "Message")
                .and_then(|m| serde_json::from_str(m).ok())
                .ok_or_else(|| "the SNS message isn't a CloudWatch alarm".to_owned())?;
            return Ok(cloudwatch(&msg));
        }
        _ => {}
    }
    // CloudWatch through EventBridge, or a raw alarm
    if v.get("AlarmName").is_some() {
        return Ok(cloudwatch(v));
    }
    if let Some(detail) = v.get("detail").filter(|d| d.get("alarmName").is_some()) {
        let state = detail
            .pointer("/state/value")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = s(detail, "alarmName").unwrap_or("CloudWatch alarm");
        return Ok(match state {
            "ALARM" | "OK" => Parsed::Events(vec![AlertEvent {
                key: name.to_owned(),
                title: name.to_owned(),
                firing: state == "ALARM",
                degraded: false,
            }]),
            _ => Parsed::Nothing,
        });
    }
    // Datadog (the payload yasp's docs suggest): {id, title, transition, priority}
    if let Some(tr) = s(v, "transition").or_else(|| s(v, "alert_transition")) {
        let tr = tr.to_ascii_lowercase();
        let key = id(v, "id")
            .or_else(|| id(v, "alert_id"))
            .or_else(|| s(v, "title").map(str::to_owned))
            .unwrap_or_else(|| "datadog".into());
        let title = s(v, "title").unwrap_or("Datadog alert").to_owned();
        let firing = !matches!(tr.as_str(), "recovered" | "resolved" | "ok" | "success");
        let degraded = tr.contains("warn")
            || s(v, "alert_type").is_some_and(|t| t == "warning")
            || s(v, "priority").is_some_and(is_warning);
        return Ok(Parsed::Events(vec![AlertEvent {
            key,
            title,
            firing,
            degraded,
        }]));
    }
    // New Relic workflows: {issueId, title, state, priority}
    if let Some(issue) = id(v, "issueId").or_else(|| id(v, "issue_id")) {
        let state = s(v, "state").unwrap_or("ACTIVATED").to_ascii_uppercase();
        let title = s(v, "title")
            .or_else(|| s(v, "issueTitle"))
            .unwrap_or("New Relic issue")
            .to_owned();
        return Ok(Parsed::Events(vec![AlertEvent {
            key: issue,
            title,
            firing: !matches!(state.as_str(), "CLOSED" | "RESOLVED"),
            degraded: s(v, "priority").is_some_and(is_warning),
        }]));
    }
    // anything else: {status, id|key, title|summary, severity}
    if let Some(st) = s(v, "status").or_else(|| s(v, "state")) {
        let st = st.to_ascii_lowercase();
        let firing = match st.as_str() {
            "firing" | "down" | "alert" | "alarm" | "triggered" | "open" | "critical"
            | "degraded" | "warning" | "problem" => true,
            "resolved" | "up" | "ok" | "recovered" | "closed" | "operational" => false,
            other => return Err(format!("unknown status {other:?}")),
        };
        let key = id(v, "id")
            .or_else(|| id(v, "key"))
            .unwrap_or_else(|| "default".into());
        let title = s(v, "title")
            .or_else(|| s(v, "summary"))
            .or_else(|| s(v, "message"))
            .unwrap_or("Alert")
            .to_owned();
        let degraded = matches!(st.as_str(), "degraded" | "warning")
            || s(v, "severity").is_some_and(is_warning);
        return Ok(Parsed::Events(vec![AlertEvent {
            key,
            title,
            firing,
            degraded,
        }]));
    }
    Err("unrecognised payload: see the alert URL's instructions in the dashboard".into())
}

fn cloudwatch(msg: &Value) -> Parsed {
    let name = s(msg, "AlarmName").unwrap_or("CloudWatch alarm");
    let key = s(msg, "AlarmArn").unwrap_or(name).to_owned();
    let title =
        s(msg, "AlarmDescription").map_or_else(|| name.to_owned(), |d| format!("{name}: {d}"));
    match s(msg, "NewStateValue") {
        Some(st @ ("ALARM" | "OK")) => Parsed::Events(vec![AlertEvent {
            key,
            title,
            firing: st == "ALARM",
            degraded: false,
        }]),
        _ => Parsed::Nothing,
    }
}

/// Only Amazon SNS endpoints, over HTTPS, may be fetched to confirm a subscription.
pub(crate) fn sns_confirm_url_ok(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|u| {
        u.scheme() == "https"
            && u.port().is_none()
            && u.host_str().is_some_and(|h| {
                h.starts_with("sns.")
                    && (h.ends_with(".amazonaws.com") || h.ends_with(".amazonaws.com.cn"))
            })
    })
}

fn reply(status: StatusCode, msg: &str) -> Response {
    (status, format!("{msg}\n")).into_response()
}

async fn receive(State(st): State<AppState>, Path(token): Path<String>, body: Bytes) -> Response {
    let monitor = match monitors::find_by_heartbeat_token(&st.db, &token).await {
        Ok(Some(m)) if m.def.kind == MonitorKind::Alerts => m,
        Ok(_) => return reply(StatusCode::NOT_FOUND, "unknown alert URL"),
        Err(e) => {
            tracing::error!(error = %e, "alert monitor lookup failed");
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "error");
        }
    };
    let now = yasp_db::now_ms();
    if !crate::client::allow(&format!("alerts:{}", monitor.id), 120, 60_000, now) {
        return reply(StatusCode::TOO_MANY_REQUESTS, "slow down");
    }
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return reply(StatusCode::BAD_REQUEST, "the body must be JSON");
    };
    let events = match parse(&v) {
        Ok(Parsed::Events(e)) => e,
        Ok(Parsed::Nothing) => return reply(StatusCode::OK, "ok"),
        Ok(Parsed::ConfirmSns(u)) => return confirm_sns(&u).await,
        Err(msg) => return reply(StatusCode::UNPROCESSABLE_ENTITY, &msg),
    };
    let stored = async {
        let txn = yasp_db::migrate::begin_write(&st.db).await?;
        let before = firing::outcome(&firing::list(&txn, monitor.id).await?);
        firing::apply(&txn, monitor.id, &events, now).await?;
        let (outcome, message) = firing::outcome(&firing::list(&txn, monitor.id).await?);
        // a result for every delivery that changes something, and at least one an hour
        // otherwise, so the monitor's history shows the tool is still talking to yasp
        let last = results::latest(&txn, monitor.id, 1).await?;
        let quiet = last
            .first()
            .is_none_or(|r| now - r.result.started_at > 3_600_000);
        if (outcome, &message) != (before.0, &before.1) || quiet {
            let row = NewResult {
                monitor_id: monitor.id,
                probe_id: None,
                seq: None,
                started_at: now,
                received_at: now,
                duration_ms: 0,
                outcome,
                error_kind: (outcome == Outcome::Down).then_some(ErrorKind::Other),
                message,
                http_status: None,
                cert_expires_at: None,
                late: false,
            };
            results::insert_batch(&txn, &[row]).await?;
        }
        txn.commit().await?;
        Ok::<_, yasp_db::Error>(())
    };
    match stored.await {
        Ok(()) => reply(StatusCode::OK, "ok"),
        Err(e) => {
            tracing::error!(error = %e, "storing alerts failed");
            reply(StatusCode::INTERNAL_SERVER_ERROR, "error")
        }
    }
}

async fn confirm_sns(u: &str) -> Response {
    if !sns_confirm_url_ok(u) {
        return reply(
            StatusCode::BAD_REQUEST,
            "SubscribeURL isn't an Amazon SNS address",
        );
    }
    crate::install_crypto_provider();
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("yasp/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "HTTP client");
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "error");
        }
    };
    match client.get(u).send().await {
        Ok(r) if r.status().is_success() => {
            tracing::info!("confirmed an Amazon SNS subscription");
            reply(StatusCode::OK, "subscription confirmed")
        }
        Ok(r) => {
            tracing::warn!(status = %r.status(), "SNS refused the confirmation");
            reply(StatusCode::BAD_GATEWAY, "SNS refused the confirmation")
        }
        Err(e) => {
            tracing::warn!(error = %e, "couldn't reach SNS");
            reply(StatusCode::BAD_GATEWAY, "couldn't reach SNS")
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn events(v: Value) -> Vec<AlertEvent> {
        match parse(&v) {
            Ok(Parsed::Events(e)) => e,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn alertmanager_and_grafana() {
        let e = events(json!({"version":"4","status":"firing","alerts":[
            {"status":"firing","labels":{"alertname":"HighLatency","severity":"warning"},
             "annotations":{"summary":"p99 over 2s"},"fingerprint":"abc"},
            {"status":"resolved","labels":{"alertname":"Down","severity":"critical"},
             "annotations":{},"fingerprint":"def"}]}));
        assert_eq!(e.len(), 2);
        assert_eq!(
            (
                e[0].key.as_str(),
                e[0].title.as_str(),
                e[0].firing,
                e[0].degraded
            ),
            ("abc", "p99 over 2s", true, true)
        );
        assert_eq!(
            (e[1].title.as_str(), e[1].firing, e[1].degraded),
            ("Down", false, false)
        );
    }

    #[test]
    fn datadog_new_relic_and_plain() {
        let d = events(json!({"id":"123","title":"[Triggered] CPU","transition":"Triggered"}));
        assert!(d[0].firing && !d[0].degraded && d[0].key == "123");
        let d = events(json!({"id":123,"title":"CPU","transition":"Warn"}));
        assert!(d[0].firing && d[0].degraded);
        assert!(!events(json!({"id":"123","transition":"Recovered"}))[0].firing);
        let n = events(
            json!({"issueId":"i-1","title":"Errors","state":"ACTIVATED","priority":"CRITICAL"}),
        );
        assert!(n[0].firing && !n[0].degraded);
        assert!(!events(json!({"issueId":"i-1","state":"CLOSED"}))[0].firing);
        let p = events(json!({"status":"down","title":"DB unreachable"}));
        assert!(p[0].firing && p[0].key == "default");
        assert!(!events(json!({"status":"up"}))[0].firing);
        assert!(parse(&json!({"status":"weird"})).is_err());
        assert!(parse(&json!({"hello":1})).is_err());
    }

    #[test]
    fn cloudwatch_through_sns() {
        let alarm =
            json!({"AlarmName":"api-5xx","NewStateValue":"ALARM","AlarmArn":"arn:x"}).to_string();
        let e = events(json!({"Type":"Notification","Message":alarm}));
        assert!(e[0].firing && e[0].key == "arn:x" && e[0].title == "api-5xx");
        let ok = json!({"AlarmName":"api-5xx","NewStateValue":"OK"}).to_string();
        assert!(!events(json!({"Type":"Notification","Message":ok}))[0].firing);
        let none = json!({"AlarmName":"x","NewStateValue":"INSUFFICIENT_DATA"}).to_string();
        assert_eq!(
            parse(&json!({"Type":"Notification","Message":none})),
            Ok(Parsed::Nothing)
        );
        assert_eq!(
            parse(
                &json!({"Type":"SubscriptionConfirmation","SubscribeURL":"https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription"})
            ),
            Ok(Parsed::ConfirmSns(
                "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription".into()
            ))
        );
    }

    #[test]
    fn only_sns_urls_are_fetched() {
        assert!(sns_confirm_url_ok(
            "https://sns.eu-west-1.amazonaws.com/?Action=ConfirmSubscription&Token=x"
        ));
        for bad in [
            "http://sns.eu-west-1.amazonaws.com/",
            "https://sns.eu-west-1.amazonaws.com.evil.com/",
            "https://evil.com/sns.amazonaws.com",
            "https://sns.eu-west-1.amazonaws.com:8443/",
            "https://169.254.169.254/",
        ] {
            assert!(!sns_confirm_url_ok(bad), "{bad}");
        }
    }
}
