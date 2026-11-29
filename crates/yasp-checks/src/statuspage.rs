//! Third-party status pages: reads another company's status and maps it. Watching your
//! dependencies (payment provider, cloud, CDN) lets their outages show up next to yours.
//!
//! Formats:
//! - Statuspage (`/api/v2/summary.json`). Overall: `none` is up; `minor` and `maintenance`
//!   are degraded; `major` and `critical` are down. One component: `operational` is up;
//!   `degraded_performance`, `partial_outage` and `under_maintenance` are degraded;
//!   `major_outage` is down.
//! - status.io (`/1.0/status/{page}`): 100 is up; 200 (maintenance), 300 and 400 are degraded;
//!   500 and 600 are down.
//! - AWS Health Dashboard, Google Cloud Service Health, Azure status, Slack and Stripe, each
//!   in its own format (see the `interpret_*` functions). AWS and Google Cloud nearly always
//!   have an open issue somewhere, so without a service or region they report degraded at
//!   most; a named service or region can go down.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use yasp_model::{ErrorKind, StatusProvider, StatuspageCheck};

use crate::attempt::Attempt;
use crate::policy::Policy;

fn summary_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with(".json") {
        b.to_owned()
    } else {
        format!("{b}/api/v2/summary.json")
    }
}

/// What the page says, as (verdict, message): `Ok(None)` up, `Ok(Some(msg))` degraded,
/// `Err(msg)` down.
pub(crate) fn interpret(v: &Value, component: Option<&str>) -> Result<Option<String>, String> {
    let page = v["page"]["name"].as_str().unwrap_or("The service");
    if let Some(want) = component {
        let comps = v["components"]
            .as_array()
            .ok_or_else(|| "the page lists no components".to_owned())?;
        let Some(c) = comps.iter().find(|c| {
            c["name"]
                .as_str()
                .is_some_and(|n| n.trim().eq_ignore_ascii_case(want.trim()))
        }) else {
            return Err(format!("{page} has no component called “{want}”"));
        };
        let status = c["status"].as_str().unwrap_or("unknown");
        return match status {
            "operational" => Ok(None),
            "major_outage" => Err(format!("{page}: {want} has a major outage")),
            "degraded_performance" | "partial_outage" | "under_maintenance" => Ok(Some(format!(
                "{page}: {want} reports {}",
                status.replace('_', " ")
            ))),
            other => Err(format!("{page}: {want} reports {other}")),
        };
    }
    let indicator = v["status"]["indicator"].as_str().unwrap_or("unknown");
    let description = v["status"]["description"].as_str().unwrap_or(indicator);
    match indicator {
        "none" => Ok(None),
        "minor" | "maintenance" => Ok(Some(format!("{page}: {description}"))),
        "major" | "critical" => Err(format!("{page}: {description}")),
        other => Err(format!("{page} reports an unknown status ({other})")),
    }
}

fn provider_name(p: StatusProvider) -> &'static str {
    match p {
        StatusProvider::Statuspage => "Statuspage",
        StatusProvider::StatusIo => "status.io",
        StatusProvider::Aws => "AWS Health Dashboard",
        StatusProvider::Gcp => "Google Cloud status",
        StatusProvider::Azure => "Azure status",
        StatusProvider::Slack => "Slack status",
        StatusProvider::Stripe => "Stripe status",
    }
}

/// Where a provider's machine-readable status lives. The big clouds publish one feed for
/// everything, whatever page address was entered.
async fn feed_url(
    c: &StatuspageCheck,
    client: &reqwest::Client,
    policy: &Arc<Policy>,
) -> Result<String, Attempt> {
    Ok(match c.provider {
        StatusProvider::Statuspage => summary_url(&c.url),
        StatusProvider::Aws => "https://health.aws.amazon.com/public/currentevents".into(),
        StatusProvider::Gcp => "https://status.cloud.google.com/incidents.json".into(),
        StatusProvider::Azure => "https://azure.status.microsoft/en-us/status/feed/".into(),
        StatusProvider::Slack => "https://slack-status.com/api/v2.0.0/current".into(),
        StatusProvider::Stripe => "https://status.stripe.com/current".into(),
        StatusProvider::StatusIo => statusio_url(&c.url, client, policy).await?,
    })
}

/// A status.io page's API address. Pages are addressed by an id that only the page's HTML
/// names, so the first check reads it from there (and remembers it).
async fn statusio_url(
    page: &str,
    client: &reqwest::Client,
    policy: &Arc<Policy>,
) -> Result<String, Attempt> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static IDS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
    let base = page.trim_end_matches('/');
    if base.contains("/1.0/status/") {
        return Ok(base.to_owned());
    }
    let known = IDS
        .lock()
        .ok()
        .and_then(|m| m.as_ref().and_then(|m| m.get(base).cloned()));
    if let Some(id) = known {
        return Ok(format!("{base}/1.0/status/{id}"));
    }
    let fail = |kind, msg: String| Attempt::fail(Duration::ZERO, kind, msg);
    crate::check_url(policy, base).map_err(|e| fail(ErrorKind::Blocked, e))?;
    let html = client
        .get(base)
        .send()
        .await
        .map_err(|e| {
            fail(
                ErrorKind::Connect,
                format!("couldn't reach the status page: {e}"),
            )
        })?
        .text()
        .await
        .map_err(|e| fail(ErrorKind::Connect, e.to_string()))?;
    let id = statusio_page_id(&html).ok_or_else(|| {
        fail(
            ErrorKind::BodyMismatch,
            format!("{base} doesn't look like a status.io page"),
        )
    })?;
    if let Ok(mut m) = IDS.lock() {
        m.get_or_insert_with(HashMap::new)
            .insert(base.to_owned(), id.clone());
    }
    Ok(format!("{base}/1.0/status/{id}"))
}

/// The 24-hex-digit page id in a status.io page's HTML.
fn statusio_page_id(html: &str) -> Option<String> {
    ["/1.0/status/", "/pages/", "statusio_page_id", "page_id"]
        .iter()
        .flat_map(|marker| {
            html.match_indices(marker)
                .map(move |(i, _)| i + marker.len())
        })
        .find_map(|i| {
            let rest = html[i..].trim_start_matches(|ch: char| "\"':= ".contains(ch));
            let id: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
            (id.len() == 24).then_some(id)
        })
}

/// Text from a feed that may be UTF-16 (AWS sends UTF-16 with a byte-order mark).
fn decode_text(bytes: &[u8]) -> String {
    let utf16 = |be: bool| {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| {
                if be {
                    u16::from_be_bytes(p)
                } else {
                    u16::from_le_bytes(p)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFE, 0xFF, ..] => utf16(true),
        [0xFF, 0xFE, ..] => utf16(false),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Loose name matching for providers whose names users type from memory: equal ignoring
/// case, or (for three characters or more) contained.
fn names_match(name: &str, want: &str) -> bool {
    let (n, w) = (name.trim().to_lowercase(), want.trim().to_lowercase());
    n == w || (w.chars().count() >= 3 && n.contains(&w))
}

/// Severity of a finding, ordered.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Sev {
    Degraded,
    Down,
}

fn verdict(worst: Option<(Sev, String)>) -> Result<Option<String>, String> {
    match worst {
        None => Ok(None),
        Some((Sev::Degraded, m)) => Ok(Some(m)),
        Some((Sev::Down, m)) => Err(m),
    }
}

fn worst(found: impl IntoIterator<Item = (Sev, String)>) -> Option<(Sev, String)> {
    found.into_iter().max_by_key(|(s, _)| *s)
}

pub(crate) fn interpret_any(
    p: StatusProvider,
    v: &Value,
    component: Option<&str>,
    region: Option<&str>,
) -> Result<Option<String>, String> {
    match p {
        StatusProvider::Statuspage => interpret(v, component),
        StatusProvider::Azure => Err("Azure status is RSS, not JSON".into()),
        StatusProvider::StatusIo => interpret_statusio(v, component),
        StatusProvider::Aws => interpret_aws(v, component, region),
        StatusProvider::Gcp => interpret_gcp(v, component, region),
        StatusProvider::Slack => interpret_slack(v, component),
        StatusProvider::Stripe => interpret_stripe(v, component),
    }
}

/// status.io: `result.status_overall.status_code`, or one entry of `result.status[]`.
pub(crate) fn interpret_statusio(
    v: &Value,
    component: Option<&str>,
) -> Result<Option<String>, String> {
    let r = &v["result"];
    let (label, code, text) = if let Some(want) = component {
        let list = r["status"]
            .as_array()
            .ok_or("the page lists no components")?;
        let c = list
            .iter()
            .find(|c| c["name"].as_str().is_some_and(|n| names_match(n, want)))
            .ok_or_else(|| format!("the page has no component called “{want}”"))?;
        (
            c["name"].as_str().unwrap_or(want).to_owned(),
            c["status_code"].as_u64(),
            c["status"].as_str().unwrap_or_default().to_owned(),
        )
    } else {
        (
            "The service".to_owned(),
            r["status_overall"]["status_code"].as_u64(),
            r["status_overall"]["status"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };
    let msg = format!(
        "{label}: {}",
        if text.is_empty() {
            "unknown status"
        } else {
            &text
        }
    );
    match code {
        Some(100) => Ok(None),
        Some(200..=499) => Ok(Some(msg)),
        Some(_) => Err(msg),
        None => Err("the answer isn't status.io JSON".into()),
    }
}

/// AWS Health Dashboard `currentevents`: open events, each with a status (1 informational,
/// 2 degradation, 3 disruption) and the services it affects (keys like `ec2-us-east-1`).
pub(crate) fn interpret_aws(
    v: &Value,
    component: Option<&str>,
    region: Option<&str>,
) -> Result<Option<String>, String> {
    let events = v
        .as_array()
        .ok_or("the answer isn't AWS Health Dashboard JSON")?;
    let sev = |s: &Value| match s.as_str().map(str::trim) {
        Some("3") => Sev::Down,
        _ => Sev::Degraded,
    };
    let region_ok = |key: &str, arn: &str| {
        region.is_none_or(|r| {
            let r = r.trim().to_lowercase();
            key.to_lowercase().ends_with(&format!("-{r}")) || arn.contains(&format!(":{r}:"))
        })
    };
    let filtered = component.is_some() || region.is_some();
    let mut found = Vec::new();
    for e in events {
        let arn = e["arn"].as_str().unwrap_or_default();
        let summary = e["summary"].as_str().unwrap_or("an open issue");
        let where_ = e["region_name"].as_str().unwrap_or("AWS");
        let services: Vec<(&str, &str, &Value)> = e["impacted_services"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, s)| {
                        (
                            k.as_str(),
                            s["service_name"].as_str().unwrap_or(k),
                            &s["current"],
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let services = if services.is_empty() {
            let key = e["service"].as_str().unwrap_or_default();
            vec![(key, e["service_name"].as_str().unwrap_or(key), &e["status"])]
        } else {
            services
        };
        for (key, name, status) in services {
            let comp_ok = component.is_none_or(|want| {
                let code = want.trim().to_lowercase();
                key.to_lowercase().starts_with(&format!("{code}-")) || names_match(name, want)
            });
            if comp_ok && region_ok(key, arn) {
                let s = if filtered { sev(status) } else { Sev::Degraded };
                found.push((s, format!("AWS {name} ({where_}): {summary}")));
                if !filtered {
                    break; // one line per event is enough for the whole of AWS
                }
            }
        }
    }
    verdict(worst(found))
}

/// Google Cloud `incidents.json`: incidents without an `end` are open. `status_impact` is
/// `SERVICE_OUTAGE` (down), `SERVICE_DISRUPTION` or `SERVICE_INFORMATION` (degraded).
pub(crate) fn interpret_gcp(
    v: &Value,
    component: Option<&str>,
    region: Option<&str>,
) -> Result<Option<String>, String> {
    let incidents = v
        .as_array()
        .ok_or("the answer isn't Google Cloud status JSON")?;
    let filtered = component.is_some() || region.is_some();
    let mut found = Vec::new();
    for i in incidents.iter().filter(|i| i["end"].is_null()) {
        let products: Vec<&str> = i["affected_products"]
            .as_array()
            .map(|a| a.iter().filter_map(|p| p["title"].as_str()).collect())
            .unwrap_or_default();
        let product = match component {
            None => Some(i["service_name"].as_str().unwrap_or("Google Cloud")),
            Some(want) => products.iter().copied().find(|p| names_match(p, want)),
        };
        let Some(product) = product else { continue };
        let locations = i["currently_affected_locations"].as_array();
        let region_ok = region.is_none_or(|r| {
            locations.is_none_or(|l| {
                l.is_empty()
                    || l.iter().any(|loc| {
                        loc["id"]
                            .as_str()
                            .is_some_and(|id| id.eq_ignore_ascii_case(r.trim()) || id == "global")
                            || loc["title"].as_str().is_some_and(|t| names_match(t, r))
                    })
            })
        });
        if !region_ok {
            continue;
        }
        let s = match i["status_impact"].as_str() {
            Some("SERVICE_OUTAGE") if filtered => Sev::Down,
            _ => Sev::Degraded,
        };
        let desc = i["external_desc"].as_str().unwrap_or("an open incident");
        found.push((s, format!("Google Cloud {product}: {desc}")));
    }
    verdict(worst(found))
}

/// Azure status RSS: every item is an active incident. Severity isn't published, so a
/// matching incident is degraded.
pub(crate) fn interpret_azure(
    bytes: &[u8],
    component: Option<&str>,
    region: Option<&str>,
) -> Result<Option<String>, String> {
    let channel = rss::Channel::read_from(bytes)
        .map_err(|_| "the answer isn't Azure status RSS".to_owned())?;
    let found = channel.items().iter().find_map(|item| {
        let title = item.title().unwrap_or("An active incident");
        let text = format!("{title} {}", item.description().unwrap_or_default());
        let ok = component.is_none_or(|c| names_match(&text, c))
            && region.is_none_or(|r| names_match(&text, r));
        ok.then(|| format!("Azure: {title}"))
    });
    Ok(found)
}

/// Slack `api/v2.0.0/current`: `active_incidents[]` with a `type` (`outage` is down;
/// `incident` and `notice` are degraded) and the `services` they affect.
pub(crate) fn interpret_slack(
    v: &Value,
    component: Option<&str>,
) -> Result<Option<String>, String> {
    let incidents = v["active_incidents"]
        .as_array()
        .ok_or("the answer isn't Slack status JSON")?;
    let found = incidents.iter().filter_map(|i| {
        let services: Vec<&str> = i["services"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let hit = match component {
            None => Some("Slack"),
            Some(want) => services.iter().copied().find(|s| names_match(s, want)),
        }?;
        let s = if i["type"].as_str() == Some("outage") {
            Sev::Down
        } else {
            Sev::Degraded
        };
        let title = i["title"].as_str().unwrap_or("an active incident");
        Some((s, format!("{hit}: {title}")))
    });
    verdict(worst(found))
}

/// Stripe `current`: `largestatus` and per-service `statuses` (`up`, `degraded`, `down`).
pub(crate) fn interpret_stripe(
    v: &Value,
    component: Option<&str>,
) -> Result<Option<String>, String> {
    let (label, status) = match component {
        None => ("Stripe".to_owned(), v["largestatus"].as_str()),
        Some(want) => {
            let map = v["statuses"]
                .as_object()
                .ok_or("the answer isn't Stripe status JSON")?;
            let key = want.trim().to_lowercase().replace([' ', '.', '-'], "");
            let (k, s) = map
                .iter()
                .find(|(k, _)| **k == key || names_match(k, &key))
                .ok_or_else(|| {
                    let names: Vec<&str> = map.keys().map(String::as_str).collect();
                    format!(
                        "Stripe has no service called “{want}” (try {})",
                        names.join(", ")
                    )
                })?;
            (format!("Stripe {k}"), s.as_str())
        }
    };
    let message = v["message"].as_str().unwrap_or_default();
    let msg = if message.is_empty() {
        format!("{label} reports a problem")
    } else {
        format!("{label}: {message}")
    };
    match status {
        Some("up") => Ok(None),
        Some("degraded") => Ok(Some(msg)),
        Some(_) => Err(msg),
        None => Err("the answer isn't Stripe status JSON".into()),
    }
}

/// One attempt.
pub(crate) async fn attempt(
    c: &StatuspageCheck,
    timeout: Duration,
    policy: &Arc<Policy>,
) -> Attempt {
    let start = Instant::now();
    let client = match crate::guarded_client(Arc::clone(policy), timeout) {
        Ok(cl) => cl,
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e),
    };
    let url = match feed_url(c, &client, policy).await {
        Ok(u) => u,
        Err(a) => return a.with_elapsed(start.elapsed()),
    };
    if let Err(e) = crate::check_url(policy, &url) {
        return Attempt::fail(start.elapsed(), ErrorKind::Blocked, e);
    }
    let res = match client
        .get(&url)
        .header("accept", "application/json, application/rss+xml, text/xml")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) if e.is_timeout() => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Timeout,
                "the status page didn't answer in time",
            );
        }
        Err(e) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Connect,
                format!("couldn't reach the status page: {e}"),
            );
        }
    };
    if !res.status().is_success() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::HttpStatus,
            if c.provider == StatusProvider::Statuspage {
                format!(
                    "{url} answered {}: is it a Statuspage-compatible page?",
                    res.status().as_u16()
                )
            } else {
                format!("{url} answered {}", res.status().as_u16())
            },
        );
    }
    let bytes = match res.bytes().await {
        Ok(b) if b.len() <= 4 * 1024 * 1024 => b,
        Ok(_) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::BodyMismatch,
                "the status page's answer is too large",
            );
        }
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Connect, e.to_string()),
    };
    let elapsed = start.elapsed();
    let verdict = match c.provider {
        StatusProvider::Azure => {
            interpret_azure(&bytes, c.component.as_deref(), c.region.as_deref())
        }
        p => {
            let Ok(v) = serde_json::from_str::<Value>(&decode_text(&bytes)) else {
                return Attempt::fail(
                    elapsed,
                    ErrorKind::BodyMismatch,
                    format!("the answer isn't {} JSON", provider_name(p)),
                );
            };
            interpret_any(p, &v, c.component.as_deref(), c.region.as_deref())
        }
    };
    match verdict {
        Ok(None) => Attempt::pass(elapsed),
        Ok(Some(msg)) => {
            let mut a = Attempt::pass(elapsed);
            a.warning = Some((ErrorKind::ThirdParty, msg));
            a
        }
        Err(msg) => Attempt::fail(elapsed, ErrorKind::ThirdParty, msg),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn statuses_map_to_outcomes() {
        let v = json!({
            "page": {"name": "GitHub"},
            "status": {"indicator": "minor", "description": "Minor Service Outage"},
            "components": [{"name": "Actions", "status": "major_outage"}, {"name": "Git Operations", "status": "operational"}],
        });
        assert_eq!(
            interpret(&v, None),
            Ok(Some("GitHub: Minor Service Outage".into()))
        );
        assert_eq!(
            interpret(&v, Some("git operations")),
            Ok(None),
            "names match loosely"
        );
        assert!(
            interpret(&v, Some("Actions"))
                .unwrap_err()
                .contains("major outage")
        );
        assert!(
            interpret(&v, Some("Pages"))
                .unwrap_err()
                .contains("no component")
        );
        let ok = json!({"page": {"name": "X"}, "status": {"indicator": "none"}});
        assert_eq!(interpret(&ok, None), Ok(None));
        let bad =
            json!({"status": {"indicator": "critical", "description": "Major System Outage"}});
        assert!(interpret(&bad, None).is_err());
        assert_eq!(
            summary_url("https://www.githubstatus.com/"),
            "https://www.githubstatus.com/api/v2/summary.json"
        );
    }

    #[test]
    fn statusio_codes_map_to_outcomes() {
        let v = json!({"result": {
            "status_overall": {"status": "Degraded Performance", "status_code": 300},
            "status": [
                {"name": "Website", "status": "Operational", "status_code": 100},
                {"name": "CI/CD - Hosted runners on Linux", "status": "Service Disruption", "status_code": 500},
            ],
        }});
        assert_eq!(
            interpret_statusio(&v, None),
            Ok(Some("The service: Degraded Performance".into()))
        );
        assert_eq!(interpret_statusio(&v, Some("website")), Ok(None));
        assert!(interpret_statusio(&v, Some("hosted runners")).is_err());
        assert!(
            interpret_statusio(&v, Some("Pages"))
                .unwrap_err()
                .contains("no component")
        );
        let page = r#"<a href="https://status.io/pages/5b36dc6502d06804c08349f7/slack_auth">"#;
        assert_eq!(
            statusio_page_id(page).as_deref(),
            Some("5b36dc6502d06804c08349f7")
        );
        assert_eq!(statusio_page_id("<html>nothing</html>"), None);
    }

    fn aws() -> Value {
        json!([{
            "arn": "arn:aws:health:me-central-1::event/MULTIPLE_SERVICES/X/Y",
            "region_name": "UAE", "status": "3", "service": "multipleservices-me-central-1",
            "service_name": "Multiple services", "summary": "Region Availability",
            "impacted_services": {
                "ec2-me-central-1": {"service_name": "Amazon Elastic Compute Cloud", "current": "3"},
                "s3-me-central-1": {"service_name": "Amazon Simple Storage Service", "current": "2"},
            },
        }])
    }

    #[test]
    fn aws_events_need_a_service_or_region_to_go_down() {
        let v = aws();
        assert_eq!(
            interpret_aws(&v, None, None),
            Ok(Some(
                "AWS Amazon Elastic Compute Cloud (UAE): Region Availability".into()
            )),
            "somewhere in AWS is only degraded"
        );
        assert!(interpret_aws(&v, Some("ec2"), Some("me-central-1")).is_err());
        assert!(matches!(
            interpret_aws(&v, Some("Simple Storage"), None),
            Ok(Some(_))
        ));
        assert_eq!(interpret_aws(&v, Some("ec2"), Some("us-east-1")), Ok(None));
        assert_eq!(interpret_aws(&v, Some("lambda"), None), Ok(None));
        assert_eq!(interpret_aws(&json!([]), None, None), Ok(None));
        let utf16: Vec<u8> = [0xFE, 0xFF]
            .into_iter()
            .chain("[]".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode_text(&utf16), "[]");
    }

    #[test]
    fn gcp_open_incidents_count() {
        let v = json!([
            {"end": "2026-10-20T12:08:00+00:00", "status_impact": "SERVICE_OUTAGE", "service_name": "Old",
             "affected_products": [{"title": "Cloud Run"}], "external_desc": "fixed"},
            {"end": null, "status_impact": "SERVICE_OUTAGE", "service_name": "Multiple Products",
             "affected_products": [{"title": "Cloud Run"}, {"title": "Compute Engine"}],
             "currently_affected_locations": [{"title": "London (europe-west2)", "id": "europe-west2"}],
             "external_desc": "Multiple services are experiencing issues."},
        ]);
        assert!(matches!(interpret_gcp(&v, None, None), Ok(Some(_))));
        assert!(interpret_gcp(&v, Some("cloud run"), Some("europe-west2")).is_err());
        assert_eq!(
            interpret_gcp(&v, Some("cloud run"), Some("us-central1")),
            Ok(None)
        );
        assert_eq!(interpret_gcp(&v, Some("BigQuery"), None), Ok(None));
    }

    #[test]
    fn azure_slack_and_stripe() {
        let rss = br#"<?xml version="1.0"?><rss version="2.0"><channel><title>Azure Status</title><link>x</link><description>x</description>
            <item><title>Virtual Machines - West Europe - Investigating</title><description>Customers may see errors.</description></item></channel></rss>"#;
        assert_eq!(
            interpret_azure(rss, None, None),
            Ok(Some(
                "Azure: Virtual Machines - West Europe - Investigating".into()
            ))
        );
        assert_eq!(
            interpret_azure(rss, Some("virtual machines"), Some("East US")),
            Ok(None)
        );
        let empty = br#"<rss version="2.0"><channel><title>Azure Status</title><link>x</link><description>x</description></channel></rss>"#;
        assert_eq!(interpret_azure(empty, None, None), Ok(None));
        assert!(interpret_azure(b"{}", None, None).is_err());

        let ok = json!({"status": "ok", "active_incidents": []});
        assert_eq!(interpret_slack(&ok, None), Ok(None));
        let bad = json!({"status": "active", "active_incidents": [
            {"title": "Trouble sending messages", "type": "outage", "services": ["Messaging"]},
            {"title": "Slow search", "type": "incident", "services": ["Search"]},
        ]});
        assert!(interpret_slack(&bad, None).is_err());
        assert_eq!(
            interpret_slack(&bad, Some("search")),
            Ok(Some("Search: Slow search".into()))
        );
        assert_eq!(interpret_slack(&bad, Some("Calls")), Ok(None));

        let s = json!({"statuses": {"api": "up", "webhooks": "degraded"}, "largestatus": "degraded", "message": "Webhooks are delayed."});
        assert_eq!(
            interpret_stripe(&s, None),
            Ok(Some("Stripe: Webhooks are delayed.".into()))
        );
        assert_eq!(interpret_stripe(&s, Some("API")), Ok(None));
        assert!(
            interpret_stripe(&s, Some("Checkout"))
                .unwrap_err()
                .contains("try api, webhooks")
        );
    }
}
