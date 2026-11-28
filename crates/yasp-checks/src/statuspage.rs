//! Third-party status pages: reads another company's Statuspage-compatible API
//! (`/api/v2/summary.json`) and maps its status. Watching your dependencies (payment
//! provider, cloud, CDN) lets their outages show up next to yours.
//!
//! Overall: `none` is up; `minor` and `maintenance` are degraded; `major` and `critical` are
//! down. One component: `operational` is up; `degraded_performance`, `partial_outage` and
//! `under_maintenance` are degraded; `major_outage` is down.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use yasp_model::{ErrorKind, StatuspageCheck};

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

/// One attempt.
pub(crate) async fn attempt(
    c: &StatuspageCheck,
    timeout: Duration,
    policy: &Arc<Policy>,
) -> Attempt {
    let start = Instant::now();
    let url = summary_url(&c.url);
    if let Err(e) = crate::check_url(policy, &url) {
        return Attempt::fail(start.elapsed(), ErrorKind::Blocked, e);
    }
    let client = match crate::guarded_client(Arc::clone(policy), timeout) {
        Ok(cl) => cl,
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e),
    };
    let res = match client
        .get(&url)
        .header("accept", "application/json")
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
            format!(
                "{url} answered {}: is it a Statuspage-compatible page?",
                res.status().as_u16()
            ),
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
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return Attempt::fail(
            elapsed,
            ErrorKind::BodyMismatch,
            "the answer isn't Statuspage JSON",
        );
    };
    match interpret(&v, c.component.as_deref()) {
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
}
