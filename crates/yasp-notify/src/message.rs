//! Rendering operator alerts from outbox events.

use serde_json::Value;

/// How bad an alert is, for chat colours and pager priorities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Down, or escalated.
    Critical,
    /// Degraded.
    Warning,
    /// Recovered.
    Resolved,
    /// Tests and everything else.
    Info,
}

/// A rendered alert, ready for any transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    /// Email subject / chat title.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// JSON body for webhooks.
    pub json: Value,
    /// One line for chat and pagers: "API is down".
    pub headline: String,
    /// The monitor's dashboard page.
    pub link: Option<String>,
    /// Where to acknowledge it (stops escalation).
    pub ack_link: Option<String>,
    /// Severity.
    pub severity: Severity,
    /// Groups the trigger and the recovery of one problem (pager dedup key).
    pub dedup: Option<String>,
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Renders an event. `dashboard` is the base URL for links.
#[must_use]
struct RegionNote {
    /// For headlines: "(2 of 3 regions: Singapore, Mumbai)".
    short: String,
    /// For the body: "Down from 2 of 3 probes: Singapore, Mumbai."
    long: String,
}

/// What the probes say, for a monitor watched by two or more of them.
fn region_note(payload: &Value, kind: &str) -> Option<RegionNote> {
    let p = payload.get("probes")?;
    let reporting = p.get("reporting").and_then(Value::as_u64).unwrap_or(0);
    if reporting < 2 {
        return None;
    }
    let names = |k: &str| -> Vec<String> {
        p.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (seeing, word) = match kind {
        "monitor.down" | "monitor.escalated" => (names("down"), "Down"),
        "monitor.degraded" => {
            let mut v = names("down");
            v.extend(names("degraded"));
            (v, "Degraded")
        }
        _ => {
            return Some(RegionNote {
                short: format!("(all {reporting} regions)"),
                long: format!("Every probe ({reporting}) reports it healthy again."),
            });
        }
    };
    if seeing.is_empty() {
        return None;
    }
    let n = seeing.len();
    let list = if n <= 3 {
        seeing.join(", ")
    } else {
        format!("{} and {} more", seeing[..3].join(", "), n - 3)
    };
    Some(RegionNote {
        short: if n as u64 == reporting {
            format!("(all {reporting} regions)")
        } else {
            format!("({n} of {reporting} regions: {list})")
        },
        long: format!("{word} from {n} of {reporting} probes: {list}."),
    })
}

/// Renders an event. `dashboard` is the base URL for links.
pub fn render(kind: &str, payload: &Value, dashboard: &str) -> Alert {
    let base = dashboard.trim_end_matches('/');
    match kind {
        "monitor.down" | "monitor.recovered" | "monitor.degraded" | "monitor.escalated" => {
            let name = s(payload, "name");
            let id = s(payload, "monitor_id");
            let episode = s(payload, "episode_id");
            let (word, verb, severity) = match kind {
                "monitor.down" => ("DOWN", "is down", Severity::Critical),
                "monitor.recovered" => ("RECOVERED", "has recovered", Severity::Resolved),
                "monitor.escalated" => (
                    "ESCALATED",
                    "is still down and nobody has acknowledged it",
                    Severity::Critical,
                ),
                _ => ("DEGRADED", "is degraded", Severity::Warning),
            };
            let link = format!("{base}/admin/monitors/{id}");
            let ack = (!episode.is_empty() && kind != "monitor.recovered")
                .then(|| format!("{base}/admin/alerts/{episode}"));
            let mut text = if kind == "monitor.escalated" {
                format!(
                    "{name} {verb} after {} minutes.",
                    payload
                        .get("after_min")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                )
            } else {
                format!(
                    "{name} {verb} (was {}, now {}).",
                    s(payload, "from"),
                    s(payload, "to")
                )
            };
            // which regions agree, when more than one probe watches it
            let regions = region_note(payload, kind);
            if let Some(r) = &regions {
                text.push_str(&format!("\n{}", r.long));
            }
            text.push_str(&format!("\n\nDetails: {link}"));
            if let Some(a) = &ack {
                text.push_str(&format!("\nAcknowledge: {a}"));
            }
            text.push_str("\n\n-- \nSent by yasp. Change alert channels on the monitor's page.");
            Alert {
                subject: format!("[yasp] {word}: {name}"),
                headline: match &regions {
                    Some(r) => format!("{name} {verb} {}", r.short),
                    None => format!("{name} {verb}"),
                },
                json: serde_json::json!({
                    "event": kind,
                    "monitor": {"id": id, "slug": s(payload, "slug"), "name": name},
                    "from": payload.get("from"),
                    "state": payload.get("to"),
                    "at": payload.get("at"),
                    "url": link,
                    "acknowledge_url": ack,
                    "probes": payload.get("probes"),
                }),
                text,
                link: Some(link),
                ack_link: ack,
                severity,
                dedup: (!id.is_empty()).then(|| format!("yasp-monitor-{id}")),
            }
        }
        "theme.revoked" => {
            let name = s(payload, "name");
            let moved = payload
                .get("pages_moved")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let link = format!("{base}/admin/themes");
            let pages = match moved {
                0 => "No page was using it.".to_owned(),
                1 => "The page using it is back on the default theme.".to_owned(),
                n => format!("The {n} pages using it are back on the default theme."),
            };
            Alert {
                subject: format!("[yasp] Theme withdrawn: {name}"),
                headline: format!("The {name} theme was withdrawn from the gallery"),
                text: format!(
                    "The {name} theme ({}) was withdrawn from the theme gallery: {}\n\n{pages} \
                     It can't be picked again until a fixed version is installed.\n\n\
                     Details: {link}\n\n-- \nSent by yasp.",
                    s(payload, "version"),
                    s(payload, "reason"),
                ),
                json: serde_json::json!({"event": kind, "theme": payload, "url": link}),
                link: Some(link),
                ack_link: None,
                severity: Severity::Warning,
                dedup: None,
            }
        }
        "test" => Alert {
            subject: "[yasp] Test notification".into(),
            headline: "Test notification from yasp".into(),
            text: "This is a test notification from yasp. If you can read it, this channel works."
                .into(),
            json: serde_json::json!({"event": "test", "message": "This is a test notification from yasp."}),
            link: Some(format!("{base}/admin/notifications")),
            ack_link: None,
            severity: Severity::Info,
            dedup: None,
        },
        other => {
            let title = s(payload, "title");
            Alert {
                subject: format!("[yasp] {other}: {title}"),
                headline: format!("{other}: {title}"),
                text: format!("{other}: {title}\n\n{}", s(payload, "body_md")),
                json: serde_json::json!({"event": other, "payload": payload}),
                link: None,
                ack_link: None,
                severity: Severity::Info,
                dedup: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn alerts_say_which_regions_agree() {
        let p = serde_json::json!({"monitor_id": "m1", "name": "API", "from": "up", "to": "down",
            "probes": {"reporting": 3, "down": ["Singapore", "Mumbai"], "degraded": []}});
        let a = super::render("monitor.down", &p, "https://s.example");
        assert_eq!(
            a.headline,
            "API is down (2 of 3 regions: Singapore, Mumbai)"
        );
        assert!(
            a.text
                .contains("Down from 2 of 3 probes: Singapore, Mumbai."),
            "{}",
            a.text
        );
        let all =
            serde_json::json!({"name": "API", "probes": {"reporting": 2, "down": ["A", "B"]}});
        assert_eq!(
            super::render("monitor.down", &all, "x").headline,
            "API is down (all 2 regions)"
        );
        let one = serde_json::json!({"name": "API", "probes": {"reporting": 1, "down": ["A"]}});
        assert_eq!(
            super::render("monitor.down", &one, "x").headline,
            "API is down",
            "one probe: nothing to compare"
        );
        let old = serde_json::json!({"name": "API"});
        assert_eq!(
            super::render("monitor.down", &old, "x").headline,
            "API is down",
            "events from before this change"
        );
    }

    use super::*;

    #[test]
    fn monitor_alerts() {
        let p = serde_json::json!({"monitor_id": "m1", "slug": "api", "name": "API", "from": "up", "to": "down", "at": 5, "episode_id": "e1"});
        let a = render("monitor.down", &p, "https://status.example.com/");
        assert_eq!(a.subject, "[yasp] DOWN: API");
        assert!(a.text.contains("API is down (was up, now down)"));
        assert!(
            a.text
                .contains("https://status.example.com/admin/monitors/m1")
        );
        assert_eq!(
            a.ack_link.as_deref(),
            Some("https://status.example.com/admin/alerts/e1")
        );
        assert_eq!(a.json["event"], "monitor.down");
        assert_eq!(a.json["state"], "down");
        assert_eq!(a.dedup.as_deref(), Some("yasp-monitor-m1"));
        let r = render("monitor.recovered", &p, "x");
        assert_eq!(r.subject, "[yasp] RECOVERED: API");
        assert_eq!((r.severity, r.ack_link), (Severity::Resolved, None));
        assert_eq!(
            r.dedup, a.dedup,
            "the recovery resolves the same pager alert"
        );
    }
}
