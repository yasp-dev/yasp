//! Chat and paging channels: Slack, Microsoft Teams, Discord, Telegram, ntfy, PagerDuty and
//! Opsgenie. Each gets the alert in its own native format; pagers get a dedup key so the
//! recovery resolves the alert the outage opened.

use serde_json::{Value, json};
use yasp_checks::Policy;

use crate::Sent;
use crate::message::{Alert, Severity};

fn colour(s: Severity) -> (&'static str, u32) {
    match s {
        Severity::Critical => ("#ED1C24", 0x00ED_1C24),
        Severity::Warning => ("#FFC20E", 0x00FF_C20E),
        Severity::Resolved => ("#00A651", 0x0000_A651),
        Severity::Info => ("#2E5BFF", 0x002E_5BFF),
    }
}

/// POSTs JSON and maps the outcome.
pub(crate) async fn post(
    http: &reqwest::Client,
    policy: &Policy,
    url: &str,
    body: &Value,
    headers: &[(&str, String)],
) -> Sent {
    if let Some(refused) = refuse(policy, url) {
        return refused;
    }
    let mut rb = http.post(url).json(body);
    for (k, v) in headers {
        rb = rb.header(*k, v);
    }
    outcome(rb.send().await).await
}

/// The policy check every chat channel makes before sending. The client's resolver also
/// refuses names that resolve to private addresses, but a URL with a literal address
/// (`http://169.254.169.254/…`) never reaches the resolver, so it's checked here.
fn refuse(policy: &Policy, url: &str) -> Option<Sent> {
    yasp_checks::check_url(policy, url)
        .err()
        .map(|error| Sent::Permanent { error, code: None })
}

async fn outcome(res: reqwest::Result<reqwest::Response>) -> Sent {
    match res {
        Ok(r) => {
            let code = i32::from(r.status().as_u16());
            let retry_after_ms = r
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<i64>().ok())
                .map(|s| s * 1000);
            let status = r.status();
            if status.is_success() {
                return Sent::Ok(Some(code));
            }
            let detail: String = r
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            match status.as_u16() {
                408 | 429 => Sent::Transient {
                    error: format!("rate limited or timed out ({code})"),
                    code: Some(code),
                    retry_after_ms,
                },
                400..=499 => Sent::Permanent {
                    error: format!("refused ({code}): {detail}"),
                    code: Some(code),
                },
                _ => Sent::Transient {
                    error: format!("server error ({code})"),
                    code: Some(code),
                    retry_after_ms,
                },
            }
        }
        Err(e) if yasp_checks::is_policy_refusal(&e) => Sent::Permanent {
            error: format!("blocked: {e}"),
            code: None,
        },
        Err(e) => Sent::Transient {
            error: e.to_string(),
            code: None,
            retry_after_ms: None,
        },
    }
}

/// Slack incoming webhook: a coloured attachment with Block Kit sections and buttons.
pub async fn slack(http: &reqwest::Client, policy: &Policy, url: &str, a: &Alert) -> Sent {
    let mut buttons = Vec::new();
    if let Some(l) = &a.link {
        buttons.push(json!({ "type": "button", "text": { "type": "plain_text", "text": "Open in yasp" }, "url": l }));
    }
    if let Some(l) = &a.ack_link {
        buttons.push(json!({ "type": "button", "style": "primary", "text": { "type": "plain_text", "text": "Acknowledge" }, "url": l }));
    }
    let mut blocks = vec![
        json!({ "type": "section", "text": { "type": "mrkdwn", "text": format!("*{}*", a.headline) } }),
    ];
    if !buttons.is_empty() {
        blocks.push(json!({ "type": "actions", "elements": buttons }));
    }
    let body = json!({ "text": a.headline, "attachments": [{ "color": colour(a.severity).0, "blocks": blocks }] });
    post(http, policy, url, &body, &[]).await
}

/// Microsoft Teams (Workflows webhook): an Adaptive Card.
pub async fn teams(http: &reqwest::Client, policy: &Policy, url: &str, a: &Alert) -> Sent {
    let style = match a.severity {
        Severity::Critical => "attention",
        Severity::Warning => "warning",
        Severity::Resolved => "good",
        Severity::Info => "accent",
    };
    let mut actions = Vec::new();
    if let Some(l) = &a.link {
        actions.push(json!({ "type": "Action.OpenUrl", "title": "Open in yasp", "url": l }));
    }
    if let Some(l) = &a.ack_link {
        actions.push(json!({ "type": "Action.OpenUrl", "title": "Acknowledge", "url": l }));
    }
    let card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            { "type": "TextBlock", "text": a.headline, "weight": "Bolder", "size": "Medium", "color": style, "wrap": true },
            { "type": "TextBlock", "text": a.subject, "isSubtle": true, "wrap": true },
        ],
        "actions": actions,
    });
    let body = json!({ "type": "message", "attachments": [{ "contentType": "application/vnd.microsoft.card.adaptive", "content": card }] });
    post(http, policy, url, &body, &[]).await
}

/// Discord webhook: an embed.
pub async fn discord(http: &reqwest::Client, policy: &Policy, url: &str, a: &Alert) -> Sent {
    let mut desc = String::new();
    if let Some(l) = &a.ack_link {
        desc.push_str(&format!("[Acknowledge]({l})"));
    }
    let body = json!({
        "username": "yasp",
        "embeds": [{ "title": a.headline, "url": a.link, "description": desc, "color": colour(a.severity).1 }],
        "allowed_mentions": { "parse": [] },
    });
    post(http, policy, url, &body, &[]).await
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Telegram Bot API `sendMessage` (HTML).
pub async fn telegram(
    http: &reqwest::Client,
    policy: &Policy,
    token: &str,
    chat_id: &str,
    a: &Alert,
) -> Sent {
    let mut text = format!("<b>{}</b>", html_escape(&a.headline));
    if let Some(l) = &a.link {
        text.push_str(&format!(
            "\n<a href=\"{}\">Open in yasp</a>",
            html_escape(l)
        ));
    }
    if let Some(l) = &a.ack_link {
        text.push_str(&format!(
            " · <a href=\"{}\">Acknowledge</a>",
            html_escape(l)
        ));
    }
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let body = json!({ "chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true });
    match post(http, policy, &url, &body, &[]).await {
        // never echo the URL (it contains the token)
        Sent::Transient {
            error,
            code,
            retry_after_ms,
        } => Sent::Transient {
            error: error.replace(token, "<token>"),
            code,
            retry_after_ms,
        },
        Sent::Permanent { error, code } => Sent::Permanent {
            error: error.replace(token, "<token>"),
            code,
        },
        ok => ok,
    }
}

/// ntfy: a plain-text message with title, priority, tags and action buttons.
pub async fn ntfy(
    http: &reqwest::Client,
    policy: &Policy,
    url: &str,
    token: Option<&str>,
    a: &Alert,
) -> Sent {
    if let Some(refused) = refuse(policy, url) {
        return refused;
    }
    let (priority, tag) = match a.severity {
        Severity::Critical => ("urgent", "rotating_light"),
        Severity::Warning => ("high", "warning"),
        Severity::Resolved => ("default", "white_check_mark"),
        Severity::Info => ("default", "information_source"),
    };
    let mut actions = Vec::new();
    if let Some(l) = &a.link {
        actions.push(format!("view, Open, {l}"));
    }
    if let Some(l) = &a.ack_link {
        actions.push(format!("view, Acknowledge, {l}"));
    }
    let mut rb = http
        .post(url)
        .header("Title", a.subject.clone())
        .header("Priority", priority)
        .header("Tags", tag)
        .body(a.headline.clone());
    if !actions.is_empty() {
        rb = rb.header("Actions", actions.join("; "));
    }
    if let Some(l) = &a.link {
        rb = rb.header("Click", l.clone());
    }
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    outcome(rb.send().await).await
}

/// PagerDuty Events API v2: trigger on down, resolve on recovery (same dedup key).
pub async fn pagerduty(
    http: &reqwest::Client,
    policy: &Policy,
    routing_key: &str,
    a: &Alert,
) -> Sent {
    let action = if a.severity == Severity::Resolved {
        "resolve"
    } else {
        "trigger"
    };
    let mut body = json!({
        "routing_key": routing_key,
        "event_action": action,
        "dedup_key": a.dedup.clone().unwrap_or_else(|| format!("yasp-{}", a.subject)),
        "client": "yasp",
        "client_url": a.link,
    });
    if action == "trigger" {
        body["payload"] = json!({
            "summary": a.headline,
            "source": "yasp",
            "severity": match a.severity { Severity::Warning => "warning", Severity::Info => "info", _ => "critical" },
            "custom_details": a.json,
        });
        if let Some(l) = &a.link {
            body["links"] = json!([{ "href": l, "text": "Open in yasp" }]);
        }
    }
    post(
        http,
        policy,
        "https://events.pagerduty.com/v2/enqueue",
        &body,
        &[],
    )
    .await
}

/// Opsgenie: create an alert on down, close it on recovery (same alias).
pub async fn opsgenie(
    http: &reqwest::Client,
    policy: &Policy,
    key: &str,
    eu: bool,
    a: &Alert,
) -> Sent {
    let base = if eu {
        "https://api.eu.opsgenie.com"
    } else {
        "https://api.opsgenie.com"
    };
    let alias = a
        .dedup
        .clone()
        .unwrap_or_else(|| format!("yasp-{}", a.subject));
    let auth = [("Authorization", format!("GenieKey {key}"))];
    if a.severity == Severity::Resolved {
        let url = format!(
            "{base}/v2/alerts/{}/close?identifierType=alias",
            url_escape(&alias)
        );
        return post(
            http,
            policy,
            &url,
            &json!({ "source": "yasp", "note": a.headline }),
            &auth,
        )
        .await;
    }
    let priority = match a.severity {
        Severity::Critical => "P1",
        Severity::Warning => "P3",
        _ => "P5",
    };
    let body = json!({
        "message": a.headline.chars().take(130).collect::<String>(),
        "alias": alias,
        "description": a.text,
        "source": "yasp",
        "priority": priority,
        "details": { "url": a.link.clone().unwrap_or_default() },
    });
    post(http, policy, &format!("{base}/v2/alerts"), &body, &auth).await
}

fn url_escape(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_are_refused_before_sending() {
        let policy = Policy::default();
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:9/hook",
            "http://[::1]/hook",
        ] {
            assert!(
                matches!(refuse(&policy, url), Some(Sent::Permanent { .. })),
                "{url}"
            );
        }
        assert!(refuse(&policy, "https://hooks.slack.com/services/T0/B0/x").is_none());
    }
}
