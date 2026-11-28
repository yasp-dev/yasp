//! Messages for subscribers: the confirmation mail, the "already subscribed" mail, and
//! incident and maintenance updates as email (plain text plus HTML) and as Web Push payloads.
//!
//! Only public data appears here: page and component names, incident titles and messages
//! (plan §1 A7). Emails are table-based with inline styles and no remote images, so they
//! render the same in every client.

use serde_json::Value;

use crate::markdown;

/// The page a message is about.
#[derive(Clone, Debug)]
pub struct PageInfo {
    /// Public page name.
    pub name: String,
    /// Base URL of the public page, without a trailing slash.
    pub base_url: String,
    /// Brand colour (`#rrggbb`), validated.
    pub accent: Option<String>,
}

/// A rendered email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    /// Subject line.
    pub subject: String,
    /// Plain-text part.
    pub text: String,
    /// HTML part.
    pub html: String,
    /// The manage/unsubscribe link for `List-Unsubscribe` (RFC 8058 one-click).
    pub unsubscribe: Option<String>,
    /// Threads every mail about one incident together (`Message-ID`/`References`).
    pub thread: Option<String>,
}

/// A rendered push notification (the service worker shows it).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Push {
    /// Notification title.
    pub title: String,
    /// Body text.
    pub body: String,
    /// Opened on click.
    pub url: String,
    /// Replaces an earlier notification about the same incident.
    pub tag: String,
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn words(status: &str) -> String {
    let s = status.replace('_', " ");
    let mut c = s.chars();
    c.next()
        .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

fn when(ms: Option<i64>) -> String {
    ms.and_then(|m| jiff::Timestamp::from_millisecond(m).ok())
        .map(|t| t.strftime("%a %-d %b %Y, %H:%M UTC").to_string())
        .unwrap_or_default()
}

/// Banner colour and its text colour for an event.
fn colours(kind: &str, payload: &Value) -> (&'static str, &'static str) {
    if kind.starts_with("maintenance.") {
        return ("#2E5BFF", "#ffffff");
    }
    if kind == "incident.resolved" {
        return ("#00A651", "#000000");
    }
    match s(payload, "impact") {
        "critical" => ("#ED1C24", "#000000"),
        "major" => ("#F26522", "#000000"),
        "minor" => ("#FFC20E", "#000000"),
        _ => ("#E4E5E0", "#000000"),
    }
}

/// The shared HTML frame: a brand stripe, the page name, a coloured banner, the content and
/// a footer with the subscription links.
fn frame(page: &PageInfo, banner: (&str, &str, &str), content: &str, footer: &str) -> String {
    let (bg, fg, label) = banner;
    let stripe = page.accent.as_deref().unwrap_or("#000000");
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light"><title>{name}</title></head>
<body style="margin:0;padding:0;background:#E4E5E0;color:#000;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#E4E5E0"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#F7F7F3;border:3px solid #000">
<tr><td style="height:8px;background:{stripe};font-size:0;line-height:0">&nbsp;</td></tr>
<tr><td style="padding:18px 24px;border-bottom:3px solid #000;font-weight:800;font-size:20px;letter-spacing:-0.5px"><a href="{base}" style="color:#000;text-decoration:none">{name}</a></td></tr>
<tr><td style="padding:14px 24px;background:{bg};color:{fg};border-bottom:3px solid #000;font-weight:800;font-size:15px">{label}</td></tr>
<tr><td style="padding:24px;font-size:16px;line-height:1.5">{content}</td></tr>
<tr><td style="padding:16px 24px;border-top:3px solid #000;font-size:13px;line-height:1.5;color:#333">{footer}</td></tr>
</table></td></tr></table></body></html>"#,
        name = esc(&page.name),
        base = esc(&page.base_url),
        label = esc(label),
    )
}

fn button(url: &str, label: &str) -> String {
    format!(
        r#"<table role="presentation" cellpadding="0" cellspacing="0" style="margin:20px 0 4px"><tr><td style="background:#000;border:3px solid #000"><a href="{u}" style="display:inline-block;padding:12px 20px;color:#fff;font-weight:800;text-decoration:none;font-size:15px">{l}</a></td></tr></table>"#,
        u = esc(url),
        l = esc(label)
    )
}

/// The double opt-in mail.
#[must_use]
pub fn confirm(page: &PageInfo, confirm_url: &str) -> Mail {
    let subject = format!("Confirm your subscription to {}", page.name);
    let text = format!(
        "Confirm that you want status updates from {name}:\n\n{confirm_url}\n\nThe link works for 48 hours. If you didn't ask for this, ignore this email and nothing will be sent.\n",
        name = page.name
    );
    let content = format!(
        r#"<h1 style="margin:0 0 12px;font-size:26px;line-height:1.15;letter-spacing:-0.8px">Confirm your subscription</h1><p style="margin:0">You asked for status updates from <strong>{name}</strong>: incidents, maintenance and recoveries, as they happen.</p>{btn}<p style="margin:16px 0 0;font-size:14px;color:#333">The link works for 48 hours. If you didn't ask for this, ignore this email and nothing will be sent.</p>"#,
        name = esc(&page.name),
        btn = button(confirm_url, "Confirm subscription")
    );
    Mail {
        subject,
        text,
        html: frame(
            page,
            ("#000000", "#ffffff", "One step left"),
            &content,
            "You get this email because someone entered this address on the status page.",
        ),
        unsubscribe: None,
        thread: None,
    }
}

/// Sent instead of a confirmation when the address is already subscribed, so the form
/// never reveals who subscribes.
#[must_use]
pub fn already(page: &PageInfo, manage_url: &str, unsubscribe_url: &str) -> Mail {
    let subject = format!("You're already subscribed to {}", page.name);
    let text = format!(
        "This address already gets status updates from {name}.\n\nChange what you get or unsubscribe: {manage_url}\n",
        name = page.name
    );
    let content = format!(
        r#"<h1 style="margin:0 0 12px;font-size:26px;line-height:1.15;letter-spacing:-0.8px">You're already subscribed</h1><p style="margin:0">This address already gets status updates from <strong>{name}</strong>. Someone, probably you, asked to subscribe again.</p>{btn}"#,
        name = esc(&page.name),
        btn = button(manage_url, "Manage subscription")
    );
    Mail {
        subject,
        text,
        html: frame(
            page,
            ("#000000", "#ffffff", "Nothing to do"),
            &content,
            "You get this email because someone entered this address on the status page.",
        ),
        unsubscribe: Some(unsubscribe_url.to_owned()),
        thread: None,
    }
}

/// The headline for an event, e.g. `Investigating` or `Maintenance scheduled`.
fn headline(kind: &str, payload: &Value) -> String {
    match kind {
        "maintenance.scheduled" => "Maintenance scheduled".into(),
        "maintenance.started" => "Maintenance in progress".into(),
        "maintenance.completed" => "Maintenance completed".into(),
        "maintenance.cancelled" => "Maintenance cancelled".into(),
        _ => words(s(payload, "status")),
    }
}

/// An incident or maintenance update. `None` for events subscribers don't get.
#[must_use]
pub fn event_mail(
    kind: &str,
    payload: &Value,
    page: &PageInfo,
    manage_url: &str,
    unsubscribe_url: &str,
) -> Option<Mail> {
    if !(kind.starts_with("incident.") || kind.starts_with("maintenance.")) {
        return None;
    }
    let title = s(payload, "title");
    let id = s(payload, "incident_id");
    let link = format!("{}/incidents/{id}", page.base_url);
    let head = headline(kind, payload);
    let body_md = s(payload, "body_md");
    let comps: Vec<&str> = payload
        .get("components")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let window = if kind.starts_with("maintenance.") {
        let (a, b) = (
            when(payload.get("scheduled_start").and_then(Value::as_i64)),
            when(payload.get("scheduled_end").and_then(Value::as_i64)),
        );
        (!a.is_empty()).then(|| format!("{a} to {b}"))
    } else {
        None
    };
    let mut text = format!("{head}: {title}\n\n");
    if let Some(w) = &window {
        text.push_str(&format!("When: {w}\n"));
    }
    if !comps.is_empty() {
        text.push_str(&format!("Affects: {}\n", comps.join(", ")));
    }
    if !body_md.is_empty() {
        text.push_str(&format!("\n{}\n", markdown::to_text(body_md)));
    }
    text.push_str(&format!(
        "\nFull timeline: {link}\n\n-- \nYou get this because you subscribed to {name}.\nManage or unsubscribe: {manage_url}\n",
        name = page.name
    ));
    let mut meta = String::new();
    if let Some(w) = &window {
        meta.push_str(&format!(r#"<p style="margin:0 0 6px;font-family:Menlo,Consolas,monospace;font-size:13px">{}</p>"#, esc(w)));
    }
    if !comps.is_empty() {
        meta.push_str(&format!(
            r#"<p style="margin:0 0 6px;font-size:14px;color:#333">Affects <strong style="color:#000">{}</strong></p>"#,
            esc(&comps.join(", "))
        ));
    }
    let content = format!(
        r#"<h1 style="margin:0 0 12px;font-size:26px;line-height:1.15;letter-spacing:-0.8px">{t}</h1>{meta}<div style="margin-top:14px">{body}</div>{btn}"#,
        t = esc(title),
        body = markdown::to_html(body_md),
        btn = button(&link, "View the full timeline")
    );
    let footer = format!(
        r#"You get this because you subscribed to {name}. <a href="{m}" style="color:#000;font-weight:700">Manage or unsubscribe</a>."#,
        name = esc(&page.name),
        m = esc(manage_url)
    );
    let (bg, fg) = colours(kind, payload);
    Some(Mail {
        subject: format!("[{}] {head}: {title}", page.name),
        text,
        html: frame(page, (bg, fg, &head), &content, &footer),
        unsubscribe: Some(unsubscribe_url.to_owned()),
        thread: (!id.is_empty()).then(|| id.to_owned()),
    })
}

/// An incident or maintenance update as a push notification.
#[must_use]
pub fn event_push(kind: &str, payload: &Value, page: &PageInfo) -> Option<Push> {
    if !(kind.starts_with("incident.") || kind.starts_with("maintenance.")) {
        return None;
    }
    let id = s(payload, "incident_id");
    let mut body = markdown::to_text(s(payload, "body_md"));
    if body.chars().count() > 180 {
        body = body.chars().take(177).collect::<String>() + "…";
    }
    Some(Push {
        title: format!("{}: {}", headline(kind, payload), s(payload, "title")),
        body,
        url: format!("{}/incidents/{id}", page.base_url),
        tag: format!(
            "{}-{id}",
            page.name
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
        ),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn page() -> PageInfo {
        PageInfo {
            name: "Acme <Status>".into(),
            base_url: "https://status.acme.test".into(),
            accent: Some("#1f6feb".into()),
        }
    }

    #[test]
    fn incident_mail_is_threaded_escaped_and_linked() {
        let p = serde_json::json!({"incident_id": "i1", "kind": "incident", "title": "API <errors>", "status": "investigating", "impact": "major", "body_md": "We are **on it**.", "components": ["API"]});
        let m = event_mail(
            "incident.published",
            &p,
            &page(),
            "https://status.acme.test/s/manage/t",
            "https://status.acme.test/s/unsubscribe/t",
        )
        .unwrap();
        assert_eq!(m.subject, "[Acme <Status>] Investigating: API <errors>");
        assert_eq!(m.thread.as_deref(), Some("i1"));
        assert!(m.html.contains("API &lt;errors&gt;") && !m.html.contains("API <errors>"));
        assert!(m.html.contains("<strong>on it</strong>"));
        assert!(
            m.text.contains("Affects: API")
                && m.text.contains("https://status.acme.test/incidents/i1")
        );
        assert!(
            m.text
                .contains("Manage or unsubscribe: https://status.acme.test/s/manage/t")
        );
        assert!(
            event_mail("monitor.down", &p, &page(), "x", "y").is_none(),
            "operator events stay internal"
        );
        let push = event_push("incident.resolved", &serde_json::json!({"incident_id": "i1", "title": "API errors", "status": "resolved", "body_md": "Fixed."}), &page()).unwrap();
        assert_eq!(push.title, "Resolved: API errors");
        assert_eq!(push.url, "https://status.acme.test/incidents/i1");
    }

    #[test]
    fn confirm_mail_has_the_link() {
        let m = confirm(&page(), "https://status.acme.test/s/confirm/abc");
        assert!(
            m.text.contains("https://status.acme.test/s/confirm/abc")
                && m.html.contains("Confirm subscription")
        );
        assert!(m.unsubscribe.is_none());
    }
}
