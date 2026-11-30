//! Notifications (admin only): SMTP settings, alert channels, send log.

use std::collections::HashMap;

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use uuid::Uuid;
use yasp_db::repo::channels::{self, ChannelConfig};
use yasp_db::repo::settings::{self, Smtp, SmtpTls};
use yasp_db::repo::{deliveries, events};
use yasp_model::Role;
use yasp_notify::Sent;
use yasp_notify::message::render as render_alert;

use super::{FormData, Nav, Notice, done, render, render_invalid, user_error, when};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/notifications", get(page))
        .route("/settings/smtp", get(smtp_form).post(save_smtp))
        .route("/channels/new", get(channel_form))
        .route("/settings/smtp/test", post(test_smtp))
        .route("/channels", post(create_channel))
        .route("/channels/{id}/test", post(test_channel))
        .route("/channels/{id}/toggle", post(toggle_channel))
        .route("/channels/{id}/secret", post(channel_secret))
        .route("/channels/{id}/delete", post(delete_channel))
        .route("/deliveries/{id}/retry", post(retry_delivery))
}

struct ChannelLine {
    id: String,
    name: String,
    kind: &'static str,
    target: String,
    enabled: bool,
    secret: Option<String>,
    /// The secret it still needs before it can be turned on (after a config import).
    missing: Option<&'static str>,
}

struct DeliveryLine {
    id: i64,
    when: String,
    event: String,
    channel: String,
    status: String,
    attempts: u32,
    error: String,
    retryable: bool,
}

/// Known providers: (key, label, host, port, fixed username).
const PRESETS: &[(&str, &str, &str, u16, Option<&str>)] = &[
    ("custom", "Custom SMTP server", "", 587, None),
    (
        "gmail",
        "Gmail / Google Workspace",
        "smtp.gmail.com",
        587,
        None,
    ),
    (
        "microsoft",
        "Microsoft 365 / Outlook",
        "smtp.office365.com",
        587,
        None,
    ),
    ("postmark", "Postmark", "smtp.postmarkapp.com", 587, None),
    ("resend", "Resend", "smtp.resend.com", 587, Some("resend")),
    (
        "sendgrid",
        "SendGrid",
        "smtp.sendgrid.net",
        587,
        Some("apikey"),
    ),
    ("mailgun", "Mailgun", "smtp.mailgun.org", 587, None),
    (
        "ses-us-east-1",
        "Amazon SES (us-east-1)",
        "email-smtp.us-east-1.amazonaws.com",
        587,
        None,
    ),
    (
        "ses-eu-west-1",
        "Amazon SES (eu-west-1)",
        "email-smtp.eu-west-1.amazonaws.com",
        587,
        None,
    ),
];

#[derive(Template)]
#[template(path = "admin/notifications.html")]
struct PageTpl {
    nav: Nav,
    presets: Vec<(&'static str, &'static str)>,
    preset: &'static str,
    smtp: Smtp,
    has_password: bool,
    channels: Vec<ChannelLine>,
    log: Vec<DeliveryLine>,
    error: Option<String>,
}

async fn build(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    error: Option<String>,
) -> yasp_db::Result<PageTpl> {
    let smtp = settings::get::<_, Smtp>(&st.db, settings::SMTP)
        .await?
        .unwrap_or(Smtp {
            host: String::new(),
            port: 587,
            tls: SmtpTls::Starttls,
            username: None,
            from: String::new(),
        });
    let all = channels::list(&st.db).await?;
    let names: HashMap<Uuid, String> = all.iter().map(|c| (c.id, c.name.clone())).collect();
    let mut lines = Vec::new();
    for c in all {
        // only webhook signing secrets are shown (users need them to verify requests), and
        // never to demo visitors
        let secret = match c.config {
            ChannelConfig::Webhook { .. } if !user.demo => {
                Some(channels::webhook_secret(&st.db, &st.keyring, c.id).await?)
            }
            _ => None,
        };
        lines.push(ChannelLine {
            missing: c.missing_secret(),
            id: c.id.to_string(),
            kind: c.config.kind(),
            target: if user.demo {
                "address hidden in the demo".to_owned()
            } else {
                c.config.target()
            },
            enabled: c.enabled,
            secret,
            name: c.name,
        });
    }
    let mut log = Vec::new();
    for d in deliveries::recent(&st.db, 50).await? {
        let event = events::get(&st.db, d.event_id)
            .await?
            .map_or_else(|| "?".into(), |e| e.event.kind);
        log.push(DeliveryLine {
            retryable: matches!(d.status.as_str(), "failed" | "dead"),
            id: d.id,
            when: when(d.sent_at.unwrap_or(d.run_at)),
            event,
            channel: names
                .get(&d.target_id)
                .cloned()
                .unwrap_or_else(|| "(deleted)".into()),
            status: d.status,
            attempts: d.attempts,
            error: d.last_error.unwrap_or_default(),
        });
    }
    let preset = PRESETS
        .iter()
        .find(|p| !p.2.is_empty() && p.2 == smtp.host)
        .map_or("custom", |p| p.0);
    Ok(PageTpl {
        nav: Nav::new(user, "notifications", notice),
        presets: PRESETS.iter().map(|p| (p.0, p.1)).collect(),
        preset,
        has_password: settings::has_secret(&st.db, settings::SMTP).await?,
        smtp,
        channels: lines,
        log,
        error,
    })
}

async fn show(
    st: &AppState,
    user: &CurrentUser,
    notice: Option<String>,
    error: Option<String>,
) -> Response {
    let invalid = error.is_some();
    match build(st, user, notice, error).await {
        Ok(t) if invalid => render_invalid(&t),
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

async fn page(State(st): State<AppState>, user: CurrentUser, Query(n): Query<Notice>) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    show(&st, &user, n.ok, None).await
}

async fn save_smtp(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let port = match form
        .text("port")
        .unwrap_or_else(|| "587".into())
        .parse::<u16>()
    {
        Ok(p) if p > 0 => p,
        _ => return show(&st, &user, None, Some("port: must be 1-65535".into())).await,
    };
    let tls = match form.get("tls").unwrap_or("starttls") {
        "tls" => SmtpTls::Tls,
        "none" => SmtpTls::None,
        _ => SmtpTls::Starttls,
    };
    let preset = PRESETS
        .iter()
        .find(|p| Some(p.0) == form.get("preset") && !p.2.is_empty());
    let Some(from) = form.text("from") else {
        return show(
            &st,
            &user,
            None,
            Some("Enter the address emails are sent as.".into()),
        )
        .await;
    };
    let host = match (preset, form.text("host")) {
        (Some(p), _) => p.2.to_owned(),
        (None, Some(h)) => h,
        (None, None) => {
            return show(
                &st,
                &user,
                None,
                Some("Pick a provider, or enter your SMTP server.".into()),
            )
            .await;
        }
    };
    if !yasp_notify::email::is_valid_mailbox(&from) {
        return show(
            &st,
            &user,
            None,
            Some(format!("{from:?} is not a valid from address")),
        )
        .await;
    }
    let (port, tls) = match preset {
        Some(p) => (p.3, SmtpTls::Starttls),
        None => (port, tls),
    };
    let username = form
        .text("username")
        .or_else(|| preset.and_then(|p| p.4).map(str::to_owned));
    let smtp = Smtp {
        host,
        port,
        tls,
        username,
        from,
    };
    let password = form.text("password");
    let secret = match (password.as_deref(), form.checked("clear_password")) {
        (_, true) => Some(None),
        (Some(p), false) => Some(Some(p)),
        (None, false) => None,
    };
    match settings::set(
        &st.db,
        &st.keyring,
        settings::SMTP,
        &smtp,
        secret,
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(()) => done("/admin/notifications", "Email settings saved"),
        Err(e) => internal_error(e),
    }
}

async fn test_smtp(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let Some(to) = form.text("to") else {
        return show(
            &st,
            &user,
            None,
            Some("enter an address to send the test to".into()),
        )
        .await;
    };
    let config = ChannelConfig::Email {
        to: vec![to.clone()],
    };
    report(
        &st,
        &user,
        &config,
        Uuid::nil(),
        &format!("Test email sent to {to}"),
    )
    .await
}

async fn report(
    st: &AppState,
    user: &CurrentUser,
    config: &ChannelConfig,
    id: Uuid,
    ok: &str,
) -> Response {
    let Some(worker) = &st.notifier else {
        return show(
            st,
            user,
            None,
            Some("notifications are not running on this instance".into()),
        )
        .await;
    };
    let alert = render_alert("test", &serde_json::json!({}), "");
    match worker.send(config, id, &alert, yasp_db::now_ms()).await {
        Ok(Sent::Ok(_)) => done("/admin/notifications", ok),
        Ok(Sent::Transient { error, .. } | Sent::Permanent { error, .. }) => {
            show(st, user, None, Some(format!("Sending failed: {error}"))).await
        }
        Err(e) => internal_error(e),
    }
}

async fn create_channel(State(st): State<AppState>, user: CurrentUser, form: FormData) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let url = form.text("url").unwrap_or_default();
    let config = match form.get("kind") {
        Some("webhook") => ChannelConfig::Webhook { url },
        Some("slack") => ChannelConfig::Slack { url },
        Some("teams") => ChannelConfig::Teams { url },
        Some("discord") => ChannelConfig::Discord { url },
        Some("ntfy") => ChannelConfig::Ntfy { url },
        Some("telegram") => ChannelConfig::Telegram {
            chat_id: form.text("chat_id").unwrap_or_default(),
        },
        Some("pagerduty") => ChannelConfig::PagerDuty {},
        Some("oncall") => match form.get("rotation").and_then(|r| r.parse().ok()) {
            Some(rotation) => ChannelConfig::Oncall { rotation },
            None => {
                return show(
                    &st,
                    &user,
                    None,
                    Some("Pick an on-call rotation, or add one on the On-call page first.".into()),
                )
                .await;
            }
        },
        Some("opsgenie") => ChannelConfig::Opsgenie {
            eu: form.get("region") == Some("eu"),
        },
        _ => ChannelConfig::Email {
            to: form
                .get("to")
                .unwrap_or_default()
                .split([',', '\n', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        },
    };
    let name = form.text("name").unwrap_or_default();
    let slug = form.text("slug").unwrap_or_else(|| {
        format!(
            "{}-{}",
            yasp_db::repo::slugify(&name),
            &uuid::Uuid::now_v7().simple().to_string()[24..]
        )
    });
    match channels::create_with_secret(
        &st.db,
        &st.keyring,
        &slug,
        &name,
        config,
        form.get("secret"),
        yasp_db::now_ms(),
    )
    .await
    {
        Ok(_) => done("/admin/notifications", "Channel created"),
        Err(e) => match user_error(e) {
            Ok(msg) => show(&st, &user, None, Some(msg)).await,
            Err(r) => r,
        },
    }
}

async fn find(st: &AppState, id: &str) -> Result<channels::Channel, Response> {
    let id: Uuid = id.parse().map_err(|_| crate::public_not_found())?;
    channels::get(&st.db, id)
        .await
        .map_err(internal_error)?
        .ok_or_else(crate::public_not_found)
}

async fn test_channel(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match find(&st, &id).await {
        Ok(c) => {
            report(
                &st,
                &user,
                &c.config,
                c.id,
                &format!("Test sent to {}", c.name),
            )
            .await
        }
        Err(r) => r,
    }
}

async fn toggle_channel(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match find(&st, &id).await {
        Ok(c) => match channels::set_enabled(&st.db, c.id, !c.enabled).await {
            Ok(()) => done(
                "/admin/notifications",
                if c.enabled {
                    "Channel disabled"
                } else {
                    "Channel enabled"
                },
            ),
            Err(yasp_db::Error::Invalid { reason, .. }) => {
                show(&st, &user, None, Some(format!("{}: {reason}.", c.name))).await
            }
            Err(e) => internal_error(e),
        },
        Err(r) => r,
    }
}

/// Adds or replaces the secret of a channel that takes one (bot token, routing key, API
/// key), e.g. one created by a config import.
async fn channel_secret(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
    form: FormData,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let c = match find(&st, &id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let secret = form.text("secret").unwrap_or_default();
    match channels::set_secret(&st.db, &st.keyring, c.id, &secret, yasp_db::now_ms()).await {
        Ok(()) => done(
            "/admin/notifications",
            &format!(
                "Saved the {}; turn the channel on when you're ready",
                c.config.secret_name()
            ),
        ),
        Err(yasp_db::Error::Invalid { reason, .. }) => {
            show(&st, &user, None, Some(format!("{}: {reason}.", c.name))).await
        }
        Err(e) => internal_error(e),
    }
}

async fn delete_channel(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match find(&st, &id).await {
        Ok(c) => match channels::delete(&st.db, c.id).await {
            Ok(_) => done("/admin/notifications", "Channel deleted"),
            Err(e) => internal_error(e),
        },
        Err(r) => r,
    }
}

async fn retry_delivery(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match deliveries::retry_now(&st.db, id, yasp_db::now_ms()).await {
        Ok(true) => done("/admin/notifications", "Delivery queued again"),
        Ok(false) => done(
            "/admin/notifications",
            "Only failed or dead deliveries can be retried",
        ),
        Err(e) => internal_error(e),
    }
}

#[derive(Template)]
#[template(path = "admin/smtp_form.html")]
struct SmtpTpl {
    nav: Nav,
    presets: Vec<(&'static str, &'static str)>,
    preset: &'static str,
    smtp: Smtp,
    has_password: bool,
}

#[derive(Template)]
#[template(path = "admin/channel_form.html")]
struct ChannelTpl {
    nav: Nav,
    /// On-call rotations: (id, name).
    rotations: Vec<(String, String)>,
}

async fn smtp_form(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    match build(&st, &user, None, None).await {
        Ok(t) => render(&SmtpTpl {
            nav: t.nav,
            presets: t.presets,
            preset: t.preset,
            smtp: t.smtp,
            has_password: t.has_password,
        }),
        Err(e) => internal_error(e),
    }
}

async fn channel_form(State(st): State<AppState>, user: CurrentUser) -> Response {
    if let Err(r) = user.require(Role::Admin) {
        return r;
    }
    let rotations = match yasp_db::repo::oncall::list(&st.db).await {
        Ok(r) => r
            .into_iter()
            .map(|r| (r.id.to_string(), r.def.name))
            .collect(),
        Err(e) => return internal_error(e),
    };
    render(&ChannelTpl {
        nav: Nav::new(&user, "notifications", None),
        rotations,
    })
}
