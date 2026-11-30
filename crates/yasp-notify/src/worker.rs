//! Delivery workers (plan §4.3): claim due deliveries, send, record the outcome.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OnceCell;
use yasp_checks::Policy;
use yasp_crypto::Keyring;
use yasp_db::repo::channels::{self, ChannelConfig};
use yasp_db::repo::deliveries::{self, Delivery, Status};
use yasp_db::repo::subscribers::{self, Kind};
use yasp_db::repo::{events, pages, settings};
use yasp_db::{DatabaseConnection, Result};
use yasp_model::UnixMs;

use crate::message::{Alert, render};
use crate::push::{self, Urgency, Vapid};
use crate::subscriber::{self as sub, PageInfo};
use crate::tokens::{self, Purpose};
use crate::{Sent, email, retry, webhook};

/// Settings key of the VAPID key pair (public key in the value, private key as the secret).
pub const VAPID: &str = "vapid";

#[derive(serde::Serialize, serde::Deserialize)]
struct VapidSetting {
    public: String,
}

/// Deliveries claimed per call.
const BATCH: u64 = 20;
/// How long a claim lasts before another worker may take it over.
const LOCK_MS: i64 = 60_000;

/// Sends deliveries.
#[derive(Clone, Debug)]
pub struct Worker {
    db: DatabaseConnection,
    keyring: Keyring,
    http: reqwest::Client,
    policy: Arc<Policy>,
    base_url: String,
    vapid: Arc<OnceCell<Vapid>>,
    vapid_subject: String,
}

impl Worker {
    /// A worker. `policy` governs outbound webhooks (center-side SSRF protection).
    ///
    /// # Errors
    /// The HTTP client couldn't be built.
    pub fn new(
        db: DatabaseConnection,
        keyring: Keyring,
        policy: Policy,
        base_url: &str,
    ) -> std::result::Result<Self, String> {
        let policy = Arc::new(policy);
        Ok(Self {
            http: yasp_checks::guarded_client(Arc::clone(&policy), Duration::from_secs(10))?,
            db,
            keyring,
            policy,
            base_url: base_url.trim_end_matches('/').to_owned(),
            vapid: Arc::new(OnceCell::new()),
            vapid_subject: base_url.trim_end_matches('/').to_owned(),
        })
    }

    /// Uses `subject` (a `mailto:` or `https:` URL) to identify this server to push services.
    #[must_use]
    pub fn with_vapid_subject(mut self, subject: &str) -> Self {
        if !subject.is_empty() {
            subject.clone_into(&mut self.vapid_subject);
        }
        self
    }

    /// The VAPID key pair, made and stored on first use.
    ///
    /// # Errors
    /// Database or crypto errors.
    pub async fn vapid(&self) -> Result<&Vapid> {
        self.vapid
            .get_or_try_init(|| async {
                if let Some(private) = settings::secret(&self.db, &self.keyring, VAPID).await?
                    && let Ok(bytes) = data_encoding::BASE64URL_NOPAD.decode(private.as_bytes())
                    && let Ok(v) = Vapid::from_private(&bytes, &self.vapid_subject)
                {
                    return Ok(v);
                }
                let (v, private) =
                    Vapid::generate(&self.vapid_subject).map_err(|e| yasp_db::Error::Invalid {
                        field: "vapid",
                        reason: e,
                    })?;
                let encoded = data_encoding::BASE64URL_NOPAD.encode(&private);
                settings::set(
                    &self.db,
                    &self.keyring,
                    VAPID,
                    &VapidSetting {
                        public: v.public_key().to_owned(),
                    },
                    Some(Some(&encoded)),
                    yasp_db::now_ms(),
                )
                .await?;
                tracing::info!("created the Web Push (VAPID) key pair");
                Ok(v)
            })
            .await
    }

    /// The public base URL links in messages point to.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// A manage link for a subscriber.
    #[must_use]
    pub fn manage_url(&self, id: uuid::Uuid, now: UnixMs) -> String {
        format!(
            "{}/s/manage/{}",
            self.base_url,
            tokens::make(&self.keyring, Purpose::Manage, id, now)
        )
    }

    /// The public address of a page: its custom domain, or the base URL plus `/p/{slug}`.
    #[must_use]
    pub fn page_base(&self, page: &pages::Page) -> String {
        match (&page.custom_domain, page.is_default) {
            (Some(d), _) => {
                let scheme = if self.base_url.starts_with("http://") {
                    "http"
                } else {
                    "https"
                };
                format!("{scheme}://{d}")
            }
            (None, true) => self.base_url.clone(),
            (None, false) => format!("{}/p/{}", self.base_url, page.slug),
        }
    }

    /// Requeues stale claims, then sends what's due. Returns how many deliveries were tried.
    ///
    /// # Errors
    /// Database errors.
    pub async fn work(&self, now: UnixMs) -> Result<usize> {
        deliveries::requeue_stale(&self.db, now).await?;
        let batch = deliveries::claim(&self.db, BATCH, now, LOCK_MS).await?;
        for d in &batch {
            let outcome = self.deliver(d, now).await?;
            self.record(d, outcome, now).await?;
        }
        Ok(batch.len())
    }

    async fn deliver(&self, d: &Delivery, now: UnixMs) -> Result<Sent> {
        let Some(event) = events::get(&self.db, d.event_id).await? else {
            return Ok(Sent::Permanent {
                error: "event no longer exists".into(),
                code: None,
            });
        };
        if d.target_kind == "subscriber" {
            return self.deliver_subscriber(d, &event, now).await;
        }
        let channel = match channels::get(&self.db, d.target_id).await? {
            Some(c) if c.enabled => c,
            _ => {
                return Ok(Sent::Permanent {
                    error: "channel deleted or disabled".into(),
                    code: None,
                });
            }
        };
        let alert = render(&event.event.kind, &event.event.payload, &self.base_url);
        self.send(&channel.config, channel.id, &alert, now).await
    }

    /// Sends `alert` over one channel (also used by "send test").
    ///
    /// # Errors
    /// Database or crypto errors loading settings.
    pub async fn send(
        &self,
        config: &ChannelConfig,
        channel: uuid::Uuid,
        alert: &Alert,
        now: UnixMs,
    ) -> Result<Sent> {
        Ok(match config {
            ChannelConfig::Webhook { url } => {
                let secret = channels::webhook_secret(&self.db, &self.keyring, channel).await?;
                webhook::send(&self.http, &self.policy, url, &secret, &alert.json, now).await
            }
            ChannelConfig::Slack { url } => {
                crate::chat::slack(&self.http, &self.policy, url, alert).await
            }
            ChannelConfig::Teams { url } => {
                crate::chat::teams(&self.http, &self.policy, url, alert).await
            }
            ChannelConfig::Discord { url } => {
                crate::chat::discord(&self.http, &self.policy, url, alert).await
            }
            ChannelConfig::Ntfy { url } => {
                let token = channels::secret(&self.db, &self.keyring, channel).await?;
                crate::chat::ntfy(&self.http, &self.policy, url, token.as_deref(), alert).await
            }
            ChannelConfig::Telegram { .. }
            | ChannelConfig::PagerDuty {}
            | ChannelConfig::Opsgenie { .. } => {
                let Some(key) = channels::secret(&self.db, &self.keyring, channel).await? else {
                    return Ok(Sent::Permanent {
                        error: "the channel's key is missing; delete it and add it again".into(),
                        code: None,
                    });
                };
                match config {
                    ChannelConfig::Telegram { chat_id } => {
                        crate::chat::telegram(&self.http, &self.policy, &key, chat_id, alert).await
                    }
                    ChannelConfig::Opsgenie { eu } => {
                        crate::chat::opsgenie(&self.http, &self.policy, &key, *eu, alert).await
                    }
                    _ => crate::chat::pagerduty(&self.http, &self.policy, &key, alert).await,
                }
            }
            ChannelConfig::Oncall { rotation } => {
                let now = yasp_db::now_ms();
                let Some(shift) = yasp_db::repo::oncall::current(&self.db, *rotation, now).await?
                else {
                    return Ok(Sent::Permanent {
                        error: "nobody is on call in this rotation right now".into(),
                        code: None,
                    });
                };
                let to = yasp_db::repo::users::get(&self.db, shift.user)
                    .await?
                    .and_then(|u| u.email);
                let Some(to) = to else {
                    return Ok(Sent::Permanent {
                        error: "the person on call has no email address".into(),
                        code: None,
                    });
                };
                let Some(smtp) =
                    settings::get::<_, settings::Smtp>(&self.db, settings::SMTP).await?
                else {
                    return Ok(Sent::Transient {
                        error: "SMTP is not configured (Notifications → Email delivery)".into(),
                        code: None,
                        retry_after_ms: None,
                    });
                };
                let password = settings::secret(&self.db, &self.keyring, settings::SMTP).await?;
                match email::transport(&smtp, password.as_deref()) {
                    Ok(t) => email::send(&t, &smtp.from, &[to], alert).await,
                    Err(e) => Sent::Permanent {
                        error: e,
                        code: None,
                    },
                }
            }
            ChannelConfig::Email { to } => {
                let Some(smtp) =
                    settings::get::<_, settings::Smtp>(&self.db, settings::SMTP).await?
                else {
                    return Ok(Sent::Transient {
                        error: "SMTP is not configured (Notifications → Email delivery)".into(),
                        code: None,
                        retry_after_ms: None,
                    });
                };
                let password = settings::secret(&self.db, &self.keyring, settings::SMTP).await?;
                match email::transport(&smtp, password.as_deref()) {
                    Ok(t) => email::send(&t, &smtp.from, to, alert).await,
                    Err(e) => Sent::Permanent {
                        error: e,
                        code: None,
                    },
                }
            }
        })
    }

    async fn deliver_subscriber(
        &self,
        d: &Delivery,
        event: &events::Event,
        now: UnixMs,
    ) -> Result<Sent> {
        let Some(s) = subscribers::get(&self.db, d.target_id).await? else {
            return Ok(Sent::Permanent {
                error: "unsubscribed".into(),
                code: None,
            });
        };
        if s.suppressed_at.is_some() {
            return Ok(Sent::Permanent {
                error: "subscriber is suppressed after repeated failures".into(),
                code: None,
            });
        }
        let Some(page) = pages::get(&self.db, s.page_id).await? else {
            return Ok(Sent::Permanent {
                error: "page no longer exists".into(),
                code: None,
            });
        };
        let info = PageInfo {
            name: page.name.clone(),
            base_url: self.page_base(&page),
            accent: page.accent.clone(),
            footer_md: page.email_footer.clone(),
        };
        let kind = event.event.kind.as_str();
        // components limited to an audience are left out of anything subscribers see
        let restricted: Vec<String> = yasp_db::repo::components::list(&self.db)
            .await?
            .into_iter()
            .filter(|c| !c.def.audience.is_empty())
            .map(|c| c.def.name)
            .collect();
        let mut public = event.event.payload.clone();
        if let Some(names) = public.get_mut("components").and_then(|v| v.as_array_mut()) {
            names.retain(|n| {
                n.as_str()
                    .is_none_or(|n| !restricted.iter().any(|r| r == n))
            });
        }
        let payload = &public;
        match s.kind {
            Kind::Push => {
                let (Some(keys), Some(msg)) = (&s.push, sub::event_push(kind, payload, &info))
                else {
                    return Ok(Sent::Permanent {
                        error: "nothing to send to this subscriber".into(),
                        code: None,
                    });
                };
                let vapid = self.vapid().await?;
                let urgency = if kind.starts_with("maintenance.") {
                    Urgency::Normal
                } else {
                    Urgency::High
                };
                Ok(push::send(&self.http, vapid, keys, &msg, urgency).await)
            }
            Kind::Slack | Kind::Teams | Kind::Webhook => {
                let Some(url) = s.hook_url.as_deref() else {
                    return Ok(Sent::Permanent {
                        error: "no address".into(),
                        code: None,
                    });
                };
                let manage = format!(
                    "{}/s/manage/{}",
                    info.base_url,
                    tokens::make(&self.keyring, Purpose::Manage, s.id, now)
                );
                let msg = match kind {
                    "subscriber.confirm" => sub::confirm_hook(
                        &info,
                        &format!(
                            "{}/s/confirm/{}",
                            info.base_url,
                            tokens::make(&self.keyring, Purpose::Confirm, s.id, now)
                        ),
                    ),
                    "subscriber.already" => sub::already_hook(&info, &manage),
                    _ => match sub::event_hook(kind, payload, &info, &manage) {
                        Some(m) => m,
                        None => {
                            return Ok(Sent::Permanent {
                                error: "not a subscriber event".into(),
                                code: None,
                            });
                        }
                    },
                };
                let body = match s.kind {
                    Kind::Slack => sub::slack_body(&msg),
                    Kind::Teams => sub::teams_body(&msg),
                    _ => sub::webhook_body(&msg),
                };
                // IP-literal addresses skip DNS, so the policy is checked on the URL too
                if let Err(e) = yasp_checks::check_url(&self.policy, url) {
                    return Ok(Sent::Permanent {
                        error: e,
                        code: None,
                    });
                }
                Ok(crate::chat::post(&self.http, &self.policy, url, &body, &[]).await)
            }
            Kind::Email => {
                let Some(to) = s.email.as_deref() else {
                    return Ok(Sent::Permanent {
                        error: "no address".into(),
                        code: None,
                    });
                };
                let manage = format!(
                    "{}/s/manage/{}",
                    info.base_url,
                    tokens::make(&self.keyring, Purpose::Manage, s.id, now)
                );
                let unsubscribe = manage.replacen("/s/manage/", "/s/unsubscribe/", 1);
                let mail = match kind {
                    "subscriber.confirm" => sub::confirm(
                        &info,
                        &format!(
                            "{}/s/confirm/{}",
                            info.base_url,
                            tokens::make(&self.keyring, Purpose::Confirm, s.id, now)
                        ),
                    ),
                    "subscriber.already" => sub::already(&info, &manage, &unsubscribe),
                    _ => match sub::event_mail(kind, payload, &info, &manage, &unsubscribe) {
                        Some(m) => m,
                        None => {
                            return Ok(Sent::Permanent {
                                error: "not a subscriber event".into(),
                                code: None,
                            });
                        }
                    },
                };
                let Some(smtp) =
                    settings::get::<_, settings::Smtp>(&self.db, settings::SMTP).await?
                else {
                    return Ok(Sent::Transient {
                        error: "SMTP is not configured (Notifications → Email delivery)".into(),
                        code: None,
                        retry_after_ms: None,
                    });
                };
                let password = settings::secret(&self.db, &self.keyring, settings::SMTP).await?;
                let host = url_host(&self.base_url);
                Ok(match email::transport(&smtp, password.as_deref()) {
                    Ok(t) => {
                        let from = sender(&smtp.from, page.email_from.as_deref());
                        email::send_mail(&t, &from, page.reply_to.as_deref(), to, &mail, &host)
                            .await
                    }
                    Err(e) => Sent::Permanent {
                        error: e,
                        code: None,
                    },
                })
            }
        }
    }

    async fn record(&self, d: &Delivery, outcome: Sent, now: UnixMs) -> Result<()> {
        if d.target_kind == "subscriber" {
            match &outcome {
                Sent::Ok(_) => subscribers::record_success(&self.db, d.target_id, now).await?,
                Sent::Permanent {
                    code: Some(404 | 410),
                    ..
                } if d.transport == "push" => {
                    subscribers::delete(&self.db, d.target_id).await?;
                }
                Sent::Permanent { error, .. } if error != "unsubscribed" => {
                    let suppressed =
                        subscribers::record_failure(&self.db, d.target_id, now).await?;
                    if suppressed {
                        tracing::warn!(subscriber = %d.target_id, "subscriber suppressed after repeated failures");
                    }
                }
                _ => {}
            }
        }
        match outcome {
            Sent::Ok(code) => deliveries::mark_sent(&self.db, d.id, code, now).await,
            Sent::Permanent { error, code } => {
                tracing::warn!(delivery = d.id, transport = %d.transport, %error, "delivery failed permanently");
                deliveries::mark_final(&self.db, d.id, Status::Failed, &error, code, now).await
            }
            Sent::Transient {
                error,
                code,
                retry_after_ms,
            } => {
                let jitter = u64::try_from(d.id).unwrap_or(0).wrapping_mul(2_654_435_761);
                match retry::next_attempt(d.attempts, d.created_at, now, retry_after_ms, jitter) {
                    Some(at) => {
                        tracing::info!(delivery = d.id, transport = %d.transport, %error, retry_in_s = (at - now) / 1000, "delivery will be retried");
                        deliveries::mark_retry(&self.db, d.id, at, &error, code, now).await
                    }
                    None => {
                        tracing::warn!(delivery = d.id, transport = %d.transport, %error, "delivery gave up");
                        deliveries::mark_final(&self.db, d.id, Status::Dead, &error, code, now)
                            .await
                    }
                }
            }
        }
    }
}

/// The SMTP sender address under the page's own sender name, if it set one.
fn sender(from: &str, name: Option<&str>) -> String {
    match (name, from.parse::<lettre::message::Mailbox>()) {
        (Some(n), Ok(m)) => lettre::message::Mailbox::new(Some(n.to_owned()), m.email).to_string(),
        _ => from.to_owned(),
    }
}

fn url_host(base: &str) -> String {
    url::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "yasp.invalid".into())
}

/// Whether SMTP is set up, so mail can be sent at all.
///
/// # Errors
/// Database errors.
pub async fn smtp_configured(db: &DatabaseConnection) -> Result<bool> {
    Ok(settings::get::<_, settings::Smtp>(db, settings::SMTP)
        .await?
        .is_some())
}

/// Sends one mail right away, outside the delivery queue (sign-in links: they are useless
/// once a retry would finally deliver them).
///
/// # Errors
/// Database or crypto errors loading the SMTP settings.
pub async fn send_direct(
    db: &DatabaseConnection,
    keyring: &Keyring,
    base_url: &str,
    to: &str,
    mail: &sub::Mail,
) -> Result<Sent> {
    let Some(smtp) = settings::get::<_, settings::Smtp>(db, settings::SMTP).await? else {
        return Ok(Sent::Permanent {
            error: "SMTP is not configured".into(),
            code: None,
        });
    };
    let password = settings::secret(db, keyring, settings::SMTP).await?;
    Ok(match email::transport(&smtp, password.as_deref()) {
        Ok(t) => email::send_mail(&t, &smtp.from, None, to, mail, &url_host(base_url)).await,
        Err(e) => Sent::Permanent {
            error: e,
            code: None,
        },
    })
}
