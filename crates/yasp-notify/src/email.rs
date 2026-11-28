//! Email via SMTP (plan §4.4): lettre with rustls (ring). STARTTLS is required, not
//! opportunistic. SMTP 5xx replies are permanent; everything else is retried.

use std::time::Duration;

use lettre::message::{Mailbox, header};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use yasp_db::repo::settings::{Smtp, SmtpTls};

use crate::Sent;
use crate::message::Alert;

/// Builds the transport for `smtp`.
///
/// # Errors
/// Bad host or TLS setup.
pub fn transport(
    smtp: &Smtp,
    password: Option<&str>,
) -> Result<AsyncSmtpTransport<Tokio1Executor>, String> {
    yasp_checks::install_crypto_provider();
    let builder = match smtp.tls {
        SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)
            .map_err(|e| e.to_string())?,
        SmtpTls::Tls => {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host).map_err(|e| e.to_string())?
        }
        SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host),
    };
    let mut builder = builder
        .port(smtp.port)
        .timeout(Some(Duration::from_secs(15)));
    if let (Some(user), Some(pass)) = (&smtp.username, password) {
        builder = builder.credentials(Credentials::new(user.clone(), pass.to_owned()));
    }
    Ok(builder.build())
}

/// Sends `alert` to every address in `to`.
pub async fn send(
    t: &AsyncSmtpTransport<Tokio1Executor>,
    from: &str,
    to: &[String],
    alert: &Alert,
) -> Sent {
    let from: Mailbox = match from.parse() {
        Ok(m) => m,
        Err(e) => {
            return Sent::Permanent {
                error: format!("invalid from address: {e}"),
                code: None,
            };
        }
    };
    let mut builder = Message::builder()
        .from(from)
        .subject(alert.subject.clone())
        .header(header::ContentType::TEXT_PLAIN);
    for addr in to {
        match addr.parse::<Mailbox>() {
            Ok(m) => builder = builder.to(m),
            Err(e) => {
                return Sent::Permanent {
                    error: format!("invalid address {addr:?}: {e}"),
                    code: None,
                };
            }
        }
    }
    let msg = match builder.body(alert.text.clone()) {
        Ok(m) => m,
        Err(e) => {
            return Sent::Permanent {
                error: e.to_string(),
                code: None,
            };
        }
    };
    match t.send(msg).await {
        Ok(r) => Sent::Ok(Some(i32::from(u16::from(r.code())))),
        Err(e) if e.is_permanent() => Sent::Permanent {
            error: e.to_string(),
            code: e.status().map(|c| i32::from(u16::from(c))),
        },
        Err(e) => Sent::Transient {
            error: e.to_string(),
            code: e.status().map(|c| i32::from(u16::from(c))),
            retry_after_ms: None,
        },
    }
}

/// Whether `s` is a valid mailbox (`name <addr@host>` or `addr@host`).
#[must_use]
pub fn is_valid_mailbox(s: &str) -> bool {
    s.parse::<Mailbox>().is_ok()
}

/// Sends a subscriber mail (plain text and HTML) to one address, with one-click unsubscribe
/// (RFC 8058) and threading headers. `host` names the sender's domain in message ids.
pub async fn send_mail(
    t: &AsyncSmtpTransport<Tokio1Executor>,
    from: &str,
    reply_to: Option<&str>,
    to: &str,
    mail: &crate::subscriber::Mail,
    host: &str,
) -> Sent {
    use lettre::message::MultiPart;
    use lettre::message::header::{HeaderName, HeaderValue};
    let (from, to): (Mailbox, Mailbox) = match (from.parse(), to.parse()) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) => {
            return Sent::Permanent {
                error: format!("invalid from address: {e}"),
                code: None,
            };
        }
        (_, Err(e)) => {
            return Sent::Permanent {
                error: format!("invalid address {to:?}: {e}"),
                code: None,
            };
        }
    };
    let mut b = Message::builder()
        .from(from)
        .to(to)
        .subject(mail.subject.clone())
        .raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str("Auto-Submitted"),
            "auto-generated".into(),
        ));
    if let Some(r) = reply_to.and_then(|r| r.parse::<Mailbox>().ok()) {
        b = b.reply_to(r);
    }
    if let Some(u) = &mail.unsubscribe {
        b = b
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe"),
                format!("<{u}>"),
            ))
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("List-Unsubscribe-Post"),
                "List-Unsubscribe=One-Click".into(),
            ));
    }
    if let Some(thread) = &mail.thread {
        let root = format!("<incident-{thread}@{host}>");
        b = b.in_reply_to(root.clone()).references(root);
    }
    let msg = match b.multipart(MultiPart::alternative_plain_html(
        mail.text.clone(),
        mail.html.clone(),
    )) {
        Ok(m) => m,
        Err(e) => {
            return Sent::Permanent {
                error: e.to_string(),
                code: None,
            };
        }
    };
    match t.send(msg).await {
        Ok(r) => Sent::Ok(Some(i32::from(u16::from(r.code())))),
        Err(e) if e.is_permanent() => Sent::Permanent {
            error: e.to_string(),
            code: e.status().map(|c| i32::from(u16::from(c))),
        },
        Err(e) => Sent::Transient {
            error: e.to_string(),
            code: e.status().map(|c| i32::from(u16::from(c))),
            retry_after_ms: None,
        },
    }
}
