//! SMTP checks: the server's greeting, `EHLO`, and with TLS (STARTTLS, or implicit on port
//! 465) a verified handshake and the certificate's expiry. No mail is sent; the check ends
//! with `QUIT`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
use tokio_rustls::TlsConnector;
use yasp_model::{ErrorKind, SmtpCheck, SmtpTls};

use crate::attempt::Attempt;
use crate::policy::Policy;

/// Reads one (possibly multi-line) reply: its code and text.
async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut BufStream<S>,
) -> std::io::Result<(u16, Vec<String>)> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if s.read_line(&mut line).await? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the server closed the connection",
            ));
        }
        let line = line.trim_end().to_owned();
        let code = line
            .get(..3)
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("not an SMTP reply: {line:?}"),
                )
            })?;
        let last = line.as_bytes().get(3) != Some(&b'-');
        lines.push(line.get(4..).unwrap_or("").to_owned());
        if last || lines.len() > 100 {
            return Ok((code, lines));
        }
    }
}

async fn command<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut BufStream<S>,
    cmd: &str,
) -> std::io::Result<(u16, Vec<String>)> {
    s.write_all(format!("{cmd}\r\n").as_bytes()).await?;
    s.flush().await?;
    reply(s).await
}

/// Greeting, EHLO, QUIT on an established stream. Returns the EHLO extensions.
async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut BufStream<S>,
    greet: bool,
) -> Result<Vec<String>, (ErrorKind, String)> {
    let io = |e: std::io::Error| (ErrorKind::Protocol, e.to_string());
    if greet {
        let (code, text) = reply(s).await.map_err(io)?;
        if code != 220 {
            return Err((
                ErrorKind::Protocol,
                format!("the server greeted with {code} {}", text.join(" ")),
            ));
        }
    }
    let (code, ext) = command(s, "EHLO yasp-probe").await.map_err(io)?;
    if code != 250 {
        return Err((
            ErrorKind::Protocol,
            format!("EHLO answered {code} {}", ext.join(" ")),
        ));
    }
    Ok(ext)
}

/// One SMTP attempt.
pub(crate) async fn attempt(c: &SmtpCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    let (tcp, addr) = match crate::tcp::connect(
        &c.host,
        c.port,
        c.ip_version,
        c.resolver.as_deref(),
        policy,
        timeout,
        start,
    )
    .await
    {
        Ok(x) => x,
        Err(a) => return a,
    };
    let left = timeout.saturating_sub(start.elapsed());
    match tokio::time::timeout(left, session(c, tcp, addr, start)).await {
        Ok(a) => a,
        Err(_) => Attempt::fail(
            start.elapsed(),
            ErrorKind::Timeout,
            format!("{addr}: no answer in time"),
        ),
    }
}

async fn session(
    c: &SmtpCheck,
    tcp: tokio::net::TcpStream,
    addr: std::net::SocketAddr,
    start: Instant,
) -> Attempt {
    let fail = |kind, msg: String| Attempt::fail(start.elapsed(), kind, format!("{addr}: {msg}"));
    let tls = || -> Result<(TlsConnector, ServerName<'static>), String> {
        let cfg = crate::tls::client_config(None)?;
        let name = ServerName::try_from(c.host.trim_matches(['[', ']']).to_owned())
            .map_err(|e| format!("server name: {e}"))?;
        Ok((TlsConnector::from(Arc::new(cfg)), name))
    };
    let finish = |expires: Option<yasp_model::UnixMs>| {
        let mut a = Attempt::pass(start.elapsed());
        if c.tls != SmtpTls::None {
            a.cert_expires_at = expires;
            a.warning = crate::http::cert_warning(expires, c.warn_days, crate::now_ms());
        }
        a
    };
    match c.tls {
        SmtpTls::Implicit => {
            let (conn, name) = match tls() {
                Ok(x) => x,
                Err(e) => return fail(ErrorKind::Internal, e),
            };
            let stream = match conn.connect(name, tcp).await {
                Ok(s) => s,
                Err(e) => return crate::tls::handshake_error(start.elapsed(), addr, &e),
            };
            let expires = leaf_expiry(stream.get_ref().1.peer_certificates());
            let mut s = BufStream::new(stream);
            if let Err((k, m)) = converse(&mut s, true).await {
                return fail(k, m);
            }
            let _ = command(&mut s, "QUIT").await;
            finish(expires)
        }
        SmtpTls::None | SmtpTls::Starttls => {
            let mut s = BufStream::new(tcp);
            let ext = match converse(&mut s, true).await {
                Ok(e) => e,
                Err((k, m)) => return fail(k, m),
            };
            if c.tls == SmtpTls::None {
                let _ = command(&mut s, "QUIT").await;
                return finish(None);
            }
            if !ext.iter().any(|e| e.eq_ignore_ascii_case("STARTTLS")) {
                return fail(ErrorKind::Tls, "the server doesn't offer STARTTLS".into());
            }
            match command(&mut s, "STARTTLS").await {
                Ok((220, _)) => {}
                Ok((code, t)) => {
                    return fail(
                        ErrorKind::Tls,
                        format!("STARTTLS answered {code} {}", t.join(" ")),
                    );
                }
                Err(e) => return fail(ErrorKind::Protocol, e.to_string()),
            }
            let (conn, name) = match tls() {
                Ok(x) => x,
                Err(e) => return fail(ErrorKind::Internal, e),
            };
            let stream = match conn.connect(name, s.into_inner()).await {
                Ok(s) => s,
                Err(e) => return crate::tls::handshake_error(start.elapsed(), addr, &e),
            };
            let expires = leaf_expiry(stream.get_ref().1.peer_certificates());
            let mut s = BufStream::new(stream);
            if let Err((k, m)) = converse(&mut s, false).await {
                return fail(k, m);
            }
            let _ = command(&mut s, "QUIT").await;
            finish(expires)
        }
    }
}

fn leaf_expiry(
    certs: Option<&[rustls::pki_types::CertificateDer<'_>]>,
) -> Option<yasp_model::UnixMs> {
    certs
        .and_then(|c| c.first())
        .and_then(|leaf| crate::cert::not_after(leaf))
}
