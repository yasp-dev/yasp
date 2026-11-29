//! TLS checks: connect, complete a verified handshake, and read the certificate's expiry.
//! Verification uses the operating system's trust store (plus an optional extra CA), the same
//! way HTTPS checks do. A certificate inside the warning window reports `degraded`; an
//! expired or untrusted one fails the handshake and reports `down`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::TlsConnector;
use yasp_model::{ErrorKind, TlsCheck};

use crate::attempt::{Attempt, classify_io};
use crate::net::{ResolveError, resolve_via};
use crate::policy::Policy;

fn config(c: &TlsCheck) -> Result<rustls::ClientConfig, String> {
    client_config(c.ca_pem.as_deref())
}

/// A verifying client config: the system trust store plus an optional extra CA.
pub(crate) fn client_config(ca_pem: Option<&str>) -> Result<rustls::ClientConfig, String> {
    crate::install_crypto_provider();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let extra: Vec<CertificateDer<'static>> = match ca_pem {
        None => Vec::new(),
        Some(pem) => CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("ca_pem: {e}"))?,
    };
    let verifier =
        rustls_platform_verifier::Verifier::new_with_extra_roots(extra, provider.clone())
            .map_err(|e| format!("trust store: {e}"))?;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

/// Maps a handshake error: certificate problems are `cert_invalid`, the rest `tls`.
pub(crate) fn handshake_error(
    elapsed: Duration,
    addr: std::net::SocketAddr,
    e: &std::io::Error,
) -> Attempt {
    let rustls_err = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>());
    match rustls_err {
        Some(rustls::Error::InvalidCertificate(ce)) => Attempt::fail(
            elapsed,
            ErrorKind::CertInvalid,
            format!("{addr}: certificate rejected: {ce}"),
        ),
        Some(other) => Attempt::fail(elapsed, ErrorKind::Tls, format!("{addr}: {other}")),
        None => {
            let (kind, local) = classify_io(e);
            let kind = if kind == ErrorKind::Connect {
                ErrorKind::Tls
            } else {
                kind
            };
            let mut a = Attempt::fail(elapsed, kind, format!("{addr}: TLS handshake failed: {e}"));
            a.local = local;
            a
        }
    }
}

/// One TLS attempt.
pub(crate) async fn attempt(c: &TlsCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    let name = c
        .sni
        .clone()
        .unwrap_or_else(|| c.host.trim_matches(['[', ']']).to_owned());
    let server_name = match ServerName::try_from(name) {
        Ok(n) => n,
        Err(e) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Internal,
                format!("server name: {e}"),
            );
        }
    };
    let connector = match config(c) {
        Ok(cfg) => TlsConnector::from(Arc::new(cfg)),
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e),
    };
    let addrs = match tokio::time::timeout(
        timeout,
        resolve_via(&c.host, c.port, c.ip_version, policy, c.resolver.as_deref()),
    )
    .await
    {
        Err(_) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Timeout,
                "timed out resolving the host",
            );
        }
        Ok(Err(ResolveError::Dns(m))) => return Attempt::fail(start.elapsed(), ErrorKind::Dns, m),
        Ok(Err(ResolveError::Blocked(m))) => {
            return Attempt::fail(start.elapsed(), ErrorKind::Blocked, m);
        }
        Ok(Ok(a)) => a,
    };
    let mut last = Attempt::fail(
        start.elapsed(),
        ErrorKind::Connect,
        "no address to connect to",
    );
    for addr in addrs {
        let Some(left) = timeout.checked_sub(start.elapsed()) else {
            return Attempt::fail(start.elapsed(), ErrorKind::Timeout, "timed out");
        };
        let handshake = async {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| (false, e))?;
            connector
                .connect(server_name.clone(), tcp)
                .await
                .map_err(|e| (true, e))
        };
        match tokio::time::timeout(left, handshake).await {
            Err(_) => {
                return Attempt::fail(
                    start.elapsed(),
                    ErrorKind::Timeout,
                    format!("{addr}: timed out"),
                );
            }
            Ok(Err((false, e))) => {
                let (kind, local) = classify_io(&e);
                last = Attempt::fail(start.elapsed(), kind, format!("{addr}: {e}"));
                last.local = local;
            }
            Ok(Err((true, e))) => return handshake_error(start.elapsed(), addr, &e),
            Ok(Ok(stream)) => {
                let expires = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .and_then(|leaf| crate::cert::not_after(leaf));
                let mut a = Attempt::pass(start.elapsed());
                a.cert_expires_at = expires;
                a.warning = crate::http::cert_warning(expires, c.warn_days, crate::now_ms());
                if expires.is_none() {
                    a.warning = Some((
                        ErrorKind::Tls,
                        "could not read the certificate's expiry".into(),
                    ));
                }
                return a;
            }
        }
    }
    last
}
