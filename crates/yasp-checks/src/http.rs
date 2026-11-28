//! HTTP(S) checks (plan §5, A17): a fresh connection and fresh DNS every run, the network
//! policy on every address and redirect hop, and no proxy (a proxy would resolve names
//! itself and bypass the policy).

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderName, HeaderValue};
use yasp_model::{ErrorKind, HttpCheck, HttpMethod};

use crate::attempt::{Attempt, classify};
use crate::net::{PolicyResolver, ResolveError};
use crate::policy::Policy;

/// How much of the body `body_contains` searches.
const BODY_LIMIT: usize = 64 * 1024;
/// Redirect hops followed.
const MAX_REDIRECTS: usize = 10;

fn method(m: HttpMethod) -> reqwest::Method {
    match m {
        HttpMethod::Get => reqwest::Method::GET,
        HttpMethod::Head => reqwest::Method::HEAD,
        HttpMethod::Post => reqwest::Method::POST,
        HttpMethod::Put => reqwest::Method::PUT,
        HttpMethod::Patch => reqwest::Method::PATCH,
        HttpMethod::Delete => reqwest::Method::DELETE,
        HttpMethod::Options => reqwest::Method::OPTIONS,
    }
}

fn client(
    c: &HttpCheck,
    timeout: Duration,
    policy: &Arc<Policy>,
) -> Result<reqwest::Client, String> {
    crate::install_crypto_provider();
    let redirect_policy = {
        let policy = Arc::clone(policy);
        let follow = c.follow_redirects;
        reqwest::redirect::Policy::custom(move |attempt| {
            if !follow {
                return attempt.stop();
            }
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error(format!("more than {MAX_REDIRECTS} redirects"));
            }
            let url = attempt.url().clone();
            if !matches!(url.scheme(), "http" | "https") {
                return attempt.error(format!("redirect to a non-HTTP URL ({})", url.scheme()));
            }
            let ip = match url.host() {
                Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
                _ => None, // names go through the policy resolver
            };
            if let Some(ip) = ip
                && !policy.allows(None, ip)
            {
                return attempt.error(ResolveError::Blocked(format!(
                    "redirect to {ip}, which this probe's network policy does not allow"
                )));
            }
            attempt.follow()
        })
    };
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(redirect_policy)
        .dns_resolver(Arc::new(PolicyResolver {
            policy: Arc::clone(policy),
            version: c.ip_version,
        }))
        .tls_info(true)
        .user_agent(concat!("yasp-probe/", env!("CARGO_PKG_VERSION")));
    if c.tls_skip_verify {
        b = b.tls_danger_accept_invalid_certs(true);
    }
    if let Some(pem) = &c.ca_pem {
        let cert =
            reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|e| format!("ca_pem: {e}"))?;
        b = b.tls_certs_merge([cert]);
    }
    b.build().map_err(|e| e.to_string())
}

/// One HTTP attempt.
pub(crate) async fn attempt(c: &HttpCheck, timeout: Duration, policy: &Arc<Policy>) -> Attempt {
    let start = Instant::now();
    if c.resolver.is_some() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Unsupported,
            "custom DNS resolvers are not supported by this probe version",
        );
    }
    let url = match reqwest::Url::parse(&c.url) {
        Ok(u) => u,
        Err(e) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Internal,
                format!("bad URL: {e}"),
            );
        }
    };
    // IP literals skip DNS, so the resolver can't see them: check here.
    let literal = match url.host() {
        Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
        _ => None,
    };
    if let Some(ip) = literal
        && !policy.allows(None, ip)
    {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Blocked,
            format!("{ip} is not allowed by this probe's network policy"),
        );
    }
    let client = match client(c, timeout, policy) {
        Ok(cl) => cl,
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e),
    };
    let mut req = client.request(method(c.method), url);
    for h in &c.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::try_from(h.name.as_str()),
            HeaderValue::try_from(h.value.as_str()),
        ) else {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Internal,
                format!("invalid header {}", h.name),
            );
        };
        req = req.header(name, value);
    }
    if let Some(body) = &c.body {
        req = req.body(body.clone());
    }

    let mut res = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let (kind, msg, local) = classify(&e, e.is_timeout());
            let mut a = Attempt::fail(start.elapsed(), kind, msg);
            a.local = local;
            return a;
        }
    };
    let status = res.status().as_u16();
    let cert_expires_at = res
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|i| i.peer_certificate())
        .and_then(crate::cert::not_after);
    if !c.expect_status.contains(status) {
        let mut a = Attempt::fail(
            start.elapsed(),
            ErrorKind::HttpStatus,
            format!("HTTP {status}, expected {}", c.expect_status),
        );
        a.http_status = Some(status);
        return a;
    }
    if let Some(needle) = &c.body_contains {
        let mut body: Vec<u8> = Vec::new();
        loop {
            match res.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend_from_slice(&chunk);
                    if body.len() >= BODY_LIMIT {
                        body.truncate(BODY_LIMIT);
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let (kind, msg, local) = classify(&e, e.is_timeout());
                    let mut a =
                        Attempt::fail(start.elapsed(), kind, format!("reading the body: {msg}"));
                    a.http_status = Some(status);
                    a.local = local;
                    return a;
                }
            }
        }
        if !String::from_utf8_lossy(&body).contains(needle.as_str()) {
            let mut a = Attempt::fail(
                start.elapsed(),
                ErrorKind::BodyMismatch,
                format!(
                    "the first {} KiB of the body don't contain the expected text",
                    BODY_LIMIT / 1024
                ),
            );
            a.http_status = Some(status);
            return a;
        }
    }
    let mut a = Attempt::pass(start.elapsed());
    a.http_status = Some(status);
    a.cert_expires_at = cert_expires_at;
    a.warning = cert_warning(cert_expires_at, c.cert_warn_days, crate::now_ms());
    a
}

/// The `degraded` reason for a certificate inside its warning window.
pub(crate) fn cert_warning(
    expires: Option<yasp_model::UnixMs>,
    warn_days: u16,
    now: yasp_model::UnixMs,
) -> Option<(ErrorKind, String)> {
    let days = crate::cert::days_left(expires?, now);
    (warn_days > 0 && days < i64::from(warn_days)).then(|| {
        let when = match days {
            ..=-1 => "has expired".to_owned(),
            0 => "expires within a day".to_owned(),
            1 => "expires in 1 day".to_owned(),
            d => format!("expires in {d} days"),
        };
        (
            ErrorKind::CertExpiring,
            format!("the certificate {when} (warning below {warn_days} days)"),
        )
    })
}
