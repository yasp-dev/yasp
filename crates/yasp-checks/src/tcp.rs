//! TCP connect checks.

use std::time::{Duration, Instant};

use yasp_model::{ErrorKind, TcpCheck};

use crate::attempt::{Attempt, classify_io};
use crate::net::{ResolveError, resolve};
use crate::policy::Policy;

/// One TCP attempt: resolve under the policy, then try each address until one connects.
pub(crate) async fn attempt(c: &TcpCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    if c.resolver.is_some() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Unsupported,
            "custom DNS resolvers are not supported by this probe version",
        );
    }
    let resolved =
        tokio::time::timeout(timeout, resolve(&c.host, c.port, c.ip_version, policy)).await;
    let addrs = match resolved {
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
            return Attempt::fail(start.elapsed(), ErrorKind::Timeout, "timed out connecting");
        };
        match tokio::time::timeout(left, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => return Attempt::pass(start.elapsed()),
            Ok(Err(e)) => {
                let (kind, local) = classify_io(&e);
                last = Attempt::fail(start.elapsed(), kind, format!("{addr}: {e}"));
                last.local = local;
            }
            Err(_) => {
                return Attempt::fail(
                    start.elapsed(),
                    ErrorKind::Timeout,
                    format!("{addr}: timed out connecting"),
                );
            }
        }
    }
    last
}

/// Whether any canary accepts a TCP connection within `timeout`, probing them concurrently.
/// Canaries are the center and a public anycast address: if none answers, the probe's own
/// network is broken.
pub(crate) async fn any_canary_reachable(
    canaries: &[yasp_proto::Canary],
    timeout: Duration,
) -> bool {
    let mut set = tokio::task::JoinSet::new();
    for c in canaries {
        let check = TcpCheck {
            host: c.host.clone(),
            port: c.port,
            ip_version: yasp_model::IpVersion::Any,
            resolver: None,
        };
        set.spawn(async move { attempt(&check, timeout, &Policy::allow_all()).await.ok });
    }
    while let Some(res) = set.join_next().await {
        if res.unwrap_or(false) {
            return true;
        }
    }
    false
}
