//! DNS checks: ask for one record type, fresh (no cache, no hosts file, no search domains),
//! through the system resolver or a given server. A custom server must be allowed by the
//! network policy; the system resolver is the probe's own configuration and always is.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::{Resolver, TokioResolver};
use yasp_model::{DnsCheck, ErrorKind};

use crate::attempt::Attempt;
use crate::policy::Policy;

/// `ip`, `ip:port` or `[v6]:port`, port 53 by default.
pub(crate) fn server_addr(s: &str) -> Option<SocketAddr> {
    s.parse::<SocketAddr>().ok().or_else(|| {
        s.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })
}

/// Compares answers loosely: case, trailing dots and TXT quotes don't matter.
fn norm(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Whether `expected` appears among `answers`, either whole or as the target of an MX/SRV
/// answer (`10 mx.example.com` matches `mx.example.com`).
pub(crate) fn matches(answers: &[String], expected: &str) -> bool {
    let e = norm(expected);
    answers.iter().any(|a| {
        let a = norm(a);
        a == e || a.rsplit(' ').next().is_some_and(|last| last == e)
    })
}

/// One DNS attempt.
pub(crate) async fn attempt(c: &DnsCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    let Ok(rtype) = c.record_type.to_string().parse::<RecordType>() else {
        return Attempt::fail(start.elapsed(), ErrorKind::Internal, "unknown record type");
    };
    let mut opts = ResolverOpts::default();
    opts.timeout = timeout;
    opts.attempts = 1;
    opts.cache_size = 0;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.ndots = 0;
    let builder = match &c.resolver {
        Some(server) => {
            let Some(addr) = server_addr(server) else {
                return Attempt::fail(
                    start.elapsed(),
                    ErrorKind::Internal,
                    format!("bad resolver address {server}"),
                );
            };
            if !policy.allows(None, addr.ip()) {
                return Attempt::fail(
                    start.elapsed(),
                    ErrorKind::Blocked,
                    format!(
                        "resolver {} is not allowed by this probe's network policy",
                        addr.ip()
                    ),
                );
            }
            let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
            for conn in &mut ns.connections {
                conn.port = addr.port();
            }
            Resolver::builder_with_config(
                ResolverConfig::from_name_servers(vec![ns]),
                TokioRuntimeProvider::default(),
            )
        }
        None => match TokioResolver::builder_tokio() {
            Ok(b) => b,
            Err(e) => {
                let mut a = Attempt::fail(
                    start.elapsed(),
                    ErrorKind::ProbeNetwork,
                    format!("no system DNS configuration: {e}"),
                );
                a.local = true;
                return a;
            }
        },
    };
    let resolver = match builder.with_options(opts).build() {
        Ok(r) => r,
        Err(e) => return Attempt::fail(start.elapsed(), ErrorKind::Internal, e.to_string()),
    };
    // absolute, so search domains never apply
    let name = if c.name.ends_with('.') {
        c.name.clone()
    } else {
        format!("{}.", c.name)
    };
    let lookup = match tokio::time::timeout(timeout, resolver.lookup(name.as_str(), rtype)).await {
        Err(_) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Timeout,
                format!("no answer for {} {rtype} in time", c.name),
            );
        }
        Ok(Err(e)) if e.is_no_records_found() => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Dns,
                format!("{} has no {rtype} records", c.name),
            );
        }
        Ok(Err(e)) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Dns,
                format!("{} {rtype}: {e}", c.name),
            );
        }
        Ok(Ok(l)) => l,
    };
    let answers: Vec<String> = lookup
        .answers()
        .iter()
        .filter(|r| r.record_type() == rtype)
        .map(|r| r.data.to_string())
        .collect();
    if answers.is_empty() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::Dns,
            format!("{} has no {rtype} records", c.name),
        );
    }
    let missing: Vec<&str> = c
        .expect
        .iter()
        .map(String::as_str)
        .filter(|e| !matches(&answers, e))
        .collect();
    if !missing.is_empty() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::DnsMismatch,
            format!(
                "expected {} in the {rtype} answer, got {}",
                missing.join(", "),
                answers.join(", ")
            ),
        );
    }
    Attempt::pass(start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        assert_eq!(
            server_addr("1.1.1.1"),
            Some("1.1.1.1:53".parse().unwrap_or_else(|_| unreachable!()))
        );
        assert_eq!(server_addr("9.9.9.9:5353").map(|a| a.port()), Some(5353));
        assert_eq!(
            server_addr("[2606:4700::1111]:53").map(|a| a.is_ipv6()),
            Some(true)
        );
        assert_eq!(server_addr("2606:4700::1111").map(|a| a.port()), Some(53));
        assert_eq!(server_addr("dns.google"), None);
    }

    #[test]
    fn answers_match_loosely() {
        let a = vec![
            "10 MX.Example.com.".to_owned(),
            "\"v=spf1 -all\"".to_owned(),
            "93.184.215.14".to_owned(),
        ];
        assert!(matches(&a, "mx.example.com"));
        assert!(matches(&a, "10 mx.example.com."));
        assert!(matches(&a, "v=spf1 -all"));
        assert!(matches(&a, "93.184.215.14"));
        assert!(!matches(&a, "93.184.215.1"));
        assert!(!matches(&a, "example.com"));
    }
}
