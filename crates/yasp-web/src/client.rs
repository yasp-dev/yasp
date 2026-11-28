//! Who is asking: the client address (behind trusted proxies) and a small in-memory rate
//! limiter for public forms (plan §9.7). Limits are per process, which is enough with one
//! active instance.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};

use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use ipnet::IpNet;

/// The client address: the TCP peer, or, when the peer is a trusted proxy, the right-most
/// untrusted address in `X-Forwarded-For`.
#[must_use]
pub fn ip(headers: &HeaderMap, ext: &Extensions, trusted: &[IpNet]) -> Option<IpAddr> {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    match peer {
        Some(p) if is_trusted(&p) => {
            let chain: Vec<IpAddr> = headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .filter_map(|s| s.trim().parse().ok())
                .collect();
            Some(
                chain
                    .into_iter()
                    .rev()
                    .find(|ip| !is_trusted(ip))
                    .unwrap_or(p),
            )
        }
        other => other,
    }
}

static HITS: LazyLock<Mutex<HashMap<String, Vec<i64>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Counts a hit for `key`; `false` once more than `max` hits fall within `window_ms`.
pub fn allow(key: &str, max: usize, window_ms: i64, now: i64) -> bool {
    let Ok(mut map) = HITS.lock() else {
        return true;
    };
    if map.len() > 50_000 {
        map.retain(|_, v| v.last().is_some_and(|t| now - t < 3_600_000));
    }
    let hits = map.entry(key.to_owned()).or_default();
    hits.retain(|t| now - t < window_ms);
    if hits.len() >= max {
        return false;
    }
    hits.push(now);
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_proxies() {
        let k = format!("test-{}", uuid::Uuid::now_v7());
        assert!((0..3).all(|_| allow(&k, 3, 1000, 10)));
        assert!(!allow(&k, 3, 1000, 20));
        assert!(allow(&k, 3, 1000, 1011), "the window slides");

        let mut ext = Extensions::new();
        ext.insert(ConnectInfo::<SocketAddr>("10.0.0.2:5000".parse().unwrap()));
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.7, 10.0.0.9".parse().unwrap());
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(
            ip(&h, &ext, &trusted),
            Some("198.51.100.7".parse().unwrap())
        );
        assert_eq!(
            ip(&h, &ext, &[]),
            Some("10.0.0.2".parse().unwrap()),
            "untrusted peers can't spoof"
        );
    }
}
