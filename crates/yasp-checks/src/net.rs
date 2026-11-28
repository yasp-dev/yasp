//! Name resolution under the network policy, for HTTP (as a reqwest resolver) and TCP.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use yasp_model::IpVersion;

use crate::policy::Policy;

/// Why a destination couldn't be used.
#[derive(Debug)]
pub(crate) enum ResolveError {
    /// DNS lookup failed or returned nothing.
    Dns(String),
    /// Every address was refused by the policy (or filtered by IP version).
    Blocked(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dns(m) | Self::Blocked(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Resolves `host` with the system resolver (fresh every call: nothing is cached here) and
/// keeps the addresses the policy and IP version allow.
pub(crate) async fn resolve(
    host: &str,
    port: u16,
    version: IpVersion,
    policy: &Policy,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    let all: Vec<SocketAddr> = match literal {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| ResolveError::Dns(format!("could not resolve {host}: {e}")))?
            .collect(),
    };
    if all.is_empty() {
        return Err(ResolveError::Dns(format!("{host} has no addresses")));
    }
    let name = literal.is_none().then_some(host);
    let fitting: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| match version {
            IpVersion::Any => true,
            IpVersion::V4 => a.is_ipv4(),
            IpVersion::V6 => a.is_ipv6(),
        })
        .collect();
    if fitting.is_empty() {
        return Err(ResolveError::Dns(format!(
            "{host} has no {version} address"
        )));
    }
    let allowed: Vec<SocketAddr> = fitting
        .iter()
        .copied()
        .filter(|a| policy.allows(name, a.ip()))
        .collect();
    if allowed.is_empty() {
        let shown = fitting
            .iter()
            .map(|a| a.ip().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ResolveError::Blocked(format!(
            "{host} resolves to {shown}, which this probe's network policy does not allow"
        )));
    }
    Ok(allowed)
}

/// reqwest resolver that applies [`resolve`] to every connection, including redirects.
#[derive(Clone, Debug)]
pub(crate) struct PolicyResolver {
    pub(crate) policy: Arc<Policy>,
    pub(crate) version: IpVersion,
}

impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let this = self.clone();
        Box::pin(async move {
            let addrs = resolve(name.as_str(), 0, this.version, &this.policy).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
