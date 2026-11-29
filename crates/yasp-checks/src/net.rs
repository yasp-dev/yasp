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

/// Names that only resolve inside a private network or on one machine: a hint for the error
/// when a probe outside it can't find them.
pub(crate) fn private_name_hint(host: &str) -> Option<&'static str> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let private = !h.contains('.')
        || [
            ".netbird.cloud",
            ".netbird.selfhosted",
            ".ts.net",
            ".internal",
            ".local",
            ".lan",
            ".home.arpa",
            ".corp",
            ".intranet",
            ".zt",
        ]
        .iter()
        .any(|s| h.ends_with(s));
    private.then_some(
        "this looks like a private-network name (NetBird, Tailscale, a VPN or a LAN): run the \
         monitor from a probe inside that network, or set the monitor's DNS server to that \
         network's resolver",
    )
}

/// Looks `host` up through one DNS server instead of the system resolver (a private
/// network's resolver, e.g. NetBird's or Tailscale's), A and AAAA, uncached.
async fn lookup_via(
    host: &str,
    port: u16,
    server: &str,
    policy: &Policy,
) -> Result<Vec<SocketAddr>, ResolveError> {
    use hickory_resolver::Resolver;
    use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    let Some(addr) = crate::dns::server_addr(server) else {
        return Err(ResolveError::Dns(format!(
            "bad DNS server address {server}"
        )));
    };
    if !policy.allows(None, addr.ip()) {
        return Err(ResolveError::Blocked(format!(
            "DNS server {} is not allowed by this probe's network policy",
            addr.ip()
        )));
    }
    let mut ns = NameServerConfig::udp_and_tcp(addr.ip());
    for conn in &mut ns.connections {
        conn.port = addr.port();
    }
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.attempts = 2;
    opts.use_hosts_file = ResolveHosts::Never;
    let resolver = Resolver::builder_with_config(
        ResolverConfig::from_name_servers(vec![ns]),
        TokioRuntimeProvider::default(),
    )
    .with_options(opts)
    .build()
    .map_err(|e| ResolveError::Dns(e.to_string()))?;
    let lookup = resolver.lookup_ip(host).await.map_err(|e| {
        ResolveError::Dns(format!("could not resolve {host} through {}: {e}", addr))
    })?;
    Ok(lookup.iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

/// Resolves `host` with the system resolver (fresh every call: nothing is cached here) and
/// keeps the addresses the policy and IP version allow.
pub(crate) async fn resolve(
    host: &str,
    port: u16,
    version: IpVersion,
    policy: &Policy,
) -> Result<Vec<SocketAddr>, ResolveError> {
    resolve_via(host, port, version, policy, None).await
}

/// As [`resolve`], through `server` when one is given.
pub(crate) async fn resolve_via(
    host: &str,
    port: u16,
    version: IpVersion,
    policy: &Policy,
    server: Option<&str>,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let literal = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    let all: Vec<SocketAddr> = match (literal, server) {
        (Some(ip), _) => vec![SocketAddr::new(ip, port)],
        (None, Some(server)) => lookup_via(host, port, server, policy).await?,
        (None, None) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| {
                let hint = private_name_hint(host)
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                ResolveError::Dns(format!("could not resolve {host}: {e}{hint}"))
            })?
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
        let cgnat = fitting.iter().any(|a| match a.ip() {
            IpAddr::V4(v4) => v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]),
            IpAddr::V6(_) => false,
        });
        let hint = if cgnat {
            " (100.64.0.0/10 is where NetBird and Tailscale put their peers: add it to the \
             probe's network allowlist under Probes)"
        } else {
            " (add the address or network to the probe's network allowlist under Probes)"
        };
        return Err(ResolveError::Blocked(format!(
            "{host} resolves to {shown}, which this probe's network policy does not allow{hint}"
        )));
    }
    Ok(allowed)
}

/// reqwest resolver that applies [`resolve`] to every connection, including redirects.
#[derive(Clone, Debug)]
pub(crate) struct PolicyResolver {
    pub(crate) policy: Arc<Policy>,
    pub(crate) version: IpVersion,
    /// A DNS server to ask instead of the system resolver.
    pub(crate) server: Option<String>,
}

impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let this = self.clone();
        Box::pin(async move {
            let addrs = resolve_via(
                name.as_str(),
                0,
                this.version,
                &this.policy,
                this.server.as_deref(),
            )
            .await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
