//! Outbound network policy (plan §9.6), enforced at connect time.
//!
//! By default checks may not reach loopback, private, link-local (cloud metadata), CGNAT,
//! unique-local, multicast, documentation or unspecified addresses. Admins open exceptions
//! per probe with CIDRs or host names. The policy filters every resolved address, IP
//! literals and every redirect hop, so neither DNS rebinding nor a redirect can reach a
//! forbidden address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use yasp_proto::NetworkPolicy;

/// A compiled [`NetworkPolicy`].
#[derive(Clone, Debug)]
pub struct Policy {
    deny_private: bool,
    allow_nets: Vec<IpNet>,
    allow_hosts: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::from(&NetworkPolicy::default())
    }
}

impl From<&NetworkPolicy> for Policy {
    fn from(p: &NetworkPolicy) -> Self {
        let mut allow_nets = Vec::new();
        let mut allow_hosts = Vec::new();
        for entry in &p.allow {
            let e = entry.trim();
            if let Ok(net) = e.parse::<IpNet>() {
                allow_nets.push(net);
            } else if let Ok(ip) = e.parse::<IpAddr>() {
                allow_nets.push(IpNet::from(ip));
            } else if !e.is_empty() {
                allow_hosts.push(e.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        Self {
            deny_private: p.deny_private,
            allow_nets,
            allow_hosts,
        }
    }
}

impl Policy {
    /// A policy that allows everything (the center's own canaries, tests).
    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            deny_private: false,
            allow_nets: Vec::new(),
            allow_hosts: Vec::new(),
        }
    }

    /// Whether `ip`, reached via `host` (the name in the URL, if any), may be contacted.
    #[must_use]
    pub fn allows(&self, host: Option<&str>, ip: IpAddr) -> bool {
        if !self.deny_private || !is_restricted(ip) {
            return true;
        }
        let ip = canonical(ip);
        if self.allow_nets.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        host.is_some_and(|h| {
            let h = h.trim_end_matches('.').to_ascii_lowercase();
            self.allow_hosts.contains(&h)
        })
    }
}

/// IPv4-mapped and NAT64 IPv6 addresses are judged by the IPv4 address inside them.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                    let [a, b] = s[6].to_be_bytes();
                    let [c, d] = s[7].to_be_bytes();
                    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
                } else {
                    ip
                }
            }
        },
        v4 => v4,
    }
}

/// Addresses checks must not reach unless explicitly allowed.
#[must_use]
pub fn is_restricted(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => is_restricted_v4(v4),
        IpAddr::V6(v6) => is_restricted_v6(v6),
    }
}

fn is_restricted_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_unspecified()          // 0.0.0.0
        || a == 0                // 0.0.0.0/8 "this network"
        || ip.is_loopback()      // 127/8
        || ip.is_private()       // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()    // 169.254/16, incl. cloud metadata
        || (a == 100 && (64..128).contains(&b)) // 100.64/10 CGNAT
        || (a == 192 && b == 0 && c == 0)       // 192.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)       // TEST-NET-1
        || (a == 198 && (18..20).contains(&b))  // 198.18/15 benchmarking
        || (a == 198 && b == 51 && c == 100)    // TEST-NET-2
        || (a == 203 && b == 0 && c == 113)     // TEST-NET-3
        || ip.is_multicast()     // 224/4
        || a >= 240 // 240/4 reserved, broadcast
}

fn is_restricted_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        || (s[0] & 0xff00) == 0xff00 // ff00::/8 multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // 100::/64 discard
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn restricted_ranges() {
        for r in [
            "0.0.0.0",
            "0.1.2.3",
            "10.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.8",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(is_restricted(ip(r)), "{r}");
        }
        for ok in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.32.0.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_restricted(ip(ok)), "{ok}");
        }
    }

    #[test]
    fn exceptions() {
        let p = Policy::from(&NetworkPolicy {
            deny_private: true,
            allow: vec![
                "10.1.0.0/16".into(),
                "192.168.1.5".into(),
                "Intranet.Example.".into(),
                "".into(),
            ],
        });
        assert!(p.allows(None, ip("10.1.2.3")));
        assert!(!p.allows(None, ip("10.2.0.1")));
        assert!(p.allows(None, ip("192.168.1.5")));
        assert!(!p.allows(None, ip("192.168.1.6")));
        assert!(
            p.allows(Some("intranet.example"), ip("10.9.9.9")),
            "host exception"
        );
        assert!(!p.allows(Some("other.example"), ip("10.9.9.9")));
        assert!(
            p.allows(Some("anything"), ip("1.1.1.1")),
            "public is always fine"
        );
        assert!(Policy::allow_all().allows(None, ip("127.0.0.1")));
        assert!(
            !Policy::default().allows(None, ip("127.0.0.1")),
            "deny_private by default"
        );
    }
}
