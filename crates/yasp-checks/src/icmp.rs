//! ICMP echo checks. They use an unprivileged ping socket (Linux allows one when the process's
//! group is inside `net.ipv4.ping_group_range`, which Docker sets by default) and fall back to
//! a raw socket (needs `CAP_NET_RAW`). The run passes if any echo is answered; lost packets
//! make it `degraded`. The reported duration is the average round trip.

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};
use yasp_model::{ErrorKind, IcmpCheck};

use crate::attempt::Attempt;
use crate::net::{ResolveError, resolve_via};
use crate::policy::Policy;

/// Gap between echo requests in one attempt.
const GAP: Duration = Duration::from_millis(100);

static IDENT: AtomicU16 = AtomicU16::new(0);

fn client(kind: ICMP) -> std::io::Result<Client> {
    Client::new(&Config::builder().kind(kind).build())
}

/// Whether this process can open a ping socket. Outside a tokio runtime it can't tell and
/// says no.
pub(crate) fn available() -> bool {
    tokio::runtime::Handle::try_current().is_ok() && client(ICMP::V4).is_ok()
}

/// One ICMP attempt: `count` echo requests to the first allowed address.
pub(crate) async fn attempt(c: &IcmpCheck, timeout: Duration, policy: &Policy) -> Attempt {
    let start = Instant::now();
    let ip = match tokio::time::timeout(
        timeout,
        resolve_via(&c.host, 0, c.ip_version, policy, c.resolver.as_deref()),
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
        Ok(Ok(addrs)) => match addrs.first() {
            Some(a) => a.ip(),
            None => return Attempt::fail(start.elapsed(), ErrorKind::Dns, "no address to ping"),
        },
    };
    let client = match client(if ip.is_ipv4() { ICMP::V4 } else { ICMP::V6 }) {
        Ok(cl) => cl,
        Err(e) => {
            return Attempt::fail(
                start.elapsed(),
                ErrorKind::Unsupported,
                format!(
                    "this probe can't send pings ({e}); allow its group in net.ipv4.ping_group_range or grant CAP_NET_RAW"
                ),
            );
        }
    };
    let count = c.count.max(1);
    let per = (timeout / u32::from(count)).max(Duration::from_millis(200));
    let mut pinger = client
        .pinger(ip, PingIdentifier(IDENT.fetch_add(1, Ordering::Relaxed)))
        .await;
    pinger.timeout(per);
    let mut rtts = Vec::new();
    for seq in 0..u16::from(count) {
        if seq > 0 {
            tokio::time::sleep(GAP).await;
        }
        if let Ok((_, rtt)) = pinger.ping(PingSequence(seq), &[0u8; 16]).await {
            rtts.push(rtt);
        }
    }
    let lost = usize::from(count) - rtts.len();
    if rtts.is_empty() {
        return Attempt::fail(
            start.elapsed(),
            ErrorKind::PacketLoss,
            format!("no reply from {ip} to {count} echo requests"),
        );
    }
    let avg = rtts.iter().sum::<Duration>() / u32::try_from(rtts.len()).unwrap_or(1);
    let mut a = Attempt::pass(avg);
    if lost > 0 {
        a.warning = Some((
            ErrorKind::PacketLoss,
            format!("{lost} of {count} echo requests to {ip} got no reply"),
        ));
    }
    a
}
