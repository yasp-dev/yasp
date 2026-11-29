//! Domain registration expiry. The registry's own record is read over RDAP, found through
//! IANA's bootstrap file; registries without RDAP (.io, .me and others) are asked over WHOIS,
//! found through IANA's WHOIS referral. A subdomain is looked up at its registered domain.
//!
//! Expired is `down`; inside the warning window is `degraded`; a registry that publishes no
//! expiry date makes the run inconclusive, since nothing is known to be wrong.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yasp_model::{DomainCheck, ErrorKind, IpVersion, UnixMs};

use crate::attempt::Attempt;
use crate::net::{ResolveError, resolve};
use crate::policy::Policy;

const BOOTSTRAP: &str = "https://data.iana.org/rdap/dns.json";
const IANA_WHOIS: &str = "whois.iana.org";
const DAY_MS: i64 = 86_400_000;
/// How long the bootstrap file and WHOIS referrals are trusted.
const CACHE_FOR: Duration = Duration::from_secs(24 * 3600);

type Cache<V> = Mutex<Option<(Instant, V)>>;
/// TLD → (looked up at, WHOIS server if the TLD has one).
type Referrals = HashMap<String, (Instant, Option<String>)>;
static RDAP_BASES: Cache<HashMap<String, String>> = Mutex::new(None);
static WHOIS_SERVERS: Mutex<Option<Referrals>> = Mutex::new(None);

/// One attempt.
pub(crate) async fn attempt(c: &DomainCheck, timeout: Duration, policy: &Arc<Policy>) -> Attempt {
    let start = Instant::now();
    let Some(domain) = ascii_domain(&c.domain) else {
        return Attempt::fail(start.elapsed(), ErrorKind::Internal, "not a domain name");
    };
    let found = match lookup(&domain, timeout, policy).await {
        Ok(f) => f,
        // nothing is known about the domain when the registry can't be asked; only an
        // unregistered name or a policy refusal is a real failure
        Err((kind, msg)) => {
            let mut a = Attempt::fail(start.elapsed(), kind, msg);
            a.inconclusive = !matches!(kind, ErrorKind::DnsMismatch | ErrorKind::Blocked);
            return a;
        }
    };
    let elapsed = start.elapsed();
    let Some((registered, expires)) = found else {
        return Attempt::fail(
            elapsed,
            ErrorKind::Unsupported,
            format!("the registry for {domain} doesn't publish an expiry date"),
        );
    };
    judge(&registered, expires, now_ms(), c.warn_days, elapsed)
}

/// The verdict for a registration expiring at `expires`.
fn judge(domain: &str, expires: UnixMs, now: UnixMs, warn_days: u16, elapsed: Duration) -> Attempt {
    let date = ymd(expires);
    let days = (expires - now).div_euclid(DAY_MS);
    let mut a = if expires <= now {
        Attempt::fail(
            elapsed,
            ErrorKind::DomainExpiring,
            format!("{domain} expired on {date}"),
        )
    } else {
        let mut a = Attempt::pass(elapsed);
        if days < i64::from(warn_days) {
            let when = match days {
                0 => "today".to_owned(),
                1 => "in 1 day".to_owned(),
                d => format!("in {d} days"),
            };
            a.warning = Some((
                ErrorKind::DomainExpiring,
                format!("{domain} expires {when} ({date})"),
            ));
        }
        a
    };
    a.cert_expires_at = Some(expires);
    a
}

/// The registered domain and its expiry, or `None` when the registry publishes no date.
async fn lookup(
    domain: &str,
    timeout: Duration,
    policy: &Arc<Policy>,
) -> Result<Option<(String, UnixMs)>, (ErrorKind, String)> {
    let tld = domain.rsplit('.').next().unwrap_or(domain);
    let client =
        crate::guarded_client(Arc::clone(policy), timeout).map_err(|e| (ErrorKind::Internal, e))?;
    let candidates = candidates(domain);
    if let Some(base) = rdap_base(tld, &client, policy).await? {
        for name in &candidates {
            let url = format!("{}/domain/{name}", base.trim_end_matches('/'));
            crate::check_url(policy, &url).map_err(|e| (ErrorKind::Blocked, e))?;
            let res = client
                .get(&url)
                .header("accept", "application/rdap+json, application/json")
                .send()
                .await
                .map_err(|e| net_error(&e, "the registry"))?;
            if res.status() == reqwest::StatusCode::NOT_FOUND {
                continue;
            }
            if !res.status().is_success() {
                return Err((
                    ErrorKind::HttpStatus,
                    format!("the registry answered {} for {name}", res.status().as_u16()),
                ));
            }
            let v: Value = res.json().await.map_err(|_| {
                (
                    ErrorKind::BodyMismatch,
                    "the registry's answer isn't RDAP".to_owned(),
                )
            })?;
            return Ok(rdap_expiry(&v).map(|t| (name.clone(), t)));
        }
        return Err((ErrorKind::DnsMismatch, format!("{domain} isn't registered")));
    }
    let Some(server) = whois_server(tld, timeout, policy).await? else {
        return Err((
            ErrorKind::Unsupported,
            format!("the .{tld} registry offers neither RDAP nor WHOIS"),
        ));
    };
    for name in &candidates {
        let text = whois(&server, name, timeout, policy).await?;
        if let Some(t) = whois_expiry(&text) {
            return Ok(Some((name.clone(), t)));
        }
    }
    Ok(None)
}

fn net_error(e: &reqwest::Error, what: &str) -> (ErrorKind, String) {
    if e.is_timeout() {
        (ErrorKind::Timeout, format!("{what} didn't answer in time"))
    } else {
        (ErrorKind::Connect, format!("couldn't reach {what}: {e}"))
    }
}

/// The domain in lowercase ASCII (IDNs as punycode), without a trailing dot.
fn ascii_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.');
    let url = url::Url::parse(&format!("http://{d}/")).ok()?;
    match url.host()? {
        url::Host::Domain(h) if h.contains('.') => Some(h.to_owned()),
        _ => None,
    }
}

/// Names to try, longest first, down to two labels: `www.example.co.uk` tries
/// `www.example.co.uk`, `example.co.uk`, `co.uk`.
fn candidates(domain: &str) -> Vec<String> {
    let labels: Vec<&str> = domain.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .take(4)
        .collect()
}

async fn rdap_base(
    tld: &str,
    client: &reqwest::Client,
    policy: &Arc<Policy>,
) -> Result<Option<String>, (ErrorKind, String)> {
    let cached = RDAP_BASES.lock().ok().and_then(|g| {
        g.as_ref()
            .filter(|(at, _)| at.elapsed() < CACHE_FOR)
            .map(|(_, m)| m.get(tld).cloned())
    });
    if let Some(hit) = cached {
        return Ok(hit);
    }
    crate::check_url(policy, BOOTSTRAP).map_err(|e| (ErrorKind::Blocked, e))?;
    let v: Value = client
        .get(BOOTSTRAP)
        .send()
        .await
        .map_err(|e| net_error(&e, "IANA's RDAP directory"))?
        .json()
        .await
        .map_err(|_| {
            (
                ErrorKind::BodyMismatch,
                "IANA's RDAP directory isn't JSON".to_owned(),
            )
        })?;
    let map = bootstrap_map(&v);
    let hit = map.get(tld).cloned();
    if let Ok(mut g) = RDAP_BASES.lock() {
        *g = Some((Instant::now(), map));
    }
    Ok(hit)
}

/// TLD → RDAP base URL (preferring HTTPS) from IANA's bootstrap file.
fn bootstrap_map(v: &Value) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for svc in v["services"].as_array().into_iter().flatten() {
        let urls: Vec<&str> = svc[1]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let Some(url) = urls
            .iter()
            .find(|u| u.starts_with("https://"))
            .or_else(|| urls.first())
        else {
            continue;
        };
        for tld in svc[0]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            map.insert(tld.to_ascii_lowercase(), (*url).to_owned());
        }
    }
    map
}

/// The `expiration` event of an RDAP domain object.
fn rdap_expiry(v: &Value) -> Option<UnixMs> {
    v["events"]
        .as_array()?
        .iter()
        .find(|e| e["eventAction"].as_str() == Some("expiration"))
        .and_then(|e| e["eventDate"].as_str())
        .and_then(parse_date)
}

async fn whois_server(
    tld: &str,
    timeout: Duration,
    policy: &Policy,
) -> Result<Option<String>, (ErrorKind, String)> {
    let cached = WHOIS_SERVERS.lock().ok().and_then(|g| {
        g.as_ref()
            .and_then(|m| m.get(tld))
            .filter(|(at, _)| at.elapsed() < CACHE_FOR)
            .map(|(_, s)| s.clone())
    });
    if let Some(hit) = cached {
        return Ok(hit);
    }
    let text = whois(IANA_WHOIS, tld, timeout, policy).await?;
    let server = text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("whois") || k.trim().eq_ignore_ascii_case("refer"))
            .then(|| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    });
    if let Ok(mut g) = WHOIS_SERVERS.lock() {
        g.get_or_insert_with(HashMap::new)
            .insert(tld.to_owned(), (Instant::now(), server.clone()));
    }
    Ok(server)
}

/// One WHOIS query (RFC 3912), connecting under the network policy. Answers are capped at
/// 256 KiB.
async fn whois(
    server: &str,
    query: &str,
    timeout: Duration,
    policy: &Policy,
) -> Result<String, (ErrorKind, String)> {
    let run = async {
        let addrs = resolve(server, 43, IpVersion::Any, policy)
            .await
            .map_err(|e| match e {
                ResolveError::Dns(m) => (ErrorKind::Dns, m),
                ResolveError::Blocked(m) => (ErrorKind::Blocked, m),
            })?;
        let mut last = (ErrorKind::Connect, format!("{server}: no address"));
        for addr in addrs {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(mut s) => {
                    s.write_all(format!("{query}\r\n").as_bytes())
                        .await
                        .map_err(|e| (ErrorKind::Connect, format!("{server}: {e}")))?;
                    let mut buf = Vec::new();
                    s.take(256 * 1024)
                        .read_to_end(&mut buf)
                        .await
                        .map_err(|e| (ErrorKind::Connect, format!("{server}: {e}")))?;
                    return Ok(String::from_utf8_lossy(&buf).into_owned());
                }
                Err(e) => last = (ErrorKind::Connect, format!("{server}: {e}")),
            }
        }
        Err(last)
    };
    tokio::time::timeout(timeout, run)
        .await
        .unwrap_or_else(|_| {
            Err((
                ErrorKind::Timeout,
                format!("{server} didn't answer in time"),
            ))
        })
}

/// The expiry date in a WHOIS answer, from the labels registries commonly use.
fn whois_expiry(text: &str) -> Option<UnixMs> {
    const KEYS: &[&str] = &[
        "registry expiry date",
        "registrar registration expiration date",
        "expiration date",
        "expiry date",
        "expiration time",
        "expires on",
        "expire date",
        "expires",
        "expire",
        "paid-till",
        "renewal date",
    ];
    KEYS.iter().find_map(|key| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(key)
                .then(|| parse_date(v.trim()))
                .flatten()
        })
    })
}

/// Parses the date forms registries use: RFC 3339 (`2027-03-12T23:59:59Z`, offsets and
/// fractions allowed), `2027-03-12`, `2027.03.12`, `2027/03/12` and `12-Mar-2027`. Time of day
/// defaults to midnight UTC.
pub(crate) fn parse_date(s: &str) -> Option<UnixMs> {
    let s = s.trim();
    let num = |t: &str| t.parse::<i64>().ok();
    // the date ends where a time of day starts: `T`, `t` or a space followed by a digit
    let cut = s
        .char_indices()
        .find(|&(i, ch)| {
            matches!(ch, 'T' | 't' | ' ') && s[i + 1..].starts_with(|c: char| c.is_ascii_digit())
        })
        .map_or(s.len(), |(i, _)| i);
    let (date, rest) = s.split_at(cut);
    let parts: Vec<&str> = date.split(['-', '.', '/']).collect();
    let (y, m, d) = match parts.as_slice() {
        [y, m, d] if y.len() == 4 => (num(y)?, num(m)?, num(d)?),
        [d, mon, y] if y.len() == 4 => {
            const MONTHS: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            let m = MONTHS
                .iter()
                .position(|x| mon.to_ascii_lowercase().starts_with(x))
                .map(|i| i as i64 + 1)
                .or_else(|| num(mon))?;
            (num(y)?, m, num(d)?)
        }
        _ => return None,
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = days_from_civil(y, m, d) * 86_400;
    let rest = rest.trim_start_matches(['T', 't', ' ']);
    if rest.len() >= 5 && rest.as_bytes()[2] == b':' {
        let hms: Vec<i64> = rest
            .split(|ch: char| !ch.is_ascii_digit())
            .take(3)
            .filter_map(num)
            .collect();
        secs += hms.first().copied().unwrap_or(0) * 3600
            + hms.get(1).copied().unwrap_or(0) * 60
            + hms.get(2).copied().unwrap_or(0);
        // a numeric offset after the time: subtract it to get UTC
        let tail = &rest[8.min(rest.len())..];
        let tail = tail.trim_start_matches(|ch: char| ch == '.' || ch.is_ascii_digit());
        if let Some(sign) = tail.chars().next().filter(|c| *c == '+' || *c == '-') {
            let digits: String = tail[1..].chars().filter(char::is_ascii_digit).collect();
            if digits.len() >= 4 {
                let off = num(&digits[..2])? * 3600 + num(&digits[2..4])? * 60;
                secs += if sign == '+' { -off } else { off };
            }
        }
    }
    Some(secs * 1000)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` for a timestamp.
fn ymd(t: UnixMs) -> String {
    let z = t.div_euclid(DAY_MS) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn now_ms() -> UnixMs {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn dates_parse_in_registry_formats() {
        let base = parse_date("2028-10-09T00:00:00Z").unwrap();
        assert_eq!(base, 1_854_662_400_000);
        assert_eq!(parse_date("2028-10-09"), Some(base));
        assert_eq!(parse_date("2028.10.09"), Some(base));
        assert_eq!(parse_date("09-Oct-2028"), Some(base));
        assert_eq!(parse_date("2028-10-09T18:20:50Z"), Some(base + 66_050_000));
        assert_eq!(
            parse_date("2028-10-09T18:20:50.123Z"),
            Some(base + 66_050_000)
        );
        assert_eq!(
            parse_date("2028-10-09T20:20:50+02:00"),
            Some(base + 66_050_000),
            "offsets convert to UTC"
        );
        assert_eq!(parse_date("2028-13-01"), None);
        assert_eq!(parse_date("soon"), None);
        assert_eq!(ymd(base), "2028-10-09");
        assert_eq!(ymd(parse_date("2024-02-29").unwrap()), "2024-02-29");
    }

    #[test]
    fn rdap_and_whois_answers_yield_the_expiry() {
        let v = json!({"events": [
            {"eventAction": "registration", "eventDate": "2007-10-09T18:20:50Z"},
            {"eventAction": "expiration", "eventDate": "2028-10-09T18:20:50Z"},
        ]});
        assert_eq!(rdap_expiry(&v), parse_date("2028-10-09T18:20:50Z"));
        assert_eq!(rdap_expiry(&json!({"events": []})), None);
        let whois = "Domain Name: example.io\r\nUpdater: x\r\nRegistry Expiry Date: 2027-03-12T23:59:59Z\r\n";
        assert_eq!(whois_expiry(whois), parse_date("2027-03-12T23:59:59Z"));
        assert_eq!(whois_expiry("Domain: example.de\nStatus: connect\n"), None);
        let boot = json!({"services": [[["com", "net"], ["http://x/", "https://rdap.verisign.com/com/v1/"]]]});
        assert_eq!(
            bootstrap_map(&boot).get("net").map(String::as_str),
            Some("https://rdap.verisign.com/com/v1/")
        );
    }

    #[test]
    fn names_reduce_to_registered_domains() {
        assert_eq!(
            candidates("www.example.co.uk"),
            ["www.example.co.uk", "example.co.uk", "co.uk"]
        );
        assert_eq!(candidates("example.com"), ["example.com"]);
        assert_eq!(
            ascii_domain("Bücher.Example."),
            Some("xn--bcher-kva.example".into())
        );
        assert_eq!(ascii_domain("localhost"), None);
        assert_eq!(ascii_domain("10.0.0.1"), None);
    }

    #[test]
    fn verdicts_follow_the_warning_window() {
        let now = parse_date("2026-11-28").unwrap();
        let e = Duration::ZERO;
        let far = judge("a.com", now + 90 * DAY_MS, now, 30, e);
        assert!(far.ok && far.warning.is_none());
        assert_eq!(far.cert_expires_at, Some(now + 90 * DAY_MS));
        let near = judge("a.com", now + 10 * DAY_MS, now, 30, e);
        assert_eq!(
            near.warning,
            Some((
                ErrorKind::DomainExpiring,
                "a.com expires in 10 days (2026-12-08)".into()
            ))
        );
        let gone = judge("a.com", now - DAY_MS, now, 30, e);
        assert!(!gone.ok);
        assert_eq!(gone.message.as_deref(), Some("a.com expired on 2026-11-27"));
    }
}
