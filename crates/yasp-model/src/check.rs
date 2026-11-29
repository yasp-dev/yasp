//! Check specs: what a probe runs for each monitor kind. The same types are stored in
//! `monitors.spec_json` and sent to probes in assignments.
//!
//! Unknown fields are ignored on input. That lets a newer center add optional fields
//! without breaking older probes (protocol rule: additions are optional fields only).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::monitor::MonitorKind;

/// A spec field failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct SpecError {
    /// The offending field, for pointing at it in forms.
    pub field: &'static str,
    /// Human-readable reason.
    pub reason: String,
}

impl SpecError {
    pub(crate) fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }
}

/// One probe-run check. Heartbeat monitors have no spec: nothing runs them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckSpec {
    /// HTTP(S) request.
    Http(HttpCheck),
    /// TCP connect.
    Tcp(TcpCheck),
    /// DNS query.
    Dns(DnsCheck),
    /// ICMP echo.
    Icmp(IcmpCheck),
    /// TLS handshake and certificate expiry.
    Tls(TlsCheck),
    /// Another company's status page.
    Statuspage(StatuspageCheck),
    /// Domain registration expiry.
    Domain(DomainCheck),
    /// A process on the probe's own host.
    Process(ProcessCheck),
    /// A mail server.
    Smtp(SmtpCheck),
    /// A database answering connections.
    Database(DatabaseCheck),
}

impl CheckSpec {
    /// The monitor kind this spec belongs to.
    #[must_use]
    pub const fn kind(&self) -> MonitorKind {
        match self {
            Self::Http(_) => MonitorKind::Http,
            Self::Tcp(_) => MonitorKind::Tcp,
            Self::Dns(_) => MonitorKind::Dns,
            Self::Icmp(_) => MonitorKind::Icmp,
            Self::Tls(_) => MonitorKind::Tls,
            Self::Statuspage(_) => MonitorKind::Statuspage,
            Self::Domain(_) => MonitorKind::Domain,
            Self::Process(_) => MonitorKind::Process,
            Self::Smtp(_) => MonitorKind::Smtp,
            Self::Database(_) => MonitorKind::Database,
        }
    }

    /// Checks the spec for mistakes that would make every run fail or misbehave.
    /// Network policy (SSRF) is enforced at connect time, not here.
    ///
    /// # Errors
    /// Returns the first invalid field.
    pub fn validate(&self) -> Result<(), SpecError> {
        match self {
            Self::Http(c) => c.validate(),
            Self::Tcp(c) => {
                validate_host("host", &c.host)?;
                validate_port("port", c.port)?;
                validate_resolver(c.resolver.as_deref())
            }
            Self::Dns(c) => {
                validate_host("name", &c.name)?;
                validate_resolver(c.resolver.as_deref())
            }
            Self::Icmp(c) => {
                validate_host("host", &c.host)?;
                if !(1..=10).contains(&c.count) {
                    return Err(SpecError::new("count", "must be between 1 and 10"));
                }
                validate_resolver(c.resolver.as_deref())
            }
            Self::Tls(c) => {
                validate_host("host", &c.host)?;
                validate_port("port", c.port)?;
                if let Some(sni) = &c.sni {
                    validate_host("sni", sni)?;
                }
                if c.warn_days > 365 {
                    return Err(SpecError::new("warn_days", "must be at most 365"));
                }
                validate_resolver(c.resolver.as_deref())
            }
            Self::Statuspage(c) => {
                let ok = (c.url.starts_with("https://") || c.url.starts_with("http://"))
                    && c.url.len() <= 2048
                    && c.url
                        .split("://")
                        .nth(1)
                        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
                if !ok {
                    return Err(SpecError::new(
                        "url",
                        "the status page's address, like https://www.githubstatus.com",
                    ));
                }
                if c.component
                    .as_ref()
                    .is_some_and(|n| n.chars().count() > 200)
                {
                    return Err(SpecError::new("component", "too long"));
                }
                if c.region.as_ref().is_some_and(|n| n.chars().count() > 100) {
                    return Err(SpecError::new("region", "too long"));
                }
                Ok(())
            }
            Self::Process(c) => {
                if c.name.trim().is_empty() || c.name.chars().count() > 200 {
                    return Err(SpecError::new("name", "1 to 200 characters"));
                }
                if c.min_count > 10_000 || c.max_count.is_some_and(|m| m < c.min_count) {
                    return Err(SpecError::new(
                        "max_count",
                        "must be at least the minimum count",
                    ));
                }
                Ok(())
            }
            Self::Smtp(c) => {
                validate_host("host", &c.host)?;
                validate_port("port", c.port)?;
                if c.warn_days > 365 {
                    return Err(SpecError::new("warn_days", "must be at most 365"));
                }
                validate_resolver(c.resolver.as_deref())
            }
            Self::Database(c) => {
                validate_host("host", &c.host)?;
                if let Some(p) = c.port {
                    validate_port("port", p)?;
                }
                validate_resolver(c.resolver.as_deref())
            }
            Self::Domain(c) => {
                let d = c.domain.trim_end_matches('.');
                let label_ok = |l: &str| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.chars().all(|ch| ch.is_alphanumeric() || ch == '-')
                };
                if d.len() > 253 || d.split('.').count() < 2 || !d.split('.').all(label_ok) {
                    return Err(SpecError::new(
                        "domain",
                        "a registered domain name, like example.com",
                    ));
                }
                if !(1..=365).contains(&c.warn_days) {
                    return Err(SpecError::new("warn_days", "must be between 1 and 365"));
                }
                Ok(())
            }
        }
    }
}

/// HTTP check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCheck {
    /// Absolute `http://` or `https://` URL.
    pub url: String,
    /// Request method.
    #[serde(default)]
    pub method: HttpMethod,
    /// Extra request headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HttpHeader>,
    /// Request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Status codes that count as success.
    #[serde(default)]
    pub expect_status: StatusCodes,
    /// The response body must contain this text (checked on the first 64 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<String>,
    /// Follow redirects (up to 10, each hop subject to the network policy).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub follow_redirects: bool,
    /// Address family to connect over.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Accept any certificate. The dashboard shows a red warning.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls_skip_verify: bool,
    /// Extra trusted CA (PEM) for private PKI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
    /// For `https://` URLs, report `degraded` when the certificate expires within this many
    /// days. 0 turns the warning off; the expiry date is recorded either way.
    #[serde(
        default = "default_warn_days",
        skip_serializing_if = "is_default_warn_days"
    )]
    pub cert_warn_days: u16,
}

impl HttpCheck {
    /// A GET of `url` with every other field at its default.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            method: HttpMethod::default(),
            headers: Vec::new(),
            body: None,
            expect_status: StatusCodes::default(),
            body_contains: None,
            follow_redirects: true,
            ip_version: IpVersion::Any,
            tls_skip_verify: false,
            ca_pem: None,
            resolver: None,
            cert_warn_days: default_warn_days(),
        }
    }

    fn validate(&self) -> Result<(), SpecError> {
        let url = url::Url::parse(&self.url)
            .map_err(|e| SpecError::new("url", format!("not a valid URL: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(SpecError::new("url", "must start with http:// or https://"));
        }
        if url.host().is_none() {
            return Err(SpecError::new("url", "must include a host"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SpecError::new(
                "url",
                "put credentials in a sensitive Authorization header, not the URL",
            ));
        }
        for h in &self.headers {
            let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
            if h.name.is_empty() || !h.name.chars().all(token) {
                return Err(SpecError::new(
                    "headers",
                    format!("invalid header name {:?}", h.name),
                ));
            }
            if h.value.contains(['\r', '\n', '\0']) {
                return Err(SpecError::new(
                    "headers",
                    format!("header {} contains a line break", h.name),
                ));
            }
        }
        if self.body_contains.as_deref() == Some("") {
            return Err(SpecError::new("body_contains", "must not be empty"));
        }
        validate_resolver(self.resolver.as_deref())
    }
}

/// An HTTP request header. Sensitive values are stored encrypted, shown masked, and
/// redacted from `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    /// Header name.
    pub name: String,
    /// Header value.
    pub value: String,
    /// Treat the value as a secret.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sensitive: bool,
}

impl fmt::Debug for HttpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.sensitive {
            "<redacted>"
        } else {
            &self.value
        };
        f.debug_struct("HttpHeader")
            .field("name", &self.name)
            .field("value", &value)
            .finish()
    }
}

str_enum! {
    /// HTTP method.
    #[derive(Default)]
    pub enum HttpMethod {
        /// GET.
        #[default]
        Get => "GET",
        /// HEAD.
        Head => "HEAD",
        /// POST.
        Post => "POST",
        /// PUT.
        Put => "PUT",
        /// PATCH.
        Patch => "PATCH",
        /// DELETE.
        Delete => "DELETE",
        /// OPTIONS.
        Options => "OPTIONS",
    }
}

str_enum! {
    /// Address family for a check.
    #[derive(Default)]
    pub enum IpVersion {
        /// Whatever the resolver returns first.
        #[default]
        Any => "any",
        /// IPv4 only.
        V4 => "v4",
        /// IPv6 only.
        V6 => "v6",
    }
}

impl IpVersion {
    const fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }
}

/// Accepted HTTP status codes, written as `"200-299,301,4xx"`. Default: `200-399`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusCodes(Vec<(u16, u16)>);

impl Default for StatusCodes {
    fn default() -> Self {
        Self(vec![(200, 399)])
    }
}

impl StatusCodes {
    /// Whether `code` is accepted.
    #[must_use]
    pub fn contains(&self, code: u16) -> bool {
        self.0.iter().any(|&(lo, hi)| (lo..=hi).contains(&code))
    }
}

impl fmt::Display for StatusCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (lo, hi)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if lo == hi {
                write!(f, "{lo}")?;
            } else {
                write!(f, "{lo}-{hi}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for StatusCodes {
    type Err = SpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = |part: &str| {
            SpecError::new(
                "expect_status",
                format!("{part:?} is not a status code, range (200-299) or class (2xx)"),
            )
        };
        let code = |p: &str| -> Result<u16, SpecError> {
            p.parse::<u16>()
                .ok()
                .filter(|c| (100..=599).contains(c))
                .ok_or_else(|| bad(p))
        };
        let mut ranges = Vec::new();
        for part in s.split(',').map(str::trim) {
            let range = if let Some(class) = part.strip_suffix("xx") {
                let d: u16 = class
                    .parse()
                    .ok()
                    .filter(|d| (1..=5).contains(d))
                    .ok_or_else(|| bad(part))?;
                (d * 100, d * 100 + 99)
            } else if let Some((lo, hi)) = part.split_once('-') {
                let (lo, hi) = (code(lo.trim())?, code(hi.trim())?);
                if lo > hi {
                    return Err(bad(part));
                }
                (lo, hi)
            } else {
                let c = code(part)?;
                (c, c)
            };
            ranges.push(range);
        }
        Ok(Self(ranges))
    }
}

impl Serialize for StatusCodes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for StatusCodes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// TCP connect check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpCheck {
    /// Hostname or IP.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Address family to connect over.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

/// DNS query check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheck {
    /// Name to resolve.
    pub name: String,
    /// Record type to ask for.
    #[serde(default)]
    pub record_type: DnsRecordType,
    /// Custom DNS server, `ip` or `ip:port`. Default: the probe's system resolver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
    /// Every listed value must appear in the answer. Empty: any non-empty answer passes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect: Vec<String>,
}

str_enum! {
    /// DNS record type.
    #[derive(Default)]
    pub enum DnsRecordType {
        /// IPv4 address.
        #[default]
        A => "A",
        /// IPv6 address.
        Aaaa => "AAAA",
        /// Alias.
        Cname => "CNAME",
        /// Mail exchanger.
        Mx => "MX",
        /// Name server.
        Ns => "NS",
        /// Text.
        Txt => "TXT",
        /// CA authorisation.
        Caa => "CAA",
        /// Service locator.
        Srv => "SRV",
        /// Start of authority.
        Soa => "SOA",
    }
}

/// ICMP echo check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpCheck {
    /// Hostname or IP.
    pub host: String,
    /// Echo requests per run. The run is down only if all are lost.
    #[serde(default = "default_icmp_count")]
    pub count: u8,
    /// Address family.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

/// Another company's status page, read through the Statuspage-compatible API
/// (`/api/v2/summary.json`). Most SaaS status pages speak it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatuspageCheck {
    /// The status page's address, e.g. `https://www.githubstatus.com`.
    pub url: String,
    /// Watch one of its components (by name) instead of the overall status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// Which format the page speaks. Older specs have none: Statuspage.
    #[serde(default, skip_serializing_if = "StatusProvider::is_statuspage")]
    pub provider: StatusProvider,
    /// Only this region or location (AWS region code, Google Cloud location, Azure region
    /// name). Ignored by providers without regions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

str_enum! {
    /// The format of a third-party status page.
    #[derive(Default)]
    pub enum StatusProvider {
        /// Atlassian Statuspage (and anything serving `/api/v2/summary.json`).
        #[default]
        Statuspage => "statuspage",
        /// status.io pages (GitLab and others).
        StatusIo => "statusio",
        /// The AWS Health Dashboard.
        Aws => "aws",
        /// The Google Cloud Service Health dashboard.
        Gcp => "gcp",
        /// Azure status (its RSS feed of active incidents).
        Azure => "azure",
        /// Slack's status API.
        Slack => "slack",
        /// Stripe's status API.
        Stripe => "stripe",
    }
}

impl StatusProvider {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes &T
    const fn is_statuspage(&self) -> bool {
        matches!(self, Self::Statuspage)
    }

    /// The provider whose status lives at `url`'s host, for the well-known ones; `None`
    /// for any other host.
    #[must_use]
    pub fn for_url(url: &str) -> Option<Self> {
        let host = url::Url::parse(url).ok()?.host_str()?.to_ascii_lowercase();
        Some(match host.as_str() {
            "health.aws.amazon.com" | "status.aws.amazon.com" => Self::Aws,
            "status.cloud.google.com" => Self::Gcp,
            "azure.status.microsoft" | "status.azure.com" => Self::Azure,
            "slack-status.com" | "status.slack.com" => Self::Slack,
            "status.stripe.com" => Self::Stripe,
            "status.gitlab.com" => Self::StatusIo,
            _ => return None,
        })
    }

    /// Whether checks can narrow this provider to a region.
    #[must_use]
    pub const fn has_regions(self) -> bool {
        matches!(self, Self::Aws | Self::Gcp | Self::Azure)
    }
}

/// Domain registration expiry, looked up over RDAP (the registry's own record).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCheck {
    /// The domain, like `example.com`. A subdomain is looked up at its registered domain.
    pub domain: String,
    /// Report `degraded` this many days before the registration expires.
    #[serde(default = "default_domain_warn_days")]
    pub warn_days: u16,
}

/// TLS handshake and certificate-expiry check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCheck {
    /// Hostname or IP to connect to.
    pub host: String,
    /// Port.
    #[serde(default = "default_tls_port")]
    pub port: u16,
    /// Server name to send, if different from `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Report `degraded` when the certificate expires within this many days.
    #[serde(default = "default_warn_days")]
    pub warn_days: u16,
    /// Extra trusted CA (PEM) for private PKI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Address family.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

/// A process on the probe's own host, matched by name. Only probes on Linux (or macOS)
/// can run it; run a probe on the machine whose processes you want to watch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCheck {
    /// The executable's name (`nginx`, `postgres`), or with `match_cmdline` any text in the
    /// full command line (`gunicorn app:server`).
    pub name: String,
    /// Match anywhere in the command line instead of the executable name.
    #[serde(default, skip_serializing_if = "is_false")]
    pub match_cmdline: bool,
    /// At least this many must run.
    #[serde(default = "one")]
    pub min_count: u32,
    /// At most this many may run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_count: Option<u32>,
}

/// How an SMTP check uses TLS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Plain SMTP; STARTTLS isn't tried.
    None,
    /// Upgrade with STARTTLS, which must be offered (ports 25 and 587).
    #[default]
    Starttls,
    /// TLS from the first byte (port 465).
    Implicit,
}

impl fmt::Display for SmtpTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Starttls => "starttls",
            Self::Implicit => "implicit",
        })
    }
}

impl FromStr for SmtpTls {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "none" => Ok(Self::None),
            "starttls" => Ok(Self::Starttls),
            "implicit" => Ok(Self::Implicit),
            _ => Err(()),
        }
    }
}

/// A mail server: the greeting, EHLO, and with TLS the handshake and certificate expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpCheck {
    /// Hostname or IP.
    pub host: String,
    /// Port (25, 587 or 465).
    pub port: u16,
    /// TLS mode.
    #[serde(default)]
    pub tls: SmtpTls,
    /// Report `degraded` when the certificate expires within this many days.
    #[serde(default = "default_warn_days")]
    pub warn_days: u16,
    /// Address family.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

/// Which database a [`DatabaseCheck`] speaks to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbEngine {
    /// PostgreSQL (and compatible: CockroachDB, TimescaleDB…).
    #[default]
    Postgres,
    /// MySQL and MariaDB.
    Mysql,
    /// Redis and Valkey.
    Redis,
}

impl DbEngine {
    /// The usual port.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql => 3306,
            Self::Redis => 6379,
        }
    }
}

impl fmt::Display for DbEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Redis => "redis",
        })
    }
}

impl FromStr for DbEngine {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "postgres" => Ok(Self::Postgres),
            "mysql" => Ok(Self::Mysql),
            "redis" => Ok(Self::Redis),
            _ => Err(()),
        }
    }
}

/// A database that answers new connections, checked with its own protocol's opening
/// exchange (no credentials): Postgres answers an SSL request, MySQL sends its greeting,
/// Redis answers `PING`. Like `pg_isready`, it tells "accepting connections" from "port open".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseCheck {
    /// Engine.
    #[serde(default)]
    pub engine: DbEngine,
    /// Hostname or IP.
    pub host: String,
    /// Port (default: the engine's usual one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Address family.
    #[serde(default, skip_serializing_if = "IpVersion::is_any")]
    pub ip_version: IpVersion,
    /// Custom DNS server, `ip` or `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

const fn one() -> u32 {
    1
}

fn validate_host(field: &'static str, host: &str) -> Result<(), SpecError> {
    if host.is_empty() || host.len() > 253 {
        return Err(SpecError::new(field, "must be a hostname or IP address"));
    }
    if host.contains("://") || host.contains(['/', ' ', '\t', '\r', '\n']) {
        return Err(SpecError::new(
            field,
            "must be a bare hostname or IP, without scheme or path",
        ));
    }
    Ok(())
}

fn validate_port(field: &'static str, port: u16) -> Result<(), SpecError> {
    if port == 0 {
        return Err(SpecError::new(field, "must be between 1 and 65535"));
    }
    Ok(())
}

fn validate_resolver(resolver: Option<&str>) -> Result<(), SpecError> {
    match resolver {
        None => Ok(()),
        Some(r) if r.parse::<IpAddr>().is_ok() || r.parse::<SocketAddr>().is_ok() => Ok(()),
        Some(r) => Err(SpecError::new(
            "resolver",
            format!("{r:?} must be an IP address, optionally with :port"),
        )),
    }
}

const fn yes() -> bool {
    true
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes &T
const fn is_true(b: &bool) -> bool {
    *b
}
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(b: &bool) -> bool {
    !*b
}
const fn default_icmp_count() -> u8 {
    3
}
const fn default_domain_warn_days() -> u16 {
    30
}
const fn default_tls_port() -> u16 {
    443
}
const fn default_warn_days() -> u16 {
    14
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_default_warn_days(v: &u16) -> bool {
    *v == default_warn_days()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(v: serde_json::Value) -> CheckSpec {
        serde_json::from_value(v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn minimal_json_gets_defaults_and_serializes_compactly() {
        let spec = parse(json!({"kind": "http", "url": "https://example.com/health"}));
        assert_eq!(
            spec,
            CheckSpec::Http(HttpCheck::get("https://example.com/health"))
        );
        assert_eq!(
            serde_json::to_value(&spec).ok(),
            Some(json!({
                "kind": "http",
                "url": "https://example.com/health",
                "method": "GET",
                "expect_status": "200-399"
            }))
        );
        assert!(spec.validate().is_ok());
        assert_eq!(spec.kind(), MonitorKind::Http);
    }

    #[test]
    fn every_kind_round_trips() {
        let specs = [
            json!({"kind":"http","url":"https://a.example/","method":"POST",
                   "headers":[{"name":"Authorization","value":"Bearer x","sensitive":true}],
                   "body":"{}","expect_status":"200-299,418","body_contains":"ok",
                   "follow_redirects":false,"ip_version":"v6","tls_skip_verify":true,
                   "ca_pem":"-----BEGIN CERTIFICATE-----","resolver":"1.1.1.1:53"}),
            json!({"kind":"tcp","host":"db.internal","port":5432}),
            json!({"kind":"dns","name":"example.com","record_type":"MX","resolver":"9.9.9.9",
                   "expect":["10 mx.example.com."]}),
            json!({"kind":"icmp","host":"10.0.0.1","count":5,"ip_version":"v4"}),
            json!({"kind":"tls","host":"example.com","port":8443,"sni":"api.example.com",
                   "warn_days":30}),
        ];
        for v in specs {
            let spec = parse(v.clone());
            assert!(spec.validate().is_ok(), "{v}");
            assert_eq!(serde_json::to_value(&spec).ok(), Some(v));
        }
    }

    #[test]
    fn defaults_for_tls_icmp_dns() {
        let CheckSpec::Tls(t) = parse(json!({"kind":"tls","host":"example.com"})) else {
            panic!("not tls")
        };
        assert_eq!((t.port, t.warn_days), (443, 14));
        let CheckSpec::Icmp(i) = parse(json!({"kind":"icmp","host":"example.com"})) else {
            panic!("not icmp")
        };
        assert_eq!(i.count, 3);
        let CheckSpec::Dns(d) = parse(json!({"kind":"dns","name":"example.com"})) else {
            panic!("not dns")
        };
        assert_eq!(d.record_type, DnsRecordType::A);
    }

    #[test]
    fn unknown_fields_are_ignored_for_forward_compatibility() {
        let spec = parse(json!({"kind":"tcp","host":"h","port":1,"added_in_v1_7":true}));
        assert!(matches!(spec, CheckSpec::Tcp(_)));
    }

    #[test]
    fn validation_rejects_mistakes() {
        let field = |v: serde_json::Value| parse(v).validate().err().map(|e| e.field);
        assert_eq!(field(json!({"kind":"http","url":"ftp://x/"})), Some("url"));
        assert_eq!(field(json!({"kind":"http","url":"not a url"})), Some("url"));
        assert_eq!(
            field(json!({"kind":"http","url":"https://u:p@x/"})),
            Some("url")
        );
        assert_eq!(
            field(json!({"kind":"http","url":"https://x/","headers":[{"name":"X Y","value":"v"}]})),
            Some("headers")
        );
        assert_eq!(
            field(
                json!({"kind":"http","url":"https://x/","headers":[{"name":"X","value":"a\r\nB: c"}]})
            ),
            Some("headers")
        );
        assert_eq!(
            field(json!({"kind":"http","url":"https://x/","resolver":"dns.google"})),
            Some("resolver")
        );
        assert_eq!(
            field(json!({"kind":"tcp","host":"h","port":0})),
            Some("port")
        );
        assert_eq!(
            field(json!({"kind":"tcp","host":"https://h","port":1})),
            Some("host")
        );
        assert_eq!(
            field(json!({"kind":"icmp","host":"h","count":0})),
            Some("count")
        );
        assert_eq!(
            field(json!({"kind":"tls","host":"h","warn_days":400})),
            Some("warn_days")
        );
    }

    #[test]
    fn status_codes() {
        let s: StatusCodes = "200-299, 301,4xx".parse().unwrap_or_default();
        assert!(s.contains(204) && s.contains(301) && s.contains(404));
        assert!(!s.contains(300) && !s.contains(500));
        assert_eq!(s.to_string(), "200-299,301,400-499");
        assert!(StatusCodes::default().contains(302));
        for bad in ["", "abc", "99", "600", "300-200", "6xx", "0xx", "200-"] {
            assert!(bad.parse::<StatusCodes>().is_err(), "{bad}");
        }
    }

    #[test]
    fn sensitive_header_values_are_redacted_in_debug() {
        let h = HttpHeader {
            name: "Authorization".into(),
            value: "Bearer hunter2".into(),
            sensitive: true,
        };
        let dbg = format!("{h:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        let plain = HttpHeader {
            sensitive: false,
            ..h
        };
        assert!(format!("{plain:?}").contains("hunter2"));
    }
}
