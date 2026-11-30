//! Bootstrap configuration (plan §10.1): `yasp.toml` plus `YASP_*` environment variables.
//! Everything else lives in the database and is edited in the dashboard.
//!
//! Environment variables use `__` for nesting: `YASP_DATABASE__URL`, `YASP_OIDC__CLIENT_ID`.
//! Only variables naming a known top-level key are read, so unrelated `YASP_*` variables
//! (such as `YASP_LOG_FORMAT`, a CLI flag) don't trip the unknown-key check that catches
//! typos in the file.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Toml};
use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use yasp_crypto::{Keyring, MasterKey};

/// Top-level keys, for filtering environment variables: every field of [`Config`] must be
/// here, or its `YASP_…` variables are silently ignored (`env_reaches_every_section` checks).
const KEYS: &[&str] = &[
    "base_url",
    "listen",
    "database",
    "encryption",
    "oidc",
    "saml",
    "email_login",
    "demo",
    "bootstrap",
    "server",
    "tls",
    "self_monitor",
    "vapid",
];

/// The whole bootstrap config. `Debug` output never contains secrets.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public base URL, e.g. `https://status.example.com`. Used in links, emails, feeds and
    /// OIDC redirects. Defaults to `http://localhost:8080`, for trying yasp out.
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// Address to listen on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Database.
    pub database: Database,
    /// Encryption keys for secrets at rest. With SQLite and no keys, yasp keeps one in
    /// `yasp.key` next to the database, made on first start.
    #[serde(default)]
    pub encryption: Encryption,
    /// OpenID Connect login for the dashboard. Without it the dashboard is unavailable.
    #[serde(default)]
    pub oidc: Option<Oidc>,
    /// SAML 2.0 sign-in for the dashboard (builds with the `saml` feature), alongside or
    /// instead of OIDC.
    #[serde(default)]
    pub saml: Option<Saml>,
    /// Sign-in with one-time links sent by email, for people without an account at the
    /// identity provider (or instead of one).
    #[serde(default)]
    pub email_login: EmailLogin,
    /// A public, read-only demo: anyone can look around the dashboard.
    #[serde(default)]
    pub demo: Demo,
    /// Who becomes admin on first login.
    #[serde(default)]
    pub bootstrap: Bootstrap,
    /// HTTP server settings.
    #[serde(default)]
    pub server: Server,
    /// Built-in HTTPS: certificate files and/or automatic certificates (ACME) for the base
    /// host and every page's custom domain. Without it, a reverse proxy terminates TLS.
    #[serde(default)]
    pub tls: Option<Tls>,
    /// External dead-man's switch (plan §1 A2).
    #[serde(default)]
    pub self_monitor: SelfMonitor,
    /// Web Push settings.
    #[serde(default)]
    pub vapid: Vapid,
}

/// `[database]`
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    /// `sqlite:///var/lib/yasp/yasp.db` or `postgres://user:pass@host/db`.
    pub url: SecretString,
}

/// `[encryption]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encryption {
    /// Keys, primary first. Generate with `yasp keys generate`.
    #[serde(default)]
    pub keys: Vec<KeyEntry>,
}

fn default_base_url() -> String {
    "http://localhost:8080".to_owned()
}

/// Where yasp keeps its own key when none is configured: `yasp.key` beside a SQLite
/// database file. `None` for Postgres and in-memory SQLite, which need a configured key.
#[must_use]
pub fn key_file_for(database_url: &str) -> Option<PathBuf> {
    let rest = database_url
        .strip_prefix("sqlite://")
        .or_else(|| database_url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next().unwrap_or_default();
    if path.is_empty() || path == ":memory:" || path.contains("mode=memory") {
        return None;
    }
    let dir = Path::new(path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty());
    Some(dir.map_or_else(|| PathBuf::from("yasp.key"), |d| d.join("yasp.key")))
}

/// Reads the key file, creating it with a new key if it doesn't exist. Returns the key and
/// whether it was created now.
fn load_or_create_key(file: &Path) -> Result<(KeyEntry, bool), ConfigError> {
    let invalid = |reason: String| ConfigError::Invalid {
        key: "encryption.keys",
        reason,
    };
    match std::fs::read_to_string(file) {
        Ok(text) => {
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .ok_or_else(|| invalid(format!("{} has no key in it", file.display())))?;
            let (id, key) = line.split_once(char::is_whitespace).ok_or_else(|| {
                invalid(format!("{}: expected \"<id> base64:…\"", file.display()))
            })?;
            Ok((
                KeyEntry {
                    id: id.to_owned(),
                    key: SecretString::from(key.trim().to_owned()),
                },
                false,
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = MasterKey::generate("k1").map_err(|e| invalid(e.to_string()))?;
            let text = format!(
                "# yasp's encryption key, made on first start. Back it up, separately from\n\
                 # database backups: without it, stored secrets can't be read.\n{} {}\n",
                key.id(),
                key.encode().as_str()
            );
            write_private(file, &text).map_err(|e| {
                invalid(format!(
                    "no encryption.keys configured, and {} can't be written: {e}",
                    file.display()
                ))
            })?;
            Ok((
                KeyEntry {
                    id: key.id().to_owned(),
                    key: SecretString::from(key.encode().as_str().to_owned()),
                },
                true,
            ))
        }
        Err(e) => Err(invalid(format!("reading {}: {e}", file.display()))),
    }
}

/// Writes a new file readable only by its owner, failing if it already exists.
fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(file)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// One `[[encryption.keys]]` entry.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    /// Key id.
    pub id: String,
    /// `base64:…`
    pub key: SecretString,
}

/// `[oidc]`
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// Issuer URL (discovery at `/.well-known/openid-configuration`).
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: SecretString,
    /// ID-token claim holding groups or roles.
    #[serde(default = "default_role_claim")]
    pub role_claim: String,
    /// Role → claim values that grant it, e.g. `admin = ["yasp-admins"]`.
    #[serde(default)]
    pub role_map: BTreeMap<String, Vec<String>>,
    /// Reserved for API client-credentials tokens; not used yet (a warning is logged).
    #[serde(default)]
    pub api_audience: Option<String>,
}

/// `[demo]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Demo {
    /// The sign-in page offers "Explore the demo": visitors get a read-only dashboard as a
    /// shared demo account, and see every screen but can't change anything. Status pages say
    /// they are a demo and don't take subscriptions. Only for public demo installs.
    #[serde(default)]
    pub enabled: bool,
}

/// `[email_login]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailLogin {
    /// Invited people and bootstrap admins can sign in to the dashboard with a link sent by
    /// email (needs SMTP, set up in the dashboard; `yasp admin invite` prints a link instead).
    #[serde(default)]
    pub enabled: bool,
}

/// `[saml]`
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saml {
    /// Where the identity provider publishes its metadata (fetched at startup).
    #[serde(default)]
    pub idp_metadata_url: Option<String>,
    /// Or a file with the metadata.
    #[serde(default)]
    pub idp_metadata_file: Option<std::path::PathBuf>,
    /// Attribute holding groups or roles.
    #[serde(default = "default_role_claim")]
    pub role_attribute: String,
    /// Role → attribute values that grant it, e.g. `admin = ["yasp-admins"]`.
    #[serde(default)]
    pub role_map: BTreeMap<String, Vec<String>>,
    /// Attribute holding the email address (default: the usual ones, or an email NameID).
    #[serde(default)]
    pub email_attribute: Option<String>,
    /// Attribute holding the display name.
    #[serde(default)]
    pub name_attribute: Option<String>,
}

/// `[bootstrap]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    /// Verified emails that are always admin.
    #[serde(default)]
    pub admin_emails: Vec<String>,
    /// A claim value that is always admin.
    #[serde(default)]
    pub admin_claim: Option<String>,
}

/// `[server]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Reverse proxies whose `X-Forwarded-For` header is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    /// Require this bearer token on `/metrics`.
    #[serde(default)]
    pub metrics_token: Option<SecretString>,
    /// Private networks or hosts the center itself may call (webhooks). Everything private is
    /// refused by default, like probe checks.
    #[serde(default)]
    pub outbound_allow: Vec<String>,
}

/// `[tls]`: `listen` becomes the HTTPS address, and `http_listen` answers ACME challenges
/// and redirects everything else to HTTPS.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// PEM certificate chain for the base host (and any host without its own certificate).
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// PEM private key for `cert`.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Contact email for the ACME account. Setting it turns automatic certificates on.
    #[serde(default)]
    pub acme_email: Option<String>,
    /// ACME directory: `letsencrypt` (default), `letsencrypt-staging`, or a URL (ZeroSSL,
    /// step-ca, Pebble…).
    #[serde(default)]
    pub acme_directory: Option<String>,
    /// PEM root for a private ACME directory's own HTTPS (step-ca, Pebble).
    #[serde(default)]
    pub acme_ca_file: Option<PathBuf>,
    /// Also get a certificate for the base URL's host (default: when no `cert` is given).
    #[serde(default)]
    pub acme_base_host: Option<bool>,
    /// Plain-HTTP address for ACME HTTP-01 challenges and redirects to HTTPS.
    #[serde(default = "default_http_listen")]
    pub http_listen: SocketAddr,
}

fn default_http_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 80))
}

impl Tls {
    /// The ACME directory URL.
    #[must_use]
    pub fn directory(&self) -> String {
        match self.acme_directory.as_deref() {
            None | Some("letsencrypt") => "https://acme-v02.api.letsencrypt.org/directory".into(),
            Some("letsencrypt-staging") => {
                "https://acme-staging-v02.api.letsencrypt.org/directory".into()
            }
            Some(url) => url.to_owned(),
        }
    }

    /// Whether to get an ACME certificate for the base host.
    #[must_use]
    pub fn acme_for_base(&self) -> bool {
        self.acme_email.is_some() && self.acme_base_host.unwrap_or(self.cert.is_none())
    }
}

/// `[self_monitor]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfMonitor {
    /// URL pinged every 60 s while the center is healthy (healthchecks.io, Uptime Kuma push…).
    #[serde(default)]
    pub heartbeat_url: Option<String>,
}

/// `[vapid]`
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vapid {
    /// `mailto:` or `https:` contact sent to push services. Defaults to the base URL.
    #[serde(default)]
    pub subject: Option<String>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_role_claim() -> String {
    "groups".to_owned()
}

/// A config problem, phrased for the operator.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Parsing failed (syntax, types, unknown keys).
    #[error("{0}")]
    Parse(String),
    /// A value is invalid.
    #[error("{key}: {reason}")]
    Invalid {
        /// Dotted key.
        key: &'static str,
        /// What is wrong.
        reason: String,
    },
}

impl Config {
    /// Loads `path` (if it exists) and the environment, then validates.
    ///
    /// # Errors
    /// [`ConfigError`] describing the first problem.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut fig = Figment::new();
        match path {
            Some(p) => {
                if !p.exists() {
                    return Err(ConfigError::Parse(format!(
                        "config file {} does not exist",
                        p.display()
                    )));
                }
                fig = fig.merge(Toml::file(p));
            }
            None => fig = fig.merge(Toml::file("yasp.toml")),
        }
        let env = Env::prefixed("YASP_")
            .filter(|k| {
                let k = k.as_str().to_ascii_lowercase();
                KEYS.iter()
                    .any(|t| k == *t || k.strip_prefix(t).is_some_and(|r| r.starts_with("__")))
            })
            .split("__");
        let mut config: Self = fig
            .merge(env)
            .extract()
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        if config.encryption.keys.is_empty()
            && let Some(file) = key_file_for(config.database.url.expose_secret())
        {
            let (key, created) = load_or_create_key(&file)?;
            if created {
                eprintln!(
                    "yasp: no encryption.keys configured, so it made one and saved it in {}. \
                     Back that file up separately from your database backups.",
                    file.display()
                );
            }
            config.encryption.keys.push(key);
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |key, reason: &str| ConfigError::Invalid {
            key,
            reason: reason.to_owned(),
        };
        let base = url::Url::parse(&self.base_url)
            .map_err(|e| invalid("base_url", &format!("not a URL: {e}")))?;
        if !matches!(base.scheme(), "http" | "https") || base.host().is_none() {
            return Err(invalid("base_url", "must be an absolute http(s) URL"));
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(invalid("base_url", "must not have a query or fragment"));
        }
        yasp_db::Backend::from_url(self.database.url.expose_secret())
            .map_err(|e| invalid("database.url", &e.to_string()))?;
        if self
            .vapid
            .subject
            .as_deref()
            .is_some_and(|s| !(s.starts_with("mailto:") || s.starts_with("https://")))
        {
            return Err(invalid(
                "vapid.subject",
                "must be a mailto: address or an https:// URL",
            ));
        }
        self.keyring()
            .map_err(|e| invalid("encryption.keys", &e.to_string()))?;
        if let Some(o) = &self.oidc {
            let issuer = url::Url::parse(&o.issuer)
                .map_err(|e| invalid("oidc.issuer", &format!("not a URL: {e}")))?;
            let local = matches!(issuer.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if issuer.scheme() != "https" && !local {
                return Err(invalid(
                    "oidc.issuer",
                    "must use https (http is allowed only for localhost)",
                ));
            }
            for role in o.role_map.keys() {
                if !matches!(role.as_str(), "admin" | "editor" | "viewer") {
                    return Err(invalid(
                        "oidc.role_map",
                        "roles are admin, editor and viewer",
                    ));
                }
            }
        }
        if let Some(s) = &self.saml {
            if s.idp_metadata_url.is_some() == s.idp_metadata_file.is_some() {
                return Err(invalid(
                    "saml",
                    "set idp_metadata_url or idp_metadata_file (one of them)",
                ));
            }
            if s.role_map
                .keys()
                .any(|r| !matches!(r.as_str(), "admin" | "editor" | "viewer"))
            {
                return Err(invalid(
                    "saml.role_map",
                    "roles are admin, editor and viewer",
                ));
            }
        }
        if let Some(t) = &self.tls {
            if t.cert.is_some() != t.key.is_some() {
                return Err(invalid("tls", "set both cert and key, or neither"));
            }
            if t.cert.is_none() && t.acme_email.is_none() {
                return Err(invalid(
                    "tls",
                    "set cert and key, or acme_email for automatic certificates",
                ));
            }
            if let Some(e) = &t.acme_email
                && !e.contains('@')
            {
                return Err(invalid("tls.acme_email", "an email address"));
            }
            if t.acme_email.is_some() && url::Url::parse(&t.directory()).is_err() {
                return Err(invalid(
                    "tls.acme_directory",
                    "letsencrypt, letsencrypt-staging or a URL",
                ));
            }
            if base.scheme() != "https" {
                return Err(invalid(
                    "base_url",
                    "use https:// when yasp serves TLS itself",
                ));
            }
        }
        if let Some(t) = &self.self_monitor.heartbeat_url {
            url::Url::parse(t)
                .map_err(|e| invalid("self_monitor.heartbeat_url", &format!("not a URL: {e}")))?;
        }
        Ok(())
    }

    /// The keyring from `encryption.keys`.
    ///
    /// # Errors
    /// A malformed key or an empty list.
    pub fn keyring(&self) -> Result<Keyring, yasp_crypto::Error> {
        let keys = self
            .encryption
            .keys
            .iter()
            .map(|k| MasterKey::parse(&k.id, k.key.expose_secret()))
            .collect::<Result<Vec<_>, _>>()?;
        Keyring::new(keys)
    }

    /// The base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.base_url.trim_end_matches('/')
    }
}

#[cfg(test)]
#[allow(clippy::result_large_err)] // figment::Jail fixes the error type
mod tests {
    use super::*;
    use figment::Jail;

    fn key() -> String {
        MasterKey::generate("k1")
            .map(|k| k.encode().to_string())
            .unwrap_or_default()
    }

    fn minimal(jail: &mut Jail) -> figment::error::Result<()> {
        jail.create_file(
            "yasp.toml",
            &format!(
                r#"
                base_url = "https://status.example.com/"
                [database]
                url = "sqlite://yasp.db"
                [[encryption.keys]]
                id = "k1"
                key = "{}"
                "#,
                key()
            ),
        )?;
        Ok(())
    }

    #[test]
    fn minimal_file_with_defaults() {
        Jail::expect_with(|jail| {
            minimal(jail)?;
            let c = Config::load(None).map_err(|e| e.to_string())?;
            assert_eq!(c.base_url(), "https://status.example.com");
            assert_eq!(c.listen, default_listen());
            assert!(c.oidc.is_none() && c.tls.is_none());
            assert_eq!(
                c.keyring()
                    .map(|k| k.primary_id().to_owned())
                    .ok()
                    .as_deref(),
                Some("k1")
            );
            Ok(())
        });
    }

    #[test]
    fn env_overrides_and_nests() {
        Jail::expect_with(|jail| {
            minimal(jail)?;
            jail.set_env("YASP_LISTEN", "0.0.0.0:9000");
            jail.set_env("YASP_DATABASE__URL", "postgres://u:p@db/yasp");
            jail.set_env("YASP_SERVER__TRUSTED_PROXIES", "[\"10.0.0.0/8\"]");
            jail.set_env("YASP_LOG_FORMAT", "pretty"); // a CLI flag, not config: ignored
            jail.set_env("YASP_TEST_DB", "sqlite"); // unrelated: ignored
            let c = Config::load(None).map_err(|e| e.to_string())?;
            assert_eq!(c.listen.to_string(), "0.0.0.0:9000");
            assert!(c.database.url.expose_secret().starts_with("postgres://"));
            assert_eq!(c.server.trusted_proxies.len(), 1);
            Ok(())
        });
    }

    #[test]
    fn typos_and_bad_values_are_reported() {
        Jail::expect_with(|jail| {
            minimal(jail)?;
            let base = std::fs::read_to_string("yasp.toml").unwrap_or_default();
            let check = |extra: &str, want: &str| -> figment::error::Result<()> {
                std::fs::write("yasp.toml", format!("{base}\n{extra}"))
                    .map_err(|e| e.to_string())?;
                let err = Config::load(None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                assert!(err.contains(want), "{extra:?}: {err}");
                Ok(())
            };
            check("listn = \"x\"", "listn")?;
            check(
                "[server]\ntrusted_proxies = [\"not-a-cidr\"]",
                "trusted_proxies",
            )?;
            check("[saml]\nrole_attribute = \"groups\"", "saml")?;
            check(
                "[saml]\nidp_metadata_file = \"/x.xml\"\n[saml.role_map]\nroot = [\"g\"]",
                "saml.role_map",
            )?;
            check(
                "[oidc]\nissuer = \"https://idp\"\nclient_id = \"x\"\nclient_secret = \"y\"\n[oidc.role_map]\nroot = [\"g\"]",
                "oidc.role_map",
            )?;
            std::fs::write(
                "yasp.toml",
                base.replace("https://status.example.com/", "ftp://x"),
            )
            .map_err(|e| e.to_string())?;
            assert!(
                Config::load(None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default()
                    .contains("base_url")
            );
            std::fs::write("yasp.toml", base.replace("sqlite://", "mysql://"))
                .map_err(|e| e.to_string())?;
            assert!(
                Config::load(None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default()
                    .contains("database.url")
            );
            Ok(())
        });
    }

    #[test]
    fn everything_can_come_from_the_environment() {
        // The container setup: no file, keys as an array of inline tables in one variable.
        Jail::expect_with(|jail| {
            jail.set_env("YASP_BASE_URL", "http://localhost:8080");
            jail.set_env("YASP_DATABASE__URL", "sqlite:///data/yasp.db");
            jail.set_env(
                "YASP_ENCRYPTION__KEYS",
                format!("[{{id=\"k1\",key=\"{}\"}}]", key()),
            );
            jail.set_env("YASP_BOOTSTRAP__ADMIN_EMAILS", "[\"you@example.com\"]");
            let c = Config::load(None).map_err(|e| e.to_string())?;
            assert_eq!(
                c.keyring()
                    .map(|k| k.primary_id().to_owned())
                    .ok()
                    .as_deref(),
                Some("k1")
            );
            assert_eq!(c.bootstrap.admin_emails, vec!["you@example.com"]);
            Ok(())
        });
    }

    #[test]
    fn sqlite_without_a_key_makes_one_and_keeps_it() {
        Jail::expect_with(|jail| {
            std::fs::create_dir("data").map_err(|e| e.to_string())?;
            jail.set_env("YASP_DATABASE__URL", "sqlite://data/yasp.db?mode=rwc");
            let first = Config::load(None).map_err(|e| e.to_string())?;
            assert_eq!(first.base_url(), "http://localhost:8080");
            let file = Path::new("data/yasp.key");
            assert!(file.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(file)
                    .map_err(|e| e.to_string())?
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            let again = Config::load(None).map_err(|e| e.to_string())?;
            assert_eq!(
                first.encryption.keys[0].key.expose_secret(),
                again.encryption.keys[0].key.expose_secret(),
                "the same key on every start"
            );
            assert!(again.keyring().is_ok());
            Ok(())
        });
    }

    #[test]
    fn postgres_without_a_key_is_refused() {
        Jail::expect_with(|jail| {
            jail.set_env("YASP_DATABASE__URL", "postgres://u:p@db/yasp");
            let err = Config::load(None)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("encryption.keys"), "{err}");
            assert!(!Path::new("yasp.key").exists());
            Ok(())
        });
    }

    #[test]
    fn env_reaches_every_section() {
        // the variables README and docs/demo.md tell container users to set
        Jail::expect_with(|jail| {
            minimal(jail)?;
            jail.set_env("YASP_EMAIL_LOGIN__ENABLED", "true");
            jail.set_env("YASP_DEMO__ENABLED", "true");
            let c = Config::load(None).map_err(|e| e.to_string())?;
            assert!(c.email_login.enabled);
            assert!(c.demo.enabled);
            Ok(())
        });
    }

    #[test]
    fn secrets_are_redacted_from_debug() {
        Jail::expect_with(|jail| {
            minimal(jail)?;
            jail.set_env("YASP_DATABASE__URL", "postgres://u:hunter2@db/yasp");
            let c = Config::load(None).map_err(|e| e.to_string())?;
            let dbg = format!("{c:?}");
            assert!(!dbg.contains("hunter2"), "{dbg}");
            assert!(!dbg.contains("base64:"), "{dbg}");
            Ok(())
        });
    }

    #[test]
    fn missing_explicit_file_is_an_error() {
        let err = Config::load(Some(Path::new("/nonexistent/yasp.toml")))
            .err()
            .map(|e| e.to_string());
        assert!(err.unwrap_or_default().contains("does not exist"));
    }
}
