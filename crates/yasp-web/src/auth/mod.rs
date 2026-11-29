//! Dashboard authentication: OIDC login, sessions, CSRF and role checks (plan §9.1–9.4).
//!
//! - `GET /admin/login` starts Authorization Code + PKCE. State, nonce and the PKCE verifier
//!   travel in an encrypted, 10-minute login cookie, so there is no server-side login state.
//! - `GET /admin/auth/callback` verifies everything, maps the role, and creates a session.
//!   The cookie holds 32 random bytes; the database stores only their hash.
//! - Unsafe requests under `/admin` need a same-origin `Sec-Fetch-Site`/`Origin` **and** the
//!   session's CSRF token (header `x-csrf-token` or form field `_csrf`).
//! - With the `saml` build feature, SAML 2.0 sign-in works alongside or instead of OIDC
//!   (`/saml/login`, `/saml/acs`, `/saml/metadata`); see [`saml`].
//! - With `[email_login]`, invited people (and bootstrap admins) can sign in with a one-time
//!   link sent by email (`/signin/email`, `/signin/link/{token}`).

pub mod oidc;
pub mod roles;
mod routes;
pub mod saml;
pub(crate) mod session;

use std::sync::Arc;

use yasp_crypto::Keyring;
use yasp_db::repo::sessions::Lifetimes;

pub use roles::RoleMapping;
pub(crate) use routes::invite_mail;
pub use routes::{email_routes, routes, saml_routes};
pub use saml::SamlSettings;
pub(crate) use session::internal as internal_error;
pub use session::{CurrentUser, csrf_guard};

use self::oidc::{Oidc, OidcError, OidcSettings};

/// Everything authentication needs.
pub struct Auth {
    pub(crate) oidc: Option<Oidc>,
    pub(crate) saml: Option<saml::Saml>,
    /// Sign-in with links sent by email (invited people and bootstrap admins).
    pub(crate) email: bool,
    /// Read-only demo sign-in for anyone (`[demo]`).
    pub(crate) demo: bool,
    pub(crate) roles: RoleMapping,
    pub(crate) keyring: Keyring,
    pub(crate) origin: String,
    pub(crate) secure: bool,
    pub(crate) lifetimes: Lifetimes,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("oidc", &self.oidc)
            .field("saml", &self.saml.is_some())
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// OIDC settings for [`AuthSettings`].
#[derive(Debug)]
pub struct OidcLogin {
    /// Issuer URL (the redirect URL is derived from the base URL).
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: secrecy::SecretString,
}

/// Settings for [`Auth::new`]: OIDC, SAML, or both.
#[derive(Debug)]
pub struct AuthSettings {
    /// Public base URL (scheme, host, optional port).
    pub base_url: String,
    /// OIDC sign-in.
    pub oidc: Option<OidcLogin>,
    /// SAML sign-in (needs the `saml` build feature).
    pub saml: Option<SamlSettings>,
    /// Sign-in with links sent by email.
    pub email_login: bool,
    /// A public read-only demo: anyone can sign in as the shared demo account.
    pub demo: bool,
    /// Role mapping for OIDC sign-ins.
    pub roles: RoleMapping,
    /// Keyring (login cookies are sealed with it).
    pub keyring: Keyring,
    /// Session lifetimes.
    pub lifetimes: Lifetimes,
}

impl Auth {
    /// Builds the auth layer. Contacts nothing; discovery happens at the first login.
    ///
    /// # Errors
    /// A malformed base URL, or the HTTP client couldn't be built.
    pub fn new(s: AuthSettings) -> Result<Arc<Self>, OidcError> {
        let base = url::Url::parse(&s.base_url).map_err(|e| OidcError::Config(e.to_string()))?;
        let base_url = s.base_url.trim_end_matches('/').to_owned();
        let oidc = s
            .oidc
            .map(|o| {
                Oidc::new(OidcSettings {
                    issuer: o.issuer,
                    client_id: o.client_id,
                    client_secret: o.client_secret,
                    redirect_url: format!("{base_url}/admin/auth/callback"),
                })
            })
            .transpose()?;
        let saml = s
            .saml
            .map(|cfg| saml::Saml::new(&base_url, cfg))
            .transpose()
            .map_err(OidcError::Config)?;
        if oidc.is_none() && saml.is_none() && !s.email_login && !s.demo {
            return Err(OidcError::Config(
                "configure [oidc], [saml], [email_login] or [demo] sign-in".into(),
            ));
        }
        Ok(Arc::new(Self {
            oidc,
            saml,
            email: s.email_login,
            demo: s.demo,
            roles: s.roles,
            keyring: s.keyring,
            origin: base.origin().ascii_serialization(),
            secure: base.scheme() == "https",
            lifetimes: s.lifetimes,
        }))
    }

    /// Cookie name: `__Host-` prefixed (Secure, host-only, path `/`) when served over HTTPS.
    pub(crate) fn cookie_name(&self, base: &str) -> String {
        if self.secure {
            format!("__Host-{base}")
        } else {
            base.to_owned()
        }
    }
}
