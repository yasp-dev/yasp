//! Dashboard authentication: OIDC login, sessions, CSRF and role checks (plan §9.1–9.4).
//!
//! - `GET /admin/login` starts Authorization Code + PKCE. State, nonce and the PKCE verifier
//!   travel in an encrypted, 10-minute login cookie, so there is no server-side login state.
//! - `GET /admin/auth/callback` verifies everything, maps the role, and creates a session.
//!   The cookie holds 32 random bytes; the database stores only their hash.
//! - Unsafe requests under `/admin` need a same-origin `Sec-Fetch-Site`/`Origin` **and** the
//!   session's CSRF token (header `x-csrf-token` or form field `_csrf`).

pub mod oidc;
pub mod roles;
mod routes;
pub(crate) mod session;

use std::sync::Arc;

use yasp_crypto::Keyring;
use yasp_db::repo::sessions::Lifetimes;

pub use roles::RoleMapping;
pub use routes::routes;
pub(crate) use session::internal as internal_error;
pub use session::{CurrentUser, csrf_guard};

use self::oidc::{Oidc, OidcError, OidcSettings};

/// Everything authentication needs.
#[derive(Debug)]
pub struct Auth {
    pub(crate) oidc: Oidc,
    pub(crate) roles: RoleMapping,
    pub(crate) keyring: Keyring,
    pub(crate) origin: String,
    pub(crate) secure: bool,
    pub(crate) lifetimes: Lifetimes,
}

/// Settings for [`Auth::new`].
#[derive(Debug)]
pub struct AuthSettings {
    /// Public base URL (scheme, host, optional port).
    pub base_url: String,
    /// IdP settings (the redirect URL is derived from `base_url`).
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: secrecy::SecretString,
    /// Role mapping.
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
        let oidc = Oidc::new(OidcSettings {
            issuer: s.issuer,
            client_id: s.client_id,
            client_secret: s.client_secret,
            redirect_url: format!("{base_url}/admin/auth/callback"),
        })?;
        Ok(Arc::new(Self {
            oidc,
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
