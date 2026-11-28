//! The OpenID Connect relying party: discovery (cached, lazily, so an IdP outage never
//! stops yasp from starting), Authorization Code + PKCE, and ID-token verification with an
//! algorithm allowlist (plan §9.1).

use std::time::{Duration, Instant};

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, HttpRequest, HttpResponse, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::RwLock;

/// How long discovery metadata (including the JWKS) is trusted before refetching.
const METADATA_TTL: Duration = Duration::from_secs(3600);
/// A verification failure refetches metadata (new signing keys), at most this often.
const REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// Largest IdP response accepted.
const MAX_RESPONSE: usize = 1024 * 1024;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// OIDC failures. Messages are for logs; users see a generic error page.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// Discovery or JWKS fetch failed.
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),
    /// The code exchange failed.
    #[error("OIDC token exchange failed: {0}")]
    Exchange(String),
    /// The ID token is missing or invalid.
    #[error("invalid ID token: {0}")]
    IdToken(String),
    /// Misconfiguration (bad URLs).
    #[error("OIDC configuration: {0}")]
    Config(String),
}

/// OIDC settings.
#[derive(Debug)]
pub struct OidcSettings {
    /// Issuer URL.
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: SecretString,
    /// Our callback URL (`{base_url}/admin/auth/callback`).
    pub redirect_url: String,
}

/// What [`Oidc::begin`] returns: send the user to `url`, remember the rest in the login
/// cookie.
#[derive(Debug)]
pub struct Begin {
    /// IdP authorization URL.
    pub url: String,
    /// `state` parameter.
    pub state: String,
    /// `nonce` the ID token must echo.
    pub nonce: String,
    /// PKCE verifier for the code exchange.
    pub pkce_verifier: String,
}

/// Verified identity from an ID token.
#[derive(Debug)]
pub struct Verified {
    /// `iss`.
    pub issuer: String,
    /// `sub`.
    pub subject: String,
    /// `email`.
    pub email: Option<String>,
    /// `email_verified == true`.
    pub email_verified: bool,
    /// `name`.
    pub name: Option<String>,
    /// The whole (verified) payload, for reading the role claim.
    pub payload: serde_json::Value,
}

/// The relying party.
#[derive(Debug)]
pub struct Oidc {
    settings: OidcSettings,
    http: reqwest::Client,
    cache: RwLock<Option<(CoreProviderMetadata, Instant)>>,
}

#[derive(Debug, thiserror::Error)]
enum HttpError {
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    #[error("response larger than {MAX_RESPONSE} bytes")]
    TooLarge,
    #[error(transparent)]
    Http(#[from] openidconnect::http::Error),
}

async fn send(http: reqwest::Client, req: HttpRequest) -> Result<HttpResponse, HttpError> {
    let (parts, body) = req.into_parts();
    let res = http
        .request(parts.method, parts.uri.to_string())
        .headers(parts.headers)
        .body(body)
        .send()
        .await?;
    if res
        .content_length()
        .is_some_and(|l| l > MAX_RESPONSE as u64)
    {
        return Err(HttpError::TooLarge);
    }
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.bytes().await?;
    if bytes.len() > MAX_RESPONSE {
        return Err(HttpError::TooLarge);
    }
    let mut out = openidconnect::http::Response::builder()
        .status(status)
        .body(bytes.to_vec())?;
    *out.headers_mut() = headers;
    Ok(out)
}

impl Oidc {
    /// The configured issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.settings.issuer
    }

    /// A relying party. Nothing is fetched until the first login.
    ///
    /// # Errors
    /// The HTTP client couldn't be built.
    pub fn new(settings: OidcSettings) -> Result<Self, OidcError> {
        crate::install_crypto_provider();
        let http = reqwest::Client::builder()
            // Never follow redirects from the IdP's back channel (SSRF hygiene).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("yasp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| OidcError::Config(e.to_string()))?;
        Ok(Self {
            settings,
            http,
            cache: RwLock::new(None),
        })
    }

    async fn metadata(&self, force: bool) -> Result<CoreProviderMetadata, OidcError> {
        {
            let cache = self.cache.read().await;
            if let Some((m, at)) = cache.as_ref() {
                let fresh = at.elapsed() < METADATA_TTL;
                let too_soon = at.elapsed() < REFRESH_MIN_INTERVAL;
                if (fresh && !force) || (force && too_soon) {
                    return Ok(m.clone());
                }
            }
        }
        let issuer = IssuerUrl::new(self.settings.issuer.clone())
            .map_err(|e| OidcError::Config(e.to_string()))?;
        let http = self.http.clone();
        let m = CoreProviderMetadata::discover_async(issuer, &move |r| send(http.clone(), r))
            .await
            .map_err(|e| OidcError::Discovery(format!("{e}: {}", source_chain(&e))))?;
        *self.cache.write().await = Some((m.clone(), Instant::now()));
        Ok(m)
    }

    fn client(&self, m: CoreProviderMetadata) -> Result<Client, OidcError> {
        Ok(CoreClient::from_provider_metadata(
            m,
            ClientId::new(self.settings.client_id.clone()),
            Some(ClientSecret::new(
                self.settings.client_secret.expose_secret().to_owned(),
            )),
        )
        .set_redirect_uri(
            RedirectUrl::new(self.settings.redirect_url.clone())
                .map_err(|e| OidcError::Config(e.to_string()))?,
        ))
    }

    /// Starts a login: a fresh state, nonce and PKCE pair, and the IdP URL.
    ///
    /// # Errors
    /// Discovery failed.
    pub async fn begin(&self) -> Result<Begin, OidcError> {
        let client = self.client(self.metadata(false).await?)?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge)
            .url();
        Ok(Begin {
            url: url.to_string(),
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            pkce_verifier: verifier.secret().clone(),
        })
    }

    /// Exchanges the authorization code and verifies the ID token (signature, issuer,
    /// audience, expiry, nonce, algorithm). If verification fails, signing keys may have
    /// rotated: metadata is refetched once and verification retried.
    ///
    /// # Errors
    /// [`OidcError`] describing the failure.
    pub async fn finish(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> Result<Verified, OidcError> {
        let client = self.client(self.metadata(false).await?)?;
        let http = self.http.clone();
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|e| OidcError::Config(e.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()))
            .request_async(&move |r| send(http.clone(), r))
            .await
            .map_err(|e| OidcError::Exchange(format!("{e}: {}", source_chain(&e))))?;
        let id_token = token
            .id_token()
            .ok_or_else(|| OidcError::IdToken("the token response has no id_token".into()))?;
        let nonce = Nonce::new(nonce.to_owned());

        let verify = |client: &Client| -> Result<Verified, OidcError> {
            let verifier = client.id_token_verifier().set_allowed_algs(vec![
                CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                CoreJwsSigningAlgorithm::EcdsaP256Sha256,
                CoreJwsSigningAlgorithm::EdDsa,
            ]);
            let claims = id_token
                .claims(&verifier, &nonce)
                .map_err(|e| OidcError::IdToken(e.to_string()))?;
            Ok(Verified {
                issuer: claims.issuer().to_string(),
                subject: claims.subject().to_string(),
                email: claims.email().map(|e| e.to_string()),
                email_verified: claims.email_verified() == Some(true),
                name: claims
                    .name()
                    .and_then(|n| n.get(None))
                    .map(|n| n.to_string()),
                payload: decode_payload(&id_token.to_string())?,
            })
        };
        match verify(&client) {
            Ok(v) => Ok(v),
            Err(first) => {
                tracing::info!(error = %first, "ID token verification failed; refetching IdP keys");
                let fresh = self.client(self.metadata(true).await?)?;
                verify(&fresh)
            }
        }
    }
}

/// Decodes the payload of a JWT whose signature has already been verified.
fn decode_payload(jwt: &str) -> Result<serde_json::Value, OidcError> {
    let bad = || OidcError::IdToken("malformed JWT".into());
    let payload = jwt.split('.').nth(1).ok_or_else(bad)?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(payload.trim_end_matches('=').as_bytes())
        .map_err(|_| bad())?;
    serde_json::from_slice(&bytes).map_err(|_| bad())
}

fn source_chain(e: &dyn std::error::Error) -> String {
    let mut out = Vec::new();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push(s.to_string());
        cur = s.source();
    }
    out.join(": ")
}
