//! Built-in HTTPS.
//!
//! - Certificates come from files (`[tls] cert`/`key`) and/or ACME (`acme_email`): one for
//!   the base host and one for each page's custom domain, issued with HTTP-01 challenges and
//!   renewed when a third of their lifetime is left.
//! - ACME state lives in the database (setting `tls.acme`): certificate chains in the clear,
//!   the account and private keys encrypted, so backups and a standby instance have them.
//!   Only the leader issues; every instance reloads them every minute.
//! - A resolver picks the certificate by SNI. `http_listen` answers challenges and redirects
//!   everything else to HTTPS.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail};
use axum::Router;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::{pages, settings};

use crate::config::Tls;

/// The setting holding ACME certificates.
pub const SETTING: &str = "tls.acme";

/// Pending HTTP-01 answers, shared through the database so any instance behind a load
/// balancer can answer the CA (key authorizations are public by design).
const CHALLENGES: &str = "tls.acme.challenges";

const HOUR_MS: i64 = 3_600_000;

/// Certificates in the clear (shown in the dashboard).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Public {
    /// Host → certificate.
    pub certs: BTreeMap<String, CertInfo>,
}

/// One issued certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertInfo {
    /// PEM chain.
    pub chain: String,
    /// Expiry (unix ms).
    pub not_after: i64,
    /// When it was issued (unix ms).
    pub issued_at: i64,
}

/// The encrypted half: the ACME account and the private keys.
#[derive(Default, Serialize, Deserialize)]
struct Private {
    directory: Option<String>,
    account: Option<serde_json::Value>,
    keys: BTreeMap<String, String>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn certified(chain_pem: &str, key_pem: &str) -> anyhow::Result<CertifiedKey> {
    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("reading the certificate chain")?;
    if chain.is_empty() {
        bail!("no certificate in the PEM");
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("reading the private key")?;
    let signing = provider()
        .key_provider
        .load_private_key(key)
        .context("loading the private key")?;
    Ok(CertifiedKey::new(chain, signing))
}

// ------------------------------------------------------------------- certificates ---

/// Certificates by host name, with a fallback (the file certificate).
#[derive(Default)]
pub struct Certs {
    by_host: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    fallback: RwLock<Option<Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Certs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hosts: Vec<String> = self
            .by_host
            .read()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("Certs")
            .field("hosts", &hosts)
            .finish_non_exhaustive()
    }
}

impl Certs {
    fn put(&self, host: &str, key: CertifiedKey) {
        if let Ok(mut m) = self.by_host.write() {
            m.insert(host.to_ascii_lowercase(), Arc::new(key));
        }
    }

    /// Whether any certificate is loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_host.read().map_or(true, |m| m.is_empty())
            && self.fallback.read().map_or(true, |f| f.is_none())
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = hello.server_name()
            && let Some(c) = self.by_host.read().ok()?.get(&name.to_ascii_lowercase())
        {
            return Some(c.clone());
        }
        self.fallback.read().ok()?.clone()
    }
}

/// Loads the file certificate, if configured.
///
/// # Errors
/// Unreadable or invalid files.
pub fn load_files(tls: &Tls, certs: &Certs) -> anyhow::Result<()> {
    if let (Some(c), Some(k)) = (&tls.cert, &tls.key) {
        let chain =
            std::fs::read_to_string(c).with_context(|| format!("reading {}", c.display()))?;
        let key = std::fs::read_to_string(k).with_context(|| format!("reading {}", k.display()))?;
        let ck = certified(&chain, &key).with_context(|| format!("loading {}", c.display()))?;
        if let Ok(mut f) = certs.fallback.write() {
            *f = Some(Arc::new(ck));
        }
    }
    Ok(())
}

async fn load(db: &DatabaseConnection, keyring: &Keyring) -> anyhow::Result<(Public, Private)> {
    let public: Public = settings::get(db, SETTING).await?.unwrap_or_default();
    let private: Private = match settings::secret(db, keyring, SETTING).await? {
        Some(s) => serde_json::from_str(&s).context("reading the stored ACME state")?,
        None => Private::default(),
    };
    Ok((public, private))
}

async fn save(
    db: &DatabaseConnection,
    keyring: &Keyring,
    public: &Public,
    private: &Private,
) -> anyhow::Result<()> {
    let secret = serde_json::to_string(private)?;
    settings::set(
        db,
        keyring,
        SETTING,
        public,
        Some(Some(&secret)),
        yasp_db::now_ms(),
    )
    .await?;
    Ok(())
}

/// Puts every stored ACME certificate into `certs`.
///
/// # Errors
/// Database or decryption errors (a bad certificate is skipped with a warning).
pub async fn install_stored(
    db: &DatabaseConnection,
    keyring: &Keyring,
    certs: &Certs,
) -> anyhow::Result<usize> {
    let (public, private) = load(db, keyring).await?;
    let mut n = 0;
    for (host, info) in &public.certs {
        let Some(key) = private.keys.get(host) else {
            continue;
        };
        match certified(&info.chain, key) {
            Ok(ck) => {
                certs.put(host, ck);
                n += 1;
            }
            Err(e) => tracing::warn!(host, error = %e, "skipping a stored certificate"),
        }
    }
    Ok(n)
}

/// Renew when a third of the lifetime is left (30 of 90 days; 2 of 6 days for short-lived
/// certificates).
fn due(info: Option<&CertInfo>, now: i64) -> bool {
    info.is_none_or(|c| {
        let life = (c.not_after - c.issued_at).max(HOUR_MS);
        now >= c.not_after - life / 3
    })
}

// --------------------------------------------------------------------------- ACME ---

/// Pending HTTP-01 challenges: token → key authorization.
pub type Challenges = Arc<RwLock<HashMap<String, String>>>;

/// Issues and renews certificates.
pub struct Acme {
    /// Database.
    pub db: DatabaseConnection,
    /// Keys for the stored secret.
    pub keyring: Keyring,
    /// Contact email.
    pub email: String,
    /// ACME directory URL.
    pub directory: String,
    /// Root certificate for a private directory's HTTPS.
    pub ca_file: Option<std::path::PathBuf>,
    /// The base host, when it gets an ACME certificate too.
    pub base_host: Option<String>,
    /// Shared with the HTTP listener.
    pub challenges: Challenges,
    /// Shared with the TLS acceptor.
    pub certs: Arc<Certs>,
    /// Only the leader issues.
    pub leader: watch::Receiver<bool>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acme")
            .field("directory", &self.directory)
            .field("base_host", &self.base_host)
            .finish_non_exhaustive()
    }
}

impl Acme {
    /// Adds one answer and/or removes some in the shared table.
    async fn share_challenge(
        &self,
        add: Option<(&str, &str)>,
        remove: &[String],
    ) -> anyhow::Result<()> {
        let mut m: BTreeMap<String, String> = settings::get(&self.db, CHALLENGES)
            .await?
            .unwrap_or_default();
        if let Some((t, a)) = add {
            m.insert(t.to_owned(), a.to_owned());
        }
        for t in remove {
            m.remove(t);
        }
        settings::set(
            &self.db,
            &self.keyring,
            CHALLENGES,
            &m,
            None,
            yasp_db::now_ms(),
        )
        .await?;
        Ok(())
    }

    fn builder(&self) -> anyhow::Result<instant_acme::AccountBuilder> {
        Ok(match &self.ca_file {
            Some(p) => {
                Account::builder_with_root(p).with_context(|| format!("reading {}", p.display()))?
            }
            None => Account::builder()?,
        })
    }

    /// Runs until `stop`: reload every minute, issue what's missing or due.
    pub async fn run(self, stop: CancellationToken) {
        let mut account: Option<Account> = None;
        let mut backoff: HashMap<String, (i64, u32)> = HashMap::new();
        let mut leader = self.leader.clone();
        loop {
            if let Err(e) = self.tick(&mut account, &mut backoff).await {
                tracing::warn!(error = %e, "certificate check failed");
            }
            // every minute, and right away when this instance becomes the leader
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(60)) => {}
                r = leader.changed() => if r.is_err() { return },
            }
        }
    }

    async fn wanted(&self) -> anyhow::Result<Vec<String>> {
        let mut out: Vec<String> = self.base_host.iter().cloned().collect();
        for p in pages::list(&self.db).await? {
            if let Some(d) = p.custom_domain
                && !out.contains(&d)
            {
                out.push(d);
            }
        }
        Ok(out)
    }

    async fn tick(
        &self,
        account: &mut Option<Account>,
        backoff: &mut HashMap<String, (i64, u32)>,
    ) -> anyhow::Result<()> {
        install_stored(&self.db, &self.keyring, &self.certs).await?;
        if !*self.leader.borrow() {
            return Ok(());
        }
        let now = yasp_db::now_ms();
        let (public, _) = load(&self.db, &self.keyring).await?;
        for host in self.wanted().await? {
            if !due(public.certs.get(&host), now)
                || backoff.get(&host).is_some_and(|(next, _)| now < *next)
            {
                continue;
            }
            match self.issue_and_store(account, &host).await {
                Ok(not_after) => {
                    backoff.remove(&host);
                    tracing::info!(host, expires_at_ms = not_after, "certificate issued");
                }
                Err(e) => {
                    let fails = backoff.get(&host).map_or(1, |(_, f)| f + 1);
                    // at most a handful of failed validations an hour, as CAs limit them
                    let wait = (HOUR_MS << (fails - 1).min(5)).min(24 * HOUR_MS);
                    backoff.insert(host.clone(), (now + wait, fails));
                    tracing::warn!(
                        host,
                        error = format!("{e:#}"),
                        retry_in_min = wait / 60_000,
                        "could not get a certificate; check that the host's DNS points at this server and port 80 is reachable"
                    );
                }
            }
        }
        Ok(())
    }

    async fn account(&self, cached: &mut Option<Account>) -> anyhow::Result<Account> {
        if let Some(a) = cached {
            return Ok(a.clone());
        }
        let (public, mut private) = load(&self.db, &self.keyring).await?;
        let reuse = private.directory.as_deref() == Some(self.directory.as_str());
        let account = match private.account.clone().filter(|_| reuse) {
            Some(v) => {
                let creds: AccountCredentials =
                    serde_json::from_value(v).context("reading the ACME account")?;
                self.builder()?
                    .from_credentials(creds)
                    .await
                    .context("loading the ACME account")?
            }
            None => {
                let contact = format!("mailto:{}", self.email);
                let (account, creds) = self
                    .builder()?
                    .create(
                        &NewAccount {
                            contact: &[&contact],
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        self.directory.clone(),
                        None,
                    )
                    .await
                    .with_context(|| format!("creating an ACME account at {}", self.directory))?;
                private.directory = Some(self.directory.clone());
                private.account = Some(serde_json::to_value(&creds)?);
                save(&self.db, &self.keyring, &public, &private).await?;
                tracing::info!(directory = self.directory, "ACME account created");
                account
            }
        };
        *cached = Some(account.clone());
        Ok(account)
    }

    async fn issue_and_store(
        &self,
        cached: &mut Option<Account>,
        host: &str,
    ) -> anyhow::Result<i64> {
        let account = self.account(cached).await?;
        let (chain, key) = self.issue(&account, host).await?;
        let first = CertificateDer::pem_slice_iter(chain.as_bytes())
            .next()
            .context("empty chain")??;
        let not_after = yasp_checks::cert_not_after(first.as_ref())
            .context("reading the certificate's expiry")?;
        let ck = certified(&chain, &key)?;
        // reload just before writing so a concurrent change isn't lost
        let (mut public, mut private) = load(&self.db, &self.keyring).await?;
        public.certs.insert(
            host.to_owned(),
            CertInfo {
                chain,
                not_after,
                issued_at: yasp_db::now_ms(),
            },
        );
        private.keys.insert(host.to_owned(), key);
        save(&self.db, &self.keyring, &public, &private).await?;
        self.certs.put(host, ck);
        Ok(not_after)
    }

    async fn issue(&self, account: &Account, host: &str) -> anyhow::Result<(String, String)> {
        let ids = [Identifier::Dns(host.to_owned())];
        let mut order = account
            .new_order(&NewOrder::new(&ids))
            .await
            .context("placing the order")?;
        let mut tokens = Vec::new();
        let result = async {
            let mut auths = order.authorizations();
            while let Some(a) = auths.next().await {
                let mut a = a?;
                match a.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => bail!("the authorization is {s:?}"),
                }
                let mut ch = a.challenge(ChallengeType::Http01).context("the CA offered no HTTP-01 challenge")?;
                let token = ch.token.clone();
                let answer = ch.key_authorization().as_str().to_owned();
                if let Ok(mut m) = self.challenges.write() {
                    m.insert(token.clone(), answer.clone());
                }
                self.share_challenge(Some((&token, &answer)), &[]).await?;
                tokens.push(token);
                ch.set_ready().await?;
            }
            let status = order.poll_ready(&RetryPolicy::default()).await?;
            if status != OrderStatus::Ready {
                bail!("the order is {status:?}: the CA couldn't fetch http://{host}/.well-known/acme-challenge/…");
            }
            let key = order.finalize().await?;
            let chain = order.poll_certificate(&RetryPolicy::default()).await?;
            Ok((chain, key))
        }
        .await;
        if let Ok(mut m) = self.challenges.write() {
            for t in &tokens {
                m.remove(t);
            }
        }
        if let Err(e) = self.share_challenge(None, &tokens).await {
            tracing::warn!(error = %e, "could not clear shared ACME challenges");
        }
        result
    }
}

// ---------------------------------------------------------------------- listeners ---

#[derive(Clone)]
struct HttpState {
    challenges: Challenges,
    https_port: u16,
    db: DatabaseConnection,
}

/// The plain-HTTP side: ACME challenges, and a redirect to HTTPS for everything else.
pub fn http_router(challenges: Challenges, https_port: u16, db: DatabaseConnection) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(challenge))
        .fallback(to_https)
        .with_state(HttpState {
            challenges,
            https_port,
            db,
        })
}

async fn challenge(State(s): State<HttpState>, Path(token): Path<String>) -> Response {
    let mut found = s
        .challenges
        .read()
        .ok()
        .and_then(|m| m.get(&token).cloned());
    if found.is_none() {
        // issued by another instance (the leader)
        found = settings::get::<_, BTreeMap<String, String>>(&s.db, CHALLENGES)
            .await
            .ok()
            .flatten()
            .and_then(|mut m| m.remove(&token));
    }
    match found {
        Some(k) => ([(header::CONTENT_TYPE, "application/octet-stream")], k).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn to_https(State(s): State<HttpState>, req: axum::extract::Request) -> Response {
    let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
    else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };
    let name = host.rsplit_once(':').map_or(host, |(n, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) {
            n
        } else {
            host
        }
    });
    let port = if s.https_port == 443 {
        String::new()
    } else {
        format!(":{}", s.https_port)
    };
    let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
    Redirect::permanent(&format!("https://{name}{port}{pq}")).into_response()
}

/// The rustls config: TLS 1.2+, HTTP/2 and HTTP/1.1, certificates by SNI.
///
/// # Errors
/// rustls refusing the protocol versions (doesn't happen with the ring provider).
pub fn server_config(certs: Arc<Certs>) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Serves `app` over TLS until `stop`, then lets open connections finish (up to 10 s).
///
/// # Errors
/// Accept failures are logged and retried; this returns only on shutdown.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    cfg: Arc<rustls::ServerConfig>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use tower::ServiceExt;

    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    loop {
        let (tcp, peer): (tokio::net::TcpStream, SocketAddr) = tokio::select! {
            () = stop.cancelled() => break,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let tls =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => return,
                };
            let svc =
                app.map_request(move |mut req: axum::http::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo(peer));
                    req
                });
            let svc = hyper_util::service::TowerToHyperService::new(svc);
            let builder = Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc);
            if let Err(e) = watcher.watch(conn.into_owned()).await {
                tracing::debug!(%peer, error = %e, "connection ended with an error");
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(Duration::from_secs(10), graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("some HTTPS connections were still open at shutdown");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_is_due_with_a_third_left() {
        let day = 24 * HOUR_MS;
        let c = CertInfo {
            chain: String::new(),
            issued_at: 0,
            not_after: 90 * day,
        };
        assert!(due(None, 0));
        assert!(!due(Some(&c), 59 * day));
        assert!(due(Some(&c), 60 * day));
        let short = CertInfo {
            chain: String::new(),
            issued_at: 0,
            not_after: 6 * day,
        };
        assert!(!due(Some(&short), 3 * day));
        assert!(due(Some(&short), 4 * day));
    }
}
