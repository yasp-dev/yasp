//! `yasp serve`: migrate, check the encryption key, take or wait for the leader lease, and
//! serve HTTP until shutdown.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use secrecy::ExposeSecret;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use yasp_web::{AppState, Metrics};

use crate::config::Config;
use crate::leader::{self, LeaseTiming};

/// Runtime knobs that aren't user config (tests shorten them).
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Lease timing.
    pub lease: LeaseTiming,
    /// Start local-probe checks without their jitter (tests).
    pub no_jitter: bool,
    /// Engine timing.
    pub engine: crate::engine_task::EngineOptions,
}

/// A running server, for tests and the binary.
#[derive(Debug)]
pub struct Running {
    /// The bound address (useful with port 0).
    pub addr: SocketAddr,
    /// Leader flag.
    pub leader: tokio::sync::watch::Receiver<bool>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Running {
    /// Signals shutdown and waits until the server has drained and released the lease.
    ///
    /// # Errors
    /// Whatever the server task failed with.
    pub async fn stop(self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        self.task.await.context("server task panicked")?
    }

    /// Waits until the server stops on its own or `shutdown` is triggered elsewhere.
    ///
    /// # Errors
    /// Whatever the server task failed with.
    pub async fn wait(self) -> anyhow::Result<()> {
        self.task.await.context("server task panicked")?
    }

    /// The shutdown token; cancel it to stop the server.
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }
}

/// Starts the server and returns once it is listening.
///
/// # Errors
/// Database, migration, key-check or bind failures, all fatal at startup.
pub async fn start(config: Config, opts: Options) -> anyhow::Result<Running> {
    let keyring = config.keyring().context("loading encryption.keys")?;
    let db = yasp_db::connect(config.database.url.expose_secret())
        .await
        .context("connecting to the database")?;
    let report = yasp_db::migrate::run(&db)
        .await
        .context("migrating the database")?;
    if !report.applied.is_empty() {
        tracing::info!(count = report.applied.len(), "migrations applied");
    }
    if yasp_db::repo::secrets::ensure_key_check(&db, &keyring)
        .await
        .context("checking the encryption key")?
    {
        tracing::info!(
            key_id = keyring.primary_id(),
            "stored the encryption key check"
        );
    }

    let shutdown = CancellationToken::new();
    let holder = format!("{}/{}", hostname(), uuid::Uuid::now_v7());
    let (leader_rx, lease_task) = leader::spawn(db.clone(), holder, opts.lease, shutdown.clone());

    let role_map = |m: &std::collections::BTreeMap<String, Vec<String>>, claim: &str| {
        yasp_web::auth::RoleMapping {
            claim: claim.to_owned(),
            map: m
                .iter()
                .filter_map(|(role, values)| Some((role.parse().ok()?, values.clone())))
                .collect(),
            bootstrap_emails: config.bootstrap.admin_emails.clone(),
            bootstrap_claim: config.bootstrap.admin_claim.clone(),
        }
    };
    let saml = match &config.saml {
        None => None,
        Some(s) => {
            yasp_checks::install_crypto_provider();
            let xml = match (&s.idp_metadata_url, &s.idp_metadata_file) {
                (Some(url), _) => reqwest::Client::new()
                    .get(url)
                    .timeout(std::time::Duration::from_secs(20))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .with_context(|| format!("fetching the SAML IdP metadata from {url}"))?
                    .text()
                    .await
                    .context("reading the SAML IdP metadata")?,
                (None, Some(path)) => std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?,
                (None, None) => anyhow::bail!("[saml] needs idp_metadata_url or idp_metadata_file"),
            };
            Some(yasp_web::auth::SamlSettings {
                idp_metadata_xml: xml,
                roles: role_map(&s.role_map, &s.role_attribute),
                email_attribute: s.email_attribute.clone(),
                name_attribute: s.name_attribute.clone(),
            })
        }
    };
    let auth = if config.oidc.is_none()
        && saml.is_none()
        && !config.email_login.enabled
        && !config.demo.enabled
    {
        tracing::warn!("no [oidc], [saml] or [email_login] configured: the dashboard is disabled");
        None
    } else {
        Some(
            yasp_web::auth::Auth::new(yasp_web::auth::AuthSettings {
                base_url: config.base_url().to_owned(),
                oidc: config.oidc.as_ref().map(|o| yasp_web::auth::OidcLogin {
                    issuer: o.issuer.clone(),
                    client_id: o.client_id.clone(),
                    client_secret: o.client_secret.clone(),
                }),
                saml,
                email_login: config.email_login.enabled,
                demo: config.demo.enabled,
                roles: config.oidc.as_ref().map_or_else(
                    || role_map(&Default::default(), "groups"),
                    |o| role_map(&o.role_map, &o.role_claim),
                ),
                keyring: keyring.clone(),
                lifetimes: yasp_db::repo::sessions::Lifetimes::default(),
            })
            .context("setting up sign-in")?,
        )
    };
    let probe_api = Arc::new(yasp_web::probe_api::ProbeApiConfig {
        trusted_proxies: config.server.trusted_proxies.clone(),
        ..yasp_web::probe_api::ProbeApiConfig::for_base_url(config.base_url())
    });
    // page views are counted in memory and written once a minute, by every instance
    let views = {
        let (db, stop) = (db.clone(), shutdown.clone());
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                let last = tokio::select! {
                    _ = every.tick() => false,
                    () = stop.cancelled() => true,
                };
                if let Err(e) = yasp_web::views::flush(&db).await {
                    tracing::warn!(error = %e, "saving page view counts failed");
                }
                if last {
                    break;
                }
            }
        })
    };
    let local_probe = tokio::spawn(crate::local_probe::run(
        db.clone(),
        keyring.clone(),
        probe_api.canaries.clone(),
        leader_rx.clone(),
        shutdown.clone(),
        opts.no_jitter,
    ));
    let engine = tokio::spawn(crate::engine_task::run(
        db.clone(),
        leader_rx.clone(),
        shutdown.clone(),
        opts.engine,
    ));
    let outbound = yasp_checks::Policy::from(&yasp_proto::NetworkPolicy {
        deny_private: true,
        allow: config.server.outbound_allow.clone(),
    });
    let worker =
        yasp_notify::worker::Worker::new(db.clone(), keyring.clone(), outbound, config.base_url())
            .map_err(|e| anyhow::anyhow!("setting up notifications: {e}"))?
            .with_vapid_subject(config.vapid.subject.as_deref().unwrap_or_default());
    if config
        .oidc
        .as_ref()
        .is_some_and(|o| o.api_audience.is_some())
    {
        tracing::warn!("oidc.api_audience is set but not used yet; it is ignored");
    }
    let notifier = tokio::spawn(crate::notify_task::run(
        db.clone(),
        worker.clone(),
        leader_rx.clone(),
        shutdown.clone(),
    ));
    let state = AppState {
        db: db.clone(),
        leader: leader_rx.clone(),
        metrics: Arc::new(Metrics::new(env!("CARGO_PKG_VERSION"))),
        metrics_token_sha256: config
            .server
            .metrics_token
            .as_ref()
            .map(|t| yasp_crypto::token::sha256_hex(t.expose_secret().as_bytes())),
        auth,
        keyring: keyring.clone(),
        probe_api,
        notifier: Some(worker),
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, base_url = config.base_url(), "listening");

    let app = yasp_web::router(state);
    let static_copy = tokio::spawn(crate::static_copy::run(
        db.clone(),
        keyring.clone(),
        app.clone(),
        crate::static_copy::client(yasp_checks::Policy::from(&yasp_proto::NetworkPolicy {
            deny_private: true,
            allow: config.server.outbound_allow.clone(),
        }))
        .map_err(|e| anyhow::anyhow!("setting up static copies: {e}"))?,
        config.base_url().to_owned(),
        leader_rx.clone(),
        shutdown.clone(),
    ));
    let stop = shutdown.clone();
    let self_monitor = config.self_monitor.heartbeat_url.clone().map(|url| {
        tokio::spawn(crate::self_monitor::run(
            db.clone(),
            url,
            leader_rx.clone(),
            shutdown.clone(),
        ))
    });
    let tls = match &config.tls {
        Some(t) => Some(
            start_tls(
                &config,
                t,
                &db,
                &keyring,
                leader_rx.clone(),
                shutdown.clone(),
            )
            .await?,
        ),
        None => None,
    };
    let task = tokio::spawn(async move {
        let served = match tls {
            Some((cfg, extra)) => {
                let r = crate::tls::serve(listener, app, cfg, stop).await;
                for t in extra {
                    let _ = t.await;
                }
                r
            }
            None => axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move { stop.cancelled().await })
            .await
            .map_err(anyhow::Error::from),
        };
        // Background tasks see the same token. The lease task releases the lease and exits.
        if let Some(t) = self_monitor {
            let _ = t.await;
        }
        let _ = local_probe.await;
        let _ = views.await;
        let _ = engine.await;
        let _ = notifier.await;
        let _ = static_copy.await;
        let _ = lease_task.await;
        let _ = db.close().await;
        served.context("HTTP server failed")
    });
    Ok(Running {
        addr,
        leader: leader_rx,
        shutdown,
        task,
    })
}

type TlsParts = (Arc<rustls::ServerConfig>, Vec<tokio::task::JoinHandle<()>>);

/// Loads certificates, starts the ACME manager and the plain-HTTP listener.
async fn start_tls(
    config: &Config,
    t: &crate::config::Tls,
    db: &yasp_db::DatabaseConnection,
    keyring: &yasp_crypto::Keyring,
    leader: tokio::sync::watch::Receiver<bool>,
    shutdown: CancellationToken,
) -> anyhow::Result<TlsParts> {
    let certs = Arc::new(crate::tls::Certs::default());
    crate::tls::load_files(t, &certs)?;
    let stored = crate::tls::install_stored(db, keyring, &certs)
        .await
        .context("loading stored certificates")?;
    let challenges: crate::tls::Challenges = Arc::default();
    let mut tasks = Vec::new();
    if let Some(email) = &t.acme_email {
        let base_host = t
            .acme_for_base()
            .then(|| {
                url::Url::parse(config.base_url())
                    .ok()?
                    .host_str()
                    .map(str::to_ascii_lowercase)
            })
            .flatten();
        let acme = crate::tls::Acme {
            db: db.clone(),
            keyring: keyring.clone(),
            email: email.clone(),
            directory: t.directory(),
            ca_file: t.acme_ca_file.clone(),
            base_host,
            challenges: challenges.clone(),
            certs: certs.clone(),
            leader,
        };
        tasks.push(tokio::spawn(acme.run(shutdown.clone())));
    }
    let http = TcpListener::bind(t.http_listen)
        .await
        .with_context(|| format!("binding tls.http_listen {}", t.http_listen))?;
    let router = crate::tls::http_router(challenges, config.listen.port(), db.clone());
    let stop = shutdown.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(e) = axum::serve(http, router)
            .with_graceful_shutdown(async move { stop.cancelled().await })
            .await
        {
            tracing::error!(error = %e, "HTTP listener failed");
        }
    }));
    tracing::info!(stored, acme = t.acme_email.is_some(), http = %t.http_listen, "HTTPS on");
    Ok((crate::tls::server_config(certs)?, tasks))
}

/// Waits for Ctrl-C or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutting down");
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "yasp".to_owned())
}
