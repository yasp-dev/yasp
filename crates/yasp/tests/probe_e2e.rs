//! End to end: a real center (`serve`), a real probe agent and a real HTTP target, in-process.
//! The probe enrolls with a token, receives its assignment, checks the target and uploads;
//! the results land in the database. A restart reuses the credential.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::SecretString;
use tokio_util::sync::CancellationToken;
use yasp::config::{Bootstrap, Config, Database, Encryption, KeyEntry, SelfMonitor, Server, Vapid};
use yasp::serve::{self, Options};
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::probes::{self, NewProbe};
use yasp_db::repo::results;
use yasp_model::{CheckSpec, HttpCheck, Outcome, ProbeStatus};
use yasp_probe::agent::{self, AgentConfig, Exit};
use yasp_proto::NetworkPolicy;

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("yasp-e2e-{name}-{}", uuid::Uuid::now_v7()))
}

fn config(db: &Path, key: &str) -> Config {
    Config {
        base_url: "http://127.0.0.1".into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        database: Database {
            url: SecretString::from(format!("sqlite://{}", db.display())),
        },
        encryption: Encryption {
            keys: vec![KeyEntry {
                id: "k1".into(),
                key: SecretString::from(key.to_owned()),
            }],
        },
        oidc: None,
        saml: None,
        bootstrap: Bootstrap::default(),
        email_login: Default::default(),
        demo: Default::default(),
        server: Server::default(),
        tls: None,
        self_monitor: SelfMonitor::default(),
        vapid: Vapid::default(),
    }
}

async fn target() -> std::net::SocketAddr {
    let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

async fn wait_until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_enrolls_checks_and_uploads() {
    let db_path = temp("db");
    let data_dir = temp("probe");
    let key = MasterKey::generate("k1").unwrap().encode().to_string();
    let keyring = Keyring::new(vec![MasterKey::parse("k1", &key).unwrap()]).unwrap();
    let center = serve::start(config(&db_path, &key), Options::default())
        .await
        .unwrap();
    let db = yasp_db::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();

    // admin side: a probe allowed to reach loopback, a token, and an HTTP monitor assigned to it
    let probe = probes::create(
        &db,
        NewProbe {
            slug: "lab".into(),
            name: "Lab".into(),
            location: None,
            is_local: false,
        },
        0,
    )
    .await
    .unwrap();
    probes::set_network_policy(
        &db,
        probe.id,
        &NetworkPolicy {
            deny_private: true,
            allow: vec!["127.0.0.1/32".into()],
        },
    )
    .await
    .unwrap();
    let token = yasp_crypto::token::random_token(yasp_proto::ENROLL_TOKEN_PREFIX).unwrap();
    probes::set_enrollment(
        &db,
        probe.id,
        &yasp_crypto::token::sha256_hex(token.as_bytes()),
        yasp_db::now_ms() + 60_000,
    )
    .await
    .unwrap();
    let t = target().await;
    let mut def = MonitorDef::new(
        "target",
        "Target",
        CheckSpec::Http(HttpCheck::get(format!("http://{t}/health"))),
    );
    def.schedule.interval_s = 10;
    def.schedule.timeout_ms = 2_000;
    let m = monitors::create(&db, &keyring, def, 0).await.unwrap();
    monitors::set_probes(&db, m.id, &[probe.id]).await.unwrap();

    let cfg = AgentConfig {
        center: format!("http://{}", center.addr),
        data_dir: data_dir.clone(),
        token: Some(token.to_string()),
        ca_file: None,
        no_jitter: true,
    };
    let stop = CancellationToken::new();
    let agent_task = tokio::spawn(agent::run(cfg.clone(), stop.clone()));

    wait_until("an uploaded result", || {
        let db = db.clone();
        async move { !results::latest(&db, m.id, 1).await.unwrap().is_empty() }
    })
    .await;
    let r = &results::latest(&db, m.id, 1).await.unwrap()[0].result;
    assert_eq!(
        (r.outcome, r.http_status, r.probe_id, r.late),
        (Outcome::Up, Some(200), Some(probe.id), false)
    );
    let p = probes::get(&db, probe.id).await.unwrap().unwrap();
    assert_eq!(p.status, ProbeStatus::Active);
    assert!(
        p.clock_offset_ms.is_some_and(|o| o.abs() < 1_000),
        "same host: offset ~0, got {:?}",
        p.clock_offset_ms
    );
    assert!(data_dir.join("credential.json").exists());

    // a one-off test from the dashboard reaches the running probe and comes back
    let test = yasp_db::repo::probe_tests::create(
        &db,
        &keyring,
        probe.id,
        &CheckSpec::Http(HttpCheck::get(format!("http://{t}/health"))),
        2_000,
        yasp_db::now_ms(),
    )
    .await
    .unwrap();
    wait_until("the test's result", || {
        let db = db.clone();
        async move {
            matches!(
                yasp_db::repo::probe_tests::state(&db, test, yasp_db::now_ms())
                    .await
                    .unwrap(),
                Some(yasp_db::repo::probe_tests::State::Done(_))
            )
        }
    })
    .await;
    match yasp_db::repo::probe_tests::state(&db, test, yasp_db::now_ms())
        .await
        .unwrap()
    {
        Some(yasp_db::repo::probe_tests::State::Done(r)) => {
            assert_eq!((r.outcome, r.http_status), (Outcome::Up, Some(200)));
        }
        other => panic!("{other:?}"),
    }

    stop.cancel();
    assert_eq!(agent_task.await.unwrap().unwrap(), Exit::Shutdown);

    // restart without a token: the saved credential is reused and seqs keep increasing
    let first_seq = r.seq.unwrap();
    let stop = CancellationToken::new();
    let again = tokio::spawn(agent::run(
        AgentConfig {
            token: None,
            ..cfg.clone()
        },
        stop.clone(),
    ));
    wait_until("a result after restart", || {
        let db = db.clone();
        async move {
            results::latest(&db, m.id, 1).await.unwrap()[0]
                .result
                .seq
                .unwrap()
                > first_seq
        }
    })
    .await;

    // revoking stops the probe with a distinct exit
    probes::set_status(&db, probe.id, ProbeStatus::Revoked)
        .await
        .unwrap();
    // nudge the long-poll so the probe hears about it promptly
    probes::bump_revs(&db, &[probe.id]).await.unwrap();
    let exit = tokio::time::timeout(Duration::from_secs(30), again)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(exit, Exit::Revoked);

    // new credentials bring it back: the old data directory is kept, the new token given,
    // and the probe enrolls again on its own, as the same probe
    let fresh = "yasp_enr_fresh-token-for-the-same-probe";
    probes::reset_credentials(
        &db,
        probe.id,
        &yasp_crypto::token::sha256_hex(fresh.as_bytes()),
        yasp_db::now_ms() + 3_600_000,
    )
    .await
    .unwrap();
    let before = results::latest(&db, m.id, 1).await.unwrap()[0].id;
    let stop = CancellationToken::new();
    let back = tokio::spawn(agent::run(
        AgentConfig {
            token: Some(fresh.into()),
            ..cfg.clone()
        },
        stop.clone(),
    ));
    wait_until("a result after new credentials", || {
        let db = db.clone();
        async move { results::latest(&db, m.id, 1).await.unwrap()[0].id > before }
    })
    .await;
    assert_eq!(
        probes::get(&db, probe.id).await.unwrap().unwrap().status,
        ProbeStatus::Active
    );
    stop.cancel();
    assert_eq!(back.await.unwrap().unwrap(), Exit::Shutdown);

    db.close().await.unwrap();
    center.stop().await.unwrap();
    let _ = std::fs::remove_dir_all(&data_dir);
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", db_path.display()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_local_probe_checks_when_leader() {
    let db_path = temp("local");
    let key = MasterKey::generate("k1").unwrap().encode().to_string();
    let keyring = Keyring::new(vec![MasterKey::parse("k1", &key).unwrap()]).unwrap();
    let opts = Options {
        no_jitter: true,
        engine: yasp::engine_task::EngineOptions {
            tick: Duration::from_millis(100),
            reload_every: Duration::from_secs(3600), // rely on reload-on-unknown-monitor
            ..Default::default()
        },
        ..Options::default()
    };
    let center = serve::start(config(&db_path, &key), opts).await.unwrap();
    let db = yasp_db::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();

    wait_until("the local probe row", || {
        let db = db.clone();
        async move {
            probes::get_by_slug(&db, yasp::local_probe::SLUG)
                .await
                .unwrap()
                .is_some()
        }
    })
    .await;
    let local = probes::get_by_slug(&db, yasp::local_probe::SLUG)
        .await
        .unwrap()
        .unwrap();
    assert!(local.is_local && local.status == ProbeStatus::Active);
    assert!(local.capabilities.contains(&yasp_proto::Capability::Http));
    probes::set_network_policy(
        &db,
        local.id,
        &NetworkPolicy {
            deny_private: true,
            allow: vec!["127.0.0.1/32".into()],
        },
    )
    .await
    .unwrap();

    let t = target().await;
    let mut def = MonitorDef::new(
        "self",
        "Self",
        CheckSpec::Http(HttpCheck::get(format!("http://{t}/health"))),
    );
    def.schedule.interval_s = 10;
    def.schedule.timeout_ms = 2_000;
    let m = monitors::create(&db, &keyring, def, 0).await.unwrap();
    monitors::set_probes(&db, m.id, &[local.id]).await.unwrap();

    wait_until("a local probe result", || {
        let db = db.clone();
        async move { !results::latest(&db, m.id, 1).await.unwrap().is_empty() }
    })
    .await;
    let r = &results::latest(&db, m.id, 1).await.unwrap()[0].result;
    assert_eq!((r.outcome, r.probe_id), (Outcome::Up, Some(local.id)));

    // the leader's engine turns the result into monitor state
    wait_until("the engine to mark the monitor up", || {
        let db = db.clone();
        async move {
            yasp_db::repo::state::load_monitor_state(&db, m.id)
                .await
                .unwrap()
                .map(|(s, _)| s)
                == Some(yasp_model::MonitorState::Up)
        }
    })
    .await;

    db.close().await.unwrap();
    center.stop().await.unwrap();
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", db_path.display()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_target_produces_a_down_alert() {
    use yasp_db::repo::channels::{self, ChannelConfig};
    let db_path = temp("alert");
    let key = MasterKey::generate("k1").unwrap().encode().to_string();
    let keyring = Keyring::new(vec![MasterKey::parse("k1", &key).unwrap()]).unwrap();
    let mut cfg = config(&db_path, &key);
    cfg.server.outbound_allow = vec!["127.0.0.1/32".into()];
    let opts = Options {
        no_jitter: true,
        engine: yasp::engine_task::EngineOptions {
            tick: Duration::from_millis(100),
            ..Default::default()
        },
        ..Options::default()
    };
    let center = serve::start(cfg, opts).await.unwrap();
    let db = yasp_db::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();

    // a webhook receiver collecting alerts
    let got: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> = std::sync::Arc::default();
    let g = got.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
            let g = g.clone();
            async move {
                g.lock().unwrap().push(v);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    channels::create(
        &db,
        &keyring,
        "ops",
        "Ops",
        ChannelConfig::Webhook { url: hook },
        0,
    )
    .await
    .unwrap();

    wait_until("the local probe row", || {
        let db = db.clone();
        async move {
            probes::get_by_slug(&db, yasp::local_probe::SLUG)
                .await
                .unwrap()
                .is_some()
        }
    })
    .await;
    let local = probes::get_by_slug(&db, yasp::local_probe::SLUG)
        .await
        .unwrap()
        .unwrap();
    probes::set_network_policy(
        &db,
        local.id,
        &NetworkPolicy {
            deny_private: true,
            allow: vec!["127.0.0.1/32".into()],
        },
    )
    .await
    .unwrap();

    // the target is dead: nothing listens on this port
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut def = MonitorDef::new(
        "shop",
        "Shop",
        CheckSpec::Http(HttpCheck::get(format!("http://{dead}/"))),
    );
    def.schedule.interval_s = 10;
    def.schedule.timeout_ms = 1_000;
    def.schedule.retries = 0;
    def.thresholds.down_after = 1;
    let m = monitors::create(&db, &keyring, def, 0).await.unwrap();
    monitors::set_probes(&db, m.id, &[local.id]).await.unwrap();

    wait_until("a monitor.down webhook", || {
        let got = got.clone();
        async move {
            got.lock()
                .unwrap()
                .iter()
                .any(|v| v["event"] == "monitor.down")
        }
    })
    .await;
    let alert = got
        .lock()
        .unwrap()
        .iter()
        .find(|v| v["event"] == "monitor.down")
        .cloned()
        .unwrap();
    assert_eq!(alert["monitor"]["slug"], "shop");
    assert_eq!(alert["state"], "down");

    db.close().await.unwrap();
    center.stop().await.unwrap();
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", db_path.display()));
    }
}
