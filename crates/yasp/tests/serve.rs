//! `serve` end to end, in-process: real listener, real database file, two instances.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yasp::config::{Bootstrap, Config, Database, Encryption, KeyEntry, SelfMonitor, Server, Vapid};
use yasp::leader::LeaseTiming;
use yasp::serve::{self, Options};
use yasp_crypto::MasterKey;

fn config(db: &Path, key: &str) -> Config {
    Config {
        base_url: "http://status.test".into(),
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

fn fast() -> Options {
    Options {
        lease: LeaseTiming {
            ttl: Duration::from_millis(1_500),
            renew_every: Duration::from_millis(100),
        },
        no_jitter: true,
        engine: Default::default(),
    }
}

/// Minimal HTTP/1.1 GET, to avoid pulling an HTTP client into dev-dependencies.
async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).await.unwrap();
    let status = buf[9..12].parse().unwrap();
    let body = buf
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

async fn wait_for(rx: &mut tokio::sync::watch::Receiver<bool>, want: bool) {
    tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|v| *v == want))
        .await
        .expect("timed out waiting for leadership change")
        .unwrap();
}

fn temp_db() -> PathBuf {
    std::env::temp_dir().join(format!("yasp-serve-{}.db", uuid::Uuid::now_v7()))
}

fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_health_and_fails_over_the_lease() {
    let db = temp_db();
    let key = MasterKey::generate("k1").unwrap().encode().to_string();

    let a = serve::start(config(&db, &key), fast()).await.unwrap();
    let mut a_leader = a.leader.clone();
    wait_for(&mut a_leader, true).await;

    let b = serve::start(config(&db, &key), fast()).await.unwrap();
    let mut b_leader = b.leader.clone();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!*b_leader.borrow(), "only one leader at a time");

    let (code, body) = http_get(a.addr, "/healthz").await;
    assert_eq!((code, body.as_str()), (200, "ok\n"));
    let (code, body) = http_get(b.addr, "/readyz").await;
    assert_eq!(code, 200, "a standby is ready: it serves pages");
    assert!(body.contains("\"leader\":false"), "{body}");
    let (_, body) = http_get(a.addr, "/readyz").await;
    assert!(body.contains("\"leader\":true"), "{body}");

    // graceful stop releases the lease; the standby takes over without waiting for expiry
    let stopped = std::time::Instant::now();
    a.stop().await.unwrap();
    wait_for(&mut b_leader, true).await;
    assert!(
        stopped.elapsed() < Duration::from_millis(1_400),
        "took over before the TTL ran out"
    );

    b.stop().await.unwrap();
    cleanup(&db);
}

#[tokio::test]
async fn refuses_to_start_with_the_wrong_key() {
    let db = temp_db();
    let right = MasterKey::generate("k1").unwrap().encode().to_string();
    let wrong = MasterKey::generate("k1").unwrap().encode().to_string();
    serve::start(config(&db, &right), fast())
        .await
        .unwrap()
        .stop()
        .await
        .unwrap();
    let err = serve::start(config(&db, &wrong), fast()).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("does not match this database"),
        "{err:#}"
    );
    cleanup(&db);
}
