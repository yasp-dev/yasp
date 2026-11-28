//! Operational endpoints through the full router (middleware included).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_web::{AppState, Metrics, router};

async fn state(token: Option<&str>, leader: bool) -> (AppState, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("yasp-web-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let (_tx, rx) = watch::channel(leader);
    // keep the sender alive for the test's duration
    std::mem::forget(_tx);
    let s = AppState {
        db,
        leader: rx,
        metrics: Arc::new(Metrics::new("9.9.9")),
        metrics_token_sha256: token.map(|t| yasp_crypto::token::sha256_hex(t.as_bytes())),
        auth: None,
        keyring: yasp_crypto::Keyring::new(vec![yasp_crypto::MasterKey::generate("k1").unwrap()])
            .unwrap(),
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(
            "http://status.test",
        )),
        notifier: None,
    };
    (s, path)
}

async fn get(
    app: &axum::Router,
    uri: &str,
    auth: Option<&str>,
) -> (StatusCode, String, Option<String>) {
    let mut req = Request::get(uri);
    if let Some(a) = auth {
        req = req.header(header::AUTHORIZATION, a);
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let ct = res
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_owned());
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    (status, body, ct)
}

fn cleanup(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn healthz_and_readyz() {
    let (s, path) = state(None, true).await;
    let db = s.db.clone();
    let app = router(s);
    assert_eq!(get(&app, "/healthz", None).await.0, StatusCode::OK);
    let (code, body, _) = get(&app, "/readyz", None).await;
    assert_eq!(code, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"status": "ok", "database": "ok", "leader": true})
    );

    db.close().await.unwrap();
    let (code, body, _) = get(&app, "/readyz", None).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        get(&app, "/healthz", None).await.0,
        StatusCode::OK,
        "liveness ignores the DB"
    );
    assert_eq!(get(&app, "/nope", None).await.0, StatusCode::NOT_FOUND);
    cleanup(&path);
}

#[tokio::test]
async fn metrics_are_exposed_with_route_labels() {
    let (s, path) = state(None, false).await;
    let app = router(s);
    get(&app, "/healthz", None).await;
    get(&app, "/does-not-exist/12345", None).await;
    let (code, body, ct) = get(&app, "/metrics", None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(ct.unwrap().starts_with("application/openmetrics-text"));
    assert!(
        body.contains("yasp_build_info{version=\"9.9.9\"} 1"),
        "{body}"
    );
    assert!(body.contains("yasp_leader 0"), "{body}");
    assert!(body.contains("route=\"/healthz\""), "{body}");
    assert!(body.contains("route=\"unmatched\""), "{body}");
    assert!(!body.contains("12345"), "raw paths never become labels");
    cleanup(&path);
}

#[tokio::test]
async fn metrics_token_is_enforced() {
    let (s, path) = state(Some("s3cret-token"), true).await;
    let app = router(s);
    assert_eq!(
        get(&app, "/metrics", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&app, "/metrics", Some("Bearer wrong")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&app, "/metrics", Some("s3cret-token")).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (code, body, _) = get(&app, "/metrics", Some("Bearer s3cret-token")).await;
    assert_eq!(code, StatusCode::OK);
    assert!(body.contains("yasp_leader 1"));
    cleanup(&path);
}
