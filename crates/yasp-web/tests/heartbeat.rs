//! The heartbeat receiver.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::results;
use yasp_model::Outcome;
use yasp_web::{AppState, Metrics, router};

#[tokio::test]
async fn pings_failures_unknown_tokens_and_rate_limit() {
    let path = std::env::temp_dir().join(format!("yasp-hb-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let app = router(AppState {
        db: db.clone(),
        leader: rx,
        metrics: Arc::new(Metrics::new("t")),
        metrics_token_sha256: None,
        auth: None,
        keyring: kr.clone(),
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(
            "http://t",
        )),
        notifier: None,
    });
    let m = monitors::create(&db, &kr, MonitorDef::heartbeat("job", "Job", 60), 0)
        .await
        .unwrap();
    let token = monitors::heartbeat_token(&db, &kr, m.id).await.unwrap();
    let hit = |method: &'static str, uri: String| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };

    assert_eq!(hit("GET", format!("/hb/{token}")).await, StatusCode::OK);
    assert_eq!(
        hit("POST", format!("/hb/{token}")).await,
        StatusCode::TOO_MANY_REQUESTS,
        "1/s per token"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1_050)).await;
    assert_eq!(
        hit("POST", format!("/hb/{token}/fail")).await,
        StatusCode::OK
    );
    assert_eq!(
        hit("GET", "/hb/hb_unknown".into()).await,
        StatusCode::NOT_FOUND
    );

    let rows = results::latest(&db, m.id, 10).await.unwrap();
    let outcomes: Vec<_> = rows
        .iter()
        .map(|r| (r.result.outcome, r.result.probe_id))
        .collect();
    assert_eq!(outcomes, vec![(Outcome::Down, None), (Outcome::Up, None)]);
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{s}", path.display()));
    }
}
