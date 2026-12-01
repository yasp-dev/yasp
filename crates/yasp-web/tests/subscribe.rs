//! Public subscriptions, private pages and component groups on the status page.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::{events, groups, pages, subscribers};
use yasp_notify::tokens::{self, Purpose};
use yasp_web::{AppState, Metrics, router};

struct H {
    app: axum::Router,
    db: DatabaseConnection,
    kr: Keyring,
    path: std::path::PathBuf,
}

impl Drop for H {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

async fn harness() -> H {
    let path = std::env::temp_dir().join(format!("yasp-sub-{}.db", uuid::Uuid::now_v7()));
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
    H { app, db, kr, path }
}

async fn send(h: &H, req: Request<Body>) -> (StatusCode, String, Option<String>) {
    let res = h.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let loc = res
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_owned());
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    (status, body, loc)
}

fn form(uri: &str, body: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn email_subscription_flow() {
    let h = harness().await;
    let (s, body, _) = send(&h, get("/subscribe")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("name=\"website\"") && body.contains("Get updates"));
    assert!(!body.contains("id=\"push\""), "no push without a VAPID key");

    // a bad address re-renders the form with the error
    let (s, body, _) = send(&h, form("/subscribe", "email=nope")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("you@example.com"));

    // the honeypot answers like success but stores nothing
    let (s, body, _) = send(
        &h,
        form(
            "/subscribe",
            "email=bot%40example.com&website=http%3A%2F%2Fspam",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Check your inbox"));
    let page = pages::default_page(&h.db).await.unwrap().unwrap();
    assert!(
        subscribers::list(&h.db, page.id, None, 10, 0)
            .await
            .unwrap()
            .is_empty()
    );

    // a real sign-up: pending subscriber plus a confirmation event
    let (s, body, _) = send(&h, form("/subscribe", "email=Ann%40Example.com&scope=page")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Check your inbox"));
    let ann = subscribers::list(&h.db, page.id, None, 10, 0)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert!(ann.confirmed_at.is_none());
    let pending = events::pending(&h.db, 10).await.unwrap();
    assert_eq!(pending.last().unwrap().event.kind, "subscriber.confirm");

    // the confirm link shows a button; only the POST confirms (mail scanners prefetch GETs)
    let now = yasp_db::now_ms();
    let t = tokens::make(&h.kr, Purpose::Confirm, ann.id, now);
    let (s, body, _) = send(&h, get(&format!("/s/confirm/{t}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("ann@example.com"));
    assert!(
        subscribers::get(&h.db, ann.id)
            .await
            .unwrap()
            .unwrap()
            .confirmed_at
            .is_none()
    );
    let (s, _, loc) = send(&h, form(&format!("/s/confirm/{t}"), "")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().starts_with("/s/manage/"));
    assert!(
        subscribers::get(&h.db, ann.id)
            .await
            .unwrap()
            .unwrap()
            .confirmed_at
            .is_some()
    );

    // a manage token can't confirm, and a garbage token is a friendly 404
    let m = tokens::make(&h.kr, Purpose::Manage, ann.id, now);
    assert_eq!(
        send(&h, get(&format!("/s/confirm/{m}"))).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&h, get("/s/manage/garbage")).await.0,
        StatusCode::NOT_FOUND
    );

    // RFC 8058 one-click unsubscribe: a POST with the token, no session, no CSRF
    let (s, body, _) = send(
        &h,
        form(&format!("/s/unsubscribe/{m}"), "List-Unsubscribe=One-Click"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("unsubscribed"));
    assert!(subscribers::get(&h.db, ann.id).await.unwrap().is_none());
}

#[tokio::test]
async fn push_endpoints_want_json() {
    let h = harness().await;
    let sub = r#"{"subscription":{"endpoint":"https://push.example/x","keys":{"p256dh":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","auth":"aaaaaaaaaaaaaaaaaaaaaa"}}}"#;
    let (s, _, _) = send(&h, form("/push/subscribe", sub)).await;
    assert_eq!(
        s,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "a form post can't subscribe someone cross-site"
    );
    let req = Request::post("/push/subscribe")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(sub))
        .unwrap();
    assert_eq!(send(&h, req).await.0, StatusCode::NO_CONTENT);
    let page = pages::default_page(&h.db).await.unwrap().unwrap();
    assert_eq!(subscribers::counts(&h.db, page.id).await.unwrap().push, 1);
    let req = Request::post("/push/unsubscribe")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"endpoint":"https://push.example/x"}"#))
        .unwrap();
    assert_eq!(send(&h, req).await.0, StatusCode::NO_CONTENT);
    assert_eq!(subscribers::counts(&h.db, page.id).await.unwrap().push, 0);
    let (s, body, _) = send(&h, get("/sw.js")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("showNotification"));
}

#[tokio::test]
async fn private_pages_need_a_sign_in_and_hide_feeds() {
    let h = harness().await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    assert_eq!(send(&h, get("/")).await.0, StatusCode::OK);
    pages::update_access(&h.db, page.id, true, true, 30, 1)
        .await
        .unwrap();
    // no sign-in configured in this harness: nobody gets in
    assert_eq!(send(&h, get("/")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&h, get("/feed.atom")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&h, get("/subscribe")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&h, get("/static/theme.js")).await.0,
        StatusCode::OK,
        "built-in files stay reachable"
    );
    pages::update_access(&h.db, page.id, false, false, 30, 2)
        .await
        .unwrap();
    assert_eq!(send(&h, get("/")).await.0, StatusCode::OK);
    let (_, body, _) = send(&h, get("/subscribe")).await;
    assert!(body.contains("Subscriptions are off"));
}

#[tokio::test]
async fn groups_collect_components_and_open_on_trouble() {
    let h = harness().await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let api = components::create(&h.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    let eu = components::create(&h.db, ComponentDef::new("eu", "Frankfurt"), 0)
        .await
        .unwrap();
    let g = groups::create(&h.db, page.id, "Europe").await.unwrap();
    groups::update(&h.db, g.id, "Europe", true).await.unwrap();
    groups::place(&h.db, page.id, eu.id, Some(g.id))
        .await
        .unwrap();
    let (_, body, _) = send(&h, get("/")).await;
    assert!(
        body.contains(
            "<details class=\"grp y-group\"><summary class=\"y-group-head\"><h3>Europe</h3>"
        ),
        "collapsed while healthy"
    );
    assert!(body.contains(">API</h3>"));
    assert!(body.contains("2 components"));
    components::set_override(
        &h.db,
        eu.id,
        yasp_model::ComponentStatus::MajorOutage,
        None,
        None,
        None,
        5,
    )
    .await
    .unwrap();
    yasp_db::repo::state::record_component_status(
        &h.db,
        eu.id,
        &yasp_engine::ComponentEval {
            status: yasp_model::ComponentStatus::MajorOutage,
            source: yasp_model::StatusSource::Override,
            auto_status: yasp_model::ComponentStatus::Operational,
            auto_stale: false,
        },
        6,
    )
    .await
    .unwrap();
    let (_, body, _) = send(&h, get("/")).await;
    assert!(body.contains("<details class=\"grp y-group\" open><summary class=\"y-group-head\"><h3>Europe</h3><span class=\"st y-badge y-status m\" data-status=\"major\">Major outage</span>"));
    let _ = api;
}

#[tokio::test]
async fn slack_teams_and_webhooks_subscribe_from_the_same_form() {
    let h = harness().await;
    let (_, page, _) = send(&h, get("/subscribe")).await;
    assert!(page.contains(r#"value="slack""#) && page.contains("Microsoft Teams"));
    let (s, body, _) = send(
        &h,
        form(
            "/subscribe",
            "via=slack&hook_url=https%3A%2F%2Fexample.com%2Fx&scope=page",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body.contains("hooks.slack.com"),
        "says what a Slack address looks like"
    );
    let (s, body, _) = send(
        &h,
        form(
            "/subscribe",
            "via=slack&hook_url=https%3A%2F%2Fhooks.slack.com%2Fservices%2FT0%2FB0%2Fabc&scope=page",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Confirm in your channel"));
    let (s, _, _) = send(
        &h,
        form(
            "/subscribe",
            "via=webhook&hook_url=https%3A%2F%2Fops.example.com%2Fyasp&scope=page",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}
