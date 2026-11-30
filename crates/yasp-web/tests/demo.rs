//! The read-only public demo (`[demo]`): anyone can sign in and look around, nothing can be
//! changed, people and push tokens stay hidden, and status pages take no subscriptions.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::sessions::{self, Lifetimes};
use yasp_db::repo::{components, monitors, pages, users};
use yasp_web::auth::{Auth, AuthSettings, RoleMapping};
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

async fn harness(demo: bool) -> H {
    harness_with(demo, true).await
}

async fn harness_with(demo: bool, email_login: bool) -> H {
    let path = std::env::temp_dir().join(format!("yasp-demo-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let auth = Auth::new(AuthSettings {
        base_url: "http://status.test".into(),
        oidc: None,
        saml: None,
        roles: RoleMapping {
            claim: "groups".into(),
            ..RoleMapping::default()
        },
        keyring: kr.clone(),
        lifetimes: Lifetimes::default(),
        email_login,
        demo,
    })
    .unwrap();
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let app = router(AppState {
        db: db.clone(),
        leader: rx,
        metrics: Arc::new(Metrics::new("t")),
        metrics_token_sha256: None,
        auth: Some(auth),
        keyring: kr.clone(),
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(
            "http://status.test",
        )),
        notifier: None,
    });
    H { app, db, kr, path }
}

struct Res {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<String>,
    body: String,
}

async fn send(h: &H, req: Request<Body>) -> Res {
    let res = h.app.clone().oneshot(req).await.unwrap();
    Res {
        status: res.status(),
        location: res
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned()),
        cookies: res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect(),
        body: String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap(),
    }
}

fn req(method: &str, uri: &str, cookie: Option<&str>) -> axum::http::request::Builder {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::USER_AGENT, "Mozilla/5.0 Firefox/140.0")
        .header("sec-fetch-site", "same-origin");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    r
}

async fn get(h: &H, uri: &str, cookie: Option<&str>) -> Res {
    send(h, req("GET", uri, cookie).body(Body::empty()).unwrap()).await
}

async fn post(h: &H, uri: &str, cookie: Option<&str>, body: &str) -> Res {
    send(
        h,
        req("POST", uri, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_owned()))
            .unwrap(),
    )
    .await
}

/// Signs in through the demo button: the session cookie and its CSRF token.
async fn demo_visitor(h: &H) -> (String, String) {
    let r = post(h, "/signin/demo", None, "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location.as_deref(), Some("/admin"));
    let cookie = r
        .cookies
        .iter()
        .find(|c| c.starts_with("yasp_session="))
        .unwrap()
        .clone();
    let page = get(h, "/admin", Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    let csrf = page
        .body
        .split("<meta name=\"csrf\" content=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap()
        .to_owned();
    (cookie, csrf)
}

#[tokio::test]
async fn anyone_can_look_around() {
    let h = harness(true).await;
    let login = get(&h, "/admin/login", None).await;
    assert!(
        login.body.contains("action=\"/signin/demo\""),
        "{}",
        login.body
    );
    assert!(login.body.contains("Explore the demo dashboard"));
    // the owner's own way in is still there
    assert!(login.body.contains("action=\"/signin/email\""));

    let (cookie, _) = demo_visitor(&h).await;
    let home = get(&h, "/admin", Some(&cookie)).await;
    assert!(home.body.contains("class=\"demo-bar\""));
    assert!(home.body.contains("Demo visitor"));
    // every screen opens, settings included
    for path in [
        "/admin/monitors",
        "/admin/pages",
        "/admin/probes",
        "/admin/config",
    ] {
        let r = get(&h, path, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
    }
    // a second visitor shares the account, with a session of their own
    let (other, _) = demo_visitor(&h).await;
    assert_ne!(other, cookie);
}

#[tokio::test]
async fn the_demo_alone_is_enough_to_sign_in() {
    let h = harness_with(true, false).await;
    let login = get(&h, "/admin/login", None).await;
    assert_eq!(login.status, StatusCode::OK);
    assert!(login.body.contains("action=\"/signin/demo\""));
    assert!(!login.body.contains("/signin/email"));
    assert!(!login.body.contains("if you run this yasp"));
    demo_visitor(&h).await;
}

#[tokio::test]
async fn nothing_can_be_changed() {
    let h = harness(true).await;
    let (cookie, csrf) = demo_visitor(&h).await;
    let body = format!("_csrf={csrf}&name=Payments&slug=payments");
    let r = send(
        &h,
        req("POST", "/admin/components", Some(&cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::REFERER, "http://status.test/admin/components?x=1")
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let back = r.location.unwrap();
    assert_eq!(back, "/admin/components?demo=readonly");
    assert!(components::list(&h.db).await.unwrap().is_empty());

    // a referrer elsewhere doesn't steer the redirect
    let r = send(
        &h,
        req("POST", "/admin/components", Some(&cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::REFERER, "https://evil.example/admin")
            .body(Body::from(format!("_csrf={csrf}&name=X&slug=x")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.location.as_deref(), Some("/admin?demo=readonly"));

    // "Test now" gets an answer it can show, and runs nothing
    let r = send(
        &h,
        req("POST", "/admin/monitors/test", Some(&cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-yasp-test", "1")
            .body(Body::from(format!(
                "_csrf={csrf}&kind=http&url=https://example.com"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("turned off in the read-only demo"));

    // the cross-origin guard still comes first
    let r = send(
        &h,
        Request::builder()
            .method("POST")
            .uri("/admin/components")
            .header(header::COOKIE, &cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // signing out works
    let r = post(&h, "/admin/logout", Some(&cookie), &format!("_csrf={csrf}")).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get(&h, "/admin", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn people_and_push_tokens_stay_hidden() {
    let h = harness(true).await;
    let (cookie, _) = demo_visitor(&h).await;
    let home = get(&h, "/admin", Some(&cookie)).await;
    assert!(!home.body.contains("href=\"/admin/users\""));
    assert!(!home.body.contains("href=\"/admin/audit\""));
    for path in ["/admin/users", "/admin/audit", "/admin/audit.csv"] {
        let r = get(&h, path, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }

    let hb = monitors::create(
        &h.db,
        &h.kr,
        monitors::MonitorDef::heartbeat("backup", "Nightly backup", 86_400),
        0,
    )
    .await
    .unwrap();
    let token = monitors::heartbeat_token(&h.db, &h.kr, hb.id)
        .await
        .unwrap();
    let page = get(&h, &format!("/admin/monitors/{}", hb.id), Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.contains("/hb/token-hidden-in-the-demo"),
        "{}",
        page.body
    );
    assert!(!page.body.contains(&token));

    // nor a webhook's signing secret
    let ch = yasp_db::repo::channels::create(
        &h.db,
        &h.kr,
        "hook",
        "Hook",
        yasp_db::repo::channels::ChannelConfig::Webhook {
            url: "https://hooks.example.com/x".into(),
        },
        0,
    )
    .await
    .unwrap();
    let secret = yasp_db::repo::channels::webhook_secret(&h.db, &h.kr, ch.id)
        .await
        .unwrap();
    let page = get(&h, "/admin/notifications", Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Hook"));
    assert!(!page.body.contains(&secret));
    assert!(!page.body.contains("whsec_"));
}

#[tokio::test]
async fn status_pages_say_so_and_take_no_subscriptions() {
    let h = harness(true).await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    assert!(page.allow_subscribe);
    let index = get(&h, "/", None).await;
    assert_eq!(index.status, StatusCode::OK);
    assert!(index.body.contains("class=\"demo-bar\""));
    assert!(index.body.contains("href=\"/admin/login\""));
    assert!(!index.body.contains("href=\"/subscribe\""));

    let r = post(
        &h,
        "/subscribe",
        None,
        "kind=email&email=someone%40example.com",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let counts = yasp_db::repo::subscribers::counts(&h.db, page.id)
        .await
        .unwrap();
    assert_eq!(counts.email, 0);
    let r = send(
        &h,
        req("POST", "/push/subscribe", None)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn off_means_off() {
    let h = harness(false).await;
    let login = get(&h, "/admin/login", None).await;
    assert!(!login.body.contains("/signin/demo"));
    assert_eq!(
        post(&h, "/signin/demo", None, "").await.status,
        StatusCode::NOT_FOUND
    );
    assert!(!get(&h, "/", None).await.body.contains("class=\"demo-bar\""));

    // a demo session from when it was on is signed out, never an admin
    let user = users::ensure_demo_account(&h.db, 0).await.unwrap();
    let token = "left-over-demo-session";
    sessions::create(
        &h.db,
        &yasp_crypto::token::sha256_hex(token.as_bytes()),
        user.id,
        yasp_model::Role::Admin,
        &[7u8; 32],
        None,
        Lifetimes::default(),
        yasp_db::now_ms(),
    )
    .await
    .unwrap();
    let cookie = format!("yasp_session={token}");
    let r = get(&h, "/admin", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location.unwrap().starts_with("/admin/login"));
}

#[tokio::test]
async fn nothing_that_points_at_real_people() {
    let h = harness(true).await;
    let (cookie, _) = demo_visitor(&h).await;
    for path in [
        "/admin/subscribers",
        "/admin/subscribers.csv",
        "/admin/config.json",
    ] {
        let r = get(&h, path, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    let home = get(&h, "/admin", Some(&cookie)).await;
    assert!(!home.body.contains("href=\"/admin/subscribers\""));

    // where alerts go stays hidden
    yasp_db::repo::channels::create(
        &h.db,
        &h.kr,
        "ops",
        "Ops",
        yasp_db::repo::channels::ChannelConfig::Email {
            to: vec!["oncall@realcompany.test".into()],
        },
        0,
    )
    .await
    .unwrap();
    let page = get(&h, "/admin/notifications", Some(&cookie)).await;
    assert!(page.body.contains("Ops"));
    assert!(!page.body.contains("oncall@realcompany.test"));

    // a private page: the demo visitor is just another anonymous visitor
    let p = pages::create(&h.db, "Partners", "partners", 0)
        .await
        .unwrap();
    pages::update_access(&h.db, p.id, true, false, 0, 0)
        .await
        .unwrap();
    let r = get(&h, "/p/partners/", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}
