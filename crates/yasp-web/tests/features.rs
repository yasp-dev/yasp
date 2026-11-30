//! Alerts from monitoring tools, the ways into a private page, email sign-in, the
//! maintenance calendar, subscriber import, public metrics, page views and insights, and a
//! page's own header, footer and CSS: through the real router.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use data_encoding::BASE64URL_NOPAD;
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::sessions::{self, Lifetimes};
use yasp_db::repo::users::{self, Login};
use yasp_db::repo::{email_logins, firing, monitors, pages, results};
use yasp_model::*;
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

struct Session {
    cookie: String,
    csrf: String,
}

async fn harness() -> H {
    let path = std::env::temp_dir().join(format!("yasp-features-{}.db", uuid::Uuid::now_v7()));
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
            bootstrap_emails: vec!["boss@example.com".into()],
            ..RoleMapping::default()
        },
        keyring: kr.clone(),
        lifetimes: Lifetimes::default(),
        email_login: true,
        demo: false,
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

async fn session(h: &H, role: Role) -> Session {
    let u = users::record_login(
        &h.db,
        &Login {
            issuer: "i".into(),
            subject: format!("{role}"),
            email: Some(format!("{role}@example.com")),
            claim_role: Some(role),
            ..Default::default()
        },
        0,
    )
    .await
    .unwrap();
    let token = format!("tok-{role}-{}", uuid::Uuid::now_v7());
    let csrf = [7u8; 32];
    sessions::create(
        &h.db,
        &yasp_crypto::token::sha256_hex(token.as_bytes()),
        u.id,
        role,
        &csrf,
        None,
        Lifetimes::default(),
        yasp_db::now_ms(),
    )
    .await
    .unwrap();
    Session {
        cookie: format!("yasp_session={token}"),
        csrf: BASE64URL_NOPAD.encode(&csrf),
    }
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

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

fn req(method: &str, uri: &str, cookie: Option<&str>) -> axum::http::request::Builder {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::USER_AGENT, BROWSER)
        .header("sec-fetch-site", "same-origin");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    r
}

async fn get(h: &H, uri: &str, cookie: Option<&str>) -> Res {
    send(h, req("GET", uri, cookie).body(Body::empty()).unwrap()).await
}

fn form(fields: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        ser.append_pair(k, v);
    }
    ser.finish()
}

async fn post_form(h: &H, uri: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> Res {
    send(
        h,
        req("POST", uri, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form(fields)))
            .unwrap(),
    )
    .await
}

async fn admin_post(h: &H, s: &Session, uri: &str, fields: &[(&str, &str)]) -> Res {
    let mut all = vec![("_csrf", s.csrf.as_str())];
    all.extend_from_slice(fields);
    post_form(h, uri, Some(&s.cookie), &all).await
}

async fn post_json(h: &H, uri: &str, auth: Option<&str>, body: &serde_json::Value) -> Res {
    let mut r = req("POST", uri, None).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = auth {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    send(h, r.body(Body::from(body.to_string())).unwrap()).await
}

// ------------------------------------------------------------------------- alerts ---

#[tokio::test]
async fn alert_monitors_follow_the_tools_alerts() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let r = admin_post(
        &h,
        &admin,
        "/admin/monitors",
        &[
            ("kind", "alerts"),
            ("name", "Payments alerts"),
            ("enabled", "on"),
            ("show_on", "none"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let m = monitors::list(&h.db).await.unwrap().pop().unwrap();
    assert_eq!(m.def.kind, MonitorKind::Alerts);
    assert!(
        monitors::probes_of(&h.db, m.id).await.unwrap().is_empty(),
        "nothing runs it"
    );
    let token = monitors::heartbeat_token(&h.db, &h.kr, m.id).await.unwrap();
    assert!(token.starts_with("al_"));
    let page = get(
        &h,
        &format!("/admin/monitors/{}", m.id),
        Some(&admin.cookie),
    )
    .await;
    assert!(page.body.contains(&format!("/hooks/alerts/{token}")));
    assert!(page.body.contains("Prometheus Alertmanager"));

    let url = format!("/hooks/alerts/{token}");
    let firing_body = serde_json::json!({"status": "firing", "alerts": [
        {"status": "firing", "labels": {"alertname": "HighErrorRate", "severity": "critical"},
         "annotations": {"summary": "5xx above 5%"}, "fingerprint": "a1"},
        {"status": "firing", "labels": {"alertname": "SlowCheckout", "severity": "warning"},
         "annotations": {}, "fingerprint": "b2"}]});
    assert_eq!(
        post_json(&h, &url, None, &firing_body).await.status,
        StatusCode::OK
    );
    let f = firing::list(&h.db, m.id).await.unwrap();
    assert_eq!(f.len(), 2);
    let last = results::latest(&h.db, m.id, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(last.result.outcome, Outcome::Down);
    assert!(last.result.message.unwrap().contains("5xx above 5%"));
    let page = get(
        &h,
        &format!("/admin/monitors/{}", m.id),
        Some(&admin.cookie),
    )
    .await;
    assert!(page.body.contains("SlowCheckout") && page.body.contains("Mark resolved"));

    // the critical one resolves: only a warning is left
    let resolved = serde_json::json!({"alerts": [{"status": "resolved", "labels": {"alertname": "HighErrorRate"}, "fingerprint": "a1"}]});
    post_json(&h, &url, None, &resolved).await;
    let last = results::latest(&h.db, m.id, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(last.result.outcome, Outcome::Degraded);
    // a plain JSON tool, then everything clears from the dashboard
    post_json(
        &h,
        &url,
        None,
        &serde_json::json!({"status": "down", "id": "db", "title": "DB down"}),
    )
    .await;
    assert_eq!(firing::list(&h.db, m.id).await.unwrap().len(), 2);
    let r = admin_post(
        &h,
        &admin,
        &format!("/admin/monitors/{}/alerts/clear", m.id),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(firing::list(&h.db, m.id).await.unwrap().is_empty());
    let last = results::latest(&h.db, m.id, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(last.result.outcome, Outcome::Up);

    // garbage, unknown tokens, and the heartbeat URL refuse it
    assert_eq!(
        send(
            &h,
            req("POST", &url, None).body(Body::from("nope")).unwrap()
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_json(&h, &url, None, &serde_json::json!({"hello": 1}))
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        post_json(&h, "/hooks/alerts/al_nope", None, &firing_body)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&h, &format!("/hb/{token}"), None).await.status,
        StatusCode::NOT_FOUND
    );
}

// ----------------------------------------------------------------- private pages ---

async fn page_cookie(r: &Res) -> String {
    r.cookies
        .iter()
        .find(|c| c.starts_with("yasp_access_"))
        .cloned()
        .unwrap_or_default()
}

#[tokio::test]
async fn private_pages_let_in_viewers_a_password_and_networks() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/access",
        &[
            ("visibility", "private"),
            ("viewers", "ana@acme.com\n@partner.example"),
            ("page_password", "hunter2hunter2"),
            ("networks", "203.0.113.0/24"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = pages::default_page(&h.db).await.unwrap().unwrap();
    assert!(page.private);
    assert_eq!(page.access.viewers, ["ana@acme.com", "@partner.example"]);
    assert!(page.access.password_hash.is_some());

    // strangers are sent to the page's own sign-in
    let r = get(&h, "/history", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location.as_deref(), Some("/access?return_to=%2Fhistory"));
    let r = get(&h, "/access?return_to=%2Fhistory", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.contains("Page password") && r.body.contains("Sign in with your company account")
    );
    assert!(
        !r.body.contains("Email me a sign-in link"),
        "no SMTP: no email form"
    );
    assert_eq!(
        get(&h, "/feed.atom", None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&h, "/maintenance.ics", None).await.status,
        StatusCode::NOT_FOUND
    );

    // the password
    let r = post_form(
        &h,
        "/access/password",
        None,
        &[("password", "wrong"), ("return_to", "/history")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = post_form(
        &h,
        "/access/password",
        None,
        &[("password", "hunter2hunter2"), ("return_to", "/history")],
    )
    .await;
    assert_eq!(
        (r.status, r.location.as_deref()),
        (StatusCode::SEE_OTHER, Some("/history"))
    );
    let pw = page_cookie(&r).await;
    assert_eq!(get(&h, "/", Some(&pw)).await.status, StatusCode::OK);
    // a cross-site form can't sign anyone in
    let r = send(
        &h,
        Request::post("/access/password")
            .header(header::USER_AGENT, BROWSER)
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form(&[("password", "hunter2hunter2")])))
            .unwrap(),
    )
    .await;
    assert!(r.cookies.is_empty());

    // a viewer's email link: shown, used once
    let token = email_logins::create(
        &h.db,
        "bo@partner.example",
        Some(page.id),
        "/",
        yasp_db::now_ms(),
    )
    .await
    .unwrap()
    .unwrap();
    let r = get(&h, &format!("/access/link/{token}"), None).await;
    assert!(r.body.contains("bo@partner.example"));
    let r = post_form(&h, &format!("/access/link/{token}"), None, &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let viewer = page_cookie(&r).await;
    assert_eq!(get(&h, "/", Some(&viewer)).await.status, StatusCode::OK);
    assert_eq!(
        post_form(&h, &format!("/access/link/{token}"), None, &[])
            .await
            .status,
        StatusCode::NOT_FOUND,
        "links work once"
    );
    // someone not on the list gets nothing from a link
    let stray = email_logins::create(
        &h.db,
        "eve@evil.example",
        Some(page.id),
        "/",
        yasp_db::now_ms(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        post_form(&h, &format!("/access/link/{stray}"), None, &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // asking for a link answers the same either way
    let a = post_form(&h, "/access/email", None, &[("email", "ana@acme.com")]).await;
    let b = post_form(
        &h,
        "/access/email",
        None,
        &[("email", "nobody@else.example")],
    )
    .await;
    assert_eq!(a.status, b.status);
    assert!(a.body.contains("Check your inbox") && b.body.contains("Check your inbox"));

    // allowed networks get in without signing in
    let from = |ip: [u8; 4]| {
        let mut r = req("GET", "/", None).body(Body::empty()).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
        r
    };
    assert_eq!(
        send(&h, from([203, 0, 113, 7])).await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(&h, from([198, 51, 100, 7])).await.status,
        StatusCode::SEE_OTHER
    );

    // removing the viewers and changing the password locks those sign-ins out
    admin_post(
        &h,
        &admin,
        "/admin/page/access",
        &[
            ("visibility", "private"),
            ("viewers", ""),
            ("page_password", "another-password"),
            ("networks", ""),
        ],
    )
    .await;
    assert_eq!(
        get(&h, "/", Some(&viewer)).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(get(&h, "/", Some(&pw)).await.status, StatusCode::SEE_OTHER);
    // and bad input is refused
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/access",
        &[("visibility", "private"), ("networks", "not-a-net")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/access",
        &[("visibility", "private"), ("page_password", "short")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ----------------------------------------------------------------- email sign-in ---

#[tokio::test]
async fn invited_people_sign_in_with_emailed_links() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let login = get(&h, "/admin/login", None).await;
    assert!(login.body.contains("Email me a sign-in link"));
    assert!(!login.body.contains("OpenID Connect"));

    let r = admin_post(
        &h,
        &admin,
        "/admin/users/invite",
        &[("email", "Cy@Example.com"), ("role", "editor")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let u = users::email_account(&h.db, "cy@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u.role(), Some(Role::Editor));
    assert!(
        get(&h, "/admin/users", Some(&admin.cookie))
            .await
            .body
            .contains("Email link")
    );

    // asking for a link looks the same for people with and without an account
    let a = post_form(&h, "/signin/email", None, &[("email", "cy@example.com")]).await;
    let b = post_form(&h, "/signin/email", None, &[("email", "who@example.com")]).await;
    assert!(
        a.body.contains("a sign-in link is on its way")
            && b.body.contains("a sign-in link is on its way")
    );

    let token = email_logins::create(
        &h.db,
        "cy@example.com",
        None,
        "/admin/monitors",
        yasp_db::now_ms(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        get(&h, &format!("/signin/link/{token}"), None)
            .await
            .body
            .contains("cy@example.com")
    );
    let r = post_form(&h, &format!("/signin/link/{token}"), None, &[]).await;
    assert_eq!(
        (r.status, r.location.as_deref()),
        (StatusCode::SEE_OTHER, Some("/admin/monitors"))
    );
    let cookie = r
        .cookies
        .iter()
        .find(|c| c.starts_with("yasp_session="))
        .unwrap()
        .clone();
    let me = get(&h, "/admin", Some(&cookie)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert!(me.body.contains("cy@example.com"));
    assert_eq!(
        post_form(&h, &format!("/signin/link/{token}"), None, &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // a page's viewer link doesn't sign anyone in to the dashboard
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let t = email_logins::create(
        &h.db,
        "cy@example.com",
        Some(page.id),
        "/",
        yasp_db::now_ms(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        post_form(&h, &format!("/signin/link/{t}"), None, &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // bootstrap admins need no invitation
    let t = email_logins::create(&h.db, "boss@example.com", None, "/admin", yasp_db::now_ms())
        .await
        .unwrap()
        .unwrap();
    let r = post_form(&h, &format!("/signin/link/{t}"), None, &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let boss = users::email_account(&h.db, "boss@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(boss.role(), Some(Role::Admin));
    // five links an hour per address at most
    for _ in 0..3 {
        email_logins::create(&h.db, "cy@example.com", None, "/admin", yasp_db::now_ms())
            .await
            .unwrap();
    }
    assert!(
        email_logins::create(&h.db, "cy@example.com", None, "/admin", yasp_db::now_ms())
            .await
            .unwrap()
            .is_none()
    );
}

// -------------------------------------------- calendar, import, metrics, views ---

#[tokio::test]
async fn maintenance_is_a_calendar_feed() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    yasp_db::repo::incidents::schedule_maintenance(
        &h.db,
        yasp_db::repo::incidents::NewMaintenance {
            title: "Database upgrade, part 1; and more".into(),
            body_md: "We **upgrade** the primary.".into(),
            scheduled_start: now + 86_400_000,
            scheduled_end: now + 90_000_000,
            components: vec![],
            auto_start: true,
            auto_complete: true,
            notify: false,
            created_by: None,
        },
        now,
    )
    .await
    .unwrap();
    let r = get(&h, "/maintenance.ics", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.starts_with("BEGIN:VCALENDAR\r\n"));
    assert!(
        r.body
            .contains("SUMMARY:Database upgrade\\, part 1\\; and more\r\n")
    );
    assert!(
        r.body.contains("DESCRIPTION:We upgrade the primary."),
        "{}",
        r.body
    );
    assert!(r.body.contains("STATUS:CONFIRMED") && r.body.trim_end().ends_with("END:VCALENDAR"));
    assert!(
        get(&h, "/subscribe", None)
            .await
            .body
            .contains("/maintenance.ics")
    );
}

#[tokio::test]
async fn admins_import_subscribers_from_a_csv() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let csv = "Email,Components\nana@acme.com,\nbo@acme.com,\nnot-an-address,\nana@acme.com,\n";
    let boundary = "XyZ";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"s.csv\"\r\nContent-Type: text/csv\r\n\r\n{csv}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"confirmed\"\r\n\r\non\r\n--{boundary}--\r\n"
    );
    let r = send(
        &h,
        req(
            "POST",
            &format!("/admin/subscribers/import?_csrf={}", admin.csrf),
            Some(&admin.cookie),
        )
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let notice = r.location.unwrap();
    assert!(
        notice.contains("2+added") || notice.contains("2%20added"),
        "{notice}"
    );
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let counts = yasp_db::repo::subscribers::counts(&h.db, page.id)
        .await
        .unwrap();
    assert_eq!(counts.email, 2);
}

#[tokio::test]
async fn metrics_take_pushed_points_and_chart_them() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/metrics",
        &[
            ("metric_name", "Queue depth"),
            ("unit", "jobs"),
            ("source", "push"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let m = yasp_db::repo::metrics::list(&h.db, page.id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert!(
        get(&h, "/admin/page", Some(&admin.cookie))
            .await
            .body
            .contains(&format!("/api/v1/metrics/{}/points", m.id))
    );
    assert!(get(&h, "/", None).await.body.contains("No data yet"));

    let (_, editor) = yasp_db::repo::tokens::create(&h.db, "ci", Role::Editor, None, None, 0)
        .await
        .unwrap();
    let (_, viewer) = yasp_db::repo::tokens::create(&h.db, "ro", Role::Viewer, None, None, 0)
        .await
        .unwrap();
    let url = format!("/api/v1/metrics/{}/points", m.id);
    assert_eq!(
        post_json(&h, &url, Some(&viewer), &serde_json::json!({"value": 1}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let now = yasp_db::now_ms();
    let r = post_json(
        &h,
        &url,
        Some(&editor),
        &serde_json::json!({"points": [
        {"value": 10, "timestamp": now - 3_600_000}, {"value": 30, "timestamp": now - 7_200_000}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert_eq!(
        post_json(&h, &url, Some(&editor), &serde_json::json!({"value": 42}))
            .await
            .status,
        StatusCode::ACCEPTED
    );
    let bad = post_json(
        &h,
        &url,
        Some(&editor),
        &serde_json::json!({"value": 1, "timestamp": now + 86_400_000}),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    let home = get(&h, "/", None).await.body;
    assert!(
        home.contains("Queue depth") && home.contains("42 jobs"),
        "latest value shown"
    );
    assert!(home.contains("Peak 42 jobs"));
    assert!(
        get(&h, "/?metrics=week", None)
            .await
            .body
            .contains("aria-current=\"true\">7 days")
    );
}

#[tokio::test]
async fn page_views_are_counted_without_bots_and_shown_in_insights() {
    let h = harness().await;
    let viewer = session(&h, Role::Viewer).await;
    for _ in 0..3 {
        assert_eq!(get(&h, "/", None).await.status, StatusCode::OK);
    }
    get(&h, "/history", None).await;
    let bot = send(
        &h,
        Request::get("/")
            .header(header::USER_AGENT, "Googlebot/2.1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(bot.status, StatusCode::OK);
    get(&h, "/feed.atom", None).await;
    yasp_web::views::flush(&h.db).await.unwrap();
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let now = yasp_db::now_ms();
    let views: i64 =
        yasp_db::repo::page_views::hourly(&h.db, page.id, now - 7_200_000, now + 3_600_000)
            .await
            .unwrap()
            .iter()
            .map(|(_, n)| n)
            .sum();
    assert_eq!(
        views, 4,
        "three home views and one history view; no bots, no feeds"
    );
    let r = get(&h, "/admin/insights", Some(&viewer.cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("mean time to resolve") && r.body.contains("views, last 24 hours"));
    assert!(r.body.contains("<b>4</b>"));
}

#[tokio::test]
async fn pages_carry_their_own_header_footer_and_css() {
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/customise",
        &[
            ("custom_css", ".brand { color: rebeccapurple }"),
            ("header_html", "<p onclick=\"x()\">Questions? <a href=\"https://acme.test/help\">Ask us</a></p><script>alert(1)</script>"),
            ("footer_html", "<a href=\"javascript:alert(1)\">bad</a> <b>Acme Inc.</b>"),
            ("email_from", "Acme Status"),
            ("reply_to", "help@acme.test"),
            ("email_footer", "Acme Inc., 1 Market St"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let home = get(&h, "/", None).await.body;
    assert!(home.contains(".brand { color: rebeccapurple }"));
    assert!(home.contains(
        "Questions? <a href=\"https://acme.test/help\" rel=\"noopener nofollow\">Ask us</a>"
    ));
    assert!(!home.contains("alert(1)") && !home.contains("onclick"));
    assert!(home.contains("<b>Acme Inc.</b>"));
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    assert_eq!(page.email_from.as_deref(), Some("Acme Status"));
    assert_eq!(page.reply_to.as_deref(), Some("help@acme.test"));
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/customise",
        &[("custom_css", "</style><script>x</script>")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = admin_post(
        &h,
        &admin,
        "/admin/page/customise",
        &[("reply_to", "not an address")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ------------------------------------------------------------- probes and tests ---

async fn probe(
    h: &H,
    slug: &str,
    local: bool,
    caps: Vec<yasp_proto::Capability>,
) -> yasp_db::repo::probes::Probe {
    use yasp_db::repo::probes::{self, Contact, NewProbe};
    let p = probes::create(
        &h.db,
        NewProbe {
            slug: slug.into(),
            name: slug.to_uppercase(),
            location: Some("Lab".into()),
            is_local: local,
        },
        0,
    )
    .await
    .unwrap();
    probes::set_status(&h.db, p.id, ProbeStatus::Active)
        .await
        .unwrap();
    probes::set_network_policy(
        &h.db,
        p.id,
        &yasp_proto::NetworkPolicy {
            deny_private: true,
            allow: vec!["127.0.0.1/32".into()],
        },
    )
    .await
    .unwrap();
    probes::record_contact(
        &h.db,
        p.id,
        &Contact {
            at: yasp_db::now_ms(),
            version: "test".into(),
            protocol: 1,
            clock_offset_ms: Some(0),
            rtt_ms: Some(1),
            capabilities: Some(caps),
        },
    )
    .await
    .unwrap();
    probes::get(&h.db, p.id).await.unwrap().unwrap()
}

async fn test_now(h: &H, s: &Session, fields: &[(&str, &str)]) -> Res {
    let mut all = vec![("_csrf", s.csrf.as_str())];
    all.extend_from_slice(fields);
    send(
        h,
        req("POST", "/admin/monitors/test", Some(&s.cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-yasp-test", "1")
            .body(Body::from(form(&all)))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn monitors_can_be_tested_from_a_probe_before_saving() {
    use yasp_proto::Capability as C;
    let h = harness().await;
    let editor = session(&h, Role::Editor).await;
    let local = probe(&h, "local", true, yasp_checks::capabilities()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let lid = local.id.to_string();
    let tcp = |p: &str, probe: &str| {
        vec![
            ("kind", "tcp"),
            ("name", "Database port"),
            ("host", "127.0.0.1"),
            ("port", p),
            ("interval_s", "60"),
            ("timeout_ms", "2000"),
            ("retries", "1"),
            ("down_after", "2"),
            ("up_after", "2"),
            ("quorum", "majority"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .chain([("test_probe".to_owned(), probe.to_owned())])
        .collect::<Vec<_>>()
    };
    let refs = |v: &Vec<(String, String)>| {
        v.iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>()
    };
    let call = |v: Vec<(String, String)>| {
        let h = &h;
        let editor = &editor;
        async move {
            let f: Vec<(&str, &str)> = v.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            test_now(h, editor, &f).await
        }
    };
    // the built-in probe runs it right away
    let r = call(refs(&tcp(&port, &lid))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.contains("class=\"s up\"") && r.body.contains("LOCAL"),
        "{}",
        r.body
    );
    drop(listener);
    let r = call(refs(&tcp(&port, &lid))).await;
    assert!(r.body.contains("class=\"s down\""), "{}", r.body);
    // a form mistake is shown, not run
    let r = call(refs(&tcp("0", &lid))).await;
    assert!(r.body.contains("testres warn"), "{}", r.body);

    // an older probe can't run tests; an offline one is said to be
    let old = probe(&h, "old", false, vec![C::Tcp]).await;
    let r = call(refs(&tcp(&port, &old.id.to_string()))).await;
    assert!(r.body.contains("older yasp-probe"), "{}", r.body);

    // a remote probe gets the test with its assignments and answers
    let remote = probe(&h, "fra", false, vec![C::Tcp, C::Tests]).await;
    let rid = remote.id.to_string();
    let (db, kr, pid) = (h.db.clone(), h.kr.clone(), remote.id);
    let fake_probe = tokio::spawn(async move {
        for _ in 0..100 {
            let p = yasp_db::repo::probes::get(&db, pid).await.unwrap().unwrap();
            let set = yasp_web::probe_api::build_assignments(&db, &kr, &p, &[], yasp_db::now_ms())
                .await
                .unwrap();
            if let Some(t) = set.tests.first() {
                assert!(matches!(t.check, CheckSpec::Tcp(_)));
                yasp_db::repo::probe_tests::finish(
                    &db,
                    pid,
                    &yasp_proto::TestResult {
                        id: t.id,
                        outcome: Outcome::Down,
                        duration_ms: 12,
                        error_kind: Some(ErrorKind::Dns),
                        message: Some("could not resolve db.netbird.cloud".into()),
                        http_status: None,
                        cert_expires_at: None,
                    },
                    yasp_db::now_ms(),
                )
                .await
                .unwrap();
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    });
    let r = call(refs(&tcp(&port, &rid))).await;
    assert!(fake_probe.await.unwrap(), "the probe got the test");
    assert!(
        r.body.contains("FRA") && r.body.contains("could not resolve db.netbird.cloud"),
        "{}",
        r.body
    );
    // a test is handed over once
    let p = yasp_db::repo::probes::get(&h.db, remote.id)
        .await
        .unwrap()
        .unwrap();
    let again = yasp_web::probe_api::build_assignments(&h.db, &h.kr, &p, &[], yasp_db::now_ms())
        .await
        .unwrap();
    assert!(again.tests.is_empty());

    // a new monitor runs from the probes picked in the form
    let mut fields = tcp(&port, &lid);
    fields.push(("probe".into(), rid.clone()));
    fields.push(("show_on".into(), "none".into()));
    fields.push(("enabled".into(), "on".into()));
    let mut all = vec![("_csrf".to_owned(), editor.csrf.clone())];
    all.extend(fields);
    let f: Vec<(&str, &str)> = all.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = post_form(&h, "/admin/monitors", Some(&editor.cookie), &f).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let m = monitors::list(&h.db).await.unwrap().pop().unwrap();
    assert_eq!(
        monitors::probes_of(&h.db, m.id).await.unwrap(),
        vec![remote.id]
    );
    let page = send(
        &h,
        req(
            "GET",
            &format!("/admin/monitors/{}", m.id),
            Some(&editor.cookie),
        )
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert!(page.body.contains("Test once from"));
}

#[tokio::test]
async fn probes_get_new_credentials_are_deleted_and_install_in_one_line() {
    use yasp_proto::Capability as C;
    let h = harness().await;
    let admin = session(&h, Role::Admin).await;
    let p = probe(&h, "fra", false, vec![C::Tcp]).await;
    let page = get(&h, "/admin/probes", Some(&admin.cookie)).await;
    assert!(
        page.body.contains("New credentials")
            && page
                .body
                .contains(&format!("/admin/probes/{}/delete", p.id))
    );

    // new credentials: back to pending, a fresh token, everything else kept
    let r = admin_post(&h, &admin, &format!("/admin/probes/{}/reset", p.id), &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Restart FRA with new credentials") && r.body.contains("yasp_enr_"));
    assert!(
        r.body
            .contains("/probe/install.sh | sudo sh -s -- yasp_enr_")
    );
    let after = yasp_db::repo::probes::get(&h.db, p.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.status, ProbeStatus::Pending);
    assert_eq!(after.network_policy.allow, ["127.0.0.1/32"]);
    let token = r
        .body
        .split("yasp_enr_")
        .nth(1)
        .unwrap()
        .split(['<', ' ', '\n', '\\'])
        .next()
        .unwrap();
    let token = format!("yasp_enr_{token}");
    // the token enrolls the probe again
    let enroll = send(
        &h,
        Request::post("/probe/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .header("yasp-probe-protocol", "1")
            .header("yasp-probe-version", "test")
            .body(Body::from(
                serde_json::json!({"token": token, "version": "test", "protocol": 1, "capabilities": ["tcp"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(enroll.status, StatusCode::OK, "{}", enroll.body);
    assert_eq!(
        yasp_db::repo::probes::get(&h.db, p.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ProbeStatus::Active
    );
    // the built-in probe has no credentials and can't be deleted
    let local = probe(&h, "local", true, vec![C::Tcp]).await;
    let r = admin_post(
        &h,
        &admin,
        &format!("/admin/probes/{}/delete", local.id),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        yasp_db::repo::probes::get(&h.db, local.id)
            .await
            .unwrap()
            .is_some()
    );
    // delete
    let r = admin_post(&h, &admin, &format!("/admin/probes/{}/delete", p.id), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        yasp_db::repo::probes::get(&h.db, p.id)
            .await
            .unwrap()
            .is_none()
    );

    // the installer: this server and version filled in, valid shell
    let s = get(&h, "/probe/install.sh", None).await;
    assert_eq!(s.status, StatusCode::OK);
    assert!(s.body.starts_with("#!/bin/sh"));
    assert!(s.body.contains("CENTER=\"http://status.test\""));
    assert!(
        s.body
            .contains(&format!("VERSION=\"{}\"", env!("CARGO_PKG_VERSION")))
    );
    let path = std::env::temp_dir().join(format!("yasp-install-{}.sh", uuid::Uuid::now_v7()));
    std::fs::write(&path, &s.body).unwrap();
    let syntax = std::process::Command::new("sh")
        .arg("-n")
        .arg(&path)
        .status();
    let _ = std::fs::remove_file(&path);
    if let Ok(st) = syntax {
        assert!(st.success(), "install.sh has a syntax error");
    }
}

#[tokio::test]
async fn a_resolved_incident_can_be_reopened() {
    use yasp_db::repo::incidents::{self, NewIncident, NewUpdate, Source};
    let h = harness().await;
    let s = session(&h, Role::Editor).await;
    let inc = incidents::create_incident(
        &h.db,
        NewIncident {
            title: "API errors".into(),
            impact: Impact::Minor,
            status: IncidentStatus::Investigating,
            body_md: "Looking into it.".into(),
            components: vec![],
            publish: true,
            notify: false,
            started_at: None,
            created_by: None,
            source: Source::Manual,
        },
        0,
    )
    .await
    .unwrap();
    incidents::add_update(
        &h.db,
        inc.id,
        NewUpdate {
            status: "resolved".into(),
            body_md: "Fixed.".into(),
            components: vec![],
            notify: false,
            created_by: None,
        },
        1,
    )
    .await
    .unwrap();
    let page = get(&h, &format!("/admin/incidents/{}", inc.id), Some(&s.cookie)).await;
    assert!(page.body.contains("Reopen incident"), "{}", page.body);

    // a message is required
    let r = post_form(
        &h,
        &format!("/admin/incidents/{}/reopen", inc.id),
        Some(&s.cookie),
        &[("_csrf", &s.csrf), ("body", "")],
    )
    .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER);

    let r = post_form(
        &h,
        &format!("/admin/incidents/{}/reopen", inc.id),
        Some(&s.cookie),
        &[("_csrf", &s.csrf), ("body", "It's back.")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let after = incidents::get(&h.db, inc.id).await.unwrap().unwrap();
    assert!(after.resolved_at.is_none());
    let updates = incidents::updates(&h.db, inc.id).await.unwrap();
    assert!(
        updates.iter().any(|u| u.body_md == "It's back."),
        "{updates:?}"
    );

    // an open incident has nothing to reopen
    let r = post_form(
        &h,
        &format!("/admin/incidents/{}/reopen", inc.id),
        Some(&s.cookie),
        &[("_csrf", &s.csrf), ("body", "Again?")],
    )
    .await;
    assert!(r.body.contains("only a resolved incident"), "{}", r.body);
}

#[tokio::test]
async fn alerting_on_degraded_is_a_dashboard_setting() {
    let h = harness().await;
    let s = session(&h, Role::Editor).await;
    let m = monitors::create(
        &h.db,
        &h.kr,
        monitors::MonitorDef::new(
            "web",
            "Website",
            CheckSpec::Http(HttpCheck::get("https://example.com")),
        ),
        0,
    )
    .await
    .unwrap();
    yasp_db::repo::channels::create(
        &h.db,
        &h.kr,
        "ops",
        "Ops email",
        yasp_db::repo::channels::ChannelConfig::Email {
            to: vec!["ops@example.com".into()],
        },
        0,
    )
    .await
    .unwrap();
    let page = get(&h, &format!("/admin/monitors/{}", m.id), Some(&s.cookie)).await;
    assert!(page.body.contains("name=\"alert_degraded\""));
    let uri = format!("/admin/monitors/{}/channels", m.id);
    let r = post_form(
        &h,
        &uri,
        Some(&s.cookie),
        &[("_csrf", &s.csrf), ("alert_degraded", "on")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        monitors::get(&h.db, m.id)
            .await
            .unwrap()
            .unwrap()
            .def
            .alert_degraded
    );
    post_form(&h, &uri, Some(&s.cookie), &[("_csrf", &s.csrf)]).await;
    assert!(
        !monitors::get(&h.db, m.id)
            .await
            .unwrap()
            .unwrap()
            .def
            .alert_degraded
    );
}

#[tokio::test]
async fn a_demotion_applies_to_open_sessions() {
    let h = harness().await;
    let s = session(&h, Role::Admin).await;
    assert_eq!(
        get(&h, "/admin/users", Some(&s.cookie)).await.status,
        StatusCode::OK
    );
    let me = users::find_by_email(&h.db, "admin@example.com")
        .await
        .unwrap()
        .remove(0);

    users::set_claim_role(&h.db, me.id, Some(Role::Viewer))
        .await
        .unwrap();
    let r = get(&h, "/admin/users", Some(&s.cookie)).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "still an admin after the demotion"
    );
    assert_eq!(
        get(&h, "/admin", Some(&s.cookie)).await.status,
        StatusCode::OK
    );

    users::set_disabled(&h.db, me.id, true).await.unwrap();
    let r = get(&h, "/admin", Some(&s.cookie)).await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "a disabled user is signed out"
    );
}
