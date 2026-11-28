//! Dashboard flows through the real router, with sessions injected directly (sign-in itself
//! is covered by `auth.rs`).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use data_encoding::BASE64URL_NOPAD;
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::incidents::{self, Phase};
use yasp_db::repo::probes::{self, NewProbe};
use yasp_db::repo::sessions::{self, Lifetimes};
use yasp_db::repo::users::{self, Login};
use yasp_db::repo::{components, monitors};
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
    let path = std::env::temp_dir().join(format!("yasp-admin-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let auth = Auth::new(AuthSettings {
        base_url: "http://status.test".into(),
        issuer: "http://127.0.0.1:9".into(), // never contacted: sessions are injected
        client_id: "x".into(),
        client_secret: "y".to_owned().into(),
        roles: RoleMapping::default(),
        keyring: kr.clone(),
        lifetimes: Lifetimes::default(),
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
        notifier: Some(
            yasp_notify::worker::Worker::new(
                db.clone(),
                kr.clone(),
                yasp_checks::Policy::from(&yasp_proto::NetworkPolicy {
                    deny_private: true,
                    allow: vec!["127.0.0.1/32".into()],
                }),
                "http://status.test",
            )
            .unwrap(),
        ),
    });
    probes::create(
        &db,
        NewProbe {
            slug: "local".into(),
            name: "Local".into(),
            location: None,
            is_local: true,
        },
        0,
    )
    .await
    .unwrap();
    H { app, db, kr, path }
}

async fn session(h: &H, role: Role) -> Session {
    let u = users::record_login(
        &h.db,
        &Login {
            issuer: "i".into(),
            subject: format!("{role}"),
            email: Some(format!("{role}@example.com")),
            name: None,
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
        body: String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap(),
    }
}

async fn get(h: &H, s: &Session, uri: &str) -> Res {
    send(
        h,
        Request::get(uri)
            .header(header::COOKIE, &s.cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn post(h: &H, s: &Session, uri: &str, fields: &[(&str, &str)]) -> Res {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("_csrf", &s.csrf);
    for (k, v) in fields {
        ser.append_pair(k, v);
    }
    send(
        h,
        Request::post(uri)
            .header(header::COOKIE, &s.cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(ser.finish()))
            .unwrap(),
    )
    .await
}

fn http_fields<'a>(slug: &'a str, url: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("kind", "http"),
        ("slug", slug),
        ("name", "Public API"),
        ("url", url),
        ("method", "GET"),
        ("expect_status", "200-299"),
        ("headers", "Accept: application/json"),
        ("secret_header_name", "Authorization"),
        ("secret_header_value", "Bearer t0p"),
        ("interval_s", "60"),
        ("timeout_ms", "5000"),
        ("retries", "1"),
        ("degraded_ms", "2000"),
        ("down_after", "2"),
        ("up_after", "2"),
        ("quorum", "majority"),
        ("enabled", "on"),
        ("show_on", "none"),
    ]
}

fn header_value(spec: &Option<CheckSpec>, name: &str) -> Option<String> {
    match spec {
        Some(CheckSpec::Http(h)) => h
            .headers
            .iter()
            .find(|x| x.name == name)
            .map(|x| x.value.clone()),
        _ => None,
    }
}

#[tokio::test]
async fn viewers_read_but_cannot_change_anything() {
    let h = harness().await;
    let v = session(&h, Role::Viewer).await;
    for page in [
        "/admin",
        "/admin/monitors",
        "/admin/components",
        "/admin/incidents",
        "/admin/probes",
    ] {
        let r = get(&h, &v, page).await;
        assert_eq!(r.status, StatusCode::OK, "{page}");
        assert!(r.body.contains("viewer@example.com"));
    }
    assert_eq!(
        get(&h, &v, "/admin/monitors/new").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &h,
            &v,
            "/admin/monitors",
            &http_fields("api", "https://example.com/")
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&h, &v, "/admin/incidents", &[("title", "x")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert!(monitors::list(&h.db).await.unwrap().is_empty());
}

#[tokio::test]
async fn editors_manage_monitors_and_components() {
    let h = harness().await;
    let e = session(&h, Role::Editor).await;

    let r = post(&h, &e, "/admin/monitors", &http_fields("api", "ftp://nope")).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        r.body.contains("http://") && r.body.contains("Public API"),
        "error shown, input kept"
    );

    let r = post(
        &h,
        &e,
        "/admin/monitors",
        &http_fields("api", "https://example.com/health"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let m = monitors::get_by_slug(&h.db, "api").await.unwrap().unwrap();
    assert_eq!(
        r.location.unwrap(),
        format!("/admin/monitors/{}?ok=Monitoring+started", m.id)
    );
    assert_eq!(m.def.schedule.degraded_ms, Some(2_000));
    let local = probes::get_by_slug(&h.db, "local").await.unwrap().unwrap();
    assert_eq!(
        monitors::probes_of(&h.db, m.id).await.unwrap(),
        vec![local.id],
        "new monitors run on the local probe"
    );
    let revealed = monitors::reveal(&h.db, &h.kr, m.id).await.unwrap();
    assert_eq!(
        header_value(&revealed, "Authorization").as_deref(),
        Some("Bearer t0p"),
        "secret stored encrypted, revealed for probes"
    );
    assert_eq!(
        header_value(&revealed, "Accept").as_deref(),
        Some("application/json")
    );

    // the edit form never shows the secret; saving with it blank keeps it
    let page = get(&h, &e, &format!("/admin/monitors/{}/edit", m.id)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("t0p") && page.body.contains("stored; leave blank to keep"));
    let mut fields = http_fields("api", "https://example.com/v2/health");
    fields.retain(|(k, _)| *k != "secret_header_value");
    let r = post(&h, &e, &format!("/admin/monitors/{}", m.id), &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let revealed = monitors::reveal(&h.db, &h.kr, m.id).await.unwrap();
    assert_eq!(
        header_value(&revealed, "Authorization").as_deref(),
        Some("Bearer t0p")
    );
    assert!(matches!(&revealed, Some(CheckSpec::Http(c)) if c.url.ends_with("/v2/health")));

    // a heartbeat monitor shows its ping URL
    let r = post(
        &h,
        &e,
        "/admin/monitors",
        &[
            ("kind", "heartbeat"),
            ("show_on", "none"),
            ("slug", "backup"),
            ("name", "Nightly backup"),
            ("interval_s", "86400"),
            ("grace_s", "600"),
            ("down_after", "1"),
            ("up_after", "1"),
            ("enabled", "on"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let hb = monitors::get_by_slug(&h.db, "backup")
        .await
        .unwrap()
        .unwrap();
    let page = get(&h, &e, &format!("/admin/monitors/{}", hb.id)).await;
    assert!(
        page.body.contains("http://status.test/hb/hb_"),
        "ping URL shown"
    );

    // a component linked to the monitor, down meaning partial outage
    let r = post(
        &h,
        &e,
        "/admin/components",
        &[
            ("slug", "api"),
            ("name", "API"),
            ("description", "Public REST API"),
            ("combine", "worst"),
            ("auto_incident", "draft"),
            ("show_uptime", "on"),
            ("monitor", &m.id.to_string()),
            (&format!("partial_{}", m.id), "on"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let c = components::list(&h.db).await.unwrap().pop().unwrap();
    assert_eq!(
        components::monitors_of(&h.db, c.id).await.unwrap(),
        vec![(m.id, DownAs::PartialOutage)]
    );
    assert_eq!(c.def.description.as_deref(), Some("Public REST API"));

    // delete
    assert_eq!(
        post(&h, &e, &format!("/admin/monitors/{}/delete", m.id), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(monitors::get(&h.db, m.id).await.unwrap().is_none());
}

#[tokio::test]
async fn editors_run_incidents_and_maintenance() {
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    let c = components::create(&h.db, components::ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    let comp_key = format!("comp_{}", c.id);

    let r = post(
        &h,
        &e,
        "/admin/incidents",
        &[
            ("title", "Elevated errors"),
            ("status", "investigating"),
            ("impact", "major"),
            ("body", "We are **looking** into it."),
            (&comp_key, "partial_outage"),
            ("publish", "on"),
            ("notify", "on"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let inc = incidents::open(&h.db).await.unwrap().pop().unwrap();
    assert_eq!(
        inc.components,
        vec![(c.id, Some(ComponentStatus::PartialOutage))]
    );
    let page = get(&h, &e, &format!("/admin/incidents/{}", inc.id)).await;
    assert!(page.body.contains("<strong>looking</strong>"));

    for (status, body) in [("resolved", ""), ("", "Fixed.")] {
        let r = post(
            &h,
            &e,
            &format!("/admin/incidents/{}/updates", inc.id),
            &[("status", status), ("body", body)],
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "updates need a status and a message"
        );
    }
    let r = post(
        &h,
        &e,
        &format!("/admin/incidents/{}/updates", inc.id),
        &[("status", "resolved"), ("body", "Fixed."), ("notify", "on")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        incidents::get(&h.db, inc.id).await.unwrap().unwrap().phase,
        Phase::Incident(IncidentStatus::Resolved)
    );
    let r = post(
        &h,
        &e,
        &format!("/admin/incidents/{}/updates", inc.id),
        &[("status", "monitoring"), ("body", "again")],
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an incident that's over can't be updated"
    );

    // a draft, then publish
    let empty = post(
        &h,
        &e,
        "/admin/incidents",
        &[
            ("title", "Draft one"),
            ("status", "investigating"),
            ("impact", "minor"),
            ("body", ""),
        ],
    )
    .await;
    assert_eq!(
        empty.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a message is required"
    );
    post(
        &h,
        &e,
        "/admin/incidents",
        &[
            ("title", "Draft one"),
            ("status", "investigating"),
            ("impact", "minor"),
            ("body", "Checking."),
        ],
    )
    .await;
    let draft = incidents::drafts(&h.db).await.unwrap().pop().unwrap();
    assert!(
        get(&h, &e, "/admin/incidents")
            .await
            .body
            .contains("Drafts to review")
    );
    assert_eq!(
        post(
            &h,
            &e,
            &format!("/admin/incidents/{}/publish", draft.id),
            &[("notify", "on")]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert!(
        incidents::get(&h.db, draft.id)
            .await
            .unwrap()
            .unwrap()
            .published_at
            .is_some()
    );

    // maintenance entered in Berlin time is stored as UTC
    let r = post(
        &h,
        &e,
        "/admin/maintenance",
        &[
            ("title", "DB upgrade"),
            ("start", "2030-01-15T10:00"),
            ("end", "2030-01-15T11:00"),
            ("tz", "Europe/Berlin"),
            ("body", "Brief downtime."),
            (&comp_key, "affected"),
            ("auto_start", "on"),
            ("auto_complete", "on"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let mw = incidents::open(&h.db)
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.kind == IncidentKind::Maintenance)
        .unwrap();
    assert_eq!(
        mw.scheduled_start,
        Some(1_894_698_000_000),
        "10:00 CET = 09:00 UTC"
    );
    assert_eq!(mw.components, vec![(c.id, None)]);
    let r = post(
        &h,
        &e,
        "/admin/maintenance",
        &[
            ("title", "Bad"),
            ("start", "2030-01-15T10:00"),
            ("end", "2030-01-15T09:00"),
            ("tz", "UTC"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn admins_enroll_and_revoke_probes() {
    let h = harness().await;
    let editor = session(&h, Role::Editor).await;
    assert_eq!(
        post(
            &h,
            &editor,
            "/admin/probes",
            &[("slug", "fra"), ("name", "Frankfurt")]
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let a = session(&h, Role::Admin).await;
    let r = post(
        &h,
        &a,
        "/admin/probes",
        &[("slug", "fra"), ("name", "Frankfurt"), ("location", "DE")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.contains("yasp_enr_") && r.body.contains("--center http://status.test"),
        "token and commands shown once"
    );
    let p = probes::get_by_slug(&h.db, "fra").await.unwrap().unwrap();
    assert_eq!(p.status, ProbeStatus::Pending);

    let r = post(
        &h,
        &a,
        &format!("/admin/probes/{}/policy", p.id),
        &[("allow", "10.0.0.0/8\nintranet.example")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        probes::get(&h.db, p.id)
            .await
            .unwrap()
            .unwrap()
            .network_policy
            .allow,
        vec!["10.0.0.0/8", "intranet.example"]
    );
    assert_eq!(
        post(&h, &a, &format!("/admin/probes/{}/revoke", p.id), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        probes::get(&h.db, p.id).await.unwrap().unwrap().status,
        ProbeStatus::Revoked
    );
}

#[tokio::test]
async fn forms_need_the_csrf_token() {
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    let forged = Session {
        cookie: e.cookie.clone(),
        csrf: "wrong".into(),
    };
    assert_eq!(
        post(&h, &forged, "/admin/incidents", &[("title", "x")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admins_manage_notifications_and_editors_pick_channels() {
    use yasp_db::repo::channels;
    use yasp_db::repo::settings::{self, Smtp};
    let h = harness().await;
    let editor = session(&h, Role::Editor).await;
    assert_eq!(
        get(&h, &editor, "/admin/notifications").await.status,
        StatusCode::FORBIDDEN,
        "admin only"
    );

    // a webhook receiver for "send test"
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hh = hits.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move || {
            hh.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { StatusCode::NO_CONTENT }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let a = session(&h, Role::Admin).await;
    let r = post(
        &h,
        &a,
        "/admin/channels",
        &[
            ("kind", "webhook"),
            ("name", "Ops hook"),
            ("slug", "ops-hook"),
            ("url", &hook_url),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let ch = channels::list(&h.db).await.unwrap().pop().unwrap();
    let page = get(&h, &a, "/admin/notifications").await;
    assert!(
        page.body.contains("Ops hook") && page.body.contains("whsec_"),
        "secret visible to admins for verification"
    );
    let r = post(&h, &a, &format!("/admin/channels/{}/test", ch.id), &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let r = post(
        &h,
        &a,
        "/admin/channels",
        &[
            ("kind", "email"),
            ("name", "Mail"),
            ("slug", "mail"),
            ("to", "nope"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // SMTP settings: the password is kept when the field is left blank
    let smtp = [
        ("host", "smtp.example.com"),
        ("port", "587"),
        ("tls", "starttls"),
        ("username", "u"),
        ("password", "s3cret"),
        ("from", "yasp <s@example.com>"),
    ];
    assert_eq!(
        post(&h, &a, "/admin/settings/smtp", &smtp).await.status,
        StatusCode::SEE_OTHER
    );
    let mut keep = smtp.to_vec();
    keep.retain(|(k, _)| *k != "password");
    keep.push(("host", "smtp2.example.com"));
    keep.retain(|(k, v)| !(*k == "host" && *v == "smtp.example.com"));
    assert_eq!(
        post(&h, &a, "/admin/settings/smtp", &keep).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        settings::get::<_, Smtp>(&h.db, settings::SMTP)
            .await
            .unwrap()
            .unwrap()
            .host,
        "smtp2.example.com"
    );
    assert_eq!(
        settings::secret(&h.db, &h.kr, settings::SMTP)
            .await
            .unwrap()
            .as_deref(),
        Some("s3cret")
    );
    let page = get(&h, &a, "/admin/notifications").await;
    assert!(
        !page.body.contains("s3cret"),
        "passwords are never rendered"
    );

    // editors choose which channels a monitor alerts
    post(
        &h,
        &editor,
        "/admin/monitors",
        &http_fields("api", "https://example.com/"),
    )
    .await;
    let m = monitors::get_by_slug(&h.db, "api").await.unwrap().unwrap();
    let r = post(
        &h,
        &editor,
        &format!("/admin/monitors/{}/channels", m.id),
        &[("channel", &ch.id.to_string())],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        channels::of_monitor(&h.db, m.id).await.unwrap(),
        vec![ch.id]
    );
}

#[tokio::test]
async fn admins_brand_the_status_page() {
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let r = post(
        &h,
        &a,
        "/admin/page",
        &[
            ("name", "Acme Status"),
            ("description", "Live status of Acme"),
            ("timezone", "Europe/Berlin"),
            ("use_accent", "on"),
            ("accent", "#ff3d00"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let bad = post(
        &h,
        &a,
        "/admin/page",
        &[("name", "x"), ("timezone", "Mars/Base")],
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    let upload = |token: &str, body: &'static [u8]| {
        let boundary = "XyZ";
        let mut payload = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"logo\"; filename=\"l.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n").into_bytes();
        payload.extend_from_slice(body);
        payload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        Request::post(format!("/admin/page/logo?_csrf={token}"))
            .header(header::COOKIE, &a.cookie)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(payload))
            .unwrap()
    };
    assert_eq!(
        send(
            &h,
            upload("wrong", b"<svg xmlns='http://www.w3.org/2000/svg'/>")
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&h, upload(&a.csrf, b"<html><script>alert(1)</script>"))
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "not an image"
    );
    let r = send(
        &h,
        upload(
            &a.csrf,
            b"<svg xmlns='http://www.w3.org/2000/svg' width='10' height='10'/>",
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    let public = send(&h, Request::get("/").body(Body::empty()).unwrap())
        .await
        .body;
    assert!(
        public.contains("Acme Status") && public.contains("--brand:#ff3d00"),
        "name and brand colour applied"
    );
    let logo = public
        .split("<img src=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    assert!(logo.starts_with("/assets/"));
    let res = h
        .app
        .clone()
        .oneshot(Request::get(&logo).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "image/svg+xml");
    assert!(
        res.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .starts_with("sandbox"),
        "SVGs can't run script"
    );
}

#[tokio::test]
async fn one_form_creates_a_monitor_and_its_component() {
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    // no slug typed: it's generated from the name, and a component with the same name appears
    let fields = [
        ("kind", "http"),
        ("name", "Checkout API"),
        ("url", "https://shop.example.com/health"),
        ("interval_s", "60"),
        ("timeout_ms", "10000"),
        ("retries", "1"),
        ("down_after", "2"),
        ("up_after", "2"),
        ("quorum", "majority"),
        ("enabled", "on"),
        ("show_on", "new"),
    ];
    assert_eq!(
        post(&h, &e, "/admin/monitors", &fields).await.status,
        StatusCode::SEE_OTHER
    );
    let m = monitors::get_by_slug(&h.db, "checkout-api")
        .await
        .unwrap()
        .expect("slug made from the name");
    let comps = components::list(&h.db).await.unwrap();
    assert_eq!(comps.len(), 1);
    assert_eq!(comps[0].def.name, "Checkout API");
    assert_eq!(
        components::monitors_of(&h.db, comps[0].id).await.unwrap(),
        vec![(m.id, DownAs::MajorOutage)]
    );
    // the same name again: slugs get a suffix instead of failing
    assert_eq!(
        post(&h, &e, "/admin/monitors", &fields).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(
        monitors::get_by_slug(&h.db, "checkout-api-2")
            .await
            .unwrap()
            .is_some()
    );
    // "part of an existing component" and "internal"
    let mut part = fields.to_vec();
    let cid = comps[0].id.to_string();
    part.retain(|(k, _)| *k != "show_on");
    part.push(("show_on", &cid));
    part.retain(|(k, _)| *k != "name");
    part.push(("name", "Checkout DB"));
    post(&h, &e, "/admin/monitors", &part).await;
    assert_eq!(
        components::monitors_of(&h.db, comps[0].id)
            .await
            .unwrap()
            .len(),
        2
    );
    let mut internal = fields.to_vec();
    internal.retain(|(k, _)| *k != "show_on" && *k != "name");
    internal.extend([("show_on", "none"), ("name", "Internal thing")]);
    post(&h, &e, "/admin/monitors", &internal).await;
    assert_eq!(
        components::list(&h.db).await.unwrap().len(),
        2,
        "only the two 'new component' monitors made components"
    );
}

#[tokio::test]
async fn changes_land_in_the_audit_log_without_secrets() {
    use yasp_db::repo::audit;
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let mut fields = http_fields("audited", "https://example.com/health");
    fields.push(("secret_header_name", "Authorization"));
    fields.push(("secret_header_value", "Bearer sup3r"));
    let r = post(&h, &a, "/admin/monitors", &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    // a failed validation is not a change
    let bad = post(&h, &a, "/admin/monitors", &http_fields("x", "ftp://nope")).await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let entries = audit::list(&h.db, &audit::Filter::default(), 10)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let e = &entries[0];
    assert_eq!(
        (
            e.actor_kind.as_str(),
            e.action.as_str(),
            e.entity_type.as_str()
        ),
        ("user", "monitor.create", "monitor")
    );
    let m = monitors::list(&h.db)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.def.slug == "audited")
        .unwrap();
    assert_eq!(
        e.entity_id.as_deref(),
        Some(m.id.to_string().as_str()),
        "id taken from the redirect"
    );
    let detail = e.detail.as_ref().unwrap().to_string();
    assert!(
        detail.contains("https://example.com/health")
            && !detail.contains("sup3r")
            && !detail.contains("_csrf"),
        "{detail}"
    );
    // the screen shows it as a sentence, only to admins
    let page = get(&h, &a, "/admin/audit").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.contains("created") && page.body.contains("monitor “"),
        "{}",
        page.body
    );
    let ed = session(&h, Role::Editor).await;
    assert_eq!(
        get(&h, &ed, "/admin/audit").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&h, &ed, "/admin/users").await.status,
        StatusCode::FORBIDDEN
    );
    let csv = get(&h, &a, "/admin/audit.csv").await;
    assert!(csv.body.starts_with("time,who,action,target,detail,ip"));
}
