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
        oidc: Some(yasp_web::auth::OidcLogin {
            issuer: "http://127.0.0.1:9".into(), // never contacted: sessions are injected
            client_id: "x".into(),
            client_secret: "y".to_owned().into(),
        }),
        saml: None,
        roles: RoleMapping::default(),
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
    cache: Option<String>,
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
        cache: res
            .headers()
            .get(header::CACHE_CONTROL)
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

    let details = format!("/admin/probes/{}/details", p.id);
    assert_eq!(
        post(&h, &editor, &details, &[("name", "x"), ("location", "y")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = post(
        &h,
        &a,
        &details,
        &[("name", "Frankfurt A"), ("location", "eu-central")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let got = probes::get(&h.db, p.id).await.unwrap().unwrap();
    assert_eq!(
        (got.name.as_str(), got.location.as_deref()),
        ("Frankfurt A", Some("eu-central"))
    );
    let r = post(&h, &a, &details, &[("name", ""), ("location", "")]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.body.contains("role=\"alert\""), "error shown on the list");
    assert_eq!(
        probes::get(&h.db, p.id).await.unwrap().unwrap().name,
        "Frankfurt A",
        "rejected edit leaves the probe alone"
    );
    assert_eq!(
        post(&h, &a, "/admin/probes/nope/details", &[("name", "x")])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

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
    let form = get(&h, &a, "/admin/page").await.body;
    assert!(
        form.contains("<option value=\"UTC\">UTC</option>"),
        "UTC listed first"
    );
    assert!(form.contains("<option value=\"Europe/Berlin\" selected>Europe/Berlin</option>"));
    assert!(form.contains("<option value=\"America/New_York\">America/New York</option>"));
    assert!(
        !form.contains("<datalist"),
        "styled selects, never datalists"
    );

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

async fn anon_res(h: &H, uri: &str) -> Res {
    send(h, Request::get(uri).body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn admins_pick_a_theme_and_preview_others() {
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    assert!(
        anon_res(&h, "/")
            .await
            .body
            .contains("data-skin=\"brutalist\"")
    );
    let form = get(&h, &a, "/admin/page").await.body;
    assert!(form.contains("name=\"theme\" value=\"brutalist\" checked"));
    assert!(form.contains("data-theme-preview=\"/?look=\""));
    let r = post(
        &h,
        &a,
        "/admin/page",
        &[("name", "Status"), ("timezone", "UTC"), ("theme", "glass")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let shown = anon_res(&h, "/").await.body;
    assert!(shown.contains("data-skin=\"glass\""));
    assert!(
        shown.contains("backdrop-filter"),
        "the theme's stylesheet is inlined"
    );
    // a preview shows another theme without saving it, and is never cached
    let preview = anon_res(&h, "/?look=bento").await;
    assert!(preview.body.contains("data-skin=\"bento\""));
    assert_eq!(preview.cache.as_deref(), Some("private, no-store"));
    assert!(
        anon_res(&h, "/?look=nope")
            .await
            .body
            .contains("data-skin=\"glass\"")
    );
    let bad = post(
        &h,
        &a,
        "/admin/page",
        &[("name", "Status"), ("timezone", "UTC"), ("theme", "nope")],
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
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

#[tokio::test]
async fn components_move_out_of_groups_and_between_them() {
    use yasp_db::repo::components::ComponentDef;
    use yasp_db::repo::{groups, pages};
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let mut ids = Vec::new();
    for (slug, name) in [("web", "Website"), ("api", "Public API"), ("mail", "Email")] {
        ids.push(
            components::create(&h.db, ComponentDef::new(slug, name), 0)
                .await
                .unwrap()
                .id,
        );
    }
    let eu = groups::create(&h.db, page.id, "Europe").await.unwrap();
    let us = groups::create(&h.db, page.id, "Americas").await.unwrap();
    // Website above the groups, API in Europe, Email between Europe and Americas
    let body = serde_json::json!({"items": [
        {"component": ids[0]},
        {"group": eu.id, "components": [ids[1]]},
        {"component": ids[2]},
        {"group": us.id, "components": []},
    ]});
    let r = send(
        &h,
        Request::post("/admin/layout")
            .header(header::COOKIE, &e.cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-csrf-token", &e.csrf)
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);

    let list = get(&h, &e, "/admin/components").await.body;
    let at = |s: &str| list.find(s).unwrap_or_else(|| panic!("{s} missing"));
    assert!(at(">Website<") < at(">Europe") && at(">Europe") < at(">Public API<"));
    assert!(at(">Public API<") < at(">Email<") && at(">Email<") < at(">Americas"));

    let public = send(&h, Request::get("/").body(Body::empty()).unwrap())
        .await
        .body;
    let at = |s: &str| {
        public
            .find(s)
            .unwrap_or_else(|| panic!("{s} missing on the page"))
    };
    assert!(
        at("Website") < at("Europe")
            && at("Europe") < at("Public API")
            && at("Public API") < at("Email"),
        "the status page follows the same order"
    );
    assert!(
        !public.contains("Americas"),
        "empty groups stay off the page"
    );
}

#[tokio::test]
async fn each_page_lists_its_own_subscribers() {
    use yasp_db::repo::pages;
    use yasp_db::repo::subscribers;
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let main = pages::ensure_default(&h.db, 0).await.unwrap();
    let r = post(
        &h,
        &a,
        "/admin/pages",
        &[("name", "Partner API"), ("slug", "partners")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let other = pages::list(&h.db)
        .await
        .unwrap()
        .into_iter()
        .find(|p| !p.is_default)
        .unwrap();
    subscribers::subscribe_email(&h.db, main.id, "main@example.com", &[], "en", 0)
        .await
        .unwrap();
    subscribers::subscribe_email(&h.db, other.id, "partner@example.com", &[], "en", 0)
        .await
        .unwrap();
    let list = get(&h, &a, "/admin/subscribers").await.body;
    assert!(list.contains("main@example.com") && !list.contains("partner@example.com"));
    let list = get(&h, &a, &format!("/admin/subscribers?page={}", other.id))
        .await
        .body;
    assert!(list.contains("partner@example.com") && !list.contains("main@example.com"));
    assert!(
        list.contains("/p/partners/subscribe"),
        "sign-up link points at that page"
    );
    let csv = get(&h, &a, &format!("/admin/subscribers.csv?page={}", other.id))
        .await
        .body;
    assert!(csv.contains("partner@example.com") && !csv.contains("main@example.com"));
}

#[tokio::test]
async fn postmortems_publish_on_the_incident_page() {
    use yasp_db::repo::incidents::{NewIncident, Source};
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    let i = incidents::create_incident(
        &h.db,
        NewIncident {
            title: "Checkout errors".into(),
            impact: Impact::Major,
            status: IncidentStatus::Resolved,
            body_md: "Fixed.".into(),
            components: vec![],
            publish: true,
            notify: false,
            started_at: Some(yasp_db::now_ms() - 3_600_000),
            created_by: None,
            source: Source::Manual,
        },
        yasp_db::now_ms(),
    )
    .await
    .unwrap();
    let path = format!("/admin/incidents/{}/postmortem", i.id);
    let public = format!("/incidents/{}", i.id);
    assert!(
        get(&h, &e, &format!("/admin/incidents/{}", i.id))
            .await
            .body
            .contains("## Root cause"),
        "outline offered"
    );

    let r = post(
        &h,
        &e,
        &path,
        &[("body", "## Summary\n\nA bad deploy."), ("action", "save")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        !anon(&h, &public).await.contains("A bad deploy"),
        "drafts stay private"
    );

    post(
        &h,
        &e,
        &path,
        &[
            ("body", "## Summary\n\nA bad deploy."),
            ("action", "publish"),
        ],
    )
    .await;
    let html = anon(&h, &public).await;
    assert!(html.contains("Postmortem") && html.contains("A bad deploy"));
    let api = anon(&h, "/api/v2/incidents.json").await;
    assert!(
        api.contains("\"status\":\"postmortem\"") && api.contains("A bad deploy"),
        "{api}"
    );

    post(&h, &e, &path, &[("action", "unpublish")]).await;
    assert!(!anon(&h, &public).await.contains("A bad deploy"));
    assert_eq!(
        post(&h, &e, &path, &[("body", "  "), ("action", "publish")])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

async fn anon(h: &H, path: &str) -> String {
    send(h, Request::get(path).body(Body::empty()).unwrap())
        .await
        .body
}

#[tokio::test]
async fn restricted_components_show_only_to_their_audience() {
    use yasp_db::repo::components::ComponentDef;
    use yasp_db::repo::incidents::{NewIncident, Source};
    let h = harness().await;
    components::create(&h.db, ComponentDef::new("web", "Public website"), 0)
        .await
        .unwrap();
    let mut def = ComponentDef::new("internal", "Internal billing");
    def.audience = vec!["engineering".into()];
    let internal = components::create(&h.db, def, 0).await.unwrap();
    incidents::create_incident(
        &h.db,
        NewIncident {
            title: "Billing jobs delayed".into(),
            impact: Impact::Minor,
            status: IncidentStatus::Investigating,
            body_md: "Looking into it.".into(),
            components: vec![(internal.id, None)],
            publish: true,
            notify: false,
            started_at: None,
            created_by: None,
            source: Source::Manual,
        },
        yasp_db::now_ms(),
    )
    .await
    .unwrap();

    let anon = send(&h, Request::get("/").body(Body::empty()).unwrap()).await;
    assert!(anon.body.contains("Public website"));
    assert!(!anon.body.contains("Internal billing") && !anon.body.contains("Billing jobs delayed"));
    assert!(
        anon.body.contains("/admin/login?return_to="),
        "offers a sign-in"
    );
    for path in [
        "/api/v2/summary.json",
        "/feed.atom",
        "/history",
        "/badge.svg",
    ] {
        let b = anon_body(&h, path).await;
        assert!(
            !b.contains("Internal billing") && !b.contains("Billing jobs"),
            "{path}"
        );
    }

    let a = session(&h, Role::Admin).await;
    let mine = get(&h, &a, "/").await;
    assert!(mine.body.contains("Internal billing") && mine.body.contains("Billing jobs delayed"));
    assert_eq!(
        mine.cache.as_deref(),
        Some("private, no-store"),
        "never shared by caches"
    );
}

async fn anon_body(h: &H, path: &str) -> String {
    send(h, Request::get(path).body(Body::empty()).unwrap())
        .await
        .body
}

#[tokio::test]
async fn severity_changes_with_an_update() {
    use yasp_db::repo::incidents::{NewIncident, Source};
    let h = harness().await;
    let e = session(&h, Role::Editor).await;
    let i = incidents::create_incident(
        &h.db,
        NewIncident {
            title: "Slow logins".into(),
            impact: Impact::Minor,
            status: IncidentStatus::Investigating,
            body_md: "Looking.".into(),
            components: vec![],
            publish: true,
            notify: false,
            started_at: None,
            created_by: None,
            source: Source::Manual,
        },
        yasp_db::now_ms(),
    )
    .await
    .unwrap();
    let page = get(&h, &e, &format!("/admin/incidents/{}", i.id))
        .await
        .body;
    assert!(
        page.contains(r#"name="impact" value="minor" checked"#),
        "current severity preselected"
    );
    let r = post(
        &h,
        &e,
        &format!("/admin/incidents/{}/updates", i.id),
        &[
            ("status", "identified"),
            ("body", "Logins fail for everyone."),
            ("impact", "critical"),
            ("notify", "on"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let after = incidents::get(&h.db, i.id).await.unwrap().unwrap();
    assert_eq!(after.impact, Impact::Critical);
    assert!(
        anon_body(&h, &format!("/incidents/{}", i.id))
            .await
            .contains("Critical")
    );
}

#[tokio::test]
async fn oncall_rotations_show_who_is_on_and_take_overrides() {
    use yasp_db::repo::{channels, oncall};
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let people = yasp_db::repo::users::list(&h.db).await.unwrap();
    let me = people[0].id;
    let today = jiff::ZonedDateTime::now()
        .date()
        .yesterday()
        .unwrap()
        .to_string();
    let r = post(
        &h,
        &a,
        "/admin/oncall",
        &[
            ("name", "Platform"),
            ("every", "7"),
            ("at", "09:00"),
            ("timezone", "UTC"),
            ("start_date", &today),
            (&format!("m_{me}"), "on"),
            (&format!("pos_{me}"), "1"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let rot = oncall::list(&h.db).await.unwrap().remove(0);
    let page = get(&h, &a, "/admin/oncall").await.body;
    assert!(
        page.contains("On call now") && page.contains("Hands over weekly"),
        "{page}"
    );
    assert_eq!(
        oncall::current(&h.db, rot.id, yasp_db::now_ms())
            .await
            .unwrap()
            .unwrap()
            .user,
        me
    );

    let r = post(
        &h,
        &a,
        &format!("/admin/oncall/{}/overrides", rot.id),
        &[
            ("user", &me.to_string()),
            ("from", "2030-01-01T09:00"),
            ("until", "2030-01-02T09:00"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(oncall::overrides(&h.db, rot.id, 0).await.unwrap().len(), 1);

    let r = post(
        &h,
        &a,
        "/admin/channels",
        &[
            ("kind", "oncall"),
            ("name", "Page on-call"),
            ("rotation", &rot.id.to_string()),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        channels::list(&h.db)
            .await
            .unwrap()
            .iter()
            .any(|c| c.config.kind() == "oncall")
    );
}

#[tokio::test]
async fn a_page_that_does_not_exist_is_not_found() {
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    for uri in [
        "/admin/pages/not-an-id",
        "/admin/pages/01900000-0000-7000-8000-000000000000",
    ] {
        let r = get(&h, &a, uri).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}: {}", r.body);
    }
}

#[tokio::test]
async fn browsers_get_a_page_for_a_malformed_address() {
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let uri = "/admin/insights?days=abc";
    let as_browser = send(
        &h,
        Request::get(uri)
            .header(header::COOKIE, &a.cookie)
            .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(as_browser.status, StatusCode::BAD_REQUEST);
    assert!(
        as_browser
            .body
            .contains("<h1>That address isn&#39;t right</h1>"),
        "{}",
        as_browser.body
    );
    assert!(as_browser.body.contains("href=\"/\""));
    // scripts keep the plain text
    let as_script = get(&h, &a, uri).await;
    assert_eq!(as_script.status, StatusCode::BAD_REQUEST);
    assert!(!as_script.body.contains("<html"), "{}", as_script.body);
}

/// A zipped theme folder: the Plain theme, renamed.
fn theme_zip(id: &str, extra_css: &str) -> Vec<u8> {
    use std::io::Write;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../themes/plain");
    let mut out = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut out);
    for name in ["theme.toml", "theme.css"] {
        let mut data = std::fs::read(dir.join(name)).unwrap();
        if name == "theme.toml" {
            data = String::from_utf8(data)
                .unwrap()
                .replace("name = \"Plain\"", "name = \"Aurora\"")
                .into_bytes();
        }
        if name == "theme.css" {
            data.extend_from_slice(extra_css.as_bytes());
        }
        z.start_file(
            format!("{id}/{name}"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        z.write_all(&data).unwrap();
    }
    z.finish().unwrap();
    out.into_inner()
}

async fn upload_theme(h: &H, s: &Session, zip: Vec<u8>) -> Res {
    let boundary = "yaspboundary";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"theme\"; filename=\"t.zip\"\r\nContent-Type: application/zip\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(&zip);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    send(
        h,
        Request::post(format!("/admin/themes/install?_csrf={}", s.csrf))
            .header(header::COOKIE, &s.cookie)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn admins_install_a_theme_from_a_file() {
    let h = harness().await;
    let a = session(&h, Role::Admin).await;
    let ed = session(&h, Role::Editor).await;

    // editors can't
    assert_eq!(
        get(&h, &ed, "/admin/themes").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        upload_theme(&h, &ed, theme_zip("aurora", "")).await.status,
        StatusCode::FORBIDDEN
    );

    // a theme that breaks the specification is refused, with the reason
    let bad = upload_theme(
        &h,
        &a,
        theme_zip(
            "aurora",
            "\n.y-card{background:url(https://evil.example/x.png)}",
        ),
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);
    assert!(bad.body.contains("t.zip wasn't installed"), "{}", bad.body);
    assert!(bad.body.contains("theme.css"), "{}", bad.body);

    // a good one is installed and offered for pages
    let ok = upload_theme(&h, &a, theme_zip("aurora", "")).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER, "{}", ok.body);
    let list = get(&h, &a, "/admin/themes").await.body;
    assert!(
        list.contains("Aurora") && list.contains("Not from the gallery"),
        "{list}"
    );
    let settings = get(&h, &a, "/admin/page").await.body;
    assert!(
        settings.contains("name=\"theme\" value=\"aurora\""),
        "{settings}"
    );

    // picked for the page, it's linked as a file served from this server
    let r = post(
        &h,
        &a,
        "/admin/page",
        &[("name", "Status"), ("timezone", "UTC"), ("theme", "aurora")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = anon_res(&h, "/").await.body;
    assert!(page.contains("data-skin=\"aurora\""), "{page}");
    let href = page
        .split("<link rel=\"stylesheet\" href=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_owned();
    assert!(href.starts_with("/themes/aurora/1.0.0/theme-"), "{href}");
    let css = send(&h, Request::get(&href).body(Body::empty()).unwrap()).await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(
        css.cache
            .as_deref()
            .unwrap_or_default()
            .contains("immutable")
    );
    assert!(css.body.contains("--y-"), "{}", css.body);
    assert_eq!(
        send(
            &h,
            Request::get("/themes/aurora/9.9.9/x.css")
                .body(Body::empty())
                .unwrap()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    // removing it puts the page back on the default
    let r = post(&h, &a, "/admin/themes/aurora/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        anon_res(&h, "/")
            .await
            .body
            .contains("data-skin=\"brutalist\"")
    );
}
