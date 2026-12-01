//! Several status pages (`/p/{slug}`, custom domains, per-page components and incidents)
//! and SCIM provisioning (users, groups, role mapping input, deprovisioning).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::{pages, scim, tokens, users};
use yasp_model::{ComponentId, Role};
use yasp_web::{AppState, Metrics, router};

struct H {
    app: axum::Router,
    db: DatabaseConnection,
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
    let path = std::env::temp_dir().join(format!("yasp-pages-{}.db", uuid::Uuid::now_v7()));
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
        keyring: kr,
        probe_api: Arc::new(yasp_web::probe_api::ProbeApiConfig::for_base_url(
            "http://t",
        )),
        notifier: None,
    });
    H { app, db, path }
}

struct Res {
    status: StatusCode,
    json: Value,
    text: String,
    headers: axum::http::HeaderMap,
}

async fn send(
    h: &H,
    method: &str,
    uri: &str,
    host: Option<&str>,
    token: Option<&str>,
    body: Option<Value>,
) -> Res {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(host) = host {
        r = r.header(header::HOST, host);
    }
    if let Some(t) = token {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/scim+json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let res = h.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Res {
        status,
        json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text,
        headers,
    }
}

async fn token(h: &H, role: Role) -> String {
    tokens::create(
        &h.db,
        &format!("{role} token"),
        role,
        None,
        None,
        yasp_db::now_ms(),
    )
    .await
    .unwrap()
    .1
}

async fn component(h: &H, t: &str, name: &str) -> ComponentId {
    let r = send(
        h,
        "POST",
        "/api/v1/components",
        None,
        Some(t),
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.json["id"].as_str().unwrap().parse().unwrap()
}

fn names(v: &Value) -> Vec<String> {
    v["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn pages_show_their_own_components_and_incidents() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    pages::ensure_default(&h.db, now).await.unwrap();
    let ed = token(&h, Role::Editor).await;
    let api = component(&h, &ed, "API").await;
    let _web = component(&h, &ed, "Website").await;

    // reserved and duplicate IDs are refused
    assert!(pages::create(&h.db, "Admin", "admin", now).await.is_err());
    let p = pages::create(&h.db, "API status", "api", now)
        .await
        .unwrap();
    assert!(pages::create(&h.db, "Again", "api", now).await.is_err());
    pages::set_components(&h.db, p.id, &[api]).await.unwrap();

    // the main page shows everything; /p/api only its component
    let main = send(&h, "GET", "/api/v2/components.json", None, None, None).await;
    assert_eq!(names(&main.json).len(), 2);
    let sub = send(&h, "GET", "/p/api/api/v2/components.json", None, None, None).await;
    assert_eq!(sub.status, StatusCode::OK);
    assert_eq!(names(&sub.json), vec!["API"]);
    assert_eq!(sub.json["page"]["url"], "http://t/p/api");
    let html = send(&h, "GET", "/p/api/", None, None, None).await;
    assert_eq!(html.status, StatusCode::OK);
    assert!(html.text.contains("API status"));
    assert!(
        !html.text.contains("Website"),
        "other components stay off this page"
    );
    assert!(
        html.text.contains("href=\"/p/api/history\""),
        "links stay on this page"
    );
    assert_eq!(
        send(&h, "GET", "/p/nope/", None, None, None).await.status,
        StatusCode::NOT_FOUND
    );

    // an incident on the website shows on the main page only
    let web_only = send(&h, "POST", "/api/v1/incidents", None, Some(&ed), Some(json!({ "title": "Website down", "body": "Looking.", "impact": "major", "components": [{ "id": _web.to_string(), "status": "major_outage" }] }))).await;
    assert_eq!(web_only.status, StatusCode::CREATED, "{}", web_only.text);
    let main_inc = send(
        &h,
        "GET",
        "/api/v2/incidents/unresolved.json",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(main_inc.json["incidents"].as_array().unwrap().len(), 1);
    let sub_inc = send(
        &h,
        "GET",
        "/p/api/api/v2/incidents/unresolved.json",
        None,
        None,
        None,
    )
    .await;
    assert!(sub_inc.json["incidents"].as_array().unwrap().is_empty());

    // addresses with their own parameters work on a page's address too, not only the main one
    let on_api = send(&h, "POST", "/api/v1/incidents", None, Some(&ed), Some(json!({ "title": "API slow", "body": "Looking.", "impact": "minor", "components": [{ "id": api.to_string(), "status": "degraded_performance" }] }))).await;
    assert_eq!(on_api.status, StatusCode::CREATED, "{}", on_api.text);
    let inc = on_api.json["id"].as_str().unwrap();
    let today = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
    for (uri, want) in [
        (format!("/p/api/incidents/{inc}"), StatusCode::OK),
        (format!("/p/api/components/api/{today}"), StatusCode::OK),
        ("/p/api/components/api/badge.svg".into(), StatusCode::OK),
        ("/p/api/components/api/feed.atom".into(), StatusCode::OK),
        (
            "/p/api/s/manage/no-such-token".into(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let r = send(&h, "GET", &uri, None, None, None).await;
        assert_eq!(r.status, want, "{uri}: {}", r.text);
    }
    let r = send(
        &h,
        "GET",
        "/p/api/access/link/no-such-token",
        None,
        None,
        None,
    )
    .await;
    assert!(!r.status.is_server_error(), "{}", r.text);

    // a custom domain serves the page at /
    pages::update_address(&h.db, p.id, "api", Some("Status.Acme.Example."), now)
        .await
        .unwrap();
    let by_host = send(
        &h,
        "GET",
        "/api/v2/components.json",
        Some("status.acme.example:443"),
        None,
        None,
    )
    .await;
    assert_eq!(names(&by_host.json), vec!["API"]);
    assert_eq!(by_host.json["page"]["url"], "http://status.acme.example");
    let home = send(&h, "GET", "/", Some("status.acme.example"), None, None).await;
    assert!(
        home.text.contains("href=\"/history\""),
        "no /p/ prefix on a custom domain"
    );
    assert!(
        pages::update_address(&h.db, p.id, "api", Some("not a host"), now)
            .await
            .is_err()
    );

    // the main page can't be deleted; others can
    let main_page = pages::default_page(&h.db).await.unwrap().unwrap();
    assert!(pages::delete(&h.db, main_page.id).await.is_err());
    assert!(pages::delete(&h.db, p.id).await.unwrap());
    assert_eq!(
        send(&h, "GET", "/p/api/", None, None, None).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn scim_provisions_users_and_groups() {
    let h = harness().await;
    let admin = token(&h, Role::Admin).await;
    let editor = token(&h, Role::Editor).await;

    // auth: admin tokens only, SCIM-shaped errors
    let r = send(&h, "GET", "/scim/v2/Users", None, None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.json["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
    assert_eq!(
        send(&h, "GET", "/scim/v2/Users", None, Some(&editor), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let cfg = send(
        &h,
        "GET",
        "/scim/v2/ServiceProviderConfig",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(cfg.json["patch"]["supported"], true);
    assert_eq!(cfg.headers[header::CONTENT_TYPE], "application/scim+json");

    // create (Okta-style body)
    let made = send(
        &h,
        "POST",
        "/scim/v2/Users",
        None,
        Some(&admin),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "ada@example.com",
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "primary": true, "value": "ada@example.com", "type": "work" }],
            "externalId": "00u1",
            "active": true,
        })),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let uid = made.json["id"].as_str().unwrap().to_owned();
    assert_eq!(made.json["displayName"], "Ada Lovelace");
    assert!(
        made.headers[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with(&format!("/scim/v2/Users/{uid}"))
    );

    // the IdP looks users up by userName before creating
    let found = send(
        &h,
        "GET",
        "/scim/v2/Users?filter=userName%20eq%20%22ada%40example.com%22",
        None,
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(found.json["totalResults"], 1);
    assert_eq!(found.json["Resources"][0]["id"], uid.as_str());
    let none = send(
        &h,
        "GET",
        "/scim/v2/Users?filter=userName%20eq%20%22bob%40example.com%22",
        None,
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(none.json["totalResults"], 0);
    assert_eq!(
        send(
            &h,
            "GET",
            "/scim/v2/Users?filter=title%20co%20%22x%22",
            None,
            Some(&admin),
            None
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // a group with the user in it
    let g = send(
        &h,
        "POST",
        "/scim/v2/Groups",
        None,
        Some(&admin),
        Some(json!({ "displayName": "support", "members": [{ "value": uid }] })),
    )
    .await;
    assert_eq!(g.status, StatusCode::CREATED, "{}", g.text);
    let gid = g.json["id"].as_str().unwrap().to_owned();
    assert_eq!(g.json["members"][0]["display"], "ada@example.com");
    let user_id: yasp_model::UserId = uid.parse().unwrap();
    assert_eq!(
        users::groups(&h.db, user_id).await.unwrap(),
        vec!["support"]
    );
    let dup = send(
        &h,
        "POST",
        "/scim/v2/Groups",
        None,
        Some(&admin),
        Some(json!({ "displayName": "support" })),
    )
    .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);

    // Entra-style PATCH: rename, remove member by path
    let p = send(
        &h,
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        None,
        Some(&admin),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "Replace", "path": "displayName", "value": "support-eu" },
                { "op": "Remove", "path": format!("members[value eq \"{uid}\"]") },
            ],
        })),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.text);
    assert_eq!(p.json["displayName"], "support-eu");
    assert!(p.json["members"].as_array().unwrap().is_empty());
    let p = send(
        &h,
        "PATCH",
        &format!("/scim/v2/Groups/{gid}"),
        None,
        Some(&admin),
        Some(json!({
            "Operations": [{ "op": "add", "path": "members", "value": [{ "value": uid }] }],
        })),
    )
    .await;
    assert_eq!(p.json["members"].as_array().unwrap().len(), 1);
    assert_eq!(
        users::groups(&h.db, user_id).await.unwrap(),
        vec!["support-eu"]
    );

    // deactivate (Entra sends "False" as a string) and reactivate
    let off = send(
        &h,
        "PATCH",
        &format!("/scim/v2/Users/{uid}"),
        None,
        Some(&admin),
        Some(json!({
            "Operations": [{ "op": "Replace", "path": "active", "value": "False" }],
        })),
    )
    .await;
    assert_eq!(off.json["active"], false, "{}", off.text);
    assert!(users::get(&h.db, user_id).await.unwrap().unwrap().disabled);
    let on = send(&h, "PATCH", &format!("/scim/v2/Users/{uid}"), None, Some(&admin), Some(json!({
        "Operations": [{ "op": "replace", "value": { "active": true, "displayName": "Ada L." } }],
    }))).await;
    assert_eq!(on.json["active"], true);
    assert_eq!(on.json["displayName"], "Ada L.");

    // the user's first sign-in claims the provisioned row (verified email only)
    let login = users::Login {
        issuer: "scim".into(),
        subject: "sub-ada".into(),
        email: Some("ada@example.com".into()),
        email_verified: true,
        groups: vec!["engineering".into()],
        ..Default::default()
    };
    let signed_in = users::record_login(&h.db, &login, yasp_db::now_ms())
        .await
        .unwrap();
    assert_eq!(signed_in.id, user_id, "same account, groups kept");
    assert_eq!(signed_in.subject, "sub-ada");
    let mut gs = users::groups(&h.db, user_id).await.unwrap();
    gs.sort();
    assert_eq!(gs, vec!["engineering", "support-eu"]);

    // deprovision
    assert_eq!(
        send(
            &h,
            "DELETE",
            &format!("/scim/v2/Users/{uid}"),
            None,
            Some(&admin),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(
            &h,
            "GET",
            &format!("/scim/v2/Users/{uid}"),
            None,
            Some(&admin),
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    let (_, groups) = scim::list_groups(&h.db, None, None, 1, 10).await.unwrap();
    assert!(
        groups[0].members.is_empty(),
        "membership goes with the user"
    );
    assert_eq!(
        send(
            &h,
            "DELETE",
            &format!("/scim/v2/Groups/{gid}"),
            None,
            Some(&admin),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );

    // every change is audited
    let log = send(&h, "GET", "/api/v1/audit", None, Some(&admin), None).await;
    let actions: Vec<&str> = log.json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for a in [
        "scim.user.create",
        "scim.group.create",
        "scim.user.deactivate",
        "scim.user.delete",
        "scim.group.delete",
    ] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
}

async fn get_lang(h: &H, uri: &str, accept: Option<&str>) -> Res {
    let mut r = Request::builder().uri(uri);
    if let Some(a) = accept {
        r = r.header(header::ACCEPT_LANGUAGE, a);
    }
    let res = h
        .app
        .clone()
        .oneshot(r.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Res {
        status,
        json: Value::Null,
        text,
        headers,
    }
}

#[tokio::test]
async fn pages_speak_their_language() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    let main = pages::ensure_default(&h.db, now).await.unwrap();
    let ed = token(&h, Role::Editor).await;
    component(&h, &ed, "API").await;

    let en = get_lang(&h, "/", Some("de")).await;
    assert!(
        en.text.contains("All systems operational"),
        "a fixed page language ignores the browser"
    );
    assert!(en.text.contains("<html lang=\"en\" "));

    pages::set_language(&h.db, main.id, "de", now)
        .await
        .unwrap();
    let de = get_lang(&h, "/", None).await;
    assert!(de.text.contains("<html lang=\"de\" "));
    assert!(de.text.contains("Alle Systeme betriebsbereit"));
    assert!(de.text.contains("1 Komponente"), "plural forms");
    assert!(de.text.contains("Betriebsbereit"));
    assert!(
        !de.headers.contains_key(header::VARY)
            || !de.headers[header::VARY]
                .to_str()
                .unwrap()
                .contains("accept-language")
    );
    let sub = get_lang(&h, "/subscribe", None).await;
    assert!(sub.text.contains("Updates erhalten"));
    let hist = get_lang(&h, "/history?month=2026-03", None).await;
    assert!(hist.text.contains("März 2026"), "month names");

    pages::set_language(&h.db, main.id, "auto", now)
        .await
        .unwrap();
    let ja = get_lang(&h, "/", Some("ja,en;q=0.5")).await;
    assert!(ja.text.contains("<html lang=\"ja\" "));
    assert!(ja.text.contains("すべてのシステムが正常に稼働中"));
    assert!(
        ja.headers[header::VARY]
            .to_str()
            .unwrap()
            .contains("accept-language")
    );
    let fallback = get_lang(&h, "/", Some("zh-CN")).await;
    assert!(fallback.text.contains("All systems operational"));
    let pt = get_lang(&h, "/history?month=2026-03", Some("pt-PT")).await;
    assert!(pt.text.contains("março de 2026"));
}
