//! The REST API (tokens, roles, every resource, audit) and the Statuspage-compatible API.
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
use yasp_db::repo::{audit, pages, tokens};
use yasp_model::Role;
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
    let path = std::env::temp_dir().join(format!("yasp-api-{}.db", uuid::Uuid::now_v7()));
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

async fn call(
    h: &H,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let res = h.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v, headers)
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

#[tokio::test]
async fn tokens_roles_and_resources() {
    let h = harness().await;
    pages::ensure_default(&h.db, 0).await.unwrap();
    let viewer = token(&h, Role::Viewer).await;
    let editor = token(&h, Role::Editor).await;
    let admin = token(&h, Role::Admin).await;

    assert_eq!(
        call(&h, "GET", "/api/v1/monitors", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&h, "GET", "/api/v1/monitors", Some("yasp_api_nope"), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (s, me, _) = call(&h, "GET", "/api/v1/me", Some(&viewer), None).await;
    assert_eq!(
        (s, me["token"]["role"].as_str()),
        (StatusCode::OK, Some("viewer"))
    );

    // monitors
    let m = json!({ "name": "Checkout API", "check": { "kind": "http", "url": "https://example.com/health" }, "interval_s": 30 });
    assert_eq!(
        call(
            &h,
            "POST",
            "/api/v1/monitors",
            Some(&viewer),
            Some(m.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (s, created, _) = call(&h, "POST", "/api/v1/monitors", Some(&editor), Some(m)).await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["slug"], "checkout-api");
    assert_eq!(created["schedule"]["interval_s"], 30);
    let mid = created["id"].as_str().unwrap().to_owned();
    let (s, patched, _) = call(
        &h,
        "PATCH",
        &format!("/api/v1/monitors/{mid}"),
        Some(&editor),
        Some(json!({ "enabled": false, "name": "Checkout" })),
    )
    .await;
    assert_eq!(
        (s, patched["enabled"].as_bool(), patched["name"].as_str()),
        (StatusCode::OK, Some(false), Some("Checkout"))
    );
    let bad = call(
        &h,
        "PATCH",
        &format!("/api/v1/monitors/{mid}"),
        Some(&editor),
        Some(json!({ "check": { "kind": "tcp", "host": "x", "port": 1 } })),
    )
    .await;
    assert_eq!(bad.0, StatusCode::UNPROCESSABLE_ENTITY);
    let hb = call(
        &h,
        "POST",
        "/api/v1/monitors",
        Some(&editor),
        Some(json!({ "name": "Backup", "kind": "heartbeat", "interval_s": 3600 })),
    )
    .await;
    assert_eq!(
        (hb.0, hb.1["kind"].as_str()),
        (StatusCode::CREATED, Some("heartbeat"))
    );
    let (_, list, _) = call(&h, "GET", "/api/v1/monitors", Some(&viewer), None).await;
    assert_eq!(list["monitors"].as_array().unwrap().len(), 2);

    // components and manual status
    let (s, comp, _) = call(
        &h,
        "POST",
        "/api/v1/components",
        Some(&editor),
        Some(json!({ "name": "API", "monitors": [mid] })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{comp}");
    let cid = comp["id"].as_str().unwrap().to_owned();
    assert_eq!(comp["monitors"][0]["id"], json!(mid));
    let (s, set, _) = call(
        &h,
        "PUT",
        &format!("/api/v1/components/{cid}/status"),
        Some(&editor),
        Some(json!({ "status": "partial_outage", "reason": "deploy", "expires_in_s": 600 })),
    )
    .await;
    assert_eq!(
        (s, set["status"].as_str()),
        (StatusCode::OK, Some("partial_outage"))
    );
    let (_, got, _) = call(
        &h,
        "GET",
        &format!("/api/v1/components/{cid}"),
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(got["manual_status"]["status"], "partial_outage");
    assert_eq!(
        call(
            &h,
            "DELETE",
            &format!("/api/v1/components/{cid}/status"),
            Some(&editor),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );

    // incidents and maintenance
    let (s, inc, _) = call(&h, "POST", "/api/v1/incidents", Some(&editor), Some(json!({ "title": "Errors", "body": "Looking.", "components": [{ "id": cid, "status": "major_outage" }], "publish": false }))).await;
    assert_eq!(
        (s, inc["draft"].as_bool()),
        (StatusCode::CREATED, Some(true)),
        "{inc}"
    );
    let iid = inc["id"].as_str().unwrap().to_owned();
    let (s, pubd, _) = call(
        &h,
        "POST",
        &format!("/api/v1/incidents/{iid}/publish"),
        Some(&editor),
        None,
    )
    .await;
    assert_eq!((s, pubd["draft"].as_bool()), (StatusCode::OK, Some(false)));
    let (s, upd, _) = call(
        &h,
        "POST",
        &format!("/api/v1/incidents/{iid}/updates"),
        Some(&editor),
        Some(json!({ "status": "resolved", "body": "Fixed.", "notify": false })),
    )
    .await;
    assert_eq!(
        (s, upd["status"].as_str()),
        (StatusCode::OK, Some("resolved"))
    );
    assert_eq!(upd["updates"].as_array().unwrap().len(), 2);
    let (s, mw, _) = call(&h, "POST", "/api/v1/maintenance", Some(&editor), Some(json!({ "title": "DB upgrade", "starts_at": "2030-01-01T10:00:00Z", "ends_at": "2030-01-01T11:00:00Z", "components": [cid] }))).await;
    assert_eq!(
        (s, mw["kind"].as_str()),
        (StatusCode::CREATED, Some("maintenance")),
        "{mw}"
    );

    // admin-only resources
    assert_eq!(
        call(&h, "GET", "/api/v1/subscribers", Some(&editor), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&h, "GET", "/api/v1/subscribers", Some(&admin), None)
            .await
            .0,
        StatusCode::OK
    );
    let (s, log, _) = call(&h, "GET", "/api/v1/audit", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    let actions: Vec<&str> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "monitor.create",
        "monitor.update",
        "component.override",
        "incident.publish",
        "maintenance.create",
    ] {
        assert!(actions.contains(&a), "{a} in {actions:?}");
    }
    let e = audit::list(&h.db, &audit::Filter::default(), 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(e.actor_kind, "api");
    assert!(e.actor_id.unwrap().contains("editor token"));

    // revoked tokens stop working at once
    let id = tokens::list(&h.db)
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.role == Role::Editor)
        .unwrap()
        .id;
    tokens::revoke(&h.db, id, yasp_db::now_ms()).await.unwrap();
    assert_eq!(
        call(&h, "GET", "/api/v1/me", Some(&editor), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &h,
            "DELETE",
            &format!("/api/v1/monitors/{mid}"),
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );

    // the description
    let (s, spec, _) = call(&h, "GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(
        (s, spec["openapi"].as_str()),
        (StatusCode::OK, Some("3.1.0"))
    );
    assert!(spec["paths"]["/incidents/{id}/updates"]["post"].is_object());
}

#[tokio::test]
async fn statuspage_compatible_read_api() {
    let h = harness().await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let editor = token(&h, Role::Editor).await;
    let (_, comp, _) = call(
        &h,
        "POST",
        "/api/v1/components",
        Some(&editor),
        Some(json!({ "name": "API" })),
    )
    .await;
    let cid = comp["id"].as_str().unwrap().to_owned();
    call(&h, "POST", "/api/v1/incidents", Some(&editor), Some(json!({ "title": "Slow API", "body": "Investigating.", "impact": "major", "components": [{ "id": cid, "status": "partial_outage" }] }))).await;

    let (s, sum, headers) = call(&h, "GET", "/api/v2/summary.json", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "*"
    );
    assert_eq!(sum["page"]["name"], page.name);
    assert_eq!(sum["status"]["indicator"], "major", "{sum}");
    assert_eq!(sum["components"][0]["name"], "API");
    assert_eq!(sum["incidents"][0]["name"], "Slow API");
    assert_eq!(sum["incidents"][0]["impact"], "major");
    assert_eq!(
        sum["incidents"][0]["incident_updates"][0]["status"],
        "investigating"
    );
    for p in [
        "status",
        "components",
        "incidents",
        "incidents/unresolved",
        "scheduled-maintenances",
        "scheduled-maintenances/upcoming",
        "scheduled-maintenances/active",
    ] {
        assert_eq!(
            call(&h, "GET", &format!("/api/v2/{p}.json"), None, None)
                .await
                .0,
            StatusCode::OK,
            "{p}"
        );
    }
    pages::update_access(&h.db, page.id, true, true, 30, 1)
        .await
        .unwrap();
    assert_eq!(
        call(&h, "GET", "/api/v2/summary.json", None, None).await.0,
        StatusCode::NOT_FOUND,
        "private pages stay private"
    );
}

#[tokio::test]
async fn subscribers_of_any_page() {
    use yasp_db::repo::subscribers;
    let h = harness().await;
    let admin = token(&h, Role::Admin).await;
    let main = pages::ensure_default(&h.db, 0).await.unwrap();
    let eu = pages::create(&h.db, "EU", "eu", 0).await.unwrap();
    subscribers::import_email(&h.db, main.id, "a@example.com", &[], true, "en", 0)
        .await
        .unwrap();
    subscribers::import_email(&h.db, eu.id, "b@example.com", &[], true, "en", 0)
        .await
        .unwrap();
    subscribers::import_email(&h.db, eu.id, "c@example.com", &[], true, "en", 0)
        .await
        .unwrap();

    let (s, v, _) = call(&h, "GET", "/api/v1/subscribers", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["counts"]["email"], 1);
    let (s, v, _) = call(&h, "GET", "/api/v1/subscribers?page=eu", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["page"], "eu");
    assert_eq!(v["counts"]["email"], 2);
    assert_eq!(v["subscribers"].as_array().unwrap().len(), 2);
    let (s, _, _) = call(
        &h,
        "GET",
        "/api/v1/subscribers?page=nope",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
