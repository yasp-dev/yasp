//! The probe API through the full router.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::probes::{self, NewProbe};
use yasp_db::repo::results;
use yasp_model::*;
use yasp_proto::{
    AssignmentSet, CheckResult, EnrollResponse, ErrorBody, ErrorCode, Incompatible, ResultAck,
    ResultBatch,
};
use yasp_web::probe_api::ProbeApiConfig;
use yasp_web::{AppState, Metrics, router};

static KR: LazyLock<Keyring> =
    LazyLock::new(|| Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap());

struct H {
    app: axum::Router,
    db: yasp_db::DatabaseConnection,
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
    let path = std::env::temp_dir().join(format!("yasp-papi-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let (tx, rx) = watch::channel(true);
    std::mem::forget(tx);
    let mut cfg = ProbeApiConfig::for_base_url("https://status.example.com");
    cfg.long_poll = Duration::from_millis(400);
    cfg.poll_every = Duration::from_millis(50);
    let app = router(AppState {
        db: db.clone(),
        leader: rx,
        metrics: Arc::new(Metrics::new("t")),
        metrics_token_sha256: None,
        auth: None,
        keyring: KR.clone(),
        probe_api: Arc::new(cfg),
        notifier: None,
    });
    H { app, db, path }
}

struct Res {
    status: StatusCode,
    server_time: Option<i64>,
    body: Vec<u8>,
}

impl Res {
    fn json<T: serde::de::DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }
}

async fn call(
    h: &H,
    method: &str,
    uri: &str,
    cred: Option<&str>,
    protocol: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> Res {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .header(yasp_proto::header::VERSION, "0.1.0-test");
    if let Some(p) = protocol {
        r = r.header(yasp_proto::header::PROTOCOL, p);
    }
    if let Some(c) = cred {
        r = r.header(header::AUTHORIZATION, format!("Bearer {c}"));
    }
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    let req = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let res = h.app.clone().oneshot(req).await.unwrap();
    Res {
        status: res.status(),
        server_time: res
            .headers()
            .get(yasp_proto::header::SERVER_TIME)
            .and_then(|v| v.to_str().ok()?.parse().ok()),
        body: res.into_body().collect().await.unwrap().to_bytes().to_vec(),
    }
}

async fn enroll_probe(h: &H, caps: &[&str]) -> (ProbeId, String) {
    let p = probes::create(
        &h.db,
        NewProbe {
            slug: "fra-1".into(),
            name: "Frankfurt".into(),
            location: None,
            is_local: false,
        },
        0,
    )
    .await
    .unwrap();
    let token = yasp_crypto::token::random_token(yasp_proto::ENROLL_TOKEN_PREFIX).unwrap();
    probes::set_enrollment(
        &h.db,
        p.id,
        &yasp_crypto::token::sha256_hex(token.as_bytes()),
        yasp_db::now_ms() + 60_000,
    )
    .await
    .unwrap();
    let body = serde_json::json!({"token": token.as_str(), "version": "0.1.0", "protocol": 1, "capabilities": caps});
    let r = call(
        h,
        "POST",
        "/probe/v1/enroll",
        None,
        Some("1"),
        &[],
        Some(body.clone()),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let e: EnrollResponse = r.json();
    assert_eq!(e.probe_id, p.id);
    assert!(e.credential.starts_with(&format!("yasp_prb_{}_", p.id)));
    let again = call(
        h,
        "POST",
        "/probe/v1/enroll",
        None,
        Some("1"),
        &[],
        Some(body),
    )
    .await;
    assert_eq!(
        (again.status, again.json::<ErrorBody>().error),
        (StatusCode::CONFLICT, ErrorCode::AlreadyEnrolled)
    );
    (p.id, e.credential)
}

fn http_monitor(slug: &str) -> MonitorDef {
    let mut c = HttpCheck::get("https://example.com/health");
    c.headers.push(HttpHeader {
        name: "Authorization".into(),
        value: "Bearer sekrit".into(),
        sensitive: true,
    });
    MonitorDef::new(slug, slug, CheckSpec::Http(c))
}

#[tokio::test]
async fn protocol_gate_and_server_time() {
    let h = harness().await;
    let r = call(&h, "GET", "/probe/v1/assignments", None, None, &[], None).await;
    assert_eq!(
        (r.status, r.json::<ErrorBody>().error),
        (StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
    );
    let r = call(
        &h,
        "GET",
        "/probe/v1/assignments",
        None,
        Some("99"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
    let inc: Incompatible = r.json();
    assert_eq!((inc.min, inc.max), (1, 1));
    let now = yasp_db::now_ms();
    assert!(
        r.server_time.is_some_and(|t| (t - now).abs() < 5_000),
        "server time on errors too"
    );
    let r = call(&h, "POST", "/probe/v1/enroll", None, Some("1"), &[], Some(serde_json::json!({"token": "yasp_enr_nope", "version": "x", "protocol": 1, "capabilities": []}))).await;
    assert_eq!(
        (r.status, r.json::<ErrorBody>().error),
        (StatusCode::UNAUTHORIZED, ErrorCode::InvalidToken)
    );
}

#[tokio::test]
async fn auth_assignments_and_capability_filtering() {
    let h = harness().await;
    let (probe, cred) = enroll_probe(&h, &["http", "tcp"]).await;

    let api = monitors::create(&h.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let tcp = monitors::create(
        &h.db,
        &KR,
        MonitorDef::new(
            "db",
            "db",
            CheckSpec::Tcp(TcpCheck {
                host: "db.example.com".into(),
                port: 5432,
                ip_version: Default::default(),
                resolver: None,
            }),
        ),
        0,
    )
    .await
    .unwrap();
    let dns = monitors::create(
        &h.db,
        &KR,
        MonitorDef::new(
            "dns",
            "dns",
            CheckSpec::Dns(DnsCheck {
                name: "example.com".into(),
                record_type: Default::default(),
                resolver: None,
                expect: vec![],
            }),
        ),
        0,
    )
    .await
    .unwrap();
    let mut off = http_monitor("off");
    off.enabled = false;
    let off = monitors::create(&h.db, &KR, off, 0).await.unwrap();
    for m in [api.id, tcp.id, dns.id, off.id] {
        monitors::set_probes(&h.db, m, &[probe]).await.unwrap();
    }

    assert_eq!(
        call(
            &h,
            "GET",
            "/probe/v1/assignments",
            None,
            Some("1"),
            &[],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let forged = format!("yasp_prb_{probe}_forged");
    assert_eq!(
        call(
            &h,
            "GET",
            "/probe/v1/assignments",
            Some(&forged),
            Some("1"),
            &[],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    let r = call(
        &h,
        "GET",
        "/probe/v1/assignments",
        Some(&cred),
        Some("1"),
        &[
            (yasp_proto::header::CLOCK_OFFSET, "-250"),
            (yasp_proto::header::RTT, "12"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let set: AssignmentSet = r.json();
    let mut ids: Vec<_> = set.assignments.iter().map(|a| a.monitor_id).collect();
    ids.sort();
    let mut want = vec![api.id, tcp.id];
    want.sort();
    assert_eq!(
        ids, want,
        "dns needs a capability the probe lacks; disabled monitors don't run"
    );
    let CheckSpec::Http(c) = &set
        .assignments
        .iter()
        .find(|a| a.monitor_id == api.id)
        .unwrap()
        .check
    else {
        panic!()
    };
    assert_eq!(
        c.headers[0].value, "Bearer sekrit",
        "sensitive values are revealed to the probe"
    );
    assert!(set.network_policy.deny_private);
    assert_eq!(set.canaries[0].host, "status.example.com");
    assert_eq!(set.canaries[0].port, 443);

    let p = probes::get(&h.db, probe).await.unwrap().unwrap();
    assert_eq!(
        (p.clock_offset_ms, p.rtt_ms, p.version.as_deref()),
        (Some(-250), Some(12), Some("0.1.0-test"))
    );
    assert!(p.last_seen_at.is_some());
}

#[tokio::test]
async fn long_poll_waits_and_wakes_on_change() {
    let h = harness().await;
    let (probe, cred) = enroll_probe(&h, &["http"]).await;
    let rev = probes::get(&h.db, probe)
        .await
        .unwrap()
        .unwrap()
        .assignment_rev;
    let uri = format!("/probe/v1/assignments?rev={rev}");

    let started = std::time::Instant::now();
    let r = call(&h, "GET", &uri, Some(&cred), Some("1"), &[], None).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "held for the long-poll window"
    );

    let api = monitors::create(&h.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let db = h.db.clone();
    let bump = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        monitors::set_probes(&db, api.id, &[probe]).await.unwrap();
    });
    let started = std::time::Instant::now();
    let r = call(&h, "GET", &uri, Some(&cred), Some("1"), &[], None).await;
    bump.await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(350),
        "woke before the window ended"
    );
    let set: AssignmentSet = r.json();
    assert_eq!((set.rev, set.assignments.len()), (rev + 1, 1));
}

fn result(monitor: MonitorId, seq: u64, started_at: i64, outcome: Outcome) -> CheckResult {
    CheckResult {
        monitor_id: monitor,
        assignment_rev: 1,
        seq,
        started_at,
        duration_ms: 42,
        outcome,
        error_kind: None,
        message: None,
        http_status: Some(200),
        cert_expires_at: None,
    }
}

#[tokio::test]
async fn results_are_corrected_deduplicated_and_filtered() {
    let h = harness().await;
    let (probe, cred) = enroll_probe(&h, &["http"]).await;
    let api = monitors::create(&h.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let other = monitors::create(&h.db, &KR, http_monitor("other"), 0)
        .await
        .unwrap();
    monitors::set_probes(&h.db, api.id, &[probe]).await.unwrap();

    let now = yasp_db::now_ms();
    // probe clock is 10 s behind the center: offset +10 000
    let batch = ResultBatch {
        results: vec![
            result(api.id, 1, now - 10_000 - 1_000, Outcome::Up),
            result(other.id, 2, now - 10_000, Outcome::Down), // not assigned: dropped
            result(api.id, 3, now - 10_000 - 3_600_000, Outcome::Down), // an hour old: late
        ],
        gaps: vec![],
    };
    let body = serde_json::to_value(&batch).unwrap();
    let post = |b: serde_json::Value| {
        call(
            &h,
            "POST",
            "/probe/v1/results",
            Some(&cred),
            Some("1"),
            &[(yasp_proto::header::CLOCK_OFFSET, "10000")],
            Some(b),
        )
    };
    let r = post(body.clone()).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(r.json::<ResultAck>().acked_seq, 3);
    let stored = results::latest(&h.db, api.id, 10).await.unwrap();
    assert_eq!(stored.len(), 2);
    let fresh = stored.iter().find(|s| s.result.seq == Some(1)).unwrap();
    assert!(
        (fresh.result.started_at - (now - 1_000)).abs() < 2_000,
        "corrected by the offset"
    );
    assert!(!fresh.result.late);
    assert!(
        stored
            .iter()
            .find(|s| s.result.seq == Some(3))
            .unwrap()
            .result
            .late
    );
    assert!(
        results::latest(&h.db, other.id, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // a retry after a lost ack is acknowledged again and stores nothing new
    assert_eq!(post(body).await.json::<ResultAck>().acked_seq, 3);
    assert_eq!(results::latest(&h.db, api.id, 10).await.unwrap().len(), 2);

    let too_long = ResultBatch {
        results: vec![CheckResult {
            message: Some("x".repeat(600)),
            ..result(api.id, 9, now, Outcome::Down)
        }],
        gaps: vec![],
    };
    assert_eq!(
        post(serde_json::to_value(&too_long).unwrap()).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn revoked_probes_are_told_so() {
    let h = harness().await;
    let (probe, cred) = enroll_probe(&h, &["http"]).await;
    probes::set_status(&h.db, probe, ProbeStatus::Revoked)
        .await
        .unwrap();
    let r = call(
        &h,
        "GET",
        "/probe/v1/assignments",
        Some(&cred),
        Some("1"),
        &[],
        None,
    )
    .await;
    assert_eq!(
        (r.status, r.json::<ErrorBody>().error),
        (StatusCode::UNAUTHORIZED, ErrorCode::Revoked)
    );
}
