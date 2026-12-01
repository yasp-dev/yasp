//! The public status page: content, accessibility basics, no-JS navigation, caching,
//! sanitising, privacy and the size budget.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use tokio::sync::watch;
use tower::ServiceExt;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::incidents::{self, NewIncident, Source};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::state;
use yasp_engine::ComponentEval;
use yasp_model::*;
use yasp_web::{AppState, Metrics, router};

const DAY: i64 = 86_400_000;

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
    let path = std::env::temp_dir().join(format!("yasp-public-{}.db", uuid::Uuid::now_v7()));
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

async fn get(
    h: &H,
    uri: &str,
    headers: &[(header::HeaderName, &str)],
) -> (StatusCode, HeaderMap, String) {
    let mut r = Request::get(uri);
    for (k, v) in headers {
        r = r.header(k, *v);
    }
    let res = h
        .app
        .clone()
        .oneshot(r.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let hdrs = res.headers().clone();
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    (status, hdrs, body)
}

fn eval(status: ComponentStatus) -> ComponentEval {
    ComponentEval {
        status,
        source: StatusSource::Auto,
        auto_status: status,
        auto_stale: false,
    }
}

/// A component with 90 days of history: operational, with an outage `outage_days_ago`.
async fn component(
    h: &H,
    slug: &str,
    now: i64,
    outage_days_ago: Option<i64>,
    current: ComponentStatus,
) -> ComponentId {
    let c = components::create(&h.db, ComponentDef::new(slug, slug.to_uppercase()), 0)
        .await
        .unwrap();
    state::record_component_status(
        &h.db,
        c.id,
        &eval(ComponentStatus::Operational),
        now - 95 * DAY,
    )
    .await
    .unwrap();
    if let Some(d) = outage_days_ago {
        // midday, so the hour never straddles midnight whatever time the test runs
        let at = (now - d * DAY).div_euclid(DAY) * DAY + DAY / 2;
        state::record_component_status(&h.db, c.id, &eval(ComponentStatus::MajorOutage), at)
            .await
            .unwrap();
        state::record_component_status(
            &h.db,
            c.id,
            &eval(ComponentStatus::Operational),
            at + 3_600_000,
        )
        .await
        .unwrap();
    }
    if current != ComponentStatus::Operational {
        state::record_component_status(&h.db, c.id, &eval(current), now - 60_000)
            .await
            .unwrap();
    }
    c.id
}

#[tokio::test]
async fn the_page_renders_status_bars_and_incidents() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    let api = component(&h, "api", now, Some(10), ComponentStatus::PartialOutage).await;
    component(&h, "web", now, None, ComponentStatus::Operational).await;
    // internal monitor details must never leak
    let m = monitors::create(
        &h.db,
        &h.kr,
        MonitorDef::new(
            "secret-db-check",
            "db-primary.internal.corp",
            CheckSpec::Tcp(TcpCheck {
                host: "10.0.0.5".into(),
                port: 5432,
                ip_version: Default::default(),
                resolver: None,
            }),
        ),
        0,
    )
    .await
    .unwrap();
    components::set_monitors(&h.db, api, &[(m.id, DownAs::PartialOutage)])
        .await
        .unwrap();
    let inc = incidents::create_incident(&h.db, NewIncident {
        title: "Elevated API errors".into(), impact: Impact::Minor, status: IncidentStatus::Identified,
        body_md: "We **found** it.<script>alert(1)</script> [details](javascript:alert(1)) [ok](https://example.com)".into(),
        components: vec![(api, Some(ComponentStatus::PartialOutage))], publish: true, notify: false,
        started_at: None, created_by: None, source: Source::Manual,
    }, now - 30_000).await.unwrap();

    let (status, hdrs, html) = get(&h, "/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Partial outage"), "banner");
    assert!(
        html.contains("class=\"st y-badge y-status p\" data-status=\"partial\">Partial outage")
            && html.contains(
                "class=\"st y-badge y-status o\" data-status=\"operational\">Operational"
            ),
        "status is a coloured square plus words, not colour alone"
    );
    assert_eq!(
        html.matches("href=\"/components/api/").count(),
        90,
        "one link per day"
    );
    assert!(html.contains("Elevated API errors") && html.contains("<strong>found</strong>"));
    assert!(
        html.matches("<script").count() == html.matches("<script src=\"/static/").count()
            && !html.contains("javascript:"),
        "markdown is sanitised and the only scripts are the page's own files"
    );
    assert!(html.contains("rel=\"noopener nofollow\""));
    assert!(html.contains("uptime"));
    assert!(
        !html.contains("db-primary")
            && !html.contains("10.0.0.5")
            && !html.contains("secret-db-check"),
        "no internal data"
    );
    assert!(
        html.contains("<html lang=\"en\" ") && html.contains("aria-label=\"Daily status of API")
    );
    // the outage 10 days ago shows on that day's bar
    assert!(
        html.contains("Major outage, 95.83% uptime"),
        "a 1 h major outage is 95.83 % that day"
    );
    for name in [
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
    ] {
        assert!(hdrs.contains_key(name), "{name}");
    }

    // permalink, and drafts stay private
    let (s, _, page) = get(&h, &format!("/incidents/{}", inc.id), &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Elevated API errors") && page.contains("Identified"));
    let draft = incidents::create_incident(
        &h.db,
        NewIncident {
            title: "secret draft".into(),
            impact: Impact::Major,
            status: IncidentStatus::Investigating,
            body_md: String::new(),
            components: vec![],
            publish: false,
            notify: false,
            started_at: None,
            created_by: None,
            source: Source::Auto,
        },
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        get(&h, &format!("/incidents/{}", draft.id), &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(!get(&h, "/", &[]).await.2.contains("secret draft"));
    assert_eq!(
        get(&h, "/incidents/not-a-uuid", &[]).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn etags_history_and_day_pages() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    component(&h, "api", now, Some(2), ComponentStatus::Operational).await;

    let (_, hdrs, _) = get(&h, "/", &[]).await;
    let etag = hdrs.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
    assert!(
        hdrs.get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("max-age=15")
    );
    let (s, _, body) = get(&h, "/", &[(header::IF_NONE_MATCH, &etag)]).await;
    assert_eq!((s, body.as_str()), (StatusCode::NOT_MODIFIED, ""));

    let (s, _, page) = get(&h, "/history", &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Incident history"));
    assert_eq!(
        get(&h, "/history?month=nonsense", &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&h, "/history?month=2999-01", &[]).await.0,
        StatusCode::NOT_FOUND,
        "no future months"
    );

    let two_days_ago = jiff::Timestamp::from_millisecond(now - 2 * DAY)
        .unwrap()
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date();
    let (s, _, page) = get(&h, &format!("/components/api/{two_days_ago}"), &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        page.contains("Major outage") && page.contains("Operational"),
        "{page}"
    );
    assert_eq!(
        get(&h, "/components/nope/2026-01-01", &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&h, "/components/api/2999-01-01", &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&h, "/components/api/garbage", &[]).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn twenty_components_fit_the_50_kb_budget() {
    let h = harness().await;
    let now = yasp_db::now_ms();
    for i in 0..20 {
        let outage = (i % 3 == 0).then_some(i64::from(i) + 1);
        component(
            &h,
            &format!("service-{i:02}"),
            now,
            outage,
            ComponentStatus::Operational,
        )
        .await;
    }
    let (s, _, html) = get(&h, "/", &[]).await;
    assert_eq!(s, StatusCode::OK);
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
        w.write_all(html.as_bytes()).unwrap();
    }
    let kb = out.len() as f64 / 1024.0;
    println!(
        "raw {:.1} KiB, brotli {kb:.1} KiB",
        html.len() as f64 / 1024.0
    );
    assert!(
        kb <= 50.0,
        "page is {kb:.1} KiB brotli; the budget is 50 KiB"
    );
}

#[tokio::test]
async fn atom_and_rss_feeds() {
    use std::str::FromStr;
    let h = harness().await;
    let now = yasp_db::now_ms();
    let api = component(&h, "api", now, None, ComponentStatus::Operational).await;
    component(&h, "web", now, None, ComponentStatus::Operational).await;
    let inc = incidents::create_incident(
        &h.db,
        NewIncident {
            title: "API errors".into(),
            impact: Impact::Minor,
            status: IncidentStatus::Investigating,
            body_md: "Looking <script>x</script> into it.".into(),
            components: vec![(api, Some(ComponentStatus::DegradedPerformance))],
            publish: true,
            notify: false,
            started_at: None,
            created_by: None,
            source: Source::Manual,
        },
        now - 10_000,
    )
    .await
    .unwrap();

    let (s, hdrs, xml) = get(&h, "/feed.atom", &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        hdrs.get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("application/atom+xml")
    );
    assert_eq!(hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
    let feed = atom_syndication::Feed::from_str(&xml).unwrap();
    assert_eq!(feed.entries().len(), 1);
    let entry = &feed.entries()[0];
    assert!(
        entry.id().starts_with("tag:t,") && entry.id().ends_with(&format!(":incident/{}", inc.id)),
        "{}",
        entry.id()
    );
    assert_eq!(entry.title().as_str(), "Incident: API errors");
    let content = entry.content().and_then(|c| c.value()).unwrap();
    assert!(
        content.contains("investigating") && !content.contains("<script"),
        "{content}"
    );
    let first_id = entry.id().to_owned();

    // an update changes `updated` but never the id
    incidents::add_update(
        &h.db,
        inc.id,
        incidents::NewUpdate {
            status: "resolved".into(),
            body_md: "Fixed.".into(),
            components: vec![],
            notify: false,
            created_by: None,
        },
        now,
    )
    .await
    .unwrap();
    let feed = atom_syndication::Feed::from_str(&get(&h, "/feed.atom", &[]).await.2).unwrap();
    assert_eq!(feed.entries()[0].id(), first_id);
    assert!(
        feed.entries()[0]
            .content()
            .and_then(|c| c.value())
            .unwrap()
            .contains("Fixed.")
    );

    let (_, _, rss_xml) = get(&h, "/feed.rss", &[]).await;
    let ch = rss::Channel::from_str(&rss_xml).unwrap();
    assert_eq!(ch.items().len(), 1);
    assert_eq!(
        ch.items()[0].guid().map(rss::Guid::value),
        Some(first_id.as_str()),
        "same stable id in RSS"
    );

    // component feeds filter by component
    let api_feed =
        atom_syndication::Feed::from_str(&get(&h, "/components/api/feed.atom", &[]).await.2)
            .unwrap();
    let web_feed =
        atom_syndication::Feed::from_str(&get(&h, "/components/web/feed.atom", &[]).await.2)
            .unwrap();
    assert_eq!((api_feed.entries().len(), web_feed.entries().len()), (1, 0));
    assert_eq!(
        get(&h, "/components/nope/feed.rss", &[]).await.0,
        StatusCode::NOT_FOUND
    );

    let etag = get(&h, "/feed.atom", &[])
        .await
        .1
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        get(&h, "/feed.atom", &[(header::IF_NONE_MATCH, &etag)])
            .await
            .0,
        StatusCode::NOT_MODIFIED
    );
    assert!(
        get(&h, "/", &[]).await.2.contains("href=\"/feed.atom\""),
        "feeds are advertised"
    );
}
