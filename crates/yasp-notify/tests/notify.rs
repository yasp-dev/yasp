//! Fan-out and delivery end to end: a local webhook receiver (verifying the signature) and a
//! minimal fake SMTP server.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use yasp_checks::Policy;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::channels::{self, ChannelConfig};
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::deliveries;
use yasp_db::repo::events::{self, NewEvent};
use yasp_db::repo::incidents::{self, NewMaintenance};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::settings::{self, Smtp, SmtpTls};
use yasp_model::{CheckSpec, HttpCheck, MonitorId};
use yasp_notify::dispatch::fan_out;
use yasp_notify::worker::Worker;
use yasp_proto::NetworkPolicy;

type Inbox = Arc<Mutex<Vec<(HeaderMap, String)>>>;

/// A webhook receiver answering `status`.
async fn receiver(status: StatusCode) -> (String, Inbox) {
    let inbox: Inbox = Arc::default();
    let i = inbox.clone();
    let app = Router::new().route(
        "/hook",
        post(move |h: HeaderMap, body: String| {
            let i = i.clone();
            async move {
                i.lock().unwrap().push((h, body));
                status
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, inbox)
}

/// Just enough SMTP to accept one message per connection. Captured messages land in the inbox.
async fn fake_smtp() -> (u16, Arc<Mutex<Vec<String>>>) {
    let inbox: Arc<Mutex<Vec<String>>> = Arc::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let i = inbox.clone();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = l.accept().await else {
                return;
            };
            let i = i.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                let mut in_data = false;
                let mut data = String::new();
                while let Ok(Some(line)) = lines.next_line().await {
                    if in_data {
                        if line == "." {
                            in_data = false;
                            i.lock().unwrap().push(std::mem::take(&mut data));
                            w.write_all(b"250 2.0.0 queued\r\n").await.unwrap();
                        } else {
                            data.push_str(&line);
                            data.push('\n');
                        }
                        continue;
                    }
                    let upper = line.to_ascii_uppercase();
                    let reply: &[u8] = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        b"250-fake\r\n250 8BITMIME\r\n"
                    } else if upper.starts_with("DATA") {
                        in_data = true;
                        b"354 go ahead\r\n"
                    } else if upper.starts_with("QUIT") {
                        w.write_all(b"221 bye\r\n").await.unwrap();
                        return;
                    } else {
                        b"250 OK\r\n"
                    };
                    w.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, inbox)
}

struct H {
    db: DatabaseConnection,
    kr: Keyring,
    monitor: MonitorId,
    path: std::path::PathBuf,
}

impl Drop for H {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

async fn setup() -> H {
    let path = std::env::temp_dir().join(format!("yasp-notify-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let m = monitors::create(
        &db,
        &kr,
        MonitorDef::new(
            "api",
            "API",
            CheckSpec::Http(HttpCheck::get("https://example.com/")),
        ),
        0,
    )
    .await
    .unwrap();
    H {
        db,
        kr,
        monitor: m.id,
        path,
    }
}

fn loopback() -> Policy {
    Policy::from(&NetworkPolicy {
        deny_private: true,
        allow: vec!["127.0.0.1/32".into()],
    })
}

async fn alert(h: &H, kind: &str) -> i64 {
    events::append(
        &h.db,
        NewEvent {
            kind: kind.into(),
            payload: serde_json::json!({"monitor_id": h.monitor, "slug": "api", "name": "API", "from": "up", "to": "down", "at": 1}),
            incident_id: None,
            monitor_id: Some(h.monitor),
            notify_subscribers: false,
        },
        0,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn webhook_and_email_alerts_are_delivered() {
    let h = setup().await;
    let (url, hooks) = receiver(StatusCode::OK).await;
    let (port, mails) = fake_smtp().await;
    let hook = channels::create(
        &h.db,
        &h.kr,
        "hook",
        "Hook",
        ChannelConfig::Webhook { url },
        0,
    )
    .await
    .unwrap();
    channels::create(
        &h.db,
        &h.kr,
        "ops",
        "Ops mail",
        ChannelConfig::Email {
            to: vec!["ops@example.com".into()],
        },
        0,
    )
    .await
    .unwrap();
    settings::set(
        &h.db,
        &h.kr,
        settings::SMTP,
        &Smtp {
            host: "127.0.0.1".into(),
            port,
            tls: SmtpTls::None,
            username: None,
            from: "yasp <yasp@example.com>".into(),
        },
        None,
        0,
    )
    .await
    .unwrap();

    let ev = alert(&h, "monitor.down").await;
    let now = yasp_db::now_ms();
    assert_eq!(fan_out(&h.db, now).await.unwrap(), 1);
    assert_eq!(
        fan_out(&h.db, now).await.unwrap(),
        0,
        "each event fans out once"
    );
    let worker = Worker::new(
        h.db.clone(),
        h.kr.clone(),
        loopback(),
        "https://status.example.com",
    )
    .unwrap();
    assert_eq!(worker.work(now).await.unwrap(), 2);

    let log = deliveries::of_event(&h.db, ev).await.unwrap();
    assert!(log.iter().all(|d| d.status == "sent"), "{log:?}");

    let (headers, body) = hooks.lock().unwrap()[0].clone();
    let sig = headers
        .get("yasp-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let t: i64 = sig
        .split(',')
        .next()
        .unwrap()
        .trim_start_matches("t=")
        .parse()
        .unwrap();
    let secret = channels::webhook_secret(&h.db, &h.kr, hook.id)
        .await
        .unwrap();
    assert_eq!(
        sig,
        yasp_notify::webhook::signature(&secret, t, body.as_bytes()),
        "receivers can verify the signature"
    );
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (json["event"].as_str(), json["state"].as_str()),
        (Some("monitor.down"), Some("down"))
    );
    assert!(
        json["url"]
            .as_str()
            .unwrap()
            .starts_with("https://status.example.com/admin/monitors/")
    );

    let mail = mails.lock().unwrap()[0].clone();
    assert!(mail.contains("Subject: [yasp] DOWN: API"), "{mail}");
    assert!(mail.contains("ops@example.com") && mail.contains("API is down"));
}

#[tokio::test]
async fn failures_retry_or_fail_by_kind() {
    let h = setup().await;
    let (busy, _) = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
    let (gone, _) = receiver(StatusCode::NOT_FOUND).await;
    channels::create(
        &h.db,
        &h.kr,
        "busy",
        "Busy",
        ChannelConfig::Webhook { url: busy },
        0,
    )
    .await
    .unwrap();
    channels::create(
        &h.db,
        &h.kr,
        "gone",
        "Gone",
        ChannelConfig::Webhook { url: gone },
        0,
    )
    .await
    .unwrap();
    let ev = alert(&h, "monitor.down").await;
    let now = yasp_db::now_ms();
    fan_out(&h.db, now).await.unwrap();
    Worker::new(h.db.clone(), h.kr.clone(), loopback(), "x")
        .unwrap()
        .work(now)
        .await
        .unwrap();
    let log = deliveries::of_event(&h.db, ev).await.unwrap();
    let by_code = |c| log.iter().find(|d| d.response_code == Some(c)).unwrap();
    assert_eq!(by_code(503).status, "retry");
    assert!(by_code(503).run_at > now + 20_000, "backed off");
    assert_eq!(by_code(404).status, "failed", "4xx is permanent");

    // the default policy refuses private targets: permanent, never sent
    let ev2 = alert(&h, "monitor.recovered").await;
    fan_out(&h.db, now).await.unwrap();
    Worker::new(h.db.clone(), h.kr.clone(), Policy::default(), "x")
        .unwrap()
        .work(now)
        .await
        .unwrap();
    let blocked = deliveries::of_event(&h.db, ev2).await.unwrap();
    assert!(
        blocked.iter().all(|d| d.status == "failed"
            && d.last_error
                .as_deref()
                .unwrap_or("")
                .contains("not allowed")),
        "{blocked:?}"
    );
}

#[tokio::test]
async fn degraded_opt_in_and_maintenance_muting() {
    let h = setup().await;
    let (url, _) = receiver(StatusCode::OK).await;
    channels::create(
        &h.db,
        &h.kr,
        "hook",
        "Hook",
        ChannelConfig::Webhook { url },
        0,
    )
    .await
    .unwrap();
    let now = yasp_db::now_ms();

    let degraded = alert(&h, "monitor.degraded").await;
    fan_out(&h.db, now).await.unwrap();
    assert!(
        deliveries::of_event(&h.db, degraded)
            .await
            .unwrap()
            .is_empty(),
        "degraded alerts are opt-in"
    );

    // a component of this monitor is under maintenance: alerts are muted
    let c = components::create(&h.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    components::set_monitors(&h.db, c.id, &[(h.monitor, Default::default())])
        .await
        .unwrap();
    let mw = incidents::schedule_maintenance(
        &h.db,
        NewMaintenance {
            title: "Upgrade".into(),
            body_md: String::new(),
            scheduled_start: now - 1_000,
            scheduled_end: now + 3_600_000,
            components: vec![c.id],
            auto_start: true,
            auto_complete: true,
            notify: false,
            created_by: None,
        },
        now - 2_000,
    )
    .await
    .unwrap();
    incidents::add_update(
        &h.db,
        mw.id,
        incidents::NewUpdate {
            status: "in_progress".into(),
            body_md: String::new(),
            components: vec![],
            notify: false,
            created_by: None,
        },
        now,
    )
    .await
    .unwrap();
    let down = alert(&h, "monitor.down").await;
    fan_out(&h.db, now).await.unwrap();
    assert!(
        deliveries::of_event(&h.db, down).await.unwrap().is_empty(),
        "muted during maintenance"
    );
}

#[tokio::test]
async fn chat_channels_send_their_native_formats() {
    let h = setup().await;
    let (url, inbox) = receiver(StatusCode::OK).await;
    // send each format straight through the worker's transport, against the local receiver
    let payload = serde_json::json!({"monitor_id": h.monitor, "slug": "api", "name": "API", "from": "up", "to": "down", "at": 1, "episode_id": "e1"});
    let a = yasp_notify::message::render("monitor.down", &payload, "https://status.example.com");
    let http = yasp_checks::guarded_client(
        std::sync::Arc::new(loopback()),
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let p = loopback();
    assert!(matches!(
        yasp_notify::chat::slack(&http, &p, &url, &a).await,
        yasp_notify::Sent::Ok(_)
    ));
    assert!(matches!(
        yasp_notify::chat::teams(&http, &p, &url, &a).await,
        yasp_notify::Sent::Ok(_)
    ));
    assert!(matches!(
        yasp_notify::chat::discord(&http, &p, &url, &a).await,
        yasp_notify::Sent::Ok(_)
    ));
    assert!(matches!(
        yasp_notify::chat::ntfy(&http, &p, &url, Some("tk_123"), &a).await,
        yasp_notify::Sent::Ok(_)
    ));
    let got = inbox.lock().unwrap().clone();
    let slack: serde_json::Value = serde_json::from_str(&got[0].1).unwrap();
    assert_eq!(slack["text"], "API is down");
    assert_eq!(slack["attachments"][0]["color"], "#ED1C24");
    let buttons = &slack["attachments"][0]["blocks"][1]["elements"];
    assert_eq!(
        buttons[1]["url"], "https://status.example.com/admin/alerts/e1",
        "acknowledge button"
    );
    let teams: serde_json::Value = serde_json::from_str(&got[1].1).unwrap();
    assert_eq!(
        teams["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    assert_eq!(
        teams["attachments"][0]["content"]["body"][0]["text"],
        "API is down"
    );
    let discord: serde_json::Value = serde_json::from_str(&got[2].1).unwrap();
    assert_eq!(discord["embeds"][0]["title"], "API is down");
    assert_eq!(
        discord["allowed_mentions"]["parse"],
        serde_json::json!([]),
        "never pings @everyone"
    );
    let (nh, nbody) = &got[3];
    assert_eq!(nbody, "API is down");
    assert_eq!(nh.get("priority").unwrap(), "urgent");
    assert_eq!(nh.get("authorization").unwrap(), "Bearer tk_123");
    assert!(
        nh.get("actions")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Acknowledge")
    );
}

#[tokio::test]
async fn unacknowledged_alerts_escalate_once() {
    let h = setup().await;
    let (url, inbox) = receiver(StatusCode::OK).await;
    let first = channels::create(
        &h.db,
        &h.kr,
        "first",
        "First",
        ChannelConfig::Webhook { url: url.clone() },
        0,
    )
    .await
    .unwrap();
    let second = channels::create(
        &h.db,
        &h.kr,
        "second",
        "Second",
        ChannelConfig::Webhook { url: url.clone() },
        0,
    )
    .await
    .unwrap();
    channels::set_for_monitor(&h.db, h.monitor, &[first.id])
        .await
        .unwrap();
    yasp_db::repo::alerts::set_escalation(
        &h.db,
        h.monitor,
        Some(&yasp_db::repo::alerts::Escalation {
            after_s: 300,
            channels: vec![second.id],
        }),
    )
    .await
    .unwrap();
    let t0 = yasp_db::now_ms();
    let ep = yasp_db::repo::alerts::open(&h.db, h.monitor, t0)
        .await
        .unwrap();
    assert_eq!(
        yasp_notify::dispatch::escalate(&h.db, t0 + 60_000)
            .await
            .unwrap(),
        0,
        "not yet"
    );
    assert_eq!(
        yasp_notify::dispatch::escalate(&h.db, t0 + 301_000)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        yasp_notify::dispatch::escalate(&h.db, t0 + 400_000)
            .await
            .unwrap(),
        0,
        "only once"
    );
    fan_out(&h.db, t0 + 301_000).await.unwrap();
    let worker = Worker::new(
        h.db.clone(),
        h.kr.clone(),
        loopback(),
        "https://status.example.com",
    )
    .unwrap();
    worker.work(t0 + 302_000).await.unwrap();
    let got = inbox.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "only the escalation channel");
    let json: serde_json::Value = serde_json::from_str(&got[0].1).unwrap();
    assert_eq!(json["event"], "monitor.escalated");
    assert!(
        json["acknowledge_url"]
            .as_str()
            .unwrap()
            .ends_with(&ep.to_string())
    );

    // an acknowledged episode never escalates
    yasp_db::repo::alerts::resolve(&h.db, h.monitor, t0 + 500_000)
        .await
        .unwrap();
    let ep2 = yasp_db::repo::alerts::open(&h.db, h.monitor, t0 + 600_000)
        .await
        .unwrap();
    assert!(
        yasp_db::repo::alerts::ack(&h.db, ep2, None, "api", t0 + 610_000)
            .await
            .unwrap()
    );
    assert!(
        !yasp_db::repo::alerts::ack(&h.db, ep2, None, "api", t0 + 620_000)
            .await
            .unwrap(),
        "already acknowledged"
    );
    assert_eq!(
        yasp_notify::dispatch::escalate(&h.db, t0 + 2_000_000)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn chat_subscription_confirmations_go_to_the_channel() {
    use yasp_db::repo::subscribers::{self, Kind, Subscribed};
    use yasp_db::repo::{deliveries, pages};
    let h = setup().await;
    let page = pages::ensure_default(&h.db, 0).await.unwrap();
    let Subscribed::Confirm(s) = subscribers::subscribe_hook(
        &h.db,
        page.id,
        Kind::Teams,
        "https://prod-1.westeurope.logic.azure.com/workflows/abc",
        &[],
        "en",
        0,
    )
    .await
    .unwrap() else {
        panic!("pending")
    };
    let ev = yasp_db::repo::events::append(
        &h.db,
        yasp_db::repo::events::NewEvent {
            kind: "subscriber.confirm".into(),
            payload: serde_json::json!({ "subscriber_id": s.id }),
            incident_id: None,
            monitor_id: None,
            notify_subscribers: false,
        },
        1,
    )
    .await
    .unwrap();
    fan_out(&h.db, 2).await.unwrap();
    let ds = deliveries::of_event(&h.db, ev).await.unwrap();
    assert_eq!(ds.len(), 1);
    assert_eq!(
        ds[0].transport, "teams",
        "posted to the channel, not emailed"
    );
}
