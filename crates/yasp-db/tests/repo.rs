//! Repository round trips on SQLite and Postgres: every column written and read back,
//! constraints mapped to domain errors, cascades, dedupe, and the interval log.
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::LazyLock;

use common::TestDb;
use sea_orm::TransactionTrait;
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::events::{self, NewEvent};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::probes::{self, Contact, NewProbe};
use yasp_db::repo::results::{self, NewResult};
use yasp_db::repo::secrets;
use yasp_db::repo::state;
use yasp_db::{Error, migrate};
use yasp_engine::{ComponentEval, Interval, ProbeTrack, Streaks, Transition};
use yasp_model::*;
use yasp_proto::{Capability, NetworkPolicy};

static KR: LazyLock<Keyring> =
    LazyLock::new(|| Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap());

async fn db() -> TestDb {
    let t = TestDb::new().await;
    migrate::run(&t.db).await.unwrap();
    t
}

fn new_probe(slug: &str) -> NewProbe {
    NewProbe {
        slug: slug.into(),
        name: slug.to_uppercase(),
        location: Some("Frankfurt".into()),
        is_local: false,
    }
}

fn http_monitor(slug: &str) -> MonitorDef {
    let mut spec = HttpCheck::get("https://example.com/health");
    spec.headers.push(HttpHeader {
        name: "X-Env".into(),
        value: "prod".into(),
        sensitive: false,
    });
    spec.expect_status = "200-299,418".parse().unwrap();
    let mut def = MonitorDef::new(slug, "Example health", CheckSpec::Http(spec));
    def.schedule.degraded_ms = Some(2_000);
    def.quorum = Quorum::AtLeast(2);
    def.reminder_every_s = Some(3_600);
    def.alert_degraded = true;
    def
}

#[tokio::test]
async fn probes_round_trip_and_contact() {
    let t = db().await;
    let p = probes::create(&t.db, new_probe("fra-1"), 1_000)
        .await
        .unwrap();
    assert_eq!(p.status, ProbeStatus::Pending);
    assert_eq!(p.assignment_rev, 0);
    assert!(p.network_policy.deny_private);
    assert_eq!(probes::get(&t.db, p.id).await.unwrap(), Some(p.clone()));

    let local = probes::create(
        &t.db,
        NewProbe {
            is_local: true,
            ..new_probe("local")
        },
        1_000,
    )
    .await
    .unwrap();
    assert_eq!(local.status, ProbeStatus::Active);

    assert!(matches!(
        probes::create(&t.db, new_probe("fra-1"), 2_000).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        probes::create(&t.db, new_probe("Bad Slug"), 2_000).await,
        Err(Error::Invalid { field: "slug", .. })
    ));

    probes::record_contact(
        &t.db,
        p.id,
        &Contact {
            at: 5_000,
            version: "0.1.0".into(),
            protocol: 1,
            clock_offset_ms: Some(-1_234),
            rtt_ms: Some(42),
            capabilities: Some(vec![Capability::Http, Capability::Tcp]),
        },
    )
    .await
    .unwrap();
    probes::set_status(&t.db, p.id, ProbeStatus::Active)
        .await
        .unwrap();
    let policy = NetworkPolicy {
        deny_private: true,
        allow: vec!["10.0.0.0/8".into()],
    };
    probes::set_network_policy(&t.db, p.id, &policy)
        .await
        .unwrap();
    let got = probes::get(&t.db, p.id).await.unwrap().unwrap();
    assert_eq!(got.last_seen_at, Some(5_000));
    assert_eq!(got.version.as_deref(), Some("0.1.0"));
    assert_eq!(got.protocol, Some(1));
    assert_eq!((got.clock_offset_ms, got.rtt_ms), (Some(-1_234), Some(42)));
    assert_eq!(got.status, ProbeStatus::Active);
    assert_eq!(got.network_policy, policy);
    assert_eq!(got.assignment_rev, 1, "policy change bumps the revision");
    assert_eq!(got.capabilities, vec![Capability::Http, Capability::Tcp]);

    let all = probes::list(&t.db).await.unwrap();
    assert_eq!(
        all.iter().map(|p| p.slug.as_str()).collect::<Vec<_>>(),
        ["fra-1", "local"]
    );
    assert!(probes::delete(&t.db, p.id).await.unwrap());
    assert!(!probes::delete(&t.db, p.id).await.unwrap());
    assert!(matches!(
        probes::set_status(&t.db, p.id, ProbeStatus::Revoked).await,
        Err(Error::NotFound(_))
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn probe_details_are_trimmed_validated_and_editable() {
    let t = db().await;
    let p = probes::create(
        &t.db,
        NewProbe {
            name: "  Frankfurt 1 ".into(),
            location: Some("   ".into()),
            ..new_probe("fra-1")
        },
        0,
    )
    .await
    .unwrap();
    assert_eq!(
        (p.name.as_str(), p.location.as_deref()),
        ("Frankfurt 1", None)
    );
    assert!(matches!(
        probes::create(
            &t.db,
            NewProbe {
                location: Some("x".repeat(81)),
                ..new_probe("long")
            },
            0
        )
        .await,
        Err(Error::Invalid {
            field: "location",
            ..
        })
    ));

    probes::update_details(&t.db, p.id, " Frankfurt A ", Some(" eu-central "))
        .await
        .unwrap();
    let got = probes::get(&t.db, p.id).await.unwrap().unwrap();
    assert_eq!(
        (got.name.as_str(), got.location.as_deref()),
        ("Frankfurt A", Some("eu-central"))
    );
    probes::update_details(&t.db, p.id, "Frankfurt A", Some(""))
        .await
        .unwrap();
    assert_eq!(
        probes::get(&t.db, p.id).await.unwrap().unwrap().location,
        None
    );

    assert!(matches!(
        probes::update_details(&t.db, p.id, "  ", None).await,
        Err(Error::Invalid { field: "name", .. })
    ));
    assert!(matches!(
        probes::update_details(&t.db, p.id, "ok", Some(&"é".repeat(81))).await,
        Err(Error::Invalid {
            field: "location",
            ..
        })
    ));
    probes::update_details(&t.db, p.id, "ok", Some(&"é".repeat(80)))
        .await
        .expect("80 characters, not bytes");
    assert!(matches!(
        probes::update_details(&t.db, yasp_model::ProbeId::new(), "ok", None).await,
        Err(Error::NotFound(_))
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn monitors_round_trip_validate_and_conflict() {
    let t = db().await;
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 1_000)
        .await
        .unwrap();
    assert_eq!(monitors::get(&t.db, m.id).await.unwrap(), Some(m.clone()));
    assert_eq!(
        monitors::get_by_slug(&t.db, "api").await.unwrap(),
        Some(m.clone())
    );

    let hb = monitors::create(
        &t.db,
        &KR,
        MonitorDef::heartbeat("backup-job", "Nightly backup", 86_400),
        1_000,
    )
    .await
    .unwrap();
    assert_eq!(hb.def.spec, None);
    assert_eq!(hb.def.thresholds, Thresholds::HEARTBEAT);

    // conflicts and validation
    assert!(matches!(
        monitors::create(&t.db, &KR, http_monitor("api"), 2_000).await,
        Err(Error::Conflict(_))
    ));
    let mut wrong_kind = http_monitor("x");
    wrong_kind.kind = MonitorKind::Tcp;
    assert!(matches!(
        monitors::create(&t.db, &KR, wrong_kind, 0).await,
        Err(Error::Invalid { field: "spec", .. })
    ));
    let mut bad_url = http_monitor("y");
    bad_url.spec = Some(CheckSpec::Http(HttpCheck::get("ftp://nope")));
    assert!(matches!(
        monitors::create(&t.db, &KR, bad_url, 0).await,
        Err(Error::Invalid { field: "url", .. })
    ));
    // update keeps created_at and the id
    let mut def = m.def.clone();
    def.name = "Renamed".into();
    def.enabled = false;
    def.schedule.interval_s = 30;
    def.schedule.timeout_ms = 5_000;
    let up = monitors::update(&t.db, &KR, m.id, def.clone(), 9_000)
        .await
        .unwrap();
    assert_eq!((up.id, up.created_at, up.updated_at), (m.id, 1_000, 9_000));
    assert_eq!(up.def, def);
    assert!(matches!(
        monitors::update(&t.db, &KR, MonitorId::new(), def.clone(), 0).await,
        Err(Error::NotFound(_))
    ));
    let mut taken = def;
    taken.slug = "backup-job".into();
    assert!(matches!(
        monitors::update(&t.db, &KR, m.id, taken, 0).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(monitors::list(&t.db).await.unwrap().len(), 2);
    t.cleanup().await;
}

#[tokio::test]
async fn assignments_bump_revisions_and_cascade() {
    let t = db().await;
    let a = probes::create(&t.db, new_probe("a"), 0).await.unwrap();
    let b = probes::create(&t.db, new_probe("b"), 0).await.unwrap();
    let c = probes::create(&t.db, new_probe("c"), 0).await.unwrap();
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let rev = |p| {
        let db = &t.db;
        async move { probes::get(db, p).await.unwrap().unwrap().assignment_rev }
    };

    monitors::set_probes(&t.db, m.id, &[a.id, b.id])
        .await
        .unwrap();
    assert_eq!(
        (rev(a.id).await, rev(b.id).await, rev(c.id).await),
        (1, 1, 0)
    );
    // b stays, a leaves, c joins: only a and c change
    state::save_track(&t.db, m.id, a.id, &ProbeTrack::default(), 0)
        .await
        .unwrap();
    monitors::set_probes(&t.db, m.id, &[b.id, c.id])
        .await
        .unwrap();
    assert_eq!(
        (rev(a.id).await, rev(b.id).await, rev(c.id).await),
        (2, 1, 1)
    );
    let mut probes_now = monitors::probes_of(&t.db, m.id).await.unwrap();
    probes_now.sort();
    let mut want = vec![b.id, c.id];
    want.sort();
    assert_eq!(probes_now, want);
    assert!(
        state::load_tracks(&t.db, m.id).await.unwrap().is_empty(),
        "removed probe's engine state is dropped"
    );
    assert_eq!(
        monitors::assigned_to(&t.db, c.id).await.unwrap()[0].id,
        m.id
    );

    // editing the monitor wakes its probes
    monitors::update(&t.db, &KR, m.id, m.def.clone(), 1)
        .await
        .unwrap();
    assert_eq!((rev(b.id).await, rev(c.id).await), (2, 2));

    assert!(matches!(
        monitors::set_probes(&t.db, m.id, &[ProbeId::new()]).await,
        Err(Error::NotFound(_))
    ));
    assert_eq!(
        monitors::probes_of(&t.db, m.id).await.unwrap().len(),
        2,
        "a failed set_probes changes nothing"
    );
    // repository writes nest inside a caller's transaction (as savepoints)
    let txn = t.db.begin().await.unwrap();
    monitors::set_probes(&txn, m.id, &[b.id]).await.unwrap();
    txn.rollback().await.unwrap();
    assert_eq!(monitors::probes_of(&t.db, m.id).await.unwrap().len(), 2);

    // deleting a probe cascades its assignment
    probes::delete(&t.db, c.id).await.unwrap();
    assert_eq!(monitors::probes_of(&t.db, m.id).await.unwrap(), vec![b.id]);
    // deleting the monitor wakes the remaining probe and removes links
    monitors::delete(&t.db, m.id).await.unwrap();
    assert_eq!(rev(b.id).await, 3);
    assert!(monitors::assigned_to(&t.db, b.id).await.unwrap().is_empty());
    t.cleanup().await;
}

#[tokio::test]
async fn components_and_links() {
    let t = db().await;
    let m1 = monitors::create(&t.db, &KR, http_monitor("m1"), 0)
        .await
        .unwrap();
    let m2 = monitors::create(&t.db, &KR, http_monitor("m2"), 0)
        .await
        .unwrap();
    let mut def = ComponentDef::new("api", "API");
    def.description = Some("Public REST API".into());
    def.combine = Combine::Redundant;
    def.auto_incident = AutoIncident::Publish;
    def.show_uptime = false;
    def.visible_from_day = Some(20_261_101);
    let c = components::create(&t.db, def.clone(), 5).await.unwrap();
    assert_eq!(c.def, def);
    assert_eq!(components::get(&t.db, c.id).await.unwrap(), Some(c.clone()));
    assert_eq!(
        ComponentDef::new("x", "X").auto_incident,
        AutoIncident::Draft
    );

    components::set_monitors(
        &t.db,
        c.id,
        &[(m1.id, DownAs::PartialOutage), (m2.id, DownAs::MajorOutage)],
    )
    .await
    .unwrap();
    let mut links = components::monitors_of(&t.db, c.id).await.unwrap();
    links.sort_by_key(|(m, _)| *m);
    assert_eq!(
        links,
        vec![(m1.id, DownAs::PartialOutage), (m2.id, DownAs::MajorOutage)]
    );
    assert_eq!(
        components::of_monitor(&t.db, m1.id).await.unwrap(),
        vec![c.id]
    );
    assert!(matches!(
        components::set_monitors(
            &t.db,
            c.id,
            &[(m1.id, DownAs::MajorOutage), (m1.id, DownAs::MajorOutage)]
        )
        .await,
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        components::set_monitors(&t.db, c.id, &[(MonitorId::new(), DownAs::MajorOutage)]).await,
        Err(Error::NotFound(_))
    ));

    let mut renamed = def;
    renamed.name = "Public API".into();
    let up = components::update(&t.db, c.id, renamed, 9).await.unwrap();
    assert_eq!(
        (up.def.name.as_str(), up.created_at, up.updated_at),
        ("Public API", 5, 9)
    );

    let mut bad = ComponentDef::new("bad", "Bad");
    bad.visible_from_day = Some(20_261_399);
    assert!(matches!(
        components::create(&t.db, bad, 0).await,
        Err(Error::Invalid {
            field: "visible_from_day",
            ..
        })
    ));

    assert_eq!(
        components::monitors_of(&t.db, c.id).await.unwrap().len(),
        2,
        "failed set_monitors calls left the links untouched"
    );
    monitors::delete(&t.db, m1.id).await.unwrap();
    assert_eq!(
        components::monitors_of(&t.db, c.id).await.unwrap(),
        vec![(m2.id, DownAs::MajorOutage)],
        "deleting a monitor cascades its link"
    );
    assert!(components::delete(&t.db, c.id).await.unwrap());
    t.cleanup().await;
}

#[tokio::test]
async fn engine_state_round_trip_and_intervals() {
    let t = db().await;
    let p = probes::create(&t.db, new_probe("a"), 0).await.unwrap();
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();

    let track = ProbeTrack {
        state: MonitorState::Degraded,
        streaks: Streaks {
            down: 0,
            non_down: 4,
            up: 1,
            degraded: 0,
        },
        last_seq: Some(u64::from(u32::MAX) + 7),
        last_result_at: Some(123_456),
    };
    state::save_track(&t.db, m.id, p.id, &track, 10)
        .await
        .unwrap();
    let heartbeat_probe = ProbeId::from(uuid::Uuid::nil());
    state::save_track(&t.db, m.id, heartbeat_probe, &ProbeTrack::default(), 10)
        .await
        .unwrap();
    let loaded = state::load_tracks(&t.db, m.id).await.unwrap();
    assert_eq!(loaded.get(&p.id), Some(&track));
    assert_eq!(loaded.get(&heartbeat_probe), Some(&ProbeTrack::default()));
    let newer = ProbeTrack {
        state: MonitorState::Down,
        ..track
    };
    state::save_track(&t.db, m.id, p.id, &newer, 11)
        .await
        .unwrap();
    assert_eq!(state::load_tracks(&t.db, m.id).await.unwrap()[&p.id], newer);

    // transitions in one transaction, as the engine will do it
    assert_eq!(state::load_monitor_state(&t.db, m.id).await.unwrap(), None);
    let txn = t.db.begin().await.unwrap();
    for (from, to, at) in [
        (MonitorState::Unknown, MonitorState::Up, 100),
        (MonitorState::Up, MonitorState::Down, 200),
        (MonitorState::Down, MonitorState::Up, 350),
    ] {
        state::record_monitor_transition(&txn, m.id, &Transition { from, to, at })
            .await
            .unwrap();
    }
    txn.commit().await.unwrap();
    assert_eq!(
        state::load_monitor_state(&t.db, m.id).await.unwrap(),
        Some((MonitorState::Up, 350))
    );
    assert_eq!(
        state::monitor_intervals(&t.db, m.id, 0, 1_000)
            .await
            .unwrap(),
        vec![
            (MonitorState::Up, 100, Some(200)),
            (MonitorState::Down, 200, Some(350)),
            (MonitorState::Up, 350, None),
        ]
    );
    assert_eq!(
        state::monitor_intervals(&t.db, m.id, 210, 300)
            .await
            .unwrap(),
        vec![(MonitorState::Down, 200, Some(350))]
    );
    t.cleanup().await;
}

#[tokio::test]
async fn component_status_only_logs_real_changes() {
    let t = db().await;
    let c = components::create(&t.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    let eval = |status, source, auto_status| ComponentEval {
        status,
        source,
        auto_status,
        auto_stale: false,
    };
    use ComponentStatus::*;
    let ok = eval(Operational, StatusSource::Auto, Operational);
    assert!(
        state::record_component_status(&t.db, c.id, &ok, 100)
            .await
            .unwrap()
    );
    assert!(
        !state::record_component_status(&t.db, c.id, &ok, 150)
            .await
            .unwrap(),
        "no change, no interval"
    );
    let down = eval(MajorOutage, StatusSource::Auto, MajorOutage);
    assert!(
        state::record_component_status(&t.db, c.id, &down, 200)
            .await
            .unwrap()
    );
    // maintenance masks the outage: public status and source change
    let maint = eval(UnderMaintenance, StatusSource::Maintenance, MajorOutage);
    assert!(
        state::record_component_status(&t.db, c.id, &maint, 300)
            .await
            .unwrap()
    );
    // monitors recover under maintenance: only auto_status moves
    let maint_ok = eval(UnderMaintenance, StatusSource::Maintenance, Operational);
    assert!(
        !state::record_component_status(&t.db, c.id, &maint_ok, 350)
            .await
            .unwrap()
    );
    let stored = state::load_component_status(&t.db, c.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (stored.status, stored.since, stored.auto_status),
        (UnderMaintenance, 300, Operational)
    );
    state::record_component_gap(&t.db, c.id, 400).await.unwrap();
    assert!(
        state::record_component_status(&t.db, c.id, &ok, 500)
            .await
            .unwrap()
    );

    let ivs = state::component_intervals(&t.db, c.id, 0, 1_000)
        .await
        .unwrap();
    let iv = |status, start, end| Interval { status, start, end };
    assert_eq!(
        ivs,
        vec![
            iv(Some(Operational), 100, Some(200)),
            iv(Some(MajorOutage), 200, Some(300)),
            iv(Some(UnderMaintenance), 300, Some(400)),
            iv(None, 400, Some(500)),
            iv(Some(Operational), 500, None),
        ]
    );
    let b = yasp_engine::Breakdown::of(&ivs, 0, 600, 600);
    assert_eq!(
        (b.no_data, b.major, b.maintenance, b.operational),
        (200, 100, 100, 200)
    );
    t.cleanup().await;
}

#[tokio::test]
async fn results_dedupe_on_probe_and_seq() {
    let t = db().await;
    let p = probes::create(&t.db, new_probe("a"), 0).await.unwrap();
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let r = |seq: u64, outcome| NewResult {
        monitor_id: m.id,
        probe_id: Some(p.id),
        seq: Some(seq),
        started_at: i64::try_from(seq).unwrap() * 60_000,
        received_at: i64::try_from(seq).unwrap() * 60_000 + 50,
        duration_ms: 123,
        outcome,
        error_kind: (outcome == Outcome::Down).then_some(ErrorKind::Timeout),
        message: (outcome == Outcome::Down).then(|| "timed out".to_owned()),
        http_status: (outcome == Outcome::Up).then_some(200),
        cert_expires_at: Some(9_999_999),
        late: false,
    };
    let batch: Vec<_> = (1..=1_200)
        .map(|s| {
            r(
                s,
                if s % 3 == 0 {
                    Outcome::Down
                } else {
                    Outcome::Up
                },
            )
        })
        .collect();
    assert_eq!(results::insert_batch(&t.db, &batch).await.unwrap(), 1_200);
    assert_eq!(
        results::insert_batch(&t.db, &batch[1_000..]).await.unwrap(),
        0,
        "retry adds nothing"
    );
    let more = vec![r(1_200, Outcome::Up), r(1_201, Outcome::Degraded)];
    assert_eq!(results::insert_batch(&t.db, &more).await.unwrap(), 1);
    // results without a probe (heartbeats) never conflict
    let hb = NewResult {
        probe_id: None,
        seq: None,
        ..r(5_000, Outcome::Up)
    };
    assert_eq!(
        results::insert_batch(&t.db, &[hb.clone(), hb.clone()])
            .await
            .unwrap(),
        2
    );
    assert_eq!(results::insert_batch(&t.db, &[]).await.unwrap(), 0);

    let latest = results::latest(&t.db, m.id, 3).await.unwrap();
    assert_eq!(latest.len(), 3);
    assert_eq!(latest[0].result, hb);
    assert_eq!(latest[2].result, r(1_201, Outcome::Degraded));

    // chart queries: raw samples and the grouped rollup agree
    let s = results::samples(&t.db, m.id, 60_000, 4 * 60_000)
        .await
        .unwrap();
    assert_eq!(
        s.iter()
            .map(|x| (x.started_at, x.outcome))
            .collect::<Vec<_>>(),
        vec![
            (60_000, Outcome::Up),
            (120_000, Outcome::Up),
            (180_000, Outcome::Down)
        ]
    );
    assert_eq!(s[0].probe_id, Some(p.id));
    let mut roll = results::rollup(&t.db, 60_000, 61 * 60_000, 600_000)
        .await
        .unwrap();
    roll.sort_by_key(|r| r.bucket);
    assert_eq!(roll.len(), 6);
    assert_eq!(
        (
            roll[0].bucket,
            roll[0].checks,
            roll[0].ok,
            roll[0].down,
            roll[0].avg_ms()
        ),
        (0, 10, 7, 3, Some(123))
    );
    assert!(roll.iter().all(|r| r.monitor_id == m.id && r.checks == 10));

    // deleting the probe keeps history (probe_id becomes NULL); deleting the monitor drops it
    probes::delete(&t.db, p.id).await.unwrap();
    assert_eq!(
        results::latest(&t.db, m.id, 1_000)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.result.probe_id.is_some())
            .count(),
        0
    );
    monitors::delete(&t.db, m.id).await.unwrap();
    assert!(results::latest(&t.db, m.id, 10).await.unwrap().is_empty());
    t.cleanup().await;
}

#[tokio::test]
async fn outbox_append_pending_and_mark() {
    let t = db().await;
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let ev = |kind: &str| NewEvent {
        kind: kind.into(),
        payload: serde_json::json!({"monitor": "api", "state": "down"}),
        incident_id: None,
        monitor_id: Some(m.id),
        notify_subscribers: false,
    };
    let a = events::append(&t.db, ev("monitor.down"), 10).await.unwrap();
    let b = events::append(&t.db, ev("monitor.recovered"), 20)
        .await
        .unwrap();
    assert!(b > a);
    let pending = events::pending(&t.db, 10).await.unwrap();
    assert_eq!(pending.iter().map(|e| e.id).collect::<Vec<_>>(), vec![a, b]);
    assert_eq!(pending[0].event, ev("monitor.down"));
    events::mark_fanned_out(&t.db, a, 3, 30).await.unwrap();
    assert_eq!(events::pending(&t.db, 10).await.unwrap().len(), 1);
    assert!(matches!(
        events::mark_fanned_out(&t.db, 999, 0, 0).await,
        Err(Error::NotFound(_))
    ));
    // the event outlives its monitor, with the link cleared
    monitors::delete(&t.db, m.id).await.unwrap();
    assert_eq!(
        events::pending(&t.db, 10).await.unwrap()[0]
            .event
            .monitor_id,
        None
    );
    t.cleanup().await;
}

#[tokio::test]
async fn a_failed_transaction_leaves_no_partial_state() {
    let t = db().await;
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    let txn = t.db.begin().await.unwrap();
    state::record_monitor_transition(
        &txn,
        m.id,
        &Transition {
            from: MonitorState::Unknown,
            to: MonitorState::Down,
            at: 1,
        },
    )
    .await
    .unwrap();
    events::append(
        &txn,
        NewEvent {
            kind: "monitor.down".into(),
            payload: serde_json::json!({}),
            incident_id: None,
            monitor_id: Some(m.id),
            notify_subscribers: false,
        },
        1,
    )
    .await
    .unwrap();
    txn.rollback().await.unwrap();
    assert_eq!(state::load_monitor_state(&t.db, m.id).await.unwrap(), None);
    assert!(
        state::monitor_intervals(&t.db, m.id, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(events::pending(&t.db, 10).await.unwrap().is_empty());
    t.cleanup().await;
}

fn sensitive(name: &str, value: &str) -> HttpHeader {
    HttpHeader {
        name: name.into(),
        value: value.into(),
        sensitive: true,
    }
}

fn headers(spec: &Option<CheckSpec>) -> Vec<HttpHeader> {
    match spec {
        Some(CheckSpec::Http(h)) => h.headers.clone(),
        _ => vec![],
    }
}

async fn secret_count(t: &TestDb) -> i64 {
    use sea_orm::{ConnectionTrait, Statement};
    t.db.query_one_raw(Statement::from_string(
        t.backend(),
        "SELECT COUNT(*) FROM secrets",
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get_by_index::<i64>(0)
    .unwrap()
}

#[tokio::test]
async fn sensitive_headers_are_encrypted_at_rest() {
    let t = db().await;
    let mut def = http_monitor("api");
    if let Some(CheckSpec::Http(h)) = &mut def.spec {
        h.headers.push(sensitive("Authorization", "Bearer hunter2"));
    }
    let m = monitors::create(&t.db, &KR, def.clone(), 0).await.unwrap();
    // stored and returned blank; the plaintext appears nowhere in the database
    let hs = headers(&m.def.spec);
    assert_eq!(hs[1], sensitive("Authorization", ""));
    assert_eq!(hs[0].value, "prod", "non-sensitive values are kept");
    assert_eq!(secret_count(&t).await, 1);
    {
        use sea_orm::{ConnectionTrait, Statement};
        let dump = format!(
            "{:?}",
            t.db.query_all_raw(Statement::from_string(t.backend(), "SELECT * FROM secrets"))
                .await
                .unwrap()
        );
        assert!(!dump.contains("hunter2"));
    }
    // reveal decrypts for probe assignments
    let revealed = monitors::reveal(&t.db, &KR, m.id).await.unwrap();
    assert_eq!(headers(&revealed)[1].value, "Bearer hunter2");

    // a blank value on update keeps the secret
    let kept = monitors::update(&t.db, &KR, m.id, m.def.clone(), 1)
        .await
        .unwrap();
    assert_eq!(
        headers(&monitors::reveal(&t.db, &KR, kept.id).await.unwrap())[1].value,
        "Bearer hunter2"
    );
    // a new value replaces it in place
    let mut changed = m.def.clone();
    if let Some(CheckSpec::Http(h)) = &mut changed.spec {
        h.headers[1].value = "Bearer rotated".into();
    }
    monitors::update(&t.db, &KR, m.id, changed.clone(), 2)
        .await
        .unwrap();
    assert_eq!(
        headers(&monitors::reveal(&t.db, &KR, m.id).await.unwrap())[1].value,
        "Bearer rotated"
    );
    assert_eq!(secret_count(&t).await, 1);

    // header names are case-insensitive keys; duplicates are refused
    let mut dup = changed.clone();
    if let Some(CheckSpec::Http(h)) = &mut dup.spec {
        h.headers.push(sensitive("authorization", "x"));
    }
    assert!(matches!(
        monitors::update(&t.db, &KR, m.id, dup, 3).await,
        Err(Error::Invalid {
            field: "headers",
            ..
        })
    ));
    // a new sensitive header needs a value
    let mut missing = changed.clone();
    if let Some(CheckSpec::Http(h)) = &mut missing.spec {
        h.headers.push(sensitive("X-Api-Key", ""));
    }
    assert!(matches!(
        monitors::update(&t.db, &KR, m.id, missing, 3).await,
        Err(Error::Invalid {
            field: "headers",
            ..
        })
    ));

    // dropping the header deletes its secret; so does deleting the monitor
    let mut dropped = changed.clone();
    if let Some(CheckSpec::Http(h)) = &mut dropped.spec {
        h.headers.truncate(1);
    }
    monitors::update(&t.db, &KR, m.id, dropped, 4)
        .await
        .unwrap();
    assert_eq!(secret_count(&t).await, 0);
    // a create that fails (slug taken) must not leave an orphaned secret behind
    assert!(matches!(
        monitors::create(&t.db, &KR, def, 5).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        secret_count(&t).await,
        0,
        "the failed create rolled back its secret"
    );
    monitors::delete(&t.db, m.id).await.unwrap();
    t.cleanup().await;
}

#[tokio::test]
async fn secrets_rotation_and_key_check() {
    let t = db().await;
    let k1 = MasterKey::generate("k1").unwrap();
    let k2 = MasterKey::generate("k2").unwrap();
    let old = Keyring::new(vec![k1.clone()]).unwrap();
    let new = Keyring::new(vec![k2.clone(), k1]).unwrap();

    assert!(
        secrets::ensure_key_check(&t.db, &old).await.unwrap(),
        "created on first run"
    );
    assert!(!secrets::ensure_key_check(&t.db, &old).await.unwrap());
    let other = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    assert!(matches!(
        secrets::ensure_key_check(&t.db, &other).await,
        Err(Error::Crypto(yasp_crypto::Error::WrongKey))
    ));
    let only_k2 = Keyring::new(vec![k2]).unwrap();
    assert!(matches!(
        secrets::ensure_key_check(&t.db, &only_k2).await,
        Err(Error::Crypto(yasp_crypto::Error::UnknownKey(_)))
    ));

    let a = secrets::put(&t.db, &old, "smtp.password", b"pw-a", 0)
        .await
        .unwrap();
    let b = secrets::put(&t.db, &old, "smtp.password", b"pw-b", 0)
        .await
        .unwrap();
    assert_eq!(&**secrets::get(&t.db, &old, a).await.unwrap(), b"pw-a");
    assert!(matches!(
        secrets::get(&t.db, &other, a).await,
        Err(Error::Crypto(_))
    ));

    // rotate: re-encrypt under k2, refresh the key check, then k1 can go
    assert_eq!(secrets::rotate_all(&t.db, &new, 1, 10).await.unwrap(), 2);
    assert_eq!(secrets::rotate_all(&t.db, &new, 1, 11).await.unwrap(), 0);
    secrets::refresh_key_check(&t.db, &new).await.unwrap();
    assert!(!secrets::ensure_key_check(&t.db, &only_k2).await.unwrap());
    assert_eq!(&**secrets::get(&t.db, &only_k2, b).await.unwrap(), b"pw-b");

    secrets::replace(&t.db, &only_k2, a, b"pw-a2", 12)
        .await
        .unwrap();
    assert_eq!(&**secrets::get(&t.db, &only_k2, a).await.unwrap(), b"pw-a2");
    secrets::delete(&t.db, &[a, b]).await.unwrap();
    assert!(matches!(
        secrets::get(&t.db, &only_k2, a).await,
        Err(Error::NotFound(_))
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn users_and_sessions() {
    use yasp_db::repo::sessions::{self, Lifetimes};
    use yasp_db::repo::users::{self, Login};
    let t = db().await;
    let login = Login {
        issuer: "https://idp".into(),
        subject: "s-1".into(),
        email: Some("a@example.com".into()),
        name: Some("A".into()),
        claim_role: Some(Role::Viewer),
        ..Default::default()
    };
    let u = users::record_login(&t.db, &login, 10).await.unwrap();
    assert_eq!(
        (u.role(), u.created_at, u.last_login_at),
        (Some(Role::Viewer), 10, Some(10))
    );
    // a second login refreshes the claim and keeps the id and creation time
    let again = users::record_login(
        &t.db,
        &Login {
            claim_role: None,
            email: Some("new@example.com".into()),
            ..login.clone()
        },
        20,
    )
    .await
    .unwrap();
    assert_eq!((again.id, again.created_at, again.role()), (u.id, 10, None));
    users::set_local_role(&t.db, u.id, Some(Role::Editor))
        .await
        .unwrap();
    let granted = users::get(&t.db, u.id).await.unwrap().unwrap();
    assert_eq!(granted.role(), Some(Role::Editor), "local grant counts");
    assert_eq!(
        users::find_by_email(&t.db, "new@example.com")
            .await
            .unwrap()
            .len(),
        1
    );

    let life = Lifetimes {
        idle_ms: 100,
        absolute_ms: 1_000,
    };
    let s = sessions::create(&t.db, "hash-1", u.id, Role::Editor, &[7; 32], None, life, 0)
        .await
        .unwrap();
    assert_eq!((s.idle_expires_at, s.abs_expires_at), (100, 1_000));
    assert!(
        sessions::get_valid(&t.db, "hash-1", 50)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sessions::get_valid(&t.db, "hash-1", 100)
            .await
            .unwrap()
            .is_none(),
        "idle expiry"
    );
    sessions::touch(&t.db, &s, life, 950).await.unwrap();
    assert!(
        sessions::get_valid(&t.db, "hash-1", 999)
            .await
            .unwrap()
            .is_some(),
        "touch extends idle"
    );
    assert!(
        sessions::get_valid(&t.db, "hash-1", 1_000)
            .await
            .unwrap()
            .is_none(),
        "absolute expiry wins"
    );
    assert!(
        sessions::get_valid(&t.db, "nope", 0)
            .await
            .unwrap()
            .is_none()
    );

    sessions::create(
        &t.db,
        "hash-2",
        u.id,
        Role::Editor,
        &[1; 32],
        None,
        Lifetimes::default(),
        0,
    )
    .await
    .unwrap();
    users::set_disabled(&t.db, u.id, true).await.unwrap();
    assert!(
        sessions::get_valid(&t.db, "hash-2", 1)
            .await
            .unwrap()
            .is_none(),
        "disabling ends sessions"
    );
    users::set_disabled(&t.db, u.id, false).await.unwrap();
    sessions::create(&t.db, "hash-3", u.id, Role::Editor, &[1; 32], None, life, 0)
        .await
        .unwrap();
    assert_eq!(
        sessions::purge_expired(&t.db, 5_000).await.unwrap(),
        1,
        "only hash-3: disabling the user already deleted hash-1 and hash-2"
    );
    assert!(matches!(
        users::set_local_role(&t.db, UserId::new(), None).await,
        Err(Error::NotFound(_))
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn enrollment_is_single_use_and_expires() {
    use yasp_db::repo::probes::{Contact, Enrollment};
    let t = db().await;
    let p = probes::create(&t.db, new_probe("fra-1"), 0).await.unwrap();
    let contact = |at| Contact {
        at,
        version: "0.1.0".into(),
        protocol: 1,
        clock_offset_ms: None,
        rtt_ms: None,
        capabilities: Some(vec![Capability::Http]),
    };
    probes::set_enrollment(&t.db, p.id, "tok-hash", 1_000)
        .await
        .unwrap();

    assert_eq!(
        probes::complete_enrollment(&t.db, "wrong", "c", &contact(10))
            .await
            .unwrap(),
        Enrollment::InvalidToken
    );
    assert_eq!(
        probes::complete_enrollment(&t.db, "tok-hash", "c", &contact(1_000))
            .await
            .unwrap(),
        Enrollment::Expired
    );
    let Enrollment::Enrolled(done) =
        probes::complete_enrollment(&t.db, "tok-hash", "cred-hash", &contact(500))
            .await
            .unwrap()
    else {
        panic!("not enrolled")
    };
    assert_eq!(
        (done.status, done.version.as_deref(), done.last_seen_at),
        (ProbeStatus::Active, Some("0.1.0"), Some(500))
    );
    assert_eq!(done.capabilities, vec![Capability::Http]);
    assert_eq!(
        probes::complete_enrollment(&t.db, "tok-hash", "x", &contact(600))
            .await
            .unwrap(),
        Enrollment::AlreadyEnrolled
    );
    let creds = probes::credentials(&t.db, p.id).await.unwrap().unwrap();
    assert_eq!(
        (creds.status, creds.cred_hash.as_deref()),
        (ProbeStatus::Active, Some("cred-hash"))
    );
    assert!(
        matches!(
            probes::set_enrollment(&t.db, p.id, "again", 9_999).await,
            Err(Error::Invalid { .. })
        ),
        "only pending probes"
    );
    t.cleanup().await;
}

#[tokio::test]
async fn heartbeat_tokens() {
    let t = db().await;
    let m = monitors::create(
        &t.db,
        &KR,
        MonitorDef::heartbeat("backup", "Backup", 3_600),
        0,
    )
    .await
    .unwrap();
    let token = monitors::heartbeat_token(&t.db, &KR, m.id).await.unwrap();
    assert!(token.starts_with(monitors::HEARTBEAT_TOKEN_PREFIX) && token.len() > 20);
    assert_eq!(
        monitors::find_by_heartbeat_token(&t.db, &token)
            .await
            .unwrap()
            .map(|x| x.id),
        Some(m.id)
    );
    assert!(
        monitors::find_by_heartbeat_token(&t.db, "hb_nope")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        monitors::find_by_heartbeat_token(&t.db, "garbage")
            .await
            .unwrap()
            .is_none()
    );

    let rotated = monitors::rotate_heartbeat_token(&t.db, &KR, m.id, 1)
        .await
        .unwrap();
    assert_ne!(rotated, token);
    assert!(
        monitors::find_by_heartbeat_token(&t.db, &token)
            .await
            .unwrap()
            .is_none(),
        "old URL stops working"
    );
    assert_eq!(
        monitors::find_by_heartbeat_token(&t.db, &rotated)
            .await
            .unwrap()
            .map(|x| x.id),
        Some(m.id)
    );
    // editing the monitor keeps the token
    monitors::update(&t.db, &KR, m.id, m.def.clone(), 2)
        .await
        .unwrap();
    assert_eq!(
        monitors::heartbeat_token(&t.db, &KR, m.id).await.unwrap(),
        rotated
    );

    let http = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    assert!(matches!(
        monitors::rotate_heartbeat_token(&t.db, &KR, http.id, 0).await,
        Err(Error::Invalid { .. })
    ));
    assert_eq!(secret_count(&t).await, 1);
    monitors::delete(&t.db, m.id).await.unwrap();
    assert_eq!(
        secret_count(&t).await,
        0,
        "deleting the monitor deletes its token"
    );
    t.cleanup().await;
}

#[tokio::test]
async fn incidents_lifecycle_events_and_context() {
    use yasp_db::repo::incidents::{self, NewIncident, NewMaintenance, NewUpdate, Phase, Source};
    let t = db().await;
    let c = components::create(&t.db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    let kinds = |t: &TestDb| {
        let db = t.db.clone();
        async move {
            events::pending(&db, 100)
                .await
                .unwrap()
                .into_iter()
                .map(|e| (e.event.kind, e.event.notify_subscribers))
                .collect::<Vec<_>>()
        }
    };

    // a draft: no event, not open, not affecting the component
    let draft = incidents::create_incident(
        &t.db,
        NewIncident {
            title: "API errors".into(),
            impact: Impact::Major,
            status: IncidentStatus::Investigating,
            body_md: "Looking into it.".into(),
            components: vec![(c.id, Some(ComponentStatus::PartialOutage))],
            publish: false,
            notify: true,
            started_at: None,
            created_by: None,
            source: Source::Auto,
        },
        100,
    )
    .await
    .unwrap();
    assert_eq!(draft.published_at, None);
    assert!(kinds(&t).await.is_empty());
    assert!(incidents::open(&t.db).await.unwrap().is_empty());
    assert_eq!(incidents::drafts(&t.db).await.unwrap().len(), 1);
    assert!(
        components::context(&t.db, c.id, 150)
            .await
            .unwrap()
            .incident_statuses
            .is_empty()
    );

    let published = incidents::publish(&t.db, draft.id, true, 200)
        .await
        .unwrap();
    assert_eq!(published.published_at, Some(200));
    assert_eq!(kinds(&t).await, vec![("incident.published".into(), true)]);
    assert_eq!(
        components::context(&t.db, c.id, 250)
            .await
            .unwrap()
            .incident_statuses,
        vec![ComponentStatus::PartialOutage]
    );
    let payload = &events::pending(&t.db, 1).await.unwrap()[0].event.payload;
    assert_eq!(payload["title"], "API errors");
    assert_eq!(payload["components"], serde_json::json!(["API"]));

    let upd = |status: &str, notify| NewUpdate {
        status: status.into(),
        body_md: format!("now {status}"),
        components: vec![],
        notify,
        created_by: None,
    };
    incidents::add_update(&t.db, draft.id, upd("identified", false), 300)
        .await
        .unwrap();
    assert!(
        matches!(
            incidents::add_update(&t.db, draft.id, upd("in_progress", true), 310).await,
            Err(Error::Invalid {
                field: "status",
                ..
            })
        ),
        "maintenance status on an incident"
    );
    let last = incidents::add_update(&t.db, draft.id, upd("resolved", true), 400)
        .await
        .unwrap();
    let done = incidents::get(&t.db, draft.id).await.unwrap().unwrap();
    assert_eq!(
        (done.phase, done.resolved_at),
        (Phase::Incident(IncidentStatus::Resolved), Some(400))
    );
    assert!(
        components::context(&t.db, c.id, 450)
            .await
            .unwrap()
            .incident_statuses
            .is_empty(),
        "resolved incidents stop applying"
    );
    assert!(
        matches!(
            incidents::add_update(&t.db, draft.id, upd("monitoring", false), 500).await,
            Err(Error::Invalid { .. })
        ),
        "already over"
    );
    assert_eq!(
        kinds(&t).await,
        vec![
            ("incident.published".into(), true),
            ("incident.updated".into(), false),
            ("incident.resolved".into(), true)
        ]
    );
    let timeline = incidents::updates(&t.db, draft.id).await.unwrap();
    assert_eq!(
        timeline
            .iter()
            .map(|u| u.status.as_str())
            .collect::<Vec<_>>(),
        ["investigating", "identified", "resolved"]
    );
    incidents::edit_update(&t.db, last.id, "Fixed: a bad deploy.", 600)
        .await
        .unwrap();
    let edited = incidents::updates(&t.db, draft.id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        (edited.body_md.as_str(), edited.edited_at),
        ("Fixed: a bad deploy.", Some(600))
    );
    assert_eq!(kinds(&t).await.len(), 3, "edits never notify");

    // maintenance: scheduled -> auto start -> in maintenance -> auto complete
    let mw = incidents::schedule_maintenance(
        &t.db,
        NewMaintenance {
            title: "DB upgrade".into(),
            body_md: "Short downtime.".into(),
            scheduled_start: 1_000,
            scheduled_end: 2_000,
            components: vec![c.id],
            auto_start: true,
            auto_complete: true,
            notify: true,
            created_by: None,
        },
        700,
    )
    .await
    .unwrap();
    assert_eq!(mw.phase, Phase::Maintenance(MaintenanceStatus::Scheduled));
    assert!(
        incidents::maintenance_due(&t.db, 999)
            .await
            .unwrap()
            .is_empty()
    );
    let due = incidents::maintenance_due(&t.db, 1_000).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1, MaintenanceStatus::InProgress);
    incidents::add_update(&t.db, mw.id, upd("in_progress", false), 1_000)
        .await
        .unwrap();
    assert!(
        components::context(&t.db, c.id, 1_500)
            .await
            .unwrap()
            .in_maintenance
    );
    assert_eq!(
        incidents::maintenance_due(&t.db, 2_000).await.unwrap()[0].1,
        MaintenanceStatus::Completed
    );
    incidents::add_update(&t.db, mw.id, upd("completed", false), 2_000)
        .await
        .unwrap();
    assert!(
        !components::context(&t.db, c.id, 2_100)
            .await
            .unwrap()
            .in_maintenance
    );
    assert!(
        kinds(&t)
            .await
            .iter()
            .any(|(k, _)| k == "maintenance.started")
    );

    // history window
    assert_eq!(incidents::between(&t.db, 0, 450).await.unwrap().len(), 1);
    assert_eq!(
        incidents::between(&t.db, 1_500, 1_600).await.unwrap().len(),
        1
    );
    assert!(
        incidents::between(&t.db, 3_000, 4_000)
            .await
            .unwrap()
            .is_empty()
    );

    assert!(matches!(
        incidents::schedule_maintenance(
            &t.db,
            NewMaintenance {
                title: "bad".into(),
                body_md: String::new(),
                scheduled_start: 5,
                scheduled_end: 5,
                components: vec![],
                auto_start: true,
                auto_complete: true,
                notify: false,
                created_by: None,
            },
            0
        )
        .await,
        Err(Error::Invalid {
            field: "scheduled_end",
            ..
        })
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn default_page() {
    use yasp_db::repo::pages;
    let t = db().await;
    assert!(pages::default_page(&t.db).await.unwrap().is_none());
    let p = pages::ensure_default(&t.db, 0).await.unwrap();
    assert_eq!((p.name.as_str(), p.timezone.as_str()), ("Status", "UTC"));
    assert_eq!(
        pages::ensure_default(&t.db, 1).await.unwrap().id,
        p.id,
        "idempotent"
    );
    pages::update_basics(
        &t.db,
        p.id,
        "Acme Status",
        Some("All things Acme"),
        "Europe/Berlin",
        2,
    )
    .await
    .unwrap();
    assert_eq!(
        pages::default_page(&t.db).await.unwrap().unwrap().timezone,
        "Europe/Berlin"
    );
    assert!(matches!(
        pages::update_basics(&t.db, p.id, "x", None, "Mars/Olympus", 3).await,
        Err(Error::Invalid {
            field: "timezone",
            ..
        })
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn channels_settings_and_delivery_queue() {
    use yasp_db::repo::channels::{self, ChannelConfig};
    use yasp_db::repo::deliveries::{self, NewDelivery, Status};
    use yasp_db::repo::settings::{self, Smtp, SmtpTls};
    let t = db().await;

    // channels
    assert!(matches!(
        channels::create(
            &t.db,
            &KR,
            "ops",
            "Ops",
            ChannelConfig::Email {
                to: vec!["not-an-email".into()]
            },
            0
        )
        .await,
        Err(Error::Invalid { .. })
    ));
    let mail = channels::create(
        &t.db,
        &KR,
        "ops",
        "Ops",
        ChannelConfig::Email {
            to: vec!["ops@example.com".into()],
        },
        0,
    )
    .await
    .unwrap();
    let hook = channels::create(
        &t.db,
        &KR,
        "hook",
        "Hook",
        ChannelConfig::Webhook {
            url: "https://hooks.example.com/x".into(),
        },
        0,
    )
    .await
    .unwrap();
    assert!(
        channels::webhook_secret(&t.db, &KR, hook.id)
            .await
            .unwrap()
            .starts_with("whsec_")
    );
    let m = monitors::create(&t.db, &KR, http_monitor("api"), 0)
        .await
        .unwrap();
    assert_eq!(
        channels::alert_targets(&t.db, m.id).await.unwrap().len(),
        2,
        "no links: every enabled channel"
    );
    channels::set_for_monitor(&t.db, m.id, &[hook.id])
        .await
        .unwrap();
    assert_eq!(
        channels::alert_targets(&t.db, m.id)
            .await
            .unwrap()
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        vec![hook.id]
    );
    channels::set_enabled(&t.db, hook.id, false).await.unwrap();
    assert!(
        channels::alert_targets(&t.db, m.id)
            .await
            .unwrap()
            .is_empty(),
        "linked but disabled"
    );

    // settings with an encrypted secret
    let smtp = Smtp {
        host: "smtp.example.com".into(),
        port: 587,
        tls: SmtpTls::Starttls,
        username: Some("u".into()),
        from: "yasp <s@example.com>".into(),
    };
    settings::set(&t.db, &KR, settings::SMTP, &smtp, Some(Some("pw1")), 0)
        .await
        .unwrap();
    assert_eq!(
        settings::get::<_, Smtp>(&t.db, settings::SMTP)
            .await
            .unwrap(),
        Some(smtp.clone())
    );
    assert_eq!(
        settings::secret(&t.db, &KR, settings::SMTP)
            .await
            .unwrap()
            .as_deref(),
        Some("pw1")
    );
    settings::set(&t.db, &KR, settings::SMTP, &smtp, None, 1)
        .await
        .unwrap();
    assert_eq!(
        settings::secret(&t.db, &KR, settings::SMTP)
            .await
            .unwrap()
            .as_deref(),
        Some("pw1"),
        "None keeps the secret"
    );
    settings::set(&t.db, &KR, settings::SMTP, &smtp, Some(None), 2)
        .await
        .unwrap();
    assert!(!settings::has_secret(&t.db, settings::SMTP).await.unwrap());

    // the queue
    let ev = events::append(
        &t.db,
        events::NewEvent {
            kind: "monitor.down".into(),
            payload: serde_json::json!({}),
            incident_id: None,
            monitor_id: Some(m.id),
            notify_subscribers: false,
        },
        0,
    )
    .await
    .unwrap();
    let d = |target: uuid::Uuid, transport: &str, run_at| NewDelivery {
        event_id: ev,
        target_kind: "channel",
        target_id: target,
        transport: transport.into(),
        run_at,
    };
    assert_eq!(
        deliveries::enqueue(
            &t.db,
            &[d(mail.id, "email", 100), d(hook.id, "webhook", 500)],
            0
        )
        .await
        .unwrap(),
        2
    );
    assert_eq!(
        deliveries::enqueue(&t.db, &[d(mail.id, "email", 100)], 0)
            .await
            .unwrap(),
        0,
        "fan-out is idempotent"
    );

    assert!(
        deliveries::claim(&t.db, 10, 50, 60_000)
            .await
            .unwrap()
            .is_empty(),
        "not due yet"
    );
    let first = deliveries::claim(&t.db, 10, 200, 60_000).await.unwrap();
    assert_eq!(
        (first.len(), first[0].transport.as_str(), first[0].attempts),
        (1, "email", 1)
    );
    assert!(
        deliveries::claim(&t.db, 10, 200, 60_000)
            .await
            .unwrap()
            .is_empty(),
        "claimed rows aren't handed out twice"
    );
    deliveries::mark_retry(&t.db, first[0].id, 1_000, "connection refused", None, 200)
        .await
        .unwrap();
    let again = deliveries::claim(&t.db, 10, 1_000, 60_000).await.unwrap();
    assert_eq!(
        again
            .iter()
            .map(|x| (x.transport.as_str(), x.attempts))
            .collect::<Vec<_>>(),
        vec![("webhook", 1), ("email", 2)]
    );
    deliveries::mark_sent(&t.db, again[1].id, Some(250), 1_001)
        .await
        .unwrap();
    // the webhook worker "crashes": its lock expires and the row is requeued
    assert_eq!(deliveries::requeue_stale(&t.db, 61_001).await.unwrap(), 1);
    let w = deliveries::claim(&t.db, 10, 61_001, 60_000).await.unwrap();
    assert_eq!(w[0].attempts, 2);
    deliveries::mark_final(
        &t.db,
        w[0].id,
        Status::Failed,
        "HTTP 404",
        Some(404),
        61_002,
    )
    .await
    .unwrap();
    let log = deliveries::of_event(&t.db, ev).await.unwrap();
    assert_eq!(
        log.iter().map(|x| x.status.as_str()).collect::<Vec<_>>(),
        vec!["sent", "failed"]
    );
    assert_eq!(log[0].sent_at, Some(1_001));
    assert!(deliveries::retry_now(&t.db, w[0].id, 70_000).await.unwrap());
    assert!(
        !deliveries::retry_now(&t.db, log[0].id, 70_000)
            .await
            .unwrap(),
        "only failed/dead rows"
    );
    assert_eq!(deliveries::recent(&t.db, 10).await.unwrap().len(), 2);
    t.cleanup().await;
}

#[tokio::test]
async fn groups_and_components_interleave_in_one_order() {
    use yasp_db::repo::groups::{self, Placed};
    use yasp_db::repo::pages;
    let t = db().await;
    let page = pages::ensure_default(&t.db, 0).await.unwrap();
    let mut ids = Vec::new();
    for slug in ["a", "b", "c", "d"] {
        ids.push(
            components::create(&t.db, ComponentDef::new(slug, slug.to_uppercase()), 0)
                .await
                .unwrap()
                .id,
        );
    }
    let (a, b, c, d) = (ids[0], ids[1], ids[2], ids[3]);
    let g1 = groups::create(&t.db, page.id, "One").await.unwrap();
    let g2 = groups::create(&t.db, page.id, "Two").await.unwrap();
    let read = || async {
        let gs = groups::list(&t.db, page.id).await.unwrap();
        let lay = groups::layout(&t.db, page.id).await.unwrap();
        let mut all = components::list(&t.db).await.unwrap();
        groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
        let ids: Vec<_> = all.iter().map(|c| c.id).collect();
        groups::arrange(&gs, &ids, &lay)
    };
    let want = vec![
        Placed::Component(a),
        Placed::Group(g1.id, vec![b]),
        Placed::Component(c),
        Placed::Group(g2.id, vec![]),
        Placed::Component(d),
    ];
    groups::save_arrangement(&t.db, page.id, &want)
        .await
        .unwrap();
    assert_eq!(
        read().await,
        want,
        "a component between groups and one below them"
    );

    groups::shift(&t.db, page.id, g1.id, 1).await.unwrap();
    assert_eq!(
        read().await,
        [
            Placed::Component(a),
            Placed::Component(c),
            Placed::Group(g1.id, vec![b]),
            Placed::Group(g2.id, vec![]),
            Placed::Component(d),
        ],
        "a group moves past an ungrouped component"
    );

    let g3 = groups::create(&t.db, page.id, "Three").await.unwrap();
    assert_eq!(
        read().await.last(),
        Some(&Placed::Group(g3.id, vec![])),
        "new groups go last"
    );

    // config import's form: each group lands where its first member is
    groups::save_layout(
        &t.db,
        page.id,
        &[g2.id, g1.id],
        &[(b, Some(g1.id)), (a, None), (c, Some(g2.id))],
    )
    .await
    .unwrap();
    let got = read().await;
    assert_eq!(
        &got[..3],
        &[
            Placed::Group(g1.id, vec![b]),
            Placed::Component(a),
            Placed::Group(g2.id, vec![c]),
        ]
    );
    t.cleanup().await;
}

#[tokio::test]
async fn chat_and_webhook_subscribers_validate_and_dedupe() {
    use yasp_db::repo::pages;
    use yasp_db::repo::subscribers::{self, Kind, Subscribed};
    let t = db().await;
    let page = pages::ensure_default(&t.db, 0).await.unwrap();
    for (kind, url) in [
        (Kind::Slack, "https://example.com/hook"),
        (Kind::Slack, "http://hooks.slack.com/services/T/B/x"),
        (Kind::Teams, "https://hooks.slack.com/services/T/B/x"),
        (Kind::Webhook, "ftp://example.com/"),
        (Kind::Webhook, "https://user:pw@example.com/"),
        (Kind::Email, "https://example.com/"),
    ] {
        assert!(
            subscribers::validate_hook_url(kind, url).is_err(),
            "{kind:?} {url}"
        );
    }
    assert!(
        subscribers::validate_hook_url(
            Kind::Teams,
            "https://prod-12.westeurope.logic.azure.com/workflows/x"
        )
        .is_ok()
    );
    let slack = "https://hooks.slack.com/services/T0/B0/abc";
    let first = subscribers::subscribe_hook(&t.db, page.id, Kind::Slack, slack, &[], "en", 0)
        .await
        .unwrap();
    let Subscribed::Confirm(s) = first else {
        panic!("pending first")
    };
    assert_eq!(
        (s.kind, s.hook_url.as_deref(), s.confirmed_at),
        (Kind::Slack, Some(slack), None)
    );
    // the same channel again re-sends the confirmation, capped like email
    for _ in 0..2 {
        assert!(matches!(
            subscribers::subscribe_hook(&t.db, page.id, Kind::Slack, slack, &[], "en", 1)
                .await
                .unwrap(),
            Subscribed::Confirm(_)
        ));
    }
    assert!(matches!(
        subscribers::subscribe_hook(&t.db, page.id, Kind::Slack, slack, &[], "en", 2)
            .await
            .unwrap(),
        Subscribed::Capped
    ));
    subscribers::confirm(&t.db, s.id, 3).await.unwrap();
    assert!(matches!(
        subscribers::subscribe_hook(
            &t.db,
            page.id,
            Kind::Slack,
            slack,
            &[],
            "en",
            30 * 3_600_000
        )
        .await
        .unwrap(),
        Subscribed::Already(_)
    ));
    t.cleanup().await;
}

#[tokio::test]
async fn views_metrics_alerts_and_sign_in_links_round_trip() {
    use yasp_db::repo::firing::{self, AlertEvent};
    use yasp_db::repo::metrics::{self, MetricDef, Source};
    use yasp_db::repo::{email_logins, page_views, pages};
    let t = db().await;
    let now = 1_800_000_000_000;
    let page = pages::ensure_default(&t.db, now).await.unwrap();

    // views add up per hour, on both backends' upsert
    let hour = now - now.rem_euclid(page_views::HOUR_MS);
    page_views::add(&t.db, &[(page.id, now, 3)]).await.unwrap();
    page_views::add(
        &t.db,
        &[(page.id, now + 60_000, 2), (PageId::new(), now, 9)],
    )
    .await
    .unwrap();
    assert_eq!(
        page_views::hourly(&t.db, page.id, hour, hour + page_views::HOUR_MS)
            .await
            .unwrap(),
        vec![(hour, 5)]
    );

    // metric points: replaced at the same time, refused when not finite
    let m = metrics::create(
        &t.db,
        page.id,
        &MetricDef {
            name: "Queue".into(),
            unit: "jobs".into(),
            decimals: 1,
            source: Source::Push,
        },
        now,
    )
    .await
    .unwrap();
    metrics::push(&t.db, m.id, &[(now - 10, 1.5), (now, 2.0)], now)
        .await
        .unwrap();
    metrics::push(&t.db, m.id, &[(now, 4.25)], now)
        .await
        .unwrap();
    assert_eq!(
        metrics::points(&t.db, m.id, now - 100, now + 1)
            .await
            .unwrap(),
        vec![(now - 10, 1.5), (now, 4.25)]
    );
    assert!(
        metrics::push(&t.db, m.id, &[(now, f64::NAN)], now)
            .await
            .is_err()
    );
    assert_eq!(metrics::prune(&t.db, now).await.unwrap(), 1);

    // firing alerts: upsert by key, resolved ones removed
    let mon = monitors::create(&t.db, &KR, MonitorDef::alerts("alerts", "Alerts"), now)
        .await
        .unwrap();
    let ev = |key: &str, firing: bool, degraded: bool| AlertEvent {
        key: key.into(),
        title: format!("alert {key}"),
        firing,
        degraded,
    };
    firing::apply(
        &t.db,
        mon.id,
        &[ev("a", true, true), ev("b", true, false)],
        now,
    )
    .await
    .unwrap();
    firing::apply(
        &t.db,
        mon.id,
        &[ev("a", true, true), ev("b", false, false)],
        now,
    )
    .await
    .unwrap();
    let f = firing::list(&t.db, mon.id).await.unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(firing::outcome(&f).0, Outcome::Degraded);

    // sign-in links: once, before they expire
    let token = email_logins::create(&t.db, "Ana@Acme.com", Some(page.id), "/", now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        email_logins::peek(&t.db, &token, now)
            .await
            .unwrap()
            .map(|l| l.email),
        Some("ana@acme.com".into())
    );
    assert!(
        email_logins::consume(&t.db, &token, now + email_logins::TTL_MS)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        email_logins::consume(&t.db, &token, now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        email_logins::consume(&t.db, &token, now)
            .await
            .unwrap()
            .is_none()
    );
    t.cleanup().await;
}
