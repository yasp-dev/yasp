//! The engine actor against a real database, stepped with explicit timestamps.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use yasp::engine_task::{Engine, EngineOptions};
use yasp_crypto::{Keyring, MasterKey};
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::probes::{self, Contact, NewProbe};
use yasp_db::repo::results::{self, NewResult};
use yasp_db::repo::{events, state};
use yasp_model::*;

const T0: i64 = 1_800_000_000_000;

struct H {
    db: DatabaseConnection,
    path: std::path::PathBuf,
    probe: ProbeId,
    monitor: MonitorId,
    component: ComponentId,
    seq: u64,
}

impl Drop for H {
    fn drop(&mut self) {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{s}", self.path.display()));
        }
    }
}

fn opts(grace_ms: i64) -> EngineOptions {
    EngineOptions {
        tick: Duration::from_secs(1),
        reload_every: Duration::from_secs(3600),
        grace_ms,
        probe_offline_after_ms: 90_000,
    }
}

async fn setup() -> H {
    let path = std::env::temp_dir().join(format!("yasp-engine-{}.db", uuid::Uuid::now_v7()));
    let db = yasp_db::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    yasp_db::migrate::run(&db).await.unwrap();
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let p = probes::create(
        &db,
        NewProbe {
            slug: "p".into(),
            name: "P".into(),
            location: None,
            is_local: false,
        },
        0,
    )
    .await
    .unwrap();
    probes::set_status(&db, p.id, ProbeStatus::Active)
        .await
        .unwrap();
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
    monitors::set_probes(&db, m.id, &[p.id]).await.unwrap();
    let c = components::create(&db, ComponentDef::new("api", "API"), 0)
        .await
        .unwrap();
    components::set_monitors(&db, c.id, &[(m.id, DownAs::MajorOutage)])
        .await
        .unwrap();
    H {
        db,
        path,
        probe: p.id,
        monitor: m.id,
        component: c.id,
        seq: 0,
    }
}

impl H {
    async fn seen(&self, at: i64) {
        probes::record_contact(
            &self.db,
            self.probe,
            &Contact {
                at,
                version: "t".into(),
                protocol: 1,
                clock_offset_ms: None,
                rtt_ms: None,
                capabilities: None,
            },
        )
        .await
        .unwrap();
    }

    async fn report(&mut self, at: i64, outcome: Outcome, late: bool) {
        self.seq += 1;
        let r = NewResult {
            monitor_id: self.monitor,
            probe_id: Some(self.probe),
            seq: Some(self.seq),
            started_at: at,
            received_at: if late { at + 3_600_000 } else { at + 50 },
            duration_ms: 10,
            outcome,
            error_kind: None,
            message: None,
            http_status: None,
            cert_expires_at: None,
            late,
        };
        results::insert_batch(&self.db, &[r]).await.unwrap();
    }

    async fn component_status(&self) -> Option<ComponentStatus> {
        state::load_component_status(&self.db, self.component)
            .await
            .unwrap()
            .map(|s| s.status)
    }

    async fn event_kinds(&self) -> Vec<String> {
        events::pending(&self.db, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.event.kind)
            .collect()
    }
}

#[tokio::test]
async fn results_drive_monitor_component_and_events() {
    let mut h = setup().await;
    h.seen(T0).await;
    let mut e = Engine::load(&h.db, opts(0), T0).await.unwrap();

    h.report(T0, Outcome::Down, false).await;
    let r = e.step(&h.db, T0 + 1_000).await.unwrap();
    assert!(r.transitions.is_empty(), "one down isn't enough");
    h.report(T0 + 20_000, Outcome::Down, false).await;
    let r = e.step(&h.db, T0 + 21_000).await.unwrap();
    assert_eq!(r.transitions.len(), 1);
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Down));
    assert_eq!(
        state::load_monitor_state(&h.db, h.monitor).await.unwrap(),
        Some((MonitorState::Down, T0 + 21_000))
    );
    assert_eq!(
        h.component_status().await,
        Some(ComponentStatus::MajorOutage)
    );
    assert_eq!(h.event_kinds().await, vec!["monitor.down"]);
    let eps = yasp_db::repo::alerts::recent(&h.db, 10).await.unwrap();
    assert_eq!(eps.len(), 1);
    assert!(
        eps[0].resolved_at.is_none(),
        "a down period is an open alert"
    );
    let down = events::pending(&h.db, 10).await.unwrap();
    assert_eq!(
        down[0].event.payload["episode_id"],
        serde_json::json!(eps[0].id),
        "alerts link to it"
    );

    // late results never drive state
    h.report(T0 + 30_000, Outcome::Up, true).await;
    h.report(T0 + 31_000, Outcome::Up, true).await;
    e.step(&h.db, T0 + 32_000).await.unwrap();
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Down));

    h.seen(T0 + 60_000).await;
    h.report(T0 + 60_000, Outcome::Up, false).await;
    h.report(T0 + 80_000, Outcome::Up, false).await;
    let r = e.step(&h.db, T0 + 81_000).await.unwrap();
    assert_eq!(r.component_changes, 1);
    assert_eq!(
        h.component_status().await,
        Some(ComponentStatus::Operational)
    );
    assert_eq!(
        h.event_kinds().await,
        vec!["monitor.down", "monitor.recovered"]
    );
    assert!(
        yasp_db::repo::alerts::recent(&h.db, 10).await.unwrap()[0]
            .resolved_at
            .is_some(),
        "recovery closes it"
    );
    let ivs = state::component_intervals(&h.db, h.component, 0, i64::MAX)
        .await
        .unwrap();
    assert_eq!(
        ivs.iter().map(|i| i.status).collect::<Vec<_>>(),
        vec![
            Some(ComponentStatus::MajorOutage),
            Some(ComponentStatus::Operational)
        ]
    );

    // a restarted engine resumes from the persisted cursor and state
    let mut again = Engine::load(&h.db, opts(0), T0 + 82_000).await.unwrap();
    assert_eq!(again.monitor_state(h.monitor), Some(MonitorState::Up));
    let r = again.step(&h.db, T0 + 83_000).await.unwrap();
    assert_eq!((r.results, r.transitions.len()), (0, 0), "nothing replayed");
}

#[tokio::test]
async fn offline_probe_means_unknown_without_alerts() {
    let mut h = setup().await;
    h.seen(T0).await;
    let mut e = Engine::load(&h.db, opts(0), T0).await.unwrap();
    h.report(T0, Outcome::Up, false).await;
    e.step(&h.db, T0 + 1_000).await.unwrap();
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Up));

    // the probe goes silent: after the offline window the monitor has no data
    e.step(&h.db, T0 + 100_000).await.unwrap();
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Unknown));
    assert!(h.event_kinds().await.is_empty(), "no data is not an outage");
    assert_eq!(
        h.component_status().await,
        Some(ComponentStatus::Operational),
        "component keeps its last status"
    );
}

#[tokio::test]
async fn startup_grace_holds_monitors_without_new_data() {
    let mut h = setup().await;
    h.seen(T0).await;
    let mut e = Engine::load(&h.db, opts(0), T0).await.unwrap();
    h.report(T0, Outcome::Up, false).await;
    e.step(&h.db, T0 + 1_000).await.unwrap();

    // center restarts 10 minutes later: data is stale, but within the grace nothing flips
    let later = T0 + 600_000;
    let mut e = Engine::load(&h.db, opts(120_000), later).await.unwrap();
    let r = e.step(&h.db, later + 1_000).await.unwrap();
    assert!(r.transitions.is_empty());
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Up));
    // after the grace the staleness counts
    e.step(&h.db, later + 121_000).await.unwrap();
    assert_eq!(e.monitor_state(h.monitor), Some(MonitorState::Unknown));
}

async fn ping(db: &DatabaseConnection, m: MonitorId, at: i64, outcome: Outcome) {
    let r = NewResult {
        monitor_id: m,
        probe_id: None,
        seq: None,
        started_at: at,
        received_at: at,
        duration_ms: 0,
        outcome,
        error_kind: None,
        message: None,
        http_status: None,
        cert_expires_at: None,
        late: false,
    };
    results::insert_batch(db, &[r]).await.unwrap();
}

#[tokio::test]
async fn heartbeats_pings_misses_and_failures() {
    let h = setup().await;
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    // period 60 s, grace 60 s, down_after 1
    let m = monitors::create(&h.db, &kr, MonitorDef::heartbeat("job", "Job", 60), T0)
        .await
        .unwrap();
    let mut e = Engine::load(&h.db, opts(120_000), T0).await.unwrap();

    ping(&h.db, m.id, T0 + 1_000, Outcome::Up).await;
    e.step(&h.db, T0 + 2_000).await.unwrap();
    assert_eq!(e.monitor_state(m.id), Some(MonitorState::Up));

    // within startup grace (max(period, 120 s)) a missed window isn't counted
    e.step(&h.db, T0 + 119_000).await.unwrap();
    assert_eq!(e.monitor_state(m.id), Some(MonitorState::Up));
    // after the grace: last ping + period + grace has passed -> a miss row, consumed next step
    e.step(&h.db, T0 + 125_000).await.unwrap();
    e.step(&h.db, T0 + 126_000).await.unwrap();
    assert_eq!(e.monitor_state(m.id), Some(MonitorState::Down));
    assert!(h.event_kinds().await.contains(&"monitor.down".to_owned()));
    let latest = &results::latest(&h.db, m.id, 1).await.unwrap()[0].result;
    assert_eq!(
        (latest.outcome, latest.error_kind),
        (Outcome::Down, Some(ErrorKind::Timeout))
    );

    // no second miss until another full period passes
    e.step(&h.db, T0 + 150_000).await.unwrap();
    assert_eq!(results::latest(&h.db, m.id, 10).await.unwrap().len(), 2);

    // the job pings again: recovered
    ping(&h.db, m.id, T0 + 160_000, Outcome::Up).await;
    e.step(&h.db, T0 + 161_000).await.unwrap();
    assert_eq!(e.monitor_state(m.id), Some(MonitorState::Up));
    assert!(
        h.event_kinds()
            .await
            .contains(&"monitor.recovered".to_owned())
    );

    // an explicit /fail is down at once (down_after 1 for heartbeats)
    ping(&h.db, m.id, T0 + 170_000, Outcome::Down).await;
    e.step(&h.db, T0 + 171_000).await.unwrap();
    assert_eq!(e.monitor_state(m.id), Some(MonitorState::Down));

    // a restarted engine remembers the last ping instead of declaring a miss immediately
    ping(&h.db, m.id, T0 + 180_000, Outcome::Up).await;
    let mut again = Engine::load(&h.db, opts(0), T0 + 200_000).await.unwrap();
    again.step(&h.db, T0 + 201_000).await.unwrap();
    assert_eq!(again.monitor_state(m.id), Some(MonitorState::Up));
}

#[tokio::test]
async fn maintenance_starts_and_completes_on_schedule() {
    use yasp_db::repo::incidents::{self, NewMaintenance, Phase};
    let h = setup().await;
    h.seen(T0).await;
    let mw = incidents::schedule_maintenance(
        &h.db,
        NewMaintenance {
            title: "Upgrade".into(),
            body_md: "Brief.".into(),
            scheduled_start: T0 + 60_000,
            scheduled_end: T0 + 120_000,
            components: vec![h.component],
            auto_start: true,
            auto_complete: true,
            notify: false,
            created_by: None,
        },
        T0,
    )
    .await
    .unwrap();
    let mut o = opts(0);
    o.reload_every = Duration::from_millis(1);
    let mut e = Engine::load(&h.db, o, T0).await.unwrap();

    e.step(&h.db, T0 + 30_000).await.unwrap();
    assert_eq!(
        incidents::get(&h.db, mw.id).await.unwrap().unwrap().phase,
        Phase::Maintenance(MaintenanceStatus::Scheduled)
    );
    e.step(&h.db, T0 + 61_000).await.unwrap();
    assert_eq!(
        incidents::get(&h.db, mw.id).await.unwrap().unwrap().phase,
        Phase::Maintenance(MaintenanceStatus::InProgress)
    );
    assert_eq!(
        h.component_status().await,
        Some(ComponentStatus::UnderMaintenance)
    );
    e.step(&h.db, T0 + 121_000).await.unwrap();
    assert_eq!(
        incidents::get(&h.db, mw.id).await.unwrap().unwrap().phase,
        Phase::Maintenance(MaintenanceStatus::Completed)
    );
    assert_eq!(
        h.component_status().await,
        Some(ComponentStatus::Operational)
    );
    let kinds = h.event_kinds().await;
    assert!(
        kinds.contains(&"maintenance.started".to_owned())
            && kinds.contains(&"maintenance.completed".to_owned()),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn outages_open_group_resolve_and_reopen_auto_incidents() {
    use yasp_db::repo::incidents;
    let mut h = setup().await;
    let mut def = components::get(&h.db, h.component)
        .await
        .unwrap()
        .unwrap()
        .def;
    def.auto_incident = AutoIncident::Publish;
    components::update(&h.db, h.component, def, 0)
        .await
        .unwrap();
    let fast = EngineOptions {
        reload_every: Duration::from_secs(5),
        ..opts(0)
    };
    h.seen(T0).await;
    let mut e = Engine::load(&h.db, fast, T0).await.unwrap();

    // down: one published auto-incident
    h.report(T0, Outcome::Down, false).await;
    h.report(T0 + 20_000, Outcome::Down, false).await;
    e.step(&h.db, T0 + 21_000).await.unwrap();
    let open = incidents::open(&h.db).await.unwrap();
    assert_eq!(open.len(), 1);
    let inc = &open[0];
    assert!(inc.auto && !inc.human_edited);
    assert_eq!(inc.title, "API outage");
    assert_eq!(
        inc.components,
        vec![(h.component, None)],
        "status still comes from monitors"
    );
    assert!(
        h.event_kinds()
            .await
            .contains(&"incident.published".to_owned())
    );

    // still down on later steps: no second incident
    h.seen(T0 + 40_000).await;
    h.report(T0 + 40_000, Outcome::Down, false).await;
    e.step(&h.db, T0 + 41_000).await.unwrap();
    assert_eq!(incidents::open(&h.db).await.unwrap().len(), 1);

    // recovered, but not for two minutes yet: stays open
    h.seen(T0 + 60_000).await;
    h.report(T0 + 60_000, Outcome::Up, false).await;
    h.report(T0 + 70_000, Outcome::Up, false).await;
    e.step(&h.db, T0 + 71_000).await.unwrap();
    assert_eq!(incidents::open(&h.db).await.unwrap().len(), 1);
    // two minutes later the sweep resolves it
    h.seen(T0 + 200_000).await;
    e.step(&h.db, T0 + 200_000).await.unwrap();
    assert!(incidents::open(&h.db).await.unwrap().is_empty());
    let resolved = incidents::get(&h.db, inc.id).await.unwrap().unwrap();
    assert!(resolved.phase.is_over());
    let ups = incidents::updates(&h.db, inc.id).await.unwrap();
    assert!(
        ups.last()
            .unwrap()
            .body_md
            .contains("API is working normally again")
    );

    // failing again within 30 minutes reopens the same incident
    h.seen(T0 + 300_000).await;
    h.report(T0 + 300_000, Outcome::Down, false).await;
    h.report(T0 + 310_000, Outcome::Down, false).await;
    e.step(&h.db, T0 + 311_000).await.unwrap();
    let open = incidents::open(&h.db).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, inc.id, "reopened, not a new incident");

    // once a person posts an update, it no longer resolves on its own
    let editor = yasp_db::repo::users::record_login(
        &h.db,
        &yasp_db::repo::users::Login {
            issuer: "https://idp.test".into(),
            subject: "ed".into(),
            email: None,
            name: None,
            claim_role: Some(Role::Editor),
            ..Default::default()
        },
        T0,
    )
    .await
    .unwrap();
    incidents::add_update(
        &h.db,
        inc.id,
        incidents::NewUpdate {
            status: "identified".into(),
            body_md: "A bad deploy; rolling back.".into(),
            components: vec![],
            notify: false,
            created_by: Some(editor.id),
        },
        T0 + 320_000,
    )
    .await
    .unwrap();
    h.seen(T0 + 330_000).await;
    h.report(T0 + 330_000, Outcome::Up, false).await;
    h.report(T0 + 340_000, Outcome::Up, false).await;
    e.step(&h.db, T0 + 341_000).await.unwrap();
    h.seen(T0 + 600_000).await;
    e.step(&h.db, T0 + 600_000).await.unwrap();
    let still = incidents::get(&h.db, inc.id).await.unwrap().unwrap();
    assert!(
        still.human_edited && !still.phase.is_over(),
        "people decide when it's over"
    );
}

#[tokio::test]
async fn auto_drafts_that_recover_unseen_are_dropped() {
    use yasp_db::repo::incidents;
    let mut h = setup().await;
    let fast = EngineOptions {
        reload_every: Duration::from_secs(5),
        ..opts(0)
    };
    h.seen(T0).await;
    let mut e = Engine::load(&h.db, fast, T0).await.unwrap();
    h.report(T0, Outcome::Down, false).await;
    h.report(T0 + 20_000, Outcome::Down, false).await;
    e.step(&h.db, T0 + 21_000).await.unwrap();
    let drafts = incidents::drafts(&h.db).await.unwrap();
    assert_eq!(drafts.len(), 1, "draft is the default");
    assert!(
        !h.event_kinds()
            .await
            .iter()
            .any(|k| k.starts_with("incident.")),
        "drafts are silent"
    );
    h.seen(T0 + 60_000).await;
    h.report(T0 + 60_000, Outcome::Up, false).await;
    h.report(T0 + 70_000, Outcome::Up, false).await;
    e.step(&h.db, T0 + 71_000).await.unwrap();
    h.seen(T0 + 200_000).await;
    e.step(&h.db, T0 + 200_000).await.unwrap();
    assert!(incidents::drafts(&h.db).await.unwrap().is_empty());
}

#[tokio::test]
async fn recurring_maintenance_is_announced_once_ahead_of_time() {
    use yasp_db::repo::incidents;
    use yasp_db::repo::schedules::{self, Repeat, Rule, ScheduleDef};
    let h = setup().await;
    let s = schedules::create(
        &h.db,
        ScheduleDef {
            title: "Nightly backup window".into(),
            message: Some("Brief pauses while backups run.".into()),
            timezone: "UTC".into(),
            rule: Rule {
                repeat: Repeat::Day,
                start_minute: 3 * 60,
                duration_min: 30,
            },
            components: vec![h.component],
            lead_days: 2,
            notify: false,
            enabled: true,
        },
        T0,
    )
    .await
    .unwrap();
    let now_opts = || EngineOptions {
        reload_every: Duration::ZERO,
        ..opts(60_000)
    };
    let mut e = Engine::load(&h.db, now_opts(), T0).await.unwrap();
    e.step(&h.db, T0 + 1).await.unwrap();
    let announced = |db: DatabaseConnection| async move {
        incidents::between(&db, T0, T0 + 4 * 86_400_000)
            .await
            .unwrap()
            .into_iter()
            .filter(|i| i.title == "Nightly backup window")
            .collect::<Vec<_>>()
    };
    let first = announced(h.db.clone()).await;
    assert_eq!(first.len(), 2, "two days ahead: two nightly windows");
    assert!(
        first
            .iter()
            .all(|i| i.auto_start && i.auto_complete && i.published_at.is_some())
    );
    assert_eq!(first[0].components.len(), 1);

    // a fresh engine (another leader) after a restart creates nothing twice
    let mut again = Engine::load(&h.db, now_opts(), T0 + 60_000).await.unwrap();
    again.step(&h.db, T0 + 60_001).await.unwrap();
    assert_eq!(announced(h.db.clone()).await.len(), 2);

    // pausing stops new windows; the announced ones stay
    let mut def = schedules::get(&h.db, s.id).await.unwrap().unwrap().def;
    def.enabled = false;
    schedules::update(&h.db, s.id, def, T0).await.unwrap();
    let mut later = Engine::load(&h.db, now_opts(), T0 + 3 * 86_400_000)
        .await
        .unwrap();
    later.step(&h.db, T0 + 3 * 86_400_000 + 1).await.unwrap();
    assert_eq!(announced(h.db.clone()).await.len(), 2);
}

#[tokio::test]
async fn a_result_that_commits_late_is_still_counted() {
    use yasp_db::sea_orm::ConnectionTrait;
    let h = setup().await;
    h.seen(T0).await;
    let kr = Keyring::new(vec![MasterKey::generate("k1").unwrap()]).unwrap();
    let b = monitors::create(
        &h.db,
        &kr,
        MonitorDef::new(
            "web",
            "Web",
            CheckSpec::Http(HttpCheck::get("https://example.org/")),
        ),
        0,
    )
    .await
    .unwrap();
    monitors::set_probes(&h.db, b.id, &[h.probe]).await.unwrap();
    let mut e = Engine::load(&h.db, opts(0), T0).await.unwrap();
    let result = |m: MonitorId, seq: u64, at: i64, outcome: Outcome| NewResult {
        monitor_id: m,
        probe_id: Some(h.probe),
        seq: Some(seq),
        started_at: at,
        received_at: at + 50,
        duration_ms: 10,
        outcome,
        error_kind: None,
        message: None,
        http_status: None,
        cert_expires_at: None,
        late: false,
    };
    let exec = |sql: String| {
        let db = h.db.clone();
        async move { db.execute_unprepared(&sql).await.unwrap() }
    };
    let max_id = || async { results::max_id(&h.db).await.unwrap() };

    // b fails once; then two rows for the other monitor, and the first of those vanishes,
    // as if its transaction were still open: the cursor moves past its id
    results::insert_batch(&h.db, &[result(b.id, 1, T0, Outcome::Down)])
        .await
        .unwrap();
    // a probe numbers its results across all its monitors
    results::insert_batch(&h.db, &[result(h.monitor, 2, T0, Outcome::Up)])
        .await
        .unwrap();
    let hole = max_id().await;
    results::insert_batch(&h.db, &[result(h.monitor, 3, T0 + 1_000, Outcome::Up)])
        .await
        .unwrap();
    exec(format!("DELETE FROM check_results WHERE id = {hole}")).await;
    e.step(&h.db, T0 + 2_000).await.unwrap();
    assert_ne!(
        e.monitor_state(b.id),
        Some(MonitorState::Down),
        "one failure isn't enough"
    );

    // b's second failure commits now, with the skipped id
    results::insert_batch(&h.db, &[result(b.id, 4, T0 + 20_000, Outcome::Down)])
        .await
        .unwrap();
    let late = max_id().await;
    exec(format!(
        "UPDATE check_results SET id = {hole} WHERE id = {late}"
    ))
    .await;
    let r = e.step(&h.db, T0 + 21_000).await.unwrap();
    assert_eq!(
        e.monitor_state(b.id),
        Some(MonitorState::Down),
        "{:?}",
        r.transitions
    );

    // a skipped id that never shows up is forgotten after a minute
    let mut e2 = Engine::load(&h.db, opts(0), T0 + 30_000).await.unwrap();
    e2.step(&h.db, T0 + 200_000).await.unwrap();
    let gaps = yasp_db::repo::meta::get(&h.db, "engine.cursor_gaps")
        .await
        .unwrap();
    assert!(gaps.as_deref().is_none_or(|g| g == "{}"), "{gaps:?}");
}
