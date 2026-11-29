//! Scheduler timing under paused tokio time, with a scripted checker.
#![allow(clippy::unwrap_used)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use uuid::Uuid;
use yasp_checks::{Context, RunOutput};
use yasp_model::{CheckSpec, MonitorId, Outcome, Schedule, TcpCheck};
use yasp_probe::scheduler::{Checker, EXPEDITE, Finished, Scheduler, jitter};
use yasp_proto::{Assignment, AssignmentSet};

/// Returns scripted outcomes per monitor (then `up`), recording when each run happened.
#[derive(Clone, Default)]
struct Script {
    outcomes: Arc<Mutex<HashMap<MonitorId, VecDeque<Outcome>>>>,
    calls: Arc<Mutex<Vec<(MonitorId, Instant)>>>,
}

impl Checker for Script {
    fn run(
        &self,
        a: &Assignment,
        _ctx: &Context,
    ) -> impl std::future::Future<Output = RunOutput> + Send {
        self.calls
            .lock()
            .unwrap()
            .push((a.monitor_id, Instant::now()));
        let outcome = self
            .outcomes
            .lock()
            .unwrap()
            .get_mut(&a.monitor_id)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Outcome::Up);
        async move {
            RunOutput {
                started_at: 0,
                duration_ms: 1,
                outcome,
                error_kind: None,
                message: None,
                http_status: None,
                cert_expires_at: None,
            }
        }
    }
}

fn mon(n: u128) -> MonitorId {
    MonitorId::from(Uuid::from_u128(n))
}

fn assignment(id: MonitorId, interval_s: u32) -> Assignment {
    Assignment {
        monitor_id: id,
        check: CheckSpec::Tcp(TcpCheck {
            host: "h".into(),
            port: 1,
            ip_version: Default::default(),
            resolver: None,
        }),
        schedule: Schedule {
            interval_s,
            timeout_ms: 1_000,
            ..Schedule::default()
        },
    }
}

fn set(rev: u64, assignments: Vec<Assignment>) -> AssignmentSet {
    AssignmentSet {
        rev,
        network_policy: Default::default(),
        canaries: vec![],
        assignments,
        rotate_credential: false,
        tests: Vec::new(),
    }
}

/// Offsets (from `t0`) of the runs of `id`, in whole milliseconds.
fn offsets(s: &Script, id: MonitorId, t0: Instant) -> Vec<u128> {
    s.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| *m == id)
        .map(|(_, at)| (*at - t0).as_millis())
        .collect()
}

async fn drain(rx: &mut mpsc::Receiver<Finished>) -> Vec<Finished> {
    let mut v = Vec::new();
    while let Ok(f) = rx.try_recv() {
        v.push(f);
    }
    v
}

#[tokio::test(start_paused = true)]
async fn jitter_then_fixed_interval() {
    let script = Script::default();
    let (tx, mut rx) = mpsc::channel(100);
    let mut s = Scheduler::new(script.clone(), tx);
    let t0 = Instant::now();
    let id = mon(1);
    s.apply(&set(1, vec![assignment(id, 60)]));
    tokio::time::sleep(Duration::from_secs(200)).await;
    let j = jitter(id, Duration::from_secs(60)).as_millis();
    assert!(j < 60_000);
    assert_eq!(
        offsets(&script, id, t0),
        (0..10)
            .map(|k| j + k * 60_000)
            .filter(|o| *o <= 200_000)
            .collect::<Vec<_>>()
    );
    let got = drain(&mut rx).await;
    assert!(
        got.iter()
            .all(|f| f.monitor_id == id && f.assignment_rev == 1)
    );
}

#[tokio::test(start_paused = true)]
async fn down_triggers_an_expedited_recheck() {
    let script = Script::default();
    let id = mon(2);
    script.outcomes.lock().unwrap().insert(
        id,
        VecDeque::from([Outcome::Up, Outcome::Down, Outcome::Down, Outcome::Up]),
    );
    let (tx, _rx) = mpsc::channel(100);
    let mut s = Scheduler::new(script.clone(), tx);
    let t0 = Instant::now();
    s.apply(&set(1, vec![assignment(id, 60)]));
    tokio::time::sleep(Duration::from_secs(300)).await;
    let j = jitter(id, Duration::from_secs(60)).as_millis();
    let e = EXPEDITE.as_millis();
    let o = offsets(&script, id, t0);
    // up → wait 60 s; down → 20 s; down → 20 s; up → back to 60 s
    assert_eq!(
        &o[..5],
        &[
            j,
            j + 60_000,
            j + 60_000 + e,
            j + 60_000 + 2 * e,
            j + 120_000 + 2 * e
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn short_intervals_are_not_expedited_further() {
    let script = Script::default();
    let id = mon(3);
    script
        .outcomes
        .lock()
        .unwrap()
        .insert(id, VecDeque::from([Outcome::Down, Outcome::Down]));
    let (tx, _rx) = mpsc::channel(100);
    let mut s = Scheduler::new(script.clone(), tx);
    let t0 = Instant::now();
    s.apply(&set(1, vec![assignment(id, 10)]));
    tokio::time::sleep(Duration::from_secs(25)).await;
    let o = offsets(&script, id, t0);
    assert_eq!(o[1] - o[0], 10_000, "min(interval, 20 s)");
}

#[tokio::test(start_paused = true)]
async fn reconciling_assignments() {
    let script = Script::default();
    let (tx, mut rx) = mpsc::channel(1_000);
    let mut s = Scheduler::new(script.clone(), tx);
    let (a, b, c) = (mon(10), mon(11), mon(12));
    let t0 = Instant::now();
    s.apply(&set(1, vec![assignment(a, 60), assignment(b, 60)]));
    tokio::time::sleep(Duration::from_secs(61)).await;
    let a_before = offsets(&script, a, t0);

    // a unchanged (new rev), b removed, c added
    s.apply(&set(2, vec![assignment(a, 60), assignment(c, 60)]));
    assert_eq!(s.monitors(), vec![a, c]);
    tokio::time::sleep(Duration::from_secs(120)).await;
    let a_after = offsets(&script, a, t0);
    assert_eq!(&a_after[..a_before.len()], &a_before[..]);
    for w in a_after.windows(2) {
        assert_eq!(
            w[1] - w[0],
            60_000,
            "an unchanged monitor keeps its rhythm across revisions"
        );
    }
    let b_runs = offsets(&script, b, t0);
    assert!(
        b_runs.iter().all(|o| *o <= 61_000),
        "removed monitor stopped: {b_runs:?}"
    );
    assert!(!offsets(&script, c, t0).is_empty());
    assert!(
        drain(&mut rx)
            .await
            .iter()
            .any(|f| f.monitor_id == a && f.assignment_rev == 2),
        "results report the current rev"
    );

    // a's interval changes: it restarts with the new interval
    s.apply(&set(3, vec![assignment(a, 30)]));
    let t1 = Instant::now();
    tokio::time::sleep(Duration::from_secs(100)).await;
    let o: Vec<u128> = offsets(&script, a, t0)
        .into_iter()
        .filter(|x| *x >= (t1 - t0).as_millis())
        .collect();
    for w in o.windows(2) {
        assert_eq!(w[1] - w[0], 30_000);
    }

    s.shutdown();
    let n = script.calls.lock().unwrap().len();
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(
        script.calls.lock().unwrap().len(),
        n,
        "nothing runs after shutdown"
    );
}

#[test]
fn jitter_is_stable_and_spread() {
    let i = Duration::from_secs(60);
    assert_eq!(jitter(mon(42), i), jitter(mon(42), i));
    let distinct: std::collections::BTreeSet<_> =
        (0..50).map(|n| jitter(mon(n), i).as_secs()).collect();
    assert!(
        distinct.len() > 25,
        "spread over the interval: {}",
        distinct.len()
    );
    let day = Duration::from_secs(86_400);
    assert!(
        (0..50).all(|n| jitter(mon(n), day) < Duration::from_secs(60)),
        "long intervals still start within a minute"
    );
}
