//! Runs each assigned monitor on its own schedule (plan §7.1).
//!
//! - The first run waits a stable per-monitor jitter (`hash(monitor_id) mod interval`, at
//!   most a minute), so a probe with many checks, or many probes restarting together, don't
//!   all fire at once, while a new monitor still reports within a minute.
//! - Runs are scheduled from the previous run's start, so timing doesn't drift.
//! - After a `down` result the next run comes after `min(interval, 20 s)` (expedited recheck),
//!   which cuts time-to-detect without making healthy checks noisier.
//! - [`Scheduler::apply`] reconciles with a new assignment set: new monitors start, removed
//!   ones stop, changed ones restart, and unchanged ones keep their timing even if the
//!   revision moved. The network policy and canaries are read fresh for every run.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use yasp_checks::{Context, Policy, RunOutput};
use yasp_model::{MonitorId, Outcome};
use yasp_proto::{Assignment, AssignmentSet};

/// The longest wait before re-checking something that just failed.
pub const EXPEDITE: Duration = Duration::from_secs(20);

/// Executes one run. The real implementation is [`RealChecker`]; tests script outcomes.
pub trait Checker: Send + Sync + 'static {
    /// Runs `assignment` once.
    fn run(&self, assignment: &Assignment, ctx: &Context)
    -> impl Future<Output = RunOutput> + Send;
}

/// Runs checks with [`yasp_checks::run`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RealChecker;

impl Checker for RealChecker {
    fn run(&self, a: &Assignment, ctx: &Context) -> impl Future<Output = RunOutput> + Send {
        yasp_checks::run(&a.check, &a.schedule, ctx)
    }
}

/// A finished run, ready to be numbered, buffered and uploaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finished {
    /// The monitor.
    pub monitor_id: MonitorId,
    /// Assignment revision in force when the run finished.
    pub assignment_rev: u64,
    /// What happened.
    pub output: RunOutput,
}

/// The longest a monitor waits for its first run.
pub const MAX_JITTER: Duration = Duration::from_secs(60);

/// Stable jitter in `[0, min(interval, MAX_JITTER))`, derived from the monitor id (FNV-1a:
/// stable across builds and platforms, unlike std's hasher).
#[must_use]
pub fn jitter(monitor: MonitorId, interval: Duration) -> Duration {
    let interval = interval.min(MAX_JITTER);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in monitor.uuid().as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let ms = u64::try_from(interval.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    Duration::from_millis(h % ms)
}

struct Running {
    assignment: Assignment,
    task: JoinHandle<()>,
}

/// Owns one task per assigned monitor.
pub struct Scheduler<C: Checker> {
    checker: Arc<C>,
    out: mpsc::Sender<Finished>,
    ctx: watch::Sender<Arc<Context>>,
    rev: Arc<AtomicU64>,
    running: HashMap<MonitorId, Running>,
    jitter: bool,
}

impl<C: Checker> std::fmt::Debug for Scheduler<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("running", &self.running.len())
            .field("rev", &self.rev.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl<C: Checker> Scheduler<C> {
    /// A scheduler sending finished runs to `out`. Nothing runs until [`Self::apply`].
    pub fn new(checker: C, out: mpsc::Sender<Finished>) -> Self {
        let (ctx, _) = watch::channel(Arc::new(Context::default()));
        Self {
            checker: Arc::new(checker),
            out,
            ctx,
            rev: Arc::new(AtomicU64::new(0)),
            running: HashMap::new(),
            jitter: true,
        }
    }

    /// Starts new monitors immediately instead of after their jitter (tests, `run --once`).
    #[must_use]
    pub fn without_jitter(mut self) -> Self {
        self.jitter = false;
        self
    }

    /// Reconciles running tasks with `set`.
    pub fn apply(&mut self, set: &AssignmentSet) {
        self.rev.store(set.rev, Ordering::Relaxed);
        self.ctx.send_replace(Arc::new(Context {
            policy: Arc::new(Policy::from(&set.network_policy)),
            canaries: set.canaries.clone(),
        }));
        let wanted: HashMap<MonitorId, &Assignment> =
            set.assignments.iter().map(|a| (a.monitor_id, a)).collect();
        self.running.retain(|id, r| {
            let keep = wanted.get(id).is_some_and(|a| **a == r.assignment);
            if !keep {
                r.task.abort();
            }
            keep
        });
        for (id, a) in wanted {
            if self.running.contains_key(&id) {
                continue;
            }
            let task = tokio::spawn(monitor_loop(
                Arc::clone(&self.checker),
                a.clone(),
                self.ctx.subscribe(),
                Arc::clone(&self.rev),
                self.out.clone(),
                self.jitter,
            ));
            self.running.insert(
                id,
                Running {
                    assignment: a.clone(),
                    task,
                },
            );
        }
        tracing::info!(
            rev = set.rev,
            monitors = self.running.len(),
            "assignments applied"
        );
    }

    /// Monitors currently scheduled.
    #[must_use]
    pub fn monitors(&self) -> Vec<MonitorId> {
        let mut v: Vec<_> = self.running.keys().copied().collect();
        v.sort();
        v
    }

    /// Stops every task.
    pub fn shutdown(&mut self) {
        for (_, r) in self.running.drain() {
            r.task.abort();
        }
    }
}

impl<C: Checker> Drop for Scheduler<C> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn monitor_loop<C: Checker>(
    checker: Arc<C>,
    a: Assignment,
    ctx: watch::Receiver<Arc<Context>>,
    rev: Arc<AtomicU64>,
    out: mpsc::Sender<Finished>,
    with_jitter: bool,
) {
    let interval = Duration::from_secs(u64::from(a.schedule.interval_s.max(1)));
    if with_jitter {
        tokio::time::sleep(jitter(a.monitor_id, interval)).await;
    }
    loop {
        let started = Instant::now();
        let current = ctx.borrow().clone();
        let output = checker.run(&a, &current).await;
        let next = if output.outcome == Outcome::Down {
            interval.min(EXPEDITE)
        } else {
            interval
        };
        let finished = Finished {
            monitor_id: a.monitor_id,
            assignment_rev: rev.load(Ordering::Relaxed),
            output,
        };
        if out.send(finished).await.is_err() {
            return; // the uploader is gone: the probe is shutting down
        }
        tokio::time::sleep_until(started + next).await;
    }
}
