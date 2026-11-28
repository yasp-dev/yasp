//! Monitor aggregation across probes (plan §7.2 freshness, §7.3 quorum).
//!
//! A probe is *reporting* for a monitor when it is online, its last fresh result is newer
//! than `2 × interval + timeout + 30 s`, and its damped state isn't `unknown`. With `R`
//! reporting probes, `D` of them down and `G` degraded-or-down:
//!
//! | Condition                            | Monitor state                          |
//! |--------------------------------------|----------------------------------------|
//! | disabled or paused                   | `unknown`                              |
//! | `R = 0`                              | `unknown`                              |
//! | `n:k` quorum with `0 < R < k`        | previous state, marked stale           |
//! | `D ≥ required`                       | `down`                                 |
//! | `G ≥ required`                       | `degraded`                             |
//! | otherwise                            | `up`                                   |

use std::collections::BTreeMap;

use yasp_model::{MonitorState, Outcome, ProbeId, Quorum, Schedule, Thresholds, UnixMs};

use crate::damping::ProbeTrack;

/// The settings the engine needs from a monitor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonitorConfig {
    /// Run schedule (interval and timeout drive freshness and lateness).
    pub schedule: Schedule,
    /// Damping thresholds.
    pub thresholds: Thresholds,
    /// Multi-probe agreement rule.
    pub quorum: Quorum,
}

impl MonitorConfig {
    /// A probe whose last fresh result is older than this no longer counts.
    #[must_use]
    pub fn freshness_ms(&self) -> i64 {
        2 * i64::from(self.schedule.interval_s) * 1000
            + i64::from(self.schedule.timeout_ms)
            + 30_000
    }

    /// A result that arrives this long after it started is *late*. It is kept for history
    /// but never drives state, so a probe replaying its offline buffer can't cause phantom
    /// alerts (plan §3.3).
    #[must_use]
    pub fn late_after_ms(&self) -> i64 {
        2 * i64::from(self.schedule.interval_s) * 1000 + 60_000
    }
}

/// One check result as the engine sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    /// Per-probe sequence number. `None` for sources without one.
    pub seq: Option<u64>,
    /// Start time, already corrected to center time.
    pub started_at: UnixMs,
    /// When the center received it.
    pub received_at: UnixMs,
    /// The outcome.
    pub outcome: Outcome,
}

/// What [`Monitor::record`] did with an observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// Applied to the probe's track. Holds `(before, after)` if the probe's view changed.
    Applied(Option<(MonitorState, MonitorState)>),
    /// Seq at or below one already applied.
    Duplicate,
    /// Too old to drive state. Store it for history only.
    Late,
    /// The probe isn't assigned to this monitor.
    Unassigned,
}

/// A change of the monitor's aggregate state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    /// Previous state.
    pub from: MonitorState,
    /// New state.
    pub to: MonitorState,
    /// When it happened.
    pub at: UnixMs,
}

/// How the probes currently see the monitor, for "1 of 3 probes reports down" in the
/// dashboard. Never affects public status beyond the quorum rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Agreement {
    /// Probes assigned.
    pub assigned: usize,
    /// Probes reporting (online, fresh, with a known state).
    pub reporting: usize,
    /// Reporting probes that say down.
    pub down: usize,
    /// Reporting probes that say degraded.
    pub degraded: usize,
}

/// The result of [`Monitor::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// Aggregate state.
    pub state: MonitorState,
    /// When the state was entered.
    pub since: UnixMs,
    /// The state was carried over because too few probes report (`n:k` quorum).
    pub stale: bool,
    /// Probe agreement.
    pub agreement: Agreement,
    /// Set when this evaluation changed the state.
    pub transition: Option<Transition>,
}

/// One monitor's engine state: a track per assigned probe plus the aggregate.
#[derive(Clone, Debug)]
pub struct Monitor {
    config: MonitorConfig,
    enabled: bool,
    tracks: BTreeMap<ProbeId, ProbeTrack>,
    state: MonitorState,
    since: UnixMs,
}

impl Monitor {
    /// A new monitor with no data.
    pub fn new(
        config: MonitorConfig,
        probes: impl IntoIterator<Item = ProbeId>,
        now: UnixMs,
    ) -> Self {
        Self {
            config,
            enabled: true,
            tracks: probes
                .into_iter()
                .map(|p| (p, ProbeTrack::default()))
                .collect(),
            state: MonitorState::Unknown,
            since: now,
        }
    }

    /// Rebuilds a monitor from persisted state at startup.
    #[must_use]
    pub fn restore(
        config: MonitorConfig,
        enabled: bool,
        tracks: BTreeMap<ProbeId, ProbeTrack>,
        state: MonitorState,
        since: UnixMs,
    ) -> Self {
        Self {
            config,
            enabled,
            tracks,
            state,
            since,
        }
    }

    /// Current aggregate state.
    #[must_use]
    pub const fn state(&self) -> MonitorState {
        self.state
    }

    /// When the current state was entered.
    #[must_use]
    pub const fn since(&self) -> UnixMs {
        self.since
    }

    /// Current settings.
    #[must_use]
    pub const fn config(&self) -> &MonitorConfig {
        &self.config
    }

    /// One probe's track.
    #[must_use]
    pub fn track(&self, probe: ProbeId) -> Option<&ProbeTrack> {
        self.tracks.get(&probe)
    }

    /// Every probe track, for persistence.
    pub fn tracks(&self) -> impl Iterator<Item = (ProbeId, &ProbeTrack)> {
        self.tracks.iter().map(|(p, t)| (*p, t))
    }

    /// Applies new settings. States are kept and streaks reset (plan §7.3), so a
    /// half-finished streak under the old thresholds can't trip the new ones.
    pub fn set_config(&mut self, config: MonitorConfig) {
        self.config = config;
        self.tracks.values_mut().for_each(ProbeTrack::reset_streaks);
    }

    /// Changes the assigned probes. Tracks of kept probes survive; new probes start empty.
    pub fn set_probes(&mut self, probes: impl IntoIterator<Item = ProbeId>) {
        let mut next: BTreeMap<_, _> = probes
            .into_iter()
            .map(|p| (p, ProbeTrack::default()))
            .collect();
        for (p, t) in &mut next {
            if let Some(old) = self.tracks.remove(p) {
                *t = old;
            }
        }
        self.tracks = next;
    }

    /// Enables or disables (pauses) the monitor. A disabled monitor evaluates to `unknown`.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Feeds one result from `probe`. Call [`Monitor::evaluate`] afterwards.
    pub fn record(&mut self, probe: ProbeId, obs: Observation) -> Recorded {
        let freshness = self.config.freshness_ms();
        let late_after = self.config.late_after_ms();
        let Some(track) = self.tracks.get_mut(&probe) else {
            return Recorded::Unassigned;
        };
        if let Some(seq) = obs.seq {
            if track.last_seq.is_some_and(|last| seq <= last) {
                return Recorded::Duplicate;
            }
            track.last_seq = Some(seq);
        }
        if obs.received_at - obs.started_at > late_after {
            return Recorded::Late;
        }
        // Inconclusive means "this probe can't tell". It must not keep the probe fresh, or a
        // probe with a broken network would keep voting with its last state. It goes stale
        // and drops out of the quorum instead (plan §7.3).
        if obs.outcome == Outcome::Inconclusive {
            return Recorded::Applied(None);
        }
        let before = track.state;
        let was_fresh = track
            .last_result_at
            .is_some_and(|last| obs.received_at - last <= freshness);
        if !was_fresh {
            track.restart();
        }
        track.last_result_at = Some(
            track
                .last_result_at
                .map_or(obs.started_at, |l| l.max(obs.started_at)),
        );
        track.observe(obs.outcome, &self.config.thresholds);
        let after = track.state;
        Recorded::Applied((before != after).then_some((before, after)))
    }

    /// Recomputes the aggregate state at `now`. `is_online` says whether a probe is
    /// currently online (seen within its liveness window).
    pub fn evaluate(&mut self, now: UnixMs, is_online: impl Fn(ProbeId) -> bool) -> Evaluation {
        let freshness = self.config.freshness_ms();
        let mut a = Agreement {
            assigned: self.tracks.len(),
            ..Agreement::default()
        };
        for (probe, t) in &self.tracks {
            let fresh = t.last_result_at.is_some_and(|l| now - l <= freshness);
            if !fresh || t.state == MonitorState::Unknown || !is_online(*probe) {
                continue;
            }
            a.reporting += 1;
            match t.state {
                MonitorState::Down => a.down += 1,
                MonitorState::Degraded => a.degraded += 1,
                MonitorState::Up | MonitorState::Unknown => {}
            }
        }
        let (next, stale) = if !self.enabled {
            (MonitorState::Unknown, false)
        } else {
            match self.config.quorum.required(a.reporting) {
                None if a.reporting == 0 => (MonitorState::Unknown, false),
                None => (self.state, true),
                Some(req) if a.down >= req => (MonitorState::Down, false),
                Some(req) if a.down + a.degraded >= req => (MonitorState::Degraded, false),
                Some(_) => (MonitorState::Up, false),
            }
        };
        let transition = (next != self.state).then(|| {
            let t = Transition {
                from: self.state,
                to: next,
                at: now,
            };
            self.state = next;
            self.since = now;
            t
        });
        Evaluation {
            state: self.state,
            since: self.since,
            stale,
            agreement: a,
            transition,
        }
    }
}
