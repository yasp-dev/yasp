//! Per (monitor, probe) damping (plan §7.2).
//!
//! | From       | To            | Condition                                              |
//! |------------|---------------|--------------------------------------------------------|
//! | any        | down          | `down_after` consecutive `down`                        |
//! | down       | up / degraded | `up_after` consecutive non-down; target = latest       |
//! | up         | degraded      | `degraded_after` consecutive `degraded`                |
//! | degraded   | up            | `up_after` consecutive `up`                            |
//! | unknown    | up / degraded | the first such outcome                                 |
//!
//! `inconclusive` outcomes are skipped: they neither count toward nor reset any streak.

use yasp_model::{MonitorState, Outcome, Thresholds, UnixMs};

/// Consecutive-outcome counters. All four are needed: "non-down" spans both `up` and
/// `degraded`, so a single (outcome, length) streak can't express the recovery rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Streaks {
    /// Consecutive `down`.
    pub down: u16,
    /// Consecutive `up` or `degraded`.
    pub non_down: u16,
    /// Consecutive `up`.
    pub up: u16,
    /// Consecutive `degraded`.
    pub degraded: u16,
}

impl Streaks {
    fn push(&mut self, outcome: Outcome) {
        let inc = |n: u16| n.saturating_add(1);
        match outcome {
            Outcome::Down => {
                *self = Self {
                    down: inc(self.down),
                    ..Self::default()
                };
            }
            Outcome::Up => {
                *self = Self {
                    up: inc(self.up),
                    non_down: inc(self.non_down),
                    ..Self::default()
                };
            }
            Outcome::Degraded => {
                *self = Self {
                    degraded: inc(self.degraded),
                    non_down: inc(self.non_down),
                    ..Self::default()
                };
            }
            Outcome::Inconclusive => {}
        }
    }
}

/// One probe's damped view of one monitor. Persisted in `monitor_probe_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeTrack {
    /// Damped state.
    pub state: MonitorState,
    /// Streak counters.
    pub streaks: Streaks,
    /// Highest seq applied; results at or below it are duplicates.
    pub last_seq: Option<u64>,
    /// Center-corrected start time of the last fresh (non-late) result.
    pub last_result_at: Option<UnixMs>,
}

impl ProbeTrack {
    /// Applies one outcome and returns the new state if it changed.
    pub fn observe(&mut self, outcome: Outcome, t: &Thresholds) -> Option<MonitorState> {
        if outcome == Outcome::Inconclusive {
            return None;
        }
        self.streaks.push(outcome);
        let s = self.streaks;
        let next = match (self.state, outcome) {
            (from, Outcome::Down) if from != MonitorState::Down => {
                if s.down >= t.down_after {
                    MonitorState::Down
                } else {
                    from
                }
            }
            (MonitorState::Unknown, Outcome::Up) => MonitorState::Up,
            (MonitorState::Unknown, Outcome::Degraded) => MonitorState::Degraded,
            (MonitorState::Down, o) if o != Outcome::Down && s.non_down >= t.up_after => {
                if o == Outcome::Up {
                    MonitorState::Up
                } else {
                    MonitorState::Degraded
                }
            }
            (MonitorState::Up, Outcome::Degraded) if s.degraded >= t.degraded_after => {
                MonitorState::Degraded
            }
            (MonitorState::Degraded, Outcome::Up) if s.up >= t.up_after => MonitorState::Up,
            (from, _) => from,
        };
        if next == self.state {
            None
        } else {
            self.state = next;
            Some(next)
        }
    }

    /// Forgets streaks but keeps the state (config changes, plan §7.3).
    pub fn reset_streaks(&mut self) {
        self.streaks = Streaks::default();
    }

    /// Forgets state and streaks, as if the probe had never reported. Used when a probe's
    /// data went stale: old evidence shouldn't decide its first new state.
    pub fn restart(&mut self) {
        self.state = MonitorState::Unknown;
        self.streaks = Streaks::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::{Degraded as G, Down as D, Inconclusive as I, Up as U};

    fn run(outcomes: &[Outcome]) -> MonitorState {
        let mut t = ProbeTrack::default();
        for &o in outcomes {
            t.observe(o, &Thresholds::default());
        }
        t.state
    }

    #[test]
    fn table() {
        use MonitorState::*;
        let cases: &[(&[Outcome], MonitorState)] = &[
            (&[], Unknown),
            (&[U], Up),
            (&[G], Degraded),
            (&[D], Unknown),
            (&[D, D], Down),
            (&[U, D], Up),
            (&[U, D, D], Down),
            (&[U, D, U, D, U, D], Up),
            (&[U, D, I, D], Down),
            (&[U, D, D, U], Down),
            (&[U, D, D, U, U], Up),
            (&[U, D, D, U, G], Degraded),
            (&[U, D, D, U, I, G], Degraded),
            (&[U, G, G], Up),
            (&[U, G, G, G], Degraded),
            (&[U, G, U, G, G], Up),
            (&[U, G, G, G, U], Degraded),
            (&[U, G, G, G, U, U], Up),
            (&[U, G, G, G, D, D], Down),
            (&[I, I, I], Unknown),
        ];
        for (outcomes, want) in cases {
            assert_eq!(run(outcomes), *want, "{outcomes:?}");
        }
    }
}
