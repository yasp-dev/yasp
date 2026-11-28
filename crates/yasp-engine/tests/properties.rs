//! Property tests for the engine invariants in plan §12.

use proptest::prelude::*;
use uuid::Uuid;
use yasp_engine::component::{self, ComponentInputs, MonitorInput};
use yasp_engine::{
    Breakdown, Interval, Monitor, MonitorConfig, Observation, PartialWeight, ProbeTrack,
};
use yasp_model::{
    Combine, ComponentStatus, DownAs, MonitorState, Outcome, ProbeId, Quorum, StatusSource,
    Thresholds,
};

fn outcome() -> impl Strategy<Value = Outcome> {
    prop::sample::select(Outcome::ALL.to_vec())
}
fn monitor_state() -> impl Strategy<Value = MonitorState> {
    prop::sample::select(MonitorState::ALL.to_vec())
}
fn component_status() -> impl Strategy<Value = ComponentStatus> {
    prop::sample::select(ComponentStatus::ALL.to_vec())
}
fn thresholds() -> impl Strategy<Value = Thresholds> {
    (1u16..5, 1u16..5, 1u16..5).prop_map(|(d, u, g)| Thresholds {
        down_after: d,
        up_after: u,
        degraded_after: g,
    })
}

proptest! {
    /// Never down without `down_after` consecutive downs (ignoring inconclusive), never back
    /// from down without `up_after` consecutive non-downs, and inconclusive never changes state.
    #[test]
    fn damping_respects_thresholds(t in thresholds(), outcomes in prop::collection::vec(outcome(), 0..60)) {
        let mut track = ProbeTrack::default();
        let mut decisive: Vec<Outcome> = Vec::new();
        for o in outcomes {
            let before = track.state;
            let changed = track.observe(o, &t);
            if o == Outcome::Inconclusive {
                prop_assert_eq!(changed, None);
                prop_assert_eq!(track.state, before);
                continue;
            }
            decisive.push(o);
            if changed == Some(MonitorState::Down) {
                let n = usize::from(t.down_after);
                prop_assert!(decisive.len() >= n);
                prop_assert!(decisive[decisive.len() - n..].iter().all(|o| *o == Outcome::Down));
            }
            if before == MonitorState::Down && track.state != MonitorState::Down {
                let n = usize::from(t.up_after);
                prop_assert!(decisive.len() >= n);
                prop_assert!(decisive[decisive.len() - n..].iter().all(|o| *o != Outcome::Down));
            }
            prop_assert_eq!(changed.is_some(), track.state != before);
        }
    }

    /// With every probe online and fresh, a monitor is down only if a quorum of its probes
    /// say down, and up only if fewer than a quorum say degraded-or-down.
    #[test]
    fn aggregation_respects_quorum(
        quorum in prop::sample::select(vec![Quorum::Majority, Quorum::Any, Quorum::All, Quorum::AtLeast(2)]),
        rounds in prop::collection::vec(prop::collection::vec(outcome(), 3), 1..30),
    ) {
        let probes: Vec<ProbeId> = (1..=3).map(|i| ProbeId::from(Uuid::from_u128(i))).collect();
        let config = MonitorConfig { quorum, ..MonitorConfig::default() };
        let mut m = Monitor::new(config, probes.clone(), 0);
        for (i, round) in rounds.iter().enumerate() {
            let now = i64::try_from(i).unwrap_or(0) * 60_000;
            for (p, o) in probes.iter().zip(round) {
                m.record(*p, Observation { seq: Some(i as u64 + 1), started_at: now, received_at: now, outcome: *o });
            }
            let e = m.evaluate(now, |_| true);
            let a = e.agreement;
            match (quorum.required(a.reporting), e.state) {
                (Some(req), MonitorState::Down) => prop_assert!(a.down >= req),
                (Some(req), MonitorState::Degraded) => prop_assert!(a.down < req && a.down + a.degraded >= req),
                (Some(req), MonitorState::Up) => prop_assert!(a.down + a.degraded < req),
                (Some(_), MonitorState::Unknown) => prop_assert!(false, "unknown with a quorum available"),
                (None, _) => prop_assert!(a.reporting == 0 || e.stale || e.state == MonitorState::Unknown),
            }
        }
    }

    /// A manual override always wins, whatever else is going on.
    #[test]
    fn override_always_wins(
        ovr in component_status(),
        incidents in prop::collection::vec(component_status(), 0..3),
        in_maintenance in any::<bool>(),
        states in prop::collection::vec(monitor_state(), 0..5),
        combine in prop::sample::select(Combine::ALL.to_vec()),
    ) {
        let inputs = ComponentInputs {
            override_status: Some(ovr),
            incident_statuses: incidents,
            in_maintenance,
            monitors: states.into_iter().map(|state| MonitorInput { state, down_as: DownAs::MajorOutage }).collect(),
            combine,
            last_auto: None,
        };
        let e = component::evaluate(&inputs);
        prop_assert_eq!(e.status, ovr);
        prop_assert_eq!(e.source, StatusSource::Override);
        prop_assert_eq!(e.auto_status, component::auto_status(&inputs.monitors, combine, None).0);
    }

    /// Uptime is within [0, 100 %], and exactly 100 % only without weighted downtime.
    #[test]
    fn uptime_is_bounded(
        op in 0i64..1_000_000_000, deg in 0i64..1_000_000_000, partial in 0i64..1_000_000_000,
        major in 0i64..1_000_000_000, maint in 0i64..1_000_000_000, w in 0u16..=1000,
    ) {
        let b = Breakdown { operational: op, degraded: deg, partial, major, maintenance: maint, no_data: 0 };
        match b.uptime(PartialWeight::permille(w)) {
            None => prop_assert_eq!(op + deg + partial + major, 0),
            Some(u) => {
                prop_assert!(u.hundredths() <= 10_000);
                let downtime = major > 0 || (partial > 0 && w > 0);
                prop_assert_eq!(u.hundredths() == 10_000, !downtime);
            }
        }
    }

    /// Contiguous intervals account for every millisecond of the (elapsed) window.
    #[test]
    fn breakdown_accounts_for_all_time(
        cuts in prop::collection::btree_set(0i64..1_000_000, 0..10),
        statuses in prop::collection::vec(prop::option::of(component_status()), 11),
        from in 0i64..1_000_000, len in 1i64..1_000_000, now in 0i64..2_000_000,
    ) {
        let starts: Vec<i64> = std::iter::once(-1).chain(cuts.into_iter()).collect();
        let intervals: Vec<Interval> = starts.iter().enumerate().map(|(i, &s)| Interval {
            status: statuses[i],
            start: s,
            end: starts.get(i + 1).copied(),
        }).collect();
        let b = Breakdown::of(&intervals, from, from + len, now);
        let total = b.operational + b.degraded + b.partial + b.major + b.maintenance + b.no_data;
        prop_assert_eq!(total, (from + len).min(now).saturating_sub(from).max(0));
    }
}
