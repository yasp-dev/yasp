//! Component status evaluation (plan §7.4).
//!
//! Precedence, first match wins:
//! 1. an active manual override;
//! 2. the worst status set by unresolved, published incidents;
//! 3. an active maintenance window: `under_maintenance`;
//! 4. the monitors, mapped and combined.
//!
//! Step 4 (`auto_status`) is always computed, so the dashboard can show "monitors say X"
//! next to a manual or incident status.

use yasp_model::{Combine, ComponentStatus, DownAs, MonitorState, StatusSource};

/// One monitor linked to the component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorInput {
    /// The monitor's aggregate state.
    pub state: MonitorState,
    /// What this monitor being down means for the component.
    pub down_as: DownAs,
}

/// Everything that decides a component's status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComponentInputs {
    /// Active (unexpired, uncleared) manual override.
    pub override_status: Option<ComponentStatus>,
    /// Statuses set on this component by unresolved, published incidents. "No change"
    /// entries are left out by the caller.
    pub incident_statuses: Vec<ComponentStatus>,
    /// An in-progress maintenance window covers the component.
    pub in_maintenance: bool,
    /// Linked monitors.
    pub monitors: Vec<MonitorInput>,
    /// How monitors combine.
    pub combine: Combine,
    /// The previous automatic status, kept when no monitor has data.
    pub last_auto: Option<ComponentStatus>,
}

/// The evaluated status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentEval {
    /// Public status.
    pub status: ComponentStatus,
    /// Which rule decided it.
    pub source: StatusSource,
    /// What the monitors alone say.
    pub auto_status: ComponentStatus,
    /// `auto_status` was carried over because every monitor is `unknown`.
    pub auto_stale: bool,
}

/// Evaluates a component.
#[must_use]
pub fn evaluate(inputs: &ComponentInputs) -> ComponentEval {
    let (auto_status, auto_stale) = auto_status(&inputs.monitors, inputs.combine, inputs.last_auto);
    let (status, source) = if let Some(s) = inputs.override_status {
        (s, StatusSource::Override)
    } else if let Some(s) = inputs
        .incident_statuses
        .iter()
        .copied()
        .reduce(ComponentStatus::worst)
    {
        (s, StatusSource::Incident)
    } else if inputs.in_maintenance {
        (ComponentStatus::UnderMaintenance, StatusSource::Maintenance)
    } else {
        (auto_status, StatusSource::Auto)
    };
    ComponentEval {
        status,
        source,
        auto_status,
        auto_stale,
    }
}

/// Step 4 alone: combine the monitors. Returns `(status, stale)`.
///
/// - No monitors at all: `operational`.
/// - Every monitor `unknown`: the previous automatic status (or `operational`), stale.
#[must_use]
pub fn auto_status(
    monitors: &[MonitorInput],
    combine: Combine,
    last_auto: Option<ComponentStatus>,
) -> (ComponentStatus, bool) {
    if monitors.is_empty() {
        return (ComponentStatus::Operational, false);
    }
    let known: Vec<&MonitorInput> = monitors
        .iter()
        .filter(|m| m.state != MonitorState::Unknown)
        .collect();
    if known.is_empty() {
        return (last_auto.unwrap_or(ComponentStatus::Operational), true);
    }
    let mapped = known.iter().map(|m| map(m));
    let status = match combine {
        Combine::Worst => mapped.reduce(ComponentStatus::worst),
        Combine::Best => mapped.min_by_key(|s| s.severity()),
        Combine::Redundant => {
            let down = known
                .iter()
                .filter(|m| m.state == MonitorState::Down)
                .count();
            if down == known.len() {
                Some(ComponentStatus::MajorOutage)
            } else if down > 0 {
                Some(ComponentStatus::PartialOutage)
            } else {
                mapped.reduce(ComponentStatus::worst)
            }
        }
    };
    (status.unwrap_or(ComponentStatus::Operational), false)
}

fn map(m: &MonitorInput) -> ComponentStatus {
    match m.state {
        MonitorState::Up | MonitorState::Unknown => ComponentStatus::Operational,
        MonitorState::Degraded => ComponentStatus::DegradedPerformance,
        MonitorState::Down => m.down_as.status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComponentStatus::*;
    use MonitorState::{Degraded as G, Down as D, Unknown as X, Up as U};

    fn mons(states: &[MonitorState]) -> Vec<MonitorInput> {
        states
            .iter()
            .map(|&state| MonitorInput {
                state,
                down_as: DownAs::MajorOutage,
            })
            .collect()
    }

    #[test]
    fn combine_rules() {
        let cases: &[(Combine, &[MonitorState], ComponentStatus, bool)] = &[
            (Combine::Worst, &[], Operational, false),
            (Combine::Worst, &[U, U], Operational, false),
            (Combine::Worst, &[U, G], DegradedPerformance, false),
            (Combine::Worst, &[U, D], MajorOutage, false),
            (Combine::Worst, &[U, X], Operational, false),
            (Combine::Worst, &[X, X], Operational, true),
            (Combine::Best, &[D, U], Operational, false),
            (Combine::Best, &[D, G], DegradedPerformance, false),
            (Combine::Best, &[D, D], MajorOutage, false),
            (Combine::Redundant, &[D, D], MajorOutage, false),
            (Combine::Redundant, &[D, U], PartialOutage, false),
            (Combine::Redundant, &[D, X], MajorOutage, false),
            (Combine::Redundant, &[G, U], DegradedPerformance, false),
            (Combine::Redundant, &[U, U], Operational, false),
        ];
        for (combine, states, want, stale) in cases {
            assert_eq!(
                auto_status(&mons(states), *combine, None),
                (*want, *stale),
                "{combine:?} {states:?}"
            );
        }
    }

    #[test]
    fn down_as_partial() {
        let m = [MonitorInput {
            state: D,
            down_as: DownAs::PartialOutage,
        }];
        assert_eq!(auto_status(&m, Combine::Worst, None).0, PartialOutage);
    }

    #[test]
    fn all_unknown_keeps_last_auto() {
        assert_eq!(
            auto_status(&mons(&[X]), Combine::Worst, Some(MajorOutage)),
            (MajorOutage, true)
        );
    }

    #[test]
    fn precedence() {
        let base = ComponentInputs {
            monitors: mons(&[D]),
            ..ComponentInputs::default()
        };
        let e = evaluate(&base);
        assert_eq!((e.status, e.source), (MajorOutage, StatusSource::Auto));

        let maint = ComponentInputs {
            in_maintenance: true,
            ..base.clone()
        };
        let e = evaluate(&maint);
        assert_eq!(
            (e.status, e.source),
            (UnderMaintenance, StatusSource::Maintenance)
        );
        assert_eq!(e.auto_status, MajorOutage, "auto status still computed");

        let inc = ComponentInputs {
            incident_statuses: vec![DegradedPerformance, PartialOutage],
            ..maint.clone()
        };
        let e = evaluate(&inc);
        assert_eq!(
            (e.status, e.source),
            (PartialOutage, StatusSource::Incident)
        );

        let ovr = ComponentInputs {
            override_status: Some(Operational),
            ..inc
        };
        let e = evaluate(&ovr);
        assert_eq!((e.status, e.source), (Operational, StatusSource::Override));
        assert_eq!(e.auto_status, MajorOutage);
    }
}
