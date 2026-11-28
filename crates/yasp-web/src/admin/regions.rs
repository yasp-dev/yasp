//! Probes as regions: what each probe is called on screens (its location when set), whether
//! it is online, and a note when probes disagree about a monitor ("1 of 3 probes report
//! down: Singapore").

use std::collections::HashMap;

use yasp_db::repo::probes::Probe;
use yasp_model::{MonitorState, ProbeId, ProbeStatus, UnixMs};

/// A probe offline for longer than this drops out of the comparison (as on the overview).
const ONLINE_MS: i64 = 90_000;

pub(crate) struct Region {
    /// The location label, or the probe's name.
    pub(crate) label: String,
    pub(crate) online: bool,
}

/// Every probe's label and whether it reports.
pub(crate) fn regions(probes: &[Probe], now: UnixMs) -> HashMap<ProbeId, Region> {
    probes
        .iter()
        .map(|p| {
            let label = p
                .location
                .clone()
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| p.name.clone());
            let online = p.status == ProbeStatus::Active
                && (p.is_local || p.last_seen_at.is_some_and(|t| now - t <= ONLINE_MS));
            (p.id, Region { label, online })
        })
        .collect()
}

fn list(names: &[String]) -> String {
    if names.len() <= 3 {
        names.join(", ")
    } else {
        format!("{} and {} more", names[..3].join(", "), names.len() - 3)
    }
}

/// A note when two or more online probes watch a monitor and don't all agree with it.
pub(crate) fn disagreement(
    state: MonitorState,
    tracks: &[(ProbeId, MonitorState)],
    regions: &HashMap<ProbeId, Region>,
) -> Option<String> {
    let mut down = Vec::new();
    let mut slow = Vec::new();
    let mut reporting = 0usize;
    for (p, s) in tracks {
        let Some(r) = regions.get(p).filter(|r| r.online) else {
            continue;
        };
        if *s == MonitorState::Unknown {
            continue;
        }
        reporting += 1;
        match s {
            MonitorState::Down => down.push(r.label.clone()),
            MonitorState::Degraded => slow.push(r.label.clone()),
            _ => {}
        }
    }
    if reporting < 2 {
        return None;
    }
    down.sort();
    slow.sort();
    if !down.is_empty() && (down.len() < reporting || state != MonitorState::Down) {
        return Some(format!(
            "{} of {reporting} probes report down: {}",
            down.len(),
            list(&down)
        ));
    }
    if down.is_empty()
        && !slow.is_empty()
        && (slow.len() < reporting || state != MonitorState::Degraded)
    {
        return Some(format!(
            "{} of {reporting} probes report slow: {}",
            slow.len(),
            list(&slow)
        ));
    }
    None
}

/// Each monitor's per-probe states, read once for a whole page.
pub(crate) async fn tracks_by_monitor(
    db: &yasp_db::DatabaseConnection,
) -> yasp_db::Result<HashMap<yasp_model::MonitorId, Vec<(ProbeId, MonitorState)>>> {
    let mut out: HashMap<yasp_model::MonitorId, Vec<(ProbeId, MonitorState)>> = HashMap::new();
    for (m, p, s, _) in yasp_db::repo::state::all_probe_states(db).await? {
        out.entry(m).or_default().push((p, s));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regions3() -> (Vec<ProbeId>, HashMap<ProbeId, Region>) {
        let ids: Vec<ProbeId> = (0..4).map(|_| ProbeId::new()).collect();
        let mut m = HashMap::new();
        for (i, name) in ["Frankfurt", "Singapore", "Virginia"].iter().enumerate() {
            m.insert(
                ids[i],
                Region {
                    label: (*name).into(),
                    online: true,
                },
            );
        }
        m.insert(
            ids[3],
            Region {
                label: "Offline".into(),
                online: false,
            },
        );
        (ids, m)
    }

    #[test]
    fn notes_only_real_disagreement() {
        use MonitorState::{Degraded, Down, Up};
        let (ids, r) = regions3();
        let t = |s: [MonitorState; 4]| ids.iter().copied().zip(s).collect::<Vec<_>>();
        assert_eq!(
            disagreement(Up, &t([Up, Down, Up, Down]), &r).as_deref(),
            Some("1 of 3 probes report down: Singapore")
        );
        assert_eq!(
            disagreement(Down, &t([Down, Down, Down, Up]), &r),
            None,
            "everyone agrees; the offline one doesn't count"
        );
        assert_eq!(
            disagreement(Up, &t([Up, Up, Degraded, Up]), &r).as_deref(),
            Some("1 of 3 probes report slow: Virginia")
        );
        assert_eq!(disagreement(Up, &t([Up, Up, Up, Up]), &r), None);
        let one = vec![(ids[0], Down)];
        assert_eq!(
            disagreement(Down, &one, &r),
            None,
            "a single probe has nothing to compare"
        );
    }
}
