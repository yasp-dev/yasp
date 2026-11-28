//! Scenario runner for `tests/scenarios/*.scn` (format documented at the top of each file).
//! Every scenario runs, and all failures are reported together with file and line.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use uuid::Uuid;
use yasp_engine::{Monitor, MonitorConfig, Observation, Recorded};
use yasp_model::{MonitorState, Outcome, ProbeId, Quorum};

struct Sim {
    monitor: Monitor,
    config: MonitorConfig,
    names: BTreeMap<String, ProbeId>,
    offline: BTreeSet<ProbeId>,
    seqs: BTreeMap<ProbeId, u64>,
    transitions: usize,
    stale: bool,
    reporting: usize,
    recorded: Option<Recorded>,
}

impl Sim {
    fn probe(&mut self, name: &str) -> ProbeId {
        let next = self.names.len() as u128 + 1;
        *self
            .names
            .entry(name.to_owned())
            .or_insert_with(|| ProbeId::from(Uuid::from_u128(next)))
    }

    fn evaluate(&mut self, now: i64) {
        let offline = self.offline.clone();
        let e = self.monitor.evaluate(now, |p| !offline.contains(&p));
        self.transitions += usize::from(e.transition.is_some());
        self.stale = e.stale;
        self.reporting = e.agreement.reporting;
    }
}

fn apply_config(c: &mut MonitorConfig, kvs: &[&str]) -> Result<Vec<String>, String> {
    let mut probes = Vec::new();
    for kv in kvs {
        let (k, v) = kv
            .split_once('=')
            .ok_or(format!("expected k=v, got {kv:?}"))?;
        let num = || v.parse::<u32>().map_err(|e| format!("{k}: {e}"));
        let small = || v.parse::<u16>().map_err(|e| format!("{k}: {e}"));
        match k {
            "probes" => probes = v.split(',').map(str::to_owned).collect(),
            "quorum" => c.quorum = v.parse::<Quorum>().map_err(|e| e.to_string())?,
            "down_after" => c.thresholds.down_after = small()?,
            "up_after" => c.thresholds.up_after = small()?,
            "degraded_after" => c.thresholds.degraded_after = small()?,
            "interval" => c.schedule.interval_s = num()?,
            "timeout" => c.schedule.timeout_ms = num()? * 1000,
            _ => return Err(format!("unknown config key {k:?}")),
        }
    }
    Ok(probes)
}

fn outcome(s: &str) -> Option<Outcome> {
    s.parse().ok()
}

fn run_line(sim: &mut Sim, line: &str) -> Result<(), String> {
    let (cmd, expect) = match line.split_once("=>") {
        Some((c, e)) => (c.trim(), e.trim()),
        None => (line.trim(), ""),
    };
    let mut words = cmd.split_whitespace();
    if words.next() != Some("at") {
        return Err("expected `at <secs> ...`".into());
    }
    let now: i64 = words
        .next()
        .and_then(|t| t.parse::<i64>().ok())
        .ok_or("bad time")?
        * 1000;
    let rest: Vec<&str> = words.collect();
    match rest.as_slice() {
        ["tick"] => {}
        ["disable"] => sim.monitor.set_enabled(false),
        ["enable"] => sim.monitor.set_enabled(true),
        ["offline", ps] | ["online", ps] => {
            for p in ps.split(',') {
                let id = sim.probe(p);
                if rest[0] == "offline" {
                    sim.offline.insert(id);
                } else {
                    sim.offline.remove(&id);
                }
            }
        }
        ["probes", ps] => {
            let ids: Vec<ProbeId> = ps.split(',').map(|p| sim.probe(p)).collect();
            sim.monitor.set_probes(ids);
        }
        ["config", kvs @ ..] => {
            let mut c = sim.config;
            apply_config(&mut c, kvs)?;
            sim.config = c;
            sim.monitor.set_config(c);
        }
        [ps, o, flags @ ..] if outcome(o).is_some() => {
            let o = outcome(o).ok_or("outcome")?;
            let late = flags.contains(&"late");
            let dup = flags.contains(&"dup");
            if let Some(f) = flags.iter().find(|f| !matches!(**f, "late" | "dup")) {
                return Err(format!("unknown flag {f:?}"));
            }
            for p in ps.split(',') {
                let id = sim.probe(p);
                let seq = sim.seqs.entry(id).or_insert(0);
                if !dup {
                    *seq += 1;
                }
                let obs = Observation {
                    seq: Some(*seq),
                    started_at: if late { now - 3_600_000 } else { now },
                    received_at: now,
                    outcome: o,
                };
                sim.recorded = Some(sim.monitor.record(id, obs));
            }
        }
        _ => return Err(format!("unknown command {cmd:?}")),
    }
    sim.evaluate(now);

    let mut errs = String::new();
    for kv in expect.split_whitespace() {
        let (k, want) = kv
            .split_once('=')
            .ok_or(format!("expected k=v, got {kv:?}"))?;
        let got = match k {
            "monitor" => sim.monitor.state().to_string(),
            "stale" => sim.stale.to_string(),
            "reporting" => sim.reporting.to_string(),
            "transitions" => sim.transitions.to_string(),
            "recorded" => match sim.recorded {
                Some(Recorded::Applied(_)) => "applied",
                Some(Recorded::Duplicate) => "duplicate",
                Some(Recorded::Late) => "late",
                Some(Recorded::Unassigned) => "unassigned",
                None => "nothing",
            }
            .to_owned(),
            probe if sim.names.contains_key(probe) => {
                let id = sim.names[probe];
                sim.monitor
                    .track(id)
                    .map_or("unassigned".to_owned(), |t| t.state.to_string())
            }
            _ => return Err(format!("unknown expectation {k:?}")),
        };
        if got != want {
            let _ = write!(errs, " {k}: want {want}, got {got};");
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Runs every scenario in `src` and returns (count, failures).
fn run_file(file: &str, src: &str) -> (usize, Vec<String>) {
    let mut failures = Vec::new();
    let mut count = 0;
    let mut name = String::new();
    let mut sim: Option<Sim> = None;
    let mut failed = false;
    for (i, raw) in src.lines().enumerate() {
        let line = raw.trim();
        let loc = format!("{file}:{} [{name}]", i + 1);
        if line.is_empty() || line.starts_with("# ") || line == "#" {
            continue;
        }
        if let Some(n) = line.strip_prefix("###") {
            name = n.trim().to_owned();
            sim = None;
            failed = false;
            count += 1;
            continue;
        }
        if failed {
            continue; // report only the first failure per scenario
        }
        if let Some(kvs) = line.strip_prefix("config ") {
            let mut config = MonitorConfig::default();
            let kvs: Vec<&str> = kvs.split_whitespace().collect();
            match apply_config(&mut config, &kvs) {
                Ok(probes) => {
                    let mut s = Sim {
                        monitor: Monitor::new(config, [], 0),
                        config,
                        names: BTreeMap::new(),
                        offline: BTreeSet::new(),
                        seqs: BTreeMap::new(),
                        transitions: 0,
                        stale: false,
                        reporting: 0,
                        recorded: None,
                    };
                    let ids: Vec<ProbeId> = probes.iter().map(|p| s.probe(p)).collect();
                    s.monitor.set_probes(ids);
                    sim = Some(s);
                }
                Err(e) => {
                    failures.push(format!("{loc}: {e}"));
                    failed = true;
                }
            }
            continue;
        }
        let Some(s) = sim.as_mut() else {
            failures.push(format!("{loc}: command before `config`"));
            failed = true;
            continue;
        };
        if let Err(e) = run_line(s, line) {
            failures.push(format!("{loc}: `{line}`:{e}"));
            failed = true;
        }
    }
    (count, failures)
}

#[test]
fn monitor_scenarios() {
    let (count, failures) = run_file(
        "tests/scenarios/monitor.scn",
        include_str!("scenarios/monitor.scn"),
    );
    assert!(
        failures.is_empty(),
        "{} failing scenario(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(count >= 20, "only {count} scenarios");
    // Keep the state names used in .scn files in sync with the model.
    assert_eq!(MonitorState::Unknown.to_string(), "unknown");
}

#[test]
fn the_runner_reports_wrong_expectations() {
    let src = "### deliberately wrong\nconfig probes=A\nat 0 A up => monitor=down\n";
    let (count, failures) = run_file("inline", src);
    assert_eq!(count, 1);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].contains("monitor: want down, got up"),
        "{}",
        failures[0]
    );
}
