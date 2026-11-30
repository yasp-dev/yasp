//! The engine actor: applies stored check results to the pure state engine
//! and persists what changed. It runs only on the leader.
//!
//! Input is the `check_results` table itself, read past a persisted cursor. Every instance
//! (and the local probe) only needs to store results. The engine catches up after a restart
//! and never loses an input. Each step commits tracks, monitor transitions, component status,
//! interval rows, outbox events and the cursor in one transaction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use yasp_db::repo::{components, events, meta, monitors, probes, results, state};
use yasp_db::{DatabaseConnection, Result};
use yasp_engine::component::{self, ComponentInputs, MonitorInput};
use yasp_engine::{Monitor, MonitorConfig, Observation, Recorded, Transition};
use yasp_model::{ComponentId, MonitorId, MonitorKind, MonitorState, ProbeId, ProbeStatus, UnixMs};

const CURSOR: &str = "engine.cursor";
/// Ids the cursor skipped, waiting to see if their rows show up (JSON: id → first missed ms).
const GAPS: &str = "engine.cursor_gaps";
/// How long a skipped id is watched. On Postgres, a transaction that took a lower id can
/// commit after one with a higher id; rolled-back transactions leave ids that never appear.
const GAP_WATCH_MS: i64 = 60_000;
/// At most this many skipped ids are watched (a sequence jump shouldn't grow it without end).
const MAX_GAPS: usize = 10_000;
/// Results read per step.
const BATCH: u64 = 2_000;

/// Engine timing.
#[derive(Clone, Copy, Debug)]
pub struct EngineOptions {
    /// How often to step.
    pub tick: Duration,
    /// How often to reload monitor and component configuration.
    pub reload_every: Duration,
    /// After startup, monitors without new data aren't evaluated for this long.
    pub grace_ms: i64,
    /// A probe unseen for this long is offline.
    pub probe_offline_after_ms: i64,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(1),
            reload_every: Duration::from_secs(10),
            grace_ms: 120_000,
            probe_offline_after_ms: 90_000,
        }
    }
}

struct Entry {
    monitor: Monitor,
    updated_at: UnixMs,
    slug: String,
    name: String,
    heartbeat: Option<Heartbeat>,
}

/// Ping bookkeeping for a heartbeat monitor.
#[derive(Clone, Copy, Debug)]
struct Heartbeat {
    period_ms: i64,
    grace_ms: i64,
    last_ping: UnixMs,
    last_miss: Option<UnixMs>,
}

impl Heartbeat {
    fn of(m: &monitors::Monitor, last_ping: UnixMs) -> Self {
        Self {
            period_ms: i64::from(m.def.schedule.interval_s) * 1000,
            grace_ms: i64::from(m.def.heartbeat_grace_s.unwrap_or(60)) * 1000,
            last_ping,
            last_miss: None,
        }
    }

    /// When the next missed window is due: period + grace after the last ping, then every
    /// period after the last recorded miss.
    fn deadline(&self) -> UnixMs {
        match self.last_miss {
            Some(m) if m >= self.last_ping => m + self.period_ms,
            _ => self.last_ping + self.period_ms + self.grace_ms,
        }
    }
}

/// The pseudo-probe heartbeat results are attributed to.
pub const HEARTBEAT_PROBE: ProbeId = ProbeId(uuid::Uuid::nil());

/// Message on engine-generated "missed heartbeat" rows (they're told apart from pings by it).
const MISSED: &str = "no ping within the expected period";

/// The loaded engine.
pub struct Engine {
    opts: EngineOptions,
    entries: HashMap<MonitorId, Entry>,
    cursor: i64,
    /// Ids below the cursor whose rows haven't appeared yet, and when they were first missed.
    gaps: BTreeMap<i64, UnixMs>,
    started_at: UnixMs,
    reported_since_start: HashSet<MonitorId>,
    last_reload: UnixMs,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("monitors", &self.entries.len())
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

/// What one step did (for logs and tests).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StepReport {
    /// Results consumed.
    pub results: usize,
    /// Monitor transitions persisted.
    pub transitions: Vec<(MonitorId, Transition)>,
    /// Components whose public status changed.
    pub component_changes: usize,
}

fn config_of(m: &monitors::Monitor) -> MonitorConfig {
    let mut c = MonitorConfig {
        schedule: m.def.schedule,
        thresholds: m.def.thresholds,
        quorum: if m.def.kind.is_push() {
            yasp_model::Quorum::Any
        } else {
            m.def.quorum
        },
    };
    // alerts arrive only when something changes, so their last result never goes stale
    if m.def.kind == MonitorKind::Alerts {
        c.schedule.interval_s = u32::MAX;
    }
    c
}

fn active(m: &monitors::Monitor, now: UnixMs) -> bool {
    m.def.enabled && m.def.paused_until.is_none_or(|p| p <= now)
}

impl Engine {
    /// Loads every monitor's persisted state. On the very first start the cursor begins at
    /// the newest stored result, so history from before the engine existed isn't replayed.
    ///
    /// # Errors
    /// Database errors.
    pub async fn load(db: &DatabaseConnection, opts: EngineOptions, now: UnixMs) -> Result<Self> {
        let cursor = match meta::get(db, CURSOR).await?.and_then(|c| c.parse().ok()) {
            Some(c) => c,
            None => results::max_id(db).await?,
        };
        let gaps = meta::get(db, GAPS)
            .await?
            .and_then(|g| serde_json::from_str(&g).ok())
            .unwrap_or_default();
        let mut engine = Self {
            opts,
            entries: HashMap::new(),
            cursor,
            gaps,
            started_at: now,
            reported_since_start: HashSet::new(),
            last_reload: now,
        };
        for m in monitors::list(db).await? {
            engine.add(db, &m, now).await?;
        }
        Ok(engine)
    }

    async fn add(
        &mut self,
        db: &DatabaseConnection,
        m: &monitors::Monitor,
        now: UnixMs,
    ) -> Result<()> {
        let is_hb = m.def.kind == MonitorKind::Heartbeat;
        let probes_assigned = if m.def.kind.is_push() {
            vec![HEARTBEAT_PROBE]
        } else {
            monitors::probes_of(db, m.id).await?
        };
        let mut tracks = state::load_tracks(db, m.id).await?;
        tracks.retain(|p, _| probes_assigned.contains(p));
        for p in &probes_assigned {
            tracks.entry(*p).or_default();
        }
        let (st, since) = state::load_monitor_state(db, m.id)
            .await?
            .unwrap_or((MonitorState::Unknown, now));
        let heartbeat = if is_hb {
            let last = results::latest(db, m.id, 20)
                .await?
                .into_iter()
                .find(|r| r.result.message.as_deref() != Some(MISSED))
                .map_or(m.created_at, |r| r.result.started_at);
            Some(Heartbeat::of(m, last))
        } else {
            None
        };
        self.entries.insert(
            m.id,
            Entry {
                monitor: Monitor::restore(config_of(m), active(m, now), tracks, st, since),
                updated_at: m.updated_at,
                slug: m.def.slug.clone(),
                name: m.def.name.clone(),
                heartbeat,
            },
        );
        Ok(())
    }

    /// Picks up created, edited, re-assigned and deleted monitors.
    async fn reload(&mut self, db: &DatabaseConnection, now: UnixMs) -> Result<()> {
        let current = monitors::list(db).await?;
        let ids: HashSet<MonitorId> = current.iter().map(|m| m.id).collect();
        self.entries.retain(|id, _| ids.contains(id));
        for m in &current {
            match self.entries.get_mut(&m.id) {
                None => self.add(db, m, now).await?,
                Some(e) => {
                    if e.updated_at != m.updated_at {
                        if let Some(hb) = &mut e.heartbeat {
                            let fresh = Heartbeat::of(m, hb.last_ping);
                            hb.period_ms = fresh.period_ms;
                            hb.grace_ms = fresh.grace_ms;
                        }
                        e.monitor.set_config(config_of(m));
                        e.updated_at = m.updated_at;
                        e.slug.clone_from(&m.def.slug);
                        e.name.clone_from(&m.def.name);
                    }
                    e.monitor.set_enabled(active(m, now));
                    if m.def.kind.is_push() {
                        continue;
                    }
                    let assigned = monitors::probes_of(db, m.id).await?;
                    let mut have: Vec<ProbeId> = e.monitor.tracks().map(|(p, _)| p).collect();
                    have.sort();
                    if have != assigned {
                        e.monitor.set_probes(assigned);
                    }
                }
            }
        }
        self.last_reload = now;
        Ok(())
    }

    /// One step at `now`: consume new results, evaluate, persist.
    ///
    /// # Errors
    /// Database errors (the transaction is rolled back and the step retried next tick).
    pub async fn step(&mut self, db: &DatabaseConnection, now: UnixMs) -> Result<StepReport> {
        let mut report = StepReport::default();
        let reloading = now - self.last_reload
            >= i64::try_from(self.opts.reload_every.as_millis()).unwrap_or(i64::MAX);
        if reloading {
            self.reload(db, now).await?;
            self.announce_recurring(db, now).await?;
            self.advance_maintenance(db, now).await?;
        }

        let fresh = results::after(db, self.cursor, BATCH).await?;
        // rows that committed late, after the cursor passed their id, come first; anything
        // the engine already applied is dropped again by its per-probe sequence number
        let gap_ids: Vec<i64> = self.gaps.keys().copied().collect();
        let mut batch = results::by_ids(db, &gap_ids).await?;
        let mut gaps = self.gaps.clone();
        for r in &batch {
            gaps.remove(&r.id);
        }
        gaps.retain(|_, first| now - *first < GAP_WATCH_MS);
        let mut prev = self.cursor;
        for r in &fresh {
            for missing in (prev + 1)..r.id {
                if gaps.len() >= MAX_GAPS {
                    break;
                }
                gaps.entry(missing).or_insert(now);
            }
            prev = prev.max(r.id);
        }
        batch.extend(fresh);
        // A result for a monitor we haven't loaded means it was just created or re-assigned:
        // reload now rather than skipping (and losing) its first results.
        let unknown = batch
            .iter()
            .any(|r| match self.entries.get(&r.result.monitor_id) {
                None => true,
                Some(e) => {
                    e.heartbeat.is_none()
                        && r.result
                            .probe_id
                            .is_some_and(|p| e.monitor.track(p).is_none())
                }
            });
        let reloading = if unknown && !reloading {
            self.reload(db, now).await?;
            true
        } else {
            reloading
        };
        let mut dirty: BTreeSet<(MonitorId, ProbeId)> = BTreeSet::new();
        let mut new_cursor = self.cursor;
        for r in &batch {
            new_cursor = new_cursor.max(r.id);
            let res = &r.result;
            if res.late {
                continue;
            }
            let Some(e) = self.entries.get_mut(&res.monitor_id) else {
                continue;
            };
            let probe = match (res.probe_id, &mut e.heartbeat) {
                (Some(p), None) => p,
                (None, Some(hb)) => {
                    if res.message.as_deref() != Some(MISSED) {
                        hb.last_ping = hb.last_ping.max(res.started_at);
                    }
                    HEARTBEAT_PROBE
                }
                // an alert receiver's results
                (None, None) if e.monitor.track(HEARTBEAT_PROBE).is_some() => HEARTBEAT_PROBE,
                _ => continue,
            };
            let obs = Observation {
                seq: res.seq,
                started_at: res.started_at,
                received_at: res.received_at,
                outcome: res.outcome,
            };
            if matches!(e.monitor.record(probe, obs), Recorded::Applied(_)) {
                dirty.insert((res.monitor_id, probe));
                self.reported_since_start.insert(res.monitor_id);
            }
        }
        report.results = batch.len();

        // Missed heartbeat windows become "down" rows, consumed next step like any result.
        // Nothing counts as missed until one period (at least the grace) after startup: pings
        // sent while the center was down were lost.
        let mut misses = Vec::new();
        for (id, e) in &mut self.entries {
            let Some(hb) = &mut e.heartbeat else { continue };
            let settled = now >= self.started_at + hb.period_ms.max(self.opts.grace_ms);
            if settled && now >= hb.deadline() {
                hb.last_miss = Some(now);
                misses.push(results::NewResult {
                    monitor_id: *id,
                    probe_id: None,
                    seq: None,
                    started_at: now,
                    received_at: now,
                    duration_ms: 0,
                    outcome: yasp_model::Outcome::Down,
                    error_kind: Some(yasp_model::ErrorKind::Timeout),
                    message: Some(MISSED.to_owned()),
                    http_status: None,
                    cert_expires_at: None,
                    late: false,
                });
            }
        }
        if !misses.is_empty() {
            results::insert_batch(db, &misses).await?;
        }

        let offline_after = self.opts.probe_offline_after_ms;
        let all_probes = probes::list(db).await?;
        // where each probe is, for alerts that say which regions see a problem
        let regions: HashMap<ProbeId, String> = all_probes
            .iter()
            .map(|p| {
                (
                    p.id,
                    p.location
                        .clone()
                        .filter(|l| !l.trim().is_empty())
                        .unwrap_or_else(|| p.name.clone()),
                )
            })
            .collect();
        let online: HashSet<ProbeId> = all_probes
            .into_iter()
            .filter(|p| {
                p.status == ProbeStatus::Active
                    && (p.is_local || p.last_seen_at.is_some_and(|t| now - t <= offline_after))
            })
            .map(|p| p.id)
            .collect();
        let in_grace = now - self.started_at < self.opts.grace_ms;
        for (id, e) in &mut self.entries {
            if in_grace && !self.reported_since_start.contains(id) {
                continue;
            }
            if let Some(t) = e
                .monitor
                .evaluate(now, |p| p == HEARTBEAT_PROBE || online.contains(&p))
                .transition
            {
                report.transitions.push((*id, t));
            }
        }

        if dirty.is_empty()
            && report.transitions.is_empty()
            && new_cursor == self.cursor
            && gaps == self.gaps
            && !reloading
        {
            return Ok(report);
        }
        let txn = yasp_db::migrate::begin_write(db).await?;
        for (m, p) in &dirty {
            if let Some(track) = self.entries.get(m).and_then(|e| e.monitor.track(*p)) {
                state::save_track(&txn, *m, *p, track, now).await?;
            }
        }
        let mut affected: BTreeSet<ComponentId> = BTreeSet::new();
        for (id, t) in &report.transitions {
            state::record_monitor_transition(&txn, *id, t).await?;
            if let (Some(kind), Some(e)) = (event_kind(t), self.entries.get(id)) {
                // a down period is an episode people can acknowledge
                let episode = match kind {
                    "monitor.down" => Some(yasp_db::repo::alerts::open(&txn, *id, now).await?),
                    "monitor.recovered" => yasp_db::repo::alerts::resolve(&txn, *id, now).await?,
                    _ => None,
                };
                // which probes (regions) agree, e.g. "down from 2 of 3: Singapore, Mumbai"
                let mut down = Vec::new();
                let mut degraded = Vec::new();
                let mut reporting = 0usize;
                for (p, track) in e.monitor.tracks() {
                    if p == HEARTBEAT_PROBE || !online.contains(&p) {
                        continue;
                    }
                    reporting += 1;
                    let name = regions.get(&p).cloned().unwrap_or_else(|| p.to_string());
                    match track.state {
                        MonitorState::Down => down.push(name),
                        MonitorState::Degraded => degraded.push(name),
                        _ => {}
                    }
                }
                events::append(
                    &txn,
                    events::NewEvent {
                        kind: kind.into(),
                        payload: serde_json::json!({
                            "monitor_id": id, "slug": e.slug, "name": e.name,
                            "from": t.from, "to": t.to, "at": t.at,
                            "episode_id": episode,
                            "probes": { "reporting": reporting, "down": down, "degraded": degraded },
                        }),
                        incident_id: None,
                        monitor_id: Some(*id),
                        notify_subscribers: false,
                    },
                    now,
                )
                .await?;
            }
            affected.extend(components::of_monitor(&txn, *id).await?);
        }
        if reloading {
            // Overrides expire and maintenance windows start without monitor input.
            affected.extend(components::list(&txn).await?.into_iter().map(|c| c.id));
        }
        let mut auto = Vec::new();
        for c in affected {
            if let Some(ch) = self.evaluate_component(&txn, c, now).await? {
                if ch.changed {
                    report.component_changes += 1;
                }
                auto.push(ch);
            }
        }
        self.auto_incidents(&txn, &auto, reloading, now).await?;
        meta::set(&txn, CURSOR, &new_cursor.to_string()).await?;
        if gaps != self.gaps {
            // a map of integers always serialises
            let json = serde_json::to_string(&gaps).unwrap_or_else(|_| "{}".into());
            meta::set(&txn, GAPS, &json).await?;
        }
        txn.commit().await?;
        self.cursor = new_cursor;
        self.gaps = gaps;
        for (id, t) in &report.transitions {
            tracing::info!(monitor = %id, from = %t.from, to = %t.to, "monitor state changed");
        }
        Ok(report)
    }

    async fn evaluate_component<C: yasp_db::repo::Db>(
        &self,
        db: &C,
        id: ComponentId,
        now: UnixMs,
    ) -> Result<Option<AutoChange>> {
        let Some(c) = components::get(db, id).await? else {
            return Ok(None);
        };
        let monitors = components::monitors_of(db, id)
            .await?
            .into_iter()
            .map(|(m, down_as)| MonitorInput {
                state: self
                    .entries
                    .get(&m)
                    .map_or(MonitorState::Unknown, |e| e.monitor.state()),
                down_as,
            })
            .collect();
        let ctx = components::context(db, id, now).await?;
        let previous = state::load_component_status(db, id)
            .await?
            .map(|s| s.auto_status);
        let eval = component::evaluate(&ComponentInputs {
            override_status: ctx.override_status,
            incident_statuses: ctx.incident_statuses,
            in_maintenance: ctx.in_maintenance,
            monitors,
            combine: c.def.combine,
            last_auto: previous,
        });
        let changed = state::record_component_status(db, id, &eval, now).await?;
        Ok(Some(AutoChange {
            component: id,
            name: c.def.name,
            mode: c.def.auto_incident,
            was_outage: previous.is_some_and(is_outage),
            now_outage: is_outage(eval.auto_status),
            quiet: ctx.in_maintenance || ctx.override_status.is_some(),
            changed,
        }))
    }

    /// Auto-incidents. Outages the monitors detect open an incident (a draft or
    /// published, per component), grouped with any other auto-incident opened in the last
    /// ten minutes; a component failing again within 30 minutes of an auto-resolve reopens
    /// that incident. Once every affected component has been operational for two minutes,
    /// an untouched auto-incident resolves itself (an untouched draft is simply deleted).
    /// Anything a person has edited is left to people.
    async fn auto_incidents<C: yasp_db::repo::Db>(
        &self,
        db: &C,
        changes: &[AutoChange],
        sweep: bool,
        now: UnixMs,
    ) -> Result<()> {
        use yasp_db::repo::incidents::{self, NewIncident, NewUpdate, Source};
        use yasp_model::{AutoIncident, ComponentStatus, Impact, IncidentStatus};
        for ch in changes {
            if ch.mode == AutoIncident::Off || ch.quiet || ch.was_outage || !ch.now_outage {
                continue;
            }
            if let Some(i) =
                incidents::resolved_auto_since(db, ch.component, now - REOPEN_MS).await?
                && !i.human_edited
            {
                let body = format!(
                    "{} is having problems again. We're looking into it.",
                    ch.name
                );
                incidents::reopen(db, i.id, &body, i.published_at.is_some(), now).await?;
                tracing::info!(incident = %i.id, component = %ch.component, "auto-incident reopened");
                audit_system(
                    db,
                    "incident.auto-reopen",
                    i.id,
                    serde_json::json!({ "component": ch.name }),
                    now,
                )
                .await?;
                continue;
            }
            let open = incidents::open_auto(db).await?;
            if let Some(i) = open.iter().find(|i| now - i.created_at <= GROUP_MS) {
                if !i.components.iter().any(|(c, _)| *c == ch.component) {
                    incidents::attach(db, i.id, ch.component, now).await?;
                    tracing::info!(incident = %i.id, component = %ch.component, "component added to auto-incident");
                    audit_system(
                        db,
                        "incident.auto-group",
                        i.id,
                        serde_json::json!({ "component": ch.name }),
                        now,
                    )
                    .await?;
                }
                continue;
            }
            if open
                .iter()
                .any(|i| i.components.iter().any(|(c, _)| *c == ch.component))
            {
                continue;
            }
            let major = matches!(
                state::load_component_status(db, ch.component)
                    .await?
                    .map(|s| s.auto_status),
                Some(ComponentStatus::MajorOutage)
            );
            let publish = ch.mode == AutoIncident::Publish;
            let inc = incidents::create_incident(
                db,
                NewIncident {
                    title: if major { format!("{} outage", ch.name) } else { format!("{} partially unavailable", ch.name) },
                    impact: if major { Impact::Major } else { Impact::Minor },
                    status: IncidentStatus::Investigating,
                    body_md: format!(
                        "Our monitoring detected a problem with {}. We're investigating and will post updates here.",
                        ch.name
                    ),
                    components: vec![(ch.component, None)],
                    publish,
                    notify: publish,
                    started_at: Some(now),
                    created_by: None,
                    source: Source::Auto,
                },
                now,
            )
            .await?;
            tracing::info!(incident = %inc.id, component = %ch.component, published = publish, "auto-incident opened");
            audit_system(
                db,
                "incident.auto-open",
                inc.id,
                serde_json::json!({ "component": ch.name, "published": publish }),
                now,
            )
            .await?;
        }
        if !sweep && !changes.iter().any(|c| c.changed) {
            return Ok(());
        }
        for i in incidents::open_auto(db).await? {
            let mut names = Vec::new();
            let mut healthy = !i.components.is_empty();
            for (c, _) in &i.components {
                let st = state::load_component_status(db, *c).await?;
                let ok = st.is_some_and(|s| {
                    s.status == ComponentStatus::Operational && now - s.since >= SETTLE_MS
                });
                healthy &= ok;
                if let Some(comp) = components::get(db, *c).await? {
                    names.push(comp.def.name);
                }
            }
            if !healthy {
                continue;
            }
            if i.published_at.is_none() {
                incidents::delete_draft(db, i.id).await?;
                tracing::info!(incident = %i.id, "auto-incident draft dropped: recovered before anyone published it");
                audit_system(
                    db,
                    "incident.auto-drop",
                    i.id,
                    serde_json::json!({ "title": i.title }),
                    now,
                )
                .await?;
                continue;
            }
            let who = match names.len() {
                0 => "Everything".to_owned(),
                1 => names.remove(0),
                _ => {
                    let last = names.pop().unwrap_or_default();
                    format!("{} and {last}", names.join(", "))
                }
            };
            let verb = if i.components.len() == 1 { "is" } else { "are" };
            incidents::add_update(
                db,
                i.id,
                NewUpdate {
                    status: IncidentStatus::Resolved.as_str().to_owned(),
                    body_md: format!("{who} {verb} working normally again. We'll keep monitoring."),
                    components: vec![],
                    notify: true,
                    created_by: None,
                },
                now,
            )
            .await?;
            tracing::info!(incident = %i.id, "auto-incident resolved");
            audit_system(
                db,
                "incident.auto-resolve",
                i.id,
                serde_json::json!({}),
                now,
            )
            .await?;
        }
        Ok(())
    }

    /// Announces the next windows of recurring maintenance schedules, each as an ordinary
    /// scheduled maintenance, once it is within the schedule's lead time. A window is claimed
    /// before it is created, so it is created once.
    async fn announce_recurring(&self, db: &DatabaseConnection, now: UnixMs) -> Result<()> {
        use yasp_db::repo::incidents::{self, NewMaintenance};
        use yasp_db::repo::schedules;
        for (s, w) in schedules::due(db, now).await? {
            if !schedules::claim(db, s.id, w.start).await? {
                continue;
            }
            let created = incidents::schedule_maintenance(
                db,
                NewMaintenance {
                    title: s.def.title.clone(),
                    body_md: s.def.message.clone().unwrap_or_default(),
                    scheduled_start: w.start,
                    scheduled_end: w.end,
                    components: s.def.components.clone(),
                    auto_start: true,
                    auto_complete: true,
                    notify: s.def.notify,
                    created_by: None,
                },
                now,
            )
            .await;
            match created {
                Ok(m) => {
                    schedules::link(db, s.id, w.start, m.id.uuid()).await?;
                    tracing::info!(schedule = %s.id, maintenance = %m.id, starts_at = w.start, "recurring maintenance announced");
                }
                Err(e) => {
                    tracing::warn!(schedule = %s.id, error = %e, "announcing recurring maintenance failed")
                }
            }
        }
        Ok(())
    }

    /// Starts and completes maintenance windows on schedule. Each change posts
    /// a short update, which emits `maintenance.started` / `maintenance.completed`.
    async fn advance_maintenance(&self, db: &DatabaseConnection, now: UnixMs) -> Result<()> {
        use yasp_db::repo::incidents::{self, NewUpdate};
        use yasp_model::MaintenanceStatus;
        for (mw, next) in incidents::maintenance_due(db, now).await? {
            let body = match next {
                MaintenanceStatus::InProgress => "Scheduled maintenance is in progress.",
                _ => "Scheduled maintenance has been completed.",
            };
            let update = NewUpdate {
                status: next.as_str().to_owned(),
                body_md: body.to_owned(),
                components: vec![],
                notify: true,
                created_by: None,
            };
            match incidents::add_update(db, mw.id, update, now).await {
                Ok(_) => {
                    tracing::info!(maintenance = %mw.id, status = %next, "maintenance advanced on schedule")
                }
                Err(e) => {
                    tracing::warn!(maintenance = %mw.id, error = %e, "advancing maintenance failed")
                }
            }
        }
        Ok(())
    }

    /// Current state of a monitor (tests, dashboard).
    #[must_use]
    pub fn monitor_state(&self, id: MonitorId) -> Option<MonitorState> {
        self.entries.get(&id).map(|e| e.monitor.state())
    }
}

/// Records an automatic action in the audit log.
async fn audit_system<C: yasp_db::repo::Db>(
    db: &C,
    action: &str,
    incident: yasp_model::IncidentId,
    detail: serde_json::Value,
    now: UnixMs,
) -> Result<()> {
    yasp_db::repo::audit::record(
        db,
        yasp_db::repo::audit::NewEntry {
            actor_kind: yasp_db::repo::audit::ActorKind::System,
            actor_id: None,
            action: action.into(),
            entity_type: "incident".into(),
            entity_id: Some(incident.to_string()),
            detail: Some(detail),
            ip: None,
        },
        now,
    )
    .await?;
    Ok(())
}

/// Auto-incidents group outages that start within this long of the first.
const GROUP_MS: i64 = 10 * 60_000;
/// A component failing again this soon after an auto-resolve reopens the incident.
const REOPEN_MS: i64 = 30 * 60_000;
/// Components must be operational this long before an auto-incident resolves.
const SETTLE_MS: i64 = 2 * 60_000;

fn is_outage(s: yasp_model::ComponentStatus) -> bool {
    matches!(
        s,
        yasp_model::ComponentStatus::PartialOutage | yasp_model::ComponentStatus::MajorOutage
    )
}

/// What one component evaluation means for auto-incidents.
#[derive(Debug)]
struct AutoChange {
    component: ComponentId,
    name: String,
    mode: yasp_model::AutoIncident,
    /// The monitors said partial or major outage before…
    was_outage: bool,
    /// …and say so now.
    now_outage: bool,
    /// Under maintenance or set by hand: no auto-incident.
    quiet: bool,
    /// The public status changed.
    changed: bool,
}

/// The operator event a transition raises. Transitions to or from `unknown` raise none:
/// "no data" isn't an outage, and alerting on it would page on every restart.
fn event_kind(t: &Transition) -> Option<&'static str> {
    use MonitorState::{Degraded, Down, Up};
    match (t.from, t.to) {
        (_, Down) => Some("monitor.down"),
        (Down, Up | Degraded) => Some("monitor.recovered"),
        (Up, Degraded) => Some("monitor.degraded"),
        _ => None,
    }
}

/// Runs the engine whenever this instance is the leader.
pub async fn run(
    db: DatabaseConnection,
    mut leader: watch::Receiver<bool>,
    shutdown: CancellationToken,
    opts: EngineOptions,
) {
    loop {
        tokio::select! {
            ok = until(&mut leader, true) => if !ok { return },
            () = shutdown.cancelled() => return,
        }
        let mut engine = match Engine::load(&db, opts, yasp_db::now_ms()).await {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, "loading engine state failed; retrying");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        tracing::info!(monitors = engine.entries.len(), "engine running");
        let mut tick = tokio::time::interval(opts.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                _ = until(&mut leader, false) => break,
                _ = tick.tick() => {
                    if let Err(e) = engine.step(&db, yasp_db::now_ms()).await {
                        tracing::warn!(error = %e, "engine step failed; retrying");
                    }
                }
            }
        }
        tracing::info!("engine paused (not the leader)");
    }
}

async fn until(rx: &mut watch::Receiver<bool>, want: bool) -> bool {
    rx.wait_for(|l| *l == want).await.is_ok()
}
