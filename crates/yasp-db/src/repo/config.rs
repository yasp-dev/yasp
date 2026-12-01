//! Configuration as a portable JSON document: the status page settings, groups, monitors,
//! components (in page order), templates and alert channels. Use it to keep configuration
//! in git, copy it between instances, or move between SQLite and Postgres.
//!
//! Import matches by slug, so it is idempotent: things that exist are updated, new ones are
//! created, nothing is deleted. A dry run reports what would change. Secrets never leave:
//! sensitive check headers are exported without their value (an existing monitor keeps its
//! stored one), and webhook signing secrets are made fresh.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use yasp_crypto::Keyring;
use yasp_model::{
    AutoIncident, CheckSpec, Combine, ComponentId, DownAs, Impact, IncidentKind, MonitorKind,
    Schedule, Thresholds, UnixMs,
};

use super::channels::{self, ChannelConfig};
use super::components::{self, ComponentDef};
use super::monitors::{self, MonitorDef};
use super::{Db, groups, pages, probes, templates};
use crate::{Error, Result};

/// Format version.
pub const VERSION: u32 = 1;

/// The whole document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// Format version.
    pub yasp_config: u32,
    /// Page settings.
    #[serde(default)]
    pub page: Option<PageConfig>,
    /// Groups, in page order.
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
    /// Monitors.
    #[serde(default)]
    pub monitors: Vec<MonitorConfig>,
    /// Components, in page order.
    #[serde(default)]
    pub components: Vec<ComponentConfig>,
    /// Incident and maintenance templates.
    #[serde(default)]
    pub templates: Vec<TemplateConfig>,
    /// Alert channels.
    #[serde(default)]
    pub channels: Vec<ChannelConfigEntry>,
    /// Status pages besides the main one, by ID.
    #[serde(default)]
    pub pages: Vec<ExtraPageConfig>,
}

/// Another status page.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtraPageConfig {
    /// Its ID in `/p/{slug}`.
    pub slug: String,
    /// Settings, as for the main page.
    #[serde(flatten)]
    pub settings: PageConfig,
    /// Components it shows, by slug, in order.
    #[serde(default)]
    pub components: Vec<String>,
}

/// Status page settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PageConfig {
    /// Name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Timezone for the daily bars.
    #[serde(default = "utc")]
    pub timezone: String,
    /// Brand colour.
    #[serde(default)]
    pub accent: Option<String>,
    /// Search title.
    #[serde(default)]
    pub seo_title: Option<String>,
    /// Visible to search engines.
    #[serde(default = "yes")]
    pub indexable: bool,
    /// Only signed-in users may see it.
    #[serde(default)]
    pub private: bool,
    /// Visitors may subscribe.
    #[serde(default = "yes")]
    pub allow_subscribe: bool,
    /// Seconds before subscriber sends go out.
    #[serde(default = "thirty")]
    pub hold_seconds: u32,
    /// Language of the public page (`auto`: each visitor's).
    #[serde(default = "en")]
    pub language: String,
    /// The public page's theme: one of [`pages::THEMES`] or an installed theme.
    #[serde(default = "brutalist")]
    pub theme: String,
    /// Its own host name.
    #[serde(default)]
    pub custom_domain: Option<String>,
    /// Groups that may see it while private.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
}

fn en() -> String {
    "en".into()
}

fn brutalist() -> String {
    "brutalist".into()
}

fn page_config(page: &pages::Page) -> PageConfig {
    PageConfig {
        name: page.name.clone(),
        description: page.description.clone(),
        timezone: page.timezone.clone(),
        accent: page.accent.clone(),
        seo_title: page.seo_title.clone(),
        indexable: page.indexable,
        private: page.private,
        allow_subscribe: page.allow_subscribe,
        hold_seconds: page.hold_seconds,
        language: page.language.clone(),
        theme: page.theme.clone(),
        custom_domain: page.custom_domain.clone(),
        allowed_groups: page.allowed_groups.clone(),
    }
}

/// Applies settings to a page when they differ; returns whether they did.
async fn apply_page<C: Db>(
    db: &C,
    page: &pages::Page,
    p: &PageConfig,
    dry_run: bool,
    now: UnixMs,
    warnings: &mut Vec<String>,
) -> Result<bool> {
    // a theme installed on the other server but not this one: keep the page's own
    let mut p = p.clone();
    if !super::themes::usable(db, &p.theme).await? {
        warnings.push(format!(
            "page {}: theme {} isn't installed here, so the page keeps {}; install it under Status pages → Themes",
            p.name, p.theme, page.theme
        ));
        p.theme.clone_from(&page.theme);
    }
    let p = &p;
    let current = page_config(page);
    let same = serde_json::to_value(&current).ok() == serde_json::to_value(p).ok();
    if !same && !dry_run {
        pages::update_basics(
            db,
            page.id,
            &p.name,
            p.description.as_deref(),
            &p.timezone,
            now,
        )
        .await?;
        pages::update_branding(db, page.id, p.accent.as_deref(), None, now).await?;
        pages::update_seo(db, page.id, p.indexable, p.seo_title.as_deref(), now).await?;
        pages::update_access(
            db,
            page.id,
            p.private,
            p.allow_subscribe,
            p.hold_seconds,
            now,
        )
        .await?;
        pages::set_language(db, page.id, &p.language, now).await?;
        pages::set_theme(db, page.id, &p.theme, now).await?;
        pages::update_address(db, page.id, &page.slug, p.custom_domain.as_deref(), now).await?;
        pages::set_allowed_groups(db, page.id, &p.allowed_groups).await?;
    }
    Ok(!same)
}

fn utc() -> String {
    "UTC".into()
}
const fn yes() -> bool {
    true
}
const fn thirty() -> u32 {
    30
}

/// A group.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupConfig {
    /// Heading.
    pub name: String,
    /// Starts collapsed.
    #[serde(default)]
    pub collapsed: bool,
}

/// A monitor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MonitorConfig {
    /// Stable id.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: MonitorKind,
    /// The check (absent for heartbeats).
    #[serde(default)]
    pub check: Option<CheckSpec>,
    /// Schedule.
    pub schedule: Schedule,
    /// Damping.
    pub thresholds: Thresholds,
    /// Probe agreement.
    #[serde(default = "majority")]
    pub quorum: String,
    /// Runs.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Heartbeat grace.
    #[serde(default)]
    pub heartbeat_grace_s: Option<u32>,
    /// Alert on degraded too.
    #[serde(default)]
    pub alert_degraded: bool,
    /// Probes that run it, by slug.
    #[serde(default)]
    pub probes: Vec<String>,
}

fn majority() -> String {
    "majority".into()
}

/// A component.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComponentConfig {
    /// Stable id.
    pub slug: String,
    /// Public name.
    pub name: String,
    /// Public description.
    #[serde(default)]
    pub description: Option<String>,
    /// How monitors combine.
    #[serde(default)]
    pub combine: Combine,
    /// Auto-incidents.
    #[serde(default)]
    pub auto_incident: AutoIncident,
    /// Uptime shown.
    #[serde(default = "yes")]
    pub show_uptime: bool,
    /// Response time shown.
    #[serde(default)]
    pub show_response_time: bool,
    /// Probe regions shown.
    #[serde(default)]
    pub show_regions: bool,
    /// Uptime target, hundredths of a percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_target: Option<u16>,
    /// Identity-provider groups that may see it (empty: everyone).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<String>,
    /// Group heading, if any.
    #[serde(default)]
    pub group: Option<String>,
    /// Monitors by slug.
    #[serde(default)]
    pub monitors: Vec<ComponentMonitor>,
}

/// A monitor link.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComponentMonitor {
    /// Monitor slug.
    pub slug: String,
    /// What down means.
    #[serde(default)]
    pub down_as: DownAs,
}

/// A template.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplateConfig {
    /// Stable id.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Incident or maintenance.
    pub kind: IncidentKind,
    /// Title.
    pub title: String,
    /// Message.
    pub body: String,
    /// Status.
    pub status: String,
    /// Impact.
    pub impact: Impact,
    /// Components by slug.
    #[serde(default)]
    pub components: Vec<String>,
}

/// An alert channel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelConfigEntry {
    /// Stable id.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Where it sends.
    pub config: ChannelConfig,
    /// On.
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// Exports the current configuration.
///
/// # Errors
/// Database errors.
pub async fn export<C: Db>(db: &C, now: UnixMs) -> Result<Config> {
    let page = pages::ensure_default(db, now).await?;
    let probe_slugs: HashMap<_, _> = probes::list(db)
        .await?
        .into_iter()
        .map(|p| (p.id, p.slug))
        .collect();
    let mut mons = Vec::new();
    let mut mon_slugs = HashMap::new();
    for m in monitors::list(db).await? {
        mon_slugs.insert(m.id, m.def.slug.clone());
        let probes = monitors::probes_of(db, m.id)
            .await?
            .iter()
            .filter_map(|p| probe_slugs.get(p).cloned())
            .collect();
        mons.push(MonitorConfig {
            slug: m.def.slug,
            name: m.def.name,
            kind: m.def.kind,
            check: m.def.spec,
            schedule: m.def.schedule,
            thresholds: m.def.thresholds,
            quorum: m.def.quorum.to_string(),
            enabled: m.def.enabled,
            heartbeat_grace_s: m.def.heartbeat_grace_s,
            alert_degraded: m.def.alert_degraded,
            probes,
        });
    }
    let gs = groups::list(db, page.id).await?;
    let lay = groups::layout(db, page.id).await?;
    let mut comps = components::list(db).await?;
    groups::sort_by_layout(&mut comps, |c| c.id, |c| c.def.name.clone(), &lay);
    let mut comp_slugs: HashMap<ComponentId, String> = HashMap::new();
    let mut out_comps = Vec::new();
    for c in comps {
        comp_slugs.insert(c.id, c.def.slug.clone());
        let group = lay
            .get(&c.id)
            .and_then(|(g, _)| *g)
            .and_then(|g| gs.iter().find(|x| x.id == g))
            .map(|g| g.name.clone());
        let monitors = components::monitors_of(db, c.id)
            .await?
            .into_iter()
            .filter_map(|(m, down_as)| {
                Some(ComponentMonitor {
                    slug: mon_slugs.get(&m)?.clone(),
                    down_as,
                })
            })
            .collect();
        out_comps.push(ComponentConfig {
            slug: c.def.slug,
            name: c.def.name,
            description: c.def.description,
            combine: c.def.combine,
            auto_incident: c.def.auto_incident,
            show_uptime: c.def.show_uptime,
            show_response_time: c.def.show_response_time,
            show_regions: c.def.show_regions,
            audience: c.def.audience.clone(),
            sla_target: c.def.sla_target,
            group,
            monitors,
        });
    }
    let tpls = templates::list(db)
        .await?
        .into_iter()
        .map(|t| TemplateConfig {
            slug: t.def.slug,
            name: t.def.name,
            kind: t.def.kind,
            title: t.def.title,
            body: t.def.body_md,
            status: t.def.status,
            impact: t.def.impact,
            components: t
                .def
                .components
                .iter()
                .filter_map(|c| comp_slugs.get(c).cloned())
                .collect(),
        })
        .collect();
    let chans = channels::list(db)
        .await?
        .into_iter()
        .map(|c| ChannelConfigEntry {
            slug: c.slug,
            name: c.name,
            config: c.config,
            enabled: c.enabled,
        })
        .collect();
    let mut extra = Vec::new();
    for p in pages::list(db).await?.into_iter().filter(|p| !p.is_default) {
        let mut ids = pages::component_ids(db, &p).await?;
        let lay = groups::layout(db, p.id).await?;
        ids.sort_by_key(|c| lay.get(c).map_or(i32::MAX, |(_, pos)| *pos));
        extra.push(ExtraPageConfig {
            slug: p.slug.clone(),
            components: ids
                .iter()
                .filter_map(|c| comp_slugs.get(c).cloned())
                .collect(),
            settings: page_config(&p),
        });
    }
    Ok(Config {
        yasp_config: VERSION,
        page: Some(page_config(&page)),
        pages: extra,
        groups: gs
            .into_iter()
            .map(|g| GroupConfig {
                name: g.name,
                collapsed: g.collapsed,
            })
            .collect(),
        monitors: mons,
        components: out_comps,
        templates: tpls,
        channels: chans,
    })
}

/// One planned change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    /// `monitor`, `component`, …
    pub kind: &'static str,
    /// Its slug or name.
    pub key: String,
    /// `create`, `update` or `unchanged`.
    pub action: &'static str,
}

/// What an import did (or, in a dry run, would do).
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// Changes, in order.
    pub changes: Vec<Change>,
    /// Things to finish by hand (missing secrets, unknown probes).
    pub warnings: Vec<String>,
}

impl Report {
    fn add(&mut self, kind: &'static str, key: &str, action: &'static str) {
        self.changes.push(Change {
            kind,
            key: key.to_owned(),
            action,
        });
    }
}

fn monitor_def(
    m: &MonitorConfig,
    warnings: &mut Vec<String>,
    existing: bool,
) -> Result<MonitorDef> {
    let mut def = match (&m.check, m.kind) {
        (Some(spec), _) => MonitorDef::new(&m.slug, &m.name, spec.clone()),
        (None, MonitorKind::Heartbeat) => {
            MonitorDef::heartbeat(&m.slug, &m.name, m.schedule.interval_s)
        }
        (None, MonitorKind::Alerts) => MonitorDef::alerts(&m.slug, &m.name),
        (None, _) => {
            return Err(Error::Invalid {
                field: "monitors",
                reason: format!("{} has no check", m.slug),
            });
        }
    };
    if !existing && let Some(CheckSpec::Http(h)) = &mut def.spec {
        let before = h.headers.len();
        h.headers
            .retain(|hd| !(hd.sensitive && hd.value.is_empty()));
        if h.headers.len() != before {
            warnings.push(format!("monitor {}: add its secret header again in the dashboard (secrets aren't exported)", m.slug));
        }
    }
    def.schedule = m.schedule;
    def.thresholds = m.thresholds;
    def.quorum = m.quorum.parse().map_err(|_| Error::Invalid {
        field: "quorum",
        reason: m.quorum.clone(),
    })?;
    def.enabled = m.enabled;
    def.heartbeat_grace_s = m.heartbeat_grace_s;
    def.alert_degraded = m.alert_degraded;
    Ok(def)
}

fn component_def(c: &ComponentConfig) -> ComponentDef {
    let mut d = ComponentDef::new(&c.slug, &c.name);
    d.description = c.description.clone();
    d.combine = c.combine;
    d.auto_incident = c.auto_incident;
    d.show_uptime = c.show_uptime;
    d.show_response_time = c.show_response_time;
    d.show_regions = c.show_regions;
    d.sla_target = c.sla_target;
    d.audience.clone_from(&c.audience);
    d
}

/// Applies `cfg` (or, with `dry_run`, only reports what would change).
///
/// # Errors
/// [`Error::Invalid`] for an unsupported or inconsistent document, or database errors. A
/// failure part-way leaves earlier changes in place; run it again after fixing the file.
pub async fn import<C: Db>(
    db: &C,
    keyring: &Keyring,
    cfg: &Config,
    dry_run: bool,
    now: UnixMs,
) -> Result<Report> {
    if cfg.yasp_config != VERSION {
        return Err(Error::Invalid {
            field: "yasp_config",
            reason: format!("this yasp reads version {VERSION}"),
        });
    }
    let mut r = Report::default();
    let page = pages::ensure_default(db, now).await?;

    if let Some(p) = &cfg.page {
        let changed = apply_page(db, &page, p, dry_run, now, &mut r.warnings).await?;
        r.add(
            "page",
            &p.name,
            if changed { "update" } else { "unchanged" },
        );
    }

    // groups by name
    let mut group_ids: HashMap<String, uuid::Uuid> = groups::list(db, page.id)
        .await?
        .into_iter()
        .map(|g| (g.name, g.id))
        .collect();
    for g in &cfg.groups {
        match group_ids.get(&g.name) {
            Some(id) => {
                r.add("group", &g.name, "unchanged");
                if !dry_run {
                    groups::update(db, *id, &g.name, g.collapsed).await?;
                }
            }
            None => {
                r.add("group", &g.name, "create");
                if !dry_run {
                    let created = groups::create(db, page.id, &g.name).await?;
                    groups::update(db, created.id, &g.name, g.collapsed).await?;
                    group_ids.insert(g.name.clone(), created.id);
                }
            }
        }
    }

    // monitors by slug
    let probe_ids: HashMap<String, yasp_model::ProbeId> = probes::list(db)
        .await?
        .into_iter()
        .map(|p| (p.slug, p.id))
        .collect();
    let mut mon_ids: HashMap<String, yasp_model::MonitorId> = monitors::list(db)
        .await?
        .into_iter()
        .map(|m| (m.def.slug, m.id))
        .collect();
    let existing_defs: HashMap<String, MonitorDef> = monitors::list(db)
        .await?
        .into_iter()
        .map(|m| (m.def.slug.clone(), m.def))
        .collect();
    for m in &cfg.monitors {
        let def = monitor_def(m, &mut r.warnings, mon_ids.contains_key(&m.slug))?;
        let probes: Vec<_> = m
            .probes
            .iter()
            .filter_map(|s| {
                let id = probe_ids.get(s).copied();
                if id.is_none() {
                    r.warnings
                        .push(format!("monitor {}: no probe called {s} here", m.slug));
                }
                id
            })
            .collect();
        match mon_ids.get(&m.slug).copied() {
            Some(id) => {
                let changed = existing_defs.get(&m.slug).is_none_or(|old| *old != def);
                r.add(
                    "monitor",
                    &m.slug,
                    if changed { "update" } else { "unchanged" },
                );
                if !dry_run {
                    if changed {
                        monitors::update(db, keyring, id, def, now).await?;
                    }
                    if !probes.is_empty() {
                        monitors::set_probes(db, id, &probes).await?;
                    }
                }
            }
            None => {
                r.add("monitor", &m.slug, "create");
                if !dry_run {
                    let created = monitors::create(db, keyring, def, now).await?;
                    if !created.def.kind.is_push() {
                        monitors::set_probes(db, created.id, &probes).await?;
                    }
                    mon_ids.insert(m.slug.clone(), created.id);
                }
            }
        }
    }

    // components by slug, then the page order
    let mut comp_ids: HashMap<String, ComponentId> = components::list(db)
        .await?
        .into_iter()
        .map(|c| (c.def.slug, c.id))
        .collect();
    let existing_comps: HashMap<String, ComponentDef> = components::list(db)
        .await?
        .into_iter()
        .map(|c| (c.def.slug.clone(), c.def))
        .collect();
    let mut layout = Vec::new();
    for c in &cfg.components {
        let def = component_def(c);
        let id = match comp_ids.get(&c.slug).copied() {
            Some(id) => {
                let changed = existing_comps.get(&c.slug).is_none_or(|old| {
                    old.name != def.name
                        || old.description != def.description
                        || old.combine != def.combine
                        || old.auto_incident != def.auto_incident
                        || old.show_uptime != def.show_uptime
                        || old.show_response_time != def.show_response_time
                        || old.show_regions != def.show_regions
                        || old.sla_target != def.sla_target
                });
                r.add(
                    "component",
                    &c.slug,
                    if changed { "update" } else { "unchanged" },
                );
                if !dry_run && changed {
                    components::update(db, id, def, now).await?;
                }
                Some(id)
            }
            None => {
                r.add("component", &c.slug, "create");
                if dry_run {
                    None
                } else {
                    let created = components::create(db, def, now).await?;
                    comp_ids.insert(c.slug.clone(), created.id);
                    Some(created.id)
                }
            }
        };
        if let (Some(id), false) = (id, dry_run) {
            let links: Vec<_> = c
                .monitors
                .iter()
                .filter_map(|l| {
                    let m = mon_ids.get(&l.slug).copied();
                    if m.is_none() {
                        r.warnings.push(format!(
                            "component {}: no monitor called {}",
                            c.slug, l.slug
                        ));
                    }
                    Some((m?, l.down_as))
                })
                .collect();
            components::set_monitors(db, id, &links).await?;
            layout.push((id, c.group.as_ref().and_then(|g| group_ids.get(g).copied())));
        }
    }
    if !dry_run && !layout.is_empty() {
        let order: Vec<_> = cfg
            .groups
            .iter()
            .filter_map(|g| group_ids.get(&g.name).copied())
            .collect();
        groups::save_layout(db, page.id, &order, &layout).await?;
    }

    // templates by slug
    let existing_tpls: HashMap<String, (uuid::Uuid, templates::TemplateDef)> = templates::list(db)
        .await?
        .into_iter()
        .map(|t| (t.def.slug.clone(), (t.id, t.def)))
        .collect();
    for t in &cfg.templates {
        let def = templates::TemplateDef {
            slug: t.slug.clone(),
            name: t.name.clone(),
            kind: t.kind,
            title: t.title.clone(),
            body_md: t.body.clone(),
            status: t.status.clone(),
            impact: t.impact,
            components: t
                .components
                .iter()
                .filter_map(|s| comp_ids.get(s).copied())
                .collect(),
        };
        let existing = existing_tpls.get(&t.slug);
        let action = match existing {
            None => "create",
            Some((_, old)) if *old == def => "unchanged",
            Some(_) => "update",
        };
        r.add("template", &t.slug, action);
        if !dry_run && action != "unchanged" {
            templates::save(db, existing.map(|(id, _)| *id), def, now).await?;
        }
    }

    // channels by slug (created only; existing ones keep their secrets and settings)
    let existing_chans: Vec<String> = channels::list(db)
        .await?
        .into_iter()
        .map(|c| c.slug)
        .collect();
    for c in &cfg.channels {
        if existing_chans.contains(&c.slug) {
            r.add("channel", &c.slug, "unchanged");
        } else {
            r.add("channel", &c.slug, "create");
            if c.config.needs_secret() {
                // secrets aren't exported: it waits, switched off, for its secret
                r.warnings.push(format!(
                    "channel {}: add its {} under Notifications, then turn it on",
                    c.slug,
                    c.config.secret_name()
                ));
                if !dry_run {
                    channels::create_awaiting_secret(
                        db,
                        keyring,
                        &c.slug,
                        &c.name,
                        c.config.clone(),
                        now,
                    )
                    .await?;
                }
            } else if !dry_run {
                let created =
                    channels::create(db, keyring, &c.slug, &c.name, c.config.clone(), now).await?;
                if !c.enabled {
                    channels::set_enabled(db, created.id, false).await?;
                }
            }
        }
    }
    // other pages by ID, after components so they can be placed
    for x in &cfg.pages {
        let comps: Vec<ComponentId> = x
            .components
            .iter()
            .filter_map(|s| comp_ids.get(s).copied())
            .collect();
        match pages::by_slug(db, &x.slug).await? {
            Some(existing) => {
                let mut changed =
                    apply_page(db, &existing, &x.settings, dry_run, now, &mut r.warnings).await?;
                let mut have = pages::component_ids(db, &existing).await?;
                let mut want = comps.clone();
                have.sort();
                want.sort();
                if have != want {
                    changed = true;
                    if !dry_run {
                        pages::set_components(db, existing.id, &comps).await?;
                    }
                }
                r.add(
                    "page",
                    &x.slug,
                    if changed { "update" } else { "unchanged" },
                );
            }
            None => {
                r.add("page", &x.slug, "create");
                if !dry_run {
                    let created = pages::create(db, &x.settings.name, &x.slug, now).await?;
                    apply_page(db, &created, &x.settings, false, now, &mut r.warnings).await?;
                    pages::set_components(db, created.id, &comps).await?;
                }
            }
        }
    }
    Ok(r)
}
