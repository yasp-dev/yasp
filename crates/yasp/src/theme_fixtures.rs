//! `yasp theme-fixtures`: the sample status pages themes are checked against.
//!
//! Each `<name>.toml` in a folder (the themes repository's `fixtures/`) describes one sample
//! page: its components, groups, statuses, incidents and maintenance. For every theme asked
//! for, a page `<theme>--<name>` is made with that theme, so a theme can be looked at, and
//! screenshotted, in every state a status page can be in. Components, incidents and
//! maintenance are made once per fixture and shared by its pages. Safe to run again: existing
//! pages and fixtures are left alone, so it only adds what's missing.
//!
//! For checking themes only: the history is invented.

use std::path::Path;

use anyhow::{Context, bail};
use serde::Deserialize;
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::incidents::{self, NewIncident, NewMaintenance, NewUpdate, Source};
use yasp_db::repo::{groups, pages, state};
use yasp_engine::ComponentEval;
use yasp_model::{ComponentId, ComponentStatus, Impact, IncidentStatus, StatusSource};

const MIN: i64 = 60_000;
const H: i64 = 60 * MIN;
const DAY: i64 = 24 * H;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    /// The page's name.
    name: String,
    description: Option<String>,
    #[serde(default = "en")]
    language: String,
    #[serde(default, rename = "component")]
    components: Vec<Component>,
    #[serde(default, rename = "incident")]
    incidents: Vec<Incident>,
    #[serde(default, rename = "maintenance")]
    maintenance: Vec<Maintenance>,
}

fn en() -> String {
    "en".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Component {
    name: String,
    description: Option<String>,
    group: Option<String>,
    /// Set by hand, as during an outage nobody has declared yet.
    status: Option<String>,
    /// Past trouble for the bars: `[days ago, hours, status]`.
    #[serde(default)]
    history: Vec<(i64, i64, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Incident {
    title: String,
    impact: String,
    started_minutes_ago: i64,
    /// Affected components and the status the incident gives each.
    components: Vec<(String, String)>,
    /// `[minutes ago, status, text]`, oldest first; the first opens the incident.
    updates: Vec<(i64, String, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Maintenance {
    title: String,
    body: String,
    /// Negative: already started.
    starts_in_minutes: i64,
    minutes: i64,
    components: Vec<String>,
}

/// Seeds the fixtures in `dir` for each of `themes` (every built-in theme when empty).
///
/// # Errors
/// An unreadable or invalid fixture, an unknown theme, or database errors.
pub async fn seed(db: &DatabaseConnection, dir: &Path, themes: &[String]) -> anyhow::Result<()> {
    let themes: Vec<&str> = if themes.is_empty() {
        pages::THEMES.to_vec()
    } else {
        themes.iter().map(String::as_str).collect()
    };
    if let Some(t) = themes.iter().find(|t| !pages::THEMES.contains(t)) {
        bail!(
            "{t} isn't a theme this yasp has; it knows {:?}",
            pages::THEMES
        );
    }
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    if files.is_empty() {
        bail!("no fixtures (*.toml) in {}", dir.display());
    }
    let now = yasp_db::now_ms();
    for file in &files {
        let id = file
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = std::fs::read_to_string(file)?;
        let f: Fixture =
            toml::from_str(&text).with_context(|| format!("reading {}", file.display()))?;
        let comps = fixture(db, &id, &f, now)
            .await
            .with_context(|| format!("fixture {id}"))?;
        for theme in &themes {
            page(db, &id, theme, &f, &comps, now)
                .await
                .with_context(|| format!("page {theme}--{id}"))?;
        }
    }
    Ok(())
}

/// The fixture's components (made, with their history, incidents and maintenance, the first
/// time), in order.
async fn fixture(
    db: &DatabaseConnection,
    id: &str,
    f: &Fixture,
    now: i64,
) -> anyhow::Result<Vec<ComponentId>> {
    let existing = components::list(db).await?;
    let mut ids = Vec::new();
    let mut fresh = false;
    for (i, c) in f.components.iter().enumerate() {
        let slug = format!("fx-{id}-{}", i + 1);
        if let Some(e) = existing.iter().find(|e| e.def.slug == slug) {
            ids.push(e.id);
            continue;
        }
        fresh = true;
        let mut def = ComponentDef::new(&slug, &c.name);
        def.description.clone_from(&c.description);
        let made = components::create(db, def, now).await?;
        history(db, made.id, &c.history, now).await?;
        if let Some(s) = &c.status {
            components::set_override(db, made.id, status(s)?, None, None, None, now).await?;
        }
        ids.push(made.id);
    }
    if !fresh {
        return Ok(ids);
    }
    let by_name = |n: &str| -> anyhow::Result<ComponentId> {
        f.components
            .iter()
            .position(|c| c.name == n)
            .map(|i| ids[i])
            .with_context(|| format!("no component called {n:?}"))
    };
    for inc in &f.incidents {
        let affected = inc
            .components
            .iter()
            .map(|(n, s)| Ok((by_name(n)?, Some(status(s)?))))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let Some(((_, first, body), rest)) = inc.updates.split_first() else {
            bail!("incident {:?} needs at least one update", inc.title);
        };
        let start = now - inc.started_minutes_ago * MIN;
        let opened = incidents::create_incident(
            db,
            NewIncident {
                title: inc.title.clone(),
                impact: inc.impact.parse::<Impact>().map_err(anyhow::Error::msg)?,
                status: first
                    .parse::<IncidentStatus>()
                    .map_err(anyhow::Error::msg)?,
                body_md: body.clone(),
                components: affected.clone(),
                publish: true,
                notify: false,
                started_at: Some(start),
                created_by: None,
                source: Source::Manual,
            },
            start,
        )
        .await?;
        for (ago, st, text) in rest {
            let resolved = st == "resolved";
            incidents::add_update(
                db,
                opened.id,
                NewUpdate {
                    status: st.clone(),
                    body_md: text.clone(),
                    components: if resolved {
                        affected
                            .iter()
                            .map(|(c, _)| (*c, Some(ComponentStatus::Operational)))
                            .collect()
                    } else {
                        Vec::new()
                    },
                    notify: false,
                    created_by: None,
                },
                now - ago * MIN,
            )
            .await?;
        }
    }
    for m in &f.maintenance {
        let start = now + m.starts_in_minutes * MIN;
        let covered = m
            .components
            .iter()
            .map(|n| by_name(n))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let started = m.starts_in_minutes <= 0;
        // scheduled from before it starts, then started by hand, as an operator would
        let at = if started { start - DAY } else { now };
        let made = incidents::schedule_maintenance(
            db,
            NewMaintenance {
                title: m.title.clone(),
                body_md: m.body.clone(),
                scheduled_start: start,
                scheduled_end: start + m.minutes * MIN,
                components: covered,
                auto_start: false,
                auto_complete: false,
                notify: false,
                created_by: None,
            },
            at,
        )
        .await?;
        if started {
            incidents::add_update(
                db,
                made.id,
                NewUpdate {
                    status: "in_progress".into(),
                    body_md: "The work has started.".into(),
                    components: Vec::new(),
                    notify: false,
                    created_by: None,
                },
                start,
            )
            .await?;
        }
    }
    Ok(ids)
}

async fn page(
    db: &DatabaseConnection,
    id: &str,
    theme: &str,
    f: &Fixture,
    comps: &[ComponentId],
    now: i64,
) -> anyhow::Result<()> {
    let slug = format!("{theme}--{id}");
    if pages::by_slug(db, &slug).await?.is_some() {
        return Ok(());
    }
    let p = pages::create(db, &f.name, &slug, now).await?;
    pages::update_basics(db, p.id, &f.name, f.description.as_deref(), "UTC", now).await?;
    pages::set_theme(db, p.id, theme, now).await?;
    pages::set_language(db, p.id, &f.language, now).await?;
    pages::set_components(db, p.id, comps).await?;
    let mut made: Vec<(String, uuid::Uuid)> = Vec::new();
    for (c, id) in f.components.iter().zip(comps) {
        let Some(name) = &c.group else { continue };
        let g = match made.iter().find(|(n, _)| n == name) {
            Some((_, g)) => *g,
            None => {
                let g = groups::create(db, p.id, name).await?.id;
                made.push((name.clone(), g));
                g
            }
        };
        groups::place(db, p.id, *id, Some(g)).await?;
    }
    Ok(())
}

/// 90 days of history: operational, with the given trouble.
async fn history(
    db: &DatabaseConnection,
    id: ComponentId,
    trouble: &[(i64, i64, String)],
    now: i64,
) -> anyhow::Result<()> {
    let eval = |s: ComponentStatus| ComponentEval {
        status: s,
        source: if s == ComponentStatus::UnderMaintenance {
            StatusSource::Maintenance
        } else {
            StatusSource::Auto
        },
        auto_status: s,
        auto_stale: false,
    };
    let today = now - now.rem_euclid(DAY);
    state::record_component_status(
        db,
        id,
        &eval(ComponentStatus::Operational),
        today - 89 * DAY,
    )
    .await?;
    let mut trouble: Vec<_> = trouble.iter().collect();
    trouble.sort_by_key(|(ago, _, _)| -ago);
    for (ago, hours, s) in trouble {
        let at = today - ago * DAY + 9 * H;
        state::record_component_status(db, id, &eval(status(s)?), at).await?;
        state::record_component_status(db, id, &eval(ComponentStatus::Operational), at + hours * H)
            .await?;
    }
    Ok(())
}

fn status(s: &str) -> anyhow::Result<ComponentStatus> {
    s.parse::<ComponentStatus>().map_err(anyhow::Error::msg)
}
