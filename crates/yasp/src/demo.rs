//! `yasp demo-seed`: sample components and monitors that check this yasp server itself, so a
//! fresh install shows a live status page right away. Safe to run twice (existing slugs are
//! skipped).

use std::net::SocketAddr;

use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::incidents;
use yasp_db::repo::monitors::{self, MonitorDef};
use yasp_db::repo::probes;
use yasp_model::{CheckSpec, DownAs, HttpCheck, TcpCheck};
use yasp_proto::NetworkPolicy;

/// Synthetic 90-day history for a fresh demo component, so the bars look like a real page.
/// Demo only: real installs never get invented history.
async fn history(
    db: &DatabaseConnection,
    id: yasp_model::ComponentId,
    slug: &str,
    now: i64,
) -> anyhow::Result<()> {
    use yasp_db::repo::state;
    use yasp_engine::ComponentEval;
    use yasp_model::{ComponentStatus as S, StatusSource};
    const DAY: i64 = 86_400_000;
    const H: i64 = 3_600_000;
    if !state::component_intervals(db, id, 0, now).await?.is_empty() {
        return Ok(());
    }
    // (days ago, hours into that day, status, duration)
    let blips: &[(i64, i64, S, i64)] = match slug {
        "api" => &[
            (61, 9, S::DegradedPerformance, 3 * H),
            (12, 14, S::PartialOutage, 2 * H),
            (3, 2, S::DegradedPerformance, H / 2),
        ],
        "website" => &[
            (33, 18, S::DegradedPerformance, 4 * H),
            (12, 14, S::DegradedPerformance, 2 * H),
        ],
        _ => &[
            (70, 3, S::UnderMaintenance, 2 * H),
            (47, 11, S::MajorOutage, 40 * 60_000),
            (20, 4, S::UnderMaintenance, H),
        ],
    };
    let eval = |s: S| ComponentEval {
        status: s,
        source: if s == S::UnderMaintenance {
            StatusSource::Maintenance
        } else {
            StatusSource::Auto
        },
        auto_status: s,
        auto_stale: false,
    };
    let start_of_today = now - now.rem_euclid(DAY);
    state::record_component_status(db, id, &eval(S::Operational), start_of_today - 89 * DAY)
        .await?;
    for (ago, hour, status, len) in blips {
        let at = start_of_today - ago * DAY + hour * H;
        state::record_component_status(db, id, &eval(*status), at).await?;
        state::record_component_status(db, id, &eval(S::Operational), at + len).await?;
    }
    Ok(())
}

/// Something on the screens a visitor clicks through: a second page in another theme, a
/// private page, subscribers, alert channels and an on-call rotation. All addresses are
/// `example.com`, and the channels are switched off, so nothing is ever sent.
async fn more_screens(db: &DatabaseConnection, keyring: &Keyring, now: i64) -> anyhow::Result<()> {
    use yasp_db::repo::{channels, oncall, pages, subscribers, users};
    let comps = components::list(db).await?;
    let ids = |slugs: &[&str]| -> Vec<_> {
        comps
            .iter()
            .filter(|c| slugs.contains(&c.def.slug.as_str()))
            .map(|c| c.id)
            .collect()
    };
    let main = pages::ensure_default(db, now).await?;

    if pages::by_slug(db, "eu").await?.is_none() {
        let eu = pages::create(db, "Acme Cloud EU", "eu", now).await?;
        pages::update_basics(
            db,
            eu.id,
            "Acme Cloud EU",
            Some("Status of our services in the European region."),
            "Europe/Berlin",
            now,
        )
        .await?;
        pages::set_theme(db, eu.id, "glass", now).await?;
        pages::set_components(db, eu.id, &ids(&["api", "website"])).await?;
    }
    if pages::by_slug(db, "partners").await?.is_none() {
        let p = pages::create(db, "Partner status", "partners", now).await?;
        pages::update_basics(
            db,
            p.id,
            "Partner status",
            Some("A private page for partners. In this demo the password is demo."),
            &main.timezone,
            now,
        )
        .await?;
        pages::set_theme(db, p.id, "minimal", now).await?;
        pages::set_components(db, p.id, &ids(&["api", "network"])).await?;
        pages::update_access(db, p.id, true, false, 0, now).await?;
        pages::set_access(
            db,
            p.id,
            &pages::Access {
                viewers: vec!["@example.com".into()],
                password_hash: Some(yasp_crypto::password::hash("demo")?),
                networks: Vec::new(),
            },
            now,
        )
        .await?;
    }

    for (i, who) in ["ana", "ben", "chloe", "dev", "emma", "farid", "grace"]
        .iter()
        .enumerate()
    {
        // some follow everything, some only the API
        let only = if i % 3 == 0 {
            ids(&["api"])
        } else {
            Vec::new()
        };
        subscribers::import_email(
            db,
            main.id,
            &format!("{who}@example.com"),
            &only,
            true,
            "en",
            now - i64::try_from(i).unwrap_or(0) * 86_400_000,
        )
        .await?;
    }

    if channels::list(db).await?.is_empty() {
        // switched off: a monitor with no channels picked alerts every enabled one
        let ops = channels::create(
            db,
            keyring,
            "ops-email",
            "Ops team email",
            channels::ChannelConfig::Email {
                to: vec!["ops@example.com".into()],
            },
            now,
        )
        .await?;
        let hook = channels::create(
            db,
            keyring,
            "incident-webhook",
            "Incident tracker webhook",
            channels::ChannelConfig::Webhook {
                url: "https://hooks.example.com/yasp".into(),
            },
            now,
        )
        .await?;
        for c in [ops.id, hook.id] {
            channels::set_enabled(db, c, false).await?;
        }
    }

    if oncall::list(db).await?.is_empty() {
        let mut members = Vec::new();
        for (sub, name) in [("alex", "Alex"), ("sam", "Sam"), ("jordan", "Jordan")] {
            let u = users::record_login(
                db,
                &users::Login {
                    issuer: "demo-seed".into(),
                    subject: sub.into(),
                    email: Some(format!("{sub}@example.com")),
                    name: Some(name.into()),
                    claim_role: Some(yasp_model::Role::Editor),
                    ..Default::default()
                },
                now,
            )
            .await?;
            members.push(u.id);
        }
        let today = jiff::Timestamp::from_millisecond(now)?
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        oncall::create(
            db,
            oncall::RotationDef {
                name: "Platform on-call".into(),
                timezone: "UTC".into(),
                handoff: oncall::Handoff {
                    every_days: 7,
                    at_minute: 9 * 60,
                    start_date: today.checked_sub(jiff::Span::new().days(3))?,
                },
                members,
            },
            now,
        )
        .await?;
    }

    Ok(())
}

/// Resolved incidents that match the outages in the synthetic history (see [`history`]), one
/// with a postmortem, so the history page and incident pages have something to show.
async fn past_incidents(db: &DatabaseConnection, now: i64) -> anyhow::Result<()> {
    use yasp_db::repo::incidents::{NewIncident, NewUpdate, Source};
    use yasp_model::{ComponentStatus as S, Impact, IncidentStatus};
    const DAY: i64 = 86_400_000;
    const MIN: i64 = 60_000;
    if !incidents::between(db, now - 90 * DAY, now)
        .await?
        .iter()
        .all(|i| i.kind == yasp_model::IncidentKind::Maintenance)
    {
        return Ok(());
    }
    let comps = components::list(db).await?;
    let id = |slug: &str| comps.iter().find(|c| c.def.slug == slug).map(|c| c.id);
    let start_of_today = now - now.rem_euclid(DAY);
    /// One incident: when, what, which components, and its updates as (minutes after the
    /// start, status, text). The first update opens it.
    struct Past {
        start: i64,
        title: &'static str,
        impact: Impact,
        affected: Vec<(&'static str, S)>,
        steps: Vec<(i64, &'static str, &'static str)>,
    }
    let past = |(start, title, impact, affected, steps)| Past {
        start,
        title,
        impact,
        affected,
        steps,
    };
    let api_errors = past((
        start_of_today - 12 * DAY + 14 * 60 * MIN,
        "API errors and a slow website",
        Impact::Major,
        vec![
            ("api", S::PartialOutage),
            ("website", S::DegradedPerformance),
        ],
        vec![
            (
                0,
                "investigating",
                "About a third of API requests are failing with 503 errors, and the website is loading slowly. We're investigating.",
            ),
            (
                25,
                "identified",
                "A database migration locked a table the API reads on every request. We've stopped the migration.",
            ),
            (
                70,
                "monitoring",
                "Error rates are back to normal. We're watching the API while the migration is rescheduled.",
            ),
            (
                120,
                "resolved",
                "Everything has been normal for 50 minutes. A postmortem follows.",
            ),
        ],
    ));
    let network = past((
        start_of_today - 47 * DAY + 11 * 60 * MIN,
        "Network outage in one region",
        Impact::Critical,
        vec![("network", S::MajorOutage)],
        vec![
            (
                0,
                "investigating",
                "Requests through our edge in one region are timing out. Traffic elsewhere is unaffected.",
            ),
            (
                18,
                "identified",
                "Our network provider has a fibre cut near the data centre. We're moving traffic to another region.",
            ),
            (
                40,
                "resolved",
                "Traffic is flowing through the other region and the provider has repaired the link.",
            ),
        ],
    ));
    let mut first = None;
    for Past {
        start,
        title,
        impact,
        affected,
        steps,
    } in [api_errors, network]
    {
        let affected: Vec<_> = affected
            .into_iter()
            .filter_map(|(slug, st)| id(slug).map(|c| (c, Some(st))))
            .collect();
        let Some(((_, _, opening), rest)) = steps.split_first() else {
            continue;
        };
        let inc = incidents::create_incident(
            db,
            NewIncident {
                title: title.into(),
                impact,
                status: IncidentStatus::Investigating,
                body_md: (*opening).into(),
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
        for (after, status, text) in rest {
            let resolved = *status == "resolved";
            incidents::add_update(
                db,
                inc.id,
                NewUpdate {
                    status: (*status).into(),
                    body_md: (*text).into(),
                    components: if resolved {
                        affected
                            .iter()
                            .map(|(c, _)| (*c, Some(S::Operational)))
                            .collect()
                    } else {
                        Vec::new()
                    },
                    notify: false,
                    created_by: None,
                },
                start + after * MIN,
            )
            .await?;
        }
        first.get_or_insert((inc.id, start));
    }
    if let Some((incident, start)) = first {
        yasp_db::repo::postmortems::save(
            db,
            incident,
            "## What happened\n\nA schema migration on the primary database took a lock on the \
             `accounts` table, which the API reads on every request. Requests queued behind the \
             lock until they timed out, and about a third of them failed for 70 minutes.\n\n\
             ## Why it wasn't caught\n\nThe migration ran in seconds on staging, which has a \
             fraction of production's rows. Nothing checked how long it would hold the lock.\n\n\
             ## What we're changing\n\n- Migrations now run with a lock timeout and retry \
             instead of waiting.\n- Large tables are migrated in batches, outside peak hours.\n\
             - An alert fires when API error rates pass 5% for two minutes, not ten.",
            true,
            None,
            start + 2 * DAY,
        )
        .await?;
    }
    Ok(())
}

/// Synthetic check results for a fresh demo monitor: 30 days at 5-minute spacing, the last
/// day every minute, with a daily rhythm, jitter, rare spikes, and failures where the
/// component history has outages. Stored as late results, so they never drive state.
async fn result_history(
    db: &DatabaseConnection,
    monitor: yasp_model::MonitorId,
    probe: yasp_model::ProbeId,
    slug: &str,
    now: i64,
) -> anyhow::Result<()> {
    use yasp_db::repo::results::{self, NewResult};
    use yasp_model::{ErrorKind, Outcome};
    const DAY: i64 = 86_400_000;
    const H: i64 = 3_600_000;
    if !results::latest(db, monitor, 1).await?.is_empty() {
        return Ok(());
    }
    let (base, outages): (f64, &[(i64, i64, i64, bool)]) = match slug {
        // (days ago, hour, length, down?) mirroring `history`
        "demo-health" => (3.0, &[(12, 14, 2 * H, true), (3, 2, H / 2, false)]),
        "demo-page" => (11.0, &[(12, 14, 2 * H, false)]),
        _ => (0.8, &[(20, 4, 20 * 60_000, true)]),
    };
    let start_of_today = now - now.rem_euclid(DAY);
    let mut rng: u64 = slug.bytes().fold(0x9E37_79B9_7F4A_7C15, |a, b| {
        (a ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    });
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        #[allow(clippy::cast_precision_loss)]
        let v = (rng >> 11) as f64 / (1u64 << 53) as f64;
        v
    };
    let mut rows = Vec::new();
    let mut t = now - 30 * DAY;
    while t < now {
        let step = if now - t > DAY { 300_000 } else { 60_000 };
        #[allow(clippy::cast_precision_loss)]
        let hour = (t.rem_euclid(DAY) as f64) / H as f64;
        let daily = 1.0 + 0.35 * ((hour - 8.0) / 24.0 * std::f64::consts::TAU).sin().max(0.0);
        let jitter = 0.75 + next() * 0.5;
        let spike = if next() < 0.004 {
            4.0 + next() * 8.0
        } else {
            1.0
        };
        let mut outcome = Outcome::Up;
        let mut ms = base * daily * jitter * spike;
        for &(ago, h, len, down) in outages {
            let at = start_of_today - ago * DAY + h * H;
            if (at..at + len).contains(&t) {
                if down {
                    outcome = Outcome::Down;
                    ms = 5_000.0;
                } else {
                    outcome = Outcome::Degraded;
                    ms *= 9.0;
                }
            }
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let duration_ms = ms.round() as u32;
        rows.push(NewResult {
            monitor_id: monitor,
            probe_id: Some(probe),
            seq: None,
            started_at: t,
            received_at: t + i64::from(duration_ms),
            duration_ms,
            outcome,
            error_kind: (outcome == Outcome::Down).then_some(ErrorKind::Timeout),
            message: (outcome == Outcome::Down).then(|| "no response within 5000 ms".into()),
            http_status: (slug != "demo-port" && outcome != Outcome::Down).then_some(200),
            cert_expires_at: None,
            late: true,
        });
        t += step;
    }
    results::insert_batch(db, &rows).await?;
    Ok(())
}

/// Seeds the demo.
///
/// # Errors
/// Database errors.
pub async fn seed(
    db: &DatabaseConnection,
    keyring: &Keyring,
    base_url: &str,
    listen: SocketAddr,
) -> anyhow::Result<()> {
    let now = yasp_db::now_ms();
    let local = crate::local_probe::ensure(db).await?;
    // The demo checks this server over loopback, which the default policy blocks.
    let mut policy = probes::get(db, local)
        .await?
        .map(|p| p.network_policy)
        .unwrap_or_default();
    let host = if listen.ip().is_unspecified() {
        "127.0.0.1".to_owned()
    } else {
        listen.ip().to_string()
    };
    let net = format!("{host}/32");
    if !policy.allow.contains(&net) {
        policy.allow.push(net);
        probes::set_network_policy(
            db,
            local,
            &NetworkPolicy {
                deny_private: true,
                allow: policy.allow,
            },
        )
        .await?;
    }
    let origin = format!("http://{host}:{}", listen.port());

    let make = |slug: &'static str, name: &'static str, spec: CheckSpec| (slug, name, spec);
    let specs = vec![
        make(
            "demo-health",
            "yasp health endpoint",
            CheckSpec::Http(HttpCheck::get(format!("{origin}/healthz"))),
        ),
        make("demo-page", "yasp status page", {
            let mut h = HttpCheck::get(format!("{origin}/"));
            h.body_contains = Some("Components".into());
            CheckSpec::Http(h)
        }),
        make(
            "demo-port",
            "yasp TCP port",
            CheckSpec::Tcp(TcpCheck {
                host: host.clone(),
                port: listen.port(),
                ip_version: Default::default(),
                resolver: None,
            }),
        ),
    ];
    let mut ids = Vec::new();
    for (slug, name, spec) in specs {
        let m = match monitors::get_by_slug(db, slug).await? {
            Some(m) => m,
            None => {
                let mut def = MonitorDef::new(slug, name, spec);
                def.schedule.interval_s = 30;
                def.schedule.timeout_ms = 5_000;
                let m = monitors::create(db, keyring, def, now).await?;
                monitors::set_probes(db, m.id, &[local]).await?;
                result_history(db, m.id, local, slug, now).await?;
                m
            }
        };
        ids.push(m.id);
    }
    let comps = [
        ("website", "Website", "The public site", vec![ids[1]]),
        ("api", "API", "REST API", vec![ids[0]]),
        (
            "network",
            "Network",
            "Edge and load balancers",
            vec![ids[2]],
        ),
    ];
    for (slug, name, desc, mons) in comps {
        if components::list(db)
            .await?
            .iter()
            .any(|c| c.def.slug == slug)
        {
            continue;
        }
        let mut def = ComponentDef::new(slug, name);
        def.description = Some(desc.into());
        let c = components::create(db, def, now).await?;
        let links: Vec<_> = mons.into_iter().map(|m| (m, DownAs::MajorOutage)).collect();
        components::set_monitors(db, c.id, &links).await?;
        history(db, c.id, slug, now).await?;
    }
    // a weekly window rather than a one-off, so there's always one coming up
    if yasp_db::repo::schedules::list(db).await?.is_empty() {
        use yasp_db::repo::schedules::{self, Repeat, Rule, ScheduleDef};
        let network = components::list(db)
            .await?
            .into_iter()
            .find(|c| c.def.slug == "network")
            .map(|c| c.id);
        schedules::create(
            db,
            ScheduleDef {
                title: "Weekly network maintenance".into(),
                message: Some(
                    "Routine updates to the load balancers. Expect a few seconds of failed requests."
                        .into(),
                ),
                timezone: "UTC".into(),
                rule: Rule {
                    repeat: Repeat::Week { days: vec![7] },
                    start_minute: 2 * 60,
                    duration_min: 60,
                },
                components: network.into_iter().collect(),
                lead_days: 7,
                notify: false,
                enabled: true,
            },
            now,
        )
        .await?;
    }
    past_incidents(db, now).await?;
    more_screens(db, keyring, now).await?;
    // a group on the page, and templates for the composer
    let page = yasp_db::repo::pages::ensure_default(db, now).await?;
    // a made-up company, and a tab that says what this is (a page still called the
    // default "Status" only, so a real install keeps its name)
    if page.name == "Status" {
        yasp_db::repo::pages::update_basics(
            db,
            page.id,
            "Acme status",
            page.description.as_deref(),
            &page.timezone,
            now,
        )
        .await?;
        yasp_db::repo::pages::update_seo(
            db,
            page.id,
            true,
            Some("yasp live demo: Acme status"),
            now,
        )
        .await?;
    }
    if yasp_db::repo::groups::list(db, page.id).await?.is_empty() {
        let g = yasp_db::repo::groups::create(db, page.id, "Core services").await?;
        for c in components::list(db).await? {
            if matches!(c.def.slug.as_str(), "api" | "website") {
                yasp_db::repo::groups::place(db, page.id, c.id, Some(g.id)).await?;
            }
        }
    }
    if yasp_db::repo::templates::list(db).await?.is_empty() {
        use yasp_db::repo::templates::{self, TemplateDef};
        let api: Vec<_> = components::list(db)
            .await?
            .into_iter()
            .filter(|c| c.def.slug == "api")
            .map(|c| c.id)
            .collect();
        templates::save(
            db,
            None,
            TemplateDef {
                slug: "elevated-api-errors".into(),
                name: "Elevated API errors".into(),
                kind: yasp_model::IncidentKind::Incident,
                title: "Elevated error rates on the API".into(),
                body_md: "Some API requests are failing. We're investigating and will post an update within 30 minutes.".into(),
                status: "investigating".into(),
                impact: yasp_model::Impact::Minor,
                components: api,
            },
            now,
        )
        .await?;
        templates::save(
            db,
            None,
            TemplateDef {
                slug: "database-upgrade".into(),
                name: "Database upgrade".into(),
                kind: yasp_model::IncidentKind::Maintenance,
                title: "Database upgrade".into(),
                body_md:
                    "We're upgrading the primary database. Writes may pause for up to a minute."
                        .into(),
                status: "scheduled".into(),
                impact: yasp_model::Impact::None,
                components: vec![],
            },
            now,
        )
        .await?;
    }
    tracing::info!(base_url, "demo seeded");
    Ok(())
}
