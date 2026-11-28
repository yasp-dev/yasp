//! `yasp demo-seed`: sample components and monitors that check this yasp server itself, so a
//! fresh install shows a live status page right away. Safe to run twice (existing slugs are
//! skipped).

use std::net::SocketAddr;

use yasp_crypto::Keyring;
use yasp_db::DatabaseConnection;
use yasp_db::repo::components::{self, ComponentDef};
use yasp_db::repo::incidents::{self, NewMaintenance};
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
    if incidents::open(db).await?.is_empty() {
        let network = components::list(db)
            .await?
            .into_iter()
            .find(|c| c.def.slug == "network")
            .map(|c| c.id);
        incidents::schedule_maintenance(
            db,
            NewMaintenance {
                title: "Load balancer upgrade".into(),
                body_md:
                    "We're upgrading the load balancers. Expect a few seconds of failed requests."
                        .into(),
                scheduled_start: now + 2 * 86_400_000,
                scheduled_end: now + 2 * 86_400_000 + 3_600_000,
                components: network.into_iter().collect(),
                auto_start: true,
                auto_complete: true,
                notify: false,
                created_by: None,
            },
            now,
        )
        .await?;
    }
    // a group on the page, and templates for the composer
    let page = yasp_db::repo::pages::ensure_default(db, now).await?;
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
