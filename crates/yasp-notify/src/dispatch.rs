//! Fan-out: outbox events → deliveries.

use yasp_db::repo::channels;
use yasp_db::repo::deliveries::{self, NewDelivery};
use yasp_db::repo::{components, events, monitors, pages, subscribers};
use yasp_db::{DatabaseConnection, Result};
use yasp_model::{ComponentId, MonitorId, UnixMs};

/// Events handled per call.
const BATCH: u64 = 100;

/// Whether alerts for this monitor are muted: a component it feeds is under an in-progress
/// maintenance window.
async fn muted(db: &DatabaseConnection, monitor: MonitorId, now: UnixMs) -> Result<bool> {
    for c in components::of_monitor(db, monitor).await? {
        if components::context(db, c, now).await?.in_maintenance {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fans out pending events. Returns how many events were processed.
///
/// # Errors
/// Database errors (the event stays pending and is retried next time).
pub async fn fan_out(db: &DatabaseConnection, now: UnixMs) -> Result<usize> {
    let pending = events::pending(db, BATCH).await?;
    for e in &pending {
        let mut items = Vec::new();
        if let (Some(kind), Some(monitor)) =
            (e.event.kind.strip_prefix("monitor."), e.event.monitor_id)
        {
            let wants = match kind {
                "degraded" => monitors::get(db, monitor)
                    .await?
                    .is_some_and(|m| m.def.alert_degraded),
                _ => true,
            };
            if wants && !muted(db, monitor, now).await? {
                let targets = if kind == "escalated" {
                    let mut v = Vec::new();
                    for id in e
                        .event
                        .payload
                        .get("channels")
                        .and_then(|c| c.as_array())
                        .into_iter()
                        .flatten()
                    {
                        if let Some(c) = id.as_str().and_then(|s| s.parse().ok())
                            && let Some(ch) = channels::get(db, c).await?.filter(|c| c.enabled)
                        {
                            v.push(ch);
                        }
                    }
                    v
                } else {
                    channels::alert_targets(db, monitor).await?
                };
                for c in targets {
                    items.push(NewDelivery {
                        event_id: e.id,
                        target_kind: "channel",
                        target_id: c.id,
                        transport: c.config.kind().to_owned(),
                        run_at: now,
                    });
                }
            }
        }
        // about the install itself (a theme withdrawn from the gallery): every enabled channel
        if e.event.kind.starts_with("theme.") {
            for c in channels::list(db).await?.into_iter().filter(|c| c.enabled) {
                items.push(NewDelivery {
                    event_id: e.id,
                    target_kind: "channel",
                    target_id: c.id,
                    transport: c.config.kind().to_owned(),
                    run_at: now,
                });
            }
        }
        if let Some(sub) = e.event.kind.strip_prefix("subscriber.") {
            // confirmation and "already subscribed" mails go to one subscriber, right away
            if let Some(id) = e
                .event
                .payload
                .get("subscriber_id")
                .and_then(|v| v.as_str())
                .and_then(|v| v.parse::<uuid::Uuid>().ok())
                && matches!(sub, "confirm" | "already")
            {
                // by email, or posted to the Slack, Teams or webhook address being confirmed
                let transport = subscribers::get(db, id)
                    .await?
                    .map_or("email", |s| s.kind.as_str());
                items.push(NewDelivery {
                    event_id: e.id,
                    target_kind: "subscriber",
                    target_id: id,
                    transport: transport.into(),
                    run_at: now,
                });
            }
        } else if e.event.notify_subscribers {
            let comps: Vec<ComponentId> = e
                .event
                .payload
                .get("component_ids")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|c| c.as_str()?.parse().ok()).collect())
                .unwrap_or_default();
            // components limited to some audience never reach subscribers; an incident that
            // only touches those isn't sent at all
            let restricted: Vec<ComponentId> = yasp_db::repo::components::list(db)
                .await?
                .into_iter()
                .filter(|c| !c.def.audience.is_empty())
                .map(|c| c.id)
                .collect();
            let all_restricted = !comps.is_empty() && comps.iter().all(|c| restricted.contains(c));
            let comps: Vec<ComponentId> = comps
                .into_iter()
                .filter(|c| !restricted.contains(c))
                .collect();
            // every page the incident appears on: the main page always, others when it
            // affects one of their components
            for page in pages::list(db)
                .await?
                .into_iter()
                .filter(|_| !all_restricted)
            {
                let shown_here = page.is_default || {
                    let mine = pages::component_ids(db, &page).await?;
                    comps.iter().any(|c| mine.contains(c))
                };
                if !shown_here {
                    continue;
                }
                // held so an editor can undo a mistaken post
                let run_at = (e.created_at + i64::from(page.hold_seconds) * 1000).max(now);
                for (id, kind) in subscribers::recipients(db, page.id, &comps).await? {
                    items.push(NewDelivery {
                        event_id: e.id,
                        target_kind: "subscriber",
                        target_id: id,
                        transport: kind.as_str().to_owned(),
                        run_at,
                    });
                }
            }
        }
        let n = deliveries::enqueue(db, &items, now).await?;
        events::mark_fanned_out(db, e.id, u32::try_from(n).unwrap_or(u32::MAX), now).await?;
    }
    Ok(pending.len())
}

/// Raises `monitor.escalated` for episodes nobody acknowledged in time (once each).
///
/// # Errors
/// Database errors.
pub async fn escalate(db: &DatabaseConnection, now: UnixMs) -> Result<usize> {
    let due = yasp_db::repo::alerts::due(db, now).await?;
    for (ep, rule) in &due {
        let Some(m) = monitors::get(db, ep.monitor_id).await? else {
            continue;
        };
        events::append(
            db,
            events::NewEvent {
                kind: "monitor.escalated".into(),
                payload: serde_json::json!({
                    "monitor_id": ep.monitor_id, "slug": m.def.slug, "name": m.def.name,
                    "episode_id": ep.id, "after_min": rule.after_s / 60, "channels": rule.channels,
                }),
                incident_id: None,
                monitor_id: Some(ep.monitor_id),
                notify_subscribers: false,
            },
            now,
        )
        .await?;
        yasp_db::repo::alerts::mark_escalated(db, ep.id, now).await?;
        tracing::info!(monitor = %ep.monitor_id, "escalated: nobody acknowledged the alert");
    }
    Ok(due.len())
}
