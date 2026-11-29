//! Insights: how incidents went (how many, how long they lasted, how quickly they were
//! declared, which components they hit, month by month) and how many people read each status
//! page, hour by hour, next to the incidents that brought them there. Page views are anonymous
//! counts (see [`crate::views`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;
use yasp_db::repo::{components, incidents, page_views, pages};
use yasp_model::{Impact, IncidentKind, Role};

use super::{Nav, render};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/insights", get(show))
}

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;

#[derive(Deserialize, Default)]
struct InsightsQuery {
    /// Incident window in days: 30, 90 (default) or 365.
    days: Option<i64>,
    /// The page whose visitors to show (default: the main page).
    page: Option<String>,
}

struct CompLine {
    name: String,
    incidents: usize,
    impact: String,
    mttr: String,
}

#[derive(Template)]
#[template(path = "admin/insights.html")]
struct InsightsTpl {
    nav: Nav,
    days: i64,
    total: usize,
    open: usize,
    mttr: String,
    median: String,
    declare: String,
    auto_share: String,
    by_impact: Vec<(&'static str, usize)>,
    /// Incidents per month, stacked by impact.
    months_svg: String,
    months: Vec<String>,
    comps: Vec<CompLine>,
    /// Every page: (id, name, the one shown).
    pages: Vec<(String, String, bool)>,
    page_id: String,
    views_24h: String,
    views_7d: String,
    views_30d: String,
    busiest: String,
    hours_svg: String,
    days_svg: String,
}

/// "3 h 12 min", "45 min", "under 1 min", or a dash.
fn span(ms: Option<i64>) -> String {
    let Some(ms) = ms else {
        return "–".into();
    };
    let m = ms / 60_000;
    match m {
        0 => "under 1 min".into(),
        1..=59 => format!("{m} min"),
        60..=2879 => format!("{} h {} min", m / 60, m % 60),
        _ => format!("{} days", m / 1440),
    }
}

fn mean(v: &[i64]) -> Option<i64> {
    (!v.is_empty()).then(|| v.iter().sum::<i64>() / i64::try_from(v.len()).unwrap_or(1))
}

fn median(v: &[i64]) -> Option<i64> {
    let mut s = v.to_vec();
    s.sort_unstable();
    let n = s.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(s[n / 2]),
        _ => Some((s[n / 2 - 1] + s[n / 2]) / 2),
    }
}

fn count(n: i64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Vertical bars, `values` against `top`; `shade` marks columns (incidents) behind them.
fn bars_svg(values: &[i64], shade: &[bool]) -> String {
    let n = values.len().max(1);
    let top = values.iter().copied().max().unwrap_or(0).max(1);
    let mut svg = format!(
        r#"<svg viewBox="0 0 {n} 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    for (i, on) in shade.iter().enumerate() {
        if *on {
            let _ = write!(
                svg,
                r#"<rect class="shade" x="{i}" y="0" width="1" height="100"/>"#
            );
        }
    }
    for (i, v) in values.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let h = (*v as f64 / top as f64) * 96.0;
        if *v > 0 {
            let _ = write!(
                svg,
                r#"<rect class="bar" x="{:.2}" y="{:.2}" width="0.76" height="{h:.2}"/>"#,
                i as f64 + 0.12,
                100.0 - h
            );
        }
    }
    svg.push_str("</svg>");
    svg
}

/// Monthly incident counts stacked by impact (critical at the bottom).
fn stacked_svg(months: &[[usize; 4]]) -> String {
    let n = months.len().max(1);
    let top = months
        .iter()
        .map(|m| m.iter().sum::<usize>())
        .max()
        .unwrap_or(0)
        .max(1);
    let mut svg = format!(
        r#"<svg viewBox="0 0 {n} 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    for (i, m) in months.iter().enumerate() {
        let mut y = 100.0;
        for (k, class) in ["critical", "major", "minor", "none"].iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let h = m[k] as f64 / top as f64 * 96.0;
            if h > 0.0 {
                y -= h;
                let _ = write!(
                    svg,
                    r#"<rect class="imp {class}" x="{:.2}" y="{y:.2}" width="0.7" height="{h:.2}"/>"#,
                    i as f64 + 0.15
                );
            }
        }
    }
    svg.push_str("</svg>");
    svg
}

fn impact_slot(i: Impact) -> usize {
    match i {
        Impact::Critical => 0,
        Impact::Major => 1,
        Impact::Minor => 2,
        Impact::None => 3,
    }
}

async fn show(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<InsightsQuery>,
) -> Response {
    if let Err(r) = user.require(Role::Viewer) {
        return r;
    }
    let days = match q.days {
        Some(30) => 30,
        Some(365) => 365,
        _ => 90,
    };
    let built: yasp_db::Result<InsightsTpl> = async {
        let now = yasp_db::now_ms();
        let from = now - days * DAY;
        let all = incidents::between(&st.db, from, now + 1).await?;
        let list: Vec<&incidents::Incident> = all
            .iter()
            .filter(|i| i.kind == IncidentKind::Incident && i.published_at.is_some())
            .filter(|i| i.started_at.unwrap_or(i.created_at) >= from)
            .collect();
        let start = |i: &incidents::Incident| i.started_at.unwrap_or(i.created_at);
        let durations: Vec<i64> = list
            .iter()
            .filter_map(|i| i.resolved_at.map(|r| (r - start(i)).max(0)))
            .collect();
        // how long from the problem starting to the incident existing (detection and
        // declaring); backfilled ones were written up afterwards, so they don't count
        let declare: Vec<i64> = list
            .iter()
            .filter(|i| !i.backfilled)
            .map(|i| (i.created_at - start(i)).max(0))
            .collect();
        let auto = list.iter().filter(|i| i.auto).count();
        let mut by_impact = [0usize; 4];
        for i in &list {
            by_impact[impact_slot(i.impact)] += 1;
        }
        // the last 12 months, oldest first
        let today = jiff::Timestamp::from_millisecond(now)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        let first = today.first_of_month();
        let mut month_starts = Vec::new();
        for k in (0..12).rev() {
            if let Ok(d) = first.checked_sub(jiff::Span::new().months(k)) {
                month_starts.push(d);
            }
        }
        let year_from = month_starts
            .first()
            .and_then(|d| d.to_zoned_datetime(jiff::tz::TimeZone::UTC).ok())
            .map_or(now - 365 * DAY, |z| z.timestamp().as_millisecond());
        let year = incidents::between(&st.db, year_from, now + 1).await?;
        let mut months = vec![[0usize; 4]; month_starts.len()];
        for i in year
            .iter()
            .filter(|i| i.kind == IncidentKind::Incident && i.published_at.is_some())
        {
            let d = jiff::Timestamp::from_millisecond(start(i))
                .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
                .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .date();
            if let Some(k) = month_starts
                .iter()
                .position(|m| m.year() == d.year() && m.month() == d.month())
            {
                months[k][impact_slot(i.impact)] += 1;
            }
        }
        let month_labels = month_starts
            .iter()
            .map(|d| d.strftime("%b").to_string())
            .collect();
        // components: how often each was hit and for how long
        let names: BTreeMap<_, _> = components::list(&st.db)
            .await?
            .into_iter()
            .map(|c| (c.id, c.def.name))
            .collect();
        let mut per: BTreeMap<String, (usize, i64, Vec<i64>)> = BTreeMap::new();
        for i in &list {
            let dur = i.resolved_at.unwrap_or(now) - start(i);
            for (c, _) in &i.components {
                if let Some(n) = names.get(c) {
                    let e = per.entry(n.clone()).or_default();
                    e.0 += 1;
                    e.1 += dur.max(0);
                    if let Some(r) = i.resolved_at {
                        e.2.push((r - start(i)).max(0));
                    }
                }
            }
        }
        let mut comps: Vec<CompLine> = per
            .into_iter()
            .map(|(name, (n, total, durs))| CompLine {
                name,
                incidents: n,
                impact: span(Some(total)),
                mttr: span(mean(&durs)),
            })
            .collect();
        comps.sort_by(|a, b| {
            b.incidents
                .cmp(&a.incidents)
                .then_with(|| a.name.cmp(&b.name))
        });
        comps.truncate(15);

        // visitors
        let all_pages = pages::list(&st.db).await?;
        let page = match q
            .page
            .as_deref()
            .and_then(|p| p.parse::<yasp_model::PageId>().ok())
        {
            Some(id) => all_pages.iter().find(|p| p.id == id),
            None => all_pages.iter().find(|p| p.is_default),
        }
        .or_else(|| all_pages.first())
        .cloned();
        let (mut hours, mut daily, mut hour_shade, mut day_shade) = (
            vec![0i64; 48],
            vec![0i64; 30],
            vec![false; 48],
            vec![false; 30],
        );
        let (mut v24, mut v7, mut v30, mut busiest) = (0i64, 0i64, 0i64, None::<(i64, i64)>);
        let hour_now = now - now.rem_euclid(HOUR);
        let day_now = now - now.rem_euclid(DAY);
        if let Some(p) = &page {
            for (h, n) in page_views::hourly(&st.db, p.id, day_now - 29 * DAY, now + HOUR).await? {
                if h > now - DAY {
                    v24 += n;
                }
                if h > now - 7 * DAY {
                    v7 += n;
                }
                v30 += n;
                if busiest.is_none_or(|(_, b)| n > b) {
                    busiest = Some((h, n));
                }
                let hi = (h - (hour_now - 47 * HOUR)) / HOUR;
                if let Some(slot) = usize::try_from(hi).ok().and_then(|i| hours.get_mut(i)) {
                    *slot += n;
                }
                let di = (h - (day_now - 29 * DAY)) / DAY;
                if let Some(slot) = usize::try_from(di).ok().and_then(|i| daily.get_mut(i)) {
                    *slot += n;
                }
            }
            // shade the hours and days an incident was open
            for i in all.iter().filter(|i| i.kind == IncidentKind::Incident) {
                let (s, e) = (start(i), i.resolved_at.unwrap_or(now));
                for (k, on) in hour_shade.iter_mut().enumerate() {
                    let h0 = hour_now - 47 * HOUR + i64::try_from(k).unwrap_or(0) * HOUR;
                    *on |= s < h0 + HOUR && e > h0;
                }
                for (k, on) in day_shade.iter_mut().enumerate() {
                    let d0 = day_now - 29 * DAY + i64::try_from(k).unwrap_or(0) * DAY;
                    *on |= s < d0 + DAY && e > d0;
                }
            }
        }
        Ok(InsightsTpl {
            nav: Nav::new(&user, "insights", None),
            days,
            total: list.len(),
            open: list.iter().filter(|i| i.resolved_at.is_none()).count(),
            mttr: span(mean(&durations)),
            median: span(median(&durations)),
            declare: span(median(&declare)),
            auto_share: if list.is_empty() {
                "–".into()
            } else {
                format!("{}%", auto * 100 / list.len())
            },
            by_impact: vec![
                ("Critical", by_impact[0]),
                ("Major", by_impact[1]),
                ("Minor", by_impact[2]),
                ("None", by_impact[3]),
            ],
            months_svg: stacked_svg(&months),
            months: month_labels,
            comps,
            pages: all_pages
                .iter()
                .map(|p| {
                    (
                        p.id.to_string(),
                        p.name.clone(),
                        page.as_ref().is_some_and(|x| x.id == p.id),
                    )
                })
                .collect(),
            page_id: page.as_ref().map(|p| p.id.to_string()).unwrap_or_default(),
            views_24h: count(v24),
            views_7d: count(v7),
            views_30d: count(v30),
            busiest: busiest.filter(|(_, n)| *n > 0).map_or_else(
                || "–".into(),
                |(h, n)| {
                    let at = jiff::Timestamp::from_millisecond(h)
                        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
                        .strftime("%b %-d, %H:00 UTC");
                    format!("{} views, {at}", count(n))
                },
            ),
            hours_svg: bars_svg(&hours, &hour_shade),
            days_svg: bars_svg(&daily, &day_shade),
        })
    }
    .await;
    match built {
        Ok(t) => render(&t),
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{count, median, span};

    #[test]
    fn formatting() {
        assert_eq!(span(Some(30_000)), "under 1 min");
        assert_eq!(span(Some(45 * 60_000)), "45 min");
        assert_eq!(span(Some(192 * 60_000)), "3 h 12 min");
        assert_eq!(span(None), "–");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(median(&[5, 1, 9]), Some(5));
        assert_eq!(median(&[4, 10]), Some(7));
    }
}
