//! Monthly uptime reports: per component, the month's uptime against its SLA target,
//! downtime, the error budget left, the longest outage, incidents, and the service credit
//! the standard tiers suggest. Printable (save as PDF) and exportable as CSV.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::Deserialize;
use yasp_db::repo::{components, groups, incidents, pages, state};
use yasp_engine::{Breakdown, PartialWeight};
use yasp_model::{ComponentStatus, IncidentKind};

use super::{Nav, render};
use crate::AppState;
use crate::auth::{CurrentUser, internal_error};
use crate::filters;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/reports", get(page))
        .route("/reports.csv", get(csv))
}

#[derive(Deserialize, Default)]
pub(crate) struct MonthQuery {
    month: Option<String>,
}

pub(crate) struct Row {
    name: String,
    uptime: String,
    target: String,
    /// `met`, `missed` or `none`.
    verdict: &'static str,
    down: String,
    partial: String,
    maintenance: String,
    budget: String,
    budget_pct: u32,
    longest: String,
    incidents: usize,
    credit: &'static str,
}

#[derive(Template)]
#[template(path = "admin/reports.html")]
struct ReportTpl {
    nav: Nav,
    month: String,
    label: String,
    prev: String,
    next: Option<String>,
    rows: Vec<Row>,
    overall: String,
    met: usize,
    missed: usize,
    tz: String,
}

fn minutes(ms: i64) -> String {
    let m = ms / 60_000;
    match m {
        0 if ms > 0 => "under 1 min".into(),
        0 => "none".into(),
        1..=59 => format!("{m} min"),
        _ => format!("{} h {} min", m / 60, m % 60),
    }
}

/// The suggested credit (standard SLA tiers) for an uptime against a target.
fn credit(uptime: u16, target: u16) -> &'static str {
    if uptime >= target {
        "none"
    } else if uptime >= 9900 {
        "10%"
    } else if uptime >= 9500 {
        "25%"
    } else {
        "100%"
    }
}

async fn build(
    st: &AppState,
    q: &MonthQuery,
) -> yasp_db::Result<(
    String,
    String,
    String,
    Option<String>,
    Vec<Row>,
    String,
    String,
)> {
    let page = pages::ensure_default(&st.db, yasp_db::now_ms()).await?;
    let tz = TimeZone::get(&page.timezone).unwrap_or(TimeZone::UTC);
    let now = yasp_db::now_ms();
    let today = jiff::Timestamp::from_millisecond(now)
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(tz.clone())
        .date();
    let first = q
        .month
        .as_deref()
        .and_then(|m| format!("{m}-01").parse::<Date>().ok())
        .unwrap_or_else(|| today.first_of_month());
    let next_first = first.last_of_month().tomorrow().unwrap_or(first);
    let ms = |d: Date| {
        d.to_zoned_datetime(tz.clone())
            .map_or(0, |z| z.timestamp().as_millisecond())
    };
    let (from, to) = (ms(first), ms(next_first));
    let month = first.strftime("%Y-%m").to_string();
    let label = first.strftime("%B %Y").to_string();
    let prev = first
        .yesterday()
        .unwrap_or(first)
        .strftime("%Y-%m")
        .to_string();
    let next = (next_first <= today).then(|| next_first.strftime("%Y-%m").to_string());

    let mut all = components::list(&st.db).await?;
    let lay = groups::layout(&st.db, page.id).await?;
    groups::sort_by_layout(&mut all, |c| c.id, |c| c.def.name.clone(), &lay);
    let month_incidents = incidents::between(&st.db, from, to).await?;
    let mut rows = Vec::new();
    let mut total = Breakdown::default();
    for c in &all {
        let ivs = state::component_intervals(&st.db, c.id, from, to).await?;
        let b = Breakdown::of(&ivs, from, to, now);
        total += b;
        let up = b.uptime(PartialWeight::DEFAULT);
        let measured = b.operational + b.degraded + b.partial + b.major;
        let weighted_down = b.major + b.partial * 3 / 10;
        // the longest stretch of partial or major outage, clipped to the month
        let longest = ivs
            .iter()
            .filter(|i| {
                matches!(
                    i.status,
                    Some(ComponentStatus::MajorOutage | ComponentStatus::PartialOutage)
                )
            })
            .map(|i| i.end.unwrap_or(now).min(to).min(now) - i.start.max(from))
            .max()
            .unwrap_or(0)
            .max(0);
        let n_inc = month_incidents
            .iter()
            .filter(|i| {
                i.kind == IncidentKind::Incident && i.components.iter().any(|(x, _)| *x == c.id)
            })
            .count();
        let (target, verdict, budget, budget_pct, cr) = match (c.def.sla_target, up) {
            (Some(t), Some(u)) => {
                let allowed = measured * i64::from(10_000 - t) / 10_000;
                let left = allowed - weighted_down;
                let pct = if allowed > 0 {
                    u32::try_from((left.max(0) * 100 / allowed).clamp(0, 100)).unwrap_or(0)
                } else {
                    0
                };
                (
                    format!("{}.{:02}%", t / 100, t % 100),
                    if u.hundredths() >= t { "met" } else { "missed" },
                    if left >= 0 {
                        format!("{} left", minutes(left))
                    } else {
                        format!("{} over", minutes(-left))
                    },
                    pct,
                    credit(u.hundredths(), t),
                )
            }
            (Some(t), None) => (
                format!("{}.{:02}%", t / 100, t % 100),
                "none",
                "no data".into(),
                0,
                "none",
            ),
            (None, _) => ("–".into(), "none", "–".into(), 0, "–"),
        };
        rows.push(Row {
            name: c.def.name.clone(),
            uptime: up.map_or_else(|| "no data".into(), |u| u.to_string()),
            target,
            verdict,
            down: minutes(b.major),
            partial: minutes(b.partial),
            maintenance: minutes(b.maintenance),
            budget,
            budget_pct,
            longest: minutes(longest),
            incidents: n_inc,
            credit: cr,
        });
    }
    let overall = total
        .uptime(PartialWeight::DEFAULT)
        .map_or_else(|| "no data".into(), |u| u.to_string());
    Ok((month, label, prev, next, rows, overall, page.timezone))
}

async fn page(
    State(st): State<AppState>,
    user: CurrentUser,
    Query(q): Query<MonthQuery>,
) -> Response {
    match build(&st, &q).await {
        Ok((month, label, prev, next, rows, overall, tz)) => {
            let met = rows.iter().filter(|r| r.verdict == "met").count();
            let missed = rows.iter().filter(|r| r.verdict == "missed").count();
            render(&ReportTpl {
                nav: Nav::new(&user, "reports", None),
                month,
                label,
                prev,
                next,
                rows,
                overall,
                met,
                missed,
                tz,
            })
        }
        Err(e) => internal_error(e),
    }
}

fn cell(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

async fn csv(
    State(st): State<AppState>,
    _user: CurrentUser,
    Query(q): Query<MonthQuery>,
) -> Response {
    match build(&st, &q).await {
        Ok((month, _, _, _, rows, overall, _)) => {
            let mut out = String::from(
                "component,uptime,target,sla,major_outage,partial_outage,maintenance,error_budget,longest_outage,incidents,suggested_credit\n",
            );
            for r in &rows {
                out.push_str(
                    &[
                        cell(&r.name),
                        cell(&r.uptime),
                        cell(&r.target),
                        cell(r.verdict),
                        cell(&r.down),
                        cell(&r.partial),
                        cell(&r.maintenance),
                        cell(&r.budget),
                        cell(&r.longest),
                        r.incidents.to_string(),
                        cell(r.credit),
                    ]
                    .join(","),
                );
                out.push('\n');
            }
            out.push_str(&format!(
                "{},{},,,,,,,,,\n",
                cell("All components"),
                cell(&overall)
            ));
            (
                [
                    ("content-type", "text/csv; charset=utf-8".to_owned()),
                    (
                        "content-disposition",
                        format!("attachment; filename=\"uptime-{month}.csv\""),
                    ),
                    ("cache-control", "no-store".to_owned()),
                ],
                out,
            )
                .into_response()
        }
        Err(e) => internal_error(e),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn credit_tiers() {
        assert_eq!(super::credit(9995, 9990), "none");
        assert_eq!(super::credit(9950, 9990), "10%");
        assert_eq!(super::credit(9700, 9990), "25%");
        assert_eq!(super::credit(9000, 9990), "100%");
    }
}
