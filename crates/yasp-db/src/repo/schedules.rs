//! Recurring maintenance: a schedule ("every Sunday 02:00–03:00 Europe/Berlin") creates each
//! window as an ordinary scheduled maintenance, `lead_days` ahead, so subscribers hear about
//! it and it starts and completes on its own like any other. Windows already created are
//! recorded, so each is created once even if the schedule is edited or the leader changes.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yasp_model::{ComponentId, UnixMs};

use super::{to_json, validate_name};
use crate::entity::{maintenance_occurrences as mo, maintenance_schedules as ms};
use crate::{Error, Result};

const DAY_MS: i64 = 86_400_000;

/// How often a window repeats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "every", rename_all = "snake_case")]
pub enum Repeat {
    /// Every day.
    Day,
    /// On these weekdays, 1 (Monday) to 7 (Sunday).
    Week {
        /// Weekdays, 1–7.
        days: Vec<u8>,
    },
    /// On this day of the month (the last day in shorter months).
    Month {
        /// Day of the month, 1–31.
        day: u8,
    },
}

/// When windows happen: a repeat, a local start time and a length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// The repeat.
    pub repeat: Repeat,
    /// Local start time, minutes after midnight.
    pub start_minute: u16,
    /// Length in minutes.
    pub duration_min: u32,
}

/// What a schedule creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleDef {
    /// Title of each window.
    pub title: String,
    /// Announcement text (Markdown).
    pub message: Option<String>,
    /// IANA timezone the rule's times are in.
    pub timezone: String,
    /// When.
    pub rule: Rule,
    /// Components under maintenance.
    pub components: Vec<ComponentId>,
    /// How many days ahead windows are announced.
    pub lead_days: u16,
    /// Tell subscribers when a window is announced.
    pub notify: bool,
    /// Off: no new windows (already announced ones stay).
    pub enabled: bool,
}

/// A stored schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Id.
    pub id: Uuid,
    /// Definition.
    pub def: ScheduleDef,
}

/// One window of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Start.
    pub start: UnixMs,
    /// End.
    pub end: UnixMs,
}

impl ScheduleDef {
    fn validate(&self) -> Result<TimeZone> {
        validate_name(&self.title)?;
        let bad = |field: &'static str, reason: &str| Error::Invalid {
            field,
            reason: reason.into(),
        };
        let tz = jiff::tz::db()
            .get(&self.timezone)
            .map_err(|_| bad("timezone", "pick a timezone"))?;
        match &self.rule.repeat {
            Repeat::Day => {}
            Repeat::Week { days }
                if days.is_empty() || days.iter().any(|d| !(1..=7).contains(d)) =>
            {
                return Err(bad("days", "pick at least one weekday"));
            }
            Repeat::Week { .. } => {}
            Repeat::Month { day } if !(1..=31).contains(day) => {
                return Err(bad("day", "a day of the month, 1 to 31"));
            }
            Repeat::Month { .. } => {}
        }
        if self.rule.start_minute >= 24 * 60 {
            return Err(bad("start", "a time of day"));
        }
        if !(5..=7 * 24 * 60).contains(&self.rule.duration_min) {
            return Err(bad("duration", "between 5 minutes and 7 days"));
        }
        if !(1..=60).contains(&self.lead_days) {
            return Err(bad("lead_days", "between 1 and 60 days"));
        }
        if self.message.as_ref().is_some_and(|m| m.len() > 20_000) {
            return Err(bad("message", "too long"));
        }
        Ok(tz)
    }
}

impl Rule {
    fn on(&self, d: Date) -> bool {
        match &self.repeat {
            Repeat::Day => true,
            Repeat::Week { days } => {
                let wd = d.weekday().to_monday_one_offset();
                days.iter().any(|x| i8::try_from(*x).is_ok_and(|x| x == wd))
            }
            Repeat::Month { day } => {
                let last = d.days_in_month();
                d.day() == i8::try_from(*day).unwrap_or(31).min(last)
            }
        }
    }

    /// Windows starting in `[from, to)`, with times read in `tz` (a start that falls in a
    /// daylight-saving gap moves forward, as clocks do).
    #[must_use]
    pub fn windows(&self, tz: &TimeZone, from: UnixMs, to: UnixMs) -> Vec<Window> {
        let Ok(start) = jiff::Timestamp::from_millisecond(from - DAY_MS) else {
            return Vec::new();
        };
        let mut d = start.to_zoned_datetime(tz.clone()).date();
        let (h, m) = (
            i8::try_from(self.start_minute / 60).unwrap_or(0),
            i8::try_from(self.start_minute % 60).unwrap_or(0),
        );
        let mut out = Vec::new();
        for _ in 0..400 {
            if let Ok(z) = d.at(h, m, 0, 0).to_zoned_datetime(tz.clone()) {
                let s = z.timestamp().as_millisecond();
                if s >= to {
                    break;
                }
                if s >= from && self.on(d) {
                    out.push(Window {
                        start: s,
                        end: s + i64::from(self.duration_min) * 60_000,
                    });
                }
            }
            let Ok(next) = d.tomorrow() else { break };
            d = next;
        }
        out
    }
}

fn decode(m: ms::Model) -> Result<Schedule> {
    let rule: Rule = super::from_json("maintenance_schedules", "rule", m.rule)?;
    let components: Vec<Uuid> =
        super::from_json("maintenance_schedules", "components", m.components)?;
    Ok(Schedule {
        id: m.id,
        def: ScheduleDef {
            title: m.title,
            message: m.message,
            timezone: m.timezone,
            rule,
            components: components.into_iter().map(ComponentId::from).collect(),
            lead_days: u16::try_from(m.lead_days).unwrap_or(7),
            notify: m.notify,
            enabled: m.enabled,
        },
    })
}

/// Every schedule, newest first.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Schedule>> {
    ms::Entity::find()
        .order_by_desc(ms::Column::CreatedAt)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// One schedule.
///
/// # Errors
/// Database errors or a corrupt row.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Schedule>> {
    ms::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

fn model(id: Uuid, def: &ScheduleDef, created: UnixMs, now: UnixMs) -> Result<ms::ActiveModel> {
    let comps: Vec<Uuid> = def.components.iter().map(|c| c.uuid()).collect();
    Ok(ms::ActiveModel {
        id: Set(id),
        title: Set(def.title.trim().to_owned()),
        message: Set(def.message.clone().filter(|m| !m.trim().is_empty())),
        timezone: Set(def.timezone.clone()),
        rule: Set(to_json("rule", &def.rule)?),
        components: Set(to_json("components", &comps)?),
        lead_days: Set(i32::from(def.lead_days)),
        notify: Set(def.notify),
        enabled: Set(def.enabled),
        created_at: Set(created),
        updated_at: Set(now),
    })
}

/// Creates a schedule.
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn create<C: ConnectionTrait>(db: &C, def: ScheduleDef, now: UnixMs) -> Result<Schedule> {
    def.validate()?;
    let id = Uuid::now_v7();
    model(id, &def, now, now)?.insert(db).await?;
    Ok(Schedule { id, def })
}

/// Replaces a schedule's definition. Windows already announced are left as they are.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    def: ScheduleDef,
    now: UnixMs,
) -> Result<()> {
    def.validate()?;
    let Some(old) = ms::Entity::find_by_id(id).one(db).await? else {
        return Err(Error::NotFound("schedule"));
    };
    model(id, &def, old.created_at, now)?.update(db).await?;
    Ok(())
}

/// Deletes a schedule. Windows it announced stay, as ordinary maintenance.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(ms::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// Windows of enabled schedules due for announcement at `now` (starting within their lead
/// time) that haven't been created yet.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn due<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<Vec<(Schedule, Window)>> {
    let mut out = Vec::new();
    for s in list(db).await?.into_iter().filter(|s| s.def.enabled) {
        let Ok(tz) = jiff::tz::db().get(&s.def.timezone) else {
            continue;
        };
        let to = now + i64::from(s.def.lead_days) * DAY_MS;
        let done: std::collections::HashSet<i64> = mo::Entity::find()
            .filter(mo::Column::ScheduleId.eq(s.id))
            .filter(mo::Column::StartsAt.gte(now))
            .all(db)
            .await?
            .into_iter()
            .map(|o| o.starts_at)
            .collect();
        for w in s.def.rule.windows(&tz, now, to) {
            if !done.contains(&w.start) {
                out.push((s.clone(), w));
            }
        }
    }
    Ok(out)
}

/// Claims a window before creating it: `false` when it was already claimed, so each window
/// is created once.
///
/// # Errors
/// Database errors.
pub async fn claim<C: ConnectionTrait>(db: &C, schedule: Uuid, start: UnixMs) -> Result<bool> {
    let res = mo::Entity::insert(mo::ActiveModel {
        schedule_id: Set(schedule),
        starts_at: Set(start),
        incident_id: Set(None),
    })
    .on_conflict(
        OnConflict::columns([mo::Column::ScheduleId, mo::Column::StartsAt])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(res > 0)
}

/// Records the maintenance created for a claimed window.
///
/// # Errors
/// Database errors.
pub async fn link<C: ConnectionTrait>(
    db: &C,
    schedule: Uuid,
    start: UnixMs,
    incident: Uuid,
) -> Result<()> {
    mo::Entity::update_many()
        .col_expr(
            mo::Column::IncidentId,
            sea_orm::sea_query::Expr::value(Some(incident)),
        )
        .filter(mo::Column::ScheduleId.eq(schedule))
        .filter(mo::Column::StartsAt.eq(start))
        .exec(db)
        .await?;
    Ok(())
}

/// The next `n` windows of a schedule from `now`, for showing in the dashboard.
#[must_use]
pub fn upcoming(def: &ScheduleDef, now: UnixMs, n: usize) -> Vec<Window> {
    let Ok(tz) = jiff::tz::db().get(&def.timezone) else {
        return Vec::new();
    };
    def.rule
        .windows(&tz, now, now + 400 * DAY_MS)
        .into_iter()
        .take(n)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ms(s: &str, tz: &str) -> UnixMs {
        let dt: jiff::civil::DateTime = s.parse().unwrap();
        dt.to_zoned_datetime(jiff::tz::db().get(tz).unwrap())
            .unwrap()
            .timestamp()
            .as_millisecond()
    }

    #[test]
    fn weekly_windows_follow_local_time_across_dst() {
        let tz = jiff::tz::db().get("Europe/Berlin").unwrap();
        let rule = Rule {
            repeat: Repeat::Week { days: vec![7] },
            start_minute: 2 * 60,
            duration_min: 60,
        };
        // Sundays around the end of daylight saving (25 Oct 2026)
        let got = rule.windows(
            &tz,
            ms("2026-10-17T00:00", "UTC"),
            ms("2026-11-02T00:00", "UTC"),
        );
        assert_eq!(
            got.iter().map(|w| w.start).collect::<Vec<_>>(),
            [
                ms("2026-10-18T02:00", "Europe/Berlin"),
                ms("2026-10-25T02:00", "Europe/Berlin"),
                ms("2026-11-01T02:00", "Europe/Berlin")
            ]
        );
        assert!(got.iter().all(|w| w.end - w.start == 3_600_000));
        assert_eq!(
            got[2].start - got[0].start,
            14 * DAY_MS + 3_600_000,
            "one hour more across the change"
        );
    }

    #[test]
    fn monthly_windows_use_the_last_day_in_short_months() {
        let tz = TimeZone::UTC;
        let rule = Rule {
            repeat: Repeat::Month { day: 31 },
            start_minute: 23 * 60,
            duration_min: 30,
        };
        let got = rule.windows(
            &tz,
            ms("2027-01-01T00:00", "UTC"),
            ms("2027-04-01T00:00", "UTC"),
        );
        assert_eq!(
            got.iter().map(|w| w.start).collect::<Vec<_>>(),
            [
                ms("2027-01-31T23:00", "UTC"),
                ms("2027-02-28T23:00", "UTC"),
                ms("2027-03-31T23:00", "UTC")
            ]
        );
    }
}
