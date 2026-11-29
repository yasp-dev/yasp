//! On-call rotations: members take turns, handing over every `every_days` days at a local time
//! (the first shift starts on `start_date`). An override puts someone else on call for a
//! stretch of time; the latest-starting override covering a moment wins.
//!
//! Alerts reach whoever is on call through an "on-call rotation" alert channel, resolved at the
//! moment an alert is sent.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yasp_model::{UnixMs, UserId};

use super::{from_json, to_json, validate_name};
use crate::entity::{oncall_overrides as oo, oncall_rotations as or};
use crate::{Error, Result};

const T: &str = "oncall_rotations";

/// When shifts change hands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    /// Shift length in days (1: daily, 7: weekly).
    pub every_days: u16,
    /// Local handover time, minutes after midnight.
    pub at_minute: u16,
    /// The first member's first shift starts on this local date.
    #[serde(with = "date_str")]
    pub start_date: Date,
}

/// Dates stored as `YYYY-MM-DD`.
mod date_str {
    use jiff::civil::Date;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(d: &Date, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(d)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Date, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A rotation's definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationDef {
    /// Name, e.g. "Platform on-call".
    pub name: String,
    /// IANA timezone the handover time is in.
    pub timezone: String,
    /// Handover rule.
    pub handoff: Handoff,
    /// Members in turn order.
    pub members: Vec<UserId>,
}

/// A stored rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// Id.
    pub id: Uuid,
    /// Definition.
    pub def: RotationDef,
}

/// Someone covering for the rotation for a while.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    /// Id.
    pub id: Uuid,
    /// Who's on call instead.
    pub user: UserId,
    /// From.
    pub starts_at: UnixMs,
    /// Until.
    pub ends_at: UnixMs,
}

/// One stretch of time with one person on call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shift {
    /// Who.
    pub user: UserId,
    /// From.
    pub starts_at: UnixMs,
    /// Until.
    pub ends_at: UnixMs,
    /// An override, not the regular rotation.
    pub overridden: bool,
}

impl RotationDef {
    fn validate(&self) -> Result<TimeZone> {
        validate_name(&self.name)?;
        let bad = |field: &'static str, reason: &str| Error::Invalid {
            field,
            reason: reason.into(),
        };
        let tz = jiff::tz::db()
            .get(&self.timezone)
            .map_err(|_| bad("timezone", "pick a timezone"))?;
        if !(1..=90).contains(&self.handoff.every_days) {
            return Err(bad("every_days", "shifts last 1 to 90 days"));
        }
        if self.handoff.at_minute >= 24 * 60 {
            return Err(bad("at", "a time of day"));
        }
        if self.members.is_empty() || self.members.len() > 100 {
            return Err(bad("members", "pick who takes turns"));
        }
        Ok(tz)
    }

    /// The regular shift covering `at` (ignoring overrides), or `None` before the rotation
    /// starts or without members.
    #[must_use]
    pub fn shift_at(&self, at: UnixMs) -> Option<Shift> {
        let tz = jiff::tz::db().get(&self.timezone).ok()?;
        let n = i64::try_from(self.members.len()).ok().filter(|n| *n > 0)?;
        let every = i64::from(self.handoff.every_days);
        let (h, m) = (
            i8::try_from(self.handoff.at_minute / 60).ok()?,
            i8::try_from(self.handoff.at_minute % 60).ok()?,
        );
        // the boundary on a given local date, in ms (DST gaps move forward, as clocks do)
        let boundary = |d: Date| -> Option<UnixMs> {
            Some(
                d.at(h, m, 0, 0)
                    .to_zoned_datetime(tz.clone())
                    .ok()?
                    .timestamp()
                    .as_millisecond(),
            )
        };
        let first = boundary(self.handoff.start_date)?;
        if at < first {
            return None;
        }
        let local = jiff::Timestamp::from_millisecond(at)
            .ok()?
            .to_zoned_datetime(tz.clone());
        let mut day = local.date();
        if boundary(day)? > at {
            day = day.yesterday().ok()?;
        }
        let days = i64::from((day - self.handoff.start_date).get_days());
        let k = days.div_euclid(every);
        let start_day = self
            .handoff
            .start_date
            .checked_add(jiff::Span::new().days(k * every))
            .ok()?;
        let end_day = start_day.checked_add(jiff::Span::new().days(every)).ok()?;
        let who = self.members[usize::try_from(k.rem_euclid(n)).ok()?];
        Some(Shift {
            user: who,
            starts_at: boundary(start_day)?,
            ends_at: boundary(end_day)?,
            overridden: false,
        })
    }
}

/// Who is on call at `at`: the latest-starting override covering it, else the rotation.
#[must_use]
pub fn on_call(def: &RotationDef, overrides: &[Override], at: UnixMs) -> Option<Shift> {
    let covering = overrides
        .iter()
        .filter(|o| o.starts_at <= at && at < o.ends_at)
        .max_by_key(|o| o.starts_at);
    if let Some(o) = covering {
        return Some(Shift {
            user: o.user,
            starts_at: o.starts_at,
            ends_at: o.ends_at,
            overridden: true,
        });
    }
    def.shift_at(at)
}

/// The next `n` shifts from `now`, overrides included (for the dashboard).
#[must_use]
pub fn upcoming(def: &RotationDef, overrides: &[Override], now: UnixMs, n: usize) -> Vec<Shift> {
    let mut out: Vec<Shift> = Vec::new();
    let mut t = now;
    while out.len() < n {
        let Some(s) = on_call(def, overrides, t) else {
            // before the rotation starts: jump to its first shift, if any
            let Some(first) = def.shift_at(t.max(0) + 1).or_else(|| {
                let tz = jiff::tz::db().get(&def.timezone).ok()?;
                let ms = def
                    .handoff
                    .start_date
                    .at(0, 0, 0, 0)
                    .to_zoned_datetime(tz)
                    .ok()?
                    .timestamp()
                    .as_millisecond();
                (ms > t)
                    .then(|| def.shift_at(ms + i64::from(def.handoff.at_minute) * 60_000))
                    .flatten()
            }) else {
                break;
            };
            t = first.starts_at;
            continue;
        };
        // an override ends a regular shift early; the next stretch starts where this one stops
        let next_override = overrides
            .iter()
            .filter(|o| o.starts_at > t && o.starts_at < s.ends_at)
            .map(|o| o.starts_at)
            .min();
        let end = next_override.unwrap_or(s.ends_at);
        let clipped = Shift {
            starts_at: s
                .starts_at
                .max(if out.is_empty() { s.starts_at } else { t }),
            ends_at: end,
            ..s
        };
        match out.last_mut() {
            Some(last) if last.user == clipped.user && last.overridden == clipped.overridden => {
                last.ends_at = clipped.ends_at;
            }
            _ => out.push(clipped),
        }
        if end <= t {
            break;
        }
        t = end;
    }
    out
}

fn decode(m: or::Model) -> Result<Rotation> {
    let handoff: Handoff = from_json(T, "rule", m.rule)?;
    let members: Vec<Uuid> = from_json(T, "members", m.members)?;
    Ok(Rotation {
        id: m.id,
        def: RotationDef {
            name: m.name,
            timezone: m.timezone,
            handoff,
            members: members.into_iter().map(UserId::from).collect(),
        },
    })
}

fn model(id: Uuid, def: &RotationDef, created: UnixMs, now: UnixMs) -> Result<or::ActiveModel> {
    let members: Vec<Uuid> = def.members.iter().map(|u| u.uuid()).collect();
    Ok(or::ActiveModel {
        id: Set(id),
        name: Set(def.name.trim().to_owned()),
        timezone: Set(def.timezone.clone()),
        rule: Set(to_json("rule", &def.handoff)?),
        members: Set(to_json("members", &members)?),
        created_at: Set(created),
        updated_at: Set(now),
    })
}

/// Every rotation, by name.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<Rotation>> {
    or::Entity::find()
        .order_by_asc(or::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// One rotation.
///
/// # Errors
/// Database errors or a corrupt row.
pub async fn get<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Option<Rotation>> {
    or::Entity::find_by_id(id)
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// Creates a rotation.
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn create<C: ConnectionTrait>(db: &C, def: RotationDef, now: UnixMs) -> Result<Rotation> {
    def.validate()?;
    let id = Uuid::now_v7();
    model(id, &def, now, now)?.insert(db).await?;
    Ok(Rotation { id, def })
}

/// Replaces a rotation's definition.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    def: RotationDef,
    now: UnixMs,
) -> Result<()> {
    def.validate()?;
    let Some(old) = or::Entity::find_by_id(id).one(db).await? else {
        return Err(Error::NotFound("rotation"));
    };
    model(id, &def, old.created_at, now)?.update(db).await?;
    Ok(())
}

/// Deletes a rotation and its overrides.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(or::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// A rotation's overrides that haven't ended by `now`, earliest first.
///
/// # Errors
/// Database errors.
pub async fn overrides<C: ConnectionTrait>(
    db: &C,
    rotation: Uuid,
    now: UnixMs,
) -> Result<Vec<Override>> {
    Ok(oo::Entity::find()
        .filter(oo::Column::RotationId.eq(rotation))
        .filter(oo::Column::EndsAt.gt(now))
        .order_by_asc(oo::Column::StartsAt)
        .all(db)
        .await?
        .into_iter()
        .map(|m| Override {
            id: m.id,
            user: UserId::from(m.user_id),
            starts_at: m.starts_at,
            ends_at: m.ends_at,
        })
        .collect())
}

/// Puts `user` on call for `rotation` from `starts_at` to `ends_at`.
///
/// # Errors
/// [`Error::Invalid`] for an empty or over-long stretch, or database errors.
pub async fn add_override<C: ConnectionTrait>(
    db: &C,
    rotation: Uuid,
    user: UserId,
    starts_at: UnixMs,
    ends_at: UnixMs,
) -> Result<Override> {
    if ends_at <= starts_at || ends_at - starts_at > 90 * 86_400_000 {
        return Err(Error::Invalid {
            field: "ends_at",
            reason: "the end comes after the start, at most 90 days later".into(),
        });
    }
    let id = Uuid::now_v7();
    oo::ActiveModel {
        id: Set(id),
        rotation_id: Set(rotation),
        user_id: Set(user.uuid()),
        starts_at: Set(starts_at),
        ends_at: Set(ends_at),
    }
    .insert(db)
    .await
    .map_err(|e| match e.sql_err() {
        Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => {
            Error::NotFound("rotation or user")
        }
        _ => Error::Db(e),
    })?;
    Ok(Override {
        id,
        user,
        starts_at,
        ends_at,
    })
}

/// Removes an override.
///
/// # Errors
/// Database errors.
pub async fn remove_override<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    Ok(oo::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// Who is on call for `rotation` right now.
///
/// # Errors
/// Database errors.
pub async fn current<C: ConnectionTrait>(
    db: &C,
    rotation: Uuid,
    now: UnixMs,
) -> Result<Option<Shift>> {
    let Some(r) = get(db, rotation).await? else {
        return Ok(None);
    };
    let o = overrides(db, rotation, now).await?;
    Ok(on_call(&r.def, &o, now))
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

    fn users() -> (UserId, UserId, UserId) {
        (
            UserId::from(Uuid::from_u128(1)),
            UserId::from(Uuid::from_u128(2)),
            UserId::from(Uuid::from_u128(3)),
        )
    }

    fn weekly() -> RotationDef {
        let (a, b, c) = users();
        RotationDef {
            name: "Platform".into(),
            timezone: "Europe/Berlin".into(),
            handoff: Handoff {
                every_days: 7,
                at_minute: 9 * 60,
                start_date: "2026-10-05".parse().unwrap(), // a Monday
            },
            members: vec![a, b, c],
        }
    }

    #[test]
    fn weekly_shifts_rotate_at_the_local_handover() {
        let r = weekly();
        let (a, b, c) = users();
        let at = |s: &str| r.shift_at(ms(s, "Europe/Berlin")).map(|x| x.user);
        assert_eq!(at("2026-10-05T08:59"), None, "before the first shift");
        assert_eq!(at("2026-10-05T09:00"), Some(a));
        assert_eq!(at("2026-10-12T08:59"), Some(a));
        assert_eq!(at("2026-10-12T09:00"), Some(b));
        assert_eq!(at("2026-10-19T12:00"), Some(c));
        assert_eq!(
            at("2026-10-26T09:30"),
            Some(a),
            "back to the start; across the DST change"
        );
        let s = r.shift_at(ms("2026-10-27T00:00", "Europe/Berlin")).unwrap();
        assert_eq!(s.starts_at, ms("2026-10-26T09:00", "Europe/Berlin"));
        assert_eq!(s.ends_at, ms("2026-11-02T09:00", "Europe/Berlin"));
    }

    #[test]
    fn overrides_take_over_and_show_in_upcoming_shifts() {
        let r = weekly();
        let (a, b, c) = users();
        let o = Override {
            id: Uuid::nil(),
            user: c,
            starts_at: ms("2026-10-09T18:00", "Europe/Berlin"),
            ends_at: ms("2026-10-11T18:00", "Europe/Berlin"),
        };
        let now = ms("2026-10-08T12:00", "Europe/Berlin");
        assert_eq!(on_call(&r, std::slice::from_ref(&o), now).unwrap().user, a);
        let weekend = on_call(
            &r,
            std::slice::from_ref(&o),
            ms("2026-10-10T12:00", "Europe/Berlin"),
        )
        .unwrap();
        assert!(weekend.overridden && weekend.user == c);
        let next = upcoming(&r, &[o], now, 4);
        assert_eq!(
            next.iter()
                .map(|s| (s.user, s.overridden))
                .collect::<Vec<_>>(),
            [(a, false), (c, true), (a, false), (b, false)]
        );
        assert_eq!(
            next[1].ends_at, next[2].starts_at,
            "back to the rotation when it ends"
        );
    }
}
