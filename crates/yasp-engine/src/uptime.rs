//! Uptime and bar maths over `component_status_intervals` (plan §7.7).
//!
//! `uptime = 1 − (major + w × partial) / (window − maintenance − no_data)`, where `w` is the
//! partial-outage weight (default 0.3). Degraded counts as up. Percentages are **floored** to
//! two decimals, so 100.00 % appears only when there was no downtime at all.
//!
//! Day boundaries depend on the page timezone. The caller computes them (with `jiff`) and
//! passes plain millisecond windows, which keeps this crate free of timezone data.

use std::fmt;
use std::ops::{Add, AddAssign};

use yasp_model::{ComponentStatus, UnixMs};

/// One row of `component_status_intervals`. `status: None` is a recorded "no data" gap
/// (for example, the center was down).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    /// Status during the interval, or `None` for no data.
    pub status: Option<ComponentStatus>,
    /// Start (inclusive).
    pub start: UnixMs,
    /// End (exclusive); `None` while the interval is still open.
    pub end: Option<UnixMs>,
}

/// Milliseconds spent in each status within a window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Breakdown {
    /// Operational.
    pub operational: i64,
    /// Degraded performance (counts as up).
    pub degraded: i64,
    /// Partial outage.
    pub partial: i64,
    /// Major outage.
    pub major: i64,
    /// Under maintenance (excluded from uptime).
    pub maintenance: i64,
    /// No data: before the first interval, or recorded gaps (excluded from uptime).
    pub no_data: i64,
}

impl Breakdown {
    /// Breaks down `[from, to)` using `intervals`, which must be sorted and
    /// non-overlapping (true by construction). Time after `now` is not counted at all, so
    /// today's bar covers only the elapsed part of the day.
    #[must_use]
    pub fn of(intervals: &[Interval], from: UnixMs, to: UnixMs, now: UnixMs) -> Self {
        let end = to.min(now);
        let mut b = Self::default();
        if end <= from {
            return b;
        }
        let mut covered = 0;
        for iv in intervals {
            let s = iv.start.max(from);
            let e = iv.end.unwrap_or(now).min(end);
            if e > s {
                b.credit(iv.status, e - s);
                covered += e - s;
            }
        }
        b.no_data += (end - from - covered).max(0);
        b
    }

    fn credit(&mut self, status: Option<ComponentStatus>, ms: i64) {
        let slot = match status {
            Some(ComponentStatus::Operational) => &mut self.operational,
            Some(ComponentStatus::DegradedPerformance) => &mut self.degraded,
            Some(ComponentStatus::PartialOutage) => &mut self.partial,
            Some(ComponentStatus::MajorOutage) => &mut self.major,
            Some(ComponentStatus::UnderMaintenance) => &mut self.maintenance,
            None => &mut self.no_data,
        };
        *slot += ms;
    }

    /// The worst status present (the bar colour), or `None` if the window has no data.
    #[must_use]
    pub fn worst(&self) -> Option<ComponentStatus> {
        [
            (ComponentStatus::Operational, self.operational),
            (ComponentStatus::UnderMaintenance, self.maintenance),
            (ComponentStatus::DegradedPerformance, self.degraded),
            (ComponentStatus::PartialOutage, self.partial),
            (ComponentStatus::MajorOutage, self.major),
        ]
        .into_iter()
        .filter(|(_, ms)| *ms > 0)
        .map(|(s, _)| s)
        .max_by_key(|s| s.severity())
    }

    /// Uptime over the window, or `None` when nothing measurable remains (all maintenance,
    /// no data, or future).
    #[must_use]
    pub fn uptime(&self, weight: PartialWeight) -> Option<Uptime> {
        let den = i128::from(self.operational)
            + i128::from(self.degraded)
            + i128::from(self.partial)
            + i128::from(self.major);
        if den <= 0 {
            return None;
        }
        let bad = i128::from(self.major) * 1000 + i128::from(self.partial) * i128::from(weight.0);
        let hundredths = (den * 1000 - bad) * 10_000 / (den * 1000);
        Some(Uptime(
            u16::try_from(hundredths.clamp(0, 10_000)).unwrap_or(0),
        ))
    }
}

impl Add for Breakdown {
    type Output = Self;
    fn add(mut self, rhs: Self) -> Self {
        self += rhs;
        self
    }
}

impl AddAssign for Breakdown {
    fn add_assign(&mut self, rhs: Self) {
        self.operational += rhs.operational;
        self.degraded += rhs.degraded;
        self.partial += rhs.partial;
        self.major += rhs.major;
        self.maintenance += rhs.maintenance;
        self.no_data += rhs.no_data;
    }
}

/// How much of a partial outage counts as downtime, in permille (0–1000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartialWeight(u16);

impl PartialWeight {
    /// 0.3, following the Statuspage convention (plan open question 5).
    pub const DEFAULT: Self = Self(300);

    /// A weight in permille, clamped to 1000.
    #[must_use]
    pub const fn permille(p: u16) -> Self {
        Self(if p > 1000 { 1000 } else { p })
    }
}

impl Default for PartialWeight {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An uptime percentage, floored to hundredths (`9995` = 99.95 %).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uptime(u16);

impl Uptime {
    /// Hundredths of a percent, 0–10000.
    #[must_use]
    pub const fn hundredths(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Uptime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}%", self.0 / 100, self.0 % 100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComponentStatus::*;

    const H: i64 = 3_600_000;
    const DAY: i64 = 24 * H;

    fn iv(status: Option<ComponentStatus>, start: i64, end: Option<i64>) -> Interval {
        Interval { status, start, end }
    }

    #[test]
    fn breakdown_clips_to_window_and_now() {
        let ivs = [
            iv(Some(Operational), -DAY, Some(10 * H)),
            iv(Some(MajorOutage), 10 * H, Some(11 * H)),
            iv(Some(Operational), 11 * H, None),
        ];
        let b = Breakdown::of(&ivs, 0, DAY, 2 * DAY);
        assert_eq!(b.operational, 23 * H);
        assert_eq!(b.major, H);
        assert_eq!(b.no_data, 0);
        // Today, 12 h in: the future is not counted.
        let today = Breakdown::of(&ivs, 0, DAY, 12 * H);
        assert_eq!(today.operational + today.major, 12 * H);
        // A future day is empty.
        assert_eq!(Breakdown::of(&ivs, DAY, 2 * DAY, DAY), Breakdown::default());
    }

    #[test]
    fn time_before_first_interval_is_no_data() {
        let ivs = [iv(Some(Operational), 6 * H, None)];
        let b = Breakdown::of(&ivs, 0, DAY, DAY);
        assert_eq!((b.no_data, b.operational), (6 * H, 18 * H));
        assert_eq!(
            b.uptime(PartialWeight::DEFAULT).map(|u| u.to_string()),
            Some("100.00%".into())
        );
        assert_eq!(Breakdown::of(&[], 0, DAY, DAY).worst(), None);
    }

    #[test]
    fn uptime_golden() {
        let w = PartialWeight::DEFAULT;
        let b = |op, partial, major, maint| Breakdown {
            operational: op,
            partial,
            major,
            maintenance: maint,
            ..Breakdown::default()
        };
        let pct = |b: Breakdown| b.uptime(w).map(|u| u.to_string());
        assert_eq!(pct(b(DAY, 0, 0, 0)), Some("100.00%".into()));
        assert_eq!(pct(b(23 * H, 0, H, 0)), Some("95.83%".into())); // 95.8333…
        assert_eq!(pct(b(23 * H, H, 0, 0)), Some("98.75%".into())); // 1 − 0.3/24
        assert_eq!(pct(b(20 * H, 0, H, 3 * H)), Some("95.23%".into())); // 20/21
        assert_eq!(pct(b(0, 0, 0, DAY)), None);
        // One second of major outage in 90 days still isn't 100 %.
        assert_eq!(pct(b(90 * DAY - 1000, 0, 1000, 0)), Some("99.99%".into()));
        // Weight 1.0 counts partial like major; weight 0 ignores it.
        assert_eq!(
            b(23 * H, H, 0, 0)
                .uptime(PartialWeight::permille(1000))
                .map(|u| u.to_string()),
            Some("95.83%".into())
        );
        assert_eq!(
            b(23 * H, H, 0, 0)
                .uptime(PartialWeight::permille(0))
                .map(|u| u.to_string()),
            Some("100.00%".into())
        );
    }

    #[test]
    fn worst_is_the_bar_colour() {
        let b = Breakdown {
            operational: 10,
            maintenance: 5,
            degraded: 1,
            ..Breakdown::default()
        };
        assert_eq!(b.worst(), Some(DegradedPerformance));
        let m = Breakdown {
            operational: 10,
            maintenance: 5,
            ..Breakdown::default()
        };
        assert_eq!(m.worst(), Some(UnderMaintenance));
    }

    #[test]
    fn breakdowns_add_up() {
        let ivs = [
            iv(Some(Operational), 0, Some(30 * H)),
            iv(Some(PartialOutage), 30 * H, Some(31 * H)),
            iv(None, 31 * H, Some(32 * H)),
            iv(Some(Operational), 32 * H, None),
        ];
        let days =
            Breakdown::of(&ivs, 0, DAY, 3 * DAY) + Breakdown::of(&ivs, DAY, 2 * DAY, 3 * DAY);
        assert_eq!(days, Breakdown::of(&ivs, 0, 2 * DAY, 3 * DAY));
        assert_eq!(days.no_data, H);
    }
}
