//! Response-time and availability statistics for the dashboard: percentiles, uptime, and
//! the time buckets behind the response-time chart. Pure functions over result samples.

use std::fmt::Write as _;

use yasp_db::repo::results::Sample;
use yasp_model::{Outcome, UnixMs};

/// A chart range the dashboard offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Range {
    /// Query value and label, e.g. `24h`.
    pub key: &'static str,
    /// Span in milliseconds.
    pub span_ms: i64,
    /// Number of chart buckets.
    pub buckets: usize,
}

/// The ranges, shortest first. The second one is the default.
pub(crate) const RANGES: &[Range] = &[
    Range {
        key: "1h",
        span_ms: 3_600_000,
        buckets: 60,
    },
    Range {
        key: "24h",
        span_ms: 86_400_000,
        buckets: 96,
    },
    Range {
        key: "7d",
        span_ms: 7 * 86_400_000,
        buckets: 84,
    },
    Range {
        key: "30d",
        span_ms: 30 * 86_400_000,
        buckets: 90,
    },
];

/// The range for a query value, defaulting to 24 hours.
pub(crate) fn range(key: Option<&str>) -> Range {
    RANGES
        .iter()
        .copied()
        .find(|r| Some(r.key) == key)
        .unwrap_or(RANGES[1])
}

/// Counts and response-time percentiles of a set of samples.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Summary {
    pub checks: u32,
    pub up: u32,
    pub degraded: u32,
    pub down: u32,
    pub inconclusive: u32,
    /// Percentiles over successful (up or degraded) checks, in ms.
    pub p50: Option<u32>,
    pub p95: Option<u32>,
    pub p99: Option<u32>,
    pub min: Option<u32>,
    pub max: Option<u32>,
    pub avg: Option<u32>,
}

impl Summary {
    /// Share of conclusive checks that succeeded, `None` without any.
    pub(crate) fn uptime(&self) -> Option<f64> {
        let ok = self.up + self.degraded;
        let total = ok + self.down;
        (total > 0).then(|| f64::from(ok) / f64::from(total))
    }
}

/// Nearest-rank percentile of an ascending slice.
pub(crate) fn percentile(sorted: &[u32], q: f64) -> Option<u32> {
    if sorted.is_empty() {
        return None;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let rank = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    Some(sorted[rank - 1])
}

/// Summarises samples. Response times count only successful checks, since a timeout's
/// duration says nothing about how fast the service is.
pub(crate) fn summarize<'a>(samples: impl IntoIterator<Item = &'a Sample>) -> Summary {
    let mut s = Summary::default();
    let mut times = Vec::new();
    for x in samples {
        s.checks += 1;
        match x.outcome {
            Outcome::Up => s.up += 1,
            Outcome::Degraded => s.degraded += 1,
            Outcome::Down => s.down += 1,
            Outcome::Inconclusive => s.inconclusive += 1,
        }
        if matches!(x.outcome, Outcome::Up | Outcome::Degraded) {
            times.push(x.duration_ms);
        }
    }
    times.sort_unstable();
    s.p50 = percentile(&times, 0.50);
    s.p95 = percentile(&times, 0.95);
    s.p99 = percentile(&times, 0.99);
    s.min = times.first().copied();
    s.max = times.last().copied();
    if !times.is_empty() {
        let sum: u64 = times.iter().map(|&t| u64::from(t)).sum();
        s.avg = u32::try_from(sum / times.len() as u64).ok();
    }
    s
}

/// One slice of the chart.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Bucket {
    pub start: UnixMs,
    pub end: UnixMs,
    pub summary: Summary,
}

impl Bucket {
    /// The worst conclusive outcome in the bucket, or inconclusive / none.
    pub(crate) fn worst(&self) -> Option<Outcome> {
        let s = &self.summary;
        if s.down > 0 {
            Some(Outcome::Down)
        } else if s.degraded > 0 {
            Some(Outcome::Degraded)
        } else if s.up > 0 {
            Some(Outcome::Up)
        } else if s.inconclusive > 0 {
            Some(Outcome::Inconclusive)
        } else {
            None
        }
    }
}

/// Splits `[from, to)` into `count` equal buckets and summarises the samples in each.
/// Samples must be sorted by start time; ones outside the window are ignored.
pub(crate) fn buckets(samples: &[Sample], from: UnixMs, to: UnixMs, count: usize) -> Vec<Bucket> {
    let count = count.max(1);
    let span = (to - from).max(1);
    let step = span / i64::try_from(count).unwrap_or(1);
    let mut out = Vec::with_capacity(count);
    let mut i = 0;
    for b in 0..count {
        let start = from + step * i64::try_from(b).unwrap_or(0);
        let end = if b + 1 == count { to } else { start + step };
        while i < samples.len() && samples[i].started_at < start {
            i += 1;
        }
        let first = i;
        while i < samples.len() && samples[i].started_at < end {
            i += 1;
        }
        out.push(Bucket {
            start,
            end,
            summary: summarize(&samples[first..i]),
        });
    }
    out
}

/// A "nice" axis maximum (1, 2 or 5 × 10ⁿ) at or above `v`.
pub(crate) fn nice_max(v: u32) -> u32 {
    let v = v.max(10);
    let mut base = 1u32;
    while base.saturating_mul(10) <= v {
        base *= 10;
    }
    for m in [1, 2, 5, 10] {
        if base.saturating_mul(m) >= v {
            return base.saturating_mul(m);
        }
    }
    u32::MAX
}

/// Formats milliseconds the way the dashboard shows durations.
pub(crate) fn ms(v: Option<u32>) -> String {
    match v {
        None => "–".into(),
        Some(0) => "<1 ms".into(),
        Some(v) if v >= 10_000 => format!("{:.1} s", f64::from(v) / 1000.0),
        Some(v) => format!("{v} ms"),
    }
}

/// Formats an uptime share, floored to two decimals so 100% means no failure at all.
pub(crate) fn percent(v: Option<f64>) -> String {
    match v {
        None => "–".into(),
        Some(v) => {
            let floored = (v * 10_000.0).floor() / 100.0;
            format!("{floored:.2}%")
        }
    }
}

/// The SVG body (lines and areas only, no text) of the response-time chart, drawn in a
/// `count × 100` box that the page stretches to its width. The p95 band is an area; p50 is a
/// line. Buckets without successful checks break both.
pub(crate) fn chart_svg(buckets: &[Bucket], y_max: u32) -> String {
    let n = buckets.len();
    let y = |v: u32| 100.0 - (f64::from(v.min(y_max)) / f64::from(y_max.max(1))) * 100.0;
    let mut svg = format!(
        r#"<svg viewBox="0 0 {n} 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    for g in [25, 50, 75] {
        let _ = write!(
            svg,
            r#"<line class="grid" x1="0" x2="{n}" y1="{g}" y2="{g}"/>"#
        );
    }
    // contiguous runs of buckets with data
    let mut runs: Vec<Vec<(f64, &Summary)>> = Vec::new();
    let mut cur = Vec::new();
    for (i, b) in buckets.iter().enumerate() {
        if b.summary.p50.is_some() {
            #[allow(clippy::cast_precision_loss)]
            cur.push((i as f64 + 0.5, &b.summary));
        } else if !cur.is_empty() {
            runs.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        runs.push(cur);
    }
    for run in &runs {
        let mut area = String::new();
        for (x, s) in run {
            let _ = write!(area, "{x:.1},{:.2} ", y(s.p95.unwrap_or(0)));
        }
        for (x, s) in run.iter().rev() {
            let _ = write!(area, "{x:.1},{:.2} ", y(s.p50.unwrap_or(0)));
        }
        let mut line = String::new();
        for (x, s) in run {
            let _ = write!(line, "{x:.1},{:.2} ", y(s.p50.unwrap_or(0)));
        }
        if run.len() == 1 {
            let (x, s) = run[0];
            let _ = write!(
                svg,
                r#"<line class="p50" x1="{:.1}" x2="{:.1}" y1="{2:.2}" y2="{2:.2}"/>"#,
                x - 0.4,
                x + 0.4,
                y(s.p50.unwrap_or(0))
            );
        } else {
            let _ = write!(
                svg,
                r#"<polygon class="p95" points="{}"/>"#,
                area.trim_end()
            );
            let _ = write!(
                svg,
                r#"<polyline class="p50" points="{}"/>"#,
                line.trim_end()
            );
        }
    }
    svg.push_str("</svg>");
    svg
}

/// A tiny line chart of per-bucket averages in a `len × 20` box, scaled to its own peak, with
/// gaps where a bucket has no successful check.
pub(crate) fn spark_svg(points: &[Option<i64>]) -> String {
    let n = points.len().max(1);
    let peak = points.iter().flatten().copied().max().unwrap_or(0);
    let top = f64::from(nice_max(u32::try_from(peak).unwrap_or(u32::MAX)));
    let mut svg = format!(
        r#"<svg class="spark" viewBox="0 0 {n} 20" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    let mut run = String::new();
    let flush = |run: &mut String, svg: &mut String| {
        if run.matches(',').count() > 1 {
            let _ = write!(svg, r#"<polyline points="{}"/>"#, run.trim_end());
        }
        run.clear();
    };
    for (i, p) in points.iter().enumerate() {
        match p {
            #[allow(clippy::cast_precision_loss)]
            Some(v) => {
                let _ = write!(
                    run,
                    "{:.1},{:.2} ",
                    i as f64 + 0.5,
                    19.0 - (*v as f64 / top) * 18.0
                );
            }
            None => flush(&mut run, &mut svg),
        }
    }
    flush(&mut run, &mut svg);
    svg.push_str("</svg>");
    svg
}

/// A short time label for a chart edge or hover card, coarser for longer ranges.
/// A filled response-time area for the public page: `points` are bucket averages (ms),
/// drawn against `top`; gaps (no data) break the shape.
pub(crate) fn area_svg(points: &[Option<u32>], top: u32) -> String {
    let n = points.len().max(1);
    let top = f64::from(top.max(1));
    let mut svg = format!(
        r#"<svg viewBox="0 0 {n} 40" preserveAspectRatio="none" aria-hidden="true" focusable="false">"#
    );
    let mut run: Vec<(f64, f64)> = Vec::new();
    let flush = |run: &mut Vec<(f64, f64)>, svg: &mut String| {
        if let (Some(first), Some(last)) = (run.first(), run.last()) {
            let line: String = run.iter().map(|(x, y)| format!("{x:.1},{y:.2} ")).collect();
            let _ = write!(
                svg,
                r#"<polygon class="la" points="{:.1},40 {line}{:.1},40"/><polyline class="ll" points="{}"/>"#,
                first.0 - 0.5,
                last.0 + 0.5,
                line.trim_end()
            );
        }
        run.clear();
    };
    for (i, p) in points.iter().enumerate() {
        match p {
            #[allow(clippy::cast_precision_loss)]
            Some(v) => run.push((i as f64 + 0.5, 39.0 - (f64::from(*v) / top).min(1.0) * 37.0)),
            None => flush(&mut run, &mut svg),
        }
    }
    flush(&mut run, &mut svg);
    svg.push_str("</svg>");
    svg
}

pub(crate) fn label(ms: UnixMs, span_ms: i64) -> String {
    let fmt = if span_ms <= 86_400_000 {
        "%H:%M"
    } else {
        "%b %d %H:%M"
    };
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| t.strftime(fmt).to_string())
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn s(at: i64, d: u32, o: Outcome) -> Sample {
        Sample {
            started_at: at,
            duration_ms: d,
            outcome: o,
            probe_id: None,
        }
    }

    #[test]
    fn nearest_rank_percentiles() {
        let v: Vec<u32> = (1..=100).collect();
        assert_eq!(percentile(&v, 0.5), Some(50));
        assert_eq!(percentile(&v, 0.95), Some(95));
        assert_eq!(percentile(&v, 0.99), Some(99));
        assert_eq!(percentile(&[7], 0.99), Some(7));
        assert_eq!(percentile(&[], 0.5), None);
    }

    #[test]
    fn failures_count_against_uptime_but_not_latency() {
        let x = [
            s(0, 100, Outcome::Up),
            s(1, 300, Outcome::Degraded),
            s(2, 10_000, Outcome::Down),
            s(3, 5, Outcome::Inconclusive),
        ];
        let sum = summarize(&x);
        assert_eq!((sum.checks, sum.down, sum.inconclusive), (4, 1, 1));
        assert_eq!(sum.max, Some(300), "the timeout is not a response time");
        assert_eq!(sum.avg, Some(200));
        assert!(
            (sum.uptime().unwrap() - 2.0 / 3.0).abs() < 1e-9,
            "inconclusive is ignored"
        );
        assert_eq!(summarize(&[]).uptime(), None);
    }

    #[test]
    fn buckets_cover_the_window_and_skip_outsiders() {
        let x = [
            s(-1, 1, Outcome::Up),
            s(0, 10, Outcome::Up),
            s(55, 20, Outcome::Down),
            s(99, 30, Outcome::Up),
            s(100, 1, Outcome::Up),
        ];
        let b = buckets(&x, 0, 100, 4);
        assert_eq!(b.len(), 4);
        assert_eq!((b[0].start, b[3].end), (0, 100));
        assert_eq!(
            b.iter().map(|b| b.summary.checks).collect::<Vec<_>>(),
            vec![1, 0, 1, 1]
        );
        assert_eq!(b[2].worst(), Some(Outcome::Down));
        assert_eq!(b[1].worst(), None);
    }

    #[test]
    fn nice_axis_and_formatting() {
        assert_eq!(nice_max(0), 10);
        assert_eq!(nice_max(130), 200);
        assert_eq!(nice_max(480), 500);
        assert_eq!(nice_max(501), 1000);
        assert_eq!(nice_max(1000), 1000);
        assert_eq!(percent(Some(0.999_99)), "99.99%");
        assert_eq!(percent(Some(1.0)), "100.00%");
        assert_eq!(ms(Some(12_345)), "12.3 s");
        assert_eq!(ms(None), "–");
    }

    #[test]
    fn sparkline_skips_gaps_and_single_points() {
        let svg = spark_svg(&[Some(5), Some(9), None, Some(3), None, Some(4), Some(4)]);
        assert_eq!(svg.matches("<polyline").count(), 2, "{svg}");
        assert_eq!(spark_svg(&[]).matches("<polyline").count(), 0);
    }

    #[test]
    fn chart_breaks_at_gaps() {
        let mut b = buckets(
            &[
                s(0, 100, Outcome::Up),
                s(10, 120, Outcome::Up),
                s(35, 90, Outcome::Up),
            ],
            0,
            40,
            4,
        );
        let svg = chart_svg(&b, 200);
        assert_eq!(svg.matches("<polyline").count(), 1, "{svg}");
        assert_eq!(
            svg.matches(r#"class="p50""#).count(),
            2,
            "an isolated bucket is a tick"
        );
        b.clear();
        assert!(chart_svg(&b, 200).ends_with("</svg>"));
    }
}
