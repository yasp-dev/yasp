//! Clock-offset estimation (plan §3.4).
//!
//! Each exchange gives the probe a sample: it sent at `t0`, the center stamped `t1`, and the
//! response arrived at `t3`. Treating the center's receive and send times as equal, the probe's
//! clock is behind by `t1 − (t0 + t3) / 2`, with error at most half the round trip. Like NTP,
//! we keep the last few samples and trust the one with the lowest round trip.

use std::collections::VecDeque;

use yasp_model::UnixMs;

/// One request/response exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSample {
    /// Probe clock when the request was sent (`t0`).
    pub sent_at: UnixMs,
    /// Center clock from the `yasp-server-time` header (`t1`).
    pub server_time: UnixMs,
    /// Probe clock when the response arrived (`t3`).
    pub received_at: UnixMs,
}

impl ClockSample {
    /// Round-trip time in ms.
    #[must_use]
    pub const fn rtt_ms(&self) -> i64 {
        self.received_at - self.sent_at
    }

    /// Center clock minus probe clock, in ms. Positive means the probe is behind.
    #[must_use]
    pub const fn offset_ms(&self) -> i64 {
        self.server_time - (self.sent_at + self.rtt_ms() / 2)
    }
}

/// Keeps the last [`ClockEstimator::WINDOW`] samples and reports the lowest-RTT one.
#[derive(Clone, Debug, Default)]
pub struct ClockEstimator {
    samples: VecDeque<ClockSample>,
}

impl ClockEstimator {
    /// Samples kept.
    pub const WINDOW: usize = 8;

    /// An estimator with no samples.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a sample. Samples with a negative round trip (the local clock jumped
    /// backwards mid-request) are discarded.
    pub fn push(&mut self, sample: ClockSample) {
        if sample.rtt_ms() < 0 {
            return;
        }
        if self.samples.len() == Self::WINDOW {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// The best sample: lowest round trip, newest on ties.
    #[must_use]
    pub fn best(&self) -> Option<ClockSample> {
        self.samples
            .iter()
            .rev()
            .min_by_key(|s| s.rtt_ms())
            .copied()
    }

    /// Current offset estimate (center minus probe), if any sample exists.
    #[must_use]
    pub fn offset_ms(&self) -> Option<i64> {
        self.best().map(|s| s.offset_ms())
    }
}

/// Converts a probe timestamp to center time: `probe_time + offset`. A corrected time more
/// than 5 s after `received_at` is impossible (the result can't come from the future), so it
/// is clamped to `received_at`.
#[must_use]
pub const fn correct(probe_time: UnixMs, offset_ms: i64, received_at: UnixMs) -> UnixMs {
    let corrected = probe_time.saturating_add(offset_ms);
    if corrected > received_at + 5_000 {
        received_at
    } else {
        corrected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulates an exchange where the probe clock is `skew` ms behind the center, and the
    /// request and response legs take `up` and `down` ms.
    fn exchange(center_now: i64, skew: i64, up: i64, down: i64) -> ClockSample {
        let t0 = center_now - skew;
        ClockSample {
            sent_at: t0,
            server_time: center_now + up,
            received_at: t0 + up + down,
        }
    }

    #[test]
    fn symmetric_paths_recover_the_exact_offset() {
        for skew in [0, 12, -12, 600_000, -600_000] {
            let s = exchange(1_000_000, skew, 40, 40);
            assert_eq!(s.offset_ms(), skew);
            assert_eq!(s.rtt_ms(), 80);
        }
    }

    #[test]
    fn asymmetric_error_is_bounded_by_half_the_rtt() {
        let s = exchange(1_000_000, 5_000, 90, 10);
        assert!((s.offset_ms() - 5_000).abs() <= s.rtt_ms() / 2);
    }

    #[test]
    fn estimator_prefers_low_rtt_and_forgets_old_samples() {
        let mut e = ClockEstimator::new();
        assert_eq!(e.offset_ms(), None);
        e.push(exchange(0, 1_000, 400, 10)); // slow, skewed estimate
        e.push(exchange(10_000, 1_000, 5, 5)); // fast, accurate
        e.push(exchange(20_000, 1_000, 300, 300));
        assert_eq!(e.offset_ms(), Some(1_000));
        for i in 0..ClockEstimator::WINDOW {
            e.push(exchange(30_000 + i as i64, 2_000, 50, 50));
        }
        assert_eq!(
            e.offset_ms(),
            Some(2_000),
            "old fast sample fell out of the window"
        );
    }

    #[test]
    fn negative_rtt_samples_are_ignored() {
        let mut e = ClockEstimator::new();
        e.push(ClockSample {
            sent_at: 100,
            server_time: 50,
            received_at: 90,
        });
        assert_eq!(e.best(), None);
    }

    #[test]
    fn correction_and_future_clamp() {
        assert_eq!(correct(1_000, 250, 10_000), 1_250);
        assert_eq!(correct(1_000, -250, 10_000), 750);
        assert_eq!(correct(20_000, 0, 10_000), 10_000);
        assert_eq!(correct(14_000, 0, 10_000), 14_000);
    }
}
