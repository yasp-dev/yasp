//! Retry schedule (plan §4.3): `30 s × 2^(attempt−1)` with ±20 % jitter, for at most 8 attempts
//! or 24 h, whichever comes first. The longest wait is 32 min before the 8th attempt. Server
//! `Retry-After` hints are honoured, capped at 1 h.

use yasp_model::UnixMs;

/// Attempts before giving up.
pub const MAX_ATTEMPTS: u32 = 8;
/// Age after which a delivery is given up.
pub const MAX_AGE_MS: i64 = 24 * 3_600_000;
const BASE_MS: i64 = 30_000;
const CAP_MS: i64 = 3_600_000;

/// When to try again after `attempts` failed attempts, or `None` to give up (`dead`).
/// `jitter` is any number; it spreads retries of many deliveries apart deterministically.
#[must_use]
pub fn next_attempt(
    attempts: u32,
    created_at: UnixMs,
    now: UnixMs,
    retry_after_ms: Option<i64>,
    jitter: u64,
) -> Option<UnixMs> {
    if attempts >= MAX_ATTEMPTS || now - created_at >= MAX_AGE_MS {
        return None;
    }
    let exp = attempts.saturating_sub(1).min(20);
    let base = (BASE_MS << exp).min(CAP_MS);
    // ±20 %: map jitter onto [-base/5, +base/5].
    let spread = base / 5;
    let offset =
        i64::try_from(jitter % (2 * u64::try_from(spread).unwrap_or(1) + 1)).unwrap_or(0) - spread;
    let delay = retry_after_ms.map_or(base + offset, |r| r.clamp(1_000, CAP_MS));
    let at = now + delay;
    (at - created_at < MAX_AGE_MS).then_some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_caps_and_gives_up() {
        let d = |attempts, jitter| next_attempt(attempts, 0, 0, None, jitter);
        // jitter exactly in the middle = no offset
        let mid = |base: i64| u64::try_from(base / 5).unwrap_or(0);
        assert_eq!(d(1, mid(30_000)), Some(30_000));
        assert_eq!(d(2, mid(60_000)), Some(60_000));
        assert_eq!(d(4, mid(240_000)), Some(240_000));
        assert_eq!(
            d(7, mid(1_920_000)),
            Some(1_920_000),
            "the last retry waits 32 min"
        );
        assert_eq!(d(8, 0), None, "eight attempts and done");
        for j in 0..200 {
            let t = d(1, j).unwrap_or(0);
            assert!((24_000..=36_000).contains(&t), "±20 %: {t}");
        }
    }

    #[test]
    fn age_limit_and_retry_after() {
        assert_eq!(next_attempt(1, 0, MAX_AGE_MS, None, 0), None);
        assert_eq!(
            next_attempt(1, 0, MAX_AGE_MS - 1_000, None, 6_000),
            None,
            "would land past 24 h"
        );
        assert_eq!(
            next_attempt(1, 0, 0, Some(120_000), 0),
            Some(120_000),
            "429 Retry-After wins"
        );
        assert_eq!(
            next_attempt(1, 0, 0, Some(10), 0),
            Some(1_000),
            "clamped to at least 1 s"
        );
    }
}
