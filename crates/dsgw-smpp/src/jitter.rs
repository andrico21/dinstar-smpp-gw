//! The equal-jitter reconnect backoff (plan §R4.8).

use core::time::Duration;

/// The jitter source of the reconnect backoff (plan §R4.8).
///
/// The real implementation draws from `getrandom`; the tests inject a fixed
/// value so the backoff schedule is deterministic.
pub trait JitterSource: Send + Sync {
    /// Returns a jitter value in `[0, half]` milliseconds.
    fn jitter(&self, half: u64) -> u64;
}

/// The real jitter source: uniform in `[0, half]` from `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct SystemJitter;

impl JitterSource for SystemJitter {
    #[inline]
    fn jitter(&self, half: u64) -> u64 {
        if half == 0 {
            return 0;
        }
        let mut bytes = [0_u8; 8];
        let _fill = getrandom::fill(&mut bytes);
        let raw = u64::from_be_bytes(bytes);
        raw.rem_euclid(half)
    }
}

/// The equal-jitter backoff wait for attempt `n` (plan §R4.8, exact):
///
/// `base = min(reconnect_max, reconnect_min << min(n, 16))` milliseconds as
/// `u64` (the exponent is capped at 16 so no bits can be shifted out), then
/// the wait is `half + jitter` where `half = base >> 1` and `jitter` is
/// uniform in `[0, half]` from `jitter_source`.
#[must_use]
#[inline]
pub fn equal_jitter_wait(
    attempt: u32,
    reconnect_min: Duration,
    reconnect_max: Duration,
    jitter_source: &dyn JitterSource,
) -> Duration {
    let min_ms = duration_to_ms(reconnect_min);
    let max_ms = duration_to_ms(reconnect_max);
    // The first reconnect (attempt 1) waits `reconnect_min`; attempt `n`
    // waits `reconnect_min << (n - 1)` (plan §R4.8: the first reconnect
    // happens exactly `reconnect_min` later with a maximum jitter).
    let shift = attempt.saturating_sub(1).min(16);
    let shifted = min_ms.checked_shl(shift).unwrap_or(u64::MAX);
    let base = shifted.min(max_ms);
    let half = base >> 1_u32;
    let jitter = jitter_source.jitter(half);
    let total_ms = half.saturating_add(jitter);
    Duration::from_millis(total_ms)
}

/// Converts a [`Duration`] to whole milliseconds (saturating).
#[must_use]
#[inline]
fn duration_to_ms(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    if millis > u128::from(u64::MAX) {
        u64::MAX
    } else {
        u64::try_from(millis).unwrap_or(u64::MAX)
    }
}
