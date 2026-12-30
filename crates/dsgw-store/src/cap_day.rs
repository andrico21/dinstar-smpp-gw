//! The day of the daily SMS caps (§R6.4).
//!
//! The counters of the caps belong to one counting day, which is the same
//! for every user and line. It ends at midnight in the configured time zone.
//! `meta` holds the running day, so that nothing can start it again early:
//!
//! - A day with a clock change is one day, with 23 or 25 hours.
//! - When the time zone changes, the running day goes on until the first
//!   midnight in the new time zone at or after its old end. It gets longer,
//!   never shorter: no local day has more SMS than the cap because of the
//!   change.
//! - When the clock is set back, the running day goes on. When its end is
//!   too far away to be right, it ends at the next midnight.

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};

/// The seconds of a day without a clock change.
const DAY_SECS: i64 = 86_400_i64;

/// The day 0 of the day numbers.
const EPOCH: Date = Date::constant(1970, 1, 1);

/// A running day ends within this time. A longer rest means that the clock
/// was wrong: a day has at most 25 hours, and a new time zone adds as much.
const MAX_REST_SECS: i64 = 3_i64 * DAY_SECS;

/// The running counting day, the `cap_day` row of `meta`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct CapDay {
    /// The number of the day. It only grows.
    day: i64,
    /// The end of the day, in seconds since 1970-01-01 UTC.
    ends_at: i64,
    /// The name of the time zone that the end belongs to.
    zone: String,
}

impl CapDay {
    /// The number of the day.
    pub(crate) const fn number(&self) -> i64 {
        self.day
    }

    /// The UTC day of `now`: what a store without this row counted.
    pub(crate) fn utc(now: Timestamp) -> Self {
        let day = now.as_second().div_euclid(DAY_SECS);
        Self {
            day,
            ends_at: day.saturating_add(1_i64).saturating_mul(DAY_SECS),
            zone: "UTC".to_owned(),
        }
    }

    /// The counting day of `now`: the running one, or a new one when it is
    /// over or none is running.
    pub(crate) fn at(previous: Option<&Self>, now: Timestamp, zone: &TimeZone) -> Self {
        let now_secs = now.as_second();
        let name = zone.iana_name().unwrap_or_default();
        let next = next_midnight(zone, now_secs.saturating_add(1_i64));
        let Some(running) = previous else {
            return Self::starting(now, zone, i64::MIN, next);
        };
        let ends_at = if running.zone == name {
            running.ends_at
        } else {
            next_midnight(zone, running.ends_at)
        };
        if now_secs >= ends_at {
            return Self::starting(now, zone, running.day.saturating_add(1_i64), next);
        }
        let rest = ends_at.saturating_sub(now_secs);
        Self {
            day: running.day,
            ends_at: if rest > MAX_REST_SECS { next } else { ends_at },
            zone: name.to_owned(),
        }
    }

    /// A new day that ends at `ends_at`. Its number is the local date, but
    /// at least `lowest`: a number is never used twice.
    fn starting(now: Timestamp, zone: &TimeZone, lowest: i64, ends_at: i64) -> Self {
        let date = now.to_zoned_datetime(zone.clone()).date();
        let number = date.duration_since(EPOCH).as_secs().div_euclid(DAY_SECS);
        Self {
            day: number.max(lowest),
            ends_at,
            zone: zone.iana_name().unwrap_or_default().to_owned(),
        }
    }
}

/// The first start of a local day at or after `from` (seconds since
/// 1970-01-01 UTC). Where a clock change skips midnight, the day starts with
/// its first moment.
fn next_midnight(zone: &TimeZone, from: i64) -> i64 {
    let fallback = from.saturating_add(DAY_SECS);
    let Ok(instant) = Timestamp::from_second(from) else {
        return fallback;
    };
    let mut date = instant.to_zoned_datetime(zone.clone()).date();
    // Two rounds are enough; a third one is for a day that starts twice.
    for _round in 0_u8..3_u8 {
        if let Ok(start) = date.to_zoned_datetime(zone.clone()) {
            let start_secs = start.timestamp().as_second();
            if start_secs >= from {
                return start_secs;
            }
        }
        let Ok(tomorrow) = date.tomorrow() else {
            return fallback;
        };
        date = tomorrow;
    }
    fallback
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use jiff::{Timestamp, tz::TimeZone};

    use super::{CapDay, DAY_SECS, next_midnight};

    /// Zones with summer time, half hours, changes at midnight and the
    /// largest offsets.
    const ZONES: [&str; 12] = [
        "UTC",
        "Europe/Moscow",
        "Europe/Berlin",
        "America/New_York",
        "America/Santiago",
        "America/Havana",
        "Africa/Cairo",
        "Asia/Beirut",
        "Asia/Kolkata",
        "Australia/Lord_Howe",
        "Pacific/Kiritimati",
        "Etc/GMT+12",
    ];

    /// 2026-01-01 00:00 UTC.
    const YEAR_START: i64 = 1_767_225_600_i64;

    /// Half an hour in seconds.
    const HALF_HOUR: i64 = 1_800_i64;

    /// The day of `at` when `running` is the running one.
    fn day(running: Option<&CapDay>, at: i64, zone: &TimeZone) -> Result<CapDay, Box<dyn Error>> {
        Ok(CapDay::at(running, Timestamp::from_second(at)?, zone))
    }

    /// A day number changes exactly when the local date changes, all year
    /// long and in every zone.
    #[test]
    fn a_counting_day_is_a_local_date() -> Result<(), Box<dyn Error>> {
        for name in ZONES {
            let zone = TimeZone::get(name)?;
            let mut running = day(None, YEAR_START, &zone)?;
            let mut date = Timestamp::from_second(YEAR_START)?
                .to_zoned_datetime(zone.clone())
                .date();
            for half_hour in 1_i64..=17_520_i64 {
                let now = YEAR_START.saturating_add(half_hour.saturating_mul(HALF_HOUR));
                let next = day(Some(&running), now, &zone)?;
                let next_date = Timestamp::from_second(now)?
                    .to_zoned_datetime(zone.clone())
                    .date();
                let step = i64::from(next_date != date);
                assert_eq!(
                    next.day,
                    running.day.saturating_add(step),
                    "{name} at {now}: {next_date}"
                );
                running = next;
                date = next_date;
            }
        }
        Ok(())
    }

    /// After a change of the zone, whenever it happens, the running day never
    /// ends before its old end, and it ends at the next midnight of the new
    /// zone.
    #[test]
    fn another_zone_never_ends_the_day_early() -> Result<(), Box<dyn Error>> {
        for old_name in ZONES {
            let old = TimeZone::get(old_name)?;
            for new_name in ZONES {
                let new = TimeZone::get(new_name)?;
                for half_hour in 0_i64..48_i64 {
                    let now = YEAR_START.saturating_add(half_hour.saturating_mul(HALF_HOUR));
                    let before = day(None, now, &old)?;
                    let after = day(Some(&before), now, &new)?;
                    let context = format!("{old_name} to {new_name} at {now}");
                    assert_eq!(after.day, before.day, "{context}: the same day");
                    assert!(after.ends_at >= before.ends_at, "{context}: not shorter");
                    let longer = after.ends_at.saturating_sub(before.ends_at);
                    assert!(longer < 90_000_i64, "{context}: {longer} s longer");
                    assert_eq!(
                        after.ends_at,
                        next_midnight(&new, after.ends_at),
                        "{context}: midnight in the new zone"
                    );
                    let last = day(Some(&after), after.ends_at.saturating_sub(1_i64), &new)?;
                    assert_eq!(last.day, before.day, "{context}: the last second");
                    let next = day(Some(&after), after.ends_at, &new)?;
                    assert!(next.day > before.day, "{context}: a new number");
                }
            }
        }
        Ok(())
    }

    /// The program was off when the zone changed: the counters still hold
    /// until the new zone has its first midnight after the old end.
    #[test]
    fn another_zone_after_the_old_end_still_counts_on() -> Result<(), Box<dyn Error>> {
        let before = day(None, YEAR_START, &TimeZone::UTC)?;
        let moscow = TimeZone::get("Europe/Moscow")?;
        // 21:00 UTC is midnight in Moscow; the UTC day ends 3 hours later.
        let old_end = YEAR_START.saturating_add(DAY_SECS);
        let new_end = old_end.saturating_add(75_600_i64);
        let held = day(Some(&before), old_end.saturating_add(60_i64), &moscow)?;
        assert_eq!((held.day, held.ends_at), (before.day, new_end));
        let free = day(Some(&before), new_end, &moscow)?;
        assert!(free.day > before.day, "a new day: {free:?}");
        Ok(())
    }

    /// The clock was set back: by a day, the running day goes on; by years,
    /// it ends at the next midnight.
    #[test]
    fn a_clock_set_back_does_not_start_a_new_day() -> Result<(), Box<dyn Error>> {
        let utc = TimeZone::UTC;
        let running = day(None, YEAR_START, &utc)?;
        let yesterday = YEAR_START.saturating_sub(DAY_SECS);
        assert_eq!(day(Some(&running), yesterday, &utc)?, running);

        let years_ago = YEAR_START.saturating_sub(DAY_SECS.saturating_mul(1_000_i64));
        let short = day(Some(&running), years_ago, &utc)?;
        assert_eq!(short.day, running.day, "the counters stay");
        assert_eq!(short.ends_at, years_ago.saturating_add(DAY_SECS));
        let next = day(Some(&short), short.ends_at, &utc)?;
        assert_eq!(next.day, running.day.saturating_add(1_i64));
        Ok(())
    }
}
