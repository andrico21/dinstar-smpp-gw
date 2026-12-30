//! The counting day of the daily SMS caps in the store (§R6.4).

extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_long_first_doc_paragraph,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::error::Error;
    use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf};

    use dsgw_store::{
        Command, CommandResult, KeyRing, RateCheckOutcome, RateScope, Store, StoreHandle,
        default_sweep_policy,
    };
    use jiff::{Timestamp, tz::TimeZone};
    use tempfile::TempDir;

    /// Opens the store in `dir`, with one key.
    fn open(dir: &TempDir) -> Result<Store, Box<dyn Error>> {
        let keys: PathBuf = dir.path().join("keys");
        fs::write(&keys, "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n")?;
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o600_u32))?;
        let data = dir.path().join("data");
        fs::create_dir_all(&data)?;
        Ok(Store::open(&data, Arc::new(KeyRing::load(&keys)?))?)
    }

    /// Sends one SMS of a line with a cap of 2 at `now`: whether it is allowed.
    async fn allowed(handle: &StoreHandle, now: &str, zone: &str) -> Result<bool, Box<dyn Error>> {
        let command = Command::CapDay {
            now: now.parse::<Timestamp>()?,
            zone: TimeZone::get(zone)?,
        };
        let CommandResult::CapDay(day) = handle.send(command).await? else {
            return Err("another answer to CapDay".into());
        };
        count(handle, day).await
    }

    /// Counts one SMS on `day`: whether the cap of 2 allows it.
    async fn count(handle: &StoreHandle, day: i64) -> Result<bool, Box<dyn Error>> {
        let command = Command::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "line-day:a".to_owned(),
                day,
            }],
            limits: vec![2_u32],
        };
        let CommandResult::CheckAndIncrement(outcome) = handle.send(command).await? else {
            return Err("another answer to CheckAndIncrement".into());
        };
        Ok(matches!(outcome, RateCheckOutcome::Allowed))
    }

    /// The cap starts again at midnight in Moscow (21:00 UTC), not in UTC.
    #[tokio::test]
    async fn the_cap_starts_again_at_local_midnight() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let store = open(&dir)?;
        let handle = store.handle();
        for (now, expected) in [
            ("2026-12-30T20:00:00Z", true),
            ("2026-12-30T20:30:00Z", true),
            ("2026-12-30T20:59:59Z", false),
            ("2026-12-30T21:00:00Z", true),
            ("2026-12-31T00:00:00Z", true),
            ("2026-12-31T20:59:59Z", false),
            ("2026-12-31T21:00:00Z", true),
        ] {
            assert_eq!(
                allowed(&handle, now, "Europe/Moscow").await?,
                expected,
                "at {now}"
            );
        }
        Ok(())
    }

    /// A new time zone does not start the cap again: not at once, not after a
    /// restart, not by a change back, not after a sweep. It starts again at the
    /// first midnight in the new zone after the old end.
    #[tokio::test]
    async fn another_time_zone_does_not_start_the_cap_again() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        {
            let store = open(&dir)?;
            let handle = store.handle();
            for _sms in 0_u8..2_u8 {
                assert!(allowed(&handle, "2026-12-30T22:00:00Z", "UTC").await?);
            }
            assert!(!allowed(&handle, "2026-12-30T22:01:00Z", "Europe/Moscow").await?);
        }
        let store = open(&dir)?;
        let handle = store.handle();
        assert!(!allowed(&handle, "2026-12-31T20:59:59Z", "Europe/Moscow").await?);
        // Kiritimati is 14 hours ahead: its next midnight is 10:00 UTC.
        assert!(!allowed(&handle, "2026-12-31T20:59:59Z", "Pacific/Kiritimati").await?);
        let sweep = Command::Sweep {
            now: "2027-01-01T09:00:00Z".parse::<Timestamp>()?,
            policy: default_sweep_policy(),
        };
        let _report = handle.send(sweep).await?;
        assert!(!allowed(&handle, "2027-01-01T09:59:59Z", "Pacific/Kiritimati").await?);
        assert!(allowed(&handle, "2027-01-01T10:00:00Z", "Pacific/Kiritimati").await?);
        // A change back to the zone the day started in does not start it
        // again: the day keeps its counters.
        assert!(allowed(&handle, "2027-01-01T10:00:00Z", "UTC").await?);
        assert!(!allowed(&handle, "2027-01-01T10:00:01Z", "UTC").await?);
        Ok(())
    }

    /// A store of an older version has counters of UTC days and no counting day:
    /// its counters of today still count.
    #[tokio::test]
    async fn counters_of_an_older_store_still_count() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let store = open(&dir)?;
        let handle = store.handle();
        let today = "2026-12-30T12:00:00Z"
            .parse::<Timestamp>()?
            .as_second()
            .div_euclid(86_400_i64);
        for _sms in 0_u8..2_u8 {
            assert!(count(&handle, today).await?);
        }
        assert!(!allowed(&handle, "2026-12-30T12:00:00Z", "Europe/Moscow").await?);
        assert!(!allowed(&handle, "2026-12-30T21:00:00Z", "Europe/Moscow").await?);
        assert!(allowed(&handle, "2026-12-31T21:00:00Z", "Europe/Moscow").await?);
        Ok(())
    }

    /// A store of an older version has counters of UTC days and no counting
    /// day, and the first `CapDay` runs in a zone already on the next local
    /// date: the counters of the UTC day still count, so the cap does not
    /// start again early.
    #[tokio::test]
    async fn an_older_store_counts_on_when_the_zone_is_ahead() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let store = open(&dir)?;
        let handle = store.handle();
        let today = "2026-12-30T12:00:00Z"
            .parse::<Timestamp>()?
            .as_second()
            .div_euclid(86_400_i64);
        for _sms in 0_u8..2_u8 {
            assert!(count(&handle, today).await?);
        }
        // 2026-12-30T23:00Z is 2027-01-01T13:00 in Kiritimati: the local date
        // is already the next one, and the counters of the older store are on
        // the UTC day.
        assert!(!allowed(&handle, "2026-12-30T23:00:00Z", "Pacific/Kiritimati").await?);
        // The day ends at the first Kiritimati midnight after the old UTC end:
        // 2026-12-31T00:00Z becomes 2026-12-31T10:00Z.
        assert!(!allowed(&handle, "2026-12-31T09:59:59Z", "Pacific/Kiritimati").await?);
        assert!(allowed(&handle, "2026-12-31T10:00:00Z", "Pacific/Kiritimati").await?);
        Ok(())
    }

    /// A backup carries the counting day: after a restore the cap is still
    /// reached, and it starts again at the same time.
    #[tokio::test]
    async fn a_restored_store_keeps_the_counting_day() -> Result<(), Box<dyn Error>> {
        let mut dump = Vec::new();
        {
            let dir = TempDir::new()?;
            let store = open(&dir)?;
            let handle = store.handle();
            for _sms in 0_u8..2_u8 {
                assert!(allowed(&handle, "2026-12-30T22:00:00Z", "Europe/Moscow").await?);
            }
            let _report = store.dump_rows(&mut dump)?;
        }
        let dir = TempDir::new()?;
        let store = open(&dir)?;
        let _report = store.restore_rows(&mut dump.as_slice())?;
        let handle = store.handle();
        assert!(!allowed(&handle, "2026-12-31T20:59:59Z", "Europe/Moscow").await?);
        assert!(allowed(&handle, "2026-12-31T21:00:00Z", "Europe/Moscow").await?);
        Ok(())
    }
}
