//! Integration test: an unreadable reassembly part is reported once.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::{
        error::Error,
        fmt,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use std::{fs, path::PathBuf, sync::PoisonError};

    use dsgw_store::{
        Command as StoreCommand, CommandResult, DeliverOutcome, DeliverRequest, KeyRing,
        REASSEMBLY_TABLE, Store,
    };
    use jiff::Timestamp;
    use redb::{Error as RedbError, ReadableTable as _};
    use tempfile::TempDir;
    use tokio::task::spawn_blocking;
    use tracing::{
        Event, Level, Metadata, Subscriber,
        span::{Attributes, Id, Record},
        subscriber::set_global_default,
    };

    /// A subscriber that counts the `ERROR` events of the `dsgw_store` target.
    struct CountErrors {
        /// The shared error counter.
        errors: Arc<AtomicUsize>,
    }

    impl fmt::Debug for CountErrors {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("CountErrors")
        }
    }

    impl Subscriber for CountErrors {
        /// Every callsite is enabled.
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        /// A fixed span id: the test never nests spans.
        fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        /// Counts one `ERROR` event whose target is the store crate.
        fn event(&self, event: &Event<'_>) {
            let metadata = event.metadata();
            if metadata.level() == &Level::ERROR && metadata.target().starts_with("dsgw_store") {
                let _previous = self.errors.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// Records nothing: the test only counts events.
        fn record(&self, _span: &Id, _record: &Record<'_>) {}

        /// Records nothing: the test only counts events.
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        /// Enters nothing: the test only counts events.
        fn enter(&self, _span: &Id) {}

        /// Exits nothing: the test only counts events.
        fn exit(&self, _span: &Id) {}
    }

    /// Writes a keys file with the given kid/key pairs and returns its path.
    fn keys_file(
        dir: &TempDir,
        name: &str,
        lines: &[(&str, &str)],
    ) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        let mut text = String::new();
        for (kid, key) in lines {
            text.push_str(kid);
            text.push(' ');
            text.push_str(key);
            text.push('\n');
        }
        fs::write(&path, text)?;
        Ok(path)
    }

    /// The fixture keys file: kid 1 plus a rotation kid 2.
    fn fixture_keys(dir: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
        keys_file(
            dir,
            "keys.txt",
            &[
                ("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo="),
                ("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s="),
            ],
        )
    }

    /// Opens a store in a fresh subdirectory of `dir`.
    fn open_store(dir: &TempDir) -> Result<(TempDir, Store), Box<dyn Error>> {
        let data_dir = TempDir::new_in(dir.path())?;
        let keyring = Arc::new(KeyRing::load(&fixture_keys(dir)?)?);
        let store = Store::open(data_dir.path(), keyring)?;
        Ok((data_dir, store))
    }

    /// Builds a one-part concatenated `DeliverRequest` (§R5.5).
    fn part_delivery(
        received_at: Timestamp,
        reference: u16,
        total: u16,
        seq: u16,
        user_data: Vec<u8>,
    ) -> DeliverRequest {
        DeliverRequest {
            line: "line-a".to_owned(),
            source: "380671234567".to_owned(),
            destination: "00000000000".to_owned(),
            data_coding: 0_u8,
            esm_class: 0x40_u8,
            udh_ref: Some(reference),
            udh_total: Some(total),
            udh_seq: Some(seq),
            user_data,
            text: None,
            receipt: None,
            raw_pdu: None,
            backlog_max: 100_u64,
            dedup_ttl_secs: 600_u64,
            received_at,
            quarantine_reason: None,
            segments_missing: None,
        }
    }

    /// Pins that an unreadable reassembly part is logged exactly once: the
    /// first `ReassemblyGroups` reports it, the later calls stay silent.
    #[tokio::test]
    async fn unreadable_part_is_reported_once() -> Result<(), Box<dyn Error>> {
        let counter = Arc::new(AtomicUsize::new(0));
        set_global_default(CountErrors {
            errors: Arc::clone(&counter),
        })?;
        let (_data, store) = open_store(&TempDir::new()?)?;
        let handle = store.handle();
        let base = Timestamp::from_second(1_700_000_000_i64)?;
        let future = Timestamp::from_second(1_800_000_000_i64)?;

        let part = part_delivery(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec());
        let stored = handle
            .send(StoreCommand::RecordDeliver { delivery: part })
            .await?;
        assert!(
            matches!(
                &stored,
                CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
            ),
            "the part must be pending: {stored:?}"
        );

        // Overwrite the row with garbage: the sealed bytes are replaced, so
        // `open_bytes` under "reassembly" fails and the part is unreadable.
        {
            let db = Arc::clone(handle.db());
            spawn_blocking(move || -> Result<(), RedbError> {
                let txn = db
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .begin_write()?;
                {
                    let mut reassembly = txn.open_table(REASSEMBLY_TABLE)?;
                    let key = {
                        let mut rows = reassembly.iter()?;
                        let Some(entry) = rows.next() else {
                            return Ok(());
                        };
                        let (key, _value) = entry?;
                        key.value().to_vec()
                    };
                    drop(reassembly.insert(key.as_slice(), b"garbage".as_slice())?);
                }
                txn.commit()?;
                Ok(())
            })
            .await??;
        }

        let _first = handle
            .send(StoreCommand::ReassemblyGroups { older_than: future })
            .await?;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1_usize,
            "the unreadable part is reported on the first call"
        );
        let _second = handle
            .send(StoreCommand::ReassemblyGroups { older_than: future })
            .await?;
        let _third = handle
            .send(StoreCommand::ReassemblyGroups { older_than: future })
            .await?;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1_usize,
            "the unreadable part is reported once, not on every call"
        );
        Ok(())
    }
}
