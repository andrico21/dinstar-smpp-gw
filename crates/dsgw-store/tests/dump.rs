//! Integration test: `dump_rows` writes one JSON line per readable row.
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
    use core::error::Error;
    use std::{fs, path::PathBuf, sync::PoisonError};

    use dsgw_store::{
        Command as StoreCommand, CommandResult, DeliverOutcome, DeliverRequest, DumpReport,
        IngestAction, IngestOutcome, KeyRing, NewOutboundRequest, OUTBOUND_BY_TG_TABLE,
        OutboundRecord, OutboundState, SCHEMA_VERSION, Store,
    };
    use jiff::Timestamp;
    use redb::ReadableTable as _;
    use tempfile::TempDir;
    use tokio::task::spawn_blocking;
    use uuid::Uuid;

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

    /// Builds a one-part `DeliverRequest` with the given text.
    ///
    /// # Errors
    ///
    /// Propagates the timestamp conversion error.
    fn delivery(text: &str) -> Result<DeliverRequest, Box<dyn Error>> {
        Ok(DeliverRequest {
            line: "line-a".to_owned(),
            source: "380671234567".to_owned(),
            destination: "00000000000".to_owned(),
            data_coding: 0_u8,
            esm_class: 0x40_u8,
            udh_ref: None,
            udh_total: None,
            udh_seq: None,
            user_data: Vec::new(),
            text: Some(text.to_owned()),
            receipt: None,
            raw_pdu: None,
            backlog_max: 100_u64,
            dedup_ttl_secs: 600_u64,
            received_at: Timestamp::from_second(1_700_000_000_i64)?,
            quarantine_reason: None,
            segments_missing: None,
        })
    }

    /// Pins that `dump_rows` writes one JSON line per readable row.
    ///
    /// The first line is the meta row, one line carries the inbound SMS text
    /// and one line the open-inbound id, `rows` counts every line,
    /// `unreadable` is 0 and `tg_offset` never appears. The SMS text is
    /// stored, never delivered, so the inbound row stays open.
    #[tokio::test]
    async fn dump_writes_one_line_per_row() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        let stored = handle
            .send(StoreCommand::RecordDeliver {
                delivery: delivery("hello world")?,
            })
            .await?;
        assert!(
            matches!(&stored, CommandResult::Deliver(DeliverOutcome::Stored(_))),
            "the inbound row must be stored: {stored:?}"
        );

        let mut buffer = Vec::new();
        let report = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let lines: Vec<&str> = text.lines().collect();

        // One inbound SMS that is never delivered writes exactly four rows:
        // the meta row, the inbound row, the open-inbound id and the dedup
        // row. `rows` is the number of lines written, `unreadable` is 0.
        let expected_rows = 4_u64;
        assert_eq!(
            report,
            DumpReport {
                rows: expected_rows,
                unreadable: 0_u64,
            },
            "rows counts every line and nothing is unreadable"
        );
        assert_eq!(
            lines.len(),
            usize::try_from(expected_rows)?,
            "one line per row"
        );
        assert!(
            lines
                .first()
                .is_some_and(|line| line.contains("\"table\":\"meta\"")),
            "the first line is the meta row"
        );

        let mut inbound_lines = 0_u64;
        let mut inbound_open_lines = 0_u64;
        for line in &lines {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "inbound" {
                inbound_lines = inbound_lines.saturating_add(1_u64);
                let record = value.get("record").unwrap_or_default();
                let record_text = record
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                assert_eq!(record_text, "hello world", "the SMS text is dumped");
            }
            if table == "inbound_open" {
                inbound_open_lines = inbound_open_lines.saturating_add(1_u64);
            }
        }
        assert_eq!(inbound_lines, 1_u64, "exactly one inbound line");
        assert_eq!(inbound_open_lines, 1_u64, "exactly one inbound_open line");
        assert!(
            !text.contains("tg_offset"),
            "tg_offset is not dumped: {text}"
        );
        Ok(())
    }

    /// Pins that `dump_rows` writes the outbound-by-Telegram id from the raw
    /// value bytes: the id is the 16-byte value of the row, not a sealed
    /// record, and the dump line carries it.
    #[tokio::test]
    async fn dump_writes_outbound_by_tg_id() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        let outbound_id = Uuid::now_v7();
        let record = outbound_record(outbound_id)?;
        let ingested = handle
            .send(StoreCommand::IngestUpdate {
                offset: 1_i64,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record,
                    chat: 42_i64,
                    tg_message: 7_i64,
                })),
                tg_replies: Vec::new(),
            })
            .await?;
        assert!(
            matches!(
                ingested,
                CommandResult::IngestUpdate(IngestOutcome::Inserted)
            ),
            "the outbound row must be inserted: {ingested:?}"
        );

        let mut buffer = Vec::new();
        let report = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let lines: Vec<&str> = text.lines().collect();

        // The outbound row, its outbound_by_tg index row, the meta row and
        // the conversation row: four rows, none unreadable.
        assert_eq!(
            report,
            DumpReport {
                rows: 4_u64,
                unreadable: 0_u64,
            },
            "rows counts every line and nothing is unreadable"
        );
        let mut outbound_by_tg_lines = 0_u64;
        for line in &lines {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "outbound_by_tg" {
                outbound_by_tg_lines = outbound_by_tg_lines.saturating_add(1_u64);
                let dumped_record = value.get("record").unwrap_or_default();
                let dumped_id = dumped_record
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                assert_eq!(
                    dumped_id,
                    outbound_id.to_string(),
                    "the outbound-by-Telegram id is dumped"
                );
            }
        }
        assert_eq!(
            outbound_by_tg_lines, 1_u64,
            "exactly one outbound_by_tg line"
        );
        Ok(())
    }

    /// Pins that `dump_rows` counts a malformed outbound-by-Telegram value
    /// as unreadable instead of writing a nil id: the value is not the 16
    /// bytes of a uuid, so no line is written for it.
    #[tokio::test]
    async fn dump_counts_malformed_outbound_by_tg_as_unreadable() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        let outbound_id = Uuid::now_v7();
        let record = outbound_record(outbound_id)?;
        let ingested = handle
            .send(StoreCommand::IngestUpdate {
                offset: 1_i64,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record,
                    chat: 42_i64,
                    tg_message: 7_i64,
                })),
                tg_replies: Vec::new(),
            })
            .await?;
        assert!(
            matches!(
                ingested,
                CommandResult::IngestUpdate(IngestOutcome::Inserted)
            ),
            "the outbound row must be inserted: {ingested:?}"
        );

        // Replace the outbound_by_tg value with 17 garbage bytes: the id is
        // not a uuid, so the row is unreadable.
        {
            let db = Arc::clone(handle.db());
            spawn_blocking(move || -> Result<(), Box<dyn Error + Send + Sync>> {
                let txn = db
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .begin_write()?;
                {
                    let mut outbound_by_tg = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
                    let key = {
                        let mut rows = outbound_by_tg.iter()?;
                        let Some(entry) = rows.next() else {
                            return Err("no outbound_by_tg row".into());
                        };
                        let (key, _value) = entry?;
                        key.value().to_vec()
                    };
                    drop(outbound_by_tg.insert(key.as_slice(), b"garbage".as_slice())?);
                }
                txn.commit()?;
                Ok(())
            })
            .await
            .map_err(|err| -> Box<dyn Error> { Box::new(err) })?
            .map_err(|err| -> Box<dyn Error> { err })?;
        }

        let mut buffer = Vec::new();
        let report = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let lines: Vec<&str> = text.lines().collect();

        // The outbound row, the meta row and the conversation row are
        // readable; the malformed outbound_by_tg row is not.
        assert_eq!(
            report,
            DumpReport {
                rows: 3_u64,
                unreadable: 1_u64,
            },
            "the malformed row is counted as unreadable"
        );
        assert_eq!(
            lines.len(),
            usize::try_from(report.rows)?,
            "one line per written row"
        );
        let mut outbound_by_tg_lines = 0_u64;
        for line in &lines {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "outbound_by_tg" {
                outbound_by_tg_lines = outbound_by_tg_lines.saturating_add(1_u64);
            }
        }
        assert_eq!(
            outbound_by_tg_lines, 0_u64,
            "the malformed row writes no line"
        );
        Ok(())
    }

    /// Builds an `OutboundRecord` with the given id.
    ///
    /// # Errors
    ///
    /// Propagates the timestamp conversion error.
    fn outbound_record(id: Uuid) -> Result<OutboundRecord, Box<dyn Error>> {
        let created_at = Timestamp::from_second(1_700_000_000_i64)?;
        Ok(OutboundRecord {
            schema: SCHEMA_VERSION,
            id,
            line: "line-a".to_owned(),
            user: 42_i64,
            chat: 42_i64,
            tg_message: 7_i64,
            destination: "00000000000".to_owned(),
            text: "hello".to_owned(),
            state: OutboundState::Pending,
            created_at,
            pending_since: created_at,
            submitted_at: None,
            final_at: None,
            not_before: None,
            message_ids: Vec::new(),
            receipts: Vec::new(),
            concat_ref: None,
            accepted_ids: Vec::new(),
            next_segment: None,
            pause_started_at: None,
        })
    }
}
