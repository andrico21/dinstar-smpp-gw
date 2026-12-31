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
    use alloc::{collections::BTreeSet, sync::Arc};
    use core::error::Error;
    use std::{fs, io::Cursor, path::PathBuf, sync::PoisonError};

    use dsgw_store::{
        Command as StoreCommand, CommandResult, ConversationRecord, DeliverOutcome, DeliverRequest,
        DumpReport, HistoryPolicy, INBOUND_TABLE, InboundState, IngestAction, IngestOutcome,
        KeyRing, NewOutboundRequest, OUTBOUND_BY_TG_TABLE, OUTBOUND_TABLE, OutboundRecord,
        OutboundState, RateCheckOutcome, RateScope, ReceiptRecord, ReceiptState, RestoreReport,
        SCHEMA_VERSION, Store, StoreError, StoreHandle, TgOutboxRecord, TransitionOutcome,
    };
    use jiff::Timestamp;
    use redb::{ReadableDatabase as _, ReadableTable as _, TableHandle as _};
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

    /// Builds a `DeliverRequest` for a second inbound SMS: the same fields
    /// as `delivery` but a different source, so the dedup key differs.
    ///
    /// # Errors
    ///
    /// Propagates the timestamp conversion error.
    fn delivery_from(source: &str, text: &str) -> Result<DeliverRequest, Box<dyn Error>> {
        let mut request = delivery(text)?;
        request.source = source.to_owned();
        Ok(request)
    }

    /// Puts at least one row into every table through commands.
    ///
    /// One inbound SMS, one part of a long SMS, one quarantined PDU, one
    /// outbound SMS with a message id, one receipt for an unknown id, one
    /// conversation, one message map, one topic map, one outbox reply, one
    /// counter and one history row (a rule for all lines, then a delivered
    /// SMS). The part of the long SMS stays pending and one inbound SMS
    /// stays open, so the `reassembly` and `inbound_open` tables keep a row
    /// at dump time.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn fill(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let base = Timestamp::from_second(1_700_000_000_i64)?;
        handle.set_history_rules(vec![HistoryPolicy {
            line: String::new(),
            enabled: true,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            keep_days: 90_u32,
        }]);

        // One inbound SMS: the inbound row, the open-inbound id and the
        // dedup row. It stays open so `inbound_open` keeps a row.
        let _open_id = store_inbound(handle, base, "hello world").await?;

        // One part of a long SMS: the reassembly row. It stays pending so
        // `reassembly` keeps a row.
        store_reassembly_part(handle).await?;

        // One quarantined PDU: the quarantine row.
        store_quarantine(handle).await?;

        // One outbound SMS with a message id: the outbound row, its
        // outbound_by_tg index row and the smpp_msgid row.
        store_outbound(handle).await?;

        // One receipt for an unknown id: the pending_dlr row.
        store_unknown_receipt(handle).await?;

        // One conversation, one message map and one topic map: the
        // conversations, tg_msg_map and tg_topic_map rows.
        let conversation_key = resolve_conversation(handle).await?;
        map_conversation(handle, &conversation_key).await?;

        // One outbox reply: the tg_outbox row.
        store_outbox_reply(handle).await?;

        // One counter: the rate_counters row.
        increment_counter(handle).await?;

        // One history row: the rule for all lines is set above, then a
        // second inbound SMS is delivered, which writes the history row.
        let delivered_id =
            store_inbound_from(handle, base, "380671234568", "delivered sms").await?;
        mark_delivered(handle, delivered_id, 77_i64).await?;
        Ok(())
    }

    /// Stores one part of a long SMS: the reassembly row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_reassembly_part(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let mut part = delivery("part text")?;
        part.udh_ref = Some(7_u16);
        part.udh_total = Some(2_u16);
        part.udh_seq = Some(1_u16);
        part.user_data = b"AAA".to_vec();
        let stored_part = handle
            .send(StoreCommand::RecordDeliver { delivery: part })
            .await?;
        assert!(
            matches!(
                stored_part,
                CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
            ),
            "the part must be pending: {stored_part:?}"
        );
        Ok(())
    }

    /// Stores one quarantined PDU: the quarantine row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_quarantine(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let mut quarantined = delivery("quarantine")?;
        quarantined.text = None;
        quarantined.raw_pdu = Some(b"raw-pdu".to_vec());
        quarantined.quarantine_reason = Some("undecodable".to_owned());
        let stored_quarantine = handle
            .send(StoreCommand::RecordDeliver {
                delivery: quarantined,
            })
            .await?;
        assert!(
            matches!(
                stored_quarantine,
                CommandResult::Deliver(DeliverOutcome::Quarantined(_))
            ),
            "the PDU must be quarantined: {stored_quarantine:?}"
        );
        Ok(())
    }

    /// Stores one outbound SMS with a message id: the outbound row, its
    /// `outbound_by_tg` index row and the `smpp_msgid` row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_outbound(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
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
        let submitting = handle
            .send(StoreCommand::Transition {
                id: outbound_id,
                from: vec![OutboundState::Pending],
                to: OutboundState::Submitting,
                reply: None,
            })
            .await?;
        assert!(
            matches!(
                submitting,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            ),
            "the row must reach Submitting: {submitting:?}"
        );
        let recorded = handle
            .send(StoreCommand::RecordMessageIds {
                id: outbound_id,
                segment: 1_u16,
                message_id: "smpp-1".to_owned(),
            })
            .await?;
        assert!(
            matches!(recorded, CommandResult::RecordMessageIds),
            "the message id must be recorded: {recorded:?}"
        );
        Ok(())
    }

    /// Stores one receipt for an unknown id: the `pending_dlr` row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_unknown_receipt(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let mut receipt_delivery = delivery("receipt")?;
        receipt_delivery.receipt = Some(ReceiptRecord {
            schema: SCHEMA_VERSION,
            state: ReceiptState::Delivered,
            message_id: Some("unknown-1".to_owned()),
            err: None,
            network_error_code: None,
            received_at: receipt_delivery.received_at,
        });
        let stored_receipt = handle
            .send(StoreCommand::RecordDeliver {
                delivery: receipt_delivery,
            })
            .await?;
        assert!(
            matches!(
                stored_receipt,
                CommandResult::Deliver(DeliverOutcome::ReceiptStored)
            ),
            "the receipt must be stored: {stored_receipt:?}"
        );
        Ok(())
    }

    /// Resolves one conversation and returns its plain key.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the key conversion.
    async fn resolve_conversation(handle: &StoreHandle) -> Result<Vec<u8>, Box<dyn Error>> {
        let resolved = handle
            .send(StoreCommand::ResolveConversation {
                line: "line-a".to_owned(),
                remote: "380671234567".to_owned(),
                owner: 7_i64,
            })
            .await?;
        let CommandResult::Conversation(resolved_conversation) = resolved else {
            return Err("the conversation must resolve".into());
        };
        assert_eq!(resolved_conversation.remote, "380671234567");
        Ok(conversation_key(&resolved_conversation))
    }

    /// Maps one message and one topic to a conversation: the `tg_msg_map`
    /// and `tg_topic_map` rows.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn map_conversation(
        handle: &StoreHandle,
        conversation_key: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let mapped = handle
            .send(StoreCommand::MapTgMessage {
                chat: 11_i64,
                msg_id: 22_i64,
                conversation: conversation_key.to_vec(),
            })
            .await?;
        assert!(
            matches!(mapped, CommandResult::MapTgMessage),
            "the message map must be written: {mapped:?}"
        );
        let mapped_topic = handle
            .send(StoreCommand::MapTgTopic {
                chat: 11_i64,
                topic_id: 33_i32,
                conversation: conversation_key.to_vec(),
            })
            .await?;
        assert!(
            matches!(mapped_topic, CommandResult::MapTgTopic),
            "the topic map must be written: {mapped_topic:?}"
        );
        Ok(())
    }

    /// Queues one outbox reply: the `tg_outbox` row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn store_outbox_reply(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let outbox_id = Uuid::now_v7();
        let queued = handle
            .send(StoreCommand::QueueTgOutbox {
                record: TgOutboxRecord {
                    schema: SCHEMA_VERSION,
                    id: outbox_id,
                    chat: 42_i64,
                    thread: None,
                    text: "reply text".to_owned(),
                    reply_to: Some(7_i64),
                    keyboard: None,
                },
            })
            .await?;
        assert!(
            matches!(queued, CommandResult::AckTgOutbox),
            "the outbox row must be queued: {queued:?}"
        );
        Ok(())
    }

    /// Increments one counter: the `rate_counters` row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn increment_counter(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let checked = handle
            .send(StoreCommand::CheckAndIncrement {
                scopes: vec![RateScope {
                    name: "outbound".to_owned(),
                    day: 19_723_i64,
                }],
                limits: vec![10_u32],
            })
            .await?;
        assert!(
            matches!(
                checked,
                CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
            ),
            "the counter must increment: {checked:?}"
        );
        Ok(())
    }

    /// Stores one inbound SMS with `text` and returns its id.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn store_inbound(
        handle: &StoreHandle,
        received_at: Timestamp,
        text: &str,
    ) -> Result<Uuid, Box<dyn Error>> {
        let mut request = delivery(text)?;
        request.received_at = received_at;
        let stored = handle
            .send(StoreCommand::RecordDeliver { delivery: request })
            .await?;
        let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
            return Err("the inbound row must be stored".into());
        };
        Ok(id)
    }

    /// Stores one inbound SMS from `source` with `text` and returns its id.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn store_inbound_from(
        handle: &StoreHandle,
        received_at: Timestamp,
        source: &str,
        text: &str,
    ) -> Result<Uuid, Box<dyn Error>> {
        let mut request = delivery_from(source, text)?;
        request.received_at = received_at;
        let stored = handle
            .send(StoreCommand::RecordDeliver { delivery: request })
            .await?;
        let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
            return Err("the inbound row must be stored".into());
        };
        Ok(id)
    }

    /// Marks one inbound row `Delivering` then `Delivered` with the body
    /// deleted, asserting both marks applied.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn mark_delivered(
        handle: &StoreHandle,
        id: Uuid,
        tg_id: i64,
    ) -> Result<(), Box<dyn Error>> {
        let delivering = handle
            .send(StoreCommand::MarkInbound {
                id,
                from: vec![InboundState::Stored],
                to: InboundState::Delivering,
                retry_at: None,
                tg_ids: Vec::new(),
                delete_body: false,
            })
            .await?;
        assert!(
            matches!(
                delivering,
                CommandResult::MarkInbound(TransitionOutcome::Transitioned)
            ),
            "the row must reach Delivering: {delivering:?}"
        );
        let delivered = handle
            .send(StoreCommand::MarkInbound {
                id,
                from: vec![InboundState::Delivering],
                to: InboundState::Delivered,
                retry_at: None,
                tg_ids: vec![tg_id],
                delete_body: true,
            })
            .await?;
        assert!(
            matches!(
                delivered,
                CommandResult::MarkInbound(TransitionOutcome::Transitioned)
            ),
            "the row must reach Delivered: {delivered:?}"
        );
        Ok(())
    }

    /// The plain conversation key of a resolved conversation: line, one
    /// `0x00` octet and the remote address.
    fn conversation_key(record: &ConversationRecord) -> Vec<u8> {
        let mut key = record.line.as_bytes().to_vec();
        key.push(0_u8);
        key.extend_from_slice(record.remote.as_bytes());
        key
    }

    /// The names of every table of a redb read transaction.
    ///
    /// # Errors
    ///
    /// Propagates the redb errors.
    fn table_names(txn: &redb::ReadTransaction) -> Result<BTreeSet<String>, redb::Error> {
        let names: BTreeSet<String> = txn
            .list_tables()?
            .map(|definition| definition.name().to_owned())
            .collect();
        Ok(names)
    }

    /// The names of the dump lines: one per `"table"` field, as a set.
    /// Repeated names collapse into one entry.
    ///
    /// # Errors
    ///
    /// Propagates the JSON parse errors.
    fn dumped_table_set(lines: &[&str]) -> Result<BTreeSet<String>, Box<dyn Error>> {
        let mut named_lines = Vec::new();
        for line in lines {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .ok_or("the dump line must name its table")?;
            named_lines.push(table.to_owned());
        }
        let names: BTreeSet<String> = named_lines.into_iter().collect();
        Ok(names)
    }

    /// Dumps the store into a fresh buffer and returns the dump report and
    /// the dump lines.
    ///
    /// # Errors
    ///
    /// Propagates the dump and UTF-8 errors.
    fn dump_report(store: &Store) -> Result<(DumpReport, Vec<String>), Box<dyn Error>> {
        let mut buffer = Vec::new();
        let report = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let lines: Vec<String> = text.lines().map(str::to_owned).collect::<Vec<String>>();
        if report.rows != u64::try_from(lines.len())? {
            return Err("rows does not count every line".into());
        }
        Ok((report, lines))
    }

    /// The names of every table of the database, read through a read
    /// transaction.
    ///
    /// # Errors
    ///
    /// Propagates the redb errors.
    async fn stored_table_names(handle: &StoreHandle) -> Result<BTreeSet<String>, Box<dyn Error>> {
        let db = Arc::clone(handle.db());
        let names = spawn_blocking(move || -> Result<BTreeSet<String>, redb::Error> {
            let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
            let txn = guard.begin_read()?;
            let names = table_names(&txn);
            drop(guard);
            names
        })
        .await
        .map_err(|err| -> Box<dyn Error> { Box::new(err) })??;
        Ok(names)
    }

    /// The number of dump lines whose `"table"` field is `table`.
    ///
    /// # Errors
    ///
    /// Propagates the JSON parse errors and errors when a line carries no
    /// string `"table"` field.
    fn count_table_lines(lines: &[&str], table: &str) -> Result<u64, Box<dyn Error>> {
        let mut count = 0_u64;
        for line in lines {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let name = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .ok_or("the dump line must name its table")?;
            if name == table {
                count = count.saturating_add(1_u64);
            }
        }
        Ok(count)
    }

    /// Pins that `dumped_table_set` collapses repeated table names into one
    /// set entry: two `inbound` lines and one `meta` line yield the set of
    /// unique names and no error.
    #[test]
    fn dumped_table_set_collapses_repeated_names() -> Result<(), Box<dyn Error>> {
        let lines = [
            "{\"table\":\"inbound\",\"record\":{}}",
            "{\"table\":\"inbound\",\"record\":{}}",
            "{\"table\":\"meta\",\"record\":{}}",
        ];
        let names = dumped_table_set(&lines)?;
        let expected: BTreeSet<String> =
            ["inbound", "meta"].into_iter().map(str::to_owned).collect();
        assert_eq!(names, expected, "repeated names collapse into one entry");
        Ok(())
    }

    /// Pins that `count_table_lines` rejects a dump line without a string
    /// `"table"` field instead of counting it as the empty table.
    #[test]
    fn count_table_lines_rejects_a_line_without_table() {
        let lines = ["{\"rows\":1}"];
        let counted = count_table_lines(&lines, "outbound");
        assert!(counted.is_err(), "a line without a table is an error");
    }

    /// Pins that the dump covers every table of the database.
    ///
    /// The names in the `"table"` fields of the dump, as a sorted set, are
    /// equal to the names that `list_tables()` of a redb read transaction
    /// gives. The first line is the meta row, `tg_offset` does not occur,
    /// `rows` is the number of lines and `unreadable` is 0.
    #[tokio::test]
    async fn dump_has_every_table() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let (report, lines) = dump_report(&store)?;
        let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert!(
            line_refs
                .first()
                .is_some_and(|line| line.contains("\"table\":\"meta\"")),
            "the first line is the meta row"
        );
        assert!(
            !lines.join("\n").contains("tg_offset"),
            "tg_offset is not dumped"
        );
        assert_eq!(report.unreadable, 0_u64, "nothing is unreadable");

        let stored_names = stored_table_names(&handle).await?;
        let dumped_names = dumped_table_set(&line_refs)?;
        assert_eq!(
            dumped_names, stored_names,
            "the dump covers every table of the database"
        );
        Ok(())
    }

    /// Pins that `dump_rows` counts a malformed outbound row as unreadable
    /// instead of writing a line for it.
    ///
    /// The sealed value of the outbound row is overwritten with garbage:
    /// `unreadable` is 1, no line is written for `outbound` and every other
    /// table is still there.
    #[tokio::test]
    async fn dump_counts_unreadable_rows() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        // Overwrite the sealed value of the outbound row with garbage.
        {
            let db = Arc::clone(handle.db());
            spawn_blocking(move || -> Result<(), Box<dyn Error + Send + Sync>> {
                let txn = db
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .begin_write()?;
                {
                    let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
                    let key = {
                        let mut rows = outbound.iter()?;
                        let Some(entry) = rows.next() else {
                            return Err("no outbound row".into());
                        };
                        let (key, _value) = entry?;
                        key.value()
                    };
                    drop(outbound.insert(key, b"garbage".as_slice())?);
                }
                txn.commit()?;
                Ok(())
            })
            .await
            .map_err(|err| -> Box<dyn Error> { Box::new(err) })?
            .map_err(|err| -> Box<dyn Error> { err })?;
        }

        let (report, lines) = dump_report(&store)?;
        let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(
            report.unreadable, 1_u64,
            "the malformed row is counted as unreadable"
        );
        assert_eq!(
            count_table_lines(&line_refs, "outbound")?,
            0_u64,
            "the malformed row writes no line"
        );
        let stored_names = stored_table_names(&handle).await?;
        let dumped_names = dumped_table_set(&line_refs)?;
        let mut expected_names = stored_names;
        let removed: bool = expected_names.remove("outbound");
        assert!(removed, "the outbound table must be listed");
        assert_eq!(
            dumped_names, expected_names,
            "every other table is still dumped"
        );
        Ok(())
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

    /// Stores one outbound row as Pending and returns its id.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_pending_outbound(
        handle: &StoreHandle,
        offset: i64,
        tg_message: i64,
    ) -> Result<Uuid, Box<dyn Error>> {
        let outbound_id = Uuid::now_v7();
        let record = outbound_record(outbound_id)?;
        let ingested = handle
            .send(StoreCommand::IngestUpdate {
                offset,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record,
                    chat: 42_i64,
                    tg_message,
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
        Ok(outbound_id)
    }

    /// Moves one outbound row to Submitting with throttle-resume data.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn store_submitting_outbound(
        handle: &StoreHandle,
        id: Uuid,
    ) -> Result<(), Box<dyn Error>> {
        let submitting = handle
            .send(StoreCommand::Transition {
                id,
                from: vec![OutboundState::Pending],
                to: OutboundState::Submitting,
                reply: None,
            })
            .await?;
        assert!(
            matches!(
                submitting,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            ),
            "the row must reach Submitting: {submitting:?}"
        );
        let resumed = handle
            .send(StoreCommand::PersistThrottleResume {
                id,
                accepted_ids: vec!["smpp-1".to_owned()],
                next_segment: 2_u16,
                reference: 3_u16,
                pause_started_at: Timestamp::from_second(1_700_000_060_i64)?,
                not_before: Timestamp::from_second(1_700_000_120_i64)?,
            })
            .await?;
        assert!(
            matches!(
                resumed,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            ),
            "the resume data must persist: {resumed:?}"
        );
        Ok(())
    }

    /// Pins that a restored `Pending` or `Submitting` row is never sent
    /// again by itself: it ends as `Submitting` without resume data, and
    /// `ListOutbound` is empty while `ListSubmitting` holds both rows.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn restored_pending_sms_is_not_sent_again() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();

        // One Pending row and one Submitting row with throttle-resume data.
        let _pending_id = store_pending_outbound(&handle, 1_i64, 7_i64).await?;
        let submitting_id = store_pending_outbound(&handle, 2_i64, 8_i64).await?;
        store_submitting_outbound(&handle, submitting_id).await?;

        // A NEW SMS also creates a conversation, so take only the lines
        // "meta", "outbound" and "outbound_by_tg" of the dump.
        let mut buffer = Vec::new();
        let dump_report: DumpReport = store.dump_rows(&mut buffer)?;
        assert_eq!(
            dump_report.rows, 6_u64,
            "meta + 2 outbound + 2 index + 1 conversation"
        );
        let text = String::from_utf8(buffer)?;
        let mut dump_lines = Vec::new();
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "meta" || table == "outbound" || table == "outbound_by_tg" {
                dump_lines.push(line.to_owned());
            }
        }
        assert_eq!(dump_lines.len(), 5, "meta + 2 outbound + 2 index rows");

        // Restore into a second, empty store.
        let (_data2, store2) = open_store(&outer)?;
        let mut dump_text = dump_lines.join("\n");
        dump_text.push('\n');
        let mut cursor = Cursor::new(dump_text);
        let restore_report = store2.restore_rows(&mut cursor)?;
        assert_eq!(
            restore_report,
            RestoreReport {
                rows: 2_u64,
                skipped: 2_u64,
                uncertain: 2_u64,
            },
            "the restore report counts the rows"
        );

        // The restored rows are never sent again by themselves.
        let handle2 = store2.handle();
        let day = Timestamp::from_second(86_400_i64)?;
        let listed = handle2
            .send(StoreCommand::ListOutbound { now: day })
            .await?;
        let CommandResult::OutboundRows(rows) = listed else {
            return Err("the outbound rows must be listed".into());
        };
        assert!(rows.is_empty(), "ListOutbound is empty after the restore");
        let submitting_listed = handle2.send(StoreCommand::ListSubmitting).await?;
        let CommandResult::SubmittingRows(submitting_rows) = submitting_listed else {
            return Err("the submitting rows must be listed".into());
        };
        assert_eq!(
            submitting_rows.len(),
            2,
            "ListSubmitting holds both restored rows"
        );
        for row in &submitting_rows {
            assert_eq!(row.state, OutboundState::Submitting);
            assert_eq!(row.next_segment, None, "the resume data is cleared");
            assert_eq!(row.pause_started_at, None, "the pause is cleared");
            assert_eq!(row.not_before, None, "not_before is cleared");
        }
        Ok(())
    }

    /// Pins that a broken dump restores nothing: the last line cut in half
    /// is a `StoreError::Dump` with its line number, and a dump of the
    /// target gives only the meta line.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn broken_dump_restores_nothing() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();

        // Meta and two inbound rows.
        let base = Timestamp::from_second(1_700_000_000_i64)?;
        let _first = store_inbound(&handle, base, "first sms").await?;
        let _second = store_inbound_from(&handle, base, "380671234568", "second sms").await?;

        let mut buffer = Vec::new();
        let report: DumpReport = store.dump_rows(&mut buffer)?;
        assert_eq!(report.rows, 7_u64, "meta + 2 inbound + 2 open + 2 dedup");
        let text = String::from_utf8(buffer)?;
        let mut lines = Vec::new();
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "meta" || table == "inbound" {
                lines.push(line.to_owned());
            }
        }
        let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(line_refs.len(), 3, "meta + 2 inbound rows");

        // Cut the last line in half.
        let mut broken = String::new();
        for line in line_refs.get(..2).ok_or("the first two lines")? {
            broken.push_str(line);
            broken.push('\n');
        }
        let last_line = line_refs.get(2).ok_or("the third line")?;
        let half = last_line.chars().take(30).count();
        let cut = last_line
            .char_indices()
            .nth(half)
            .map_or(last_line.len(), |(offset, _)| offset);
        let head = last_line.get(..cut).ok_or("the cut line")?;
        broken.push_str(head);
        broken.push('\n');

        let (_data2, store2) = open_store(&outer)?;
        let mut cursor = Cursor::new(broken);
        let restored = store2.restore_rows(&mut cursor);
        assert!(
            matches!(restored, Err(StoreError::Dump { line }) if line == 3_u64),
            "the broken line is reported with its number: {restored:?}"
        );

        // A dump of the target gives only the meta line.
        let mut target_buffer = Vec::new();
        let target_report: DumpReport = store2.dump_rows(&mut target_buffer)?;
        assert_eq!(target_report.rows, 1_u64, "only the meta line");
        let target_text = String::from_utf8(target_buffer)?;
        let target_lines: Vec<&str> = target_text.lines().collect();
        assert_eq!(target_lines.len(), 1, "only the meta line is restored");
        assert!(
            target_lines
                .first()
                .is_some_and(|line| line.contains("\"table\":\"meta\"")),
            "the only line is the meta row"
        );
        Ok(())
    }

    /// Pins that a restore with the SAME key gives the same dump.
    ///
    /// Every table comes back complete, the index rows are skipped, the
    /// uncertain count is zero and the sorted dump lines of the second
    /// store equal the first one.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn restore_with_the_same_key_gives_the_same_dump() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        // The outbound SMS of `fill` reaches a final state, so the
        // restore keeps it as it is and no row is uncertain.
        let listed = handle.send(StoreCommand::ListSubmitting).await?;
        let CommandResult::SubmittingRows(submitting_rows) = listed else {
            return Err("the submitting rows must be listed".into());
        };
        let outbound_row = submitting_rows
            .iter()
            .find(|row| row.state == OutboundState::Submitting)
            .ok_or("the outbound row must be Submitting")?;
        let outbound_id = outbound_row.id;
        let delivered = handle
            .send(StoreCommand::Transition {
                id: outbound_id,
                from: vec![OutboundState::Submitting],
                to: OutboundState::Delivered,
                reply: None,
            })
            .await?;
        assert!(
            matches!(
                delivered,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            ),
            "the row must reach Delivered: {delivered:?}"
        );

        let mut buffer = Vec::new();
        let dump_report: DumpReport = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let mut first_lines: Vec<String> = text.lines().map(str::to_owned).collect();
        first_lines.sort();
        assert!(
            !first_lines.is_empty(),
            "the first dump must hold at least one line"
        );

        // Restore into a second store with the SAME key.
        let (_data2, store2) = open_store(&outer)?;
        let mut cursor = Cursor::new(text);
        let restore_report = store2.restore_rows(&mut cursor)?;
        assert_eq!(
            restore_report.skipped, 3_u64,
            "the index rows are skipped: outbound_by_tg, smpp_msgid, inbound_open"
        );
        assert_eq!(restore_report.uncertain, 0_u64, "no row is uncertain");

        let mut buffer2 = Vec::new();
        let second_report: DumpReport = store2.dump_rows(&mut buffer2)?;
        let second_text = String::from_utf8(buffer2)?;
        let mut second_lines: Vec<String> = second_text.lines().map(str::to_owned).collect();
        second_lines.sort();
        assert_eq!(
            second_lines, first_lines,
            "the dump of the second store has the same lines as the first one"
        );
        assert_eq!(
            second_report.rows, dump_report.rows,
            "both dumps hold the same number of rows"
        );
        Ok(())
    }

    /// Pins that the restore report counts every restored row: the
    /// restored-row count equals the dump-row count minus the three index
    /// rows and the meta line, and every restored table really holds its
    /// row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn restore_report_counts_every_restored_row() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let listed = handle.send(StoreCommand::ListSubmitting).await?;
        let CommandResult::SubmittingRows(submitting_rows) = listed else {
            return Err("the submitting rows must be listed".into());
        };
        let outbound_row = submitting_rows
            .iter()
            .find(|row| row.state == OutboundState::Submitting)
            .ok_or("the outbound row must be Submitting")?;
        let outbound_id = outbound_row.id;
        let delivered = handle
            .send(StoreCommand::Transition {
                id: outbound_id,
                from: vec![OutboundState::Submitting],
                to: OutboundState::Delivered,
                reply: None,
            })
            .await?;
        assert!(
            matches!(
                delivered,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            ),
            "the row must reach Delivered: {delivered:?}"
        );

        let mut buffer = Vec::new();
        let dump_report: DumpReport = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let mut index_rows = 0_u64;
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line)?;
            let table = value
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if table == "outbound_by_tg" || table == "smpp_msgid" || table == "inbound_open" {
                index_rows = index_rows.saturating_add(1_u64);
            }
        }
        let (_data2, store2) = open_store(&outer)?;
        let mut cursor = Cursor::new(text);
        let restore_report = store2.restore_rows(&mut cursor)?;
        assert_eq!(
            restore_report.rows,
            dump_report
                .rows
                .saturating_sub(index_rows.saturating_add(1_u64)),
            "every restored row is counted: the dump rows minus the index rows and the meta line"
        );
        assert_eq!(
            restore_report.skipped, index_rows,
            "the index rows are skipped: outbound_by_tg, smpp_msgid, inbound_open"
        );
        assert_eq!(restore_report.uncertain, 0_u64, "no row is uncertain");

        // Every restored table really holds its row.
        let handle2 = store2.handle();
        let db = Arc::clone(handle2.db());
        let inbound_count = spawn_blocking(move || -> Result<u64, redb::Error> {
            let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
            let txn = guard.begin_read()?;
            let inbound = txn.open_table(INBOUND_TABLE)?;
            let count = inbound.iter()?.count();
            drop(guard);
            Ok(u64::try_from(count).unwrap_or(u64::MAX))
        })
        .await
        .map_err(|err| -> Box<dyn Error> { Box::new(err) })??;
        assert_eq!(inbound_count, 2_u64, "both restored inbound rows");
        Ok(())
    }

    /// Pins that a restore into a used store is refused with
    /// `StoreError::NotEmpty`.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn restore_into_a_used_store_is_refused() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        let base = Timestamp::from_second(1_700_000_000_i64)?;
        let _inbound = store_inbound(&handle, base, "used store").await?;

        let mut buffer = Vec::new();
        let report: DumpReport = store.dump_rows(&mut buffer)?;
        assert_eq!(report.rows, 4_u64, "meta + inbound + open + dedup");
        let text = String::from_utf8(buffer)?;

        let (_data2, store2) = open_store(&outer)?;
        let handle2 = store2.handle();
        let _used = store_inbound(&handle2, base, "used store").await?;

        let mut cursor = Cursor::new(text);
        let restored = store2.restore_rows(&mut cursor);
        assert!(
            matches!(restored, Err(StoreError::NotEmpty)),
            "a used store refuses the restore: {restored:?}"
        );
        Ok(())
    }

    /// The id of the Submitting outbound row of the fixture.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn submitting_outbound_id(handle: &StoreHandle) -> Result<Uuid, Box<dyn Error>> {
        let listed = handle.send(StoreCommand::ListSubmitting).await?;
        let CommandResult::SubmittingRows(rows) = listed else {
            return Err("the submitting rows must be listed".into());
        };
        let row = rows.first().ok_or("the outbound row must be Submitting")?;
        Ok(row.id)
    }

    /// Asserts that one lookup command finds the fixture conversation with
    /// its line, remote number and owner.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn assert_conversation_found(
        handle: &StoreHandle,
        command: StoreCommand,
    ) -> Result<(), Box<dyn Error>> {
        let looked_up = handle.send(command).await?;
        let CommandResult::Lookup(Some(conversation)) = looked_up else {
            return Err("the lookup must find the conversation".into());
        };
        assert_eq!(conversation.line, "line-a");
        assert_eq!(conversation.remote, "380671234567");
        assert_eq!(conversation.owner, 7_i64);
        Ok(())
    }

    /// Asserts that one more `NewOutbound` for the restored
    /// (chat 42, message 7) pair is a duplicate.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversion.
    async fn assert_duplicate_ingest(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let duplicate = outbound_record(Uuid::now_v7())?;
        let ingested = handle
            .send(StoreCommand::IngestUpdate {
                offset: 3_i64,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record: duplicate,
                    chat: 42_i64,
                    tg_message: 7_i64,
                })),
                tg_replies: Vec::new(),
            })
            .await?;
        assert!(
            matches!(
                ingested,
                CommandResult::IngestUpdate(IngestOutcome::Duplicate)
            ),
            "the same update must be a duplicate: {ingested:?}"
        );
        Ok(())
    }

    /// Asserts that a receipt for `smpp-1` is stored and listed with the
    /// restored outbound id and segment 1.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    async fn assert_receipt_listed(
        handle: &StoreHandle,
        outbound_id: Uuid,
    ) -> Result<(), Box<dyn Error>> {
        let mut receipt_delivery = delivery("receipt")?;
        receipt_delivery.receipt = Some(ReceiptRecord {
            schema: SCHEMA_VERSION,
            state: ReceiptState::Delivered,
            message_id: Some("smpp-1".to_owned()),
            err: None,
            network_error_code: None,
            received_at: receipt_delivery.received_at,
        });
        let stored_receipt = handle
            .send(StoreCommand::RecordDeliver {
                delivery: receipt_delivery,
            })
            .await?;
        assert!(
            matches!(
                stored_receipt,
                CommandResult::Deliver(DeliverOutcome::ReceiptStored)
            ),
            "the receipt must be stored: {stored_receipt:?}"
        );
        let listed = handle.send(StoreCommand::ListPendingReceipts).await?;
        let CommandResult::PendingReceipts(receipts) = listed else {
            return Err("the pending receipts must be listed".into());
        };
        assert_eq!(receipts.len(), 1, "only the restored receipt is pending");
        let receipt_row = receipts.first().ok_or("the receipt must be listed")?;
        assert_eq!(
            receipt_row.target,
            Some((outbound_id, 1_u16)),
            "the receipt points at the restored outbound row"
        );
        Ok(())
    }

    /// Pins that a restore under another active key finds everything: the
    /// three lookups, the duplicate ingest, the pending receipt and the
    /// rate counter all work under the new key.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversions.
    #[tokio::test]
    async fn restore_with_another_key_finds_everything() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        let conversation_key = resolve_conversation(&handle).await?;
        map_conversation(&handle, &conversation_key).await?;
        store_outbound(&handle).await?;
        increment_counter(&handle).await?;
        let outbound_id = submitting_outbound_id(&handle).await?;
        let mut buffer = Vec::new();
        let dump_report: DumpReport = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        assert_eq!(dump_report.rows, 9_u64, "the dump holds every fixture row");
        let rotated = keys_file(
            &outer,
            "rotated.txt",
            &[("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=")],
        )?;
        let keyring = Arc::new(KeyRing::load(&rotated)?);
        let data_dir = TempDir::new_in(outer.path())?;
        let store2 = Store::open(data_dir.path(), keyring)?;
        let mut cursor = Cursor::new(text);
        let restore_report = store2.restore_rows(&mut cursor)?;
        assert_eq!(
            restore_report,
            RestoreReport {
                rows: 6_u64,
                skipped: 2_u64,
                uncertain: 1_u64,
            },
            "the restore report counts the rows under the new key"
        );
        let handle2 = store2.handle();
        assert_conversation_found(
            &handle2,
            StoreCommand::LookupTgMessage {
                chat: 11_i64,
                msg_id: 22_i64,
            },
        )
        .await?;
        assert_conversation_found(
            &handle2,
            StoreCommand::LookupTgTopic {
                chat: 11_i64,
                topic_id: 33_i32,
            },
        )
        .await?;
        assert_conversation_found(
            &handle2,
            StoreCommand::LookupConversation {
                line: "line-a".to_owned(),
                remote: "380671234567".to_owned(),
            },
        )
        .await?;
        assert_duplicate_ingest(&handle2).await?;
        assert_receipt_listed(&handle2, outbound_id).await?;
        let denied = handle2
            .send(StoreCommand::CheckAndIncrement {
                scopes: vec![RateScope {
                    name: "outbound".to_owned(),
                    day: 19_723_i64,
                }],
                limits: vec![1_u32],
            })
            .await?;
        assert!(
            matches!(
                denied,
                CommandResult::CheckAndIncrement(RateCheckOutcome::Denied(0))
            ),
            "the counter must deny at the restored count: {denied:?}"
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
