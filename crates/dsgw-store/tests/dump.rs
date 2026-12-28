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
    use std::{fs, path::PathBuf, sync::PoisonError};

    use dsgw_store::{
        Command as StoreCommand, CommandResult, ConversationRecord, DeliverOutcome, DeliverRequest,
        DumpReport, HistoryPolicy, InboundState, IngestAction, IngestOutcome, KeyRing,
        NewOutboundRequest, OUTBOUND_BY_TG_TABLE, OUTBOUND_TABLE, OutboundRecord, OutboundState,
        RateCheckOutcome, RateScope, ReceiptRecord, ReceiptState, SCHEMA_VERSION, Store,
        StoreHandle, TgOutboxRecord, TransitionOutcome,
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
            numbers: Vec::new(),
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
