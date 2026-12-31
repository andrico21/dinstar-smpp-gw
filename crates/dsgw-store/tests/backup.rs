//! Integration test: `export_to` writes an age-encrypted backup.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::error::Error;
    use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf, sync::PoisonError};

    use age::{
        pq::{Identity, Recipient},
        secrecy::ExposeSecret as _,
    };
    use dsgw_store::{
        BackupError, BackupReader, Command as StoreCommand, CommandResult, ConversationRecord,
        DeliverOutcome, DeliverRequest, HistoryDirection, HistoryFilter, HistoryPolicy,
        HistoryRecord, InboundState, IngestAction, IngestOutcome, KeyRing, NewOutboundRequest,
        OutboundRecord, OutboundState, RateCheckOutcome, RateScope, ReceiptRecord, ReceiptState,
        SCHEMA_VERSION, Store, StoreHandle, TgOutboxRecord, TransitionOutcome, export_to,
        import_from,
    };
    use jiff::Timestamp;
    use redb::ReadableTable as _;
    use tempfile::TempDir;
    use tokio::task::spawn_blocking;
    use uuid::Uuid;

    /// The history table definition (the facade does not export it).
    const HISTORY_TABLE: redb::TableDefinition<'_, Uuid, &[u8]> =
        redb::TableDefinition::new("history");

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

    /// Builds the outbound fixture row of `tests/dump.rs`.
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

    /// The fixture texts and numbers whose bytes must not appear in the
    /// backup file, in UTF-8 and UTF-16BE.
    fn fixture_texts() -> Vec<&'static str> {
        vec![
            "hello world",
            "part text",
            "quarantine",
            "hello",
            "reply text",
            "delivered sms",
            "380671234567",
            "380671234568",
            "smpp-1",
            "unknown-1",
            "undecodable",
            "line-a",
            "outbound",
        ]
    }

    /// The UTF-8 and UTF-16BE byte forms of `text`.
    fn encodings(text: &str) -> Vec<Vec<u8>> {
        let mut forms = vec![text.as_bytes().to_vec()];
        let mut wide = Vec::with_capacity(text.len().saturating_mul(2));
        for unit in text.encode_utf16() {
            wide.extend_from_slice(&unit.to_be_bytes());
        }
        forms.push(wide);
        forms
    }

    /// Pins that the backup file is age-encrypted: no fixture text or
    /// number appears in it (UTF-8 and UTF-16BE), the mode is `0o600` and
    /// it starts with the age header.
    #[tokio::test]
    async fn the_file_shows_no_fixture_text() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        let report = export_to(&store, &[recipient], &out)?;
        assert!(report.rows > 0_u64, "the dump must have rows");

        let bytes = fs::read(&out)?;
        for text in fixture_texts() {
            for form in encodings(text) {
                assert!(
                    !bytes
                        .windows(form.len())
                        .any(|window| window == form.as_slice()),
                    "the file must not contain the fixture text {text:?}"
                );
            }
        }
        assert!(
            !bytes.windows(5).any(|window| window == b"table"),
            "the file must not contain the word table"
        );
        assert!(
            bytes.starts_with(b"age-encryption.org/v1"),
            "the file must start with the age header"
        );

        let mode = fs::metadata(&out)?.permissions().mode() & 0o777_u32;
        assert_eq!(mode, 0o600_u32, "the file mode must be 0o600");
        Ok(())
    }

    /// Pins that an existing output file is refused with `OutputExists`
    /// and its old content is kept.
    #[tokio::test]
    async fn an_existing_file_is_refused_and_kept() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        fs::write(&out, b"old content")?;

        let refused = export_to(&store, &[recipient], &out);
        let error = refused.err().ok_or("the export must be refused")?;
        assert!(
            matches!(error, BackupError::OutputExists),
            "the error must be OutputExists: {error:?}"
        );
        assert_eq!(
            fs::read(&out)?,
            b"old content".to_vec(),
            "the old content must stay"
        );
        Ok(())
    }

    /// Pins that a bad second recipient creates no file: `Recipient {
    /// index: 2 }`, no recipient string in the error, and no file for a
    /// valid `age1...` X25519 recipient either.
    #[tokio::test]
    async fn a_bad_second_recipient_creates_no_file() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let identity = Identity::generate();
        let good = identity.to_public().to_string();
        let out = outer.path().join("backup.age");

        let refused = export_to(&store, &[good.clone(), "nonsense".to_owned()], &out);
        let error = refused.err().ok_or("the export must be refused")?;
        assert!(
            matches!(error, BackupError::Recipient { index: 2 }),
            "the error must name index 2: {error:?}"
        );
        assert!(
            !error.to_string().contains("nonsense"),
            "the error must not contain the recipient string"
        );
        assert!(!out.exists(), "a bad recipient creates no file");

        // An `age1...` X25519 string is a well-formed classic recipient key
        // (HRP `age`), which the pq parser refuses with "incorrect HRP" --
        // a different error than the "invalid Bech32 encoding" a garbage
        // string produces -- so it is refused too.
        let x25519 = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";
        assert_eq!(
            x25519.parse::<Recipient>(),
            Err("incorrect HRP"),
            "the X25519 string must be a classic key, not garbage"
        );
        let refused_x25519 = export_to(&store, &[good, x25519.to_owned()], &out);
        let error_x25519 = refused_x25519
            .err()
            .ok_or("the X25519 export must be refused")?;
        assert!(
            matches!(error_x25519, BackupError::Recipient { index: 2 }),
            "the X25519 error must name index 2: {error_x25519:?}"
        );
        assert!(!out.exists(), "an X25519 recipient creates no file");
        Ok(())
    }

    /// Writes one pq identity into a file and returns its path.
    fn identity_file(
        dir: &TempDir,
        name: &str,
        identity: &Identity,
    ) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, identity.to_string().expose_secret())?;
        Ok(path)
    }

    /// Dumps `store` into memory and returns the lines as a sorted list.
    ///
    /// # Errors
    ///
    /// Propagates the dump and UTF-8 errors.
    fn sorted_dump_lines(store: &Store) -> Result<Vec<String>, Box<dyn Error>> {
        let mut buffer = Vec::new();
        let _dump = store.dump_rows(&mut buffer)?;
        let text = String::from_utf8(buffer)?;
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        lines.sort();
        Ok(lines)
    }

    /// Pins that a backup exported to a recipient imports into a second
    /// empty store with the same key: the sorted dumps of both stores have
    /// the same lines and the backup file mode is `0o600`.
    #[tokio::test]
    async fn round_trip() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        let handle = store.handle();
        fill(&handle).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        let _export = export_to(&store, &[recipient], &out)?;

        let mode = fs::metadata(&out)?.permissions().mode() & 0o777_u32;
        assert_eq!(mode, 0o600_u32, "the file mode must be 0o600");

        let identities = identity_file(&outer, "identity.txt", &identity)?;
        let (_data2, store2) = open_store(&outer)?;
        let reader = BackupReader::open(&out, &identities)?;
        let _import = import_from(&store2, reader)?;

        let first_lines = sorted_dump_lines(&store)?;
        let second_lines = sorted_dump_lines(&store2)?;
        assert!(
            !first_lines.is_empty(),
            "the first dump must hold at least one line"
        );
        assert_eq!(
            second_lines, first_lines,
            "the dumps of both stores have the same lines"
        );
        Ok(())
    }

    /// Pins that a backup opened with a wrong identity fails with
    /// `NoMatchingIdentity`.
    #[tokio::test]
    async fn a_wrong_identity() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        fill(&store.handle()).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        let _export = export_to(&store, &[recipient], &out)?;

        let wrong = Identity::generate();
        let wrong_identities = identity_file(&outer, "wrong.txt", &wrong)?;
        let opened = BackupReader::open(&out, &wrong_identities);
        let error = opened.err().ok_or("the wrong identity must fail")?;
        assert!(
            matches!(error, BackupError::NoMatchingIdentity),
            "the error must be NoMatchingIdentity: {error:?}"
        );
        Ok(())
    }

    /// Pins that a missing identity file fails with `BackupError::Identity`
    /// and a missing backup file still fails with `BackupError::Io`.
    #[tokio::test]
    async fn a_missing_identity_file() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        fill(&store.handle()).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        let _export = export_to(&store, &[recipient], &out)?;
        let identities = identity_file(&outer, "identity.txt", &identity)?;

        let missing_identity = outer.path().join("no-such-identity.txt");
        let opened = BackupReader::open(&out, &missing_identity);
        let identity_error = opened.err().ok_or("the missing identity file must fail")?;
        assert!(
            matches!(identity_error, BackupError::Identity),
            "the error must be Identity: {identity_error:?}"
        );

        let missing_backup = outer.path().join("no-such-backup.age");
        let backup_opened = BackupReader::open(&missing_backup, &identities);
        let backup_error = backup_opened
            .err()
            .ok_or("the missing backup file must fail")?;
        assert!(
            matches!(backup_error, BackupError::Io(_)),
            "the error must be Io: {backup_error:?}"
        );
        Ok(())
    }

    /// Pins that a cut or changed backup restores nothing: the last 10
    /// bytes missing or one changed byte in the middle give an Err, and a
    /// dump of the target gives only the meta line.
    #[tokio::test]
    async fn a_cut_backup_restores_nothing() -> Result<(), Box<dyn Error>> {
        let outer = TempDir::new()?;
        let (_data, store) = open_store(&outer)?;
        fill(&store.handle()).await?;

        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let out = outer.path().join("backup.age");
        let _export = export_to(&store, &[recipient], &out)?;
        let identities = identity_file(&outer, "identity.txt", &identity)?;

        let bytes = fs::read(&out)?;
        let cut_len = bytes.len().saturating_sub(10);
        let cut = bytes.get(..cut_len).ok_or("the cut bytes")?;
        let cut_out = outer.path().join("cut.age");
        fs::write(&cut_out, cut)?;

        let (_data2, store2) = open_store(&outer)?;
        let reader = BackupReader::open(&cut_out, &identities)?;
        let imported = import_from(&store2, reader);
        assert!(imported.is_err(), "the cut backup must fail");

        let target_lines = sorted_dump_lines(&store2)?;
        assert_eq!(target_lines.len(), 1, "only the meta line");
        assert!(
            target_lines
                .first()
                .is_some_and(|line| line.contains("\"table\":\"meta\"")),
            "the only line is the meta row"
        );

        let mid = bytes.len().saturating_div(2);
        let mut changed = bytes.clone();
        let mid_byte = changed.get_mut(mid).ok_or("the middle byte")?;
        *mid_byte ^= 0xFF_u8;
        let changed_out = outer.path().join("changed.age");
        fs::write(&changed_out, &changed)?;

        let (_data3, store3) = open_store(&outer)?;
        let reader3 = BackupReader::open(&changed_out, &identities)?;
        let imported3 = import_from(&store3, reader3);
        assert!(imported3.is_err(), "the changed backup must fail");

        let changed_target_lines = sorted_dump_lines(&store3)?;
        assert_eq!(changed_target_lines.len(), 1, "only the meta line");
        assert!(
            changed_target_lines
                .first()
                .is_some_and(|line| line.contains("\"table\":\"meta\"")),
            "the only line is the meta row"
        );
        Ok(())
    }

    /// Writes the three saved texts of the history tests and returns the
    /// store.
    async fn store_with_saved_texts() -> Result<(TempDir, Store), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let (_data, store) = open_store(&dir)?;
        let handle = store.handle();
        let at = |second: i64| Timestamp::from_second(second);
        for (second, line, remote, text) in [
            (300_i64, "port-1", "MyBank", "third"),
            (100_i64, "port-0", "+79990000001", "first"),
            (200_i64, "port-0", "+79980000001", "second"),
        ] {
            let _done = handle
                .send(StoreCommand::RecordHistoryIfOptedIn {
                    record: HistoryRecord {
                        schema: SCHEMA_VERSION,
                        id: Uuid::now_v7(),
                        line: line.to_owned(),
                        remote: remote.to_owned(),
                        text: text.to_owned(),
                        direction: HistoryDirection::Inbound,
                        created_at: at(second)?,
                    },
                    policy: HistoryPolicy {
                        line: String::new(),
                        enabled: true,
                        allowlist: Vec::new(),
                        denylist: Vec::new(),
                        keep_days: 90_u32,
                    },
                })
                .await?;
        }
        Ok((dir, store))
    }

    /// Pins that the saved texts can be read from the store and from a
    /// backup, with the same filters and the same result.
    #[tokio::test(start_paused = true)]
    async fn saved_texts_are_read_from_store_and_backup() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let (_data, store) = open_store(&dir)?;
        let handle = store.handle();
        let at = |second: i64| Timestamp::from_second(second);
        for (second, line, remote, text) in [
            (300_i64, "port-1", "MyBank", "third"),
            (100_i64, "port-0", "+79990000001", "first"),
            (200_i64, "port-0", "+79980000001", "second"),
        ] {
            let _done = handle
                .send(StoreCommand::RecordHistoryIfOptedIn {
                    record: HistoryRecord {
                        schema: SCHEMA_VERSION,
                        id: Uuid::now_v7(),
                        line: line.to_owned(),
                        remote: remote.to_owned(),
                        text: text.to_owned(),
                        direction: HistoryDirection::Inbound,
                        created_at: at(second)?,
                    },
                    policy: HistoryPolicy {
                        line: String::new(),
                        enabled: true,
                        allowlist: Vec::new(),
                        denylist: Vec::new(),
                        keep_days: 90_u32,
                    },
                })
                .await?;
        }
        let identity = Identity::generate();
        let identity_path = dir.path().join("identity.txt");
        fs::write(&identity_path, identity.to_string().expose_secret())?;
        let out = dir.path().join("backup.age");
        let _report = export_to(&store, &[identity.to_public().to_string()], &out)?;

        let all = HistoryFilter::default();
        for (filter, wanted) in [
            (all.clone(), vec!["first", "second", "third"]),
            (
                HistoryFilter {
                    line: Some("port-0".to_owned()),
                    ..all.clone()
                },
                vec!["first", "second"],
            ),
            (
                HistoryFilter {
                    remote: Some("+7999".to_owned()),
                    ..all.clone()
                },
                vec!["first"],
            ),
            (
                HistoryFilter {
                    remote: Some("mybank".to_owned()),
                    ..all.clone()
                },
                vec!["third"],
            ),
            (
                HistoryFilter {
                    since: Some(at(200_i64)?),
                    before: Some(at(300_i64)?),
                    ..all
                },
                vec!["second"],
            ),
        ] {
            let stored = store.history(&filter)?;
            let texts: Vec<&str> = stored.rows.iter().map(|row| row.text.as_str()).collect();
            assert_eq!(texts, wanted, "the store with {filter:?}");
            assert_eq!(stored.unreadable, 0_u64, "every row is readable");
            let saved = BackupReader::open(&out, &identity_path)?.history(&filter)?;
            assert_eq!(saved.rows, stored.rows, "the backup with {filter:?}");
        }
        Ok(())
    }

    /// Pins that the `Debug` output of `HistoryFound` holds neither a saved
    /// text nor a full phone number: only the row count and the unreadable
    /// count are printed.
    #[tokio::test(start_paused = true)]
    async fn the_found_history_debug_hides_the_texts() -> Result<(), Box<dyn Error>> {
        let (_data, store) = store_with_saved_texts().await?;
        let found = store.history(&HistoryFilter::default())?;
        assert_eq!(found.rows.len(), 3_usize, "all three rows are found");
        let shown = format!("{found:?}");
        assert!(
            !shown.contains("first") && !shown.contains("second") && !shown.contains("third"),
            "no saved text may reach a log: {shown}"
        );
        assert!(
            !shown.contains("79990000001") && !shown.contains("MyBank"),
            "no full phone number and no sender may reach a log: {shown}"
        );
        assert!(
            shown.contains('3') && shown.contains("unreadable"),
            "the counts are shown: {shown}"
        );
        Ok(())
    }

    /// Pins that a history row whose sealed value is garbage is counted as
    /// unreadable and left out, while the readable rows stay.
    #[tokio::test(start_paused = true)]
    async fn an_unreadable_history_row_is_counted_and_left_out() -> Result<(), Box<dyn Error>> {
        let (_data, store) = store_with_saved_texts().await?;
        let handle = store.handle();
        let damaged = {
            let db = Arc::clone(handle.db());
            let result = spawn_blocking(move || -> Result<Uuid, redb::Error> {
                let txn = db
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .begin_write()?;
                let id = {
                    let history = txn.open_table(HISTORY_TABLE)?;
                    let Some(entry) = history.iter()?.next() else {
                        return Err(redb::Error::DatabaseClosed);
                    };
                    let (key, _value) = entry?;
                    key.value()
                };
                {
                    let mut history = txn.open_table(HISTORY_TABLE)?;
                    drop(history.insert(id, b"garbage".as_slice())?);
                }
                txn.commit()?;
                Ok(id)
            })
            .await
            .map_err(|err| -> Box<dyn Error> { Box::new(err) })?;
            result?
        };
        let found = store.history(&HistoryFilter::default())?;
        let texts: Vec<&str> = found.rows.iter().map(|row| row.text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["first", "second"],
            "the damaged row is left out"
        );
        assert_eq!(found.unreadable, 1_u64, "the damaged row is counted");
        assert!(
            found.rows.iter().all(|row| row.id != damaged),
            "the damaged row is not among the found rows"
        );
        Ok(())
    }

    /// Pins that a cut backup reports the cut: the last 10 bytes missing
    /// make `history` fail instead of returning the rows that survived.
    #[tokio::test(start_paused = true)]
    async fn a_cut_backup_reports_the_cut() -> Result<(), Box<dyn Error>> {
        let (dir, store) = store_with_saved_texts().await?;
        let identity = Identity::generate();
        let identity_path = dir.path().join("identity.txt");
        fs::write(&identity_path, identity.to_string().expose_secret())?;
        let out = dir.path().join("backup.age");
        let _report = export_to(&store, &[identity.to_public().to_string()], &out)?;

        let bytes = fs::read(&out)?;
        let cut_len = bytes.len().saturating_sub(10);
        let cut = bytes.get(..cut_len).ok_or("the cut bytes")?;
        let cut_out = dir.path().join("cut.age");
        fs::write(&cut_out, cut)?;

        let reader = BackupReader::open(&cut_out, &identity_path)?;
        let found = reader.history(&HistoryFilter::default());
        assert!(found.is_err(), "the cut backup must fail");
        Ok(())
    }
}
