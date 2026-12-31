//! The single-writer actor thread (§R8.2): owns all write transactions.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::{collections::BTreeMap, sync::Arc};
use core::fmt::{self, Debug, Formatter};
use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
};

use jiff::tz::TimeZone;
use redb::{Database, ReadableTable, ReadableTableMetadata as _, WriteTransaction};
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{
    cap_day::CapDay,
    envelope::{Envelope, open_bytes},
    error::StoreError,
    keyring::{
        BLIND_LEN, DOMAIN_CONV, DOMAIN_DEDUP, DOMAIN_OUTBOUND_BY_TG, DOMAIN_RATE,
        DOMAIN_REASSEMBLY, DOMAIN_SMPP_MSGID, DOMAIN_TGMSG, DOMAIN_TGTOPIC, KeyRing,
    },
    records::{
        ConversationRecord, DedupEntry, HistoryDirection, HistoryRecord, InboundRecord,
        InboundState, MsgIdEntry, OutboundRecord, OutboundState, QuarantineRecord, RateCounter,
        ReassemblyPart, ReceiptRecord, ReceiptState, SCHEMA_VERSION, StatusReply, TgMapEntry,
        TgOutboxRecord,
    },
    store::{
        ApplyOutcome, Command, CommandResult, DeliverOutcome, DeliverRequest, HistoryPolicy,
        IngestAction, IngestOutcome, NewOutboundRequest, PendingReceipt, RateCheckOutcome,
        RateScope, ReassemblyGroup, RetryCasRequest, SweepPolicy, SweepReport, TransitionOutcome,
        WriterCommand,
    },
    tables::{
        CONVERSATIONS_TABLE, HISTORY_TABLE, INBOUND_DEDUP_TABLE, INBOUND_OPEN_TABLE, INBOUND_TABLE,
        META_CAP_DAY, META_TABLE, META_TG_OFFSET, META_UDH8_REF, META_UDH16_REF,
        OUTBOUND_BY_TG_TABLE, OUTBOUND_TABLE, PENDING_DLR_TABLE, QUARANTINE_TABLE,
        RATE_COUNTERS_TABLE, REASSEMBLY_TABLE, SMPP_MSGID_TABLE, TG_MSG_MAP_TABLE, TG_OUTBOX_TABLE,
        TG_TOPIC_MAP_TABLE,
    },
};

/// The writer actor: receives commands, runs write transactions, replies.
pub struct StoreWriter {
    /// The database.
    db: Arc<Mutex<Database>>,
    /// The keys.
    keyring: Arc<KeyRing>,
    /// Reassembly part keys already reported as unreadable, so the
    /// warning is logged once per key and not on every listing.
    reported_parts: Mutex<HashSet<Vec<u8>>>,
    /// The history retention rules (§R8.7), shared with the store.
    history_rules: Arc<Mutex<Vec<HistoryPolicy>>>,
}

impl Debug for StoreWriter {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("StoreWriter { .. }")
    }
}

impl StoreWriter {
    /// Builds the writer.
    #[must_use]
    pub fn new(db: Arc<Mutex<Database>>, keyring: Arc<KeyRing>) -> Self {
        Self {
            db,
            keyring,
            reported_parts: Mutex::new(HashSet::new()),
            history_rules: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Replaces the history retention rules (§R8.7).
    #[must_use]
    pub(crate) fn with_history_rules(mut self, rules: Arc<Mutex<Vec<HistoryPolicy>>>) -> Self {
        self.history_rules = rules;
        self
    }

    /// Runs the actor loop until a `Shutdown` command or a closed channel.
    pub fn run(self, mut rx: mpsc::UnboundedReceiver<WriterCommand>) {
        while let Some(command) = rx.blocking_recv() {
            let shutdown = matches!(command.command, Command::Shutdown);
            let result = self.execute(command.command);
            drop(command.reply.send(result));
            if shutdown {
                break;
            }
        }
    }

    /// Executes one command in a write transaction.
    fn execute(&self, command: Command) -> Result<CommandResult, StoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_write()?;
        // The transaction alone keeps other writers out.
        drop(db);
        let result = self.execute_in_txn(&txn, command)?;
        txn.commit()?;
        Ok(result)
    }

    /// Executes one command inside an open write transaction.
    fn execute_in_txn(
        &self,
        txn: &WriteTransaction,
        command: Command,
    ) -> Result<CommandResult, StoreError> {
        match command {
            Command::LookupConversation { line, remote } => {
                self.lookup_conversation(txn, &conversation_key(&line, &remote))
            }
            Command::IngestUpdate {
                offset,
                action,
                tg_replies,
            } => self.ingest_update(txn, offset, action, tg_replies),
            Command::Transition {
                id,
                from,
                to,
                reply,
            } => self.transition(txn, id, &from, to, reply.as_ref()),
            Command::RecordSegmentResult {
                id,
                segment,
                message_id,
                status,
            } => self.record_segment_result(txn, id, segment, message_id, status),
            Command::RecordDeliver { delivery } => self.record_deliver(txn, &delivery),
            Command::ApplyReceipt {
                key,
                outbound_id,
                segment,
                failed_reply,
            } => self.apply_receipt(txn, &key, outbound_id, segment, failed_reply),
            Command::ExpirePendingDlr { now } => self.expire_pending_dlr(txn, now),
            Command::ListPendingReceipts => self.list_pending_receipts(txn),
            Command::ExpireNoReport { before } => self.expire_no_report(txn, before),
            Command::MarkInbound {
                id,
                from,
                to,
                retry_at,
                tg_ids,
                delete_body,
            } => self.mark_inbound(txn, id, &from, to, retry_at, tg_ids, delete_body),
            Command::RecoverDelivering => self.recover_delivering(txn),
            Command::ReassemblyPeek {
                line,
                source,
                reference,
                total,
            } => self.reassembly_peek(txn, &line, &source, reference, total),
            Command::CommitReassembly {
                reference,
                total,
                expected_parts,
                delivery,
            } => self.commit_reassembly(txn, reference, total, expected_parts, &delivery),
            Command::ReassemblyGroups { older_than } => self.reassembly_groups(txn, older_than),
            Command::PersistThrottleResume {
                id,
                accepted_ids,
                next_segment,
                reference,
                pause_started_at,
                not_before,
            } => self.persist_throttle_resume(
                txn,
                id,
                accepted_ids,
                next_segment,
                reference,
                pause_started_at,
                not_before,
            ),
            Command::RecordMessageIds {
                id,
                segment,
                message_id,
            } => self.record_message_ids(txn, id, segment, &message_id),
            Command::MapTgMessage {
                chat,
                msg_id,
                conversation,
            } => self.map_tg_message(txn, chat, msg_id, &conversation),
            Command::TgOffset => Self::tg_offset(txn),
            Command::LookupTgMessage { chat, msg_id } => self.lookup_tg_message(txn, chat, msg_id),
            Command::LookupTgTopic { chat, topic_id } => self.lookup_tg_topic(txn, chat, topic_id),
            Command::GetOutbound { id } => self.get_outbound(txn, id),
            Command::ListTgOutbox => self.list_tg_outbox(txn),
            Command::SetConversationTopic {
                line,
                remote,
                chat,
                topic_id,
            } => self.set_conversation_topic(txn, &line, &remote, chat, topic_id),
            Command::QueueTgOutbox { record } => self.queue_tg_outbox(txn, &record),
            Command::MapTgTopic {
                chat,
                topic_id,
                conversation,
            } => self.map_tg_topic(txn, chat, topic_id, &conversation),
            Command::AckTgOutbox { id } => Self::ack_tg_outbox(txn, id),
            Command::CapDay { now, zone } => Self::cap_day(txn, now, &zone),
            Command::CheckAndIncrement { scopes, limits } => {
                self.check_and_increment(txn, &scopes, &limits)
            }
            Command::NextUdh8Ref => Self::next_udh8_ref(txn),
            Command::NextUdh16Ref => Self::next_udh16_ref(txn),
            Command::RecordHistoryIfOptedIn { record, policy } => {
                self.record_history_if_opted_in(txn, &record, &policy)
            }
            Command::Sweep { now, policy } => self.sweep(txn, now, &policy),
            Command::ResolveConversation {
                line,
                remote,
                owner,
            } => self.resolve_conversation(txn, &line, &remote, owner),
            Command::DeleteInboundBody { id } => self.delete_inbound_body(txn, id),
            Command::ListOutbound { now } => self.list_outbound(txn, now),
            Command::ListSubmitting => self.list_submitting(txn),
            Command::BeginSubmit { id, reference } => self.begin_submit(txn, id, reference),
            Command::ResumeSubmit { id } => self.resume_submit(txn, id),
            Command::ListThrottleResumeOlderThan { older_than } => {
                self.list_throttle_resume_older_than(txn, older_than)
            }
            Command::PendingBackoff { id, not_before } => self.pending_backoff(txn, id, not_before),
            Command::Shutdown => Ok(CommandResult::Shutdown),
        }
    }

    /// Inserts one Telegram outbox reply (§R6.4).
    fn insert_tg_outbox(
        &self,
        txn: &WriteTransaction,
        reply: &TgOutboxRecord,
    ) -> Result<(), StoreError> {
        let mut tg_outbox = txn.open_table(TG_OUTBOX_TABLE)?;
        let record = TgOutboxRecord {
            schema: SCHEMA_VERSION,
            id: reply.id,
            chat: reply.chat,
            thread: reply.thread,
            text: reply.text.clone(),
            reply_to: reply.reply_to,
            keyboard: reply.keyboard.clone(),
        };
        let sealed = seal(self, "tg_outbox", reply.id.as_bytes(), &record)?;
        drop(tg_outbox.insert(reply.id, sealed.as_slice())?);
        Ok(())
    }

    /// Ingests one Telegram update atomically (§R6.4).
    fn ingest_update(
        &self,
        txn: &WriteTransaction,
        offset: i64,
        action: IngestAction,
        tg_replies: Vec<TgOutboxRecord>,
    ) -> Result<CommandResult, StoreError> {
        let outcome = match action {
            IngestAction::None => IngestOutcome::Done,
            IngestAction::NewOutbound(request) => self.ingest_new_outbound(txn, &request)?,
            IngestAction::RetryCas(request) => self.retry_cas(txn, &request)?,
        };
        if outcome == IngestOutcome::OwnerMismatch {
            return Ok(CommandResult::IngestUpdate(outcome));
        }
        let mut meta = txn.open_table(META_TABLE)?;
        drop(meta.insert(META_TG_OFFSET, offset.to_le_bytes().as_slice())?);
        drop(meta);
        for reply in tg_replies {
            self.insert_tg_outbox(txn, &reply)?;
        }
        Ok(CommandResult::IngestUpdate(outcome))
    }

    /// Inserts one outbound row plus its blind index and its conversation
    /// (§R6.4): the pair (chat, `tg_message`) dedups; the conversation
    /// `(line, remote)` is created with owner `record.user`, and a foreign
    /// owner refuses the whole command.
    fn ingest_new_outbound(
        &self,
        txn: &WriteTransaction,
        request: &NewOutboundRequest,
    ) -> Result<IngestOutcome, StoreError> {
        let outbound_by_tg = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
        let blind = self.keyring.blind(
            DOMAIN_OUTBOUND_BY_TG,
            tg_key_bytes(request.chat, request.tg_message).as_slice(),
        );
        if outbound_by_tg.get(blind.as_slice())?.is_some() {
            return Ok(IngestOutcome::Duplicate);
        }
        drop(outbound_by_tg);
        let mut conversations = txn.open_table(CONVERSATIONS_TABLE)?;
        let conv_key = conversation_key(&request.record.line, &request.record.destination);
        let conv_blind = self.keyring.blind(DOMAIN_CONV, &conv_key);
        let conversation = read_blind_record::<ConversationRecord>(
            self,
            &conversations,
            "conversations",
            &conv_blind,
        )?;
        match conversation {
            Some(existing) if existing.owner != request.record.user => {
                return Ok(IngestOutcome::OwnerMismatch);
            }
            Some(existing) => {
                let mut active = existing;
                active.last_activity = jiff::Timestamp::now();
                let sealed = seal(self, "conversations", &conv_blind, &active)?;
                drop(conversations.insert(conv_blind.as_slice(), sealed.as_slice())?);
            }
            None => {
                let record = ConversationRecord {
                    schema: SCHEMA_VERSION,
                    line: request.record.line.clone(),
                    remote: request.record.destination.clone(),
                    owner: request.record.user,
                    topic_id: None,
                    last_activity: jiff::Timestamp::now(),
                    history_opt_in: false,
                };
                let sealed = seal(self, "conversations", &conv_blind, &record)?;
                drop(conversations.insert(conv_blind.as_slice(), sealed.as_slice())?);
            }
        }
        drop(conversations);
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut outbound_by_tg_write = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
        let sealed = seal(
            self,
            "outbound",
            request.record.id.as_bytes(),
            &request.record,
        )?;
        drop(outbound.insert(request.record.id, sealed.as_slice())?);
        drop(
            outbound_by_tg_write
                .insert(blind.as_slice(), request.record.id.as_bytes().as_slice())?,
        );
        Ok(IngestOutcome::Inserted)
    }

    /// The Retry compare-and-set `Unknown -> Pending` (§R6.7).
    fn retry_cas(
        &self,
        txn: &WriteTransaction,
        request: &RetryCasRequest,
    ) -> Result<IngestOutcome, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) = read_record::<OutboundRecord>(
            self,
            &outbound,
            "outbound",
            request.outbound_id.as_bytes(),
        )?
        else {
            return Ok(IngestOutcome::RetryRefused);
        };
        if existing.state != OutboundState::Unknown || existing.user != request.user {
            return Ok(IngestOutcome::RetryRefused);
        }
        let mut record = existing;
        record.state = OutboundState::Pending;
        record.pending_since = request.now;
        record.not_before = None;
        record.final_at = None;
        record.concat_ref = None;
        record.next_segment = None;
        record.pause_started_at = None;
        record.accepted_ids = Vec::new();
        record.message_ids = Vec::new();
        record.submitted_at = None;
        record.receipts = Vec::new();
        let sealed = seal(self, "outbound", request.outbound_id.as_bytes(), &record)?;
        drop(outbound.insert(request.outbound_id, sealed.as_slice())?);
        Ok(IngestOutcome::Retried)
    }

    /// Transitions one outbound row (§R7.1).
    fn transition(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        from: &[OutboundState],
        to: OutboundState,
        reply: Option<&StatusReply>,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(mut record) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        };
        if !from.contains(&record.state) {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        }
        record.state = to;
        if to.is_final() || to == OutboundState::Unknown {
            if to.is_final() {
                self.write_history(
                    txn,
                    &record.line,
                    &record.destination,
                    &record.text,
                    HistoryDirection::Outbound,
                )?;
            }
            finish_outbound(&mut record, jiff::Timestamp::now());
        }
        if to == OutboundState::Submitted {
            record.submitted_at = Some(jiff::Timestamp::now());
        }
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        drop(outbound);
        if let Some(status_reply) = reply {
            self.queue_status_reply(txn, &record, status_reply)?;
        }
        Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
    }

    /// Queues one status reply in `tg_outbox` for an outbound row
    /// (§R6.4): the reply belongs to the same write as the transition.
    fn queue_status_reply(
        &self,
        txn: &WriteTransaction,
        record: &OutboundRecord,
        reply: &StatusReply,
    ) -> Result<(), StoreError> {
        self.insert_tg_outbox(
            txn,
            &TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: record.chat,
                thread: None,
                text: reply.text.clone(),
                reply_to: Some(record.tg_message),
                keyboard: reply.keyboard.clone(),
            },
        )
    }

    /// Records one segment submit result (§R7.1).
    fn record_segment_result(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        segment: u16,
        message_id: Option<String>,
        status: Option<u32>,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::SegmentResult);
        };
        let mut record = existing;
        if let Some(new_message_id) = message_id {
            record.message_ids.push(new_message_id);
        }
        if let Some(_status) = status {
            record.state = OutboundState::Rejected;
            self.write_history(
                txn,
                &record.line,
                &record.destination,
                &record.text,
                HistoryDirection::Outbound,
            )?;
            finish_outbound(&mut record, jiff::Timestamp::now());
        }
        let _: u16 = segment;
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::SegmentResult)
    }

    /// Records one inbound delivery (§R4.13, §R4.14).
    fn record_deliver(
        &self,
        txn: &WriteTransaction,
        delivery: &DeliverRequest,
    ) -> Result<CommandResult, StoreError> {
        if let Some(receipt) = &delivery.receipt {
            return self.record_receipt(txn, receipt);
        }
        if let Some(raw_pdu) = &delivery.raw_pdu {
            return self.record_quarantine(txn, raw_pdu, delivery);
        }
        // A part may be undecodable alone (a surrogate pair split between two
        // parts): it is stored raw and decoded after the join (§R5.5).
        let is_part = matches!(
            (delivery.udh_ref, delivery.udh_total, delivery.udh_seq),
            (Some(_), Some(total), Some(seq)) if total > 1_u16 && seq >= 1_u16 && seq <= total
        );
        let text = match &delivery.text {
            Some(text) => text.as_str(),
            None if is_part => "",
            None => return Ok(CommandResult::Deliver(DeliverOutcome::Acknowledged)),
        };
        self.record_inbound(txn, delivery, text)
    }

    /// The blind-index key of a message id (§R8.6): whitespace and NUL
    /// characters trimmed, lowercased; `None` when nothing is left.
    fn msgid_key(&self, message_id: &str) -> Option<[u8; BLIND_LEN]> {
        msgid_blind(&self.keyring, message_id)
    }

    /// Records a receipt into `pending_dlr` (§R4.12, §R8.6): the key is the
    /// blind index of the lowercased correlation id, so every message id
    /// gets its own row. A stored final receipt (Delivered, Failed) is
    /// never replaced; an intermediate one is.
    fn record_receipt(
        &self,
        txn: &WriteTransaction,
        receipt: &ReceiptRecord,
    ) -> Result<CommandResult, StoreError> {
        let mut pending_dlr = txn.open_table(PENDING_DLR_TABLE)?;
        let Some(key) = self.msgid_key(receipt.message_id.as_deref().unwrap_or_default()) else {
            return Ok(CommandResult::Deliver(DeliverOutcome::ReceiptStored));
        };
        let existing = read_blind_record::<ReceiptRecord>(self, &pending_dlr, "pending_dlr", &key)?;
        if existing.is_some_and(|stored| stored.state.is_final()) {
            return Ok(CommandResult::Deliver(DeliverOutcome::ReceiptStored));
        }
        let sealed = seal(self, "pending_dlr", &key, receipt)?;
        drop(pending_dlr.insert(key.as_slice(), sealed.as_slice())?);
        Ok(CommandResult::Deliver(DeliverOutcome::ReceiptStored))
    }

    /// Records an undecodable PDU into quarantine (§R7.3).
    fn record_quarantine(
        &self,
        txn: &WriteTransaction,
        raw_pdu: &[u8],
        delivery: &DeliverRequest,
    ) -> Result<CommandResult, StoreError> {
        let mut quarantine = txn.open_table(QUARANTINE_TABLE)?;
        let id = Uuid::now_v7();
        let record = QuarantineRecord {
            schema: SCHEMA_VERSION,
            id,
            raw_pdu: raw_pdu.to_vec(),
            reason: delivery
                .quarantine_reason
                .clone()
                .unwrap_or_else(|| "undecodable".to_owned()),
            created_at: delivery.received_at,
        };
        let sealed = seal(self, "quarantine", id.as_bytes(), &record)?;
        drop(quarantine.insert(id, sealed.as_slice())?);
        Ok(CommandResult::Deliver(DeliverOutcome::Quarantined(id)))
    }

    /// Records a decodable inbound message (§R4.13, §R4.14).
    fn record_inbound(
        &self,
        txn: &WriteTransaction,
        delivery: &DeliverRequest,
        text: &str,
    ) -> Result<CommandResult, StoreError> {
        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        let mut dedup = txn.open_table(INBOUND_DEDUP_TABLE)?;
        let mut reassembly = txn.open_table(REASSEMBLY_TABLE)?;

        let dedup_key = self.keyring.blind(DOMAIN_DEDUP, &dedup_key_bytes(delivery));
        if let Some(entry) =
            read_blind_record::<DedupEntry>(self, &dedup, "inbound_dedup", &dedup_key)?
            && entry.expires_at > delivery.received_at.as_second()
        {
            return Ok(CommandResult::Deliver(DeliverOutcome::Duplicate));
        }

        let backlog = inbound_open.len()?;
        if backlog >= delivery.backlog_max {
            return Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull));
        }

        if let (Some(reference), Some(total), Some(seq)) =
            (delivery.udh_ref, delivery.udh_total, delivery.udh_seq)
            && total > 1_u16
            && seq >= 1_u16
            && seq <= total
        {
            // A part of a concatenated message: stored as raw user-data
            // bytes under the group key (§R5.5, Metis 23). The last part
            // (`seq == total`) completes the group in the caller's
            // `TakeReassemblyGroup`.
            let part = ReassemblyPart {
                schema: SCHEMA_VERSION,
                line: delivery.line.clone(),
                source: delivery.source.clone(),
                reference,
                total,
                segment: seq,
                data_coding: delivery.data_coding,
                user_data: delivery.user_data.clone(),
                received_at: delivery.received_at,
            };
            // The row key carries the segment: every part of one group is
            // its own row (§R5.5). The group is (line, source, ref, total).
            let reassembly_key = self
                .keyring
                .blind(DOMAIN_REASSEMBLY, &part_key_bytes(&part));
            let sealed = seal(self, "reassembly", &reassembly_key, &part)?;
            drop(reassembly.insert(reassembly_key.as_slice(), sealed.as_slice())?);
            // A part has no inbound row: the dedup entry carries
            // `Uuid::nil()` (§R4.14).
            self.insert_dedup(&mut dedup, &dedup_key, delivery, Uuid::nil())?;
            return Ok(CommandResult::Deliver(DeliverOutcome::ReassemblyPending));
        }

        let id = Uuid::now_v7();
        let record = InboundRecord {
            schema: SCHEMA_VERSION,
            id,
            line: delivery.line.clone(),
            source: delivery.source.clone(),
            destination: delivery.destination.clone(),
            text: text.to_owned(),
            state: InboundState::Stored,
            created_at: delivery.received_at,
            tg_ids: Vec::new(),
            retry_at: None,
            body_deleted: false,
            segments_missing: delivery.segments_missing,
        };
        let sealed = seal(self, "inbound", id.as_bytes(), &record)?;
        drop(inbound.insert(id, sealed.as_slice())?);
        drop(inbound_open.insert(id, ())?);

        self.insert_dedup(&mut dedup, &dedup_key, delivery, id)?;
        Ok(CommandResult::Deliver(DeliverOutcome::Stored(id)))
    }

    /// Writes the dedup entry for `dedup_key` in the caller's transaction
    /// (§R4.14).
    ///
    /// `id` is the inbound row the entry points at. A reassembly part has
    /// no inbound row, so its entry carries `Uuid::nil()`.
    fn insert_dedup(
        &self,
        dedup: &mut redb::Table<'_, &[u8], &[u8]>,
        dedup_key: &[u8],
        delivery: &DeliverRequest,
        id: Uuid,
    ) -> Result<(), StoreError> {
        let entry = DedupEntry {
            schema: SCHEMA_VERSION,
            expires_at: delivery
                .received_at
                .as_second()
                .saturating_add(i64::try_from(delivery.dedup_ttl_secs).unwrap_or(i64::MAX)),
            id,
        };
        let sealed = seal(self, "inbound_dedup", dedup_key, &entry)?;
        drop(dedup.insert(dedup_key, sealed.as_slice())?);
        Ok(())
    }

    /// Applies one pending receipt (§R4.12).
    fn apply_receipt(
        &self,
        txn: &WriteTransaction,
        key: &[u8],
        outbound_id: Uuid,
        segment: u16,
        failed_reply: Option<StatusReply>,
    ) -> Result<CommandResult, StoreError> {
        let mut pending_dlr = txn.open_table(PENDING_DLR_TABLE)?;
        let Some(receipt) =
            read_blind_record::<ReceiptRecord>(self, &pending_dlr, "pending_dlr", key)?
        else {
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Missing));
        };

        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", outbound_id.as_bytes())?
        else {
            drop(pending_dlr.remove(key)?);
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
        };
        let mut record = existing;
        let Some(index) = usize::from(segment).checked_sub(1_usize) else {
            drop(pending_dlr.remove(key)?);
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
        };
        let Some(message_id) = record.message_ids.get(index) else {
            drop(pending_dlr.remove(key)?);
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
        };
        let Some(expected_key) = self.msgid_key(message_id) else {
            drop(pending_dlr.remove(key)?);
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
        };
        if expected_key.as_slice() != key {
            drop(pending_dlr.remove(key)?);
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
        }
        match record.state {
            OutboundState::Submitting => {
                return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Waiting));
            }
            OutboundState::Unknown | OutboundState::Pending | OutboundState::Rejected => {
                drop(pending_dlr.remove(key)?);
                return Ok(CommandResult::ApplyReceipt(ApplyOutcome::Ignored));
            }
            OutboundState::Delivered
            | OutboundState::Failed
            | OutboundState::Expired
            | OutboundState::NoReport => {
                drop(pending_dlr.remove(key)?);
                return Ok(CommandResult::ApplyReceipt(ApplyOutcome::AlreadyFinal));
            }
            OutboundState::Submitted
            | OutboundState::Accepted
            | OutboundState::EnRoute
            | OutboundState::ReportUnknown => {}
        }
        drop(pending_dlr.remove(key)?);
        let already_final = record
            .receipts
            .get(index)
            .is_some_and(|state| state.is_some_and(ReceiptState::is_final));
        if !already_final && let Some(slot) = record.receipts.get_mut(index) {
            *slot = Some(receipt.state);
        }
        if record
            .receipts
            .iter()
            .flatten()
            .any(|state| *state == ReceiptState::Failed)
        {
            record.state = OutboundState::Failed;
        } else if !record.receipts.is_empty()
            && record
                .receipts
                .iter()
                .all(|state| *state == Some(ReceiptState::Delivered))
        {
            record.state = OutboundState::Delivered;
        } else {
            record.state = match receipt.state {
                ReceiptState::Accepted => OutboundState::Accepted,
                ReceiptState::EnRoute => OutboundState::EnRoute,
                ReceiptState::ReportUnknown => OutboundState::ReportUnknown,
                ReceiptState::Delivered | ReceiptState::Failed => record.state,
            };
        }
        if record.state.is_final() {
            self.write_history(
                txn,
                &record.line,
                &record.destination,
                &record.text,
                HistoryDirection::Outbound,
            )?;
            finish_outbound(&mut record, jiff::Timestamp::now());
        }
        let sealed = seal(self, "outbound", outbound_id.as_bytes(), &record)?;
        drop(outbound.insert(outbound_id, sealed.as_slice())?);
        drop(outbound);
        if record.state == OutboundState::Failed
            && let Some(reply) = failed_reply
        {
            self.queue_status_reply(txn, &record, &reply)?;
        }
        if record.state.is_final() {
            return Ok(CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: record.state,
                chat: record.chat,
                tg_message: record.tg_message,
            }));
        }
        Ok(CommandResult::ApplyReceipt(ApplyOutcome::Applied))
    }

    /// Expires pending DLR rows (§R8.7).
    fn expire_pending_dlr(
        &self,
        txn: &WriteTransaction,
        now: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut pending_dlr = txn.open_table(PENDING_DLR_TABLE)?;
        let cutoff = now.as_second().saturating_sub(3600_i64);
        let mut deleted = 0_u64;
        let mut entries: Vec<(Vec<u8>, Option<ReceiptRecord>)> = Vec::new();
        for entry in pending_dlr.range(..)? {
            let (key, value) = entry?;
            let receipt =
                open_record::<ReceiptRecord>(self, "pending_dlr", key.value(), value.value()).ok();
            if receipt.is_none() {
                tracing::error!("store: an unreadable pending receipt was removed");
            }
            entries.push((key.value().to_vec(), receipt));
        }
        for (key, receipt) in entries {
            let Some(pending_receipt) = receipt else {
                drop(pending_dlr.remove(key.as_slice())?);
                continue;
            };
            if pending_receipt.received_at.as_second() < cutoff {
                drop(pending_dlr.remove(key.as_slice())?);
                deleted = deleted.saturating_add(1_u64);
            }
        }
        Ok(CommandResult::ExpirePendingDlr(deleted))
    }

    /// Lists every pending receipt row, sorted by `received_at` (§R4.12).
    fn list_pending_receipts(&self, txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let pending_dlr = txn.open_table(PENDING_DLR_TABLE)?;
        let smpp_msgid = txn.open_table(SMPP_MSGID_TABLE)?;
        let mut rows: Vec<PendingReceipt> = Vec::new();
        for entry in pending_dlr.range(..)? {
            let (key, value) = entry?;
            let Ok(receipt) =
                open_record::<ReceiptRecord>(self, "pending_dlr", key.value(), value.value())
            else {
                continue;
            };
            let target = self
                .msgid_key(receipt.message_id.as_deref().unwrap_or_default())
                .and_then(|blind| {
                    read_blind_record::<MsgIdEntry>(self, &smpp_msgid, "smpp_msgid", &blind)
                        .ok()
                        .flatten()
                        .map(|msg_id_entry| (msg_id_entry.outbound_id, msg_id_entry.segment))
                });
            rows.push(PendingReceipt {
                key: key.value().to_vec(),
                receipt,
                target,
            });
        }
        rows.sort_by_key(|row| row.receipt.received_at);
        Ok(CommandResult::PendingReceipts(rows))
    }

    /// Marks every `Submitted`/`Accepted`/`EnRoute`/`ReportUnknown` row submitted
    /// before `before` as `NoReport` (§R7.1).
    fn expire_no_report(
        &self,
        txn: &WriteTransaction,
        before: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut expired = 0_u64;
        let entries: Vec<(Uuid, OutboundRecord)> = {
            let mut entries = Vec::new();
            for entry in outbound.range(..)? {
                let (key, value) = entry?;
                if let Ok(record) = open_record::<OutboundRecord>(
                    self,
                    "outbound",
                    key.value().as_ref(),
                    value.value(),
                ) {
                    entries.push((record.id, record));
                }
            }
            entries
        };
        for (id, record) in entries {
            let waiting = matches!(
                record.state,
                OutboundState::Submitted
                    | OutboundState::Accepted
                    | OutboundState::EnRoute
                    | OutboundState::ReportUnknown
            );
            let since = record.submitted_at.unwrap_or(record.pending_since);
            if !waiting || since >= before {
                continue;
            }
            let mut expired_record = record;
            expired_record.state = OutboundState::NoReport;
            self.write_history(
                txn,
                &expired_record.line,
                &expired_record.destination,
                &expired_record.text,
                HistoryDirection::Outbound,
            )?;
            finish_outbound(&mut expired_record, jiff::Timestamp::now());
            let sealed = seal(self, "outbound", id.as_bytes(), &expired_record)?;
            drop(outbound.insert(id, sealed.as_slice())?);
            expired = expired.saturating_add(1_u64);
        }
        Ok(CommandResult::ExpireNoReport(expired))
    }

    /// Marks one inbound row (§R7.3).
    fn mark_inbound(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        from: &[InboundState],
        to: InboundState,
        retry_at: Option<jiff::Timestamp>,
        tg_ids: Vec<i64>,
        delete_body: bool,
    ) -> Result<CommandResult, StoreError> {
        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        let Some(existing) =
            read_record::<InboundRecord>(self, &inbound, "inbound", id.as_bytes())?
        else {
            return Ok(CommandResult::MarkInbound(TransitionOutcome::Conflict));
        };
        let mut record = existing;
        if !from.contains(&record.state) {
            return Ok(CommandResult::MarkInbound(TransitionOutcome::Conflict));
        }
        record.state = to;
        record.retry_at = retry_at;
        record.tg_ids = tg_ids;
        if to == InboundState::Delivered {
            self.write_history(
                txn,
                &record.line,
                &record.source,
                &record.text,
                HistoryDirection::Inbound,
            )?;
        }
        if delete_body {
            record.text.clear();
            record.body_deleted = true;
        }
        let sealed = seal(self, "inbound", id.as_bytes(), &record)?;
        drop(inbound.insert(id, sealed.as_slice())?);
        if to == InboundState::Delivered {
            drop(inbound_open.remove(id)?);
        }
        Ok(CommandResult::MarkInbound(TransitionOutcome::Transitioned))
    }

    /// Recovers Delivering rows at startup (§R7.3).
    fn recover_delivering(&self, txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        let entries: Vec<(Uuid, Result<InboundRecord, StoreError>)> = inbound
            .range(..)
            .map_err(StoreError::from)?
            .map(|entry| {
                let (key, value) = entry.map_err(StoreError::from)?;
                let id = key.value();
                let result = open_record(self, "inbound", key.value().as_ref(), value.value());
                Ok((id, result))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        // Rebuild `inbound_open`: every row that is not `Delivered` gets its
        // id inserted.
        let stale: Vec<Uuid> = inbound_open
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                entry
                    .map_err(StoreError::from)
                    .ok()
                    .map(|(key, _)| key.value())
            })
            .collect();
        for key in &stale {
            drop(inbound_open.remove(*key)?);
        }
        let mut recovered = 0_u32;
        for (id, opened) in entries {
            let Ok(mut record) = opened else {
                tracing::error!(%id, "store: recover_delivering skipped an unreadable row");
                continue;
            };
            if record.state != InboundState::Delivered {
                drop(inbound_open.insert(id, ())?);
            }
            if record.state == InboundState::Delivering {
                record.state = InboundState::Stored;
                let sealed = seal(self, "inbound", id.as_bytes(), &record)?;
                drop(inbound.insert(id, sealed.as_slice())?);
                recovered = recovered.saturating_add(1_u32);
            }
        }
        Ok(CommandResult::RecoverDelivering(recovered))
    }

    /// Reads the parts of one reassembly group, in sequence order (§R5.5).
    ///
    /// Every part is its own row keyed by `(line, source, ref, total, seq)`;
    /// the group is matched by the part fields, not the row key.
    fn reassembly_parts(
        &self,
        txn: &WriteTransaction,
        line: &str,
        source: &str,
        reference: u16,
        total: u16,
    ) -> Result<Vec<ReassemblyPart>, StoreError> {
        let reassembly = txn.open_table(REASSEMBLY_TABLE)?;
        let mut parts: Vec<ReassemblyPart> = reassembly
            .range(..)?
            .filter_map(|entry| {
                let (key, value) = entry.ok()?;
                let part: ReassemblyPart =
                    open_record(self, "reassembly", key.value(), value.value()).ok()?;
                (part.line == line
                    && part.source == source
                    && part.reference == reference
                    && part.total == total)
                    .then_some(part)
            })
            .collect();
        parts.sort_by_key(|part| part.segment);
        Ok(parts)
    }

    /// Peeks at one reassembly group (§R5.5).
    fn reassembly_peek(
        &self,
        txn: &WriteTransaction,
        line: &str,
        source: &str,
        reference: u16,
        total: u16,
    ) -> Result<CommandResult, StoreError> {
        let parts = self.reassembly_parts(txn, line, source, reference, total)?;
        Ok(CommandResult::ReassemblyGroup(parts))
    }

    /// Stores the joined message of one reassembly group and deletes its
    /// parts, in one transaction (§R5.5).
    ///
    /// The dedup check is not run here: deleting the parts already makes the
    /// operation happen once.
    fn commit_reassembly(
        &self,
        txn: &WriteTransaction,
        reference: u16,
        total: u16,
        expected_parts: usize,
        delivery: &DeliverRequest,
    ) -> Result<CommandResult, StoreError> {
        let parts =
            self.reassembly_parts(txn, &delivery.line, &delivery.source, reference, total)?;
        if parts.len() != expected_parts {
            return Ok(CommandResult::Deliver(DeliverOutcome::ReassemblyPending));
        }
        // redb refuses to open a table twice at the same time in one
        // transaction: open it once for the check and the insert.
        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        if inbound_open.len()? >= delivery.backlog_max {
            return Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull));
        }
        let Some(text) = &delivery.text else {
            return Ok(CommandResult::Deliver(DeliverOutcome::Acknowledged));
        };
        let id = Uuid::now_v7();
        let record = InboundRecord {
            schema: SCHEMA_VERSION,
            id,
            line: delivery.line.clone(),
            source: delivery.source.clone(),
            destination: delivery.destination.clone(),
            text: text.to_owned(),
            state: InboundState::Stored,
            created_at: delivery.received_at,
            tg_ids: Vec::new(),
            retry_at: None,
            body_deleted: false,
            segments_missing: delivery.segments_missing,
        };
        let sealed = seal(self, "inbound", id.as_bytes(), &record)?;
        drop(inbound.insert(id, sealed.as_slice())?);
        drop(inbound_open.insert(id, ())?);
        let mut reassembly = txn.open_table(REASSEMBLY_TABLE)?;
        for part in &parts {
            let key = self.keyring.blind(DOMAIN_REASSEMBLY, &part_key_bytes(part));
            drop(reassembly.remove(key.as_slice())?);
        }
        Ok(CommandResult::Deliver(DeliverOutcome::Stored(id)))
    }

    /// Lists the reassembly groups whose oldest part is older than
    /// `older_than` (§R5.5 timeout ticker).
    fn reassembly_groups(
        &self,
        txn: &WriteTransaction,
        older_than: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let reassembly = txn.open_table(REASSEMBLY_TABLE)?;
        let mut groups: BTreeMap<GroupKey, (jiff::Timestamp, Vec<ReassemblyPart>)> =
            BTreeMap::new();
        for entry in reassembly.range(..)? {
            let (key, value) = entry?;
            let part: ReassemblyPart =
                match open_record(self, "reassembly", key.value(), value.value()) {
                    Ok(part) => part,
                    Err(err) => {
                        // A part that cannot be opened is skipped, not
                        // fatal: log it once per key, never on every call.
                        let first_report = self
                            .reported_parts
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(key.value().to_vec());
                        if first_report {
                            tracing::error!(%err, "store: reassembly skipped an unreadable part");
                        }
                        continue;
                    }
                };
            let group = GroupKey {
                line: part.line.clone(),
                source: part.source.clone(),
                reference: part.reference,
                total: part.total,
            };
            match groups.get_mut(&group) {
                Some((oldest, parts)) => {
                    if part.received_at < *oldest {
                        *oldest = part.received_at;
                    }
                    parts.push(part);
                }
                None => {
                    drop(groups.insert(group, (part.received_at, vec![part])));
                }
            }
        }
        let mut timed_out: Vec<ReassemblyGroup> = Vec::new();
        for (group, (oldest, mut parts)) in groups {
            if oldest >= older_than {
                continue;
            }
            parts.sort_by_key(|part| part.segment);
            timed_out.push(ReassemblyGroup {
                line: group.line,
                source: group.source,
                reference: group.reference,
                total: group.total,
                parts,
                oldest,
            });
        }
        Ok(CommandResult::ReassemblyGroups(timed_out))
    }

    /// Resolves or creates one conversation (§R6.3).
    ///
    /// An existing `(line, remote)` keeps its owner; a new conversation is
    /// owned by `owner` (the line owner).
    fn resolve_conversation(
        &self,
        txn: &WriteTransaction,
        line: &str,
        remote: &str,
        owner: i64,
    ) -> Result<CommandResult, StoreError> {
        let mut conversations = txn.open_table(CONVERSATIONS_TABLE)?;
        let key = conversation_key(line, remote);
        let blind = self.keyring.blind(DOMAIN_CONV, &key);
        if let Some(existing) =
            read_blind_record::<ConversationRecord>(self, &conversations, "conversations", &blind)?
        {
            let mut active = existing;
            active.last_activity = jiff::Timestamp::now();
            let sealed = seal(self, "conversations", &blind, &active)?;
            drop(conversations.insert(blind.as_slice(), sealed.as_slice())?);
            return Ok(CommandResult::Conversation(active));
        }
        let record = ConversationRecord {
            schema: SCHEMA_VERSION,
            line: line.to_owned(),
            remote: remote.to_owned(),
            owner,
            topic_id: None,
            last_activity: jiff::Timestamp::now(),
            history_opt_in: false,
        };
        let sealed = seal(self, "conversations", &blind, &record)?;
        drop(conversations.insert(blind.as_slice(), sealed.as_slice())?);
        Ok(CommandResult::Conversation(record))
    }

    /// Deletes one inbound row's body (§R7.3): the text is cleared and
    /// `body_deleted` set.
    fn delete_inbound_body(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
    ) -> Result<CommandResult, StoreError> {
        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let Some(existing) =
            read_record::<InboundRecord>(self, &inbound, "inbound", id.as_bytes())?
        else {
            return Ok(CommandResult::DeleteInboundBody);
        };
        let mut record = existing;
        record.text.clear();
        record.body_deleted = true;
        let sealed = seal(self, "inbound", id.as_bytes(), &record)?;
        drop(inbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::DeleteInboundBody)
    }

    /// Lists the due outbound rows for the outbound pipeline (§R7.1):
    /// Pending rows whose `not_before` is None or <= `now`, plus
    /// Submitting rows carrying throttle-resume state whose `not_before`
    /// is None or <= `now`, sorted by `(created_at, id)`.
    fn list_outbound(
        &self,
        txn: &WriteTransaction,
        now: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut rows: Vec<OutboundRecord> = self
            .outbound_records(txn)?
            .into_iter()
            .filter(|record| {
                let due = record.not_before.is_none_or(|not_before| not_before <= now);
                match record.state {
                    OutboundState::Pending => due,
                    OutboundState::Submitting => due && record.next_segment.is_some(),
                    OutboundState::Submitted
                    | OutboundState::Accepted
                    | OutboundState::EnRoute
                    | OutboundState::ReportUnknown
                    | OutboundState::Delivered
                    | OutboundState::Failed
                    | OutboundState::Rejected
                    | OutboundState::Unknown
                    | OutboundState::Expired
                    | OutboundState::NoReport => false,
                }
            })
            .collect();
        rows.sort_by_key(|record| (record.created_at, record.id));
        Ok(CommandResult::OutboundRows(rows))
    }

    /// Lists every Submitting outbound row, sorted by `(created_at, id)`.
    fn list_submitting(&self, txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let mut rows: Vec<OutboundRecord> = self
            .outbound_records(txn)?
            .into_iter()
            .filter(|record| record.state == OutboundState::Submitting)
            .collect();
        rows.sort_by_key(|record| (record.created_at, record.id));
        Ok(CommandResult::SubmittingRows(rows))
    }

    /// Lists the Submitting rows carrying throttle-resume state whose
    /// `pause_started_at` is older than `older_than` (§R7.1 watchdog).
    fn list_throttle_resume_older_than(
        &self,
        txn: &WriteTransaction,
        older_than: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut rows: Vec<OutboundRecord> = self
            .outbound_records(txn)?
            .into_iter()
            .filter(|record| {
                record.state == OutboundState::Submitting
                    && record.next_segment.is_some()
                    && record
                        .pause_started_at
                        .is_some_and(|pause_started_at| pause_started_at < older_than)
            })
            .collect();
        rows.sort_by_key(|record| (record.created_at, record.id));
        Ok(CommandResult::SubmittingRows(rows))
    }

    /// Moves one Submitting outbound row back to Pending with a backoff
    /// (§R7.1): sets `not_before` and clears the throttle-resume fields.
    fn pending_backoff(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        not_before: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        };
        if existing.state != OutboundState::Submitting {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        }
        let mut record = existing;
        record.state = OutboundState::Pending;
        record.not_before = Some(not_before);
        record.concat_ref = None;
        record.next_segment = None;
        record.accepted_ids = Vec::new();
        record.message_ids = Vec::new();
        record.receipts = Vec::new();
        record.pause_started_at = None;
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
    }

    /// Reads every outbound row, skipping rows that fail to decode
    /// (mirroring `due_inbound`).
    fn outbound_records(&self, txn: &WriteTransaction) -> Result<Vec<OutboundRecord>, StoreError> {
        let outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut records = Vec::new();
        for entry in outbound.range(..)? {
            let (key, value) = entry?;
            if let Ok(record) =
                open_record::<OutboundRecord>(self, "outbound", key.value().as_ref(), value.value())
            {
                records.push(record);
            }
        }
        Ok(records)
    }

    /// Begins a submit: `Pending -> Submitting`, clearing the resume
    /// fields and setting the concatenation reference (§R7.1).
    fn begin_submit(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        reference: Option<u16>,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        };
        if existing.state != OutboundState::Pending {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        }
        let mut record = existing;
        record.state = OutboundState::Submitting;
        record.concat_ref = reference;
        record.not_before = None;
        record.next_segment = None;
        record.pause_started_at = None;
        record.accepted_ids = Vec::new();
        record.message_ids = Vec::new();
        record.receipts = Vec::new();
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
    }

    /// Resumes a throttled submit: clears `next_segment`,
    /// `pause_started_at` and `not_before`, keeps the accepted ids and
    /// the concatenation reference (§R7.1).
    fn resume_submit(&self, txn: &WriteTransaction, id: Uuid) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        };
        if existing.state != OutboundState::Submitting || existing.next_segment.is_none() {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        }
        let mut record = existing;
        record.next_segment = None;
        record.pause_started_at = None;
        record.not_before = None;
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
    }

    /// Persists a throttle resume (§R7.1), only from `Submitting`.
    fn persist_throttle_resume(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        accepted_ids: Vec<String>,
        next_segment: u16,
        reference: u16,
        pause_started_at: jiff::Timestamp,
        not_before: jiff::Timestamp,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        };
        if existing.state != OutboundState::Submitting {
            return Ok(CommandResult::Transition(TransitionOutcome::Conflict));
        }
        let mut record = existing;
        record.accepted_ids = accepted_ids;
        record.next_segment = Some(next_segment);
        record.concat_ref = Some(reference);
        record.pause_started_at = Some(pause_started_at);
        record.not_before = Some(not_before);
        record.state = OutboundState::Submitting;
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
    }

    /// Records SMPP message ids (§R8.6), only while the row is
    /// `Submitting`.
    fn record_message_ids(
        &self,
        txn: &WriteTransaction,
        id: Uuid,
        segment: u16,
        message_id: &str,
    ) -> Result<CommandResult, StoreError> {
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut smpp_msgid = txn.open_table(SMPP_MSGID_TABLE)?;
        let Some(existing) =
            read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?
        else {
            return Ok(CommandResult::RecordMessageIds);
        };
        if existing.state != OutboundState::Submitting {
            return Ok(CommandResult::RecordMessageIds);
        }
        let mut record = existing;
        record.message_ids.push(message_id.to_owned());
        record.receipts.push(None);
        let sealed = seal(self, "outbound", id.as_bytes(), &record)?;
        drop(outbound.insert(id, sealed.as_slice())?);
        let Some(blind) = self.msgid_key(message_id) else {
            return Ok(CommandResult::RecordMessageIds);
        };
        let entry = MsgIdEntry {
            schema: SCHEMA_VERSION,
            outbound_id: id,
            segment,
        };
        let sealed_msgid = seal(self, "smpp_msgid", &blind, &entry)?;
        drop(smpp_msgid.insert(blind.as_slice(), sealed_msgid.as_slice())?);
        Ok(CommandResult::RecordMessageIds)
    }

    /// Maps a Telegram message to a conversation (§R8.6).
    fn map_tg_message(
        &self,
        txn: &WriteTransaction,
        chat: i64,
        msg_id: i64,
        conversation: &[u8],
    ) -> Result<CommandResult, StoreError> {
        let mut tg_msg_map = txn.open_table(TG_MSG_MAP_TABLE)?;
        let blind = self
            .keyring
            .blind(DOMAIN_TGMSG, &tg_key_bytes(chat, msg_id));
        let entry = TgMapEntry {
            schema: SCHEMA_VERSION,
            chat,
            id: msg_id,
            conversation: conversation.to_vec(),
        };
        let sealed = seal(self, "tg_msg_map", &blind, &entry)?;
        drop(tg_msg_map.insert(blind.as_slice(), sealed.as_slice())?);
        Ok(CommandResult::MapTgMessage)
    }

    /// Maps a Telegram topic to a conversation (§R8.6).
    fn map_tg_topic(
        &self,
        txn: &WriteTransaction,
        chat: i64,
        topic_id: i32,
        conversation: &[u8],
    ) -> Result<CommandResult, StoreError> {
        let mut tg_topic_map = txn.open_table(TG_TOPIC_MAP_TABLE)?;
        let blind = self
            .keyring
            .blind(DOMAIN_TGTOPIC, &topic_key_bytes(chat, topic_id));
        let entry = TgMapEntry {
            schema: SCHEMA_VERSION,
            chat,
            id: i64::from(topic_id),
            conversation: conversation.to_vec(),
        };
        let sealed = seal(self, "tg_topic_map", &blind, &entry)?;
        drop(tg_topic_map.insert(blind.as_slice(), sealed.as_slice())?);
        Ok(CommandResult::MapTgTopic)
    }

    /// Acknowledges a Telegram outbox row (§R8.6).
    fn ack_tg_outbox(txn: &WriteTransaction, id: Uuid) -> Result<CommandResult, StoreError> {
        let mut tg_outbox = txn.open_table(TG_OUTBOX_TABLE)?;
        drop(tg_outbox.remove(id)?);
        Ok(CommandResult::AckTgOutbox)
    }

    /// Reads the stored Telegram offset, read-only.
    fn tg_offset(txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let meta = txn.open_table(META_TABLE)?;
        let offset = meta
            .get(META_TG_OFFSET)?
            .map(|guard| meta_value(META_TG_OFFSET, guard.value()))
            .transpose()?
            .map(i64::from_le_bytes);
        Ok(CommandResult::TgOffset(offset))
    }

    /// Looks up the conversation of one Telegram message, read-only.
    fn lookup_tg_message(
        &self,
        txn: &WriteTransaction,
        chat: i64,
        msg_id: i64,
    ) -> Result<CommandResult, StoreError> {
        let tg_msg_map = txn.open_table(TG_MSG_MAP_TABLE)?;
        let blind = self
            .keyring
            .blind(DOMAIN_TGMSG, &tg_key_bytes(chat, msg_id));
        let Some(entry) = read_blind_record::<TgMapEntry>(self, &tg_msg_map, "tg_msg_map", &blind)?
        else {
            return Ok(CommandResult::Lookup(None));
        };
        if entry.chat != chat || entry.id != msg_id {
            return Ok(CommandResult::Lookup(None));
        }
        self.lookup_conversation(txn, &entry.conversation)
    }

    /// Looks up the conversation of one Telegram topic, read-only.
    fn lookup_tg_topic(
        &self,
        txn: &WriteTransaction,
        chat: i64,
        topic_id: i32,
    ) -> Result<CommandResult, StoreError> {
        let tg_topic_map = txn.open_table(TG_TOPIC_MAP_TABLE)?;
        let blind = self
            .keyring
            .blind(DOMAIN_TGTOPIC, &topic_key_bytes(chat, topic_id));
        let Some(entry) =
            read_blind_record::<TgMapEntry>(self, &tg_topic_map, "tg_topic_map", &blind)?
        else {
            return Ok(CommandResult::Lookup(None));
        };
        if entry.chat != chat || entry.id != i64::from(topic_id) {
            return Ok(CommandResult::Lookup(None));
        }
        self.lookup_conversation(txn, &entry.conversation)
    }

    /// Reads the conversation row of one blind key, read-only.
    fn lookup_conversation(
        &self,
        txn: &WriteTransaction,
        conversation: &[u8],
    ) -> Result<CommandResult, StoreError> {
        let conversations = txn.open_table(CONVERSATIONS_TABLE)?;
        let blind = self.keyring.blind(DOMAIN_CONV, conversation);
        let record =
            read_blind_record::<ConversationRecord>(self, &conversations, "conversations", &blind)?;
        Ok(CommandResult::Lookup(record))
    }

    /// Reads one outbound row by id, read-only.
    fn get_outbound(&self, txn: &WriteTransaction, id: Uuid) -> Result<CommandResult, StoreError> {
        let outbound = txn.open_table(OUTBOUND_TABLE)?;
        let record = read_record::<OutboundRecord>(self, &outbound, "outbound", id.as_bytes())?;
        Ok(CommandResult::Outbound(record.map(Box::new)))
    }

    /// Lists every Telegram outbox row sorted by id, read-only; an
    /// unreadable row is skipped.
    fn list_tg_outbox(&self, txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let tg_outbox = txn.open_table(TG_OUTBOX_TABLE)?;
        let mut records: Vec<TgOutboxRecord> = tg_outbox
            .range(..)?
            .filter_map(|entry| {
                let (key, value) = entry.ok()?;
                open_record::<TgOutboxRecord>(
                    self,
                    "tg_outbox",
                    key.value().as_ref(),
                    value.value(),
                )
                .ok()
            })
            .collect();
        records.sort_by_key(|record| record.id);
        Ok(CommandResult::TgOutbox(records))
    }

    /// Sets the forum topic of one conversation and, for `Some`, writes
    /// `tg_topic_map`, in one transaction. A missing conversation changes
    /// nothing.
    fn set_conversation_topic(
        &self,
        txn: &WriteTransaction,
        line: &str,
        remote: &str,
        chat: i64,
        topic_id: Option<i32>,
    ) -> Result<CommandResult, StoreError> {
        let mut conversations = txn.open_table(CONVERSATIONS_TABLE)?;
        let key = conversation_key(line, remote);
        let blind = self.keyring.blind(DOMAIN_CONV, &key);
        let Some(existing) =
            read_blind_record::<ConversationRecord>(self, &conversations, "conversations", &blind)?
        else {
            return Ok(CommandResult::AckTgOutbox);
        };
        let mut record = existing;
        record.topic_id = topic_id;
        let sealed = seal(self, "conversations", &blind, &record)?;
        drop(conversations.insert(blind.as_slice(), sealed.as_slice())?);
        drop(conversations);
        if let Some(mapped_topic_id) = topic_id {
            let mut tg_topic_map = txn.open_table(TG_TOPIC_MAP_TABLE)?;
            let map_blind = self
                .keyring
                .blind(DOMAIN_TGTOPIC, &topic_key_bytes(chat, mapped_topic_id));
            let entry = TgMapEntry {
                schema: SCHEMA_VERSION,
                chat,
                id: i64::from(mapped_topic_id),
                conversation: key,
            };
            let sealed_topic = seal(self, "tg_topic_map", &map_blind, &entry)?;
            drop(tg_topic_map.insert(map_blind.as_slice(), sealed_topic.as_slice())?);
        }
        Ok(CommandResult::AckTgOutbox)
    }

    /// Queues one Telegram outbox row.
    fn queue_tg_outbox(
        &self,
        txn: &WriteTransaction,
        record: &TgOutboxRecord,
    ) -> Result<CommandResult, StoreError> {
        self.insert_tg_outbox(txn, record)?;
        Ok(CommandResult::AckTgOutbox)
    }

    /// Finds the counting day of the daily caps and saves it (§R6.4).
    fn cap_day(
        txn: &WriteTransaction,
        now: jiff::Timestamp,
        zone: &TimeZone,
    ) -> Result<CommandResult, StoreError> {
        let mut meta = txn.open_table(META_TABLE)?;
        let mut running = read_cap_day(&meta)?;
        if running.is_none() && !txn.open_table(RATE_COUNTERS_TABLE)?.is_empty()? {
            running = Some(CapDay::utc(now));
        }
        let current = CapDay::at(running.as_ref(), now, zone);
        if running.as_ref() != Some(&current) {
            let bytes = postcard::to_allocvec(&current)?;
            drop(meta.insert(META_CAP_DAY, bytes.as_slice())?);
        }
        Ok(CommandResult::CapDay(current.number()))
    }

    /// Checks and increments rate counters (§R6.4).
    fn check_and_increment(
        &self,
        txn: &WriteTransaction,
        scopes: &[RateScope],
        limits: &[u32],
    ) -> Result<CommandResult, StoreError> {
        let mut rate_counters = txn.open_table(RATE_COUNTERS_TABLE)?;
        let mut new_values = Vec::with_capacity(scopes.len());
        for (index, scope) in scopes.iter().enumerate() {
            let key = rate_key_bytes(scope);
            let blind = self.keyring.blind(DOMAIN_RATE, &key);
            let current = read_blind_record::<RateCounter>(
                self,
                &rate_counters,
                "rate_counters",
                blind.as_slice(),
            )?
            .map_or(0_u32, |counter| counter.count);
            let limit = limits.get(index).copied().unwrap_or(u32::MAX);
            if current >= limit {
                return Ok(CommandResult::CheckAndIncrement(RateCheckOutcome::Denied(
                    index,
                )));
            }
            new_values.push(current.saturating_add(1_u32));
        }
        for (index, scope) in scopes.iter().enumerate() {
            let key = rate_key_bytes(scope);
            let blind = self.keyring.blind(DOMAIN_RATE, &key);
            let Some(&value) = new_values.get(index) else {
                continue;
            };
            let counter = RateCounter {
                schema: SCHEMA_VERSION,
                scope: scope.name.clone(),
                day: scope.day,
                count: value,
            };
            let sealed = seal(self, "rate_counters", &blind, &counter)?;
            drop(rate_counters.insert(blind.as_slice(), sealed.as_slice())?);
        }
        Ok(CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed))
    }

    /// Takes the next 8-bit UDH reference (§R8.6).
    fn next_udh8_ref(txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let mut meta = txn.open_table(META_TABLE)?;
        let current = read_udh8(&meta)?;
        let next = current.wrapping_add(1_u8);
        drop(meta.insert(META_UDH8_REF, next.to_le_bytes().as_slice())?);
        Ok(CommandResult::NextUdh8Ref(next))
    }

    /// Takes the next 16-bit UDH reference (§R8.6).
    fn next_udh16_ref(txn: &WriteTransaction) -> Result<CommandResult, StoreError> {
        let mut meta = txn.open_table(META_TABLE)?;
        let current = read_udh16(&meta)?;
        let next = current.wrapping_add(1_u16);
        drop(meta.insert(META_UDH16_REF, next.to_le_bytes().as_slice())?);
        Ok(CommandResult::NextUdh16Ref(next))
    }

    /// Writes one history row when a rule matches (§R8.7): nothing when
    /// the text is empty or no rule matches, otherwise ONE row with a new
    /// `Uuid::now_v7()` and `created_at` = now.
    fn write_history(
        &self,
        txn: &WriteTransaction,
        line: &str,
        remote: &str,
        text: &str,
        direction: HistoryDirection,
    ) -> Result<(), StoreError> {
        if text.is_empty() {
            return Ok(());
        }
        let rules = self
            .history_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let matched = rules.iter().any(|rule| rule.saves(line, remote));
        drop(rules);
        if !matched {
            return Ok(());
        }
        let record = HistoryRecord {
            schema: SCHEMA_VERSION,
            id: Uuid::now_v7(),
            line: line.to_owned(),
            remote: remote.to_owned(),
            text: text.to_owned(),
            direction,
            created_at: jiff::Timestamp::now(),
        };
        let mut history = txn.open_table(HISTORY_TABLE)?;
        let sealed = seal(self, "history", record.id.as_bytes(), &record)?;
        drop(history.insert(record.id, sealed.as_slice())?);
        Ok(())
    }

    /// Records a history row when opted in (§R8.7).
    fn record_history_if_opted_in(
        &self,
        txn: &WriteTransaction,
        record: &HistoryRecord,
        policy: &HistoryPolicy,
    ) -> Result<CommandResult, StoreError> {
        let mut history = txn.open_table(HISTORY_TABLE)?;
        if !policy.saves(&record.line, &record.remote) {
            return Ok(CommandResult::RecordHistoryIfOptedIn);
        }
        let sealed = seal(self, "history", record.id.as_bytes(), &record)?;
        drop(history.insert(record.id, sealed.as_slice())?);
        Ok(CommandResult::RecordHistoryIfOptedIn)
    }

    /// Removes every `outbound_by_tg` and `smpp_msgid` row whose outbound
    /// id is gone (§R8.7). The two tables follow different dead-row rules:
    /// an `outbound_by_tg` value that is not the 16 plain bytes of a uuid
    /// is removed, while an `smpp_msgid` row that cannot be decrypted
    /// stays: another key may open it later. Returns the removed row count.
    fn sweep_outbound_index(
        &self,
        txn: &WriteTransaction,
        live_outbound: &HashSet<Uuid>,
        removed_outbound: &[Uuid],
    ) -> Result<u64, StoreError> {
        let mut outbound_by_tg = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
        let mut smpp_msgid = txn.open_table(SMPP_MSGID_TABLE)?;
        let mut removed = 0_u64;
        let tg_keys: Vec<Vec<u8>> = outbound_by_tg
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let dead = Uuid::from_slice(value.value()).ok().is_none_or(|id| {
                    removed_outbound.contains(&id) || !live_outbound.contains(&id)
                });
                dead.then(|| key.value().to_vec())
            })
            .collect();
        for key in &tg_keys {
            drop(outbound_by_tg.remove(key.as_slice())?);
            removed = removed.saturating_add(1_u64);
        }
        let msgid_keys: Vec<Vec<u8>> = smpp_msgid
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let decoded: MsgIdEntry =
                    open_record(self, "smpp_msgid", key.value(), value.value()).ok()?;
                (removed_outbound.contains(&decoded.outbound_id)
                    || !live_outbound.contains(&decoded.outbound_id))
                .then(|| key.value().to_vec())
            })
            .collect();
        for key in &msgid_keys {
            drop(smpp_msgid.remove(key.as_slice())?);
            removed = removed.saturating_add(1_u64);
        }
        Ok(removed)
    }

    /// Removes every `tg_msg_map` and `tg_topic_map` row whose conversation
    /// is gone (§R8.7). A row that cannot be decrypted stays: another key
    /// may open it later. Returns the removed row count.
    fn sweep_conversation_index(
        &self,
        txn: &WriteTransaction,
        live_conversations: &HashSet<Vec<u8>>,
        removed_conversations: &[Vec<u8>],
    ) -> Result<u64, StoreError> {
        let mut tg_msg_map = txn.open_table(TG_MSG_MAP_TABLE)?;
        let mut tg_topic_map = txn.open_table(TG_TOPIC_MAP_TABLE)?;
        let mut removed = 0_u64;
        let msg_keys: Vec<Vec<u8>> = tg_msg_map
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let msg_entry: TgMapEntry =
                    open_record(self, "tg_msg_map", key.value(), value.value()).ok()?;
                let blind = self.keyring.blind(DOMAIN_CONV, &msg_entry.conversation);
                (removed_conversations
                    .iter()
                    .any(|removed_key| removed_key.as_slice() == blind.as_slice())
                    || !live_conversations.contains(blind.as_slice()))
                .then(|| key.value().to_vec())
            })
            .collect();
        for key in &msg_keys {
            drop(tg_msg_map.remove(key.as_slice())?);
            removed = removed.saturating_add(1_u64);
        }
        let topic_keys: Vec<Vec<u8>> = tg_topic_map
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let topic_entry: TgMapEntry =
                    open_record(self, "tg_topic_map", key.value(), value.value()).ok()?;
                let blind = self.keyring.blind(DOMAIN_CONV, &topic_entry.conversation);
                (removed_conversations
                    .iter()
                    .any(|removed_key| removed_key.as_slice() == blind.as_slice())
                    || !live_conversations.contains(blind.as_slice()))
                .then(|| key.value().to_vec())
            })
            .collect();
        for key in &topic_keys {
            drop(tg_topic_map.remove(key.as_slice())?);
            removed = removed.saturating_add(1_u64);
        }
        Ok(removed)
    }

    /// The outbound ids that are still in the outbound table.
    fn live_outbound_ids(txn: &WriteTransaction) -> Result<HashSet<Uuid>, StoreError> {
        let outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut ids = HashSet::new();
        for entry in outbound.range(..).map_err(StoreError::from)? {
            let (key, _value) = entry.map_err(StoreError::from)?;
            let _new: bool = ids.insert(key.value());
        }
        Ok(ids)
    }

    /// The conversation blind keys that are still in the conversations
    /// table.
    fn live_conversation_keys(txn: &WriteTransaction) -> Result<HashSet<Vec<u8>>, StoreError> {
        let conversations = txn.open_table(CONVERSATIONS_TABLE)?;
        let mut keys = HashSet::new();
        for entry in conversations.range(..).map_err(StoreError::from)? {
            let (key, _value) = entry.map_err(StoreError::from)?;
            let _new: bool = keys.insert(key.value().to_vec());
        }
        Ok(keys)
    }

    /// Turns the `Unknown` outbound rows whose `final_at` is older than
    /// the unknown body TTL into `Expired` (§R8.7), writing their history
    /// in the same write. Returns the number of expired rows.
    fn sweep_unknown_expired(
        &self,
        txn: &WriteTransaction,
        now: jiff::Timestamp,
        policy: &SweepPolicy,
    ) -> Result<u64, StoreError> {
        let unknown_cutoff = cutoff(now.as_second(), policy.unknown_body_ttl_secs);
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let unknown_rows: Vec<(Uuid, OutboundRecord)> = outbound
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let record: OutboundRecord =
                    open_record(self, "outbound", key.value().as_ref(), value.value()).ok()?;
                (record.state == OutboundState::Unknown
                    && record
                        .final_at
                        .is_some_and(|final_at| final_at.as_second() < unknown_cutoff))
                .then(|| (key.value(), record))
            })
            .collect();
        let mut expired_count = 0_u64;
        for (id, record) in &unknown_rows {
            let mut expired = record.clone();
            expired.state = OutboundState::Expired;
            self.write_history(
                txn,
                &expired.line,
                &expired.destination,
                &expired.text,
                HistoryDirection::Outbound,
            )?;
            finish_outbound(&mut expired, now);
            let sealed = seal(self, "outbound", id.as_bytes(), &expired)?;
            drop(outbound.insert(*id, sealed.as_slice())?);
            expired_count = expired_count.saturating_add(1_u64);
        }
        drop(outbound);
        Ok(expired_count)
    }

    /// Runs the retention sweep (§R8.7). A history row that cannot be
    /// decrypted stays: another key may open it later. A history row stays
    /// for the `keep_days` of its line, also when the rule saves no more.
    fn sweep(
        &self,
        txn: &WriteTransaction,
        now: jiff::Timestamp,
        policy: &SweepPolicy,
    ) -> Result<CommandResult, StoreError> {
        let mut report = SweepReport::default();
        let now_secs = now.as_second();

        // The Unknown -> Expired sweep runs FIRST: it writes the history of
        // the expired rows while `HISTORY_TABLE` is not open yet, and the
        // history sweep below then sees those rows.
        let unknown_expired = self.sweep_unknown_expired(txn, now, policy)?;
        report.unknown_expired = unknown_expired;

        let mut dedup = txn.open_table(INBOUND_DEDUP_TABLE)?;
        let dedup_cutoff = cutoff(now_secs, policy.dedup_ttl_secs);
        let dedup_keys: Vec<Vec<u8>> = dedup
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let decoded: DedupEntry =
                    open_record(self, "inbound_dedup", key.value(), value.value()).ok()?;
                (decoded.expires_at < dedup_cutoff).then(|| key.value().to_vec())
            })
            .collect();
        for key in &dedup_keys {
            drop(dedup.remove(key.as_slice())?);
        }
        report.dedup_deleted = row_count(&dedup_keys);
        drop(dedup);

        let mut pending_dlr = txn.open_table(PENDING_DLR_TABLE)?;
        let dlr_cutoff = cutoff(now_secs, policy.pending_dlr_ttl_secs);
        let dlr_keys: Vec<Vec<u8>> = pending_dlr
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let receipt: ReceiptRecord =
                    open_record(self, "pending_dlr", key.value(), value.value()).ok()?;
                (receipt.received_at.as_second() < dlr_cutoff).then(|| key.value().to_vec())
            })
            .collect();
        for key in &dlr_keys {
            drop(pending_dlr.remove(key.as_slice())?);
        }
        report.pending_dlr_deleted = row_count(&dlr_keys);
        drop(pending_dlr);

        let mut quarantine = txn.open_table(QUARANTINE_TABLE)?;
        let quarantine_cutoff = cutoff(now_secs, policy.quarantine_ttl_secs);
        let quarantine_keys: Vec<Uuid> = quarantine
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let record: QuarantineRecord =
                    open_record(self, "quarantine", key.value().as_ref(), value.value()).ok()?;
                (record.created_at.as_second() < quarantine_cutoff).then(|| key.value())
            })
            .collect();
        for key in &quarantine_keys {
            drop(quarantine.remove(*key)?);
        }
        report.quarantine_deleted = row_count(&quarantine_keys);
        drop(quarantine);

        // The running day can be older than the cutoff after a change of the
        // time zone. Its counters stay.
        let running_day =
            read_cap_day(&txn.open_table(META_TABLE)?)?.map(|running| running.number());
        let mut rate_counters = txn.open_table(RATE_COUNTERS_TABLE)?;
        let rate_cutoff = now_secs.saturating_sub(i64::from(
            policy.rate_counter_ttl_days.saturating_mul(86_400_u32),
        ));
        let rate_keys: Vec<Vec<u8>> = rate_counters
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let decoded =
                    open_record::<RateCounter>(self, "rate_counters", key.value(), value.value())
                        .ok();
                let expired = decoded.is_none_or(|counter| {
                    Some(counter.day) != running_day
                        && counter.day.saturating_mul(86_400_i64) < rate_cutoff
                });
                expired.then(|| key.value().to_vec())
            })
            .collect();
        for key in &rate_keys {
            drop(rate_counters.remove(key.as_slice())?);
        }
        report.rate_deleted = row_count(&rate_keys);
        drop(rate_counters);

        let mut history = txn.open_table(HISTORY_TABLE)?;
        let history_rows: Vec<(Uuid, HistoryRecord)> = history
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let id = key.value();
                let record: HistoryRecord =
                    open_record(self, "history", key.value().as_ref(), value.value()).ok()?;
                Some((id, record))
            })
            .collect();
        let mut history_keys: Vec<Uuid> = Vec::new();
        for (id, record) in &history_rows {
            let kept = policy.history.iter().any(|rule| {
                rule.covers(&record.line)
                    && record.created_at.as_second()
                        >= now_secs
                            .saturating_sub(i64::from(rule.keep_days.saturating_mul(86_400_u32)))
            });
            if !kept {
                history_keys.push(*id);
            }
        }
        for key in &history_keys {
            drop(history.remove(*key)?);
        }
        report.history_deleted = row_count(&history_keys);
        drop(history);

        let mut inbound = txn.open_table(INBOUND_TABLE)?;
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        let live_outbound = Self::live_outbound_ids(txn)?;
        let live_conversations = Self::live_conversation_keys(txn)?;
        let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
        let mut conversations = txn.open_table(CONVERSATIONS_TABLE)?;

        let metadata_cutoff = cutoff(now_secs, policy.metadata_ttl_secs);
        let conversation_cutoff = cutoff(now_secs, policy.conversation_ttl_secs);

        let inbound_keys: Vec<Uuid> = inbound
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let record: InboundRecord =
                    open_record(self, "inbound", key.value().as_ref(), value.value()).ok()?;
                let final_at = record.created_at;
                (record.state == InboundState::Delivered && final_at.as_second() < metadata_cutoff)
                    .then(|| key.value())
            })
            .collect();
        for key in &inbound_keys {
            drop(inbound.remove(*key)?);
            drop(inbound_open.remove(*key)?);
        }
        report.inbound_deleted = row_count(&inbound_keys);

        let outbound_rows: Vec<(Uuid, OutboundRecord)> = outbound
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let record: OutboundRecord =
                    open_record(self, "outbound", key.value().as_ref(), value.value()).ok()?;
                Some((key.value(), record))
            })
            .collect();
        let mut outbound_keys: Vec<Uuid> = Vec::new();
        for (id, record) in &outbound_rows {
            let Some(final_at) = record.final_at else {
                continue;
            };
            if record.state == OutboundState::Unknown {
                continue;
            }
            if final_at.as_second() < metadata_cutoff {
                outbound_keys.push(*id);
            }
        }
        for key in &outbound_keys {
            drop(outbound.remove(*key)?);
        }
        report.outbound_deleted = row_count(&outbound_keys);

        let conversation_keys: Vec<Vec<u8>> = conversations
            .range(..)
            .map_err(StoreError::from)?
            .filter_map(|entry| {
                let (key, value) = entry.map_err(StoreError::from).ok()?;
                let record: ConversationRecord =
                    open_record(self, "conversations", key.value(), value.value()).ok()?;
                (record.last_activity.as_second() < conversation_cutoff)
                    .then(|| key.value().to_vec())
            })
            .collect();
        for key in &conversation_keys {
            drop(conversations.remove(key.as_slice())?);
        }
        report.conversations_deleted = row_count(&conversation_keys);

        drop(outbound);
        drop(conversations);

        let outbound_index_deleted =
            self.sweep_outbound_index(txn, &live_outbound, &outbound_keys)?;
        let conversation_index_deleted =
            self.sweep_conversation_index(txn, &live_conversations, &conversation_keys)?;
        report.index_deleted = outbound_index_deleted.saturating_add(conversation_index_deleted);

        Ok(CommandResult::Sweep(report))
    }
}

/// Sets `final_at` and, when the state is final, deletes the text (§R8.7).
///
/// `Unknown` keeps the text: Retry needs it.
fn finish_outbound(record: &mut OutboundRecord, now: jiff::Timestamp) {
    record.final_at = Some(now);
    if record.state.is_final() {
        record.text.clear();
    }
}

/// The sweep cutoff: the seconds before `now_secs` that a TTL allows.
fn cutoff(now_secs: i64, ttl_secs: u64) -> i64 {
    now_secs.saturating_sub(i64::try_from(ttl_secs).unwrap_or(i64::MAX))
}

/// The number of rows for the sweep report.
fn row_count<T>(rows: &[T]) -> u64 {
    u64::try_from(rows.len()).unwrap_or(u64::MAX)
}

/// Seals `value` (postcard-encoded) under the active kid with the
/// `(table, row_key)` AAD (§R8.5).
fn seal<T>(
    writer: &StoreWriter,
    table: &str,
    row_key: &[u8],
    value: &T,
) -> Result<Vec<u8>, StoreError>
where
    T: serde::Serialize,
{
    let plaintext = postcard::to_allocvec(value)?;
    let envelope = Envelope::seal(&writer.keyring, table, row_key, &plaintext)?;
    Ok(envelope.bytes().to_vec())
}

/// Opens a sealed row value and postcard-decodes it (§R8.5).
fn open_record<T>(
    writer: &StoreWriter,
    table: &str,
    row_key: &[u8],
    bytes: &[u8],
) -> Result<T, StoreError>
where
    T: DeserializeOwned,
{
    let plaintext: Vec<u8> = open_bytes(&writer.keyring, table, row_key, bytes)?;
    Ok(postcard::from_bytes(&plaintext)?)
}

/// Reads and opens one sealed row, or `None` when the row is missing.
fn read_record<T>(
    writer: &StoreWriter,
    table: &redb::Table<'_, Uuid, &[u8]>,
    name: &str,
    row_key: &[u8],
) -> Result<Option<T>, StoreError>
where
    T: DeserializeOwned,
{
    let key = Uuid::from_slice(row_key).map_err(StoreError::from)?;
    let Some(guard) = table.get(key)? else {
        return Ok(None);
    };
    Ok(Some(open_record(writer, name, row_key, guard.value())?))
}

/// Reads and opens one sealed byte-keyed row, or `None` when missing.
fn read_blind_record<T>(
    writer: &StoreWriter,
    table: &redb::Table<'_, &[u8], &[u8]>,
    name: &str,
    row_key: &[u8],
) -> Result<Option<T>, StoreError>
where
    T: DeserializeOwned,
{
    let Some(guard) = table.get(row_key)? else {
        return Ok(None);
    };
    Ok(Some(open_record(writer, name, row_key, guard.value())?))
}

/// The value of a meta row, which has a fixed length.
///
/// # Errors
///
/// [`StoreError::Meta`] when it has another length.
pub(crate) fn meta_value<const LEN: usize>(
    name: &'static str,
    value: &[u8],
) -> Result<[u8; LEN], StoreError> {
    value
        .try_into()
        .map_err(|_length| StoreError::Meta { name })
}

/// Reads the 8-bit UDH reference from meta (plaintext).
fn read_udh8(meta: &redb::Table<'_, &str, &[u8]>) -> Result<u8, StoreError> {
    meta.get(META_UDH8_REF)?.map_or(Ok(0), |guard| {
        meta_value(META_UDH8_REF, guard.value()).map(u8::from_le_bytes)
    })
}

/// Reads the 16-bit UDH reference from meta (plaintext).
fn read_udh16(meta: &redb::Table<'_, &str, &[u8]>) -> Result<u16, StoreError> {
    meta.get(META_UDH16_REF)?.map_or(Ok(0), |guard| {
        meta_value(META_UDH16_REF, guard.value()).map(u16::from_le_bytes)
    })
}

/// Reads the running counting day from meta (plaintext).
///
/// # Errors
///
/// [`StoreError::Meta`] when the row is damaged.
pub(crate) fn read_cap_day(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<CapDay>, StoreError> {
    meta.get(META_CAP_DAY)?
        .map(|guard| {
            postcard::from_bytes(guard.value())
                .map_err(|_damaged| StoreError::Meta { name: META_CAP_DAY })
        })
        .transpose()
}

/// Builds the canonical bytes of a `(chat, message)` pair.
pub(crate) fn tg_key_bytes(chat: i64, msg_id: i64) -> Vec<u8> {
    let mut bytes = chat.to_le_bytes().to_vec();
    bytes.extend_from_slice(&msg_id.to_le_bytes());
    bytes
}

/// Builds the canonical bytes of a `(chat, topic)` pair.
pub(crate) fn topic_key_bytes(chat: i64, topic_id: i32) -> Vec<u8> {
    let mut bytes = chat.to_le_bytes().to_vec();
    bytes.extend_from_slice(&topic_id.to_le_bytes());
    bytes
}

/// Builds the canonical reassembly-part key bytes (§R5.5): the group key plus
/// the segment, so every part of one group is its own row.
pub(crate) fn part_key_bytes(part: &ReassemblyPart) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(part.line.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(part.source.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(&part.reference.to_le_bytes());
    bytes.extend_from_slice(&part.total.to_le_bytes());
    bytes.extend_from_slice(&part.segment.to_le_bytes());
    bytes
}

/// Builds the canonical rate-counter key bytes (§R8.6): the scope name,
/// one `0x00` octet and the counting day as little-endian `i64`.
pub(crate) fn rate_key_bytes(scope: &RateScope) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(scope.name.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(&scope.day.to_le_bytes());
    bytes
}

/// Builds the canonical conversation key bytes (§R6.1): the line, one
/// `0x00` octet and the remote address.
pub(crate) fn conversation_key(line: &str, remote: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(remote.as_bytes());
    bytes
}

/// The blind-index key of a message id (§R8.6): whitespace and NUL
/// characters trimmed, lowercased; `None` when nothing is left.
pub(crate) fn msgid_blind(keyring: &KeyRing, message_id: &str) -> Option<[u8; BLIND_LEN]> {
    let trimmed = message_id.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    if trimmed.is_empty() {
        return None;
    }
    Some(keyring.blind(DOMAIN_SMPP_MSGID, trimmed.to_lowercase().as_bytes()))
}

/// Builds the canonical dedup key bytes (§R4.14).
fn dedup_key_bytes(delivery: &DeliverRequest) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(delivery.line.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(delivery.source.as_bytes());
    bytes.push(0_u8);
    bytes.extend_from_slice(delivery.destination.as_bytes());
    bytes.push(0_u8);
    bytes.push(delivery.data_coding);
    bytes.push(delivery.esm_class & 0x40_u8);
    bytes.extend_from_slice(&delivery.udh_ref.unwrap_or_default().to_le_bytes());
    bytes.extend_from_slice(&delivery.udh_total.unwrap_or_default().to_le_bytes());
    bytes.extend_from_slice(&delivery.udh_seq.unwrap_or_default().to_le_bytes());
    bytes.extend_from_slice(&delivery.user_data);
    bytes
}

/// The reassembly group key (§R5.5).
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct GroupKey {
    /// The SIM line.
    line: String,
    /// The originating address.
    source: String,
    /// The concatenation reference.
    reference: u16,
    /// The declared total.
    total: u16,
}

/// Leaves out `source`: private data never reaches a log.
impl Debug for GroupKey {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupKey")
            .field("line", &self.line)
            .field("reference", &self.reference)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}
