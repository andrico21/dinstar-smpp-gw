//! `Store::open`: instance lock, schema check, table creation, the
//! single-writer actor and the async `StoreHandle` (§R8.1, §R8.2, §R8.6).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions, TryLockError},
    io::{BufRead, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    thread,
};

use jiff::tz::TimeZone;
use redb::{Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _};
use serde::de::DeserializeOwned;
use tokio::{
    sync::{mpsc, oneshot},
    task::spawn_blocking,
};
use uuid::Uuid;

use crate::{
    envelope::open_bytes,
    error::StoreError,
    export::{DumpReport, RestoreReport, dump_rows, restore_rows, stored_history},
    history::{HistoryFilter, HistoryFound},
    keyring::KeyRing,
    records::{
        ConversationRecord, HistoryRecord, InboundRecord, InboundState, OutboundRecord,
        OutboundState, ReassemblyPart, ReceiptRecord, SCHEMA_VERSION, StatusReply, TgOutboxRecord,
    },
    sweep::default_sweep_policy,
    tables::{
        DB_FILE, HISTORY_TABLE, INBOUND_OPEN_TABLE, INBOUND_TABLE, LOCK_FILE, META_KEY_CHECK,
        META_SCHEMA, META_TABLE, open_all_tables, open_key_check, seal_key_check,
    },
    writer::{StoreWriter, meta_value},
};

/// The open store: redb database, keys and the writer actor handle.
pub struct Store {
    /// The redb database.
    db: Arc<Mutex<Database>>,
    /// The keys.
    keyring: Arc<KeyRing>,
    /// The data directory.
    data_dir: PathBuf,
    /// The instance lock file (kept alive for its lifetime).
    _lock: File,
    /// The writer command sender.
    writer_tx: mpsc::UnboundedSender<WriterCommand>,
    /// The writer join handle.
    writer_join: Option<thread::JoinHandle<()>>,
    /// The history retention rules (§R8.7), shared with the writer.
    history_rules: Arc<Mutex<Vec<HistoryPolicy>>>,
}

/// A writer command: the command plus its reply channel.
#[derive(Debug)]
pub struct WriterCommand {
    /// The command payload.
    pub command: Command,
    /// The reply sender.
    pub reply: oneshot::Sender<Result<CommandResult, StoreError>>,
}

/// A store command (the writer actor's input).
pub enum Command {
    /// Looks up a conversation by line and remote number, read-only.
    LookupConversation {
        /// The SIM line.
        line: String,
        /// The correspondent address.
        remote: String,
    },
    /// Ingest one Telegram update atomically (§R6.4).
    IngestUpdate {
        /// The new Telegram offset.
        offset: i64,
        /// The action to perform.
        action: IngestAction,
        /// Telegram replies to queue.
        tg_replies: Vec<TgOutboxRecord>,
    },
    /// Compare-and-set an outbound state transition.
    Transition {
        /// The outbound row id.
        id: Uuid,
        /// The allowed source states.
        from: Vec<OutboundState>,
        /// The target state.
        to: OutboundState,
        /// Queued in `tg_outbox` in the same write, only when the
        /// transition happens.
        reply: Option<StatusReply>,
    },
    /// Record one segment submit result.
    RecordSegmentResult {
        /// The outbound row id.
        id: Uuid,
        /// The segment index.
        segment: u16,
        /// The SMPP message id, when accepted.
        message_id: Option<String>,
        /// The command status, when rejected.
        status: Option<u32>,
    },
    /// Record one inbound delivery (§R4.13, §R4.14).
    RecordDeliver {
        /// The delivery to record.
        delivery: DeliverRequest,
    },
    /// Apply one pending receipt.
    ApplyReceipt {
        /// The pending DLR key.
        key: Vec<u8>,
        /// The outbound row id.
        outbound_id: Uuid,
        /// The segment number, the first one is 1.
        segment: u16,
        /// Queued in `tg_outbox` in the same transaction, only when this
        /// receipt makes the row Failed.
        failed_reply: Option<StatusReply>,
    },
    /// Expire pending DLR rows.
    ExpirePendingDlr {
        /// The expiry cutoff.
        now: jiff::Timestamp,
    },
    /// List every pending receipt row, sorted by `received_at` (§R4.12),
    /// read-only.
    ListPendingReceipts,
    /// Marks every `Submitted`/`Accepted`/`EnRoute`/`ReportUnknown` row submitted
    /// before `before` as `NoReport` (§R7.1).
    ExpireNoReport {
        /// The wait cutoff.
        before: jiff::Timestamp,
    },
    /// Mark one inbound row (§R7.3).
    MarkInbound {
        /// The inbound row id.
        id: Uuid,
        /// The allowed source states.
        from: Vec<InboundState>,
        /// The target state.
        to: InboundState,
        /// The retry time, when storing.
        retry_at: Option<jiff::Timestamp>,
        /// The Telegram ids, when delivered.
        tg_ids: Vec<i64>,
        /// Delete the text in the same write.
        delete_body: bool,
    },
    /// Recover Delivering rows at startup.
    RecoverDelivering,
    /// Peek at the parts of one reassembly group (§R5.5), read-only.
    ReassemblyPeek {
        /// The SIM line.
        line: String,
        /// The originating address.
        source: String,
        /// The concatenation reference.
        reference: u16,
        /// The declared total.
        total: u16,
    },
    /// Store the joined message of one reassembly group and delete its parts,
    /// in one transaction (§R5.5).
    CommitReassembly {
        /// The concatenation reference.
        reference: u16,
        /// The declared total.
        total: u16,
        /// The number of parts the group must hold to commit.
        expected_parts: usize,
        /// The joined delivery to record.
        delivery: DeliverRequest,
    },
    /// List the reassembly groups whose oldest part is older than
    /// `older_than` (§R5.5 timeout ticker).
    ReassemblyGroups {
        /// The timeout cutoff.
        older_than: jiff::Timestamp,
    },
    /// Persist a throttle resume (§R7.1).
    PersistThrottleResume {
        /// The outbound row id.
        id: Uuid,
        /// The accepted segment ids.
        accepted_ids: Vec<String>,
        /// The next segment.
        next_segment: u16,
        /// The concatenation reference.
        reference: u16,
        /// When the pause started.
        pause_started_at: jiff::Timestamp,
        /// The resume time.
        not_before: jiff::Timestamp,
    },
    /// Record SMPP message ids (§R8.6).
    RecordMessageIds {
        /// The outbound row id.
        id: Uuid,
        /// The segment number, the first one is 1.
        segment: u16,
        /// The SMPP message id.
        message_id: String,
    },
    /// Map a Telegram message to a conversation.
    MapTgMessage {
        /// The chat id.
        chat: i64,
        /// The message id.
        msg_id: i64,
        /// The conversation blind key.
        conversation: Vec<u8>,
    },
    /// Read the stored Telegram offset, read-only.
    TgOffset,
    /// Look up the conversation of one Telegram message, read-only.
    LookupTgMessage {
        /// The chat id.
        chat: i64,
        /// The message id.
        msg_id: i64,
    },
    /// Look up the conversation of one Telegram topic, read-only.
    LookupTgTopic {
        /// The chat id.
        chat: i64,
        /// The topic id.
        topic_id: i32,
    },
    /// Read one outbound row by id, read-only.
    GetOutbound {
        /// The outbound row id.
        id: Uuid,
    },
    /// List every Telegram outbox row sorted by id, read-only.
    ListTgOutbox,
    /// Sets the forum topic of one conversation and, for `Some`, writes
    /// `tg_topic_map`, in one transaction.
    SetConversationTopic {
        /// The SIM line.
        line: String,
        /// The correspondent address.
        remote: String,
        /// The chat id.
        chat: i64,
        /// The forum topic id, when forum mode.
        topic_id: Option<i32>,
    },
    /// Queues one Telegram outbox row.
    QueueTgOutbox {
        /// The outbox row.
        record: TgOutboxRecord,
    },
    /// Map a Telegram topic to a conversation.
    MapTgTopic {
        /// The chat id.
        chat: i64,
        /// The topic id.
        topic_id: i32,
        /// The conversation blind key.
        conversation: Vec<u8>,
    },
    /// Ack a Telegram outbox row.
    AckTgOutbox {
        /// The outbox row id.
        id: Uuid,
    },
    /// The number of the counting day of the daily caps (§R6.4): the
    /// running one, or a new one when it is over.
    CapDay {
        /// The current time.
        now: jiff::Timestamp,
        /// The time zone in which a day starts.
        zone: TimeZone,
    },
    /// Check and increment rate counters (§R6.4).
    CheckAndIncrement {
        /// The scopes to check.
        scopes: Vec<RateScope>,
        /// The limits per scope.
        limits: Vec<u32>,
    },
    /// Take the next 8-bit UDH reference.
    NextUdh8Ref,
    /// Take the next 16-bit UDH reference.
    NextUdh16Ref,
    /// Record a history row when opted in (§R8.7).
    RecordHistoryIfOptedIn {
        /// The history record.
        record: HistoryRecord,
        /// The retention policy.
        policy: HistoryPolicy,
    },
    /// Run the retention sweep (§R8.7).
    Sweep {
        /// The sweep time.
        now: jiff::Timestamp,
        /// The sweep policy.
        policy: SweepPolicy,
    },
    /// Resolve or create one conversation (§R6.3): an existing
    /// `(line, remote)` keeps its owner; a new one is owned by `owner`.
    ResolveConversation {
        /// The SIM line.
        line: String,
        /// The correspondent address.
        remote: String,
        /// The default owner for a new conversation.
        owner: i64,
    },
    /// Delete one inbound row's body (§R7.3).
    DeleteInboundBody {
        /// The inbound row id.
        id: Uuid,
    },
    /// List the due outbound rows for the outbound pipeline (§R7.1):
    /// Pending rows whose `not_before` is None or <= `now`, plus
    /// Submitting rows carrying throttle-resume state (`next_segment`
    /// is `Some`) whose `not_before` is None or <= `now`, sorted by
    /// `(created_at, id)`.
    ListOutbound {
        /// The resume time.
        now: jiff::Timestamp,
    },
    /// List every Submitting outbound row, sorted by `(created_at, id)`.
    ListSubmitting,
    /// Begin a submit: `Pending -> Submitting`, clearing the resume
    /// fields and setting the concatenation reference (§R7.1).
    BeginSubmit {
        /// The outbound row id.
        id: Uuid,
        /// The concatenation reference.
        reference: Option<u16>,
    },
    /// Resume a throttled submit: clears `next_segment`,
    /// `pause_started_at` and `not_before`, keeps the accepted ids
    /// and the concatenation reference (§R7.1).
    ResumeSubmit {
        /// The outbound row id.
        id: Uuid,
    },
    /// List the Submitting rows carrying throttle-resume state whose
    /// `pause_started_at` is older than `older_than` (the throttle
    /// watchdog, §R7.1).
    ListThrottleResumeOlderThan {
        /// The watchdog cutoff.
        older_than: jiff::Timestamp,
    },
    /// Move one outbound row back to Pending with a backoff (§R7.1):
    /// sets `not_before` and clears the throttle-resume fields.
    PendingBackoff {
        /// The outbound row id.
        id: Uuid,
        /// The resume time.
        not_before: jiff::Timestamp,
    },
    /// Stop the writer actor: the loop exits after replying to this command.
    Shutdown,
}

/// Shows no content: some variants hold a number.
impl Debug for Command {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command").finish_non_exhaustive()
    }
}

/// One reassembly group of the timeout ticker (§R5.5).
#[derive(Clone, Eq, PartialEq)]
pub struct ReassemblyGroup {
    /// The SIM line.
    pub line: String,
    /// The originating address.
    pub source: String,
    /// The concatenation reference.
    pub reference: u16,
    /// The declared total.
    pub total: u16,
    /// The parts that arrived, in sequence order.
    pub parts: Vec<ReassemblyPart>,
    /// When the oldest part arrived.
    pub oldest: jiff::Timestamp,
}

/// Leaves out `source`: private data never reaches a log.
impl Debug for ReassemblyGroup {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReassemblyGroup")
            .field("line", &self.line)
            .field("reference", &self.reference)
            .field("total", &self.total)
            .field("parts", &self.parts)
            .field("oldest", &self.oldest)
            .finish_non_exhaustive()
    }
}

/// A rate counter scope (§R6.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RateScope {
    /// The scope name.
    pub name: String,
    /// The number of the counting day, the answer to [`Command::CapDay`].
    pub day: i64,
}

/// Trims whitespace and removes one leading `+` or `00` from a number.
fn digits(number: &str) -> &str {
    let trimmed = number.trim();
    if let Some(rest) = trimmed.strip_prefix('+') {
        return rest;
    }
    if let Some(rest) = trimmed.strip_prefix("00") {
        return rest;
    }
    trimmed
}

/// The fewest digits of a full phone number; a shorter sender is a service
/// number such as `900`.
const FULL_NUMBER_DIGITS: usize = 7;

/// Whether `entry` of a history list names `remote`.
///
/// An entry with `+` or `00` is the start of a phone number. Every other
/// entry is the whole sender: a service number or a name, upper and lower
/// case alike.
pub(crate) fn names_sender(entry: &str, remote: &str) -> bool {
    let wanted = entry.trim();
    let number = digits(remote);
    let start = digits(wanted);
    if start != wanted {
        return number.len() >= FULL_NUMBER_DIGITS
            && number.bytes().all(|byte| byte.is_ascii_digit())
            && number.starts_with(start);
    }
    wanted == number || wanted.to_lowercase() == remote.trim().to_lowercase()
}

/// The history rule of one SIM (§R8.7).
#[derive(Clone, Eq, PartialEq)]
pub struct HistoryPolicy {
    /// The line to match (empty = every line).
    pub line: String,
    /// Whether new texts are saved; saved ones stay until `keep_days`.
    pub enabled: bool,
    /// The correspondents to save (empty = all).
    pub allowlist: Vec<String>,
    /// The correspondents never to save, even when `allowlist` names them.
    pub denylist: Vec<String>,
    /// The keep duration in days.
    pub keep_days: u32,
}

/// Leaves out `allowlist` and `denylist`: private data never reaches a log.
impl Debug for HistoryPolicy {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryPolicy")
            .field("line", &self.line)
            .field("enabled", &self.enabled)
            .field("keep_days", &self.keep_days)
            .finish_non_exhaustive()
    }
}

impl HistoryPolicy {
    /// Whether the rule is for `line`.
    #[must_use]
    pub fn covers(&self, line: &str) -> bool {
        self.line.is_empty() || self.line == line
    }

    /// Whether a new text of `line` with `remote` is saved.
    #[must_use]
    pub fn saves(&self, line: &str, remote: &str) -> bool {
        let named = |list: &[String]| list.iter().any(|entry| names_sender(entry, remote));
        self.enabled
            && self.covers(line)
            && !named(&self.denylist)
            && (self.allowlist.is_empty() || named(&self.allowlist))
    }
}

/// The sweep policy (§R8.7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SweepPolicy {
    /// The unknown body TTL in seconds.
    pub unknown_body_ttl_secs: u64,
    /// The metadata TTL in seconds.
    pub metadata_ttl_secs: u64,
    /// The conversation TTL in seconds.
    pub conversation_ttl_secs: u64,
    /// The dedup TTL in seconds.
    pub dedup_ttl_secs: u64,
    /// The pending DLR TTL in seconds.
    pub pending_dlr_ttl_secs: u64,
    /// The quarantine TTL in seconds.
    pub quarantine_ttl_secs: u64,
    /// The rate counter TTL in days.
    pub rate_counter_ttl_days: u32,
    /// The history rules.
    pub history: Vec<HistoryPolicy>,
}

impl Default for SweepPolicy {
    fn default() -> Self {
        default_sweep_policy()
    }
}

/// The sweep report (§R8.7).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SweepReport {
    /// The number of inbound rows deleted.
    pub inbound_deleted: u64,
    /// The number of outbound rows deleted.
    pub outbound_deleted: u64,
    /// The number of unknown outbound rows turned Expired.
    pub unknown_expired: u64,
    /// The number of conversations deleted.
    pub conversations_deleted: u64,
    /// The number of dedup rows deleted.
    pub dedup_deleted: u64,
    /// The number of pending DLR rows deleted.
    pub pending_dlr_deleted: u64,
    /// The number of quarantine rows deleted.
    pub quarantine_deleted: u64,
    /// The number of rate counter rows deleted.
    pub rate_deleted: u64,
    /// The number of history rows deleted.
    pub history_deleted: u64,
    /// The number of index rows deleted.
    pub index_deleted: u64,
}

/// The Retry compare-and-set payload (§R6.7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryCasRequest {
    /// The outbound row id.
    pub outbound_id: Uuid,
    /// The Telegram user.
    pub user: i64,
    /// The retry time.
    pub now: jiff::Timestamp,
}

/// The ingest action (§R6.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IngestAction {
    /// No action (offset only).
    None,
    /// A new outbound message.
    NewOutbound(Box<NewOutboundRequest>),
    /// A Retry compare-and-set (§R6.7).
    RetryCas(Box<RetryCasRequest>),
}

/// A new outbound request (§R6.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewOutboundRequest {
    /// The outbound row to insert.
    pub record: OutboundRecord,
    /// The Telegram chat id.
    pub chat: i64,
    /// The Telegram message id.
    pub tg_message: i64,
}

/// The deliver request (§R4.13, §R4.14).
#[derive(Clone, Eq, PartialEq)]
pub struct DeliverRequest {
    /// The line id.
    pub line: String,
    /// The source address.
    pub source: String,
    /// The destination address.
    pub destination: String,
    /// The data coding.
    pub data_coding: u8,
    /// The esm class.
    pub esm_class: u8,
    /// The UDH/SAR reference.
    pub udh_ref: Option<u16>,
    /// The UDH/SAR total.
    pub udh_total: Option<u16>,
    /// The UDH/SAR sequence.
    pub udh_seq: Option<u16>,
    /// The user data bytes.
    pub user_data: Vec<u8>,
    /// The decoded text, when decodable.
    pub text: Option<String>,
    /// The receipt, when this is a receipt PDU.
    pub receipt: Option<ReceiptRecord>,
    /// The raw PDU, when undecodable.
    pub raw_pdu: Option<Vec<u8>>,
    /// The quarantine reason, when `raw_pdu` is set (§R7.3):
    /// `undecodable`, `unknown-line` or `unsupported-esm-class`.
    pub quarantine_reason: Option<String>,
    /// The backlog limit.
    pub backlog_max: u64,
    /// The dedup TTL in seconds.
    pub dedup_ttl_secs: u64,
    /// The receive time.
    pub received_at: jiff::Timestamp,
    /// The missing-segment count and the declared total of a partial
    /// reassembly (§R5.5).
    pub segments_missing: Option<(u32, u32)>,
}

/// Leaves out `source`, `destination`, `user_data`, `text` and `raw_pdu`: private data never reaches a log.
impl Debug for DeliverRequest {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliverRequest")
            .field("line", &self.line)
            .field("data_coding", &self.data_coding)
            .field("esm_class", &self.esm_class)
            .field("udh_ref", &self.udh_ref)
            .field("udh_total", &self.udh_total)
            .field("udh_seq", &self.udh_seq)
            .field("receipt", &self.receipt)
            .field("quarantine_reason", &self.quarantine_reason)
            .field("backlog_max", &self.backlog_max)
            .field("dedup_ttl_secs", &self.dedup_ttl_secs)
            .field("received_at", &self.received_at)
            .field("segments_missing", &self.segments_missing)
            .finish_non_exhaustive()
    }
}

/// The deliver outcome (§R4.13, §R4.14).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliverOutcome {
    /// Stored as a new inbound row.
    Stored(Uuid),
    /// Duplicate within the dedup TTL.
    Duplicate,
    /// The backlog is full.
    BacklogFull,
    /// Quarantined (undecodable).
    Quarantined(Uuid),
    /// A reassembly part was stored.
    ReassemblyPending,
    /// A reassembly completed.
    ReassemblyComplete(Uuid),
    /// A receipt was stored in `pending_dlr`.
    ReceiptStored,
    /// An SME ack (no store).
    Acknowledged,
}

/// The ingest outcome (§R6.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngestOutcome {
    /// The offset was stored and no action ran.
    Done,
    /// A new outbound row was inserted.
    Inserted,
    /// The `(chat, tg_message)` pair already existed.
    Duplicate,
    /// The conversation exists with another owner: nothing was written.
    OwnerMismatch,
    /// The Retry CAS transitioned the row.
    Retried,
    /// The Retry CAS did not match.
    RetryRefused,
}

/// The command result (the writer actor's output).
#[derive(Debug)]
pub enum CommandResult {
    /// The ingest result.
    IngestUpdate(IngestOutcome),
    /// The transition result.
    Transition(TransitionOutcome),
    /// The segment result.
    SegmentResult,
    /// The deliver outcome.
    Deliver(DeliverOutcome),
    /// The apply-receipt result.
    ApplyReceipt(ApplyOutcome),
    /// The expire-pending-dlr count.
    ExpirePendingDlr(u64),
    /// The pending receipt rows, sorted by `received_at` (§R4.12).
    PendingReceipts(Vec<PendingReceipt>),
    /// The expire-no-report count.
    ExpireNoReport(u64),
    /// The mark-inbound result.
    MarkInbound(TransitionOutcome),
    /// The recover-delivering count.
    RecoverDelivering(u32),
    /// The reassembly group parts, in sequence order (§R5.5).
    ReassemblyGroup(Vec<ReassemblyPart>),
    /// The timed-out reassembly groups (§R5.5).
    ReassemblyGroups(Vec<ReassemblyGroup>),
    /// The record-message-ids result.
    RecordMessageIds,
    /// The map-tg-message result.
    MapTgMessage,
    /// The map-tg-topic result.
    MapTgTopic,
    /// The ack-tg-outbox result.
    AckTgOutbox,
    /// The check-and-increment result.
    CheckAndIncrement(RateCheckOutcome),
    /// The number of the counting day.
    CapDay(i64),
    /// The next 8-bit UDH reference.
    NextUdh8Ref(u8),
    /// The next 16-bit UDH reference.
    NextUdh16Ref(u16),
    /// The history record result.
    RecordHistoryIfOptedIn,
    /// The sweep report.
    Sweep(SweepReport),
    /// The resolved conversation (§R6.3).
    Conversation(ConversationRecord),
    /// The stored Telegram offset.
    TgOffset(Option<i64>),
    /// The looked-up conversation.
    Lookup(Option<ConversationRecord>),
    /// One outbound row by id.
    Outbound(Option<Box<OutboundRecord>>),
    /// Every Telegram outbox row, sorted by id.
    TgOutbox(Vec<TgOutboxRecord>),
    /// The inbound body deletion ack (§R7.3).
    DeleteInboundBody,
    /// The due outbound rows, sorted by `(created_at, id)` (§R7.1).
    OutboundRows(Vec<OutboundRecord>),
    /// The Submitting outbound rows, sorted by `(created_at, id)` (§R7.1).
    SubmittingRows(Vec<OutboundRecord>),
    /// The shutdown ack.
    Shutdown,
}

/// The transition outcome (§R7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionOutcome {
    /// The transition was applied.
    Transitioned,
    /// The current state did not match any `from` state.
    Conflict,
}

/// The apply-receipt outcome (§R4.12).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    /// The receipt was applied (saved, nothing to show).
    Applied,
    /// The receipt made the row final.
    BecameFinal {
        /// The new final state.
        state: OutboundState,
        /// The chat of the row.
        chat: i64,
        /// The Telegram message id of the row.
        tg_message: i64,
    },
    /// The message is still being submitted.
    Waiting,
    /// The receipt was removed without an effect.
    Ignored,
    /// The row was already final.
    AlreadyFinal,
    /// The pending DLR row was missing.
    Missing,
}

/// One pending receipt row (§R4.12).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingReceipt {
    /// The pending DLR key.
    pub key: Vec<u8>,
    /// The receipt.
    pub receipt: ReceiptRecord,
    /// The outbound row and segment the receipt belongs to.
    pub target: Option<(Uuid, u16)>,
}

/// The rate check outcome (§R6.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateCheckOutcome {
    /// All scopes are within their limits.
    Allowed,
    /// The first scope over its limit.
    Denied(usize),
}

/// The async store handle (§R8.2).
#[derive(Clone)]
pub struct StoreHandle {
    /// The writer command sender.
    tx: mpsc::UnboundedSender<WriterCommand>,
    /// The database (for reads).
    db: Arc<Mutex<Database>>,
    /// The keys.
    keyring: Arc<KeyRing>,
    /// The ids of the unreadable rows already reported (logged once per process, shared by clones).
    reported_unreadable: Arc<Mutex<HashSet<Uuid>>>,
    /// The history retention rules (§R8.7), shared with the writer.
    history_rules: Arc<Mutex<Vec<HistoryPolicy>>>,
}

impl Debug for Store {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Store { data_dir: <redacted> }")
    }
}

/// Whether another process holds the instance lock of `data_dir` (§R8.1).
///
/// Creates nothing: a `data_dir` without a lock file is not locked.
///
/// # Errors
///
/// [`StoreError::Io`] when the lock file cannot be opened or asked.
pub fn instance_locked(data_dir: &Path) -> Result<bool, StoreError> {
    let lock_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(data_dir.join(LOCK_FILE))
    {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(StoreError::Io(err)),
    };
    match lock_file.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(err)) => Err(StoreError::Io(err)),
    }
}

impl Store {
    /// Opens the store at `data_dir` (§R8.1, §R8.6).
    ///
    /// # Errors
    ///
    /// [`StoreError::Locked`] when the instance lock is held;
    /// [`StoreError::Io`] when the lock file cannot be opened or locked;
    /// [`StoreError::Schema`] on a version mismatch;
    /// [`StoreError::KeyMismatch`] when the sealed key check fails;
    /// [`StoreError::Redb`] on a redb failure.
    pub fn open(data_dir: &Path, keyring: Arc<KeyRing>) -> Result<Self, StoreError> {
        let lock_path = data_dir.join(LOCK_FILE);
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(StoreError::Locked {
                    path: lock_path.display().to_string(),
                });
            }
            Err(TryLockError::Error(err)) => return Err(StoreError::Io(err)),
        }

        let db_path = data_dir.join(DB_FILE);
        let db = if db_path.exists() {
            Database::open(&db_path)?
        } else {
            Database::create(&db_path)?
        };
        let shared_db = Arc::new(Mutex::new(db));

        let (writer_tx, writer_rx) = mpsc::unbounded_channel();

        // Initialize the tables BEFORE spawning the writer thread: the writer
        // locks `db` then `tables` (via `begin_write` -> `open_table`), while
        // `init_tables` locks `db` then `tables`; with the writer already
        // running the two lock orders invert and deadlock (redb 5).
        let mut store = Self {
            db: shared_db,
            keyring,
            data_dir: data_dir.to_path_buf(),
            _lock: lock_file,
            writer_tx,
            writer_join: None,
            history_rules: Arc::new(Mutex::new(Vec::new())),
        };
        store.init_tables()?;

        let writer = StoreWriter::new(Arc::clone(&store.db), Arc::clone(&store.keyring))
            .with_history_rules(Arc::clone(&store.history_rules));
        let writer_join = thread::Builder::new()
            .name("dsgw-store-writer".to_owned())
            .spawn(move || writer.run(writer_rx))
            .map_err(|err| StoreError::writer(format!("spawn: {err}")))?;

        tracing::debug!(
            data_dir = %data_dir.display(),
            active_kid = store.keyring.active_kid(),
            "store opened"
        );
        store.writer_join = Some(writer_join);
        Ok(store)
    }

    /// Initializes the tables and checks the schema (§R8.6).
    fn init_tables(&self) -> Result<(), StoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_write()?;
        drop(db);
        {
            let mut meta = txn.open_table(META_TABLE)?;
            open_all_tables(&txn)?;
            let existing_schema = meta
                .get(META_SCHEMA)?
                .map(|guard| meta_value(META_SCHEMA, guard.value()))
                .transpose()?
                .map(u16::from_le_bytes);
            let key_check = meta
                .get(META_KEY_CHECK)?
                .map(|guard| guard.value().to_vec());
            if let Some(found) = existing_schema {
                if found != SCHEMA_VERSION {
                    return Err(StoreError::Schema {
                        found,
                        supported: SCHEMA_VERSION,
                    });
                }
                if let Some(bytes) = key_check {
                    open_key_check(&self.keyring, &bytes)?;
                } else {
                    let sealed = seal_key_check(&self.keyring)?;
                    drop(meta.insert(META_KEY_CHECK, sealed.as_slice())?);
                }
            } else {
                let now = jiff::Timestamp::now();
                drop(meta.insert(META_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())?);
                drop(meta.insert(META_TG_OFFSET, 0_i64.to_le_bytes().as_slice())?);
                drop(meta.insert(META_UDH8_REF, 0_u8.to_le_bytes().as_slice())?);
                drop(meta.insert(META_UDH16_REF, 0_u16.to_le_bytes().as_slice())?);
                drop(meta.insert(META_CREATED_AT, now.as_second().to_le_bytes().as_slice())?);
                let sealed = seal_key_check(&self.keyring)?;
                drop(meta.insert(META_KEY_CHECK, sealed.as_slice())?);
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// The async handle for this store.
    #[must_use]
    pub fn handle(&self) -> StoreHandle {
        StoreHandle {
            tx: self.writer_tx.clone(),
            db: Arc::clone(&self.db),
            keyring: Arc::clone(&self.keyring),
            reported_unreadable: Arc::new(Mutex::new(HashSet::new())),
            history_rules: Arc::clone(&self.history_rules),
        }
    }

    /// The data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The keys.
    #[must_use]
    pub const fn keyring(&self) -> &Arc<KeyRing> {
        &self.keyring
    }

    /// Dumps every readable row of every table as JSON lines (§R8.6).
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] on a write error; the redb and envelope errors
    /// propagate otherwise.
    pub fn dump_rows(&self, out: &mut dyn Write) -> Result<DumpReport, StoreError> {
        dump_rows(&self.db, &self.keyring, out)
    }

    /// The saved texts that `filter` wants (§R8.7). A row that cannot be
    /// opened is counted and left out.
    ///
    /// # Errors
    ///
    /// The redb errors propagate.
    pub fn history(&self, filter: &HistoryFilter) -> Result<HistoryFound, StoreError> {
        stored_history(&self.db, &self.keyring, filter)
    }

    /// Restores every row of a dump into the store (§R8.6): one write
    /// transaction for everything, committed only when the last line was
    /// read without an error.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotEmpty`] when the store is not empty;
    /// [`StoreError::Schema`] on a schema version mismatch;
    /// [`StoreError::Dump`] on a bad line; the redb, envelope and codec
    /// errors propagate otherwise.
    pub fn restore_rows(&self, input: &mut dyn BufRead) -> Result<RestoreReport, StoreError> {
        restore_rows(&self.db, &self.keyring, input)
    }
}

impl Debug for StoreHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("StoreHandle { .. }")
    }
}

impl StoreHandle {
    /// Sends a command and awaits the reply.
    ///
    /// # Errors
    ///
    /// [`StoreError::Writer`] when the writer actor is gone.
    // cancel-safe: the writer carries out a queued command also when nobody
    // waits for the answer.
    pub async fn send(&self, command: Command) -> Result<CommandResult, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriterCommand {
                command,
                reply: reply_tx,
            })
            .map_err(|err| StoreError::writer(format!("writer gone: {err}")))?;
        reply_rx
            .await
            .map_err(|err| StoreError::writer(format!("reply gone: {err}")))?
    }

    /// The database (for read helpers).
    #[must_use]
    pub const fn db(&self) -> &Arc<Mutex<Database>> {
        &self.db
    }

    /// The keys.
    #[must_use]
    pub const fn keyring(&self) -> &Arc<KeyRing> {
        &self.keyring
    }

    /// Replaces the history retention rules (§R8.7).
    pub fn set_history_rules(&self, rules: Vec<HistoryPolicy>) {
        let mut guard = self
            .history_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = rules;
    }

    /// The inbound rows that are due for delivery: the `Held` ones, plus the
    /// `Stored` ones whose `retry_at` is empty or not later than `now`.
    ///
    /// The ids come from `inbound_open`, so delivered rows are never read or
    /// decrypted. An id without a row, or whose row cannot be decrypted or
    /// decoded, is skipped (logged with `tracing::error!`).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    pub async fn due_inbound(
        &self,
        now: jiff::Timestamp,
    ) -> Result<Vec<(Uuid, InboundRecord)>, StoreError> {
        let db = Arc::clone(&self.db);
        let keyring = Arc::clone(&self.keyring);
        let reported = Arc::clone(&self.reported_unreadable);
        spawn_blocking(move || {
            let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
            let txn = guard.begin_read()?;
            // The transaction reads a snapshot: writers may go on meanwhile.
            drop(guard);
            let open = txn.open_table(INBOUND_OPEN_TABLE)?;
            let ids: Vec<Uuid> = open
                .range(..)?
                .map(|entry| Ok(entry?.0.value()))
                .collect::<Result<_, redb::Error>>()?;
            let table = txn.open_table(INBOUND_TABLE)?;
            let mut rows = Vec::new();
            for id in ids {
                let Some(row_guard) = table.get(id)? else {
                    continue;
                };
                let record = match open_bytes(&keyring, "inbound", id.as_bytes(), row_guard.value())
                    .and_then(|plaintext| {
                        postcard::from_bytes::<InboundRecord>(&plaintext).map_err(StoreError::from)
                    })
                {
                    Ok(record) => record,
                    Err(err) => {
                        let first = reported
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(id);
                        if first {
                            tracing::error!(%id, %err, "store: due_inbound skipped an unreadable row");
                        }
                        continue;
                    }
                };
                let due = record.state == InboundState::Held
                    || (record.state == InboundState::Stored
                        && record
                            .retry_at
                            .is_none_or(|retry_at| retry_at <= now));
                if due {
                    rows.push((id, record));
                }
            }
            Ok(rows)
        })
        .await
        .map_err(|err| StoreError::writer(format!("spawn_blocking: {err}")))?
    }

    /// The number of entries of `inbound_open`: the inbound rows that are
    /// not yet `Delivered`.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    pub async fn inbound_backlog(&self) -> Result<u64, StoreError> {
        let db = Arc::clone(&self.db);
        spawn_blocking(move || {
            let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
            let txn = guard.begin_read()?;
            // The transaction reads a snapshot: writers may go on meanwhile.
            drop(guard);
            let open = txn.open_table(INBOUND_OPEN_TABLE)?;
            let count = open.len()?;
            Ok(count)
        })
        .await
        .map_err(|err| StoreError::writer(format!("spawn_blocking: {err}")))?
    }

    /// Every inbound row, sealed and decoded (§R8.6).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    pub async fn inbound_rows(&self) -> Result<Vec<InboundRecord>, StoreError> {
        read_all_rows::<InboundRecord>(
            Arc::clone(&self.db),
            Arc::clone(&self.keyring),
            INBOUND_TABLE,
            "inbound".to_owned(),
        )
        .await
    }

    /// Every history row, sealed and decoded (§R8.7).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    pub async fn history_rows(&self) -> Result<Vec<HistoryRecord>, StoreError> {
        read_all_rows::<HistoryRecord>(
            Arc::clone(&self.db),
            Arc::clone(&self.keyring),
            HISTORY_TABLE,
            "history".to_owned(),
        )
        .await
    }
}

/// Reads and decodes every sealed row of `table` (§R8.5).
// cancel-safe: it only reads; a cancelled call changes nothing.
async fn read_all_rows<T>(
    db: Arc<Mutex<Database>>,
    keyring: Arc<KeyRing>,
    table: redb::TableDefinition<'static, Uuid, &'static [u8]>,
    name: String,
) -> Result<Vec<T>, StoreError>
where
    T: DeserializeOwned + Send + 'static,
{
    spawn_blocking(move || {
        let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = guard.begin_read()?;
        // The transaction reads a snapshot: writers may go on meanwhile.
        drop(guard);
        let opened_table = txn.open_table(table)?;
        let mut rows = Vec::new();
        for entry in opened_table.iter()? {
            let (key, value) = entry?;
            let plaintext = open_bytes(&keyring, &name, key.value().as_ref(), value.value())?;
            rows.push(postcard::from_bytes::<T>(&plaintext)?);
        }
        Ok(rows)
    })
    .await
    .map_err(|err| StoreError::writer(format!("spawn_blocking: {err}")))?
}

impl Drop for Store {
    fn drop(&mut self) {
        // Tell the writer to stop: a `Shutdown` command makes the actor loop
        // exit after replying, so the join does not depend on every sender
        // (including any live `StoreHandle`) being dropped first.
        drop(self.writer_tx.send(WriterCommand {
            command: Command::Shutdown,
            reply: oneshot::channel().0,
        }));
        if let Some(join) = self.writer_join.take() {
            drop(join.join());
        }
    }
}

/// The meta key for the Telegram offset.
const META_TG_OFFSET: &str = "tg_offset";

/// The meta key for the 8-bit UDH reference.
const META_UDH8_REF: &str = "udh8_ref";

/// The meta key for the 16-bit UDH reference.
const META_UDH16_REF: &str = "udh16_ref";

/// The meta key for the creation time.
const META_CREATED_AT: &str = "created_at";
