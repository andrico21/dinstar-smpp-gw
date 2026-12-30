//! Record structs persisted in the store: postcard-encoded, `schema: u16`,
//! manual redacting `Debug` (§R8.5, §R8.6).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The persisted schema version (§R8.6).
pub const SCHEMA_VERSION: u16 = 1_u16;

/// Renders a redacting `Debug` for a record: the struct name plus the
/// `schema` field, never the body.
macro_rules! redact_debug {
    ($name:ident) => {
        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(
                    stringify!($name),
                    " {{ schema: ",
                    stringify!($name::schema),
                    " }}"
                ))
            }
        }
    };
}

/// The outbound message state (§R7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum OutboundState {
    /// Authorized, not yet submitted.
    Pending,
    /// At least one segment written; responses pending.
    Submitting,
    /// Every segment got `ESME_ROK`.
    Submitted,
    /// An intermediate receipt (`Accepted`/`EnRoute`/`ReportUnknown`).
    Accepted,
    /// An intermediate receipt.
    EnRoute,
    /// An intermediate receipt.
    ReportUnknown,
    /// All segments delivered.
    Delivered,
    /// Any segment failed.
    Failed,
    /// A definite reject before any ambiguity.
    Rejected,
    /// Ambiguous: the gateway may have accepted it.
    Unknown,
    /// Expired without a bound session.
    Expired,
    /// Final, no receipt within `dlr_wait`.
    NoReport,
}

impl OutboundState {
    /// Whether the state is final (§R7.1).
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Delivered | Self::Failed | Self::Rejected | Self::Expired | Self::NoReport
        )
    }
}

/// The inbound message state (§R7.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum InboundState {
    /// Received, not yet stored.
    Received,
    /// Stored, awaiting Telegram delivery.
    Stored,
    /// Being delivered to Telegram.
    Delivering,
    /// Delivered to Telegram.
    Delivered,
    /// Held while the destination is paused.
    Held,
}

/// The receipt state of one SMPP segment (§R4.12).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ReceiptState {
    /// Intermediate.
    Accepted,
    /// Intermediate.
    EnRoute,
    /// Intermediate.
    ReportUnknown,
    /// Final success.
    Delivered,
    /// Final failure.
    Failed,
}

impl ReceiptState {
    /// Whether the receipt state is final.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Delivered | Self::Failed)
    }
}

/// A persisted outbound message (§R7.1).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct OutboundRecord {
    /// The record schema version.
    pub schema: u16,
    /// The row id.
    pub id: Uuid,
    /// The line that owns this message.
    pub line: String,
    /// The Telegram user who requested it.
    pub user: i64,
    /// The Telegram chat it belongs to.
    pub chat: i64,
    /// The Telegram message id (0 when unknown).
    pub tg_message: i64,
    /// The destination MSISDN.
    pub destination: String,
    /// The message text.
    pub text: String,
    /// The current state.
    pub state: OutboundState,
    /// When the row was created.
    pub created_at: Timestamp,
    /// When the row became Pending last: created, or retried;
    /// `outbound_pending_ttl` counts from here.
    pub pending_since: Timestamp,
    /// When the row became Submitted last; `dlr_wait` counts from here.
    pub submitted_at: Option<Timestamp>,
    /// When the row reached its final state, or `Unknown`.
    pub final_at: Option<Timestamp>,
    /// Earliest submit time (throttle resume / retry).
    pub not_before: Option<Timestamp>,
    /// The SMPP message ids of accepted segments.
    pub message_ids: Vec<String>,
    /// The last receipt state per accepted segment, same index as
    /// `message_ids`.
    pub receipts: Vec<Option<ReceiptState>>,
    /// The concatenation reference in use.
    pub concat_ref: Option<u16>,
    /// The accepted segment ids of a throttled resume.
    pub accepted_ids: Vec<String>,
    /// The next segment to submit on a throttled resume.
    pub next_segment: Option<u16>,
    /// When the throttle pause started.
    pub pause_started_at: Option<Timestamp>,
}

redact_debug!(OutboundRecord);

/// A persisted inbound message (§R7.3).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct InboundRecord {
    /// The record schema version.
    pub schema: u16,
    /// The row id.
    pub id: Uuid,
    /// The line that received it.
    pub line: String,
    /// The source address.
    pub source: String,
    /// The destination address.
    pub destination: String,
    /// The message text.
    pub text: String,
    /// The current state.
    pub state: InboundState,
    /// When the row was created.
    pub created_at: Timestamp,
    /// The Telegram message ids of the delivery.
    pub tg_ids: Vec<i64>,
    /// Retry time when re-delivery is pending.
    pub retry_at: Option<Timestamp>,
    /// Whether the body was deleted (history opted in).
    pub body_deleted: bool,
    /// The missing-segment count and the declared total of a partial
    /// reassembly (§R5.5): the renderer adds the
    /// `[segments missing: k/n]` header line.
    pub segments_missing: Option<(u32, u32)>,
}

redact_debug!(InboundRecord);

/// A persisted delivery receipt (§R4.12, §R8.6).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReceiptRecord {
    /// The record schema version.
    pub schema: u16,
    /// The receipt state.
    pub state: ReceiptState,
    /// The `receipted_message_id` TLV or the text-form `id:` value.
    pub message_id: Option<String>,
    /// The SMPP error code, when failed.
    pub err: Option<u32>,
    /// The network error code TLV, when present.
    pub network_error_code: Option<u32>,
    /// When the receipt was received.
    pub received_at: Timestamp,
}

redact_debug!(ReceiptRecord);

/// A persisted quarantine row (§R7.3, §R8.6).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// The record schema version.
    pub schema: u16,
    /// The row id.
    pub id: Uuid,
    /// The raw PDU bytes.
    pub raw_pdu: Vec<u8>,
    /// Why it was quarantined.
    pub reason: String,
    /// When the row was created.
    pub created_at: Timestamp,
}

redact_debug!(QuarantineRecord);

/// A persisted conversation (§R6.1, §R8.6).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConversationRecord {
    /// The record schema version.
    pub schema: u16,
    /// The line of the conversation.
    pub line: String,
    /// The remote address.
    pub remote: String,
    /// The owning Telegram user.
    pub owner: i64,
    /// The forum topic id, when forum mode.
    pub topic_id: Option<i32>,
    /// The last activity time.
    pub last_activity: Timestamp,
    /// Whether history is opted in.
    pub history_opt_in: bool,
}

redact_debug!(ConversationRecord);

/// A persisted history record (§R8.7).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct HistoryRecord {
    /// The record schema version.
    pub schema: u16,
    /// The row id.
    pub id: Uuid,
    /// The line.
    pub line: String,
    /// The remote address.
    pub remote: String,
    /// The message text.
    pub text: String,
    /// The direction.
    pub direction: HistoryDirection,
    /// When the record was written.
    pub created_at: Timestamp,
}

redact_debug!(HistoryRecord);

/// The direction of a history record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum HistoryDirection {
    /// Inbound.
    Inbound,
    /// Outbound.
    Outbound,
}

/// A `tg_msg_map` or `tg_topic_map` row (§R8.6): the conversation key of
/// one Telegram message or topic, plus the pair the key names.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct TgMapEntry {
    /// The record schema version.
    pub schema: u16,
    /// The Telegram chat.
    pub chat: i64,
    /// The message id or the topic id.
    pub id: i64,
    /// The plain conversation key: line, 0x00, remote.
    pub conversation: Vec<u8>,
}

redact_debug!(TgMapEntry);

/// A persisted Telegram outbox reply (§R6.4, §R8.6).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct TgOutboxRecord {
    /// The record schema version.
    pub schema: u16,
    /// The row id.
    pub id: Uuid,
    /// The target chat.
    pub chat: i64,
    /// The forum topic of the chat, when the chat is a forum.
    pub thread: Option<i32>,
    /// The reply text.
    pub text: String,
    /// The reply-to message id, when a reply.
    pub reply_to: Option<i64>,
    /// The callback data of the Retry button, when present.
    pub keyboard: Option<String>,
}

redact_debug!(TgOutboxRecord);

/// A status reply queued in `tg_outbox` (§R6.4): the text and the inline
/// keyboard of the bot reply that belongs to a state change.
#[derive(Clone, Eq, PartialEq)]
pub struct StatusReply {
    /// The reply text.
    pub text: String,
    /// The callback data of the Retry button, when present.
    pub keyboard: Option<String>,
}

redact_debug!(StatusReply);

/// A persisted reassembly part (§R5.5, §R8.6).
///
/// The part is stored as **raw user-data bytes** and decoded only after all
/// parts of the group are joined, so a UTF-16 surrogate pair split across
/// parts decodes correctly (Metis 23).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReassemblyPart {
    /// The record schema version.
    pub schema: u16,
    /// The SIM line the part arrived on.
    pub line: String,
    /// The originating address.
    pub source: String,
    /// The concatenation reference (8- or 16-bit).
    pub reference: u16,
    /// The declared total number of parts.
    pub total: u16,
    /// The 1-based sequence number of this part.
    pub segment: u16,
    /// The `data_coding` of the part's user data.
    pub data_coding: u8,
    /// The raw user-data bytes of the part (UDH already stripped).
    pub user_data: Vec<u8>,
    /// When the part arrived.
    pub received_at: Timestamp,
}

redact_debug!(ReassemblyPart);

/// The dedup entry value (§R4.14, §R8.6).
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct DedupEntry {
    /// The record schema version.
    pub schema: u16,
    /// The expiry timestamp (seconds).
    pub expires_at: i64,
    /// The inbound row id.
    pub id: Uuid,
}

redact_debug!(DedupEntry);

/// The SMPP message id map value (§R8.6).
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub struct MsgIdEntry {
    /// The record schema version.
    pub schema: u16,
    /// The outbound row id.
    pub outbound_id: Uuid,
    /// The segment number, the first one is 1.
    pub segment: u16,
}

redact_debug!(MsgIdEntry);

/// The rate counter value (§R8.6).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RateCounter {
    /// The record schema version.
    pub schema: u16,
    /// The name of the `RateScope`: the key is made of it and `day`.
    pub scope: String,
    /// The UTC day the count belongs to: the number of days since
    /// 1970-01-01 UTC.
    pub day: i64,
    /// The number of messages counted for the scope on that day.
    pub count: u32,
}

redact_debug!(RateCounter);
