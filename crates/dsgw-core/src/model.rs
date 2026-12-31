//! Domain model: newtypes, entities, destinations, renderings and the
//! transport/messenger seam types (plan §R6.1, §R19).
//!
//! Pure data: no I/O. [`Destination`] and [`DestinationKey`] are the
//! isolation unit (D4): every inbound SMS is delivered to exactly one
//! destination, and a paused destination stops deliveries for one line only.

use core::fmt::{self, Debug, Formatter, Result as FmtResult};

use bytes::Bytes;
use dsgw_smpp_codec::{CommandStatus, DeliverSm};
use dsgw_sms::{Address, SmsText};
use serde::{Deserialize, Serialize, de::Error as DeError};
use tokio::sync::{mpsc, mpsc::error::TrySendError};
use uuid::Uuid;

use crate::config::{DigitString, LineId, PortIndex, TgUserId};

/// A SIM line as configured (`[sim.<name>]`, plan §R6.1).
///
/// Serialized, the MSISDN and the IMSI are masked (§R11.3) and `None` stays
/// `null`, so a line without a number is not confused with an empty list of
/// numbers.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Line {
    /// The line identifier.
    pub id: LineId,
    /// The ESME port index (0..=31).
    pub port: PortIndex,
    /// The human-readable label (Telegram topic name, `/lines`).
    pub label: String,
    /// The line MSISDN, when the device reports one (inbound line
    /// resolution `destination-addr`).
    pub msisdn: Option<String>,
    /// The IMSI of the SIM card (inbound line resolution `imsi`).
    pub imsi: Option<String>,
    /// The SMS Routing prefix steering prefix (0..=8 digits).
    pub routing_prefix: DigitString,
    /// The owning Telegram user.
    pub owner: TgUserId,
    /// Whether the line may send at all.
    pub send_enabled: bool,
    /// The per-day send cap for this line.
    pub daily_send_cap: u32,
    /// The national-8 to `+7` rewrite knob (§R5.6).
    pub national_prefix_8_to_plus7: bool,
    /// The starts of the numbers this line may send to (`+` digits; empty =
    /// may not send).
    pub allowlist_to: Vec<String>,
}

/// Leaves out `msisdn`, `imsi` and `allowlist_to`: private data never reaches a log.
impl Debug for Line {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line")
            .field("id", &self.id)
            .field("port", &self.port)
            .field("label", &self.label)
            .field("routing_prefix", &self.routing_prefix)
            .field("owner", &self.owner)
            .field("send_enabled", &self.send_enabled)
            .field("daily_send_cap", &self.daily_send_cap)
            .field(
                "national_prefix_8_to_plus7",
                &self.national_prefix_8_to_plus7,
            )
            .finish_non_exhaustive()
    }
}

impl Serialize for Line {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        let mut line = serializer.serialize_struct("Line", 11_usize)?;
        line.serialize_field("id", &self.id)?;
        line.serialize_field("port", &self.port)?;
        line.serialize_field("label", &self.label)?;
        let masked = |number: &Option<String>| {
            number
                .as_deref()
                .map(|digits| format!("{:?}", dsgw_observe::MaskedNumber::new(digits)))
        };
        line.serialize_field("msisdn", &masked(&self.msisdn))?;
        line.serialize_field("imsi", &masked(&self.imsi))?;
        line.serialize_field("routing_prefix", &self.routing_prefix)?;
        line.serialize_field("owner", &self.owner)?;
        line.serialize_field("send_enabled", &self.send_enabled)?;
        line.serialize_field("daily_send_cap", &self.daily_send_cap)?;
        line.serialize_field(
            "national_prefix_8_to_plus7",
            &self.national_prefix_8_to_plus7,
        )?;
        let masked_allowlist: Vec<String> = self
            .allowlist_to
            .iter()
            .map(|number| format!("{:?}", dsgw_observe::MaskedNumber::new(number)))
            .collect();
        line.serialize_field("allowlist_to", &masked_allowlist)?;
        line.end()
    }
}

/// A configured Telegram user (`[sim.<name>.telegram]`, plan §R6.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct TelegramUser {
    /// The Telegram user id.
    pub id: TgUserId,
    /// The display name.
    pub name: String,
    /// The lines bound to this user.
    pub lines: Vec<LineId>,
    /// The per-minute send rate limit.
    pub per_minute: u32,
    /// The per-day send cap.
    pub per_day: u32,
}

/// Leaves out `name`: private data never reaches a log.
impl Debug for TelegramUser {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramUser")
            .field("id", &self.id)
            .field("lines", &self.lines)
            .field("per_minute", &self.per_minute)
            .field("per_day", &self.per_day)
            .finish_non_exhaustive()
    }
}

/// How a destination chat is used (plan §R6.1).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum ChatMode {
    /// A private chat with the user (`chat_id == user id`).
    Direct,
    /// A forum supergroup (`chat_id < 0`).
    Forum,
}

/// A delivery destination: one user's view of one line (plan §R6.1).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Destination {
    /// The owning Telegram user.
    pub user: TgUserId,
    /// The SIM line.
    pub line: LineId,
    /// The Telegram chat id.
    pub chat_id: i64,
    /// The chat mode.
    pub mode: ChatMode,
    /// Whether this destination is the default for a shared chat.
    pub default_for_chat: bool,
    /// Whether the chat may be shared between destinations.
    pub allow_shared_chat: bool,
    /// Extra chat members allowed by the membership guard (plan §R6.8).
    pub allowed_extra_member_ids: Vec<TgUserId>,
}

impl Destination {
    /// The stable identity of this destination (the paused registry key).
    #[must_use]
    #[inline]
    pub fn key(&self) -> DestinationKey {
        DestinationKey {
            user: self.user,
            line: self.line.clone(),
            chat_id: self.chat_id,
        }
    }
}

/// The identity of a destination: user, line and chat (plan §R6.1).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct DestinationKey {
    /// The owning Telegram user.
    pub user: TgUserId,
    /// The SIM line.
    pub line: LineId,
    /// The Telegram chat id.
    pub chat_id: i64,
}

/// A conversation: one correspondent on one line (plan §R6.1).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Conversation {
    /// The SIM line.
    pub line: LineId,
    /// The correspondent address.
    pub remote: Address,
    /// The owning Telegram user.
    pub owner: TgUserId,
    /// The forum topic id, when the conversation lives in a forum.
    pub topic_id: Option<i32>,
    /// The last activity timestamp (UTC).
    pub last_activity: jiff::Timestamp,
    /// Whether the conversation keeps message history (opt-in).
    pub history_opt_in: bool,
}

/// A rendered inbound SMS ready for Telegram (plan §R6.6).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct InboundRender {
    /// The rendered text (plain, no parse mode).
    pub text: SmsText,
    /// The forum topic name (`<full number or sender>`, at most 128 chars).
    pub topic_name: String,
    /// The forum topic id the message is delivered into (§R6.6).
    pub topic_id: Option<i32>,
    /// The number of missing segments, when the message is partial.
    pub segments_missing: Option<(u32, u32)>,
}

/// Leaves out `topic_name`: private data never reaches a log.
impl Debug for InboundRender {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundRender")
            .field("text", &self.text)
            .field("topic_id", &self.topic_id)
            .field("segments_missing", &self.segments_missing)
            .finish_non_exhaustive()
    }
}

/// The Telegram message ids returned for a delivered inbound SMS.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DeliveryIds {
    /// The chat the message was delivered to.
    pub chat_id: i64,
    /// The delivered message ids.
    pub message_ids: Vec<i32>,
}

/// An outbound SMS request handed to a [`crate::transport::DeviceTransport`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OutboundSms {
    /// The outbound row id.
    pub outbound_id: Uuid,
    /// The SIM line.
    pub line: LineId,
    /// The destination number.
    pub destination: MsisdnE164,
    /// The message text.
    pub text: SmsText,
    /// The segment index (1-based).
    pub segment: u32,
    /// The total segment count.
    pub segments_total: u32,
    /// The concatenation reference, when the message is multipart.
    pub udh_ref: Option<u16>,
}

/// The SMPP submission of one segment.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitReceipt {
    /// The SMSC message id.
    pub message_id: String,
}

/// A decoded inbound PDU as the transport delivers it (plan §R19).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RawDeliver {
    /// The decoded `deliver_sm` body.
    pub pdu: DeliverSm,
    /// The line the PDU arrived on.
    pub line: LineId,
}

/// The acknowledgement handle of one inbound PDU (plan §R4.13).
///
/// Dropping the handle without calling [`AckHandle::ok`],
/// [`AckHandle::temp_error`] or [`AckHandle::status`] sends
/// `ESME_RX_T_APPN` (0x64): the MC retries.
#[derive(Clone)]
#[non_exhaustive]
pub struct AckHandle {
    /// The acknowledgement channel of the session.
    sender: mpsc::Sender<CommandStatus>,
}

impl Debug for AckHandle {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("AckHandle")
    }
}

impl AckHandle {
    /// Builds an acknowledgement handle over `sender`.
    #[must_use]
    #[inline]
    pub const fn new(sender: mpsc::Sender<CommandStatus>) -> Self {
        Self { sender }
    }

    /// Acknowledges with `ESME_ROK`.
    #[inline]
    pub fn ok(&self) {
        let _result: Result<(), TrySendError<CommandStatus>> = self
            .sender
            .try_send(CommandStatus::from_raw(0x0000_0000_u32));
    }

    /// Acknowledges with `ESME_RTMPERROR` (0x64, temporary failure).
    #[inline]
    pub fn temp_error(&self) {
        let _result: Result<(), TrySendError<CommandStatus>> = self
            .sender
            .try_send(CommandStatus::from_raw(0x0000_0064_u32));
    }

    /// Acknowledges with an explicit status.
    #[inline]
    pub fn status(&self, status: u32) {
        let _result: Result<(), TrySendError<CommandStatus>> =
            self.sender.try_send(CommandStatus::from_raw(status));
    }
}

/// The connection state of a device transport (plan §R7.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TransportState {
    /// Not connected.
    Disconnected,
    /// Connecting (TCP/TLS).
    Connecting,
    /// Binding.
    Binding,
    /// Bound; `tlvs_allowed` reflects the `bind_resp` TLV rule.
    Bound {
        /// Whether the peer allowed TLVs (`bind_resp` carried
        /// `sc_interface_version`).
        tlvs_allowed: bool,
    },
    /// Unbinding.
    Unbinding,
}

/// An event from a device transport (plan §R19).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum TransportEvent {
    /// An inbound `deliver_sm` with its acknowledgement handle.
    Deliver {
        /// The decoded PDU and its line.
        raw: Box<RawDeliver>,
        /// The acknowledgement handle.
        ack: AckHandle,
    },
    /// An inbound `deliver_sm`/`data_sm` whose body cannot be decoded
    /// (plan §R4.13): it is stored for diagnosis and acknowledged.
    Malformed {
        /// The complete PDU as received.
        frame: Bytes,
        /// The acknowledgement handle.
        ack: AckHandle,
    },
    /// The connection state changed.
    StateChanged(TransportState),
}

/// A submission failure (plan §R7.1, §R19).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SubmitError {
    /// A definite non-OK `command_status`.
    #[error("rejected with status {0:#010x}")]
    Rejected(u32),
    /// `ESME_RTHROTTLED`: the MC asked the ESME to slow down.
    #[error("throttled by the MC")]
    Throttled,
    /// The outcome is unknown (connection lost mid-submit).
    #[error("ambiguous: {0}")]
    Ambiguous(String),
    /// The session is not bound.
    #[error("session not bound")]
    NotBound,
}

/// A delivery failure towards Telegram (plan §R7.3).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DeliverError {
    /// A retryable Telegram error (backoff, then retry).
    #[error("retryable Telegram error: {0}")]
    Retryable(String),
    /// A permanent Telegram error.
    #[error("permanent Telegram error: {0}")]
    Permanent(String),
    /// The forum topic does not exist any more.
    #[error("the forum topic does not exist any more")]
    TopicGone,
}

/// The E.164 destination of an outbound SMS (plan §R6.4).
///
/// Newtype over [`dsgw_sms::MsisdnE164`] so the core crate owns its own
/// `Serialize`/`Deserialize` and masked `Debug` without touching the SMS
/// crate's public API.
#[derive(Clone, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct MsisdnE164 {
    /// The wrapped SMS-crate MSISDN.
    inner: dsgw_sms::MsisdnE164,
}

impl MsisdnE164 {
    /// Parses and validates an E.164 MSISDN.
    ///
    /// # Errors
    ///
    /// [`ModelError::NotE164`] when the input is not a `+` followed by
    /// 1..=15 digits with the first digit 1-9.
    #[inline]
    pub fn parse(input: &str) -> Result<Self, ModelError> {
        dsgw_sms::MsisdnE164::parse(input)
            .map_err(|_parse_error| ModelError::NotE164)
            .map(|inner| Self { inner })
    }

    /// The full E.164 string, leading `+` included.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// The digits after the `+`.
    #[must_use]
    #[inline]
    pub fn digits(&self) -> &str {
        self.inner.digits()
    }

    /// The masked form (§R11.3).
    #[must_use]
    #[inline]
    pub fn masked(&self) -> String {
        self.inner.masked()
    }
}

impl Debug for MsisdnE164 {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(&self.masked())
    }
}

impl Serialize for MsisdnE164 {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MsisdnE164 {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(DeError::custom)
    }
}

/// Model-level errors (plan §R6).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// The input is not a `+` followed by 1..=15 digits, first digit 1-9.
    #[error("not an E.164 number")]
    NotE164,
}
