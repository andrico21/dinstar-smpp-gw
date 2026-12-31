//! The Prometheus metrics registry (plan §R11.4, todo 18).
//!
//! [`Metrics`] holds every metric family of §R11.4 in a
//! `prometheus_client::Registry` and renders the text exposition served at
//! `/metrics` via [`Metrics::encode_text`]. Label sets are bounded enums;
//! the only free-form labels are the `line` ids (validated by config) and
//! the TLS `endpoint` names. Phone numbers and user ids never appear as
//! labels (plan §R11.4).
//!
//! Counters are registered WITHOUT the `_total` suffix (the encoder adds
//! it), so `dsgw_smpp_pdus` encodes as `dsgw_smpp_pdus_total`.

use core::{
    fmt,
    fmt::{Debug, Write as _},
    hash::Hash,
};
use std::sync::Mutex;

use dsgw_smpp_codec::KnownCommand;
use prometheus_client::{
    encoding::{EncodeLabelKey, EncodeLabelSet, EncodeLabelValue, LabelSetEncoder, text},
    metrics::{counter::Counter, family::Family, gauge::Gauge, info::Info},
    registry::Registry,
};
use rustls::NamedGroup;

use crate::{error::ObserveError, syslog::SyslogSender};

/// The SMPP direction a PDU travels in.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum Direction {
    /// Gateway to SMSC (outbound).
    Outbound,
    /// SMSC to gateway (inbound).
    Inbound,
}

impl fmt::Display for Direction {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        };
        f.write_str(name)
    }
}

/// An SMPP command label value.
///
/// Known commands carry their lowercase SMPP name (`bind_transmitter`,
/// `submit_sm`, ...); unknown or vendor ids collapse to `other` so the
/// label set stays bounded (§R4.2).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum Command {
    /// `generic_nack`.
    GenericNack,
    /// `bind_receiver`.
    BindReceiver,
    /// `bind_transmitter`.
    BindTransmitter,
    /// `query_sm`.
    QuerySm,
    /// `submit_sm`.
    SubmitSm,
    /// `deliver_sm`.
    DeliverSm,
    /// `unbind`.
    Unbind,
    /// `replace_sm`.
    ReplaceSm,
    /// `cancel_sm`.
    CancelSm,
    /// `bind_transceiver`.
    BindTransceiver,
    /// `outbind`.
    Outbind,
    /// `enquire_link`.
    EnquireLink,
    /// `submit_multi`.
    SubmitMulti,
    /// `alert_notification`.
    AlertNotification,
    /// `data_sm`.
    DataSm,
    /// `broadcast_sm`.
    BroadcastSm,
    /// `query_broadcast_sm`.
    QueryBroadcastSm,
    /// `cancel_broadcast_sm`.
    CancelBroadcastSm,
    /// A vendor or future command id.
    Other,
}

impl fmt::Display for Command {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::GenericNack => "generic_nack",
            Self::BindReceiver => "bind_receiver",
            Self::BindTransmitter => "bind_transmitter",
            Self::QuerySm => "query_sm",
            Self::SubmitSm => "submit_sm",
            Self::DeliverSm => "deliver_sm",
            Self::Unbind => "unbind",
            Self::ReplaceSm => "replace_sm",
            Self::CancelSm => "cancel_sm",
            Self::BindTransceiver => "bind_transceiver",
            Self::Outbind => "outbind",
            Self::EnquireLink => "enquire_link",
            Self::SubmitMulti => "submit_multi",
            Self::AlertNotification => "alert_notification",
            Self::DataSm => "data_sm",
            Self::BroadcastSm => "broadcast_sm",
            Self::QueryBroadcastSm => "query_broadcast_sm",
            Self::CancelBroadcastSm => "cancel_broadcast_sm",
            Self::Other => "other",
        };
        f.write_str(name)
    }
}

/// Maps a [`KnownCommand`] onto its [`Command`] label value.
#[must_use]
#[inline]
pub const fn command_from_known(command: KnownCommand) -> Command {
    match command {
        KnownCommand::GenericNack => Command::GenericNack,
        KnownCommand::BindReceiver => Command::BindReceiver,
        KnownCommand::BindTransmitter => Command::BindTransmitter,
        KnownCommand::QuerySm => Command::QuerySm,
        KnownCommand::SubmitSm => Command::SubmitSm,
        KnownCommand::DeliverSm => Command::DeliverSm,
        KnownCommand::Unbind => Command::Unbind,
        KnownCommand::ReplaceSm => Command::ReplaceSm,
        KnownCommand::CancelSm => Command::CancelSm,
        KnownCommand::BindTransceiver => Command::BindTransceiver,
        KnownCommand::Outbind => Command::Outbind,
        KnownCommand::EnquireLink => Command::EnquireLink,
        KnownCommand::SubmitMulti => Command::SubmitMulti,
        KnownCommand::AlertNotification => Command::AlertNotification,
        KnownCommand::DataSm => Command::DataSm,
        KnownCommand::BroadcastSm => Command::BroadcastSm,
        KnownCommand::QueryBroadcastSm => Command::QueryBroadcastSm,
        KnownCommand::CancelBroadcastSm => Command::CancelBroadcastSm,
        // `KnownCommand` is `#[non_exhaustive]`; a future command id gets
        // the bounded `other` label value.
        _ => Command::Other,
    }
}

/// Maps a raw wire `command_id` onto its [`Command`] label value; unknown
/// ids collapse to [`Command::Other`].
#[must_use]
#[inline]
pub const fn command_from_raw(raw: u32) -> Command {
    match KnownCommand::from_raw(raw) {
        Some(command) => command_from_known(command),
        None => Command::Other,
    }
}

/// The SMSC submit result (`dsgw_smpp_submit_total`).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum SubmitResult {
    /// `submit_sm_resp` accepted the message.
    Accepted,
    /// `submit_sm_resp` rejected the message.
    Rejected,
    /// The session dropped before a response arrived.
    Unknown,
}

/// The kind of an inbound SMS (`dsgw_sms_inbound_total`).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum SmsKind {
    /// A mobile-originated message.
    Mo,
    /// A delivery receipt.
    Receipt,
    /// A message that did not fit the backlog and was quarantined.
    Quarantine,
}

/// The final state of an outbound SMS (`dsgw_sms_outbound_total`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum FinalState {
    /// The delivery receipt reported `DELIVRD`.
    Delivered,
    /// The delivery receipt reported a failure.
    Failed,
    /// The gateway refused the message.
    Rejected,
    /// The outcome is unknown, nothing is resent.
    Unknown,
    /// No delivery receipt came in time.
    NoReport,
    /// The message waited too long and was never sent.
    Expired,
}

/// A Telegram Bot API method (`dsgw_telegram_requests_total`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum TelegramMethod {
    /// `getMe`.
    GetMe,
    /// `deleteWebhook`.
    DeleteWebhook,
    /// `getUpdates`.
    GetUpdates,
    /// `sendMessage`.
    SendMessage,
    /// `setMessageReaction`.
    SetMessageReaction,
    /// `answerCallbackQuery`.
    AnswerCallbackQuery,
    /// `editMessageReplyMarkup`.
    EditMessageReplyMarkup,
    /// `createForumTopic`.
    CreateForumTopic,
    /// `getChat`.
    GetChat,
    /// `getChatMember`.
    GetChatMember,
    /// `getChatMemberCount`.
    GetChatMemberCount,
    /// `banChatMember`.
    BanChatMember,
    /// `unbanChatMember`.
    UnbanChatMember,
    /// `setMyCommands`.
    SetMyCommands,
    /// Any other method.
    Other,
}

impl fmt::Display for TelegramMethod {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::GetMe => "getMe",
            Self::DeleteWebhook => "deleteWebhook",
            Self::GetUpdates => "getUpdates",
            Self::SendMessage => "sendMessage",
            Self::SetMessageReaction => "setMessageReaction",
            Self::AnswerCallbackQuery => "answerCallbackQuery",
            Self::EditMessageReplyMarkup => "editMessageReplyMarkup",
            Self::CreateForumTopic => "createForumTopic",
            Self::GetChat => "getChat",
            Self::GetChatMember => "getChatMember",
            Self::GetChatMemberCount => "getChatMemberCount",
            Self::BanChatMember => "banChatMember",
            Self::UnbanChatMember => "unbanChatMember",
            Self::SetMyCommands => "setMyCommands",
            Self::Other => "other",
        };
        f.write_str(name)
    }
}

/// The outcome of a Telegram Bot API request.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum TelegramResult {
    /// `ok: true`.
    Ok,
    /// `429 Too Many Requests`.
    RateLimited,
    /// `409 Conflict` (a second `getUpdates` consumer).
    Conflict,
    /// A network or TLS failure.
    Network,
    /// A body that did not decode.
    Decode,
    /// Any other `error_code`.
    ApiError,
}

impl fmt::Display for TelegramResult {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Ok => "ok",
            Self::RateLimited => "rate_limited",
            Self::Conflict => "conflict",
            Self::Network => "network",
            Self::Decode => "decode",
            Self::ApiError => "api_error",
        };
        f.write_str(name)
    }
}

/// A store operation (`dsgw_store_errors_total`).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelValue)]
#[non_exhaustive]
pub enum StoreOp {
    /// The inbound delivery transaction.
    Inbound,
    /// The outbound transition transaction.
    Outbound,
    /// The delivery-receipt transaction.
    Receipt,
    /// The startup scan.
    StartupScan,
    /// The retention sweep.
    Sweep,
}

/// The `direction` and `command` labels of `dsgw_smpp_pdus_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct PduLabels {
    /// The SMPP direction.
    pub direction: Direction,
    /// The SMPP command.
    pub command: Command,
}

impl EncodeLabelSet for PduLabels {
    #[inline]
    fn encode(&self, encoder: &mut LabelSetEncoder<'_>) -> Result<(), fmt::Error> {
        let mut direction_encoder = encoder.encode_label();
        let mut direction_key = direction_encoder.encode_label_key()?;
        EncodeLabelKey::encode(&"direction", &mut direction_key)?;
        let mut direction_value = direction_key.encode_label_value()?;
        write!(direction_value, "{}", self.direction)?;
        direction_value.finish()?;

        let mut command_encoder = encoder.encode_label();
        let mut command_key = command_encoder.encode_label_key()?;
        EncodeLabelKey::encode(&"command", &mut command_key)?;
        let mut command_value = command_key.encode_label_value()?;
        write!(command_value, "{}", self.command)?;
        command_value.finish()?;
        Ok(())
    }
}

/// The `line` and `result` labels of `dsgw_smpp_submit_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct SubmitLabels {
    /// The SMPP line id (validated by config).
    pub line: String,
    /// The submit result.
    pub result: SubmitResult,
}

/// The `line` and `kind` labels of `dsgw_sms_inbound_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct InboundSmsLabels {
    /// The SMPP line id (validated by config).
    pub line: String,
    /// The inbound SMS kind.
    pub kind: SmsKind,
}

/// The `line` and `final_state` labels of `dsgw_sms_outbound_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct OutboundSmsLabels {
    /// The SMPP line id (validated by config).
    pub line: String,
    /// The outbound final state.
    pub final_state: FinalState,
}

/// The `method` and `result` labels of `dsgw_telegram_requests_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct TelegramLabels {
    /// The Bot API method.
    pub method: TelegramMethod,
    /// The request outcome.
    pub result: TelegramResult,
}

impl EncodeLabelSet for TelegramLabels {
    #[inline]
    fn encode(&self, encoder: &mut LabelSetEncoder<'_>) -> Result<(), fmt::Error> {
        let mut method_encoder = encoder.encode_label();
        let mut method_key = method_encoder.encode_label_key()?;
        EncodeLabelKey::encode(&"method", &mut method_key)?;
        let mut method_value = method_key.encode_label_value()?;
        write!(method_value, "{}", self.method)?;
        method_value.finish()?;

        let mut result_encoder = encoder.encode_label();
        let mut result_key = result_encoder.encode_label_key()?;
        EncodeLabelKey::encode(&"result", &mut result_key)?;
        let mut result_value = result_key.encode_label_value()?;
        write!(result_value, "{}", self.result)?;
        result_value.finish()?;
        Ok(())
    }
}

/// The `line` label of `dsgw_smpp_session_state`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct LineLabels {
    /// The SMPP line id (validated by config).
    pub line: String,
}

/// The `endpoint` and `group` labels of `dsgw_tls_kx_completed_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct KxLabels {
    /// The TLS endpoint name (`smpp` or `telegram`).
    pub endpoint: String,
    /// The negotiated key-exchange group label.
    pub group: String,
}

/// The `endpoint` label of `dsgw_tls_pq_fallback_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct EndpointLabels {
    /// The TLS endpoint name (`smpp` or `telegram`).
    pub endpoint: String,
}

/// The `op` label of `dsgw_store_errors_total`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct StoreOpLabels {
    /// The store operation.
    pub op: StoreOp,
}

/// The `version` label of `dsgw_build_info`.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
#[non_exhaustive]
pub struct BuildLabels {
    /// The binary version.
    pub version: String,
}

/// The metrics registry of the gateway (plan §R11.4).
///
/// Every family is a `prometheus_client` metric registered in one
/// [`Registry`]; [`Metrics::encode_text`] renders the text exposition
/// served at `/metrics`. Counters are registered without the `_total`
/// suffix, which the encoder appends.
#[derive(Debug)]
pub struct Metrics {
    /// The registry every family is registered in.
    registry: Registry,
    /// `dsgw_smpp_pdus_total{direction,command}`.
    smpp_pdus: Family<PduLabels, Counter<u64>>,
    /// `dsgw_smpp_session_state{line}`.
    smpp_session_state: Family<LineLabels, Gauge<i64>>,
    /// `dsgw_smpp_submit_total{line,result}`.
    smpp_submit: Family<SubmitLabels, Counter<u64>>,
    /// `dsgw_sms_inbound_total{line,kind}`.
    sms_inbound: Family<InboundSmsLabels, Counter<u64>>,
    /// `dsgw_sms_outbound_total{line,final_state}`.
    sms_outbound: Family<OutboundSmsLabels, Counter<u64>>,
    /// `dsgw_telegram_requests_total{method,result}`.
    telegram_requests: Family<TelegramLabels, Counter<u64>>,
    /// `dsgw_destination_paused{line}`.
    destination_paused: Family<LineLabels, Gauge<i64>>,
    /// `dsgw_inbound_backlog`.
    inbound_backlog: Gauge<i64>,
    /// `dsgw_inbound_backlog_full_total`.
    inbound_backlog_full: Counter<u64>,
    /// `dsgw_dlr_unmatched_total`.
    dlr_unmatched: Counter<u64>,
    /// `dsgw_tls_kx_completed_total{endpoint,group}`.
    tls_kx_completed: Family<KxLabels, Counter<u64>>,
    /// `dsgw_tls_pq_fallback_total{endpoint}`.
    tls_pq_fallback: Family<EndpointLabels, Counter<u64>>,
    /// `dsgw_syslog_dropped_total`.
    syslog_dropped: Counter<u64>,
    /// `dsgw_store_errors_total{op}`.
    store_errors: Family<StoreOpLabels, Counter<u64>>,
    /// The version label of `dsgw_build_info{version}`.
    build_info: BuildLabels,
    /// The syslog sender whose drop counter feeds
    /// `dsgw_syslog_dropped_total`.
    syslog: SyslogSender,
    /// The last `dropped` value taken over by
    /// [`Metrics::sync_syslog_dropped`].
    syslog_synced: Mutex<u64>,
}

/// Registers one counter family and returns its handle.
fn register_counter_family<S>(
    registry: &mut Registry,
    name: &str,
    help: &str,
) -> Family<S, Counter<u64>>
where
    S: Clone + Debug + Eq + Hash + Send + Sync + EncodeLabelSet + 'static,
{
    let family = Family::<S, Counter<u64>>::default();
    registry.register(name, help, family.clone());
    family
}

/// Registers one plain counter and returns its handle.
fn register_counter(registry: &mut Registry, name: &str, help: &str) -> Counter<u64> {
    let counter = Counter::<u64>::default();
    registry.register(name, help, counter.clone());
    counter
}

/// Every §R11.4 family registered in one registry, with the version label
/// of `dsgw_build_info`.
struct Families {
    /// `dsgw_smpp_pdus_total{direction,command}`.
    smpp_pdus: Family<PduLabels, Counter<u64>>,
    /// `dsgw_smpp_session_state{line}`.
    smpp_session_state: Family<LineLabels, Gauge<i64>>,
    /// `dsgw_smpp_submit_total{line,result}`.
    smpp_submit: Family<SubmitLabels, Counter<u64>>,
    /// `dsgw_sms_inbound_total{line,kind}`.
    sms_inbound: Family<InboundSmsLabels, Counter<u64>>,
    /// `dsgw_sms_outbound_total{line,final_state}`.
    sms_outbound: Family<OutboundSmsLabels, Counter<u64>>,
    /// `dsgw_telegram_requests_total{method,result}`.
    telegram_requests: Family<TelegramLabels, Counter<u64>>,
    /// `dsgw_destination_paused{line}`.
    destination_paused: Family<LineLabels, Gauge<i64>>,
    /// `dsgw_inbound_backlog`.
    inbound_backlog: Gauge<i64>,
    /// `dsgw_inbound_backlog_full_total`.
    inbound_backlog_full: Counter<u64>,
    /// `dsgw_dlr_unmatched_total`.
    dlr_unmatched: Counter<u64>,
    /// `dsgw_tls_kx_completed_total{endpoint,group}`.
    tls_kx_completed: Family<KxLabels, Counter<u64>>,
    /// `dsgw_tls_pq_fallback_total{endpoint}`.
    tls_pq_fallback: Family<EndpointLabels, Counter<u64>>,
    /// `dsgw_syslog_dropped_total`.
    syslog_dropped: Counter<u64>,
    /// `dsgw_store_errors_total{op}`.
    store_errors: Family<StoreOpLabels, Counter<u64>>,
}

/// Registers every §R11.4 metric family in `registry` and returns the
/// handles; `dsgw_build` (exposed as `dsgw_build_info`) is registered
/// separately by the caller.
fn register_families(registry: &mut Registry) -> Families {
    let smpp_pdus = register_counter_family(
        registry,
        "dsgw_smpp_pdus",
        "SMPP PDUs exchanged, by direction and command",
    );
    let smpp_session_state = register_gauge_family(
        registry,
        "dsgw_smpp_session_state",
        "SMPP session state per line",
    );
    let smpp_submit = register_counter_family(
        registry,
        "dsgw_smpp_submit",
        "SMPP submit_sm results, by line",
    );
    let sms_inbound =
        register_counter_family(registry, "dsgw_sms_inbound", "Inbound SMS by kind, by line");
    let sms_outbound = register_counter_family(
        registry,
        "dsgw_sms_outbound",
        "Outbound SMS final states, by line",
    );
    let telegram_requests = register_counter_family(
        registry,
        "dsgw_telegram_requests",
        "Telegram Bot API requests, by method and result",
    );
    let destination_paused = register_gauge_family(
        registry,
        "dsgw_destination_paused",
        "Destinations currently paused, by line",
    );
    let inbound_backlog = Gauge::<i64>::default();
    registry.register(
        "dsgw_inbound_backlog",
        "Current inbound backlog depth",
        inbound_backlog.clone(),
    );
    let inbound_backlog_full = register_counter(
        registry,
        "dsgw_inbound_backlog_full",
        "Inbound deliveries dropped because the backlog is full",
    );
    let dlr_unmatched = register_counter(
        registry,
        "dsgw_dlr_unmatched",
        "Delivery receipts expired without a matching message",
    );
    let tls_kx_completed = register_counter_family(
        registry,
        "dsgw_tls_kx_completed",
        "Completed TLS key exchanges, by endpoint and negotiated group",
    );
    let tls_pq_fallback = register_counter_family(
        registry,
        "dsgw_tls_pq_fallback",
        "Fallbacks to the classical-only TLS policy, by endpoint",
    );
    let syslog_dropped = register_counter(
        registry,
        "dsgw_syslog_dropped",
        "Syslog messages dropped because the sender channel is full",
    );
    let store_errors =
        register_counter_family(registry, "dsgw_store_errors", "Store errors, by operation");
    Families {
        smpp_pdus,
        smpp_session_state,
        smpp_submit,
        sms_inbound,
        sms_outbound,
        telegram_requests,
        destination_paused,
        inbound_backlog,
        inbound_backlog_full,
        dlr_unmatched,
        tls_kx_completed,
        tls_pq_fallback,
        syslog_dropped,
        store_errors,
    }
}

/// Registers one gauge family and returns its handle.
fn register_gauge_family<S>(
    registry: &mut Registry,
    name: &str,
    help: &str,
) -> Family<S, Gauge<i64>>
where
    S: Clone + Debug + Eq + Hash + Send + Sync + EncodeLabelSet + 'static,
{
    let family = Family::<S, Gauge<i64>>::default();
    registry.register(name, help, family.clone());
    family
}

impl Metrics {
    /// Builds the registry with every §R11.4 family registered.
    ///
    /// The syslog sink is started with the `udp` transport and the default
    /// capacity; the binary (todo 24) re-creates it from config and mirrors
    /// its drop counter via [`Metrics::sync_syslog_dropped`]. Use
    /// [`Metrics::with_syslog`] to inject a sender.
    #[must_use]
    #[inline]
    pub fn new(version: &str) -> Self {
        Self::with_syslog(version, SyslogSender::new())
    }

    /// Builds the registry with every §R11.4 family registered and the
    /// given syslog sender; its drop counter feeds
    /// `dsgw_syslog_dropped_total` via [`Metrics::sync_syslog_dropped`].
    #[must_use]
    #[inline]
    pub fn with_syslog(version: &str, syslog: SyslogSender) -> Self {
        let mut registry = Registry::default();
        let families = register_families(&mut registry);
        let build_info = BuildLabels {
            version: version.to_owned(),
        };
        // The exposition adds the suffix: the name on the wire is
        // `dsgw_build_info`.
        registry.register(
            "dsgw_build",
            "Build information",
            Info::new(build_info.clone()),
        );
        Self {
            registry,
            smpp_pdus: families.smpp_pdus,
            smpp_session_state: families.smpp_session_state,
            smpp_submit: families.smpp_submit,
            sms_inbound: families.sms_inbound,
            sms_outbound: families.sms_outbound,
            telegram_requests: families.telegram_requests,
            destination_paused: families.destination_paused,
            inbound_backlog: families.inbound_backlog,
            inbound_backlog_full: families.inbound_backlog_full,
            dlr_unmatched: families.dlr_unmatched,
            tls_kx_completed: families.tls_kx_completed,
            tls_pq_fallback: families.tls_pq_fallback,
            syslog_dropped: families.syslog_dropped,
            store_errors: families.store_errors,
            build_info,
            syslog,
            syslog_synced: Mutex::new(0),
        }
    }

    /// The syslog sender whose drop counter feeds
    /// `dsgw_syslog_dropped_total`.
    #[must_use]
    #[inline]
    pub const fn syslog(&self) -> &SyslogSender {
        &self.syslog
    }

    /// The version label of `dsgw_build_info{version}`.
    #[must_use]
    #[inline]
    pub fn build_version(&self) -> &str {
        &self.build_info.version
    }

    /// Renders the Prometheus text exposition of the whole registry.
    ///
    /// # Errors
    ///
    /// [`core::fmt::Error`] only when the writer fails; [`String`] never
    /// does, so the error is mapped to [`ObserveError::Encode`].
    #[inline]
    pub fn encode_text(&self) -> Result<String, ObserveError> {
        self.sync_syslog_dropped();
        let mut out = String::new();
        text::encode(&mut out, &self.registry).map_err(|source| ObserveError::Encode { source })?;
        Ok(out)
    }

    /// Increments `dsgw_smpp_pdus_total` for one PDU.
    #[inline]
    pub fn record_pdu(&self, direction: Direction, command: Command) {
        let counter = self
            .smpp_pdus
            .get_or_create(&PduLabels { direction, command });
        let _: u64 = counter.inc();
    }

    /// Sets `dsgw_smpp_session_state` for one line.
    #[inline]
    pub fn set_session_state(&self, line: &str, state: i64) {
        let gauge = self.smpp_session_state.get_or_create(&LineLabels {
            line: line.to_owned(),
        });
        let _: i64 = gauge.set(state);
    }

    /// Increments `dsgw_smpp_submit_total` for one submit result.
    #[inline]
    pub fn record_submit(&self, line: &str, result: SubmitResult) {
        let counter = self.smpp_submit.get_or_create(&SubmitLabels {
            line: line.to_owned(),
            result,
        });
        let _: u64 = counter.inc();
    }

    /// Increments `dsgw_sms_inbound_total` for one inbound SMS.
    #[inline]
    pub fn record_inbound_sms(&self, line: &str, kind: SmsKind) {
        let counter = self.sms_inbound.get_or_create(&InboundSmsLabels {
            line: line.to_owned(),
            kind,
        });
        let _: u64 = counter.inc();
    }

    /// Increments `dsgw_sms_outbound_total` for one outbound final state.
    #[inline]
    pub fn record_outbound_sms(&self, line: &str, final_state: FinalState) {
        let counter = self.sms_outbound.get_or_create(&OutboundSmsLabels {
            line: line.to_owned(),
            final_state,
        });
        let _: u64 = counter.inc();
    }

    /// Increments `dsgw_sms_outbound_total` by `count` for one outbound
    /// final state (the `ExpireNoReport` bulk path, §R7.1).
    #[inline]
    pub fn add_outbound_sms(&self, line: &str, final_state: FinalState, count: u64) {
        let counter = self.sms_outbound.get_or_create(&OutboundSmsLabels {
            line: line.to_owned(),
            final_state,
        });
        let _: u64 = counter.inc_by(count);
    }

    /// Increments `dsgw_telegram_requests_total` for one Bot API request.
    #[inline]
    pub fn record_telegram_request(&self, method: TelegramMethod, result: TelegramResult) {
        let counter = self
            .telegram_requests
            .get_or_create(&TelegramLabels { method, result });
        let _: u64 = counter.inc();
    }

    /// Sets `dsgw_destination_paused` for one line.
    #[inline]
    pub fn set_destination_paused(&self, line: &str, paused: i64) {
        let gauge = self.destination_paused.get_or_create(&LineLabels {
            line: line.to_owned(),
        });
        let _: i64 = gauge.set(paused);
    }

    /// Sets `dsgw_inbound_backlog` to the current backlog depth.
    #[inline]
    pub fn set_inbound_backlog(&self, depth: i64) {
        let _: i64 = self.inbound_backlog.set(depth);
    }

    /// Increments `dsgw_inbound_backlog_full_total`.
    #[inline]
    pub fn record_backlog_full(&self) {
        let _: u64 = self.inbound_backlog_full.inc();
    }

    /// Increments `dsgw_dlr_unmatched_total` by `count`.
    #[inline]
    pub fn record_dlr_unmatched(&self, count: u64) {
        let _incremented: u64 = self.dlr_unmatched.inc_by(count);
    }

    /// Increments `dsgw_tls_kx_completed_total` for one endpoint.
    #[inline]
    pub fn record_kx_completed(&self, endpoint: &str, group: &str) {
        let counter = self.tls_kx_completed.get_or_create(&KxLabels {
            endpoint: endpoint.to_owned(),
            group: group.to_owned(),
        });
        let _: u64 = counter.inc();
    }

    /// Increments `dsgw_tls_pq_fallback_total` for one endpoint.
    #[inline]
    pub fn record_pq_fallback(&self, endpoint: &str) {
        let counter = self.tls_pq_fallback.get_or_create(&EndpointLabels {
            endpoint: endpoint.to_owned(),
        });
        let _: u64 = counter.inc();
    }

    /// Mirrors the [`SyslogSender`] drop counter into
    /// `dsgw_syslog_dropped_total` (call after the sender has run).
    ///
    /// The last value taken over is kept in `syslog_synced`, so two
    /// concurrent requests never count the same drop twice.
    #[inline]
    pub fn sync_syslog_dropped(&self) {
        let dropped: u64 = self.syslog.dropped();
        if let Ok(mut synced) = self.syslog_synced.lock() {
            let delta: u64 = dropped.saturating_sub(*synced);
            let _: u64 = self.syslog_dropped.inc_by(delta);
            *synced = dropped;
        }
    }

    /// Increments `dsgw_store_errors_total` for one operation.
    #[inline]
    pub fn record_store_error(&self, op: StoreOp) {
        let counter = self.store_errors.get_or_create(&StoreOpLabels { op });
        let _: u64 = counter.inc();
    }
}

impl dsgw_tls::KxObserver for Metrics {
    #[inline]
    fn completed(&self, endpoint: &str, group: NamedGroup) {
        self.record_kx_completed(endpoint, group.as_str().unwrap_or("unknown"));
    }
}
