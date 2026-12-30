//! The public facade of the core crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    audit::{
        AUDIT_TARGET, SubmitOutcome, audit_send_attempt, audit_send_denied, audit_submit_result,
    },
    authz::{Authorized, CountersView, authorize_outbound, denial_message},
    config::{
        BindMode, CapTimeZone, Config, ConfigViolation, CryptoConfig, Dc0Alphabet,
        DestinationConfig, DigitString, DurationStr, GatewayConfig, GatewayTlsConfig,
        GatewayTransport, HealthConfig, InboundLineResolution, InstanceConfig, InterfaceVersion,
        LandlockMode, LimitsConfig, LineConfig, LineId, LogFormat, LoggingConfig, LongMessageMode,
        PiiMode, PortIndex, RetentionConfig, RetentionHistoryConfig, RootsMode, SyslogConfig,
        SyslogFacility, SyslogTlsConfig, SyslogTransport, TelegramConfig, TelegramUserConfig,
        TgUserId, ValidConfig, api_base_url_is_https, dest_prefix_valid, forbidden_keys_in,
        is_forbidden_key, listen_port, validate,
    },
    dlr::{DlrError, DlrProcessor},
    guard::{Guard, GuardError},
    inbound::{
        Decoded, DeliveryWorker, InboundError, InboundPipeline, QuarantineReason, Routing,
        StorePort, TimeSource, backoff_duration, decode_user_data, quarantine_notice,
        reassembly_timeout_ticker, reassembly_timeout_ticker_with, resolve_line, route_inbound,
    },
    messenger::{Messenger, Reaction, RetryButton, TopicId},
    metered::MeteredStore,
    model::{
        AckHandle, ChatMode, Conversation, DeliverError, DeliveryIds, Destination, DestinationKey,
        InboundRender, Line, ModelError, MsisdnE164, OutboundSms, RawDeliver, SubmitError,
        SubmitReceipt, TelegramUser, TransportEvent, TransportState,
    },
    outbound::{
        OutboundError, OutboundPipeline, destination_address, outbound_concat,
        outbound_data_coding, outbound_encoding,
    },
    paused::PausedDestinations,
    resolve::{ConversationRef, Denial, MessageContext, ResolvedTarget, resolve_target},
    retention::{RetentionSweeper, SWEEP_INTERVAL, history_rules, sweep_policy},
    telegram_ui::{
        CallbackAnswer, IngestLinks, LineStatus, OutboxSender, Processed, TelegramMessenger,
        UpdateIngest, deliver_error,
    },
    transport::{DeviceTransport, Shared, SharedFlag},
    transport_smpp::{SmppTransport, ack_status, map_session_state, session_state_name},
    wake::DlrWake,
};
