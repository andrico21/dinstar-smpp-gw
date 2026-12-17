//! The public facade of the core crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    audit::{
        AUDIT_TARGET, SubmitOutcome, audit_send_attempt, audit_send_denied, audit_submit_result,
    },
    authz::{Authorized, CountersView, authorize_outbound, denial_message},
    config::{
        BindMode, Config, ConfigViolation, CryptoConfig, Dc0Alphabet, DestinationConfig,
        DigitString, DurationStr, GatewayConfig, GatewayTlsConfig, GatewayTransport, HealthConfig,
        InboundLineResolution, InstanceConfig, InterfaceVersion, LandlockMode, LimitsConfig,
        LineConfig, LineId, LogFormat, LoggingConfig, LongMessageMode, PiiMode, PortIndex,
        RetentionConfig, RetentionHistoryConfig, RootsMode, SyslogConfig, SyslogFacility,
        SyslogTlsConfig, SyslogTransport, TelegramConfig, TelegramUserConfig, TgUserId,
        ValidConfig, api_base_url_is_https, dest_prefix_valid, forbidden_keys_in, is_forbidden_key,
        listen_port, validate,
    },
    inbound::{QuarantineReason, Routing, route_inbound},
    messenger::{Messenger, Reaction, RetryButton, TopicId},
    model::{
        AckHandle, ChatMode, Conversation, DeliverError, DeliveryIds, Destination, DestinationKey,
        InboundRender, Line, ModelError, MsisdnE164, OutboundSms, RawDeliver, SubmitError,
        SubmitReceipt, TelegramUser, TransportEvent, TransportState,
    },
    paused::PausedDestinations,
    resolve::{ConversationRef, Denial, MessageContext, ResolvedTarget, resolve_target},
    transport::{DeviceTransport, Shared, SharedFlag},
    transport_smpp::{ack_status, session_state_name},
    wake::DlrWake,
};
