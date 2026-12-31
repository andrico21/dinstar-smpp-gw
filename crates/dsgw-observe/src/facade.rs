//! The public facade of the observability crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    error::ObserveError,
    logging::{
        LogFormat, LogHandle, LoggingConfig, PiiMode, build_logging, hides_target, init_logging,
    },
    metrics::{
        BuildLabels, Command, Direction, EndpointLabels, FinalState, InboundSmsLabels, KxLabels,
        LineLabels, Metrics, OutboundSmsLabels, PduLabels, SmsKind, StoreOp, StoreOpLabels,
        SubmitLabels, SubmitResult, TelegramLabels, TelegramMethod, TelegramResult,
        command_from_known, command_from_raw,
    },
    pii::{MaskedNumber, NumberHasher, set_number_hasher, set_pii_mode},
    syslog::{
        APP_NAME, DEFAULT_MAX_MESSAGE_LEN, DEFAULT_SYSLOG_CHANNEL_CAPACITY, EventField,
        EventFields, Facility, MAX_MSGID_LEN, RFC5424_BOM, Severity, SyslogConfig, SyslogSender,
        SyslogTransport, format_rfc5424, msgid_from_target, next_backoff, octet_counting_frame,
        run_syslog_sender, truncate_udp,
    },
};
