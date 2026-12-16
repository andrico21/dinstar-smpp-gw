//! The public facade of the observability crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    error::ObserveError,
    logging::{LogFormat, LogHandle, LoggingConfig, PiiMode, init_logging},
    pii::MaskedNumber,
    syslog::{
        APP_NAME, DEFAULT_MAX_MESSAGE_LEN, DEFAULT_SYSLOG_CHANNEL_CAPACITY, EventField,
        EventFields, Facility, MAX_MSGID_LEN, RFC5424_BOM, Severity, SyslogConfig, SyslogSender,
        SyslogTransport, format_rfc5424, msgid_from_target, octet_counting_frame,
        run_syslog_sender, truncate_udp,
    },
};
