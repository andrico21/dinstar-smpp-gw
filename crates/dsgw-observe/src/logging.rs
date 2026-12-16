//! Logging initialisation: stdout JSON/text, reloadable filter, RFC 5424
//! syslog sink (plan §R11.1-§R11.2).
//!
//! [`init_logging`] installs the global tracing registry with a reloadable
//! [`EnvFilter`] (SIGHUP re-reads the filter without a restart) plus the
//! stdout layer (`json` or `text`), and optionally the syslog sink. The
//! returned [`LogHandle`] carries the reload handle and the syslog drop
//! counter.
//!
//! The syslog layer maps every event to an RFC 5424 line via
//! [`crate::syslog::format_rfc5424`] and pushes it into the [`SyslogSender`]
//! channel; a full channel drops the message and increments
//! `dsgw_syslog_dropped_total` - a logging call never blocks.

use core::{
    fmt::Debug,
    sync::atomic::{AtomicU64, Ordering},
};
use std::{io, process, sync::Mutex};

use jiff::Timestamp;
use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    subscriber::Interest,
};
use tracing_subscriber::{
    EnvFilter, Layer, fmt as subscriber_fmt,
    layer::{Context, Layered, SubscriberExt as _},
    registry::Registry,
    reload,
    util::SubscriberInitExt as _,
};

use crate::{
    error::{FilterReloadHandle, ObserveError},
    syslog::{
        DEFAULT_MAX_MESSAGE_LEN, EventField, EventFields, Facility, Severity, SyslogConfig,
        SyslogSender, SyslogTransport, format_rfc5424, msgid_from_target, octet_counting_frame,
        truncate_udp,
    },
};

/// The stdout log format (plan §R11.1, `logging.format`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LogFormat {
    /// tracing-subscriber JSON: RFC 3339 UTC timestamp, level, target,
    /// fields, current span (the default).
    Json,
    /// Compact text, no ANSI.
    Text,
}

/// The PII mode (plan §R11.3, `logging.pii`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PiiMode {
    /// `+`, the first digit, `*` per remaining digit except the last two,
    /// then the last two (the default).
    Masked,
    /// `h:` plus the first 8 hex chars of the blind index.
    Hashed,
}

/// The `[logging]` configuration (plan §R12).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LoggingConfig {
    /// The stdout format.
    pub format: LogFormat,
    /// The `EnvFilter` filter string (default `"info"`).
    pub filter: String,
    /// The PII mode.
    pub pii: PiiMode,
    /// The syslog sink settings, `None` when the sink is off (the default).
    pub syslog: Option<SyslogConfig>,
}

impl Default for LoggingConfig {
    #[inline]
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            filter: "info".into(),
            pii: PiiMode::Masked,
            syslog: None,
        }
    }
}

/// The handle returned by [`init_logging`].
///
/// Carries the reload handle (SIGHUP re-reads the filter) and the syslog drop
/// counter.
#[derive(Debug)]
pub struct LogHandle {
    /// The reload handle of the global `EnvFilter`.
    reload_handle: FilterReloadHandle,
    /// The syslog drop counter (`dsgw_syslog_dropped_total`).
    syslog_dropped: AtomicU64,
}

impl LogHandle {
    /// Re-reads the filter from `filter` (SIGHUP, plan §R11.1).
    ///
    /// # Errors
    ///
    /// [`ObserveError::Filter`] when `filter` is not valid `EnvFilter`
    /// syntax; [`ObserveError::Reload`] when the reload fails.
    #[inline]
    pub fn reload_filter(&self, filter: &str) -> Result<(), ObserveError> {
        let new_filter: EnvFilter =
            EnvFilter::try_new(filter).map_err(|source| ObserveError::filter(filter, source))?;
        self.reload_handle
            .reload(new_filter)
            .map_err(|source| ObserveError::reload(filter, source))
    }

    /// The number of syslog messages dropped because the channel was full.
    #[must_use]
    #[inline]
    pub fn syslog_dropped(&self) -> u64 {
        self.syslog_dropped.load(Ordering::Relaxed)
    }
}

/// Installs the global logging registry.
///
/// # Errors
///
/// [`ObserveError::Filter`] when the filter string is invalid;
/// [`ObserveError::RegistryInstalled`] when the registry is already installed.
#[inline]
pub fn init_logging(
    config: &LoggingConfig,
    syslog: Option<SyslogSender>,
) -> Result<LogHandle, ObserveError> {
    let filter: EnvFilter = EnvFilter::try_new(&config.filter)
        .map_err(|source| ObserveError::filter(&config.filter, source))?;
    let (reload_filter, reload_handle) = reload::Layer::new(filter);

    let stdout_layer: Box<dyn Layer<Registry> + Send + Sync> = match config.format {
        LogFormat::Json => Box::new(
            subscriber_fmt::layer()
                .with_writer(Mutex::new(io::stdout()))
                .json()
                .with_filter(reload_filter),
        ),
        LogFormat::Text => Box::new(
            subscriber_fmt::layer()
                .with_writer(Mutex::new(io::stdout()))
                .with_ansi(false)
                .compact()
                .with_filter(reload_filter),
        ),
    };

    let base_registry: Layered<Box<dyn Layer<Registry> + Send + Sync>, Registry> =
        Registry::default().with(stdout_layer);

    let syslog_layer: SyslogLayer =
        SyslogLayer::new(syslog.unwrap_or_default(), config.syslog.as_ref());
    let registry: Layered<SyslogLayer, Layered<Box<dyn Layer<Registry> + Send + Sync>, Registry>> =
        base_registry.with(syslog_layer);

    registry
        .try_init()
        .map_err(ObserveError::registry_installed)?;

    Ok(LogHandle {
        reload_handle,
        syslog_dropped: AtomicU64::new(0_u64),
    })
}

/// A tracing layer that forwards events to the syslog sender.
///
/// Maps every event to an RFC 5424 line and pushes the framed bytes into the
/// [`SyslogSender`] channel; a full channel drops the message and increments
/// the drop counter - a logging call never blocks.
struct SyslogLayer {
    /// The syslog sender (cloned into every logging call site).
    sender: SyslogSender,
    /// The syslog facility of every rendered line.
    facility: Facility,
    /// The hostname reported in the RFC 5424 header.
    hostname: String,
    /// The UDP datagram size limit.
    max_message_len: usize,
    /// The transport the frames are written over.
    transport: SyslogTransport,
    /// The drop counter of this layer.
    dropped: AtomicU64,
}

impl SyslogLayer {
    /// Builds the layer from `sender` and the optional `[logging.syslog]`
    /// config (defaults: `daemon`, `-`, 2048, UDP).
    fn new(sender: SyslogSender, config: Option<&SyslogConfig>) -> Self {
        let (facility, hostname, max_message_len, transport) = config.map_or_else(
            || {
                (
                    Facility::Daemon,
                    "-".to_owned(),
                    DEFAULT_MAX_MESSAGE_LEN,
                    SyslogTransport::Udp,
                )
            },
            |syslog_config| {
                (
                    syslog_config.facility,
                    syslog_config
                        .hostname
                        .clone()
                        .unwrap_or_else(|| "-".to_owned()),
                    syslog_config.max_message_len,
                    syslog_config.transport,
                )
            },
        );
        Self {
            sender,
            facility,
            hostname,
            max_message_len,
            transport,
            dropped: AtomicU64::new(0_u64),
        }
    }
}

impl<S: Subscriber> Layer<S> for SyslogLayer {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let severity = severity_from_level(*metadata.level());
        let msgid = msgid_from_target(metadata.target());
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let message: String = visitor.message.unwrap_or_default();
        let fields = [EventField {
            key: "line",
            value: &msgid,
        }];
        let event_fields = EventFields {
            target: metadata.target(),
            pid: &process::id().to_string(),
            fields: &fields,
        };
        let line = format_rfc5424(
            &event_fields,
            Timestamp::now(),
            severity,
            self.facility,
            &self.hostname,
            &message,
        );
        let frame = match self.transport {
            SyslogTransport::Udp => truncate_udp(&line, self.max_message_len),
            SyslogTransport::Tcp | SyslogTransport::Tls => octet_counting_frame(&line),
        };
        // Never block a logging call: try_send, drop and count when full.
        if !self.sender.try_send(frame) {
            let _: u64 = self.dropped.fetch_add(1_u64, Ordering::Relaxed);
        }
    }
}

/// Extracts the `message` field of an event for the syslog `MSG`.
#[derive(Default)]
struct MessageVisitor {
    /// The extracted `message` field, when the event carried one.
    message: Option<String>,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }
}

/// Maps a tracing level to the RFC 5424 severity (plan §R11.2).
const fn severity_from_level(level: Level) -> Severity {
    match level {
        Level::ERROR => Severity::Error,
        Level::WARN => Severity::Warn,
        Level::INFO => Severity::Info,
        Level::DEBUG | Level::TRACE => Severity::Debug,
    }
}
