//! Logging initialisation: stdout JSON/text, reloadable filter, RFC 5424
//! syslog sink (plan §R11.1-§R11.2).
//!
//! [`build_logging`] builds the tracing registry: a reloadable [`EnvFilter`]
//! layer (SIGHUP re-reads the filter without a restart), the stdout layer
//! (`json` or `text`), and optionally the syslog sink. The filter is a layer
//! of the registry itself, so it decides for every sink alike.
//! [`init_logging`] installs the result as the global registry. The returned
//! [`LogHandle`] carries the reload handle and the syslog drop counter.
//!
//! The syslog layer maps every event to an RFC 5424 line via
//! [`crate::syslog::format_rfc5424`] and pushes it into the [`SyslogSender`]
//! channel; a full channel drops the message and increments
//! `dsgw_syslog_dropped_total` - a logging call never blocks.

use core::fmt::Debug;
use std::{io, process, sync::Mutex};

use jiff::Timestamp;
use tracing::{
    Event, Level, Metadata, Subscriber,
    callsite::{DefaultCallsite, Identifier},
    field::{Field, FieldSet, Visit},
    metadata::Kind,
    subscriber::Interest,
};
use tracing_subscriber::{
    EnvFilter, Layer, fmt as subscriber_fmt,
    fmt::MakeWriter,
    layer::{Context, Layered, SubscriberExt as _},
    registry::Registry,
    reload,
    util::SubscriberInitExt as _,
};

use crate::{
    error::{FilterReloadHandle, ObserveError},
    syslog::{
        DEFAULT_MAX_MESSAGE_LEN, EventField, EventFields, Facility, Severity, SyslogConfig,
        SyslogSender, SyslogTransport, format_rfc5424, truncate_udp,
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

/// The handle returned by [`init_logging`] and [`build_logging`].
///
/// Carries the reload handle (SIGHUP re-reads the filter) and the syslog drop
/// counter.
#[derive(Debug)]
pub struct LogHandle {
    /// The reload handle of the global `EnvFilter`.
    reload_handle: FilterReloadHandle,
    /// The syslog sender (a clone of the one the layer holds), when the sink
    /// is on.
    syslog: Option<SyslogSender>,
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
        self.syslog.as_ref().map_or(0_u64, SyslogSender::dropped)
    }
}

/// The stdout layer type: a boxed fmt layer over the reload-filtered
/// registry (the reload filter is a layer of the registry, not of this layer).
type StdoutLayer =
    Box<dyn Layer<Layered<reload::Layer<EnvFilter, Registry>, Registry>> + Send + Sync>;

/// The registry with the reload filter and the stdout layer installed.
type FilteredRegistry = Layered<reload::Layer<EnvFilter, Registry>, Registry>;

/// The registry with the reload filter, the stdout layer and the optional
/// syslog layer installed.
type FullRegistry = Layered<Option<SyslogLayer>, Layered<StdoutLayer, FilteredRegistry>>;

/// Builds the logging registry and returns its dispatch plus the handle.
///
/// The registry is `Registry::default().with(reload_filter).with(stdout_layer)
/// .with(syslog_layer)`: the reloadable filter is a layer of the registry
/// itself, so it decides for stdout and syslog alike. `syslog` is `None` when
/// the sink is off (no syslog layer at all).
///
/// # Errors
///
/// [`ObserveError::Filter`] when the filter string is invalid.
#[inline]
pub fn build_logging<W>(
    config: &LoggingConfig,
    syslog: Option<SyslogSender>,
    writer: W,
) -> Result<(tracing::Dispatch, LogHandle), ObserveError>
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let filter: EnvFilter = EnvFilter::try_new(&config.filter)
        .map_err(|source| ObserveError::filter(&config.filter, source))?;
    let (reload_filter, reload_handle) = reload::Layer::new(filter);

    let stdout_layer: StdoutLayer = match config.format {
        LogFormat::Json => Box::new(subscriber_fmt::layer().with_writer(writer).json()),
        LogFormat::Text => Box::new(
            subscriber_fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .compact(),
        ),
    };

    let filtered_registry: FilteredRegistry = Registry::default().with(reload_filter);

    let with_stdout: Layered<StdoutLayer, FilteredRegistry> = filtered_registry.with(stdout_layer);

    let syslog_layer: Option<SyslogLayer> = syslog
        .clone()
        .map(|sender| SyslogLayer::new(sender, config.syslog.as_ref()));

    let registry: FullRegistry = with_stdout.with(syslog_layer);

    let dispatch: tracing::Dispatch = tracing::Dispatch::new(registry);

    let handle = LogHandle {
        reload_handle,
        syslog,
    };

    Ok((dispatch, handle))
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
    let (dispatch, handle) = build_logging(config, syslog, Mutex::new(io::stdout()))?;
    dispatch
        .try_init()
        .map_err(ObserveError::registry_installed)?;
    Ok(handle)
}

/// A tracing layer that forwards events to the syslog sender.
///
/// Maps every event to an RFC 5424 line and pushes it into the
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
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let message = flatten_newlines(visitor.message.as_deref().unwrap_or(""));
        let flattened_fields: Vec<(String, String)> = visitor
            .fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), flatten_newlines(value)))
            .collect();
        let fields: Vec<EventField<'_>> = flattened_fields
            .iter()
            .map(|(name, value)| EventField { key: name, value })
            .collect();
        let pid = process::id().to_string();
        let event_fields = EventFields {
            target: metadata.target(),
            pid: &pid,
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
        // TCP and TLS: the bare line, `forward` adds the octet count.
        // UDP: truncate to the datagram limit.
        let frame = match self.transport {
            SyslogTransport::Udp => truncate_udp(&line, self.max_message_len),
            SyslogTransport::Tcp | SyslogTransport::Tls => line,
        };
        // Never block a logging call: try_send, drop and count when full.
        if !self.sender.try_send(frame) {
            self.sender.increment_dropped();
        }
    }
}

/// Extracts the `message` field and every other field of an event, in the
/// order of the event, for the syslog `MSG`.
#[derive(Default)]
struct MessageVisitor {
    /// The extracted `message` field, when the event carried one.
    message: Option<String>,
    /// The other fields as `(name, value)` pairs, in the order of the event.
    fields: Vec<(&'static str, String)>,
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push((field.name(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push((field.name(), format!("{value:?}")));
        }
    }
}

/// Replaces `'\n'` and `'\r'` by a space, so one event is one line.
fn flatten_newlines(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '\n' | '\r' => ' ',
            other => other,
        })
        .collect()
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

/// Whether `filter` would hide an INFO event of `target` (plan §R11.6).
///
/// Builds the registry through [`build_logging`] into a sink writer (no
/// syslog sink) and asks the dispatch whether an INFO event of `target` is
/// enabled: the reloadable `EnvFilter` decides, so the answer is exactly
/// what the running registry would do.
#[must_use]
#[inline]
pub fn hides_target(filter: &str, target: &'static str) -> bool {
    let config = LoggingConfig {
        filter: filter.to_owned(),
        ..LoggingConfig::default()
    };
    let built = build_logging(&config, None, SinkWriter);
    let Ok((dispatch, _handle)) = built else {
        return true;
    };
    let meta = Metadata::new(
        "audit visibility probe",
        target,
        Level::INFO,
        None,
        None,
        None,
        FieldSet::new(&[], Identifier(&PROBE_CALLSITE)),
        Kind::EVENT,
    );
    !dispatch.enabled(&meta)
}

/// The dummy callsite the probe `FieldSet` points at; its identity never
/// matters, only that the `FieldSet` has a valid one.
static PROBE_CALLSITE: DefaultCallsite = DefaultCallsite::new(&Metadata::new(
    "audit visibility probe",
    "",
    Level::INFO,
    None,
    None,
    None,
    FieldSet::new(&[], Identifier(&PROBE_CALLSITE)),
    Kind::EVENT,
));

/// A [`MakeWriter`] that discards every byte written through it.
#[derive(Clone, Default)]
struct SinkWriter;

impl io::Write for SinkWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for SinkWriter {
    type Writer = Self;

    #[inline]
    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}
