//! The RFC 5424 syslog sink (plan §R11.2).
//!
//! [`format_rfc5424`] is pure and golden-tested: it renders
//! `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - BOM MSG` with a
//! RFC 3339 UTC timestamp (microseconds), `APP-NAME` `dinstar-smpp-gw`,
//! `MSGID` = the event target with `::` replaced by `.` cut to 32 chars, and
//! `MSG` = the message plus ` key=value` pairs (logfmt; values quoted when
//! they contain a space, quotes escaped). No structured data.
//!
//! [`SyslogSender`] is a bounded channel plus an async task
//! ([`run_syslog_sender`]) with reconnect backoff 1s..60s and a drop counter
//! (`dsgw_syslog_dropped_total`). When the channel is full the message is
//! dropped and the counter incremented; a logging call never blocks.

extern crate alloc;

use alloc::sync::Arc;
use core::{net::SocketAddr, sync::atomic::Ordering, time::Duration};
use std::{
    io::{Error as IoError, ErrorKind as IoErrorKind},
    sync::{Mutex, PoisonError},
};

use jiff::Timestamp;
use portable_atomic::AtomicU64;
use rustls_pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpStream, UdpSocket, lookup_host},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::client::{TlsConnector, TlsStream as ClientTlsStream};
use tokio_util::sync::CancellationToken;

/// The syslog transport (plan §R11.2, `logging.syslog.transport`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SyslogTransport {
    /// UDP (RFC 5426): one datagram per message.
    Udp,
    /// TCP (RFC 6587): octet counting.
    Tcp,
    /// TLS (RFC 5425): octet counting over TLS via `dsgw-tls`.
    Tls,
}

/// The `[logging.syslog]` configuration (plan §R12).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SyslogConfig {
    /// The transport.
    pub transport: SyslogTransport,
    /// The peer address (`host:port`).
    pub address: String,
    /// The name the TLS certificate is checked against; `None` falls back to
    /// the host part of `address`.
    pub server_name: Option<String>,
    /// The syslog facility (default `daemon` = 3).
    pub facility: Facility,
    /// The hostname reported in the RFC 5424 header; `None` falls back to
    /// the value of `/etc/hostname` read before Landlock, else `-`.
    pub hostname: Option<String>,
    /// The UDP datagram size limit (default 2048).
    pub max_message_len: usize,
}

impl Default for SyslogConfig {
    #[inline]
    fn default() -> Self {
        Self {
            transport: SyslogTransport::Udp,
            address: String::new(),
            server_name: None,
            facility: Facility::Daemon,
            hostname: None,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
        }
    }
}

/// The `APP-NAME` field of every RFC 5424 line (plan §R11.2).
pub const APP_NAME: &str = "dinstar-smpp-gw";

/// The `MSGID` length limit (RFC 5424 section 6.2.5: 32 chars).
pub const MAX_MSGID_LEN: usize = 32_usize;

/// The default UDP datagram size limit (plan §R11.2).
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 2048_usize;

/// The bounded channel capacity of the syslog sender (plan §R11.2).
pub const DEFAULT_SYSLOG_CHANNEL_CAPACITY: usize = 4096_usize;

/// The UTF-8 BOM the RFC 5424 `BOM` field carries before the message.
pub const RFC5424_BOM: u32 = 0xFEFF_u32;

/// The whole cancel flush of the queued frames (plan §R11.2).
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1_u64);

/// The TCP connect and TLS handshake timeout (plan §R11.2).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10_u64);

/// The write timeout of one syslog frame (plan §R11.2).
const WRITE_TIMEOUT: Duration = Duration::from_secs(10_u64);

/// The syslog facility (RFC 5424 section 6.2.1; `logging.syslog.facility`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Facility {
    /// Kernel messages.
    Kernel,
    /// User-level messages.
    User,
    /// Mail system.
    Mail,
    /// System daemons.
    Daemon,
    /// Security/authorization messages.
    Auth,
    /// Messages generated internally by syslogd.
    Syslogd,
    /// Line printer subsystem.
    Lpr,
    /// Network news subsystem.
    Uucp,
    /// UUCP subsystem.
    UucpSub,
    /// Clock daemon.
    Clock,
    /// Security/authorization messages.
    AuthPriv,
    /// FTP daemon.
    Ftp,
    /// NTP subsystem.
    Ntp,
    /// Log audit.
    Audit,
    /// Log alert.
    Console,
    /// Clock daemon.
    Cron,
    /// Local use 0.
    Local0,
    /// Local use 1.
    Local1,
    /// Local use 2.
    Local2,
    /// Local use 3.
    Local3,
    /// Local use 4.
    Local4,
    /// Local use 5.
    Local5,
    /// Local use 6.
    Local6,
    /// Local use 7.
    Local7,
}

impl Facility {
    /// The facility number (RFC 5424 section 6.2.1).
    #[must_use]
    #[inline]
    pub const fn number(self) -> u8 {
        match self {
            Self::Kernel => 0_u8,
            Self::User => 1_u8,
            Self::Mail => 2_u8,
            Self::Daemon => 3_u8,
            Self::Auth => 4_u8,
            Self::Syslogd => 5_u8,
            Self::Lpr => 6_u8,
            Self::Uucp => 7_u8,
            Self::UucpSub => 8_u8,
            Self::Clock => 9_u8,
            Self::AuthPriv => 10_u8,
            Self::Ftp => 11_u8,
            Self::Ntp => 12_u8,
            Self::Audit => 13_u8,
            Self::Console => 14_u8,
            Self::Cron => 15_u8,
            Self::Local0 => 16_u8,
            Self::Local1 => 17_u8,
            Self::Local2 => 18_u8,
            Self::Local3 => 19_u8,
            Self::Local4 => 20_u8,
            Self::Local5 => 21_u8,
            Self::Local6 => 22_u8,
            Self::Local7 => 23_u8,
        }
    }
}

/// The syslog severity (RFC 5424 section 6.2.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Severity {
    /// Emergency.
    Emergency,
    /// Alert.
    Alert,
    /// Critical.
    Critical,
    /// Error.
    Error,
    /// Warning.
    Warn,
    /// Notice.
    Notice,
    /// Informational.
    Info,
    /// Debug.
    Debug,
}

impl Severity {
    /// The severity number (RFC 5424 section 6.2.1).
    #[must_use]
    #[inline]
    pub const fn number(self) -> u8 {
        match self {
            Self::Emergency => 0_u8,
            Self::Alert => 1_u8,
            Self::Critical => 2_u8,
            Self::Error => 3_u8,
            Self::Warn => 4_u8,
            Self::Notice => 5_u8,
            Self::Info => 6_u8,
            Self::Debug => 7_u8,
        }
    }
}

/// One `key=value` pair of the RFC 5424 `MSG` (logfmt).
///
/// Values containing a space are quoted, quotes escaped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EventField<'value> {
    /// The field name.
    pub key: &'value str,
    /// The field value.
    pub value: &'value str,
}

impl<'value> EventField<'value> {
    /// Builds an [`EventField`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(key: &'value str, value: &'value str) -> Self {
        Self { key, value }
    }
}

/// The event fields of one syslog message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EventFields<'event> {
    /// The event target (becomes the `MSGID`).
    pub target: &'event str,
    /// The process id (`PROCID`).
    pub pid: &'event str,
    /// The event fields (`key=value` pairs in the `MSG`).
    pub fields: &'event [EventField<'event>],
}

impl<'event> EventFields<'event> {
    /// Builds an [`EventFields`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        target: &'event str,
        pid: &'event str,
        fields: &'event [EventField<'event>],
    ) -> Self {
        Self {
            target,
            pid,
            fields,
        }
    }
}

/// Formats one RFC 5424 syslog line (plan §R11.2).
///
/// `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - BOM MSG`, where
/// `PRI = facility * 8 + severity` (checked arithmetic), `TIMESTAMP` is
/// RFC 3339 with microseconds in UTC, `MSGID` is the event target with `::`
/// replaced by `.` cut to 32 chars, and `MSG` is `message` plus ` key=value`
/// pairs (logfmt; values quoted when they contain a space, quotes escaped).
/// No structured data.
#[must_use]
#[inline]
pub fn format_rfc5424(
    fields: &EventFields<'_>,
    timestamp: Timestamp,
    severity: Severity,
    facility: Facility,
    hostname: &str,
    message: &str,
) -> Vec<u8> {
    let pri: u8 = facility
        .number()
        .saturating_mul(8_u8)
        .saturating_add(severity.number());
    let msgid: String = msgid_from_target(fields.target);
    let mut out: Vec<u8> = Vec::with_capacity(128_usize);
    out.extend_from_slice(format!("<{pri}>1 ").as_bytes());
    out.extend_from_slice(rfc3339_utc(timestamp).as_bytes());
    out.push(b' ');
    out.extend_from_slice(hostname.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(APP_NAME.as_bytes());
    out.push(b' ');
    out.extend_from_slice(fields.pid.as_bytes());
    out.push(b' ');
    out.extend_from_slice(msgid.as_bytes());
    out.extend_from_slice(b" - ");
    out.extend_from_slice(&[0xEF_u8, 0xBB_u8, 0xBF_u8]);
    out.extend_from_slice(message.as_bytes());
    for field in fields.fields {
        out.push(b' ');
        out.extend_from_slice(field.key.as_bytes());
        out.push(b'=');
        out.extend_from_slice(quote_value(field.value).as_bytes());
    }
    out
}

/// The RFC 3339 UTC timestamp with microseconds (RFC 5424 section 5.6).
///
/// A `Timestamp` is always UTC, so its `Display` renders RFC 3339 with a
/// `Z` (Zulu) designator; precision 6 gives the microseconds the RFC 5424
/// header requires.
fn rfc3339_utc(timestamp: Timestamp) -> String {
    format!("{timestamp:.6}")
}

/// The `MSGID`: the event target with `::` replaced by `.`, cut to 32 chars.
#[must_use]
#[inline]
pub fn msgid_from_target(target: &str) -> String {
    let replaced: String = target.replace("::", ".");
    replaced.chars().take(MAX_MSGID_LEN).collect()
}

/// A logfmt value: quoted when it contains a space, quotes escaped.
fn quote_value(value: &str) -> String {
    if value.contains(' ') {
        let escaped: String = value.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        value.into()
    }
}

/// Truncates a UDP datagram to `max_message_len` at a UTF-8 char boundary,
/// with the suffix `...` (plan §R11.2).
#[must_use]
#[inline]
pub fn truncate_udp(line: &[u8], max_message_len: usize) -> Vec<u8> {
    if line.len() <= max_message_len {
        return line.to_vec();
    }
    // The suffix must fit: leave room for `...`.
    let budget: usize = max_message_len.saturating_sub(3_usize);
    let mut cut: usize = budget.min(line.len());
    while cut > 0_usize && !is_char_boundary(line, cut) {
        cut = cut.saturating_sub(1_usize);
    }
    let mut out: Vec<u8> = Vec::with_capacity(max_message_len);
    out.extend_from_slice(line.get(..cut).unwrap_or(line));
    out.extend_from_slice(b"...");
    out
}

/// Whether `index` is a UTF-8 char boundary of `bytes`.
pub(crate) fn is_char_boundary(bytes: &[u8], index: usize) -> bool {
    let clamped: usize = index.min(bytes.len());
    bytes.is_empty()
        || clamped == bytes.len()
        || bytes
            .get(clamped)
            .is_some_and(|byte| byte & 0xC0_u8 != 0x80_u8)
}

/// The RFC 6587 section 3.4.1 octet-counting frame: `"<len> <msg>"`.
#[must_use]
#[inline]
pub fn octet_counting_frame(line: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(line.len().saturating_add(16_usize));
    out.extend_from_slice(format!("{} ", line.len()).as_bytes());
    out.extend_from_slice(line);
    out
}

/// The bounded syslog sender: a channel plus a drop counter.
///
/// Cloned into every logging call site; `try_send` never blocks, and a full
/// channel drops the message and increments the counter
/// (`dsgw_syslog_dropped_total`).
#[derive(Debug)]
pub struct SyslogSender {
    /// The send half of the bounded channel.
    tx: mpsc::Sender<Vec<u8>>,
    /// The receive half, taken once by [`SyslogSender::receiver`].
    rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    /// The shared drop counter (`dsgw_syslog_dropped_total`).
    dropped: Arc<AtomicU64>,
}

impl Clone for SyslogSender {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            rx: Mutex::new(None),
            dropped: Arc::clone(&self.dropped),
        }
    }
}

impl SyslogSender {
    /// A sender with the default channel capacity (4096).
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_SYSLOG_CHANNEL_CAPACITY)
    }

    /// A sender with `capacity` channel slots.
    #[must_use]
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            dropped: Arc::new(AtomicU64::new(0_u64)),
        }
    }

    /// Queues `frame` without blocking; `false` when the channel is full.
    #[inline]
    pub fn try_send(&self, frame: Vec<u8>) -> bool {
        self.tx.try_send(frame).is_ok()
    }

    /// Increments the drop counter.
    #[inline]
    pub fn increment_dropped(&self) {
        let _: u64 = self.dropped.fetch_add(1_u64, Ordering::Relaxed);
    }

    /// The number of dropped messages (`dsgw_syslog_dropped_total`).
    #[must_use]
    #[inline]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The receive half, for [`run_syslog_sender`].
    ///
    /// Only one task may consume the channel; a second call returns a
    /// receiver that never yields a frame.
    #[must_use]
    #[inline]
    pub fn receiver(&self) -> mpsc::Receiver<Vec<u8>> {
        self.rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| {
                let (tx, rx) = mpsc::channel(0_usize);
                drop(tx);
                rx
            })
    }
}

impl Default for SyslogSender {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// How a sender run ended (plan §R11.2).
///
/// `Cancelled` and `Closed` end the task; `Lost` makes the caller back off
/// and reconnect, `connected` saying whether the connection (for TLS the
/// handshake) stood before the error.
#[derive(Debug)]
enum Ended {
    /// `cancel` fired: the task ends.
    Cancelled,
    /// The channel is closed: the task ends.
    Closed,
    /// The connection failed or dropped.
    Lost {
        /// Whether the connection (for TLS the handshake) stood before the
        /// error: a connection that stood restarts the backoff at 1 s.
        connected: bool,
    },
}

/// Maps a sender failure to [`Ended::Lost`], logging it (the address and the
/// failure are not private).
fn lost(error: &IoError, connected: bool) -> Ended {
    tracing::debug!(%error, "syslog: connection lost");
    Ended::Lost { connected }
}

/// The reconnect backoff rule (plan §R11.2): a connection that stood
/// restarts the wait at 1 s, a failed one doubles the current wait, at most
/// 60 s. Returns `(wait now, next)`.
#[must_use]
#[inline]
pub fn next_backoff(current: Duration, connected: bool) -> (Duration, Duration) {
    if connected {
        return (Duration::from_secs(1_u64), Duration::from_secs(2_u64));
    }
    let wait: Duration = current.min(Duration::from_secs(60_u64));
    let next: Duration = wait.saturating_mul(2_u32).min(Duration::from_secs(60_u64));
    (wait, next)
}

/// Runs the syslog sender task (plan §R11.2).
///
/// Connects per `config.transport`, forwards every received frame, and
/// reconnects with backoff 1s..60s. `tls` is the `dsgw-tls` client config for
/// [`SyslogTransport::Tls`]. Cancels when `cancel` fires.
// NOT cancel-safe: it runs as its own task and ends through the cancel token.
#[inline]
pub async fn run_syslog_sender(
    config: &SyslogConfig,
    tls: Option<Arc<rustls::ClientConfig>>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    cancel: CancellationToken,
) {
    let mut backoff: Duration = Duration::from_secs(1_u64);
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let ended: Ended = match config.transport {
            SyslogTransport::Udp => run_udp(&config.address, &mut rx, &cancel).await,
            SyslogTransport::Tcp => run_tcp(&config.address, &mut rx, &cancel).await,
            SyslogTransport::Tls => {
                run_tls(
                    &config.address,
                    tls.as_ref(),
                    config.server_name.as_deref(),
                    &mut rx,
                    &cancel,
                )
                .await
            }
        };
        match ended {
            // A cancel and a closed channel both end the task: a closed
            // channel must never loop.
            Ended::Cancelled | Ended::Closed => return,
            Ended::Lost { connected } => {
                let (wait, next) = next_backoff(backoff, connected);
                backoff = next;
                // The backoff is interruptible: a cancel ends the task.
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = sleep(wait) => {}
                }
            }
        }
    }
}

/// Writes every frame `rx` still holds, with octet counting, at most
/// [`FLUSH_TIMEOUT`] in total (the last lines of the program matter most).
// NOT cancel-safe: the line that was taken from the queue is lost.
async fn flush_queued<S>(mut stream: S, rx: &mut mpsc::Receiver<Vec<u8>>)
where
    S: AsyncWrite + Unpin,
{
    let _flush: Result<(), IoError> = timeout(FLUSH_TIMEOUT, async {
        while let Ok(queued) = rx.try_recv() {
            let framed: Vec<u8> = octet_counting_frame(&queued);
            stream.write_all(&framed).await?;
        }
        stream.flush().await?;
        Ok(())
    })
    .await
    .unwrap_or(Ok(()));
}

/// Opens the UDP socket of the sender: resolves `address` first and binds
/// the matching family, so a host name works like an IP literal.
///
/// # Errors
///
/// The lookup, bind or connect failure, or an empty resolution.
// cancel-safe: a cancelled call drops the unfinished connection.
async fn open_udp(address: &str) -> Result<UdpSocket, IoError> {
    let resolved: Vec<SocketAddr> = lookup_host(address).await?.collect();
    let Some(target) = resolved.first() else {
        return Err(IoError::new(
            IoErrorKind::NotFound,
            "syslog address resolved to nothing",
        ));
    };
    let local: &str = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket: UdpSocket = UdpSocket::bind(local).await?;
    socket.connect(*target).await?;
    Ok(socket)
}

/// The UDP sender: one datagram per message (RFC 5426 section 3.2).
///
/// Resolves `address` first and binds the matching family, so a host name
/// works like an IP literal.
// NOT cancel-safe: the line that was taken from the queue is lost.
async fn run_udp(
    address: &str,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Ended {
    let socket = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ended::Cancelled,
        ready = open_udp(address) => match ready {
            Ok(socket) => socket,
            Err(error) => return lost(&error, false),
        },
    };
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                // The frames already queued are still sent: the last
                // lines of the program matter most.
                let _flush: Result<(), IoError> = timeout(FLUSH_TIMEOUT, async {
                    while let Ok(queued) = rx.try_recv() {
                        let _: usize = socket.send(queued.as_slice()).await?;
                    }
                    Ok(())
                })
                .await
                .unwrap_or(Ok(()));
                return Ended::Cancelled;
            }
            frame = rx.recv() => match frame {
                Some(queued) => {
                    if socket.send(queued.as_slice()).await.is_err() {
                        return Ended::Lost { connected: true };
                    }
                }
                None => return Ended::Closed,
            },
        }
    }
}

/// The TCP sender: octet counting (RFC 6587 section 3.4.1).
// NOT cancel-safe: the line that was taken from the queue is lost.
async fn run_tcp(
    address: &str,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Ended {
    let stream = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ended::Cancelled,
        ready = connect_stream(address) => match ready {
            Ok(stream) => stream,
            Err(error) => return lost(&error, false),
        },
    };
    forward(stream, rx, cancel).await
}

/// The TLS sender: octet counting over TLS (RFC 5425 section 4.3).
///
/// The certificate is checked against `config.server_name` when set, else
/// the host part of `address`.
// NOT cancel-safe: the line that was taken from the queue is lost.
async fn run_tls(
    address: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    server_name: Option<&str>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Ended {
    let stream = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ended::Cancelled,
        ready = open_tls(address, tls, server_name) => match ready {
            Ok(stream) => stream,
            Err(error) => return lost(&error, false),
        },
    };
    forward(stream, rx, cancel).await
}

/// Opens the TLS connection of the sender: connects to `address`, checks the
/// certificate against `server_name` (else the host part of `address`) and
/// runs the handshake under [`CONNECT_TIMEOUT`].
///
/// # Errors
///
/// The connect, name or handshake failure, or a [`IoErrorKind::TimedOut`]
/// after 10 s.
// cancel-safe: a cancelled call drops the unfinished connection.
async fn open_tls(
    address: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    server_name: Option<&str>,
) -> Result<ClientTlsStream<TcpStream>, IoError> {
    let Some(config) = tls else {
        return Err(IoError::other(
            "syslog TLS transport without a client config",
        ));
    };
    let stream: TcpStream = connect_stream(address).await?;
    let checked: ServerName<'static> = match tls_server_name(address, server_name) {
        Some(name) => name,
        None => {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "syslog TLS server name is not a valid name",
            ));
        }
    };
    let connector: TlsConnector = TlsConnector::from(Arc::clone(config));
    let tls_stream: ClientTlsStream<TcpStream> =
        timeout(CONNECT_TIMEOUT, connector.connect(checked, stream))
            .await
            .map_err(|_elapsed| {
                IoError::new(
                    IoErrorKind::TimedOut,
                    "syslog TLS handshake timed out after 10 s",
                )
            })??;
    Ok(tls_stream)
}

/// Connects to `address` (`host:port`, a name or an IP) with a 10 s timeout;
/// a timeout is an [`IoErrorKind::TimedOut`].
///
/// # Errors
///
/// The connect failure, or a [`IoErrorKind::TimedOut`] after 10 s.
// cancel-safe: a cancelled call drops the unfinished connection.
async fn connect_stream(address: &str) -> Result<TcpStream, IoError> {
    timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_elapsed| {
            IoError::new(IoErrorKind::TimedOut, "syslog connect timed out after 10 s")
        })?
}

/// The name the certificate is checked against: `server_name` when set, else
/// the host part of `address` (brackets of an IPv6 literal cut).
fn tls_server_name(address: &str, server_name: Option<&str>) -> Option<ServerName<'static>> {
    let name: &str = server_name.unwrap_or_else(|| {
        let (host, _) = address.rsplit_once(':').unwrap_or((address, ""));
        host.trim_start_matches('[').trim_end_matches(']')
    });
    ServerName::try_from(name.to_owned()).ok()
}

/// Writes one frame with octet counting and flushes it, under
/// [`WRITE_TIMEOUT`]: tokio-rustls may keep bytes in its own buffer until
/// the flush.
///
/// # Errors
///
/// The write or flush failure, or a [`IoErrorKind::TimedOut`] after 10 s.
// NOT cancel-safe: half a frame may be on the wire; the caller drops the
// connection.
async fn write_frame<S>(stream: &mut S, frame: &[u8]) -> Result<(), IoError>
where
    S: AsyncWrite + Unpin,
{
    timeout(WRITE_TIMEOUT, async {
        stream.write_all(&octet_counting_frame(frame)).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_elapsed| IoError::new(IoErrorKind::TimedOut, "syslog write timed out after 10 s"))?
}

/// Writes one frame and reports whether `cancel` fired during the write.
///
/// A frame that is already being written is finished within
/// [`FLUSH_TIMEOUT`] when `cancel` fires: the second element of the result
/// is `true` exactly then.
///
/// # Errors
///
/// The write or flush failure, or a [`IoErrorKind::TimedOut`] when a
/// cancelled write does not finish within [`FLUSH_TIMEOUT`].
// NOT cancel-safe: half a frame may be on the wire; the caller drops the
// connection.
async fn send_frame<S>(
    stream: &mut S,
    frame: &[u8],
    cancel: &CancellationToken,
) -> (Result<(), IoError>, bool)
where
    S: AsyncWrite + Unpin,
{
    let write = write_frame(stream, frame);
    tokio::pin!(write);
    tokio::select! {
        biased;
        written = &mut write => (written, false),
        () = cancel.cancelled() => {
            let finished = timeout(FLUSH_TIMEOUT, &mut write).await;
            let result = finished.unwrap_or_else(|_elapsed| {
                Err(IoError::new(
                    IoErrorKind::TimedOut,
                    "syslog write not finished at the stop",
                ))
            });
            (result, true)
        }
    }
}

/// Forwards frames from `rx` to the stream with octet counting, until the
/// channel closes, the peer closes the connection, or `cancel` fires.
///
/// The read branch detects a peer close (EOF) even when the next write would
/// still buffer, so the caller reconnects instead of blocking on `rx.recv()`.
// NOT cancel-safe: the line that was taken from the queue is lost.
async fn forward<S>(
    mut stream: S,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut probe: [u8; 1] = [0_u8; 1];
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                // The frames already queued are still written: the last
                // lines of the program matter most.
                flush_queued(&mut stream, rx).await;
                return Ended::Cancelled;
            }
            read = stream.read(&mut probe) => match read {
                Ok(0_usize) => {
                    return lost(
                        &IoError::new(
                            IoErrorKind::ConnectionReset,
                            "syslog peer closed the connection",
                        ),
                        true,
                    );
                }
                Ok(_) => {}
                Err(error) => return lost(&error, true),
            },
            frame = rx.recv() => match frame {
                Some(queued) => {
                    let (written, stopping) = send_frame(&mut stream, &queued, cancel).await;
                    match (written, stopping) {
                        (Ok(()), false) => {}
                        (Ok(()), true) => {
                            flush_queued(&mut stream, rx).await;
                            return Ended::Cancelled;
                        }
                        // The frame is half written: more bytes would be
                        // garbage.
                        (Err(_), true) => return Ended::Cancelled,
                        (Err(error), false) => return lost(&error, true),
                    }
                }
                None => return Ended::Closed,
            },
        }
    }
}
