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
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use std::{
    io::{Error as IoError, ErrorKind as IoErrorKind},
    sync::{Mutex, PoisonError},
};

use jiff::Timestamp;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    time::sleep,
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
fn is_char_boundary(bytes: &[u8], index: usize) -> bool {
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

/// Runs the syslog sender task (plan §R11.2).
///
/// Connects per `config.transport`, forwards every received frame, and
/// reconnects with backoff 1s..60s. `tls` is the `dsgw-tls` client config for
/// [`SyslogTransport::Tls`]. Cancels when `cancel` fires.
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
        let result: Result<(), IoError> = match config.transport {
            SyslogTransport::Udp => run_udp(&config.address, &mut rx, &cancel).await,
            SyslogTransport::Tcp => run_tcp(&config.address, &mut rx, &cancel).await,
            SyslogTransport::Tls => run_tls(&config.address, tls.as_ref(), &mut rx, &cancel).await,
        };
        if cancel.is_cancelled() {
            return;
        }
        // The connection dropped: back off and reconnect (1s..60s).
        if result.is_err() {
            sleep(backoff).await;
            backoff = backoff
                .saturating_mul(2_u32)
                .min(Duration::from_secs(60_u64));
        } else {
            backoff = Duration::from_secs(1_u64);
        }
    }
}

/// The UDP sender: one datagram per message (RFC 5426 section 3.2).
///
/// # Errors
///
/// The bind or connect failure of the UDP socket, or a send failure.
async fn run_udp(
    address: &str,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Result<(), IoError> {
    let socket: UdpSocket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(address).await?;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return Ok(()),
            frame = rx.recv() => match frame {
                Some(queued) => {
                    let _: usize = socket.send(queued.as_slice()).await?;
                }
                None => return Ok(()),
            },
        }
    }
}

/// The TCP sender: octet counting (RFC 6587 section 3.4.1).
///
/// # Errors
///
/// The connect failure of the TCP socket, or a forward failure.
async fn run_tcp(
    address: &str,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Result<(), IoError> {
    let stream: TcpStream = TcpSocket::new_v4()?
        .connect(
            address
                .parse()
                .map_err(|error| IoError::new(IoErrorKind::InvalidInput, error))?,
        )
        .await?;
    forward(stream, rx, cancel).await
}

/// The TLS sender: octet counting over TLS (RFC 5425 section 4.3).
///
/// # Errors
///
/// The connect failure of the TCP socket, the TLS handshake failure, or a
/// forward failure.
async fn run_tls(
    address: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Result<(), IoError> {
    let config: Arc<rustls::ClientConfig> = tls
        .cloned()
        .ok_or_else(|| IoError::other("syslog TLS transport without a client config"))?;
    let stream: TcpStream = TcpSocket::new_v4()?
        .connect(
            address
                .parse()
                .map_err(|error| IoError::new(IoErrorKind::InvalidInput, error))?,
        )
        .await?;
    let server_name: rustls_pki_types::ServerName<'static> = address
        .split_once(':')
        .map_or_else(
            || rustls_pki_types::ServerName::try_from(address.to_owned()),
            |(host, _)| rustls_pki_types::ServerName::try_from(host.to_owned()),
        )
        .map_err(|error| IoError::new(IoErrorKind::InvalidInput, error))?;
    let connector: TlsConnector = TlsConnector::from(config);
    let tls_stream: ClientTlsStream<TcpStream> = connector.connect(server_name, stream).await?;
    forward(tls_stream, rx, cancel).await
}

/// Forwards frames from `rx` to the stream with octet counting, until the
/// channel closes, the peer closes the connection, or `cancel` fires.
///
/// The read branch detects a peer close (EOF) even when the next write would
/// still buffer, so the caller reconnects instead of blocking on `rx.recv()`.
///
/// # Errors
///
/// A peer close (EOF) or a read/write failure of the stream.
async fn forward<S>(
    mut stream: S,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    cancel: &CancellationToken,
) -> Result<(), IoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut probe: [u8; 1] = [0_u8; 1];
    loop {
        tokio::select! {
            () = cancel.cancelled() => return Ok(()),
            read = stream.read(&mut probe) => match read {
                Ok(0_usize) => {
                    return Err(IoError::new(
                        IoErrorKind::ConnectionReset,
                        "syslog peer closed the connection",
                    ));
                }
                Ok(_) => {}
                Err(error) => return Err(error),
            },
            frame = rx.recv() => match frame {
                Some(queued) => {
                    let framed: Vec<u8> = octet_counting_frame(&queued);
                    stream.write_all(&framed).await?;
                }
                None => return Ok(()),
            },
        }
    }
}
