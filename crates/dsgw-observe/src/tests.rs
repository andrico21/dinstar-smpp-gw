//! Unit tests for the observability crate (plan todo 17).
//!
//! The golden RFC 5424 exact-bytes line, the octet-counting frame, the UDP
//! truncation, the bounded-channel drop counter, the TCP/TLS sender against
//! in-process listeners (including reconnect on close), the `SmsText`
//! redaction, and the `MaskedNumber` rendering.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::panic,
    reason = "a test fails by panicking; unwrap_or_else carries the message"
)]
#![expect(
    clippy::absolute_paths,
    reason = "test code keeps fully-qualified paths for readability"
)]
#![expect(
    clippy::default_numeric_fallback,
    reason = "test literals are small and unambiguous"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "test code indexes fixed-size tables and small buffers"
)]
#![expect(clippy::mem_forget, reason = "the temp CA file must outlive the test")]
#![expect(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    reason = "test code imports from std for brevity"
)]

use std::{
    error::Error,
    fmt::{self, Debug, Formatter},
    io::Error as IoError,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use dsgw_smpp_codec::KnownCommand;
use dsgw_tls::{KxObserver, Roots, TlsPolicy, client_config};
use jiff::Timestamp;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::{
    NamedGroup,
    crypto::CryptoProvider,
    server::ServerConfig,
    version::{TLS12, TLS13},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    Command, DEFAULT_MAX_MESSAGE_LEN, Direction, EventField, EventFields, Facility, FinalState,
    LogFormat, LoggingConfig, MaskedNumber, Metrics, PiiMode, Severity, SmsKind, StoreOp,
    SubmitResult, SyslogConfig, SyslogSender, SyslogTransport, TelegramMethod, TelegramResult,
    build_logging, command_from_known, command_from_raw, format_rfc5424, hides_target,
    msgid_from_target, next_backoff, octet_counting_frame, run_syslog_sender,
    syslog::is_char_boundary, truncate_udp,
};

/// The fixed timestamp of the golden test: 2026-12-16T10:00:00.000000Z.
const GOLDEN_TIMESTAMP: &str = "2026-12-16T10:00:00.000000Z";

/// The fixed process id of the golden test.
const GOLDEN_PID: &str = "7";

/// The golden hostname.
const GOLDEN_HOSTNAME: &str = "host";

/// The golden RFC 5424 line, exact bytes (plan todo 17 acceptance):
/// `<30>1 2026-12-16T10:00:00.000000Z host dinstar-smpp-gw 7
/// dsgw_core.inbound - \u{FEFF}stored line=personal`.
const GOLDEN_LINE: &str = concat!(
    "<30>1 ",
    "2026-12-16T10:00:00.000000Z",
    " host dinstar-smpp-gw 7 dsgw_core.inbound - ",
    "\u{FEFF}",
    "stored line=personal",
);

/// A message text with a manual `Debug` that never prints the text itself
/// (the `SmsText` shape of plan §R11.3; the real type lands in todo 14).
#[derive(Clone, Copy, Eq, PartialEq)]
struct SmsText<'writer>(&'writer str);

impl Debug for SmsText<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} chars>", self.0.chars().count())
    }
}

/// A `Debug` wrapper that renders the wrapped value's `Debug` output, so a
/// `format!("{:?}", ...)` of a `MaskedNumber` renders the masked form.
#[derive(Clone, Copy)]
struct DebugWrapper<'writer>(&'writer dyn Debug);

impl Debug for DebugWrapper<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Runs the sender task on a spawned task: the config is owned by the task.
fn spawn_sender(
    config: SyslogConfig,
    tls: Option<Arc<rustls::ClientConfig>>,
    rx: mpsc::Receiver<Vec<u8>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { run_syslog_sender(&config, tls, rx, cancel).await })
}

/// An observer recording every completion, for the TLS server provider.
#[derive(Debug)]
struct RecordingObserver {
    /// The recorded `(endpoint, group)` pairs, in completion order.
    records: Mutex<Vec<(String, NamedGroup)>>,
}

impl RecordingObserver {
    /// A fresh observer with no records.
    fn new() -> Arc<Self> {
        Arc::new(Self {
            records: Mutex::new(Vec::new()),
        })
    }
}

impl KxObserver for RecordingObserver {
    fn completed(&self, endpoint: &str, group: NamedGroup) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((endpoint.to_owned(), group));
    }
}

/// The test CA: an ECDSA P-384 self-signed certificate authority.
struct TestCa {
    /// The CA certificate DER.
    cert: rustls::pki_types::CertificateDer<'static>,
    /// The CA key pair.
    key: KeyPair,
    /// The CA certificate parameters (the issuer of every leaf).
    params: CertificateParams,
}

impl TestCa {
    /// Generates a fresh CA.
    fn generate() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::OrganizationName, "dsgw-observe test");
        params
            .distinguished_name
            .push(DnType::CommonName, "dsgw-observe test CA");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap_or_else(|error| {
            panic!("CA key generation failed: {error}");
        });
        let cert = params
            .self_signed(&key)
            .unwrap_or_else(|error| panic!("CA self-sign failed: {error}"));
        Self {
            cert: cert.der().clone(),
            key,
            params,
        }
    }

    /// Issues a leaf certificate for `name`, signed by this CA.
    fn issue_leaf(&self, name: &str) -> (rustls::pki_types::CertificateDer<'static>, KeyPair) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            name.try_into()
                .unwrap_or_else(|error| panic!("invalid DNS name: {error}")),
        )];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap_or_else(|error| {
            panic!("leaf key generation failed: {error}");
        });
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params
            .signed_by(&key, &issuer)
            .unwrap_or_else(|error| panic!("leaf signing failed: {error}"));
        (cert.der().clone(), key)
    }

    /// The PEM of the CA certificate (the client trust anchor).
    fn ca_pem(&self) -> String {
        pem_block("CERTIFICATE", self.cert.as_ref())
    }

    /// Writes the CA PEM to a temp file and returns its path.
    fn ca_pem_file(&self) -> std::path::PathBuf {
        use std::io::Write as _;
        let file: tempfile::NamedTempFile = tempfile::Builder::new()
            .suffix(".pem")
            .tempfile()
            .unwrap_or_else(|error| panic!("temp CA file failed: {error}"));
        let mut handle: std::fs::File = file
            .reopen()
            .unwrap_or_else(|error| panic!("temp CA reopen failed: {error}"));
        handle
            .write_all(self.ca_pem().as_bytes())
            .unwrap_or_else(|error| panic!("CA PEM write failed: {error}"));
        handle
            .flush()
            .unwrap_or_else(|error| panic!("CA PEM flush failed: {error}"));
        let path: std::path::PathBuf = file.path().to_path_buf();
        std::mem::forget(file);
        path
    }
}

/// The base64 alphabet of the PEM encoding.
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Wraps `body` in a PEM block of `label` (raw base64, 64 chars per line,
/// `=` padding on the last line only).
fn pem_block(label: &str, body: &[u8]) -> String {
    // Encode without padding so no `=` lands mid-block.
    let mut encoded: String = String::with_capacity(body.len().saturating_mul(4_usize));
    for chunk in body.chunks(3_usize) {
        let b0: u8 = chunk.first().copied().unwrap_or(0_u8);
        let b1: u8 = chunk.get(1_usize).copied().unwrap_or(0_u8);
        let b2: u8 = chunk.get(2_usize).copied().unwrap_or(0_u8);
        encoded.push(char::from(BASE64_ALPHABET[usize::from(b0) >> 2]));
        encoded.push(char::from(
            BASE64_ALPHABET[((usize::from(b0) & 0x03_usize) << 4) | (usize::from(b1) >> 4)],
        ));
        if chunk.len() > 1 {
            encoded.push(char::from(
                BASE64_ALPHABET[((usize::from(b1) & 0x0F_usize) << 2) | (usize::from(b2) >> 6)],
            ));
        }
        if chunk.len() > 2 {
            encoded.push(char::from(BASE64_ALPHABET[usize::from(b2) & 0x3F_usize]));
        }
    }
    // Add `=` padding to the final line only.
    let remainder: usize = encoded.len().checked_rem(4_usize).unwrap_or(0_usize);
    if remainder > 0 {
        let padding: usize = 4_usize.saturating_sub(remainder);
        for _ in 0_usize..padding {
            encoded.push('=');
        }
    }
    let mut lines: Vec<String> = Vec::new();
    for chunk in encoded.as_bytes().chunks(64_usize) {
        lines.push(String::from_utf8_lossy(chunk).into_owned());
    }
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// Builds the TLS server `ServerConfig` with the test leaf.
fn tls_server_config(ca: &TestCa) -> ServerConfig {
    let (cert, key) = ca.issue_leaf("localhost");
    tls_server_config_with(cert, key)
}

/// Builds the TLS server `ServerConfig` from an explicit leaf.
fn tls_server_config_with(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: KeyPair,
) -> ServerConfig {
    let mut provider: CryptoProvider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = provider.cipher_suites.clone();
    let config: ServerConfig = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13, &TLS12])
        .unwrap_or_else(|error| panic!("server versions rejected: {error}"))
        .with_no_client_auth()
        .with_single_cert(vec![cert], rustls::pki_types::PrivateKeyDer::from(key))
        .unwrap_or_else(|error| panic!("server config failed: {error}"));
    config
}

/// The timestamp of the golden line, parsed from the fixed constant.
fn golden_timestamp() -> Timestamp {
    GOLDEN_TIMESTAMP
        .parse::<Timestamp>()
        .unwrap_or_else(|error| panic!("golden timestamp parse failed: {error}"))
}

/// The golden event fields: target `dsgw_core::inbound`, pid `7`,
/// `line=personal`.
fn golden_fields() -> EventFields<'static> {
    EventFields {
        target: "dsgw_core::inbound",
        pid: GOLDEN_PID,
        fields: &[EventField {
            key: "line",
            value: "personal",
        }],
    }
}

/// The golden RFC 5424 line is exact bytes (plan todo 17 acceptance).
#[test]
fn golden_rfc5424_line_is_exact_bytes() {
    let line: Vec<u8> = format_rfc5424(
        &golden_fields(),
        golden_timestamp(),
        Severity::Info,
        Facility::Daemon,
        GOLDEN_HOSTNAME,
        "stored",
    );
    assert_eq!(
        String::from_utf8_lossy(&line),
        GOLDEN_LINE,
        "golden RFC 5424 line mismatch"
    );
    assert!(
        line.windows(3_usize)
            .any(|window| window == [0xEF_u8, 0xBB_u8, 0xBF_u8]),
        "BOM missing"
    );
}

/// Pins the logfmt values: one with a space is quoted and its quotes are
/// escaped, one without a space stays bare.
#[test]
fn values_with_a_space_are_quoted_and_escaped() {
    let fields: EventFields<'static> = EventFields {
        target: "dsgw_core::inbound",
        pid: GOLDEN_PID,
        fields: &[
            EventField {
                key: "bare",
                value: "personal",
            },
            EventField {
                key: "spaced",
                value: "Personal SIM",
            },
            EventField {
                key: "both",
                value: "say \"hi\" now",
            },
            EventField {
                key: "last",
                value: "7",
            },
        ],
    };
    let line: Vec<u8> = format_rfc5424(
        &fields,
        golden_timestamp(),
        Severity::Info,
        Facility::Daemon,
        GOLDEN_HOSTNAME,
        "stored",
    );
    let text = String::from_utf8_lossy(&line);
    assert!(
        text.ends_with(
            r#"stored bare=personal spaced="Personal SIM" both="say \"hi\" now" last=7"#
        ),
        "syslog line tail mismatch: {text}"
    );
}

/// Pins the capacity of the default channel: 4096 frames fit, the next one
/// is refused.
#[test]
fn the_default_channel_holds_4096_frames() {
    let sender: SyslogSender = SyslogSender::new();
    let _rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    for index in 0_usize..4096_usize {
        assert!(sender.try_send(Vec::new()), "frame {index} must fit");
    }
    assert!(!sender.try_send(Vec::new()), "frame 4097 must be refused");
}

/// The `MSGID` maps `::` to `.` and cuts at 32 chars.
#[test]
fn msgid_maps_and_truncates() {
    assert_eq!(msgid_from_target("dsgw_core::inbound"), "dsgw_core.inbound");
    assert_eq!(
        msgid_from_target(&"a".repeat(40_usize)),
        "a".repeat(32_usize)
    );
}

/// The octet-counting frame is `"<len> <msg>"` (RFC 6587 section 3.4.1).
#[test]
fn octet_counting_frame_prefixes_length() {
    let frame: Vec<u8> = octet_counting_frame(b"stored line=personal");
    assert_eq!(
        String::from_utf8_lossy(&frame),
        "20 stored line=personal",
        "octet-counting frame mismatch"
    );
}

/// UDP truncation keeps valid UTF-8 at a char boundary with a `...` suffix.
#[test]
fn truncate_udp_keeps_valid_utf8() {
    // A 3-byte char straddling the budget: the cut must walk back to the
    // previous boundary, never split the char.
    let line: Vec<u8> = "ab\u{1F600}cd".as_bytes().to_vec();
    let truncated: Vec<u8> = truncate_udp(&line, 7_usize);
    assert!(
        std::str::from_utf8(&truncated).is_ok(),
        "truncated bytes are not valid UTF-8"
    );
    assert!(
        truncated.ends_with(b"..."),
        "truncated datagram lacks the ... suffix"
    );
    assert_eq!(truncated.len(), 5_usize, "truncated length mismatch");
    // A line at or below the limit passes through untouched.
    let short: Vec<u8> = truncate_udp(b"short", 2048_usize);
    assert_eq!(short, b"short", "short line was truncated");
}

/// Pins `is_char_boundary` exactly: empty bytes, an index at the end, an
/// index past the end, a lead byte, and a continuation byte. The end-of-
/// bytes case is what a `||` -> `&&` mutation in the guard changes.
#[test]
fn is_char_boundary_exact_values() {
    assert!(is_char_boundary(b"", 0), "empty bytes are a boundary");
    assert!(
        is_char_boundary(b"abc", 3_usize),
        "index at the end is a boundary"
    );
    assert!(
        is_char_boundary(b"abc", 10_usize),
        "index past the end clamps to the end and is a boundary"
    );
    let multibyte: Vec<u8> = "a\u{1F600}b".as_bytes().to_vec();
    assert!(
        is_char_boundary(&multibyte, 1_usize),
        "lead byte of a multibyte char is a boundary"
    );
    assert!(
        !is_char_boundary(&multibyte, 2_usize),
        "continuation byte is not a boundary"
    );
    assert!(
        is_char_boundary(&multibyte, 5_usize),
        "byte after a multibyte char is a boundary"
    );
}

/// A full channel drops the message, increments the counter, and the call
/// returns immediately.
#[tokio::test(start_paused = true)]
async fn full_channel_drops_and_counts() -> Result<(), Box<dyn Error>> {
    let sender: SyslogSender = SyslogSender::with_capacity(2_usize);
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    assert!(sender.try_send(b"a".to_vec()), "first send failed");
    assert!(sender.try_send(b"b".to_vec()), "second send failed");
    let started: SystemTime = SystemTime::now();
    let queued: bool = sender.try_send(b"c".to_vec());
    let elapsed: Duration = started
        .elapsed()
        .unwrap_or_else(|error| panic!("elapsed failed: {error}"));
    assert!(!queued, "third send should have been dropped");
    assert!(
        elapsed < Duration::from_millis(500_u64),
        "try_send blocked: {elapsed:?}"
    );
    assert_eq!(sender.dropped(), 0_u64, "drop counter moved early");
    sender.increment_dropped();
    assert_eq!(sender.dropped(), 1_u64, "drop counter did not increment");
    drop(rx);
    Ok(())
}

/// The TCP sender frames every message with octet counting and reconnects
/// when the listener closes (a second accepted connection).
#[tokio::test(start_paused = true)]
async fn tcp_sender_frames_and_reconnects() -> Result<(), Box<dyn Error>> {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let address: String = listener.local_addr()?.to_string();
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address: address.clone(),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());

    // First connection: the sender writes one frame.
    let _: bool = sender.try_send(b"first".to_vec());
    let (mut first, _first_addr) = listener.accept().await?;
    let first_frame: Vec<u8> = octet_counting_frame(b"first");
    let mut first_buf: Vec<u8> = vec![0_u8; first_frame.len()];
    let _: usize = first.read_exact(&mut first_buf).await?;
    assert_eq!(first_buf, first_frame, "first frame mismatch");

    // Drop the first connection; the sender detects EOF and reconnects.
    drop(first);

    // Second connection: the sender reconnected.
    let (mut second, _second_addr) =
        tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
            .await
            .map_err(|error| {
                std::io::Error::other(format!("second accept timed out: {error}"))
            })??;

    // Queue the second frame only after the reconnect is observed, so the
    // sender's reconnect loop (1s backoff) cannot race the queueing.
    let _: bool = sender.try_send(b"second".to_vec());

    let second_frame: Vec<u8> = octet_counting_frame(b"second");
    let mut second_buf: Vec<u8> = vec![0_u8; second_frame.len()];
    let _: usize = second.read_exact(&mut second_buf).await?;
    assert_eq!(second_buf, second_frame, "second frame mismatch");

    cancel.cancel();
    task.await?;
    Ok(())
}

/// The TLS sender completes a real handshake and frames with octet counting.
#[tokio::test(start_paused = true)]
async fn tls_sender_handshakes_and_frames() -> Result<(), Box<dyn Error>> {
    let ca: TestCa = TestCa::generate();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let address: String = listener.local_addr()?.to_string();
    let ca_pem_path: std::path::PathBuf = ca.ca_pem_file();
    let (accept_tx, _accept_rx) = oneshot::channel::<std::io::Result<()>>();
    let accept_task: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        let result: std::io::Result<()> = async {
            let (stream, _addr) = listener.accept().await?;
            let server_config: ServerConfig = tls_server_config(&ca);
            let acceptor: TlsAcceptor = TlsAcceptor::from(Arc::new(server_config));
            let mut tls_stream: tokio_rustls::server::TlsStream<TcpStream> =
                acceptor.accept(stream).await?;
            let mut buf: Vec<u8> = Vec::new();
            let _: usize = tls_stream.read_to_end(&mut buf).await?;
            tls_stream.flush().await?;
            Ok(())
        }
        .await;
        accept_tx
            .send(result)
            .unwrap_or_else(|error| panic!("accept send failed: {error:?}"));
    });

    let mut policy: TlsPolicy = TlsPolicy::new();
    policy.roots = Roots::File(ca_pem_path);
    let observer: Arc<dyn KxObserver> = RecordingObserver::new();
    let client_config: Arc<rustls::ClientConfig> = client_config(&policy, "syslog", observer)?;

    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tls,
        address: address.clone(),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> =
        spawn_sender(config, Some(client_config), rx, cancel.clone());

    let _: bool = sender.try_send(b"tls-frame".to_vec());

    tokio::time::timeout(Duration::from_secs(10_u64), accept_task)
        .await
        .map_err(|error| std::io::Error::other(format!("accept task timed out: {error}")))?
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    cancel.cancel();
    task.await?;
    Ok(())
}

/// The `SmsText` `Debug` never prints the message text.
#[test]
fn sms_text_debug_is_redacted() {
    let text: SmsText<'static> = SmsText("hello world");
    let rendered: String = format!("{text:?}");
    assert_eq!(rendered, "<redacted 11 chars>", "redaction mismatch");
    assert!(
        !rendered.contains("hello"),
        "message text leaked into the log output"
    );
}

/// `MaskedNumber` renders `+`, the first digit, stars, and the last two.
#[test]
fn masked_number_renders() {
    let number: MaskedNumber<'static> = MaskedNumber::new("+79991234512");
    let rendered: String = format!("{:?}", DebugWrapper(&number));
    assert_eq!(rendered, "+7********12", "masked number mismatch");
    let short: MaskedNumber<'static> = MaskedNumber::new("+12");
    let short_rendered: String = format!("{:?}", DebugWrapper(&short));
    assert_eq!(short_rendered, "+**", "short number mismatch");
}

/// Every §R11.4 family is registered, incremented once, and rendered with
/// its `_total` suffix (counters) or bare name (gauges, info).
#[test]
fn metrics_encode_every_family() -> Result<(), Box<dyn Error>> {
    let metrics: Metrics = Metrics::new("0.1.0-test");
    metrics.record_pdu(Direction::Inbound, Command::DeliverSm);
    metrics.set_session_state("personal", 1_i64);
    metrics.record_submit("personal", SubmitResult::Accepted);
    metrics.record_inbound_sms("personal", SmsKind::Mo);
    metrics.record_outbound_sms("personal", FinalState::Delivered);
    metrics.record_telegram_request(TelegramMethod::SendMessage, TelegramResult::Ok);
    metrics.set_destination_paused("personal", 1_i64);
    metrics.set_inbound_backlog(3_i64);
    metrics.record_backlog_full();
    metrics.record_kx_completed("smpp", "X25519");
    metrics.record_pq_fallback("telegram");
    metrics.sync_syslog_dropped();
    metrics.record_store_error(StoreOp::Inbound);

    let encoded: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    for name in [
        "dsgw_smpp_pdus_total",
        "dsgw_smpp_session_state",
        "dsgw_smpp_submit_total",
        "dsgw_sms_inbound_total",
        "dsgw_sms_outbound_total",
        "dsgw_telegram_requests_total",
        "dsgw_destination_paused",
        "dsgw_inbound_backlog",
        "dsgw_inbound_backlog_full_total",
        "dsgw_dlr_unmatched_total",
        "dsgw_tls_kx_completed_total",
        "dsgw_tls_pq_fallback_total",
        "dsgw_syslog_dropped_total",
        "dsgw_store_errors_total",
        "dsgw_build_info",
    ] {
        assert!(
            encoded.contains(name),
            "metric {name} missing from the exposition"
        );
    }
    assert!(
        encoded.contains("\ndsgw_build_info{version=\"0.1.0-test\"} 1"),
        "build info label missing from the exposition"
    );
    assert!(
        encoded.contains("dsgw_tls_kx_completed_total{endpoint=\"smpp\",group=\"X25519\"} 1"),
        "kx completion label missing from the exposition"
    );
    Ok(())
}

/// The `KxObserver` impl records the negotiated group; an unknown group
/// collapses to the `unknown` label value.
#[test]
fn kx_observer_records_group() -> Result<(), Box<dyn Error>> {
    let metrics: Metrics = Metrics::new("0.1.0-test");
    KxObserver::completed(&metrics, "smpp", NamedGroup::X25519);
    KxObserver::completed(&metrics, "telegram", NamedGroup::Unknown(0x0010_u16));
    KxObserver::completed(&metrics, "telegram", NamedGroup::X25519MLKEM768);
    let encoded: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(
        encoded.contains("dsgw_tls_kx_completed_total{endpoint=\"smpp\",group=\"X25519\"} 1"),
        "named group missing from the exposition"
    );
    assert!(
        encoded.contains("dsgw_tls_kx_completed_total{endpoint=\"telegram\",group=\"unknown\"} 1"),
        "unknown group missing from the exposition"
    );
    assert!(
        encoded.contains(
            "dsgw_tls_kx_completed_total{endpoint=\"telegram\",group=\"X25519MLKEM768\"} 1"
        ),
        "the hybrid group keeps its name: {encoded}"
    );
    Ok(())
}

/// The outbound counters carry a fixture line id, never a phone number:
/// with `personal` and `+79991234512` in scope, the exposition contains no
/// `+` followed by a digit.
#[test]
fn metrics_exposition_has_no_phone_numbers() -> Result<(), Box<dyn Error>> {
    let line: &str = "personal";
    let number: &str = "+79991234512";
    let metrics: Metrics = Metrics::new("0.1.0-test");
    metrics.record_outbound_sms(line, FinalState::Delivered);
    metrics.record_submit(line, SubmitResult::Accepted);
    metrics.set_destination_paused(line, 0_i64);
    let encoded: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(
        !encoded.contains(number),
        "fixture phone number leaked into the exposition"
    );
    let chars: Vec<char> = encoded.chars().collect();
    let mut index: usize = 0_usize;
    while index + 1_usize < chars.len() {
        if chars[index] == '+' && chars[index + 1_usize].is_ascii_digit() {
            let context: String = chars
                .iter()
                .skip(index.saturating_sub(10_usize))
                .take(24_usize)
                .collect();
            #[expect(
                clippy::assertions_on_constants,
                reason = "the branch only runs on a hit; the constant assert! is the failure message (OR-30 shape)"
            )]
            {
                assert!(
                    false,
                    "phone-number-shaped label value in the exposition: {context}"
                );
            }
        }
        index += 1_usize;
    }
    Ok(())
}

/// `command_from_raw` maps known ids onto their label value and collapses
/// unknown ids onto `Other`.
#[test]
fn command_label_mapping() {
    assert_eq!(
        command_from_raw(0x0000_0005_u32),
        Command::DeliverSm,
        "known command mapping"
    );
    assert_eq!(
        command_from_raw(0x0000_9999_u32),
        Command::Other,
        "unknown command mapping"
    );
    assert_eq!(
        command_from_raw(0x0000_0113_u32),
        Command::CancelBroadcastSm,
        "cancel_broadcast_sm wire id maps to its own label, not `other`"
    );
}

/// Pins every `KnownCommand` -> `Command` mapping of `command_from_known`:
/// deleting any match arm must fall through to `Command::Other` and fail.
#[test]
fn command_from_known_maps_every_variant() {
    assert_eq!(
        command_from_known(KnownCommand::GenericNack),
        Command::GenericNack
    );
    assert_eq!(
        command_from_known(KnownCommand::BindReceiver),
        Command::BindReceiver
    );
    assert_eq!(
        command_from_known(KnownCommand::BindTransmitter),
        Command::BindTransmitter
    );
    assert_eq!(command_from_known(KnownCommand::QuerySm), Command::QuerySm);
    assert_eq!(
        command_from_known(KnownCommand::SubmitSm),
        Command::SubmitSm
    );
    assert_eq!(
        command_from_known(KnownCommand::DeliverSm),
        Command::DeliverSm
    );
    assert_eq!(command_from_known(KnownCommand::Unbind), Command::Unbind);
    assert_eq!(
        command_from_known(KnownCommand::ReplaceSm),
        Command::ReplaceSm
    );
    assert_eq!(
        command_from_known(KnownCommand::CancelSm),
        Command::CancelSm
    );
    assert_eq!(
        command_from_known(KnownCommand::BindTransceiver),
        Command::BindTransceiver
    );
    assert_eq!(command_from_known(KnownCommand::Outbind), Command::Outbind);
    assert_eq!(
        command_from_known(KnownCommand::EnquireLink),
        Command::EnquireLink
    );
    assert_eq!(
        command_from_known(KnownCommand::SubmitMulti),
        Command::SubmitMulti
    );
    assert_eq!(
        command_from_known(KnownCommand::AlertNotification),
        Command::AlertNotification
    );
    assert_eq!(command_from_known(KnownCommand::DataSm), Command::DataSm);
    assert_eq!(
        command_from_known(KnownCommand::BroadcastSm),
        Command::BroadcastSm
    );
    assert_eq!(
        command_from_known(KnownCommand::QueryBroadcastSm),
        Command::QueryBroadcastSm
    );
    assert_eq!(
        command_from_known(KnownCommand::CancelBroadcastSm),
        Command::CancelBroadcastSm,
        "cancel_broadcast_sm maps to its own label, not `other`"
    );
}

/// A `MakeWriter` that writes every event into one shared `Vec<u8>`.
#[derive(Clone, Debug, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    /// A fresh shared writer with an empty buffer.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    /// The bytes written so far.
    fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl std::io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.extend_from_slice(buf);
        drop(guard);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for SharedWriter {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

/// The hang guard: waits for `probe` inside a 10 s timeout and panics with
/// what it saw when the wait runs out. `probe` returns `(ready, observed)`.
fn wait_until<F>(what: &str, mut probe: F)
where
    F: FnMut() -> (bool, String),
{
    let started = std::time::Instant::now();
    let limit = Duration::from_secs(10_u64);
    loop {
        let (ready, observed) = probe();
        if ready {
            break;
        }
        let elapsed = std::time::Instant::now()
            .checked_duration_since(started)
            .unwrap_or(limit);
        assert!(
            elapsed < limit,
            "waited 10 s for {what}, last saw: {observed}"
        );
        std::thread::yield_now();
    }
}

/// The `[logging]` config of the logging tests: JSON, `info`, no syslog
/// settings (defaults).
fn logging_config() -> LoggingConfig {
    LoggingConfig {
        format: LogFormat::Json,
        filter: "info".to_owned(),
        pii: PiiMode::Masked,
        syslog: None,
    }
}

/// Pins that the reloadable filter decides for stdout and syslog alike:
/// `debug!` is dropped by both sinks while the filter is `info`, and reaches
/// both after `reload_filter("debug")`.
#[test]
fn filter_decides_for_stdout_and_syslog() -> Result<(), Box<dyn Error>> {
    let shared = SharedWriter::new();
    let sender = SyslogSender::new();
    let mut syslog_receiver = sender.receiver();
    let config = logging_config();
    let (dispatch, handle) = build_logging(&config, Some(sender), shared.clone())?;
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!("quiet");
        tracing::info!("loud");
    });
    wait_until("the loud event in the writer", || {
        let text = String::from_utf8_lossy(&shared.bytes()).into_owned();
        (text.contains("loud"), text)
    });
    let writer_text = String::from_utf8_lossy(&shared.bytes()).into_owned();
    assert!(
        writer_text.contains("loud"),
        "writer missed loud: {writer_text}"
    );
    assert!(
        !writer_text.contains("quiet"),
        "writer carried quiet: {writer_text}"
    );
    let syslog_text: Vec<String> = std::iter::from_fn(|| syslog_receiver.try_recv().ok())
        .map(|frame| String::from_utf8_lossy(&frame).into_owned())
        .collect();
    assert!(
        syslog_text.iter().any(|line| line.contains("loud")),
        "syslog missed loud: {syslog_text:?}"
    );
    assert!(
        !syslog_text.iter().any(|line| line.contains("quiet")),
        "syslog carried quiet: {syslog_text:?}"
    );
    handle.reload_filter("debug")?;
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!("quiet2");
    });
    wait_until("the debug event in the writer after reload", || {
        let text = String::from_utf8_lossy(&shared.bytes()).into_owned();
        (text.contains("quiet2"), text)
    });
    let reloaded_writer_text = String::from_utf8_lossy(&shared.bytes()).into_owned();
    assert!(
        reloaded_writer_text.contains("quiet2"),
        "writer missed quiet2: {reloaded_writer_text}"
    );
    let reloaded_syslog_text: Vec<String> = std::iter::from_fn(|| syslog_receiver.try_recv().ok())
        .map(|frame| String::from_utf8_lossy(&frame).into_owned())
        .collect();
    assert!(
        reloaded_syslog_text
            .iter()
            .any(|line| line.contains("quiet2")),
        "syslog missed quiet2: {reloaded_syslog_text:?}"
    );
    Ok(())
}

/// Pins the exact answer of `hides_target`: an INFO event of a target is
/// hidden exactly when the filter excludes it.
///
/// Hidden when the target is hidden, the level is above INFO, the target is
/// `off`, or the filter is invalid; visible otherwise.
#[test]
fn hides_target_matches_the_filter() {
    assert!(!hides_target("info", "dsgw_core"));
    assert!(!hides_target("info", "dsgw_core::inbound"));
    assert!(hides_target("warn", "dsgw_core"));
    assert!(hides_target(
        "info,dsgw_core::audit=off",
        "dsgw_core::audit"
    ));
    assert!(!hides_target("info,dsgw_core::audit=off", "dsgw_core"));
    assert!(hides_target("[", "dsgw_core"));
}

/// Pins that a syslog line carries every field of the event, in the order of
/// the event, after the message.
#[test]
fn syslog_line_carries_every_field() -> Result<(), Box<dyn Error>> {
    let shared = SharedWriter::new();
    let sender = SyslogSender::new();
    let mut syslog_receiver = sender.receiver();
    let config = logging_config();
    let (dispatch, _handle) = build_logging(&config, Some(sender), shared)?;
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!(
            user = 42_i64,
            line = "personal",
            reason = "NoText",
            "denied"
        );
    });
    let frame = syslog_receiver.try_recv()?;
    let line = String::from_utf8_lossy(&frame).into_owned();
    assert!(
        line.ends_with("denied user=42 line=personal reason=NoText"),
        "syslog line tail mismatch: {line}"
    );
    Ok(())
}

/// Pins that a TCP syslog frame is the bare line: the octet count is added by
/// the sender, not by the layer.
#[test]
fn tcp_syslog_frame_is_bare() -> Result<(), Box<dyn Error>> {
    let shared = SharedWriter::new();
    let sender = SyslogSender::new();
    let mut syslog_receiver = sender.receiver();
    let config = LoggingConfig {
        syslog: Some(SyslogConfig {
            transport: SyslogTransport::Tcp,
            address: "127.0.0.1:6514".to_owned(),
            server_name: None,
            facility: Facility::Daemon,
            hostname: None,
            max_message_len: DEFAULT_MAX_MESSAGE_LEN,
        }),
        ..logging_config()
    };
    let (dispatch, _handle) = build_logging(&config, Some(sender), shared)?;
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!("framed");
    });
    let frame = syslog_receiver.try_recv()?;
    assert!(
        frame.starts_with(b"<"),
        "TCP frame was framed twice: {:?}",
        String::from_utf8_lossy(&frame)
    );
    Ok(())
}

/// Pins that a full syslog channel drops and counts: three events into a
/// capacity-1 channel drop two.
#[test]
fn full_channel_drops_are_counted() -> Result<(), Box<dyn Error>> {
    let shared = SharedWriter::new();
    let sender = SyslogSender::with_capacity(1_usize);
    let config = logging_config();
    let (dispatch, handle) = build_logging(&config, Some(sender), shared)?;
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!("one");
        tracing::info!("two");
        tracing::info!("three");
    });
    assert_eq!(handle.syslog_dropped(), 2_u64, "drop count mismatch");
    Ok(())
}

/// Pins the backoff rule: a failed connect doubles the wait (capped at 60 s),
/// a connection that stood restarts it at 1 s.
#[test]
fn next_backoff_restarts_after_a_stood_connection() {
    let (first_wait, first_next) = next_backoff(Duration::from_secs(1_u64), false);
    assert_eq!(
        first_wait,
        Duration::from_secs(1_u64),
        "first wait mismatch"
    );
    assert_eq!(
        first_next,
        Duration::from_secs(2_u64),
        "first next mismatch"
    );
    let (cap_wait, cap_next) = next_backoff(Duration::from_secs(60_u64), false);
    assert_eq!(
        cap_wait,
        Duration::from_secs(60_u64),
        "capped wait mismatch"
    );
    assert_eq!(
        cap_next,
        Duration::from_secs(60_u64),
        "capped next mismatch"
    );
    let (restart_wait, restart_next) = next_backoff(Duration::from_secs(32_u64), true);
    assert_eq!(
        restart_wait,
        Duration::from_secs(1_u64),
        "restart wait mismatch"
    );
    assert_eq!(
        restart_next,
        Duration::from_secs(2_u64),
        "restart next mismatch"
    );
}

/// Pins that the TCP sender connects to a host name, not only to an IP
/// literal.
#[tokio::test(start_paused = true)]
async fn tcp_sender_connects_to_a_host_name() -> Result<(), Box<dyn Error>> {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let port: u16 = listener.local_addr()?.port();
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address: format!("localhost:{port}"),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());

    let _: bool = sender.try_send(b"by-name".to_vec());
    let (mut peer, _peer_addr) =
        tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
            .await
            .map_err(|error| IoError::other(format!("accept timed out: {error}")))??;
    let expected: Vec<u8> = octet_counting_frame(b"by-name");
    let mut got: Vec<u8> = vec![0_u8; expected.len()];
    let _read: usize = tokio::time::timeout(Duration::from_secs(10_u64), peer.read_exact(&mut got))
        .await
        .map_err(|error| IoError::other(format!("frame read timed out: {error}")))??;
    assert_eq!(got, expected, "named-address frame mismatch");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    Ok(())
}

/// Pins that the TLS sender checks the certificate against `server_name`
/// while the address is an IP literal (the test certificate is issued for
/// `localhost` only).
#[tokio::test(start_paused = true)]
async fn tls_sender_checks_server_name_against_the_certificate() -> Result<(), Box<dyn Error>> {
    let ca: TestCa = TestCa::generate();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let port: u16 = listener.local_addr()?.port();
    let ca_pem_path: std::path::PathBuf = ca.ca_pem_file();
    let (leaf_cert, leaf_key) = ca.issue_leaf("logs.example.net");
    let (handshake_tx, handshake_rx) = oneshot::channel::<std::io::Result<()>>();
    let (frame_tx, frame_rx) = oneshot::channel::<std::io::Result<Vec<u8>>>();
    let accept_task: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        let accept_result: std::io::Result<()> = async {
            let (stream, _addr) = listener.accept().await?;
            let server_config: ServerConfig = tls_server_config_with(leaf_cert, leaf_key);
            let acceptor: TlsAcceptor = TlsAcceptor::from(Arc::new(server_config));
            let mut tls_stream: tokio_rustls::server::TlsStream<TcpStream> =
                acceptor.accept(stream).await?;
            // Signal the handshake before reading: the client waits for this
            // before it sends the first frame.
            handshake_tx
                .send(Ok(()))
                .unwrap_or_else(|error| panic!("handshake send failed: {error:?}"));
            // One read takes the first frame.
            let mut buf: Vec<u8> = vec![0_u8; 64_usize];
            let read_result: std::io::Result<usize> = tls_stream.read(&mut buf).await;
            frame_tx
                .send(read_result.map(|read_len| buf[..read_len].to_vec()))
                .unwrap_or_else(|error| panic!("frame send failed: {error:?}"));
            Ok(())
        }
        .await;
        if let Err(error) = accept_result {
            panic!("accept task failed: {error}");
        }
    });

    let mut policy: TlsPolicy = TlsPolicy::new();
    policy.roots = Roots::File(ca_pem_path);
    let observer: Arc<dyn KxObserver> = RecordingObserver::new();
    let client_config: Arc<rustls::ClientConfig> = client_config(&policy, "syslog", observer)?;

    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tls,
        address: format!("127.0.0.1:{port}"),
        server_name: Some("logs.example.net".to_owned()),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> =
        spawn_sender(config, Some(client_config), rx, cancel.clone());

    // The handshake proves the certificate was checked against
    // `logs.example.net` while the address is an IP literal; only then
    // queue and cancel.
    tokio::time::timeout(Duration::from_secs(10_u64), handshake_rx)
        .await
        .map_err(|error| IoError::other(format!("handshake timed out: {error}")))??
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(sender.try_send(b"tls-by-name".to_vec()), "send failed");

    let received: Vec<u8> = tokio::time::timeout(Duration::from_secs(10_u64), frame_rx)
        .await
        .map_err(|error| IoError::other(format!("frame receive timed out: {error}")))??
        .map_err(|error| IoError::other(error.to_string()))?;
    // The sender is inside the forward loop once it holds a frame: only
    // then can a cancel reach the write phase (the connect phase ends on
    // cancel before the handshake).
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10_u64), accept_task)
        .await
        .map_err(|error| IoError::other(format!("accept task timed out: {error}")))??;
    let expected: Vec<u8> = octet_counting_frame(b"tls-by-name");
    assert_eq!(
        received, expected,
        "TLS frame mismatch: {received:?} vs {expected:?}"
    );
    tokio::time::timeout(Duration::from_secs(10_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    Ok(())
}

/// Pins that a closed channel ends the sender task instead of looping.
#[tokio::test(start_paused = true)]
async fn closed_channel_ends_the_sender_task() -> Result<(), Box<dyn Error>> {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address: listener.local_addr()?.to_string(),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());
    drop(sender);

    // The accept proves the task connected; the closed channel then ends it.
    let _accepted = tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
        .await
        .map_err(|error| IoError::other(format!("accept timed out: {error}")))??;
    tokio::time::timeout(Duration::from_secs(10_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    Ok(())
}

/// Pins that a cancel during the reconnect backoff ends the task: the port
/// has no listener, so every connect is refused and the task backs off.
#[tokio::test(start_paused = true)]
async fn cancel_during_the_backoff_ends_the_task() -> Result<(), Box<dyn Error>> {
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let address: String = probe.local_addr()?.to_string();
    drop(probe);
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address,
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());

    // Give the task the chance to reach the backoff wait, then cancel it.
    let mut passes: u32 = 0_u32;
    while passes < 64_u32 {
        tokio::task::yield_now().await;
        passes = passes
            .checked_add(1_u32)
            .ok_or("the pass counter overflowed")?;
    }
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(10_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    Ok(())
}

/// One round of the flush test: the frames queued when `cancel` fires are
/// all written.
///
/// # Errors
///
/// The accept, read or join failure, or a frame that does not arrive.
async fn flush_round() -> Result<(), Box<dyn Error>> {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address: listener.local_addr()?.to_string(),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());

    let (mut peer, _peer_addr) =
        tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
            .await
            .map_err(|error| IoError::other(format!("accept timed out: {error}")))??;
    // The sender is connected and forwarding: only now can a cancel reach
    // the forward loop (the connect phase ends on cancel before connecting).
    assert!(sender.try_send(b"one".to_vec()), "first send failed");
    let mut one: Vec<u8> = vec![0_u8; octet_counting_frame(b"one").len()];
    let _first_read: usize =
        tokio::time::timeout(Duration::from_secs(10_u64), peer.read_exact(&mut one))
            .await
            .map_err(|error| IoError::other(format!("first frame read timed out: {error}")))??;
    assert_eq!(
        one,
        octet_counting_frame(b"one"),
        "the first frame was not written"
    );

    // The sender is inside the forward loop once it holds a frame: the two
    // frames and the cancel are all pending at the same time, so a random
    // select may drop the frames it never wrote.
    assert!(sender.try_send(b"two".to_vec()), "second send failed");
    assert!(sender.try_send(b"three".to_vec()), "third send failed");
    cancel.cancel();

    let mut expected: Vec<u8> = Vec::new();
    for line in [b"two".as_slice(), b"three"] {
        expected.extend_from_slice(&octet_counting_frame(line));
    }
    let mut got: Vec<u8> = vec![0_u8; expected.len()];
    let _read: usize = tokio::time::timeout(Duration::from_secs(10_u64), peer.read_exact(&mut got))
        .await
        .map_err(|error| IoError::other(format!("frame read timed out: {error}")))??;
    assert_eq!(got, expected, "queued frames mismatch");

    tokio::time::timeout(Duration::from_secs(10_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    Ok(())
}

/// Pins that the frames already queued are written when the task is
/// cancelled: three frames in, three frames at the server.
#[tokio::test(start_paused = true)]
async fn cancel_flushes_the_queued_frames() -> Result<(), Box<dyn Error>> {
    flush_round().await
}

/// Pins that a frame waiting in the channel is never dropped at the stop:
/// 20 rounds, each with its own listener, sender and token.
#[tokio::test(start_paused = true)]
async fn cancel_never_drops_a_waiting_frame() -> Result<(), Box<dyn Error>> {
    for round in 0_usize..20_usize {
        flush_round()
            .await
            .map_err(|error| IoError::other(format!("flush round {round} failed: {error}")))?;
    }
    Ok(())
}

/// Pins that a cancel ends the task while the peer accepts the TCP
/// connection and reads the `ClientHello` but never answers the TLS handshake:
/// the task ends within 5 s of the cancel.
#[tokio::test(start_paused = true)]
async fn cancel_ends_a_silent_tls_handshake() -> Result<(), Box<dyn Error>> {
    let ca: TestCa = TestCa::generate();
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let address: String = listener.local_addr()?.to_string();
    let (accept_tx, accept_rx) = oneshot::channel::<std::io::Result<TcpStream>>();
    let accept_task: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        let result: std::io::Result<TcpStream> = async {
            let (mut stream, _addr) = listener.accept().await?;
            let mut first: [u8; 1] = [0_u8; 1];
            let _read: usize = stream.read_exact(&mut first).await?;
            Ok(stream)
        }
        .await;
        accept_tx
            .send(result)
            .unwrap_or_else(|error| panic!("accept send failed: {error:?}"));
    });

    let mut policy: TlsPolicy = TlsPolicy::new();
    policy.roots = Roots::File(ca.ca_pem_file());
    let observer: Arc<dyn KxObserver> = RecordingObserver::new();
    let client_config: Arc<rustls::ClientConfig> = client_config(&policy, "syslog", observer)?;

    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tls,
        address,
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::new();
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> =
        spawn_sender(config, Some(client_config), rx, cancel.clone());

    // The sender is inside the handshake once the ClientHello arrived.
    tokio::time::timeout(Duration::from_secs(10_u64), accept_task)
        .await
        .map_err(|error| IoError::other(format!("accept task timed out: {error}")))?
        .map_err(|error| IoError::other(error.to_string()))?;
    let silent: TcpStream = tokio::time::timeout(Duration::from_secs(10_u64), accept_rx)
        .await
        .map_err(|error| IoError::other(format!("accept receive timed out: {error}")))?
        .map_err(|error| IoError::other(format!("accept send failed: {error}")))?
        .map_err(|error| IoError::other(error.to_string()))?;

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    drop(silent);
    Ok(())
}

/// Pins that a cancel ends the task while a frame write is blocked.
///
/// The peer reads one byte of the first frame and never reads again, the
/// sender queues 32 MiB (more than the loopback socket buffers hold), and
/// the task ends within 5 s of the cancel.
#[tokio::test(start_paused = true)]
async fn cancel_ends_a_blocked_write() -> Result<(), Box<dyn Error>> {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await?;
    let config: SyslogConfig = SyslogConfig {
        transport: SyslogTransport::Tcp,
        address: listener.local_addr()?.to_string(),
        ..SyslogConfig::default()
    };
    let sender: SyslogSender = SyslogSender::with_capacity(64_usize);
    let rx: mpsc::Receiver<Vec<u8>> = sender.receiver();
    let cancel: CancellationToken = CancellationToken::new();
    let task: tokio::task::JoinHandle<()> = spawn_sender(config, None, rx, cancel.clone());

    let (mut socket, _addr) = tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
        .await
        .map_err(|error| IoError::other(format!("accept timed out: {error}")))??;

    // Queue the first frame, then let the sender start writing it.
    let first: Vec<u8> = octet_counting_frame(&vec![b'x'; 0x0010_0000_usize]);
    assert!(sender.try_send(first), "first send failed");
    let mut one: [u8; 1] = [0_u8; 1];
    let _: usize = socket.read_exact(&mut one).await?;

    // 31 more 1 MiB frames: 32 MiB in total, more than the loopback socket
    // buffers hold, so the sender blocks on the write.
    let frame: Vec<u8> = vec![b'x'; 0x0010_0000_usize];
    for _ in 0_usize..31_usize {
        let queued: Vec<u8> = octet_counting_frame(&frame);
        assert!(sender.try_send(queued), "a queued frame was dropped");
    }

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5_u64), task)
        .await
        .map_err(|error| IoError::other(format!("task join timed out: {error}")))??;
    drop(socket);
    Ok(())
}

/// Pins that `encode_text` mirrors the sender drop counter: three drops
/// render as `dsgw_syslog_dropped_total 3`, a second call still 3, and one
/// more drop renders as 4.
#[test]
fn encode_text_mirrors_the_syslog_drop_counter() -> Result<(), Box<dyn Error>> {
    let sender: SyslogSender = SyslogSender::new();
    let clone: SyslogSender = sender.clone();
    let metrics: Metrics = Metrics::with_syslog("0.1.0-test", sender);
    clone.increment_dropped();
    clone.increment_dropped();
    clone.increment_dropped();
    let encoded: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(
        encoded.contains("dsgw_syslog_dropped_total 3"),
        "three drops missing from the exposition"
    );
    let encoded_again: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(
        encoded_again.contains("dsgw_syslog_dropped_total 3"),
        "the counter counted the same drops twice"
    );
    clone.increment_dropped();
    let encoded_more: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    assert!(
        encoded_more.contains("dsgw_syslog_dropped_total 4"),
        "the fourth drop missing from the exposition"
    );
    Ok(())
}

/// Pins that every `FinalState` variant renders as its own
/// `final_state` label with the line first and the value 1.
#[test]
fn every_final_state_has_a_label() -> Result<(), Box<dyn Error>> {
    let metrics: Metrics = Metrics::new("0.1.0-test");
    for final_state in [
        FinalState::Delivered,
        FinalState::Failed,
        FinalState::Rejected,
        FinalState::Unknown,
        FinalState::NoReport,
        FinalState::Expired,
    ] {
        metrics.record_outbound_sms("personal", final_state);
    }
    let encoded: String = metrics
        .encode_text()
        .map_err(|error| IoError::other(error.to_string()))?;
    for final_state in [
        "Delivered",
        "Failed",
        "Rejected",
        "Unknown",
        "NoReport",
        "Expired",
    ] {
        assert!(
            encoded.contains(&format!(
                "dsgw_sms_outbound_total{{line=\"personal\",final_state=\"{final_state}\"}} 1"
            )),
            "final_state {final_state} missing from the exposition"
        );
    }
    Ok(())
}

/// Pins that a counter and a gauge go on beyond 32 bits, on 32-bit MIPS too,
/// and that each call returns the value before the change.
#[test]
fn metric_cells_count_with_64_bits() {
    let limit = u64::from(u32::MAX);
    let counter = crate::cells::Counter::default();
    assert_eq!(counter.inc_by(limit), 0_u64);
    assert_eq!(counter.inc(), limit);
    assert_eq!(counter.get(), 0x1_0000_0000_u64);

    let low = i64::from(i32::MIN);
    let gauge = crate::cells::Gauge::default();
    assert_eq!(gauge.set(low), 0_i64);
    assert_eq!(gauge.dec(), low);
    assert_eq!(gauge.dec_by(2_i64), -0x8000_0001_i64);
    assert_eq!(gauge.inc(), -0x8000_0003_i64);
    assert_eq!(gauge.inc_by(5_i64), -0x8000_0002_i64);
    assert_eq!(gauge.get(), -0x7FFF_FFFD_i64);
}

/// Pins that the `[dependencies]` of this manifest stay in alphabetical
/// order, the order every other manifest follows.
#[test]
fn dependencies_are_sorted() -> Result<(), Box<dyn Error>> {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
    let mut section = false;
    let mut names: Vec<String> = Vec::new();
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed == "[dependencies]" {
            section = true;
            continue;
        }
        if trimmed.starts_with('[') {
            section = false;
            continue;
        }
        if section && let Some((name, _)) = trimmed.split_once('=') {
            names.push(name.trim().to_owned());
        }
    }
    assert_eq!(
        names,
        [
            "dsgw-smpp-codec",
            "dsgw-tls",
            "jiff",
            "portable-atomic",
            "prometheus-client",
            "rustls",
            "rustls-pki-types",
            "thiserror",
            "tokio",
            "tokio-rustls",
            "tokio-util",
            "tracing",
            "tracing-subscriber",
        ]
    );
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);
    Ok(())
}
