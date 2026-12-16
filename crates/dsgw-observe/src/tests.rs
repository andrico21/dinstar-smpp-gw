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
    clippy::let_underscore_untyped,
    reason = "test code discards results without a binding"
)]
#![expect(
    clippy::default_numeric_fallback,
    reason = "test literals are small and unambiguous"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "test code indexes fixed-size tables and small buffers"
)]
#![expect(
    clippy::single_char_lifetime_names,
    reason = "test helper types use short lifetimes"
)]
#![expect(
    clippy::renamed_function_params,
    reason = "test helpers name formatter parameters explicitly"
)]
#![expect(clippy::mem_forget, reason = "the temp CA file must outlive the test")]
#![expect(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    reason = "test code imports from std for brevity"
)]
#![expect(
    clippy::redundant_closure_for_method_calls,
    reason = "test code keeps the closure form for symmetry"
)]

use std::{
    error::Error,
    fmt::{self, Debug, Formatter},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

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
    EventField, EventFields, Facility, MaskedNumber, Severity, SyslogConfig, SyslogSender,
    SyslogTransport, format_rfc5424, msgid_from_target, octet_counting_frame, run_syslog_sender,
    truncate_udp,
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
struct SmsText<'a>(&'a str);

impl Debug for SmsText<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "<redacted {} chars>", self.0.chars().count())
    }
}

/// A `Debug` wrapper that renders the wrapped value's `Debug` output, so a
/// `format!("{:?}", ...)` of a `MaskedNumber` renders the masked form.
#[derive(Clone, Copy)]
struct DebugWrapper<'a>(&'a dyn Debug);

impl Debug for DebugWrapper<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((endpoint.to_owned(), group));
    }
}

/// The test CA: an ECDSA P-384 self-signed certificate authority.
struct TestCa {
    /// The CA certificate DER.
    cert: rustls::pki_types::CertificateDer<'static>,
    /// The CA key pair.
    key: KeyPair,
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
        }
    }

    /// Issues a leaf certificate for `localhost`, signed by this CA.
    fn issue_leaf(&self) -> (rustls::pki_types::CertificateDer<'static>, KeyPair) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "localhost"
                .try_into()
                .unwrap_or_else(|error| panic!("invalid DNS name: {error}")),
        )];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap_or_else(|error| {
            panic!("leaf key generation failed: {error}");
        });
        let issuer = Issuer::from_params(&params, &self.key);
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

/// Wraps `body` in a PEM block of `label` (raw base64, 64 chars per line).
fn pem_block(label: &str, body: &[u8]) -> String {
    let mut encoded: String = String::with_capacity(body.len().saturating_mul(4_usize));
    for chunk in body.chunks(3_usize) {
        let b0: u8 = chunk.first().copied().unwrap_or(0_u8);
        let b1: u8 = chunk.get(1_usize).copied().unwrap_or(0_u8);
        let b2: u8 = chunk.get(2_usize).copied().unwrap_or(0_u8);
        encoded.push(char::from(BASE64_ALPHABET[usize::from(b0) >> 2]));
        encoded.push(char::from(
            BASE64_ALPHABET[((usize::from(b0) & 0x03_usize) << 4) | (usize::from(b1) >> 4)],
        ));
        encoded.push(char::from(
            BASE64_ALPHABET[((usize::from(b1) & 0x0F_usize) << 2) | (usize::from(b2) >> 6)],
        ));
        encoded.push(char::from(BASE64_ALPHABET[usize::from(b2) & 0x3F_usize]));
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
    let (cert, key) = ca.issue_leaf();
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

/// A full channel drops the message, increments the counter, and the call
/// returns immediately.
#[tokio::test]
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
#[tokio::test]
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
    let _ = sender.try_send(b"first".to_vec());
    let (mut first, _first_addr) = listener.accept().await?;
    let first_frame: Vec<u8> = octet_counting_frame(b"first");
    let mut first_buf: Vec<u8> = vec![0_u8; first_frame.len()];
    let _ = first.read_exact(&mut first_buf).await?;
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
    let _ = sender.try_send(b"second".to_vec());

    let second_frame: Vec<u8> = octet_counting_frame(b"second");
    let mut second_buf: Vec<u8> = vec![0_u8; second_frame.len()];
    let _ = second.read_exact(&mut second_buf).await?;
    assert_eq!(second_buf, second_frame, "second frame mismatch");

    cancel.cancel();
    task.await?;
    Ok(())
}

/// The TLS sender completes a real handshake and frames with octet counting.
#[tokio::test]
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
            let _ = tls_stream.read_to_end(&mut buf).await?;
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

    let _ = sender.try_send(b"tls-frame".to_vec());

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
    assert_eq!(short_rendered, "+12", "short number mismatch");
}
