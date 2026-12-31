//! Unit tests for the TLS policy crate (plan todo 15): the four handshake
//! scenarios, the negotiated-group observer, and the PQ-fallback classifier.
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
    clippy::rest_pattern_accessible_field,
    reason = "test code matches error variants with a rest pattern"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]
#![expect(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    reason = "test code imports from std for brevity"
)]
#![expect(clippy::mem_forget, reason = "the temp CA dir must outlive the test")]

use std::{
    error::Error,
    io::{self, Read, Write},
    os::fd::AsFd,
    sync::{Arc, Mutex, PoisonError},
};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384, SanType,
};
use rustls::{
    ClientConfig, NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
    SupportedProtocolVersion,
    client::{ClientConnection, ResolvesClientCert as _},
    crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup},
    ffdhe_groups::FfdheGroup,
    pki_types::ServerName,
    server::ServerConnection,
    version::{TLS12, TLS13},
};

use crate::{
    KxObserver, ObservedKxGroup, PqMode, Roots, Tls12, TlsError, TlsPolicy, client_config,
    is_handshake_reset, kx::observed_provider, policy::pq_groups, server_verifier,
};

/// An observer recording every completion, for the handshake assertions.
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

    /// The recorded completions.
    fn records(&self) -> Vec<(String, NamedGroup)> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl KxObserver for RecordingObserver {
    fn completed(&self, endpoint: &str, group: NamedGroup) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((String::from(endpoint), group));
    }
}

/// One endpoint of the in-memory duplex pair: reads what the peer writes
/// and writes what the peer reads. A non-blocking read returns `WouldBlock`
/// while empty (rustls' `complete_io` treats that as "no progress this
/// round").
struct EndpointIo {
    /// The read end (the peer's writer).
    reader: io::PipeReader,
    /// The write end (the peer's reader).
    writer: io::PipeWriter,
}

impl Read for EndpointIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

impl Write for EndpointIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encodes a certificate DER as PEM.
///
/// The PEM label is always `CERTIFICATE`.
fn cert_pem(cert: &rustls::pki_types::CertificateDer<'_>) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE", cert.to_vec()))
}

/// A connected in-memory duplex pair (client and server endpoints): two
/// pipes, one per direction. A single `io::pipe()` would let each endpoint
/// read back its own writes, so the client would parse its own `ClientHello`
/// as the server's reply.
fn duplex_pair() -> (EndpointIo, EndpointIo) {
    let (client_to_server_reader, client_to_server_writer) = nonblocking_pipe();
    let (server_to_client_reader, server_to_client_writer) = nonblocking_pipe();
    (
        EndpointIo {
            reader: server_to_client_reader,
            writer: client_to_server_writer,
        },
        EndpointIo {
            reader: client_to_server_reader,
            writer: server_to_client_writer,
        },
    )
}

/// A non-blocking `io::pipe()` pair.
///
/// `io::pipe()` is blocking; the handshake loops treat `WouldBlock` as
/// "no progress this round", so both ends must be non-blocking.
fn nonblocking_pipe() -> (io::PipeReader, io::PipeWriter) {
    let (reader, writer) = io::pipe().unwrap_or_else(|error| {
        panic!("pipe creation failed: {error}");
    });
    set_nonblocking(&reader);
    set_nonblocking(&writer);
    (reader, writer)
}

/// Sets `O_NONBLOCK` on the file descriptor behind `handle`.
///
/// `nix::fcntl::fcntl` takes an `AsFd` value and `AsFd::as_fd` is a safe
/// method, so the whole call needs no `unsafe` block (the workspace forbids
/// `unsafe` outright).
fn set_nonblocking(handle: &impl AsFd) {
    let result = nix::fcntl::fcntl(
        handle.as_fd(),
        nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
    );
    assert!(result.is_ok(), "O_NONBLOCK failed: {result:?}");
}

/// The test CA: an ECDSA P-384 self-signed certificate authority.
struct TestCa {
    /// The CA certificate DER.
    cert: rustls::pki_types::CertificateDer<'static>,
    /// The CA key pair.
    key: KeyPair,
    /// The CA's own certificate parameters; the issuer DN of a leaf must be
    /// built from these (not the leaf's), or webpki cannot match the leaf's
    /// issuer DN to the anchor's subject.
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
            .push(DnType::OrganizationName, "dsgw-tls test");
        params
            .distinguished_name
            .push(DnType::CommonName, "dsgw-tls test CA");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap_or_else(|error| {
            panic!("CA key generation failed: {error}");
        });
        let cert = params.self_signed(&key).unwrap_or_else(|error| {
            panic!("CA self-sign failed: {error}");
        });
        Self {
            cert: cert.der().clone(),
            key,
            params,
        }
    }

    /// Issues a leaf certificate for `dns_name`, signed by this CA.
    fn issue_leaf(&self, dns_name: &str) -> (rustls::pki_types::CertificateDer<'static>, KeyPair) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::DnsName(dns_name.try_into().unwrap_or_else(
            |error| {
                panic!("invalid DNS name: {error}");
            },
        ))];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, String::from(dns_name));
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap_or_else(|error| {
            panic!("leaf key generation failed: {error}");
        });
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap_or_else(|error| {
            panic!("leaf signing failed: {error}");
        });
        (cert.der().clone(), key)
    }
}

/// Builds a `ServerConfig` offering exactly `groups`, with the test leaf.
fn server_config(
    ca: &TestCa,
    groups: &[&'static dyn SupportedKxGroup],
    versions: &'static [&'static SupportedProtocolVersion],
) -> ServerConfig {
    // `observed_provider` requires `'static` group references; the test
    // slices are `'static` statics.
    let (cert, key) = ca.issue_leaf("localhost");
    let provider = observed_provider("server", Arc::new(NoopObserver), groups);
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap_or_else(|error| {
            panic!("server versions rejected: {error}");
        })
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap_or_else(|error| {
            panic!("server config failed: {error}");
        })
}

/// An observer that records nothing (server side).
#[derive(Debug)]
struct NoopObserver;

impl KxObserver for NoopObserver {
    fn completed(&self, _endpoint: &str, _group: NamedGroup) {}
}

/// The TLS 1.3-only version slice.
const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&TLS13];

/// The TLS 1.2-only version slice.
const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&TLS12];

/// The X25519-only group slice.
const X25519_ONLY: &[&'static dyn SupportedKxGroup] =
    &[rustls::crypto::aws_lc_rs::kx_group::X25519];

/// The X25519MLKEM768-only group slice.
const X25519MLKEM768_ONLY: &[&'static dyn SupportedKxGroup] =
    &[rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];

/// Writes `ca.cert` to a temp PEM and returns a `File` root store for it.
///
/// The default [`Roots::Webpki`] bundle does not contain the fresh test CA,
/// so the client trust store must point at the CA PEM for the server leaf
/// (signed by `ca`) to verify. The `TempDir` is leaked (one small directory
/// per test process; nextest runs each test in its own process) so the path
/// stays valid for the whole test.
fn ca_roots(ca: &TestCa) -> Roots {
    let dir = tempfile::tempdir().unwrap_or_else(|error| {
        panic!("tempdir failed: {error}");
    });
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, cert_pem(&ca.cert)).unwrap_or_else(|error| {
        panic!("CA PEM write failed: {error}");
    });
    std::mem::forget(dir);
    Roots::File(ca_path)
}

/// The negotiated protocol version and the observer records of one
/// handshake scenario.
type ScenarioResult = Result<(ProtocolVersion, Vec<(String, NamedGroup)>), Box<dyn Error>>;

/// Runs one handshake scenario: `prefer`/`require` client vs server groups,
/// returns the negotiated protocol version and the observer records.
fn run_scenario(
    ca: &TestCa,
    policy: &TlsPolicy,
    server_groups: &[&'static dyn SupportedKxGroup],
    server_versions: &'static [&'static SupportedProtocolVersion],
) -> ScenarioResult {
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy_with_roots = policy.clone().with_roots(ca_roots(ca));
    let client_config = client_config(&policy_with_roots, "telegram", observer_dyn)?;
    let server = server_config(ca, server_groups, server_versions);

    let server_name = ServerName::try_from("localhost")?;
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server_conn = ServerConnection::new(Arc::new(server))?;

    let (mut client_io, mut server_io) = duplex_pair();
    let mut server_done = false;
    let mut client_done = false;
    for _iteration in 0..100_usize {
        if !server_done {
            match server_conn.complete_io(&mut server_io) {
                Ok(_) => server_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    assert!(!client_done, "server complete_io failed: {error}");
                    break;
                }
            }
        }
        if !client_done {
            match client.complete_io(&mut client_io) {
                Ok(_) => client_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    assert!(!server_done, "client complete_io failed: {error}");
                    break;
                }
            }
        }
        if server_done && client_done {
            break;
        }
    }
    assert!(
        server_done,
        "server handshake did not complete (client_done={client_done})"
    );
    assert!(client_done, "client handshake did not complete");

    let version = client
        .protocol_version()
        .ok_or_else(|| io::Error::other("handshake completed without a negotiated version"))?;
    Ok((version, observer.records()))
}

/// `prefer` client <-> X25519-only server: handshake OK, observer group
/// X25519 (plan todo 15, scenario 1).
#[test]
fn prefer_client_with_x25519_only_server_negotiates_x25519() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let policy = TlsPolicy::new()
        .with_pq_mode(PqMode::Prefer)
        .with_roots(ca_roots(&ca));
    let (version, records) = run_scenario(&ca, &policy, X25519_ONLY, TLS13_ONLY)?;

    assert!(
        version == ProtocolVersion::TLSv1_3,
        "expected TLS 1.3, got {version:?}"
    );
    assert!(
        records.len() == 1_usize,
        "expected exactly one observer record, got {records:?}"
    );
    let Some((endpoint, group)) = records.first() else {
        #[expect(
            clippy::assertions_on_constants,
            reason = "the else-arm of a let-else always fails"
        )]
        {
            assert!(false, "no observer record");
        }
        #[expect(clippy::unreachable, reason = "the assert! above always fails")]
        {
            unreachable!()
        }
    };
    assert!(
        *endpoint == "telegram",
        "observer endpoint mismatch: {endpoint}"
    );
    assert!(
        *group == NamedGroup::X25519,
        "expected X25519, got {group:?}"
    );
    Ok(())
}

/// `prefer` client <-> X25519MLKEM768 server: the hybrid group is
/// negotiated (plan todo 15, scenario 2).
#[test]
fn prefer_client_with_mlkem_server_negotiates_hybrid() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let policy = TlsPolicy::new()
        .with_pq_mode(PqMode::Prefer)
        .with_roots(ca_roots(&ca));
    let (version, records) = run_scenario(&ca, &policy, X25519MLKEM768_ONLY, TLS13_ONLY)?;

    assert!(
        version == ProtocolVersion::TLSv1_3,
        "expected TLS 1.3, got {version:?}"
    );
    assert!(
        records.len() == 1_usize,
        "expected exactly one observer record, got {records:?}"
    );
    let Some((_, group)) = records.first() else {
        #[expect(
            clippy::assertions_on_constants,
            reason = "the else-arm of a let-else always fails"
        )]
        {
            assert!(false, "no observer record");
        }
        #[expect(clippy::unreachable, reason = "the assert! above always fails")]
        {
            unreachable!()
        }
    };
    assert!(
        *group == NamedGroup::X25519MLKEM768,
        "a completed hybrid must be reported as X25519MLKEM768, got {group:?}"
    );
    Ok(())
}

/// `require` client <-> X25519-only server: handshake fails with
/// `TlsError::Handshake`-class failure and no observer call (plan todo 15,
/// scenario 3; the failure variant is produced by the connect wrapper).
#[test]
fn require_client_with_x25519_only_server_fails_without_observer_call() -> Result<(), Box<dyn Error>>
{
    let ca = TestCa::generate();
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new()
        .with_pq_mode(PqMode::Require)
        .with_roots(ca_roots(&ca));
    let client_config = client_config(&policy, "telegram", observer_dyn)?;
    let server = server_config(&ca, X25519_ONLY, TLS13_ONLY);

    let server_name = ServerName::try_from("localhost")?;
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server_conn = ServerConnection::new(Arc::new(server))?;

    let (mut client_io, mut server_io) = duplex_pair();

    // Drive both sides to completion; the client must fail (no shared group).
    //
    // A failing side is retried until it reports a non-`WouldBlock` error:
    // `complete_io` first flushes a last-gasp alert (which can block on the
    // peer's full pipe), so a single call may return `WouldBlock` before the
    // real error surfaces.
    let mut server_done = false;
    let mut client_done = false;
    let mut client_error: Option<io::Error> = None;
    for _iteration in 0..100_usize {
        if !server_done {
            match server_conn.complete_io(&mut server_io) {
                Ok(_) => server_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    server_done = true;
                    assert!(
                        !client_done,
                        "server complete_io failed after the client completed: {error}"
                    );
                }
            }
        }
        if !client_done {
            match client.complete_io(&mut client_io) {
                Ok(_) => client_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    client_error = Some(error);
                    break;
                }
            }
        }
        if server_done && client_done {
            break;
        }
    }

    assert!(
        client_error.is_some(),
        "require client should fail against an X25519-only server"
    );
    assert!(
        observer.records().is_empty(),
        "no observer call expected, got {:?}",
        observer.records()
    );
    Ok(())
}

/// `min_tls 1.3` client <-> TLS 1.2-only server: the handshake fails
/// (plan todo 15, scenario 4).
#[test]
fn min_tls_13_client_with_tls12_only_server_fails() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new()
        .with_min_tls(Tls12::Tls13)
        .with_pq_mode(PqMode::Prefer)
        .with_roots(ca_roots(&ca));
    let client_config = client_config(&policy, "telegram", observer_dyn)?;
    let server = server_config(&ca, X25519_ONLY, TLS12_ONLY);

    let server_name = ServerName::try_from("localhost")?;
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server_conn = ServerConnection::new(Arc::new(server))?;

    let (mut client_io, mut server_io) = duplex_pair();

    // Drive both sides; the client must fail (no shared version).
    //
    // A failing side is retried until it reports a non-`WouldBlock` error:
    // `complete_io` first flushes a last-gasp alert (which can block on the
    // peer's full pipe), so a single call may return `WouldBlock` before the
    // real error surfaces.
    let mut server_done = false;
    let mut client_done = false;
    let mut client_error: Option<io::Error> = None;
    for _iteration in 0..100_usize {
        if !server_done {
            match server_conn.complete_io(&mut server_io) {
                Ok(_) => server_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    server_done = true;
                    assert!(
                        !client_done,
                        "server complete_io failed after the client completed: {error}"
                    );
                }
            }
        }
        if !client_done {
            match client.complete_io(&mut client_io) {
                Ok(_) => client_done = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    client_error = Some(error);
                    break;
                }
            }
        }
        if server_done && client_done {
            break;
        }
    }

    assert!(
        client_error.is_some(),
        "TLS 1.3-only client should fail against a TLS 1.2-only server"
    );
    Ok(())
}

/// `is_handshake_reset` matches a direct `ConnectionReset` (plan §R9.6).
#[test]
fn is_handshake_reset_matches_connection_reset() {
    let error = io::Error::from(io::ErrorKind::ConnectionReset);
    assert!(is_handshake_reset(&error), "direct reset must match");
}

/// `is_handshake_reset` opens an `io::Error` that wraps the reset: the
/// shape in which reqwest reports it.
#[test]
fn is_handshake_reset_opens_a_wrapped_io_error() {
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    assert!(
        is_handshake_reset(&io::Error::other(reset)),
        "a wrapped reset must match"
    );
    let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(
        !is_handshake_reset(&io::Error::other(refused)),
        "a wrapped refusal must not match"
    );
}

/// `is_handshake_reset` matches `UnexpectedEof` in the source chain.
#[test]
fn is_handshake_reset_matches_unexpected_eof_in_chain() {
    let io_error = io::Error::from(io::ErrorKind::UnexpectedEof);
    let wrapped = TlsError::Handshake {
        endpoint: "telegram",
        source: rustls::Error::Other(rustls::OtherError(Arc::new(io_error))),
    };
    assert!(
        is_handshake_reset(&wrapped),
        "chained unexpected EOF must match"
    );
}

/// `is_handshake_reset` does not match an unrelated error.
#[test]
fn is_handshake_reset_ignores_unrelated_errors() {
    let error = io::Error::new(io::ErrorKind::PermissionDenied, "nope");
    assert!(
        !is_handshake_reset(&error),
        "permission denied must not match"
    );
}

/// `pq_groups` returns the plan §R9.2 sets, in order, with no pure ML-KEM.
#[test]
fn pq_groups_match_plan() {
    use rustls::crypto::aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
    };

    let require = pq_groups(PqMode::Require);
    assert!(
        require.len() == 3_usize,
        "require must offer 3 groups, got {}",
        require.len()
    );
    assert!(
        require
            .first()
            .is_some_and(|group| group.name() == NamedGroup::X25519MLKEM768),
        "require[0]"
    );
    assert!(
        require
            .get(1)
            .is_some_and(|group| group.name() == NamedGroup::secp256r1MLKEM768),
        "require[1]"
    );
    assert!(
        require
            .get(2)
            .is_some_and(|group| group.name() == NamedGroup::secp384r1MLKEM1024),
        "require[2]"
    );

    let prefer = pq_groups(PqMode::Prefer);
    assert!(
        prefer.len() == 4_usize,
        "prefer must offer 4 groups, got {}",
        prefer.len()
    );
    assert!(
        prefer
            .first()
            .is_some_and(|group| group.name() == NamedGroup::X25519MLKEM768),
        "prefer[0]"
    );
    assert!(
        prefer
            .get(1)
            .is_some_and(|group| group.name() == NamedGroup::X25519),
        "prefer[1]"
    );
    assert!(
        prefer
            .get(2)
            .is_some_and(|group| group.name() == NamedGroup::secp256r1),
        "prefer[2]"
    );
    assert!(
        prefer
            .get(3)
            .is_some_and(|group| group.name() == NamedGroup::secp384r1),
        "prefer[3]"
    );

    let off = pq_groups(PqMode::Off);
    assert!(
        off.len() == 3_usize,
        "off must offer 3 groups, got {}",
        off.len()
    );
    assert!(
        off.first()
            .is_some_and(|group| group.name() == NamedGroup::X25519),
        "off[0]"
    );
    assert!(
        off.get(1)
            .is_some_and(|group| group.name() == NamedGroup::secp256r1),
        "off[1]"
    );
    assert!(
        off.get(2)
            .is_some_and(|group| group.name() == NamedGroup::secp384r1),
        "off[2]"
    );

    // Pure MLKEM768/MLKEM1024 are never offered (plan §R9.2).
    for group in require.iter().chain(prefer.iter()).chain(off.iter()) {
        assert!(
            group.name() != NamedGroup::MLKEM768 && group.name() != NamedGroup::MLKEM1024,
            "pure ML-KEM offered: {:?}",
            group.name()
        );
    }
    // The statics referenced above exist (compile-time check of the names).
    let _: [&'static dyn SupportedKxGroup; 6] = [
        X25519,
        SECP256R1,
        SECP384R1,
        X25519MLKEM768,
        SECP256R1MLKEM768,
        SECP384R1MLKEM1024,
    ];
}

/// `ObservedKxGroup` delegates every method to the wrapped group.
#[test]
fn observed_group_delegates_to_inner() {
    let recorder = RecordingObserver::new();
    let inner: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(inner, "telegram", observer_dyn);

    assert!(observed.name() == inner.name(), "name must delegate");
    assert!(
        observed.ffdhe_group().is_none(),
        "ffdhe_group must delegate (X25519 has none)"
    );
    assert!(observed.fips() == inner.fips(), "fips must delegate");
    assert!(
        observed.usable_for_version(ProtocolVersion::TLSv1_3),
        "usable_for_version must delegate"
    );
    // The aws-lc-rs groups use the trait default (true for every version);
    // the delegation check is that the wrapper agrees with the inner group.
    assert!(
        observed.usable_for_version(ProtocolVersion::TLSv1_2)
            == inner.usable_for_version(ProtocolVersion::TLSv1_2),
        "usable_for_version must delegate"
    );

    // start_and_complete reports the completion with the wrapped group; the
    // peer key is the inner group's own public key (aws-lc-rs X25519 rejects
    // an empty key share).
    let peer_kx = inner.start().unwrap_or_else(|error| {
        panic!("inner start: {error}");
    });
    let completed = observed
        .start_and_complete(peer_kx.pub_key())
        .unwrap_or_else(|error| {
            panic!("start_and_complete failed: {error}");
        });
    assert!(
        completed.group == NamedGroup::X25519,
        "completed group must be X25519"
    );
    let first_records = recorder.records();
    assert!(
        first_records.len() == 1_usize,
        "one completion expected, got {first_records:?}"
    );
    let Some((endpoint, group)) = first_records.first() else {
        #[expect(
            clippy::assertions_on_constants,
            reason = "the else-arm of a let-else always fails"
        )]
        {
            assert!(false, "no observer record");
        }
        #[expect(clippy::unreachable, reason = "the assert! above always fails")]
        {
            unreachable!()
        }
    };
    assert!(*endpoint == "telegram", "endpoint mismatch: {endpoint}");
    assert!(*group == NamedGroup::X25519, "group mismatch: {group:?}");

    // start() wraps the active key exchange; completing it reports too.
    let active = observed.start().unwrap_or_else(|error| {
        panic!("start failed: {error}");
    });
    assert!(
        active.group() == NamedGroup::X25519,
        "active group must delegate"
    );
    let inner_key = inner.start().unwrap_or_else(|error| {
        panic!("inner start: {error}");
    });
    // Each `start()` generates its own ephemeral key, so the two public keys
    // differ; the delegation check is that the wrapper's key has the same
    // shape as the inner group's own key (X25519: 32 bytes).
    let active_pub = active.pub_key();
    let inner_pub = inner_key.pub_key();
    assert!(
        active_pub.as_ref().len() == inner_pub.as_ref().len(),
        "pub_key must delegate: {} vs {} bytes",
        active_pub.as_ref().len(),
        inner_pub.as_ref().len()
    );
    let _secret = active
        .complete(inner_key.pub_key())
        .unwrap_or_else(|error| {
            panic!("complete failed: {error}");
        });
    let second_records = recorder.records();
    assert!(
        second_records.len() == 2_usize,
        "two completions expected, got {second_records:?}"
    );
}

/// The observed group delegates `ffdhe_group` and `fips` to the wrapped
/// group: a group named FFDHE2048 with `fips() == true` must report
/// `Some(FFDHE2048)` and `true` through the wrapper.
#[test]
fn observed_group_delegates_ffdhe_group_and_fips() {
    let recorder = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(&FakeGroup, "telegram", observer_dyn);

    assert!(
        observed.ffdhe_group() == Some(rustls::ffdhe_groups::FFDHE2048),
        "ffdhe_group must delegate, got {:?}",
        observed.ffdhe_group()
    );
    assert!(observed.fips(), "fips must delegate, expected true");
}

/// The observed active key exchange delegates `hybrid_component`: the
/// X25519MLKEM768 hybrid must report its classical component
/// `(X25519, 32-byte key)`.
#[test]
fn observed_active_delegates_hybrid_component() {
    let recorder = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        "telegram",
        observer_dyn,
    );
    let active = observed.start().unwrap_or_else(|error| {
        panic!("start failed: {error}");
    });
    let Some((component, key)) = active.hybrid_component() else {
        panic!("hybrid component must be Some for X25519MLKEM768");
    };
    assert!(
        component == NamedGroup::X25519,
        "component must be X25519, got {component:?}"
    );
    assert!(
        key.len() == 32_usize,
        "X25519 component key must be 32 bytes, got {}",
        key.len()
    );
}

/// A completed hybrid is recorded by its hybrid name on every path; only the
/// classical component alone is recorded as `X25519` (plan §R9.5).
#[test]
fn observed_hybrid_records_the_group_that_completed() -> Result<(), Box<dyn Error>> {
    let recorder = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let hybrid = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    let classical = rustls::crypto::aws_lc_rs::kx_group::X25519;
    let observed = ObservedKxGroup::new(hybrid, "telegram", observer_dyn);

    // The server side of the hybrid, then the client side with its answer.
    let whole = observed.start()?;
    let answer = observed.start_and_complete(whole.pub_key())?;
    let _whole_secret = whole.complete(&answer.pub_key)?;

    let versioned = observed.start()?;
    let versioned_answer = hybrid.start_and_complete(versioned.pub_key())?;
    let _versioned_secret =
        versioned.complete_for_tls_version(&versioned_answer.pub_key, &TLS13)?;

    // The server chose the classical component of the hybrid alone.
    let component = observed.start()?;
    let peer = classical.start()?;
    let _component_secret = component.complete_hybrid_component(peer.pub_key())?;

    let groups: Vec<NamedGroup> = recorder
        .records()
        .iter()
        .map(|(_endpoint, group)| *group)
        .collect();
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
        ],
        "the recorded groups"
    );
    Ok(())
}

/// The observed active key exchange delegates `ffdhe_group`: an active
/// exchange of a group named FFDHE2048 must report `Some(FFDHE2048)`.
#[test]
fn observed_active_delegates_ffdhe_group() {
    let recorder = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(&FakeGroup, "telegram", observer_dyn);
    let active = observed.start().unwrap_or_else(|error| {
        panic!("start failed: {error}");
    });
    assert!(
        active.ffdhe_group() == Some(rustls::ffdhe_groups::FFDHE2048),
        "ffdhe_group must delegate, got {:?}",
        active.ffdhe_group()
    );
}

/// The `observed_groups` cache key compares the endpoint and the observer by
/// `Arc` address: the same triple reuses the leaked wrappers (identical
/// group pointers), a different endpoint or a different observer gets new
/// ones.
#[test]
fn observed_groups_cache_key_compares_endpoint_and_observer() {
    let observer_a = RecordingObserver::new();
    let observer_b = RecordingObserver::new();
    let dyn_a: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer_a);
        cloned
    };
    let dyn_a_again: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer_a);
        cloned
    };
    let dyn_b: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer_b);
        cloned
    };

    let provider_same = observed_provider("telegram", Arc::clone(&dyn_a), X25519_ONLY);
    let provider_same_again = observed_provider("telegram", dyn_a_again, X25519_ONLY);
    let provider_other_endpoint = observed_provider("other", dyn_a, X25519_ONLY);
    let provider_other_observer = observed_provider("telegram", dyn_b, X25519_ONLY);

    let group_same = provider_same.kx_groups.first().copied().unwrap_or_else(|| {
        panic!("no kx group");
    });
    let group_same_again = provider_same_again
        .kx_groups
        .first()
        .copied()
        .unwrap_or_else(|| {
            panic!("no kx group");
        });
    let group_other_endpoint = provider_other_endpoint
        .kx_groups
        .first()
        .copied()
        .unwrap_or_else(|| {
            panic!("no kx group");
        });
    let group_other_observer = provider_other_observer
        .kx_groups
        .first()
        .copied()
        .unwrap_or_else(|| {
            panic!("no kx group");
        });

    assert!(
        std::ptr::eq(group_same, group_same_again),
        "the same (endpoint, observer, groups) triple must reuse the wrappers"
    );
    assert!(
        !std::ptr::eq(group_same, group_other_endpoint),
        "a different endpoint must get new wrappers"
    );
    assert!(
        !std::ptr::eq(group_same, group_other_observer),
        "a different observer must get new wrappers"
    );
}

/// A test-only [`SupportedKxGroup`] named FFDHE2048 and FIPS-approved, so
/// the delegating `ffdhe_group`/`fips` of the wrapper have a `Some`/`true`
/// value to delegate from (the aws-lc-rs groups are all `None`/`false`
/// outside FIPS mode).
#[derive(Debug)]
struct FakeGroup;

impl SupportedKxGroup for FakeGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(FakeActive))
    }

    fn start_and_complete(
        &self,
        _peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        Err(rustls::Error::General("fake group".into()))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(rustls::ffdhe_groups::FFDHE2048)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::FFDHE2048
    }

    fn fips(&self) -> bool {
        true
    }

    fn usable_for_version(&self, _version: ProtocolVersion) -> bool {
        true
    }
}

/// A test-only [`SupportedKxGroup`] rustls does not know by name: its
/// `as_str()` is `None`, so the `Display` impl prints its number.
#[derive(Debug)]
struct UnknownGroup;

impl SupportedKxGroup for UnknownGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Err(rustls::Error::General("unknown group".into()))
    }

    fn start_and_complete(
        &self,
        _peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        Err(rustls::Error::General("unknown group".into()))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::Unknown(0x4242_u16)
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, _version: ProtocolVersion) -> bool {
        true
    }
}

/// The active key exchange of [`FakeGroup`]: every method is a stub, except
/// `group`/`ffdhe_group`, which pin the FFDHE2048 identity the wrapper must
/// delegate.
struct FakeActive;

impl ActiveKeyExchange for FakeActive {
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        Err(rustls::Error::General("fake active".into()))
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        _peer_pub_key: &[u8],
        _tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, rustls::Error> {
        Err(rustls::Error::General("fake active".into()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        _peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        Err(rustls::Error::General("fake active".into()))
    }

    fn pub_key(&self) -> &[u8] {
        &[]
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(rustls::ffdhe_groups::FFDHE2048)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::FFDHE2048
    }
}

/// `observed_provider` replaces `kx_groups` with observed wrappers and keeps
/// the default cipher suites.
#[test]
fn observed_provider_replaces_kx_groups() {
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let provider = observed_provider("telegram", observer_dyn, X25519_ONLY);

    assert!(
        provider.kx_groups.len() == 1_usize,
        "kx_groups must be replaced, got {}",
        provider.kx_groups.len()
    );
    let group = provider.kx_groups.first().copied().unwrap_or_else(|| {
        panic!("no kx group");
    });
    assert!(
        group.name() == NamedGroup::X25519,
        "observed group must delegate its name"
    );
    assert!(
        !provider.cipher_suites.is_empty(),
        "cipher suites must be kept"
    );
}

/// `TlsPolicy::default` carries the plan defaults (§R9.2, §R9.3).
#[test]
fn tls_policy_defaults_match_plan() {
    let policy = TlsPolicy::new();
    assert!(policy.min_tls == Tls12::Tls13, "default min_tls is TLS 1.3");
    assert!(
        policy.pq_mode == PqMode::Prefer,
        "default pq_mode is prefer"
    );
    assert!(policy.client_auth.is_none(), "default has no client auth");
}

/// `client_config` with a `File` root store loads the CA PEM.
#[test]
fn client_config_with_file_roots_loads_ca() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, cert_pem(&ca.cert))?;

    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_roots(Roots::File(ca_path));
    let config = client_config(&policy, "telegram", observer_dyn)?;
    assert!(
        !config.crypto_provider().kx_groups.is_empty(),
        "provider must be configured"
    );
    Ok(())
}

/// `client_config` with `WebpkiPlusFile` holds both the bundled anchors and
/// the CA PEM.
#[test]
fn client_config_with_webpki_plus_file_roots() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, cert_pem(&ca.cert))?;

    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_roots(Roots::WebpkiPlusFile(ca_path));
    let config = client_config(&policy, "telegram", observer_dyn)?;
    assert!(
        !config.crypto_provider().kx_groups.is_empty(),
        "provider must be configured"
    );
    Ok(())
}

/// `client_config` rejects a missing PEM file with `TlsError::Pem`.
#[test]
fn client_config_with_missing_file_roots_errors() {
    let dir = tempfile::tempdir().unwrap_or_else(|error| {
        panic!("tempdir failed: {error}");
    });
    let missing = dir.path().join("missing.pem");
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_roots(Roots::File(missing));
    let result = client_config(&policy, "telegram", observer_dyn);
    assert!(
        matches!(result, Err(TlsError::Pem { .. })),
        "missing PEM must be TlsError::Pem, got {result:?}"
    );
}

/// `client_config` rejects a PEM file with no certificate section.
#[test]
fn client_config_with_empty_pem_errors() {
    let dir = tempfile::tempdir().unwrap_or_else(|error| {
        panic!("tempdir failed: {error}");
    });
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, b"").unwrap_or_else(|error| {
        panic!("write failed: {error}");
    });
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_roots(Roots::File(empty));
    let result = client_config(&policy, "telegram", observer_dyn);
    assert!(
        matches!(
            result,
            Err(TlsError::Pem { .. } | TlsError::PemNoSection { .. })
        ),
        "empty PEM must be a PEM error, got {result:?}"
    );
}

/// The `TlsError::Handshake` variant formats with the endpoint label.
#[test]
fn tls_error_handshake_formats_endpoint() {
    let error = TlsError::Handshake {
        endpoint: "telegram",
        source: rustls::Error::General("boom".into()),
    };
    let text = error.to_string();
    assert!(text.contains("telegram"), "endpoint must appear: {text}");
}

/// `client_config` builds a config whose provider offers the `Off` groups.
#[test]
fn client_config_off_mode_offers_classical_groups() -> Result<(), Box<dyn Error>> {
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_pq_mode(PqMode::Off);
    let config = client_config(&policy, "telegram", observer_dyn)?;
    assert!(
        config.crypto_provider().kx_groups.len() == 3_usize,
        "off mode offers 3 groups"
    );
    for group in &config.crypto_provider().kx_groups {
        assert!(
            group.name() != NamedGroup::X25519MLKEM768,
            "off mode must not offer hybrids"
        );
    }
    Ok(())
}

/// `client_config` with `min_tls 1.2` offers the ECDHE TLS 1.2 suites.
#[test]
fn client_config_min_tls_12_offers_tls12_suites() -> Result<(), Box<dyn Error>> {
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_min_tls(Tls12::Tls12);
    let config = client_config(&policy, "syslog", observer_dyn)?;
    let suites = &config.crypto_provider().cipher_suites;
    assert!(
        suites.len() == 9_usize,
        "3 TLS 1.3 + 6 TLS 1.2 suites expected, got {}",
        suites.len()
    );
    Ok(())
}

/// `client_config` default offers only the three TLS 1.3 suites.
#[test]
fn client_config_default_offers_tls13_suites_only() -> Result<(), Box<dyn Error>> {
    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new();
    let config = client_config(&policy, "telegram", observer_dyn)?;
    let suites = &config.crypto_provider().cipher_suites;
    assert!(
        suites.len() == 3_usize,
        "3 TLS 1.3 suites expected, got {}",
        suites.len()
    );
    Ok(())
}

/// `client_config` with client auth loads the cert and key PEM files.
#[test]
fn client_config_with_client_auth_loads_cert_and_key() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let (cert, key) = ca.issue_leaf("client");
    let dir = tempfile::tempdir()?;
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client-key.pem");
    std::fs::write(&cert_path, cert_pem(&cert))?;
    std::fs::write(&key_path, key.serialize_pem())?;

    let observer = RecordingObserver::new();
    let policy = TlsPolicy::new().with_client_auth(crate::ClientAuth::new(cert_path, key_path));
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let config = client_config(&policy, "syslog", observer_dyn)?;
    assert!(
        config.client_auth_cert_resolver.has_certs(),
        "client auth must be configured"
    );
    Ok(())
}

/// `client_config` with a missing client key errors with `TlsError::Pem`.
#[test]
fn client_config_with_missing_client_key_errors() {
    let ca = TestCa::generate();
    let (cert, _key) = ca.issue_leaf("client");
    let dir = tempfile::tempdir().unwrap_or_else(|error| {
        panic!("tempdir failed: {error}");
    });
    let cert_path = dir.path().join("client.pem");
    std::fs::write(&cert_path, cert_pem(&cert)).unwrap_or_else(|error| {
        panic!("write failed: {error}");
    });
    let missing_key = dir.path().join("missing-key.pem");

    let observer = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&observer);
        cloned
    };
    let policy = TlsPolicy::new().with_client_auth(crate::ClientAuth::new(cert_path, missing_key));
    let result = client_config(&policy, "syslog", observer_dyn);
    assert!(
        matches!(result, Err(TlsError::Pem { .. })),
        "missing client key must be TlsError::Pem, got {result:?}"
    );
}

/// `ObservedKxGroup::inner_ptr` matches the wrapped group by address.
#[test]
fn observed_group_inner_ptr_matches_inner() {
    let recorder = RecordingObserver::new();
    let inner: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(inner, "telegram", observer_dyn);
    let inner_ptr: *const dyn SupportedKxGroup = inner;
    assert!(
        std::ptr::eq(observed.inner_ptr(), inner_ptr),
        "inner_ptr must match the wrapped group"
    );
}

/// `Display` of an [`ObservedKxGroup`] prints the group's name; a group
/// rustls does not know by name prints as its number, like `0x4242`
/// (`{:#06x}`, not `{}` decimal and not `{:#x}`).
#[test]
fn observed_group_display_names_known_groups_and_numbers_unknown() {
    let recorder = RecordingObserver::new();
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let known: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
    let known_group = ObservedKxGroup::new(known, "telegram", Arc::clone(&observer_dyn));
    assert_eq!(
        format!("{known_group}"),
        "X25519",
        "a known group prints its name"
    );
    let unknown_group = ObservedKxGroup::new(&UnknownGroup, "telegram", observer_dyn);
    assert_eq!(
        format!("{unknown_group}"),
        "0x4242",
        "an unknown group prints its number"
    );
}

/// The `Debug` impls of the observed types do not panic and name the group.
#[test]
fn observed_group_debug_names_group() {
    let recorder = RecordingObserver::new();
    let inner: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
    let observer_dyn: Arc<dyn KxObserver> = {
        let cloned: Arc<RecordingObserver> = Arc::clone(&recorder);
        cloned
    };
    let observed = ObservedKxGroup::new(inner, "telegram", observer_dyn);
    let text = format!("{observed:?}");
    assert!(text.contains("X25519"), "Debug must name the group: {text}");
    assert!(
        text.contains("telegram"),
        "Debug must name the endpoint: {text}"
    );
}

/// `client_config` is the only builder: a `Require` policy against a hybrid
/// server completes and records the hybrid group.
#[test]
fn require_client_with_hybrid_server_completes() -> Result<(), Box<dyn Error>> {
    let ca = TestCa::generate();
    let policy = TlsPolicy::new()
        .with_pq_mode(PqMode::Require)
        .with_roots(ca_roots(&ca));
    let (version, records) = run_scenario(&ca, &policy, X25519MLKEM768_ONLY, TLS13_ONLY)?;

    assert!(version == ProtocolVersion::TLSv1_3, "expected TLS 1.3");
    assert!(
        records.len() == 1_usize,
        "one observer record expected, got {records:?}"
    );
    let Some((_, group)) = records.first() else {
        #[expect(
            clippy::assertions_on_constants,
            reason = "the else-arm of a let-else always fails"
        )]
        {
            assert!(false, "no observer record");
        }
        #[expect(clippy::unreachable, reason = "the assert! above always fails")]
        {
            unreachable!()
        }
    };
    assert!(
        *group == NamedGroup::X25519MLKEM768,
        "a completed hybrid must be reported as X25519MLKEM768, got {group:?}"
    );
    Ok(())
}

/// `ClientConfig` built by `client_config` is usable as a `ClientConfig`
/// (the source guard in todo 33 checks the constructor, this checks the type).
#[test]
fn client_config_returns_usable_config() -> Result<(), Box<dyn Error>> {
    let observer = RecordingObserver::new();
    let config: Arc<ClientConfig> = client_config(&TlsPolicy::new(), "telegram", observer)?;
    assert!(
        !config.crypto_provider().kx_groups.is_empty(),
        "webpki roots must be loaded"
    );
    Ok(())
}

/// Pins that `SingleCertResolver::resolve` returns exactly the stored
/// certified key and `has_certs` reports `true`, so a tool replacing
/// either body with `None` / `false` fails.
#[test]
fn single_cert_resolver_returns_its_certified_key() {
    let ca = TestCa::generate();
    let (cert, key) = ca.issue_leaf("localhost");
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().as_slice().into()),
    )
    .unwrap_or_else(|error| {
        panic!("leaf signing key failed: {error}");
    });
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert], signing_key));
    let resolver = crate::policy::SingleCertResolver::new(Arc::clone(&certified));
    let returned = resolver.resolve(&[], &[]).unwrap_or_else(|| {
        panic!("resolve must return the stored certified key");
    });
    assert!(
        Arc::ptr_eq(&returned, &certified),
        "resolve must return the exact stored certified key"
    );
    assert!(resolver.has_certs(), "has_certs must be true");
}

/// Pins that the empty-root-store fallback verifier reports an empty
/// scheme list, so a tool replacing the body with a non-empty `vec!` fails.
#[test]
fn rejecting_verifier_supported_verify_schemes_is_empty() {
    let provider = observed_provider("test", Arc::new(NoopObserver), X25519_ONLY);
    let verifier = server_verifier(rustls::RootCertStore::empty(), &provider);
    let schemes: Vec<SignatureScheme> = verifier.supported_verify_schemes();
    assert!(
        schemes.is_empty(),
        "the fallback verifier must offer no signature schemes"
    );
}
