//! The single crypto policy: [`TlsPolicy`], [`PqMode`], [`Roots`],
//! [`ClientAuth`] and [`client_config`] (plan §R9.1-§R9.4).
//!
//! [`client_config`] is the only place in the workspace that builds a
//! [`rustls::ClientConfig`]: the provider is constructed explicitly from
//! [`rustls::crypto::aws_lc_rs::default_provider`] with `kx_groups` replaced
//! per [`PqMode`] and `cipher_suites` filtered, then
//! [`rustls::ClientConfig::builder_with_provider`] is used. `ClientConfig::
//! builder()` is never called and no "insecure" verifier is exposed.

extern crate alloc;

use alloc::sync::Arc;
use std::path::{Path, PathBuf};

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion, client,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::ServerConfig,
    version::{TLS12, TLS13},
};
#[cfg(test)]
use rustls::{client::ResolvesClientCert, sign::CertifiedKey};
use rustls_pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};

use crate::{
    TlsError,
    kx::{KxObserver, observed_provider},
};

/// The minimum TLS protocol version a client offers (plan §R9.3).
///
/// `Tls13` is the default (TLS 1.3 only). `Tls12` adds TLS 1.2 with the
/// ECDHE cipher suites, needed for some syslog collectors.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum Tls12 {
    /// TLS 1.2 and TLS 1.3, with the ECDHE cipher suites.
    #[serde(rename = "1.2")]
    Tls12,
    /// TLS 1.3 only.
    #[serde(rename = "1.3")]
    Tls13,
}

/// The post-quantum key-exchange policy (plan §R9.2).
///
/// Pure `MLKEM768`/`MLKEM1024` are never offered.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum PqMode {
    /// The three ML-KEM hybrids only: a server without hybrid support fails.
    Require,
    /// The hybrids first, then the classical curves (the default), so a
    /// server without hybrid support still connects.
    Prefer,
    /// The classical curves only.
    Off,
}

/// The root-of-trust source for server-certificate verification
/// (plan §R9.4).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum Roots {
    /// The bundled `webpki-roots` trust anchors.
    Webpki,
    /// A PEM file that replaces the bundled anchors.
    File(PathBuf),
    /// The bundled anchors plus a PEM file.
    #[serde(rename = "webpki+file")]
    WebpkiPlusFile(PathBuf),
}

/// A client certificate and key for mutual TLS (plan §R9.4, syslog mTLS).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClientAuth {
    /// The PEM file holding the client certificate chain.
    cert: PathBuf,
    /// The PEM file holding the client private key.
    key: PathBuf,
}

impl ClientAuth {
    /// Builds a [`ClientAuth`] from the certificate and key PEM paths.
    #[must_use]
    #[inline]
    pub const fn new(cert: PathBuf, key: PathBuf) -> Self {
        Self { cert, key }
    }

    /// The client certificate PEM path.
    #[must_use]
    #[inline]
    pub fn cert(&self) -> &Path {
        &self.cert
    }

    /// The client private key PEM path.
    #[must_use]
    #[inline]
    pub fn key(&self) -> &Path {
        &self.key
    }
}

/// The full crypto policy for one endpoint (plan §R9).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct TlsPolicy {
    /// The minimum TLS protocol version.
    pub min_tls: Tls12,
    /// The post-quantum key-exchange policy.
    pub pq_mode: PqMode,
    /// The root-of-trust source.
    pub roots: Roots,
    /// The optional client certificate and key.
    pub client_auth: Option<ClientAuth>,
}

impl TlsPolicy {
    /// Builds a [`TlsPolicy`] with the plan defaults: TLS 1.3 only,
    /// [`PqMode::Prefer`], [`Roots::Webpki`], no client auth.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            min_tls: Tls12::Tls13,
            pq_mode: PqMode::Prefer,
            roots: Roots::Webpki,
            client_auth: None,
        }
    }

    /// Sets the minimum TLS protocol version.
    #[must_use]
    #[inline]
    pub const fn with_min_tls(mut self, min_tls: Tls12) -> Self {
        self.min_tls = min_tls;
        self
    }

    /// Sets the post-quantum key-exchange policy.
    #[must_use]
    #[inline]
    pub const fn with_pq_mode(mut self, pq_mode: PqMode) -> Self {
        self.pq_mode = pq_mode;
        self
    }

    /// Sets the root-of-trust source.
    #[must_use]
    #[inline]
    pub fn with_roots(mut self, roots: Roots) -> Self {
        self.roots = roots;
        self
    }

    /// Sets the client certificate and key.
    #[must_use]
    #[inline]
    pub fn with_client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = Some(client_auth);
        self
    }
}

impl Default for TlsPolicy {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the single [`ClientConfig`] for `policy` and `endpoint` (plan
/// §R9.1-§R9.4).
///
/// The provider is constructed explicitly from
/// [`rustls::crypto::aws_lc_rs::default_provider`] with `kx_groups` replaced
/// per [`PqMode`] (each group wrapped in an [`ObservedKxGroup`][crate::
/// ObservedKxGroup] reporting to `observer`) and `cipher_suites` filtered per
/// §R9.3. `ClientConfig::builder()` is never called; hostname verification is
/// always on.
///
/// # Errors
///
/// Returns [`TlsError::Pem`] / [`TlsError::PemNoSection`] when a PEM file
/// cannot be read or holds no expected section, and [`TlsError::Config`] when
/// the rustls builder rejects the configuration.
#[inline]
pub fn client_config(
    policy: &TlsPolicy,
    endpoint: &'static str,
    observer: Arc<dyn KxObserver>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = build_provider(policy, endpoint, observer);
    let roots = build_roots(policy)?;
    let versions = protocol_versions(policy);

    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|source| TlsError::Config { source })?
        .with_root_certificates(roots);

    let mut config = match &policy.client_auth {
        Some(client_auth) => {
            let (certs, key) = load_client_auth(client_auth)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|source| TlsError::Config { source })?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(config))
}

/// Builds the [`ServerConfig`] for `cert`/`key` with the default provider
/// and the safe protocol versions, and offers `http/1.1` in ALPN.
///
/// This is the server half of the TLS policy: the workspace's only
/// `ServerConfig` builder (the source guard in the binary crate enforces
/// that `ClientConfig::builder` and `ServerConfig::builder` live only in
/// this crate and the sanctioned test code).
///
/// # Errors
///
/// Returns [`TlsError::Config`] when the rustls builder rejects the
/// configuration.
#[inline]
pub fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsError> {
    let builder = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|source| TlsError::Config { source })?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|source| TlsError::Config { source })?;
    let mut config = builder;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Builds the [`CryptoProvider`] for `policy`: observed `kx_groups` per
/// [`PqMode`] and filtered `cipher_suites` per §R9.3.
fn build_provider(
    policy: &TlsPolicy,
    endpoint: &'static str,
    observer: Arc<dyn KxObserver>,
) -> CryptoProvider {
    let groups = pq_groups(policy.pq_mode);
    let mut provider = observed_provider(endpoint, observer, groups);
    provider.cipher_suites = cipher_suites(policy);
    provider
}

/// The key-exchange groups offered for `mode` (plan §R9.2), in preference
/// order. Pure `MLKEM768`/`MLKEM1024` are never offered.
pub(crate) fn pq_groups(mode: PqMode) -> &'static [&'static dyn SupportedKxGroup] {
    use rustls::crypto::aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
    };
    const REQUIRE: [&'static dyn SupportedKxGroup; 3] =
        [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];
    const PREFER: [&'static dyn SupportedKxGroup; 4] =
        [X25519MLKEM768, X25519, SECP256R1, SECP384R1];
    const OFF: [&'static dyn SupportedKxGroup; 3] = [X25519, SECP256R1, SECP384R1];
    match mode {
        PqMode::Require => &REQUIRE,
        PqMode::Prefer => &PREFER,
        PqMode::Off => &OFF,
    }
}

/// The cipher suites offered for `policy` (plan §R9.3), in preference order.
///
/// TLS 1.3 suites first; `min_tls = Tls12` adds the six ECDHE TLS 1.2 suites.
fn cipher_suites(policy: &TlsPolicy) -> Vec<SupportedCipherSuite> {
    use rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };

    let mut suites = vec![
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS13_AES_128_GCM_SHA256,
    ];

    if policy.min_tls == Tls12::Tls12 {
        suites.extend([
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ]);
    }

    suites
}

/// The protocol versions offered for `policy` (plan §R9.3).
const fn protocol_versions(policy: &TlsPolicy) -> &'static [&'static SupportedProtocolVersion] {
    const TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&TLS13];
    const TLS12_PLUS: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];
    match policy.min_tls {
        Tls12::Tls13 => &TLS13_ONLY,
        Tls12::Tls12 => &TLS12_PLUS,
    }
}

/// Builds the [`RootCertStore`] for `policy` (plan §R9.4).
///
/// # Errors
///
/// [`TlsError::Pem`] / [`TlsError::PemNoSection`] when a PEM file cannot be
/// read or holds no certificate.
fn build_roots(policy: &TlsPolicy) -> Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    match &policy.roots {
        Roots::Webpki => {
            store.extend(webpki_anchors());
        }
        Roots::File(path) => {
            let certs = load_certs(path)?;
            let _: (usize, usize) = store.add_parsable_certificates(certs);
        }
        Roots::WebpkiPlusFile(path) => {
            store.extend(webpki_anchors());
            let certs = load_certs(path)?;
            let _: (usize, usize) = store.add_parsable_certificates(certs);
        }
    }
    Ok(store)
}

/// The bundled `webpki-roots` trust anchors as owned anchors.
fn webpki_anchors() -> Vec<rustls_pki_types::TrustAnchor<'static>> {
    webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .map(|anchor| rustls_pki_types::TrustAnchor {
            subject: anchor.subject.clone(),
            subject_public_key_info: anchor.subject_public_key_info.clone(),
            name_constraints: anchor.name_constraints.clone(),
        })
        .collect()
}

/// Loads the client certificate chain and private key from `client_auth`.
///
/// # Errors
///
/// [`TlsError::Pem`] when the certificate or key PEM file cannot be read.
fn load_client_auth(
    client_auth: &ClientAuth,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let certs = load_certs(client_auth.cert())?;
    let key = PrivateKeyDer::from_pem_file(client_auth.key()).map_err(|source| TlsError::Pem {
        path: client_auth.key().to_path_buf(),
        source,
    })?;
    Ok((certs, key))
}

/// Loads every certificate in the PEM file at `path`.
///
/// # Errors
///
/// [`TlsError::Pem`] when the PEM file cannot be read,
/// [`TlsError::PemNoSection`] when it holds no certificate.
fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|source| TlsError::Pem {
        path: path.to_path_buf(),
        source,
    })?;
    let mut certs = Vec::new();
    for entry in iter {
        let loaded = entry.map_err(|source| TlsError::Pem {
            path: path.to_path_buf(),
            source,
        })?;
        certs.push(loaded);
    }
    if certs.is_empty() {
        return Err(TlsError::PemNoSection {
            path: path.to_path_buf(),
            kind: "certificate",
        });
    }
    Ok(certs)
}

/// A [`ResolvesClientCert`] backed by a single [`CertifiedKey`].
#[derive(Debug)]
#[cfg(test)]
pub(crate) struct SingleCertResolver {
    /// The certified key.
    certified: Arc<CertifiedKey>,
}

#[cfg(test)]
impl SingleCertResolver {
    /// Builds a resolver for `certified`.
    pub(crate) fn new(certified: Arc<CertifiedKey>) -> Self {
        Self { certified }
    }
}

#[cfg(test)]
impl ResolvesClientCert for SingleCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.certified))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Builds a [`ServerCertVerifier`] that verifies the chain against `roots`
/// and the server name, with hostname verification always on (plan §R9.4).
///
/// An empty root store is the only builder failure (`NoRootAnchors`); the
/// fallback verifier rejects every certificate.
#[must_use]
#[inline]
pub fn server_verifier(
    roots: RootCertStore,
    provider: &CryptoProvider,
) -> Arc<dyn ServerCertVerifier> {
    let provider_arc: Arc<CryptoProvider> = Arc::new(provider.clone());
    match client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider_arc).build()
    {
        Ok(verifier) => verifier,
        Err(_) => Arc::new(RejectingVerifier),
    }
}

/// A [`ServerCertVerifier`] that rejects every certificate (used when the
/// root store is empty, so the builder fails with `NoRootAnchors`).
#[derive(Debug)]
struct RejectingVerifier;

impl ServerCertVerifier for RejectingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General("no root anchors".into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no root anchors".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no root anchors".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}
