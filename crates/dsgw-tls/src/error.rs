//! Errors of the TLS-policy crate (plan §R9).

use std::path::PathBuf;

use rustls_pki_types::pem::Error as PemError;

/// Why a [`crate::client_config`] could not be built, or a handshake failed.
///
/// Typed rather than a formatted `String`: the PQ-fallback classifier
/// (plan §R9.6) matches on [`TlsError::Handshake`] to tell a handshake
/// failure from a configuration failure without parsing prose.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// A PEM file (CA bundle, client certificate or client key) could not be
    /// read or parsed.
    #[error("tls pem file {path}: {source}")]
    Pem {
        /// The file that could not be read or parsed.
        path: PathBuf,
        /// The underlying PEM failure.
        #[source]
        source: PemError,
    },

    /// A PEM file held no certificate (or no private key) of the expected
    /// kind.
    #[error("tls pem file {path}: no {kind} section found")]
    PemNoSection {
        /// The file that held no expected section.
        path: PathBuf,
        /// The PEM section kind looked for (`certificate` or `private key`).
        kind: &'static str,
    },

    /// The rustls builder rejected the configuration (for example a protocol
    /// version the provider cannot serve, or an empty root store).
    #[error("tls config: {source}")]
    Config {
        /// The underlying rustls builder failure.
        #[source]
        source: rustls::Error,
    },

    /// The TLS handshake with the peer failed.
    ///
    /// This is the variant the PQ-fallback classifier (plan §R9.6) matches
    /// on: a connect error whose source chain contains
    /// [`std::io::ErrorKind::ConnectionReset`] or
    /// [`std::io::ErrorKind::UnexpectedEof`] and no recorded key-exchange
    /// completion is the on-path-reset signature.
    #[error("tls handshake with {endpoint}: {source}")]
    Handshake {
        /// The endpoint label the handshake was attempted against.
        endpoint: &'static str,
        /// The underlying rustls handshake failure.
        #[source]
        source: rustls::Error,
    },
}
