//! The single crypto policy: rustls client-config builder (aws-lc-rs), post-quantum hybrid groups, root stores and a negotiated-group observer.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! This crate is the only place in the workspace that builds a
//! [`rustls::ClientConfig`] (plan §R9.1; a source-guard test in the binary
//! crate enforces this). The provider is constructed explicitly from
//! [`rustls::crypto::aws_lc_rs::default_provider`] with `kx_groups` replaced
//! per [`PqMode`] and `cipher_suites` filtered; `ClientConfig::builder()` is
//! never called and no "insecure" verifier is exposed.
//!
//! # Post-quantum modes (plan §R9.2)
//!
//! - [`PqMode::Require`]: the three ML-KEM hybrids only.
//! - [`PqMode::Prefer`] (the default): the hybrids first, then the classical
//!   curves, so a server without hybrid support still connects.
//! - [`PqMode::Off`]: the classical curves only.
//!
//! Pure `MLKEM768`/`MLKEM1024` are never offered.
//!
//! # Negotiated-group observability (plan §R9.5)
//!
//! Every offered group is wrapped in [`ObservedKxGroup`], which delegates all
//! trait methods to the wrapped group and reports each completed key exchange
//! to the [`KxObserver`] with the endpoint label. Completion only happens for
//! the group the server selected, so this records the negotiated group even
//! inside reqwest.
//!
//! # PQ fallback (plan §R9.6)
//!
//! [`is_handshake_reset`] classifies a connect error whose source chain
//! contains [`std::io::ErrorKind::ConnectionReset`] or
//! [`std::io::ErrorKind::UnexpectedEof`]: the on-path-attacker-reset
//! hypothesis for `api.telegram.org` (tdlib/telegram-bot-api#896). The
//! Telegram client combines it with "no `KxObserver::completed` was recorded
//! for the attempt" to decide when to downgrade to [`PqMode::Off`].

#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "untrusted 0.7.1 (aws-lc-rs) and windows-sys 0.52.0 (ring) are forced by the §R2 crypto set (OR-28)"
)]

mod error;
mod facade;
mod kx;
mod policy;

#[cfg(test)]
mod tests;

pub use facade::{
    ClientAuth, KxObserver, ObservedKxGroup, PqMode, Roots, Tls12, TlsError, TlsPolicy,
    client_config, is_handshake_reset, observed_provider, server_verifier,
};
