//! The public facade of the TLS-policy crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    error::TlsError,
    kx::{KxObserver, ObservedKxGroup, is_handshake_reset, observed_provider},
    policy::{
        ClientAuth, PqMode, Roots, Tls12, TlsPolicy, client_config, server_config, server_verifier,
    },
};
