//! The AEAD envelope: `[0x01][kid u8][nonce 24][ciphertext || tag]` with
//! table-and-key-bound AAD (§R8.5).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

use chacha20poly1305::aead::Aead as _;
use zeroize::Zeroize;

use crate::{
    error::StoreError,
    keyring::{ENVELOPE_VERSION, NONCE_LEN, aad},
};

/// A sealed row value: envelope bytes plus the kid that sealed them.
pub struct Envelope {
    /// The full envelope bytes.
    bytes: Vec<u8>,
    /// The kid recorded in the envelope header.
    kid: u8,
}

impl Envelope {
    /// Seals `plaintext` under `keyring.active_kid` with AAD bound to
    /// `(table, row_key)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Envelope`] when the cipher fails (nonce exhaustion is
    /// impossible: a fresh nonce per seal).
    pub fn seal(
        keyring: &crate::keyring::KeyRing,
        table: &str,
        row_key: &[u8],
        plaintext: &[u8],
    ) -> Result<Self, StoreError> {
        let kid = keyring.active_kid();
        let cipher = keyring.cipher(kid);
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|err| StoreError::envelope(format!("getrandom: {err}")))?;
        let nonce_bytes =
            chacha20poly1305::XNonce::try_from(&nonce[..]).unwrap_or_else(|_| unreachable!());
        let ciphertext = cipher
            .encrypt(
                &nonce_bytes,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: aad(table, row_key).as_slice(),
                },
            )
            .map_err(|err| StoreError::envelope(format!("seal: {err}")))?;
        let mut bytes = Vec::with_capacity(
            1_usize
                .saturating_add(1)
                .saturating_add(NONCE_LEN)
                .saturating_add(ciphertext.len()),
        );
        bytes.push(ENVELOPE_VERSION);
        bytes.push(kid);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ciphertext);
        Ok(Self { bytes, kid })
    }

    /// The kid recorded in the envelope header.
    #[must_use]
    pub const fn kid(&self) -> u8 {
        self.kid
    }

    /// The full envelope bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Debug for Envelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Envelope { kid: <redacted> }")
    }
}

impl Zeroize for Envelope {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for Envelope {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Parses and opens envelope bytes produced by [`Envelope::seal`].
///
/// # Errors
///
/// See [`Envelope::seal`].
pub fn open_bytes(
    keyring: &crate::keyring::KeyRing,
    table: &str,
    row_key: &[u8],
    bytes: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let (Some(&version), Some(&kid)) = (bytes.first(), bytes.get(1_usize)) else {
        return Err(StoreError::envelope("envelope too short"));
    };
    if version != ENVELOPE_VERSION {
        return Err(StoreError::envelope(format!(
            "envelope version {version}, expected {ENVELOPE_VERSION}"
        )));
    }
    if !keyring.has_kid(kid) {
        return Err(StoreError::envelope(format!(
            "envelope kid {kid} not in keys file"
        )));
    }
    let Some(nonce_slice) = bytes.get(2_usize..2_usize + NONCE_LEN) else {
        return Err(StoreError::envelope("envelope truncated"));
    };
    let Some(ciphertext) = bytes.get(2_usize + NONCE_LEN..) else {
        return Err(StoreError::envelope("envelope truncated"));
    };
    let cipher = keyring.cipher(kid);
    let nonce = chacha20poly1305::XNonce::try_from(nonce_slice).unwrap_or_else(|_| unreachable!());
    cipher
        .decrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: aad(table, row_key).as_slice(),
            },
        )
        .map_err(|err| StoreError::envelope(format!("open: {err}")))
}
