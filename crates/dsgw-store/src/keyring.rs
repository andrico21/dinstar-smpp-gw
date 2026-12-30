//! The storage keys file: parsing, HKDF derivation and blind indexes (§R8.3, §R8.4).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::collections::BTreeMap;
use core::{
    fmt::{self, Debug, Formatter},
    iter,
};
use std::{fs, path::Path};

use base64::{Engine as _, engine::general_purpose};
use chacha20poly1305::{Key, KeyInit as _, XChaCha20Poly1305};
use digest::{Mac as _, Update};
use hkdf::Hkdf;
use hmac::Hmac;
use secrecy::{ExposeSecret as _, ExposeSecretMut as _, SecretBox};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::StoreError;

/// The HKDF salt and the AAD domain prefix (§R8.4, §R8.5).
const DOMAIN: &[u8] = b"dinstar-smpp-gw/v1";

/// The HKDF info for the AEAD keys (§R8.4).
const INFO_AEAD: &[u8] = b"store-aead";

/// The HKDF info for the blind-index HMAC keys (§R8.4).
const INFO_BLIND: &[u8] = b"blind-index";

/// The blind-index length in bytes (§R8.4).
pub(crate) const BLIND_LEN: usize = 16_usize;

/// The blind-index domain tags (§R8.4).
pub(crate) const DOMAIN_CONV: &[u8] = b"conv";
/// The blind-index domain tag for Telegram message maps.
pub const DOMAIN_TGMSG: &[u8] = b"tgmsg";
/// The blind-index domain tag for Telegram topic maps.
pub const DOMAIN_TGTOPIC: &[u8] = b"tgtopic";
/// The blind-index domain tag for outbound-by-Telegram maps.
pub(crate) const DOMAIN_OUTBOUND_BY_TG: &[u8] = b"outbound-by-tg";
/// The blind-index domain tag for the dedup index.
pub(crate) const DOMAIN_DEDUP: &[u8] = b"dedup";
/// The blind-index domain tag for SMPP message ids.
pub(crate) const DOMAIN_SMPP_MSGID: &[u8] = b"smpp-msgid";
/// The blind-index domain tag for reassembly parts.
pub(crate) const DOMAIN_REASSEMBLY: &[u8] = b"reassembly";
/// The blind-index domain tag for rate counters.
pub(crate) const DOMAIN_RATE: &[u8] = b"rate";
/// The blind-index domain tag for the daemon log.
pub(crate) const DOMAIN_LOG: &[u8] = b"log";

/// The derived key material of one kid (§R8.3, §R8.4).
#[derive(Zeroize)]
#[zeroize(drop)]
struct DerivedKey {
    /// The kid this material belongs to.
    kid: u8,
    /// The 32-byte XChaCha20-Poly1305 key.
    aead: SecretBox<[u8; 32]>,
    /// The 32-byte blind-index HMAC key.
    blind: SecretBox<[u8; 32]>,
}

impl DerivedKey {
    /// Derives the AEAD and blind-index keys for one kid via HKDF (§R8.4).
    fn derive(kid: u8, ikm: &[u8]) -> Result<Self, StoreError> {
        let (_prk, hkdf) = Hkdf::<Sha256>::extract(Some(DOMAIN), ikm);
        let mut aead = [0_u8; 32];
        hkdf.expand(INFO_AEAD, &mut aead)
            .map_err(|err| StoreError::keys_file(format!("hkdf aead expand: {err}")))?;
        let mut blind = [0_u8; 32];
        hkdf.expand(INFO_BLIND, &mut blind)
            .map_err(|err| StoreError::keys_file(format!("hkdf blind expand: {err}")))?;
        Ok(Self {
            kid,
            aead: SecretBox::new(Box::new(aead)),
            blind: SecretBox::new(Box::new(blind)),
        })
    }

    /// The cipher of this key.
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.aead.expose_secret()))
    }

    /// The HMAC of the blind index under this key. HMAC fills a short key
    /// with zeros to its block of 64 bytes; done here, no length can be
    /// wrong.
    fn blind_mac(&self) -> Hmac<Sha256> {
        let mut block = SecretBox::new(Box::new([0_u8; 64]));
        for (target, source) in block
            .expose_secret_mut()
            .iter_mut()
            .zip(self.blind.expose_secret())
        {
            *target = *source;
        }
        Hmac::<Sha256>::new(block.expose_secret().into())
    }
}

/// The loaded storage keys: the active write key plus read-only rotation
/// keys (§R8.3). Never logged; zeroized on drop.
pub struct KeyRing {
    /// The active key (first line of the file).
    active: DerivedKey,
    /// The read-only keys of the other lines, ordered by kid.
    older: BTreeMap<u8, DerivedKey>,
}

impl KeyRing {
    /// Loads and validates the keys file (§R8.3): reads the file, then
    /// [`KeyRing::parse`]s its text.
    ///
    /// # Errors
    ///
    /// [`StoreError::KeysFile`] when the file is missing, unreadable,
    /// malformed, empty, or holds a bad kid or key length.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let text = fs::read_to_string(path)
            .map_err(|err| StoreError::keys_file(format!("{}: {err}", path.display())))?;
        Self::parse(&text)
    }

    /// Parses and validates the keys file text (§R8.3): UTF-8 lines
    /// `"<kid> <base64 standard of exactly 32 bytes>"`, kid 1..=255, at
    /// least one line. The first line that is not empty is the active
    /// write key.
    ///
    /// # Errors
    ///
    /// [`StoreError::KeysFile`] when the text is malformed, empty, or
    /// holds a bad kid or key length.
    pub fn parse(text: &str) -> Result<Self, StoreError> {
        let mut active: Option<DerivedKey> = None;
        let mut older = BTreeMap::new();
        for (line_no, line) in text.lines().enumerate() {
            let number = line_no.saturating_add(1);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (kid_raw, key_raw) = trimmed.split_once(' ').ok_or_else(|| {
                StoreError::keys_file(format!("line {number}: expected \"<kid> <base64>\""))
            })?;
            let kid: u8 = kid_raw
                .parse()
                .map_err(|err| StoreError::keys_file(format!("line {number}: bad kid: {err}")))?;
            if kid == 0_u8 {
                return Err(StoreError::keys_file(format!(
                    "line {number}: kid {kid} outside 1..=255"
                )));
            }
            let decoded = general_purpose::STANDARD
                .decode(key_raw.trim())
                .map_err(|err| {
                    StoreError::keys_file(format!("line {number}: bad base64: {err}"))
                })?;
            if decoded.len() != 32_usize {
                return Err(StoreError::keys_file(format!(
                    "line {number}: key is {} bytes, expected 32",
                    decoded.len()
                )));
            }
            let mut fixed = [0_u8; 32];
            fixed.copy_from_slice(&decoded);
            let derived = DerivedKey::derive(kid, &fixed)?;
            let duplicate = match &active {
                None => {
                    active = Some(derived);
                    false
                }
                Some(first) => first.kid == kid || older.insert(kid, derived).is_some(),
            };
            if duplicate {
                return Err(StoreError::keys_file(format!(
                    "line {number}: duplicate kid {kid}"
                )));
            }
        }
        let Some(first) = active else {
            return Err(StoreError::keys_file("no key lines".to_owned()));
        };
        Ok(Self {
            active: first,
            older,
        })
    }

    /// The active (write) kid.
    #[must_use]
    pub const fn active_kid(&self) -> u8 {
        self.active.kid
    }

    /// The key with this kid; `None` when the file has no such line.
    fn key(&self, kid: u8) -> Option<&DerivedKey> {
        if self.active.kid == kid {
            Some(&self.active)
        } else {
            self.older.get(&kid)
        }
    }

    /// The cipher of the active key.
    pub(crate) fn active_cipher(&self) -> XChaCha20Poly1305 {
        self.active.cipher()
    }

    /// The cipher of `kid`; `None` when the file has no such line.
    pub(crate) fn cipher(&self, kid: u8) -> Option<XChaCha20Poly1305> {
        self.key(kid).map(DerivedKey::cipher)
    }

    /// `HMAC-SHA256(blind_key_of_active_kid, domain ++ 0x00 ++ bytes)`,
    /// truncated to the first 16 bytes (§R8.4).
    #[must_use]
    pub fn blind(&self, domain: &[u8], bytes: &[u8]) -> [u8; BLIND_LEN] {
        let mut mac = self.active.blind_mac();
        Update::update(&mut mac, domain);
        Update::update(&mut mac, &[0_u8]);
        Update::update(&mut mac, bytes);
        let output = mac.finalize();
        let mut out = [0_u8; BLIND_LEN];
        for (target, source) in out.iter_mut().zip(output.as_bytes()) {
            *target = *source;
        }
        out
    }

    /// Whether `kid` is present (read-only keys included).
    #[must_use]
    pub fn has_kid(&self, kid: u8) -> bool {
        self.key(kid).is_some()
    }

    /// The daemon log hash of `digits`: the first 4 bytes of
    /// `self.blind(DOMAIN_LOG, digits)` as 8 lower-case hex characters.
    #[must_use]
    pub fn log_hash(&self, digits: &str) -> String {
        let digest = self.blind(DOMAIN_LOG, digits.as_bytes());
        let mut out = String::with_capacity(8_usize);
        for byte in digest.iter().take(4_usize) {
            out.push(char::from_digit(u32::from(byte >> 4_u32), 16_u32).unwrap_or('0'));
            out.push(char::from_digit(u32::from(byte & 0x0F_u8), 16_u32).unwrap_or('0'));
        }
        out
    }
}

impl Debug for KeyRing {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("KeyRing { active_kid: <redacted> }")
    }
}

impl Drop for KeyRing {
    fn drop(&mut self) {
        for key in iter::once(&mut self.active).chain(self.older.values_mut()) {
            key.aead.zeroize();
            key.blind.zeroize();
        }
    }
}

/// Builds the AAD of one row (§R8.5): `DOMAIN ++ 0x00 ++ table ++ 0x00 ++ key`.
#[must_use]
pub(crate) fn aad(table: &str, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DOMAIN
            .len()
            .saturating_add(1)
            .saturating_add(table.len())
            .saturating_add(1)
            .saturating_add(key.len()),
    );
    out.extend_from_slice(DOMAIN);
    out.push(0_u8);
    out.extend_from_slice(table.as_bytes());
    out.push(0_u8);
    out.extend_from_slice(key);
    out
}

/// The envelope version byte (§R8.5).
pub(crate) const ENVELOPE_VERSION: u8 = 1_u8;

/// The nonce length of XChaCha20-Poly1305 (§R8.5).
pub(crate) const NONCE_LEN: usize = 24_usize;
