//! The secret material loaded from `*_file` keys (plan §R12).
//!
//! Secrets come **only** from `*_file` keys: never from env, never from argv.
//! Each file is read into a [`SecretString`] so the value is never logged and
//! never copied implicitly.

use alloc::fmt;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use secrecy::SecretString;

/// Why one secret file could not be read (§R12).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub struct SecretReadError {
    /// The secret file that could not be read.
    pub path: PathBuf,
    /// The underlying read failure.
    #[source]
    pub source: io::Error,
}

impl fmt::Display for SecretReadError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "secret file {} is unreadable: {}",
            self.path.display(),
            self.source
        )
    }
}

/// The secret material for one instance (§R12).
///
/// Every field is a [`SecretString`]: the value is redacted in `Debug` and
/// `Display` output and is never logged in the clear.
#[derive(Debug)]
#[non_exhaustive]
pub struct Secrets {
    /// The SMPP password (`gateway.password_file`).
    pub smpp_password: SecretString,
    /// The Telegram bot token (`telegram.bot_token_file`).
    pub telegram_bot_token: SecretString,
    /// The storage keys (`crypto.storage_keys_file`).
    pub storage_keys: SecretString,
    /// The Telegram proxy URL (`telegram.proxy_url_file`, when set).
    pub telegram_proxy_url: Option<SecretString>,
}

impl Secrets {
    /// Builds [`Secrets`] from values already in memory.
    #[must_use]
    #[inline]
    pub const fn new(
        smpp_password: SecretString,
        telegram_bot_token: SecretString,
        storage_keys: SecretString,
        telegram_proxy_url: Option<SecretString>,
    ) -> Self {
        Self {
            smpp_password,
            telegram_bot_token,
            storage_keys,
            telegram_proxy_url,
        }
    }

    /// Reads every secret file listed in `config` into a [`Secrets`].
    ///
    /// # Errors
    ///
    /// A [`SecretReadError`] naming the file that could not be read.
    #[inline]
    pub fn load(
        smpp_password_file: &Path,
        telegram_bot_token_file: &Path,
        storage_keys_file: &Path,
        telegram_proxy_url_file: Option<&Path>,
    ) -> Result<Self, SecretReadError> {
        Ok(Self {
            smpp_password: read_secret(smpp_password_file)?,
            telegram_bot_token: read_secret(telegram_bot_token_file)?,
            storage_keys: read_secret(storage_keys_file)?,
            telegram_proxy_url: match telegram_proxy_url_file {
                Some(path) => Some(read_secret(path)?),
                None => None,
            },
        })
    }
}

/// Reads one secret file into a [`SecretString`], trimming the trailing
/// newline.
///
/// # Errors
///
/// A [`SecretReadError`] naming `path`.
fn read_secret(path: &Path) -> Result<SecretString, SecretReadError> {
    let content = fs::read_to_string(path).map_err(|source| SecretReadError {
        path: path.to_path_buf(),
        source,
    })?;
    let trimmed = content.trim_end_matches(['\n', '\r']);
    Ok(SecretString::from(trimmed.to_owned()))
}
