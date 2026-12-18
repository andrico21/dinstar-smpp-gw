//! The secret material loaded from `*_file` keys (plan §R12).
//!
//! Secrets come **only** from `*_file` keys: never from env, never from argv.
//! Each file is read into a [`SecretString`] so the value is never logged and
//! never copied implicitly.

use std::{fs, io, path::Path};

use secrecy::SecretString;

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
    /// Reads every secret file listed in `config` into a [`Secrets`].
    ///
    /// # Errors
    ///
    /// An [`io::Error`](io::Error) when a file cannot be read.
    #[inline]
    pub fn load(
        smpp_password_file: &Path,
        telegram_bot_token_file: &Path,
        storage_keys_file: &Path,
        telegram_proxy_url_file: Option<&Path>,
    ) -> io::Result<Self> {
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
/// The underlying read failure.
fn read_secret(path: &Path) -> io::Result<SecretString> {
    let content = fs::read_to_string(path)?;
    let trimmed = content.trim_end_matches(['\n', '\r']);
    Ok(SecretString::from(trimmed.to_owned()))
}
