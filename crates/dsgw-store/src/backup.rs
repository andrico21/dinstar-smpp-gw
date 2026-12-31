//! The age-encrypted backup export (§R8.8).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{Debug, Formatter, Result as FmtResult};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

use age::{
    DecryptError, Decryptor, Encryptor, Identity, IdentityFile, Recipient,
    pq::Recipient as PqRecipient, stream::StreamReader,
};

use crate::{
    error::StoreError,
    export::{DumpReport, RestoreReport, dumped_history},
    history::{HistoryFilter, HistoryFound},
    store::Store,
};

/// Every failure mode of the backup export (§R8.8).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackupError {
    /// No export recipient is configured.
    #[error("no export recipient is configured")]
    NoRecipient,
    /// An export recipient is not a post-quantum age key.
    #[error("export recipient {index} is not an age1pq key")]
    Recipient {
        /// The 1-based position of the bad recipient.
        index: usize,
    },
    /// The output file exists already.
    #[error("the output file exists already")]
    OutputExists,
    /// The private key file is missing, holds no key, or a line is none.
    #[error("the private key file is not readable or holds no private key")]
    Identity,
    /// No identity fits this backup.
    #[error("this private key does not open this backup")]
    NoMatchingIdentity,
    /// The backup file is damaged or no age file.
    #[error("the backup file is damaged or no age file")]
    Damaged,
    /// An io error.
    #[error("backup: {0}")]
    Io(#[from] io::Error),
    /// A store error.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Borrows one parsed recipient as a dynamic age recipient.
fn as_recipient(recipient: &PqRecipient) -> &dyn Recipient {
    recipient
}

/// Borrows one parsed identity as a dynamic age identity.
fn as_identity(identity: &(dyn Identity + Send + Sync)) -> &dyn Identity {
    identity
}

/// Maps an age decryption error onto a backup error.
fn decrypt_error(err: DecryptError) -> BackupError {
    match err {
        DecryptError::Io(io_err) => BackupError::Io(io_err),
        DecryptError::NoMatchingKeys => BackupError::NoMatchingIdentity,
        DecryptError::DecryptionFailed
        | DecryptError::ExcessiveWork {
            required: _,
            target: _,
        }
        | DecryptError::InvalidHeader
        | DecryptError::InvalidMac
        | DecryptError::KeyDecryptionFailed
        | DecryptError::UnknownFormat
        | _ => BackupError::Damaged,
    }
}

/// Checks that every recipient is a post-quantum age recipient, so that
/// `export` can write a backup for them.
///
/// # Errors
///
/// [`BackupError::NoRecipient`] when no recipient is configured;
/// [`BackupError::Recipient`] with the 1-based index of the first bad one.
#[inline]
pub fn check_recipients(recipients: &[String]) -> Result<(), BackupError> {
    if recipients.is_empty() {
        return Err(BackupError::NoRecipient);
    }
    parse_recipients(recipients).map(drop)
}

/// Parses every recipient as a post-quantum age recipient.
///
/// # Errors
///
/// [`BackupError::Recipient`] with the 1-based index of the first bad one.
fn parse_recipients(recipients: &[String]) -> Result<Vec<PqRecipient>, BackupError> {
    let mut parsed = Vec::with_capacity(recipients.len());
    for (offset, text) in recipients.iter().enumerate() {
        let recipient = text
            .parse::<PqRecipient>()
            .map_err(|_err| BackupError::Recipient {
                index: offset.saturating_add(1),
            })?;
        parsed.push(recipient);
    }
    Ok(parsed)
}

/// Encrypts the dump of `store` into `file` and syncs it.
///
/// # Errors
///
/// The io and store errors propagate.
fn write_backup(
    store: &Store,
    recipients: &[PqRecipient],
    file: File,
) -> Result<DumpReport, BackupError> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(as_recipient))
        .map_err(|err| BackupError::Io(io::Error::other(err)))?;
    let mut stream = encryptor.wrap_output(BufWriter::new(file))?;
    let report = store.dump_rows(&mut stream)?;
    let buffered = stream.finish()?;
    let synced = buffered.into_inner().map_err(io::Error::from)?;
    synced.sync_all()?;
    Ok(report)
}

/// Exports the store as an age-encrypted backup into `out` (§R8.8).
///
/// Every recipient is parsed first, so a bad one creates no file. The file
/// is created with mode `0o600` and `create_new`; an existing file is
/// refused and kept. When the write fails, the file that was created is
/// removed and the first error is returned.
///
/// # Errors
///
/// [`BackupError::NoRecipient`] when no recipient is configured;
/// [`BackupError::Recipient`] on a bad recipient;
/// [`BackupError::OutputExists`] when `out` exists; the io and store
/// errors otherwise.
pub fn export_to(
    store: &Store,
    recipients: &[String],
    out: &Path,
) -> Result<DumpReport, BackupError> {
    if recipients.is_empty() {
        return Err(BackupError::NoRecipient);
    }
    let parsed = parse_recipients(recipients)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                BackupError::OutputExists
            } else {
                BackupError::Io(err)
            }
        })?;
    match write_backup(store, &parsed, file) {
        Ok(report) => Ok(report),
        Err(err) => {
            if let Err(remove_err) = fs::remove_file(out) {
                tracing::warn!(
                    error = %remove_err,
                    "the failed backup file could not be removed"
                );
            }
            Err(err)
        }
    }
}
/// An opened backup: the private key file is read and the backup decrypted.
///
/// The `Debug` output shows nothing of the content.
pub struct BackupReader {
    /// The decrypted backup stream.
    stream: StreamReader<BufReader<File>>,
}

impl Debug for BackupReader {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("BackupReader").finish_non_exhaustive()
    }
}

impl BackupReader {
    /// Opens `input` and decrypts it with the identities of `private_key_file`.
    ///
    /// # Errors
    ///
    /// [`BackupError::Identity`] when the private key file is unreadable or
    /// holds no identity; [`BackupError::NoMatchingIdentity`] when no
    /// identity fits; [`BackupError::Damaged`] when the file is damaged or
    /// no age file; the io errors otherwise.
    pub fn open(input: &Path, private_key_file: &Path) -> Result<Self, BackupError> {
        let key_file_handle = File::open(private_key_file).map_err(|_err| BackupError::Identity)?;
        let file_identities = IdentityFile::from_buffer(BufReader::new(key_file_handle))
            .map_err(|_err| BackupError::Identity)?;
        let identities = file_identities
            .into_identities()
            .map_err(|_err| BackupError::Identity)?;
        if identities.is_empty() {
            return Err(BackupError::Identity);
        }
        let backup = File::open(input).map_err(BackupError::Io)?;
        let decryptor = Decryptor::new(BufReader::new(backup)).map_err(decrypt_error)?;
        let stream = decryptor
            .decrypt(identities.iter().map(|identity| as_identity(&**identity)))
            .map_err(decrypt_error)?;
        Ok(Self { stream })
    }

    /// The saved texts of the backup that `filter` wants (§R8.7).
    ///
    /// # Errors
    ///
    /// The io and store errors propagate.
    pub fn history(self, filter: &HistoryFilter) -> Result<HistoryFound, BackupError> {
        Ok(dumped_history(&mut BufReader::new(self.stream), filter)?)
    }
}

/// Imports the backup into `store` (§R8.8).
///
/// # Errors
///
/// The io and store errors propagate.
pub fn import_from(store: &Store, backup: BackupReader) -> Result<RestoreReport, BackupError> {
    Ok(store.restore_rows(&mut BufReader::new(backup.stream))?)
}
