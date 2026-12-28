//! The age-encrypted backup export (§R8.8).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

use age::{Encryptor, pq::Recipient};

use crate::{error::StoreError, export::DumpReport, store::Store};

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
    /// The identity file is missing, holds no identity, or a line is none.
    #[error("the identity file is not readable")]
    Identity,
    /// No identity fits this backup.
    #[error("no identity fits this backup")]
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
fn as_recipient(recipient: &Recipient) -> &dyn age::Recipient {
    recipient
}

/// Parses every recipient as a post-quantum age recipient.
///
/// # Errors
///
/// [`BackupError::Recipient`] with the 1-based index of the first bad one.
fn parse_recipients(recipients: &[String]) -> Result<Vec<Recipient>, BackupError> {
    let mut parsed = Vec::with_capacity(recipients.len());
    for (offset, text) in recipients.iter().enumerate() {
        let recipient = text
            .parse::<Recipient>()
            .map_err(|_| BackupError::Recipient {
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
    recipients: &[Recipient],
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
