//! Error types of the encrypted store.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt;
use std::io;

/// Every failure mode of `dsgw-store`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The keys file is missing, unreadable, malformed, empty or holds a
    /// bad kid or key length (§R8.3).
    #[error("keys file: {reason}")]
    KeysFile {
        /// Human-readable cause.
        reason: String,
    },
    /// The sealed `meta.key_check` envelope did not open with the loaded
    /// keys: the data dir was created with a different active key (§R8.3).
    #[error("storage keys mismatch: the data dir was created with a different active key")]
    KeyMismatch,
    /// The instance lock is held by another process (§R8.1).
    #[error("instance lock held: {path}")]
    Locked {
        /// Path of the lock file.
        path: String,
    },
    /// The persisted schema version is not supported (§R8.6).
    #[error("unsupported schema: found {found}, supported {supported}")]
    Schema {
        /// Version found in the database.
        found: u16,
        /// Version this build supports.
        supported: u16,
    },
    /// A redb operation failed.
    #[error("redb: {0}")]
    Redb(#[from] redb::Error),
    /// A redb database operation failed.
    #[error("redb database: {0}")]
    Database(#[from] redb::DatabaseError),
    /// A redb transaction operation failed.
    #[error("redb transaction: {0}")]
    Transaction(#[from] redb::TransactionError),
    /// A redb table operation failed.
    #[error("redb table: {0}")]
    Table(#[from] redb::TableError),
    /// A redb storage operation failed.
    #[error("redb storage: {0}")]
    Storage(#[from] redb::StorageError),
    /// A write transaction commit failed.
    #[error("redb commit: {0}")]
    Commit(#[from] redb::CommitError),
    /// A postcard encode or decode failed.
    #[error("codec: {0}")]
    Codec(#[from] postcard::Error),
    /// An SMPP PDU decode failed (§R4.2).
    #[error("pdu decode: {0}")]
    PduDecode(#[from] dsgw_smpp_codec::DecodeError),
    /// A User Data Header parse failed (§R4.11).
    #[error("udh: {0}")]
    Udh(#[from] dsgw_sms::UdhError),
    /// A UCS-2 decode failed (§R4.3).
    #[error("ucs2: {0}")]
    Ucs2(#[from] dsgw_sms::Ucs2Error),
    /// An envelope could not be opened: wrong key, wrong kid, moved row or
    /// corrupt bytes.
    #[error("envelope: {reason}")]
    Envelope {
        /// Human-readable cause.
        reason: String,
    },
    /// A row of the meta table has a wrong length: the file is damaged.
    #[error("meta row {name} is damaged")]
    Meta {
        /// The key of the row.
        name: &'static str,
    },
    /// A base64 decode failed.
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    /// A UUID parse failed.
    #[error("uuid: {0}")]
    Uuid(#[from] uuid::Error),
    /// A timestamp conversion failed.
    #[error("timestamp: {0}")]
    Timestamp(#[from] jiff::Error),
    /// A backup line is not readable (§R8.6).
    #[error("backup line {line} is not readable")]
    Dump {
        /// The 1-based line number.
        line: u64,
    },
    /// The store is not empty (§R8.6).
    #[error("the store is not empty")]
    NotEmpty,
    /// An I/O operation failed.
    #[error("io: {0}")]
    Io(#[from] io::Error),
    /// The writer actor thread died.
    #[error("store writer: {0}")]
    Writer(String),
}

impl StoreError {
    /// Builds an [`StoreError::KeysFile`] from a rendered reason.
    pub(crate) fn keys_file(reason: impl fmt::Display) -> Self {
        Self::KeysFile {
            reason: reason.to_string(),
        }
    }

    /// Builds an [`StoreError::Envelope`] from a rendered reason.
    pub(crate) fn envelope(reason: impl fmt::Display) -> Self {
        Self::Envelope {
            reason: reason.to_string(),
        }
    }

    /// Builds an [`StoreError::Writer`] from a rendered reason.
    pub(crate) fn writer(reason: impl fmt::Display) -> Self {
        Self::Writer(reason.to_string())
    }
}
