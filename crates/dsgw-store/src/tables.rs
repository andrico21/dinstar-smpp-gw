//! Table definitions and the sealed key-check envelope (§R8.5, §R8.6).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use redb::{TableDefinition, WriteTransaction};
use uuid::Uuid;

use crate::{
    envelope::{Envelope, open_bytes},
    error::StoreError,
    keyring::KeyRing,
};

/// The redb file name (§R8.1).
pub(crate) const DB_FILE: &str = "dsgw.redb";

/// The instance lock file name (§R8.1).
pub const LOCK_FILE: &str = "instance.lock";

/// The meta table (§R8.6).
pub const META_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");

/// The outbound table (§R8.6).
pub const OUTBOUND_TABLE: TableDefinition<'_, Uuid, &[u8]> = TableDefinition::new("outbound");

/// The outbound-by-Telegram table (§R8.6).
pub const OUTBOUND_BY_TG_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("outbound_by_tg");

/// The SMPP message id table (§R8.6).
pub const SMPP_MSGID_TABLE: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("smpp_msgid");

/// The pending DLR table (§R8.6).
pub const PENDING_DLR_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("pending_dlr");

/// The inbound table (§R8.6).
pub const INBOUND_TABLE: TableDefinition<'_, Uuid, &[u8]> = TableDefinition::new("inbound");

/// The ids of every inbound row that is not yet `Delivered`.
pub const INBOUND_OPEN_TABLE: TableDefinition<'_, Uuid, ()> = TableDefinition::new("inbound_open");

/// The inbound dedup table (§R8.6).
pub(crate) const INBOUND_DEDUP_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("inbound_dedup");

/// The reassembly table (§R8.6).
pub const REASSEMBLY_TABLE: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("reassembly");

/// The quarantine table (§R8.6).
pub const QUARANTINE_TABLE: TableDefinition<'_, Uuid, &[u8]> = TableDefinition::new("quarantine");

/// The conversations table (§R8.6).
pub const CONVERSATIONS_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("conversations");

/// The Telegram message map table (§R8.6).
pub const TG_MSG_MAP_TABLE: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("tg_msg_map");

/// The Telegram topic map table (§R8.6).
pub const TG_TOPIC_MAP_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("tg_topic_map");

/// The Telegram outbox table (§R8.6).
pub const TG_OUTBOX_TABLE: TableDefinition<'_, Uuid, &[u8]> = TableDefinition::new("tg_outbox");

/// The rate counters table (§R8.6).
pub const RATE_COUNTERS_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("rate_counters");

/// The history table (§R8.6).
pub(crate) const HISTORY_TABLE: TableDefinition<'_, Uuid, &[u8]> = TableDefinition::new("history");

/// The meta key for the schema version.
pub(crate) const META_SCHEMA: &str = "schema_version";

/// The meta key for the Telegram offset.
pub(crate) const META_TG_OFFSET: &str = "tg_offset";

/// The meta key for the 8-bit UDH reference.
pub(crate) const META_UDH8_REF: &str = "udh8_ref";

/// The meta key for the 16-bit UDH reference.
pub(crate) const META_UDH16_REF: &str = "udh16_ref";

/// The meta key for the counting day of the daily caps (§R6.4).
pub(crate) const META_CAP_DAY: &str = "cap_day";

/// The meta key for the sealed key check (§R8.3).
pub(crate) const META_KEY_CHECK: &str = "key_check";

/// The sealed key-check plaintext.
pub(crate) const KEY_CHECK_PLAINTEXT: &[u8] = b"dsgw-key-check/v1";

/// Opens every table in a write transaction (§R8.6).
///
/// # Errors
///
/// [`StoreError::Redb`] on a redb failure.
pub(crate) fn open_all_tables(txn: &WriteTransaction) -> Result<(), StoreError> {
    // META_TABLE is opened by the caller (`init_tables`) before this runs;
    // re-opening it here would hit redb 5's `TableAlreadyOpen`.
    drop(txn.open_table(OUTBOUND_TABLE)?);
    drop(txn.open_table(OUTBOUND_BY_TG_TABLE)?);
    drop(txn.open_table(SMPP_MSGID_TABLE)?);
    drop(txn.open_table(PENDING_DLR_TABLE)?);
    drop(txn.open_table(INBOUND_TABLE)?);
    drop(txn.open_table(INBOUND_OPEN_TABLE)?);
    drop(txn.open_table(INBOUND_DEDUP_TABLE)?);
    drop(txn.open_table(REASSEMBLY_TABLE)?);
    drop(txn.open_table(QUARANTINE_TABLE)?);
    drop(txn.open_table(CONVERSATIONS_TABLE)?);
    drop(txn.open_table(TG_MSG_MAP_TABLE)?);
    drop(txn.open_table(TG_TOPIC_MAP_TABLE)?);
    drop(txn.open_table(TG_OUTBOX_TABLE)?);
    drop(txn.open_table(RATE_COUNTERS_TABLE)?);
    drop(txn.open_table(HISTORY_TABLE)?);
    Ok(())
}

/// Seals the key-check envelope under the active kid (§R8.3).
///
/// # Errors
///
/// [`StoreError::Envelope`] when the cipher fails.
pub(crate) fn seal_key_check(keyring: &KeyRing) -> Result<Vec<u8>, StoreError> {
    Envelope::seal(
        keyring,
        "meta",
        META_KEY_CHECK.as_bytes(),
        KEY_CHECK_PLAINTEXT,
    )
    .map(|envelope| envelope.bytes().to_vec())
}

/// Opens the key-check envelope; `KeyMismatch` when it does not open (§R8.3).
///
/// # Errors
///
/// [`StoreError::KeyMismatch`] when the envelope does not open with the
/// loaded keys; [`StoreError::Envelope`] on other failures.
pub(crate) fn open_key_check(keyring: &KeyRing, bytes: &[u8]) -> Result<(), StoreError> {
    let plaintext = open_bytes(keyring, "meta", META_KEY_CHECK.as_bytes(), bytes)
        .map_err(|_err| StoreError::KeyMismatch)?;
    if plaintext == KEY_CHECK_PLAINTEXT {
        Ok(())
    } else {
        Err(StoreError::KeyMismatch)
    }
}
