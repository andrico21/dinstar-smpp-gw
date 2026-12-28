//! The JSON-lines dump of every store row (§R8.6).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};
use std::{io::Write, sync::Mutex};

use redb::{Database, ReadableDatabase as _, ReadableTable as _};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    envelope::open_bytes,
    error::StoreError,
    keyring::KeyRing,
    records::{
        ConversationRecord, DedupEntry, HistoryRecord, InboundRecord, MsgIdEntry, OutboundRecord,
        QuarantineRecord, RateCounter, ReassemblyPart, ReceiptRecord, TgMapEntry, TgOutboxRecord,
    },
    tables::{
        CONVERSATIONS_TABLE, HISTORY_TABLE, INBOUND_DEDUP_TABLE, INBOUND_OPEN_TABLE, INBOUND_TABLE,
        META_SCHEMA, META_TABLE, META_UDH8_REF, META_UDH16_REF, OUTBOUND_BY_TG_TABLE,
        OUTBOUND_TABLE, PENDING_DLR_TABLE, QUARANTINE_TABLE, RATE_COUNTERS_TABLE, REASSEMBLY_TABLE,
        SMPP_MSGID_TABLE, TG_MSG_MAP_TABLE, TG_OUTBOX_TABLE, TG_TOPIC_MAP_TABLE,
    },
};

/// The blind-index domain of the dump key mark.
const DUMP_DOMAIN: &[u8] = b"dump";

/// One dumped row: the table name and the sealed record.
#[derive(Serialize, Deserialize)]
#[serde(tag = "table", content = "record", rename_all = "snake_case")]
pub(crate) enum DumpRow {
    /// The meta row.
    Meta(Box<MetaRow>),
    /// An outbound row.
    Outbound(Box<OutboundRecord>),
    /// An outbound-by-Telegram index row.
    OutboundByTg(Box<IdRow>),
    /// An SMPP message id row.
    SmppMsgid(Box<MsgIdEntry>),
    /// A pending DLR row.
    PendingDlr(Box<ReceiptRecord>),
    /// An inbound row.
    Inbound(Box<InboundRecord>),
    /// An open-inbound id row.
    InboundOpen(Box<IdRow>),
    /// An inbound dedup row.
    InboundDedup(Box<DedupRow>),
    /// A reassembly part row.
    Reassembly(Box<ReassemblyPart>),
    /// A quarantine row.
    Quarantine(Box<QuarantineRecord>),
    /// A conversation row.
    Conversations(Box<ConversationRecord>),
    /// A Telegram message map row.
    TgMsgMap(Box<TgMapEntry>),
    /// A Telegram topic map row.
    TgTopicMap(Box<TgMapEntry>),
    /// A Telegram outbox row.
    TgOutbox(Box<TgOutboxRecord>),
    /// A rate counter row.
    RateCounters(Box<RateCounter>),
    /// A history row.
    History(Box<HistoryRecord>),
}

/// The meta row: the schema version, the UDH references and the key mark.
#[derive(Serialize, Deserialize)]
pub(crate) struct MetaRow {
    /// The persisted schema version.
    schema_version: u16,
    /// The next 8-bit UDH reference.
    udh8_ref: u8,
    /// The next 16-bit UDH reference.
    udh16_ref: u16,
    /// The blind key mark: `keyring.blind(b"dump", b"")`.
    key_mark: Vec<u8>,
}

/// A row that carries only a `Uuid` id.
#[derive(Serialize, Deserialize)]
pub(crate) struct IdRow {
    /// The row id.
    id: Uuid,
}

/// An inbound dedup row: the blind key and the dedup entry.
#[derive(Serialize, Deserialize)]
pub(crate) struct DedupRow {
    /// The blind key bytes.
    key: Vec<u8>,
    /// The dedup entry.
    entry: DedupEntry,
}

/// The dump report: the number of written and unreadable rows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DumpReport {
    /// The number of rows written.
    pub rows: u64,
    /// The number of rows that could not be opened.
    pub unreadable: u64,
}

/// Dumps every readable row of every table as JSON lines (§R8.6).
///
/// # Errors
///
/// [`StoreError::Io`] on a write error; the redb and envelope errors
/// propagate otherwise.
pub(crate) fn dump_rows(
    db: &Arc<Mutex<Database>>,
    keyring: &Arc<KeyRing>,
    out: &mut dyn Write,
) -> Result<DumpReport, StoreError> {
    let guard = db.lock().unwrap_or_else(|err| err.into_inner());
    let txn = guard.begin_read()?;
    let mut report = DumpReport::default();
    dump_meta(&txn, keyring, out, &mut report)?;
    dump_uuid_table(
        &txn,
        keyring,
        OUTBOUND_TABLE,
        "outbound",
        |record| DumpRow::Outbound(Box::new(record)),
        out,
        &mut report,
    )?;
    dump_outbound_by_tg(&txn, OUTBOUND_BY_TG_TABLE, out, &mut report)?;
    dump_bytes_table(
        &txn,
        keyring,
        SMPP_MSGID_TABLE,
        "smpp_msgid",
        |_, entry| DumpRow::SmppMsgid(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        PENDING_DLR_TABLE,
        "pending_dlr",
        |_, entry| DumpRow::PendingDlr(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_uuid_table(
        &txn,
        keyring,
        INBOUND_TABLE,
        "inbound",
        |record| DumpRow::Inbound(Box::new(record)),
        out,
        &mut report,
    )?;
    dump_uuid_ids(
        &txn,
        INBOUND_OPEN_TABLE,
        |id| DumpRow::InboundOpen(Box::new(IdRow { id })),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        INBOUND_DEDUP_TABLE,
        "inbound_dedup",
        |key, entry| {
            DumpRow::InboundDedup(Box::new(DedupRow {
                key: key.to_vec(),
                entry,
            }))
        },
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        REASSEMBLY_TABLE,
        "reassembly",
        |_, entry| DumpRow::Reassembly(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_uuid_table(
        &txn,
        keyring,
        QUARANTINE_TABLE,
        "quarantine",
        |record| DumpRow::Quarantine(Box::new(record)),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        CONVERSATIONS_TABLE,
        "conversations",
        |_, entry| DumpRow::Conversations(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        TG_MSG_MAP_TABLE,
        "tg_msg_map",
        |_, entry| DumpRow::TgMsgMap(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        TG_TOPIC_MAP_TABLE,
        "tg_topic_map",
        |_, entry| DumpRow::TgTopicMap(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_uuid_table(
        &txn,
        keyring,
        TG_OUTBOX_TABLE,
        "tg_outbox",
        |record| DumpRow::TgOutbox(Box::new(record)),
        out,
        &mut report,
    )?;
    dump_bytes_table(
        &txn,
        keyring,
        RATE_COUNTERS_TABLE,
        "rate_counters",
        |_, entry| DumpRow::RateCounters(Box::new(entry)),
        out,
        &mut report,
    )?;
    dump_uuid_table(
        &txn,
        keyring,
        HISTORY_TABLE,
        "history",
        |record| DumpRow::History(Box::new(record)),
        out,
        &mut report,
    )?;
    Ok(report)
}

/// Writes the meta row: the schema version, the UDH references and the key
/// mark.
fn dump_meta(
    txn: &redb::ReadTransaction,
    keyring: &KeyRing,
    out: &mut dyn Write,
    report: &mut DumpReport,
) -> Result<(), StoreError> {
    let meta = txn.open_table(META_TABLE)?;
    let schema_version = meta
        .get(META_SCHEMA)?
        .map(|guard| u16::from_le_bytes(guard.value().try_into().unwrap_or_default()))
        .unwrap_or_default();
    let udh8_ref = meta
        .get(META_UDH8_REF)?
        .map(|guard| u8::from_le_bytes(guard.value().try_into().unwrap_or_default()))
        .unwrap_or_default();
    let udh16_ref = meta
        .get(META_UDH16_REF)?
        .map(|guard| u16::from_le_bytes(guard.value().try_into().unwrap_or_default()))
        .unwrap_or_default();
    let key_mark = keyring.blind(DUMP_DOMAIN, b"").to_vec();
    write_row(
        out,
        report,
        DumpRow::Meta(Box::new(MetaRow {
            schema_version,
            udh8_ref,
            udh16_ref,
            key_mark,
        })),
    )
}

/// Writes every sealed row of a `Uuid`-keyed table.
fn dump_uuid_table<T>(
    txn: &redb::ReadTransaction,
    keyring: &KeyRing,
    table: redb::TableDefinition<'static, Uuid, &'static [u8]>,
    name: &str,
    build: impl Fn(T) -> DumpRow,
    out: &mut dyn Write,
    report: &mut DumpReport,
) -> Result<(), StoreError>
where
    T: serde::de::DeserializeOwned,
{
    let redb_table = txn.open_table(table)?;
    for entry in redb_table.iter()? {
        let (key, value) = entry?;
        let row = open_bytes(keyring, name, key.value().as_ref(), value.value())
            .and_then(|plaintext| postcard::from_bytes::<T>(&plaintext).map_err(StoreError::from));
        if let Ok(record) = row {
            write_row(out, report, build(record))?;
        } else {
            report.unreadable = report.unreadable.saturating_add(1_u64);
            tracing::error!(
                table = name,
                unreadable = report.unreadable,
                "store: dump skipped an unreadable row"
            );
        }
    }
    Ok(())
}

/// Writes every id of a `Uuid`-keyed table whose values are empty.
fn dump_uuid_ids(
    txn: &redb::ReadTransaction,
    table: redb::TableDefinition<'static, Uuid, ()>,
    build: impl Fn(Uuid) -> DumpRow,
    out: &mut dyn Write,
    report: &mut DumpReport,
) -> Result<(), StoreError> {
    let redb_table = txn.open_table(table)?;
    for entry in redb_table.iter()? {
        let (key, _value) = entry?;
        write_row(out, report, build(key.value()))?;
    }
    Ok(())
}

/// Writes every sealed row of a `&[u8]`-keyed table.
fn dump_bytes_table<T>(
    txn: &redb::ReadTransaction,
    keyring: &KeyRing,
    table: redb::TableDefinition<'static, &[u8], &'static [u8]>,
    name: &str,
    build: impl Fn(&[u8], T) -> DumpRow,
    out: &mut dyn Write,
    report: &mut DumpReport,
) -> Result<(), StoreError>
where
    T: serde::de::DeserializeOwned,
{
    let redb_table = txn.open_table(table)?;
    for entry in redb_table.iter()? {
        let (key, value) = entry?;
        let row = open_bytes(keyring, name, key.value(), value.value())
            .and_then(|plaintext| postcard::from_bytes::<T>(&plaintext).map_err(StoreError::from));
        if let Ok(record) = row {
            write_row(out, report, build(key.value(), record))?;
        } else {
            report.unreadable = report.unreadable.saturating_add(1_u64);
            tracing::error!(
                table = name,
                unreadable = report.unreadable,
                "store: dump skipped an unreadable row"
            );
        }
    }
    Ok(())
}

/// Writes every raw id of the `outbound_by_tg` table: the value is the
/// plain 16 bytes of the outbound row id, not a sealed record.
fn dump_outbound_by_tg(
    txn: &redb::ReadTransaction,
    table: redb::TableDefinition<'static, &[u8], &'static [u8]>,
    out: &mut dyn Write,
    report: &mut DumpReport,
) -> Result<(), StoreError> {
    let redb_table = txn.open_table(table)?;
    for entry in redb_table.iter()? {
        let (_key, value) = entry?;
        let row = Uuid::from_slice(value.value())
            .map(|id| DumpRow::OutboundByTg(Box::new(IdRow { id })))
            .map_err(StoreError::from);
        if let Ok(dump_row) = row {
            write_row(out, report, dump_row)?;
        } else {
            report.unreadable = report.unreadable.saturating_add(1_u64);
            tracing::error!(
                table = "outbound_by_tg",
                unreadable = report.unreadable,
                "store: dump skipped an unreadable row"
            );
        }
    }
    Ok(())
}

/// Writes one `DumpRow` as a JSON line and counts it.
fn write_row(out: &mut dyn Write, report: &mut DumpReport, row: DumpRow) -> Result<(), StoreError> {
    serde_json::to_writer(&mut *out, &row).map_err(|err| StoreError::Io(err.into()))?;
    out.write_all(b"\n").map_err(StoreError::Io)?;
    report.rows = report.rows.saturating_add(1_u64);
    Ok(())
}

impl Debug for DumpRow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("DumpRow")
    }
}

impl Debug for MetaRow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("MetaRow")
    }
}

impl Debug for IdRow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("IdRow")
    }
}

impl Debug for DedupRow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("DedupRow")
    }
}
