//! The JSON-lines dump of every store row (§R8.6).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};
use std::{
    io::{BufRead, Write},
    sync::Mutex,
};

use redb::{
    Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _,
    WriteTransaction,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    envelope::{Envelope, open_bytes},
    error::StoreError,
    keyring::{DOMAIN_OUTBOUND_BY_TG, KeyRing},
    records::{
        ConversationRecord, DedupEntry, HistoryRecord, InboundRecord, InboundState, MsgIdEntry,
        OutboundRecord, OutboundState, QuarantineRecord, RateCounter, ReassemblyPart,
        ReceiptRecord, SCHEMA_VERSION, TgMapEntry, TgOutboxRecord,
    },
    tables::{
        CONVERSATIONS_TABLE, HISTORY_TABLE, INBOUND_DEDUP_TABLE, INBOUND_OPEN_TABLE, INBOUND_TABLE,
        META_SCHEMA, META_TABLE, META_UDH8_REF, META_UDH16_REF, OUTBOUND_BY_TG_TABLE,
        OUTBOUND_TABLE, PENDING_DLR_TABLE, QUARANTINE_TABLE, RATE_COUNTERS_TABLE, REASSEMBLY_TABLE,
        SMPP_MSGID_TABLE, TG_MSG_MAP_TABLE, TG_OUTBOX_TABLE, TG_TOPIC_MAP_TABLE,
    },
    writer::{msgid_blind, tg_key_bytes},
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

/// The restore report: the number of restored, skipped and uncertain rows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestoreReport {
    /// The number of rows restored.
    pub rows: u64,
    /// The number of rows skipped (rebuilt from their rows).
    pub skipped: u64,
    /// The number of rows whose outcome is unknown.
    pub uncertain: u64,
}

/// Seals `value` (postcard-encoded) under the active kid with the
/// `(table, row_key)` AAD (§R8.5).
fn seal_row<T>(
    keyring: &KeyRing,
    table: &str,
    row_key: &[u8],
    value: &T,
) -> Result<Vec<u8>, StoreError>
where
    T: Serialize,
{
    let plaintext = postcard::to_allocvec(value)?;
    let envelope = Envelope::seal(keyring, table, row_key, &plaintext)?;
    Ok(envelope.bytes().to_vec())
}

/// Restores every row of a dump into the store (§R8.6): one write
/// transaction for everything, committed only when the last line was read
/// without an error.
///
/// # Errors
///
/// [`StoreError::NotEmpty`] when the store is not empty;
/// [`StoreError::Schema`] on a schema version mismatch;
/// [`StoreError::Dump`] on a bad line; the redb, envelope and codec errors
/// propagate otherwise.
pub(crate) fn restore_rows(
    db: &Arc<Mutex<Database>>,
    keyring: &Arc<KeyRing>,
    input: &mut dyn BufRead,
) -> Result<RestoreReport, StoreError> {
    let guard = db.lock().unwrap_or_else(|err| err.into_inner());
    let txn = guard.begin_write()?;
    ensure_empty(&txn)?;
    let mut report = RestoreReport::default();
    let meta_row = read_meta_line(keyring, input, 1_u64)?;
    if meta_row.schema_version != SCHEMA_VERSION {
        return Err(StoreError::Schema {
            found: meta_row.schema_version,
            supported: SCHEMA_VERSION,
        });
    }
    let mut line = 2_u64;
    loop {
        let mut text = String::new();
        let read = input.read_line(&mut text).map_err(StoreError::Io)?;
        if read == 0 {
            break;
        }
        let trimmed = text.trim_end_matches(['\n', '\r']);
        if trimmed.is_empty() {
            return Err(StoreError::Dump { line });
        }
        let dump_row: DumpRow =
            serde_json::from_str(trimmed).map_err(|_| StoreError::Dump { line })?;
        restore_row(&txn, keyring, dump_row, line, &mut report)?;
        line = line.saturating_add(1_u64);
    }
    restore_meta(&txn, keyring, &meta_row)?;
    txn.commit()?;
    Ok(report)
}

/// Reads and parses the meta line of a dump.
fn read_meta_line(
    keyring: &KeyRing,
    input: &mut dyn BufRead,
    line: u64,
) -> Result<MetaRow, StoreError> {
    let mut text = String::new();
    let read = input.read_line(&mut text).map_err(StoreError::Io)?;
    if read == 0 {
        return Err(StoreError::Dump { line });
    }
    let trimmed = text.trim_end_matches(['\n', '\r']);
    if trimmed.is_empty() {
        return Err(StoreError::Dump { line });
    }
    let dump_row: DumpRow = serde_json::from_str(trimmed).map_err(|_| StoreError::Dump { line })?;
    let DumpRow::Meta(meta_row) = dump_row else {
        return Err(StoreError::Dump { line });
    };
    let _ = keyring;
    Ok(*meta_row)
}

/// Refuses a restore into a used store.
fn ensure_empty(txn: &WriteTransaction) -> Result<(), StoreError> {
    let outbound = txn.open_table(OUTBOUND_TABLE)?;
    if outbound.is_empty()? {
        drop(outbound);
        let inbound = txn.open_table(INBOUND_TABLE)?;
        if inbound.is_empty()? {
            drop(inbound);
            let conversations = txn.open_table(CONVERSATIONS_TABLE)?;
            if conversations.is_empty()? {
                return Ok(());
            }
        }
    }
    Err(StoreError::NotEmpty)
}

/// Restores one dump row.
fn restore_row(
    txn: &WriteTransaction,
    keyring: &KeyRing,
    dump_row: DumpRow,
    line: u64,
    report: &mut RestoreReport,
) -> Result<(), StoreError> {
    match dump_row {
        DumpRow::Outbound(record) => {
            restore_outbound(txn, keyring, *record, report)?;
            Ok(())
        }
        DumpRow::Inbound(record) => {
            restore_inbound(txn, keyring, *record, report)?;
            Ok(())
        }
        DumpRow::OutboundByTg(_) | DumpRow::SmppMsgid(_) | DumpRow::InboundOpen(_) => {
            report.skipped = report.skipped.saturating_add(1_u64);
            Ok(())
        }
        DumpRow::Meta(_)
        | DumpRow::PendingDlr(_)
        | DumpRow::Reassembly(_)
        | DumpRow::Conversations(_)
        | DumpRow::TgMsgMap(_)
        | DumpRow::TgTopicMap(_)
        | DumpRow::RateCounters(_)
        | DumpRow::InboundDedup(_)
        | DumpRow::Quarantine(_)
        | DumpRow::TgOutbox(_)
        | DumpRow::History(_) => Err(StoreError::Dump { line }),
    }
}

/// Restores the meta row: the schema version, the UDH references and the
/// key mark. The other meta keys stay as `Store::open` wrote them.
fn restore_meta(
    txn: &WriteTransaction,
    keyring: &KeyRing,
    meta_row: &MetaRow,
) -> Result<(), StoreError> {
    let mut meta = txn.open_table(META_TABLE)?;
    drop(meta.insert(META_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())?);
    drop(meta.insert(META_UDH8_REF, meta_row.udh8_ref.to_le_bytes().as_slice())?);
    drop(meta.insert(META_UDH16_REF, meta_row.udh16_ref.to_le_bytes().as_slice())?);
    let sealed = crate::tables::seal_key_check(keyring)?;
    drop(meta.insert(crate::tables::META_KEY_CHECK, sealed.as_slice())?);
    Ok(())
}

/// Restores one outbound row: insert under its id, rebuild
/// `outbound_by_tg` and `smpp_msgid`, and end a `Pending` or `Submitting`
/// row as `Submitting` without resume data.
///
/// A row in `Pending` or `Submitting` may have been SENT after the backup
/// was made. It must never be sent again by itself: it becomes
/// `Submitting` with `next_segment`, `pause_started_at` and `not_before`
/// = None. The start scan of the outbound pipeline ends such a row as
/// "Outcome unknown" with a Retry button.
fn restore_outbound(
    txn: &WriteTransaction,
    keyring: &KeyRing,
    mut record: OutboundRecord,
    report: &mut RestoreReport,
) -> Result<(), StoreError> {
    let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
    let sealed = seal_row(keyring, "outbound", record.id.as_bytes(), &record)?;
    drop(outbound.insert(record.id, sealed.as_slice())?);
    drop(outbound);

    let mut outbound_by_tg = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
    let tg_blind = keyring.blind(
        DOMAIN_OUTBOUND_BY_TG,
        &tg_key_bytes(record.chat, record.tg_message),
    );
    drop(outbound_by_tg.insert(tg_blind.as_slice(), record.id.as_bytes().as_slice())?);
    drop(outbound_by_tg);

    let mut smpp_msgid = txn.open_table(SMPP_MSGID_TABLE)?;
    for (index, message_id) in record.message_ids.iter().enumerate() {
        let Some(blind) = msgid_blind(keyring, message_id) else {
            continue;
        };
        let entry = MsgIdEntry {
            schema: SCHEMA_VERSION,
            outbound_id: record.id,
            segment: u16::try_from(index)
                .unwrap_or(u16::MAX)
                .saturating_add(1_u16),
        };
        let sealed = seal_row(keyring, "smpp_msgid", &blind, &entry)?;
        drop(smpp_msgid.insert(blind.as_slice(), sealed.as_slice())?);
    }
    drop(smpp_msgid);

    match record.state {
        OutboundState::Pending | OutboundState::Submitting => {
            record.state = OutboundState::Submitting;
            record.next_segment = None;
            record.pause_started_at = None;
            record.not_before = None;
            let mut outbound = txn.open_table(OUTBOUND_TABLE)?;
            let sealed = seal_row(keyring, "outbound", record.id.as_bytes(), &record)?;
            drop(outbound.insert(record.id, sealed.as_slice())?);
            drop(outbound);
            report.uncertain = report.uncertain.saturating_add(1_u64);
        }
        OutboundState::Submitted
        | OutboundState::Accepted
        | OutboundState::EnRoute
        | OutboundState::ReportUnknown
        | OutboundState::Delivered
        | OutboundState::Failed
        | OutboundState::Rejected
        | OutboundState::Unknown
        | OutboundState::Expired
        | OutboundState::NoReport => {}
    }
    report.rows = report.rows.saturating_add(1_u64);
    Ok(())
}

/// Restores one inbound row: insert under its id, and when the state is
/// not `Delivered` also into `inbound_open`.
fn restore_inbound(
    txn: &WriteTransaction,
    keyring: &KeyRing,
    record: InboundRecord,
    report: &mut RestoreReport,
) -> Result<(), StoreError> {
    let mut inbound = txn.open_table(INBOUND_TABLE)?;
    let sealed = seal_row(keyring, "inbound", record.id.as_bytes(), &record)?;
    drop(inbound.insert(record.id, sealed.as_slice())?);
    drop(inbound);
    if record.state != InboundState::Delivered {
        let mut inbound_open = txn.open_table(INBOUND_OPEN_TABLE)?;
        drop(inbound_open.insert(record.id, ())?);
        drop(inbound_open);
    }
    report.rows = report.rows.saturating_add(1_u64);
    Ok(())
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
