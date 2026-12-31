//! Integration tests for the encrypted store (todo 19, §R8).
//!
//! Covers acceptance criteria (a)-(j) plus the QA transaction-atomicity
//! scenario: every test opens a real store in a tempfile directory with a
//! fixture keys file and drives it through the async `StoreHandle`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::panic,
    reason = "a test fails by panicking with the fixture name"
)]
#![expect(
    clippy::absolute_paths,
    reason = "qualified paths keep the test module layout readable"
)]
#![expect(
    clippy::rest_pattern_accessible_field,
    reason = "the test matches one variant field and discards the rest"
)]
#![expect(
    clippy::shadow_reuse,
    reason = "the tempdir unwrap reuses the binding name"
)]
#![expect(
    clippy::shadow_unrelated,
    reason = "per-test locals reuse short names inside one test"
)]
#![expect(
    clippy::tests_outside_test_module,
    reason = "the integration test file is the test module"
)]

use alloc::sync::Arc;
use core::{error::Error, future::poll_fn, pin::Pin, task::Poll, time::Duration};
use std::{fs, path::PathBuf, sync::PoisonError};

extern crate alloc;

use dsgw_smpp_codec::decode_pdu;
use dsgw_store::{
    ApplyOutcome, Command as StoreCommand, CommandResult, ConversationRecord, DOMAIN_TGMSG,
    DOMAIN_TGTOPIC, DeliverOutcome, DeliverRequest, Envelope, HistoryDirection, HistoryPolicy,
    HistoryRecord, INBOUND_OPEN_TABLE, INBOUND_TABLE, InboundRecord, InboundState, IngestAction,
    IngestOutcome, KeyRing, META_TABLE, NewOutboundRequest, OUTBOUND_BY_TG_TABLE, OUTBOUND_TABLE,
    OutboundRecord, OutboundState, PENDING_DLR_TABLE, RATE_COUNTERS_TABLE, REASSEMBLY_TABLE,
    RateCheckOutcome, RateCounter, RateScope, ReassemblyGroup, ReassemblyPart, ReceiptRecord,
    ReceiptState, RetryCasRequest, SCHEMA_VERSION, SMPP_MSGID_TABLE, StatusReply, Store,
    StoreError, StoreHandle, SweepPolicy, SweepReport, TG_MSG_MAP_TABLE, TG_OUTBOX_TABLE,
    TG_TOPIC_MAP_TABLE, TgMapEntry, TgOutboxRecord, TransitionOutcome, instance_locked,
    open_envelope_for_test,
};

/// The history table definition (the facade does not export it).
const HISTORY_TABLE: redb::TableDefinition<'_, Uuid, &[u8]> = redb::TableDefinition::new("history");

use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _};
use tempfile::TempDir;
use uuid::Uuid;

/// The fixture phone number (ASCII of `380671234567`).
const FIXTURE_NUMBER: &str = "380671234567";

/// The fixture text (the `deliver_sm.hex` short message).
const FIXTURE_TEXT: &str = "OK!!";

/// The max PDU length used across the workspace tests (§R4.5).
const MAX_PDU_LEN: u32 = 66_560_u32;

/// Writes a keys file with the given kid/key pairs and returns its path.
fn keys_file(dir: &TempDir, name: &str, lines: &[(&str, &str)]) -> PathBuf {
    let path = dir.path().join(name);
    let mut text = String::new();
    for (kid, key) in lines {
        text.push_str(kid);
        text.push(' ');
        text.push_str(key);
        text.push('\n');
    }
    fs::write(&path, text).unwrap_or_else(|error| panic!("keys file: {error}"));
    path
}

/// The fixture keys file: kid 1 plus a rotation kid 2.
fn fixture_keys(dir: &TempDir) -> PathBuf {
    keys_file(
        dir,
        "keys.txt",
        &[
            ("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo="),
            ("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s="),
        ],
    )
}

/// Opens a store in a fresh subdirectory of `dir`.
fn open_store(dir: &TempDir) -> Result<(TempDir, Store), StoreError> {
    let data_dir = TempDir::new_in(dir.path());
    let data_dir = data_dir.unwrap_or_else(|error| panic!("tempdir: {error}"));
    let keyring = Arc::new(KeyRing::load(&fixture_keys(dir))?);
    let store = Store::open(data_dir.path(), keyring)?;
    Ok((data_dir, store))
}

/// Builds a `DeliverRequest` from the fixture PDU frame.
fn fixture_delivery(received_at: Timestamp) -> Result<DeliverRequest, Box<dyn Error>> {
    let frame = fixture_frame("deliver_sm")?;
    let command = decode_pdu(&frame, MAX_PDU_LEN)?;
    let (deliver, _udh, text) = dsgw_store::decode_deliver_sm(&command)?;
    Ok(DeliverRequest {
        line: "line-a".to_owned(),
        source: String::from_utf8(deliver.fields.source_addr.to_vec())?,
        destination: String::from_utf8(deliver.fields.destination_addr.to_vec())?,
        data_coding: deliver.fields.data_coding,
        esm_class: deliver.fields.esm_class,
        udh_ref: None,
        udh_total: None,
        udh_seq: None,
        user_data: deliver.fields.short_message.to_vec(),
        text: Some(text),
        receipt: None,
        raw_pdu: None,
        backlog_max: 100_u64,
        dedup_ttl_secs: 600_u64,
        received_at,
        quarantine_reason: None,
        segments_missing: None,
    })
}

/// Reads one fixture file: skips `#` comment lines, decodes the hex body.
fn fixture_frame(name: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let path = format!(
        "{dir}/{name}.hex",
        dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../dsgw-smpp-codec/tests/fixtures"
        )
    );
    let text = fs::read_to_string(&path)?;
    let mut hex = String::new();
    for line in text.lines() {
        if !line.starts_with('#') {
            hex.push_str(line.trim());
        }
    }
    let mut out = Vec::new();
    let mut index = 0_usize;
    while index < hex.len() {
        let byte = u8::from_str_radix(hex.get(index..index.saturating_add(2)).unwrap_or("00"), 16)?;
        out.push(byte);
        index = index.saturating_add(2_usize);
    }
    Ok(out)
}

/// Builds a new outbound record with the fixture fields.
fn fixture_outbound(id: Uuid, state: OutboundState) -> OutboundRecord {
    OutboundRecord {
        schema: SCHEMA_VERSION,
        id,
        line: "line-a".to_owned(),
        user: 7_i64,
        chat: 11_i64,
        tg_message: 22_i64,
        destination: FIXTURE_NUMBER.to_owned(),
        text: FIXTURE_TEXT.to_owned(),
        state,
        created_at: Timestamp::from_second(1_700_000_000_i64)
            .unwrap_or_else(|error| panic!("timestamp: {error}")),
        pending_since: Timestamp::from_second(1_700_000_000_i64)
            .unwrap_or_else(|error| panic!("timestamp: {error}")),
        submitted_at: None,
        final_at: None,
        not_before: None,
        message_ids: Vec::new(),
        receipts: Vec::new(),
        concat_ref: None,
        accepted_ids: Vec::new(),
        next_segment: None,
        pause_started_at: None,
    }
}

/// Stores one receipt through `RecordDeliver` with the fixture source.
async fn store_receipt(
    handle: &StoreHandle,
    message_id: &str,
    state: ReceiptState,
) -> Result<(), Box<dyn Error>> {
    let mut delivery = fixture_delivery(Timestamp::from_second(1_700_000_000_i64)?)?;
    delivery.receipt = Some(ReceiptRecord {
        schema: SCHEMA_VERSION,
        state,
        message_id: Some(message_id.to_owned()),
        err: None,
        network_error_code: None,
        received_at: delivery.received_at,
    });
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::ReceiptStored)
        ),
        "the receipt must be stored: {stored:?}"
    );
    Ok(())
}

/// Reads one sealed receipt row by its blind-index key.
async fn read_receipt(
    handle: &StoreHandle,
    key: &[u8],
) -> Result<Option<ReceiptRecord>, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let key = key.to_vec();
    tokio::task::spawn_blocking(move || -> Result<Option<ReceiptRecord>, StoreError> {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let table = txn.open_table(PENDING_DLR_TABLE)?;
        let Some(guard) = table.get(key.as_slice())? else {
            drop(db);
            return Ok(None);
        };
        let plaintext: Vec<u8> =
            open_envelope_for_test(&keyring, "pending_dlr", &key, guard.value())?;
        drop(db);
        Ok(Some(postcard::from_bytes(&plaintext)?))
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))?
    .map_err(|error| -> Box<dyn Error> { error.into() })
}

/// (h) Pending receipts are keyed by the lowercased message id: "A-1" and
/// "b-2" are two rows, "a-1 " again (whitespace, case) is not a third.
#[tokio::test]
async fn receipts_are_keyed_by_message_id() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    store_receipt(&handle, "A-1", ReceiptState::Delivered).await?;
    store_receipt(&handle, "b-2", ReceiptState::Delivered).await?;
    let count = count_rows(&handle, "pending_dlr").await?;
    assert_eq!(count, 2, "two distinct ids are two rows");
    store_receipt(&handle, "a-1 ", ReceiptState::Delivered).await?;
    let count = count_rows(&handle, "pending_dlr").await?;
    assert_eq!(count, 2, "the same id again is not a new row");
    Ok(())
}

/// (h) A final receipt (Delivered, Failed) is never replaced by a later
/// intermediate one; an intermediate one is replaced.
#[tokio::test]
async fn final_receipt_is_not_replaced() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let keyring = handle.keyring();
    let delivered_key = keyring.blind(b"smpp-msgid", b"a-1");
    store_receipt(&handle, "a-1", ReceiptState::Delivered).await?;
    store_receipt(&handle, "a-1", ReceiptState::Accepted).await?;
    let stored = read_receipt(&handle, &delivered_key)
        .await?
        .unwrap_or_else(|| panic!("the receipt for a-1 must exist"));
    assert_eq!(
        stored.state,
        ReceiptState::Delivered,
        "a final receipt must not be replaced"
    );
    let failed_key = keyring.blind(b"smpp-msgid", b"b-2");
    store_receipt(&handle, "b-2", ReceiptState::Accepted).await?;
    store_receipt(&handle, "b-2", ReceiptState::Failed).await?;
    let stored = read_receipt(&handle, &failed_key)
        .await?
        .unwrap_or_else(|| panic!("the receipt for b-2 must exist"));
    assert_eq!(
        stored.state,
        ReceiptState::Failed,
        "an intermediate receipt is replaced by the final one"
    );
    Ok(())
}

/// `RecordMessageIds` with an empty id still appends it to the row's
/// `message_ids`, but writes no `smpp_msgid` entry: two rows with an empty
/// id do not collide in the blind-index table.
#[tokio::test]
async fn empty_message_ids_do_not_collide() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let first_id = Uuid::now_v7();
    let second_id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(first_id, OutboundState::Submitting),
        11_i64,
        22_i64,
    )
    .await?;
    ingest_outbound(
        &handle,
        fixture_outbound(second_id, OutboundState::Submitting),
        12_i64,
        23_i64,
    )
    .await?;
    for id in [first_id, second_id] {
        let recorded = handle
            .send(StoreCommand::RecordMessageIds {
                id,
                segment: 1_u16,
                message_id: String::new(),
            })
            .await?;
        assert!(
            matches!(recorded, CommandResult::RecordMessageIds),
            "got {recorded:?}"
        );
    }
    let first = read_outbound(&handle, first_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {first_id} must exist"));
    let second = read_outbound(&handle, second_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {second_id} must exist"));
    assert_eq!(first.message_ids, vec![String::new()]);
    assert_eq!(second.message_ids, vec![String::new()]);
    let count = count_rows(&handle, "smpp_msgid").await?;
    assert_eq!(count, 0, "an empty id writes no smpp_msgid entry");
    Ok(())
}

/// (a) An envelope moved to another key fails to open (AAD binding).
#[test]
fn envelope_moved_to_another_key_fails() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let keyring = Arc::new(KeyRing::load(&fixture_keys(&dir))?);
    let sealed = Envelope::seal(&keyring, "outbound", b"row-a", b"payload")?;
    let moved = Envelope::seal(&keyring, "inbound", b"row-a", b"payload")?;
    assert_eq!(
        open_envelope_for_test(&keyring, "outbound", b"row-a", sealed.bytes())?,
        b"payload".to_vec()
    );
    assert!(
        matches!(
            open_envelope_for_test(&keyring, "inbound", b"row-a", sealed.bytes()),
            Err(StoreError::Envelope { reason: _ })
        ),
        "a moved envelope must fail its AAD"
    );
    assert!(
        matches!(
            open_envelope_for_test(&keyring, "outbound", b"row-a", moved.bytes()),
            Err(StoreError::Envelope { reason: _ })
        ),
        "a moved envelope must fail its AAD"
    );
    Ok(())
}

/// Pins the `other` arm of `user_data_text`: a data coding that is neither
/// GSM 7-bit (0) nor UCS-2 (8) fails with the offending coding attached.
#[test]
fn user_data_text_other_coding_fails() -> Result<(), Box<dyn Error>> {
    let error = dsgw_store::user_data_text(0x0F_u8, b"abc")
        .err()
        .ok_or("the other arm must fail")?;
    assert!(
        matches!(
            error,
            StoreError::PduDecode(dsgw_smpp_codec::DecodeError::COctetOverflow {
                field: "data_coding",
                max: 15_usize,
            })
        ),
        "the error must name data_coding 15: {error:?}"
    );
    Ok(())
}

/// (b) A wrong keys file fails at open with `KeyMismatch`, not re-init.
#[test]
fn wrong_keys_file_fails_at_open() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let first = keys_file(
        &dir,
        "first.txt",
        &[("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=")],
    );
    let second = keys_file(
        &dir,
        "second.txt",
        &[("1", "zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw=")],
    );
    let data = TempDir::new_in(dir.path())?;
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&first)?))?;
    drop(store);
    let reopened = Store::open(data.path(), Arc::new(KeyRing::load(&second)?));
    assert!(
        matches!(reopened, Err(StoreError::KeyMismatch)),
        "wrong keys must fail: {reopened:?}"
    );
    Ok(())
}

/// (c) Rotation: kid 2 active, kid 1 rows still readable.
#[tokio::test]
async fn rotation_keeps_old_rows_readable() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let kid1 = keys_file(
        &dir,
        "kid1.txt",
        &[("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=")],
    );
    let kid2_first = keys_file(
        &dir,
        "kid2.txt",
        &[
            ("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s="),
            ("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo="),
        ],
    );
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&kid1)?))?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let result = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record: fixture_outbound(id, OutboundState::Pending),
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(result, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {result:?}"
    );
    drop(handle);
    drop(store);
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&kid2_first)?))?;
    let handle = store.handle();
    let record = read_outbound(&handle, id).await?;
    assert!(record.is_some(), "kid 1 row must survive rotation");
    assert_eq!(
        record
            .unwrap_or_else(|| fixture_outbound(id, OutboundState::Pending))
            .state,
        OutboundState::Pending
    );
    Ok(())
}

/// (d) `ingest_update` with the same (chat, msg) twice: one row, offset twice.
#[tokio::test]
async fn ingest_update_dedups_and_advances_offset() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    for offset in [1_i64, 2_i64] {
        let result = handle
            .send(StoreCommand::IngestUpdate {
                offset,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record: fixture_outbound(id, OutboundState::Pending),
                    chat: 11_i64,
                    tg_message: 22_i64,
                })),
                tg_replies: Vec::new(),
            })
            .await?;
        assert!(
            matches!(
                result,
                CommandResult::IngestUpdate(IngestOutcome::Inserted | IngestOutcome::Duplicate)
            ),
            "got {result:?}"
        );
    }
    let rows = count_rows(&handle, "outbound").await?;
    assert_eq!(rows, 1_u64, "the blind index must dedup the row");
    let offset = read_meta_i64(&handle, "tg_offset").await?;
    assert_eq!(offset, Some(2_i64), "the offset must advance both times");
    Ok(())
}

/// (e) The CAS `Unknown -> Pending` twice concurrently: one transition.
#[tokio::test]
async fn retry_cas_transitions_once() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record: fixture_outbound(id, OutboundState::Unknown),
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    let (first, second) = tokio::join!(
        handle.send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Unknown],
            to: OutboundState::Pending,
            reply: None,
        }),
        handle.send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Unknown],
            to: OutboundState::Pending,
            reply: None,
        }),
    );
    let transitioned = [first?, second?]
        .iter()
        .filter(|result| {
            matches!(
                result,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            )
        })
        .count();
    assert_eq!(transitioned, 1_usize, "exactly one CAS may win");
    let record = read_outbound(&handle, id).await?;
    assert_eq!(
        record
            .unwrap_or_else(|| fixture_outbound(id, OutboundState::Pending))
            .state,
        OutboundState::Pending
    );
    Ok(())
}

/// (f) The backlog limit: `BacklogFull` and no row written.
#[tokio::test]
async fn backlog_limit_rejects_without_writing() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let mut delivery = fixture_delivery(Timestamp::from_second(1_700_000_000_i64)?)?;
    delivery.backlog_max = 0_u64;
    let result = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(result, CommandResult::Deliver(DeliverOutcome::BacklogFull)),
        "expected BacklogFull, got {result:?}"
    );
    let rows = count_rows(&handle, "inbound").await?;
    assert_eq!(rows, 0_u64, "no row may be written");
    Ok(())
}

/// (g) Dedup within the TTL: `Duplicate`; after the TTL: stored.
#[tokio::test]
async fn dedup_within_ttl_then_stored() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.dedup_ttl_secs = 600_u64;
    let first = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    assert!(
        matches!(first, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "first delivery must store: {first:?}"
    );
    let second = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    assert!(
        matches!(second, CommandResult::Deliver(DeliverOutcome::Duplicate)),
        "second delivery must dedup: {second:?}"
    );
    let later = base + jiff::SignedDuration::from_secs(601_i64);
    delivery.received_at = later;
    let third = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(third, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "post-TTL delivery must store: {third:?}"
    );
    Ok(())
}

/// Pins the rate counters: one counter per scope and UTC day (§R8.6).
#[tokio::test]
async fn rate_counter_is_per_day() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let scope = RateScope {
        name: "u:7".to_owned(),
        day: 20_000_i64,
    };
    let first = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![scope.clone()],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "first call must be allowed: {first:?}"
    );
    let second = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![scope.clone()],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "second call must be allowed: {second:?}"
    );
    let third = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![scope.clone()],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            third,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Denied(0))
        ),
        "third call must be denied: {third:?}"
    );
    let next_day = RateScope {
        name: "u:7".to_owned(),
        day: 20_001_i64,
    };
    let fourth = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![next_day],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            fourth,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "next day must be allowed: {fourth:?}"
    );
    Ok(())
}

/// Pins that a counter row names its scope: after one `CheckAndIncrement`
/// the opened `rate_counters` row carries the scope name, the day and
/// count 1 (§R8.6).
#[tokio::test]
async fn counter_row_names_its_scope() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let scope = RateScope {
        name: "u:7".to_owned(),
        day: 20_000_i64,
    };
    let first = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![scope.clone()],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "the first call must be allowed: {first:?}"
    );
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let counter = tokio::task::spawn_blocking(move || {
        let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = guard.begin_read()?;
        let counters = txn.open_table(RATE_COUNTERS_TABLE)?;
        let mut key = scope.name.as_bytes().to_vec();
        key.push(0_u8);
        key.extend_from_slice(&scope.day.to_le_bytes());
        let blind = keyring.blind(b"rate", &key);
        let value = counters
            .get(blind.as_slice())?
            .ok_or(StoreError::Envelope {
                reason: "the counter row must exist".to_owned(),
            })?;
        let plaintext =
            open_envelope_for_test(&keyring, "rate_counters", blind.as_slice(), value.value())?;
        drop(guard);
        Ok::<_, StoreError>(postcard::from_bytes::<RateCounter>(&plaintext)?)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))??;
    assert_eq!(counter.schema, SCHEMA_VERSION);
    assert_eq!(counter.scope, "u:7");
    assert_eq!(counter.day, 20_000_i64);
    assert_eq!(counter.count, 1_u32);
    Ok(())
}

/// Pins the all-or-nothing rate check: a denied call writes nothing (§R8.6).
#[tokio::test]
async fn rate_counter_denied_writes_nothing() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let denied = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![
                RateScope {
                    name: "a".to_owned(),
                    day: 20_000_i64,
                },
                RateScope {
                    name: "b".to_owned(),
                    day: 20_000_i64,
                },
            ],
            limits: vec![5_u32, 0_u32],
        })
        .await?;
    assert!(
        matches!(
            denied,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Denied(1))
        ),
        "the denied call must report index 1: {denied:?}"
    );
    let allowed = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "a".to_owned(),
                day: 20_000_i64,
            }],
            limits: vec![1_u32],
        })
        .await?;
    assert!(
        matches!(
            allowed,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "the denied call must not have counted for \"a\": {allowed:?}"
    );
    Ok(())
}

/// Pins the sweep: a rate counter survives on its own day and is
/// deleted after 2 days (§R8.6, §R8.7).
#[tokio::test]
async fn sweep_keeps_todays_counter() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let today = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "u:7".to_owned(),
                day: 20_000_i64,
            }],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            today,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "today's count must be allowed: {today:?}"
    );
    let old = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "u:7".to_owned(),
                day: 19_990_i64,
            }],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            old,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "the old day's count must be allowed: {old:?}"
    );
    let now = Timestamp::from_second(
        20_000_i64
            .saturating_mul(86_400_i64)
            .saturating_add(3_600_i64),
    )?;
    let result = handle
        .send(StoreCommand::Sweep {
            now,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.rate_deleted, 1_u64,
        "exactly one counter must be deleted: {report:?}"
    );
    let todays = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "u:7".to_owned(),
                day: 20_000_i64,
            }],
            limits: vec![1_u32],
        })
        .await?;
    assert!(
        matches!(
            todays,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Denied(0))
        ),
        "today's counter must survive the sweep: {todays:?}"
    );
    let old_day = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "u:7".to_owned(),
                day: 19_990_i64,
            }],
            limits: vec![1_u32],
        })
        .await?;
    assert!(
        matches!(
            old_day,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "the deleted counter must start over: {old_day:?}"
    );
    Ok(())
}

/// (h) A second `Store::open` on the same dir: `Locked`.
#[test]
fn second_open_is_locked() -> Result<(), Box<dyn Error>> {
    let outer = TempDir::new()?;
    let (_data, store) = open_store(&outer)?;
    let path = store.data_dir().to_path_buf();
    let keyring = Arc::clone(store.keyring());
    let second = Store::open(&path, keyring);
    assert!(
        matches!(second, Err(StoreError::Locked { .. })),
        "second open must lock: {second:?}"
    );
    Ok(())
}

/// Pins `instance_locked`: an empty dir is not locked and stays empty,
/// an open `Store` locks its dir, and dropping the store unlocks it.
#[test]
fn instance_locked_says_who_holds_the_lock() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    assert!(!instance_locked(dir.path())?, "an empty dir is not locked");
    assert!(
        fs::read_dir(dir.path())?.next().is_none(),
        "instance_locked creates nothing"
    );
    let keyring = Arc::new(KeyRing::load(&fixture_keys(&dir))?);
    let store = Store::open(dir.path(), keyring)?;
    assert!(instance_locked(dir.path())?, "an open store locks its dir");
    drop(store);
    assert!(
        !instance_locked(dir.path())?,
        "a dropped store unlocks its dir"
    );
    Ok(())
}

/// (i) A raw-bytes scan of the redb file: no fixture number or text.
#[tokio::test]
async fn raw_scan_finds_no_plaintext() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let keyring = Arc::new(KeyRing::load(&fixture_keys(&dir))?);
    let store = Store::open(data.path(), keyring)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record: fixture_outbound(id, OutboundState::Pending),
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    let delivery = fixture_delivery(Timestamp::from_second(1_700_000_000_i64)?)?;
    let deliver = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(matches!(
        deliver,
        CommandResult::Deliver(DeliverOutcome::Stored(_))
    ));
    drop(store);
    let bytes = fs::read(data.path().join("dsgw.redb"))?;
    let needle = FIXTURE_NUMBER.as_bytes();
    let mut found_number = false;
    let mut index = 0_usize;
    while index + needle.len() <= bytes.len() {
        if bytes.get(index..index + needle.len()) == Some(needle) {
            found_number = true;
            break;
        }
        index += 1_usize;
    }
    assert!(
        !found_number,
        "the phone number must not appear in the file"
    );
    let text = FIXTURE_TEXT.as_bytes();
    let mut found_text = false;
    let mut index = 0_usize;
    while index + text.len() <= bytes.len() {
        if bytes.get(index..index + text.len()) == Some(text) {
            found_text = true;
            break;
        }
        index += 1_usize;
    }
    assert!(!found_text, "the message text must not appear in the file");
    Ok(())
}

/// (j) The sweep deletes per class.
#[tokio::test]
async fn sweep_deletes_per_class() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let old = Timestamp::from_second(1_700_000_000_i64)?;
    // An old final outbound row (metadata TTL 7 days).
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Delivered);
    record.final_at = Some(old);
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    // An old receipt in pending_dlr (TTL 3600 s).
    let receipt = ReceiptRecord {
        schema: SCHEMA_VERSION,
        state: ReceiptState::Delivered,
        message_id: Some("old-receipt".to_owned()),
        err: None,
        network_error_code: None,
        received_at: old,
    };
    let mut delivery = fixture_delivery(old)?;
    delivery.receipt = Some(receipt);
    let receipt_result = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(matches!(
        receipt_result,
        CommandResult::Deliver(DeliverOutcome::ReceiptStored)
    ));
    // An old dedup entry (TTL 600 s).
    let mut delivery = fixture_delivery(old)?;
    delivery.dedup_ttl_secs = 1_u64;
    let dedup_result = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(matches!(
        dedup_result,
        CommandResult::Deliver(DeliverOutcome::Stored(_))
    ));
    // An old history row (keep 1 day).
    let history = HistoryRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        line: "line-a".to_owned(),
        remote: FIXTURE_NUMBER.to_owned(),
        text: FIXTURE_TEXT.to_owned(),
        direction: HistoryDirection::Inbound,
        created_at: old,
    };
    let history_result = handle
        .send(StoreCommand::RecordHistoryIfOptedIn {
            record: history,
            policy: HistoryPolicy {
                line: String::new(),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 1_u32,
            },
        })
        .await?;
    assert!(matches!(
        history_result,
        CommandResult::RecordHistoryIfOptedIn
    ));
    let now = old + jiff::SignedDuration::from_secs(30_i64.saturating_mul(86_400_i64));
    let policy = SweepPolicy {
        history: vec![HistoryPolicy {
            line: String::new(),
            enabled: true,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            keep_days: 1_u32,
        }],
        ..Default::default()
    };
    let result = handle.send(StoreCommand::Sweep { now, policy }).await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    let expected = SweepReport {
        outbound_deleted: 1_u64,
        pending_dlr_deleted: 1_u64,
        dedup_deleted: 1_u64,
        history_deleted: 1_u64,
        index_deleted: 1_u64,
        ..SweepReport::default()
    };
    assert_eq!(report, expected, "the sweep report must match");
    Ok(())
}

/// QA: an update whose sender is gone mid-write is stored whole.
///
/// The future is polled once, so the command is in the writer's queue, and
/// then dropped together with the handle and the store.
#[tokio::test]
async fn dropped_handle_mid_write_leaves_no_partial_row() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let keys = fixture_keys(&dir);
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
    let handle = store.handle();
    let mut sending = Box::pin(handle.send(StoreCommand::IngestUpdate {
        offset: 5_i64,
        action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
            record: fixture_outbound(Uuid::now_v7(), OutboundState::Pending),
            chat: 11_i64,
            tg_message: 22_i64,
        })),
        tg_replies: Vec::new(),
    }));
    // The writer thread may answer before this poll ends: both results are
    // right, only the command must be in its queue.
    let _answered = poll_once(&mut sending).await;
    drop(sending);
    drop(handle);
    // The drop of the store waits for the writer thread.
    drop(store);

    let reopened = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
    let reader = reopened.handle();
    assert_eq!(count_rows(&reader, "outbound").await?, 1_u64, "the row");
    assert_eq!(
        count_rows(&reader, "outbound_by_tg").await?,
        1_u64,
        "the row that stops a second SMS for the same message"
    );
    let offset = reader.send(StoreCommand::TgOffset).await?;
    assert!(
        matches!(offset, CommandResult::TgOffset(Some(5_i64))),
        "the offset belongs to the same write: {offset:?}"
    );
    Ok(())
}

/// Polls `future` exactly once and says whether it was ready.
async fn poll_once<F>(future: &mut Pin<Box<F>>) -> bool
where
    F: Future,
{
    poll_fn(|context| Poll::Ready(future.as_mut().poll(context).is_ready())).await
}

/// Overwrites one row of the meta table.
async fn write_meta(
    handle: &StoreHandle,
    key: &'static str,
    value: Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
        let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = guard.begin_write()?;
        {
            let mut meta = txn.open_table(META_TABLE)?;
            drop(meta.insert(key, value.as_slice())?);
        }
        txn.commit()?;
        drop(guard);
        Ok(())
    })
    .await??;
    Ok(())
}

/// A store of another schema version is refused at open, and nothing in it
/// is changed (§R8.6).
#[tokio::test]
async fn another_schema_version_is_refused_at_open() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let keys = fixture_keys(&dir);
    let other = SCHEMA_VERSION.wrapping_add(1_u16);
    {
        let store = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
        write_meta(
            &store.handle(),
            "schema_version",
            other.to_le_bytes().to_vec(),
        )
        .await?;
    }
    // Twice: the first refusal must not have repaired the version.
    for round in 1_u8..=2_u8 {
        let refused = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?));
        assert!(
            matches!(
                &refused,
                Err(StoreError::Schema { found, supported })
                    if *found == other && *supported == SCHEMA_VERSION
            ),
            "round {round}: the open must be refused: {refused:?}"
        );
    }
    Ok(())
}

/// A meta row of a wrong length is an error that names the row. The writer
/// goes on afterwards, and the store is not opened with a damaged version.
#[tokio::test]
async fn a_damaged_meta_row_is_an_error() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let keys = fixture_keys(&dir);
    {
        let store = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
        let handle = store.handle();
        for row in ["udh8_ref", "udh16_ref", "tg_offset", "schema_version"] {
            write_meta(&handle, row, vec![1_u8; 3]).await?;
        }
        for (row, command) in [
            ("udh8_ref", StoreCommand::NextUdh8Ref),
            ("udh16_ref", StoreCommand::NextUdh16Ref),
            ("tg_offset", StoreCommand::TgOffset),
        ] {
            let answer = handle.send(command).await;
            assert!(
                matches!(&answer, Err(StoreError::Meta { name }) if *name == row),
                "the damaged row {row}: {answer:?}"
            );
        }
        let saved = handle.send(StoreCommand::RecoverDelivering).await;
        assert!(
            matches!(saved, Ok(CommandResult::RecoverDelivering(0))),
            "the writer goes on: {saved:?}"
        );
    }
    let refused = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?));
    assert!(
        matches!(&refused, Err(StoreError::Meta { name }) if *name == "schema_version"),
        "a damaged version: {refused:?}"
    );
    Ok(())
}

/// The blind index of a known key is a fixed value, calculated apart from
/// this program: another one would lose every stored message id.
#[test]
fn the_blind_index_never_changes() -> Result<(), Box<dyn Error>> {
    let ring = KeyRing::parse("1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n")?;
    assert_eq!(
        ring.blind(b"smpp-msgid", b"a-1"),
        [
            0xC6, 0x1A, 0xD5, 0x06, 0x00, 0x01, 0xD4, 0xDC, 0x82, 0xDB, 0xA9, 0x20, 0xD9, 0x2A,
            0xCF, 0xCC
        ],
        "HKDF-SHA256, then HMAC-SHA256"
    );
    Ok(())
}

/// The references of long SMS count up, survive a restart and wrap to 0
/// after the last value (§R8.6): a repeated reference could mix two SMS.
#[tokio::test]
async fn udh_references_count_up_survive_a_restart_and_wrap() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    let keys = fixture_keys(&dir);
    {
        let store = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
        let handle = store.handle();
        for expected in 1_u8..=2_u8 {
            let short = handle.send(StoreCommand::NextUdh8Ref).await?;
            assert!(
                matches!(short, CommandResult::NextUdh8Ref(value) if value == expected),
                "8 bit, expected {expected}: {short:?}"
            );
        }
        let long = handle.send(StoreCommand::NextUdh16Ref).await?;
        assert!(
            matches!(long, CommandResult::NextUdh16Ref(1_u16)),
            "16 bit has its own counter: {long:?}"
        );
    }
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&keys)?))?;
    let handle = store.handle();
    let short = handle.send(StoreCommand::NextUdh8Ref).await?;
    assert!(
        matches!(short, CommandResult::NextUdh8Ref(3_u8)),
        "8 bit after the restart: {short:?}"
    );
    let long = handle.send(StoreCommand::NextUdh16Ref).await?;
    assert!(
        matches!(long, CommandResult::NextUdh16Ref(2_u16)),
        "16 bit after the restart: {long:?}"
    );
    write_meta(&handle, "udh8_ref", u8::MAX.to_le_bytes().to_vec()).await?;
    write_meta(&handle, "udh16_ref", u16::MAX.to_le_bytes().to_vec()).await?;
    let short_wrapped = handle.send(StoreCommand::NextUdh8Ref).await?;
    assert!(
        matches!(short_wrapped, CommandResult::NextUdh8Ref(0_u8)),
        "8 bit after 255: {short_wrapped:?}"
    );
    let long_wrapped = handle.send(StoreCommand::NextUdh16Ref).await?;
    assert!(
        matches!(long_wrapped, CommandResult::NextUdh16Ref(0_u16)),
        "16 bit after 65535: {long_wrapped:?}"
    );
    Ok(())
}
/// (k) After a row is marked `Delivered`, `due_inbound` no longer returns it.
#[tokio::test]
async fn due_inbound_skips_delivered_rows() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let delivery = fixture_delivery(base)?;
    let stored = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    let due = handle.due_inbound(base).await?;
    assert_eq!(due.len(), 1_usize, "the stored row must be due: {due:?}");
    assert_eq!(
        due.first().map(|(row_id, _)| *row_id),
        Some(id),
        "the due row must be the stored one"
    );
    for (from, to) in [
        (InboundState::Stored, InboundState::Delivering),
        (InboundState::Delivering, InboundState::Delivered),
    ] {
        let result = handle
            .send(StoreCommand::MarkInbound {
                id,
                from: vec![from],
                to,
                retry_at: None,
                tg_ids: Vec::new(),
                delete_body: false,
            })
            .await?;
        assert!(
            matches!(
                result,
                CommandResult::MarkInbound(TransitionOutcome::Transitioned)
            ),
            "transition {from:?} -> {to:?} must apply: {result:?}"
        );
    }
    let due = handle.due_inbound(base).await?;
    assert!(due.is_empty(), "a delivered row must not be due: {due:?}");
    Ok(())
}

/// One `MarkInbound` to `Delivered` with `delete_body: true` deletes the
/// text in the SAME write.
#[tokio::test]
async fn delivered_mark_deletes_the_text_in_the_same_write() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    // Row 1: Delivering -> Delivered with `delete_body: true`: the text is
    // deleted in the same write.
    let first_id = store_row(&handle, base, b"FIRST").await?;
    deliver_row(&handle, first_id, 7_i64, true).await?;
    let due = handle.due_inbound(base).await?;
    assert!(due.is_empty(), "a delivered row must not be due: {due:?}");
    let first_row = read_inbound_row(&handle, first_id).await?;
    assert_eq!(
        first_row.state,
        InboundState::Delivered,
        "the row must be Delivered"
    );
    assert_eq!(
        first_row.text, "",
        "the body must be deleted in the same write"
    );
    assert!(
        first_row.body_deleted,
        "the body must be deleted in the same write"
    );

    // Row 2: Delivering -> Delivered with `delete_body: false` keeps the text.
    let second_id = store_row(&handle, base, b"SECOND").await?;
    deliver_row(&handle, second_id, 8_i64, false).await?;
    let second_row = read_inbound_row(&handle, second_id).await?;
    assert_eq!(
        second_row.state,
        InboundState::Delivered,
        "the row must be Delivered"
    );
    assert_eq!(
        second_row.text, "SECOND",
        "the text must stay when delete_body is false"
    );
    assert!(
        !second_row.body_deleted,
        "the body must stay when delete_body is false"
    );

    // Row 3: Stored, marked from `from: vec![Delivering]`: Conflict, text stays.
    let third_id = store_row(&handle, base, b"THIRD").await?;
    let mark = mark_inbound(
        &handle,
        third_id,
        vec![InboundState::Delivering],
        InboundState::Delivered,
        None,
        vec![9_i64],
        true,
    )
    .await?;
    assert!(
        matches!(
            mark,
            CommandResult::MarkInbound(TransitionOutcome::Conflict)
        ),
        "the conflict must apply: {mark:?}"
    );
    let third_row = read_inbound_row(&handle, third_id).await?;
    assert_eq!(
        third_row.state,
        InboundState::Stored,
        "the row must stay Stored"
    );
    assert_eq!(third_row.text, "THIRD", "the conflict must keep the text");
    assert!(!third_row.body_deleted, "the conflict must keep the body");
    Ok(())
}

/// Marks one row `Delivering` then `Delivered` with `delete_body`, and
/// asserts the delivered mark applied.
async fn deliver_row(
    handle: &StoreHandle,
    id: Uuid,
    tg_id: i64,
    delete_body: bool,
) -> Result<(), Box<dyn Error>> {
    let mark = mark_inbound(
        handle,
        id,
        vec![InboundState::Stored],
        InboundState::Delivering,
        None,
        Vec::new(),
        false,
    )
    .await?;
    assert!(
        matches!(
            mark,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "the row must reach Delivering: {mark:?}"
    );
    let mark = mark_inbound(
        handle,
        id,
        vec![InboundState::Delivering],
        InboundState::Delivered,
        None,
        vec![tg_id],
        delete_body,
    )
    .await?;
    assert!(
        matches!(
            mark,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "the delivered mark must apply: {mark:?}"
    );
    Ok(())
}

/// Pins that `MarkInbound` writes the inbound history only for the `Delivered`
/// target state: a non-`Delivered` target writes none, the `Delivered` target
/// writes exactly one history row.
#[tokio::test]
async fn mark_inbound_writes_history_only_for_delivered() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let now = Timestamp::from_second(1_700_000_000_i64)?;
    let id = store_row(&handle, now, FIXTURE_TEXT.as_bytes()).await?;

    // A non-`Delivered` target must not write history.
    let held = mark_inbound(
        &handle,
        id,
        vec![InboundState::Stored],
        InboundState::Held,
        None,
        Vec::new(),
        false,
    )
    .await?;
    assert!(
        matches!(
            held,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "the Held mark must apply: {held:?}"
    );
    assert!(
        read_history(&handle).await?.is_empty(),
        "marking to Held must not write history"
    );

    // The `Delivered` target must write history.
    let delivered = mark_inbound(
        &handle,
        id,
        vec![InboundState::Held],
        InboundState::Delivered,
        None,
        Vec::new(),
        false,
    )
    .await?;
    assert!(
        matches!(
            delivered,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "the Delivered mark must apply: {delivered:?}"
    );
    assert_eq!(
        read_history(&handle).await?.len(),
        1_usize,
        "marking to Delivered writes exactly one history row"
    );
    Ok(())
}

/// Sends one `MarkInbound` and returns its result.
async fn mark_inbound(
    handle: &StoreHandle,
    id: Uuid,
    from: Vec<InboundState>,
    to: InboundState,
    retry_at: Option<Timestamp>,
    tg_ids: Vec<i64>,
    delete_body: bool,
) -> Result<CommandResult, Box<dyn Error>> {
    handle
        .send(StoreCommand::MarkInbound {
            id,
            from,
            to,
            retry_at,
            tg_ids,
            delete_body,
        })
        .await
        .map_err(Into::into)
}

/// Stores one inbound row with `text` and returns its id.
async fn store_row(
    handle: &StoreHandle,
    received_at: Timestamp,
    text: &[u8],
) -> Result<Uuid, Box<dyn Error>> {
    store_row_on_line(handle, received_at, "line-a", text).await
}

/// Stores one inbound row on `line` with `text` and returns its id.
async fn store_row_on_line(
    handle: &StoreHandle,
    received_at: Timestamp,
    line: &str,
    text: &[u8],
) -> Result<Uuid, Box<dyn Error>> {
    let mut delivery = fixture_delivery(received_at)?;
    delivery.line = line.to_owned();
    delivery.user_data = text.to_vec();
    delivery.text = Some(String::from_utf8(text.to_vec())?);
    let stored = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    Ok(id)
}

/// Reads one inbound row back through the sealed table.
async fn read_inbound_row(handle: &StoreHandle, id: Uuid) -> Result<InboundRecord, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let row = tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|err| panic!("read txn: {err}"));
        let table = txn
            .open_table(INBOUND_TABLE)
            .unwrap_or_else(|err| panic!("open inbound: {err}"));
        let Some(entry) = table
            .get(&id)
            .unwrap_or_else(|err| panic!("get inbound: {err}"))
        else {
            panic!("row {id} must exist");
        };
        let plaintext = open_envelope_for_test(&keyring, "inbound", id.as_bytes(), entry.value())
            .unwrap_or_else(|err| panic!("open envelope: {err}"));
        postcard::from_bytes::<InboundRecord>(&plaintext)
            .unwrap_or_else(|err| panic!("decode inbound: {err}"))
    })
    .await?;
    Ok(row)
}

/// (l) With `backlog_max = 1`: a delivered row frees the backlog slot.
#[tokio::test]
async fn backlog_counts_only_open_rows() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.backlog_max = 1_u64;
    let first = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(first_id)) = first else {
        panic!("expected Stored, got {first:?}");
    };
    for (from, to) in [
        (InboundState::Stored, InboundState::Delivering),
        (InboundState::Delivering, InboundState::Delivered),
    ] {
        let result = handle
            .send(StoreCommand::MarkInbound {
                id: first_id,
                from: vec![from],
                to,
                retry_at: None,
                tg_ids: Vec::new(),
                delete_body: false,
            })
            .await?;
        assert!(
            matches!(
                result,
                CommandResult::MarkInbound(TransitionOutcome::Transitioned)
            ),
            "transition {from:?} -> {to:?} must apply: {result:?}"
        );
    }
    // A different message: the dedup key covers the user data.
    delivery.user_data = b"SECOND".to_vec();
    delivery.text = Some("SECOND".to_owned());
    let second = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(second, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "the delivered row must free the backlog slot: {second:?}"
    );
    Ok(())
}

/// Pins `KeyRing::parse`: the first non-empty line is the active kid and
/// every kid is readable.
#[test]
fn keyring_parse_first_non_empty_line_is_active() {
    let ring = KeyRing::parse(
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n2 u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=\n",
    )
    .unwrap_or_else(|err| panic!("parse: {err}"));
    assert_eq!(ring.active_kid(), 1_u8, "the first line is the active kid");
    assert!(ring.has_kid(1_u8), "kid 1 must be present");
    assert!(ring.has_kid(2_u8), "kid 2 must be present");
}

/// Pins `KeyRing::parse`: empty lines in front change nothing; the first
/// non-empty line stays the active kid.
#[test]
fn keyring_parse_leading_empty_lines_change_nothing() {
    let ring = KeyRing::parse(
        "\n\n1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n2 u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=\n",
    )
    .unwrap_or_else(|err| panic!("parse: {err}"));
    assert_eq!(
        ring.active_kid(),
        1_u8,
        "the first non-empty line is active"
    );
}

/// Pins `KeyRing::parse`: a bad base64 value never reaches the error text.
#[test]
fn keyring_parse_error_hides_key_material() {
    let Err(error) = KeyRing::parse("1 z!z!z!z!\n") else {
        panic!("a bad base64 value must fail");
    };
    let text = error.to_string();
    assert!(!text.contains("z!z!z!z!"), "key material leaked: {text}");
}

/// Pins `KeyRing::log_hash`: equal input gives equal output, the output is
/// 8 lower-case hex characters, and another key gives another value.
#[test]
fn keyring_log_hash_is_stable_and_key_dependent() {
    let ring = KeyRing::parse("1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n")
        .unwrap_or_else(|err| panic!("parse: {err}"));
    let first = ring.log_hash("12345");
    assert_eq!(
        first,
        ring.log_hash("12345"),
        "same input must hash the same"
    );
    assert_eq!(first.len(), 8_usize, "the log hash must be 8 characters");
    assert!(
        first
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()),
        "the log hash must be lower-case hex: {first}"
    );
    let other = KeyRing::parse("1 u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=\n")
        .unwrap_or_else(|err| panic!("parse: {err}"));
    assert_ne!(
        first,
        other.log_hash("12345"),
        "another key must hash differently"
    );
}

/// Pins that reads and writes do not disturb each other: every read during
/// eight writes succeeds and sees whole rows only.
#[tokio::test]
async fn reads_and_writes_run_side_by_side() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let first = store_row(&handle, base, b"row 0").await?;
    let mut reads = Vec::new();
    for number in 1_usize..=8_usize {
        let reader = handle.clone();
        reads.push((
            number,
            tokio::spawn(async move { reader.inbound_rows().await }),
        ));
        let written = tokio::time::timeout(
            Duration::from_secs(10),
            store_row(&handle, base, format!("row {number}").as_bytes()),
        )
        .await
        .map_err(|_error| "the writer never got the lock while the reader ran")?;
        let _id = written?;
    }
    for (number, read) in reads {
        // The reader was spawned before write `number`: every row committed
        // before the spawn is in its snapshot, so it holds at least `number`
        // rows and at most the nine rows of the store.
        let rows = tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .map_err(|_error| "the reader never finished")?
            .map_err(|error| -> Box<dyn Error> { error.into() })?
            .map_err(|error| -> Box<dyn Error> { error.into() })?;
        assert!(
            (number..=9_usize).contains(&rows.len()),
            "the rows of one moment: {}",
            rows.len()
        );
        assert!(
            rows.iter().any(|row| row.id == first),
            "the first row is always there"
        );
    }
    assert_eq!(handle.inbound_rows().await?.len(), 9_usize, "every row");

    // A damaged row: the bytes of another row are not a sealed envelope, so
    // a read that sees it must fail instead of returning a half row.
    {
        let db = Arc::clone(handle.db());
        tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()?;
            {
                let mut inbound = txn.open_table(INBOUND_TABLE)?;
                drop(inbound.insert(first, b"writer".as_slice())?);
            }
            txn.commit()?;
            Ok(())
        })
        .await??;
    }
    assert!(
        handle.inbound_rows().await.is_err(),
        "a damaged row must fail the read, never return a half row"
    );
    Ok(())
}

/// Pins `StoreHandle::inbound_backlog`: 0 on a fresh store, 2 after two
/// stored deliveries, 1 after one is marked Delivered.
#[tokio::test]
async fn inbound_backlog_counts_open_rows() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    assert_eq!(
        handle.inbound_backlog().await?,
        0_u64,
        "fresh store backlog"
    );
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let first = store_row(&handle, base, b"FIRST").await?;
    let mut second = fixture_delivery(base)?;
    second.user_data = b"SECOND".to_vec();
    second.text = Some("SECOND".to_owned());
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: second })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(_)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    assert_eq!(handle.inbound_backlog().await?, 2_u64, "two open rows");
    deliver_row(&handle, first, 42_i64, false).await?;
    assert_eq!(handle.inbound_backlog().await?, 1_u64, "one delivered row");
    Ok(())
}

/// (m) A `Stored` row with a future `retry_at` is due only once `now`
/// reaches it.
#[tokio::test]
async fn due_inbound_respects_retry_at() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let delivery = fixture_delivery(base)?;
    let stored = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    let retry_at = base + jiff::SignedDuration::from_secs(600_i64);
    let result = handle
        .send(StoreCommand::MarkInbound {
            id,
            from: vec![InboundState::Stored],
            to: InboundState::Stored,
            retry_at: Some(retry_at),
            tg_ids: Vec::new(),
            delete_body: false,
        })
        .await?;
    assert!(
        matches!(
            result,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "the retry mark must apply: {result:?}"
    );
    let early = handle.due_inbound(base).await?;
    assert!(
        early.is_empty(),
        "a future retry_at must hold the row back: {early:?}"
    );
    let late = handle.due_inbound(retry_at).await?;
    assert_eq!(
        late.len(),
        1_usize,
        "the row must be due at retry_at: {late:?}"
    );
    assert_eq!(
        late.first().map(|(row_id, _)| *row_id),
        Some(id),
        "the due row must be the stored one"
    );
    Ok(())
}

/// An inbound row that cannot be decrypted or decoded is skipped: the
/// other due rows are still returned.
#[tokio::test]
async fn due_inbound_skips_unreadable_rows() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let delivery = fixture_delivery(base)?;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(good_id)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    // A bad row: a valid record sealed under the wrong AAD (table
    // "outbound"), so `open_bytes` under "inbound" fails.
    let bad_id = Uuid::now_v7();
    let bad_record = InboundRecord {
        schema: SCHEMA_VERSION,
        id: bad_id,
        line: "line-a".to_owned(),
        source: FIXTURE_NUMBER.to_owned(),
        destination: FIXTURE_NUMBER.to_owned(),
        text: "BAD".to_owned(),
        state: InboundState::Stored,
        created_at: base,
        tg_ids: Vec::new(),
        retry_at: None,
        body_deleted: false,
        segments_missing: None,
    };
    let sealed = Envelope::seal(
        handle.keyring(),
        "outbound",
        bad_id.as_bytes(),
        &postcard::to_allocvec(&bad_record)?,
    )?;
    {
        let db = Arc::clone(handle.db());
        tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()?;
            {
                let mut inbound = txn.open_table(INBOUND_TABLE)?;
                drop(inbound.insert(bad_id, sealed.bytes())?);
                let mut open = txn.open_table(INBOUND_OPEN_TABLE)?;
                drop(open.insert(bad_id, ())?);
            }
            txn.commit()?;
            Ok(())
        })
        .await??;
    }
    let due = handle.due_inbound(base).await?;
    assert_eq!(
        due.len(),
        1_usize,
        "only the readable row must be due: {due:?}"
    );
    assert_eq!(
        due.first().map(|(row_id, _)| *row_id),
        Some(good_id),
        "the due row must be the good one"
    );
    Ok(())
}

/// Builds a part delivery of one concatenated message (§R5.5).
fn fixture_part(
    received_at: Timestamp,
    reference: u16,
    total: u16,
    seq: u16,
    user_data: Vec<u8>,
) -> Result<DeliverRequest, Box<dyn Error>> {
    let mut delivery = fixture_delivery(received_at)?;
    delivery.udh_ref = Some(reference);
    delivery.udh_total = Some(total);
    delivery.udh_seq = Some(seq);
    delivery.user_data = user_data;
    Ok(delivery)
}

/// Pins §R4.14 for parts: a part sent twice is a duplicate before and
/// after completion, and the group listing returns nothing once the
/// parts are committed.
#[tokio::test]
async fn part_sent_twice_is_a_duplicate() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    let part1 = fixture_part(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec())?;
    let first = handle
        .send(StoreCommand::RecordDeliver {
            delivery: part1.clone(),
        })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "part 1 of 2 must be pending: {first:?}"
    );

    let again = handle
        .send(StoreCommand::RecordDeliver {
            delivery: part1.clone(),
        })
        .await?;
    assert!(
        matches!(again, CommandResult::Deliver(DeliverOutcome::Duplicate)),
        "the same part must dedup: {again:?}"
    );

    let part2 = fixture_part(base, 7_u16, 2_u16, 2_u16, b"BBB".to_vec())?;
    let second = handle
        .send(StoreCommand::RecordDeliver {
            delivery: part2.clone(),
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "part 2 of 2 must be pending: {second:?}"
    );

    let commit = handle
        .send(StoreCommand::CommitReassembly {
            reference: 7_u16,
            total: 2_u16,
            expected_parts: 2_usize,
            delivery: part2.clone(),
        })
        .await?;
    assert!(
        matches!(commit, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "the complete group must store: {commit:?}"
    );

    let part2_again = handle
        .send(StoreCommand::RecordDeliver {
            delivery: part2.clone(),
        })
        .await?;
    assert!(
        matches!(
            part2_again,
            CommandResult::Deliver(DeliverOutcome::Duplicate)
        ),
        "part 2 after completion must dedup: {part2_again:?}"
    );

    let future = Timestamp::from_second(1_800_000_000_i64)?;
    let groups = handle
        .send(StoreCommand::ReassemblyGroups { older_than: future })
        .await?;
    let CommandResult::ReassemblyGroups(groups) = groups else {
        panic!("expected ReassemblyGroups, got {groups:?}");
    };
    assert_eq!(groups.len(), 0_usize, "no group may remain: {groups:?}");
    Ok(())
}

/// Pins §R4.14 for parts: the same part after the dedup TTL is new.
#[tokio::test]
async fn same_part_after_the_ttl_is_new() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut part = fixture_part(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec())?;
    part.dedup_ttl_secs = 600_u64;

    let first = handle
        .send(StoreCommand::RecordDeliver {
            delivery: part.clone(),
        })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "part 1 of 2 must be pending: {first:?}"
    );

    let later = base + jiff::SignedDuration::from_secs(601_i64);
    part.received_at = later;
    let again = handle
        .send(StoreCommand::RecordDeliver { delivery: part })
        .await?;
    assert!(
        matches!(
            again,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "the same part after the TTL must be new: {again:?}"
    );
    Ok(())
}

/// Pins §R5.5: an unreadable part row is skipped, the other group is
/// still returned.
#[tokio::test]
async fn unreadable_part_does_not_block_the_others() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    let part_a = fixture_part(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec())?;
    let stored_a = handle
        .send(StoreCommand::RecordDeliver { delivery: part_a })
        .await?;
    assert!(
        matches!(
            stored_a,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "group a part 1 must be pending: {stored_a:?}"
    );

    let part_b = fixture_part(base, 9_u16, 2_u16, 1_u16, b"BBB".to_vec())?;
    let stored_b = handle
        .send(StoreCommand::RecordDeliver { delivery: part_b })
        .await?;
    assert!(
        matches!(
            stored_b,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "group b part 1 must be pending: {stored_b:?}"
    );

    // Corrupt the value of the first reassembly row: the sealed bytes
    // are replaced with garbage, so `open_bytes` under "reassembly" fails.
    {
        let db = Arc::clone(handle.db());
        tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()?;
            {
                let mut reassembly = txn.open_table(REASSEMBLY_TABLE)?;
                let key = {
                    let mut rows = reassembly.iter()?;
                    let Some(entry) = rows.next() else {
                        return Ok(());
                    };
                    let (key, _value) = entry?;
                    key.value().to_vec()
                };
                drop(reassembly.insert(key.as_slice(), b"garbage".as_slice())?);
            }
            txn.commit()?;
            Ok(())
        })
        .await??;
    }

    let future = Timestamp::from_second(1_800_000_000_i64)?;
    let groups = handle
        .send(StoreCommand::ReassemblyGroups { older_than: future })
        .await?;
    let CommandResult::ReassemblyGroups(groups) = groups else {
        panic!("expected ReassemblyGroups, got {groups:?}");
    };
    assert_eq!(
        groups.len(),
        1_usize,
        "only the readable group must be returned: {groups:?}"
    );
    let group = groups
        .first()
        .ok_or_else(|| std::io::Error::other("no group returned"))?;
    assert_eq!(group.reference, 9_u16, "the good group must survive");
    assert_eq!(group.total, 2_u16);
    assert_eq!(group.parts.len(), 1_usize);
    let segment = group
        .parts
        .first()
        .map(|part| part.segment)
        .ok_or_else(|| std::io::Error::other("no part returned"))?;
    assert_eq!(segment, 1_u16);
    Ok(())
}

/// The outbound listing and backoff commands (§R7.1): `ListOutbound`
/// returns only the due rows in created order.
///
/// `ListSubmitting` returns the Submitting rows,
/// `ListThrottleResumeOlderThan` applies the `pause_started_at` cutoff
/// and `PendingBackoff` resets the row.
#[tokio::test]
async fn outbound_listing_and_pending_backoff() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let past = Timestamp::from_second(1_699_999_900_i64)?;
    let future = Timestamp::from_second(1_700_000_100_i64)?;
    let pause_started_at = Timestamp::from_second(1_699_999_990_i64)?;

    // A due Pending row (not_before in the past).
    let past_id = Uuid::now_v7();
    let mut past_record = fixture_outbound(past_id, OutboundState::Pending);
    past_record.not_before = Some(past);
    // A not-yet-due Pending row (not_before in the future).
    let future_id = Uuid::now_v7();
    let mut future_record = fixture_outbound(future_id, OutboundState::Pending);
    future_record.not_before = Some(future);
    // A Submitting row carrying throttle-resume state, created last.
    let resume_id = Uuid::now_v7();
    let mut resume_record = fixture_outbound(resume_id, OutboundState::Submitting);
    resume_record.created_at = base;
    resume_record.concat_ref = Some(7_u16);
    resume_record.accepted_ids = vec!["msg-1".to_owned()];
    resume_record.next_segment = Some(2_u16);
    resume_record.pause_started_at = Some(pause_started_at);
    resume_record.not_before = None;

    for (record, chat, tg_message) in [
        (past_record, 11_i64, 22_i64),
        (future_record, 12_i64, 23_i64),
        (resume_record, 13_i64, 24_i64),
    ] {
        ingest_outbound(&handle, record, chat, tg_message).await?;
    }

    // `ListOutbound`: the due Pending row and the due resume row, in
    // created order; the future Pending row is not due.
    let listed = handle
        .send(StoreCommand::ListOutbound { now: base })
        .await?;
    let CommandResult::OutboundRows(rows) = listed else {
        panic!("expected OutboundRows, got {listed:?}");
    };
    let ids: Vec<Uuid> = rows.iter().map(|record| record.id).collect();
    assert_eq!(
        ids,
        vec![past_id, resume_id],
        "only the due rows, in created order: {ids:?}"
    );

    // `ListSubmitting`: the Submitting row only.
    let submitting = handle.send(StoreCommand::ListSubmitting).await?;
    let CommandResult::SubmittingRows(rows) = submitting else {
        panic!("expected SubmittingRows, got {submitting:?}");
    };
    let ids: Vec<Uuid> = rows.iter().map(|record| record.id).collect();
    assert_eq!(ids, vec![resume_id], "only the Submitting row: {ids:?}");

    // `ListThrottleResumeOlderThan`: the resume row after the cutoff,
    // none before it.
    let after = Timestamp::from_second(1_700_000_000_i64)?;
    let before = Timestamp::from_second(1_699_999_980_i64)?;
    let matched = handle
        .send(StoreCommand::ListThrottleResumeOlderThan { older_than: after })
        .await?;
    let CommandResult::SubmittingRows(rows) = matched else {
        panic!("expected SubmittingRows, got {matched:?}");
    };
    let ids: Vec<Uuid> = rows.iter().map(|record| record.id).collect();
    assert_eq!(
        ids,
        vec![resume_id],
        "the resume row must match a cutoff after pause_started_at: {ids:?}"
    );
    let unmatched = handle
        .send(StoreCommand::ListThrottleResumeOlderThan { older_than: before })
        .await?;
    let CommandResult::SubmittingRows(rows) = unmatched else {
        panic!("expected SubmittingRows, got {unmatched:?}");
    };
    assert!(
        rows.is_empty(),
        "no row may match a cutoff before pause_started_at: {rows:?}"
    );

    // `PendingBackoff`: the row flips to Pending, `not_before` is set
    // and the throttle-resume fields are cleared.
    let backoff_at = Timestamp::from_second(1_700_000_200_i64)?;
    let ack = handle
        .send(StoreCommand::PendingBackoff {
            id: resume_id,
            not_before: backoff_at,
        })
        .await?;
    assert!(
        matches!(
            ack,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {ack:?}"
    );
    let record = read_outbound(&handle, resume_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {resume_id} must exist"));
    assert_eq!(record.state, OutboundState::Pending);
    assert_eq!(record.not_before, Some(backoff_at));
    assert_eq!(record.concat_ref, None);
    assert_eq!(record.next_segment, None);
    assert_eq!(record.accepted_ids, Vec::<String>::new());
    assert_eq!(record.pause_started_at, None);
    Ok(())
}

/// Two `BeginSubmit` on the same Pending row at the same time: exactly
/// one wins, the row is Submitting with the concatenation reference and
/// `ListOutbound` no longer returns it.
#[tokio::test]
async fn begin_submit_happens_once() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(id, OutboundState::Pending),
        11_i64,
        22_i64,
    )
    .await?;
    let (first, second) = tokio::join!(
        handle.send(StoreCommand::BeginSubmit {
            id,
            reference: Some(9_u16),
        }),
        handle.send(StoreCommand::BeginSubmit {
            id,
            reference: Some(9_u16),
        }),
    );
    let transitioned = [first?, second?]
        .iter()
        .filter(|result| {
            matches!(
                result,
                CommandResult::Transition(TransitionOutcome::Transitioned)
            )
        })
        .count();
    assert_eq!(transitioned, 1_usize, "exactly one BeginSubmit may win");
    let record = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(record.state, OutboundState::Submitting);
    assert_eq!(record.concat_ref, Some(9_u16));
    let listed = handle
        .send(StoreCommand::ListOutbound {
            now: Timestamp::from_second(1_700_000_000_i64)?,
        })
        .await?;
    let CommandResult::OutboundRows(rows) = listed else {
        panic!("expected OutboundRows, got {listed:?}");
    };
    assert!(
        rows.is_empty(),
        "the Submitting row must not be listed: {rows:?}"
    );
    Ok(())
}

/// `ResumeSubmit` on a throttled row happens once.
///
/// The first call transitions, the second conflicts, the accepted ids
/// and the concatenation reference survive, the row leaves
/// `ListOutbound` and stays in `ListSubmitting`.
#[tokio::test]
async fn resume_submit_happens_once() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let pause_started_at = Timestamp::from_second(1_699_999_990_i64)?;
    let resume_id = Uuid::now_v7();
    let mut resume_record = fixture_outbound(resume_id, OutboundState::Submitting);
    resume_record.created_at = base;
    resume_record.concat_ref = Some(7_u16);
    resume_record.accepted_ids = vec!["msg-1".to_owned()];
    resume_record.next_segment = Some(2_u16);
    resume_record.pause_started_at = Some(pause_started_at);
    resume_record.not_before = None;
    ingest_outbound(&handle, resume_record, 13_i64, 24_i64).await?;

    let first = handle
        .send(StoreCommand::ResumeSubmit { id: resume_id })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {first:?}"
    );
    let second = handle
        .send(StoreCommand::ResumeSubmit { id: resume_id })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::Transition(TransitionOutcome::Conflict)
        ),
        "got {second:?}"
    );
    let record = read_outbound(&handle, resume_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {resume_id} must exist"));
    assert_eq!(record.concat_ref, Some(7_u16));
    assert_eq!(record.accepted_ids, vec!["msg-1".to_owned()]);
    assert_eq!(record.next_segment, None);
    assert_eq!(record.pause_started_at, None);
    assert_eq!(record.not_before, None);
    let listed = handle
        .send(StoreCommand::ListOutbound { now: base })
        .await?;
    let CommandResult::OutboundRows(rows) = listed else {
        panic!("expected OutboundRows, got {listed:?}");
    };
    assert!(
        rows.is_empty(),
        "the resumed row must not be listed: {rows:?}"
    );
    let submitting = handle.send(StoreCommand::ListSubmitting).await?;
    let CommandResult::SubmittingRows(rows) = submitting else {
        panic!("expected SubmittingRows, got {submitting:?}");
    };
    let ids: Vec<Uuid> = rows.iter().map(|found| found.id).collect();
    assert_eq!(
        ids,
        vec![resume_id],
        "the row must stay Submitting: {ids:?}"
    );
    Ok(())
}

/// `PendingBackoff` and `PersistThrottleResume` only act on a
/// `Submitting` row: for `Unknown` and `Rejected` rows both conflict
/// and the state does not change.
#[tokio::test]
async fn backoff_and_pause_need_submitting() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let unknown_id = Uuid::now_v7();
    let rejected_id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(unknown_id, OutboundState::Unknown),
        11_i64,
        22_i64,
    )
    .await?;
    ingest_outbound(
        &handle,
        fixture_outbound(rejected_id, OutboundState::Rejected),
        12_i64,
        23_i64,
    )
    .await?;
    let backoff_at = Timestamp::from_second(1_700_000_200_i64)?;
    let resume_at = Timestamp::from_second(1_700_000_300_i64)?;
    for id in [unknown_id, rejected_id] {
        let ack = handle
            .send(StoreCommand::PendingBackoff {
                id,
                not_before: backoff_at,
            })
            .await?;
        assert!(
            matches!(ack, CommandResult::Transition(TransitionOutcome::Conflict)),
            "got {ack:?}"
        );
        let ack = handle
            .send(StoreCommand::PersistThrottleResume {
                id,
                accepted_ids: vec!["msg-1".to_owned()],
                next_segment: 2_u16,
                reference: 7_u16,
                pause_started_at: backoff_at,
                not_before: resume_at,
            })
            .await?;
        assert!(
            matches!(ack, CommandResult::Transition(TransitionOutcome::Conflict)),
            "got {ack:?}"
        );
    }
    let unknown = read_outbound(&handle, unknown_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {unknown_id} must exist"));
    assert_eq!(unknown.state, OutboundState::Unknown);
    assert_eq!(unknown.not_before, None);
    let rejected = read_outbound(&handle, rejected_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {rejected_id} must exist"));
    assert_eq!(rejected.state, OutboundState::Rejected);
    assert_eq!(rejected.not_before, None);
    Ok(())
}

/// `RetryCas` clears the old attempt: another user changes nothing, the
/// owner resets every resume field and stamps `pending_since`, a second
/// `RetryCas` changes nothing.
#[tokio::test]
async fn retry_starts_from_scratch() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let created_at = Timestamp::from_second(1_700_000_000_i64)?;
    let now = Timestamp::from_second(1_700_100_000_i64)?;
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Unknown);
    record.created_at = created_at;
    record.final_at = Some(created_at);
    record.not_before = Some(created_at);
    record.concat_ref = Some(7_u16);
    record.accepted_ids = vec!["msg-1".to_owned()];
    record.next_segment = Some(2_u16);
    record.pause_started_at = Some(created_at);
    record.message_ids = vec!["a".to_owned(), "b".to_owned()];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;

    let retry = |user: i64| {
        handle.send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: id,
                user,
                now,
            })),
            tg_replies: Vec::new(),
        })
    };
    let foreign = retry(8_i64).await?;
    assert!(
        matches!(
            foreign,
            CommandResult::IngestUpdate(IngestOutcome::RetryRefused)
        ),
        "got {foreign:?}"
    );
    let untouched = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(untouched.state, OutboundState::Unknown);
    assert_eq!(untouched.pending_since, created_at);
    assert_eq!(untouched.concat_ref, Some(7_u16));

    let owner = retry(7_i64).await?;
    assert!(
        matches!(owner, CommandResult::IngestUpdate(IngestOutcome::Retried)),
        "got {owner:?}"
    );
    let retried = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(retried.state, OutboundState::Pending);
    assert_eq!(retried.pending_since, now);
    assert_eq!(retried.created_at, created_at);
    assert_eq!(retried.final_at, None);
    assert_eq!(retried.not_before, None);
    assert_eq!(retried.concat_ref, None);
    assert_eq!(retried.next_segment, None);
    assert_eq!(retried.pause_started_at, None);
    assert_eq!(retried.accepted_ids, Vec::<String>::new());
    assert_eq!(retried.message_ids, Vec::<String>::new());

    let again = retry(7_i64).await?;
    assert!(
        matches!(
            again,
            CommandResult::IngestUpdate(IngestOutcome::RetryRefused)
        ),
        "got {again:?}"
    );
    let second = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(second.state, OutboundState::Pending);
    assert_eq!(second.pending_since, now);
    assert_eq!(second.created_at, created_at);
    Ok(())
}

/// Ingests one outbound row through the handle.
async fn ingest_outbound(
    handle: &StoreHandle,
    record: OutboundRecord,
    chat: i64,
    tg_message: i64,
) -> Result<(), Box<dyn Error>> {
    ingest_outbound_with_offset(handle, record, chat, tg_message, 1_i64).await
}

/// Ingests one outbound row through the handle with a given offset.
async fn ingest_outbound_with_offset(
    handle: &StoreHandle,
    record: OutboundRecord,
    chat: i64,
    tg_message: i64,
    offset: i64,
) -> Result<(), Box<dyn Error>> {
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat,
                tg_message,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    Ok(())
}

/// Reads one outbound row through the handle's database.
async fn read_outbound(
    handle: &StoreHandle,
    id: Uuid,
) -> Result<Option<OutboundRecord>, StoreError> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    tokio::task::spawn_blocking(move || {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let table = txn.open_table(OUTBOUND_TABLE)?;
        let Some(guard) = table.get(id)? else {
            drop(db);
            return Ok(None);
        };
        let plaintext: Vec<u8> =
            open_envelope_for_test(&keyring, "outbound", id.as_bytes(), guard.value())?;
        drop(db);
        Ok(Some(postcard::from_bytes(&plaintext)?))
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))?
}

/// Reads every sealed `history` row through the handle's database.
async fn read_history(handle: &StoreHandle) -> Result<Vec<HistoryRecord>, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let records = tokio::task::spawn_blocking(move || {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let table = txn.open_table(HISTORY_TABLE)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let plaintext: Vec<u8> =
                open_envelope_for_test(&keyring, "history", key.value().as_bytes(), value.value())?;
            records.push(postcard::from_bytes::<HistoryRecord>(&plaintext)?);
        }
        drop(db);
        Ok::<_, StoreError>(records)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))??;
    Ok(records)
}

/// Reads every sealed `tg_outbox` row through the handle's database.
async fn read_tg_outbox(handle: &StoreHandle) -> Result<Vec<TgOutboxRecord>, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let records = tokio::task::spawn_blocking(move || {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let table = txn.open_table(TG_OUTBOX_TABLE)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let plaintext: Vec<u8> = open_envelope_for_test(
                &keyring,
                "tg_outbox",
                key.value().as_bytes(),
                value.value(),
            )?;
            records.push(postcard::from_bytes::<TgOutboxRecord>(&plaintext)?);
        }
        drop(db);
        Ok::<_, StoreError>(records)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))??;
    Ok(records)
}

/// Pins that a `Transition` with a reply saves the state and the reply in
/// ONE write.
///
/// The `tg_outbox` row carries the reply text, keyboard, chat and
/// `reply_to`; the same command again is a Conflict and queues nothing; a
/// `Transition` with `reply: None` queues no row either.
#[tokio::test]
async fn transition_saves_state_and_reply_together() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(id, OutboundState::Submitting),
        11_i64,
        22_i64,
    )
    .await?;
    let reply = StatusReply {
        text: "t".to_owned(),
        keyboard: Some("r:x".to_owned()),
    };
    let first = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: Some(reply.clone()),
        })
        .await?;
    assert!(
        matches!(
            first,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {first:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(queued.len(), 1_usize, "exactly one outbox row: {queued:?}");
    let row = queued
        .first()
        .unwrap_or_else(|| panic!("the outbox row must exist: {queued:?}"));
    assert_eq!(row.schema, SCHEMA_VERSION);
    assert_eq!(row.chat, 11_i64);
    assert_eq!(row.reply_to, Some(22_i64));
    assert_eq!(row.text, "t");
    assert_eq!(row.keyboard.as_deref(), Some("r:x"));
    let second = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: Some(reply),
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::Transition(TransitionOutcome::Conflict)
        ),
        "got {second:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(
        queued.len(),
        1_usize,
        "the Conflict queues nothing: {queued:?}"
    );
    let without_reply = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Unknown],
            to: OutboundState::Expired,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            without_reply,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {without_reply:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(
        queued.len(),
        1_usize,
        "a Transition with None queues no row: {queued:?}"
    );
    Ok(())
}

/// Counts the rows of one table through the handle's database.
async fn count_rows(handle: &StoreHandle, name: &str) -> Result<u64, StoreError> {
    let db = Arc::clone(handle.db());
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let count = match name.as_str() {
            "outbound" => txn.open_table(OUTBOUND_TABLE)?.len()?,
            "inbound" => txn.open_table(INBOUND_TABLE)?.len()?,
            "pending_dlr" => txn.open_table(PENDING_DLR_TABLE)?.len()?,
            "smpp_msgid" => txn.open_table(SMPP_MSGID_TABLE)?.len()?,
            "history" => txn.open_table(HISTORY_TABLE)?.len()?,
            "outbound_by_tg" => txn.open_table(OUTBOUND_BY_TG_TABLE)?.len()?,
            "tg_outbox" => txn.open_table(TG_OUTBOX_TABLE)?.len()?,
            other => panic!("unknown table {other}"),
        };
        drop(db);
        Ok(count)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))?
}

/// Pins that a receipt of one segment is not the message.
///
/// Delivered for segment 1 of two is `Applied` with the state still
/// Submitted; Delivered for segment 2 is `BecameFinal` Delivered with the
/// row's chat and Telegram message id.
#[tokio::test]
async fn receipt_of_one_segment_is_not_the_message() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["a".to_owned(), "b".to_owned()];
    record.receipts = vec![None, None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    store_receipt(&handle, "b", ReceiptState::Delivered).await?;
    let first = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(first, CommandResult::ApplyReceipt(ApplyOutcome::Applied)),
        "got {first:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(
        stored.state,
        OutboundState::Submitted,
        "one delivered segment is not the message"
    );
    let second = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"b").to_vec(),
            outbound_id: id,
            segment: 2_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {second:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Delivered);
    assert!(stored.final_at.is_some());
    Ok(())
}

/// Pins that a Failed segment fails the whole message.
///
/// Delivered for a, Failed for b is `BecameFinal` Failed and queues
/// exactly one `tg_outbox` row; a later Delivered for b is `AlreadyFinal`
/// and the state stays Failed.
#[tokio::test]
async fn failed_segment_fails_the_message() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["a".to_owned(), "b".to_owned()];
    record.receipts = vec![None, None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    store_receipt(&handle, "b", ReceiptState::Failed).await?;
    let failed_reply = StatusReply {
        text: "failed".to_owned(),
        keyboard: None,
    };
    let first = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: Some(failed_reply.clone()),
        })
        .await?;
    assert!(
        matches!(first, CommandResult::ApplyReceipt(ApplyOutcome::Applied)),
        "got {first:?}"
    );
    let second = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"b").to_vec(),
            outbound_id: id,
            segment: 2_u16,
            failed_reply: Some(failed_reply.clone()),
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Failed,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {second:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(queued.len(), 1_usize, "exactly one outbox row: {queued:?}");
    let row = queued
        .first()
        .unwrap_or_else(|| panic!("the outbox row must exist: {queued:?}"));
    assert_eq!(row.text, "failed");
    assert_eq!(row.chat, 11_i64);
    assert_eq!(row.reply_to, Some(22_i64));
    store_receipt(&handle, "b", ReceiptState::Delivered).await?;
    let third = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"b").to_vec(),
            outbound_id: id,
            segment: 2_u16,
            failed_reply: Some(failed_reply),
        })
        .await?;
    assert!(
        matches!(
            third,
            CommandResult::ApplyReceipt(ApplyOutcome::AlreadyFinal)
        ),
        "got {third:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Failed);
    Ok(())
}

/// Pins that a receipt never changes an Unknown row: the receipt is
/// removed, the state stays Unknown and `pending_dlr` is empty.
#[tokio::test]
async fn receipt_never_changes_unknown() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Unknown);
    record.message_ids = vec!["a".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(applied, CommandResult::ApplyReceipt(ApplyOutcome::Ignored)),
        "got {applied:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Unknown);
    let count = count_rows(&handle, "pending_dlr").await?;
    assert_eq!(count, 0_u64, "the receipt must be removed");
    Ok(())
}

/// Pins that a receipt waits while the row is Submitting: `Waiting`, the
/// receipt stays; after the Transition to Submitted the same receipt is
/// `BecameFinal` Delivered.
#[tokio::test]
async fn receipt_waits_while_submitting() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitting);
    record.message_ids = vec!["a".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    let waiting = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(waiting, CommandResult::ApplyReceipt(ApplyOutcome::Waiting)),
        "got {waiting:?}"
    );
    let count = count_rows(&handle, "pending_dlr").await?;
    assert_eq!(count, 1_u64, "the receipt must stay while submitting");
    let transition = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            applied,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {applied:?}"
    );
    Ok(())
}

/// Pins that a receipt of an old attempt is ignored: after a `RetryCas`
/// and a new submit, the receipt for the old id is `Ignored` with the state
/// still Submitted; the receipt for the new id is `BecameFinal`.
#[tokio::test]
async fn receipt_of_an_old_attempt_is_ignored() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Unknown);
    record.message_ids = vec!["old".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "old", ReceiptState::Delivered).await?;
    let retry = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: id,
                user: 7_i64,
                now: Timestamp::from_second(1_700_000_100_i64)?,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(retry, CommandResult::IngestUpdate(IngestOutcome::Retried)),
        "got {retry:?}"
    );
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let recorded = handle
        .send(StoreCommand::RecordMessageIds {
            id,
            segment: 1_u16,
            message_id: "new".to_owned(),
        })
        .await?;
    assert!(
        matches!(recorded, CommandResult::RecordMessageIds),
        "got {recorded:?}"
    );
    let transition = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );
    let old = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"old").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(old, CommandResult::ApplyReceipt(ApplyOutcome::Ignored)),
        "got {old:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Submitted);
    store_receipt(&handle, "new", ReceiptState::Delivered).await?;
    let new = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"new").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            new,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {new:?}"
    );
    Ok(())
}

/// Pins that an intermediate receipt is not final: Accepted is `Applied`
/// with the state Accepted and `final_at` None; a later Delivered is
/// `BecameFinal`.
#[tokio::test]
async fn intermediate_receipt_is_not_final() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["a".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Accepted).await?;
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(applied, CommandResult::ApplyReceipt(ApplyOutcome::Applied)),
        "got {applied:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Accepted);
    assert_eq!(stored.final_at, None);
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    let final_receipt = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            final_receipt,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {final_receipt:?}"
    );
    Ok(())
}

/// Pins that `ExpireNoReport` only expires the waiting rows older than the
/// cutoff.
///
/// The old Submitted row becomes `NoReport`, the count is 1 and the new
/// Submitted, Delivered and Unknown rows are untouched. The expired row
/// loses its text and its `final_at` is not earlier than the command start.
#[tokio::test]
async fn no_report_after_the_wait() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let old = Timestamp::from_second(1_700_000_000_i64)?;
    let newer = Timestamp::from_second(1_700_000_100_i64)?;
    let cutoff = Timestamp::from_second(1_700_000_050_i64)?;
    let old_submitted_id = Uuid::now_v7();
    let mut old_submitted = fixture_outbound(old_submitted_id, OutboundState::Submitted);
    old_submitted.pending_since = old;
    let new_submitted_id = Uuid::now_v7();
    let mut new_submitted = fixture_outbound(new_submitted_id, OutboundState::Submitted);
    new_submitted.pending_since = newer;
    let delivered_id = Uuid::now_v7();
    let mut delivered = fixture_outbound(delivered_id, OutboundState::Delivered);
    delivered.pending_since = old;
    let unknown_id = Uuid::now_v7();
    let mut unknown = fixture_outbound(unknown_id, OutboundState::Unknown);
    unknown.pending_since = old;
    for (record, chat, tg_message) in [
        (old_submitted, 11_i64, 22_i64),
        (new_submitted, 12_i64, 23_i64),
        (delivered, 13_i64, 24_i64),
        (unknown, 14_i64, 25_i64),
    ] {
        ingest_outbound(&handle, record, chat, tg_message).await?;
    }
    let before_expire = Timestamp::now();
    let expired = handle
        .send(StoreCommand::ExpireNoReport { before: cutoff })
        .await?;
    assert!(
        matches!(expired, CommandResult::ExpireNoReport(1_u64)),
        "got {expired:?}"
    );
    let stored = read_outbound(&handle, old_submitted_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {old_submitted_id} must exist"));
    assert_eq!(stored.state, OutboundState::NoReport);
    assert_eq!(stored.text, "");
    assert!(
        stored
            .final_at
            .is_some_and(|final_at| final_at >= before_expire),
        "the final_at must not be earlier than the command start"
    );
    let stored = read_outbound(&handle, new_submitted_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {new_submitted_id} must exist"));
    assert_eq!(stored.state, OutboundState::Submitted);
    let stored = read_outbound(&handle, delivered_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {delivered_id} must exist"));
    assert_eq!(stored.state, OutboundState::Delivered);
    let stored = read_outbound(&handle, unknown_id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {unknown_id} must exist"));
    assert_eq!(stored.state, OutboundState::Unknown);
    Ok(())
}

/// Pins that a final `Transition` deletes the text of the row: after
/// Pending -> Submitting -> Failed the row exists, its text is "" and its
/// `final_at` is Some.
#[tokio::test]
async fn final_transition_deletes_the_text() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(id, OutboundState::Pending),
        11_i64,
        22_i64,
    )
    .await?;
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let failed = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Failed,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            failed,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {failed:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Failed);
    assert_eq!(stored.text, "");
    assert!(stored.final_at.is_some());
    Ok(())
}

/// Pins that an `Unknown` row keeps its text for the Retry: Submitting ->
/// Unknown leaves the text unchanged and sets `final_at`; the Retry CAS
/// then gives state Pending, the unchanged text and `final_at` None.
#[tokio::test]
async fn unknown_keeps_the_text_for_retry() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    ingest_outbound(
        &handle,
        fixture_outbound(id, OutboundState::Submitting),
        11_i64,
        22_i64,
    )
    .await?;
    let unknown = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            unknown,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {unknown:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Unknown);
    assert_eq!(stored.text, FIXTURE_TEXT);
    assert!(stored.final_at.is_some());
    let retry = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: id,
                user: 7_i64,
                now: Timestamp::now(),
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(retry, CommandResult::IngestUpdate(IngestOutcome::Retried)),
        "got {retry:?}"
    );
    let retried = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(retried.state, OutboundState::Pending);
    assert_eq!(retried.text, FIXTURE_TEXT);
    assert_eq!(retried.final_at, None);
    Ok(())
}

/// Pins that a Delivered receipt deletes the text of the row: after
/// `ApplyReceipt` -> Delivered the text is "".
#[tokio::test]
async fn receipt_makes_final_and_deletes_the_text() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["a".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            applied,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {applied:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Delivered);
    assert_eq!(stored.text, "");
    assert!(stored.final_at.is_some());
    Ok(())
}

/// Pins that `ExpireNoReport` counts from the submit time.
///
/// A row with a very old `pending_since` but a fresh `submitted_at` (set by
/// the `Transition` to Submitted) is not expired by a cutoff between the
/// two, and is expired once the cutoff passes the submit.
#[tokio::test]
async fn no_report_counts_from_the_submit() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitting);
    record.pending_since = Timestamp::from_second(1_700_000_000_i64)?;
    record.message_ids = vec!["a".to_owned()];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    let transitioned = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transitioned,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transitioned:?}"
    );
    let before_submit = Timestamp::now()
        .checked_sub(Duration::from_secs(3600_u64))
        .unwrap_or_else(|_| panic!("timestamp minus one hour"));
    let expired = handle
        .send(StoreCommand::ExpireNoReport {
            before: before_submit,
        })
        .await?;
    assert!(
        matches!(expired, CommandResult::ExpireNoReport(0_u64)),
        "the fresh submit must not expire: {expired:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Submitted);
    let after_submit = Timestamp::now()
        .checked_add(Duration::from_secs(60_u64))
        .unwrap_or_else(|_| panic!("timestamp plus one minute"));
    let before_expire = Timestamp::now();
    let expired = handle
        .send(StoreCommand::ExpireNoReport {
            before: after_submit,
        })
        .await?;
    assert!(
        matches!(expired, CommandResult::ExpireNoReport(1_u64)),
        "the submit must expire: {expired:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::NoReport);
    assert!(
        stored
            .final_at
            .is_some_and(|final_at| final_at >= before_expire),
        "the final_at must not be earlier than the command start"
    );
    assert!(
        stored
            .final_at
            .is_some_and(|final_at| final_at < after_submit),
        "the final_at must be the command time, not the `before` cutoff"
    );
    Ok(())
}

/// Pins that segment numbers of receipts start at 1: segment 1 indexes
/// the first message id, segment 0 is like a missing message id
/// (`Ignored`, the row stays Submitted, the receipt row is removed).
#[tokio::test]
async fn segment_numbers_start_at_one() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["a".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "a", ReceiptState::Delivered).await?;
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"a").to_vec(),
            outbound_id: id,
            segment: 1_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(
            applied,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {applied:?}"
    );

    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitted);
    record.message_ids = vec!["b".to_owned()];
    record.receipts = vec![None];
    ingest_outbound(&handle, record, 11_i64, 23_i64).await?;
    store_receipt(&handle, "b", ReceiptState::Delivered).await?;
    let ignored = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"b").to_vec(),
            outbound_id: id,
            segment: 0_u16,
            failed_reply: None,
        })
        .await?;
    assert!(
        matches!(ignored, CommandResult::ApplyReceipt(ApplyOutcome::Ignored)),
        "got {ignored:?}"
    );
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Submitted);
    let receipt = read_receipt(&handle, &handle.keyring().blind(b"smpp-msgid", b"b")).await?;
    assert!(
        receipt.is_none(),
        "the receipt must be removed: {receipt:?}"
    );
    Ok(())
}

/// Pins that `LookupTgMessage` and `LookupTgTopic` find their own
/// conversation: two remotes on one line, two messages and two topics;
/// another chat with the same message id finds None.
#[tokio::test]
async fn lookup_finds_the_conversation() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let first = Uuid::now_v7();
    let mut record = fixture_outbound(first, OutboundState::Pending);
    record.destination = "380671234567".to_owned();
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    let second = Uuid::now_v7();
    let mut record = fixture_outbound(second, OutboundState::Pending);
    record.destination = "380679999999".to_owned();
    ingest_outbound(&handle, record, 11_i64, 23_i64).await?;
    let conv_key = |line: &str, remote: &str| {
        let mut key = line.as_bytes().to_vec();
        key.push(0_u8);
        key.extend_from_slice(remote.as_bytes());
        key
    };
    map_message(&handle, 11_i64, 22_i64, conv_key("line-a", "380671234567")).await?;
    map_message(&handle, 11_i64, 23_i64, conv_key("line-a", "380679999999")).await?;
    map_topic(&handle, 11_i64, 1_i32, conv_key("line-a", "380671234567")).await?;
    map_topic(&handle, 11_i64, 2_i32, conv_key("line-a", "380679999999")).await?;
    let found = lookup_message(&handle, 11_i64, 22_i64).await?;
    assert_eq!(found.line, "line-a");
    assert_eq!(found.remote, "380671234567");
    let found = lookup_message(&handle, 11_i64, 23_i64).await?;
    assert_eq!(found.remote, "380679999999");
    let found = lookup_topic(&handle, 11_i64, 1_i32).await?;
    assert_eq!(found.remote, "380671234567");
    let found = lookup_topic(&handle, 11_i64, 2_i32).await?;
    assert_eq!(found.remote, "380679999999");
    let found = handle
        .send(StoreCommand::LookupTgMessage {
            chat: 12_i64,
            msg_id: 22_i64,
        })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    assert!(found.is_none(), "another chat must find None: {found:?}");
    Ok(())
}

/// Maps one Telegram message to a conversation.
async fn map_message(
    handle: &StoreHandle,
    chat: i64,
    msg_id: i64,
    conversation: Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let mapped = handle
        .send(StoreCommand::MapTgMessage {
            chat,
            msg_id,
            conversation,
        })
        .await?;
    assert!(
        matches!(mapped, CommandResult::MapTgMessage),
        "got {mapped:?}"
    );
    Ok(())
}

/// Maps one Telegram topic to a conversation.
async fn map_topic(
    handle: &StoreHandle,
    chat: i64,
    topic_id: i32,
    conversation: Vec<u8>,
) -> Result<(), Box<dyn Error>> {
    let mapped = handle
        .send(StoreCommand::MapTgTopic {
            chat,
            topic_id,
            conversation,
        })
        .await?;
    assert!(
        matches!(mapped, CommandResult::MapTgTopic),
        "got {mapped:?}"
    );
    Ok(())
}

/// Looks up the conversation of one Telegram message.
async fn lookup_message(
    handle: &StoreHandle,
    chat: i64,
    msg_id: i64,
) -> Result<ConversationRecord, Box<dyn Error>> {
    let found = handle
        .send(StoreCommand::LookupTgMessage { chat, msg_id })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    found.ok_or_else(|| "the conversation must exist".into())
}

/// Looks up the conversation of one Telegram topic.
async fn lookup_topic(
    handle: &StoreHandle,
    chat: i64,
    topic_id: i32,
) -> Result<ConversationRecord, Box<dyn Error>> {
    let found = handle
        .send(StoreCommand::LookupTgTopic { chat, topic_id })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    found.ok_or_else(|| "the conversation must exist".into())
}

/// Reads the one sealed row of a blind-keyed map table by its raw key.
async fn read_map_row(
    handle: &StoreHandle,
    table_name: &'static str,
    table: redb::TableDefinition<'static, &[u8], &[u8]>,
    key: Vec<u8>,
    domain: &'static [u8],
) -> Result<TgMapEntry, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keyring = Arc::clone(handle.keyring());
    let entry = tokio::task::spawn_blocking(move || {
        let guard = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = guard.begin_read()?;
        let map_table = txn.open_table(table)?;
        let blind = keyring.blind(domain, &key);
        let value = map_table
            .get(blind.as_slice())?
            .ok_or(StoreError::Envelope {
                reason: "the map row must exist".to_owned(),
            })?;
        let plaintext =
            open_envelope_for_test(&keyring, table_name, blind.as_slice(), value.value())?;
        drop(guard);
        Ok::<_, StoreError>(postcard::from_bytes::<TgMapEntry>(&plaintext)?)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))??;
    Ok(entry)
}

/// Pins that a map row names its key: after `MapTgMessage` the opened
/// `tg_msg_map` row carries exactly this chat, message id and conversation
/// key, and after `MapTgTopic` the opened `tg_topic_map` row too.
#[tokio::test]
async fn map_rows_name_their_message() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let mut conversation = b"line-a".to_vec();
    conversation.push(0_u8);
    conversation.extend_from_slice(FIXTURE_NUMBER.as_bytes());
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(resolved) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    assert_eq!(resolved.remote, FIXTURE_NUMBER);
    map_message(&handle, 11_i64, 22_i64, conversation.clone()).await?;
    let found = lookup_message(&handle, 11_i64, 22_i64).await?;
    assert_eq!(found.remote, FIXTURE_NUMBER);
    let mut msg_key = 11_i64.to_le_bytes().to_vec();
    msg_key.extend_from_slice(&22_i64.to_le_bytes());
    let entry = read_map_row(
        &handle,
        "tg_msg_map",
        TG_MSG_MAP_TABLE,
        msg_key,
        DOMAIN_TGMSG,
    )
    .await?;
    assert_eq!(entry.schema, SCHEMA_VERSION);
    assert_eq!(entry.chat, 11_i64);
    assert_eq!(entry.id, 22_i64);
    assert_eq!(entry.conversation, conversation);
    map_topic(&handle, 33_i64, 4_i32, conversation.clone()).await?;
    let mut topic_key = 33_i64.to_le_bytes().to_vec();
    topic_key.extend_from_slice(&4_i32.to_le_bytes());
    let topic_entry = read_map_row(
        &handle,
        "tg_topic_map",
        TG_TOPIC_MAP_TABLE,
        topic_key,
        DOMAIN_TGTOPIC,
    )
    .await?;
    assert_eq!(topic_entry.schema, SCHEMA_VERSION);
    assert_eq!(topic_entry.chat, 33_i64);
    assert_eq!(topic_entry.id, 4_i64);
    assert_eq!(topic_entry.conversation, conversation);
    Ok(())
}

/// Pins that a new SMS creates its conversation with owner = the user, and
/// that a later `ResolveConversation` with another owner still returns the
/// first one.
#[tokio::test]
async fn new_sms_creates_the_conversation() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let record = fixture_outbound(id, OutboundState::Pending);
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 8_i64,
        })
        .await?;
    let CommandResult::Conversation(resolved) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    assert_eq!(resolved.owner, 7_i64, "the owner is the user");
    assert_eq!(resolved.line, "line-a");
    assert_eq!(resolved.remote, FIXTURE_NUMBER);
    Ok(())
}

/// Pins that an owner mismatch writes nothing: the offset is unchanged, no
/// outbound row and no reply in the outbox.
#[tokio::test]
async fn owner_mismatch_writes_nothing() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let first = Uuid::now_v7();
    let mut record = fixture_outbound(first, OutboundState::Pending);
    record.user = 7_i64;
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {ingest:?}"
    );
    let second = Uuid::now_v7();
    let mut record = fixture_outbound(second, OutboundState::Pending);
    record.user = 8_i64;
    let reply = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        chat: 11_i64,
        thread: None,
        text: "refused".to_owned(),
        reply_to: Some(22_i64),
        keyboard: None,
    };
    let mismatch = handle
        .send(StoreCommand::IngestUpdate {
            offset: 2_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: 11_i64,
                tg_message: 23_i64,
            })),
            tg_replies: vec![reply],
        })
        .await?;
    assert!(
        matches!(
            mismatch,
            CommandResult::IngestUpdate(IngestOutcome::OwnerMismatch)
        ),
        "got {mismatch:?}"
    );
    let offset = read_meta_i64(&handle, "tg_offset").await?;
    assert_eq!(offset, Some(1_i64), "the offset must be unchanged");
    let rows = count_rows(&handle, "outbound").await?;
    assert_eq!(rows, 1_u64, "no row may be written: {rows}");
    let queued = read_tg_outbox(&handle).await?;
    assert!(queued.is_empty(), "no reply may be queued: {queued:?}");
    Ok(())
}

/// Pins that the same Telegram message is inserted once: `Inserted`, then
/// `Duplicate`, with exactly one row.
#[tokio::test]
async fn same_telegram_message_is_inserted_once() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let first = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record: fixture_outbound(id, OutboundState::Pending),
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(first, CommandResult::IngestUpdate(IngestOutcome::Inserted)),
        "got {first:?}"
    );
    let second = handle
        .send(StoreCommand::IngestUpdate {
            offset: 2_i64,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record: fixture_outbound(id, OutboundState::Pending),
                chat: 11_i64,
                tg_message: 22_i64,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(
            second,
            CommandResult::IngestUpdate(IngestOutcome::Duplicate)
        ),
        "got {second:?}"
    );
    let rows = count_rows(&handle, "outbound").await?;
    assert_eq!(rows, 1_u64, "exactly one row: {rows}");
    Ok(())
}

/// Pins the Telegram outbox round trip: queued by both commands, listed in
/// id order, and `AckTgOutbox` removes one.
#[tokio::test]
async fn outbox_round_trip() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let queued = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id,
        chat: 11_i64,
        thread: Some(3_i32),
        text: "queued".to_owned(),
        reply_to: Some(22_i64),
        keyboard: None,
    };
    let queued = handle
        .send(StoreCommand::QueueTgOutbox { record: queued })
        .await?;
    assert!(
        matches!(queued, CommandResult::AckTgOutbox),
        "got {queued:?}"
    );
    let other = Uuid::now_v7();
    let other = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: other,
        chat: 12_i64,
        thread: None,
        text: "other".to_owned(),
        reply_to: None,
        keyboard: None,
    };
    let other_id = other.id;
    let ingest = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::None,
            tg_replies: vec![other],
        })
        .await?;
    assert!(
        matches!(ingest, CommandResult::IngestUpdate(IngestOutcome::Done)),
        "got {ingest:?}"
    );
    let listed = handle.send(StoreCommand::ListTgOutbox).await?;
    let CommandResult::TgOutbox(listed) = listed else {
        panic!("expected a list, got {listed:?}");
    };
    assert_eq!(listed.len(), 2_usize, "both rows must be listed");
    assert_eq!(listed.first().map(|row| row.id), Some(id));
    assert_eq!(listed.get(1).map(|row| row.id), Some(other_id));
    let removed = handle.send(StoreCommand::AckTgOutbox { id }).await?;
    assert!(
        matches!(removed, CommandResult::AckTgOutbox),
        "got {removed:?}"
    );
    let listed = handle.send(StoreCommand::ListTgOutbox).await?;
    let CommandResult::TgOutbox(listed) = listed else {
        panic!("expected a list, got {listed:?}");
    };
    assert_eq!(listed.len(), 1_usize, "one row must remain");
    assert_eq!(listed.first().map(|row| row.id), Some(other_id));
    Ok(())
}

/// Reads one i64 meta value through the handle's database.
async fn read_meta_i64(handle: &StoreHandle, key: &str) -> Result<Option<i64>, StoreError> {
    let db = Arc::clone(handle.db());
    let key = key.to_owned();
    tokio::task::spawn_blocking(move || {
        let db = db.lock().unwrap_or_else(PoisonError::into_inner);
        let txn = db.begin_read()?;
        let table = txn.open_table(META_TABLE)?;
        let Some(guard) = table.get(key.as_str())? else {
            drop(db);
            return Ok(None);
        };
        let bytes: Vec<u8> = guard.value().to_vec();
        let array: [u8; 8] = bytes
            .try_into()
            .map_err(|error: Vec<u8>| std::io::Error::other(format!("meta value: {error:?}")))?;
        drop(db);
        Ok(Some(i64::from_le_bytes(array)))
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))?
}

/// Pins that an `Unknown` row keeps its text until `unknown_body_ttl_secs`
/// passes, then becomes `Expired` with the text gone, the Retry CAS refused
/// and the row removed by a later sweep.
#[tokio::test]
async fn unknown_becomes_expired_after_its_time() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Unknown);
    record.final_at = Some(Timestamp::now());
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    let policy = SweepPolicy::default();

    // + 6 days: unchanged, the text is there.
    let early =
        Timestamp::now() + jiff::SignedDuration::from_secs(6_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: early,
            policy: policy.clone(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.unknown_expired, 0_u64, "nothing may expire yet");
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Unknown, "the row must stay");
    assert_eq!(stored.text, FIXTURE_TEXT, "the text must stay");

    // + 8 days: Expired, the text gone, the Retry CAS refused.
    let late = Timestamp::now() + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: policy.clone(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.unknown_expired, 1_u64, "one row must expire");
    assert_eq!(report.outbound_deleted, 0_u64, "no row may be removed");
    let stored = read_outbound(&handle, id)
        .await?
        .unwrap_or_else(|| panic!("outbound row {id} must exist"));
    assert_eq!(stored.state, OutboundState::Expired, "the row must expire");
    assert_eq!(stored.text, "", "the text must be gone");
    let retry = handle
        .send(StoreCommand::IngestUpdate {
            offset: 1_i64,
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: id,
                user: 7_i64,
                now: Timestamp::now(),
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    assert!(
        matches!(
            retry,
            CommandResult::IngestUpdate(IngestOutcome::RetryRefused)
        ),
        "the Retry must be refused: {retry:?}"
    );

    // + 16 days: the row is removed.
    let removed_at =
        Timestamp::now() + jiff::SignedDuration::from_secs(16_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: removed_at,
            policy,
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.outbound_deleted, 1_u64, "the row must be removed");
    let stored = read_outbound(&handle, id).await?;
    assert!(stored.is_none(), "the row must be gone: {stored:?}");
    Ok(())
}

/// Pins that a sweep removes the index rows of a deleted SMS.
///
/// The outbound row, its `outbound_by_tg` row and its `smpp_msgid` row
/// are gone and the report counts two index rows; a still Pending SMS
/// keeps its `outbound_by_tg` row. The transition to `Delivered` is
/// final, so the row is removed by the sweep 8 days later.
#[tokio::test]
async fn sweep_removes_the_index_of_a_deleted_sms() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let deleted = Uuid::now_v7();
    let mut deleted_record = fixture_outbound(deleted, OutboundState::Pending);
    deleted_record.created_at = base;
    deleted_record.pending_since = base;
    ingest_outbound(&handle, deleted_record, 11_i64, 22_i64).await?;
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id: deleted,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let recorded = handle
        .send(StoreCommand::RecordMessageIds {
            id: deleted,
            segment: 1_u16,
            message_id: "gone-1".to_owned(),
        })
        .await?;
    assert!(
        matches!(recorded, CommandResult::RecordMessageIds),
        "got {recorded:?}"
    );
    let transition = handle
        .send(StoreCommand::Transition {
            id: deleted,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Delivered,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );
    let kept = Uuid::now_v7();
    let mut kept_record = fixture_outbound(kept, OutboundState::Pending);
    kept_record.created_at = base;
    kept_record.pending_since = base;
    ingest_outbound(&handle, kept_record, 11_i64, 23_i64).await?;
    let count = count_rows(&handle, "outbound_by_tg").await?;
    assert_eq!(count, 2_u64, "both index rows must exist");

    let late = Timestamp::now() + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.outbound_deleted, 1_u64, "the row must be removed");
    assert_eq!(report.index_deleted, 2_u64, "two index rows must go");
    assert_eq!(
        count_rows(&handle, "outbound").await?,
        1_u64,
        "the Pending row must stay"
    );
    assert_eq!(
        count_rows(&handle, "outbound_by_tg").await?,
        1_u64,
        "the Pending index row must stay"
    );
    assert_eq!(
        count_rows(&handle, "smpp_msgid").await?,
        0_u64,
        "the message id index row must be gone"
    );
    Ok(())
}

/// Pins that `sweep_outbound_index` removes the `smpp_msgid` row of an
/// outbound row that is not live: a removed row loses its row, a still
/// live row keeps it.
#[tokio::test]
async fn sweep_keeps_the_msgid_row_of_a_live_sms() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    // The removed row: final and older than the metadata TTL, so the sweep
    // removes it and its `smpp_msgid` row.
    let removed = Uuid::now_v7();
    let mut removed_record = fixture_outbound(removed, OutboundState::Pending);
    removed_record.created_at = base;
    removed_record.pending_since = base;
    ingest_outbound(&handle, removed_record, 11_i64, 22_i64).await?;
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id: removed,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let recorded = handle
        .send(StoreCommand::RecordMessageIds {
            id: removed,
            segment: 1_u16,
            message_id: "removed-1".to_owned(),
        })
        .await?;
    assert!(
        matches!(recorded, CommandResult::RecordMessageIds),
        "got {recorded:?}"
    );
    let transition = handle
        .send(StoreCommand::Transition {
            id: removed,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Delivered,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );

    // The live row: still Pending, so the sweep keeps it and its
    // `smpp_msgid` row.
    let live = Uuid::now_v7();
    let mut live_record = fixture_outbound(live, OutboundState::Pending);
    live_record.created_at = base;
    live_record.pending_since = base;
    ingest_outbound(&handle, live_record, 11_i64, 23_i64).await?;
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id: live,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let recorded = handle
        .send(StoreCommand::RecordMessageIds {
            id: live,
            segment: 1_u16,
            message_id: "live-1".to_owned(),
        })
        .await?;
    assert!(
        matches!(recorded, CommandResult::RecordMessageIds),
        "got {recorded:?}"
    );
    assert_eq!(
        count_rows(&handle, "smpp_msgid").await?,
        2_u64,
        "both message id rows must exist before the sweep"
    );

    // + 8 days: the removed row is final and older than the metadata TTL.
    let late = Timestamp::now() + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.outbound_deleted, 1_u64, "the row must be removed");
    assert_eq!(
        count_rows(&handle, "smpp_msgid").await?,
        1_u64,
        "the message id row of the live SMS must stay"
    );
    Ok(())
}

/// Pins that a sweep removes the `tg_msg_map` and `tg_topic_map` rows of a
/// deleted conversation: after 31 days both lookups give None and the
/// report counts two index rows; after 29 days both still find it.
#[tokio::test]
async fn sweep_removes_the_maps_of_a_deleted_conversation() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(conversation) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    let mut key = conversation.line.as_bytes().to_vec();
    key.push(0_u8);
    key.extend_from_slice(conversation.remote.as_bytes());
    map_message(&handle, 11_i64, 22_i64, key.clone()).await?;
    map_topic(&handle, 11_i64, 1_i32, key).await?;

    let kept_at = conversation.last_activity
        + jiff::SignedDuration::from_secs(29_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: kept_at,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.conversations_deleted, 0_u64, "the row must stay");
    assert_eq!(report.index_deleted, 0_u64, "the maps must stay");
    let found = lookup_message(&handle, 11_i64, 22_i64).await?;
    assert_eq!(found.remote, FIXTURE_NUMBER);
    let found = lookup_topic(&handle, 11_i64, 1_i32).await?;
    assert_eq!(found.remote, FIXTURE_NUMBER);

    let gone_at = conversation.last_activity
        + jiff::SignedDuration::from_secs(31_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: gone_at,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.conversations_deleted, 1_u64, "the row must go");
    assert_eq!(report.index_deleted, 2_u64, "both maps must go");
    let message = handle
        .send(StoreCommand::LookupTgMessage {
            chat: 11_i64,
            msg_id: 22_i64,
        })
        .await?;
    let CommandResult::Lookup(message) = message else {
        panic!("expected a lookup, got {message:?}");
    };
    assert!(message.is_none(), "the message map must be gone");
    let topic = handle
        .send(StoreCommand::LookupTgTopic {
            chat: 11_i64,
            topic_id: 1_i32,
        })
        .await?;
    let CommandResult::Lookup(topic) = topic else {
        panic!("expected a lookup, got {topic:?}");
    };
    assert!(topic.is_none(), "the topic map must be gone");
    Ok(())
}

/// Pins that ONE sweep removes both index families: the `outbound_by_tg`
/// row of a deleted SMS and the `tg_msg_map` row of a deleted conversation,
/// counted together as `index_deleted == 2`.
///
/// Deleting only `sweep_outbound_index` or only `sweep_conversation_index`
/// leaves the other family's row behind and fails this test.
#[tokio::test]
async fn sweep_removes_both_index_families() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    // A final outbound row: its `outbound_by_tg` row is swept.
    let deleted = Uuid::now_v7();
    let mut deleted_record = fixture_outbound(deleted, OutboundState::Pending);
    deleted_record.created_at = base;
    deleted_record.pending_since = base;
    ingest_outbound(&handle, deleted_record, 11_i64, 22_i64).await?;
    let transition = handle
        .send(StoreCommand::Transition {
            id: deleted,
            from: vec![OutboundState::Pending],
            to: OutboundState::Delivered,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );
    // A conversation with one `tg_msg_map` row: it is swept too.
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(conversation) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    let mut key = conversation.line.as_bytes().to_vec();
    key.push(0_u8);
    key.extend_from_slice(conversation.remote.as_bytes());
    map_message(&handle, 11_i64, 22_i64, key).await?;

    let late = conversation.last_activity
        + jiff::SignedDuration::from_secs(31_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.outbound_deleted, 1_u64, "the SMS must go");
    assert_eq!(
        report.conversations_deleted, 1_u64,
        "the conversation must go"
    );
    assert_eq!(report.index_deleted, 2_u64, "both index rows must go");
    assert_eq!(
        count_rows(&handle, "outbound_by_tg").await?,
        0_u64,
        "the outbound index row must be gone"
    );
    let message = handle
        .send(StoreCommand::LookupTgMessage {
            chat: 11_i64,
            msg_id: 22_i64,
        })
        .await?;
    let CommandResult::Lookup(message) = message else {
        panic!("expected a lookup, got {message:?}");
    };
    assert!(message.is_none(), "the conversation map must be gone");
    Ok(())
}

/// Pins the two dead-row rules of `sweep_outbound_index`.
#[tokio::test]
async fn sweep_keeps_an_undecryptable_smpp_msgid_row() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let data = TempDir::new_in(dir.path())?;
    // The key check is sealed under kid 2, the `smpp_msgid` row under
    // kid 1: the final keyring holds kid 2 only, so the message id row
    // is no longer decryptable while the key check still opens.
    let kid2 = keys_file(
        &dir,
        "kid2.txt",
        &[("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=")],
    );
    let kid1_first = keys_file(
        &dir,
        "kid1-first.txt",
        &[
            ("1", "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo="),
            ("2", "u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s="),
        ],
    );
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&kid2)?))?;
    drop(store);
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&kid1_first)?))?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let deleted = Uuid::now_v7();
    let mut deleted_record = fixture_outbound(deleted, OutboundState::Pending);
    deleted_record.created_at = base;
    deleted_record.pending_since = base;
    ingest_outbound(&handle, deleted_record, 11_i64, 22_i64).await?;
    let begin = handle
        .send(StoreCommand::BeginSubmit {
            id: deleted,
            reference: None,
        })
        .await?;
    assert!(
        matches!(
            begin,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {begin:?}"
    );
    let recorded = handle
        .send(StoreCommand::RecordMessageIds {
            id: deleted,
            segment: 1_u16,
            message_id: "gone-1".to_owned(),
        })
        .await?;
    assert!(
        matches!(recorded, CommandResult::RecordMessageIds),
        "got {recorded:?}"
    );
    let transition = handle
        .send(StoreCommand::Transition {
            id: deleted,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Delivered,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            transition,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {transition:?}"
    );
    drop(handle);
    drop(store);
    // Reopen with kid 2 only: the `smpp_msgid` row sealed under kid 1 is
    // no longer decryptable, so the sweep must keep it.
    let store = Store::open(data.path(), Arc::new(KeyRing::load(&kid2)?))?;
    let handle = store.handle();
    corrupt_outbound_by_tg(&handle).await?;
    let late = Timestamp::now() + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.index_deleted, 1_u64,
        "only the corrupt outbound_by_tg row must be removed"
    );
    assert_eq!(
        count_rows(&handle, "outbound_by_tg").await?,
        0_u64,
        "the corrupt index row must be gone"
    );
    assert_eq!(
        count_rows(&handle, "smpp_msgid").await?,
        1_u64,
        "the undecryptable message id row must stay"
    );
    Ok(())
}

/// Pins that `sweep_unknown_expired` expires only an `Unknown` row whose
/// `final_at` is older than the unknown body TTL.
///
/// A row whose `final_at` sits exactly on the cutoff stays `Unknown`, a
/// row one second older becomes `Expired`.
#[tokio::test]
async fn sweep_unknown_expired_expires_only_older_rows() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let policy = SweepPolicy::default();
    let boundary = Timestamp::from_second(1_700_000_000_i64)?;
    let unknown_cutoff =
        boundary - jiff::SignedDuration::from_secs(i64::try_from(policy.unknown_body_ttl_secs)?);

    let on_cutoff = Uuid::now_v7();
    let mut on_cutoff_record = fixture_outbound(on_cutoff, OutboundState::Unknown);
    on_cutoff_record.created_at = unknown_cutoff;
    on_cutoff_record.pending_since = unknown_cutoff;
    on_cutoff_record.final_at = Some(unknown_cutoff);
    ingest_outbound(&handle, on_cutoff_record, 11_i64, 22_i64).await?;

    let older = Uuid::now_v7();
    let mut older_record = fixture_outbound(older, OutboundState::Unknown);
    older_record.created_at = unknown_cutoff - jiff::SignedDuration::from_secs(1_i64);
    older_record.pending_since = older_record.created_at;
    older_record.final_at = Some(unknown_cutoff - jiff::SignedDuration::from_secs(1_i64));
    ingest_outbound(&handle, older_record, 11_i64, 23_i64).await?;

    let result = handle
        .send(StoreCommand::Sweep {
            now: boundary,
            policy,
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.unknown_expired, 1_u64,
        "only the row older than the cutoff must expire"
    );
    let stored = read_outbound(&handle, on_cutoff)
        .await?
        .unwrap_or_else(|| panic!("outbound row {on_cutoff} must exist"));
    assert_eq!(
        stored.state,
        OutboundState::Unknown,
        "the row on the cutoff must stay Unknown"
    );
    let stored = read_outbound(&handle, older)
        .await?
        .unwrap_or_else(|| panic!("outbound row {older} must exist"));
    assert_eq!(
        stored.state,
        OutboundState::Expired,
        "the row older than the cutoff must expire"
    );
    Ok(())
}

/// Pins that `sweep` removes a final outbound row whose `final_at` is
/// older than the metadata cutoff, and keeps the row on the cutoff.
#[tokio::test]
async fn sweep_removes_a_final_row_on_the_cutoff() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let policy = SweepPolicy::default();
    let boundary = Timestamp::from_second(1_700_000_000_i64)?;
    let metadata_cutoff =
        boundary - jiff::SignedDuration::from_secs(i64::try_from(policy.metadata_ttl_secs)?);

    let on_cutoff = Uuid::now_v7();
    let mut on_cutoff_record = fixture_outbound(on_cutoff, OutboundState::Delivered);
    on_cutoff_record.created_at = metadata_cutoff;
    on_cutoff_record.pending_since = metadata_cutoff;
    on_cutoff_record.final_at = Some(metadata_cutoff);
    ingest_outbound(&handle, on_cutoff_record, 11_i64, 22_i64).await?;

    let older = Uuid::now_v7();
    let mut older_record = fixture_outbound(older, OutboundState::Delivered);
    older_record.created_at = metadata_cutoff - jiff::SignedDuration::from_secs(1_i64);
    older_record.pending_since = older_record.created_at;
    older_record.final_at = Some(older_record.created_at);
    ingest_outbound(&handle, older_record, 11_i64, 23_i64).await?;

    let result = handle
        .send(StoreCommand::Sweep {
            now: boundary,
            policy,
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.outbound_deleted, 1_u64,
        "only the row older than the cutoff must be removed"
    );
    let stored = read_outbound(&handle, on_cutoff)
        .await?
        .unwrap_or_else(|| panic!("outbound row {on_cutoff} must exist"));
    assert_eq!(
        stored.state,
        OutboundState::Delivered,
        "the row on the cutoff must stay"
    );
    assert!(
        read_outbound(&handle, older).await?.is_none(),
        "the row older than the cutoff must be gone"
    );
    Ok(())
}

/// Corrupts the one `outbound_by_tg` row: 20 bytes, not 16.
async fn corrupt_outbound_by_tg(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_write()?;
        {
            let mut outbound_by_tg = txn.open_table(OUTBOUND_BY_TG_TABLE)?;
            let key = {
                let mut rows = outbound_by_tg.iter()?;
                let Some(entry) = rows.next() else {
                    return Ok(());
                };
                let (key, _value) = entry?;
                key.value().to_vec()
            };
            drop(outbound_by_tg.insert(key.as_slice(), b"twenty-bytes-long-value".as_slice())?);
        }
        txn.commit()?;
        Ok(())
    })
    .await??;
    Ok(())
}

/// Pins that a delivered inbound row with the body deleted is removed by the
/// sweep once `metadata_ttl_secs` passed, and kept before that.
#[tokio::test]
async fn metadata_is_deleted_after_its_time() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let id = store_row(&handle, base, b"METADATA").await?;
    deliver_row(&handle, id, 7_i64, true).await?;
    let row = read_inbound_row(&handle, id).await?;
    assert_eq!(row.text, "", "the text must be gone at once");
    let policy = SweepPolicy::default();

    // + 6 days: the row is there.
    let early = base + jiff::SignedDuration::from_secs(6_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: early,
            policy: policy.clone(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.inbound_deleted, 0_u64, "the row must stay");
    let row = read_inbound_row(&handle, id).await?;
    assert_eq!(row.state, InboundState::Delivered, "the row must stay");

    // + 8 days: the row is gone.
    let late = base + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: policy.clone(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.inbound_deleted, 1_u64, "the row must be removed");
    let db = Arc::clone(handle.db());
    let gone = tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()?;
        let table = txn.open_table(INBOUND_TABLE)?;
        Ok::<_, StoreError>(table.get(id)?.is_none())
    })
    .await?;
    assert!(gone?, "the row must be gone");
    Ok(())
}

/// Pins that a used conversation is not swept: `ResolveConversation` writes
/// `last_activity`, a sweep 29 days later keeps it, 31 days later removes it.
#[tokio::test]
async fn activity_keeps_the_conversation() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let resolve = || {
        handle.send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
    };
    let first = resolve().await?;
    let CommandResult::Conversation(first) = first else {
        panic!("expected a conversation, got {first:?}");
    };
    let created = first.last_activity;
    let second = resolve().await?;
    let CommandResult::Conversation(second) = second else {
        panic!("expected a conversation, got {second:?}");
    };
    assert!(
        second.last_activity > created,
        "the activity must move: {} then {}",
        created.as_second(),
        second.last_activity.as_second()
    );
    assert_eq!(second.owner, 7_i64, "the owner must be unchanged");

    // + 29 days: the conversation is kept.
    let kept_at =
        second.last_activity + jiff::SignedDuration::from_secs(29_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: kept_at,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.conversations_deleted, 0_u64, "the row must stay");
    let lookup = handle
        .send(StoreCommand::LookupConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
        })
        .await?;
    let CommandResult::Lookup(found) = lookup else {
        panic!("expected a lookup, got {lookup:?}");
    };
    assert!(found.is_some(), "the conversation must be found");

    // + 31 days: the conversation is removed.
    let gone_at =
        second.last_activity + jiff::SignedDuration::from_secs(31_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: gone_at,
            policy: SweepPolicy::default(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.conversations_deleted, 1_u64,
        "the row must be removed"
    );
    let lookup = handle
        .send(StoreCommand::LookupConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
        })
        .await?;
    let CommandResult::Lookup(found) = lookup else {
        panic!("expected a lookup, got {lookup:?}");
    };
    assert!(found.is_none(), "the conversation must be gone: {found:?}");
    Ok(())
}

/// Pins that history is written in the same write as the final state,
/// only for matching rules.
///
/// The rule keeps line "work" for 90 days: the inbound SMS on "work"
/// (marked Delivered with `delete_body: true`) and the outbound SMS on
/// "work" (Failed) write exactly two history rows, both of "work", with
/// the exact texts and directions, and both source rows have an empty
/// text. The SMS on "personal" writes nothing. A sweep + 89 days keeps
/// both rows; + 91 days removes both.
#[tokio::test]
async fn history_is_kept_only_for_its_line() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: "work".to_owned(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    // Inbound on "work", marked Delivered with `delete_body: true`.
    let work_inbound = store_row_on_line(&handle, base, "work", b"WORK-IN").await?;
    deliver_row(&handle, work_inbound, 31_i64, true).await?;
    // Inbound on "personal": no rule matches, no history row.
    let personal_inbound = store_row_on_line(&handle, base, "personal", b"PERSONAL-IN").await?;
    deliver_row(&handle, personal_inbound, 32_i64, true).await?;

    // Outbound on "work" -> Failed.
    let work_outbound = Uuid::now_v7();
    let mut work_record = fixture_outbound(work_outbound, OutboundState::Pending);
    work_record.line = "work".to_owned();
    work_record.text = "WORK-OUT".to_owned();
    ingest_outbound(&handle, work_record, 11_i64, 22_i64).await?;
    fail_outbound(&handle, work_outbound).await?;
    // Outbound on "personal" -> Failed: no rule matches.
    let personal_outbound = Uuid::now_v7();
    let mut personal_record = fixture_outbound(personal_outbound, OutboundState::Pending);
    personal_record.line = "personal".to_owned();
    personal_record.text = "PERSONAL-OUT".to_owned();
    ingest_outbound_with_offset(&handle, personal_record, 12_i64, 23_i64, 2_i64).await?;
    fail_outbound(&handle, personal_outbound).await?;

    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 2_usize, "exactly two rows: {rows:?}");
    let mut work_rows: Vec<&HistoryRecord> = rows.iter().filter(|row| row.line == "work").collect();
    assert_eq!(
        work_rows.len(),
        2_usize,
        "both rows are of line work: {rows:?}"
    );
    work_rows.sort_by(|left, right| left.text.cmp(&right.text));
    let Some([inbound_row, outbound_row]) = work_rows.first_chunk::<2>() else {
        panic!("two work rows are required, got {work_rows:?}");
    };
    assert_eq!(
        inbound_row.text, "WORK-IN",
        "the inbound text: {work_rows:?}"
    );
    assert_eq!(
        inbound_row.direction,
        HistoryDirection::Inbound,
        "the inbound direction: {work_rows:?}"
    );
    assert_eq!(
        inbound_row.remote,
        deliver_source_of(&handle, work_inbound).await?,
        "the inbound remote: {work_rows:?}"
    );
    assert_eq!(
        outbound_row.text, "WORK-OUT",
        "the outbound text: {work_rows:?}"
    );
    assert_eq!(
        outbound_row.direction,
        HistoryDirection::Outbound,
        "the outbound direction: {work_rows:?}"
    );
    assert_eq!(
        outbound_row.remote, FIXTURE_NUMBER,
        "the outbound remote: {work_rows:?}"
    );

    // Both source rows have an empty text.
    let work_inbound_row = read_inbound_row(&handle, work_inbound).await?;
    assert_eq!(work_inbound_row.text, "", "the inbound text must be gone");
    let work_outbound_row = read_outbound(&handle, work_outbound)
        .await?
        .unwrap_or_else(|| panic!("outbound row {work_outbound} must exist"));
    assert_eq!(work_outbound_row.text, "", "the outbound text must be gone");

    // + 89 days: both rows are kept.
    let kept_at =
        Timestamp::now() + jiff::SignedDuration::from_secs(89_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: kept_at,
            policy: work_history_policy(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.history_deleted, 0_u64, "both rows must stay");
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 2_usize, "both rows must stay: {rows:?}");

    // + 91 days: both rows are removed.
    let gone_at =
        Timestamp::now() + jiff::SignedDuration::from_secs(91_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: gone_at,
            policy: work_history_policy(),
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.history_deleted, 2_u64, "both rows must go");
    let rows = read_history(&handle).await?;
    assert!(rows.is_empty(), "both rows must be gone: {rows:?}");
    Ok(())
}

/// Transitions one outbound row to Failed and asserts it applied.
async fn fail_outbound(handle: &StoreHandle, id: Uuid) -> Result<(), Box<dyn Error>> {
    let failed = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Failed,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            failed,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {failed:?}"
    );
    Ok(())
}

/// The sweep policy that keeps line "work" for 90 days.
fn work_history_policy() -> SweepPolicy {
    SweepPolicy {
        history: vec![HistoryPolicy {
            line: "work".to_owned(),
            enabled: true,
            allowlist: Vec::new(),
            denylist: Vec::new(),
            keep_days: 90_u32,
        }],
        ..SweepPolicy::default()
    }
}

/// Reads the source address of an inbound row.
async fn deliver_source_of(handle: &StoreHandle, id: Uuid) -> Result<String, Box<dyn Error>> {
    let row = read_inbound_row(handle, id).await?;
    Ok(row.source)
}

/// Pins that a rule with numbers matches by digits only.
///
/// The rule numbers `["+79990000001"]`: a source "79990000001" matches,
/// "79990000002" does not.
#[tokio::test]
async fn history_rule_with_numbers() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: vec!["+79990000001".to_owned()],
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    let matching = store_source_row(&handle, base, "79990000001", b"MATCH").await?;
    deliver_row(&handle, matching, 41_i64, true).await?;
    let other = store_source_row(&handle, base, "79990000002", b"OTHER").await?;
    deliver_row(&handle, other, 42_i64, true).await?;

    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "only the matching row: {rows:?}");
    let Some(row) = rows.first() else {
        panic!("the matching row is required, got {rows:?}");
    };
    assert_eq!(row.text, "MATCH", "the matching text: {rows:?}");
    assert_eq!(row.remote, "79990000001", "the matching number: {rows:?}");
    assert_eq!(
        row.direction,
        HistoryDirection::Inbound,
        "the direction: {rows:?}"
    );
    Ok(())
}

/// Stores one inbound row with the source `source` and returns its id.
async fn store_source_row(
    handle: &StoreHandle,
    received_at: Timestamp,
    source: &str,
    text: &[u8],
) -> Result<Uuid, Box<dyn Error>> {
    let mut delivery = fixture_delivery(received_at)?;
    delivery.source = source.to_owned();
    delivery.user_data = text.to_vec();
    delivery.text = Some(String::from_utf8(text.to_vec())?);
    let stored = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
        panic!("expected Stored, got {stored:?}");
    };
    Ok(id)
}

/// Pins that a history row is removed when no rule keeps it any more.
///
/// A row is written under a rule, then the sweep runs with an empty list
/// of rules: the row is gone.
#[tokio::test]
async fn history_without_a_rule_is_removed() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let row_id = store_row(&handle, base, b"KEEP-ME").await?;
    deliver_row(&handle, row_id, 51_i64, true).await?;
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "the row must be written: {rows:?}");

    let result = handle
        .send(StoreCommand::Sweep {
            now: Timestamp::now(),
            policy: SweepPolicy {
                history: Vec::new(),
                ..SweepPolicy::default()
            },
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.history_deleted, 1_u64, "the row must go");
    let rows = read_history(&handle).await?;
    assert!(rows.is_empty(), "the row must be gone: {rows:?}");
    Ok(())
}

/// Pins which correspondents a rule saves: the denylist wins, an entry with
/// `+` is the start of a full number, every other entry is the whole sender.
#[test]
fn history_lists_name_the_correspondents() {
    let rule = |allow: &[&str], deny: &[&str]| HistoryPolicy {
        line: "personal".to_owned(),
        enabled: true,
        allowlist: allow.iter().map(|&entry| entry.to_owned()).collect(),
        denylist: deny.iter().map(|&entry| entry.to_owned()).collect(),
        keep_days: 90_u32,
    };
    let none: &[&str] = &[];
    for (allow, deny, remote, saved) in [
        (none, none, "+79990000001", true),
        (none, &["+7999"], "+79990000001", false),
        (none, &["+7999"], "79990000001", false),
        (none, &["+7999"], "+79980000001", true),
        (none, &["+7999"], "+17999000000", true),
        (none, &["900"], "900", false),
        (none, &["900"], "9001", true),
        (none, &["+900"], "900", true),
        (none, &["mybank"], "MyBank", false),
        (
            none,
            &["\u{411}\u{430}\u{43d}\u{43a}"],
            "\u{411}\u{410}\u{41d}\u{41a}",
            false,
        ),
        (none, &["MyBank"], "MyBank2", true),
        (&["+7999"], none, "+79990000001", true),
        (&["+7999"], none, "+79980000001", false),
        (&["+7999"], none, "MyBank", false),
        (&["+7999"], &["+79990000001"], "+79990000001", false),
        (&["+7999"], &["+79990000001"], "+79990000002", true),
        (none, &["+"], "+79990000001", false),
        (none, &["+"], "900", true),
    ] {
        assert_eq!(
            rule(allow, deny).saves("personal", remote),
            saved,
            "allowlist {allow:?}, denylist {deny:?}, sender {remote}"
        );
    }
    assert!(
        !rule(none, none).saves("work", "+79990000001"),
        "another SIM"
    );
    let mut off = rule(none, none);
    off.enabled = false;
    assert!(!off.saves("personal", "+79990000001"), "switched off");
}

/// Pins that a rule that saves no more leaves the saved rows until the end
/// of `keep_days`: neither the switch nor a new denylist entry deletes them.
///
/// The first half pins the switch alone: `enabled = false` with an empty
/// denylist still saves nothing, and the row stays until the end of
/// `keep_days`. The second half pins a new denylist entry alone: the switch
/// stays on, the denylist names the sender, the row still stays. Every sweep
/// instant is a fixed offset of the saved row's own `created_at`, never of
/// the host clock.
#[tokio::test]
async fn saved_history_stays_when_the_rule_saves_no_more() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let mut rule = HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    };
    handle.set_history_rules(vec![rule.clone()]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    // The switch alone stops the saving; the saved row must stay.
    let row_id = store_source_row(&handle, base, "+79990000001", b"KEEP-ME").await?;
    deliver_row(&handle, row_id, 51_i64, true).await?;
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "the row must be written: {rows:?}");
    let Some(saved) = rows.first() else {
        panic!("the saved row is required, got {rows:?}");
    };
    let written = saved.created_at;
    rule.enabled = false;
    for (days, deleted) in [(89_i64, 0_u64), (91_i64, 1_u64)] {
        let later = written
            .as_second()
            .saturating_add(days.saturating_mul(86_400_i64));
        let result = handle
            .send(StoreCommand::Sweep {
                now: Timestamp::from_second(later)?,
                policy: SweepPolicy {
                    history: vec![rule.clone()],
                    ..SweepPolicy::default()
                },
            })
            .await?;
        let CommandResult::Sweep(report) = result else {
            panic!("expected a sweep report, got {result:?}");
        };
        assert_eq!(report.history_deleted, deleted, "after {days} days");
    }

    // The switch is on again; a new denylist entry alone stops the saving.
    rule.enabled = true;
    rule.denylist = vec!["+7999".to_owned()];
    handle.set_history_rules(vec![rule.clone()]);
    let denied_id = store_source_row(&handle, base, "+79990000002", b"DENY-ME").await?;
    deliver_row(&handle, denied_id, 52_i64, true).await?;
    let rows = read_history(&handle).await?;
    assert!(
        rows.is_empty(),
        "the denied row must not be saved: {rows:?}"
    );
    let denied_row = store_source_row(&handle, base, "+79980000001", b"SAVE-ME").await?;
    deliver_row(&handle, denied_row, 53_i64, true).await?;
    let rows = read_history(&handle).await?;
    assert_eq!(
        rows.len(),
        1_usize,
        "the allowed row must be saved: {rows:?} denied={denied_id:?}"
    );
    // Now the denylist names the sender of the saved row too.
    rule.denylist.push("+7998".to_owned());
    let later = written
        .as_second()
        .saturating_add(89_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: Timestamp::from_second(later)?,
            policy: SweepPolicy {
                history: vec![rule.clone()],
                ..SweepPolicy::default()
            },
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.history_deleted, 0_u64,
        "the saved row must not be deleted by a new denylist entry"
    );
    Ok(())
}

/// Pins that an `Unknown` row writes its history only at its end.
///
/// The rule matches every line: Submitting -> Unknown writes no history
/// row; the sweep after 8 days (the unknown body TTL) turns it Expired
/// and writes exactly one row.
#[tokio::test]
async fn unknown_writes_history_only_at_its_end() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let id = Uuid::now_v7();
    let mut record = fixture_outbound(id, OutboundState::Submitting);
    record.text = "UNKNOWN-OUT".to_owned();
    ingest_outbound(&handle, record, 11_i64, 22_i64).await?;
    let unknown = handle
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: None,
        })
        .await?;
    assert!(
        matches!(
            unknown,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        ),
        "got {unknown:?}"
    );
    let rows = read_history(&handle).await?;
    assert!(rows.is_empty(), "no history row yet: {rows:?}");

    let late = Timestamp::now() + jiff::SignedDuration::from_secs(8_i64.saturating_mul(86_400_i64));
    let result = handle
        .send(StoreCommand::Sweep {
            now: late,
            policy: SweepPolicy {
                history: vec![HistoryPolicy {
                    line: String::new(),
                    enabled: true,
                    allowlist: Vec::new(),
                    denylist: Vec::new(),
                    keep_days: 90_u32,
                }],
                ..SweepPolicy::default()
            },
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(report.unknown_expired, 1_u64, "the row must expire");
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "exactly one row: {rows:?}");
    let Some(row) = rows.first() else {
        panic!("the history row is required, got {rows:?}");
    };
    assert_eq!(row.text, "UNKNOWN-OUT", "the text: {rows:?}");
    assert_eq!(
        row.direction,
        HistoryDirection::Outbound,
        "the direction: {rows:?}"
    );
    Ok(())
}
/// Pins that `RecordHistoryIfOptedIn` matches numbers by digits, the same
/// way as `HistoryPolicy::matches` and the history sweep.
///
/// The rule numbers `["+79990000001"]`: a record with remote
/// "79990000001" is inserted (digits match), a record with remote
/// "79990000002" is not.
#[tokio::test]
async fn record_history_if_opted_in_matches_by_digits() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let policy = HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: vec!["+79990000001".to_owned()],
        denylist: Vec::new(),
        keep_days: 90_u32,
    };
    for (remote, text) in [("79990000001", "MATCH"), ("79990000002", "OTHER")] {
        let record = HistoryRecord {
            schema: SCHEMA_VERSION,
            id: Uuid::now_v7(),
            line: "line-a".to_owned(),
            remote: remote.to_owned(),
            text: text.to_owned(),
            direction: HistoryDirection::Inbound,
            created_at: Timestamp::from_second(1_700_000_000_i64)?,
        };
        let result = handle
            .send(StoreCommand::RecordHistoryIfOptedIn {
                record,
                policy: policy.clone(),
            })
            .await?;
        assert!(
            matches!(result, CommandResult::RecordHistoryIfOptedIn),
            "got {result:?}"
        );
    }
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "only the matching row: {rows:?}");
    let Some(row) = rows.first() else {
        panic!("the matching row is required, got {rows:?}");
    };
    assert_eq!(row.text, "MATCH", "the matching text: {rows:?}");
    assert_eq!(row.remote, "79990000001", "the matching number: {rows:?}");
    Ok(())
}

/// Reads the keys of every `history` row without opening the values.
async fn history_keys(handle: &StoreHandle) -> Result<Vec<Uuid>, Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    let keys = tokio::task::spawn_blocking(move || -> Result<Vec<Uuid>, redb::Error> {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()?;
        let table = txn.open_table(HISTORY_TABLE)?;
        let mut keys = Vec::new();
        for entry in table.iter()? {
            let (key, _value) = entry?;
            keys.push(key.value());
        }
        Ok::<_, redb::Error>(keys)
    })
    .await
    .map_err(|error| StoreError::Writer(error.to_string()))??;
    Ok(keys)
}

/// Corrupts the `history` row of `id`: 20 bytes, not a sealed record.
async fn corrupt_history(handle: &StoreHandle, id: Uuid) -> Result<(), Box<dyn Error>> {
    let db = Arc::clone(handle.db());
    tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_write()?;
        {
            let mut history = txn.open_table(HISTORY_TABLE)?;
            drop(history.insert(id, b"twenty-bytes-long-value".as_slice())?);
        }
        txn.commit()?;
        Ok(())
    })
    .await??;
    Ok(())
}

/// Pins that an undecryptable history row stays through the sweep while a
/// readable row without a rule is removed.
///
/// Two history rows are written, the one with the text `OLD-ROW` is
/// corrupted by its exact key and the sweep runs with an empty list of
/// rules: the damaged row stays in the table and `history_deleted` is 1 for
/// the readable row that no rule keeps.
#[tokio::test]
async fn undecryptable_history_row_stays() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let damaged_id = store_row(&handle, base, b"OLD-ROW").await?;
    deliver_row(&handle, damaged_id, 61_i64, true).await?;
    let readable_id = store_row(&handle, base, b"READABLE-ROW").await?;
    deliver_row(&handle, readable_id, 62_i64, true).await?;
    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 2_usize, "both rows must be written: {rows:?}");
    let Some(damaged) = rows.iter().find(|row| row.text == "OLD-ROW") else {
        panic!("the damaged row is required, got {rows:?}");
    };
    let damaged_key = damaged.id;
    corrupt_history(&handle, damaged_key).await?;

    let result = handle
        .send(StoreCommand::Sweep {
            now: Timestamp::now(),
            policy: SweepPolicy {
                history: Vec::new(),
                ..SweepPolicy::default()
            },
        })
        .await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    assert_eq!(
        report.history_deleted, 1_u64,
        "the readable row must be counted"
    );
    let remaining = count_rows(&handle, "history").await?;
    assert_eq!(
        remaining, 1_u64,
        "the damaged row must stay, the readable one must go"
    );
    assert_eq!(
        history_keys(&handle).await?,
        vec![damaged_key],
        "exactly the damaged row must be left"
    );
    Ok(())
}

/// Pins `inbound_rows`: every stored inbound row comes back sealed and
/// decoded with its exact fields (id, line, source, destination, text,
/// state, `created_at`, schema), not only as a non-empty list.
#[tokio::test]
async fn inbound_rows_returns_the_exact_records() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let id = store_row(&handle, base, b"HELLO").await?;
    let rows = handle.inbound_rows().await?;
    assert_eq!(rows.len(), 1_usize, "exactly one inbound row: {rows:?}");
    let row = rows.first().ok_or("the inbound row is missing")?;
    assert_eq!(row.schema, SCHEMA_VERSION, "the schema: {row:?}");
    assert_eq!(row.id, id, "the row id: {row:?}");
    assert_eq!(row.line, "line-a", "the line: {row:?}");
    assert_eq!(row.source, FIXTURE_NUMBER, "the source: {row:?}");
    assert_eq!(row.destination, "380501234567", "the destination: {row:?}");
    assert_eq!(row.text, "HELLO", "the text: {row:?}");
    assert_eq!(row.state, InboundState::Stored, "the state: {row:?}");
    assert_eq!(row.created_at, base, "the created_at: {row:?}");
    assert!(row.tg_ids.is_empty(), "no tg ids: {row:?}");
    assert_eq!(row.retry_at, None, "no retry time: {row:?}");
    assert!(!row.body_deleted, "the body is kept: {row:?}");
    assert_eq!(row.segments_missing, None, "no missing segments: {row:?}");
    Ok(())
}

/// Pins that a rule with numbers matches the `00` prefix and trims
/// whitespace, the same way as `HistoryPolicy::matches`.
///
/// The rule numbers `["0079990000001"]` and `[" 79990000001 "]`: a source
/// "79990000001" matches both, "79990000002" matches neither.
#[tokio::test]
async fn history_rule_with_numbers_matches_00_and_trims() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    handle.set_history_rules(vec![HistoryPolicy {
        line: String::new(),
        enabled: true,
        allowlist: vec!["0079990000001".to_owned(), " 79990000001 ".to_owned()],
        denylist: Vec::new(),
        keep_days: 90_u32,
    }]);
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    let matching = store_source_row(&handle, base, "79990000001", b"MATCH").await?;
    deliver_row(&handle, matching, 71_i64, true).await?;
    let other = store_source_row(&handle, base, "79990000002", b"OTHER").await?;
    deliver_row(&handle, other, 72_i64, true).await?;

    let rows = read_history(&handle).await?;
    assert_eq!(rows.len(), 1_usize, "only the matching row: {rows:?}");
    let Some(row) = rows.first() else {
        panic!("the matching row is required, got {rows:?}");
    };
    assert_eq!(row.text, "MATCH", "the matching text: {rows:?}");
    assert_eq!(row.remote, "79990000001", "the matching number: {rows:?}");
    assert_eq!(
        row.direction,
        HistoryDirection::Inbound,
        "the direction: {rows:?}"
    );
    Ok(())
}

/// Pins the dedup expiry boundary of `record_inbound`: a delivery whose
/// `received_at` equals the stored `expires_at` is stored again, not a
/// duplicate (`>` not `>=`).
#[tokio::test]
async fn dedup_expires_at_the_exact_expiry() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.dedup_ttl_secs = 600_u64;
    let first = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    assert!(
        matches!(first, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "first delivery must store: {first:?}"
    );
    // `expires_at` is `base + 600`: at exactly that second the entry is no
    // longer fresh (`expires_at > received_at` is false), so the delivery is
    // stored again; one second earlier it still dedups.
    let before_expiry = base + jiff::SignedDuration::from_secs(599_i64);
    delivery.received_at = before_expiry;
    let before_expiry = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    assert!(
        matches!(
            before_expiry,
            CommandResult::Deliver(DeliverOutcome::Duplicate)
        ),
        "the delivery one second before the expiry must dedup: {before_expiry:?}"
    );
    let at_expiry = base + jiff::SignedDuration::from_secs(600_i64);
    delivery.received_at = at_expiry;
    let at_expiry = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(at_expiry, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "the delivery at the exact expiry must store again: {at_expiry:?}"
    );
    Ok(())
}

/// Pins the part guard of `record_inbound`: a delivery with `udh_total == 1`
/// is a plain inbound row (`Stored`), not a reassembly part
/// (`ReassemblyPending`); with `udh_total == 2` it is a part.
#[tokio::test]
async fn single_part_delivery_is_not_a_reassembly_part() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_part(base, 7_u16, 1_u16, 1_u16, b"SOLO".to_vec())?;
    delivery.text = Some("SOLO".to_owned());
    let single = handle
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await?;
    assert!(
        matches!(single, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "total 1 must store as a plain row: {single:?}"
    );
    let mut delivery = fixture_part(base, 7_u16, 2_u16, 1_u16, b"PART".to_vec())?;
    delivery.text = Some("PART".to_owned());
    let part = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(
            part,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "total 2 must be a part: {part:?}"
    );
    Ok(())
}

/// Pins the failed-reply guard of `apply_receipt`: a Delivered receipt with
/// a `failed_reply` queues no `tg_outbox` row, a Failed receipt with the same
/// reply queues exactly one.
#[tokio::test]
async fn failed_reply_is_queued_only_for_failed() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let delivered_id = Uuid::now_v7();
    let mut delivered_record = fixture_outbound(delivered_id, OutboundState::Submitted);
    delivered_record.message_ids = vec!["ok".to_owned()];
    delivered_record.receipts = vec![None];
    ingest_outbound(&handle, delivered_record, 11_i64, 22_i64).await?;
    store_receipt(&handle, "ok", ReceiptState::Delivered).await?;
    let reply = StatusReply {
        text: "failed".to_owned(),
        keyboard: None,
    };
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"ok").to_vec(),
            outbound_id: delivered_id,
            segment: 1_u16,
            failed_reply: Some(reply.clone()),
        })
        .await?;
    assert!(
        matches!(
            applied,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Delivered,
                chat: 11_i64,
                tg_message: 22_i64,
            })
        ),
        "got {applied:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(
        queued.len(),
        0_usize,
        "a Delivered receipt queues no reply: {queued:?}"
    );

    let failed_id = Uuid::now_v7();
    let mut failed_record = fixture_outbound(failed_id, OutboundState::Submitted);
    failed_record.message_ids = vec!["bad".to_owned()];
    failed_record.receipts = vec![None];
    // The record's own `tg_message` differs from the delivered row's 22, so
    // the assertions below pin the failed row's value, not a copy-paste.
    failed_record.tg_message = 23_i64;
    ingest_outbound_with_offset(&handle, failed_record, 11_i64, 23_i64, 2_i64).await?;
    store_receipt(&handle, "bad", ReceiptState::Failed).await?;
    let applied = handle
        .send(StoreCommand::ApplyReceipt {
            key: handle.keyring().blind(b"smpp-msgid", b"bad").to_vec(),
            outbound_id: failed_id,
            segment: 1_u16,
            failed_reply: Some(reply),
        })
        .await?;
    assert!(
        matches!(
            applied,
            CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                state: OutboundState::Failed,
                chat: 11_i64,
                tg_message: 23_i64,
            })
        ),
        "got {applied:?}"
    );
    let queued = read_tg_outbox(&handle).await?;
    assert_eq!(
        queued.len(),
        1_usize,
        "the Failed receipt queues exactly one reply: {queued:?}"
    );
    let row = queued
        .first()
        .unwrap_or_else(|| panic!("the outbox row must exist: {queued:?}"));
    assert_eq!(row.text, "failed");
    assert_eq!(row.chat, 11_i64);
    assert_eq!(row.reply_to, Some(23_i64));
    Ok(())
}

/// Pins the cutoff of `expire_pending_dlr`: a receipt whose `received_at`
/// is older than `now - 3600` is deleted, one exactly on the cutoff stays.
#[tokio::test]
async fn expire_pending_dlr_uses_a_strict_cutoff() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let now = Timestamp::from_second(1_700_003_600_i64)?;
    let cutoff = now - jiff::SignedDuration::from_secs(3600_i64);
    let mut old = fixture_delivery(cutoff - jiff::SignedDuration::from_secs(1_i64))?;
    old.receipt = Some(ReceiptRecord {
        schema: SCHEMA_VERSION,
        state: ReceiptState::Delivered,
        message_id: Some("old".to_owned()),
        err: None,
        network_error_code: None,
        received_at: cutoff - jiff::SignedDuration::from_secs(1_i64),
    });
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: old })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::ReceiptStored)
        ),
        "got {stored:?}"
    );
    let mut fresh = fixture_delivery(cutoff)?;
    fresh.receipt = Some(ReceiptRecord {
        schema: SCHEMA_VERSION,
        state: ReceiptState::Delivered,
        message_id: Some("fresh".to_owned()),
        err: None,
        network_error_code: None,
        received_at: cutoff,
    });
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: fresh })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::ReceiptStored)
        ),
        "got {stored:?}"
    );
    let expired = handle.send(StoreCommand::ExpirePendingDlr { now }).await?;
    assert!(
        matches!(expired, CommandResult::ExpirePendingDlr(1_u64)),
        "exactly the older receipt must expire: {expired:?}"
    );
    let remaining = count_rows(&handle, "pending_dlr").await?;
    assert_eq!(
        remaining, 1_u64,
        "the receipt on the cutoff stays: {remaining}"
    );
    let fresh = read_receipt(&handle, &handle.keyring().blind(b"smpp-msgid", b"fresh")).await?;
    let Some(fresh) = fresh else {
        panic!("the receipt on the cutoff must stay");
    };
    assert_eq!(
        fresh.message_id.as_deref(),
        Some("fresh"),
        "the receipt on the cutoff stays, the older one is deleted"
    );
    Ok(())
}

/// Pins the `inbound_open` rebuild of `recover_delivering`: a `Delivering`
/// row is recovered to `Stored` and stays in `inbound_open`, a `Delivered`
/// row is not counted and leaves `inbound_open`.
#[tokio::test]
async fn recover_delivering_rebuilds_the_open_index() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let delivering_id = store_row(&handle, base, b"DELIVERING").await?;
    let delivering = mark_inbound(
        &handle,
        delivering_id,
        vec![InboundState::Stored],
        InboundState::Delivering,
        None,
        Vec::new(),
        false,
    )
    .await?;
    assert!(
        matches!(
            delivering,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "got {delivering:?}"
    );
    let delivered_id = store_row(&handle, base, b"DELIVERED").await?;
    let delivered = mark_inbound(
        &handle,
        delivered_id,
        vec![InboundState::Stored],
        InboundState::Delivered,
        None,
        Vec::new(),
        false,
    )
    .await?;
    assert!(
        matches!(
            delivered,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "got {delivered:?}"
    );
    let backlog = handle.inbound_backlog().await?;
    assert_eq!(backlog, 1_u64, "only the Delivering row is open");
    let recovered = handle.send(StoreCommand::RecoverDelivering).await?;
    assert!(
        matches!(recovered, CommandResult::RecoverDelivering(1_u32)),
        "exactly the Delivering row is recovered: {recovered:?}"
    );
    let row = read_inbound_row(&handle, delivering_id).await?;
    assert_eq!(
        row.state,
        InboundState::Stored,
        "the recovered row is Stored: {row:?}"
    );
    let backlog = handle.inbound_backlog().await?;
    assert_eq!(
        backlog, 1_u64,
        "the recovered row stays open, the delivered row does not"
    );
    Ok(())
}
/// Stores one reassembly part through `RecordDeliver`.
async fn store_part(handle: &StoreHandle, part: DeliverRequest) -> Result<(), Box<dyn Error>> {
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: part })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "the part must be pending: {stored:?}"
    );
    Ok(())
}

/// Lists the reassembly groups whose oldest part is older than the cutoff.
async fn list_groups(
    handle: &StoreHandle,
    older_than: Timestamp,
) -> Result<Vec<ReassemblyGroup>, Box<dyn Error>> {
    let groups = handle
        .send(StoreCommand::ReassemblyGroups { older_than })
        .await?;
    let CommandResult::ReassemblyGroups(groups) = groups else {
        panic!("expected ReassemblyGroups, got {groups:?}");
    };
    Ok(groups)
}

/// Peeks one reassembly group and returns its parts.
async fn peek_parts(
    handle: &StoreHandle,
    line: &str,
    source: &str,
    reference: u16,
    total: u16,
) -> Result<Vec<ReassemblyPart>, Box<dyn Error>> {
    let peeked = handle
        .send(StoreCommand::ReassemblyPeek {
            line: line.to_owned(),
            source: source.to_owned(),
            reference,
            total,
        })
        .await?;
    let CommandResult::ReassemblyGroup(parts) = peeked else {
        panic!("expected ReassemblyGroup, got {peeked:?}");
    };
    Ok(parts)
}

/// Pins that `reassembly_parts` matches the whole group key: every part
/// of one group is its own row, and a part of another line, source,
/// reference or total never joins the group (§R5.5).
#[tokio::test]
async fn reassembly_parts_match_the_whole_group_key() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;

    // The group (line-a, fixture source, ref 7, total 2): two parts.
    let part_a = fixture_part(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec())?;
    let group_source = part_a.source.clone();
    store_part(&handle, part_a).await?;
    let part_b = fixture_part(base, 7_u16, 2_u16, 2_u16, b"BBB".to_vec())?;
    store_part(&handle, part_b).await?;

    // A part of another line, source, reference and total: one row each.
    let mut other_line = fixture_part(base, 7_u16, 2_u16, 1_u16, b"CCC".to_vec())?;
    other_line.line = "line-b".to_owned();
    store_part(&handle, other_line).await?;
    let mut other_source = fixture_part(base, 7_u16, 2_u16, 1_u16, b"DDD".to_vec())?;
    other_source.source = "380679999999".to_owned();
    store_part(&handle, other_source).await?;
    let other_reference = fixture_part(base, 8_u16, 2_u16, 1_u16, b"EEE".to_vec())?;
    store_part(&handle, other_reference).await?;
    let other_total = fixture_part(base, 7_u16, 3_u16, 1_u16, b"FFF".to_vec())?;
    store_part(&handle, other_total).await?;

    // The peek of the group returns exactly its two parts, in sequence
    // order, and never a part of another group.
    let parts = peek_parts(&handle, "line-a", &group_source, 7_u16, 2_u16).await?;
    assert_eq!(
        parts.len(),
        2_usize,
        "only the two parts of the group: {parts:?}"
    );
    let segments: Vec<u16> = parts.iter().map(|part| part.segment).collect();
    assert_eq!(segments, vec![1_u16, 2_u16], "the parts in sequence order");
    let user_data: Vec<Vec<u8>> = parts.iter().map(|part| part.user_data.clone()).collect();
    assert_eq!(
        user_data,
        vec![b"AAA".to_vec(), b"BBB".to_vec()],
        "the parts carry their own user data"
    );
    let lines: Vec<&str> = parts.iter().map(|part| part.line.as_str()).collect();
    assert_eq!(lines, vec!["line-a", "line-a"], "the group line matches");
    let sources: Vec<&str> = parts.iter().map(|part| part.source.as_str()).collect();
    assert_eq!(
        sources,
        vec![group_source.as_str(), group_source.as_str()],
        "the group source matches"
    );
    let references: Vec<u16> = parts.iter().map(|part| part.reference).collect();
    assert_eq!(
        references,
        vec![7_u16, 7_u16],
        "the group reference matches"
    );
    let totals: Vec<u16> = parts.iter().map(|part| part.total).collect();
    assert_eq!(totals, vec![2_u16, 2_u16], "the group total matches");

    // A peek of each other group returns only its own part: the other
    // line, source, reference and total rows stay out of this group.
    let parts = peek_parts(&handle, "line-b", &group_source, 7_u16, 2_u16).await?;
    assert_eq!(
        parts.len(),
        1_usize,
        "the other line has its own group: {parts:?}"
    );
    let parts = peek_parts(&handle, "line-a", "380679999999", 7_u16, 2_u16).await?;
    assert_eq!(
        parts.len(),
        1_usize,
        "the other source has its own group: {parts:?}"
    );
    let parts = peek_parts(&handle, "line-a", &group_source, 8_u16, 2_u16).await?;
    assert_eq!(
        parts.len(),
        1_usize,
        "the other reference has its own group: {parts:?}"
    );
    let parts = peek_parts(&handle, "line-a", &group_source, 7_u16, 3_u16).await?;
    assert_eq!(
        parts.len(),
        1_usize,
        "the other total has its own group: {parts:?}"
    );
    Ok(())
}

/// Pins that `reassembly_groups` reports the oldest part of every group.
///
/// The group's `oldest` is the earliest `received_at` of its parts, and a
/// group whose parts all arrived after the cutoff is not listed; a group
/// whose oldest part is exactly at the cutoff is not listed either
/// (§R5.5).
#[tokio::test]
async fn reassembly_groups_report_the_oldest_part() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let later = base + jiff::SignedDuration::from_secs(100_i64);
    let cutoff = base + jiff::SignedDuration::from_secs(50_i64);

    // Group (ref 7, total 2): part 1 at `base`, part 2 at `later`.
    let part_a = fixture_part(base, 7_u16, 2_u16, 1_u16, b"AAA".to_vec())?;
    let stored_a = handle
        .send(StoreCommand::RecordDeliver { delivery: part_a })
        .await?;
    assert!(
        matches!(
            stored_a,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "group part 1 must be pending: {stored_a:?}"
    );
    let part_b = fixture_part(later, 7_u16, 2_u16, 2_u16, b"BBB".to_vec())?;
    let stored_b = handle
        .send(StoreCommand::RecordDeliver { delivery: part_b })
        .await?;
    assert!(
        matches!(
            stored_b,
            CommandResult::Deliver(DeliverOutcome::ReassemblyPending)
        ),
        "group part 2 must be pending: {stored_b:?}"
    );

    // Group (ref 9, total 2): both parts at `later`, so the whole group
    // is newer than the cutoff and must not be listed.
    let part_c = fixture_part(later, 9_u16, 2_u16, 1_u16, b"CCC".to_vec())?;
    store_part(&handle, part_c).await?;
    let part_d = fixture_part(later, 9_u16, 2_u16, 2_u16, b"DDD".to_vec())?;
    store_part(&handle, part_d).await?;

    // Group (ref 11, total 2): segment 1 at `later`, segment 2 at `base`.
    // The rows are keyed by a blind hash, so the part read FIRST carries
    // `later` and the part read SECOND carries `base`: only a real
    // comparison of every part finds `oldest` = `base`. The cutoff is
    // after it, so the group is listed.
    let part_e = fixture_part(later, 11_u16, 2_u16, 1_u16, b"EEE".to_vec())?;
    store_part(&handle, part_e).await?;
    let part_f = fixture_part(base, 11_u16, 2_u16, 2_u16, b"FFF".to_vec())?;
    store_part(&handle, part_f).await?;

    // Group (ref 13, total 2): segment 1 at exactly the cutoff, segment 2
    // at `later`. The group's oldest is exactly at the cutoff, so the
    // strict group filter does not list it.
    let part_g = fixture_part(cutoff, 13_u16, 2_u16, 1_u16, b"GGG".to_vec())?;
    store_part(&handle, part_g).await?;
    let part_h = fixture_part(later, 13_u16, 2_u16, 2_u16, b"HHH".to_vec())?;
    store_part(&handle, part_h).await?;

    // The cutoff is after the first part of groups 7 and 11, before both
    // parts of group 9, and exactly at the oldest part of group 13: the
    // first two are listed, groups 9 and 13 are not.
    let groups = list_groups(&handle, cutoff).await?;
    assert_eq!(
        groups.len(),
        2_usize,
        "only the groups with a part older than the cutoff: {groups:?}"
    );
    let references: Vec<u16> = groups.iter().map(|group| group.reference).collect();
    assert_eq!(
        references,
        vec![7_u16, 11_u16],
        "groups 9 and 13 are not older than the cutoff"
    );
    let group = groups
        .first()
        .ok_or_else(|| std::io::Error::other("no group returned"))?;
    assert_eq!(group.reference, 7_u16, "the group must be ref 7");
    assert_eq!(group.total, 2_u16);
    assert_eq!(
        group.oldest, base,
        "the oldest part is the first one, not the last"
    );
    assert_eq!(group.parts.len(), 2_usize, "both parts of the group");
    let segments: Vec<u16> = group.parts.iter().map(|part| part.segment).collect();
    assert_eq!(segments, vec![1_u16, 2_u16], "the parts in sequence order");
    let group = groups
        .get(1_usize)
        .ok_or_else(|| std::io::Error::other("no group returned"))?;
    assert_eq!(group.reference, 11_u16, "the group must be ref 11");
    assert_eq!(
        group.oldest, base,
        "the oldest part is the second one, whatever the read order"
    );

    // A cutoff after every part lists all four groups, each with its own
    // oldest part.
    let cutoff_after_all = later + jiff::SignedDuration::from_secs(1_i64);
    let groups = list_groups(&handle, cutoff_after_all).await?;
    assert_eq!(
        groups.len(),
        4_usize,
        "every group is older than the cutoff: {groups:?}"
    );
    let all_references: Vec<u16> = groups.iter().map(|group| group.reference).collect();
    assert_eq!(
        all_references,
        vec![7_u16, 9_u16, 11_u16, 13_u16],
        "every group is listed in reference order"
    );
    let oldest_parts: Vec<Timestamp> = groups.iter().map(|group| group.oldest).collect();
    assert_eq!(
        oldest_parts,
        vec![base, later, base, cutoff],
        "each group reports its own oldest part"
    );
    Ok(())
}

/// Pins the `pause_started_at` cutoff of `list_throttle_resume_older_than`
/// on the equality boundary: a row whose pause started exactly at the
/// cutoff is NOT listed, a row one second before it is (§R7.1).
#[tokio::test]
async fn throttle_resume_cutoff_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let pause_started_at = base + jiff::SignedDuration::from_secs(10_i64);

    let equal_id = Uuid::now_v7();
    let mut equal_record = fixture_outbound(equal_id, OutboundState::Submitting);
    equal_record.created_at = base;
    equal_record.next_segment = Some(2_u16);
    equal_record.pause_started_at = Some(pause_started_at);
    ingest_outbound(&handle, equal_record, 11_i64, 22_i64).await?;

    let older_id = Uuid::now_v7();
    let mut older_record = fixture_outbound(older_id, OutboundState::Submitting);
    older_record.created_at = base;
    older_record.next_segment = Some(2_u16);
    older_record.pause_started_at = Some(pause_started_at - jiff::SignedDuration::from_secs(1_i64));
    ingest_outbound(&handle, older_record, 12_i64, 23_i64).await?;

    // The cutoff at `pause_started_at`: the equal row is not older than
    // the cutoff, the older row is.
    let matched = handle
        .send(StoreCommand::ListThrottleResumeOlderThan {
            older_than: pause_started_at,
        })
        .await?;
    let CommandResult::SubmittingRows(rows) = matched else {
        panic!("expected SubmittingRows, got {matched:?}");
    };
    let ids: Vec<Uuid> = rows.iter().map(|record| record.id).collect();
    assert_eq!(
        ids,
        vec![older_id],
        "a row paused exactly at the cutoff is not older than it"
    );
    Ok(())
}

/// Pins that `lookup_tg_message` checks both the chat and the message id
/// of the opened row: a row whose stored pair differs from the queried
/// pair finds None, even though its blind key was found (§R8.6).
#[tokio::test]
async fn lookup_tg_message_checks_the_stored_pair() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let mut conversation = b"line-a".to_vec();
    conversation.push(0_u8);
    conversation.extend_from_slice(FIXTURE_NUMBER.as_bytes());
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(resolved) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    assert_eq!(resolved.remote, FIXTURE_NUMBER);

    // Map (chat 11, msg 22) to the conversation, then overwrite the row
    // under the blind key of (chat 11, msg 22) with an entry naming
    // (chat 11, msg 23): the chat matches, the message id does not.
    map_message(&handle, 11_i64, 22_i64, conversation.clone()).await?;
    let mut msg_key = 11_i64.to_le_bytes().to_vec();
    msg_key.extend_from_slice(&22_i64.to_le_bytes());
    let entry = TgMapEntry {
        schema: SCHEMA_VERSION,
        chat: 11_i64,
        id: 23_i64,
        conversation: conversation.clone(),
    };
    let keyring = Arc::clone(handle.keyring());
    let blind = keyring.blind(DOMAIN_TGMSG, &msg_key);
    let sealed = Envelope::seal(
        &keyring,
        "tg_msg_map",
        &blind,
        &postcard::to_allocvec(&entry)?,
    )?;
    let sealed_bytes = sealed.bytes().to_vec();
    {
        let db = Arc::clone(handle.db());
        tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()?;
            {
                let mut table = txn.open_table(TG_MSG_MAP_TABLE)?;
                drop(table.insert(blind.as_slice(), sealed_bytes.as_slice())?);
            }
            txn.commit()?;
            Ok(())
        })
        .await??;
    }

    // The blind key of (11, 22) is found, but the entry names (11, 23):
    // the lookup must return None.
    let found = handle
        .send(StoreCommand::LookupTgMessage {
            chat: 11_i64,
            msg_id: 22_i64,
        })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    assert!(
        found.is_none(),
        "a row naming another pair must find None: {found:?}"
    );
    Ok(())
}

/// Runs one sweep and returns its report.
async fn sweep_report(
    handle: &StoreHandle,
    now: Timestamp,
    policy: SweepPolicy,
) -> Result<SweepReport, Box<dyn Error>> {
    let result = handle.send(StoreCommand::Sweep { now, policy }).await?;
    let CommandResult::Sweep(report) = result else {
        panic!("expected a sweep report, got {result:?}");
    };
    Ok(report)
}

/// Pins that `lookup_tg_topic` checks both the chat and the topic id.
///
/// A row whose stored pair differs from the queried pair finds None,
/// even though its blind key was found (§R8.6). With `&&` instead of
/// `||` one mismatched field would still find the conversation.
#[tokio::test]
async fn lookup_tg_topic_checks_the_stored_pair() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let mut conversation = b"line-a".to_vec();
    conversation.push(0_u8);
    conversation.extend_from_slice(FIXTURE_NUMBER.as_bytes());
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(resolved) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    assert_eq!(resolved.remote, FIXTURE_NUMBER);

    // Map (chat 11, topic 1) to the conversation, then overwrite the row
    // under the blind key of (chat 11, topic 1) with an entry naming
    // (chat 11, topic 2): the chat matches, the topic id does not.
    map_topic(&handle, 11_i64, 1_i32, conversation.clone()).await?;
    let wrong_id = TgMapEntry {
        schema: SCHEMA_VERSION,
        chat: 11_i64,
        id: 2_i64,
        conversation: conversation.clone(),
    };
    overwrite_tg_topic_row(&handle, 11_i64, 1_i32, &wrong_id).await?;
    let found = handle
        .send(StoreCommand::LookupTgTopic {
            chat: 11_i64,
            topic_id: 1_i32,
        })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    assert!(
        found.is_none(),
        "a row naming another topic id must find None: {found:?}"
    );

    // Overwrite again with an entry naming (chat 12, topic 1): the topic
    // id matches, the chat does not.
    let wrong_chat = TgMapEntry {
        schema: SCHEMA_VERSION,
        chat: 12_i64,
        id: 1_i64,
        conversation,
    };
    overwrite_tg_topic_row(&handle, 11_i64, 1_i32, &wrong_chat).await?;
    let found = handle
        .send(StoreCommand::LookupTgTopic {
            chat: 11_i64,
            topic_id: 1_i32,
        })
        .await?;
    let CommandResult::Lookup(found) = found else {
        panic!("expected a lookup, got {found:?}");
    };
    assert!(
        found.is_none(),
        "a row naming another chat must find None: {found:?}"
    );
    Ok(())
}

/// Overwrites the `tg_topic_map` row under the blind key of `(chat,
/// topic_id)` with `entry`.
async fn overwrite_tg_topic_row(
    handle: &StoreHandle,
    chat: i64,
    topic_id: i32,
    entry: &TgMapEntry,
) -> Result<(), Box<dyn Error>> {
    let mut key = chat.to_le_bytes().to_vec();
    key.extend_from_slice(&topic_id.to_le_bytes());
    let keyring = Arc::clone(handle.keyring());
    let blind = keyring.blind(DOMAIN_TGTOPIC, &key);
    let sealed = Envelope::seal(
        &keyring,
        "tg_topic_map",
        &blind,
        &postcard::to_allocvec(entry)?,
    )?;
    let sealed_bytes = sealed.bytes().to_vec();
    {
        let db = Arc::clone(handle.db());
        tokio::task::spawn_blocking(move || -> Result<(), redb::Error> {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()?;
            {
                let mut table = txn.open_table(TG_TOPIC_MAP_TABLE)?;
                drop(table.insert(blind.as_slice(), sealed_bytes.as_slice())?);
            }
            txn.commit()?;
            Ok(())
        })
        .await??;
    }
    Ok(())
}

/// Pins the dedup sweep boundary of `sweep`: the cutoff is strict. An
/// entry whose `expires_at` equals the cutoff survives (`<`, not `<=`),
/// a newer entry survives (not `>`), an older entry is deleted.
#[tokio::test]
async fn sweep_dedup_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.dedup_ttl_secs = 600_u64;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(stored, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "got {stored:?}"
    );
    // `expires_at` is `base + 600`; the cutoff is `now - 600`.
    let newer = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(1_199_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        newer.dedup_deleted, 0_u64,
        "a newer entry must survive: {newer:?}"
    );
    let at_cutoff = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(1_200_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.dedup_deleted, 0_u64,
        "an entry at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(1_201_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.dedup_deleted, 1_u64,
        "an older entry must go: {older:?}"
    );
    Ok(())
}

/// Pins the pending-DLR sweep boundary of `sweep`: the cutoff is strict.
/// A receipt whose `received_at` equals the cutoff survives (`<`, not
/// `<=`), a newer receipt survives (not `>`), an older receipt is deleted.
#[tokio::test]
async fn sweep_pending_dlr_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.receipt = Some(ReceiptRecord {
        schema: SCHEMA_VERSION,
        state: ReceiptState::Delivered,
        message_id: Some("dlr-1".to_owned()),
        err: None,
        network_error_code: None,
        received_at: base,
    });
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::ReceiptStored)
        ),
        "got {stored:?}"
    );
    // The cutoff is `now - 3600`.
    let newer = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(3_599_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        newer.pending_dlr_deleted, 0_u64,
        "a newer receipt must survive: {newer:?}"
    );
    let at_cutoff = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(3_600_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.pending_dlr_deleted, 0_u64,
        "a receipt at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(3_601_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.pending_dlr_deleted, 1_u64,
        "an older receipt must go: {older:?}"
    );
    Ok(())
}

/// Pins the quarantine sweep boundary of `sweep`: the cutoff is strict.
/// A row whose `created_at` equals the cutoff survives (`<`, not `<=`),
/// a newer row survives (not `>`), an older row is deleted.
#[tokio::test]
async fn sweep_quarantine_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut delivery = fixture_delivery(base)?;
    delivery.raw_pdu = Some(b"\x00\x01".to_vec());
    delivery.quarantine_reason = Some("undecodable".to_owned());
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    assert!(
        matches!(
            stored,
            CommandResult::Deliver(DeliverOutcome::Quarantined(_))
        ),
        "got {stored:?}"
    );
    // The cutoff is `now - 604800`.
    let newer = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_799_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        newer.quarantine_deleted, 0_u64,
        "a newer row must survive: {newer:?}"
    );
    let at_cutoff = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_800_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.quarantine_deleted, 0_u64,
        "a row at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_801_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.quarantine_deleted, 1_u64,
        "an older row must go: {older:?}"
    );
    Ok(())
}

/// Pins the rate-counter sweep boundary of `sweep`: the cutoff is strict.
/// A counter whose day equals the cutoff survives (`<`, not `<=`), a
/// newer counter survives (not `>`), an older counter is deleted.
#[tokio::test]
async fn sweep_rate_counter_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let day = 20_000_i64;
    let checked = handle
        .send(StoreCommand::CheckAndIncrement {
            scopes: vec![RateScope {
                name: "u:7".to_owned(),
                day,
            }],
            limits: vec![2_u32],
        })
        .await?;
    assert!(
        matches!(
            checked,
            CommandResult::CheckAndIncrement(RateCheckOutcome::Allowed)
        ),
        "got {checked:?}"
    );
    // The counter expires at `day * 86400`; the cutoff is `now - 172800`.
    let day_secs = day.saturating_mul(86_400_i64);
    let newer = sweep_report(
        &handle,
        Timestamp::from_second(day_secs.saturating_add(172_799_i64))?,
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        newer.rate_deleted, 0_u64,
        "a newer counter must survive: {newer:?}"
    );
    let at_cutoff = sweep_report(
        &handle,
        Timestamp::from_second(day_secs.saturating_add(172_800_i64))?,
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.rate_deleted, 0_u64,
        "a counter at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        Timestamp::from_second(day_secs.saturating_add(172_801_i64))?,
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.rate_deleted, 1_u64,
        "an older counter must go: {older:?}"
    );
    Ok(())
}

/// Pins the inbound sweep boundary of `sweep`: the cutoff is strict. A
/// Delivered row whose `created_at` equals the metadata cutoff survives
/// (`<`, not `<=`), a newer row survives (not `>`), an older row is
/// deleted.
#[tokio::test]
async fn sweep_inbound_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let delivery = fixture_delivery(base)?;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery })
        .await?;
    let CommandResult::Deliver(DeliverOutcome::Stored(id)) = stored else {
        panic!("expected a stored row, got {stored:?}");
    };
    let marked = handle
        .send(StoreCommand::MarkInbound {
            id,
            from: vec![InboundState::Stored],
            to: InboundState::Delivered,
            retry_at: None,
            tg_ids: Vec::new(),
            delete_body: false,
        })
        .await?;
    assert!(
        matches!(
            marked,
            CommandResult::MarkInbound(TransitionOutcome::Transitioned)
        ),
        "got {marked:?}"
    );
    // The cutoff is `now - 604800`.
    let newer = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_799_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        newer.inbound_deleted, 0_u64,
        "a newer row must survive: {newer:?}"
    );
    let at_cutoff = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_800_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.inbound_deleted, 0_u64,
        "a row at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        base + jiff::SignedDuration::from_secs(604_801_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.inbound_deleted, 1_u64,
        "an older row must go: {older:?}"
    );
    Ok(())
}

/// Pins the conversation sweep boundary of `sweep`: the cutoff is
/// strict. A conversation whose `last_activity` equals the cutoff
/// survives (`<`, not `<=`), one second older is deleted.
#[tokio::test]
async fn sweep_conversation_boundary_is_strict() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let resolved = handle
        .send(StoreCommand::ResolveConversation {
            line: "line-a".to_owned(),
            remote: FIXTURE_NUMBER.to_owned(),
            owner: 7_i64,
        })
        .await?;
    let CommandResult::Conversation(record) = resolved else {
        panic!("expected a conversation, got {resolved:?}");
    };
    let activity = record.last_activity;
    // The cutoff is `now - 2_592_000`.
    let at_cutoff = sweep_report(
        &handle,
        activity + jiff::SignedDuration::from_secs(2_592_000_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        at_cutoff.conversations_deleted, 0_u64,
        "a conversation at the cutoff must survive: {at_cutoff:?}"
    );
    let older = sweep_report(
        &handle,
        activity + jiff::SignedDuration::from_secs(2_592_001_i64),
        SweepPolicy::default(),
    )
    .await?;
    assert_eq!(
        older.conversations_deleted, 1_u64,
        "an older conversation must go: {older:?}"
    );
    Ok(())
}

/// Pins that the dedup key carries only the UDHI bit of `esm_class`.
///
/// `0x00` and `0x40` are different deliveries (both `Stored`); `0xC0`
/// has the same key as `0x40` (`Duplicate`); the `0x00` one again is a
/// `Duplicate`. With `|` instead of `&` the `0x40` delivery collides
/// with `0x00`; with `^` instead of `&` the `0xC0` delivery does not
/// collide with `0x40`.
#[tokio::test]
async fn dedup_key_uses_only_the_udhi_bit_of_esm_class() -> Result<(), Box<dyn Error>> {
    let (_data, store) = open_store(&TempDir::new()?)?;
    let handle = store.handle();
    let base = Timestamp::from_second(1_700_000_000_i64)?;
    let mut first = fixture_delivery(base)?;
    first.esm_class = 0x00_u8;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: first })
        .await?;
    assert!(
        matches!(stored, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "got {stored:?}"
    );
    let mut second = fixture_delivery(base)?;
    second.esm_class = 0x40_u8;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: second })
        .await?;
    assert!(
        matches!(stored, CommandResult::Deliver(DeliverOutcome::Stored(_))),
        "the 0x40 delivery must be stored, not a duplicate: {stored:?}"
    );
    let mut third = fixture_delivery(base)?;
    third.esm_class = 0xC0_u8;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: third })
        .await?;
    assert!(
        matches!(stored, CommandResult::Deliver(DeliverOutcome::Duplicate)),
        "the 0xC0 delivery must duplicate the 0x40 one: {stored:?}"
    );
    let mut fourth = fixture_delivery(base)?;
    fourth.esm_class = 0x00_u8;
    let stored = handle
        .send(StoreCommand::RecordDeliver { delivery: fourth })
        .await?;
    assert!(
        matches!(stored, CommandResult::Deliver(DeliverOutcome::Duplicate)),
        "the 0x00 delivery must duplicate itself: {stored:?}"
    );
    Ok(())
}
