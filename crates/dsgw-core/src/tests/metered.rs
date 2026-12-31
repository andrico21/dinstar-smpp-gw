//! Metrics-around-the-store tests (todo 33): the counters of §R11.4
//! follow the real results of the store, asserted on the text of
//! `metrics.encode_text()`.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use std::{error::Error, sync::Arc};

use dsgw_observe::Metrics;
use dsgw_store::{
    Command as StoreCommand, CommandResult, DeliverRequest, IngestAction, NewOutboundRequest,
    OutboundRecord, OutboundState, ReceiptRecord, ReceiptState, SCHEMA_VERSION,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::{DEST_NUMBER, LINE_ID, OWNER, PipelineFixture};
use crate::{inbound::StorePort, metered::MeteredStore};

/// Builds a `DeliverRequest` for one GSM 7-bit MO delivery on the base line.
fn mo_delivery(text: &str) -> DeliverRequest {
    DeliverRequest {
        line: LINE_ID.to_owned(),
        source: DEST_NUMBER.to_owned(),
        destination: DEST_NUMBER.to_owned(),
        data_coding: 0,
        esm_class: 0,
        udh_ref: None,
        udh_total: None,
        udh_seq: None,
        user_data: text.as_bytes().to_vec(),
        text: Some(text.to_owned()),
        receipt: None,
        raw_pdu: None,
        quarantine_reason: None,
        backlog_max: 10_000,
        dedup_ttl_secs: 600,
        received_at: Timestamp::now(),
        segments_missing: None,
    }
}

/// Builds one outbound row: Pending, the base line and owner.
fn outbound_row(text: &str) -> OutboundRecord {
    OutboundRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        line: LINE_ID.to_owned(),
        user: OWNER,
        chat: OWNER,
        tg_message: 22,
        destination: DEST_NUMBER.to_owned(),
        text: text.to_owned(),
        state: OutboundState::Pending,
        created_at: Timestamp::now(),
        pending_since: Timestamp::now(),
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

/// Inserts one outbound row through `IngestUpdate` with `NewOutbound`.
async fn insert_row(fixture: &PipelineFixture, record: OutboundRecord) -> Uuid {
    let id = record.id;
    let tg_message = record.tg_message;
    let inserted = fixture
        .handle
        .send(StoreCommand::IngestUpdate {
            offset: 0,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: OWNER,
                tg_message,
            })),
            tg_replies: Vec::new(),
        })
        .await;
    assert!(
        matches!(
            inserted,
            Ok(CommandResult::IngestUpdate(
                dsgw_store::IngestOutcome::Inserted
            ))
        ),
        "the row must be inserted: {inserted:?}"
    );
    id
}

/// The value of one counter family line whose label set contains `label`,
/// or 0 when the family has no sample for it yet.
fn counter_value(metrics: &Metrics, family: &str, label: &str) -> u64 {
    let text = metrics.encode_text().unwrap_or_else(|_| unreachable!());
    text.lines()
        .find(|entry| entry.starts_with(family) && entry.contains(label))
        .map_or(0, |entry| {
            entry
                .rsplit_once(' ')
                .and_then(|(_, value)| value.parse::<u64>().ok())
                .unwrap_or(0)
        })
}

/// One delivery counts `dsgw_sms_inbound_total{line="personal",kind="Mo"}`
/// once; the same delivery again (a duplicate) still counts 1.
#[tokio::test]
async fn metered_counts_one_delivery_and_a_duplicate() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let delivery = mo_delivery("hello");
    let first = port
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await;
    assert!(
        matches!(
            first,
            Ok(CommandResult::Deliver(dsgw_store::DeliverOutcome::Stored(
                _
            )))
        ),
        "the first delivery must be stored: {first:?}"
    );
    assert_eq!(
        counter_value(&metrics, "dsgw_sms_inbound_total", r#"kind="Mo""#),
        1,
        "the mo counter must be 1"
    );

    let second = port
        .send(StoreCommand::RecordDeliver {
            delivery: delivery.clone(),
        })
        .await;
    assert!(
        matches!(
            second,
            Ok(CommandResult::Deliver(
                dsgw_store::DeliverOutcome::Duplicate
            ))
        ),
        "the duplicate delivery must be a duplicate: {second:?}"
    );
    assert_eq!(
        counter_value(&metrics, "dsgw_sms_inbound_total", r#"kind="Mo""#),
        1,
        "the duplicate must not count a second mo"
    );
    Ok(())
}

/// `backlog_max` 0 makes the delivery `BacklogFull`, which counts
/// `dsgw_inbound_backlog_full_total` once.
#[tokio::test]
async fn metered_counts_a_backlog_full() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let mut delivery = mo_delivery("hello");
    delivery.backlog_max = 0;
    let result = port.send(StoreCommand::RecordDeliver { delivery }).await;
    assert!(
        matches!(
            result,
            Ok(CommandResult::Deliver(
                dsgw_store::DeliverOutcome::BacklogFull
            ))
        ),
        "the delivery must be BacklogFull: {result:?}"
    );
    assert_eq!(
        counter_value(&metrics, "dsgw_inbound_backlog_full_total", ""),
        1,
        "the backlog-full counter must be 1"
    );
    Ok(())
}

/// A row Pending -> Submitting -> Unknown counts one outbound `Unknown`;
/// the same transition again (a Conflict) still counts 1.
#[tokio::test]
async fn metered_counts_a_final_transition_and_a_conflict() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let id = insert_row(&fixture, outbound_row("hello")).await;
    let submitting = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitting,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            submitting,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Submitting must apply: {submitting:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"final_state="Unknown""#
        ),
        0,
        "a non-final transition must count no outbound"
    );
    let unknown = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            unknown,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Unknown must apply: {unknown:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"line="personal",final_state="Unknown""#
        ),
        1,
        "the outbound Unknown counter must be 1"
    );

    let conflict = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Unknown,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            conflict,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Conflict
            ))
        ),
        "the repeated transition must conflict: {conflict:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"line="personal",final_state="Unknown""#
        ),
        1,
        "the conflict must not count a second outbound"
    );
    Ok(())
}

/// An outbound row whose receipt makes it Delivered counts one outbound
/// `Delivered` and one inbound `Receipt`.
#[tokio::test]
async fn metered_counts_a_receipt_making_delivered() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let id = insert_row(&fixture, outbound_row("hello")).await;
    let submitting = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitting,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            submitting,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Submitting must apply: {submitting:?}"
    );
    let recorded = port
        .send(StoreCommand::RecordMessageIds {
            id,
            segment: 1,
            message_id: "abc123".to_owned(),
        })
        .await;
    assert!(
        matches!(recorded, Ok(CommandResult::RecordMessageIds)),
        "the message ids must be recorded: {recorded:?}"
    );
    let submitted = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            submitted,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Submitted must apply: {submitted:?}"
    );
    let receipt = port
        .send(StoreCommand::RecordDeliver {
            delivery: DeliverRequest {
                line: LINE_ID.to_owned(),
                source: DEST_NUMBER.to_owned(),
                destination: DEST_NUMBER.to_owned(),
                data_coding: 0,
                esm_class: 0x04,
                udh_ref: None,
                udh_total: None,
                udh_seq: None,
                user_data: Vec::new(),
                text: None,
                receipt: Some(ReceiptRecord {
                    schema: SCHEMA_VERSION,
                    state: ReceiptState::Delivered,
                    message_id: Some("abc123".to_owned()),
                    err: None,
                    network_error_code: None,
                    received_at: Timestamp::now(),
                }),
                raw_pdu: None,
                quarantine_reason: None,
                backlog_max: 10_000,
                dedup_ttl_secs: 600,
                received_at: Timestamp::now(),
                segments_missing: None,
            },
        })
        .await;
    assert!(
        matches!(
            receipt,
            Ok(CommandResult::Deliver(
                dsgw_store::DeliverOutcome::ReceiptStored
            ))
        ),
        "the receipt must be stored: {receipt:?}"
    );
    assert_eq!(
        counter_value(&metrics, "dsgw_sms_inbound_total", r#"kind="Receipt""#),
        1,
        "the receipt itself must count one inbound receipt"
    );
    let applied = port
        .send(StoreCommand::ApplyReceipt {
            key: keyring_blind(&fixture, "abc123"),
            outbound_id: id,
            segment: 1,
            failed_reply: None,
        })
        .await;
    assert!(
        matches!(
            applied,
            Ok(CommandResult::ApplyReceipt(
                dsgw_store::ApplyOutcome::BecameFinal {
                    state: _,
                    chat: _,
                    tg_message: _,
                }
            ))
        ),
        "the receipt must make the row final: {applied:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"final_state="Delivered""#
        ),
        1,
        "the outbound Delivered counter must be 1"
    );
    Ok(())
}

/// A command after the writer is shut down (`Command::Shutdown` first)
/// counts the store error of its operation and the caller gets the Err.
#[tokio::test]
async fn metered_counts_a_store_error_after_shutdown() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let shutdown = port.send(StoreCommand::Shutdown).await;
    assert!(
        matches!(shutdown, Ok(CommandResult::Shutdown)),
        "the shutdown must be acked: {shutdown:?}"
    );
    let failed = port
        .send(StoreCommand::RecordDeliver {
            delivery: mo_delivery("hello"),
        })
        .await;
    assert!(
        failed.is_err(),
        "the command after the shutdown must fail: {failed:?}"
    );
    assert_eq!(
        counter_value(&metrics, "dsgw_store_errors_total", r#"op="Inbound""#),
        1,
        "the inbound store-error counter must be 1"
    );
    Ok(())
}

/// Rows that expire without a report count together under
/// `line="all"`, `final_state="NoReport"`; the second sweep counts none.
#[tokio::test]
async fn metered_counts_expired_rows_together() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let store = MeteredStore::new(fixture.handle.0.clone(), Arc::clone(&metrics));
    let port: Arc<dyn StorePort> = Arc::new(store);

    let id = insert_row(&fixture, outbound_row("hello")).await;
    let submitting = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitting,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            submitting,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Submitting must apply: {submitting:?}"
    );
    let submitted = port
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Submitting],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await;
    assert!(
        matches!(
            submitted,
            Ok(CommandResult::Transition(
                dsgw_store::TransitionOutcome::Transitioned
            ))
        ),
        "the transition to Submitted must apply: {submitted:?}"
    );
    let before = Timestamp::now()
        .checked_add(SignedDuration::from_hours(1))
        .map_err(|error| error.to_string())?;
    let expired = port.send(StoreCommand::ExpireNoReport { before }).await;
    assert!(
        matches!(expired, Ok(CommandResult::ExpireNoReport(1))),
        "the sweep must expire the one row: {expired:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"line="all",final_state="NoReport""#
        ),
        1,
        "the NoReport counter must be 1"
    );
    let expired_again = port.send(StoreCommand::ExpireNoReport { before }).await;
    assert!(
        matches!(expired_again, Ok(CommandResult::ExpireNoReport(0))),
        "the second sweep must expire nothing: {expired_again:?}"
    );
    assert_eq!(
        counter_value(
            &metrics,
            "dsgw_sms_outbound_total",
            r#"line="all",final_state="NoReport""#
        ),
        1,
        "the NoReport counter must stay 1"
    );
    Ok(())
}

/// The blind index of a message id, as the writer keys `pending_dlr`.
fn keyring_blind(fixture: &PipelineFixture, message_id: &str) -> Vec<u8> {
    let trimmed = message_id.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    fixture
        .handle
        .keyring()
        .blind(b"smpp-msgid", trimmed.to_lowercase().as_bytes())
        .to_vec()
}
