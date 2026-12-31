//! DLR processor tests (todo 30): the receipt correlation per §R4.12, the
//! aggregation per §R7.1 and the reactions and replies per §R6.7.
//!
//! Receipts come in through `RecordDeliver` and a `dlr_wake.notify_one()`;
//! every test waits for a saved state with a time limit and proves "nothing
//! more" with two more wakes and two counted finished passes (`full_pass`),
//! never with a sleep; only the tests that count single passes on purpose
//! use one wake and one counted pass.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dsgw_observe::Metrics;
use dsgw_store::{
    Command as StoreCommand, CommandResult, DeliverRequest, OutboundRecord, OutboundState,
    ReceiptRecord, ReceiptState, SCHEMA_VERSION, StoreError, TG_OUTBOX_TABLE, TgOutboxRecord,
};
use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    DEST_NUMBER, LINE_ID, LogCapture, OWNER, PipelineFixture, advance, captured_text,
    outbound::{insert, row, start},
};
use crate::{
    dlr::DlrProcessor,
    fakes::{FakeMessenger, FakeTransport, MessengerCall, SubmitScript},
    inbound::StorePort,
    messenger::{Reaction, RetryButton},
    model::TransportState,
    wake::DlrWake,
};

/// A `StorePort` wrapper that counts FINISHED passes and waits until `n`
/// MORE of them are done (never a sleep). A pass is finished when its last
/// command, `ExpireNoReport`, has been answered.
struct ListCounter {
    /// The inner store.
    inner: Arc<dyn StorePort>,
    /// The number of FINISHED passes.
    passes: AtomicUsize,
}

impl ListCounter {
    /// Wraps `inner`.
    fn new(inner: Arc<dyn StorePort>) -> Self {
        Self {
            inner,
            passes: AtomicUsize::new(0),
        }
    }

    /// Waits until `n` MORE finished passes are done.
    async fn wait_passes(&self, n: usize) {
        let target = self
            .passes
            .load(Ordering::SeqCst)
            .checked_add(n)
            .unwrap_or(n);
        for _ in 0..500 {
            if self.passes.load(Ordering::SeqCst) >= target {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let passes = self.passes.load(Ordering::SeqCst);
        panic!("the counter must reach {target} passes, passes: {passes}");
    }

    /// The number of FINISHED passes so far.
    fn passes(&self) -> usize {
        self.passes.load(Ordering::SeqCst)
    }

    /// Wakes the processor and waits for two finished passes. The first
    /// pass may have started before the test changed something, the second
    /// one has not.
    async fn full_pass(&self, wake: &DlrWake) {
        wake.notify_one();
        self.wait_passes(1).await;
        wake.notify_one();
        self.wait_passes(1).await;
    }
}

impl std::fmt::Debug for ListCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ListCounter")
    }
}

impl StorePort for ListCounter {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let passes = &self.passes;
        Box::pin(async move {
            let last = matches!(command, StoreCommand::ExpireNoReport { before: _ });
            let result = inner.send(command).await;
            if last {
                let _counted = passes.fetch_add(1, Ordering::SeqCst);
            }
            result
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<(Uuid, dsgw_store::InboundRecord)>, StoreError>>
                + Send
                + '_,
        >,
    > {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// A DLR test fixture: the pipeline fixture plus a shared metrics registry.
struct DlrFixture {
    /// The pipeline fixture.
    fixture: PipelineFixture,
    /// The metrics (shared with the processor).
    metrics: Arc<Metrics>,
}

impl DlrFixture {
    /// Builds the fixture.
    fn new() -> Self {
        Self {
            fixture: PipelineFixture::new(),
            metrics: Arc::new(Metrics::new("0.1.0-test")),
        }
    }

    /// The store port.
    fn port(&self) -> Arc<dyn StorePort> {
        self.fixture.port()
    }

    /// The DLR wake.
    fn dlr_wake(&self) -> DlrWake {
        (*self.fixture.dlr_wake).clone()
    }

    /// The fake messenger.
    fn messenger(&self) -> Arc<FakeMessenger> {
        Arc::clone(&self.fixture.messenger)
    }

    /// Inserts one outbound row through `IngestUpdate` with `NewOutbound`.
    async fn insert(&self, record: OutboundRecord) -> Uuid {
        insert(&self.fixture, record).await
    }

    /// Reads one outbound row.
    async fn row(&self, id: Uuid) -> Option<OutboundRecord> {
        row(&self.fixture, id).await
    }

    /// Records one receipt through `RecordDeliver` and wakes the processor.
    async fn record_receipt(&self, message_id: &str, state: ReceiptState, err: Option<u32>) {
        let receipt = ReceiptRecord {
            schema: SCHEMA_VERSION,
            state,
            message_id: Some(message_id.to_owned()),
            err,
            network_error_code: None,
            received_at: self.fixture.time.now(),
        };
        let _result = self
            .fixture
            .handle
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
                    receipt: Some(receipt),
                    raw_pdu: None,
                    quarantine_reason: None,
                    backlog_max: 10_000,
                    dedup_ttl_secs: 600,
                    received_at: self.fixture.time.now(),
                    segments_missing: None,
                },
            })
            .await;
        self.fixture.dlr_wake.notify_one();
    }

    /// Records one receipt with a network error code.
    async fn record_receipt_network(
        &self,
        message_id: &str,
        state: ReceiptState,
        err: Option<u32>,
        network_error_code: Option<u32>,
    ) {
        let receipt = ReceiptRecord {
            schema: SCHEMA_VERSION,
            state,
            message_id: Some(message_id.to_owned()),
            err,
            network_error_code,
            received_at: self.fixture.time.now(),
        };
        let _result = self
            .fixture
            .handle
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
                    receipt: Some(receipt),
                    raw_pdu: None,
                    quarantine_reason: None,
                    backlog_max: 10_000,
                    dedup_ttl_secs: 600,
                    received_at: self.fixture.time.now(),
                    segments_missing: None,
                },
            })
            .await;
        self.fixture.dlr_wake.notify_one();
    }

    /// Runs the DLR processor on `store` until `cancel`.
    fn processor_on(
        &self,
        store: Arc<dyn StorePort>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let messenger: Arc<FakeMessenger> = self.messenger();
        let dyn_messenger: Arc<dyn crate::messenger::Messenger> = messenger;
        let metrics: Arc<Metrics> = Arc::clone(&self.metrics);
        let clock: Arc<super::PipelineClock> = Arc::clone(&self.fixture.clock);
        let dyn_clock: Arc<dyn dsgw_telegram::Clock> = clock;
        let config = Arc::new(self.fixture.config.clone());
        let dlr_wake = self.dlr_wake();
        tokio::spawn(async move {
            let _result = DlrProcessor::run(
                dlr_wake,
                store,
                dyn_messenger,
                config,
                metrics,
                dyn_clock,
                cancel,
            )
            .await;
        })
    }

    /// Waits until the row reaches `state` (5 s limit), then panics with the
    /// last state.
    async fn wait_state(&self, id: Uuid, state: OutboundState) {
        for _ in 0..500 {
            if let Some(record) = self.row(id).await
                && record.state == state
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let last = self.row(id).await.map_or_else(
            || "missing".to_owned(),
            |record| format!("{:?}", record.state),
        );
        panic!("the row must reach {state:?}, last state: {last}");
    }

    /// Waits until the messenger recorded `reaction` for the row's chat and
    /// message id (5 s limit), then panics with the recorded calls.
    async fn wait_reaction(&self, id: Uuid, reaction: Reaction) {
        let record = self
            .row(id)
            .await
            .unwrap_or_else(|| unreachable!("the row"));
        let expected_chat = record.chat;
        let expected_message_id = i32::try_from(record.tg_message).unwrap_or(0_i32);
        for _ in 0..500 {
            let recorded = self.fixture.messenger.calls().iter().any(|call| {
                matches!(
                    call,
                    MessengerCall::React {
                        chat,
                        message_id,
                        reaction: recorded_reaction,
                    } if *chat == expected_chat
                        && *message_id == expected_message_id
                        && *recorded_reaction == reaction
                )
            });
            if recorded {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let calls = self.fixture.messenger.calls();
        panic!(
            "the messenger must record {reaction:?} for chat {expected_chat}, \
             message_id {expected_message_id}, recorded calls: {calls:?}"
        );
    }

    /// Waits until the messenger recorded a reply (5 s limit), then panics
    /// with the recorded replies.
    async fn wait_reply(&self) -> (i64, i32, String, Option<RetryButton>) {
        for _ in 0..500 {
            let replies = self.replies();
            if !replies.is_empty() {
                return replies[0].clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let replies = self.replies();
        panic!("the messenger must record a reply, recorded replies: {replies:?}");
    }

    /// Reads every `tg_outbox` row.
    async fn tg_outbox_rows(&self) -> Vec<TgOutboxRecord> {
        let db = Arc::clone(self.fixture.handle.db());
        let keyring = Arc::clone(self.fixture.handle.keyring());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .begin_read()
                .unwrap_or_else(|_| unreachable!());
            let table = txn
                .open_table(TG_OUTBOX_TABLE)
                .unwrap_or_else(|_| unreachable!());
            let mut rows = Vec::new();
            for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
                let (key, value) = entry.unwrap_or_else(|_| unreachable!());
                let id = Uuid::from_slice(key.value().as_ref()).unwrap_or_else(|_| unreachable!());
                let plaintext: Vec<u8> = dsgw_store::open_envelope_for_test(
                    &keyring,
                    "tg_outbox",
                    id.as_bytes(),
                    value.value(),
                )
                .unwrap_or_else(|_| unreachable!());
                let record: TgOutboxRecord =
                    postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
                rows.push(record);
            }
            rows
        })
        .await
        .unwrap_or_else(|_| unreachable!())
    }

    /// The recorded react calls.
    fn reacts(&self) -> Vec<(i64, i32, Reaction)> {
        self.fixture
            .messenger
            .calls()
            .iter()
            .filter_map(|call| match call {
                MessengerCall::React {
                    chat,
                    message_id,
                    reaction,
                } => Some((*chat, *message_id, *reaction)),
                MessengerCall::Deliver {
                    destination: _,
                    render: _,
                }
                | MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
                | MessengerCall::EnsureTopic { chat: _, name: _ }
                | MessengerCall::NotifyPaused { destination: _ } => None,
            })
            .collect()
    }

    /// The recorded reply calls.
    fn replies(&self) -> Vec<(i64, i32, String, Option<RetryButton>)> {
        self.fixture
            .messenger
            .calls()
            .iter()
            .filter_map(|call| match call {
                MessengerCall::Reply {
                    chat,
                    message_id,
                    text,
                    retry,
                } => Some((
                    *chat,
                    *message_id,
                    text.expose_for_delivery().to_owned(),
                    retry.clone(),
                )),
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
                | MessengerCall::Deliver {
                    destination: _,
                    render: _,
                }
                | MessengerCall::EnsureTopic { chat: _, name: _ }
                | MessengerCall::NotifyPaused { destination: _ } => None,
            })
            .collect()
    }
}

/// Waits until the capture contains `needle` (10 s limit), then panics with
/// the captured text. The capture is not `Send` (it reads a thread-local
/// buffer), so the loop runs synchronously and only the sleep is awaited.
async fn wait_logged(needle: &str) -> String {
    for _ in 0..1_000 {
        let logged = captured_text();
        if logged.contains(needle) {
            return logged;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the log must contain {needle:?}, saw: {}", captured_text());
}

/// Builds one `DeliverRequest` carrying a DELIVRD receipt for `message_id`.
fn receipt_delivery(fixture: &PipelineFixture, message_id: &str) -> DeliverRequest {
    DeliverRequest {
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
            message_id: Some(message_id.to_owned()),
            err: None,
            network_error_code: None,
            received_at: fixture.time.now(),
        }),
        raw_pdu: None,
        quarantine_reason: None,
        backlog_max: 10_000,
        dedup_ttl_secs: 600,
        received_at: fixture.time.now(),
        segments_missing: None,
    }
}

/// Builds an outbound row: Pending, the base line and owner, `tg_message` 22.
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

/// Moves a row to `state` through `Transition` (the test's own state moves).
async fn transition(
    fixture: &PipelineFixture,
    id: Uuid,
    from: Vec<OutboundState>,
    to: OutboundState,
) {
    let _result = fixture
        .handle
        .send(StoreCommand::Transition {
            id,
            from,
            to,
            reply: None,
        })
        .await;
}

/// Records one message id through `RecordMessageIds`.
async fn record_message_id(fixture: &PipelineFixture, id: Uuid, segment: u16, message_id: &str) {
    let _result = fixture
        .handle
        .send(StoreCommand::RecordMessageIds {
            id,
            segment,
            message_id: message_id.to_owned(),
        })
        .await;
}

/// (a) One segment, DELIVRD -> Delivered, exactly one React `ThumbsUpDouble`,
/// no Reply, and `tg_outbox` stays empty.
#[tokio::test(start_paused = true)]
async fn dlr_delivered_reacts_once() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    let tg_message = harness
        .row(id)
        .await
        .unwrap_or_else(|| unreachable!("the row"))
        .tg_message;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    // "Nothing more": two more finished passes, still one react.
    counting.full_pass(&harness.dlr_wake()).await;
    let reacts = harness.reacts();
    assert_eq!(reacts.len(), 1, "exactly one react: {reacts:?}");
    assert_eq!(
        reacts[0],
        (
            OWNER,
            i32::try_from(tg_message).unwrap_or(0_i32),
            Reaction::ThumbsUpDouble
        ),
        "the react must be ThumbsUpDouble"
    );
    assert!(
        harness.replies().is_empty(),
        "no reply: {:?}",
        harness.replies()
    );
    assert!(
        harness.tg_outbox_rows().await.is_empty(),
        "tg_outbox stays empty in (a)"
    );
    cancel.cancel();
    drop(processor);
}

/// (b) ACCEPTD -> no messenger call, the row is not final; then DELIVRD ->
/// Delivered.
#[tokio::test(start_paused = true)]
async fn dlr_intermediate_then_delivered() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Accepted, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Accepted).await;
    assert!(
        harness.reacts().is_empty(),
        "no messenger call for an intermediate receipt"
    );
    // DELIVRD now.
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    cancel.cancel();
    drop(processor);
}

/// (c) Two segments: DELIVRD for the first: no call; UNDELIV with err 69 and
/// network error 0x2D for the second -> Failed, one `ThumbsDown`, one Reply
/// "Not delivered (error 69, network error 45)", `retry` is None, and
/// `tg_outbox` has exactly one row with that text.
#[tokio::test(start_paused = true)]
async fn dlr_two_segments_failed_replies() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    record_message_id(&harness.fixture, id, 2, "def456").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Submitted).await;
    assert!(harness.reacts().is_empty(), "no call for the first receipt");
    harness
        .record_receipt_network("def456", ReceiptState::Failed, Some(69), Some(0x2D))
        .await;
    harness.wait_state(id, OutboundState::Failed).await;
    harness.wait_reaction(id, Reaction::ThumbsDown).await;
    let row = harness
        .row(id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_message_id = i32::try_from(row.tg_message).unwrap_or(0_i32);
    let reply = harness.wait_reply().await;
    assert_eq!(
        reply,
        (
            OWNER,
            expected_message_id,
            "Not delivered (error 69, network error 45)".to_owned(),
            None
        ),
        "the reply text and retry"
    );
    let replies = harness.replies();
    assert_eq!(replies.len(), 1, "exactly one reply: {replies:?}");
    let outbox = harness.tg_outbox_rows().await;
    assert_eq!(outbox.len(), 1, "exactly one tg_outbox row: {outbox:?}");
    assert_eq!(
        outbox[0].text, "Not delivered (error 69, network error 45)",
        "the queued reply text"
    );
    cancel.cancel();
    drop(processor);
}

/// (d) The receipt first; the row is Submitting without an id: nothing; then
/// `RecordMessageIds`, the Transition to Submitted and a wake -> Delivered.
#[tokio::test(start_paused = true)]
async fn dlr_receipt_before_ids() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    let stored = harness
        .row(id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(stored.state, OutboundState::Submitting, "still Submitting");
    assert!(harness.reacts().is_empty(), "nothing visible yet");
    // Record the id, transition to Submitted, wake.
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    cancel.cancel();
    drop(processor);
}

/// (e) The stored id "ab-cd", the receipt "AB-CD" -> matched.
#[tokio::test(start_paused = true)]
async fn dlr_case_insensitive_match() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "ab-cd").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("AB-CD", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    cancel.cancel();
    drop(processor);
}

/// (f) Submitted, `advance` 48 h minus 10 s and a wake: still Submitted;
/// `advance(20)` and a wake: `NoReport`, no messenger call at all, and the
/// pass logs exactly one INFO line counting the expired row (`count=1`).
#[tokio::test(start_paused = true)]
async fn dlr_no_report_after_dlr_wait() {
    let capture = LogCapture::start();
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    // 48 h minus 10 s: still Submitted.
    advance(&harness.fixture, 48 * 3600 - 10);
    counting.full_pass(&harness.dlr_wake()).await;
    let stored = harness
        .row(id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(stored.state, OutboundState::Submitted, "still Submitted");
    // Past the wait: NoReport.
    advance(&harness.fixture, 20);
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::NoReport).await;
    assert!(
        harness.reacts().is_empty(),
        "no messenger call at all: {:?}",
        harness.reacts()
    );
    assert!(harness.replies().is_empty(), "no reply");
    let logged = wait_logged("rows expired without a report").await;
    assert_eq!(
        logged.matches("rows expired without a report").count(),
        1,
        "exactly one INFO line counts the expired row: {logged}"
    );
    assert!(
        logged.contains("count=1"),
        "the INFO line counts exactly the expired row: {logged}"
    );
    cancel.cancel();
    drop(processor);
    drop(capture);
}

/// (g) An unknown id: after 59 min still in the store; after 61 min gone,
/// `dsgw_dlr_unmatched_total` is 1 in `metrics.encode_text()`.
#[tokio::test(start_paused = true)]
async fn dlr_unknown_id_expires_after_one_hour() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("unknown-id", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    // 59 min: still in the store.
    advance(&harness.fixture, 59 * 60);
    counting.full_pass(&harness.dlr_wake()).await;
    let still_pending = harness.fixture.pending_receipts().await;
    assert_eq!(still_pending.len(), 1, "the receipt is still pending");
    // 61 min: gone, the counter is 1.
    advance(&harness.fixture, 2 * 60);
    counting.full_pass(&harness.dlr_wake()).await;
    let expired_pending = harness.fixture.pending_receipts().await;
    assert!(
        expired_pending.is_empty(),
        "the receipt expired: {expired_pending:?}"
    );
    let encoded = harness
        .metrics
        .encode_text()
        .unwrap_or_else(|_| unreachable!("encode_text"));
    assert!(
        encoded.contains("dsgw_dlr_unmatched_total 1"),
        "the counter must be 1: {encoded}"
    );
    cancel.cancel();
    drop(processor);
}

/// (i) `ScriptedStore` fails the first `ApplyReceipt`: no call, the receipt
/// is still pending, and the pass logs exactly one ERROR line counting the
/// failure (`count=1`); next wake: Delivered, exactly one React.
#[tokio::test(start_paused = true)]
async fn dlr_apply_receipt_failure_retries() {
    let capture = LogCapture::start();
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    let scripted = Arc::new(super::ScriptedStore::new(harness.fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::ApplyReceipt {
                key: _,
                outbound_id: _,
                segment: _,
                failed_reply: _
            }
        )
    });
    let scripted_port: Arc<super::ScriptedStore> = Arc::clone(&scripted);
    let counting = Arc::new(ListCounter::new(scripted_port));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    // The startup pass runs first: no receipt is stored yet.
    counting.wait_passes(1).await;
    // Record the receipt and wake: the next pass fails the ApplyReceipt.
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    counting.wait_passes(1).await;
    // The injected failure is used by exactly that pass.
    assert_eq!(scripted.failures_left(), 0, "the injected failure was used");
    let pending = harness.fixture.pending_receipts().await;
    assert_eq!(pending.len(), 1, "the receipt is still pending");
    assert!(harness.reacts().is_empty(), "no call");
    // The failed pass logs exactly one ERROR line counting the failure.
    let logged = wait_logged("dlr: apply receipt failed").await;
    assert_eq!(
        logged.matches("dlr: apply receipt failed").count(),
        1,
        "exactly one ERROR line counts the failure: {logged}"
    );
    assert!(
        logged.contains("count=1"),
        "the ERROR line counts exactly the failed receipt: {logged}"
    );
    // Next wake: Delivered, exactly one React.
    harness.fixture.dlr_wake.notify_one();
    counting.wait_passes(1).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    let reacts = harness.reacts();
    assert_eq!(reacts.len(), 1, "exactly one react: {reacts:?}");
    cancel.cancel();
    drop(processor);
    drop(capture);
}

/// (l) Delivered, then cancel, a new processor on the same store and a wake:
/// still exactly one React in total.
#[tokio::test(start_paused = true)]
async fn dlr_restart_reacts_once() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    cancel.cancel();
    drop(processor);
    // A new processor on the same store: two finished passes, no new react.
    let counting2 = Arc::new(ListCounter::new(harness.port()));
    let shared2: Arc<ListCounter> = Arc::clone(&counting2);
    let port2: Arc<dyn StorePort> = shared2;
    let cancel2 = CancellationToken::new();
    let processor2 = harness.processor_on(port2, cancel2.clone());
    counting2.full_pass(&harness.dlr_wake()).await;
    let reacts = harness.reacts();
    assert_eq!(reacts.len(), 1, "still exactly one react: {reacts:?}");
    cancel2.cancel();
    drop(processor2);
}

/// Pins the contract the "nothing more" sites rely on: `full_pass` wakes
/// the processor twice and waits for TWO more FINISHED passes, so the
/// second pass started after the test changed something.
#[tokio::test(start_paused = true)]
async fn dlr_full_pass_waits_for_two_finished_passes() {
    let harness = DlrFixture::new();
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.wait_passes(1).await; // the startup pass of the loop.
    let before = counting.passes();
    counting.full_pass(&harness.dlr_wake()).await;
    let after = counting.passes();
    let finished = after.checked_sub(before).unwrap_or(after);
    assert_eq!(
        finished, 2,
        "full_pass must wait for two finished passes: {finished}"
    );
    cancel.cancel();
    drop(processor);
}

/// (j) Unknown: the receipt is gone, the state stays Unknown, no call.
#[tokio::test(start_paused = true)]
async fn dlr_unknown_state_ignores_receipt() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Unknown,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    let pending = harness.fixture.pending_receipts().await;
    assert!(pending.is_empty(), "the receipt is gone: {pending:?}");
    let stored = harness
        .row(id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Unknown,
        "the state stays Unknown"
    );
    assert!(harness.reacts().is_empty(), "no call");
    cancel.cancel();
    drop(processor);
}

/// (m) In (c) `tg_outbox` has exactly one row with the text of the Reply;
/// in (a) it is empty.
#[tokio::test(start_paused = true)]
async fn dlr_tg_outbox_rows() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(&harness.fixture, id, 1, "abc123").await;
    record_message_id(&harness.fixture, id, 2, "def456").await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt("abc123", ReceiptState::Delivered, None)
        .await;
    harness
        .record_receipt_network("def456", ReceiptState::Failed, Some(69), Some(0x2D))
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Failed).await;
    harness.wait_reaction(id, Reaction::ThumbsDown).await;
    let outbox = harness.tg_outbox_rows().await;
    assert_eq!(outbox.len(), 1, "exactly one tg_outbox row: {outbox:?}");
    assert_eq!(
        outbox[0].text, "Not delivered (error 69, network error 45)",
        "the queued reply text"
    );
    assert_eq!(outbox[0].chat, OWNER, "the queued reply chat");
    cancel.cancel();
    drop(processor);
}

/// Pins the real pipeline and the DLR processor on one fixture: the
/// pipeline submits "hello" (the row ends Submitted), the receipt for the
/// submitted id reaches the processor and the row ends Delivered with one
/// `ThumbsUpDouble`. The test never calls `RecordMessageIds` or `Transition`
/// itself.
#[tokio::test(start_paused = true)]
async fn dlr_receipt_reaches_the_sent_message() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("real-1".to_owned())]);
    let cancel = CancellationToken::new();
    let pipeline = start(
        &harness.fixture,
        harness.port(),
        Arc::clone(&transport),
        cancel.clone(),
    );
    harness.wait_state(id, OutboundState::Submitted).await;
    harness
        .record_receipt("real-1", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    harness.wait_reaction(id, Reaction::ThumbsUpDouble).await;
    cancel.cancel();
    drop(processor);
    drop(pipeline);
}

/// Pins that two submitted segments need two receipts: after the receipt
/// for the first segment and a finished pass the row is still Submitted
/// with no `ThumbsUpDouble`; after the receipt for the second segment it is
/// Delivered.
#[tokio::test(start_paused = true)]
async fn dlr_two_sent_segments_need_two_receipts() {
    let harness = DlrFixture::new();
    let text = "\u{043F}".repeat(71);
    let id = harness.insert(outbound_row(&text)).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("real-1".to_owned()),
        SubmitScript::Ok("real-2".to_owned()),
    ]);
    let cancel = CancellationToken::new();
    let pipeline = start(
        &harness.fixture,
        harness.port(),
        Arc::clone(&transport),
        cancel.clone(),
    );
    harness.wait_state(id, OutboundState::Submitted).await;
    assert_eq!(
        transport.calls().len(),
        2,
        "both segments must be submitted"
    );
    harness
        .record_receipt("real-1", ReceiptState::Delivered, None)
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Submitted).await;
    let reacts = harness.reacts();
    assert!(
        !reacts
            .iter()
            .any(|(_, _, reaction)| *reaction == Reaction::ThumbsUpDouble),
        "no ThumbsUpDouble yet: {reacts:?}"
    );
    harness
        .record_receipt("real-2", ReceiptState::Delivered, None)
        .await;
    harness.wait_state(id, OutboundState::Delivered).await;
    cancel.cancel();
    drop(processor);
    drop(pipeline);
}

/// Pins that a failed `ApplyReceipt` does not block the other receipts of
/// the same pass: BOTH receipts are stored (and both `RecordDeliver`
/// commands returned `Ok`) BEFORE the processor makes its first pass, then
/// exactly the first `ApplyReceipt` fails; after that ONE pass the second
/// message is final, without another wake and without a second pass.
#[tokio::test(start_paused = true)]
async fn dlr_failed_apply_does_not_block_the_others() {
    let harness = DlrFixture::new();
    let first = harness.insert(outbound_row("one")).await;
    let mut second_record = outbound_row("two");
    second_record.tg_message = 23;
    let second = harness.insert(second_record).await;
    for (id, message_id) in [(first, "one"), (second, "two")] {
        transition(
            &harness.fixture,
            id,
            vec![OutboundState::Pending],
            OutboundState::Submitting,
        )
        .await;
        record_message_id(&harness.fixture, id, 1, message_id).await;
        transition(
            &harness.fixture,
            id,
            vec![OutboundState::Submitting],
            OutboundState::Submitted,
        )
        .await;
    }
    // Both receipts are stored BEFORE the processor starts: the first
    // `ApplyReceipt` of the first pass fails, the second one delivers.
    let first_receipt = harness
        .fixture
        .handle
        .send(StoreCommand::RecordDeliver {
            delivery: receipt_delivery(&harness.fixture, "one"),
        })
        .await
        .unwrap_or_else(|err| unreachable!("the first receipt is stored: {err}"));
    assert!(
        matches!(first_receipt, CommandResult::Deliver(_)),
        "the first receipt is stored: {first_receipt:?}"
    );
    let second_receipt = harness
        .fixture
        .handle
        .send(StoreCommand::RecordDeliver {
            delivery: receipt_delivery(&harness.fixture, "two"),
        })
        .await
        .unwrap_or_else(|err| unreachable!("the second receipt is stored: {err}"));
    assert!(
        matches!(second_receipt, CommandResult::Deliver(_)),
        "the second receipt is stored: {second_receipt:?}"
    );
    let scripted = Arc::new(super::ScriptedStore::new(harness.fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::ApplyReceipt {
                key: _,
                outbound_id: _,
                segment: _,
                failed_reply: _
            }
        )
    });
    let scripted_port: Arc<super::ScriptedStore> = Arc::clone(&scripted);
    let counting = Arc::new(ListCounter::new(scripted_port));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    // The startup pass is the failed one: the first `ApplyReceipt` fails,
    // the second one delivers the second row, the pass still ends.
    counting.wait_passes(1).await;
    let first_row = harness
        .row(first)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        first_row.state,
        OutboundState::Submitted,
        "the first row is still Submitted after the failed pass"
    );
    let second_row = harness
        .row(second)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        second_row.state,
        OutboundState::Delivered,
        "the second row is Delivered after the ONE failed pass"
    );
    assert_eq!(scripted.failures_left(), 0, "the injected failure was used");
    // The second row is final after ONE pass: no second pass ran (the
    // startup pass is the only one), so no other wake happened.
    assert_eq!(
        counting.passes(),
        1_usize,
        "exactly one pass ran: the second message is final without another pass"
    );
    let pending = harness.fixture.pending_receipts().await;
    assert_eq!(
        pending.len(),
        1_usize,
        "only the failed receipt is pending: {pending:?}"
    );
    cancel.cancel();
    drop(processor);
}

/// Pins that a message id stored as a UUID and a receipt carrying the same
/// id in UPPER case with one trailing NUL still find the row (todo 36,
/// decision 0001): the row becomes Delivered.
#[tokio::test(start_paused = true)]
async fn receipt_with_a_uuid_id_finds_its_sms() {
    let harness = DlrFixture::new();
    let id = harness.insert(outbound_row("hello")).await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Pending],
        OutboundState::Submitting,
    )
    .await;
    record_message_id(
        &harness.fixture,
        id,
        1,
        "01234567-89ab-cdef-0123-456789abcdef",
    )
    .await;
    transition(
        &harness.fixture,
        id,
        vec![OutboundState::Submitting],
        OutboundState::Submitted,
    )
    .await;
    harness
        .record_receipt(
            "01234567-89AB-CDEF-0123-456789ABCDEF\u{00}",
            ReceiptState::Delivered,
            None,
        )
        .await;
    let counting = Arc::new(ListCounter::new(harness.port()));
    let shared: Arc<ListCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let processor = harness.processor_on(port, cancel.clone());
    counting.full_pass(&harness.dlr_wake()).await;
    harness.wait_state(id, OutboundState::Delivered).await;
    cancel.cancel();
    drop(processor);
}
