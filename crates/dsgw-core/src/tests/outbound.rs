//! Outbound pipeline tests (todo 29): the startup scan finishes Submitting
//! rows as Unknown with one owner message, and one segment is submitted only
//! after a Transitioned `BeginSubmit`.

use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dsgw_smpp::{Connector, Session, SessionConfig};
use dsgw_smpp_codec::{KnownStatus, Pdu, SubmitSm};
use dsgw_sms::encode_utf16be;
use dsgw_store::{
    Command as StoreCommand, CommandResult, IngestAction, NewOutboundRequest, OUTBOUND_TABLE,
    OutboundRecord, OutboundState, RetryCasRequest, SCHEMA_VERSION, StoreError, TG_OUTBOX_TABLE,
    TgOutboxRecord, open_envelope_for_test,
};
use dsgw_testkit::{FakeSmsc, ScriptStep};
use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use uuid::{Uuid, Version};

use super::{
    DEST_MASKED, DEST_NUMBER, LINE_ID, LogCapture, OWNER, PIPELINE_TIMEOUT, PipelineFixture,
    SECOND, ScriptedStore, TestConnector, advance, captured_text, line_id, udh8,
};
use crate::{
    config::{DigitString, LineId, LongMessageMode, PortIndex, TgUserId},
    fakes::{FakeMessenger, FakeTransport, MessengerCall, SubmitScript},
    inbound::StorePort,
    messenger::{Reaction, RetryButton},
    model::{Line, MsisdnE164, OutboundSms, SubmitReceipt, TransportState},
    outbound::OutboundPipeline,
    transport::DeviceTransport,
    transport_smpp::SmppTransport,
};

/// The notice text of an Unknown row (plan §R7.1).
const UNKNOWN_NOTICE: &str = "Outcome unknown: the gateway connection was lost before it confirmed. The recipient may already have received it.";

/// Builds an outbound row: Pending, the base line and owner, `tg_message` 22,
/// [`DEST_NUMBER`], created and pending at `fixture.time.now()`.
fn outbound_row(text: &str, line: &str) -> OutboundRecord {
    OutboundRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        line: line.to_owned(),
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

/// Inserts one outbound row through `IngestUpdate` with `NewOutbound`; the
/// `tg_message` blind index is unique per row (derived from the row id).
pub(super) async fn insert(fixture: &PipelineFixture, mut record: OutboundRecord) -> Uuid {
    let id = record.id;
    let offset = i32::from_le_bytes(id.as_bytes()[..4].try_into().unwrap_or([0_u8; 4]));
    let tg_message = record
        .tg_message
        .checked_add(i64::from(offset))
        .unwrap_or(record.tg_message);
    record.tg_message = tg_message;
    let _result = fixture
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
    id
}

/// Reads one outbound row from `OUTBOUND_TABLE` (like `inbound_rows`).
pub(super) async fn row(fixture: &PipelineFixture, id: Uuid) -> Option<OutboundRecord> {
    let db = Arc::clone(fixture.handle.db());
    let keyring = Arc::clone(fixture.handle.keyring());
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|_| unreachable!());
        let table = txn
            .open_table(OUTBOUND_TABLE)
            .unwrap_or_else(|_| unreachable!());
        let entry = table
            .get(id)
            .unwrap_or_else(|_| unreachable!())
            .map(|guard| guard.value().to_vec());
        let bytes = entry?;
        let plaintext: Vec<u8> =
            open_envelope_for_test(&keyring, "outbound", id.as_bytes(), &bytes)
                .unwrap_or_else(|_| unreachable!());
        postcard::from_bytes::<OutboundRecord>(&plaintext).ok()
    })
    .await
    .unwrap_or_else(|_| unreachable!())
}

/// Reads every `tg_outbox` row (like `tg_outbox_rows` in dlr.rs).
async fn tg_outbox_rows(fixture: &PipelineFixture) -> Vec<TgOutboxRecord> {
    let db = Arc::clone(fixture.handle.db());
    let keyring = Arc::clone(fixture.handle.keyring());
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|_| unreachable!());
        let table = txn
            .open_table(TG_OUTBOX_TABLE)
            .unwrap_or_else(|_| unreachable!());
        let mut rows = Vec::new();
        for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
            let (key, value) = entry.unwrap_or_else(|_| unreachable!());
            let id = Uuid::from_slice(key.value().as_ref()).unwrap_or_else(|_| unreachable!());
            let plaintext: Vec<u8> =
                open_envelope_for_test(&keyring, "tg_outbox", id.as_bytes(), value.value())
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

/// Starts the outbound pipeline on `store` until `cancel`.
pub(super) fn start<T>(
    fixture: &PipelineFixture,
    store: Arc<dyn StorePort>,
    transport: Arc<T>,
    cancel: CancellationToken,
) -> JoinHandle<()>
where
    T: DeviceTransport + Send + Sync + 'static,
{
    let config = Arc::new(fixture.config.clone());
    let messenger: Arc<FakeMessenger> = Arc::clone(&fixture.messenger);
    let dlr_wake: crate::wake::DlrWake = (*fixture.dlr_wake).clone();
    let clock = Arc::clone(&fixture.clock);
    let dyn_clock: Arc<dyn dsgw_telegram::Clock> = clock;
    tokio::spawn(async move {
        let _result = OutboundPipeline::run(
            store, transport, messenger, config, dlr_wake, dyn_clock, cancel,
        )
        .await;
    })
}

/// Waits until the row reaches `state` (5 s limit), then panics with the
/// last state. Only the saved state: the reaction, the reply and the DLR
/// wake of `finish` may still be missing.
async fn wait_saved_state(fixture: &PipelineFixture, id: Uuid, state: OutboundState) {
    for _ in 0..500 {
        if let Some(record) = row(fixture, id).await
            && record.state == state
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let last = row(fixture, id).await.map_or_else(
        || "missing".to_owned(),
        |record| format!("{:?}", record.state),
    );
    panic!("the row must reach {state:?}, last state: {last}");
}

/// Waits until the row reaches `state` (5 s limit) AND, for the four final
/// states, until the messenger recorded the `MessengerCall::React` that
/// `finish` makes for it (5 s limit), then panics with the state and the
/// recorded calls. `finish` saves the new state first and only then reacts,
/// replies and wakes the DLR task, so a test that reads the reactions right
/// after the saved state can still miss the reaction; this waits for the
/// reaction itself. `finish` does the reaction, the reply and the DLR wake
/// without an await in between, so after the reaction all of them are
/// visible. For every other state it returns right after
/// [`wait_saved_state`].
async fn wait_state(fixture: &PipelineFixture, id: Uuid, state: OutboundState) {
    wait_saved_state(fixture, id, state).await;
    let expected_reaction = match state {
        OutboundState::Submitted => Reaction::ThumbsUp,
        OutboundState::Rejected | OutboundState::Expired => Reaction::ThumbsDown,
        OutboundState::Unknown => Reaction::Thinking,
        OutboundState::Pending
        | OutboundState::Submitting
        | OutboundState::Accepted
        | OutboundState::EnRoute
        | OutboundState::ReportUnknown
        | OutboundState::Delivered
        | OutboundState::Failed
        | OutboundState::NoReport => return,
    };
    let record = row(fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_message_id = i32::try_from(record.tg_message).unwrap_or(0_i32);
    let expected_chat = record.chat;
    for _ in 0..500 {
        let recorded = fixture.messenger.calls().iter().any(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat,
                    message_id,
                    reaction,
                } if *chat == expected_chat
                    && *message_id == expected_message_id
                    && *reaction == expected_reaction
            )
        });
        if recorded {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let calls = fixture.messenger.calls();
    panic!(
        "the messenger must record {expected_reaction:?} for chat {expected_chat}, \
         message_id {expected_message_id}, state {state:?}, recorded calls: {calls:?}"
    );
}

/// Waits until the row has `not_before` Some (5 s limit), then panics with
/// the row state. A test that moves the clock before the pause or deadline
/// it wants to pass is saved must wait for exactly that condition.
async fn wait_paused(fixture: &PipelineFixture, id: Uuid) -> OutboundRecord {
    for _ in 0..500 {
        if let Some(record) = row(fixture, id).await
            && record.not_before.is_some()
        {
            return record;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let last = row(fixture, id).await.map_or_else(
        || "missing".to_owned(),
        |record| format!("{:?}", record.state),
    );
    panic!("the row must be paused (not_before Some), last state: {last}");
}

/// Waits until the capture contains `needle` (5 s limit), then panics with
/// the captured text. The capture is not `Send` (it reads a thread-local
/// buffer), so the loop runs synchronously and only the sleep is awaited.
async fn wait_logged(needle: &str) -> String {
    let mut logged = String::new();
    for _ in 0..500 {
        logged = captured_text();
        if logged.contains(needle) {
            return logged;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the log must contain {needle:?}: {logged}");
}

/// Advances the fake clock by `secs` and waits until the row reaches
/// `state` (5 s limit), then panics with the last state. The outbound
/// pipeline ticks on the tokio clock but reads `self.time.now()` from the injected
/// clock, so a throttle pause only ends once the clock is advanced; the
/// clock is advanced again when the row is still not there, so a resume that
/// needs a fresh pass still fires.
async fn advance_until_state(fixture: &PipelineFixture, id: Uuid, state: OutboundState, secs: u64) {
    for _ in 0..500 {
        advance(fixture, secs);
        if let Some(record) = row(fixture, id).await
            && record.state == state
        {
            wait_state(fixture, id, state).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let last = row(fixture, id).await.map_or_else(
        || "missing".to_owned(),
        |record| format!("{:?}", record.state),
    );
    panic!("the row must reach {state:?}, last state: {last}");
}

/// A `StorePort` wrapper that counts `ListOutbound` commands and waits until
/// `n` MORE passes are done (never a sleep).
struct PassCounter {
    /// The inner store.
    inner: Arc<dyn StorePort>,
    /// The number of `ListOutbound` commands seen.
    passes: AtomicUsize,
}

impl PassCounter {
    /// Wraps `inner`.
    fn new(inner: Arc<dyn StorePort>) -> Self {
        Self {
            inner,
            passes: AtomicUsize::new(0),
        }
    }

    /// Waits until `n` MORE `ListOutbound` passes are done.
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
}

impl std::fmt::Debug for PassCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PassCounter")
    }
}

impl StorePort for PassCounter {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let passes = &self.passes;
        Box::pin(async move {
            if matches!(command, StoreCommand::ListOutbound { now: _ }) {
                let _counted = passes.fetch_add(1, Ordering::SeqCst);
            }
            inner.send(command).await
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

/// Hands out pre-connected streams one by one (todo 29): every connection
/// gets its own stream, an empty queue answers an error.
struct QueueConnector {
    /// The streams still to hand out, front first.
    streams: Mutex<VecDeque<tokio::io::DuplexStream>>,
}

impl Connector for QueueConnector {
    fn connect(
        &self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<dsgw_smpp::BoxedStream>> + Send>> {
        let stream = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        Box::pin(async move {
            let Some(taken_stream) = stream else {
                return Err(std::io::Error::other("no more connections"));
            };
            let boxed: dsgw_smpp::BoxedStream = Box::new(taken_stream);
            Ok(boxed)
        })
    }
}

/// (g) Disconnected, `advance(1799)`, 3 passes: still Pending;
/// `advance(2)`: Expired, 0 calls, one `ThumbsDown` and "Not sent: gateway
/// unavailable".
#[tokio::test(start_paused = true)]
async fn expired_row_replies_and_stops() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Disconnected);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(1).await;
    advance(&fixture, 1799);
    counting.wait_passes(3).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row stays Pending before the TTL"
    );
    advance(&fixture, 2);
    let now = fixture.time_source().now();
    let listed = fixture
        .handle
        .send(StoreCommand::ListOutbound { now })
        .await
        .unwrap_or_else(|_err| unreachable!());
    let listed_rows = match listed {
        CommandResult::OutboundRows(listed_rows) => listed_rows,
        CommandResult::IngestUpdate(_)
        | CommandResult::Transition(_)
        | CommandResult::SegmentResult
        | CommandResult::Deliver(_)
        | CommandResult::ApplyReceipt(_)
        | CommandResult::ExpirePendingDlr(_)
        | CommandResult::PendingReceipts(_)
        | CommandResult::ExpireNoReport(_)
        | CommandResult::MarkInbound(_)
        | CommandResult::RecoverDelivering(_)
        | CommandResult::ReassemblyGroup(_)
        | CommandResult::ReassemblyGroups(_)
        | CommandResult::RecordMessageIds
        | CommandResult::MapTgMessage
        | CommandResult::MapTgTopic
        | CommandResult::AckTgOutbox
        | CommandResult::CheckAndIncrement(_)
        | CommandResult::CapDay(_)
        | CommandResult::NextUdh8Ref(_)
        | CommandResult::NextUdh16Ref(_)
        | CommandResult::RecordHistoryIfOptedIn
        | CommandResult::Sweep(_)
        | CommandResult::Conversation(_)
        | CommandResult::TgOffset(_)
        | CommandResult::Lookup(_)
        | CommandResult::Outbound(_)
        | CommandResult::TgOutbox(_)
        | CommandResult::DeleteInboundBody
        | CommandResult::SubmittingRows(_)
        | CommandResult::Shutdown => Vec::new(),
    };
    let listed_record = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let listed_state = listed_rows
        .iter()
        .find(|listed_row| listed_row.id == id)
        .map_or_else(
            || "missing".to_owned(),
            |listed_row| format!("{:?}", listed_row.state),
        );
    let pending_since = listed_record.pending_since;
    let ttl = fixture.config.limits.outbound_pending_ttl.as_secs();
    assert_eq!(
        listed_state, "Pending",
        "the row is listed as Pending (now: {now}, pending_since: {pending_since}, ttl: {ttl})"
    );
    counting.wait_passes(3).await;
    wait_state(&fixture, id, OutboundState::Expired).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let calls = fixture.messenger.calls();
    let reacts = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::ThumbsDown,
                }
            )
        })
        .count();
    assert_eq!(reacts, 1, "exactly one ThumbsDown reaction");
    let replies: Vec<&MessengerCall> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry: _,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    let expired_record = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(expired_record.tg_message).unwrap_or(0_i32);
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Not sent: gateway unavailable",
        "the reply must carry the expiry notice"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// The `udh_ref` of every recorded call.
fn calls_udh(transport: &FakeTransport) -> Vec<Option<u16>> {
    transport
        .calls()
        .iter()
        .map(|call| call.sms.udh_ref)
        .collect()
}

/// (h) An Unknown row set to Pending with `IngestAction::RetryCas`: all 3
/// segments are sent again, `udh_ref` is Some and differs from the first
/// attempt.
#[tokio::test(start_paused = true)]
async fn retry_cas_resends_with_a_new_reference() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ambiguous("lost".to_owned()),
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let first_calls = transport.calls();
    assert_eq!(first_calls.len(), 1, "exactly one call before the retry");
    let first_udh = first_calls
        .first()
        .unwrap_or_else(|| unreachable!("the call"))
        .sms
        .udh_ref;
    assert!(first_udh.is_some(), "the first udh_ref is Some");
    let now = fixture.time_source().now();
    let _retried = fixture
        .handle
        .send(StoreCommand::IngestUpdate {
            offset: 0,
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: id,
                user: OWNER,
                now,
            })),
            tg_replies: Vec::new(),
        })
        .await?;
    let retried = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        retried.state,
        OutboundState::Pending,
        "the RetryCas must set the row to Pending (state: {:?})",
        retried.state
    );
    let before = transport.calls().len();
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let after = transport.calls().len();
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let messenger_calls = fixture.messenger.calls();
    let reacts = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::Thinking,
                }
            )
        })
        .count();
    let replies = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .count();
    assert_eq!(
        after,
        before.saturating_add(3),
        "the retry must submit 3 more segments (calls: {:?}, state: {:?}, message_ids: {:?}, udh: {:?}, next_segment: {:?}, accepted: {:?}, pause: {:?}, not_before: {:?}, concat_ref: {:?}, created_at: {:?}, pending_since: {:?}, final_at: {:?}, reacts: {reacts}, replies: {replies}, tg_message: {}, tg_message_hex: {:08x})",
        transport.calls(),
        stored.state,
        stored.message_ids,
        calls_udh(&transport),
        stored.next_segment,
        stored.accepted_ids,
        stored.pause_started_at,
        stored.not_before,
        stored.concat_ref,
        stored.created_at,
        stored.pending_since,
        stored.final_at,
        stored.tg_message,
        stored.tg_message
    );
    let calls = transport.calls();
    assert_eq!(calls.len(), 4, "1 call before plus 3 after");
    let second: Vec<u32> = calls.iter().skip(1).map(|call| call.sms.segment).collect();
    assert_eq!(second, vec![1_u32, 2_u32, 3_u32], "segments 1, 2, 3");
    let second_udh = calls
        .iter()
        .skip(1)
        .map(|call| call.sms.udh_ref)
        .collect::<Vec<_>>();
    assert!(
        second_udh.iter().all(Option::is_some),
        "the udh_ref is Some in every second call"
    );
    assert_eq!(
        second_udh[0], second_udh[1],
        "the second calls share one udh_ref"
    );
    assert_ne!(
        second_udh[0], first_udh,
        "the second udh_ref differs from the first attempt"
    );
    let submitted_row = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        submitted_row.state,
        OutboundState::Submitted,
        "the row must be Submitted (calls: {calls:?})"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (c) A Submitting row in the store becomes Unknown with one React Thinking
/// and one Reply with the Unknown notice and a Retry button for this id;
/// 3 passes later still exactly one Reply and no transport call.
#[tokio::test(start_paused = true)]
async fn startup_scan_finishes_submitting_as_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut record = outbound_row("hello", LINE_ID);
    record.state = OutboundState::Submitting;
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    counting.wait_passes(3).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0);
    let calls = fixture.messenger.calls();
    let reacts = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::Thinking,
                }
            )
        })
        .count();
    let replies: Vec<&MessengerCall> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(reacts, 1, "exactly one Thinking reaction");
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (l) `window = 2`, two rows with 3 segments, all scripts Deferred: wait
/// until 2 calls are in flight: two different ids, and 3 passes later still
/// exactly 2 calls; release step by step until both are Submitted: at no
/// time `in_flight()` holds one id twice, 6 calls in total, segments of each
/// message in the order 1, 2, 3.
#[tokio::test(start_paused = true)]
async fn window_two_keeps_two_rows_in_flight() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new().with_window(2_u32);
    let first = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let first_id = first.id;
    let _inserted = insert(&fixture, first).await;
    let mut second = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    second.tg_message = 23;
    let second_id = second.id;
    let _inserted_second = insert(&fixture, second).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Deferred,
        SubmitScript::Deferred,
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
        SubmitScript::Ok("d".to_owned()),
        SubmitScript::Ok("e".to_owned()),
        SubmitScript::Ok("f".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    let mut in_flight = transport.in_flight();
    for _ in 0..500 {
        in_flight = transport.in_flight();
        if in_flight.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stored_first = row(&fixture, first_id).await;
    let stored_second = row(&fixture, second_id).await;
    let window = fixture.config.gateway.window;
    let ttl = fixture.config.limits.outbound_pending_ttl.as_secs();
    let first_state = stored_first.map_or_else(
        || "missing".to_owned(),
        |record| format!("{:?}", record.state),
    );
    let second_state = stored_second.map_or_else(
        || "missing".to_owned(),
        |record| format!("{:?}", record.state),
    );
    assert_eq!(
        in_flight.len(),
        2,
        "two calls are in flight (calls: {:?}, window: {window}, ttl: {ttl}, first_id: {first_id}, second_id: {second_id}, first_state: {first_state}, second_state: {second_state})",
        transport.calls(),
    );
    assert_ne!(in_flight[0], in_flight[1], "two different ids");
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 2, "still exactly 2 calls");
    let ok = || {
        Ok(SubmitReceipt {
            message_id: String::new(),
        })
    };
    for _ in 0..6 {
        transport.release_deferred_one(&ok()).await;
        counting.wait_passes(1).await;
    }
    wait_state(&fixture, first_id, OutboundState::Submitted).await;
    wait_state(&fixture, second_id, OutboundState::Submitted).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 6, "6 calls in total");
    let first_segments: Vec<u32> = calls
        .iter()
        .filter(|call| call.sms.outbound_id == first_id)
        .map(|call| call.sms.segment)
        .collect();
    let second_segments: Vec<u32> = calls
        .iter()
        .filter(|call| call.sms.outbound_id == second_id)
        .map(|call| call.sms.segment)
        .collect();
    assert_eq!(
        first_segments,
        vec![1_u32, 2_u32, 3_u32],
        "the segments of the first message are in order 1, 2, 3"
    );
    assert_eq!(
        second_segments,
        vec![1_u32, 2_u32, 3_u32],
        "the segments of the second message are in order 1, 2, 3"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (r) `window = 1`, a second line as in `pipeline_isolation_two_lines`:
/// the first submit (line personal) is Deferred, the SMS of the line work is
/// Submitted meanwhile; a second SMS of the line personal is not submitted
/// before the release.
#[tokio::test(start_paused = true)]
async fn window_one_lines_do_not_block_each_other() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = PipelineFixture::new().with_window(1_u32);
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let work_line = "work".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    fixture.config.lines.push(Line {
        id: work_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: Some("+79997654321".to_owned()),
        imsi: None,
        routing_prefix: "".parse().unwrap_or_else(|_| unreachable!()),
        owner: second_id,
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    });
    let personal_first = outbound_row("personal first", LINE_ID);
    let personal_first_id = personal_first.id;
    let _inserted = insert(&fixture, personal_first).await;
    let mut personal_second = outbound_row("personal second", LINE_ID);
    personal_second.tg_message = 24;
    let personal_second_id = personal_second.id;
    let _inserted_personal_second = insert(&fixture, personal_second).await;
    let mut work = outbound_row("work sms", "work");
    work.tg_message = 23;
    let work_id = work.id;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Deferred,
        SubmitScript::Ok("w".to_owned()),
        SubmitScript::Ok("p".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "the first personal SMS is held");
    let _inserted_work = insert(&fixture, work).await;
    wait_state(&fixture, work_id, OutboundState::Submitted).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 2, "the work line is submitted meanwhile");
    assert_eq!(
        calls[1].sms.outbound_id, work_id,
        "the second call is the work line"
    );
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 2, "no second personal submit");
    transport
        .release_deferred_one(&Ok(SubmitReceipt {
            message_id: "p".to_owned(),
        }))
        .await;
    wait_state(&fixture, personal_first_id, OutboundState::Submitted).await;
    wait_state(&fixture, personal_second_id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 3, "the release submits it");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (c2) Two Submitting rows, one with `next_segment = Some(2)`: both become
/// Unknown with one Reply each, no transport call.
#[tokio::test(start_paused = true)]
async fn startup_scan_finishes_every_submitting_row() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut first = outbound_row("first", LINE_ID);
    first.state = OutboundState::Submitting;
    let first_id = insert(&fixture, first).await;
    let mut second = outbound_row("second", LINE_ID);
    second.state = OutboundState::Submitting;
    second.next_segment = Some(2);
    second.tg_message = 23;
    let second_id = insert(&fixture, second).await;
    let before = row(&fixture, second_id).await;
    assert!(before.is_some(), "the second row must be inserted");
    let transport = Arc::new(FakeTransport::new());
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, first_id, OutboundState::Unknown).await;
    wait_state(&fixture, second_id, OutboundState::Unknown).await;
    counting.wait_passes(3).await;
    let calls = fixture.messenger.calls();
    let replies = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .count();
    assert_eq!(replies, 2, "one Reply per row");
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// A Pending row stays Pending for 3 passes and no transport call is made.
#[tokio::test(start_paused = true)]
async fn pending_row_is_not_submitted() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("pending", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(3).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "a Pending row stays Pending"
    );
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a) One segment, Bound, script Ok("m-1"): the row becomes Submitted with
/// `message_ids` `["m-1"]`, exactly one call with segment 1 of 1 and
/// `udh_ref` None (one transmission needs no reference), one `ThumbsUp`
/// reaction and no Reply; the DLR wake fires once and 3 more passes still
/// leave exactly one call.
#[tokio::test(start_paused = true)]
async fn one_segment_is_submitted_once() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["m-1".to_owned()],
        "the message id is recorded"
    );
    let calls = transport.calls();
    assert_eq!(calls.len(), 1, "exactly one submit");
    let expected = OutboundSms {
        outbound_id: id,
        line: LINE_ID
            .parse::<LineId>()
            .unwrap_or_else(|_err| unreachable!()),
        destination: MsisdnE164::parse(DEST_NUMBER).unwrap_or_else(|_err| unreachable!()),
        text: dsgw_sms::SmsText::new("hello"),
        segment: 1_u32,
        segments_total: 1_u32,
        udh_ref: None,
    };
    let first = calls.first().unwrap_or_else(|| unreachable!("the call"));
    assert_eq!(first.sms, expected, "the submitted segment");
    let reacts = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::ThumbsUp,
                }
            )
        })
        .count();
    assert_eq!(reacts, 1, "exactly one ThumbsUp reaction");
    let replies = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .count();
    assert_eq!(replies, 0, "no Reply");
    timeout(Duration::from_secs(1), fixture.dlr_wake.notified()).await?;
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a4) A row with the line "gone": Rejected, 0 calls and one Reply
/// "Not sent: this line is not configured any more".
#[tokio::test(start_paused = true)]
async fn missing_line_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", "gone");
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Rejected).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let calls = fixture.messenger.calls();
    let replies = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .count();
    assert_eq!(replies, 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry: _,
    } = calls
        .iter()
        .find(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .unwrap_or_else(|| unreachable!("the call is a Reply"))
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    let expired_record = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(expired_record.tg_message).unwrap_or(0_i32);
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Not sent: this line is not configured any more",
        "the reply must carry the refusal notice"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Fails every `BeginSubmit` command (the (a6) injected failure).
fn begin_submit(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::BeginSubmit {
            id: _,
            reference: _,
        }
    )
}

/// Fails every `NextUdh8Ref` command (the (n2) injected failure).
fn next_udh8_ref(command: &StoreCommand) -> bool {
    matches!(command, StoreCommand::NextUdh8Ref)
}

/// Fails every `RecordMessageIds` command (the (o), (o2) injected failure).
fn record_message_ids(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::RecordMessageIds {
            id: _,
            segment: _,
            message_id: _,
        }
    )
}

/// Fails every `PendingBackoff` command (the (o3) injected failure).
fn pending_backoff(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::PendingBackoff {
            id: _,
            not_before: _,
        }
    )
}

/// Fails every `ListSubmitting` command (the (s) injected failure).
fn list_submitting(command: &StoreCommand) -> bool {
    matches!(command, StoreCommand::ListSubmitting)
}

/// Fails every `ListOutbound` command (the (t) injected failure).
fn list_outbound(command: &StoreCommand) -> bool {
    matches!(command, StoreCommand::ListOutbound { now: _ })
}

/// Fails the `Transition` to Unknown that carries the reply (the one-write
/// injected failure): the result write is the state and the reply in ONE
/// command, so a program that saves the state first and the reply later
/// never sends a command this predicate matches.
fn transition_to_unknown_with_reply(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::Transition {
            id: _,
            from: _,
            to: OutboundState::Unknown,
            reply: Some(_),
        }
    )
}

/// Fails a standalone `QueueTgOutbox` command (the one-write injected
/// failure): the one-write implementation never sends one, because the
/// reply rides inside the `Transition`.
fn queue_tg_outbox(command: &StoreCommand) -> bool {
    matches!(command, StoreCommand::QueueTgOutbox { record: _ })
}

/// Waits until every injected failure is consumed (10 s limit), then
/// panics with the number that is left.
async fn wait_failures_consumed(scripted: &ScriptedStore) {
    for _ in 0..1000 {
        if scripted.failures_left() == 0_usize {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the injected failure must be consumed, {} left",
        scripted.failures_left()
    );
}

/// Builds an outbound row whose `tg_message` is `tg_message` (the (u)
/// injected failure): the row is Pending on the base line and owner.
fn outbound_row_with_tg(text: &str, tg_message: i64) -> OutboundRecord {
    let mut record = outbound_row(text, LINE_ID);
    record.tg_message = tg_message;
    record
}

/// (t) `ListOutbound` fails twice and succeeds on the third pass: the error
/// is logged exactly once (the 60 s throttle suppresses the second), the row
/// is Submitted and exactly one call is made.
#[tokio::test(start_paused = true)]
async fn list_outbound_failure_is_logged_at_most_once_per_minute()
-> Result<(), Box<dyn std::error::Error>> {
    let capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(list_outbound);
    scripted.add_fail(list_outbound);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(2).await;
    assert_eq!(
        transport.calls().len(),
        0,
        "nothing is submitted while ListOutbound fails"
    );
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "both injected failures were really used"
    );
    let logged = captured_text();
    let error_lines = logged
        .lines()
        .filter(|line| line.contains("outbound: list outbound failed"))
        .count();
    assert_eq!(
        error_lines, 1,
        "the ListOutbound error is logged exactly once: {logged}"
    );
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    cancel.cancel();
    drop(pipeline);
    drop(capture);
    Ok(())
}

/// (u) A row whose `tg_message` does not fit an `i32` (`0x1_0000_0000`): the
/// row is Submitted with one call, but the error "the Telegram message id
/// does not fit" is logged and no reaction is made.
#[tokio::test(start_paused = true)]
async fn finish_with_an_unmappable_tg_message_logs_and_does_not_react()
-> Result<(), Box<dyn std::error::Error>> {
    let capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let record = outbound_row_with_tg("hello", 0x1_0000_0000_i64);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_saved_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let offset = i32::from_le_bytes(stored.id.as_bytes()[..4].try_into().unwrap_or([0_u8; 4]));
    assert_eq!(
        stored.tg_message,
        0x1_0000_0000_i64
            .checked_add(i64::from(offset))
            .unwrap_or(0x1_0000_0000_i64),
        "the stored row keeps the unmappable tg_message"
    );
    let logged = wait_logged("outbound: the Telegram message id does not fit").await;
    let error_lines = logged
        .lines()
        .filter(|line| line.contains("outbound: the Telegram message id does not fit"))
        .count();
    assert_eq!(error_lines, 1, "the error is logged exactly once: {logged}");
    let reacts = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
            )
        })
        .count();
    assert_eq!(
        reacts, 0,
        "no reaction is made for an unmappable tg_message"
    );
    cancel.cancel();
    drop(pipeline);
    drop(capture);
    Ok(())
}

/// Pins that a line pause ends exactly at `until`: a row throttled at
/// segment 1 (pause +10 s) is claimed and submitted again once the clock
/// reaches exactly `until` (advance 10, not 11).
#[tokio::test(start_paused = true)]
async fn claim_resumes_at_exactly_the_pause_end() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Throttled,
        SubmitScript::Ok("m-1".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        transport.calls().len(),
        1,
        "exactly one call before the pause ends"
    );
    let _paused = wait_paused(&fixture, id).await;
    advance(&fixture, 10);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 2, "exactly two calls");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Pins that a resume at the LAST segment (`next_segment == total`) sends
/// that segment instead of finishing the row as Unknown: a 2-segment message
/// throttled at segment 2 resumes at segment 2, ends Submitted with the
/// calls 1, 2, 2 and `message_ids` `["a", "b"]`.
#[tokio::test(start_paused = true)]
async fn resume_at_the_last_segment_sends_it() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(100), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Throttled,
        SubmitScript::Ok("b".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    advance_until_state(&fixture, id, OutboundState::Submitted, 11).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 3, "exactly three calls");
    let segments: Vec<u32> = calls.iter().map(|call| call.sms.segment).collect();
    assert_eq!(segments, vec![1_u32, 2_u32, 2_u32], "segments 1, 2, 2");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Submitted,
        "the row is Submitted (state: {:?})",
        stored.state
    );
    assert_eq!(
        stored.message_ids,
        vec!["a".to_owned(), "b".to_owned()],
        "the message ids are recorded"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Pins that `finish` treats a `tg_message` of exactly 0 as "does not fit":
/// the row is Submitted with one call, the error is logged and no reaction
/// is made (the `message_id == 0` arm of the condition).
#[tokio::test(start_paused = true)]
async fn finish_with_a_zero_tg_message_logs_and_does_not_react()
-> Result<(), Box<dyn std::error::Error>> {
    let capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let mut record = outbound_row("hello", LINE_ID);
    let offset = i32::from_le_bytes(record.id.as_bytes()[..4].try_into().unwrap_or([0_u8; 4]));
    record.tg_message = -i64::from(offset);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_saved_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    // The error is logged after the `Submitted` transition is committed,
    // so waiting for the state is not enough: wait for the log line.
    let logged = wait_logged("outbound: the Telegram message id does not fit").await;
    let error_lines = logged
        .lines()
        .filter(|line| line.contains("outbound: the Telegram message id does not fit"))
        .count();
    assert_eq!(error_lines, 1, "the error is logged exactly once: {logged}");
    let reacts = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
            )
        })
        .count();
    assert_eq!(reacts, 0, "no reaction is made for tg_message 0");
    cancel.cancel();
    drop(pipeline);
    drop(capture);
    Ok(())
}

/// Pins that a resume with `next_segment = 0` finishes the row as Unknown
/// with no transport call: the row is inserted as Submitting AFTER the first
/// pass (the startup scan must not finish it), so `resume_message` sees
/// `start == 0`.
#[tokio::test(start_paused = true)]
async fn resume_with_segment_zero_finishes_as_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("x".to_owned()),
        SubmitScript::Ok("y".to_owned()),
        SubmitScript::Ok("z".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(1).await;
    let mut record = outbound_row(&"\u{043F}".repeat(100), LINE_ID);
    record.state = OutboundState::Submitting;
    record.next_segment = Some(0_u16);
    record.concat_ref = Some(7_u16);
    record.accepted_ids = vec!["a".to_owned()];
    let id = insert(&fixture, record).await;
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(transport.calls().len(), 0, "no transport call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Unknown,
        "the row is Unknown (state: {:?})",
        stored.state
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Fails the `Transition` to Submitted (the (o2) injected failure).
fn transition_to_submitted(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::Transition {
            id: _,
            from: _,
            to,
            reply: _,
        } if *to == OutboundState::Submitted
    )
}

/// (n) `BeginSubmit` fails once: 0 calls after 3 passes, the row is still
/// Pending; after `advance(6)`: exactly 1 call, Submitted.
#[tokio::test(start_paused = true)]
async fn begin_submit_fails_once_then_submits() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(begin_submit);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row is still Pending after the failed BeginSubmit"
    );
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    advance(&fixture, 6);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (n2) `NextUdh8Ref` fails once with 3 segments: 0 calls after 3 passes,
/// the row is still Pending; after `advance(6)`: exactly 3 calls, all with
/// one reference, Submitted.
#[tokio::test(start_paused = true)]
async fn next_udh8_ref_fails_once_then_submits_all_segments()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(next_udh8_ref);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row is still Pending after the failed NextUdh8Ref"
    );
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    advance(&fixture, 6);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 3, "exactly three calls");
    let udh_refs = calls_udh(&transport);
    assert!(
        udh_refs.iter().all(Option::is_some),
        "the udh_ref is Some in every call"
    );
    assert!(
        udh_refs.windows(2).all(|pair| {
            assert!(pair.len() > 1);
            pair[0] == pair[1]
        }),
        "every call carries the same udh_ref"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (o) one segment, submit Ok, `RecordMessageIds` fails: the row is
/// Submitting; `advance(7200)` and 3 passes: still 1 call, still Submitting.
/// Then cancel, wait for the task, start a new pipeline over the same store:
/// Unknown, still 1 call in total.
#[tokio::test(start_paused = true)]
async fn record_message_ids_failure_leaves_the_row_submitting()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(record_message_ids);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() && scripted.failures_left() == 0_usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Submitting,
        "the row is Submitting after the failed RecordMessageIds"
    );
    advance(&fixture, 7200);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    let still_stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        still_stored.state,
        OutboundState::Submitting,
        "the row is still Submitting"
    );
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(
        transport.calls().len(),
        1,
        "still exactly one call after the restart"
    );
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// (o2) one segment, submit Ok, the `Transition` to Submitted fails: the
/// row is Submitting; `advance(7200)` and 3 passes: still 1 call, still
/// Submitting. Then cancel, wait for the task, start a new pipeline over the
/// same store: Unknown, still 1 call in total.
#[tokio::test(start_paused = true)]
async fn transition_to_submitted_failure_leaves_the_row_submitting()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(transition_to_submitted);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() && scripted.failures_left() == 0_usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Submitting,
        "the row is Submitting after the failed Transition"
    );
    advance(&fixture, 7200);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    let still_stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        still_stored.state,
        OutboundState::Submitting,
        "the row is still Submitting"
    );
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(
        transport.calls().len(),
        1,
        "still exactly one call after the restart"
    );
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// (o3) script [Throttled], `PendingBackoff` fails: still 1 call after
/// `advance(7200)`, after a restart Unknown.
#[tokio::test(start_paused = true)]
async fn pending_backoff_failure_leaves_the_row_submitting()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Throttled]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(pending_backoff);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() && scripted.failures_left() == 0_usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    advance(&fixture, 7200);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Submitting,
        "the row is still Submitting after the failed PendingBackoff"
    );
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(
        transport.calls().len(),
        1,
        "still exactly one call after the restart"
    );
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// (p2) the same, but the deferred submit is never released and
/// `gateway.shutdown_grace` is "1s": the pipeline task ends anyway (a 5 s
/// timeout around the `JoinHandle`), after a restart Unknown.
#[tokio::test(start_paused = true)]
async fn unreleased_deferred_submit_ends_the_pipeline_at_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = PipelineFixture::new();
    fixture.config.gateway.shutdown_grace = "1s".parse()?;
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Deferred,
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if transport.calls().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 2, "exactly two calls");
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(
        transport.calls().len(),
        2,
        "still exactly two calls after the restart"
    );
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// (q) two pipelines run at the same time over the same store and the same
/// transport, started when no row is Submitting; insert 5 rows with one
/// segment: every id occurs exactly once in the calls, all rows Submitted.
#[tokio::test(start_paused = true)]
async fn two_pipelines_submit_every_row_exactly_once() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut ids: Vec<Uuid> = Vec::new();
    for index in 0..5_u32 {
        let mut record = outbound_row(&format!("hello-{index}"), LINE_ID);
        record.tg_message = record
            .tg_message
            .checked_add(i64::from(index))
            .unwrap_or(record.tg_message);
        let id = insert(&fixture, record).await;
        ids.push(id);
    }
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    let first_cancel = CancellationToken::new();
    let first = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        first_cancel.clone(),
    );
    let second_cancel = CancellationToken::new();
    let second = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        second_cancel.clone(),
    );
    for id in &ids {
        wait_state(&fixture, *id, OutboundState::Submitted).await;
    }
    let calls = transport.calls();
    assert_eq!(calls.len(), 5, "exactly five calls");
    let owners: Vec<Uuid> = calls.iter().map(|call| call.sms.outbound_id).collect();
    for id in &ids {
        let count = owners.iter().filter(|owner| **owner == *id).count();
        assert_eq!(count, 1, "id {id} occurs exactly once in the calls");
    }
    first_cancel.cancel();
    second_cancel.cancel();
    timeout(Duration::from_secs(5), first).await??;
    timeout(Duration::from_secs(5), second).await??;
    Ok(())
}

/// (p) 3 segments, script [Ok("a"), Deferred]: wait for 2 calls, cancel,
/// release the deferred one with Ok("b"): the task ends, exactly 2 calls;
/// after a restart: Unknown, still 2 calls.
#[tokio::test(start_paused = true)]
async fn deferred_submit_is_released_after_cancel() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Deferred,
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if transport.calls().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 2, "exactly two calls");
    cancel.cancel();
    let receipt = Ok(SubmitReceipt {
        message_id: "b".to_owned(),
    });
    let released = transport.release_deferred_one(&receipt);
    tokio::pin!(released);
    released.await;
    timeout(Duration::from_secs(5), pipeline).await??;
    assert_eq!(transport.calls().len(), 2, "still exactly two calls");
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(
        transport.calls().len(),
        2,
        "still exactly two calls after the restart"
    );
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// (s) startup: `ListSubmitting` fails twice while a Submitting row and a
/// Pending row exist: 0 calls as long as it fails; then the first row is
/// Unknown and only the second one is submitted.
#[tokio::test(start_paused = true)]
async fn startup_scan_retries_until_list_submitting_succeeds()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut submitting = outbound_row("submitting", LINE_ID);
    submitting.state = OutboundState::Submitting;
    submitting.tg_message = submitting
        .tg_message
        .checked_add(1_i64)
        .unwrap_or(submitting.tg_message);
    let submitting_id = insert(&fixture, submitting).await;
    let pending = outbound_row("pending", LINE_ID);
    let pending_id = insert(&fixture, pending).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(list_submitting);
    scripted.add_fail(list_submitting);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if scripted.failures_left() == 0_usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls().len(), 0, "no call while the scan fails");
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "both injected failures were really used"
    );
    wait_state(&fixture, submitting_id, OutboundState::Unknown).await;
    assert_eq!(transport.calls().len(), 0, "no call for the Submitting row");
    wait_state(&fixture, pending_id, OutboundState::Submitted).await;
    assert_eq!(
        transport.calls().len(),
        1,
        "only the Pending row is submitted"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a2) A script `Ambiguous` answer: the row ends Unknown with one Reply
/// carrying the Unknown notice and a Retry button for this id;
/// `advance(3600)` and 3 passes later there is still exactly one transport
/// call.
#[tokio::test(start_paused = true)]
async fn ambiguous_answer_ends_as_unknown_with_retry() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ambiguous("lost".to_owned()),
        SubmitScript::Ok("a".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    advance(&fixture, 3600);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Pins that the result and the reply are ONE store write: the transport
/// answers Ambiguous, the row ends Unknown and at that moment `tg_outbox`
/// already has exactly one row for this chat and this message, its text is
/// the Unknown notice, its `reply_to` is the Telegram message of this row
/// and its callback data is the one of `RetryButton::for_outbound(id)`.
/// The reply row id is a fresh v7 uuid, never the outbound row id: the
/// record key identifies the reply, the row identifies the message.
///
/// A standalone `QueueTgOutbox` is injected to fail: the one-write
/// implementation never sends one (the reply rides inside the
/// `Transition`), so the failure stays unused and the reply row is there.
/// A program that saves the state first and the reply later sends the
/// state-only `Transition` (which succeeds) and then the `QueueTgOutbox`
/// (which fails): the row ends Unknown but `tg_outbox` stays empty and
/// this test fails.
#[tokio::test(start_paused = true)]
async fn result_and_reply_are_one_write() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let tg_message = row(&fixture, id).await.ok_or("the row")?.tg_message;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ambiguous("lost".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(queue_tg_outbox);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let outbox = tg_outbox_rows(&fixture).await;
    assert_eq!(outbox.len(), 1, "exactly one tg_outbox row: {outbox:?}");
    let reply = outbox.first().ok_or("the reply row")?;
    assert_eq!(reply.chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        reply.text, UNKNOWN_NOTICE,
        "the queued reply carries the Unknown notice"
    );
    assert_eq!(
        reply.reply_to,
        Some(tg_message),
        "the reply targets the Telegram message of this row"
    );
    assert_eq!(
        reply.keyboard,
        Some(RetryButton::for_outbound(id).callback_data().to_owned()),
        "the keyboard is the Retry button of this row"
    );
    assert_ne!(reply.id, id, "the reply row id is not the outbound row id");
    assert_eq!(
        reply.id.get_version(),
        Some(Version::SortRand),
        "the reply row id is a v7 uuid"
    );
    assert_eq!(
        scripted.failures_left(),
        1_usize,
        "the standalone reply command was never sent: the reply rode inside the Transition"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Pins that a failed result write leaves no reply: the `Transition` to
/// Unknown WITH the reply fails once (after the submit), the row is still
/// Submitting and `tg_outbox` is EMPTY; then a new pipeline on the same
/// store makes the state Unknown with exactly one `tg_outbox` row, and the
/// transport saw exactly one submit in the whole test.
///
/// The injected failure matches the reply-bearing `Transition`, so a
/// program that saves the state first and the reply later (a state-only
/// `Transition` plus a standalone `QueueTgOutbox`) never fails: its state
/// write succeeds, the reply command lands, and the test fails on the
/// `Submitting` and empty-outbox assertions.
#[tokio::test(start_paused = true)]
async fn a_failed_result_write_leaves_no_reply() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let tg_message = row(&fixture, id).await.ok_or("the row")?.tg_message;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ambiguous("lost".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(transition_to_unknown_with_reply);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_failures_consumed(&scripted).await;
    let stored = row(&fixture, id).await.ok_or("the row")?;
    assert_eq!(
        stored.state,
        OutboundState::Submitting,
        "the row is Submitting after the failed result write"
    );
    let outbox = tg_outbox_rows(&fixture).await;
    assert!(outbox.is_empty(), "tg_outbox is empty: {outbox:?}");
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    let restart_cancel = CancellationToken::new();
    let restart = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        restart_cancel.clone(),
    );
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let second_outbox = tg_outbox_rows(&fixture).await;
    assert_eq!(
        second_outbox.len(),
        1,
        "exactly one tg_outbox row: {second_outbox:?}"
    );
    let second_reply = second_outbox.first().ok_or("the second reply row")?;
    assert_eq!(
        second_reply.text, UNKNOWN_NOTICE,
        "the queued reply carries the Unknown notice"
    );
    assert_eq!(
        second_reply.reply_to,
        Some(tg_message),
        "the reply targets the Telegram message of this row"
    );
    assert_eq!(
        second_reply.keyboard,
        Some(RetryButton::for_outbound(id).callback_data().to_owned()),
        "the keyboard is the Retry button of this row"
    );
    assert_eq!(transport.calls().len(), 1, "exactly one submit in total");
    restart_cancel.cancel();
    drop(restart);
    Ok(())
}

/// Pins that a sent SMS has no reply row: the transport accepts, the row
/// ends Submitted and `tg_outbox` is empty.
#[tokio::test(start_paused = true)]
async fn a_sent_sms_has_no_reply_row() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let outbox = tg_outbox_rows(&fixture).await;
    assert!(outbox.is_empty(), "tg_outbox is empty: {outbox:?}");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a3) A script `Rejected(0x0b)` answer: the row ends Rejected with one
/// transport call, one `ThumbsDown` reaction and one Reply
/// "Not sent: rejected by the gateway (0x0000000b)" without a Retry button.
#[tokio::test(start_paused = true)]
async fn rejected_answer_ends_as_rejected_without_retry() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Rejected(0x0b)]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Rejected).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let calls = fixture.messenger.calls();
    let reacts = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::ThumbsDown,
                }
            )
        })
        .count();
    assert_eq!(reacts, 1, "exactly one ThumbsDown reaction");
    let replies: Vec<&MessengerCall> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Not sent: rejected by the gateway (0x0000000b)",
        "the reply must carry the rejection notice"
    );
    assert!(retry.is_none(), "the Rejected reply has no Retry button");
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a5) A destination that is not valid ("12ab"): the row ends Rejected
/// with 0 transport calls and one Reply "Not sent: the number is not valid".
#[tokio::test(start_paused = true)]
async fn invalid_destination_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut record = outbound_row("hello", LINE_ID);
    record.destination = "12ab".to_owned();
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Rejected).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry: _,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Not sent: the number is not valid",
        "the reply must carry the invalid-number notice"
    );
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 0, "still nothing is submitted");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a6) `BeginSubmit` fails once (`ScriptedStore` inside `PassCounter`):
/// 3 passes later there are 0 transport calls and the row is Pending and
/// the injected failure was used (`failures_left()` is 0); `advance(6)`
/// ends the 5 s line pause and the row becomes Submitted with exactly one
/// call.
#[tokio::test(start_paused = true)]
async fn begin_submit_failure_pauses_the_line_and_retries() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("m-1".to_owned())]);
    let scripted: Arc<ScriptedStore> = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(begin_submit);
    let dyn_scripted = Arc::clone(&scripted);
    let counting = Arc::new(PassCounter::new(dyn_scripted));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row stays Pending after the failed BeginSubmit"
    );
    assert_eq!(
        scripted.failures_left(),
        0_usize,
        "the injected failure was really used"
    );
    advance(&fixture, 6);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 1, "exactly one call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (a7) Cancel before the first pass with a Pending row and Bound: the
/// pipeline task ends (within a 5 s timeout around the `JoinHandle`), there
/// are 0 transport calls and the row is Pending.
#[tokio::test(start_paused = true)]
async fn cancel_before_the_first_pass_submits_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline).await??;
    assert_eq!(transport.calls().len(), 0, "nothing is submitted");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row stays Pending"
    );
    Ok(())
}

/// (b) 3 segments (150 x U+043F), script [Ok("a"), Ok("b"), Ambiguous]:
/// 3 calls with segments 1, 2, 3 and the same `udh_ref` (Some) in all, the
/// row ends Unknown with one Reply carrying a Retry button; `advance(3600)`
/// and 3 passes later the call count is unchanged.
#[tokio::test(start_paused = true)]
async fn three_segments_stop_at_the_ambiguous_answer() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ambiguous("lost".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 3, "exactly 3 calls");
    let udh_ref = calls
        .first()
        .unwrap_or_else(|| unreachable!("the call"))
        .sms
        .udh_ref;
    assert!(udh_ref.is_some(), "the udh_ref is Some");
    for (index, call) in calls.iter().enumerate() {
        let segment = u32::try_from(index)
            .unwrap_or(u32::MAX)
            .saturating_add(1_u32);
        assert_eq!(
            call.sms.segment, segment,
            "call {index} must carry segment {segment}"
        );
        assert_eq!(
            call.sms.segments_total, 3_u32,
            "call {index} must carry segments_total 3"
        );
        assert_eq!(
            call.sms.udh_ref, udh_ref,
            "call {index} must carry the same udh_ref"
        );
    }
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["a".to_owned(), "b".to_owned()],
        "the accepted message ids are recorded"
    );
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    advance(&fixture, 3600);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 3, "still exactly 3 calls");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (b) 3 segments (150 x U+043F), script [Ok("a"), Ambiguous]: exactly 2
/// calls; `advance(3600)` and 3 passes later still exactly 2 calls.
#[tokio::test(start_paused = true)]
async fn three_segments_stop_after_two_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ambiguous("lost".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    advance(&fixture, 3600);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 2, "exactly 2 calls");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (b2) 3 segments, all Ok: Submitted, `message_ids` `["a", "b", "c"]`, one
/// `ThumbsUp` reaction.
#[tokio::test(start_paused = true)]
async fn three_segments_all_accepted_are_submitted() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        "the message ids are recorded"
    );
    let calls = transport.calls();
    assert_eq!(calls.len(), 3, "exactly 3 calls");
    let udh_ref = calls
        .first()
        .unwrap_or_else(|| unreachable!("the call"))
        .sms
        .udh_ref;
    assert!(udh_ref.is_some(), "the udh_ref is Some");
    for (index, call) in calls.iter().enumerate() {
        let segment = u32::try_from(index)
            .unwrap_or(u32::MAX)
            .saturating_add(1_u32);
        assert_eq!(
            call.sms.segment, segment,
            "call {index} must carry segment {segment}"
        );
        assert_eq!(
            call.sms.segments_total, 3_u32,
            "call {index} must carry segments_total 3"
        );
        assert_eq!(
            call.sms.udh_ref, udh_ref,
            "call {index} must carry the same udh_ref"
        );
    }
    let reacts = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::ThumbsUp,
                }
            )
        })
        .count();
    assert_eq!(reacts, 1, "exactly one ThumbsUp reaction");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (b3) `long_message = Payload`, 150 x U+043F, script [Ok("p")]: exactly
/// 1 call with segment 1 of 1, Submitted, `message_ids` `["p"]`; 3 passes
/// later still 1 call.
#[tokio::test(start_paused = true)]
async fn payload_long_message_is_one_call() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new().with_long_message(LongMessageMode::Payload);
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ok("p".to_owned())]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["p".to_owned()],
        "the message id is recorded"
    );
    let calls = transport.calls();
    assert_eq!(calls.len(), 1, "exactly 1 call");
    let call = calls.first().unwrap_or_else(|| unreachable!("the call"));
    assert_eq!(call.sms.segment, 1_u32, "segment 1");
    assert_eq!(call.sms.segments_total, 1_u32, "segments_total 1");
    assert!(call.sms.udh_ref.is_none(), "the udh_ref is None");
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly 1 call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (e) 3 segments, script [Rejected(0x0b)]: Rejected, 1 call, one Reply
/// "Not sent: rejected by the gateway (0x0000000b)" without a Retry button.
#[tokio::test(start_paused = true)]
async fn three_segments_rejected_are_reported() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Rejected(0x0b)]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Rejected).await;
    assert_eq!(transport.calls().len(), 1, "exactly 1 call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Not sent: rejected by the gateway (0x0000000b)",
        "the reply must carry the rejection notice"
    );
    assert!(retry.is_none(), "the Rejected reply has no Retry button");
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 1, "still exactly 1 call");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (e) 3 segments, script [Ok, Rejected(0x0b)]: 2 calls, Rejected, one
/// Reply "Partially sent: 1/3 segments accepted, then rejected
/// (0x0000000b)".
#[tokio::test(start_paused = true)]
async fn three_segments_partially_sent_are_reported() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Rejected(0x0b),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Rejected).await;
    assert_eq!(transport.calls().len(), 2, "exactly 2 calls");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    // The reply is posted after the saved state: wait for it.
    let mut calls = fixture.messenger.calls();
    let mut reply_count = 0_usize;
    for _ in 0..500 {
        reply_count = calls
            .iter()
            .filter(|call| {
                matches!(
                    call,
                    MessengerCall::Reply {
                        chat: _,
                        message_id: _,
                        text: _,
                        retry: _,
                    }
                )
            })
            .count();
        if reply_count == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        calls = fixture.messenger.calls();
    }
    assert_eq!(reply_count, 1, "exactly one Reply");
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    let MessengerCall::Reply {
        chat: _,
        message_id,
        text,
        retry: _,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        "Partially sent: 1/3 segments accepted, then rejected (0x0000000b)",
        "the reply must carry the partial-rejection notice"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (d) One segment, script [Throttled, Ok("m-1")]: after the first call 3
/// passes the row is still Pending with exactly 1 call; `advance(9)` (the
/// throttle pause is 10 s) still 1 call; `advance(2)` submits it: Submitted,
/// exactly 2 calls, one `ThumbsUp`.
#[tokio::test(start_paused = true)]
async fn throttled_single_segment_backs_off_and_resumes() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Throttled,
        SubmitScript::Ok("m-1".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        transport.calls().len(),
        1,
        "exactly one call after the throttle"
    );
    let _paused = wait_paused(&fixture, id).await;
    counting.wait_passes(3).await;
    let first_stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        first_stored.state,
        OutboundState::Pending,
        "the row is Pending after the throttle (state: {:?})",
        first_stored.state
    );
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    advance(&fixture, 9);
    counting.wait_passes(3).await;
    let second_stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        second_stored.state,
        OutboundState::Pending,
        "the row is still Pending before the pause ends (state: {:?})",
        second_stored.state
    );
    assert_eq!(transport.calls().len(), 1, "still exactly one call");
    advance(&fixture, 2);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 2, "exactly two calls");
    let reacts = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: Reaction::ThumbsUp,
                }
            )
        })
        .count();
    assert_eq!(reacts, 1, "exactly one ThumbsUp reaction");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (i) 3 segments, script [Ok("a"), Throttled, Ok("b"), Ok("c")]: after the
/// pause exactly 4 calls with the segments 1, 2, 2, 3, all with the same
/// `udh_ref`, `message_ids` `["a", "b", "c"]`, Submitted; segment 1 is there
/// exactly once.
#[tokio::test(start_paused = true)]
async fn throttled_multi_segment_resumes_at_the_same_segment()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Throttled,
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    advance_until_state(&fixture, id, OutboundState::Submitted, 11).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 4, "exactly four calls");
    let segments: Vec<u32> = calls.iter().map(|call| call.sms.segment).collect();
    assert_eq!(
        segments,
        vec![1_u32, 2_u32, 2_u32, 3_u32],
        "segments 1, 2, 2, 3"
    );
    let udh_refs: Vec<Option<u16>> = calls_udh(&transport);
    assert!(
        udh_refs.iter().all(Option::is_some),
        "the udh_ref is Some in every call"
    );
    assert!(
        udh_refs.windows(2).all(|pair| {
            assert!(pair.len() > 1);
            pair[0] == pair[1]
        }),
        "every call carries the same udh_ref"
    );
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        "the message ids are recorded"
    );
    assert_eq!(
        stored.state,
        OutboundState::Submitted,
        "the row is Submitted (state: {:?})",
        stored.state
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (j) A Submitting row with `next_segment` 2, `concat_ref` 7, accepted
/// `["a"]`, `not_before` in the past, transport Bound: the startup scan makes
/// it Unknown with 0 calls and one Reply with the Retry button.
#[tokio::test(start_paused = true)]
async fn startup_scan_finishes_a_throttle_resume_row_as_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut record = outbound_row("hello", LINE_ID);
    record.state = OutboundState::Submitting;
    record.next_segment = Some(2_u16);
    record.concat_ref = Some(7_u16);
    record.accepted_ids = vec!["a".to_owned()];
    record.not_before = Some(Timestamp::now());
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    wait_state(&fixture, id, OutboundState::Unknown).await;
    assert_eq!(transport.calls().len(), 0, "no transport call");
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// (m) Script [Ok("a"), Throttled], then `set_state(Disconnected)`;
/// `advance(1801)` (the outbound TTL is 30 m): the row is Unknown with one
/// Reply carrying the Retry button, not Expired; `set_state(Bound)`,
/// `advance(60)`, 3 passes: still 2 calls.
#[tokio::test(start_paused = true)]
async fn throttle_watchdog_finishes_a_paused_row_as_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Throttled,
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if transport.calls().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        transport.calls().len(),
        2,
        "two calls before the disconnect"
    );
    let paused = wait_paused(&fixture, id).await;
    assert!(
        paused.pause_started_at.is_some(),
        "the paused row carries pause_started_at (state: {:?})",
        paused.state
    );
    transport.set_state(TransportState::Disconnected);
    advance(&fixture, 1801);
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.state,
        OutboundState::Unknown,
        "the row is Unknown, not Expired (state: {:?})",
        stored.state
    );
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    advance(&fixture, 60);
    counting.wait_passes(3).await;
    assert_eq!(transport.calls().len(), 2, "still exactly two calls");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Not bound while sending, one segment, script [`NotBound`, Ok("x")]: the row
/// is Pending again, after the pause Submitted, exactly 2 calls.
#[tokio::test(start_paused = true)]
async fn not_bound_single_segment_backs_off_and_resumes() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::NotBound,
        SubmitScript::Ok("x".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    for _ in 0..500 {
        if !transport.calls().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        transport.calls().len(),
        1,
        "exactly one call after NotBound"
    );
    let stored = wait_paused(&fixture, id).await;
    assert_eq!(
        stored.state,
        OutboundState::Pending,
        "the row is Pending after NotBound (state: {:?})",
        stored.state
    );
    advance(&fixture, 11);
    wait_state(&fixture, id, OutboundState::Submitted).await;
    assert_eq!(transport.calls().len(), 2, "exactly two calls");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Not bound while sending, 3 segments, script [Ok("a"), `NotBound`, Ok("b"),
/// Ok("c")]: the segments 1, 2, 2, 3 with one reference, Submitted.
#[tokio::test(start_paused = true)]
async fn not_bound_multi_segment_resumes_at_the_same_segment()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::NotBound,
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    advance_until_state(&fixture, id, OutboundState::Submitted, 11).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 4, "exactly four calls");
    let segments: Vec<u32> = calls.iter().map(|call| call.sms.segment).collect();
    assert_eq!(
        segments,
        vec![1_u32, 2_u32, 2_u32, 3_u32],
        "segments 1, 2, 2, 3"
    );
    let udh_refs: Vec<Option<u16>> = calls_udh(&transport);
    assert!(
        udh_refs.iter().all(Option::is_some),
        "the udh_ref is Some in every call"
    );
    assert!(
        udh_refs.windows(2).all(|pair| {
            assert!(pair.len() > 1);
            pair[0] == pair[1]
        }),
        "every call carries the same udh_ref"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// The order in one line: two rows, script [Throttled, Ok("1"), Ok("2")],
/// window 1: the calls belong to the rows first, first, second.
#[tokio::test(start_paused = true)]
async fn throttle_order_in_one_line_is_preserved() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new().with_window(1_u32);
    let first = outbound_row("first", LINE_ID);
    let first_id = first.id;
    let _first = insert(&fixture, first).await;
    let mut second = outbound_row("second", LINE_ID);
    second.tg_message = 23;
    let second_id = second.id;
    let _second = insert(&fixture, second).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Throttled,
        SubmitScript::Ok("1".to_owned()),
        SubmitScript::Ok("2".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    advance_until_state(&fixture, first_id, OutboundState::Submitted, 11).await;
    advance_until_state(&fixture, second_id, OutboundState::Submitted, 11).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 3, "exactly three calls");
    let owners: Vec<Uuid> = calls.iter().map(|call| call.sms.outbound_id).collect();
    assert_eq!(
        owners,
        vec![first_id, first_id, second_id],
        "the calls belong to the rows first, first, second"
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// A pause that is interrupted twice, script [Ok("a"), Throttled, Throttled,
/// Ok("b"), Ok("c")]: the segments 1, 2, 2, 2, 3 and `message_ids`
/// `["a", "b", "c"]`, Submitted.
#[tokio::test(start_paused = true)]
async fn throttle_paused_twice_resumes_at_the_same_segment()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row(&"\u{043F}".repeat(150), LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![
        SubmitScript::Ok("a".to_owned()),
        SubmitScript::Throttled,
        SubmitScript::Throttled,
        SubmitScript::Ok("b".to_owned()),
        SubmitScript::Ok("c".to_owned()),
    ]);
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let pipeline = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    advance_until_state(&fixture, id, OutboundState::Submitted, 22).await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 5, "exactly five calls");
    let segments: Vec<u32> = calls.iter().map(|call| call.sms.segment).collect();
    assert_eq!(
        segments,
        vec![1_u32, 2_u32, 2_u32, 2_u32, 3_u32],
        "segments 1, 2, 2, 2, 3"
    );
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        "the message ids are recorded"
    );
    assert_eq!(
        stored.state,
        OutboundState::Submitted,
        "the row is Submitted (state: {:?})",
        stored.state
    );
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// Builds one outbound run: inserts the row, runs the pipeline until the
/// state `end` (advancing the clock by `secs` per pass when `secs > 0`,
/// otherwise waiting for the state), then cancels and awaits the pipeline
/// task with a 5 s limit.
async fn finished_as(
    script: Vec<SubmitScript>,
    prepare: fn(&mut OutboundRecord),
    state: TransportState,
    end: OutboundState,
    secs: u64,
) -> Result<Uuid, Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let mut record = outbound_row("secret-body-42", LINE_ID);
    prepare(&mut record);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(state);
    if !script.is_empty() {
        transport.script(script);
    }
    let cancel = CancellationToken::new();
    let pipeline = start(
        &fixture,
        fixture.port(),
        Arc::clone(&transport),
        cancel.clone(),
    );
    if secs > 0_u64 {
        advance_until_state(&fixture, id, end, secs).await;
    } else {
        wait_state(&fixture, id, end).await;
    }
    cancel.cancel();
    timeout(Duration::from_secs(5), pipeline)
        .await
        .unwrap_or_else(|_elapsed| unreachable!("the pipeline must finish within 5 s"))?;
    Ok(id)
}

/// Pins that every terminal outcome logs exactly one `sms_submit_result`
/// audit line with the masked destination and without the full number and
/// the message text.
#[tokio::test(start_paused = true)]
async fn audit_events_cover_every_terminal_outcome() -> Result<(), Box<dyn core::error::Error>> {
    let capture = LogCapture::start();
    let runs: [(Vec<SubmitScript>, TransportState, OutboundState, u64); 6] = [
        (
            vec![SubmitScript::Ok("a".to_owned())],
            TransportState::Bound { tlvs_allowed: true },
            OutboundState::Submitted,
            0_u64,
        ),
        (
            vec![SubmitScript::Rejected(0x40_u32)],
            TransportState::Bound { tlvs_allowed: true },
            OutboundState::Rejected,
            0_u64,
        ),
        (
            vec![SubmitScript::Ambiguous("lost".to_owned())],
            TransportState::Bound { tlvs_allowed: true },
            OutboundState::Unknown,
            0_u64,
        ),
        (
            Vec::new(),
            TransportState::Bound { tlvs_allowed: true },
            OutboundState::Unknown,
            0_u64,
        ),
        (
            Vec::new(),
            TransportState::Disconnected,
            OutboundState::Expired,
            1801_u64,
        ),
        (
            vec![SubmitScript::Throttled, SubmitScript::Ok("a".to_owned())],
            TransportState::Bound { tlvs_allowed: true },
            OutboundState::Submitted,
            11_u64,
        ),
    ];
    for (script, state, end, secs) in runs {
        let prepare: fn(&mut OutboundRecord) =
            if script.is_empty() && secs == 0_u64 && end == OutboundState::Unknown {
                |record| {
                    record.state = OutboundState::Submitting;
                }
            } else {
                |_record| {}
            };
        let _id = finished_as(script, prepare, state, end, secs).await?;
    }
    let logged = captured_text();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("sms_submit_result"))
        .collect();
    assert_eq!(lines.len(), 7, "exactly seven audit lines: {logged}");
    let mut outcomes: Vec<String> = Vec::new();
    for line in &lines {
        let outcome = line
            .split("outcome=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .or_else(|| {
                line.split("outcome=")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
            })
            .unwrap_or_else(|| unreachable!("the line carries the outcome: {line}"))
            .to_owned();
        outcomes.push(outcome);
        assert!(
            line.contains(DEST_MASKED),
            "the line carries the masked destination: {line}"
        );
    }
    assert_eq!(
        outcomes,
        vec![
            "submitted".to_owned(),
            "rejected".to_owned(),
            "unknown".to_owned(),
            "unknown".to_owned(),
            "expired".to_owned(),
            "throttled".to_owned(),
            "submitted".to_owned(),
        ],
        "the outcomes in order"
    );
    assert!(
        !logged.contains(DEST_NUMBER),
        "no full phone number in the log: {logged}"
    );
    assert!(
        !logged.contains("79991234512"),
        "no digits of the phone number in the log: {logged}"
    );
    assert!(
        !logged.contains("secret-body-42"),
        "no message text in the log: {logged}"
    );
    drop(capture);
    Ok(())
}

/// A fixture whose gateway routes through a real SMPP transport:
/// `dest_plus = false`, `dest_ton = 0`, `dest_npi = 1`,
/// `long_message = Udh8` and the `91` routing prefix (todo 29).
fn wire_fixture() -> PipelineFixture {
    let mut fixture = PipelineFixture::new();
    fixture.config.gateway.dest_plus = false;
    fixture.config.gateway.dest_ton = 0;
    fixture.config.gateway.dest_npi = 1;
    fixture.config.gateway.long_message = LongMessageMode::Udh8;
    fixture.config.lines[0].routing_prefix = "91"
        .parse::<DigitString>()
        .unwrap_or_else(|_| unreachable!());
    fixture
}

/// Builds an [`SmppTransport`] over `connector` with the fixture's config
/// and short reconnect timers (todo 29).
fn smpp_transport(
    fixture: &PipelineFixture,
    connector: &Arc<dyn Connector>,
    cancel: CancellationToken,
) -> Arc<SmppTransport> {
    let mut config = SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"pw"));
    config.timers.reconnect_min = Duration::from_millis(10);
    config.timers.reconnect_max = Duration::from_millis(50);
    let handle = Session::spawn(config, connector, cancel);
    Arc::new(SmppTransport::new(
        handle,
        line_id(),
        Arc::new(fixture.config.clone()),
    ))
}

/// Every `submit_sm` the fake received, in arrival order (todo 29).
fn submits(fake: &FakeSmsc) -> Vec<SubmitSm> {
    fake.received()
        .into_iter()
        .filter_map(|pdu| {
            let command = pdu.command?;
            if let Pdu::SubmitSm(submit) = command.pdu {
                Some(submit)
            } else {
                None
            }
        })
        .collect()
}

/// Pins (todo 29): a whole 71-char UCS-2 message reaches the `FakeSmsc` as two
/// `submit_sm` PDUs — the §R4.9 addressing (`9179991234567`, ton 0, npi 1),
/// `data_coding` 8, `esm_class` 0x40, the 8-bit UDH concatenation header
/// `[5, 0, 3, R, 2, seq]` with one shared reference, the UTF-16BE text after
/// the 6-octet header (140 octets in the first segment) — and both message
/// ids are recorded on the row.
#[tokio::test(start_paused = true)]
async fn outbound_reaches_the_smsc() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = wire_fixture();
    let text = "\u{043F}".repeat(71);
    let mut record = outbound_row(&text, LINE_ID);
    record.destination = "+79991234567".to_owned();
    let id = insert(&fixture, record).await;
    let (client, server) = tokio::io::duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"m-1"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"m-2"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
        ],
    );
    let connector: Arc<dyn Connector> = Arc::new(TestConnector::new(client));
    let cancel = CancellationToken::new();
    let transport = smpp_transport(&fixture, &connector, cancel.clone());
    let task = start(&fixture, fixture.port(), transport, cancel.clone());
    wait_state(&fixture, id, OutboundState::Submitted).await;
    let stored = row(&fixture, id).await.ok_or("the row must exist")?;
    assert_eq!(
        stored.message_ids,
        vec!["m-1".to_owned(), "m-2".to_owned()],
        "the row must carry both message ids"
    );
    let received = submits(&fake);
    let (first, after_first) = received.split_first().ok_or("the first submit_sm")?;
    let (second, after_second) = after_first.split_first().ok_or("the second submit_sm")?;
    assert!(
        after_second.is_empty(),
        "exactly two submit_sm must reach the fake"
    );
    let full = encode_utf16be(&text);
    for submit in [first, second] {
        let fields = &submit.fields;
        assert_eq!(
            fields.destination_addr,
            Bytes::from_static(b"9179991234567"),
            "destination mismatch"
        );
        assert_eq!(fields.dest_addr_ton, 0_u8, "dest_addr_ton mismatch");
        assert_eq!(fields.dest_addr_npi, 1_u8, "dest_addr_npi mismatch");
        assert_eq!(fields.data_coding, 0x08_u8, "data_coding mismatch");
        assert_eq!(fields.esm_class, 0x40_u8, "esm_class mismatch");
    }
    let (first_udh, first_rest) = first.fields.short_message.split_at(6);
    let (second_udh, second_rest) = second.fields.short_message.split_at(6);
    // The first `NextUdh8Ref` on a fresh store is 1; both segments share it.
    assert_eq!(first_udh, udh8(1_u8, 2_u8, 1_u8).as_slice(), "first UDH");
    assert_eq!(second_udh, udh8(1_u8, 2_u8, 2_u8).as_slice(), "second UDH");
    assert_eq!(
        first.fields.short_message.len(),
        140,
        "the first segment carries 140 octets"
    );
    let mut joined = first_rest.to_vec();
    joined.extend_from_slice(second_rest);
    assert_eq!(joined, full, "the rests must be the UTF-16BE text");
    cancel.cancel();
    let _joined = timeout(Duration::from_secs(5), task).await?;
    Ok(())
}

/// Pins (todo 29): a connection that is lost in the middle of a message.
/// The first connection receives both `submit_sm` PDUs (the second one
/// while the fake waits for an `enquire_link`, so it is recorded and never
/// answered); after `drop(first)` the session sees the end of the stream,
/// the row ends Unknown with one Reply carrying a Retry button for this id
/// and `message_ids` `["m-1"]`; the second connection binds and waits, and
/// `advance(3600)` with 3 passes records 0 `submit_sm` there — nothing is
/// sent again.
#[tokio::test(start_paused = true)]
async fn outbound_connection_lost() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = wire_fixture();
    let text = "\u{043F}".repeat(71);
    let mut record = outbound_row(&text, LINE_ID);
    record.destination = "+79991234567".to_owned();
    let id = insert(&fixture, record).await;
    let (client1, server1) = tokio::io::duplex(64 * 1024);
    let (client2, server2) = tokio::io::duplex(64 * 1024);
    let first = FakeSmsc::spawn(
        server1,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"m-1"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::ExpectEnquireLink,
        ],
    );
    let second = FakeSmsc::spawn(
        server2,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectEnquireLink,
        ],
    );
    let mut streams = VecDeque::new();
    streams.push_back(client1);
    streams.push_back(client2);
    let connector: Arc<dyn Connector> = Arc::new(QueueConnector {
        streams: Mutex::new(streams),
    });
    let counting = Arc::new(PassCounter::new(fixture.port()));
    let shared: Arc<PassCounter> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let cancel = CancellationToken::new();
    let transport = smpp_transport(&fixture, &connector, cancel.clone());
    let task = start(&fixture, port, Arc::clone(&transport), cancel.clone());
    let two_submits = first
        .wait_for(
            |pdus| {
                pdus.iter().any(|pdu| {
                    pdu.command
                        .as_ref()
                        .is_some_and(|command| matches!(command.pdu, Pdu::SubmitSm(_)))
                }) && pdus
                    .iter()
                    .filter(|pdu| {
                        pdu.command
                            .as_ref()
                            .is_some_and(|command| matches!(command.pdu, Pdu::SubmitSm(_)))
                    })
                    .count()
                    >= 2
            },
            PIPELINE_TIMEOUT,
        )
        .await;
    assert!(two_submits, "two submit_sm must reach the first fake");
    let first_submits = submits(&first);
    assert_eq!(first_submits.len(), 2, "exactly two submit_sm on the first");
    let still_submitting = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        still_submitting.state,
        OutboundState::Submitting,
        "the row is still Submitting while the connection is lost"
    );
    drop(first);
    wait_state(&fixture, id, OutboundState::Unknown).await;
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        stored.message_ids,
        vec!["m-1".to_owned()],
        "only the answered segment is recorded"
    );
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
    let messenger_calls = fixture.messenger.calls();
    let replies: Vec<&MessengerCall> = messenger_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .collect();
    assert_eq!(replies.len(), 1, "exactly one Reply");
    let MessengerCall::Reply {
        chat,
        message_id,
        text: reply_text,
        retry,
    } = replies[0]
    else {
        unreachable!("the call is a Reply");
    };
    assert_eq!(*chat, OWNER, "the reply must reach the owner");
    assert_eq!(
        *message_id, expected_tg,
        "the reply must target the Telegram message"
    );
    assert_eq!(
        reply_text.expose_for_delivery(),
        UNKNOWN_NOTICE,
        "the reply must carry the Unknown notice"
    );
    let button = retry
        .as_ref()
        .unwrap_or_else(|| unreachable!("the Retry button"));
    assert_eq!(
        button,
        &RetryButton::for_outbound(id),
        "the Retry button must target this row"
    );
    let bound = second
        .wait_for(
            |pdus| {
                pdus.iter().any(|pdu| {
                    pdu.command.as_ref().is_some_and(|command| {
                        matches!(
                            command.pdu,
                            Pdu::BindTransceiver(_)
                                | Pdu::BindTransmitter(_)
                                | Pdu::BindReceiver(_)
                        )
                    })
                })
            },
            PIPELINE_TIMEOUT,
        )
        .await;
    assert!(bound, "the second fake must record a bind request");
    let mut state = transport.state();
    for _ in 0..500 {
        if matches!(state, TransportState::Bound { tlvs_allowed: _ }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        state = transport.state();
    }
    assert!(
        matches!(state, TransportState::Bound { tlvs_allowed: _ }),
        "the transport must be Bound, state: {state:?}"
    );
    advance(&fixture, 3600);
    counting.wait_passes(3).await;
    assert_eq!(
        submits(&second).len(),
        0,
        "no submit_sm is sent again on the second connection"
    );
    let final_row = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    assert_eq!(
        final_row.state,
        OutboundState::Unknown,
        "the row is still Unknown"
    );
    let final_replies = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
            )
        })
        .count();
    assert_eq!(final_replies, 1, "still exactly one Reply");
    cancel.cancel();
    timeout(Duration::from_secs(5), task).await??;
    Ok(())
}
