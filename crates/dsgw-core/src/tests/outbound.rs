//! Outbound pipeline tests (todo 29): the startup scan finishes Submitting
//! rows as Unknown with one owner message, and one segment is submitted only
//! after a Transitioned `BeginSubmit`.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dsgw_store::{
    Command as StoreCommand, CommandResult, IngestAction, NewOutboundRequest, OUTBOUND_TABLE,
    OutboundRecord, OutboundState, SCHEMA_VERSION, StoreError, open_envelope_for_test,
};
use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _};
use tokio::{task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{DEST_NUMBER, LINE_ID, OWNER, PipelineFixture, ScriptedStore, advance};
use crate::{
    config::{LineId, LongMessageMode},
    fakes::{FakeMessenger, FakeTransport, MessengerCall, SubmitScript},
    inbound::StorePort,
    messenger::{Reaction, RetryButton},
    model::{MsisdnE164, OutboundSms, TransportState},
    outbound::OutboundPipeline,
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
        final_at: None,
        not_before: None,
        message_ids: Vec::new(),
        concat_ref: None,
        accepted_ids: Vec::new(),
        next_segment: None,
        pause_started_at: None,
    }
}

/// Inserts one outbound row through `IngestUpdate` with `NewOutbound`; the
/// `tg_message` blind index is unique per row (derived from the row id).
async fn insert(fixture: &PipelineFixture, mut record: OutboundRecord) -> Uuid {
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
async fn row(fixture: &PipelineFixture, id: Uuid) -> Option<OutboundRecord> {
    let db = Arc::clone(fixture.handle.db());
    let keyring = Arc::clone(fixture.handle.keyring());
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Starts the outbound pipeline on `store` until `cancel`.
fn start(
    fixture: &PipelineFixture,
    store: Arc<dyn StorePort>,
    transport: Arc<FakeTransport>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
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
/// last state.
async fn wait_state(fixture: &PipelineFixture, id: Uuid, state: OutboundState) {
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

/// (c) A Submitting row in the store becomes Unknown with one React Thinking
/// and one Reply with the Unknown notice and a Retry button for this id;
/// 3 passes later still exactly one Reply and no transport call.
#[tokio::test]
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

/// (c2) Two Submitting rows, one with `next_segment = Some(2)`: both become
/// Unknown with one Reply each, no transport call.
#[tokio::test]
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
#[tokio::test]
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
/// `udh_ref` Some (the Udh8 reference), one ThumbsUp reaction and no Reply;
/// the DLR wake fires once and 3 more passes still leave exactly one call.
#[tokio::test]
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
        udh_ref: Some(1_u16),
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
#[tokio::test]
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
    let stored = row(&fixture, id)
        .await
        .unwrap_or_else(|| unreachable!("the row"));
    let expected_tg = i32::try_from(stored.tg_message).unwrap_or(0_i32);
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

/// (a2) A script `Ambiguous` answer: the row ends Unknown with one Reply
/// carrying the Unknown notice and a Retry button for this id;
/// `advance(3600)` and 3 passes later there is still exactly one transport
/// call.
#[tokio::test]
async fn ambiguous_answer_ends_as_unknown_with_retry() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = PipelineFixture::new();
    let record = outbound_row("hello", LINE_ID);
    let id = insert(&fixture, record).await;
    let transport = Arc::new(FakeTransport::new());
    transport.set_state(TransportState::Bound { tlvs_allowed: true });
    transport.script(vec![SubmitScript::Ambiguous("lost".to_owned())]);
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

/// (a3) A script `Rejected(0x0b)` answer: the row ends Rejected with one
/// transport call, one ThumbsDown reaction and one Reply
/// "Not sent: rejected by the gateway (0x0000000b)" without a Retry button.
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
/// pipeline task ends (within a 5 s timeout around the JoinHandle), there
/// are 0 transport calls and the row is Pending.
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
/// ThumbsUp reaction.
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
