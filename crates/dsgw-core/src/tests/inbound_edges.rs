//! Rare cases of the inbound path: interleaved long SMS, rows that another
//! worker owns, a store that is down, and the states of the receipts.

use std::{
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dsgw_smpp_codec::{KnownTag, Tlv, TlvTag};
use dsgw_store::{
    Command as StoreCommand, CommandResult, InboundRecord, InboundState, ReceiptState, StoreError,
    TransitionOutcome,
};
use dsgw_telegram::Clock as _;
use jiff::Timestamp;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    LogCapture, OWNER, PipelineFixture, StoreHandle, advance, captured_text, deliver_command,
    deliver_count, deliver_event, gsm7, line_id, owner_id, send_sms, udh8, udh16, wait_rows,
};
use crate::{fakes::MessengerCall, inbound::StorePort, model::DestinationKey};

/// Any error of a test.
type BoxError = Box<dyn core::error::Error>;

/// The answer of an [`EdgeStore`] to a mark for a state; `None` asks the
/// real store.
type Answer = fn(InboundState) -> Option<Result<CommandResult, StoreError>>;

/// A store that answers some marks itself and records all of them.
#[derive(Debug)]
struct EdgeStore {
    /// The real store.
    inner: StoreHandle,
    /// The answer to a mark.
    answer: Answer,
    /// Whether `due_inbound` fails.
    due_fails: bool,
    /// The target state of every mark, in order.
    marks: Mutex<Vec<InboundState>>,
    /// The number of FINISHED `due_inbound` calls: one for each pass of
    /// the worker that is over.
    passes: AtomicUsize,
}

impl EdgeStore {
    /// A store on the one of `fixture`.
    fn new(fixture: &PipelineFixture, due_fails: bool, answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            inner: fixture.handle.clone(),
            answer,
            due_fails,
            marks: Mutex::new(Vec::new()),
            passes: AtomicUsize::new(0),
        })
    }

    /// The target states of the marks so far.
    fn marks(&self) -> Vec<InboundState> {
        self.marks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How often the store was asked to mark a row as `Delivered`.
    fn delivered_marks(&self) -> usize {
        self.marks()
            .iter()
            .filter(|state| **state == InboundState::Delivered)
            .count()
    }

    /// Waits until the worker has made three more whole passes.
    async fn wait_passes(&self) {
        let target = self.passes.load(Ordering::SeqCst).saturating_add(3);
        wait_until("the worker must go on", || {
            self.passes.load(Ordering::SeqCst) >= target
        })
        .await;
    }
}

impl StorePort for EdgeStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        Box::pin(async move {
            if let StoreCommand::MarkInbound {
                id: _,
                from: _,
                to,
                retry_at: _,
                tg_ids: _,
                delete_body: _,
            } = &command
            {
                self.marks
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(*to);
                if let Some(answer) = (self.answer)(*to) {
                    return answer;
                }
            }
            self.inner.send(command).await
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        Box::pin(async move {
            let result = if self.due_fails {
                Err(StoreError::Writer("injected".to_owned()))
            } else {
                self.inner.due_inbound(now).await
            };
            // A counter of passes counts FINISHED passes: the count goes
            // up when the pass is over, not when it starts.
            let _finished: usize = self.passes.fetch_add(1, Ordering::SeqCst);
            result
        })
    }
}

/// Waits until `done`, at most ten seconds.
async fn wait_until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

/// Two long SMS from one sender arrive interleaved: the reference keeps
/// their parts apart, with 8 and with 16 bits.
#[tokio::test(start_paused = true)]
async fn interleaved_long_sms_are_not_mixed() -> Result<(), BoxError> {
    for wide in [false, true] {
        let fixture = PipelineFixture::new();
        let (events_tx, events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let pipeline = fixture.pipeline(events_rx, cancel.clone());
        let worker = fixture.worker(cancel.clone());
        for (sequence, reference, part, text) in [
            (1_u32, 1_u8, 1_u8, "first-a "),
            (2, 2, 1, "second-a "),
            (3, 1, 2, "first-b"),
            (4, 2, 2, "second-b"),
        ] {
            let mut body = if wide {
                udh16(0x0100 | u16::from(reference), 2, part)
            } else {
                udh8(reference, 2, part)
            };
            body.extend_from_slice(&gsm7(text));
            events_tx
                .send(deliver_event(deliver_command(
                    sequence,
                    b"56982337484",
                    b"00000000000",
                    0x40,
                    0,
                    &body,
                    Vec::new(),
                )))
                .await?;
        }
        let rows = wait_rows(&fixture, |rows| {
            rows.len() == 2 && rows.iter().all(|row| row.state == InboundState::Delivered)
        })
        .await;
        assert_eq!(rows.len(), 2, "two messages, wide: {wide}");
        let texts: Vec<String> = fixture
            .messenger
            .calls()
            .iter()
            .filter_map(|call| {
                if let MessengerCall::Deliver {
                    destination: _,
                    render,
                } = call
                {
                    Some(render.text.expose_for_delivery().to_owned())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(texts.len(), 2, "two deliveries, wide: {wide}");
        for whole in ["first-a first-b", "second-a second-b"] {
            assert_eq!(
                texts.iter().filter(|text| text.contains(whole)).count(),
                1,
                "{whole:?} once, wide: {wide}, texts: {texts:?}"
            );
        }
        cancel.cancel();
        pipeline.await?;
        worker.await?;
    }
    Ok(())
}

/// A row that another worker marked first is left alone: no delivery, and
/// no retry is written over the other worker's state.
#[tokio::test(start_paused = true)]
async fn a_row_of_another_worker_is_left_alone() -> Result<(), BoxError> {
    for (paused, wanted) in [
        (false, InboundState::Delivering),
        (true, InboundState::Held),
    ] {
        let fixture = PipelineFixture::new();
        if paused {
            fixture.paused.pause(DestinationKey {
                user: owner_id(),
                line: line_id(),
                chat_id: OWNER,
            });
        }
        let store = EdgeStore::new(&fixture, false, |_to| {
            Some(Ok(CommandResult::MarkInbound(TransitionOutcome::Conflict)))
        });
        let port: Arc<EdgeStore> = Arc::clone(&store);
        let (events_tx, events_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let pipeline = fixture.pipeline(events_rx, cancel.clone());
        let worker = fixture.worker_on(port, cancel.clone());
        send_sms(&events_tx, 1, "Hello").await;
        wait_until("the row must be tried", || !store.marks().is_empty()).await;
        store.wait_passes().await;
        assert!(
            store.marks().iter().all(|state| *state == wanted),
            "only {wanted:?}: {:?}",
            store.marks()
        );
        assert_eq!(deliver_count(&fixture), 0, "no delivery");
        cancel.cancel();
        pipeline.await?;
        worker.await?;
    }
    Ok(())
}

/// A mark that the store could not save is not sent again within a second.
#[tokio::test(start_paused = true)]
async fn an_unsaved_mark_waits_a_whole_second() -> Result<(), BoxError> {
    let fixture = PipelineFixture::new();
    let store = EdgeStore::new(&fixture, false, |to| {
        (to == InboundState::Delivered).then(|| Err(StoreError::Writer("injected".to_owned())))
    });
    let port: Arc<EdgeStore> = Arc::clone(&store);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker_on(port, cancel.clone());
    send_sms(&events_tx, 1, "Hello").await;
    wait_until("the row must be delivered", || store.delivered_marks() > 0).await;
    store.wait_passes().await;
    advance(&fixture, 1);
    store.wait_passes().await;
    let before = store.delivered_marks();
    let now = fixture.clock.now();
    fixture.clock.sleep(now + Duration::from_millis(500));
    store.wait_passes().await;
    assert_eq!(store.delivered_marks(), before, "half a second later");
    fixture.clock.sleep(now + Duration::from_secs(1));
    store.wait_passes().await;
    assert_eq!(
        store.delivered_marks(),
        before.saturating_add(1),
        "a whole second later"
    );
    assert_eq!(deliver_count(&fixture), 1, "one delivery");
    cancel.cancel();
    pipeline.await?;
    worker.await?;
    Ok(())
}

/// A store that is down is logged once a minute, not on every pass.
#[tokio::test(start_paused = true)]
async fn a_store_that_is_down_is_logged_once_a_minute() -> Result<(), BoxError> {
    let _capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let store = EdgeStore::new(&fixture, true, |_to| None);
    let port: Arc<EdgeStore> = Arc::clone(&store);
    let cancel = CancellationToken::new();
    let worker = fixture.worker_on(port, cancel.clone());
    let logged = || captured_text().matches("due_inbound failed").count();
    // The limit is 60 s, so the room to it is the whole minute: the three
    // passes after the first failure must not log again.
    store.wait_passes().await;
    assert_eq!(logged(), 1, "the first failure, logged once");
    advance(&fixture, 61);
    store.wait_passes().await;
    assert_eq!(logged(), 2, "a minute later");
    cancel.cancel();
    worker.await?;
    Ok(())
}

/// A long SMS of one part is a normal SMS: no warning, while a part whose
/// sequence is beyond the total warns. The control pins the boundary: the
/// check above is the rule, not a short-circuit on `total <= 1`.
#[tokio::test(start_paused = true)]
async fn one_part_of_one_is_no_warning() -> Result<(), BoxError> {
    let _capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let mut body = udh8(1, 1, 1);
    body.extend_from_slice(&gsm7("whole"));
    events_tx
        .send(deliver_event(deliver_command(
            1,
            b"56982337484",
            b"00000000000",
            0x40,
            0,
            &body,
            Vec::new(),
        )))
        .await?;
    let rows = wait_rows(&fixture, |rows| rows.len() == 1).await;
    assert_eq!(rows.len(), 1, "one row");
    let logged = captured_text();
    assert!(!logged.contains("impossible part"), "no warning: {logged}");
    // The control: a part whose sequence is beyond the total must warn,
    // so the assertion above pins the boundary and not a check that is
    // skipped for `total <= 1`.
    let mut control = udh8(1, 1, 2);
    control.extend_from_slice(&gsm7("over"));
    events_tx
        .send(deliver_event(deliver_command(
            2,
            b"56982337484",
            b"00000000000",
            0x40,
            0,
            &control,
            Vec::new(),
        )))
        .await?;
    let control_rows = wait_rows(&fixture, |seen| seen.len() == 2).await;
    assert_eq!(control_rows.len(), 2, "two rows");
    let control_logged = captured_text();
    assert!(
        control_logged.contains("impossible part"),
        "the warning must fire: {control_logged}"
    );
    cancel.cancel();
    pipeline.await?;
    Ok(())
}

/// Every `message_state` of the standard (table 4-50) as a receipt state.
#[tokio::test(start_paused = true)]
async fn every_message_state_has_its_receipt_state() -> Result<(), BoxError> {
    let states = [
        (0_u8, ReceiptState::EnRoute),
        (1, ReceiptState::EnRoute),
        (2, ReceiptState::Delivered),
        (3, ReceiptState::Failed),
        (4, ReceiptState::Failed),
        (5, ReceiptState::Failed),
        (6, ReceiptState::Accepted),
        (7, ReceiptState::ReportUnknown),
        (8, ReceiptState::Failed),
        (9, ReceiptState::Failed),
        (10, ReceiptState::ReportUnknown),
    ];
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    for (raw, _state) in states {
        let tlv = |tag, value| Tlv::new(TlvTag::Known(tag), value);
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(raw).saturating_add(1),
                b"56982337484",
                b"00000000000",
                0x04,
                0,
                &gsm7("receipt"),
                vec![
                    tlv(
                        KnownTag::ReceiptedMessageId,
                        Bytes::from(format!("id-{raw}")),
                    ),
                    tlv(KnownTag::MessageState, Bytes::from(vec![raw])),
                ],
            )))
            .await?;
    }
    let mut receipts = Vec::new();
    for _ in 0..500 {
        receipts = fixture.pending_receipts().await;
        if receipts.len() == states.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A loop that waits for something ends with a panic when it does not
    // come: a receipt that never arrives is a timeout, not a wrong state.
    assert!(
        receipts.len() == states.len(),
        "the receipts must all arrive within the wait"
    );
    for (raw, state) in states {
        let id = format!("id-{raw}");
        let found = receipts
            .iter()
            .find(|receipt| receipt.message_id.as_deref() == Some(id.as_str()));
        assert_eq!(
            found.map(|receipt| receipt.state),
            Some(state),
            "message_state {raw}"
        );
    }
    cancel.cancel();
    pipeline.await?;
    Ok(())
}
