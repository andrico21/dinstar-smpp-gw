//! `TelegramMessenger` tests (todo 31): the messenger over `FakeBotApi`
//! with its own fake clock (the rate limiter moves the clock), the error
//! mapping, the status replies that survive a restart and the reaction
//! fallbacks (plan §R6.4-§R6.9).

use std::{
    error::Error,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use dsgw_sms::SmsText;
use dsgw_store::{
    Command as StoreCommand, CommandResult, IngestAction, IngestOutcome, NewOutboundRequest,
    OutboundRecord, OutboundState, SCHEMA_VERSION, StatusReply, StoreError, TG_OUTBOX_TABLE,
    TgOutboxRecord, open_envelope_for_test,
};
use dsgw_telegram::{
    ApiError, BotClient, Chat, Clock, CountingObserver, Message, SendMessage, TelegramError,
    Update, User,
};
use dsgw_testkit::{FakeBotApi, ScriptedResponse};
use dsgw_tls::{KxObserver, PqMode, TlsPolicy, client_config};
use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _};
use rustls::NamedGroup;
use serde::de::Error as DeError;
use serde_json::Value;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{DEST_NUMBER, LogCapture, OWNER, PipelineFixture, captured_text};
use crate::{
    inbound::StorePort,
    messenger::{Messenger as _, Reaction, RetryButton},
    model::{ChatMode, DeliverError, Destination, InboundRender},
    telegram_ui::{OutboxSender, TelegramMessenger, deliver_error},
};

/// The fixture bot token (never appears in a logged URL).
pub(super) const TOKEN: &str = "123456:TEST-TOKEN-abcdef";

/// The chat id of the tests.
const CHAT: i64 = 500;

/// The topic id of the tests.
const THREAD: i32 = 500;

/// The hang guard of every test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A fake clock with its own `Instant`: `sleep` advances `now` to the
/// deadline (no real time passes). The `BotClient` rate limiter moves this
/// clock, so the per-chat waits never block real time.
#[derive(Debug)]
pub(super) struct BotClock {
    /// The current instant.
    now: Mutex<Instant>,
}

impl BotClock {
    /// A clock at `now`.
    pub(super) fn new(now: Instant) -> Self {
        Self {
            now: Mutex::new(now),
        }
    }
}

impl Clock for BotClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sleep(&self, deadline: Instant) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
    }
}

/// A no-op key-exchange observer.
#[derive(Debug)]
struct NoopObserver;

impl KxObserver for NoopObserver {
    fn completed(&self, _endpoint: &str, _group: NamedGroup) {}
}

/// Builds a [`BotClient`] against `api_base_url` with the real TLS configs
/// and the given clock.
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
pub(super) fn build_client(
    api_base_url: &str,
    clock: &Arc<dyn Clock>,
) -> Result<BotClient, TelegramError> {
    let counting = Arc::new(CountingObserver::new(Arc::new(NoopObserver)));
    let shared: Arc<CountingObserver> = Arc::clone(&counting);
    let observer: Arc<dyn KxObserver> = shared;
    let prefer = client_config(&TlsPolicy::new(), "telegram", Arc::clone(&observer))
        .map_err(|source| TelegramError::Decode(DeError::custom(source.to_string())))?;
    let off = client_config(
        &TlsPolicy::new().with_pq_mode(PqMode::Off),
        "telegram",
        Arc::clone(&observer),
    )
    .map_err(|source| TelegramError::Decode(DeError::custom(source.to_string())))?;
    BotClient::new(
        TOKEN.to_owned(),
        api_base_url.to_owned(),
        None,
        &prefer,
        Some(&off),
        clock,
        &counting,
        None,
        Duration::from_secs(3_600_u64),
    )
}

/// Runs an outbox sender until `cancel`.
pub(super) fn run_outbox(
    sender: OutboxSender,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        sender.run(cancel).await;
    })
}

/// A test fixture: the pipeline fixture plus a `FakeBotApi` and a
/// `TelegramMessenger` over it.
pub(super) struct TgFixture {
    /// The pipeline fixture.
    pub fixture: PipelineFixture,
    /// The fake Bot API.
    pub api: FakeBotApi,
    /// The bot client.
    pub bot: Arc<BotClient>,
}

impl TgFixture {
    /// Builds the fixture.
    ///
    /// # Errors
    ///
    /// Propagates the fake spawn and client-build errors.
    pub(super) async fn new() -> Result<Self, Box<dyn Error>> {
        let fixture = PipelineFixture::new();
        let api = FakeBotApi::spawn().await?;
        let clock: Arc<dyn Clock> = Arc::new(BotClock::new(Instant::now()));
        let bot = Arc::new(build_client(&api.base_url(), &clock)?);
        Ok(Self { fixture, api, bot })
    }

    /// Builds a messenger and an outbox sender over the fixture's store.
    pub(super) fn messenger(&self) -> (TelegramMessenger, OutboxSender) {
        TelegramMessenger::new(Arc::clone(&self.bot), self.fixture.port())
    }

    /// Builds a messenger and an outbox sender over a wrapped store port.
    pub(super) fn messenger_on(
        &self,
        store: Arc<dyn StorePort>,
    ) -> (TelegramMessenger, OutboxSender) {
        TelegramMessenger::new(Arc::clone(&self.bot), store)
    }

    /// The inner store port of the fixture.
    pub(super) fn inner_port(&self) -> Arc<dyn StorePort> {
        self.fixture.port()
    }

    /// Waits until the fake recorded `count` requests (the hang guard),
    /// then panics with the recorded count.
    pub(super) async fn wait_requests(&self, count: usize) {
        let deadline = Instant::now()
            .checked_add(TEST_TIMEOUT)
            .unwrap_or_else(|| unreachable!());
        loop {
            if self.api.request_count() >= count {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the fake must record {count} requests, recorded: {}",
                self.api.request_count()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until the fake recorded a `method` request at index `>= from`
    /// (the hang guard), then panics with the recorded methods.
    pub(super) async fn wait_method_after(&self, from: usize, method: &str) {
        let deadline = Instant::now()
            .checked_add(TEST_TIMEOUT)
            .unwrap_or_else(|| unreachable!());
        loop {
            let requests = self.api.requests();
            if requests
                .iter()
                .enumerate()
                .any(|(index, request)| index >= from && request.method == method)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the fake must record a {method} request at index >= {from}, recorded: {:?}",
                requests
                    .iter()
                    .enumerate()
                    .map(|(index, request)| (index, request.method.clone()))
                    .collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Reads every `tg_outbox` row.
    pub(super) async fn tg_outbox_rows(&self) -> Vec<TgOutboxRecord> {
        let db = Arc::clone(self.fixture.handle.db());
        let keyring = Arc::clone(self.fixture.handle.keyring());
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

    /// Waits until `tg_outbox` holds `count` rows (the hang guard), then
    /// panics with the row count.
    /// Call it only while no outbox sender runs: a sender deletes the rows it has sent.
    pub(super) async fn wait_outbox_rows(&self, count: usize) -> Vec<TgOutboxRecord> {
        let deadline = Instant::now()
            .checked_add(TEST_TIMEOUT)
            .unwrap_or_else(|| unreachable!());
        loop {
            let rows = self.tg_outbox_rows().await;
            if rows.len() >= count {
                return rows;
            }
            assert!(
                Instant::now() < deadline,
                "tg_outbox must hold {count} rows, holds: {}",
                rows.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A destination for the tests.
fn destination() -> Destination {
    Destination {
        user: OWNER.to_string().parse().unwrap_or_else(|_| unreachable!()),
        line: "personal".parse().unwrap_or_else(|_| unreachable!()),
        chat_id: CHAT,
        mode: ChatMode::Forum,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    }
}

/// A render for the tests.
fn render(text: &str, topic_id: Option<i32>) -> InboundRender {
    InboundRender {
        text: SmsText::new(text),
        topic_name: "test".to_owned(),
        topic_id,
        segments_missing: None,
    }
}

/// A `StorePort` wrapper that, while it answers the SECOND `ListTgOutbox`,
/// queues one more row in the inner store and calls `outbox_wake`, then
/// returns the old list (the lost-wake test).
struct LateWakeStore {
    /// The inner store.
    inner: Arc<dyn StorePort>,
    /// The number of `ListTgOutbox` calls answered so far.
    lists: AtomicUsize,
    /// The wake of the messenger (shared with the sender).
    wake: Arc<tokio::sync::Notify>,
    /// The row queued on the second list.
    queued: Mutex<Option<TgOutboxRecord>>,
}

impl LateWakeStore {
    /// Wraps `inner` and `wake`; `queued` is the row queued on the second
    /// list.
    fn new(
        inner: Arc<dyn StorePort>,
        wake: Arc<tokio::sync::Notify>,
        queued: TgOutboxRecord,
    ) -> Self {
        Self {
            inner,
            lists: AtomicUsize::new(0),
            wake,
            queued: Mutex::new(Some(queued)),
        }
    }
}

impl std::fmt::Debug for LateWakeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LateWakeStore")
    }
}

impl StorePort for LateWakeStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let lists = &self.lists;
        let wake = &self.wake;
        let queued = &self.queued;
        Box::pin(async move {
            if matches!(command, StoreCommand::ListTgOutbox) {
                let count = lists.fetch_add(1, Ordering::SeqCst);
                if count == 1 {
                    // The second list: queue one more row and wake, then
                    // answer with the OLD list (the wake is lost without
                    // a stored permit).
                    let extra = queued.lock().unwrap_or_else(PoisonError::into_inner).take();
                    if let Some(record) = extra {
                        let _result = inner.send(StoreCommand::QueueTgOutbox { record }).await;
                        wake.notify_one();
                    }
                }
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

/// Pins that the question after a bare `/sms` opens the reply field for the
/// user who asked: it answers their message and carries `force_reply`. The
/// row is queued by the real `UpdateIngest` (not written by the test), so
/// the reply target is the `/sms` message the user sent.
#[tokio::test(start_paused = true)]
async fn the_sms_question_opens_the_reply_field() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (_messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();

    // The real ingest queues the question after a bare `/sms` of the owner
    // (message 42 in the owner's chat).
    let mut update = Update::default();
    update.update_id = 700;
    let mut message = Message::default();
    message.message_id = 42;
    let mut chat = Chat::default();
    chat.id = OWNER;
    message.chat = chat;
    let mut from = User::default();
    from.id = OWNER;
    message.from = Some(from);
    message.text = Some("/sms".to_owned());
    update.message = Some(message);
    let outcome = super::ingest::ingest(&fixture.fixture)
        .process(&update)
        .await?
        .outcome;
    assert_eq!(outcome, IngestOutcome::Done);

    let outbox = run_outbox(sender, cancel.clone());
    fixture.wait_method_after(0, "sendMessage").await;
    let requests = fixture.api.requests();
    let sent = requests
        .iter()
        .find(|request| request.method == "sendMessage")
        .ok_or("nothing was sent")?;
    assert_eq!(sent.body["text"], super::ingest::ASK_SMS);
    assert_eq!(
        sent.body["reply_markup"],
        serde_json::json!({
            "force_reply": true,
            "selective": true,
            "input_field_placeholder": "number text",
        })
    );
    assert_eq!(sent.body["reply_parameters"]["message_id"], 42);
    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that a `Transition { reply: Some(StatusReply { text, keyboard:
/// Some(callback_data) }) }` writes a row whose sendMessage carries
/// `reply_markup.inline_keyboard[0][0].text` = "Retry" and
/// `.callback_data` = exactly the stored callback data.
#[tokio::test(start_paused = true)]
async fn transition_status_reply_sends_the_retry_button() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();

    // Insert an outbound row.
    let row_id = Uuid::now_v7();
    let record = OutboundRecord {
        schema: SCHEMA_VERSION,
        id: row_id,
        line: "personal".to_owned(),
        user: OWNER,
        chat: CHAT,
        tg_message: 42,
        destination: DEST_NUMBER.to_owned(),
        text: "test".to_owned(),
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
    };
    let _insert = fixture
        .fixture
        .handle
        .send(StoreCommand::IngestUpdate {
            offset: 0,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: CHAT,
                tg_message: 42,
            })),
            tg_replies: Vec::new(),
        })
        .await;

    // The retry button of the row: the callback data is stored as-is.
    let retry = RetryButton::for_outbound(row_id);
    let callback_data = retry.callback_data().to_owned();

    // Transition with a StatusReply carrying the callback data.
    let _transition = fixture
        .fixture
        .handle
        .send(StoreCommand::Transition {
            id: row_id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitted,
            reply: Some(StatusReply {
                text: "transition reply".to_owned(),
                keyboard: Some(callback_data.clone()),
            }),
        })
        .await;

    // Wait for the outbox row.
    let rows = fixture.wait_outbox_rows(1).await;
    assert_eq!(rows.len(), 1, "must have one outbox row");
    assert_eq!(
        rows[0].text, "transition reply",
        "must have the transition reply text"
    );

    // The sender starts only now: before, it could send and delete the row
    // before the check above.
    let outbox = run_outbox(sender, cancel.clone());

    // Call reply_queued to wake the sender.
    messenger.reply_queued(CHAT, 42, SmsText::new("transition reply"), None);

    // Wait for the sendMessage.
    fixture.wait_method_after(0, "sendMessage").await;
    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 1, "must send exactly one message");
    assert_eq!(
        sends[0].body["text"], "transition reply",
        "must send the transition reply"
    );
    assert_eq!(
        sends[0].body["reply_markup"]["inline_keyboard"][0][0]["text"], "Retry",
        "must carry the Retry button"
    );
    assert_eq!(
        sends[0].body["reply_markup"]["inline_keyboard"][0][0]["callback_data"], callback_data,
        "must carry the stored callback data"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that a wake that arrives while a round is running is not lost:
/// the second `ListTgOutbox` queues one more row and wakes, then returns
/// the old list; the row is sent within 3 s (the 5 s round
/// must not be the reason).
#[tokio::test(start_paused = true)]
async fn lost_wake_during_a_round_wakes_the_next() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    // The row queued on the second list.
    let extra = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        chat: CHAT,
        thread: None,
        text: "late wake".to_owned(),
        reply_to: None,
        keyboard: None,
    };
    let wake = Arc::new(tokio::sync::Notify::new());
    let store = Arc::new(LateWakeStore::new(
        fixture.inner_port(),
        Arc::clone(&wake),
        extra,
    ));
    let port: Arc<dyn StorePort> = store;
    let (messenger, sender) = fixture.messenger_on(port);
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // The first row: the sender's first round lists and sends it.
    let first = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        chat: CHAT,
        thread: None,
        text: "first row".to_owned(),
        reply_to: None,
        keyboard: None,
    };
    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox { record: first })
        .await;
    messenger.outbox_wake();

    // The first row must be sent (the first round).
    fixture.wait_method_after(0, "sendMessage").await;

    // The second list happens in the next round: the wrapper queues the
    // extra row and wakes, then returns the old list. The wake must wake
    // the next iteration (a stored permit), not be lost.
    let started = tokio::time::Instant::now();
    let deadline = started
        .checked_add(Duration::from_secs(3))
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = fixture.api.requests();
        let sends: Vec<_> = requests
            .iter()
            .filter(|request| request.method == "sendMessage")
            .collect();
        if sends.iter().any(|request| {
            request.body["text"]
                .as_str()
                .is_some_and(|text| text == "late wake")
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the late wake must send the row within 3 s, sends: {:?}",
            sends
                .iter()
                .map(|request| request.body["text"].clone())
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that two rows with the first sendMessage answered 500: exactly
/// one request in this round, and after the next wake both texts arrive
/// in the order of the rows, each successful once.
#[tokio::test(start_paused = true)]
async fn two_rows_first_send_500_retries_in_order() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();

    // The first sendMessage answers 500 (the second and later succeed).
    fixture.api.script_sequence(
        "sendMessage",
        vec![ScriptedResponse::ServerError {
            description: "Internal Server Error".to_owned(),
        }],
    );

    // Two rows: the first one is sent first (the store sorts by id, and
    // the ids are v7: the first queued row has the smaller id). Both
    // rows are queued BEFORE the sender starts: its first round is then
    // exactly the round over these two rows, never a round over an
    // empty outbox.
    let first = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        chat: CHAT,
        thread: None,
        text: "first row".to_owned(),
        reply_to: None,
        keyboard: None,
    };
    let second = TgOutboxRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        chat: CHAT,
        thread: None,
        text: "second row".to_owned(),
        reply_to: None,
        keyboard: None,
    };
    let queue_first = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox { record: first })
        .await?;
    let queue_second = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox { record: second })
        .await?;
    assert!(matches!(queue_first, CommandResult::AckTgOutbox));
    assert!(matches!(queue_second, CommandResult::AckTgOutbox));
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // The first round: exactly one request (the first row, answered 500;
    // the round ends Failed and the second row waits). A failed row ends
    // the round, so once this request is recorded the round is over and
    // no further request can come until the next wake: the count is read
    // after the round, never during it.
    fixture.wait_method_after(0, "sendMessage").await;
    let round_requests = fixture.api.requests();
    let round_sends: Vec<_> = round_requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(
        round_sends.len(),
        1,
        "the first round must make exactly one request"
    );
    assert_eq!(
        round_sends[0].body["text"], "first row",
        "the first round must send the first row"
    );

    // The next wake: both rows arrive in the order of the rows, each
    // successful once.
    messenger.outbox_wake();
    fixture.wait_method_after(1, "sendMessage").await;
    fixture.wait_method_after(2, "sendMessage").await;
    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(
        sends
            .iter()
            .map(|request| request.body["text"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["first row", "first row", "second row"],
        "must send the rows in order, retrying the first"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (a) A text of 9000 characters -> 3 sendMessage calls, 3 ids, no
/// `parse_mode`, `is_disabled` true, `message_thread_id` 500 in all of
/// them.
#[tokio::test(start_paused = true)]
async fn deliver_splits_long_text_into_chunks() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    let text = "a".repeat(9_000);
    let delivered = messenger
        .deliver(destination(), render(&text, Some(THREAD)))
        .await;

    assert!(delivered.is_ok(), "deliver must succeed: {delivered:?}");
    let ids = delivered.unwrap_or_else(|_| unreachable!());
    assert_eq!(ids.message_ids.len(), 3, "must return 3 message ids");
    assert_eq!(ids.chat_id, CHAT, "must return the chat id");

    fixture.wait_requests(3).await;
    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 3, "must make 3 sendMessage calls");

    for request in sends {
        assert!(
            request.body.get("parse_mode").is_none(),
            "must not carry parse_mode"
        );
        assert_eq!(
            request.body["link_preview_options"]["is_disabled"], true,
            "must disable link preview"
        );
        assert_eq!(
            request.body["message_thread_id"], THREAD,
            "must carry the thread id"
        );
    }

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (b) (400 "message thread not found") -> `TopicGone`; 403 -> Permanent;
/// 500 -> Retryable.
#[tokio::test(start_paused = true)]
async fn deliver_maps_errors() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // ThreadNotFound -> TopicGone.
    fixture.api.script_response(
        "sendMessage",
        ScriptedResponse::BadRequest {
            description: "Bad Request: message thread not found".to_owned(),
        },
    );
    let thread_result = messenger
        .deliver(destination(), render("test", Some(THREAD)))
        .await;
    assert!(
        matches!(thread_result, Err(DeliverError::TopicGone)),
        "must be TopicGone: {thread_result:?}"
    );

    // 403 -> Permanent.
    fixture.api.script_response(
        "sendMessage",
        ScriptedResponse::Forbidden {
            description: "Forbidden: bot was blocked by the user".to_owned(),
        },
    );
    let forbidden_result = messenger
        .deliver(destination(), render("test", Some(THREAD)))
        .await;
    assert!(
        matches!(forbidden_result, Err(DeliverError::Permanent(_))),
        "must be Permanent: {forbidden_result:?}"
    );

    // 500 -> Retryable.
    fixture.api.script_response(
        "sendMessage",
        ScriptedResponse::ServerError {
            description: "Internal Server Error".to_owned(),
        },
    );
    let server_result = messenger
        .deliver(destination(), render("test", Some(THREAD)))
        .await;
    assert!(
        matches!(server_result, Err(DeliverError::Retryable(_))),
        "must be Retryable: {server_result:?}"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (c) `reply` with a Retry button -> the JSON has `callback_data` "r:.."
/// and `reply_parameters.message_id`; after 400 it is sent again without
/// `reply_parameters`.
#[tokio::test(start_paused = true)]
async fn reply_with_retry_button_sends_keyboard_and_reply_params() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Script the first send to fail with 400 (the reply target may be
    // deleted); the retry without reply_to then falls through to the
    // default answer.
    fixture.api.script_sequence(
        "sendMessage",
        vec![ScriptedResponse::BadRequest {
            description: "Bad Request: message to reply not found".to_owned(),
        }],
    );

    let retry = RetryButton::for_outbound(Uuid::now_v7());
    messenger.reply(CHAT, 42, SmsText::new("test reply"), Some(retry));

    // The 400 and the retry without reply_to are two sendMessage calls in
    // the same round.
    fixture.wait_method_after(0, "sendMessage").await;
    fixture.wait_method_after(1, "sendMessage").await;

    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 2, "must send once and retry once");

    let first = sends[0];
    assert!(
        first.body["reply_parameters"]["message_id"].is_i64(),
        "must carry reply_parameters.message_id"
    );
    assert!(
        first.body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            .as_str()
            .is_some_and(|data| data.starts_with("r:")),
        "must carry the retry callback_data"
    );

    let second = sends[1];
    assert!(
        second.body["reply_parameters"].is_null(),
        "the retry must not carry reply_parameters"
    );
    assert_eq!(
        second.body["reply_markup"]["inline_keyboard"][0][0]["callback_data"],
        first.body["reply_markup"]["inline_keyboard"][0][0]["callback_data"],
        "the retry must keep the same callback_data"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (d) `reply` while the server answers 500: a new messenger on the same
/// store sends it, once.
#[tokio::test(start_paused = true)]
async fn reply_survives_a_restart() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Script a 500 for the first send.
    fixture.api.script_response(
        "sendMessage",
        ScriptedResponse::ServerError {
            description: "Internal Server Error".to_owned(),
        },
    );

    messenger.reply(CHAT, 42, SmsText::new("survive"), None);
    fixture.wait_method_after(0, "sendMessage").await;

    // Cancel the first sender.
    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);

    // Build a new messenger on the same store.
    let (_messenger2, sender2) = fixture.messenger();
    let cancel2 = CancellationToken::new();
    let outbox2 = run_outbox(sender2, cancel2.clone());

    // The new sender picks up the row from the store.
    fixture.wait_requests(2).await;
    let restart_requests = fixture.api.requests();
    let restart_sends: Vec<_> = restart_requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert!(
        restart_sends.len() >= 2,
        "the new messenger must send the row"
    );

    // The second send succeeds (no script left) and carries the saved text.
    assert!(
        restart_sends[1].body["text"]
            .as_str()
            .is_some_and(|text| text.contains("survive")),
        "must send the saved text"
    );

    cancel2.cancel();
    drop(timeout(TEST_TIMEOUT, outbox2).await);
    Ok(())
}

/// (e) A `Transition` with a `StatusReply` and then `reply_queued` ->
/// exactly one sendMessage with that text; without the call of
/// `reply_queued` (the process died) a new messenger on the same store
/// sends it at its start, exactly once.
#[tokio::test(start_paused = true)]
async fn transition_status_reply_is_sent_once() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();

    // Insert an outbound row.
    let row_id = Uuid::now_v7();
    let record = OutboundRecord {
        schema: SCHEMA_VERSION,
        id: row_id,
        line: "personal".to_owned(),
        user: OWNER,
        chat: CHAT,
        tg_message: 42,
        destination: DEST_NUMBER.to_owned(),
        text: "test".to_owned(),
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
    };
    let _insert = fixture
        .fixture
        .handle
        .send(StoreCommand::IngestUpdate {
            offset: 0,
            action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                record,
                chat: CHAT,
                tg_message: 42,
            })),
            tg_replies: Vec::new(),
        })
        .await;

    // Transition with a StatusReply (saved in `tg_outbox` in one write).
    let _transition = fixture
        .fixture
        .handle
        .send(StoreCommand::Transition {
            id: row_id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitted,
            reply: Some(StatusReply {
                text: "transition reply".to_owned(),
                keyboard: None,
            }),
        })
        .await;

    // Wait for the outbox row.
    let rows = fixture.wait_outbox_rows(1).await;
    assert_eq!(rows.len(), 1, "must have one outbox row");
    assert_eq!(
        rows[0].text, "transition reply",
        "must have the transition reply text"
    );

    // The sender starts only now: before, it could send and delete the row
    // before the check above.
    let outbox = run_outbox(sender, cancel.clone());

    // Call reply_queued to wake the sender.
    messenger.reply_queued(CHAT, 42, SmsText::new("transition reply"), None);

    // Wait for the sendMessage.
    fixture.wait_method_after(0, "sendMessage").await;
    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 1, "must send exactly one message");
    assert_eq!(
        sends[0].body["text"], "transition reply",
        "must send the transition reply"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (f) `react` `ThumbsUp` answered with 400 -> one sendMessage "Sent";
/// `ThumbsDown` with 400 -> none.
#[tokio::test(start_paused = true)]
async fn react_bad_request_sends_status_reply() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Script a 400 for both setMessageReaction calls: the script is
    // one-shot per method, so a sequence covers the two reactions.
    fixture.api.script_sequence(
        "setMessageReaction",
        vec![
            ScriptedResponse::BadRequest {
                description: "Bad Request: reaction is not changed".to_owned(),
            },
            ScriptedResponse::BadRequest {
                description: "Bad Request: reaction is not changed".to_owned(),
            },
        ],
    );

    messenger.react(CHAT, 42, Reaction::ThumbsUp);
    fixture.wait_method_after(0, "sendMessage").await;

    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert!(!sends.is_empty(), "must send a status reply");
    assert_eq!(sends[0].body["text"], "Sent", "ThumbsUp must send 'Sent'");

    // ThumbsDown with 400 -> no sendMessage. Wait for the second
    // setMessageReaction (the last request the ThumbsDown job makes); the
    // 400 branch sends nothing, so the sendMessage count stays at one.
    let before = fixture.api.request_count();
    messenger.react(CHAT, 42, Reaction::ThumbsDown);
    fixture
        .wait_method_after(before, "setMessageReaction")
        .await;
    let after_requests = fixture.api.requests();
    let after_sends = after_requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .count();
    assert_eq!(after_sends, 1, "ThumbsDown with 400 must not send a reply");

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// (r) Capture the logs of all this plus one call to a closed port: the
/// bot token does not occur.
#[tokio::test(start_paused = true)]
async fn logs_never_carry_the_token() -> Result<(), Box<dyn Error>> {
    let _capture = LogCapture::start();
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // A normal deliver.
    let _deliver = messenger
        .deliver(destination(), render("test", Some(THREAD)))
        .await;

    // A call to a closed port (the token must not appear in the error).
    let closed_clock: Arc<dyn Clock> = Arc::new(BotClock::new(Instant::now()));
    let closed = build_client("http://127.0.0.1:1", &closed_clock);
    if let Ok(client) = closed {
        let request = SendMessage::new(CHAT, "closed".to_owned());
        let _closed_call = client.send_message(&request).await;
    }

    fixture.wait_requests(1).await;
    let text = captured_text();
    assert!(
        !text.contains(TOKEN),
        "the token must not occur in the logs: {text:?}"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that `deliver_error` maps every variant correctly.
#[test]
fn deliver_error_maps_every_variant() {
    let thread_not_found = TelegramError::Api {
        code: 400_u16,
        description: "message thread not found".to_owned(),
        retry_after: None,
        migrate_to_chat_id: None,
        kind: ApiError::ThreadNotFound,
    };
    assert!(matches!(
        deliver_error(&thread_not_found),
        DeliverError::TopicGone
    ));

    for kind in [
        ApiError::ChatNotFound,
        ApiError::BotBlocked,
        ApiError::Forbidden,
        ApiError::BadRequest,
    ] {
        let err = TelegramError::Api {
            code: 400_u16,
            description: "test".to_owned(),
            retry_after: None,
            migrate_to_chat_id: None,
            kind,
        };
        assert!(
            matches!(deliver_error(&err), DeliverError::Permanent(_)),
            "must be Permanent for {kind:?}"
        );
    }

    for error in [
        TelegramError::Conflict409,
        TelegramError::Timeout,
        TelegramError::Decode(
            serde_json::from_str::<Value>("{")
                .err()
                .unwrap_or_else(|| unreachable!()),
        ),
    ] {
        assert!(
            matches!(deliver_error(&error), DeliverError::Retryable(_)),
            "must be Retryable for {error:?}"
        );
    }
}

/// Pins that `ensure_topic` cuts the name to 128 characters.
#[tokio::test(start_paused = true)]
async fn ensure_topic_cuts_the_name() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    let long_name = "a".repeat(200);
    let created = messenger.ensure_topic(CHAT, long_name).await;
    assert!(created.is_ok(), "ensure_topic must succeed: {created:?}");
    let topic_id = created.unwrap_or_else(|_| unreachable!());
    assert!(topic_id.get() > 0, "must return a positive topic id");

    fixture.wait_method_after(0, "createForumTopic").await;
    let requests = fixture.api.requests();
    let topics: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "createForumTopic")
        .collect();
    assert!(!topics.is_empty(), "must create a forum topic");
    assert_eq!(
        topics[0].body["name"].as_str().unwrap_or("").len(),
        128,
        "must cut the name to 128 characters"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that `notify_paused` sends the paused notice to the chat without a
/// topic.
#[tokio::test(start_paused = true)]
async fn notify_paused_sends_the_notice() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    messenger.notify_paused(destination());
    fixture.wait_method_after(0, "sendMessage").await;

    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert!(!sends.is_empty(), "must send the paused notice");
    assert!(
        sends[0].body["text"]
            .as_str()
            .is_some_and(|text| text.contains("Delivery paused")),
        "must send the paused notice text"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that `reply_queued` only wakes the sender and never writes or
/// sends the text a second time: the row saved in `tg_outbox` is sent
/// exactly once.
#[tokio::test(start_paused = true)]
async fn reply_queued_only_wakes_the_sender() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Save a row directly in the store (as the pipeline would).
    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox {
            record: TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: CHAT,
                thread: None,
                text: "queued reply".to_owned(),
                reply_to: None,
                keyboard: None,
            },
        })
        .await;

    // Call reply_queued.
    messenger.reply_queued(CHAT, 42, SmsText::new("queued reply"), None);

    // Wait for the sendMessage.
    fixture.wait_method_after(0, "sendMessage").await;
    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 1, "must send exactly one message");
    assert_eq!(
        sends[0].body["text"], "queued reply",
        "must send the queued reply"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// A `StorePort` wrapper that counts `ListTgOutbox` calls.
struct ListCountingStore {
    /// The inner store.
    inner: Arc<dyn StorePort>,
    /// The number of `ListTgOutbox` calls answered so far.
    lists: Arc<AtomicUsize>,
}

impl ListCountingStore {
    /// Wraps `inner` and the shared counter.
    fn new(inner: Arc<dyn StorePort>, lists: Arc<AtomicUsize>) -> Self {
        Self { inner, lists }
    }
}

impl std::fmt::Debug for ListCountingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ListCountingStore")
    }
}

impl StorePort for ListCountingStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        if matches!(command, StoreCommand::ListTgOutbox) {
            let _counted = self.lists.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async move { inner.send(command).await })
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

/// Pins that `reply_queued` wakes the sender: a row queued after the
/// sender's first (empty) round is sent within 3 s, before the 5 s round
/// interval could explain it.
#[tokio::test(start_paused = true)]
async fn reply_queued_wakes_the_sender_within_three_seconds() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let lists = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(ListCountingStore::new(
        fixture.inner_port(),
        Arc::clone(&lists),
    ));
    let port: Arc<dyn StorePort> = store;
    let (messenger, sender) = fixture.messenger_on(port);
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Wait until the sender's first round has listed (an empty outbox):
    // the row queued below can then only be sent by a wake.
    let list_deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        if lists.load(Ordering::SeqCst) >= 1 {
            break;
        }
        assert!(
            Instant::now() < list_deadline,
            "the sender must list the outbox"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox {
            record: TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: CHAT,
                thread: None,
                text: "wake row".to_owned(),
                reply_to: None,
                keyboard: None,
            },
        })
        .await?;

    messenger.reply_queued(CHAT, 42, SmsText::new("wake row"), None);

    // The row must be sent within 3 s: the next scheduled round is 5 s
    // away, so only the wake can explain it.
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(3))
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = fixture.api.requests();
        if requests.iter().any(|request| {
            request.method == "sendMessage" && request.body["text"].as_str() == Some("wake row")
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "reply_queued must wake the sender within 3 s"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that a failing reaction is retried exactly 3 times
/// (`REACTION_TRIES`) and then only warns: exactly 3
/// `setMessageReaction` calls and no `sendMessage`.
#[tokio::test(start_paused = true)]
async fn reaction_fails_after_three_tries() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    fixture.api.script_sequence(
        "setMessageReaction",
        vec![
            ScriptedResponse::ServerError {
                description: "Internal Server Error".to_owned(),
            },
            ScriptedResponse::ServerError {
                description: "Internal Server Error".to_owned(),
            },
            ScriptedResponse::ServerError {
                description: "Internal Server Error".to_owned(),
            },
            ScriptedResponse::ServerError {
                description: "Internal Server Error".to_owned(),
            },
            ScriptedResponse::ServerError {
                description: "Internal Server Error".to_owned(),
            },
        ],
    );

    messenger.react(CHAT, 42, Reaction::ThumbsUp);
    fixture.wait_method_after(2, "setMessageReaction").await;

    let requests = fixture.api.requests();
    let reactions = requests
        .iter()
        .filter(|request| request.method == "setMessageReaction")
        .count();
    assert_eq!(reactions, 3, "must try the reaction exactly 3 times");
    let sends = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .count();
    assert_eq!(sends, 0, "a failed reaction must not send a message");

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that the retry without `reply_to` happens only for a
/// `BadRequest`: a row with `reply_to` answered 500 is sent once per
/// round, so the second recorded send still carries `reply_parameters`.
#[tokio::test(start_paused = true)]
async fn server_error_does_not_retry_without_reply_to() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    fixture.api.script_response(
        "sendMessage",
        ScriptedResponse::ServerError {
            description: "Internal Server Error".to_owned(),
        },
    );

    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox {
            record: TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: CHAT,
                thread: None,
                text: "retry row".to_owned(),
                reply_to: Some(42),
                keyboard: None,
            },
        })
        .await?;
    messenger.outbox_wake();

    // Two rounds, one send each: the row is never retried without
    // `reply_to`.
    fixture.wait_method_after(0, "sendMessage").await;
    messenger.outbox_wake();
    fixture.wait_method_after(1, "sendMessage").await;

    let requests = fixture.api.requests();
    let sends: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .collect();
    assert_eq!(sends.len(), 2, "one send per round");
    assert!(
        sends[1].body["reply_parameters"]["message_id"].is_i64(),
        "the second round must still send with reply_parameters"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that a second `BadRequest` acks the row: after the retry without
/// `reply_to` also fails with 400, the row leaves `tg_outbox` and no
/// third send follows.
#[tokio::test(start_paused = true)]
async fn second_bad_request_acks_the_row() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    fixture.api.script_sequence(
        "sendMessage",
        vec![
            ScriptedResponse::BadRequest {
                description: "Bad Request: message to reply not found".to_owned(),
            },
            ScriptedResponse::BadRequest {
                description: "Bad Request: message to reply not found".to_owned(),
            },
        ],
    );

    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox {
            record: TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: CHAT,
                thread: None,
                text: "double bad".to_owned(),
                reply_to: Some(42),
                keyboard: None,
            },
        })
        .await?;
    messenger.outbox_wake();

    fixture.wait_method_after(0, "sendMessage").await;
    fixture.wait_method_after(1, "sendMessage").await;

    // The row must leave the outbox; with a `&&` the row would wait and
    // a third send would follow.
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let rows = fixture.tg_outbox_rows().await;
        if rows.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the row must be acked, rows: {}",
            rows.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let requests = fixture.api.requests();
    let sends = requests
        .iter()
        .filter(|request| request.method == "sendMessage")
        .count();
    assert_eq!(sends, 2, "exactly the send and its retry");

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// Pins that a permanent error acks the row even without `reply_to`: a
/// `Forbidden` send leaves no row in `tg_outbox`.
#[tokio::test(start_paused = true)]
async fn permanent_error_acks_the_row_without_reply_to() -> Result<(), Box<dyn Error>> {
    let fixture = TgFixture::new().await?;
    let (messenger, sender) = fixture.messenger();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());

    // Every round answers 403: the row can only leave the outbox through
    // the permanent-error branch.
    fixture.api.script_sequence(
        "sendMessage",
        vec![
            ScriptedResponse::Forbidden {
                description: "Forbidden: bot was blocked by the user".to_owned(),
            },
            ScriptedResponse::Forbidden {
                description: "Forbidden: bot was blocked by the user".to_owned(),
            },
            ScriptedResponse::Forbidden {
                description: "Forbidden: bot was blocked by the user".to_owned(),
            },
            ScriptedResponse::Forbidden {
                description: "Forbidden: bot was blocked by the user".to_owned(),
            },
            ScriptedResponse::Forbidden {
                description: "Forbidden: bot was blocked by the user".to_owned(),
            },
        ],
    );

    let _queue = fixture
        .fixture
        .handle
        .send(StoreCommand::QueueTgOutbox {
            record: TgOutboxRecord {
                schema: SCHEMA_VERSION,
                id: Uuid::now_v7(),
                chat: CHAT,
                thread: None,
                text: "forbidden row".to_owned(),
                reply_to: None,
                keyboard: None,
            },
        })
        .await?;
    messenger.outbox_wake();

    fixture.wait_method_after(0, "sendMessage").await;

    // The row must leave the outbox; with a `&&` it would wait for the
    // next round forever (every round answers 403).
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let rows = fixture.tg_outbox_rows().await;
        if rows.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the row must be acked, rows: {}",
            rows.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}
