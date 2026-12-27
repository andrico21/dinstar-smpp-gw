//! Bridge tests (todo 31): all real parts together, direct replies.
//!
//! Every test starts the real pipeline, the real delivery worker, the real
//! `TelegramMessenger`, the real `OutboxSender` and the real `UpdateIngest`
//! over one `FakeBotApi` and one shared messenger, exactly as the daemon
//! does. No helper is duplicated: the fixture helpers come from
//! `tests/ingest.rs` and `tests/telegram.rs`.

use std::{error::Error, sync::Arc, time::Duration};

use bytes::Bytes;
use dsgw_smpp_codec::{KnownTag, Tlv, TlvTag};
use dsgw_store::{InboundRecord, InboundState, OutboundRecord};
use dsgw_testkit::FakeBotApi;
use serde_json::{Value, json};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

use super::{
    OWNER, SECOND, deliver_command, deliver_event, gsm7,
    ingest::{ingest, rows, test_waits, wait_outbound_rows},
    line_id,
    telegram::{TgFixture, run_outbox},
    ucs2, wait_rows,
};
use crate::{
    config::{TgUserId, ValidConfig},
    messenger::Messenger,
    model::{ChatMode, Destination, TelegramUser, TransportEvent},
    telegram_ui::TelegramMessenger,
};

/// The hang guard of every real-time test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The chat id of the forum every destination uses in the forum tests.
const FORUM: i64 = -1_001_234_567_890;

/// The bridge fixture: all real parts running together over one store,
/// one messenger and one `FakeBotApi`.
struct Bridge {
    /// The Telegram fixture (store, fake API, bot client).
    tg: TgFixture,
    /// The transport event sender (the pipeline receives from it).
    events: mpsc::Sender<TransportEvent>,
    /// The cancellation token shared by every task.
    cancel: CancellationToken,
    /// The spawned tasks (pipeline, worker, outbox sender, ingester).
    tasks: Vec<JoinHandle<()>>,
}

/// Starts all real parts with ONE shared messenger, as the daemon does.
///
/// The pipeline and the worker each get a typed `Arc<dyn Messenger>` clone
/// of the one `TelegramMessenger`; the ingester gets the concrete
/// `Arc<TelegramMessenger>` (its `run_with` requires it).
fn start_parts(
    tg: &TgFixture,
) -> (
    mpsc::Sender<TransportEvent>,
    CancellationToken,
    Vec<JoinHandle<()>>,
) {
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (messenger, sender) = tg.messenger();
    let shared = Arc::new(messenger);
    let for_pipeline: Arc<dyn Messenger> = Arc::<TelegramMessenger>::clone(&shared);
    let for_worker: Arc<dyn Messenger> = Arc::<TelegramMessenger>::clone(&shared);
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    tasks.push(tg.fixture.pipeline_with(
        events_rx,
        tg.fixture.port(),
        for_pipeline,
        cancel.clone(),
    ));
    tasks.push(
        tg.fixture
            .worker_with(tg.fixture.port(), for_worker, cancel.clone()),
    );
    tasks.push(run_outbox(sender, cancel.clone()));
    let task_cancel = cancel.clone();
    let ingester = ingest(&tg.fixture);
    let bot = Arc::clone(&tg.bot);
    tasks.push(tokio::spawn(async move {
        ingester
            .run_with(
                bot,
                shared,
                Duration::from_millis(10),
                task_cancel,
                test_waits(),
            )
            .await;
    }));
    (events_tx, cancel, tasks)
}

impl Bridge {
    /// Starts the bridge: builds the fixture, applies `configure` to the
    /// config, then starts all real parts.
    ///
    /// # Errors
    ///
    /// Propagates the fixture and fake-API spawn errors.
    async fn start(configure: impl FnOnce(&mut ValidConfig)) -> Result<Self, Box<dyn Error>> {
        let mut tg = TgFixture::new().await?;
        configure(&mut tg.fixture.config);
        let (events, cancel, tasks) = start_parts(&tg);
        Ok(Self {
            tg,
            events,
            cancel,
            tasks,
        })
    }

    /// Cancels every task and joins it within [`TEST_TIMEOUT`].
    ///
    /// A task that hangs or panicked fails the test.
    ///
    /// # Errors
    ///
    /// Propagates the timeout and join errors.
    async fn stop(&mut self) -> Result<(), Box<dyn Error>> {
        self.cancel.cancel();
        for task in std::mem::take(&mut self.tasks) {
            timeout(TEST_TIMEOUT, task).await??;
        }
        Ok(())
    }

    /// Sends one SMS through the transport channel.
    ///
    /// `source` is given without `+`; the pipeline adds it.
    ///
    /// # Errors
    ///
    /// Propagates the channel-send error.
    async fn sms(&self, sequence: u32, source: &str, text: &str) -> Result<(), Box<dyn Error>> {
        let event = deliver_event(deliver_command(
            sequence,
            source.as_bytes(),
            b"79990000001",
            0,
            0,
            &gsm7(text),
            Vec::new(),
        ));
        self.events.send(event).await?;
        Ok(())
    }

    /// Waits until `count` inbound rows are stored and Delivered, then
    /// returns them.
    async fn delivered(&self, count: usize) -> Vec<InboundRecord> {
        wait_rows(&self.tg.fixture, |all| {
            all.len() == count && all.iter().all(|row| row.state == InboundState::Delivered)
        })
        .await
    }

    /// Stops every task, then starts all real parts again over the SAME
    /// store: new event channel, new cancellation token, new messenger and
    /// new tasks.
    ///
    /// # Errors
    ///
    /// Propagates the stop errors and the fake-API spawn errors.
    async fn restart(&mut self) -> Result<(), Box<dyn Error>> {
        self.stop().await?;
        let (events, cancel, tasks) = start_parts(&self.tg);
        self.events = events;
        self.cancel = cancel;
        self.tasks = tasks;
        Ok(())
    }
}

/// The `tg_ids` of the row with `source`, empty when there is none.
fn ids_of(all: &[InboundRecord], source: &str) -> Vec<i64> {
    all.iter()
        .find(|row| row.source == source)
        .map_or_else(Vec::new, |row| row.tg_ids.clone())
}

/// Builds a text update with a `reply_to_message` pointing at `reply_to`.
///
/// The message id is `5_000 + update_id` so it never collides with the
/// ids the fake Bot API hands out (starting at 1000).
fn message_update(update_id: i64, user: i64, chat: i64, reply_to: i64, text: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": 5_000_i64.checked_add(update_id).unwrap_or(update_id),
            "date": 0,
            "chat": { "id": chat, "type": "private" },
            "from": { "id": user, "is_bot": false, "first_name": "user" },
            "text": text,
            "reply_to_message": {
                "message_id": reply_to,
                "date": 0,
                "chat": { "id": chat, "type": "private" }
            }
        }
    })
}

/// Builds a topic message update: a plain message inside the forum topic
/// `thread` of [`FORUM`].
///
/// Exactly as the real Telegram does for every plain message in a topic,
/// the update carries a `reply_to_message` whose `message_id` is the topic
/// id. The message id is `5_000 + update_id` so it never collides with the
/// ids the fake Bot API hands out (starting at 1000).
fn topic_update(update_id: i64, thread: i64, text: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": 5_000_i64.checked_add(update_id).unwrap_or(update_id),
            "date": 0,
            "chat": { "id": FORUM, "type": "supergroup", "is_forum": true },
            "from": { "id": OWNER, "is_bot": false, "first_name": "user" },
            "message_thread_id": thread,
            "is_topic_message": true,
            "text": text,
            "reply_to_message": {
                "message_id": thread,
                "date": 0,
                "chat": { "id": FORUM, "type": "supergroup", "is_forum": true }
            }
        }
    })
}

/// The destinations of all outbound rows with exactly `text`.
fn destination_of(all: &[OutboundRecord], text: &str) -> Vec<String> {
    all.iter()
        .filter(|row| row.text == text)
        .map(|row| row.destination.clone())
        .collect()
}

/// The `message_thread_id` of every `sendMessage` request whose `text`
/// contains `text`.
fn thread_of(api: &FakeBotApi, text: &str) -> Vec<Option<i64>> {
    api.requests()
        .iter()
        .filter(|req| req.method == "sendMessage")
        .filter(|req| {
            req.body
                .get("text")
                .and_then(Value::as_str)
                .is_some_and(|body| body.contains(text))
        })
        .map(|req| req.body.get("message_thread_id").and_then(Value::as_i64))
        .collect()
}

/// The number of recorded requests with `method`.
fn method_count(api: &FakeBotApi, method: &str) -> usize {
    api.requests()
        .iter()
        .filter(|req| req.method == method)
        .count()
}

/// Sets every user's allowed destination prefixes to `+7` and `+56`.
fn direct(config: &mut ValidConfig) {
    for user in &mut config.users {
        user.allowed_destination_prefixes = vec!["+7".to_owned(), "+56".to_owned()];
    }
}

/// Pins that two SMS from different numbers are delivered to their own
/// numbers, and that replies to each reach the right destination.
#[tokio::test]
async fn bridge_direct_replies_reach_their_numbers() -> Result<(), Box<dyn Error>> {
    let mut bridge = Bridge::start(direct).await?;
    bridge.sms(1, "56982337484", "first sms").await?;
    bridge.sms(2, "56911111111", "second sms").await?;
    let delivered = bridge.delivered(2).await;

    let first_ids = ids_of(&delivered, "+56982337484");
    let second_ids = ids_of(&delivered, "+56911111111");
    assert_eq!(first_ids.len(), 1, "first sms has one id");
    assert_eq!(second_ids.len(), 1, "second sms has one id");
    assert_ne!(first_ids[0], second_ids[0], "the two ids differ");

    let second_id = second_ids[0];
    let first_id = first_ids[0];
    // Push the SECOND sms reply first, then the FIRST sms reply.
    bridge
        .tg
        .api
        .push_sticky_update(message_update(501, OWNER, OWNER, second_id, "answer two"));
    bridge
        .tg
        .api
        .push_sticky_update(message_update(502, OWNER, OWNER, first_id, "answer one"));

    wait_outbound_rows(&bridge.tg.fixture, 2).await;
    let outbound = rows(&bridge.tg.fixture).await?;
    assert_eq!(outbound.len(), 2, "exactly 2 outbound rows");
    assert_eq!(
        destination_of(&outbound, "answer one"),
        vec!["+56982337484".to_owned()]
    );
    assert_eq!(
        destination_of(&outbound, "answer two"),
        vec!["+56911111111".to_owned()]
    );

    bridge.stop().await?;
    Ok(())
}

/// Pins that a reply by a user whose destination is a different chat is
/// denied with `ChatNotDestination`, the denial reaches the replying user's
/// own chat, and no outbound row is created.
#[tokio::test]
async fn bridge_reply_by_a_user_without_this_chat_is_denied() -> Result<(), Box<dyn Error>> {
    let second_user = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let mut bridge = Bridge::start(|config| {
        direct(config);
        config.users.push(TelegramUser {
            id: second_user,
            name: "second".to_owned(),
            lines: vec![line_id()],
            may_select_line: false,
            allowed_destination_prefixes: vec!["+7".to_owned(), "+56".to_owned()],
            per_minute: 5,
            per_day: 50,
        });
        config.destinations.push(Destination {
            user: second_user,
            line: line_id(),
            chat_id: SECOND,
            mode: ChatMode::Direct,
            default_for_chat: true,
            allow_shared_chat: false,
            allowed_extra_member_ids: Vec::new(),
        });
    })
    .await?;

    bridge.sms(1, "56982337484", "first sms").await?;
    let delivered = bridge.delivered(1).await;
    let first_ids = ids_of(&delivered, "+56982337484");
    assert_eq!(first_ids.len(), 1, "first sms has one id");
    let first_id = first_ids[0];

    // SECOND replies in the chat OWNER to the first sms's message id.
    bridge
        .tg
        .api
        .push_sticky_update(message_update(501, SECOND, OWNER, first_id, "not mine"));

    // The real OutboxSender deletes its row after sending, so wait on the
    // recorded requests, not on tg_outbox.
    let found = bridge
        .tg
        .api
        .wait_for(
            |requests| {
                requests.iter().any(|req| {
                    req.method == "sendMessage"
                        && req.body.get("text").and_then(|text| text.as_str())
                            == Some("This chat is not bound to you")
                })
            },
            TEST_TIMEOUT,
        )
        .await;
    assert!(found, "the denial sendMessage was sent");

    let requests = bridge.tg.api.requests();
    let denial = requests
        .iter()
        .find(|req| {
            req.method == "sendMessage"
                && req.body.get("text").and_then(|text| text.as_str())
                    == Some("This chat is not bound to you")
        })
        .ok_or("the denial request is missing")?;
    assert_eq!(
        denial.body.get("chat_id").and_then(Value::as_i64),
        Some(OWNER),
        "the denial goes to OWNER's chat"
    );

    let outbound = rows(&bridge.tg.fixture).await?;
    assert!(outbound.is_empty(), "no outbound row");

    bridge.stop().await?;
    Ok(())
}

/// Pins that forum topics are created once per number, that topic replies
/// find their number, and that the topics survive a restart: the third sms
/// reuses the first number's topic instead of creating a new one.
#[tokio::test]
async fn bridge_forum_topics_survive_a_restart() -> Result<(), Box<dyn Error>> {
    let mut bridge = Bridge::start(|config| {
        direct(config);
        for destination in &mut config.destinations {
            destination.mode = ChatMode::Forum;
            destination.chat_id = FORUM;
        }
    })
    .await?;
    bridge.sms(1, "56982337484", "first sms").await?;
    bridge.sms(2, "56911111111", "second sms").await?;
    let delivered = bridge.delivered(2).await;
    assert_eq!(delivered.len(), 2, "both sms are delivered");

    assert_eq!(
        method_count(&bridge.tg.api, "createForumTopic"),
        2,
        "one topic per number"
    );
    let first_threads = thread_of(&bridge.tg.api, "first sms");
    let second_threads = thread_of(&bridge.tg.api, "second sms");
    assert_eq!(first_threads.len(), 1, "first sms has one sendMessage");
    assert_eq!(second_threads.len(), 1, "second sms has one sendMessage");
    let first_thread = first_threads[0].ok_or("first sms has a thread")?;
    let second_thread = second_threads[0].ok_or("second sms has a thread")?;
    assert_ne!(first_thread, second_thread, "the two topics differ");

    // Push the SECOND topic reply first, then the FIRST topic reply.
    bridge
        .tg
        .api
        .push_sticky_update(topic_update(601, second_thread, "topic two"));
    bridge
        .tg
        .api
        .push_sticky_update(topic_update(602, first_thread, "topic one"));

    wait_outbound_rows(&bridge.tg.fixture, 2).await;
    let outbound = rows(&bridge.tg.fixture).await?;
    assert_eq!(outbound.len(), 2, "exactly 2 outbound rows");
    assert_eq!(
        destination_of(&outbound, "topic one"),
        vec!["+56982337484".to_owned()]
    );
    assert_eq!(
        destination_of(&outbound, "topic two"),
        vec!["+56911111111".to_owned()]
    );

    bridge.restart().await?;
    bridge.sms(3, "56982337484", "third sms").await?;
    let delivered_after = bridge.delivered(3).await;
    assert_eq!(delivered_after.len(), 3, "all three sms are delivered");

    assert_eq!(
        method_count(&bridge.tg.api, "createForumTopic"),
        2,
        "no new topic after the restart"
    );
    assert_eq!(
        thread_of(&bridge.tg.api, "third sms"),
        vec![Some(first_thread)],
        "the third sms reuses the first number's topic"
    );
    assert_eq!(
        thread_of(&bridge.tg.api, "first sms").len(),
        1,
        "nothing is delivered twice after the restart"
    );
    let outbound_after = rows(&bridge.tg.fixture).await?;
    assert_eq!(outbound_after.len(), 2, "still exactly 2 outbound rows");

    bridge.stop().await?;
    Ok(())
}

/// Pins that a long SMS is split into chunks, every chunk gets its own
/// Telegram message id stored on the row, and a reply to the second chunk
/// finds the sender's number.
#[tokio::test]
async fn bridge_reply_to_the_second_chunk_finds_the_number() -> Result<(), Box<dyn Error>> {
    let mut bridge = Bridge::start(direct).await?;
    let text = "x".repeat(9_000);
    let event = deliver_event(deliver_command(
        1,
        b"56982337484",
        b"79990000001",
        0,
        8,
        &[],
        vec![Tlv::new(
            TlvTag::Known(KnownTag::MessagePayload),
            Bytes::from(ucs2(&text)),
        )],
    ));
    bridge.events.send(event).await?;
    let delivered = bridge.delivered(1).await;

    let ids = ids_of(&delivered, "+56982337484");
    assert_eq!(ids.len(), 3, "the row has exactly three chunk ids");

    let requests = bridge.tg.api.requests();
    let chunk_texts: Vec<&str> = requests
        .iter()
        .filter(|req| req.method == "sendMessage")
        .filter_map(|req| req.body.get("text").and_then(Value::as_str))
        .collect();
    assert_eq!(chunk_texts.len(), 3, "three sendMessage requests");
    let x_count: usize = chunk_texts
        .iter()
        .map(|chunk| chunk.matches('x').count())
        .sum();
    assert!(x_count >= 9_000, "the chunks carry at least 9_000 'x'");

    // Reply to the SECOND chunk: it must find the sender's number.
    bridge
        .tg
        .api
        .push_sticky_update(message_update(701, OWNER, OWNER, ids[1], "answer long"));

    wait_outbound_rows(&bridge.tg.fixture, 1).await;
    let outbound = rows(&bridge.tg.fixture).await?;
    assert_eq!(outbound.len(), 1, "exactly one outbound row");
    assert_eq!(
        destination_of(&outbound, "answer long"),
        vec!["+56982337484".to_owned()]
    );

    bridge.stop().await?;
    Ok(())
}
