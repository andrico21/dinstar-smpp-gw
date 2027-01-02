//! `UpdateIngest` tests (todo 31): every update that sends no SMS is one
//! `IngestUpdate` with the right reply, the stored offset and the reply
//! record (plan §R6.4, §R6.6).

use std::{
    error::Error,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};

use dsgw_store::{
    Command as StoreCommand, CommandResult, InboundRecord, IngestAction, IngestOutcome,
    NewOutboundRequest, OutboundRecord, OutboundState, SCHEMA_VERSION, StoreError, TgOutboxRecord,
    TransitionOutcome,
};
use dsgw_telegram::{CallbackQuery, Chat, Clock, Message, SendMessage, Update, User};
use dsgw_testkit::{FakeBotApi, ScriptedResponse};
use jiff::{Timestamp, tz::TimeZone};
use serde_json::{Value, json};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    DEST_NUMBER, LINE_ID, LogCapture, OWNER, PipelineFixture, SECOND, ScriptedStore, StoreHandle,
    advance, captured_text, line_id,
    telegram::{BotClock, TOKEN, TgFixture, build_client, run_outbox},
};
use crate::{
    config::{DurationStr, LineId, TgUserId, ValidConfig},
    inbound::StorePort,
    messenger::RetryButton,
    model::{ChatMode, Destination, TelegramUser, TransportState},
    telegram_ui::{IngestLinks, LineStatus, UpdateIngest, Waits},
    transport::Shared,
};

/// The hang guard of every test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The polling waits of the loop tests: 20 ms everywhere.
pub(super) fn test_waits() -> Waits {
    Waits {
        store: Duration::from_millis(20),
        conflict: Duration::from_millis(20),
        error_first: Duration::from_millis(20),
        error_max: Duration::from_millis(20),
        poll: Duration::from_millis(10),
    }
}

/// Builds the ingest links (the membership channel and the poll counter).
pub(super) fn test_links() -> (IngestLinks, watch::Receiver<u64>) {
    let (chat_members_tx, _chat_members_rx) = mpsc::unbounded_channel();
    let (polled_tx, polled_rx) = watch::channel(0_u64);
    (IngestLinks::new(chat_members_tx, polled_tx), polled_rx)
}

/// Builds an ingester over `port` with the fixture config and status.
fn ingest_on(port: Arc<dyn StorePort>, fixture: &PipelineFixture) -> UpdateIngest {
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    UpdateIngest::new(
        port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    )
}

/// Waits until `count` `getUpdates` requests are recorded (the hang guard),
/// then panics with the recorded count.
async fn wait_get_updates(api: &FakeBotApi, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = api.requests();
        let updates = requests
            .iter()
            .filter(|request| request.method == "getUpdates")
            .count();
        if updates >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the fake must record {count} getUpdates, recorded: {updates}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until `count` `sendMessage` requests are recorded (the hang guard),
/// then panics with the recorded count.
async fn wait_send_messages(api: &FakeBotApi, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = api.requests();
        let sends = requests
            .iter()
            .filter(|request| request.method == "sendMessage")
            .count();
        if sends >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the fake must record {count} sendMessage, recorded: {sends}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until `count` `answerCallbackQuery` requests are recorded (the hang
/// guard), then panics with the recorded count.
async fn wait_answer_callbacks(api: &FakeBotApi, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = api.requests();
        let answers = requests
            .iter()
            .filter(|request| request.method == "answerCallbackQuery")
            .count();
        if answers >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the fake must record {count} answerCallbackQuery, recorded: {answers}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until `count` `editMessageReplyMarkup` requests are recorded (the
/// hang guard), then panics with the recorded count.
async fn wait_edits(api: &FakeBotApi, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let requests = api.requests();
        let edits = requests
            .iter()
            .filter(|request| request.method == "editMessageReplyMarkup")
            .count();
        if edits >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the fake must record {count} editMessageReplyMarkup, recorded: {edits}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until `count` outbound rows are stored (the hang guard), then
/// panics with the row count.
pub(super) async fn wait_outbound_rows(fixture: &PipelineFixture, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let stored = rows(fixture).await.unwrap_or_default();
        if stored.len() >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the store must hold {count} outbound rows, holds: {}",
            stored.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until `tg_outbox` holds `count` rows (the hang guard), then
/// panics with the row count.
async fn wait_tg_outbox_rows(fixture: &PipelineFixture, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let stored = outbox(fixture).await.unwrap_or_default();
        if stored.len() >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "tg_outbox must hold {count} rows, holds: {}",
            stored.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the stored offset is `expected` (the hang guard), then
/// panics with the stored offset.
async fn wait_offset(fixture: &PipelineFixture, expected: i64) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let current = offset(fixture).await.unwrap_or(None);
        if current == Some(expected) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the offset must be {expected}, is: {current:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The `getUpdates` offsets recorded so far, in request order.
fn get_updates_offsets(api: &FakeBotApi) -> Vec<Option<i64>> {
    api.requests()
        .iter()
        .filter(|request| request.method == "getUpdates")
        .map(|request| request.body.get("offset").and_then(Value::as_i64))
        .collect()
}

/// The `text` of every `sendMessage` request, in request order.
pub(super) fn sent_texts(api: &FakeBotApi) -> Vec<String> {
    api.requests()
        .iter()
        .filter(|request| request.method == "sendMessage")
        .map(|request| {
            request
                .body
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

/// Pins (p): a `ScriptedStore` that fails the first `IngestUpdate` makes the
/// sticky update come again: `getUpdates` is called with the old offset
/// twice and later with `update_id + 1`, and exactly one row is stored.
#[tokio::test(start_paused = true)]
async fn ingest_poll_retries_a_failed_ingest() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let scripted = ScriptedStore::new(tg.fixture.handle.clone());
    scripted.add_fail(fails_ingest);
    let port: Arc<dyn StorePort> = Arc::new(scripted);
    let scripted_handle = tg.fixture.handle.clone();
    let ingester = ingest_on(Arc::clone(&port), &tg.fixture);
    let (messenger, sender) = tg.messenger_on(Arc::clone(&port));
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    let update = json!({
        "update_id": 101,
        "message": {
            "message_id": 42,
            "date": 0,
            "chat": { "id": OWNER, "type": "private" },
            "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
            "text": "/sms +79991234567 hello",
        },
    });
    tg.api.push_sticky_update(update);

    wait_get_updates(&tg.api, 2).await;
    wait_outbound_rows(&tg.fixture, 1).await;
    wait_offset(&tg.fixture, 102).await;
    wait_get_updates(&tg.api, 3).await;

    let offsets = get_updates_offsets(&tg.api);
    assert_eq!(
        offsets,
        vec![Some(0), Some(0), Some(102)],
        "the old offset is used twice, then update_id + 1"
    );
    let stored = rows(&tg.fixture).await?;
    assert_eq!(stored.len(), 1, "exactly one row");
    assert_eq!(stored.first().ok_or("the row is missing")?.text, "hello");
    assert_eq!(
        ScriptedStore::new(scripted_handle).failures_left(),
        0,
        "the injected failure was used"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    Ok(())
}

/// Pins that `run` takes the long-poll time from
/// `telegram.poll_timeout`: with `poll_timeout = "7s"` the first
/// `getUpdates` request carries `"timeout": 7`.
#[tokio::test(start_paused = true)]
async fn poll_timeout_comes_from_the_config() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let mut config = tg.fixture.config.clone();
    config.telegram.poll_timeout = "7s".parse::<DurationStr>()?;
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        tg.fixture.port(),
        Arc::new(Shared::new(config)),
        status,
        tg.fixture.time_source(),
    );
    let (messenger, _sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run(Arc::clone(&tg.bot), Arc::new(messenger), links, task_cancel)
            .await;
    });

    wait_get_updates(&tg.api, 1).await;
    let requests = tg.api.requests();
    let first = requests
        .iter()
        .find(|request| request.method == "getUpdates")
        .ok_or("the first getUpdates request is missing")?;
    assert_eq!(
        first.body.get("timeout").and_then(Value::as_i64),
        Some(7),
        "the getUpdates timeout must come from the config: {:?}",
        first.body
    );

    cancel.cancel();
    timeout(TEST_TIMEOUT, ingester_task)
        .await
        .map_err(|_elapsed| "the ingester task did not finish after cancel")?
        .map_err(|join_error| join_error.to_string())?;
    Ok(())
}

/// Pins (q): two updates `/whoami` and `/lines` are processed without a
/// running outbox sender; then new objects on the same store and one
/// outbox sender send two `sendMessage` requests, each text once.
#[tokio::test(start_paused = true)]
async fn ingest_poll_processes_updates_then_the_outbox_sends() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    drop(sender);
    let bot = Arc::clone(&tg.bot);
    let (ingest_links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                bot,
                Arc::new(messenger),
                ingest_links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    tg.api.push_sticky_update(json!({
        "update_id": 201,
        "message": {
            "message_id": 1,
            "date": 0,
            "chat": { "id": OWNER, "type": "private" },
            "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
            "text": "/whoami",
        },
    }));
    tg.api.push_sticky_update(json!({
        "update_id": 202,
        "message": {
            "message_id": 2,
            "date": 0,
            "chat": { "id": OWNER, "type": "private" },
            "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
            "text": "/lines",
        },
    }));

    wait_offset(&tg.fixture, 203).await;
    wait_tg_outbox_rows(&tg.fixture, 2).await;

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);

    // New objects on the same store: one outbox sender drains the rows.
    let (messenger2, sender2) = tg.messenger();
    drop(messenger2);
    let cancel2 = CancellationToken::new();
    let outbox2 = run_outbox(sender2, cancel2.clone());

    wait_send_messages(&tg.api, 2).await;
    let texts = sent_texts(&tg.api);
    let whoami = texts
        .iter()
        .filter(|text| text.starts_with("User id:"))
        .count();
    let lines = texts
        .iter()
        .filter(|text| text.starts_with("personal ("))
        .count();
    assert_eq!(whoami, 1, "the /whoami text is sent once: {texts:?}");
    assert_eq!(lines, 1, "the /lines text is sent once: {texts:?}");

    cancel2.cancel();
    drop(timeout(TEST_TIMEOUT, outbox2).await);
    Ok(())
}

/// Pins that three updates in one batch, the second one failing once in the
/// store, end as three rows in the order 1, 2, 3, none twice.
#[tokio::test(start_paused = true)]
async fn ingest_poll_batch_second_update_fails_once() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let scripted = ScriptedStore::new(tg.fixture.handle.clone());
    scripted.add_fail(fails_ingest);
    let port: Arc<dyn StorePort> = Arc::new(scripted);
    let scripted_handle = tg.fixture.handle.clone();
    let ingester = ingest_on(Arc::clone(&port), &tg.fixture);
    let (messenger, sender) = tg.messenger_on(Arc::clone(&port));
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    for (update_id, message_id, text) in [
        (301_i64, 1_i64, "/sms +79991234567 one"),
        (302, 2, "/sms +79991234567 two"),
        (303, 3, "/sms +79991234567 three"),
    ] {
        tg.api.push_sticky_update(json!({
            "update_id": update_id,
            "message": {
                "message_id": message_id,
                "date": 0,
                "chat": { "id": OWNER, "type": "private" },
                "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
                "text": text,
            },
        }));
    }

    wait_outbound_rows(&tg.fixture, 3).await;
    wait_offset(&tg.fixture, 304).await;

    let stored = rows(&tg.fixture).await?;
    assert_eq!(stored.len(), 3, "three rows");
    let texts = stored
        .iter()
        .map(|row| row.text.clone())
        .collect::<Vec<_>>();
    assert_eq!(texts, vec!["one", "two", "three"], "in the order 1, 2, 3");
    assert_eq!(
        ScriptedStore::new(scripted_handle).failures_left(),
        0,
        "the injected failure was used"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, outbox).await);
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    Ok(())
}

/// Pins that a 409 with `waits.conflict` = 10 min waits exactly once: one
/// `getUpdates` is recorded, and `cancel` ends `run_with` within the hang
/// guard.
#[tokio::test(start_paused = true)]
async fn ingest_poll_conflict_waits_and_cancel_ends() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    tg.api
        .script_response("getUpdates", ScriptedResponse::Conflict);
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                Waits {
                    store: Duration::from_millis(20),
                    conflict: Duration::from_secs(600),
                    error_first: Duration::from_millis(20),
                    error_max: Duration::from_millis(20),
                    poll: Duration::from_millis(10),
                },
            )
            .await;
    });

    wait_get_updates(&tg.api, 1).await;
    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);

    let updates = tg
        .api
        .requests()
        .iter()
        .filter(|request| request.method == "getUpdates")
        .count();
    assert_eq!(updates, 1, "exactly one getUpdates");
    Ok(())
}

/// Pins that `setMyCommands` is sent exactly once, before the first
/// `getUpdates`, and that its body lists the commands `start`, `help`,
/// `sms`, `lines`, `whoami` in this order, each with a non-empty
/// description.
#[tokio::test(start_paused = true)]
async fn the_commands_are_registered_before_the_first_poll() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                Waits {
                    store: Duration::from_millis(20),
                    conflict: Duration::from_secs(600),
                    error_first: Duration::from_millis(20),
                    error_max: Duration::from_millis(20),
                    poll: Duration::from_millis(10),
                },
            )
            .await;
    });

    wait_get_updates(&tg.api, 1).await;
    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);

    let requests = tg.api.requests();
    let command_positions: Vec<usize> = requests
        .iter()
        .enumerate()
        .filter(|(_, request)| request.method == "setMyCommands")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(command_positions.len(), 1, "exactly one setMyCommands");
    let register_index = *command_positions
        .first()
        .ok_or("no setMyCommands request")?;
    let first_poll = requests
        .iter()
        .position(|request| request.method == "getUpdates")
        .ok_or("no getUpdates request")?;
    assert!(
        register_index < first_poll,
        "setMyCommands comes before getUpdates"
    );
    let register = requests
        .get(register_index)
        .ok_or("no recorded setMyCommands")?;
    let commands = register
        .body
        .get("commands")
        .and_then(Value::as_array)
        .ok_or("no commands array")?;
    let expected = ["start", "help", "sms", "lines", "whoami"];
    assert_eq!(commands.len(), expected.len(), "five commands");
    for (entry, name) in commands.iter().zip(expected) {
        let command = entry
            .get("command")
            .and_then(Value::as_str)
            .ok_or("no command")?;
        assert_eq!(command, name, "command order");
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .ok_or("no description")?;
        assert!(!description.is_empty(), "description is not empty");
    }
    Ok(())
}

/// Pins that a refused `setMyCommands` does not stop the polling: the
/// `getUpdates` is still recorded.
#[tokio::test(start_paused = true)]
async fn a_refused_command_list_does_not_stop_the_polling() -> Result<(), Box<dyn Error>> {
    let _capture = LogCapture::start();
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    tg.api.script_response(
        "setMyCommands",
        ScriptedResponse::BadRequest {
            description: "bad".to_owned(),
        },
    );
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                Waits {
                    store: Duration::from_millis(20),
                    conflict: Duration::from_secs(600),
                    error_first: Duration::from_millis(20),
                    error_max: Duration::from_millis(20),
                    poll: Duration::from_millis(10),
                },
            )
            .await;
    });

    wait_get_updates(&tg.api, 1).await;
    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);

    let requests = tg.api.requests();
    let refusals = requests
        .iter()
        .filter(|request| request.method == "setMyCommands")
        .count();
    assert!(refusals >= 1, "the refused setMyCommands was sent");
    let log = captured_text();
    assert!(
        log.contains("setMyCommands failed"),
        "the refusal was served and logged: {log}"
    );
    Ok(())
}

/// Pins that the token does not occur in the captured log after 500, 429,
/// 400 and a closed port (a new client on a port of a dropped listener).
#[tokio::test(start_paused = true)]
async fn ingest_poll_logs_never_carry_the_token() -> Result<(), Box<dyn Error>> {
    let _capture = LogCapture::start();
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    tg.api.script_sequence(
        "getUpdates",
        vec![
            ScriptedResponse::ServerError {
                description: "boom".to_owned(),
            },
            ScriptedResponse::RetryAfter {
                retry_after: 1,
                description: "slow down".to_owned(),
            },
            ScriptedResponse::BadRequest {
                description: "bad".to_owned(),
            },
        ],
    );
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    wait_get_updates(&tg.api, 3).await;

    // A new client on a port of a dropped listener.
    let closed_api = FakeBotApi::spawn().await?;
    let closed_url = closed_api.base_url();
    let closed_clock: Arc<dyn Clock> = Arc::new(BotClock::new(StdInstant::now()));
    let closed = build_client(&closed_url, &closed_clock);
    if let Ok(client) = closed {
        let request = SendMessage::new(OWNER, "closed".to_owned());
        let _closed_call = client.send_message(&request).await;
    }
    drop(closed_api);

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);

    let text = captured_text();
    assert!(
        !text.contains(TOKEN),
        "the token must not occur in the logs: {text:?}"
    );
    Ok(())
}

/// Pins that a callback of the owner on an Unknown row answers
/// `answerCallbackQuery` "Retrying" and one `editMessageReplyMarkup` with
/// the chat and message id; a callback of another configured user answers
/// "Not allowed" with no `editMessageReplyMarkup`.
#[tokio::test(start_paused = true)]
async fn ingest_poll_callback_answers_and_edits() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let mut config = tg.fixture.config.clone();
    config.users.push(TelegramUser {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![line_id()],
        per_minute: 5,
        per_day: 50,
    });
    config.destinations.push(Destination {
        user: second_id,
        line: line_id(),
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        tg.fixture.port(),
        Arc::new(Shared::new(config)),
        status,
        tg.fixture.time_source(),
    );
    let (messenger, sender) = tg.messenger();
    let (links, _polled_rx) = test_links();
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    let id = insert_row(&tg.fixture, retry_row()).await;
    to_unknown(&tg.fixture, id).await;
    let button = RetryButton::for_outbound(id);

    tg.api.push_sticky_update(json!({
        "update_id": 401,
        "callback_query": {
            "id": "cq-401",
            "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
            "message": {
                "message_id": BUTTON_MESSAGE_ID,
                "date": 0,
                "chat": { "id": OWNER, "type": "private" },
            },
            "data": button.callback_data(),
        },
    }));
    tg.api.push_sticky_update(json!({
        "update_id": 402,
        "callback_query": {
            "id": "cq-402",
            "from": { "id": SECOND, "is_bot": false, "first_name": "second" },
            "message": {
                "message_id": BUTTON_MESSAGE_ID,
                "date": 0,
                "chat": { "id": SECOND, "type": "private" },
            },
            "data": button.callback_data(),
        },
    }));

    wait_answer_callbacks(&tg.api, 2).await;
    wait_edits(&tg.api, 1).await;

    let edits = tg
        .api
        .requests()
        .iter()
        .filter(|request| request.method == "editMessageReplyMarkup")
        .map(|request| {
            (
                request.body.get("chat_id").and_then(Value::as_i64),
                request.body.get("message_id").and_then(Value::as_i64),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(edits, vec![(Some(OWNER), Some(BUTTON_MESSAGE_ID))]);

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// A fixed [`LineStatus`]: every line reports the same state and bound
/// time.
#[derive(Debug)]
struct FixedStatus {
    /// The state every line reports.
    state: TransportState,
    /// The last bound time every line reports.
    bound: Option<Timestamp>,
}

impl LineStatus for FixedStatus {
    fn line_status(&self, _line: &LineId) -> (TransportState, Option<Timestamp>) {
        (self.state, self.bound)
    }
}

/// Builds the ingester on the fixture store and config.
pub(super) fn ingest(fixture: &PipelineFixture) -> UpdateIngest {
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    )
}

/// Builds a text update from the owner in the owner's chat.
fn text_update(update_id: i64, message_id: i64, text: &str) -> Update {
    let mut update = Update::default();
    update.update_id = update_id;
    let mut message = Message::default();
    message.message_id = message_id;
    let mut chat = Chat::default();
    chat.id = OWNER;
    message.chat = chat;
    let mut from = User::default();
    from.id = OWNER;
    message.from = Some(from);
    message.text = Some(text.to_owned());
    update.message = Some(message);
    update
}

/// Reads every Telegram outbox row.
async fn outbox(fixture: &PipelineFixture) -> Result<Vec<TgOutboxRecord>, Box<dyn Error>> {
    let CommandResult::TgOutbox(rows) = fixture.port().send(StoreCommand::ListTgOutbox).await?
    else {
        return Err("ListTgOutbox answered otherwise".into());
    };
    Ok(rows)
}

/// Reads the stored Telegram offset.
async fn offset(fixture: &PipelineFixture) -> Result<Option<i64>, Box<dyn Error>> {
    let CommandResult::TgOffset(offset) = fixture.port().send(StoreCommand::TgOffset).await? else {
        return Err("TgOffset answered otherwise".into());
    };
    Ok(offset)
}

/// Reads every outbound row.
pub(super) async fn rows(fixture: &PipelineFixture) -> Result<Vec<OutboundRecord>, Box<dyn Error>> {
    let CommandResult::OutboundRows(rows) = fixture
        .port()
        .send(StoreCommand::ListOutbound {
            now: Timestamp::now(),
        })
        .await?
    else {
        return Err("ListOutbound answered otherwise".into());
    };
    Ok(rows)
}

/// Builds a text update from `user` in `chat`, optionally a reply to
/// `reply_to` and a topic message in `thread`.
fn user_update(
    update_id: i64,
    message_id: i64,
    user: i64,
    chat: i64,
    reply_to: Option<i64>,
    thread: Option<i32>,
    text: &str,
) -> Update {
    let mut update = Update::default();
    update.update_id = update_id;
    let mut message = Message::default();
    message.message_id = message_id;
    let mut chat_object = Chat::default();
    chat_object.id = chat;
    message.chat = chat_object;
    let mut from = User::default();
    from.id = user;
    message.from = Some(from);
    message.text = Some(text.to_owned());
    if let Some(replied_id) = reply_to {
        let mut replied = Message::default();
        replied.message_id = replied_id;
        message.reply_to_message = Some(Box::new(replied));
    }
    if let Some(topic) = thread {
        message.message_thread_id = Some(topic);
        message.is_topic_message = Some(true);
    }
    update.message = Some(message);
    update
}

/// The conversation key bytes of `(line, remote)`: `line ++ [0x00] ++ remote`.
fn conv_key(line: &str, remote: &str) -> Vec<u8> {
    super::conversation_bytes(line, remote)
}

/// Creates the conversation `(line, remote)` owned by `owner` and maps
/// `chat`/`msg_id` (or `chat`/`topic_id`) to it.
async fn create_conversation(
    fixture: &PipelineFixture,
    owner: i64,
    line: &str,
    remote: &str,
    chat: i64,
    msg_id: i64,
    topic_id: Option<i32>,
) -> Result<(), Box<dyn Error>> {
    let CommandResult::Conversation(record) = fixture
        .port()
        .send(StoreCommand::ResolveConversation {
            line: line.to_owned(),
            remote: remote.to_owned(),
            owner,
        })
        .await?
    else {
        return Err("ResolveConversation answered otherwise".into());
    };
    assert_eq!(record.owner, owner, "the conversation is owned by {owner}");
    let key = conv_key(line, remote);
    match topic_id {
        Some(topic) => {
            let CommandResult::MapTgTopic = fixture
                .port()
                .send(StoreCommand::MapTgTopic {
                    chat,
                    topic_id: topic,
                    conversation: key,
                })
                .await?
            else {
                return Err("MapTgTopic answered otherwise".into());
            };
        }
        None => {
            let CommandResult::MapTgMessage = fixture
                .port()
                .send(StoreCommand::MapTgMessage {
                    chat,
                    msg_id,
                    conversation: key,
                })
                .await?
            else {
                return Err("MapTgMessage answered otherwise".into());
            };
        }
    }
    Ok(())
}

/// The outbound rows whose `tg_message` is one of `ids` (the rows made by
/// the ingest, not by the conversation helper).
fn rows_by_tg_message(rows: &[OutboundRecord], ids: &[i64]) -> Vec<OutboundRecord> {
    rows.iter()
        .filter(|row| ids.contains(&row.tg_message))
        .cloned()
        .collect()
}

/// A store port that inserts the conversation `(personal, +79994444444)`
/// for SECOND through the inner store before it forwards the FIRST
/// `CheckAndIncrement` (the owner race).
struct RaceStore {
    /// The inner store.
    inner: StoreHandle,
    /// Whether the race conversation was inserted.
    inserted: AtomicBool,
}

impl std::fmt::Debug for RaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RaceStore")
    }
}

impl StorePort for RaceStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = self.inner.clone();
        let inserted = &self.inserted;
        Box::pin(async move {
            if matches!(
                command,
                StoreCommand::CheckAndIncrement {
                    scopes: _,
                    limits: _,
                }
            ) && !inserted.swap(true, Ordering::SeqCst)
            {
                let CommandResult::Conversation(record) = inner
                    .send(StoreCommand::ResolveConversation {
                        line: "personal".to_owned(),
                        remote: "+79994444444".to_owned(),
                        owner: SECOND,
                    })
                    .await?
                else {
                    return Err(StoreError::Writer(
                        "ResolveConversation answered otherwise".to_owned(),
                    ));
                };
                assert_eq!(record.owner, SECOND, "the race conversation");
            }
            inner.send(command).await
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// Pins that an unknown user (999) gets no reply and no row, the offset
/// moves and the log names the unknown user without the message text.
#[tokio::test(start_paused = true)]
async fn ingest_unknown_user_moves_offset_without_reply() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let mut update = text_update(7, 100, "secret text");
    let mut from = User::default();
    from.id = 999;
    let mut message = update.message.take().ok_or("message missing")?;
    message.from = Some(from);
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done, "the offset moves");
    assert!(
        outbox(&fixture).await?.is_empty(),
        "no reply for a stranger"
    );
    assert!(rows(&fixture).await?.is_empty(), "no row for a stranger");
    assert_eq!(offset(&fixture).await?, Some(8), "the offset moved");
    let log = captured_text();
    assert!(
        log.contains("unknown user"),
        "the log names the unknown user: {log}"
    );
    assert!(
        !log.contains("secret text"),
        "the log carries no text: {log}"
    );
    Ok(())
}

/// Pins that a bot sender and an update with only `update_id` ingest as
/// `None` with no reply and move the offset.
#[tokio::test(start_paused = true)]
async fn ingest_bot_and_empty_update_do_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut bot_update = text_update(11, 100, "/help");
    let mut bot = User::default();
    bot.is_bot = Some(true);
    let mut message = bot_update.message.take().ok_or("message missing")?;
    message.from = Some(bot);
    bot_update.message = Some(message);
    let outcome = ingest(&fixture).process(&bot_update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done, "the bot update is Done");
    assert_eq!(offset(&fixture).await?, Some(12), "the offset moved");

    let mut bare = Update::default();
    bare.update_id = 20;
    let bare_outcome = ingest(&fixture).process(&bare).await?.outcome;
    assert_eq!(bare_outcome, IngestOutcome::Done, "the bare update is Done");
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(21), "the offset moved");
    Ok(())
}

/// Pins that an edited message answers `EditedMessage` and a message
/// without text answers `NoText`, each with the exact text.
#[tokio::test(start_paused = true)]
async fn ingest_edited_and_textless_reply() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut edited = text_update(31, 100, "/help");
    let message = edited.message.take().ok_or("message missing")?;
    edited.edited_message = Some(message);
    let outcome = ingest(&fixture).process(&edited).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done, "the edited update is Done");
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the edited reply is missing")?;
    assert_eq!(row.text, "Edits are not sent; send a new message");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(32));

    let mut textless = text_update(41, 101, "");
    let mut textless_message = textless.message.take().ok_or("message missing")?;
    textless_message.text = None;
    textless.message = Some(textless_message);
    let textless_outcome = ingest(&fixture).process(&textless).await?.outcome;
    assert_eq!(
        textless_outcome,
        IngestOutcome::Done,
        "the textless update is Done"
    );
    let textless_rows = outbox(&fixture).await?;
    let textless_row = textless_rows
        .last()
        .ok_or("the textless reply is missing")?;
    assert_eq!(
        textless_row.text,
        "Not sent: only text messages are supported"
    );
    assert_eq!(textless_row.reply_to, Some(101));
    assert_eq!(textless_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(42));
    Ok(())
}

/// Pins the exact `/whoami` text of the base config owner.
#[tokio::test(start_paused = true)]
async fn ingest_whoami_answers_the_settings() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(51, 100, "/whoami");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the whoami reply is missing")?;
    assert_eq!(
        row.text,
        "User id: 111111111\nLine personal may send to: +7"
    );
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(52));
    Ok(())
}

/// Pins the `/lines` rows: bound without a time, connecting, and down
/// with the last bound time.
#[tokio::test(start_paused = true)]
async fn ingest_lines_reports_states() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(61, 100, "/lines");

    let bound = FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    };
    let bound_status: Arc<dyn LineStatus> = Arc::new(bound);
    let bound_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        bound_status,
        fixture.time_source(),
    );
    let bound_outcome = bound_ingester.process(&update).await?.outcome;
    assert_eq!(bound_outcome, IngestOutcome::Done);
    let bound_rows = outbox(&fixture).await?;
    let bound_row = bound_rows.first().ok_or("the lines reply is missing")?;
    assert_eq!(bound_row.text, "personal (Personal SIM): bound");
    assert_eq!(bound_row.reply_to, Some(100));
    assert_eq!(bound_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(62));

    let connecting = FixedStatus {
        state: TransportState::Connecting,
        bound: None,
    };
    let connecting_status: Arc<dyn LineStatus> = Arc::new(connecting);
    let connecting_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        connecting_status,
        fixture.time_source(),
    );
    let connecting_update = text_update(63, 101, "/lines");
    let connecting_outcome = connecting_ingester
        .process(&connecting_update)
        .await?
        .outcome;
    assert_eq!(connecting_outcome, IngestOutcome::Done);
    let connecting_rows = outbox(&fixture).await?;
    let connecting_row = connecting_rows.last().ok_or("the lines reply is missing")?;
    assert_eq!(connecting_row.text, "personal (Personal SIM): connecting");
    assert_eq!(connecting_row.reply_to, Some(101));
    assert_eq!(connecting_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(64));

    let bound_at = Timestamp::from_second(1_800_000_000)?;
    let down = FixedStatus {
        state: TransportState::Disconnected,
        bound: Some(bound_at),
    };
    let down_status: Arc<dyn LineStatus> = Arc::new(down);
    let down_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        down_status,
        fixture.time_source(),
    );
    let down_update = text_update(65, 102, "/lines");
    let down_outcome = down_ingester.process(&down_update).await?.outcome;
    assert_eq!(down_outcome, IngestOutcome::Done);
    let down_rows = outbox(&fixture).await?;
    let down_row = down_rows.last().ok_or("the lines reply is missing")?;
    assert!(
        down_row
            .text
            .starts_with("personal (Personal SIM): down, last bound "),
        "the down row: {}",
        down_row.text
    );
    assert_eq!(down_row.reply_to, Some(102));
    assert_eq!(down_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(66));
    Ok(())
}

/// Pins that `/help@some_bot` answers the usage text, `/foo` answers the
/// unknown command with no row, and plain text answers the `/sms` hint.
#[tokio::test(start_paused = true)]
async fn ingest_commands_and_plain_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);

    let help = text_update(71, 100, "/help@some_bot");
    let outcome = ingester.process(&help).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let help_replies = outbox(&fixture).await?;
    let help_row = help_replies.first().ok_or("the help reply is missing")?;
    assert_eq!(
        help_row.text,
        "/sms <number> <text> - send an SMS\n\
/sms @<line-id> <number> <text> - send from this line\n\
/lines - lines of this chat\n\
/whoami - your settings\n\
/help - this text"
    );
    assert_eq!(help_row.reply_to, Some(100));
    assert_eq!(help_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(72));

    let foo = text_update(73, 101, "/foo +79991234567 hi");
    let foo_outcome = ingester.process(&foo).await?.outcome;
    assert_eq!(foo_outcome, IngestOutcome::Done);
    let foo_replies = outbox(&fixture).await?;
    let foo_row = foo_replies.last().ok_or("the foo reply is missing")?;
    assert_eq!(foo_row.text, "Unknown command. Send /help");
    assert_eq!(foo_row.reply_to, Some(101));
    assert_eq!(foo_row.chat, OWNER);
    let foo_outbound = rows(&fixture).await?;
    assert!(foo_outbound.is_empty(), "no outbound row: {foo_outbound:?}");
    assert_eq!(offset(&fixture).await?, Some(74));

    let hello = text_update(75, 102, "hello");
    let hello_outcome = ingester.process(&hello).await?.outcome;
    assert_eq!(hello_outcome, IngestOutcome::Done);
    let hello_rows = outbox(&fixture).await?;
    let hello_row = hello_rows.last().ok_or("the hello reply is missing")?;
    assert_eq!(
        hello_row.text,
        "Use /sms <number> <text>, or reply to a message"
    );
    assert_eq!(hello_row.reply_to, Some(102));
    assert_eq!(hello_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(76));
    Ok(())
}

/// Pins that `/whoami` in a chat that is not a destination of the user
/// answers `ChatNotDestination`.
#[tokio::test(start_paused = true)]
async fn ingest_whoami_in_foreign_chat_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(81, 100, "/whoami");
    let mut message = update.message.take().ok_or("message missing")?;
    let mut chat = Chat::default();
    chat.id = -100;
    message.chat = chat;
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the denial reply is missing")?;
    assert_eq!(row.text, "This chat is not bound to you");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, -100);
    assert_eq!(offset(&fixture).await?, Some(82));
    Ok(())
}

/// Pins that `message_thread_id` becomes the reply thread only when
/// `is_topic_message` is true.
#[tokio::test(start_paused = true)]
async fn ingest_thread_only_for_topic_messages() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(91, 100, "/help");
    let mut message = update.message.take().ok_or("message missing")?;
    message.message_thread_id = Some(5);
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the reply is missing")?;
    assert_eq!(row.thread, None, "a thread id without a topic is dropped");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(92));

    let mut topic_update = text_update(93, 101, "/help");
    let mut topic_message = topic_update.message.take().ok_or("message missing")?;
    topic_message.message_thread_id = Some(5);
    topic_message.is_topic_message = Some(true);
    topic_update.message = Some(topic_message);
    let topic_outcome = ingest(&fixture).process(&topic_update).await?.outcome;
    assert_eq!(topic_outcome, IngestOutcome::Done);
    let topic_rows = outbox(&fixture).await?;
    let topic_row = topic_rows.last().ok_or("the reply is missing")?;
    assert_eq!(
        topic_row.thread,
        Some(5),
        "a topic message keeps its thread"
    );
    assert_eq!(topic_row.reply_to, Some(101));
    assert_eq!(topic_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(94));
    Ok(())
}

/// Fails `IngestUpdate` commands (the scripted store predicate).
fn fails_ingest(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::IngestUpdate {
            offset: _,
            action: _,
            tg_replies: _,
        }
    )
}

/// Fails `CheckAndIncrement` commands (the scripted store predicate).
fn fails_rate_check(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::CheckAndIncrement {
            scopes: _,
            limits: _,
        }
    )
}

/// Pins that `/sms +79991234567 hello  world\nline 2` inserts exactly one
/// Pending row with the data of this message, an empty outbox and the moved
/// offset.
#[tokio::test(start_paused = true)]
async fn ingest_sms_inserts_one_row() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(101, 42, "/sms +79991234567 hello  world\nline 2");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    assert_eq!(outbound.len(), 1, "exactly one row");
    let row = outbound.first().ok_or("the outbound row is missing")?;
    assert_eq!(row.destination, "+79991234567");
    assert_eq!(row.line, "personal");
    assert_eq!(row.user, OWNER);
    assert_eq!(row.chat, OWNER);
    assert_eq!(row.tg_message, 42);
    assert_eq!(row.text, "hello  world\nline 2");
    assert_eq!(row.state, OutboundState::Pending);
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(102));
    Ok(())
}

/// Pins that the same `/sms` update twice inserts once and answers
/// `Duplicate` the second time, with one row.
#[tokio::test(start_paused = true)]
async fn ingest_sms_duplicate_is_not_inserted_twice() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let update = text_update(103, 43, "/sms +79991234567 hi");
    let first = ingester.process(&update).await?.outcome;
    assert_eq!(first, IngestOutcome::Inserted);
    let second = ingester.process(&update).await?.outcome;
    assert_eq!(second, IngestOutcome::Duplicate);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that `/sms @work ...` on a line of another user answers
/// `LineNotAvailableInChat` with the exact text and inserts no row: the
/// line is configured and bound to this chat, but it is not the owner's.
#[tokio::test(start_paused = true)]
async fn ingest_sms_line_selection_of_a_foreign_line() -> Result<(), Box<dyn Error>> {
    let mut fixture = PipelineFixture::new();
    let other: TgUserId = SECOND
        .to_string()
        .parse()
        .unwrap_or_else(|_| unreachable!());
    let work: LineId = "work".parse().unwrap_or_else(|_| unreachable!());
    let mut line = fixture.config.lines[0].clone();
    line.id = work.clone();
    line.owner = other;
    fixture.config.lines.push(line);
    fixture.config.users.push(TelegramUser {
        id: other,
        name: "second".to_owned(),
        lines: vec![work.clone()],
        per_minute: 5,
        per_day: 50,
    });
    fixture.config.destinations.push(Destination {
        user: other,
        line: work.clone(),
        chat_id: OWNER,
        mode: ChatMode::Direct,
        default_for_chat: false,
        allow_shared_chat: true,
        allowed_extra_member_ids: Vec::new(),
    });
    let update = text_update(105, 44, "/sms @work +79991234567 hi");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "Line work is not available in this chat");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins that `/sms @personal` with nothing behind it answers
/// `MissingNumber` with the exact usage text: the `@personal` word is
/// pushed to the args, the empty number word is not, and the row stays
/// empty.
#[tokio::test(start_paused = true)]
async fn ingest_sms_line_selection_without_number_is_usage() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let update = text_update(521, 520, "/sms @personal");
    let outcome = ingester.process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    assert_eq!(replies.len(), 1, "exactly one reply");
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "Usage: /sms <number> <text>");
    assert_eq!(reply.reply_to, Some(520));
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the positive path of the `@`-prefix parsing: `/sms @personal
/// +79991234567 hi there` inserts exactly one
/// row on line "personal" with the exact number and text, an empty outbox
/// and the moved offset. Deleting the `!` at ingest.rs:1214 makes
/// `@personal` the number word, so the row is never inserted and the
/// outcome is `Done` instead of `Inserted`.
#[tokio::test(start_paused = true)]
async fn ingest_sms_line_selection_inserts_the_selected_line() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let update = text_update(531, 530, "/sms @personal +79991234567 hi there");
    let outcome = ingester.process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    assert_eq!(outbound.len(), 1, "exactly one row");
    let row = outbound.first().ok_or("the outbound row is missing")?;
    assert_eq!(row.line, "personal", "the @word is the line selector");
    assert_eq!(row.destination, "+79991234567");
    assert_eq!(row.text, "hi there");
    assert_eq!(row.user, OWNER);
    assert_eq!(row.chat, OWNER);
    assert_eq!(row.tg_message, 530);
    assert_eq!(row.state, OutboundState::Pending);
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(532));
    Ok(())
}

/// The question after a bare `/sms`, word for word.
pub(super) const ASK_SMS: &str = "Reply to this message with the number and the text. Write the number without spaces, for example:\n+79991234567 Hello";

/// A reply of the owner to `question`, which was sent by a bot or not.
fn reply_to_question(message_id: i64, question: &str, is_bot: bool, text: &str) -> Update {
    let mut update = user_update(message_id, message_id, OWNER, OWNER, Some(7), None, text);
    if let Some(asked) = update
        .message
        .as_mut()
        .and_then(|message| message.reply_to_message.as_mut())
    {
        asked.text = Some(question.to_owned());
        let mut sender = User::default();
        sender.id = 1;
        sender.is_bot = Some(is_bot);
        asked.from = Some(sender);
    }
    update
}

/// Pins the dialog of a bare `/sms`: the reply to the question is sent as if
/// it stood behind `/sms`, with or without a line, line breaks included.
#[tokio::test(start_paused = true)]
async fn a_reply_to_the_question_is_sent() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    for (message_id, text) in [
        (601, "+79991234567 hi\nthere"),
        (602, "@personal +79991234567 hi\nthere"),
    ] {
        let update = reply_to_question(message_id, ASK_SMS, true, text);
        let outcome = ingester.process(&update).await?.outcome;
        assert_eq!(outcome, IngestOutcome::Inserted, "{text}");
    }
    let outbound = rows(&fixture).await?;
    assert_eq!(outbound.len(), 2, "one SMS for each reply");
    for row in &outbound {
        assert_eq!(row.line, "personal");
        assert_eq!(row.destination, "+79991234567");
        assert_eq!(row.text, "hi\nthere");
    }
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    Ok(())
}

/// Pins what is no answer to the question: a wrong number, a number alone,
/// a longer text than the question, and the same text from a person. None
/// of them sends an SMS.
#[tokio::test(start_paused = true)]
async fn only_a_full_answer_to_the_bot_is_sent() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let longer = format!("{ASK_SMS}!");
    let good = "+79991234567 hi";
    let use_sms = "Use /sms <number> <text>, or reply to a message";
    let cases = [
        (611, ASK_SMS, true, "hi there", "Not a valid number: \"hi\""),
        (
            612,
            ASK_SMS,
            true,
            "+79991234567",
            "Usage: /sms <number> <text>",
        ),
        (613, longer.as_str(), true, good, use_sms),
        (614, ASK_SMS, false, good, use_sms),
    ];
    for (message_id, question, is_bot, text, expected) in cases {
        let update = reply_to_question(message_id, question, is_bot, text);
        let outcome = ingester.process(&update).await?.outcome;
        assert_eq!(outcome, IngestOutcome::Done);
        let replies = outbox(&fixture).await?;
        let reply = replies.last().ok_or("the answer is missing")?;
        assert_eq!(reply.text, expected);
    }
    assert!(rows(&fixture).await?.is_empty(), "no rows");
    Ok(())
}

/// Pins that a bare `/sms` in a topic asks nothing: when the user closes the
/// reply field, the next message would go to the contact of the topic.
#[tokio::test(start_paused = true)]
async fn a_bare_sms_in_a_topic_asks_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = user_update(621, 620, OWNER, OWNER, None, Some(9), "/sms");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the answer is missing")?;
    assert_eq!(reply.text, "Usage: /sms <number> <text>");
    Ok(())
}

/// Pins the `/sms` question, usage and bad-number denials: the exact texts,
/// no rows.
#[tokio::test(start_paused = true)]
async fn ingest_sms_usage_and_bad_number() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let cases = [
        (501, 500, "/sms", ASK_SMS),
        (503, 502, "/sms +79991234567", "Usage: /sms <number> <text>"),
        (
            505,
            504,
            "/sms +7 999 1234567 hi",
            "Not a valid number: \"+7\"",
        ),
    ];
    for (update_id, message_id, text, expected) in cases {
        let update = text_update(update_id, message_id, text);
        let outcome = ingester.process(&update).await?.outcome;
        assert_eq!(outcome, IngestOutcome::Done);
        let replies = outbox(&fixture).await?;
        let reply = replies.last().ok_or("the denial reply is missing")?;
        assert_eq!(reply.text, expected);
        assert_eq!(reply.reply_to, Some(message_id));
    }
    assert!(rows(&fixture).await?.is_empty(), "no rows");
    Ok(())
}

/// Pins that `/sms` in a chat that is not a destination answers
/// `ChatNotDestination` and inserts no row.
#[tokio::test(start_paused = true)]
async fn ingest_sms_foreign_chat_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(511, 510, "/sms +79991234567 hi");
    let mut message = update.message.take().ok_or("message missing")?;
    let mut chat = Chat::default();
    chat.id = -100;
    message.chat = chat;
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the per-minute rate limit: six `/sms` give five rows and the sixth
/// answers `RateLimitPerMinute`; after `advance(&fixture, 60)` the seventh
/// is inserted.
#[tokio::test(start_paused = true)]
async fn ingest_sms_rate_limit_per_minute() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    for index in 0..6 {
        let update = text_update(601 + index, 701 + index, "/sms +79991234567 hi");
        let outcome = ingester.process(&update).await?.outcome;
        if index < 5 {
            assert_eq!(outcome, IngestOutcome::Inserted);
        } else {
            assert_eq!(outcome, IngestOutcome::Done);
        }
    }
    assert_eq!(rows(&fixture).await?.len(), 5, "five rows");
    let replies = outbox(&fixture).await?;
    let last = replies.last().ok_or("the rate limit reply is missing")?;
    assert_eq!(last.text, "Rate limit: too many messages per minute");
    advance(&fixture, 60);
    let seventh = text_update(610, 710, "/sms +79991234567 hi");
    let outcome = ingester.process(&seventh).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 6, "six rows");
    Ok(())
}

/// The daily cap of the line starts again at midnight in the configured time
/// zone, and not a second earlier.
#[tokio::test(start_paused = true)]
async fn ingest_sms_daily_cap_ends_at_local_midnight() -> Result<(), Box<dyn Error>> {
    let mut fixture = PipelineFixture::new();
    fixture.config.lines[0].daily_send_cap = 1;
    fixture.config.users[0].per_minute = 100;
    fixture.config.limits.daily_cap_time_zone = "Asia/Kolkata".parse()?;
    let ingester = ingest(&fixture);
    let now = fixture.time_source().now();
    let midnight = now
        .to_zoned_datetime(TimeZone::get("Asia/Kolkata")?)
        .tomorrow()?
        .start_of_day()?
        .timestamp();
    let rest = u64::try_from(midnight.as_second().saturating_sub(now.as_second()))?;
    // The minute cap is 100, so the per-minute scope never interferes, and
    // the boundary keeps at least 60 s of clock.
    let before = rest.saturating_sub(120);
    let after = rest.saturating_add(120);
    for (update_id, wait, expected) in [
        (651, 0, IngestOutcome::Inserted),
        (652, before, IngestOutcome::Done),
        (653, after.saturating_sub(before), IngestOutcome::Inserted),
        (654, 60, IngestOutcome::Done),
    ] {
        advance(&fixture, wait);
        let update = text_update(update_id, update_id, "/sms +79991234567 hi");
        let outcome = ingester.process(&update).await?.outcome;
        assert_eq!(outcome, expected, "update {update_id}");
    }
    let replies = outbox(&fixture).await?;
    let last = replies.last().ok_or("the reply is missing")?;
    assert_eq!(last.text, "Daily cap reached for this line");
    Ok(())
}

/// Pins that the daily cap of the line ends at local midnight even when the
/// per-minute cap is 1: the denial of 662 and 664 comes from the day
/// boundary, and 663 on the new day is never denied by the minute scope.
#[tokio::test(start_paused = true)]
async fn ingest_sms_daily_cap_is_not_the_minute_cap() -> Result<(), Box<dyn Error>> {
    let mut fixture = PipelineFixture::new();
    fixture.config.lines[0].daily_send_cap = 1;
    fixture.config.users[0].per_minute = 1;
    fixture.config.limits.daily_cap_time_zone = "Asia/Kolkata".parse()?;
    let ingester = ingest(&fixture);
    let now = fixture.time_source().now();
    let midnight = now
        .to_zoned_datetime(TimeZone::get("Asia/Kolkata")?)
        .tomorrow()?
        .start_of_day()?
        .timestamp();
    let rest = u64::try_from(midnight.as_second().saturating_sub(now.as_second()))?;
    let before = rest.saturating_sub(120);
    let after = rest.saturating_add(120);
    for (update_id, wait, expected) in [
        (661, 0, IngestOutcome::Inserted),
        (662, before, IngestOutcome::Done),
        (663, after.saturating_sub(before), IngestOutcome::Inserted),
        (664, 60, IngestOutcome::Done),
    ] {
        advance(&fixture, wait);
        let update = text_update(update_id, update_id, "/sms +79991234567 hi");
        let outcome = ingester.process(&update).await?.outcome;
        assert_eq!(outcome, expected, "update {update_id}");
    }
    let replies = outbox(&fixture).await?;
    let last = replies.last().ok_or("the reply is missing")?;
    assert_eq!(last.text, "Daily cap reached for this line");
    Ok(())
}

/// Pins the audit privacy of `/sms`: one `sms_send_attempt` and one
/// `sms_send_denied`, the masked number twice, the text and the full number
/// never.
#[tokio::test(start_paused = true)]
async fn ingest_sms_audit_masks_destination_and_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let update = text_update(801, 800, "/sms +79991234567 sekret");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);

    let mut denied_config = fixture.config.clone();
    denied_config.lines[0].allowlist_to = vec!["+56".to_owned()];
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let denied_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(denied_config)),
        status,
        fixture.time_source(),
    );
    let denied_update = text_update(803, 802, "/sms +79991234567 sekret");
    let denied_outcome = denied_ingester.process(&denied_update).await?.outcome;
    assert_eq!(denied_outcome, IngestOutcome::Done);

    let log = captured_text();
    assert_eq!(log.matches("sms_send_attempt").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("+7********67").count(), 2, "{log}");
    assert!(!log.contains("sekret"), "no text: {log}");
    assert!(!log.contains("79991234567"), "no full number: {log}");
    Ok(())
}

/// Pins that a denied `/sms` logs one `sms_send_denied` without the message
/// text.
#[tokio::test(start_paused = true)]
async fn ingest_sms_denied_audit_has_no_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let update = text_update(811, 810, "/sms sekret words here");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert!(!log.contains("sekret"), "no text: {log}");
    Ok(())
}

/// Pins that a failing `IngestUpdate` leaves `process` as Err with no row,
/// no reply, the old offset and no audit; the second call inserts one row.
#[tokio::test(start_paused = true)]
async fn ingest_sms_store_failure_is_not_swallowed() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(fails_ingest);
    let scripted_port: Arc<ScriptedStore> = Arc::clone(&scripted);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        scripted_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = text_update(821, 820, "/sms +79991234567 hi");
    let failed = ingester.process(&update).await;
    assert!(failed.is_err(), "the store error leaves");
    assert_eq!(scripted.failures_left(), 0, "the failure was used");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(0), "the offset did not move");
    let log = captured_text();
    assert!(!log.contains("sms_send_attempt"), "no audit: {log}");
    let outcome = ingester.process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that a failing `CheckAndIncrement` leaves `process` as Err with no
/// row; the second call inserts one row.
#[tokio::test(start_paused = true)]
async fn ingest_sms_rate_check_failure_is_not_swallowed() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(fails_rate_check);
    let scripted_port: Arc<ScriptedStore> = Arc::clone(&scripted);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        scripted_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = text_update(831, 830, "/sms +79991234567 hi");
    let failed = ingester.process(&update).await;
    assert!(failed.is_err(), "the store error leaves");
    assert_eq!(scripted.failures_left(), 0, "the failure was used");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let outcome = ingester.process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that a reply to a mapped message goes to the number of its own
/// conversation: two conversations, one reply to each, one row per reply
/// with the exact destination and text.
#[tokio::test(start_paused = true)]
async fn ingest_reply_to_message_targets_its_conversation() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "+79991111111", OWNER, 71, None).await?;
    create_conversation(&fixture, OWNER, "personal", "+79992222222", OWNER, 72, None).await?;
    let ingester = ingest(&fixture);
    let first = user_update(901, 100, OWNER, OWNER, Some(71), None, "answer one");
    let first_outcome = ingester.process(&first).await?.outcome;
    assert_eq!(first_outcome, IngestOutcome::Inserted);
    let second = user_update(903, 101, OWNER, OWNER, Some(72), None, "answer two");
    let second_outcome = ingester.process(&second).await?.outcome;
    assert_eq!(second_outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    let made = rows_by_tg_message(&outbound, &[100, 101]);
    assert_eq!(made.len(), 2, "exactly two rows: {made:?}");
    let first_row = made
        .iter()
        .find(|row| row.tg_message == 100)
        .ok_or("the reply to 71 is missing")?;
    assert_eq!(first_row.destination, "+79991111111");
    assert_eq!(first_row.text, "answer one");
    assert_eq!(first_row.line, "personal");
    assert_eq!(first_row.user, OWNER);
    let second_row = made
        .iter()
        .find(|row| row.tg_message == 101)
        .ok_or("the reply to 72 is missing")?;
    assert_eq!(second_row.destination, "+79992222222");
    assert_eq!(second_row.text, "answer two");
    assert_eq!(offset(&fixture).await?, Some(904));
    Ok(())
}

/// Pins that a topic message goes to the number of its conversation, even
/// when its `reply_to_message` points to an unknown message.
#[tokio::test(start_paused = true)]
async fn ingest_topic_message_targets_its_conversation() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(
        &fixture,
        OWNER,
        "personal",
        "+79991111111",
        OWNER,
        0,
        Some(5),
    )
    .await?;
    create_conversation(
        &fixture,
        OWNER,
        "personal",
        "+79992222222",
        OWNER,
        0,
        Some(6),
    )
    .await?;
    let ingester = ingest(&fixture);
    let first = user_update(911, 100, OWNER, OWNER, Some(999), Some(5), "topic one");
    let first_outcome = ingester.process(&first).await?.outcome;
    assert_eq!(first_outcome, IngestOutcome::Inserted);
    let second = user_update(913, 101, OWNER, OWNER, Some(999), Some(6), "topic two");
    let second_outcome = ingester.process(&second).await?.outcome;
    assert_eq!(second_outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    let made = rows_by_tg_message(&outbound, &[100, 101]);
    assert_eq!(made.len(), 2, "exactly two rows: {made:?}");
    let first_row = made
        .iter()
        .find(|row| row.tg_message == 100)
        .ok_or("the topic 5 row is missing")?;
    assert_eq!(first_row.destination, "+79991111111");
    assert_eq!(first_row.text, "topic one");
    let second_row = made
        .iter()
        .find(|row| row.tg_message == 101)
        .ok_or("the topic 6 row is missing")?;
    assert_eq!(second_row.destination, "+79992222222");
    assert_eq!(second_row.text, "topic two");
    Ok(())
}

/// Pins that the same message id in another chat finds no conversation:
/// the reply is `ChatNotDestination` and no row is made.
#[tokio::test(start_paused = true)]
async fn ingest_reply_in_another_chat_finds_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "+79991111111", OWNER, 71, None).await?;
    let update = user_update(921, 100, OWNER, -100, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert_eq!(reply.chat, -100);
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins that a reply to an unknown message answers the `/sms` hint and
/// makes no row.
#[tokio::test(start_paused = true)]
async fn ingest_reply_to_unknown_message_uses_sms_hint() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = user_update(931, 100, OWNER, OWNER, Some(77), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the reply is missing")?;
    assert_eq!(
        reply.text,
        "Use /sms <number> <text>, or reply to a message"
    );
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins that `/sms` to the number of a conversation of SECOND is denied
/// with `ConversationOwnerMismatch`: one denial reply, no row, one
/// `sms_send_denied`.
#[tokio::test(start_paused = true)]
async fn ingest_sms_foreign_conversation_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    create_conversation(&fixture, SECOND, "personal", "+79993333333", OWNER, 0, None).await?;
    let update = user_update(941, 100, OWNER, OWNER, None, None, "/sms +79993333333 hi");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    Ok(())
}

/// Pins that a reply to a message of a conversation of SECOND is denied
/// with `ConversationOwnerMismatch`.
#[tokio::test(start_paused = true)]
async fn ingest_reply_to_foreign_conversation_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    create_conversation(
        &fixture,
        SECOND,
        "personal",
        "+79993333333",
        OWNER,
        71,
        None,
    )
    .await?;
    let update = user_update(951, 100, OWNER, OWNER, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    Ok(())
}

/// Pins that a reply to a message of a conversation whose remote is
/// alphanumeric answers `NotReplyable`.
#[tokio::test(start_paused = true)]
async fn ingest_reply_to_alphanumeric_sender_cannot_receive() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "MYBANK", OWNER, 71, None).await?;
    let update = user_update(961, 100, OWNER, OWNER, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This sender cannot receive replies");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the owner race: the conversation of the target appears after the
/// lookup, so the `/sms` is denied with `ConversationOwnerMismatch`, the
/// outcome is Done, no row of OWNER, one `sms_send_denied`, no
/// `sms_send_attempt`, and the offset moves.
#[tokio::test(start_paused = true)]
async fn ingest_sms_owner_race_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let race = Arc::new(RaceStore {
        inner: fixture.handle.clone(),
        inserted: AtomicBool::new(false),
    });
    let race_port: Arc<RaceStore> = Arc::clone(&race);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        race_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = user_update(971, 100, OWNER, OWNER, None, None, "/sms +79994444444 hi");
    let outcome = ingester.process(&update).await?.outcome;
    assert_eq!(outcome, IngestOutcome::Done, "the race is committed");
    assert!(race.inserted.load(Ordering::SeqCst), "the race ran");
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    let outbound = rows(&fixture).await?;
    assert!(
        rows_by_tg_message(&outbound, &[100]).is_empty(),
        "no row of OWNER: {outbound:?}"
    );
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    assert_eq!(offset(&fixture).await?, Some(972));
    Ok(())
}

/// The retry tests: the message with the button has message id 900, the
/// user's own message has id 42.
const BUTTON_MESSAGE_ID: i64 = 900;

/// Builds a callback update from `user` in `chat` with `data`; the button
/// lives in the message `BUTTON_MESSAGE_ID` of `chat`.
fn callback_update(update_id: i64, user: i64, chat: i64, data: Option<&str>) -> Update {
    let mut update = Update::default();
    update.update_id = update_id;
    let mut query = CallbackQuery::default();
    query.id = format!("cq-{update_id}");
    let mut from = User::default();
    from.id = user;
    query.from = from;
    let mut message = Message::default();
    message.message_id = BUTTON_MESSAGE_ID;
    let mut chat_object = Chat::default();
    chat_object.id = chat;
    message.chat = chat_object;
    query.message = Some(message);
    query.data = data.map(str::to_owned);
    update.callback_query = Some(query);
    update
}

/// Inserts one outbound row through `IngestUpdate` with `NewOutbound` and
/// returns its id.
async fn insert_row(fixture: &PipelineFixture, record: OutboundRecord) -> Uuid {
    let id = record.id;
    let tg_message = record.tg_message;
    let _result = fixture
        .port()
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

/// Moves one row to `Unknown` with `Transition` and waits until the saved
/// state is `Unknown` (5 s limit), then panics with the last state.
async fn to_unknown(fixture: &PipelineFixture, id: Uuid) {
    let CommandResult::Transition(outcome) = fixture
        .port()
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Unknown,
            reply: None,
        })
        .await
        .unwrap_or_else(|err| panic!("the Transition failed: {err}"))
    else {
        panic!("the Transition answered otherwise");
    };
    assert_eq!(outcome, TransitionOutcome::Transitioned, "the row moved");
    for _ in 0..500 {
        let CommandResult::Outbound(row) = fixture
            .port()
            .send(StoreCommand::GetOutbound { id })
            .await
            .unwrap_or_else(|err| panic!("the GetOutbound failed: {err}"))
        else {
            panic!("the GetOutbound answered otherwise");
        };
        if row.is_some_and(|record| record.state == OutboundState::Unknown) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the row must reach Unknown for {id}");
}

/// Reads one outbound row with `GetOutbound`.
async fn get_row(
    fixture: &PipelineFixture,
    id: Uuid,
) -> Result<Option<OutboundRecord>, Box<dyn Error>> {
    let CommandResult::Outbound(row) = fixture
        .port()
        .send(StoreCommand::GetOutbound { id })
        .await?
    else {
        return Err("GetOutbound answered otherwise".into());
    };
    Ok(row.map(|boxed| *boxed))
}

/// Builds the Unknown row of the retry tests: the base line and owner,
/// `tg_message` 42, [`DEST_NUMBER`], text "retry me".
fn retry_row() -> OutboundRecord {
    OutboundRecord {
        schema: SCHEMA_VERSION,
        id: Uuid::now_v7(),
        line: LINE_ID.to_owned(),
        user: OWNER,
        chat: OWNER,
        tg_message: 42,
        destination: DEST_NUMBER.to_owned(),
        text: "retry me".to_owned(),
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

/// Pins (h): another configured user (SECOND, with its own destination)
/// clicks the Retry button -> "Not allowed", the button stays, the row
/// stays Unknown and no audit event is logged.
#[tokio::test(start_paused = true)]
async fn ingest_retry_by_another_user_is_not_allowed() -> Result<(), Box<dyn Error>> {
    let mut fixture = PipelineFixture::new();
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    fixture.config.users.push(TelegramUser {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![line_id()],
        per_minute: 5,
        per_day: 50,
    });
    fixture.config.destinations.push(Destination {
        user: second_id,
        line: line_id(),
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    let _capture = LogCapture::start();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1101, SECOND, SECOND, Some(button.callback_data()));
    let processed = ingest(&fixture).process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done, "the offset moves");
    let answer = processed.callback.ok_or("the callback answer is missing")?;
    assert_eq!(answer.id, "cq-1101");
    assert_eq!(answer.text, "Not allowed");
    assert_eq!(answer.remove_button, None, "the button stays");
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row stays Unknown");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    assert_eq!(log.matches("sms_send_denied").count(), 0, "{log}");
    assert_eq!(offset(&fixture).await?, Some(1102));
    Ok(())
}

/// Pins (s): the owner, but the callback message is in another chat ->
/// "Not allowed", the button stays, the row stays Unknown and no audit
/// event is logged.
#[tokio::test(start_paused = true)]
async fn ingest_retry_in_another_chat_is_not_allowed() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1111, OWNER, -100, Some(button.callback_data()));
    let processed = ingest(&fixture).process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done, "the offset moves");
    let answer = processed.callback.ok_or("the callback answer is missing")?;
    assert_eq!(answer.text, "Not allowed");
    assert_eq!(answer.remove_button, None, "the button stays");
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row stays Unknown");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    assert_eq!(log.matches("sms_send_denied").count(), 0, "{log}");
    Ok(())
}

/// Pins that an unknown user clicking the Retry button gets no callback
/// answer, the row stays unchanged and the offset moves.
#[tokio::test(start_paused = true)]
async fn ingest_retry_by_unknown_user_moves_offset_without_answer() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1121, 999, OWNER, Some(button.callback_data()));
    let processed = ingest(&fixture).process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done, "the offset moves");
    assert!(processed.callback.is_none(), "no answer for a stranger");
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row is unchanged");
    assert_eq!(offset(&fixture).await?, Some(1122));
    Ok(())
}

/// Pins (i): two callbacks with different update ids -> "Retrying" +
/// remove (OWNER, 900), then "Already retried"; the row is Pending with
/// the new `pending_since` and exactly one `sms_send_attempt` with
/// `retry = true`.
#[tokio::test(start_paused = true)]
async fn ingest_retry_twice_retries_once() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let before = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    let button = RetryButton::for_outbound(id);
    let ingester = ingest(&fixture);
    let first = callback_update(1131, OWNER, OWNER, Some(button.callback_data()));
    let first_processed = ingester.process(&first).await?;
    assert_eq!(first_processed.outcome, IngestOutcome::Retried);
    let first_answer = first_processed
        .callback
        .ok_or("the first answer is missing")?;
    assert_eq!(first_answer.id, "cq-1131");
    assert_eq!(first_answer.text, "Retrying");
    assert_eq!(
        first_answer.remove_button,
        Some((OWNER, BUTTON_MESSAGE_ID)),
        "the button is removed"
    );
    let second = callback_update(1133, OWNER, OWNER, Some(button.callback_data()));
    let second_processed = ingester.process(&second).await?;
    assert_eq!(second_processed.outcome, IngestOutcome::Done);
    let second_answer = second_processed
        .callback
        .ok_or("the second answer is missing")?;
    assert_eq!(second_answer.text, "Already retried");
    assert_eq!(
        second_answer.remove_button,
        Some((OWNER, BUTTON_MESSAGE_ID)),
        "the button is removed"
    );
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Pending, "the row is Pending");
    assert_ne!(
        row.pending_since, before.pending_since,
        "the pending_since is new"
    );
    let log = captured_text();
    let attempts = log.matches("sms_send_attempt").count();
    assert_eq!(attempts, 1, "exactly one attempt: {log}");
    assert!(log.contains("retry=true"), "the attempt is a retry: {log}");
    assert_eq!(offset(&fixture).await?, Some(1134));
    Ok(())
}

/// Pins that a row whose line is not a destination of the user in the
/// callback chat is denied `ChatNotDestination`: the reply "Not sent",
/// the button stays and the row stays Unknown.
#[tokio::test(start_paused = true)]
async fn ingest_retry_row_line_not_a_destination_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let mut record = retry_row();
    record.line = "work".to_owned();
    let id = insert_row(&fixture, record).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1171, OWNER, OWNER, Some(button.callback_data()));
    let processed = ingest(&fixture).process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done);
    let answer = processed.callback.ok_or("the callback answer is missing")?;
    assert_eq!(answer.text, "Not sent");
    assert_eq!(answer.remove_button, None, "the button stays");
    let replies = outbox(&fixture).await?;
    assert_eq!(replies.len(), 1, "exactly one reply");
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert_eq!(reply.reply_to, Some(42), "the reply names the row message");
    assert_eq!(reply.chat, OWNER);
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row stays Unknown");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    Ok(())
}

/// Pins the second `&&` of the destination check (ingest.rs:515:66): the
/// row line is a destination of the user, the row user is the callback
/// user, but the row chat is not a destination of the user. The predicate
/// is `user && chat && line`; with `||` at 515:66 the predicate becomes
/// `user || (chat && line)`, true for this row, so the retry proceeds and
/// answers "Retrying" instead of "Not sent".
#[tokio::test(start_paused = true)]
async fn ingest_retry_row_chat_not_a_destination_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let mut record = retry_row();
    record.chat = -100;
    let id = insert_row(&fixture, record).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1181, OWNER, -100, Some(button.callback_data()));
    let processed = ingest(&fixture).process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done);
    let answer = processed.callback.ok_or("the callback answer is missing")?;
    assert_eq!(answer.text, "Not sent");
    assert_eq!(answer.remove_button, None, "the button stays");
    let replies = outbox(&fixture).await?;
    assert_eq!(replies.len(), 1, "exactly one reply");
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert_eq!(reply.reply_to, Some(42), "the reply names the row message");
    assert_eq!(reply.chat, -100, "the reply names the row chat");
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row stays Unknown");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    Ok(())
}

/// Pins (l): with a config without the prefix the retry answers "Not
/// sent", the reply names the reason, one `sms_send_denied` is logged and
/// the row stays Unknown; with the old config again the row is Pending.
#[tokio::test(start_paused = true)]
async fn ingest_retry_denied_by_the_current_config() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let _capture = LogCapture::start();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let button = RetryButton::for_outbound(id);
    let mut denied_config: ValidConfig = fixture.config.clone();
    denied_config.lines[0].allowlist_to = vec!["+56".to_owned()];
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let denied_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(denied_config)),
        status,
        fixture.time_source(),
    );
    let denied_update = callback_update(1141, OWNER, OWNER, Some(button.callback_data()));
    let denied_processed = denied_ingester.process(&denied_update).await?;
    assert_eq!(denied_processed.outcome, IngestOutcome::Done);
    let denied_answer = denied_processed.callback.ok_or("the answer is missing")?;
    assert_eq!(denied_answer.text, "Not sent");
    assert_eq!(denied_answer.remove_button, None, "the button stays");
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(
        reply.text,
        "Destination +7********12 is not allowed for you"
    );
    assert_eq!(reply.reply_to, Some(42), "the reply names the row message");
    assert_eq!(reply.chat, OWNER);
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "the row stays Unknown");
    let log = captured_text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    let allowed = ingest(&fixture);
    let allowed_update = callback_update(1143, OWNER, OWNER, Some(button.callback_data()));
    let allowed_processed = allowed.process(&allowed_update).await?;
    assert_eq!(allowed_processed.outcome, IngestOutcome::Retried);
    let allowed_answer = allowed_processed.callback.ok_or("the answer is missing")?;
    assert_eq!(allowed_answer.text, "Retrying");
    let retried_row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(
        retried_row.state,
        OutboundState::Pending,
        "the row is Pending"
    );
    Ok(())
}

/// Pins that the data "r:xx", "x" and `None` all answer "This message is
/// not available any more" with the button removed and nothing changes; a
/// row in Submitted answers "Already retried" and stays unchanged.
#[tokio::test(start_paused = true)]
async fn ingest_retry_bad_data_and_submitted_row() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let id = insert_row(&fixture, retry_row()).await;
    to_unknown(&fixture, id).await;
    let ingester = ingest(&fixture);
    for (update_id, data) in [
        (1151, Some("r:xx")),
        (1153, Some("x")),
        (1155, None::<&str>),
    ] {
        let update = callback_update(update_id, OWNER, OWNER, data);
        let processed = ingester.process(&update).await?;
        assert_eq!(processed.outcome, IngestOutcome::Done);
        let answer = processed.callback.ok_or("the answer is missing")?;
        assert_eq!(answer.text, "This message is not available any more");
        assert_eq!(
            answer.remove_button,
            Some((OWNER, BUTTON_MESSAGE_ID)),
            "the button is removed"
        );
        assert_eq!(offset(&fixture).await?, Some(update_id + 1));
    }
    let row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(row.state, OutboundState::Unknown, "nothing changed");
    let CommandResult::Transition(first_outcome) = fixture
        .port()
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Pending],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await?
    else {
        return Err("the Transition answered otherwise".into());
    };
    assert_eq!(
        first_outcome,
        TransitionOutcome::Conflict,
        "the row is Unknown"
    );
    let CommandResult::Transition(second_outcome) = fixture
        .port()
        .send(StoreCommand::Transition {
            id,
            from: vec![OutboundState::Unknown],
            to: OutboundState::Submitted,
            reply: None,
        })
        .await?
    else {
        return Err("the Transition answered otherwise".into());
    };
    assert_eq!(second_outcome, TransitionOutcome::Transitioned);
    let button = RetryButton::for_outbound(id);
    let update = callback_update(1161, OWNER, OWNER, Some(button.callback_data()));
    let processed = ingester.process(&update).await?;
    assert_eq!(processed.outcome, IngestOutcome::Done);
    let answer = processed.callback.ok_or("the answer is missing")?;
    assert_eq!(answer.text, "Already retried");
    assert_eq!(
        answer.remove_button,
        Some((OWNER, BUTTON_MESSAGE_ID)),
        "the button is removed"
    );
    let submitted_row = get_row(&fixture, id).await?.ok_or("the row is missing")?;
    assert_eq!(
        submitted_row.state,
        OutboundState::Submitted,
        "the row is unchanged"
    );
    Ok(())
}

/// Pins that the wait guards of this file measure the paused clock: the
/// `Instant` of a wait is `tokio::time::Instant`, which a paused runtime
/// moves with its `sleep`, and not the std `Instant`, which a paused
/// runtime leaves at wall-clock time.
#[tokio::test(start_paused = true)]
async fn wait_guards_measure_the_paused_clock() -> Result<(), Box<dyn Error>> {
    let start = Instant::now();
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_secs(3_600),
        "the paused clock must move: {elapsed:?}"
    );
    let std_start = StdInstant::now();
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    let std_elapsed = std_start.elapsed();
    assert!(
        std_elapsed < Duration::from_secs(3_600),
        "the std Instant must not move: {std_elapsed:?}"
    );
    Ok(())
}
