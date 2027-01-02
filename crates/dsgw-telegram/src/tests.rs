//! Unit tests of the telegram client (plan todo 20): the `FakeBotApi`
//! scenarios (`getUpdates` parse, no `parse_mode`, 429 `retry_after` with
//! a fake clock, 409 conflict, closed-port network error, HTTP CONNECT
//! proxy) and the QA failure (`message thread not found` →
//! [`ApiError::ThreadNotFound`]).
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    reason = "test code imports from std for brevity"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]

use core::{error::Error, time::Duration};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

use dsgw_observe::Metrics;
use dsgw_testkit::{FakeBotApi, ScriptedResponse};
use dsgw_tls::{KxObserver, PqMode, TlsPolicy, client_config};
use rustls::NamedGroup;
use serde::de::Error as DeError;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    time::{sleep, timeout},
};

use crate::{
    AnswerCallbackQuery, ApiError, BanChatMember, BotClient, BotCommand, Chat, ChatMember, Clock,
    CountingObserver, CreateForumTopic, EditMessageReplyMarkup, GetChat, GetChatMember,
    GetChatMemberCount, InlineKeyboardButton, InlineKeyboardMarkup, Message, PqFallback,
    ReactionType, SendMessage, SetMessageReaction, SetMyCommands, SystemClock, TelegramError,
    UnbanChatMember, User, limiter::RateLimiter,
};

/// The hang guard of every test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The fixture bot token (never appears in a logged URL).
const TOKEN: &str = "123456:TEST-TOKEN-abcdef";

/// A fake clock: `now` is set by the test, `sleep` records the deadline
/// and advances `now` to it (no real time passes).
#[derive(Debug)]
struct FakeClock {
    /// The current instant.
    now: Mutex<Instant>,
    /// Every deadline `sleep` was asked for, in order.
    sleeps: Mutex<Vec<Instant>>,
}

impl FakeClock {
    /// A clock at `now`.
    fn new(now: Instant) -> Self {
        Self {
            now: Mutex::new(now),
            sleeps: Mutex::new(Vec::new()),
        }
    }

    /// The recorded sleep deadlines.
    fn sleeps(&self) -> Vec<Instant> {
        let recorded = self.sleeps.lock().unwrap_or_else(PoisonError::into_inner);
        Vec::from(recorded.as_slice())
    }

    /// Moves the clock forward by `delta` (the program time).
    fn advance(&self, delta: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        let advanced = now.checked_add(delta).unwrap_or(*now);
        *now = advanced;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sleep(&self, deadline: Instant) {
        self.sleeps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(deadline);
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
    }
}

/// A no-op key-exchange observer.
#[derive(Debug)]
struct NoopObserver;

impl KxObserver for NoopObserver {
    fn completed(&self, _endpoint: &str, _group: NamedGroup) {}
}

/// Builds a [`BotClient`] against `api_base_url` with the real TLS
/// configs and the given clock.
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
fn build_client(
    api_base_url: &str,
    proxy_url: Option<&str>,
    clock: &Arc<dyn Clock>,
    metrics: Option<&Arc<Metrics>>,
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
        proxy_url,
        &prefer,
        Some(&off),
        clock,
        &counting,
        metrics,
        Duration::from_secs(3_600_u64),
    )
}

/// Builds a client against `api_base_url` with a real clock and a small
/// per-request limit (the hang tests).
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
fn build_client_with_limit(
    api_base_url: &str,
    request_limit: Duration,
) -> Result<BotClient, TelegramError> {
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut client = build_client(api_base_url, None, &system_clock, None)?;
    client.set_request_limit(request_limit);
    Ok(client)
}

/// A server that accepts every connection and never answers: the request
/// hangs until the client's own limit fires.
///
/// # Errors
///
/// Propagates the accept errors.
async fn silent_server(listener: TcpListener) -> Result<(), Box<dyn Error + Send + Sync>> {
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        drop(tokio::spawn(async move {
            let mut buf = vec![0_u8; 4_096];
            while stream.read(&mut buf).await.unwrap_or(0) > 0 {}
        }));
    }
}

/// A server that answers with `content-length: 100` and three octets, then
/// closes the socket: the body read ends in a `Network` error whose source
/// chain carries no token.
///
/// # Errors
///
/// Propagates the accept and write errors.
async fn truncated_server(listener: TcpListener) -> Result<(), Box<dyn Error + Send + Sync>> {
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        drop(tokio::spawn(async move {
            let _write = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nabc")
                .await;
            let _flush = stream.shutdown().await;
        }));
    }
}

/// A server that reads the request, waits `first`, writes the response
/// headers, waits `second`, then writes the body: the send phase and the
/// body read share ONE time limit, so `first + second > limit` times out
/// even though each phase alone stays under `limit`.
///
/// # Errors
///
/// Propagates the accept, read and write errors.
async fn slow_server(
    listener: TcpListener,
    first: Duration,
    second: Duration,
    headers: &'static [u8],
    body: &'static [u8],
) -> Result<(), Box<dyn Error + Send + Sync>> {
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        let delayed = tokio::spawn(async move {
            let mut buf = vec![0_u8; 4_096];
            let _read = stream.read(&mut buf).await;
            sleep(first).await;
            let _headers_write = stream.write_all(headers).await;
            sleep(second).await;
            let _body_write = stream.write_all(body).await;
            let _flush = stream.shutdown().await;
        });
        drop(delayed);
    }
}

/// Builds a client against the fake with a real clock.
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
fn client_for(fake: &FakeBotApi) -> Result<BotClient, TelegramError> {
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    build_client(&fake.base_url(), None, &system_clock, None)
}

/// `getUpdates` parses the queued updates into the typed [`Update`](crate::Update)s.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn get_updates_parses_typed_updates() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.push_update(json!({
        "update_id": 7_i32,
        "message": {
            "message_id": 10_i32,
            "chat": { "id": 100_i32, "type": "private" },
            "text": "hello",
        },
    }));
    fake.push_update(json!({
        "update_id": 8_i32,
        "callback_query": {
            "id": "cb-1",
            "from": { "id": 5_i32, "first_name": "Ann" },
            "data": "retry:42",
        },
    }));
    let client = client_for(&fake)?;

    let updates = timeout(
        TEST_TIMEOUT,
        client.get_updates(Some(6_i64), Some(0_u32), None),
    )
    .await??;
    assert_eq!(updates.len(), 1, "getUpdates returns the queued update");
    let update = updates.first().ok_or("getUpdates returned no update")?;
    assert_eq!(update.update_id, 7_i64, "the update_id is parsed");
    let message = update.message.as_ref().ok_or("the message is parsed")?;
    assert_eq!(message.message_id, 10_i64, "the message_id is parsed");
    assert_eq!(message.chat.id, 100_i64, "the chat id is parsed");
    assert_eq!(
        message.text.as_deref(),
        Some("hello"),
        "the message text is parsed"
    );

    let recorded = fake
        .wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded the getUpdates request");
    let requests = fake.requests();
    let request = requests.first().ok_or("the fake logged no request")?;
    assert_eq!(request.method, "getUpdates", "the method is getUpdates");
    assert_eq!(request.token, TOKEN, "the token is the path token");
    let offset = request.body.get("offset").ok_or("the offset is sent")?;
    assert_eq!(offset, &json!(6_i32), "the offset is sent");
    let allowed = request
        .body
        .get("allowed_updates")
        .ok_or("the allowed_updates are sent")?;
    assert_eq!(
        allowed,
        &json!([
            "message",
            "edited_message",
            "callback_query",
            "chat_member",
            "my_chat_member"
        ]),
        "the default allowed_updates are the five bridge types"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The `sendMessage` body carries no `parse_mode` key (plain text only,
/// D3, §R6.6).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn send_message_body_has_no_parse_mode() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 11_i32,
            "chat": { "id": 100_i32, "type": "private" },
        },
    }));
    let client = client_for(&fake)?;

    let request = SendMessage {
        chat_id: 100_i64,
        text: "hello".to_owned(),
        message_thread_id: None,
        reply_parameters: None,
        link_preview_options: None,
        reply_markup: None,
    };
    let message = timeout(TEST_TIMEOUT, client.send_message(&request)).await??;
    assert_eq!(message.message_id, 11_i64, "the sent message is decoded");

    let recorded = fake
        .wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded the sendMessage request");
    let requests = fake.requests();
    let recorded_request = requests.first().ok_or("the fake logged no request")?;
    assert_eq!(
        recorded_request.method, "sendMessage",
        "the method is sendMessage"
    );
    assert!(
        recorded_request.body.get("parse_mode").is_none(),
        "the sendMessage body carries no parse_mode key"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A 429 with `retry_after = 3` waits 3 s on the injected clock and then
/// retries once (the retry is not before clock+3 s).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn retry_after_waits_on_the_clock() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "getMe",
        ScriptedResponse::RetryAfter {
            retry_after: 3_u64,
            description: "Too Many Requests: retry after 3".to_owned(),
        },
    );
    let fake_clock = Arc::new(FakeClock::new(Instant::now()));
    let clock: Arc<dyn Clock> = Arc::<FakeClock>::clone(&fake_clock);
    let client = build_client(&fake.base_url(), None, &clock, None)?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let user = result??;
    assert_eq!(user.id, 42_i64, "the retry succeeds with the default body");

    let sleeps = fake_clock.sleeps();
    assert_eq!(
        sleeps.len(),
        1,
        "the client slept exactly once for the retry"
    );
    let slept = sleeps.first().copied().ok_or("no sleep was recorded")?;
    let deadline = clock
        .now()
        .checked_sub(Duration::from_secs(3_u64))
        .ok_or("the clock is before the retry deadline")?;
    assert!(
        slept >= deadline,
        "the retry happened no earlier than clock+3 s"
    );

    let recorded = fake
        .wait_for(|requests| requests.len() >= 2, Duration::from_secs(5))
        .await;
    assert!(recorded, "the client retried after the 429");

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A 409 becomes [`TelegramError::Conflict409`] with no internal retry.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn conflict_409_is_not_retried() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response("getUpdates", ScriptedResponse::Conflict);
    let client = client_for(&fake)?;

    let result = timeout(TEST_TIMEOUT, client.get_updates(None, None, None)).await;
    let error = result?;
    let Err(TelegramError::Conflict409) = error else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the 409 maps to Conflict409");
        }
    };

    let recorded = fake
        .wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded the getUpdates request");
    assert_eq!(
        fake.request_count(),
        1_usize,
        "the 409 is not retried internally"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A connect failure to a closed port surfaces as
/// [`TelegramError::Network`] whose Display and Debug carry no token (the
/// URL is stripped).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn closed_port_network_error_hides_the_token() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    drop(listener);
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&format!("http://{addr}"), None, &system_clock, None)?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let error = result?;
    let Err(TelegramError::Network { kind: _, source: _ }) = error else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the closed port maps to Network");
        }
    };
    let Some(network_error) = error.err() else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the error is Some");
        }
    };

    let display = network_error.to_string();
    let debug = format!("{network_error:?}");
    assert!(
        !display.contains(TOKEN),
        "the Display of the network error carries no token"
    );
    assert!(
        !debug.contains(TOKEN),
        "the Debug of the network error carries no token"
    );
    Ok(())
}

/// A server that accepts and never answers: the request ends in
/// [`TelegramError::Timeout`] (the client's own limit, not the test
/// hang guard).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn hung_server_times_out() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(silent_server(listener));
    let client = build_client_with_limit(&format!("http://{addr}"), Duration::from_millis(200))?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let error = result?;
    assert!(
        matches!(error, Err(TelegramError::Timeout)),
        "the hung server maps to Timeout, got {error:?}"
    );

    server.abort();
    Ok(())
}

/// A server that sends `content-length: 100` and three octets then closes:
/// the body read ends in [`TelegramError::Network`] whose `{:?}` and every
/// `source()` carry neither the token nor `/bot` (the URL is stripped).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn truncated_body_network_error_hides_the_token() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(truncated_server(listener));
    let client = build_client_with_limit(&format!("http://{addr}"), Duration::from_millis(200))?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let error = result?;
    let debug = format!("{error:?}");
    let Some(TelegramError::Network { kind: _, source }) = error.err() else {
        return Err(format!("the truncated body maps to Network, got {debug}").into());
    };
    assert!(
        !debug.contains(TOKEN),
        "the Debug of the network error carries no token"
    );
    assert!(
        !debug.contains("/bot"),
        "the Debug of the network error carries no /bot"
    );
    let mut chain = source.source();
    let mut checked = 1_u32;
    while let Some(cause) = chain {
        let cause_debug = format!("{cause:?}");
        assert!(
            !cause_debug.contains(TOKEN),
            "source {checked} carries no token"
        );
        assert!(
            !cause_debug.contains("/bot"),
            "source {checked} carries no /bot"
        );
        chain = cause.source();
        checked = checked.saturating_add(1_u32);
    }

    server.abort();
    Ok(())
}

/// A `getUpdates` result whose second element cannot be decoded: the other
/// two updates still arrive and the broken one keeps only its `update_id`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn broken_update_does_not_stop_the_others() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "getUpdates",
        ScriptedResponse::Fixed {
            body: json!({
                "ok": true,
                "result": [
                    {
                        "update_id": 7_i32,
                        "message": {
                            "message_id": 10_i32,
                            "chat": { "id": 100_i32, "type": "private" },
                            "text": "hello",
                        },
                    },
                    { "update_id": 8_i32, "message": 5_i32 },
                    {
                        "update_id": 9_i32,
                        "message": {
                            "message_id": 12_i32,
                            "chat": { "id": 101_i32, "type": "private" },
                            "text": "world",
                        },
                    },
                ],
            }),
            status: 200_u16,
        },
    );
    let client = client_for(&fake)?;

    let updates = timeout(
        TEST_TIMEOUT,
        client.get_updates(Some(6_i64), Some(0_u32), None),
    )
    .await??;
    assert_eq!(
        updates.len(),
        3,
        "the broken update does not stop the others"
    );
    let first = updates.first().ok_or("the first update is missing")?;
    assert_eq!(first.update_id, 7_i64, "the first update keeps its id");
    let first_message = first
        .message
        .as_ref()
        .ok_or("the first message is parsed")?;
    assert_eq!(
        first_message.message_id, 10_i64,
        "the first message is parsed"
    );
    let second = updates.get(1).ok_or("the second update is missing")?;
    assert_eq!(second.update_id, 8_i64, "the broken update keeps its id");
    assert!(
        second.message.is_none(),
        "the broken update keeps no message"
    );
    let third = updates.get(2).ok_or("the third update is missing")?;
    assert_eq!(third.update_id, 9_i64, "the third update keeps its id");
    let third_message = third
        .message
        .as_ref()
        .ok_or("the third message is parsed")?;
    assert_eq!(
        third_message.message_id, 12_i64,
        "the third message is parsed"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A nested `reply_to_message` JSON is parsed into the typed
/// [`Message::reply_to_message`].
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn reply_to_message_is_parsed() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 20_i32,
            "chat": { "id": 100_i32, "type": "private" },
            "text": "reply",
            "reply_to_message": {
                "message_id": 19_i32,
                "chat": { "id": 100_i32, "type": "private" },
                "text": "original",
            },
        },
    }));
    let client = client_for(&fake)?;

    let request = SendMessage::new(100_i64, "reply".to_owned());
    let message = timeout(TEST_TIMEOUT, client.send_message(&request)).await??;
    let reply = message
        .reply_to_message
        .as_ref()
        .ok_or("the nested reply_to_message is parsed")?;
    assert_eq!(reply.message_id, 19_i64, "the nested message_id is parsed");
    assert_eq!(
        reply.text.as_deref(),
        Some("original"),
        "the nested text is parsed"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The JSON of [`SendMessage::new`] carries no `parse_mode` and disables the
/// link preview.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn send_message_new_disables_link_preview() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 13_i32,
            "chat": { "id": 100_i32, "type": "private" },
        },
    }));
    let client = client_for(&fake)?;

    let request = SendMessage::new(100_i64, "hello".to_owned());
    let message = timeout(TEST_TIMEOUT, client.send_message(&request)).await??;
    assert_eq!(message.message_id, 13_i64, "the sent message is decoded");

    let recorded = fake
        .wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded the sendMessage request");
    let requests = fake.requests();
    let recorded_request = requests.first().ok_or("the fake logged no request")?;
    assert!(
        recorded_request.body.get("parse_mode").is_none(),
        "the sendMessage body carries no parse_mode key"
    );
    let link_preview = recorded_request
        .body
        .get("link_preview_options")
        .ok_or("the link_preview_options are sent")?;
    assert_eq!(
        link_preview,
        &json!({ "is_disabled": true }),
        "the link preview is disabled"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The send phase and the body read share ONE time limit: the server
/// spends 150 ms on the headers and 150 ms on the body (each phase under
/// the 200 ms limit, 300 ms total over it), so the call must time out.
/// Two separate per-phase limits would let it through.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn send_and_body_read_share_one_limit() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let headers = b"HTTP/1.1 200 OK\r\ncontent-length: 48\r\n\r\n";
    let body = br#"{"ok":true,"result":{"id":1,"first_name":"bot"}}"#;
    let server = tokio::spawn(slow_server(
        listener,
        Duration::from_millis(150_u64),
        Duration::from_millis(150_u64),
        headers,
        body,
    ));
    let client = build_client_with_limit(&format!("http://{addr}"), Duration::from_millis(200))?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let error = result?;
    assert!(
        matches!(error, Err(TelegramError::Timeout)),
        "one shared limit fires before 2x limit, got {error:?}"
    );

    server.abort();
    Ok(())
}

/// [`SendMessage::reply_to`] takes the message id as `Option<i64>` and
/// turns it into `reply_parameters` (the step's builder shape).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn reply_to_builder_takes_a_message_id() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 14_i32,
            "chat": { "id": 100_i32, "type": "private" },
        },
    }));
    let client = client_for(&fake)?;

    let request = SendMessage::new(100_i64, "reply".to_owned()).reply_to(Some(19_i64));
    let message = timeout(TEST_TIMEOUT, client.send_message(&request)).await??;
    assert_eq!(message.message_id, 14_i64, "the sent message is decoded");

    let recorded = fake
        .wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded the sendMessage request");
    let requests = fake.requests();
    let recorded_request = requests.first().ok_or("the fake logged no request")?;
    let reply_parameters = recorded_request
        .body
        .get("reply_parameters")
        .ok_or("the reply_parameters are sent")?;
    assert_eq!(
        reply_parameters,
        &json!({ "message_id": 19_i64 }),
        "reply_to(Some(19)) becomes reply_parameters.message_id = 19"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The compile-time check: the future of `send_message` is `Send`.
#[tokio::test(start_paused = true)]
async fn send_message_future_is_send() -> Result<(), Box<dyn Error>> {
    fn assert_send<T>(_: &T)
    where
        T: Send,
    {
    }
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client("https://api.telegram.org", None, &system_clock, None)?;
    let request = SendMessage::new(100_i64, "hello".to_owned());
    let future = BotClient::send_message(&client, &request);
    assert_send(&future);
    Ok(())
}

/// A fake HTTP CONNECT proxy records the CONNECT line (the proxy URL from
/// the secret proxy file, §R12).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn proxy_config_records_the_connect_line() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let proxy = tokio::spawn(proxy_task(listener));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(
        "https://127.0.0.1:1",
        Some(&format!("http://{proxy_addr}")),
        &system_clock,
        None,
    )?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let error = result?;
    let Err(TelegramError::Network { kind: _, source: _ }) = error else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the proxy connection fails after the CONNECT");
        }
    };

    let connect = proxy
        .await
        .map_err(|source| -> Box<dyn Error> { source.into() })?
        .map_err(|source| -> Box<dyn Error> { source })?;
    assert!(
        connect.starts_with("CONNECT 127.0.0.1:1 "),
        "the proxy recorded the CONNECT line: {connect}"
    );
    Ok(())
}

/// The QA failure: `{"ok":false,"error_code":400,"description":"Bad
/// Request: message thread not found"}` classifies to
/// [`ApiError::ThreadNotFound`].
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn thread_not_found_is_typed() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "sendMessage",
        ScriptedResponse::BadRequest {
            description: "Bad Request: message thread not found".to_owned(),
        },
    );
    let client = client_for(&fake)?;

    let request = SendMessage {
        chat_id: 100_i64,
        text: "hello".to_owned(),
        message_thread_id: Some(42_i32),
        reply_parameters: None,
        link_preview_options: None,
        reply_markup: None,
    };
    let result = timeout(TEST_TIMEOUT, client.send_message(&request)).await;
    let error = result?;
    let Err(TelegramError::Api {
        code: _,
        description: _,
        retry_after: _,
        migrate_to_chat_id: _,
        kind: _,
    }) = error
    else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the 400 maps to Api");
        }
    };
    let Some(api_error) = error.err() else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the error is Some");
        }
    };
    let TelegramError::Api {
        code: _,
        description: _,
        retry_after: _,
        migrate_to_chat_id: _,
        kind,
    } = api_error
    else {
        #[expect(clippy::unreachable, reason = "a never branch carries the message")]
        {
            unreachable!("the error is Api")
        }
    };
    assert_eq!(
        kind,
        ApiError::ThreadNotFound,
        "the description classifies to ThreadNotFound"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The rate limiter: a second private-chat send waits 1 s on the injected
/// clock.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn rate_limiter_waits_on_the_clock() -> Result<(), Box<dyn Error>> {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Instant::now()));
    let limiter = RateLimiter::new(Arc::clone(&clock));
    let first = limiter.wait_until(100_i64, false);
    assert_eq!(first, clock.now(), "the first send has a token");
    limiter.record_send(100_i64, false);

    let second = limiter.wait_until(100_i64, false);
    let deadline = clock
        .now()
        .checked_add(Duration::from_secs(1_u64))
        .ok_or("the clock is before the deadline")?;
    assert!(
        second >= deadline,
        "the second send waits at least 1 s (private chat 1/s)"
    );
    Ok(())
}

/// The group bucket refills at 20 messages per minute: after one group
/// send, 1.5 s of refill leave 0.5 tokens and the next send waits until
/// exactly 3 s after the first one.
///
/// # Errors
///
/// Propagates the clock deadline arithmetic.
#[tokio::test(start_paused = true)]
async fn group_bucket_refills_at_twenty_per_minute() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let limiter = RateLimiter::new(Arc::<FakeClock>::clone(&clock));
    limiter.record_send(100_i64, true);
    let start = clock.now();
    clock.advance(Duration::from_millis(1_500_u64));
    let deadline = limiter.wait_until(100_i64, true);
    let expected = start
        .checked_add(Duration::from_secs(3_u64))
        .ok_or("the clock is before the deadline")?;
    let tolerance = Duration::from_micros(10_u64);
    let lower = expected
        .checked_sub(tolerance)
        .ok_or("the deadline is before the tolerance")?;
    let upper = expected
        .checked_add(tolerance)
        .ok_or("the clock is before the deadline")?;
    assert!(
        deadline >= lower && deadline <= upper,
        "0.5 tokens refill in 1.5 s: {deadline:?} not within {tolerance:?} of {expected:?}"
    );
    Ok(())
}

/// `record_global` drains the global bucket: 31 calls on a frozen clock
/// leave -1 tokens, so the next global wait is exactly 2 * 33 ms.
///
/// # Errors
///
/// Propagates the clock deadline arithmetic.
#[tokio::test(start_paused = true)]
async fn record_global_drains_the_global_bucket() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let limiter = RateLimiter::new(Arc::<FakeClock>::clone(&clock));
    let now = clock.now();
    for _ in 0..31_u32 {
        limiter.record_global();
    }
    let deadline = limiter.wait_until_global();
    let expected = now
        .checked_add(Duration::from_millis(66_u64))
        .ok_or("the clock is before the deadline")?;
    let tolerance = Duration::from_micros(10_u64);
    let lower = expected
        .checked_sub(tolerance)
        .ok_or("the deadline is before the tolerance")?;
    let upper = expected
        .checked_add(tolerance)
        .ok_or("the clock is before the deadline")?;
    assert!(
        deadline >= lower && deadline <= upper,
        "2 missing tokens at 33 ms each: {deadline:?} not within {tolerance:?} of {expected:?}"
    );
    Ok(())
}

/// The global bucket allows a burst of 30 calls, and idle time never saves
/// up more than that: the 31st call waits exactly one refill period.
///
/// # Errors
///
/// Propagates the clock deadline arithmetic.
#[tokio::test(start_paused = true)]
async fn the_global_burst_is_thirty_calls() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let limiter = RateLimiter::new(Arc::<FakeClock>::clone(&clock));
    clock.advance(Duration::from_secs(3_600_u64));
    let now = clock.now();
    for call in 1..=30_u32 {
        assert_eq!(limiter.wait_until_global(), now, "call {call} may go");
        limiter.record_global();
    }
    assert_eq!(
        limiter.wait_until_global(),
        now.checked_add(Duration::from_millis(33_u64))
            .ok_or("the clock is before the deadline")?,
        "the 31st call waits"
    );
    Ok(())
}

/// A bucket taken at the largest instant the clock can reach still moves
/// one refill period ahead on every `take`: thirty takes push the debt
/// one period past the burst, so `wait_until_global` reports that exact
/// deadline, and the clock catching up with it makes the next call go.
///
/// # Errors
///
/// Propagates the clock deadline arithmetic.
#[tokio::test(start_paused = true)]
async fn a_bucket_at_the_instant_max_still_moves_on_take() -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let now = clock.now();
    let limiter = RateLimiter::new(Arc::<FakeClock>::clone(&clock));
    // The largest instant the clock can reach: double the delta until the
    // addition overflows, keeping the last instant that still fits (the
    // loop ends on the overflow, never by running out).
    let mut delta = Duration::from_secs(1_u64);
    let mut last = now;
    while let Some(instant) = now.checked_add(delta) {
        last = instant;
        delta = delta.saturating_mul(2_u32);
    }
    clock.advance(last.saturating_duration_since(now));
    let max = clock.now();
    assert_eq!(max, last, "the clock sits at the largest reachable instant");
    for _ in 1..=30_u32 {
        limiter.record_global();
    }
    let deadline = max
        .checked_add(Duration::from_millis(33_u64))
        .ok_or("the clock is before the deadline")?;
    assert_eq!(
        limiter.wait_until_global(),
        deadline,
        "thirty takes at the largest instant push the debt one period past the burst"
    );
    clock.advance(Duration::from_millis(33_u64));
    assert_eq!(
        limiter.wait_until_global(),
        clock.now(),
        "the clock catches up with the deadline"
    );
    Ok(())
}

/// `chat_buckets` reports the exact per-chat state: after one private and
/// one group send each bucket needs one refill period to be full again,
/// keyed by the chat id.
#[tokio::test(start_paused = true)]
async fn chat_buckets_reports_the_exact_token_state() {
    let limiter = RateLimiter::new(Arc::new(FakeClock::new(Instant::now())));
    limiter.record_send(100_i64, false);
    limiter.record_send(-100_i64, true);
    let mut buckets = limiter.chat_buckets();
    buckets.sort_unstable();
    assert_eq!(
        buckets,
        vec![
            (-100_i64, Duration::from_secs(3_u64)),
            (100_i64, Duration::from_secs(1_u64)),
        ],
        "both buckets are drained and keyed by chat id"
    );
}

/// The membership calls (getChat, getChatMember, getChatMemberCount,
/// banChatMember, unbanChatMember) take only the global token, not the
/// per-chat message token: after the only chat token is spent, the five
/// membership calls sleep zero times and a second send still waits on the
/// chat bucket.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn membership_calls_skip_the_message_limit() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.forum_fixture(-100_i64, 42_i64, 7_i64);
    let fake_clock = Arc::new(FakeClock::new(Instant::now()));
    let clock: Arc<dyn Clock> = Arc::<FakeClock>::clone(&fake_clock);
    let client = build_client(&fake.base_url(), None, &clock, None)?;

    let _message: Message = timeout(
        TEST_TIMEOUT,
        client.send_message(&SendMessage::new(-100_i64, "one".to_owned())),
    )
    .await??;

    let _chat: Chat = timeout(TEST_TIMEOUT, client.get_chat(&GetChat::new(-100_i64))).await??;
    let _member: ChatMember = timeout(
        TEST_TIMEOUT,
        client.get_chat_member(&GetChatMember::new(-100_i64, 7_i64)),
    )
    .await??;
    let _count: u32 = timeout(
        TEST_TIMEOUT,
        client.get_chat_member_count(&GetChatMemberCount::new(-100_i64)),
    )
    .await??;
    let _banned: bool = timeout(
        TEST_TIMEOUT,
        client.ban_chat_member(&BanChatMember::new(-100_i64, 9_i64)),
    )
    .await??;
    let _unbanned: bool = timeout(
        TEST_TIMEOUT,
        client.unban_chat_member(&UnbanChatMember::new(-100_i64, 9_i64, true)),
    )
    .await??;

    assert!(
        fake_clock.sleeps().is_empty(),
        "the membership calls slept no time"
    );

    let _second: Message = timeout(
        TEST_TIMEOUT,
        client.send_message(&SendMessage::new(-100_i64, "two".to_owned())),
    )
    .await??;
    assert_eq!(
        fake_clock.sleeps().len(),
        1,
        "the second send waits on the chat bucket"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The metrics: a successful call records `dsgw_telegram_requests_total`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn metrics_record_the_request() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": { "id": 1_i32, "first_name": "Bot", "is_bot": true },
    }));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics))?;

    let _user: User = timeout(TEST_TIMEOUT, client.get_me()).await??;

    let text = metrics.encode_text()?;
    assert!(
        text.contains("dsgw_telegram_requests_total"),
        "the telegram requests family is recorded: {text}"
    );
    assert!(
        text.contains(r#"method="getMe""#),
        "the getMe method label is recorded: {text}"
    );
    assert!(
        text.contains(r#"result="ok""#),
        "the ok result label is recorded: {text}"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// Every `telegram_method` match arm maps its method name to the exact
/// metric label: `deleteWebhook`, `sendMessage`, `setMessageReaction`,
/// `answerCallbackQuery`, `editMessageReplyMarkup`, `createForumTopic`,
/// `getChat` and `getChatMember` each count as their own
/// `dsgw_telegram_requests_total{method=...}` label, never as `other`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn every_method_maps_to_its_own_metric_label() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_chat(
        -100_i64,
        json!({
            "id": -100_i64,
            "type": "supergroup",
            "title": "Ops",
            "is_forum": true,
        }),
    );
    fake.set_member(
        -100_i64,
        42_i64,
        json!({
            "status": "member",
            "user": { "id": 42_i64, "first_name": "Ann" },
        }),
    );
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics))?;

    timeout(TEST_TIMEOUT, client.delete_webhook(false)).await??;
    let sent = timeout(
        TEST_TIMEOUT,
        client.send_message(&SendMessage::new(-100_i64, "hi".to_owned())),
    )
    .await??;
    assert_eq!(sent.message_id, 1_000_i64, "the fake answers the send");
    let reacted = timeout(
        TEST_TIMEOUT,
        client.set_message_reaction(&SetMessageReaction::new(
            -100_i64,
            7_i64,
            vec![ReactionType::Emoji {
                emoji: "\u{1F44D}".to_owned(),
            }],
            None,
        )),
    )
    .await??;
    assert!(reacted, "the fake answers the reaction");
    let answered = timeout(
        TEST_TIMEOUT,
        client.answer_callback_query(&AnswerCallbackQuery::new("cb-1".to_owned(), None, None)),
    )
    .await??;
    assert!(answered, "the fake answers the callback query");
    let edited = timeout(
        TEST_TIMEOUT,
        client.edit_message_reply_markup(&EditMessageReplyMarkup::new(-100_i64, 7_i64, None)),
    )
    .await??;
    assert_eq!(edited.message_id, 7_i64, "the fake answers the edit");
    let topic = timeout(
        TEST_TIMEOUT,
        client.create_forum_topic(&CreateForumTopic::new(-100_i64, "Ops".to_owned(), None)),
    )
    .await??;
    assert_eq!(
        topic.message_thread_id, 500_i32,
        "the fake answers the topic"
    );
    let chat = timeout(TEST_TIMEOUT, client.get_chat(&GetChat::new(-100_i64))).await??;
    assert_eq!(chat.id, -100_i64, "the fake answers the chat");
    let member = timeout(
        TEST_TIMEOUT,
        client.get_chat_member(&GetChatMember::new(-100_i64, 42_i64)),
    )
    .await??;
    assert_eq!(member.status, "member", "the fake answers the member");

    let text = metrics.encode_text()?;
    for method in [
        "deleteWebhook",
        "sendMessage",
        "setMessageReaction",
        "answerCallbackQuery",
        "editMessageReplyMarkup",
        "createForumTopic",
        "getChat",
        "getChatMember",
    ] {
        assert!(
            text.lines().any(|line| line
                == format!(r#"dsgw_telegram_requests_total{{method="{method}",result="ok"}} 1"#)),
            "the {method} method label is recorded exactly once: {text}"
        );
    }
    assert!(
        !text.contains(r#"method="other""#),
        "no method falls back to the other label: {text}"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// The four membership and command methods (`getChatMemberCount`,
/// `banChatMember`, `unbanChatMember`, `setMyCommands`) each count as
/// their own `dsgw_telegram_requests_total{method=...}` label, never as
/// `other`: a deleted `telegram_method` match arm would fold the method
/// into the `other` label.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn the_membership_and_command_methods_map_to_their_own_metric_label()
-> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_chat(
        -100_i64,
        json!({
            "id": -100_i64,
            "type": "supergroup",
            "title": "Ops",
            "is_forum": true,
        }),
    );
    fake.set_member_count(-100_i64, 3_i64);
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics))?;

    let count = timeout(
        TEST_TIMEOUT,
        client.get_chat_member_count(&GetChatMemberCount::new(-100_i64)),
    )
    .await??;
    assert_eq!(count, 3_u32, "the fake answers the member count");
    let banned = timeout(
        TEST_TIMEOUT,
        client.ban_chat_member(&BanChatMember::new(-100_i64, 42_i64)),
    )
    .await??;
    assert!(banned, "the fake answers the ban");
    let unbanned = timeout(
        TEST_TIMEOUT,
        client.unban_chat_member(&UnbanChatMember::new(-100_i64, 42_i64, true)),
    )
    .await??;
    assert!(unbanned, "the fake answers the unban");
    let commands_set = timeout(
        TEST_TIMEOUT,
        client.set_my_commands(&SetMyCommands::new(
            vec![BotCommand::new("start".to_owned(), "start".to_owned())],
            None,
        )),
    )
    .await??;
    assert!(commands_set, "the fake answers the command registration");

    let text = metrics.encode_text()?;
    for method in [
        "getChatMemberCount",
        "banChatMember",
        "unbanChatMember",
        "setMyCommands",
    ] {
        assert!(
            text.lines().any(|line| line
                == format!(r#"dsgw_telegram_requests_total{{method="{method}",result="ok"}} 1"#)),
            "the {method} method label is recorded exactly once: {text}"
        );
    }
    assert!(
        !text.contains(r#"method="other""#),
        "no method falls back to the other label: {text}"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A 409 conflict is counted as `result="conflict"` in
/// `dsgw_telegram_requests_total`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn a_conflict_is_counted() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response("getUpdates", ScriptedResponse::Conflict);
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics))?;

    let error = timeout(TEST_TIMEOUT, client.get_updates(None, None, None)).await?;
    let Some(TelegramError::Conflict409) = error.as_ref().err() else {
        return Err(format!("the 409 maps to Conflict409, got {error:?}").into());
    };

    let text = metrics.encode_text()?;
    assert!(
        text.lines().any(|line| line
            == r#"dsgw_telegram_requests_total{method="getUpdates",result="conflict"} 1"#),
        "the conflict is counted once: {text}"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// An unreachable server is counted as `result="network"` in
/// `dsgw_telegram_requests_total`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn an_unreachable_server_is_counted() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    drop(listener);
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(
        &format!("http://{addr}"),
        None,
        &system_clock,
        Some(&metrics),
    )?;

    let error = timeout(TEST_TIMEOUT, client.get_me()).await?;
    let Some(TelegramError::Network { kind: _, source: _ }) = error.as_ref().err() else {
        return Err(format!("the closed port maps to Network, got {error:?}").into());
    };

    let text = metrics.encode_text()?;
    assert!(
        text.lines().any(
            |line| line == r#"dsgw_telegram_requests_total{method="getMe",result="network"} 1"#
        ),
        "the network error is counted once: {text}"
    );
    Ok(())
}

/// An unreadable answer is counted as `result="decode"` in
/// `dsgw_telegram_requests_total`, never as `result="ok"`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn an_unreadable_answer_is_counted() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "getMe",
        ScriptedResponse::Fixed {
            body: json!("no envelope"),
            status: 200,
        },
    );
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics))?;

    let error = timeout(TEST_TIMEOUT, client.get_me()).await?;
    let Some(TelegramError::Decode(_)) = error.as_ref().err() else {
        return Err(format!("the undecodable body maps to Decode, got {error:?}").into());
    };

    let text = metrics.encode_text()?;
    assert!(
        text.lines()
            .any(|line| line == r#"dsgw_telegram_requests_total{method="getMe",result="decode"} 1"#),
        "the decode error is counted once: {text}"
    );
    assert!(
        !text
            .lines()
            .any(|line| line
                .starts_with(r#"dsgw_telegram_requests_total{method="getMe",result="ok"}"#)),
        "the unreadable answer is not counted as ok: {text}"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A timeout is counted as `result="network"` in
/// `dsgw_telegram_requests_total`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn a_timeout_is_counted() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(silent_server(listener));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut client = build_client(
        &format!("http://{addr}"),
        None,
        &system_clock,
        Some(&metrics),
    )?;
    client.set_request_limit(Duration::from_millis(200));

    let error = timeout(TEST_TIMEOUT, client.get_me()).await?;
    assert!(
        matches!(error, Err(TelegramError::Timeout)),
        "the hung server maps to Timeout, got {error:?}"
    );

    let text = metrics.encode_text()?;
    assert!(
        text.lines().any(
            |line| line == r#"dsgw_telegram_requests_total{method="getMe",result="network"} 1"#
        ),
        "the timeout is counted as network once: {text}"
    );

    server.abort();
    Ok(())
}

/// The proxy task: accepts one connection, reads the request head and
/// returns the CONNECT line.
///
/// # Errors
///
/// Propagates the I/O errors.
async fn proxy_task(listener: TcpListener) -> Result<String, Box<dyn Error + Send + Sync>> {
    let (mut stream, _peer) = listener.accept().await?;
    let mut buf = vec![0_u8; 4_096];
    let mut head = Vec::new();
    loop {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(buf.get(..read).unwrap_or(&[]));
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let line = head_text
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_owned();
    Ok(line)
}

/// The unused-import guard: `Value` is referenced here so the import stays
/// used.
fn _imports_guard() {
    drop(Value::Null);
}

/// [`ChatMember::is_in_chat`]: `creator`, `administrator` and `member`
/// are in the chat; `restricted` follows `is_member` (`true`, `false`
/// and `None`); `left` and `kicked` are not.
#[tokio::test(start_paused = true)]
async fn is_in_chat_maps_every_status() -> Result<(), Box<dyn Error>> {
    let creator = ChatMember {
        status: "creator".to_owned(),
        ..Default::default()
    };
    assert!(creator.is_in_chat(), "creator is in the chat");
    let administrator = ChatMember {
        status: "administrator".to_owned(),
        ..Default::default()
    };
    assert!(administrator.is_in_chat(), "administrator is in the chat");
    let member = ChatMember {
        status: "member".to_owned(),
        ..Default::default()
    };
    assert!(member.is_in_chat(), "member is in the chat");
    let restricted_true = ChatMember {
        status: "restricted".to_owned(),
        is_member: Some(true),
        ..Default::default()
    };
    assert!(
        restricted_true.is_in_chat(),
        "restricted with is_member true is in the chat"
    );
    let restricted_false = ChatMember {
        status: "restricted".to_owned(),
        is_member: Some(false),
        ..Default::default()
    };
    assert!(
        !restricted_false.is_in_chat(),
        "restricted with is_member false is not in the chat"
    );
    let restricted_none = ChatMember {
        status: "restricted".to_owned(),
        is_member: None,
        ..Default::default()
    };
    assert!(
        !restricted_none.is_in_chat(),
        "restricted with is_member None is not in the chat"
    );
    let left = ChatMember {
        status: "left".to_owned(),
        ..Default::default()
    };
    assert!(!left.is_in_chat(), "left is not in the chat");
    let kicked = ChatMember {
        status: "kicked".to_owned(),
        ..Default::default()
    };
    assert!(!kicked.is_in_chat(), "kicked is not in the chat");
    Ok(())
}

/// Pins that a reaction serialises in the Bot API format: the tag
/// `type` with the `snake_case` variant name, `emoji` for an emoji
/// reaction and `custom_emoji_id` for a custom-emoji reaction, and
/// that `setMessageReaction` carries the same object at
/// `/reaction/0`.
#[tokio::test(start_paused = true)]
async fn a_reaction_has_the_format_of_the_bot_api() -> Result<(), Box<dyn Error>> {
    let emoji = serde_json::to_value(ReactionType::emoji("\u{1f44d}".to_owned()))?;
    assert_eq!(emoji, json!({"type": "emoji", "emoji": "\u{1f44d}"}));
    let custom = serde_json::to_value(ReactionType::custom_emoji("5".to_owned()))?;
    assert_eq!(
        custom,
        json!({"type": "custom_emoji", "custom_emoji_id": "5"})
    );
    let request = serde_json::to_value(SetMessageReaction::new(
        100_i64,
        7_i64,
        vec![ReactionType::emoji("\u{1f44d}".to_owned())],
        None,
    ))?;
    assert_eq!(request.pointer("/reaction/0"), Some(&emoji));
    Ok(())
}

/// Pins that an absent parameter is left out of a request: `getMe` sends
/// an empty object, `sendMessage` carries only the set parameters, and
/// `reply_parameters` / `reply_markup` carry the set values with no
/// `null` field.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn a_request_carries_no_null() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "getMe",
        ScriptedResponse::Fixed {
            body: json!({
                "ok": true,
                "result": { "id": 11_i32, "is_bot": true, "first_name": "bot" },
            }),
            status: 200_u16,
        },
    );
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 11_i32,
            "chat": { "id": 100_i32, "type": "private" },
        },
    }));
    let client = client_for(&fake)?;

    let _user: User = timeout(TEST_TIMEOUT, client.get_me()).await??;
    let _plain_message: Message = timeout(
        TEST_TIMEOUT,
        client.send_message(&SendMessage::new(100_i64, "hi".to_owned())),
    )
    .await??;
    let _reply_message: Message = timeout(
        TEST_TIMEOUT,
        client.send_message(
            &SendMessage::new(100_i64, "hi".to_owned())
                .reply_to(Some(7_i64))
                .with_keyboard(InlineKeyboardMarkup::new(vec![vec![
                    InlineKeyboardButton::new("Retry".to_owned(), Some("x".to_owned())),
                ]])),
        ),
    )
    .await??;

    let recorded = fake
        .wait_for(|requests| requests.len() == 3, Duration::from_secs(5))
        .await;
    assert!(recorded, "the fake recorded three requests");
    let requests = fake.requests();

    let get_me = requests.first().ok_or("the fake logged no request")?;
    assert_eq!(get_me.method, "getMe", "the first method is getMe");
    assert_eq!(get_me.body, json!({}), "getMe sends an empty object");

    let plain = requests.get(1).ok_or("the fake logged no request")?;
    assert_eq!(
        plain.method, "sendMessage",
        "the second method is sendMessage"
    );
    assert_eq!(
        plain.body,
        json!({"chat_id": 100_i32, "text": "hi", "link_preview_options": {"is_disabled": true}}),
        "sendMessage sends only the set parameters"
    );
    assert_eq!(
        plain.body.get("reply_parameters"),
        None,
        "an absent reply_parameters is left out of the plain sendMessage"
    );
    assert_eq!(
        plain.body.get("reply_markup"),
        None,
        "an absent reply_markup is left out of the plain sendMessage"
    );

    let with_reply = requests.get(2).ok_or("the fake logged no request")?;
    assert_eq!(
        with_reply.method, "sendMessage",
        "the third method is sendMessage"
    );
    assert_eq!(
        with_reply.body.get("reply_parameters"),
        Some(&json!({"message_id": 7_i32})),
        "reply_parameters carries the message id"
    );
    assert_eq!(
        with_reply.body.get("reply_markup"),
        Some(&json!({"inline_keyboard": [[{"text": "Retry", "callback_data": "x"}]]})),
        "reply_markup carries the keyboard"
    );

    fake.shutdown();
    fake.done().await?;
    Ok(())
}

/// A server that reads one octet of the TLS hello and closes the socket:
/// every handshake ends in a reset.
///
/// # Errors
///
/// Propagates the accept errors.
async fn resetting_server(listener: TcpListener) -> Result<(), Box<dyn Error + Send + Sync>> {
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        let _read = stream.read(&mut [0_u8; 1]).await;
        drop(stream);
    }
}

/// A client for `https://<addr>` with its observer; without `fallback` it
/// has no second TLS config, as with `pq_mode = require`.
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
fn fallback_client(
    addr: SocketAddr,
    fallback: bool,
    metrics: &Arc<Metrics>,
) -> Result<(BotClient, Arc<CountingObserver>), Box<dyn Error>> {
    let counting = Arc::new(CountingObserver::new(Arc::new(NoopObserver)));
    let observer: Arc<dyn KxObserver> = Arc::<CountingObserver>::clone(&counting);
    let prefer = client_config(&TlsPolicy::new(), "telegram", Arc::clone(&observer))?;
    let off = client_config(
        &TlsPolicy::new().with_pq_mode(PqMode::Off),
        "telegram",
        observer,
    )?;
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = BotClient::new(
        TOKEN.to_owned(),
        format!("https://{addr}"),
        None,
        &prefer,
        fallback.then_some(&off),
        &system_clock,
        &counting,
        Some(metrics),
        Duration::from_secs(3_600_u64),
    )?;
    Ok((client, counting))
}

/// Calls `getMe` `times` times; every call must fail as `Network`.
///
/// # Errors
///
/// Fails when a call ends in another way.
async fn fail_times(client: &BotClient, times: u32) -> Result<(), Box<dyn Error>> {
    for _ in 0_u32..times {
        let result = timeout(TEST_TIMEOUT, client.get_me()).await?;
        let Some(TelegramError::Network { kind: _, source: _ }) = result.as_ref().err() else {
            return Err(format!("a reset handshake maps to Network, got {result:?}").into());
        };
    }
    Ok(())
}

/// Whether the metrics text shows exactly one PQ fallback for telegram.
///
/// # Errors
///
/// Propagates the encode error.
fn one_fallback(metrics: &Metrics) -> Result<bool, Box<dyn Error>> {
    Ok(metrics
        .encode_text()?
        .lines()
        .any(|line| line == r#"dsgw_tls_pq_fallback_total{endpoint="telegram"} 1"#))
}

/// The third handshake reset in a row switches to the second TLS config,
/// and a completed key exchange starts the row again (§R9.6).
///
/// # Errors
///
/// Propagates the I/O and client errors.
#[tokio::test(start_paused = true)]
async fn three_resets_in_a_row_fall_back() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(resetting_server(listener));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let (client, counting) = fallback_client(addr, true, &metrics)?;

    fail_times(&client, 2_u32).await?;
    counting.completed("telegram", NamedGroup::X25519MLKEM768);
    fail_times(&client, 2_u32).await?;
    assert!(
        !one_fallback(&metrics)?,
        "a completion between the resets starts the row again"
    );
    fail_times(&client, 1_u32).await?;
    assert!(one_fallback(&metrics)?, "the third reset in a row counts");

    server.abort();
    Ok(())
}

/// Without a second TLS config (`pq_mode = require`) no number of resets
/// falls back (§R9.6).
///
/// # Errors
///
/// Propagates the I/O and client errors.
#[tokio::test(start_paused = true)]
async fn require_never_falls_back() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(resetting_server(listener));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let (client, _counting) = fallback_client(addr, false, &metrics)?;

    fail_times(&client, 4_u32).await?;
    assert!(!one_fallback(&metrics)?, "require must never fall back");

    server.abort();
    Ok(())
}

/// A refused connection is a connect error but no handshake reset: no
/// number of them switches the post-quantum key exchange off (§R9.6).
///
/// # Errors
///
/// Propagates the client errors.
#[tokio::test(start_paused = true)]
async fn refused_connections_never_fall_back() -> Result<(), Box<dyn Error>> {
    let refused = SocketAddr::from(([127_u8, 0_u8, 0_u8, 1_u8], 1_u16));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let (client, _counting) = fallback_client(refused, true, &metrics)?;

    fail_times(&client, 4_u32).await?;
    assert!(
        !one_fallback(&metrics)?,
        "a refused connection must not switch to the second TLS config"
    );
    Ok(())
}

/// With `tls_off = None` (`pq_mode = require`) exactly one client is
/// built and the proxy still reaches it: the request goes through the
/// `prefer` client and its CONNECT line is recorded (§R12).
///
/// # Errors
///
/// Propagates the I/O and client errors.
#[tokio::test(start_paused = true)]
async fn require_builds_only_the_prefer_client() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let proxy = tokio::spawn(proxy_task(listener));
    let counting = Arc::new(CountingObserver::new(Arc::new(NoopObserver)));
    let observer: Arc<dyn KxObserver> = Arc::<CountingObserver>::clone(&counting);
    let prefer = client_config(&TlsPolicy::new(), "telegram", Arc::clone(&observer))?;
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = BotClient::new(
        TOKEN.to_owned(),
        "https://127.0.0.1:1".to_owned(),
        Some(&format!("http://{proxy_addr}")),
        &prefer,
        None,
        &system_clock,
        &counting,
        None,
        Duration::from_secs(3_600_u64),
    )?;

    let error = timeout(TEST_TIMEOUT, client.get_me()).await?;
    let Err(TelegramError::Network { kind: _, source: _ }) = error else {
        return Err(format!("the proxy connection fails after the CONNECT, got {error:?}").into());
    };

    let connect = proxy
        .await
        .map_err(|source| -> Box<dyn Error> { source.into() })?
        .map_err(|source| -> Box<dyn Error> { source })?;
    assert!(
        connect.starts_with("CONNECT 127.0.0.1:1 "),
        "the proxy recorded the CONNECT line: {connect}"
    );
    Ok(())
}

/// A request whose own key exchange completed never counts, and while the
/// fallback is active nothing is counted.
#[test]
fn only_resets_without_a_completion_count() {
    let state = PqFallback::new("telegram", Duration::from_secs(3_600_u64));
    assert!(!state.record(0_u32, 0_u32, true), "first reset");
    assert!(!state.record(0_u32, 0_u32, true), "second reset");
    assert!(!state.record(0_u32, 1_u32, true), "its own completion");
    assert!(!state.record(1_u32, 1_u32, true), "first of the new row");
    assert!(!state.record(1_u32, 1_u32, false), "no reset");
    assert!(!state.record(1_u32, 1_u32, true), "second of the new row");
    assert!(!state.is_downgraded(), "two resets are not enough");
    assert!(state.record(1_u32, 1_u32, true), "third of the new row");
    assert!(state.is_downgraded(), "the cooldown runs");
    for _ in 0_u32..4_u32 {
        assert!(!state.record(1_u32, 1_u32, true), "already downgraded");
    }
}

/// A server that answers every request with a redirect to `target`.
///
/// # Errors
///
/// Propagates the accept errors.
async fn redirecting_server(
    listener: TcpListener,
    target: String,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let answer = format!(
        "HTTP/1.1 302 Found\r\nlocation: {target}/x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        let _read = stream.read(&mut [0_u8; 4_096]).await;
        let _write = stream.write_all(answer.as_bytes()).await;
        let _flush = stream.shutdown().await;
    }
}

/// A redirect is not followed: the other host would read the bot token in
/// the `Referer` header.
///
/// # Errors
///
/// Propagates the I/O and client errors.
#[tokio::test(start_paused = true)]
async fn a_redirect_is_not_followed() -> Result<(), Box<dyn Error>> {
    let other = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("http://{}", other.local_addr()?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(redirecting_server(listener, target));
    let client = build_client_with_limit(&format!("http://{addr}"), Duration::from_secs(5_u64))?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await?;
    assert!(
        matches!(result, Err(TelegramError::Decode(_))),
        "the redirect itself is the unreadable answer, got {result:?}"
    );

    server.abort();
    Ok(())
}

/// Only a real loopback host may use `http` (§R12).
///
/// # Errors
///
/// Propagates the TLS-config errors.
#[tokio::test(start_paused = true)]
async fn http_needs_a_real_loopback_host() -> Result<(), Box<dyn Error>> {
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let _client = build_client("http://127.0.0.1:8080/base", None, &system_clock, None)?;
    for url in [
        "http://localhost:x@other.example",
        "http://127.0.0.1@other.example",
        "http://other.example/@localhost",
    ] {
        let result = build_client(url, None, &system_clock, None);
        assert!(result.is_err(), "{url} is not loopback");
    }
    let _bracketed = build_client("http://[::1]:8080/base", None, &system_clock, None)?;
    let _bare = build_client("http://::1/base", None, &system_clock, None)?;
    Ok(())
}

/// The debug output of a send shows neither the text nor a user's name.
#[test]
fn debug_output_hides_text_and_names() {
    let send = SendMessage::new(7, "secret text".to_owned());
    let shown = format!("{send:?}");
    assert!(shown.starts_with("SendMessage { chat_id: 7, "), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
    let user = User {
        first_name: "Alice".to_owned(),
        ..User::default()
    };
    let user_shown = format!("{user:?}");
    assert!(user_shown.starts_with("User { id: 0, "), "{user_shown}");
    assert!(!user_shown.contains("Alice"), "{user_shown}");
}

/// Pins the JSON of a message that asks for a reply: the three fields of
/// the Bot API, and nothing of a keyboard.
#[test]
fn a_message_that_asks_for_a_reply() -> Result<(), Box<dyn Error>> {
    let message = SendMessage::new(5, "question".to_owned()).asking_for_reply("number text");
    let body = serde_json::to_value(&message)?;
    assert_eq!(
        body.get("reply_markup"),
        Some(&json!({
            "force_reply": true,
            "selective": true,
            "input_field_placeholder": "number text",
        }))
    );
    Ok(())
}

/// Pins the JSON of a message with a keyboard: the untagged `ReplyMarkup`
/// serializes the keyboard body exactly as the Bot API expects, so the
/// Retry button survives any tagging or renaming of the enum.
#[test]
fn a_message_with_a_keyboard_keeps_the_button_body() -> Result<(), Box<dyn Error>> {
    let message =
        SendMessage::new(5, "question".to_owned()).with_keyboard(InlineKeyboardMarkup::new(vec![
            vec![InlineKeyboardButton::new(
                "Retry".to_owned(),
                Some("retry".to_owned()),
            )],
        ]));
    let body = serde_json::to_value(&message)?;
    assert_eq!(
        body.get("reply_markup"),
        Some(&json!({
            "inline_keyboard": [[{
                "text": "Retry",
                "callback_data": "retry",
                "url": null,
            }]],
        }))
    );
    Ok(())
}
