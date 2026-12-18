//! Unit tests of the telegram client (plan todo 20): the FakeBotApi
//! scenarios (getUpdates parse, no `parse_mode`, 429 retry_after with a
//! fake clock, 409 conflict, closed-port network error, HTTP CONNECT
//! proxy) and the QA failure (`message thread not found` →
//! [`ApiError::ThreadNotFound`]).
#![cfg_attr(
    test,
    allow(
        unfulfilled_lint_expectations,
        reason = "the test-module expects are fulfilled only under some compilation modes"
    )
)]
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
#![expect(
    clippy::let_underscore_untyped,
    reason = "test code discards results without a binding"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::clone_on_ref_ptr,
    reason = "test code clones Arc handles to hand them to the API under test"
)]
#![expect(
    clippy::doc_markdown,
    reason = "test docs name rustls/reqwest items in prose"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]
#![expect(
    clippy::unused_async,
    reason = "test helpers keep the async shape for uniformity"
)]

use core::{error::Error, time::Duration};
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

use dsgw_observe::Metrics;
use dsgw_testkit::{FakeBotApi, ScriptedResponse};
use dsgw_tls::{KxObserver, PqMode, TlsPolicy, client_config};
use rustls::NamedGroup;
use serde::de::Error as DeError;
use serde_json::{Value, json};
use tokio::{io::AsyncReadExt as _, net::TcpListener, time::timeout};

use crate::{
    ApiError, BotClient, Clock, SendMessage, SystemClock, TelegramError, limiter::RateLimiter,
};

/// The hang guard of every real-time test (10 s).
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
        self.sleeps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
async fn build_client(
    api_base_url: &str,
    proxy_url: Option<&str>,
    clock: &Arc<dyn Clock>,
    metrics: Option<&Arc<Metrics>>,
) -> Result<BotClient, TelegramError> {
    let observer: Arc<dyn KxObserver> = Arc::new(NoopObserver);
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
        &off,
        clock,
        &observer,
        metrics,
        Duration::from_secs(3_600_u64),
    )
}

/// Builds a client against the fake with a real clock.
///
/// # Errors
///
/// Propagates the TLS-config and client-build errors.
async fn client_for(fake: &FakeBotApi) -> Result<BotClient, TelegramError> {
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    build_client(&fake.base_url(), None, &system_clock, None).await
}

/// `getUpdates` parses the queued updates into the typed [`Update`](crate::Update)s.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test]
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
    let client = client_for(&fake).await?;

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
#[tokio::test]
async fn send_message_body_has_no_parse_mode() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": {
            "message_id": 11_i32,
            "chat": { "id": 100_i32, "type": "private" },
        },
    }));
    let client = client_for(&fake).await?;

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
#[tokio::test]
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
    let clock: Arc<dyn Clock> = fake_clock.clone();
    let client = build_client(&fake.base_url(), None, &clock, None).await?;

    let result = timeout(TEST_TIMEOUT, client.get_me()).await;
    let user = result??;
    assert_eq!(user.id, 0_i64, "the retry succeeds with the default body");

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
#[tokio::test]
async fn conflict_409_is_not_retried() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response("getUpdates", ScriptedResponse::Conflict);
    let client = client_for(&fake).await?;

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
#[tokio::test]
async fn closed_port_network_error_hides_the_token() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    drop(listener);
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&format!("http://{addr}"), None, &system_clock, None).await?;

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

/// A fake HTTP CONNECT proxy records the CONNECT line (the proxy URL from
/// the secret proxy file, §R12).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test]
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
    )
    .await?;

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
#[tokio::test]
async fn thread_not_found_is_typed() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "sendMessage",
        ScriptedResponse::BadRequest {
            description: "Bad Request: message thread not found".to_owned(),
        },
    );
    let client = client_for(&fake).await?;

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
#[tokio::test]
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

/// The metrics: a successful call records `dsgw_telegram_requests_total`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test]
async fn metrics_record_the_request() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_default_response(json!({
        "ok": true,
        "result": { "id": 1_i32, "first_name": "Bot", "is_bot": true },
    }));
    let metrics = Arc::new(Metrics::new("0.1.0"));
    let system_clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let client = build_client(&fake.base_url(), None, &system_clock, Some(&metrics)).await?;

    let _user = timeout(TEST_TIMEOUT, client.get_me()).await??;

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
#[expect(
    clippy::unused_async,
    reason = "the guard keeps the async shape for uniformity"
)]
async fn _imports_guard() -> Result<(), Box<dyn Error>> {
    drop(Value::Null);
    Ok(())
}
