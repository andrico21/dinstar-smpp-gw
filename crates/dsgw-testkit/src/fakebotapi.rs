//! The scriptable fake Bot API (plan §R18.5): an axum server on
//! `127.0.0.1:0` that answers `/bot<token>/<method>` with scripted
//! responses, queues scripted and sticky updates and records every
//! request.

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use axum::{
    Router,
    extract::{Path, State},
    http::{
        StatusCode,
        header::{CONTENT_TYPE, HeaderName, HeaderValue},
    },
    response::IntoResponse,
    routing::post,
};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot},
    time::timeout,
};

use crate::error::FakeBotApiError;

/// One scripted response of the fake Bot API.
#[derive(Clone, Debug, serde::Serialize)]
#[non_exhaustive]
pub enum ScriptedResponse {
    /// A fixed response body and status code.
    Fixed {
        /// The response body.
        body: Value,
        /// The response status code.
        status: u16,
    },
    /// A `429 Too Many Requests` with `retry_after` seconds.
    RetryAfter {
        /// The `retry_after` value in seconds.
        retry_after: u64,
        /// The error description.
        description: String,
    },
    /// A `409 Conflict` (the webhook conflict of plan §R6.7).
    Conflict,
    /// A `400 Bad Request` with the error description.
    BadRequest {
        /// The error description.
        description: String,
    },
    /// A `403 Forbidden` with the error description.
    Forbidden {
        /// The error description.
        description: String,
    },
    /// A `5xx` server error with the error description.
    ServerError {
        /// The error description.
        description: String,
    },
}

impl ScriptedResponse {
    /// Renders the response as `(status, body)`.
    #[must_use]
    #[inline]
    pub fn render(&self) -> (StatusCode, Value) {
        match self {
            Self::Fixed { body, status } => {
                let code = *status;
                (
                    StatusCode::from_u16(code).unwrap_or(StatusCode::OK),
                    body.clone(),
                )
            }
            Self::RetryAfter {
                retry_after,
                description,
            } => (
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error_code": 429,
                    "description": description,
                    "parameters": { "retry_after": retry_after },
                }),
            ),
            Self::Conflict => (
                StatusCode::CONFLICT,
                json!({
                    "ok": false,
                    "error_code": 409,
                    "description": "Conflict: response body is not modified",
                }),
            ),
            Self::BadRequest { description } => (
                StatusCode::BAD_REQUEST,
                json!({
                    "ok": false,
                    "error_code": 400,
                    "description": description,
                }),
            ),
            Self::Forbidden { description } => (
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "error_code": 403,
                    "description": description,
                }),
            ),
            Self::ServerError { description } => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "ok": false,
                    "error_code": 500,
                    "description": description,
                }),
            ),
        }
    }
}

/// One recorded request of the fake Bot API.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RecordedRequest {
    /// The bot token from the path.
    pub token: String,
    /// The method name from the path.
    pub method: String,
    /// The request body.
    pub body: Value,
}

/// The shared state of a [`FakeBotApi`] handle and its server task.
#[derive(Debug)]
struct Shared {
    /// Every request received, in arrival order.
    requests: Mutex<Vec<RecordedRequest>>,
    /// The scripted updates queue, in FIFO order.
    updates: Mutex<Vec<Value>>,
    /// The sticky updates queue, served until an offset confirms it.
    sticky_updates: Mutex<Vec<Value>>,
    /// The scripted responses per method.
    responses: Mutex<HashMap<String, ScriptedResponse>>,
    /// The one-shot response sequences per method, in order.
    sequences: Mutex<HashMap<String, VecDeque<ScriptedResponse>>>,
    /// The default response set with `set_default_response`, if any.
    default_response: Mutex<Option<Value>>,
    /// The chats known to `getChat`, `getChatMemberCount` and
    /// `getChatMember` (set with `set_chat`).
    chats: Mutex<HashMap<i64, Value>>,
    /// The member counts per chat (set with `set_member_count`).
    member_counts: Mutex<HashMap<i64, i64>>,
    /// The members per chat and user id (set with `set_member`).
    members: Mutex<HashMap<i64, HashMap<i64, Value>>>,
    /// The next `message_id` handed out by `sendMessage`.
    next_message_id: AtomicU64,
    /// The next `message_thread_id` handed out by `createForumTopic`.
    next_thread_id: AtomicU64,
    /// Notified after every recorded request.
    recorded: Notify,
    /// Notified when an update is pushed to either queue.
    update_pushed: Notify,
    /// Notified to shut the server down gracefully.
    shutdown: Notify,
    /// The outcome of the server task, resolved when it finishes.
    done: Mutex<Option<oneshot::Receiver<Result<(), FakeBotApiError>>>>,
}

/// The state shared with the axum handlers.
#[derive(Clone, Debug)]
struct AppState {
    /// The shared state.
    shared: Arc<Shared>,
}

/// The scriptable fake Bot API.
///
/// The fake serves `POST /bot<token>/<method>` on `127.0.0.1:0`. Every
/// request is recorded (token, method, body). The response is the scripted
/// one for the method, one of its sequenced ones, or the default
/// `{"ok":true,"result":...}` body. Without a script and without a default,
/// the methods the bridge uses get real Telegram-like answers.
/// `getUpdates` pops one update from the scripted queue per call and serves
/// sticky updates until an offset confirms them.
///
/// # Example
///
/// ```no_run
/// # use std::time::Duration;
/// # use serde_json::json;
/// # use dsgw_testkit::FakeBotApi;
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let fake = FakeBotApi::spawn().await?;
/// fake.push_update(json!({ "update_id": 1 }));
/// let url = fake.base_url();
/// let _ = &url;
/// let _ = fake
///     .wait_for(|requests| requests.len() >= 1, Duration::from_secs(1))
///     .await;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct FakeBotApi {
    /// The shared state.
    shared: Arc<Shared>,
    /// The bound listener address.
    addr: SocketAddr,
}

impl FakeBotApi {
    /// Spawns the fake Bot API on `127.0.0.1:0` and returns its handle.
    ///
    /// # Errors
    ///
    /// Returns [`FakeBotApiError::Server`] when the loopback listener
    /// cannot be bound.
    #[inline]
    pub async fn spawn() -> Result<Self, FakeBotApiError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (done_tx, done_rx) = oneshot::channel();
        let shared = Arc::new(Shared {
            requests: Mutex::new(Vec::new()),
            updates: Mutex::new(Vec::new()),
            sticky_updates: Mutex::new(Vec::new()),
            responses: Mutex::new(HashMap::new()),
            sequences: Mutex::new(HashMap::new()),
            default_response: Mutex::new(None),
            chats: Mutex::new(HashMap::new()),
            member_counts: Mutex::new(HashMap::new()),
            members: Mutex::new(HashMap::new()),
            next_message_id: AtomicU64::new(1000),
            next_thread_id: AtomicU64::new(500),
            recorded: Notify::new(),
            update_pushed: Notify::new(),
            shutdown: Notify::new(),
            done: Mutex::new(Some(done_rx)),
        });
        let task_shared = Arc::clone(&shared);
        let _handle = tokio::spawn(async move {
            let outcome = run_server(listener, task_shared).await;
            let _send = done_tx.send(outcome);
        });
        Ok(Self { shared, addr })
    }

    /// The bound address of the fake Bot API.
    #[must_use]
    #[inline]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The base URL of the fake Bot API (`http://<addr>`).
    #[must_use]
    #[inline]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Pushes one update onto the scripted `getUpdates` queue.
    #[inline]
    pub fn push_update(&self, update: Value) {
        lock(&self.shared.updates).push(update);
        self.shared.update_pushed.notify_waiters();
    }

    /// Pushes one update onto the sticky `getUpdates` queue: like
    /// Telegram, every `getUpdates` returns all sticky updates with
    /// `update_id >= offset` until a later request confirms them with an
    /// offset.
    #[inline]
    pub fn push_sticky_update(&self, update: Value) {
        lock(&self.shared.sticky_updates).push(update);
        self.shared.update_pushed.notify_waiters();
    }

    /// Scripts the response for `method`.
    #[inline]
    pub fn script_response(&self, method: &str, response: ScriptedResponse) {
        let _insert = lock(&self.shared.responses).insert(method.to_owned(), response);
    }

    /// Scripts one-shot responses for `method`, served in this order;
    /// afterwards the default applies. `script_response` wins.
    #[inline]
    pub fn script_sequence(&self, method: &str, responses: Vec<ScriptedResponse>) {
        let _insert =
            lock(&self.shared.sequences).insert(method.to_owned(), VecDeque::from(responses));
    }

    /// Sets the default response body for methods without a script.
    #[inline]
    pub fn set_default_response(&self, body: Value) {
        *lock(&self.shared.default_response) = Some(body);
    }

    /// Registers `chat` as the answer of `getChat` for `chat_id`.
    #[inline]
    pub fn set_chat(&self, chat_id: i64, chat: Value) {
        let _insert = lock(&self.shared.chats).insert(chat_id, chat);
    }

    /// Sets the member count `getChatMemberCount` answers for `chat_id`.
    #[inline]
    pub fn set_member_count(&self, chat_id: i64, count: i64) {
        let _insert = lock(&self.shared.member_counts).insert(chat_id, count);
    }

    /// Registers `member` as the answer of `getChatMember` for `user_id`
    /// in `chat_id`.
    #[inline]
    pub fn set_member(&self, chat_id: i64, user_id: i64, member: Value) {
        let _insert = lock(&self.shared.members)
            .entry(chat_id)
            .or_default()
            .insert(user_id, member);
    }

    /// Sets the forum fixture for `chat_id`: type `supergroup`,
    /// `is_forum` true, member count 2, the bot (`bot_id`) as
    /// administrator with `can_manage_topics` and `can_restrict_members`,
    /// the user (`user_id`) as `member`.
    #[inline]
    pub fn forum_fixture(&self, chat_id: i64, bot_id: i64, user_id: i64) {
        self.set_chat(
            chat_id,
            json!({
                "id": chat_id,
                "type": "supergroup",
                "title": "Forum",
                "is_forum": true,
            }),
        );
        self.set_member_count(chat_id, 2_i64);
        self.set_member(
            chat_id,
            bot_id,
            json!({
                "status": "administrator",
                "user": { "id": bot_id, "first_name": "bot", "is_bot": true },
                "can_manage_topics": true,
                "can_restrict_members": true,
            }),
        );
        self.set_member(
            chat_id,
            user_id,
            json!({
                "status": "member",
                "user": { "id": user_id, "first_name": "user" },
            }),
        );
    }

    /// Sets a private chat of type `private` for `user_id`.
    #[inline]
    pub fn private_fixture(&self, user_id: i64) {
        self.set_chat(
            user_id,
            json!({
                "id": user_id,
                "type": "private",
                "first_name": "user",
            }),
        );
    }

    /// Every request received so far, in arrival order.
    #[must_use]
    #[inline]
    pub fn requests(&self) -> Vec<RecordedRequest> {
        lock(&self.shared.requests).clone()
    }

    /// The number of requests received so far.
    #[must_use]
    #[inline]
    pub fn request_count(&self) -> usize {
        lock(&self.shared.requests).len()
    }

    /// Blocks until `predicate` holds over the recorded requests, or
    /// `timeout` elapses.
    ///
    /// Returns `true` when the predicate held, `false` on timeout.
    #[inline]
    pub async fn wait_for<F>(&self, predicate: F, timeout_duration: Duration) -> bool
    where
        F: Fn(&[RecordedRequest]) -> bool,
    {
        let deadline = Instant::now()
            .checked_add(timeout_duration)
            .unwrap_or_else(deadline);
        loop {
            {
                let requests = lock(&self.shared.requests);
                if predicate(&requests) {
                    return true;
                }
            }
            let notified = self.shared.recorded.notified();
            tokio::pin!(notified);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let _timeout = timeout(remaining, notified).await;
        }
    }

    /// Resolves when the server task finishes, with its outcome.
    ///
    /// # Errors
    ///
    /// Returns [`FakeBotApiError::ServerVanished`] when the server task
    /// vanished before resolving its outcome.
    #[inline]
    pub async fn done(&self) -> Result<(), FakeBotApiError> {
        let receiver_opt = lock(&self.shared.done).take();
        let Some(receiver) = receiver_opt else {
            return Err(FakeBotApiError::ServerVanished);
        };
        receiver
            .await
            .map_err(|_err| FakeBotApiError::ServerVanished)?
    }

    /// Shuts the server down gracefully: the listener stops accepting and
    /// [`done`](Self::done) resolves with the server outcome.
    #[inline]
    pub fn shutdown(&self) {
        self.shared.shutdown.notify_one();
    }
}

/// A deadline `Instant` for the `checked_add` fallback (never reached).
fn deadline() -> Instant {
    Instant::now()
}

/// Locks a mutex, recovering from a poisoned lock (a fake never panics).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T>
where
    T: ?Sized,
{
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs the axum server until the listener errors.
///
/// # Errors
///
/// Propagates the listener's [`FakeBotApiError::Server`] errors.
async fn run_server(listener: TcpListener, shared: Arc<Shared>) -> Result<(), FakeBotApiError> {
    let state = AppState {
        shared: Arc::clone(&shared),
    };
    let app = Router::new()
        .route("/bot{token}/{method}", post(handle))
        .with_state(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shared.shutdown.notified().await;
        })
        .await?;
    Ok(())
}

/// The `/bot<token>/<method>` handler.
async fn handle(
    State(state): State<AppState>,
    Path((token, method)): Path<(String, String)>,
    body: Bytes,
) -> impl IntoResponse {
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    {
        let mut requests = lock(&state.shared.requests);
        requests.push(RecordedRequest {
            token: token.clone(),
            method: method.clone(),
            body: parsed.clone(),
        });
    }
    state.shared.recorded.notify_waiters();
    tracing::debug!(
        method = %method,
        "fake Bot API recorded a request"
    );

    if let Some(problem) = request_problem(&method, &parsed) {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error_code": 400, "description": problem }),
        );
    }

    let scripted = lock(&state.shared.responses).remove(&method);
    if let Some(response) = scripted {
        let (status, response_body) = response.render();
        return json_response(status, &response_body);
    }

    let sequenced = {
        let mut sequences = lock(&state.shared.sequences);
        let popped = sequences.get_mut(&method).and_then(VecDeque::pop_front);
        if sequences.get(&method).is_some_and(VecDeque::is_empty) {
            let _removed = sequences.remove(&method);
        }
        popped
    };
    if let Some(response) = sequenced {
        let (status, response_body) = response.render();
        return json_response(status, &response_body);
    }

    if method == "getUpdates" {
        let offset = request_offset(&parsed);
        let mut result = take_updates(&state.shared, offset);
        if result.as_array().is_some_and(Vec::is_empty) {
            let notified = state.shared.update_pushed.notified();
            tokio::pin!(notified);
            let _timeout = timeout(Duration::from_millis(100), notified).await;
            result = take_updates(&state.shared, offset);
        }
        let updates_body = json!({ "ok": true, "result": result });
        return json_response(StatusCode::OK, &updates_body);
    }

    let default_response = lock(&state.shared.default_response).clone();
    if let Some(default) = default_response {
        return json_response(StatusCode::OK, &default);
    }

    if let Some(result) = real_result(&state.shared, &method, &parsed) {
        return json_response(StatusCode::OK, &json!({ "ok": true, "result": result }));
    }

    if method == "getChat" || method == "getChatMemberCount" || method == "getChatMember" {
        let (status, response_body) = chat_method_response(&state.shared, &method, &parsed);
        return json_response(status, &response_body);
    }

    if method == "banChatMember" {
        let (status, response_body) = ban_chat_member_response(&state.shared, &parsed);
        return json_response(status, &response_body);
    }

    json_response(StatusCode::OK, &json!({ "ok": true, "result": [] }))
}

/// The chat id of a request (`chat` object or `chat_id` field).
fn request_chat_id(request: &Value) -> Option<i64> {
    request
        .get("chat")
        .and_then(|chat| chat.get("id"))
        .or_else(|| request.get("chat_id"))
        .and_then(Value::as_i64)
}

/// The user id of a `getChatMember` or `banChatMember` request.
fn request_user_id(request: &Value) -> Option<i64> {
    request.get("user_id").and_then(Value::as_i64)
}

/// Answers `getChat`, `getChatMemberCount` and `getChatMember` from the
/// chat tables; an unknown chat gives `400 chat not found`, an unknown
/// member a `left` member object.
fn chat_method_response(shared: &Shared, method: &str, request: &Value) -> (StatusCode, Value) {
    let Some(chat_id) = request_chat_id(request) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error_code": 400,
                "description": "Bad Request: chat_id is empty",
            }),
        );
    };
    match method {
        "getChat" => lock(&shared.chats)
            .get(&chat_id)
            .map_or_else(chat_not_found, |chat| {
                (StatusCode::OK, json!({ "ok": true, "result": chat }))
            }),
        "getChatMemberCount" => lock(&shared.member_counts)
            .get(&chat_id)
            .copied()
            .map_or_else(chat_not_found, |count| {
                (StatusCode::OK, json!({ "ok": true, "result": count }))
            }),
        "getChatMember" => {
            let Some(user_id) = request_user_id(request) else {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({
                        "ok": false,
                        "error_code": 400,
                        "description": "Bad Request: user_id is empty",
                    }),
                );
            };
            let member = lock(&shared.members)
                .get(&chat_id)
                .and_then(|members| members.get(&user_id))
                .cloned();
            match member {
                Some(found) => (StatusCode::OK, json!({ "ok": true, "result": found })),
                None if lock(&shared.chats).contains_key(&chat_id) => (
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "result": {
                            "status": "left",
                            "user": { "id": user_id, "first_name": "" },
                        },
                    }),
                ),
                None => chat_not_found(),
            }
        }
        _ => chat_not_found(),
    }
}

/// The `400 Bad Request: chat not found` response.
fn chat_not_found() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({
            "ok": false,
            "error_code": 400,
            "description": "Bad Request: chat not found",
        }),
    )
}

/// A successful `banChatMember`: the member becomes `kicked` and the
/// member count drops by one.
fn ban_chat_member_response(shared: &Shared, request: &Value) -> (StatusCode, Value) {
    let Some(chat_id) = request_chat_id(request) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error_code": 400,
                "description": "Bad Request: chat_id is empty",
            }),
        );
    };
    let Some(user_id) = request_user_id(request) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "ok": false,
                "error_code": 400,
                "description": "Bad Request: user_id is empty",
            }),
        );
    };
    if !lock(&shared.chats).contains_key(&chat_id) {
        return chat_not_found();
    }
    let kicked = json!({
        "status": "kicked",
        "user": { "id": user_id, "first_name": "" },
    });
    let _insert = lock(&shared.members)
        .entry(chat_id)
        .or_default()
        .insert(user_id, kicked);
    if let Some(count) = lock(&shared.member_counts).get_mut(&chat_id) {
        *count = count.saturating_sub(1);
    }
    (StatusCode::OK, json!({ "ok": true, "result": true }))
}

/// Takes the updates one `getUpdates` call returns.
///
/// An `offset` first drops every sticky update with a smaller
/// `update_id`. One scripted update is popped when the scripted queue is
/// not empty; otherwise every sticky update that is left is returned.
fn take_updates(shared: &Shared, offset: Option<u64>) -> Value {
    if let Some(confirmed) = offset {
        let mut sticky = lock(&shared.sticky_updates);
        sticky.retain(|update| {
            update
                .get("update_id")
                .and_then(Value::as_u64)
                .is_none_or(|update_id| update_id >= confirmed)
        });
    }
    let mut queue = lock(&shared.updates);
    if queue.is_empty() {
        drop(queue);
        let sticky = lock(&shared.sticky_updates);
        let result = json!(sticky.clone());
        drop(sticky);
        return result;
    }
    let popped = queue.remove(0);
    drop(queue);
    json!([popped])
}

/// The offset a `getUpdates` request carries, if any.
fn request_offset(request: &Value) -> Option<u64> {
    request.get("offset").and_then(Value::as_u64)
}

/// Sets `message_thread_id` on the message object without indexing.
fn with_thread_id(message: &mut Value, thread_id: &Value) {
    if let Value::Object(object) = message {
        let _insert = object.insert("message_thread_id".to_owned(), thread_id.clone());
    }
}

/// Whether a `null` sits anywhere in `request` (objects and arrays recurse).
fn has_null(request: &Value) -> bool {
    match request {
        Value::Null => true,
        Value::Array(items) => items.iter().any(has_null),
        Value::Object(entries) => entries.values().any(has_null),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Why the real Bot API would refuse `request`, if it would.
fn request_problem(method: &str, request: &Value) -> Option<&'static str> {
    if !request.is_object() || has_null(request) {
        return Some("Bad Request: can't parse parameters");
    }
    if method == "setMessageReaction" {
        let Some(reaction) = request.get("reaction") else {
            return Some("Bad Request: can't parse reaction type");
        };
        let Some(entries) = reaction.as_array() else {
            return Some("Bad Request: can't parse reaction type");
        };
        for entry in entries {
            let Some(entry_type) = entry.get("type").and_then(Value::as_str) else {
                return Some("Bad Request: can't parse reaction type");
            };
            match entry_type {
                "emoji" => {
                    if entry.get("emoji").and_then(Value::as_str).is_none() {
                        return Some("Bad Request: can't parse reaction type");
                    }
                }
                "custom_emoji" => {
                    if entry
                        .get("custom_emoji_id")
                        .and_then(Value::as_str)
                        .is_none()
                    {
                        return Some("Bad Request: can't parse reaction type");
                    }
                }
                _ => return Some("Bad Request: can't parse reaction type"),
            }
        }
    }
    None
}

/// The real Telegram-like answer of `method`, when the fake answers it.
///
/// Used only when the method has no script and no default response was set.
fn real_result(shared: &Shared, method: &str, request: &Value) -> Option<Value> {
    match method {
        "sendMessage" => {
            let chat_id = request
                .get("chat")
                .and_then(|chat| chat.get("id"))
                .or_else(|| request.get("chat_id"))?
                .clone();
            let text = request.get("text")?.clone();
            let message_id = shared.next_message_id.fetch_add(1, Ordering::Relaxed);
            let mut message = json!({
                "message_id": message_id,
                "date": 0,
                "chat": { "id": chat_id, "type": "private" },
                "text": text,
            });
            if let Some(thread_id) = request.get("message_thread_id") {
                with_thread_id(&mut message, thread_id);
            }
            Some(message)
        }
        "createForumTopic" => {
            let name = request.get("name")?.clone();
            let thread_id = shared.next_thread_id.fetch_add(1, Ordering::Relaxed);
            Some(json!({
                "message_thread_id": thread_id,
                "name": name,
                "icon_color": 0,
            }))
        }
        "getMe" => Some(json!({
            "id": 42,
            "is_bot": true,
            "first_name": "bot",
            "username": "dsgw_bot",
        })),
        "editMessageReplyMarkup" => {
            let chat_id = request
                .get("chat")
                .and_then(|chat| chat.get("id"))
                .or_else(|| request.get("chat_id"))?
                .clone();
            let message_id = request.get("message_id")?.clone();
            Some(json!({
                "message_id": message_id,
                "date": 0,
                "chat": { "id": chat_id, "type": "private" },
            }))
        }
        "setMessageReaction"
        | "answerCallbackQuery"
        | "setMyCommands"
        | "deleteWebhook"
        | "unbanChatMember" => Some(json!(true)),
        _ => None,
    }
}

/// Builds a JSON response tuple: status, content type and serialised body.
fn json_response(
    status: StatusCode,
    body: &Value,
) -> (StatusCode, [(HeaderName, HeaderValue); 1], String) {
    let serialised = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_owned());
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serialised,
    )
}
