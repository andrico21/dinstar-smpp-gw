//! The scriptable fake Bot API (plan §R18.5): an axum server on
//! `127.0.0.1:0` that answers `/bot<token>/<method>` with scripted
//! responses, queues scripted updates and records every request.

use alloc::sync::Arc;
use core::{net::SocketAddr, time::Duration};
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
    /// The scripted responses per method.
    responses: Mutex<HashMap<String, ScriptedResponse>>,
    /// The default response when a method has no script.
    default_response: Mutex<Value>,
    /// Notified after every recorded request.
    recorded: Notify,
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
/// one for the method, or the default `{"ok":true,"result":...}` body.
/// `getUpdates` pops one update from the scripted queue per call.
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
            responses: Mutex::new(HashMap::new()),
            default_response: Mutex::new(json!({ "ok": true, "result": [] })),
            recorded: Notify::new(),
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
    }

    /// Scripts the response for `method`.
    #[inline]
    pub fn script_response(&self, method: &str, response: ScriptedResponse) {
        let _insert = lock(&self.shared.responses).insert(method.to_owned(), response);
    }

    /// Sets the default response body for methods without a script.
    #[inline]
    pub fn set_default_response(&self, body: Value) {
        *lock(&self.shared.default_response) = body;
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
            body: parsed,
        });
    }
    state.shared.recorded.notify_waiters();
    tracing::debug!(
        token = %token,
        method = %method,
        "fake Bot API recorded a request"
    );

    let scripted = lock(&state.shared.responses).remove(&method);
    if let Some(response) = scripted {
        let (status, response_body) = response.render();
        return json_response(status, &response_body);
    }

    if method == "getUpdates" {
        let update = {
            let mut queue = lock(&state.shared.updates);
            if queue.is_empty() {
                None
            } else {
                Some(queue.remove(0))
            }
        };
        let result = update.map_or_else(|| json!([]), |popped| json!([popped]));
        return json_response(StatusCode::OK, &json!({ "ok": true, "result": result }));
    }

    let default = lock(&state.shared.default_response).clone();
    json_response(StatusCode::OK, &default)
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
