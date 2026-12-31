//! The health and metrics server (plan §R11.5): `/healthz`, `/readyz` and
//! `/metrics` behind the twelve security headers, served on a dedicated
//! listener with a graceful shutdown on the cancellation token.
//!
//! Readiness needs the store to be open AND a poll within the last 120 s;
//! the state of the SMPP session never decides about readiness. Liveness is
//! a beat younger than 30 s.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use std::{
    io,
    sync::{Mutex, PoisonError},
    time::Instant,
};

use axum::{
    Router,
    extract::State,
    http::{HeaderName, HeaderValue, StatusCode, header::CONTENT_TYPE},
    routing::get,
};
use dsgw_observe::Metrics;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::error;

/// The beat window: a beat younger than this is alive (30 s).
const BEAT_WINDOW: Duration = Duration::from_secs(30_u64);

/// The poll window: a poll younger than this counts towards readiness
/// (120 s).
const POLL_WINDOW: Duration = Duration::from_secs(120_u64);

/// The `/healthz` 200 body.
const HEALTHZ_OK: &str = "{\"status\":\"ok\"}";

/// The `/healthz` 503 body.
const HEALTHZ_STALE: &str = "{\"status\":\"stale\"}";

/// The 404 body of the router and method-router fallbacks.
const NOT_FOUND_BODY: &str = "{\"status\":\"not-found\"}";

/// The `/metrics` 500 body.
const METRICS_ERROR_BODY: &str = "{\"status\":\"error\"}";

/// The `/metrics` content type (Prometheus text exposition 0.0.4).
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The twelve security headers on every response, including the 404 and the
/// 405 fallbacks.
const HEADERS: [(&str, &str); 12] = [
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    ),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "deny"),
    (
        "content-security-policy",
        "default-src 'self'; form-action 'self'; object-src 'none'; \
         frame-ancestors 'none'; upgrade-insecure-requests",
    ),
    ("referrer-policy", "no-referrer"),
    (
        "permissions-policy",
        "accelerometer=(), camera=(), geolocation=(), microphone=()",
    ),
    ("cross-origin-embedder-policy", "require-corp"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("cache-control", "no-store, max-age=0"),
    ("x-dns-prefetch-control", "off"),
    ("x-permitted-cross-domain-policies", "none"),
];

/// The state behind the health and metrics endpoints.
///
/// The SMPP session label is carried for the `/readyz` body but never
/// decides about readiness.
#[derive(Debug)]
pub struct HealthState {
    /// The metrics registry served at `/metrics`.
    metrics: Arc<Metrics>,
    /// The last beat of the run loop.
    beat: Mutex<Instant>,
    /// The last successful poll.
    polled: Mutex<Option<Instant>>,
    /// Whether the store is open.
    store_open: AtomicBool,
    /// The SMPP session state label.
    session: Mutex<&'static str>,
}

impl HealthState {
    /// Builds the health state with a fresh beat, no poll and a closed
    /// store.
    #[must_use]
    #[inline]
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            metrics,
            beat: Mutex::new(Instant::now()),
            polled: Mutex::new(None),
            store_open: AtomicBool::new(false),
            session: Mutex::new(""),
        }
    }

    /// Records a beat now.
    #[inline]
    pub fn beat(&self) {
        let mut guard = self.beat.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Instant::now();
    }

    /// Records a successful poll now.
    #[inline]
    pub fn polled(&self) {
        let mut guard = self.polled.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some(Instant::now());
    }

    /// Sets whether the store is open.
    #[inline]
    pub fn set_store_open(&self, open: bool) {
        self.store_open.store(open, Ordering::Relaxed);
    }

    /// Sets the SMPP session state label.
    #[inline]
    pub fn set_session(&self, session: &'static str) {
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = session;
    }

    /// The current SMPP session state label.
    #[must_use]
    #[inline]
    pub fn session(&self) -> &'static str {
        *self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True when the beat is younger than `BEAT_WINDOW` (30 s).
    #[must_use]
    #[inline]
    pub fn alive(&self, now: Instant) -> bool {
        let guard = self.beat.lock().unwrap_or_else(PoisonError::into_inner);
        now.saturating_duration_since(*guard) < BEAT_WINDOW
    }

    /// True when the store is open AND a poll happened within
    /// `POLL_WINDOW` (120 s); the SMPP session never decides.
    #[must_use]
    #[inline]
    pub fn ready(&self, now: Instant) -> bool {
        if !self.store_open.load(Ordering::Relaxed) {
            return false;
        }
        let guard = self.polled.lock().unwrap_or_else(PoisonError::into_inner);
        guard.is_some_and(|poll| now.saturating_duration_since(poll) < POLL_WINDOW)
    }
}

/// Renders the `/readyz` body for `status` and `session`.
///
/// The key order is fixed (`status` before `smpp`); `session` is escaped by
/// `serde_json`'s infallible `Display`.
fn ready_body(status: &'static str, session: &str) -> String {
    let session_json = serde_json::Value::String(session.to_owned()).to_string();
    format!("{{\"status\":\"{status}\",\"smpp\":{session_json}}}")
}

/// Folds one `SetResponseHeaderLayer::overriding` per header of [`HEADERS`]
/// over the router, so every response (including the 404 and 405 fallbacks)
/// carries the twelve security headers.
fn with_headers(router: Router) -> Router {
    HEADERS.iter().fold(router, |layered, (name, value)| {
        let header_name = HeaderName::from_static(name);
        let header_value = HeaderValue::from_static(value);
        layered.layer(SetResponseHeaderLayer::overriding(
            header_name,
            header_value,
        ))
    })
}

/// GET `/healthz`: 200 `{"status":"ok"}` while the beat is fresh, 503
/// `{"status":"stale"}` when it is stale.
// cancel-safe: it only reads; a cancelled call changes nothing.
async fn healthz(State(state): State<Arc<HealthState>>) -> (StatusCode, &'static str) {
    if state.alive(Instant::now()) {
        (StatusCode::OK, HEALTHZ_OK)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, HEALTHZ_STALE)
    }
}

/// GET `/readyz`: 200 `{"status":"ready","smpp":"<session>"}` when the store
/// is open and a poll is fresh, 503 `{"status":"not-ready",...}` otherwise.
// cancel-safe: it only reads; a cancelled call changes nothing.
async fn readyz(State(state): State<Arc<HealthState>>) -> (StatusCode, String) {
    let session = state.session();
    if state.ready(Instant::now()) {
        (StatusCode::OK, ready_body("ready", session))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ready_body("not-ready", session),
        )
    }
}

/// GET `/metrics`: the Prometheus text exposition, or 500
/// `{"status":"error"}` with a log line when it fails to render.
// cancel-safe: it only reads; a cancelled call changes nothing.
async fn metrics(
    State(state): State<Arc<HealthState>>,
) -> (StatusCode, [(HeaderName, HeaderValue); 1], String) {
    match state.metrics.encode_text() {
        Ok(text) => (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static(METRICS_CONTENT_TYPE))],
            text,
        ),
        Err(encode_failure) => {
            error!(%encode_failure, "metrics: encode failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(CONTENT_TYPE, HeaderValue::from_static(METRICS_CONTENT_TYPE))],
                METRICS_ERROR_BODY.to_owned(),
            )
        }
    }
}

/// The 404 `{"status":"not-found"}` fallback of the router and of every
/// method router (unknown paths and every other method).
// cancel-safe: it only reads; a cancelled call changes nothing.
async fn not_found() -> (StatusCode, &'static str) {
    (StatusCode::NOT_FOUND, NOT_FOUND_BODY)
}

/// Builds the health and metrics router with the twelve security headers on
/// every response.
#[inline]
pub fn router(state: Arc<HealthState>) -> Router {
    let app = Router::<Arc<HealthState>>::new()
        .route("/healthz", get(healthz).fallback(not_found))
        .route("/readyz", get(readyz).fallback(not_found))
        .route("/metrics", get(metrics).fallback(not_found))
        .fallback(not_found)
        .with_state(state);
    with_headers(app)
}

/// Serves the health and metrics router on `listener` until `cancel` fires.
///
/// # Errors
///
/// Propagates the listener and server I/O errors.
// cancel-safe: a cancelled call drops the listener; no state is kept.
#[inline]
pub async fn serve(
    listener: TcpListener,
    state: Arc<HealthState>,
    cancel: CancellationToken,
) -> io::Result<()> {
    axum::serve(listener, router(state))
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

    use core::{error::Error, net::SocketAddr};

    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
        time::timeout,
    };

    use super::*;

    /// The hang guard of every test (10 s).
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// Sends one raw HTTP/1.1 request to `addr` and reads the whole
    /// response to the end.
    ///
    /// # Errors
    ///
    /// Propagates the connect timeout and the I/O errors.
    async fn raw_request(addr: SocketAddr, request: &str) -> Result<String, Box<dyn Error>> {
        let connect = TcpStream::connect(addr);
        let connected = timeout(TEST_TIMEOUT, connect)
            .await
            .map_err(|_elapsed| "the connect did not finish in time")?;
        let mut stream = connected?;
        stream.write_all(request.as_bytes()).await?;
        let mut response = String::new();
        let _read = stream.read_to_string(&mut response).await?;
        Ok(response)
    }

    /// Binds `127.0.0.1:0`, spawns [`serve`] on it and returns the address
    /// and the shared state.
    ///
    /// # Errors
    ///
    /// Propagates the bind errors.
    async fn spawn_server() -> Result<(SocketAddr, Arc<HealthState>), Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(HealthState::new(Arc::new(Metrics::new("0.1.0-test"))));
        let cancel = CancellationToken::new();
        let task_state = Arc::clone(&state);
        let _handle = tokio::spawn(serve(listener, task_state, cancel));
        Ok((addr, state))
    }

    /// Splits a raw response into `(head, body)` at the first blank line.
    fn split_response(response: &str) -> (&str, &str) {
        response.split_once("\r\n\r\n").unwrap_or((response, ""))
    }

    /// True when `head` carries the exact `name: value` header line.
    fn has_header(head: &str, name: &str, value: &str) -> bool {
        let expected = format!("{name}: {value}");
        head.lines().any(|line| line == expected.as_str())
    }

    /// True when `head` carries a `server:` header line.
    fn has_server_header(head: &str) -> bool {
        head.lines()
            .any(|line| line.to_lowercase().starts_with("server:"))
    }

    /// Pins that GET `/healthz` answers 200 with the exact body, all twelve
    /// security headers with their exact values, and no `server` header.
    #[tokio::test(start_paused = true)]
    async fn healthz_returns_ok_with_every_header() -> Result<(), Box<dyn Error>> {
        let (addr, _state) = spawn_server().await?;
        let request = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let response = raw_request(addr, request).await?;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 200"), "status line: {head}");
        assert_eq!(body, HEALTHZ_OK, "healthz body");
        for (name, value) in HEADERS {
            assert!(has_header(head, name, value), "missing header {name}");
        }
        assert!(!has_server_header(head), "no server header: {head}");
        Ok(())
    }

    /// Pins that an unknown path answers 404 with the exact body and the
    /// twelve security headers.
    #[tokio::test(start_paused = true)]
    async fn unknown_path_is_not_found() -> Result<(), Box<dyn Error>> {
        let (addr, _state) = spawn_server().await?;
        let request = "GET /nope HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let response = raw_request(addr, request).await?;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 404"), "status line: {head}");
        assert_eq!(body, NOT_FOUND_BODY, "not-found body");
        for (name, value) in HEADERS {
            assert!(has_header(head, name, value), "missing header {name}");
        }
        Ok(())
    }

    /// Pins that POST `/healthz` answers 404 (the method-router fallback).
    #[tokio::test(start_paused = true)]
    async fn post_healthz_is_not_found() -> Result<(), Box<dyn Error>> {
        let (addr, _state) = spawn_server().await?;
        let request = "POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let response = raw_request(addr, request).await?;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 404"), "status line: {head}");
        assert_eq!(body, NOT_FOUND_BODY, "not-found body");
        Ok(())
    }

    /// Pins that `/readyz` needs the store open AND a fresh poll, never the
    /// SMPP session: 503 initially, still 503 with the store open but no
    /// poll, 200 after a poll.
    #[tokio::test(start_paused = true)]
    async fn readyz_needs_store_and_poll() -> Result<(), Box<dyn Error>> {
        let (addr, state) = spawn_server().await?;
        state.set_session("bound");
        let request = "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let initial = raw_request(addr, request).await?;
        let (initial_head, initial_body) = split_response(&initial);
        assert!(
            initial_head.starts_with("HTTP/1.1 503"),
            "initial status: {initial_head}"
        );
        assert_eq!(
            initial_body, "{\"status\":\"not-ready\",\"smpp\":\"bound\"}",
            "initial body"
        );
        state.set_store_open(true);
        let opened = raw_request(addr, request).await?;
        let (opened_head, opened_body) = split_response(&opened);
        assert!(
            opened_head.starts_with("HTTP/1.1 503"),
            "store-open status: {opened_head}"
        );
        assert_eq!(
            opened_body, "{\"status\":\"not-ready\",\"smpp\":\"bound\"}",
            "store-open body"
        );
        state.polled();
        let polled = raw_request(addr, request).await?;
        let (polled_head, polled_body) = split_response(&polled);
        assert!(
            polled_head.starts_with("HTTP/1.1 200"),
            "polled status: {polled_head}"
        );
        assert_eq!(
            polled_body, "{\"status\":\"ready\",\"smpp\":\"bound\"}",
            "polled body"
        );
        Ok(())
    }

    /// Pins that `alive` is true for a fresh beat, false when the beat is 31 s
    /// old, and false at the exact [`BEAT_WINDOW`] boundary (a beat exactly
    /// 30 s old is stale, so the comparison is `<`, not `<=`).
    #[tokio::test(start_paused = true)]
    async fn alive_is_false_when_the_beat_is_old() -> Result<(), Box<dyn Error>> {
        let state = HealthState::new(Arc::new(Metrics::new("0.1.0-test")));
        let now = Instant::now();
        state.beat();
        assert!(state.alive(now), "a fresh beat is alive");
        let old_beat = now
            .checked_add(Duration::from_secs(31_u64))
            .ok_or("the stale instant overflowed")?;
        assert!(!state.alive(old_beat), "a 31 s old beat is stale");
        // The exact boundary: a beat exactly BEAT_WINDOW old is stale.
        state.beat();
        let beat = *state.beat.lock().unwrap_or_else(PoisonError::into_inner);
        let boundary = beat
            .checked_add(BEAT_WINDOW)
            .ok_or("the boundary instant overflowed")?;
        assert!(!state.alive(boundary), "a beat exactly 30 s old is stale");
        Ok(())
    }

    /// Pins that `beat()` really moves the beat forward.
    ///
    /// After the clock has passed the construction instant, a beat recorded
    /// later keeps `alive` true at the exact `BEAT_WINDOW` boundary, which a
    /// `beat()` that does nothing (the beat frozen at construction) fails.
    #[tokio::test(start_paused = true)]
    async fn beat_moves_the_beat_forward() -> Result<(), Box<dyn Error>> {
        let state = HealthState::new(Arc::new(Metrics::new("0.1.0-test")));
        let born = Instant::now();
        // The monotonic clock must pass `born` before the beat is recorded.
        let deadline = born
            .checked_add(Duration::from_micros(1_u64))
            .ok_or("the spin deadline overflowed")?;
        while Instant::now() < deadline {}
        state.beat();
        let boundary = born
            .checked_add(BEAT_WINDOW)
            .ok_or("the boundary instant overflowed")?;
        assert!(
            state.alive(boundary),
            "a beat recorded after `born` is alive at born + 30 s"
        );
        Ok(())
    }

    /// Pins that `ready` is false with no poll, false with a 121 s old poll,
    /// false at the exact [`POLL_WINDOW`] boundary, false with a closed store,
    /// and true with the store open and a fresh poll.
    ///
    /// A poll exactly 120 s old is not ready, so the comparison is `<`, not
    /// `<=`.
    #[tokio::test(start_paused = true)]
    async fn ready_is_false_when_the_poll_is_old() -> Result<(), Box<dyn Error>> {
        let state = HealthState::new(Arc::new(Metrics::new("0.1.0-test")));
        let now = Instant::now();
        state.set_store_open(true);
        assert!(!state.ready(now), "no poll is not ready");
        state.polled();
        assert!(
            state.ready(now),
            "a fresh poll with the store open is ready"
        );
        let old_poll = now
            .checked_add(Duration::from_secs(121_u64))
            .ok_or("the stale instant overflowed")?;
        assert!(!state.ready(old_poll), "a 121 s old poll is not ready");
        // The exact boundary: a poll exactly POLL_WINDOW old is not ready.
        let poll = state
            .polled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ok_or("the poll is missing")?;
        let boundary = poll
            .checked_add(POLL_WINDOW)
            .ok_or("the boundary instant overflowed")?;
        assert!(
            !state.ready(boundary),
            "a poll exactly 120 s old is not ready"
        );
        state.set_store_open(false);
        assert!(!state.ready(now), "a closed store is not ready");
        Ok(())
    }

    /// Pins that GET `/metrics` serves the Prometheus exposition with
    /// `dsgw_build_info` and the metrics content type.
    #[tokio::test(start_paused = true)]
    async fn metrics_serves_the_exposition() -> Result<(), Box<dyn Error>> {
        let (addr, _state) = spawn_server().await?;
        let request = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let response = raw_request(addr, request).await?;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 200"), "status line: {head}");
        assert!(
            head.contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "content type: {head}"
        );
        assert!(body.contains("dsgw_build_info"), "build info: {body}");
        Ok(())
    }
}
