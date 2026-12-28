//! Unit tests of the ESME session (plan todo 23): the 12 scenarios of
//! §R4.8 over `FakeSmsc` on `tokio::io::duplex`, paused time.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(
    clippy::panic_in_result_fn,
    clippy::panic,
    clippy::absolute_paths,
    reason = "a test fails by panicking"
)]
#![expect(
    clippy::std_instead_of_alloc,
    clippy::unreachable,
    reason = "test code imports from std for brevity"
)]
#![expect(
    clippy::indexing_slicing,
    clippy::clone_on_ref_ptr,
    reason = "test code indexes fixed tables by position"
)]
#![expect(
    clippy::single_match_else,
    clippy::significant_drop_tightening,
    reason = "test helpers keep the async shape for uniformity"
)]
#![expect(
    clippy::unwrap_used,
    clippy::rest_pattern_accessible_field,
    reason = "test code iterates over collected vectors"
)]
#![expect(
    clippy::single_call_fn,
    clippy::too_long_first_doc_paragraph,
    reason = "test helpers keep the named shape"
)]
#![expect(
    clippy::question_mark_used,
    clippy::pattern_type_mismatch,
    clippy::shadow_reuse,
    clippy::shadow_unrelated,
    reason = "test code spells abs explicitly"
)]
#![expect(
    clippy::unnecessary_lazy_evaluations,
    clippy::unused_trait_names,
    reason = "test code uses strings as bytes"
)]

use core::{
    error::Error,
    fmt,
    fmt::Formatter,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use std::{collections::VecDeque, io, sync::Arc};

use bytes::{BufMut as _, Bytes, BytesMut};
use dsgw_observe::Metrics;
use dsgw_smpp_codec::{
    BindResponse, Command, CommandId, CommandStatus, DeliverSmResponse, EncodeOptions, Header,
    KnownCommand, KnownStatus, KnownTag, MessageFields, MessageResponse, Pdu, SubmitSm,
    SubmitSmSpecific, Tlv, TlvTag, decode_pdu, encode_pdu_with_length,
};
use dsgw_testkit::{FakeSmsc, FakeSmscError, ScriptStep, sc_interface_version_tlv};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt, DuplexStream, duplex},
    sync::{Mutex, OwnedMutexGuard, mpsc},
    time::{Instant, timeout},
};
use tokio_util::{codec::Framed, sync::CancellationToken};
use tracing_subscriber::fmt as tracing_fmt;

use crate::{
    Connector, HostConnector, Session, SessionConfig, SessionHandle, SessionState, SmppFrameCodec,
    jitter::{JitterSource as _, SystemJitter},
    session::{Written, write_command},
    session_state_gauge,
    types::{Outbound, SessionEvent},
};

/// The hang guard of every real-time test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The hang guard of the `enquire_link` tests: the paused time advances
/// past 90 s (the interval plus the response timeout), so the real-time
/// budget must outlast it.
const ENQUIRE_TEST_TIMEOUT: Duration = Duration::from_secs(200);

/// Installs a DEBUG tracing subscriber for the scenario runs (the first
/// `try_init` wins; the rest are no-ops).
fn init_tracing() {
    let _init = tracing_fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
}

/// A jitter source fixed at its maximum (plan §R4.8 tests).
#[derive(Clone, Copy, Debug)]
struct MaxJitter;

impl crate::jitter::JitterSource for MaxJitter {
    #[inline]
    fn jitter(&self, half: u64) -> u64 {
        half
    }
}

/// A jitter source that records every `jitter` call (plan §R4.8 tests):
/// the backoff schedule is asserted from the recorded values.
#[derive(Clone, Debug)]
struct RecordingJitter {
    /// The recorded `half` values, in call order.
    calls: Arc<Mutex<Vec<u64>>>,
}

impl RecordingJitter {
    /// Builds a recording jitter source.
    #[must_use]
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl crate::jitter::JitterSource for RecordingJitter {
    #[inline]
    fn jitter(&self, half: u64) -> u64 {
        let mut calls = self.calls.try_lock();
        if let Ok(calls) = &mut calls {
            calls.push(half);
        }
        half
    }
}

/// Builds a `submit_sm` command.
#[must_use]
fn submit_sm() -> SubmitSm {
    submit_sm_to(b"00000000000")
}

/// Builds a `submit_sm` command with `destination_addr` `destination`.
#[must_use]
fn submit_sm_to(destination: &'static [u8]) -> SubmitSm {
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"56982337484"),
        1_u8,
        1_u8,
        Bytes::from_static(destination),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        5_u8,
        Bytes::from_static(b"Hello"),
    );
    let specific = SubmitSmSpecific::new(
        fields.protocol_id,
        fields.priority_flag,
        fields.schedule_delivery_time.clone(),
        fields.validity_period.clone(),
        fields.replace_if_present_flag,
        fields.sm_default_msg_id,
    );
    SubmitSm::new(fields, specific, Vec::new())
}

/// Decodes a PDU frame.
///
/// # Errors
///
/// Propagates the codec's decode errors.
fn decode_frame(frame: &[u8]) -> Result<Command, Box<dyn Error>> {
    Ok(decode_pdu(frame, 66_560_u32)?)
}

/// Builds a session config with the plan defaults.
#[must_use]
fn config() -> SessionConfig {
    SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"secret"))
}

/// Builds a session config whose timers fit the 10 s `TEST_TIMEOUT`
/// budget: every scenario runs under paused time, so the plan defaults
/// (60 s response timeout, 30 s idle interval, 10 s shutdown grace) would
/// outlast the test's own guard.
#[must_use]
fn fast_config() -> SessionConfig {
    let mut config = config();
    config.timers.bind_timeout = Duration::from_secs(2);
    config.timers.response_timeout = Duration::from_secs(3);
    // The idle timer fires between the scripted PDUs: the fake answers the
    // `enquire_link` and retries its step, so the interval only needs to be
    // shorter than every scripted delay (scenario 4: 5 s).
    config.timers.enquire_link_interval = Duration::from_secs(2);
    config.timers.reconnect_min = Duration::from_millis(500);
    config.timers.reconnect_max = Duration::from_secs(10);
    config.timers.throttle_pause = Duration::from_millis(500);
    config.timers.shutdown_grace = Duration::from_secs(1);
    config
}

/// The duplex pair the fake serves on the server end and the test's
/// connector hands out on the client end.
///
/// A `DropConnection` shuts the fake's write half; a tokio duplex half
/// never reopens, so the pair is **recreated per connection**: the fake's
/// `close_stream` shuts the current server half (the client sees EOF) and
/// stores a fresh pair — the server half for the next `run_script`, the
/// client half for the next `connect`.
///
/// The client half is held behind a `tokio::sync::Mutex` (an owned lock
/// survives the registry's own lock), so the session's reader and writer
/// tasks share it; the server half is plain (the fake's task owns it).
struct DuplexRegistry {
    /// The current connection's client half (shared by the session's
    /// reader and writer tasks).
    client: Option<Arc<Mutex<DuplexStream>>>,
    /// The current connection's server half (the fake's task).
    server: Option<DuplexStream>,
    /// The rotation generation: incremented on every `DropConnection`
    /// rotation. The `FakeSmscStream` re-takes the server half when the
    /// generation changes (so the drain reads the OLD stream and the next
    /// connection reads the fresh one).
    generation: u64,
}

/// The shared duplex registry: the fake serves the server halves, the
/// test's connector hands out the client halves.
type SharedDuplexRegistry = Arc<std::sync::Mutex<DuplexRegistry>>;

/// Builds a duplex registry holding the given pair as the current
/// connection.
#[must_use]
fn duplex_registry(pair: (DuplexStream, DuplexStream)) -> SharedDuplexRegistry {
    Arc::new(std::sync::Mutex::new(DuplexRegistry {
        client: Some(Arc::new(Mutex::new(pair.0))),
        server: Some(pair.1),
        generation: 0,
    }))
}

/// Locks the registry, recovering from a poisoned lock (the test never
/// panics inside the registry).
fn registry_lock(registry: &SharedDuplexRegistry) -> std::sync::MutexGuard<'_, DuplexRegistry> {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The client half of the current connection (the session's stream).
fn registry_take_client(registry: &SharedDuplexRegistry) -> Arc<Mutex<DuplexStream>> {
    let guard = registry_lock(registry);
    guard
        .client
        .clone()
        .unwrap_or_else(|| unreachable!("the registry holds a connection"))
}

/// The server half of the current connection (the fake's stream).
fn registry_take_server(registry: &SharedDuplexRegistry) -> DuplexStream {
    let mut guard = registry_lock(registry);
    guard
        .server
        .take()
        .unwrap_or_else(|| unreachable!("the registry holds a connection"))
}

/// The current rotation generation of the registry.
fn registry_generation(registry: &SharedDuplexRegistry) -> u64 {
    let guard = registry_lock(registry);
    guard.generation
}

/// Shuts the current server half (the client sees EOF) and stores a fresh
/// pair for the next connection.
fn registry_close_and_rotate(registry: &SharedDuplexRegistry) {
    let mut guard = registry_lock(registry);
    if let Some(mut server) = guard.server.take() {
        // The shutdown is fire-and-forget: the pair's halves close when the
        // fake's stream drops.
        let _shutdown = server.shutdown();
    }
    guard.client = None;
    let (client, server) = duplex(64 * 1024);
    guard.client = Some(Arc::new(Mutex::new(client)));
    guard.server = Some(server);
    guard.generation = guard.generation.saturating_add(1);
}

/// A test-local [`Connector`](crate::Connector) over a duplex pair the
/// test keeps writing to: every `connect` hands out the client half of the
/// current connection, so the test can inject raw frames mid-session.
struct SharedDuplexConnector {
    /// The shared duplex registry (the fake serves the server halves).
    registry: SharedDuplexRegistry,
}

impl SharedDuplexConnector {
    /// Builds a connector over the shared registry.
    #[must_use]
    fn new(registry: SharedDuplexRegistry) -> Self {
        Self { registry }
    }
}

/// The server half of a duplex pair as the fake SMSC's transport: every
/// poll locks the registry and takes the current server half, so the
/// fake's `run_script` and the test's connector share the pair.
struct FakeSmscStream {
    /// The shared registry.
    registry: SharedDuplexRegistry,
    /// The current connection's server half (the fake's task owns it).
    server: Option<DuplexStream>,
    /// The rotation generation the cached `server` belongs to.
    generation: u64,
    /// The retired server halves: kept alive so the session's in-flight
    /// writes to the shared client half do not fail with `BrokenPipe` (the
    /// `DuplexStream::drop` closes the peer's read half, which would make
    /// the session's write to the shared client half fail).
    retired: Vec<DuplexStream>,
}

impl FakeSmscStream {
    /// Builds a fake-side stream over the registry.
    #[must_use]
    fn new(registry: SharedDuplexRegistry) -> Self {
        let server = registry_take_server(&registry);
        let generation = registry_generation(&registry);
        Self {
            registry,
            server: Some(server),
            generation,
            retired: Vec::new(),
        }
    }

    /// The current connection's server half, re-taking it from the registry
    /// after a `DropConnection` rotated the pair (the generation changed).
    ///
    /// The retired server half is kept alive in [`retired`](Self::retired):
    /// dropping it would close the peer's read half (`DuplexStream::drop`),
    /// making the session's in-flight write to the shared client half fail
    /// with `BrokenPipe`.
    fn server_mut(&mut self) -> &mut DuplexStream {
        let current = registry_generation(&self.registry);
        if self.server.is_none() || self.generation != current {
            if let Some(retired) = self.server.take() {
                self.retired.push(retired);
            }
            self.server = Some(registry_take_server(&self.registry));
            self.generation = current;
        }
        self.server
            .as_mut()
            .unwrap_or_else(|| unreachable!("the registry holds a connection"))
    }
}

impl tokio::io::AsyncRead for FakeSmscStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let server = this.server_mut();
        tokio::io::AsyncRead::poll_read(Pin::new(server), cx, buf)
    }
}

impl tokio::io::AsyncWrite for FakeSmscStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let server = this.server_mut();
        tokio::io::AsyncWrite::poll_write(Pin::new(server), cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let server = this.server_mut();
        tokio::io::AsyncWrite::poll_write_vectored(Pin::new(server), cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        false
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let server = this.server_mut();
        tokio::io::AsyncWrite::poll_flush(Pin::new(server), cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The `DropConnection` of the script: shut the server half (the
        // client sees EOF). The half stays in `self.server` so the drain
        // (which runs right after) still reads it: a shut duplex half
        // keeps reading the client half. The rotation to a fresh pair
        // happens in `run_connections` AFTER the drain.
        let this = self.get_mut();
        if let Some(server) = this.server.as_mut() {
            // The `Shutdown` future must be POLLED: `DuplexStream::shutdown`
            // only builds the future, and dropping it closes nothing. Poll
            // it to completion (the duplex `poll_shutdown` is always
            // `Ready`), so the server's write half closes and the client
            // sees EOF.
            let mut shutdown = Box::pin(server.shutdown());
            let _polled = shutdown.as_mut().poll(cx);
            drop(shutdown);
        }
        Poll::Ready(Ok(()))
    }
}

impl fmt::Debug for FakeSmscStream {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("FakeSmscStream")
    }
}

impl Unpin for FakeSmscStream {}

/// The client half of a duplex pair as a [`Stream`](crate::Stream): every
/// poll locks the shared client mutex, so the reader and writer tasks can
/// share one end.
struct SharedDuplexStreamRef {
    /// The shared client half.
    client: Arc<Mutex<DuplexStream>>,
    /// The pending lock future: a `poll_*` that loses the `try_lock` race
    /// parks on it instead of spinning on `wake_by_ref` (the busy-spin
    /// starved the fake's `read_buf` under the current-thread runtime).
    lock_fut: Option<Pin<Box<dyn Future<Output = OwnedMutexGuard<DuplexStream>> + Send>>>,
    /// Whether the fake closed the client's write half (`DropConnection`).
    closed: Arc<AtomicBool>,
}

impl tokio::io::AsyncRead for SharedDuplexStreamRef {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = match this.lock_guard(cx) {
            Poll::Ready(guard) => guard,
            Poll::Pending => return Poll::Pending,
        };
        let polled = tokio::io::AsyncRead::poll_read(Pin::new(&mut *guard), cx, buf);
        drop(guard);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().is_empty() {
            // EOF: the fake closed the client's write half
            // (`DropConnection`). Latch the closed flag so every later
            // `connect` hands out a stream that fails with `BrokenPipe`
            // instead of a live stream the writer spins on.
            this.closed.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl SharedDuplexStreamRef {
    /// Locks the client half: `try_lock_owned` first, then a proper async
    /// lock future parked on the mutex (the busy-spin `wake_by_ref` starved
    /// the fake's `read_buf` under the current-thread runtime).
    ///
    /// Returns an [`OwnedMutexGuard`](tokio::sync::OwnedMutexGuard) whose
    /// `DerefMut` yields `&mut DuplexStream` for the `poll_*` call.
    fn lock_guard(&mut self, cx: &mut Context<'_>) -> Poll<OwnedMutexGuard<DuplexStream>> {
        if let Some(mut fut) = self.lock_fut.take() {
            let polled = fut.as_mut().poll(cx);
            if let Poll::Ready(guard) = polled {
                return Poll::Ready(guard);
            }
            self.lock_fut = Some(fut);
            return Poll::Pending;
        }
        match self.client.clone().try_lock_owned() {
            Ok(guard) => Poll::Ready(guard),
            Err(_) => {
                let mut fut: Pin<Box<dyn Future<Output = OwnedMutexGuard<DuplexStream>> + Send>> =
                    Box::pin(self.client.clone().lock_owned());
                let polled = fut.as_mut().poll(cx);
                if let Poll::Ready(guard) = polled {
                    Poll::Ready(guard)
                } else {
                    self.lock_fut = Some(fut);
                    Poll::Pending
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for SharedDuplexStreamRef {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = match this.lock_guard(cx) {
            Poll::Ready(guard) => guard,
            Poll::Pending => return Poll::Pending,
        };
        let polled = tokio::io::AsyncWrite::poll_write(Pin::new(&mut *guard), cx, buf);
        drop(guard);
        polled
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = match this.lock_guard(cx) {
            Poll::Ready(guard) => guard,
            Poll::Pending => return Poll::Pending,
        };
        let polled = tokio::io::AsyncWrite::poll_write_vectored(Pin::new(&mut *guard), cx, bufs);
        drop(guard);
        polled
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        false
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = match this.lock_guard(cx) {
            Poll::Ready(guard) => guard,
            Poll::Pending => return Poll::Pending,
        };
        let polled = tokio::io::AsyncWrite::poll_flush(Pin::new(&mut *guard), cx);
        drop(guard);
        polled
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = match this.lock_guard(cx) {
            Poll::Ready(guard) => guard,
            Poll::Pending => return Poll::Pending,
        };
        let polled = tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut *guard), cx);
        drop(guard);
        polled
    }
}

impl fmt::Debug for SharedDuplexStreamRef {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SharedDuplexStreamRef")
    }
}

impl Unpin for SharedDuplexStreamRef {}

impl Connector for SharedDuplexConnector {
    /// Hands out the client half of the current connection.
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<crate::BoxedStream>> + Send>> {
        let registry = Arc::clone(&self.registry);
        Box::pin(async move {
            let client = registry_take_client(&registry);
            let boxed: crate::BoxedStream = Box::new(SharedDuplexStreamRef {
                client,
                lock_fut: None,
                closed: Arc::new(AtomicBool::new(false)),
            });
            Ok(boxed)
        })
    }
}

/// A connector that counts every `connect` call and hands out the streams
/// in order: when none is left, the call fails with `io::Error::other`.
struct CountingConnector {
    /// The streams the connector hands out, first one first.
    streams: Arc<Mutex<VecDeque<DuplexStream>>>,
    /// The number of `connect` calls.
    connects: AtomicUsize,
}

impl CountingConnector {
    /// Builds a connector over `streams`.
    #[must_use]
    fn new(streams: Vec<DuplexStream>) -> Self {
        Self {
            streams: Arc::new(Mutex::new(streams.into())),
            connects: AtomicUsize::new(0),
        }
    }
}

impl fmt::Debug for CountingConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingConnector")
            .field("connects", &self.connects.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Connector for CountingConnector {
    /// Hands out the first stream; when none is left, the call fails.
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<crate::BoxedStream>> + Send>> {
        let _counted = self.connects.fetch_add(1, Ordering::Relaxed);
        let streams = Arc::clone(&self.streams);
        Box::pin(async move {
            let taken = {
                let mut streams = streams.lock().await;
                streams.pop_front()
            };
            let Some(stream) = taken else {
                return Err(io::Error::other("no stream was left"));
            };
            let boxed: crate::BoxedStream = Box::new(stream);
            Ok(boxed)
        })
    }
}

/// A connector that refuses the first `failures` connects and then hands
/// out the inner connector's streams (plan §R4.8 tests).
struct FlakyConnector {
    /// The number of connects still refused.
    failures: AtomicUsize,
    /// The number of `connect` calls.
    connects: AtomicUsize,
    /// The connector behind the refusals.
    inner: CountingConnector,
}

impl FlakyConnector {
    /// Builds a connector that refuses `failures` connects, then delegates
    /// to `inner`.
    #[must_use]
    fn new(failures: usize, inner: CountingConnector) -> Self {
        Self {
            failures: AtomicUsize::new(failures),
            connects: AtomicUsize::new(0),
            inner,
        }
    }
}

impl fmt::Debug for FlakyConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlakyConnector")
            .field("failures", &self.failures.load(Ordering::Relaxed))
            .field("connects", &self.connects.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Connector for FlakyConnector {
    /// Refuses the first `failures` connects, then delegates to the inner
    /// connector.
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<crate::BoxedStream>> + Send>> {
        let _counted = self.connects.fetch_add(1, Ordering::Relaxed);
        let refused = self
            .failures
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        if refused {
            return Box::pin(async { Err(io::Error::other("refused")) });
        }
        self.inner.connect()
    }
}

/// A connector whose first connect never completes and then delegates to
/// the inner connector (plan §R4.8 tests).
struct HangingConnector {
    /// The number of `connect` calls.
    connects: AtomicUsize,
    /// The connector behind the hang.
    inner: CountingConnector,
}

impl HangingConnector {
    /// Builds a connector that hangs the first connect, then delegates to
    /// `inner`.
    #[must_use]
    fn new(inner: CountingConnector) -> Self {
        Self {
            connects: AtomicUsize::new(0),
            inner,
        }
    }
}

impl fmt::Debug for HangingConnector {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HangingConnector")
            .field("connects", &self.connects.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Connector for HangingConnector {
    /// Hangs the first connect forever; later calls delegate to the inner
    /// connector.
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<crate::BoxedStream>> + Send>> {
        let call = self.connects.fetch_add(1, Ordering::Relaxed);
        if call == 0_usize {
            return Box::pin(core::future::pending());
        }
        self.inner.connect()
    }
}

/// Spawns a session over a duplex pair and returns the handle and the fake.
///
/// The client end of the duplex pair is held by the
/// [`SharedDuplexConnector`]; the fake serves the server end.
#[must_use]
fn spawn_session(script: Vec<ScriptStep>, config: SessionConfig) -> (SessionHandle, FakeSmsc) {
    let registry = duplex_registry(duplex(64 * 1024));
    let fake = FakeSmsc::spawn(FakeSmscStream::new(Arc::clone(&registry)), script);
    let rotate_registry = Arc::clone(&registry);
    fake.set_rotate(move || registry_close_and_rotate(&rotate_registry));
    let connector: Arc<dyn Connector> = Arc::new(SharedDuplexConnector::new(Arc::clone(&registry)));
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel);
    (handle, fake)
}

/// Spawns a session over a duplex pair and drives the bind by hand: the
/// test writes the bind request and reads the `bind_resp` the fake writes,
/// so the session's bind path is exercised without the fake's script.
///
/// The test holds the client end of the duplex pair (the connector hands
/// it out); the fake serves the server end and walks the script.
#[must_use]
fn spawn_session_bound(
    script: Vec<ScriptStep>,
    config: SessionConfig,
) -> (
    SessionHandle,
    FakeSmsc,
    Arc<Mutex<DuplexStream>>,
    CancellationToken,
) {
    let registry = duplex_registry(duplex(64 * 1024));
    let fake = FakeSmsc::spawn(FakeSmscStream::new(Arc::clone(&registry)), script);
    let rotate_registry = Arc::clone(&registry);
    fake.set_rotate(move || registry_close_and_rotate(&rotate_registry));
    let connector: Arc<dyn Connector> = Arc::new(SharedDuplexConnector::new(Arc::clone(&registry)));
    let cancel = CancellationToken::new();
    let handle =
        Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel.clone());
    let shared_stream = registry_take_client(&registry);
    (handle, fake, shared_stream, cancel)
}

/// Waits until the session is `Bound` (the session sends its own bind; the
/// fake's `ExpectBind` step answers it with `bind_transceiver_resp`).
///
/// The event channel is the deterministic source: the state `watch` keeps
/// only the latest value, so a connection that binds and then drops before
/// the 1 ms poll observes `Bound` (the fake's `DropConnection` right after
/// the bind response) never shows `Bound` on the state channel. The event
/// channel is a queue: every `Bound` event is delivered.
///
/// # Errors
///
/// Propagates the `watch` receive errors.
async fn bind_and_wait(handle: &SessionHandle) -> Result<(), Box<dyn Error>> {
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    wait_bound_event(&mut events).await?;
    Ok(())
}

/// Waits for the next `Bound` event on `events` and asserts the negotiated
/// version and `tlvs_allowed` (the event assertions of the scenarios that
/// check the bind negotiation).
///
/// The event channel is a queue: every `Bound` event is delivered, so a
/// connection that binds and then drops before the test observes the state
/// still delivers the event.
///
/// # Errors
///
/// Propagates the `watch` receive errors.
async fn wait_bound_event(events: &mut mpsc::Receiver<SessionEvent>) -> Result<(), Box<dyn Error>> {
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    assert!(!tlvs_allowed, "the negotiated tlvs_allowed is false");
    Ok(())
}

/// Writes one frame to `stream` and flushes it.
///
/// # Errors
///
/// Propagates the I/O errors.
async fn write_frame(
    stream: &Arc<Mutex<DuplexStream>>,
    frame: &[u8],
) -> Result<(), Box<dyn Error>> {
    let mut client = stream.lock().await;
    client.write_all(frame).await?;
    client.flush().await?;
    Ok(())
}

/// Reads one frame from `stream` (the 4-byte length, then the body).
///
/// # Errors
///
/// Propagates the I/O errors.
#[expect(
    dead_code,
    reason = "the scenarios assert via fake.received; kept for future raw-frame reads"
)]
async fn read_one_frame(stream: &Arc<Mutex<DuplexStream>>) -> Result<Bytes, Box<dyn Error>> {
    let mut buffer = BytesMut::new();
    let mut client = stream.lock().await;
    // The read is bounded: the writer task's frames land within the test's
    // real-time budget, and a frame that never arrives must fail the test
    // instead of hanging it (the test harness has no wall-clock guard).
    let read = timeout(TEST_TIMEOUT, client.read_buf(&mut buffer)).await??;
    if read == 0 {
        return Err("the stream closed before the frame arrived".into());
    }
    while buffer.len() < 16 {
        let read = timeout(TEST_TIMEOUT, client.read_buf(&mut buffer)).await??;
        if read == 0 {
            break;
        }
    }
    let declared = u32::from_be_bytes(
        buffer
            .get(..4)
            .ok_or("the frame carries its header")?
            .try_into()?,
    );
    let declared_usize: usize = usize::try_from(declared)?;
    while buffer.len() < declared_usize {
        let read = timeout(TEST_TIMEOUT, client.read_buf(&mut buffer)).await??;
        if read == 0 {
            break;
        }
    }
    let frame = buffer
        .get(..declared_usize)
        .ok_or("the frame carries its declared length")?;
    Ok(Bytes::copy_from_slice(frame))
}

/// A hand-driven SMSC server: the test plays the gateway itself over the
/// server end of a duplex stream, so it can prove when the session writes
/// a second submit (the window) and when it never writes one (the
/// abandoned submit).
struct HandServer {
    /// The server end of the duplex stream.
    stream: DuplexStream,
}

impl HandServer {
    /// Reads one PDU frame: the 4-byte length, then the body.
    ///
    /// # Errors
    ///
    /// Propagates the I/O and decode errors.
    async fn read(&mut self) -> Result<Command, Box<dyn Error>> {
        let mut length = [0_u8; 4];
        let _read: usize = self.stream.read_exact(&mut length).await?;
        let declared = u32::from_be_bytes(length);
        let total: usize = usize::try_from(declared)?;
        let rest_len = total
            .checked_sub(4_usize)
            .ok_or("the frame carries its length")?;
        let mut rest = vec![0_u8; rest_len];
        let _read: usize = self.stream.read_exact(&mut rest).await?;
        let mut frame = BytesMut::with_capacity(total);
        frame.put_slice(&length);
        frame.put_slice(&rest);
        decode_frame(&frame)
    }

    /// Writes one PDU frame, encoded as the session does.
    ///
    /// # Errors
    ///
    /// Propagates the I/O errors.
    async fn write(&mut self, command: &Command) -> Result<(), Box<dyn Error>> {
        let mut frame = BytesMut::new();
        encode_pdu_with_length(command, &mut frame, EncodeOptions::no_tlvs())?;
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Answers `request` with `status` and `pdu`: the response command id
    /// is the request's with bit 31 set, the sequence number is echoed.
    ///
    /// # Errors
    ///
    /// Propagates the I/O errors.
    async fn answer(
        &mut self,
        request: &Command,
        status: KnownStatus,
        pdu: Pdu,
    ) -> Result<(), Box<dyn Error>> {
        let command_id = CommandId::from_raw(request.header.command_id.raw() | 0x8000_0000);
        let response = Command::new(
            Header::new(
                0_u32,
                command_id,
                CommandStatus::Known(status),
                request.header.sequence_number,
            ),
            pdu,
        );
        self.write(&response).await
    }

    /// Reads the bind request and answers it with `ESME_ROK`; returns the
    /// request.
    ///
    /// # Errors
    ///
    /// Propagates the I/O and decode errors.
    async fn accept_bind(&mut self) -> Result<Command, Box<dyn Error>> {
        let request = self.read().await?;
        self.answer(
            &request,
            KnownStatus::EsmeRok,
            Pdu::BindTransceiverResp(BindResponse::new(Bytes::from_static(b"mc"), Vec::new())),
        )
        .await?;
        Ok(request)
    }
}

/// Spawns a session over a hand-driven server: the test holds the server
/// end and reads and writes the session's bytes itself.
#[must_use]
fn spawn_hand_session(config: SessionConfig) -> (SessionHandle, HandServer, CancellationToken) {
    let (client, server) = duplex(0x1_0000_usize);
    let connector: Arc<dyn Connector> = Arc::new(CountingConnector::new(vec![client]));
    let cancel = CancellationToken::new();
    let handle =
        Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel.clone());
    (handle, HandServer { stream: server }, cancel)
}

/// Builds a session config for the hand-driven tests: window 1, response
/// timeout 5 s, `enquire_link` interval 60 s.
#[must_use]
fn hand_config() -> SessionConfig {
    let mut config = config();
    config.window = 1_u32;
    config.timers.response_timeout = Duration::from_secs(5);
    config.timers.enquire_link_interval = Duration::from_secs(60);
    config
}

/// Spawns a session with an injected jitter source (plan §R4.8 tests).
#[must_use]
fn spawn_session_with_jitter(
    script: Vec<ScriptStep>,
    config: SessionConfig,
    jitter: RecordingJitter,
) -> (SessionHandle, FakeSmsc) {
    let registry = duplex_registry(duplex(64 * 1024));
    let fake = FakeSmsc::spawn(FakeSmscStream::new(Arc::clone(&registry)), script);
    let rotate_registry = Arc::clone(&registry);
    fake.set_rotate(move || registry_close_and_rotate(&rotate_registry));
    let connector: Arc<dyn Connector> = Arc::new(SharedDuplexConnector::new(Arc::clone(&registry)));
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(jitter), cancel);
    (handle, fake)
}

/// Waits for the session's `Bound` event and asserts its negotiated
/// version and `tlvs_allowed` (the state assertions of the scenarios that
/// check the bind negotiation).
///
/// The `watch` channel keeps only the *latest* value, so a connection that
/// binds and then drops before the test subscribes (the fake's
/// `DropConnection` right after the bind response) never shows `Bound` on
/// the state channel. The event channel is a queue: every `Bound` event is
/// delivered, so the event is the deterministic source of the negotiated
/// values.
///
/// # Errors
///
/// Propagates the `watch` receive errors.
async fn wait_bound_event_assert(
    handle: &SessionHandle,
    version: u8,
    tlvs_allowed: bool,
) -> Result<(), Box<dyn Error>> {
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version: event_version,
        tlvs_allowed: event_tlvs_allowed,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(
        event_version, version,
        "the negotiated version is {version:#04x}"
    );
    assert_eq!(
        event_tlvs_allowed, tlvs_allowed,
        "the negotiated tlvs_allowed is {tlvs_allowed}"
    );
    Ok(())
}

/// Waits until the fake recorded at least `count` PDUs (the received-PDU
/// assertions of the scenarios that check the recorded frames).
///
/// The fake records the client's PDUs as it walks its script; waiting for
/// the count is deterministic and avoids the drain-window race.
///
/// # Errors
///
/// Propagates the `wait_for` timeout.
async fn wait_received(fake: &FakeSmsc, count: usize) -> Result<(), Box<dyn Error>> {
    let reached = timeout(
        TEST_TIMEOUT,
        fake.wait_for(move |pdus| pdus.len() >= count, Duration::from_secs(5)),
    )
    .await?;
    assert!(reached, "the fake recorded {count} PDUs");
    Ok(())
}

/// Builds a `deliver_sm` command for the injected-deliver scenarios.
#[must_use]
fn deliver_sm_command() -> Command {
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::DeliverSm(dsgw_smpp_codec::DeliverSm::new(
            MessageFields::new(
                Bytes::new(),
                1_u8,
                1_u8,
                Bytes::from_static(b"56982337484"),
                1_u8,
                1_u8,
                Bytes::from_static(b"00000000000"),
                0_u8,
                0_u8,
                0_u8,
                Bytes::new(),
                Bytes::new(),
                1_u8,
                0_u8,
                0_u8,
                0_u8,
                5_u8,
                Bytes::from_static(b"Hello"),
            ),
            Vec::new(),
        )),
    )
}

/// Builds a frame whose `command_length` lies (S5 section 5.2.11): a
/// 16-octet header declaring 0x00100011.
#[must_use]
fn lying_frame() -> Bytes {
    let mut out = BytesMut::new();
    out.put_u32(0x0010_0011_u32);
    out.put_u32(0x0000_0009_u32);
    out.put_u32(0x0000_0000_u32);
    out.put_u32(1_u32);
    out.freeze()
}

/// Scenario 1: auto version — bind 0x50 rejected `ESME_RBINDFAIL`, rebind
/// 0x34 OK, `tlvs_allowed = false`.
#[tokio::test(start_paused = true)]
async fn scenario_1_auto_version_rebind() -> Result<(), Box<dyn Error>> {
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRbindFail,
                system_id: Bytes::new(),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    wait_received(&fake, 2).await?;
    timeout(TEST_TIMEOUT, fake.serve()).await??;
    let received = fake.received();
    assert!(
        received.len() >= 2,
        "the fake recorded both binds: {received:?}"
    );
    let first = decode_frame(&received[0].raw)?;
    let second = decode_frame(&received[1].raw)?;
    assert_eq!(
        first.header.command_id,
        CommandId::Known(KnownCommand::BindTransceiver),
        "the first bind is a bind_transceiver"
    );
    assert_eq!(
        second.header.command_id,
        CommandId::Known(KnownCommand::BindTransceiver),
        "the second bind is a bind_transceiver"
    );
    let Pdu::BindTransceiver(first_bind) = &first.pdu else {
        panic!("the first PDU is a bind_transceiver");
    };
    let Pdu::BindTransceiver(second_bind) = &second.pdu else {
        panic!("the second PDU is a bind_transceiver");
    };
    assert_eq!(
        first_bind.interface_version, 0x50_u8,
        "the first bind carries 0x50"
    );
    assert_eq!(
        second_bind.interface_version, 0x34_u8,
        "the rebind carries 0x34"
    );
    wait_bound_event_assert(&handle, 0x34_u8, false).await?;
    drop(handle);
    Ok(())
}

/// Scenario 2: bind 0x50 OK with `sc_interface_version` 0x34 ->
/// `negotiated_version` 0x34.
#[tokio::test(start_paused = true)]
async fn scenario_2_bind_ok_negotiates_version() -> Result<(), Box<dyn Error>> {
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: vec![sc_interface_version_tlv()],
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    timeout(TEST_TIMEOUT, fake.done()).await??;
    wait_bound_event_assert(&handle, 0x34_u8, true).await?;
    drop(handle);
    Ok(())
}

/// Pins the device case of decision 0001 (todo 36): the fake answers the
/// bind 0x50 with status 0, `system_id` "DWG" and no TLV; the session is
/// `Bound` with `tlvs_allowed = false` (no `sc_interface_version` means
/// the peer is v3.4 and sends no TLVs).
#[tokio::test(start_paused = true)]
async fn device_bind_without_the_version_tlv_means_no_tlvs() -> Result<(), Box<dyn Error>> {
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"DWG"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    assert!(!tlvs_allowed, "the negotiated tlvs_allowed is false");
    drop(handle);
    timeout(TEST_TIMEOUT, fake.serve()).await??;
    Ok(())
}

/// Pins that a `submit_sm` carrying a TLV on a connection whose bind did
/// not negotiate TLVs is refused with `ESME_RINVTLVSTREAM` (0xC0) without
/// closing the connection, and that the next submit on the same connection
/// succeeds (the refused PDU was never written: exactly one `submit_sm`
/// reaches the MC).
#[tokio::test(start_paused = true)]
async fn submit_with_tlv_without_negotiation_is_refused() -> Result<(), Box<dyn Error>> {
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-2"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    wait_bound_event_assert(&handle, 0x50_u8, false).await?;
    let mut with_tlv = submit_sm();
    with_tlv.tlvs.push(Tlv::new(
        TlvTag::Known(KnownTag::MessagePayload),
        Bytes::from_static(b"payload"),
    ));
    let first = handle.submit(with_tlv);
    let first_result = timeout(TEST_TIMEOUT, first).await?;
    assert!(
        matches!(
            first_result,
            Err(crate::error::SubmitError::Rejected(0x0000_00C0_u32))
        ),
        "the submit with a TLV is refused with 0xC0: {first_result:?}"
    );
    let second = handle.submit(submit_sm());
    let second_result = timeout(TEST_TIMEOUT, second).await?;
    assert!(
        matches!(
            &second_result,
            Ok(ok) if ok.message_id == b"msg-2".to_vec()
        ),
        "the second submit succeeds with message_id msg-2: {second_result:?}"
    );
    wait_received(&fake, 2).await?;
    let submits = fake
        .received()
        .iter()
        .filter(|pdu| {
            pdu.command.as_ref().is_some_and(|command| {
                command.header.command_id == CommandId::Known(KnownCommand::SubmitSm)
            })
        })
        .count();
    assert_eq!(
        submits, 1,
        "exactly one submit_sm was recorded: the refused PDU was never written"
    );
    drop(handle);
    Ok(())
}

/// Scenario 3: idle 30 s -> `enquire_link` sent; the connection drops ->
/// reconnect with the equal-jitter backoff (§R4.8): the backoff counter
/// resets after a successful bind, so the first reconnect after a bound
/// connection waits `reconnect_min` (500 ms, half 250 ms), a second
/// consecutive bind failure waits twice that (1 s, half 500 ms), a third
/// waits 2 s (half 1000 ms), and a fourth reconnect after another bound
/// connection waits `reconnect_min` again (half 250 ms). With a
/// `JitterSource` fixed at its maximum the recorded halves are exactly
/// [250, 500, 1000, 250] (paused time, `reconnect_min` 500 ms,
/// `reconnect_max` 10 s).
#[tokio::test(start_paused = true)]
async fn scenario_3_idle_enquire_link_and_backoff() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let jitter = RecordingJitter::new();
    let (handle, fake) = spawn_session_with_jitter(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectEnquireLink,
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRbindFail,
                system_id: Bytes::new(),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRbindFail,
                system_id: Bytes::new(),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
        jitter.clone(),
    );
    // The jitter assertion runs BEFORE `serve()`: serving advances the
    // paused time, the session keeps reconnecting and more jitter calls
    // land. The 5th connection's bind is the 6th PDU; waiting for it
    // makes the jitter assertion deterministic: the 4th reconnect's
    // jitter call (250) lands before the 5th bind, so the recorded calls
    // START with [250, 500, 1000, 250] (plan §R4.8, equal jitter, the
    // counter resets after a successful bind). A later reconnect of the
    // 5th connection may append more calls.
    wait_received(&fake, 6).await?;
    let calls = jitter.calls.try_lock().unwrap_or_else(|_poison| {
        panic!("the jitter calls are readable");
    });
    assert!(
        calls.starts_with(&[250_u64, 500_u64, 1000_u64, 250_u64]),
        "the backoff halves start with 250 ms, 500 ms, 1000 ms then 250 ms: {calls:?}"
    );
    drop(calls);
    // Drop the handle so the fake's task terminates: the connector's
    // `Drop` shuts the shared stream down and `serve()` resolves.
    drop(handle);
    timeout(TEST_TIMEOUT, fake.serve()).await??;
    let received = fake.received();
    assert!(
        received.len() >= 4,
        "the fake recorded the binds and the enquire_link: {received:?}"
    );
    let enquire = decode_frame(&received[1].raw)?;
    assert_eq!(
        enquire.header.command_id,
        CommandId::Known(KnownCommand::EnquireLink),
        "the second PDU is an enquire_link"
    );
    Ok(())
}

/// Pins the bind timeout (plan §R4.8): the server half of the first
/// connection stays alive and never answers the bind; the session's
/// `bind_timeout` (2 s) drops the connection and the reconnect binds on
/// the second stream, whose `Bound` event arrives exactly 2500 ms after
/// the spawn (paused time, `reconnect_min` 500 ms, `MaxJitter`).
#[tokio::test(start_paused = true)]
async fn bind_timeout_reconnects() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client1, server1) = duplex(0x1_0000_usize);
    let (client2, server2) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client1, client2]));
    let connector: Arc<dyn Connector> = counting;
    let cancel = CancellationToken::new();
    let mut config = fast_config();
    config.timers.bind_timeout = Duration::from_secs(2);
    config.timers.reconnect_min = Duration::from_millis(500);
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel);
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The first server half stays alive and never serves the bind: the
    // session's `bind_timeout` (2 s) drops the connection.
    let mut server1 = HandServer { stream: server1 };
    // The second connection binds: the `Bound` event arrives exactly 2500
    // ms after the spawn (2 s bind timeout + 500 ms reconnect backoff).
    let spawned = Instant::now();
    // The first server reads the bind and never answers it: the session's
    // `bind_timeout` (2 s) drops the connection.
    let bind = server1.read().await?;
    let Pdu::BindTransceiver(bind_request) = &bind.pdu else {
        panic!("the first PDU is a bind_transceiver: {bind:?}");
    };
    assert_eq!(
        bind_request.interface_version, 0x50_u8,
        "the first bind carries 0x50"
    );
    let mut server2 = HandServer { stream: server2 };
    let second = server2.accept_bind().await?;
    let Pdu::BindTransceiver(second_bind) = &second.pdu else {
        panic!("the second PDU is a bind_transceiver: {second:?}");
    };
    assert_eq!(
        second_bind.interface_version, 0x50_u8,
        "the second bind carries 0x50"
    );
    // The first server half stays alive and never answers: the session's
    // `bind_timeout` (2 s) drops the connection and the reconnect binds on
    // the second stream. The `Bound` event arrives exactly 2500 ms after
    // the spawn (2 s bind timeout + 500 ms reconnect backoff).
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    let elapsed = Instant::now()
        .checked_duration_since(spawned)
        .ok_or("the clock moved forward")?;
    assert_eq!(
        elapsed,
        Duration::from_millis(2500),
        "the Bound event arrives exactly 2500 ms after the spawn: {elapsed:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that failed connects are retried with growing backoff (plan
/// §R4.8): the flaky connector refuses the first three connects, so the
/// session reconnects with backoffs of 0 + 500 + 1000 + 2000 ms (paused
/// time, `reconnect_min` 500 ms, `MaxJitter`) and the `Bound` event
/// arrives exactly 3500 ms after the spawn.
#[tokio::test(start_paused = true)]
async fn failed_connects_are_retried_with_growing_backoff() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let flaky = Arc::new(FlakyConnector::new(
        3_usize,
        CountingConnector::new(vec![client]),
    ));
    let shared_connector: Arc<FlakyConnector> = Arc::clone(&flaky);
    let connector: Arc<dyn Connector> = shared_connector;
    let config = fast_config();
    let handle = Session::spawn_with_jitter(
        config,
        &connector,
        Arc::new(MaxJitter),
        CancellationToken::new(),
    );
    let spawned = Instant::now();
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server = HandServer { stream: server };
    let _bind = server.accept_bind().await?;
    let mut disconnected = 0_usize;
    timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break;
            };
            match event {
                SessionEvent::Disconnected {
                    reason: crate::types::DisconnectReason::IoError,
                } => disconnected += 1,
                SessionEvent::Disconnected { reason: _ } | SessionEvent::Deliver { .. } => {}
                SessionEvent::Bound { .. } => break,
            }
        }
    })
    .await?;
    assert_eq!(disconnected, 3_usize, "three failed connects are counted");
    let elapsed = Instant::now()
        .checked_duration_since(spawned)
        .ok_or("the clock moved forward")?;
    assert_eq!(
        elapsed,
        Duration::from_millis(3500),
        "the Bound event arrives exactly 3500 ms after the spawn: {elapsed:?}"
    );
    assert_eq!(
        flaky.connects.load(Ordering::Relaxed),
        4_usize,
        "the connector is called four times"
    );
    drop(handle);
    Ok(())
}

/// Pins that a hanging connect is retried (plan §R4.8): the first connect
/// never completes, the 2 s `bind_timeout` expires, the session reconnects
/// after the 500 ms `reconnect_min` backoff (`MaxJitter`) and the second
/// connect binds: `Bound` arrives exactly 2500 ms after the spawn and the
/// connector is called exactly twice.
#[tokio::test(start_paused = true)]
async fn connect_timeout_is_retried() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let hanging = Arc::new(HangingConnector::new(CountingConnector::new(vec![client])));
    let shared_connector: Arc<HangingConnector> = Arc::clone(&hanging);
    let connector: Arc<dyn Connector> = shared_connector;
    let config = fast_config();
    let handle = Session::spawn_with_jitter(
        config,
        &connector,
        Arc::new(MaxJitter),
        CancellationToken::new(),
    );
    let spawned = Instant::now();
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server = HandServer { stream: server };
    let _bind = server.accept_bind().await?;
    let (bound_at, _bound) = wait_bound_at(&mut events).await?;
    assert_eq!(
        bound_at.checked_duration_since(spawned),
        Some(Duration::from_millis(2500)),
        "the second connect binds exactly 2500 ms after the spawn"
    );
    assert_eq!(
        hanging.connects.load(Ordering::Relaxed),
        2_usize,
        "the connector is called exactly twice"
    );
    drop(handle);
    Ok(())
}

/// Pins that a refused reconnect after a drop does not stop the session
/// (plan §R4.8): the first connection is dropped, the next connect is
/// refused and the session retries after the 500 ms `reconnect_min`
/// backoff (`MaxJitter`); the second connection binds exactly 1500 ms
/// after the first (500 ms, refused, 1000 ms), the connector is called
/// exactly three times and a submit over the second connection resolves
/// `Ok` with the answered message id.
#[tokio::test(start_paused = true)]
async fn reconnect_after_drop_survives_a_refused_connect() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client1, server1) = duplex(0x1_0000_usize);
    let (client2, server2) = duplex(0x1_0000_usize);
    let flaky = Arc::new(FlakyConnector::new(
        0_usize,
        CountingConnector::new(vec![client1, client2]),
    ));
    let shared_connector: Arc<FlakyConnector> = Arc::clone(&flaky);
    let connector: Arc<dyn Connector> = shared_connector;
    let mut config = hand_config();
    config.timers.reconnect_min = Duration::from_millis(500);
    config.timers.reconnect_max = Duration::from_secs(10);
    let handle = Session::spawn_with_jitter(
        config,
        &connector,
        Arc::new(MaxJitter),
        CancellationToken::new(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server1 = HandServer { stream: server1 };
    let _first_bind = server1.accept_bind().await?;
    let (first_at, _first) = wait_bound_at(&mut events).await?;
    flaky.failures.store(1_usize, Ordering::Relaxed);
    drop(server1);
    let mut server2 = HandServer { stream: server2 };
    let _second_bind = server2.accept_bind().await?;
    let (second_at, _second) = wait_bound_at(&mut events).await?;
    assert_eq!(
        second_at.checked_duration_since(first_at),
        Some(Duration::from_millis(1500)),
        "the second bind arrives exactly 1500 ms after the first: 500 ms, refused, 1000 ms"
    );
    assert_eq!(
        flaky.connects.load(Ordering::Relaxed),
        3_usize,
        "the connector is called exactly three times"
    );
    // The submit is spawned: a future does nothing until it is polled, so
    // the test reads the request while the submit task is in flight.
    let submit_handle = handle.clone();
    let submit = tokio::spawn(async move { submit_handle.submit(submit_sm()).await });
    let request = server2.read().await?;
    assert!(
        matches!(request.pdu, Pdu::SubmitSm(_)),
        "the request is a submit_sm: {request:?}"
    );
    server2
        .answer(
            &request,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-2"),
                Vec::new(),
            )),
        )
        .await?;
    let result = timeout(TEST_TIMEOUT, submit).await?;
    let Ok(Ok(crate::SubmitOk {
        message_id,
        status: _,
    })) = result
    else {
        panic!("the submit resolves Ok: {result:?}");
    };
    assert_eq!(
        message_id,
        b"msg-2".to_vec(),
        "the submit resolves with the answered message id: {message_id:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins the §R4.1 fallback after a close before the bind response: the
/// first server reads the bind (its version is 0x50) and is dropped
/// without answering; the second connection's bind carries 0x34 and the
/// `Bound` event has version 0x34.
#[tokio::test(start_paused = true)]
async fn close_before_bind_resp_falls_back() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client1, server1) = duplex(0x1_0000_usize);
    let (client2, server2) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client1, client2]));
    let connector: Arc<dyn Connector> = counting;
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(fast_config(), &connector, Arc::new(MaxJitter), cancel);
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The first server reads the bind and is dropped: the connection
    // closes before the bind response.
    let mut server1 = HandServer { stream: server1 };
    let first = server1.read().await?;
    let Pdu::BindTransceiver(first_bind) = &first.pdu else {
        panic!("the first PDU is a bind_transceiver: {first:?}");
    };
    assert_eq!(
        first_bind.interface_version, 0x50_u8,
        "the first bind carries 0x50"
    );
    drop(server1);
    // The second connection's bind carries 0x34 (the fallback).
    let mut server2 = HandServer { stream: server2 };
    let second = server2.accept_bind().await?;
    let Pdu::BindTransceiver(second_bind) = &second.pdu else {
        panic!("the second PDU is a bind_transceiver: {second:?}");
    };
    assert_eq!(
        second_bind.interface_version, 0x34_u8,
        "the second bind carries 0x34"
    );
    // The first connection's `Disconnected { Closed }` event arrives
    // before the second connection's `Bound` event: skip it.
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(version, 0x34_u8, "the negotiated version is 0x34");
    drop(handle);
    Ok(())
}

/// Pins the cancel during the bind (plan §R4.8): the server reads the bind
/// and does not answer; the cancel stops the session with
/// `Disconnected { reason: Stopped }` (no unbind: nothing was bound), the
/// event channel then gives nothing within 60 s or closes, and exactly 1
/// connect was counted.
#[tokio::test(start_paused = true)]
async fn cancel_during_bind_stops() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client]));
    let boxed: Arc<CountingConnector> = Arc::clone(&counting);
    let connector: Arc<dyn Connector> = boxed;
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(
        fast_config(),
        &connector,
        Arc::new(MaxJitter),
        cancel.clone(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The server reads the bind and does not answer: the session waits for
    // the bind response.
    let mut server = HandServer { stream: server };
    let bind = server.read().await?;
    let Pdu::BindTransceiver(bind_request) = &bind.pdu else {
        panic!("the PDU is a bind_transceiver: {bind:?}");
    };
    assert_eq!(
        bind_request.interface_version, 0x50_u8,
        "the bind carries 0x50"
    );
    // The cancel: the session stops without an unbind (nothing was bound).
    cancel.cancel();
    let event = timeout(TEST_TIMEOUT, events.recv())
        .await?
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let SessionEvent::Disconnected { reason } = event else {
        panic!("the event is Disconnected: {event:?}");
    };
    assert_eq!(
        reason,
        crate::types::DisconnectReason::Stopped,
        "the cancel stops the session"
    );
    // The event channel gives nothing within 60 s or is closed: the
    // session is done.
    let quiet = timeout(Duration::from_secs(60), events.recv()).await;
    assert!(
        matches!(quiet, Ok(None) | Err(_)),
        "the event channel is quiet or closed: {quiet:?}"
    );
    assert_eq!(
        counting.connects.load(Ordering::Relaxed),
        1_usize,
        "exactly 1 connect was counted"
    );
    drop(handle);
    Ok(())
}

/// Scenario 4: window=1 — a second submit is not written before the first
/// response. The test reads the session's bytes itself: the second
/// `submit_sm` only reaches the stream after the first response.
#[tokio::test(start_paused = true)]
async fn scenario_4_window_blocks_second_submit() -> Result<(), Box<dyn Error>> {
    let (handle, mut server, _cancel) = spawn_hand_session(hand_config());
    let _bind = server.accept_bind().await?;
    wait_bound_event(
        &mut handle
            .events()
            .ok_or_else(|| crate::error::SessionError::Stopped)?,
    )
    .await?;
    let first_handle = handle.clone();
    let second_handle = handle.clone();
    let first = tokio::spawn(async move { first_handle.submit(submit_sm()).await });
    let second = tokio::spawn(async move { second_handle.submit(submit_sm()).await });
    let first_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        first_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the first PDU is the first submit"
    );
    // The window is 1: the second submit is not written while the first is
    // in flight.
    let blocked = timeout(Duration::from_secs(1), server.read()).await;
    assert!(
        blocked.is_err(),
        "the second submit is not written: {blocked:?}"
    );
    server
        .answer(
            &first_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-1"),
                Vec::new(),
            )),
        )
        .await?;
    let second_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        second_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the second PDU is the second submit"
    );
    server
        .answer(
            &second_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-2"),
                Vec::new(),
            )),
        )
        .await?;
    let first_result = timeout(TEST_TIMEOUT, first).await?.unwrap();
    let second_result = timeout(TEST_TIMEOUT, second).await?.unwrap();
    let mut ids = [
        first_result.unwrap().message_id,
        second_result.unwrap().message_id,
    ];
    ids.sort();
    assert_eq!(
        ids,
        [b"msg-1".to_vec(), b"msg-2".to_vec()],
        "both submits succeed with their message ids"
    );
    drop(handle);
    Ok(())
}

/// Pins that window 2 lets two submits out at once: the server reads two
/// `submit_sm` before the third waits, and the third arrives after one
/// answer frees a slot.
#[tokio::test(start_paused = true)]
async fn window_two_lets_two_out() -> Result<(), Box<dyn Error>> {
    let mut config = hand_config();
    config.window = 2_u32;
    let (handle, mut server, _cancel) = spawn_hand_session(config);
    let _bind = server.accept_bind().await?;
    wait_bound_event(
        &mut handle
            .events()
            .ok_or_else(|| crate::error::SessionError::Stopped)?,
    )
    .await?;
    let first_handle = handle.clone();
    let second_handle = handle.clone();
    let third_handle = handle.clone();
    let first = tokio::spawn(async move { first_handle.submit(submit_sm()).await });
    let second = tokio::spawn(async move { second_handle.submit(submit_sm()).await });
    let third = tokio::spawn(async move { third_handle.submit(submit_sm()).await });
    let first_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        first_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the first PDU is the first submit"
    );
    let second_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        second_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the second PDU is the second submit"
    );
    // The window is 2: the third submit waits for an answer.
    let blocked = timeout(Duration::from_secs(1), server.read()).await;
    assert!(
        blocked.is_err(),
        "the third submit is not written: {blocked:?}"
    );
    server
        .answer(
            &first_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-1"),
                Vec::new(),
            )),
        )
        .await?;
    let third_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        third_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the third PDU is the third submit"
    );
    server
        .answer(
            &third_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-3"),
                Vec::new(),
            )),
        )
        .await?;
    server
        .answer(
            &second_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-2"),
                Vec::new(),
            )),
        )
        .await?;
    let first_result = timeout(TEST_TIMEOUT, first).await?.unwrap();
    let second_result = timeout(TEST_TIMEOUT, second).await?.unwrap();
    let third_result = timeout(TEST_TIMEOUT, third).await?.unwrap();
    let mut ids = [
        first_result.unwrap().message_id,
        second_result.unwrap().message_id,
        third_result.unwrap().message_id,
    ];
    ids.sort();
    assert_eq!(
        ids,
        [b"msg-1".to_vec(), b"msg-2".to_vec(), b"msg-3".to_vec()],
        "all three submits succeed with their message ids"
    );
    drop(handle);
    Ok(())
}

/// Pins that an abandoned submit (its future dropped before the session
/// writes it) is never sent: the session skips it and writes the next one.
#[tokio::test(start_paused = true)]
async fn abandoned_submit_is_never_sent() -> Result<(), Box<dyn Error>> {
    let (handle, mut server, _cancel) = spawn_hand_session(hand_config());
    let _bind = server.accept_bind().await?;
    wait_bound_event(
        &mut handle
            .events()
            .ok_or_else(|| crate::error::SessionError::Stopped)?,
    )
    .await?;
    let first_handle = handle.clone();
    let _first = tokio::spawn(async move { first_handle.submit(submit_sm()).await });
    // The server reads the first submit BEFORE the test goes on: a spawned
    // task starts later than a future the test polls itself.
    let first_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        first_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the first PDU is the first submit"
    );
    // The second submit is abandoned: its future is dropped before the
    // session writes it, so the 100 ms timeout elapses.
    let abandoned = timeout(
        Duration::from_millis(100),
        handle.submit(submit_sm_to(b"222")),
    )
    .await;
    assert!(abandoned.is_err(), "the abandoned submit is never written");
    // The third submit is written after the first is answered.
    let third_handle = handle.clone();
    let third = tokio::spawn(async move { third_handle.submit(submit_sm_to(b"333")).await });
    server
        .answer(
            &first_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-1"),
                Vec::new(),
            )),
        )
        .await?;
    let third_submit = timeout(TEST_TIMEOUT, server.read()).await??;
    assert_eq!(
        third_submit.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "the next PDU is the third submit"
    );
    let Pdu::SubmitSm(third_body) = &third_submit.pdu else {
        panic!("the PDU is a submit_sm: {third_submit:?}");
    };
    assert_eq!(
        third_body.fields.destination_addr,
        Bytes::from_static(b"333"),
        "the next submit carries destination b\"333\""
    );
    server
        .answer(
            &third_submit,
            KnownStatus::EsmeRok,
            Pdu::SubmitSmResp(MessageResponse::new(
                Bytes::from_static(b"msg-3"),
                Vec::new(),
            )),
        )
        .await?;
    let third_result = timeout(TEST_TIMEOUT, third).await?.unwrap();
    assert_eq!(
        third_result.unwrap().message_id,
        b"msg-3".to_vec(),
        "the third submit succeeds with message_id msg-3"
    );
    // The abandoned submit was never written: nothing else arrives.
    let blocked = timeout(Duration::from_secs(1), server.read()).await;
    assert!(
        blocked.is_err(),
        "the abandoned submit is never sent: {blocked:?}"
    );
    drop(handle);
    Ok(())
}

/// Scenario 5: a submit response timeout -> `Ambiguous`.
#[tokio::test(start_paused = true)]
async fn scenario_5_submit_timeout_is_ambiguous() -> Result<(), Box<dyn Error>> {
    let mut config = fast_config();
    config.timers.response_timeout = Duration::from_secs(3);
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                // The fake's delay outlasts the 3 s response timeout but
                // stays under the 10 s `TEST_TIMEOUT`: the submit resolves
                // `Ambiguous` at 3 s, the response lands at 5 s, the script
                // ends at the `DropConnection` and `done()` resolves.
                delay: Duration::from_secs(5),
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    let result = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(result, Err(crate::error::SubmitError::Ambiguous(_))),
        "the submit is ambiguous: {result:?}"
    );
    // The fake answers the submit after 5 s (paused time): the response
    // lands in the duplex buffer, the script ends and the fake finishes.
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 2,
        "the fake recorded the bind and the submit: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Scenario 6: a connection drop with 2 in-flight (window 2) -> both
/// `Ambiguous`.
#[tokio::test(start_paused = true)]
async fn scenario_6_drop_with_two_inflight() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let mut config = fast_config();
    config.window = 2;
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                // The fake's delay outlasts the 3 s response timeout but
                // stays under the 10 s `TEST_TIMEOUT`: both submits resolve
                // `Ambiguous` at 3 s, the response lands at 5 s, the script
                // ends at the `DropConnection` and `done()` resolves.
                delay: Duration::from_secs(5),
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    let first = handle.submit(submit_sm());
    let second = handle.submit(submit_sm());
    let first_result = timeout(TEST_TIMEOUT, first).await?;
    let second_result = timeout(TEST_TIMEOUT, second).await?;
    assert!(
        matches!(first_result, Err(crate::error::SubmitError::Ambiguous(_))),
        "the first submit is ambiguous: {first_result:?}"
    );
    assert!(
        matches!(second_result, Err(crate::error::SubmitError::Ambiguous(_))),
        "the second submit is ambiguous: {second_result:?}"
    );
    // The fake answers the first submit after 5 s (paused time): the
    // response lands in the duplex buffer, the script ends and the fake
    // finishes. Both submits are in flight when the connection drops, so
    // both resolve to `Ambiguous`.
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 3,
        "the fake recorded the bind and both submits: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Scenario 7: `ESME_RTHROTTLED` -> `Throttled`, and the next submit is
/// written only after `throttle_pause`.
#[tokio::test(start_paused = true)]
async fn scenario_7_throttle_pauses_next_submit() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let mut config = fast_config();
    config.timers.throttle_pause = Duration::from_millis(500);
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRthrottled,
                message_id: Bytes::new(),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-2"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    let first = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(first, Err(crate::error::SubmitError::Throttled)),
        "the first submit is throttled: {first:?}"
    );
    let before = Instant::now();
    let second = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(second.is_ok(), "the second submit succeeds: {second:?}");
    let elapsed = Instant::now()
        .checked_duration_since(before)
        .unwrap_or_default();
    assert!(
        elapsed >= Duration::from_millis(500),
        "at least 500 ms of tokio time pass between the results: {elapsed:?}"
    );
    // The fake answers both submits (the first `ESME_RTHROTTLED`, the second
    // `ESME_ROK`): the script ends and the fake finishes.
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 3,
        "the fake recorded the bind and both submits: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// The expiry of the response deadline frees the window: the next submit
/// is written and succeeds (plan §R4.8).
#[tokio::test(start_paused = true)]
async fn timed_out_submit_frees_the_window() -> Result<(), Box<dyn Error>> {
    let mut config = fast_config();
    config.window = 1;
    config.timers.response_timeout = Duration::from_secs(3);
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                // The fake's delay outlasts the 3 s response timeout but
                // stays under the 10 s `TEST_TIMEOUT`: the first submit
                // resolves `Ambiguous` at 3 s, the response lands at 5 s,
                // the script ends at the `DropConnection` and `done()`
                // resolves.
                delay: Duration::from_secs(5),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-2"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    let first = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(first, Err(crate::error::SubmitError::Ambiguous(_))),
        "the first submit is ambiguous: {first:?}"
    );
    let second = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(&second, Ok(ok) if ok.message_id == b"msg-2".to_vec()),
        "the second submit succeeds with message_id msg-2: {second:?}"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// The throttle pause does not block the read/dispatch loop: an injected
/// `deliver_sm` arrives and is acked while the pause runs, and the second
/// submit is written only after the pause expires (plan §R4.8).
#[tokio::test(start_paused = true)]
async fn throttle_does_not_stop_reading() -> Result<(), Box<dyn Error>> {
    let mut config = fast_config();
    config.timers.throttle_pause = Duration::from_millis(500);
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRthrottled,
                message_id: Bytes::new(),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-2"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    // The events receiver is taken ONCE: `events()` gives `None` the second
    // time, so `bind_and_wait` is not called.
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    wait_bound_event(&mut events).await?;
    let first = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(first, Err(crate::error::SubmitError::Throttled)),
        "the first submit is throttled: {first:?}"
    );
    let first_at = Instant::now();
    let event = timeout(TEST_TIMEOUT, events.recv())
        .await?
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let SessionEvent::Deliver { ack, .. } = event else {
        panic!("the event is a Deliver: {event:?}");
    };
    let deliver_at = Instant::now();
    let since_first = deliver_at
        .checked_duration_since(first_at)
        .unwrap_or_default();
    assert!(
        since_first < Duration::from_millis(500),
        "the deliver arrives during the pause: {since_first:?}"
    );
    ack.ok();
    let second = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(&second, Ok(ok) if ok.message_id == b"msg-2".to_vec()),
        "the second submit succeeds with message_id msg-2: {second:?}"
    );
    let since_first = Instant::now()
        .checked_duration_since(first_at)
        .unwrap_or_default();
    assert!(
        since_first >= Duration::from_millis(500),
        "the second submit is written only after the pause: {since_first:?}"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// Scenario 8: an injected `deliver_sm` -> event; `ack.ok()` ->
/// `deliver_sm_resp` status 0; a dropped `Acker` -> status 0x64.
#[tokio::test(start_paused = true)]
async fn scenario_8_deliver_ack() -> Result<(), Box<dyn Error>> {
    init_tracing();
    // The happy half: an injected `deliver_sm` -> event; `ack.ok()` ->
    // `deliver_sm_resp` status 0.
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The session emits `Bound` before the injected `deliver_sm` arrives:
    // skip the `Bound` events until the `Deliver` event.
    let event = loop {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if matches!(event, SessionEvent::Deliver { .. }) {
            break event;
        }
    };
    let SessionEvent::Deliver { command, ack } = event else {
        panic!("the event is a Deliver: {event:?}");
    };
    assert_eq!(
        command.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the event carries a deliver_sm"
    );
    ack.ok();
    // The session writes the `deliver_sm_resp` through the writer task; the
    // fake's drain records it (the response lands in the duplex buffer the
    // fake reads). Wait for the record, then decode it.
    wait_received(&fake, 2).await?;
    let received = fake.received();
    let resp = decode_frame(&received[1].raw)?;
    assert_eq!(
        resp.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the response carries the deliver_sm command id"
    );
    assert_eq!(
        resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "ack.ok() sends ESME_ROK"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    // The failure half: a dropped `Acker` sends `ESME_RX_T_APPN` (0x64):
    // the MC retries.
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRxTAppn,
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The session emits `Bound` before the injected `deliver_sm` arrives:
    // skip the `Bound` events until the `Deliver` event.
    let event = loop {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if matches!(event, SessionEvent::Deliver { .. }) {
            break event;
        }
    };
    let SessionEvent::Deliver { ack, .. } = event else {
        panic!("the event is a Deliver: {event:?}");
    };
    drop(ack);
    // The session writes the `deliver_sm_resp` with `ESME_RX_T_APPN`
    // (0x64) through the writer task; the fake's drain records it. Wait
    // for the record, then decode it.
    wait_received(&fake, 2).await?;
    let received = fake.received();
    let resp = decode_frame(&received[1].raw)?;
    assert_eq!(
        resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRxTAppn),
        "a dropped Acker sends ESME_RX_T_APPN"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// A frame with an invalid `command_length` gets a `generic_nack` with
/// sequence number 0 and `ESME_RINVCMDLEN`, then the connection closes
/// (§R4.5): after the bind and instead of the `bind_resp`.
#[tokio::test(start_paused = true)]
async fn invalid_length_is_nacked_before_the_close() -> Result<(), Box<dyn Error>> {
    init_tracing();
    for bound in [true, false] {
        let (client, server) = duplex(64 * 1024);
        let connector: Arc<dyn Connector> = Arc::new(CountingConnector::new(vec![client]));
        let handle = Session::spawn_with_jitter(
            fast_config(),
            &connector,
            Arc::new(MaxJitter),
            CancellationToken::new(),
        );
        let mut mc = Framed::new(server, SmppFrameCodec::new(66_560_u32));
        let bind = timeout(TEST_TIMEOUT, mc.next())
            .await?
            .ok_or("the session sends its bind")??;
        if bound {
            mc.send(Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::BindTransceiver),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    bind.header.sequence_number,
                ),
                Pdu::BindTransceiverResp(BindResponse::new(Bytes::from_static(b"mc"), Vec::new())),
            ))
            .await?;
        }
        mc.get_mut().write_all(&lying_frame()).await?;
        let nack = timeout(TEST_TIMEOUT, mc.next())
            .await?
            .ok_or("a generic_nack comes before the close")??;
        assert_eq!(nack.pdu, Pdu::GenericNack, "bound: {bound}");
        assert_eq!(
            nack.header.command_id,
            CommandId::Known(KnownCommand::GenericNack),
            "bound: {bound}"
        );
        assert_eq!(
            nack.header.command_status,
            CommandStatus::Known(KnownStatus::EsmeRinvCmdLen),
            "bound: {bound}"
        );
        assert_eq!(nack.header.sequence_number, 0_u32, "bound: {bound}");
        let end = timeout(TEST_TIMEOUT, mc.next()).await?;
        assert!(end.is_none(), "the session closes: {end:?}");
        drop(handle);
    }
    Ok(())
}

/// Pins that a cancel landing while the `generic_nack` write of an
/// invalid-length frame is blocked is acted on after the bounded write:
/// the session reports `Disconnected{InvalidCommandLength}`, then stops
/// (`Disconnected{Stopped}`) and reconnects no more, so no second bind is
/// written on a session that is already cancelled (reviewer reports 2/3).
#[tokio::test(start_paused = true)]
async fn cancel_during_the_nack_write_stops_without_reconnecting() -> Result<(), Box<dyn Error>> {
    init_tracing();
    // A 1-octet duplex buffer: the 16-octet nack write blocks until the
    // `NACK_WRITE_TIMEOUT` (5 s, paused) expires, so the cancel lands
    // inside the nack write window.
    let (client, server) = duplex(1);
    let counting = Arc::new(CountingConnector::new(vec![client]));
    let boxed: Arc<CountingConnector> = Arc::clone(&counting);
    let connector: Arc<dyn Connector> = boxed;
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(
        fast_config(),
        &connector,
        Arc::new(MaxJitter),
        cancel.clone(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server = HandServer { stream: server };
    // The session binds; the test drains the bind so the session proceeds
    // to the bind response wait.
    let bind = server.read().await?;
    let Pdu::BindTransceiver(bind_request) = &bind.pdu else {
        panic!("the PDU is a bind_transceiver: {bind:?}");
    };
    assert_eq!(
        bind_request.interface_version, 0x50_u8,
        "the bind carries 0x50"
    );
    // The lying frame: the session decodes it and starts the nack write,
    // which blocks in the 1-octet buffer.
    server.stream.write_all(&lying_frame()).await?;
    // Wait until the session has started the nack write: its first
    // octet lands in the server buffer. Reading it lets the write go on
    // (and block again on the next octet), so the session is still in
    // the nack write when the cancel lands.
    let mut probe = [0_u8; 1];
    let read = timeout(TEST_TIMEOUT, server.stream.read(&mut probe)).await??;
    assert!(read > 0, "the session starts its nack write");
    // The cancel lands while the nack write is in flight.
    cancel.cancel();
    // The nack write ends at the 5 s bound (paused time advances while
    // every task is parked); the session then stops without reconnecting.
    let mut saw_invalid_length = false;
    let stopped = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break false;
            };
            match event {
                SessionEvent::Disconnected {
                    reason: crate::types::DisconnectReason::InvalidCommandLength,
                } => saw_invalid_length = true,
                SessionEvent::Disconnected {
                    reason: crate::types::DisconnectReason::Stopped,
                } => break true,
                SessionEvent::Disconnected { .. }
                | SessionEvent::Bound { .. }
                | SessionEvent::Deliver { .. } => {}
            }
        }
    })
    .await?;
    assert!(stopped, "the session stops");
    assert!(
        saw_invalid_length,
        "the invalid length is reported before the stop"
    );
    assert_eq!(
        counting.connects.load(Ordering::Relaxed),
        1_usize,
        "no second connect: the cancelled session does not rebind"
    );
    drop(handle);
    Ok(())
}

/// Builds a `deliver_sm` request whose body cannot be decoded: `sm_length`
/// says 5, only 2 octets follow.
#[must_use]
fn malformed_deliver_command() -> Command {
    let mut body = BytesMut::new();
    body.put_slice(b"\0\x01\x0156982337484\0\x01\x0100000000000\0");
    body.put_slice(&[0_u8; 9]);
    body.put_slice(b"\x05He");
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            9_u32,
        ),
        Pdu::Unknown {
            command_id: KnownCommand::DeliverSm.raw(),
            body: body.freeze(),
        },
    )
}

/// A `deliver_sm` with a broken body does not close the connection (§R4.13):
/// it is an event with its raw body, `ack.ok()` answers it, and the next
/// `deliver_sm` arrives on the SAME connection.
#[tokio::test(start_paused = true)]
async fn malformed_deliver_is_an_event_and_keeps_the_connection() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let malformed = malformed_deliver_command();
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(malformed.clone()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    wait_bound_event(&mut events).await?;
    let mut delivered = Vec::new();
    while delivered.len() < 2 {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        let SessionEvent::Deliver { command, ack } = event else {
            panic!("only deliveries may follow the bind: {event:?}");
        };
        ack.ok();
        delivered.push(command.pdu);
    }
    assert_eq!(
        delivered,
        vec![malformed.pdu, deliver_sm_command().pdu],
        "the raw body first, then the good message"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// Scenario 9: an unknown command 0x99 from the MC -> `generic_nack` 0x3
/// with the same seq.
#[tokio::test(start_paused = true)]
async fn scenario_9_unknown_command_nack() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::SendGenericNack(Command::new(
                Header::new(
                    0_u32,
                    CommandId::Other(0x0000_0099_u32),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    7_u32,
                ),
                Pdu::Unknown {
                    command_id: 0x0000_0099_u32,
                    body: Bytes::new(),
                },
            )),
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    // The session's nack reply lands in the buffer after the script ends
    // (the `DropConnection` closes the connection before the reply is
    // written); the drain records it. Wait for the session to reconnect
    // and rebind (the rebind is the last record), then find the nack
    // among the records.
    wait_received(&fake, 3).await?;
    timeout(TEST_TIMEOUT, fake.serve()).await??;
    let received = fake.received();
    assert!(
        received.len() >= 3,
        "the fake recorded the bind, the nack and the rebind: {received:?}"
    );
    let nack = received
        .iter()
        .find(|pdu| {
            pdu.command.as_ref().is_some_and(|command| {
                command.header.command_id == CommandId::Known(KnownCommand::GenericNack)
            })
        })
        .ok_or("the fake recorded the nack")?;
    let nack = decode_frame(&nack.raw)?;
    assert_eq!(
        nack.header.command_id,
        CommandId::Known(KnownCommand::GenericNack),
        "the reply is a generic_nack"
    );
    assert_eq!(
        nack.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRinvCmdId),
        "the nack carries ESME_RINVCMDID"
    );
    assert_eq!(
        nack.header.sequence_number, 7_u32,
        "the nack echoes the sequence number"
    );
    drop(handle);
    Ok(())
}

/// Scenario 10: MC unbind -> `unbind_resp`, then reconnect.
#[tokio::test(start_paused = true)]
async fn scenario_10_mc_unbind_reconnects() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::SendUnbind,
            ScriptStep::ExpectUnbind,
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    bind_and_wait(&handle).await?;
    // The fake writes an `unbind` (sequence 1): the session answers with an
    // `unbind_resp` (echoing sequence 1) and closes the connection. The
    // session's `unbind_resp` lands in the duplex buffer the fake reads
    // (the fake's drain records it); wait for the record, then decode it.
    wait_received(&fake, 2).await?;
    let received = fake.received();
    let unbind_resp = decode_frame(&received[1].raw)?;
    assert_eq!(
        unbind_resp.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "the reply is an unbind_resp"
    );
    // The session reconnects and rebinds: the fake records the rebind.
    wait_received(&fake, 3).await?;
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 3,
        "the fake recorded the unbind and the rebind: {received:?}"
    );
    // Record order: bind, unbind_resp, rebind — the last record is the
    // rebind.
    let rebind = decode_frame(&received[received.len() - 1].raw)?;
    assert_eq!(
        rebind.header.command_id,
        CommandId::Known(KnownCommand::BindTransceiver),
        "the session rebinds"
    );
    drop(handle);
    Ok(())
}

/// Scenario 11: cancel -> unbind sent, then close.
#[tokio::test(start_paused = true)]
async fn scenario_11_cancel_unbinds() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake, _stream, cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectUnbind,
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    bind_and_wait(&handle).await?;
    // The graceful stop: the stop watcher sends the final `unbind` through
    // the writer channel; the fake records it and answers `unbind_resp`.
    // Record 0 is the bind; record 1 is the unbind.
    cancel.cancel();
    wait_received(&fake, 2).await?;
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 2,
        "the fake recorded the unbind: {received:?}"
    );
    let unbind = decode_frame(&received[1].raw)?;
    assert_eq!(
        unbind.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "the cancel sends an unbind: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that the graceful stop waits for the in-flight submit's answer:
/// the submit resolves `Ok` with `b"msg-1"` and the recorded PDUs are
/// `bind_transceiver`, `submit_sm`, `unbind` in this order.
#[tokio::test(start_paused = true)]
async fn stop_waits_for_the_answer_of_a_submit() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let mut config = fast_config();
    config.timers.shutdown_grace = Duration::from_secs(5);
    let (handle, fake, _stream, cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                delay: Duration::from_secs(2),
            },
            ScriptStep::ExpectUnbind,
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    // The submit is in flight when the cancel fires: the stop waits for
    // its answer (the fake answers after 2 s, within the 5 s shutdown
    // grace), so the submit resolves `Ok` with `b"msg-1"`. The submit is
    // spawned so the session sends it while the test waits for the records.
    let submit_handle = handle.clone();
    let submit = tokio::spawn(async move { submit_handle.submit(submit_sm()).await });
    wait_received(&fake, 2).await?;
    cancel.cancel();
    let result = timeout(TEST_TIMEOUT, submit).await?;
    let Ok(Ok(crate::SubmitOk {
        message_id,
        status: _,
    })) = result
    else {
        panic!("the submit resolves Ok: {result:?}");
    };
    assert_eq!(
        message_id,
        b"msg-1".to_vec(),
        "the submit resolves with the fake's message id: {message_id:?}"
    );
    wait_received(&fake, 3).await?;
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert_eq!(
        received.len(),
        3,
        "the fake recorded exactly 3 PDUs: {received:?}"
    );
    let bind = decode_frame(&received[0].raw)?;
    assert_eq!(
        bind.header.command_id,
        CommandId::Known(KnownCommand::BindTransceiver),
        "record 0 is the bind: {received:?}"
    );
    let submit_pdu = decode_frame(&received[1].raw)?;
    assert_eq!(
        submit_pdu.header.command_id,
        CommandId::Known(KnownCommand::SubmitSm),
        "record 1 is the submit: {received:?}"
    );
    let unbind = decode_frame(&received[2].raw)?;
    assert_eq!(
        unbind.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "record 2 is the unbind: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that the graceful stop gives up after `shutdown_grace`: the
/// in-flight submit resolves `Ambiguous` at exactly 3 s (the fake answers
/// it at 30 s, far past the grace).
#[tokio::test(start_paused = true)]
async fn stop_gives_up_after_the_grace() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let mut config = fast_config();
    config.timers.shutdown_grace = Duration::from_secs(3);
    config.timers.response_timeout = Duration::from_secs(60);
    let (handle, fake, _stream, cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                delay: Duration::from_secs(30),
            },
            ScriptStep::ExpectUnbind,
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    // The submit is spawned so the session sends it while the test waits
    // for the record; the stop then gives up after the 3 s grace (the fake
    // answers at 30 s, far past it).
    let submit_handle = handle.clone();
    let submit = tokio::spawn(async move { submit_handle.submit(submit_sm()).await });
    wait_received(&fake, 2).await?;
    let before = Instant::now();
    cancel.cancel();
    let result = timeout(TEST_TIMEOUT, submit).await?;
    let elapsed = Instant::now().checked_duration_since(before);
    assert!(
        matches!(result, Ok(Err(crate::error::SubmitError::Ambiguous(_)))),
        "the submit is ambiguous after the grace: {result:?}"
    );
    assert_eq!(
        elapsed,
        Some(Duration::from_secs(3)),
        "the submit is ambiguous after exactly the 3 s grace: {elapsed:?}"
    );
    // The fake answers the submit at 30 s and then walks the `ExpectUnbind`
    // and `DropConnection` steps: the script completes past the grace.
    let done = timeout(Duration::from_secs(40), fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// Scenario 12: `command_length` 0x00100011 from the MC -> connection
/// closed, `Disconnected{reason: InvalidCommandLength}`.
#[tokio::test(start_paused = true)]
async fn scenario_12_invalid_command_length() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake, stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectRawFrame,
        ],
        fast_config(),
    );
    // The session binds through the script, then the MC writes a frame
    // whose `command_length` lies (0x00100011, S5 section 5.2.11).
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    wait_bound_event(&mut events).await?;
    write_frame(&stream, &lying_frame()).await?;
    // The script ends with the lying frame: the fake records it and
    // finishes with the `InvalidCommandLength` decode error.
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(
        matches!(
            done,
            Err(FakeSmscError::Decode(
                dsgw_smpp_codec::DecodeError::InvalidCommandLength(0x0010_0011_u32, _)
            ))
        ),
        "the fake ends with the lying-frame decode error: {done:?}"
    );
    let received = fake.received();
    assert!(
        received.len() >= 2,
        "the fake recorded the bind and the lying frame: {received:?}"
    );
    let lying = &received[1];
    assert!(
        lying.command.is_none(),
        "the lying frame is recorded undecodable: {lying:?}"
    );
    let head = lying
        .raw
        .get(..4)
        .ok_or("the lying frame carries its header")?;
    assert_eq!(
        u32::from_be_bytes(head.try_into().unwrap_or([0_u8; 4])),
        0x0010_0011_u32,
        "the lying frame is recorded with its declared length: {lying:?}"
    );
    assert!(
        lying.raw.len() >= 16,
        "the lying frame carries the 16-octet header: {lying:?}"
    );
    // The session emits `Bound` before the lying frame arrives: skip the
    // `Bound` events until the `Disconnected{InvalidCommandLength}` event.
    let event = loop {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if matches!(
            event,
            SessionEvent::Disconnected {
                reason: crate::types::DisconnectReason::InvalidCommandLength,
            }
        ) {
            break event;
        }
    };
    let SessionEvent::Disconnected {
        reason: crate::types::DisconnectReason::InvalidCommandLength,
    } = event
    else {
        panic!("the event is Disconnected{{InvalidCommandLength}}: {event:?}");
    };
    drop(handle);
    Ok(())
}

/// Probe: watch send visibility under paused time.
#[tokio::test(start_paused = true)]
async fn probe_watch_visibility() -> Result<(), Box<dyn Error>> {
    let (tx, _rx0) = tokio::sync::watch::channel(SessionState::Disconnected);
    let rx = tx.subscribe();
    tx.send(SessionState::Bound {
        tlvs_allowed: false,
        version: 0x50,
    })
    .unwrap();
    let current = *rx.borrow();
    assert!(matches!(current, SessionState::Bound { .. }));
    Ok(())
}

/// Pins that dropping a clone of an [`Acker`] sends nothing: the response
/// goes out only through the original (`ok()` -> exactly one `ESME_ROK`),
/// and dropping the original afterwards sends nothing more.
#[tokio::test(start_paused = true)]
async fn acker_dropped_clone_sends_nothing() -> Result<(), Box<dyn Error>> {
    let (writer_tx, mut writer_rx) = mpsc::channel::<Outbound>(4);
    let acker = crate::types::Acker::new(writer_tx, &deliver_sm_command(), false, 7);
    let clone = acker.clone();
    drop(clone);
    assert!(
        writer_rx.try_recv().is_err(),
        "the dropped clone sends nothing"
    );
    acker.ok();
    let outbound = writer_rx.try_recv()?;
    let Pdu::DeliverSmResp(response) = outbound.command.pdu else {
        panic!("the response is a deliver_sm_resp: {:?}", outbound.command);
    };
    assert!(
        response.tlvs.is_empty(),
        "the response carries no TLV: {response:?}"
    );
    assert_eq!(
        outbound.command.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "ok() sends exactly one ESME_ROK"
    );
    drop(acker);
    assert!(
        writer_rx.try_recv().is_err(),
        "the drop of the original sends nothing more"
    );
    Ok(())
}

/// Pins that the first answer wins: `ok()` on one clone and `temp_error()`
/// on the other produce exactly one response, the `ESME_ROK`.
#[tokio::test(start_paused = true)]
async fn acker_first_answer_wins() -> Result<(), Box<dyn Error>> {
    let (writer_tx, mut writer_rx) = mpsc::channel::<Outbound>(4);
    let acker = crate::types::Acker::new(writer_tx, &deliver_sm_command(), false, 7);
    let clone = acker.clone();
    acker.ok();
    clone.temp_error();
    let outbound = writer_rx.try_recv()?;
    assert_eq!(
        outbound.command.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the first answer (ESME_ROK) wins"
    );
    assert!(
        writer_rx.try_recv().is_err(),
        "the second answer sends nothing"
    );
    drop(acker);
    drop(clone);
    assert!(
        writer_rx.try_recv().is_err(),
        "the drops send nothing after an answer"
    );
    Ok(())
}

/// Pins that dropping both clones without an answer sends exactly one
/// `ESME_RX_T_APPN` (0x64): only the drop of the LAST clone answers.
#[tokio::test(start_paused = true)]
async fn acker_last_drop_answers_appn() -> Result<(), Box<dyn Error>> {
    let (writer_tx, mut writer_rx) = mpsc::channel::<Outbound>(4);
    let acker = crate::types::Acker::new(writer_tx, &deliver_sm_command(), false, 7);
    let clone = acker.clone();
    drop(clone);
    drop(acker);
    let outbound = writer_rx.try_recv()?;
    assert_eq!(
        outbound.command.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRxTAppn),
        "the last drop answers ESME_RX_T_APPN"
    );
    assert_eq!(
        outbound.connection, 7_u64,
        "the response carries the connection number"
    );
    assert!(
        writer_rx.try_recv().is_err(),
        "exactly one response is sent"
    );
    Ok(())
}

/// Pins that the `Bound` event carries the connection number: the first
/// connection reports `connection` 1, the reconnect after `DropConnection`
/// reports `connection` 2.
#[tokio::test(start_paused = true)]
async fn bound_event_counts_connections() -> Result<(), Box<dyn Error>> {
    let (handle, _fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut connections = Vec::new();
    while connections.len() < 2 {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if let SessionEvent::Bound { connection, .. } = event {
            connections.push(connection);
        }
    }
    assert_eq!(
        connections,
        vec![1_u64, 2_u64],
        "the Bound events carry the connection numbers 1 and 2"
    );
    drop(handle);
    Ok(())
}

/// Pins that one connection carries everything: the bind, the injected
/// `deliver_sm` and its `deliver_sm_resp`, and the unbind all travel on
/// the bound connection, and the connector is called exactly once.
#[tokio::test(start_paused = true)]
async fn one_connection_carries_everything() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let fake = FakeSmsc::spawn(
        server,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::ExpectUnbind,
        ],
    );
    let counting = Arc::new(CountingConnector::new(vec![client]));
    let boxed: Arc<CountingConnector> = Arc::clone(&counting);
    let connector: Arc<dyn Connector> = boxed;
    let cancel = CancellationToken::new();
    let handle = Session::spawn_with_jitter(
        fast_config(),
        &connector,
        Arc::new(MaxJitter),
        cancel.clone(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The session emits `Bound` before the injected `deliver_sm` arrives:
    // skip the `Bound` events until the `Deliver` event.
    let event = timeout(TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Deliver { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Deliver { ack, .. } = event else {
        panic!("the event is a Deliver: {event:?}");
    };
    ack.ok();
    // Wait until the fake recorded the bind and the deliver_sm_resp (the
    // fake records the client's PDUs: the injected deliver_sm is a write).
    wait_received(&fake, 2).await?;
    cancel.cancel();
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    assert_eq!(
        counting.connects.load(Ordering::Relaxed),
        1_usize,
        "the connector is called exactly once"
    );
    let received = fake.received();
    assert_eq!(
        received.len(),
        3_usize,
        "the fake recorded exactly 3 PDUs: {received:?}"
    );
    let bind = decode_frame(&received[0].raw)?;
    assert_eq!(
        bind.header.command_id,
        CommandId::Known(KnownCommand::BindTransceiver),
        "the first PDU is the bind"
    );
    let deliver_resp = decode_frame(&received[1].raw)?;
    assert_eq!(
        deliver_resp.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the second PDU is the deliver_sm_resp"
    );
    assert_eq!(
        deliver_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the deliver_sm_resp carries ESME_ROK"
    );
    let unbind = decode_frame(&received[2].raw)?;
    assert_eq!(
        unbind.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "the third PDU is the unbind"
    );
    drop(handle);
    Ok(())
}

/// Pins that a `submit` before the first bind is refused at once
/// (`Err(SubmitError::NotBound)`) and that the request is never written:
/// after `fake.done()` no recorded PDU is a `submit_sm`.
#[tokio::test(start_paused = true)]
async fn submit_while_unbound_is_never_sent() -> Result<(), Box<dyn Error>> {
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectEnquireLink,
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    // The submit runs before any other await: the session is still
    // unbound, so the request is refused at once.
    let result = handle.submit(submit_sm()).await;
    assert!(
        matches!(result, Err(crate::error::SubmitError::NotBound)),
        "the unbound submit is refused: {result:?}"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        !received.iter().any(|pdu| {
            pdu.command.as_ref().is_some_and(|command| {
                command.header.command_id == CommandId::Known(KnownCommand::SubmitSm)
            })
        }),
        "no recorded PDU is a submit_sm: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that a `submit` during the reconnect backoff is refused at once
/// (`Err(SubmitError::NotBound)`) without any tokio time passing.
#[tokio::test(start_paused = true)]
async fn submit_during_backoff_is_refused_at_once() -> Result<(), Box<dyn Error>> {
    let (handle, _fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The first `Disconnected` event: the session is now in the reconnect
    // backoff.
    let event = loop {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if matches!(event, SessionEvent::Disconnected { .. }) {
            break event;
        }
    };
    let SessionEvent::Disconnected {
        reason: crate::types::DisconnectReason::Closed,
    } = event
    else {
        panic!("the event is Disconnected{{Closed}}: {event:?}");
    };
    // The submit is refused at once: no tokio time passes.
    let before = Instant::now();
    let result = handle.submit(submit_sm()).await;
    let elapsed = Instant::now().checked_duration_since(before);
    assert!(
        matches!(result, Err(crate::error::SubmitError::NotBound)),
        "the backoff submit is refused: {result:?}"
    );
    assert_eq!(
        elapsed,
        Some(Duration::ZERO),
        "the refusal passes no tokio time: {elapsed:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that the answer of an old connection is dropped: the
/// `deliver_sm_resp` of the first connection never reaches the fake after
/// the reconnect, so no recorded PDU is a `Pdu::DeliverSmResp(_)`.
#[tokio::test(start_paused = true)]
async fn answer_of_an_old_connection_is_dropped() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(deliver_sm_command()),
            ScriptStep::DropConnection,
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectEnquireLink,
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // Wait until the second `Bound` event has arrived (the first
    // connection bound, injected the deliver, dropped; the session
    // reconnected and bound again).
    let mut bound = 0_usize;
    while bound < 2 {
        let event = timeout(TEST_TIMEOUT, events.recv())
            .await?
            .ok_or_else(|| crate::error::SessionError::Stopped)?;
        if matches!(event, SessionEvent::Bound { .. }) {
            bound = bound.saturating_add(1);
        }
    }
    // The `Acker` of the first connection is still alive: its answer is
    // queued with connection 1 and dropped by the second connection.
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        !received.iter().any(|pdu| {
            matches!(
                &pdu.command,
                Some(command) if matches!(command.pdu, Pdu::DeliverSmResp(_))
            )
        }),
        "no recorded PDU is a deliver_sm_resp: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Builds an `enquire_link_resp` command echoing `request`'s sequence
/// number.
#[must_use]
fn enquire_link_resp(request: &Command) -> Command {
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::EnquireLink),
            CommandStatus::Known(KnownStatus::EsmeRok),
            request.header.sequence_number,
        ),
        Pdu::EnquireLinkResp,
    )
}

/// Waits for the next `Bound` event on `events` and returns it together
/// with the paused instant at which it was observed (the `enquire_link`
/// tests measure their deadlines from it).
///
/// # Errors
///
/// Propagates the `watch` receive errors.
async fn wait_bound_at(
    events: &mut mpsc::Receiver<SessionEvent>,
) -> Result<(Instant, SessionEvent), Box<dyn Error>> {
    let event = timeout(ENQUIRE_TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection: _,
    } = event
    else {
        panic!("the event is Bound: {event:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    Ok((Instant::now(), event))
}

/// Pins the dead-connection detection (plan §R4.8): a peer that accepts
/// the bind and reads the `enquire_link` (exactly 30 s after `Bound`) but
/// never answers stays silent; the session drops the connection exactly
/// `enquire_link_interval` + `response_timeout` (90 s) after `Bound` with
/// `Disconnected { reason: Closed }` and reconnects (the second `Bound`
/// event follows).
#[tokio::test(start_paused = true)]
async fn missing_enquire_link_resp_reconnects() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client1, server1) = duplex(0x1_0000_usize);
    let (client2, server2) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client1, client2]));
    let connector: Arc<dyn Connector> = counting;
    let cancel = CancellationToken::new();
    let mut config = config();
    config.timers.enquire_link_interval = Duration::from_secs(30);
    config.timers.response_timeout = Duration::from_secs(60);
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel);
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    // The first server accepts the bind and reads the enquire_link: the
    // connection is alive and the peer is silent.
    let mut server1 = HandServer { stream: server1 };
    let first = server1.accept_bind().await?;
    let Pdu::BindTransceiver(first_bind) = &first.pdu else {
        panic!("the first PDU is a bind_transceiver: {first:?}");
    };
    assert_eq!(
        first_bind.interface_version, 0x50_u8,
        "the first bind carries 0x50"
    );
    let (bound_at, _bound) = wait_bound_at(&mut events).await?;
    // The enquire_link arrives exactly 30 s after the `Bound` event.
    let enquire = server1.read().await?;
    assert_eq!(
        enquire.pdu,
        Pdu::EnquireLink,
        "the second PDU is an enquire_link: {enquire:?}"
    );
    let since_bound = Instant::now()
        .checked_duration_since(bound_at)
        .ok_or("the clock moved forward")?;
    assert_eq!(
        since_bound,
        Duration::from_secs(30),
        "the enquire_link arrives exactly 30 s after the Bound event: {since_bound:?}"
    );
    // The peer stays silent and alive: the session drops the connection
    // exactly 90 s after the `Bound` event (30 s interval + 60 s response
    // timeout).
    let disconnect = timeout(ENQUIRE_TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Disconnected { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Disconnected { reason } = disconnect else {
        panic!("the event is Disconnected: {disconnect:?}");
    };
    assert_eq!(
        reason,
        crate::types::DisconnectReason::Closed,
        "the silent peer is dropped as Closed"
    );
    let since_bound = Instant::now()
        .checked_duration_since(bound_at)
        .ok_or("the clock moved forward")?;
    assert_eq!(
        since_bound,
        Duration::from_secs(90),
        "the drop arrives exactly 90 s after the Bound event: {since_bound:?}"
    );
    // The second server accepts the bind: a second `Bound` event follows.
    let mut server2 = HandServer { stream: server2 };
    let second = server2.accept_bind().await?;
    let Pdu::BindTransceiver(second_bind) = &second.pdu else {
        panic!("the second PDU is a bind_transceiver: {second:?}");
    };
    assert_eq!(
        second_bind.interface_version, 0x50_u8,
        "the second bind carries 0x50"
    );
    let (_second_at, second_bound) = wait_bound_at(&mut events).await?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection,
    } = second_bound
    else {
        panic!("the event is Bound: {second_bound:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    assert_eq!(connection, 2_u64, "the reconnect is connection 2");
    drop(handle);
    Ok(())
}

/// Pins that traffic delays the `enquire_link` (plan §R4.8): a `deliver_sm`
/// at 20 s resets the idle timer, so the next `enquire_link` arrives
/// exactly 50 s after `Bound` (20 s + 30 s), not 30 s.
#[tokio::test(start_paused = true)]
async fn traffic_delays_enquire_link() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client]));
    let connector: Arc<dyn Connector> = counting;
    let cancel = CancellationToken::new();
    let mut config = config();
    config.timers.enquire_link_interval = Duration::from_secs(30);
    config.timers.response_timeout = Duration::from_secs(60);
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel);
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server = HandServer { stream: server };
    let bind = server.accept_bind().await?;
    let Pdu::BindTransceiver(bind_request) = &bind.pdu else {
        panic!("the first PDU is a bind_transceiver: {bind:?}");
    };
    assert_eq!(
        bind_request.interface_version, 0x50_u8,
        "the bind carries 0x50"
    );
    let bound = timeout(ENQUIRE_TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection: _,
    } = bound
    else {
        panic!("the event is Bound: {bound:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    let bound_at = Instant::now();
    // The server waits 20 s: no PDU arrives (the idle timer has not fired
    // yet).
    let silent = timeout(Duration::from_secs(20), server.read()).await;
    assert!(
        silent.is_err(),
        "the server stays silent for 20 s: {silent:?}"
    );
    // The server writes a `deliver_sm`: the session answers it and the
    // idle timer starts again.
    server.write(&deliver_sm_command()).await?;
    let event = timeout(ENQUIRE_TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Deliver { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Deliver { ack, .. } = event else {
        panic!("the event is a Deliver: {event:?}");
    };
    ack.ok();
    // The server reads the `deliver_sm_resp`, then the next PDU is the
    // `enquire_link` exactly 50 s after `Bound` (20 s + 30 s).
    let resp = server.read().await?;
    assert_eq!(
        resp.pdu,
        Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
        "the session answers the deliver_sm: {resp:?}"
    );
    let enquire = server.read().await?;
    assert_eq!(
        enquire.pdu,
        Pdu::EnquireLink,
        "the next PDU is an enquire_link: {enquire:?}"
    );
    let since_bound = Instant::now()
        .checked_duration_since(bound_at)
        .ok_or("the clock moved forward")?;
    assert_eq!(
        since_bound,
        Duration::from_secs(50),
        "the enquire_link arrives exactly 50 s after the Bound event: {since_bound:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that an answered `enquire_link` keeps the connection (plan
/// §R4.8): three `enquire_link_resp` answers arrive exactly 30, 60 and
/// 90 s after `Bound`; exactly 1 connect was counted.
#[tokio::test(start_paused = true)]
async fn answered_enquire_link_keeps_the_connection() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (client, server) = duplex(0x1_0000_usize);
    let counting = Arc::new(CountingConnector::new(vec![client]));
    let boxed: Arc<CountingConnector> = Arc::clone(&counting);
    let connector: Arc<dyn Connector> = boxed;
    let cancel = CancellationToken::new();
    let mut config = config();
    config.timers.enquire_link_interval = Duration::from_secs(30);
    config.timers.response_timeout = Duration::from_secs(60);
    let handle = Session::spawn_with_jitter(config, &connector, Arc::new(MaxJitter), cancel);
    let mut events = handle
        .events()
        .ok_or_else(|| crate::error::SessionError::Stopped)?;
    let mut server = HandServer { stream: server };
    let bind = server.accept_bind().await?;
    let Pdu::BindTransceiver(bind_request) = &bind.pdu else {
        panic!("the first PDU is a bind_transceiver: {bind:?}");
    };
    assert_eq!(
        bind_request.interface_version, 0x50_u8,
        "the bind carries 0x50"
    );
    let bound = timeout(ENQUIRE_TEST_TIMEOUT, async {
        loop {
            let Some(event) = events.recv().await else {
                break None;
            };
            if matches!(event, SessionEvent::Bound { .. }) {
                break Some(event);
            }
        }
    })
    .await?
    .ok_or(crate::error::SessionError::Stopped)?;
    let SessionEvent::Bound {
        version,
        tlvs_allowed: _,
        connection: _,
    } = bound
    else {
        panic!("the event is Bound: {bound:?}");
    };
    assert_eq!(version, 0x50_u8, "the negotiated version is 0x50");
    let bound_at = Instant::now();
    // The server answers three enquire_links in a row: they arrive exactly
    // 30, 60 and 90 s after the `Bound` event.
    let mut answers = Vec::new();
    for expected in [30_u64, 60_u64, 90_u64] {
        let enquire = server.read().await?;
        assert_eq!(
            enquire.pdu,
            Pdu::EnquireLink,
            "the PDU is an enquire_link: {enquire:?}"
        );
        let since_bound = Instant::now()
            .checked_duration_since(bound_at)
            .ok_or("the clock moved forward")?;
        assert_eq!(
            since_bound,
            Duration::from_secs(expected),
            "the enquire_link arrives exactly {expected} s after the Bound event: {since_bound:?}"
        );
        server.write(&enquire_link_resp(&enquire)).await?;
        answers.push(expected);
    }
    assert_eq!(
        answers,
        vec![30_u64, 60_u64, 90_u64],
        "the three enquire_links arrive at 30, 60 and 90 s"
    );
    assert_eq!(
        counting.connects.load(Ordering::Relaxed),
        1_usize,
        "exactly 1 connect was counted"
    );
    drop(handle);
    Ok(())
}

/// Pins that `SessionHandle::closed()` is NOT ready while the session is
/// bound: the 50 ms timeout resolves to `Err`.
#[tokio::test(start_paused = true)]
async fn closed_is_not_ready_while_bound() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake, _stream, cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectUnbind,
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    bind_and_wait(&handle).await?;
    let closed = timeout(Duration::from_millis(50), handle.closed()).await;
    assert!(
        closed.is_err(),
        "closed() is not ready while the session is bound: {closed:?}"
    );
    cancel.cancel();
    drop(handle);
    let _done = fake.done().await;
    Ok(())
}

/// Pins that `SessionHandle::closed()` IS ready after the graceful stop:
/// the fake recorded the `unbind` and the task has ended.
#[tokio::test(start_paused = true)]
async fn closed_is_ready_after_the_graceful_stop() -> Result<(), Box<dyn Error>> {
    init_tracing();
    let (handle, fake, _stream, cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectUnbind,
            ScriptStep::DropConnection,
        ],
        fast_config(),
    );
    bind_and_wait(&handle).await?;
    cancel.cancel();
    wait_received(&fake, 2).await?;
    let closed = timeout(TEST_TIMEOUT, handle.closed()).await;
    assert!(
        closed.is_ok(),
        "closed() is ready after the graceful stop: {closed:?}"
    );
    let received = fake.received();
    let unbind = decode_frame(&received[1].raw)?;
    assert_eq!(
        unbind.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "the fake recorded the unbind: {received:?}"
    );
    drop(handle);
    Ok(())
}

/// Pins that `HostConnector` connects to a loopback listener by name
/// ("localhost") and fails with an `Err` for a name that does not exist.
///
/// Real time: the name lookup is a blocking resolver call, the paused clock
/// cannot drive it.
#[tokio::test]
async fn host_connector_connects_by_name() -> Result<(), Box<dyn Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(io::Error::other)?;
    let address = listener.local_addr().map_err(io::Error::other)?;
    let port = address.port();
    let connector = HostConnector::new("localhost".to_owned(), port, None);
    let connected = timeout(TEST_TIMEOUT, connector.connect()).await?;
    let accepted = timeout(TEST_TIMEOUT, listener.accept()).await?;
    let (_stream, _peer) = accepted?;
    drop(connected);
    let missing = HostConnector::new("no-such-host.invalid".to_owned(), port, None);
    let failed = timeout(TEST_TIMEOUT, missing.connect()).await?;
    assert!(failed.is_err(), "the missing name fails: {failed:?}");
    Ok(())
}

/// Pins the exact gauge value (plan §R7.4: `0..=4`) and the exact state
/// name of every `SessionState`.
#[test]
fn state_gauge_and_name_are_exact() {
    let states = [
        (SessionState::Disconnected, 0, "disconnected"),
        (SessionState::Connecting, 1, "connecting"),
        (SessionState::Binding, 2, "binding"),
        (
            SessionState::Bound {
                tlvs_allowed: true,
                version: 0x34,
            },
            3,
            "bound",
        ),
        (SessionState::Unbinding, 4, "unbinding"),
    ];
    for (state, gauge, name) in states {
        assert_eq!(state.gauge(), gauge, "gauge of {state:?}");
        assert_eq!(session_state_gauge(state), gauge);
        assert_eq!(state.name(), name, "name of {state:?}");
    }
}
/// Pins that `SystemJitter::jitter` returns exactly `0` for `half == 0`
/// and, for `half > 0`, a value in `[0, half)` drawn from `getrandom`:
/// no draw reaches `half` and at least one of 64 draws is nonzero
/// (plan §R4.8).
#[test]
fn system_jitter_is_bounded_and_nonzero_sometimes() {
    assert_eq!(SystemJitter.jitter(0), 0);
    let draws: Vec<u64> = core::iter::repeat_with(|| SystemJitter.jitter(1_000))
        .take(64)
        .collect();
    assert!(
        draws.iter().all(|&draw| draw < 1_000),
        "every draw is below half: {draws:?}"
    );
    assert!(
        draws.iter().any(|&draw| draw > 0),
        "at least one draw of 64 is nonzero: {draws:?}"
    );
}

/// Pins that an accepted submit counts `result="Accepted"` in
/// `dsgw_smpp_submit_total` (plan §R11.4): the `ESME_ROK` status is the
/// accepted branch of `record_submit_outcome`, never the rejected one.
#[tokio::test(start_paused = true)]
async fn accepted_submit_counts_as_accepted() -> Result<(), Box<dyn Error>> {
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let mut config = fast_config();
    config.metrics = Some(Arc::clone(&metrics));
    config.line = "test".to_owned();
    let (handle, fake, _stream, _cancel) = spawn_session_bound(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    bind_and_wait(&handle).await?;
    let result = timeout(TEST_TIMEOUT, handle.submit(submit_sm())).await?;
    assert!(
        matches!(result, Ok(crate::SubmitOk { .. })),
        "the submit is accepted: {result:?}"
    );
    let encoded = metrics
        .encode_text()
        .map_err(|error| io::Error::other(error.to_string()))?;
    assert!(
        encoded.contains(r#"dsgw_smpp_submit_total{line="test",result="Accepted"} 1"#),
        "the accepted submit is counted as Accepted: {encoded}"
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    drop(handle);
    Ok(())
}

/// Pins that `write_command` returns `Written::Broken` when the transport
/// write fails even though the flush succeeds (plan §R4.8): a duplex whose
/// peer is dropped fails the write but not the flush, so the `||` of the
/// two results is the only thing that reports the broken transport.
#[tokio::test(start_paused = true)]
async fn write_command_reports_broken_when_the_write_fails() -> Result<(), Box<dyn Error>> {
    let (client, server) = duplex(64 * 1024);
    drop(server);
    let mut boxed: crate::BoxedStream = Box::new(client);
    let mut framed = Framed::new(&mut boxed, SmppFrameCodec::new(66_560_u32));
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::EnquireLink),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::EnquireLink,
    );
    let written = write_command(&mut framed, &command, false).await;
    assert_eq!(written, Written::Broken, "the failed write is Broken");
    Ok(())
}

/// Pins that a non-auto config never falls back (plan §R4.1): with
/// `auto_version = false` and `interface_version = 0x50`, a failed bind
/// (non-`ESME_ROK`) rebinds with 0x50 again, not with 0x34.
#[tokio::test(start_paused = true)]
async fn non_auto_bind_failure_keeps_the_version() -> Result<(), Box<dyn Error>> {
    let mut config = fast_config();
    config.auto_version = false;
    let (handle, fake) = spawn_session(
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRbindFail,
                system_id: Bytes::new(),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
        config,
    );
    let done = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    let received = fake.received();
    assert!(
        received.len() >= 2,
        "the fake recorded both binds: {received:?}"
    );
    let first = decode_frame(&received[0].raw)?;
    let second = decode_frame(&received[1].raw)?;
    let Pdu::BindTransceiver(first_bind) = &first.pdu else {
        panic!("the first PDU is a bind_transceiver: {first:?}");
    };
    let Pdu::BindTransceiver(second_bind) = &second.pdu else {
        panic!("the second PDU is a bind_transceiver: {second:?}");
    };
    assert_eq!(
        first_bind.interface_version, 0x50_u8,
        "the first bind carries 0x50"
    );
    assert_eq!(
        second_bind.interface_version, 0x50_u8,
        "the rebind keeps 0x50: a non-auto config never falls back"
    );
    drop(handle);
    Ok(())
}
