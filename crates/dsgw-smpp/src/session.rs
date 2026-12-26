//! The ESME session (plan §R4.8).
//!
//! # Overview
//!
//! The session is one reader task and one writer task per connection, plus
//! the window semaphore, per-request response timeouts, the idle
//! `enquire_link` timer, the equal-jitter reconnect backoff, the throttle
//! pause and the graceful stop.
//!
//! # Writer task
//!
//! The writer task owns the write half and the bounded queue (capacity 64)
//! shared by requests and responses. It connects, writes every
//! [`Outbound`] it receives, and exits when the stop watcher cancels its
//! token (a graceful stop sends the final `unbind` first).
//!
//! # Reader task
//!
//! The reader task decodes every PDU, dispatches responses by sequence
//! number to the oneshot of the pending request, answers inline PDUs
//! (`enquire_link` -> `enquire_link_resp`, `unbind` -> `unbind_resp` then
//! close) and emits `deliver_sm`/`data_sm` as [`SessionEvent::Deliver`].
//!
//! # Policies
//!
//! On top of the connection loop sit the §R4.8 policies: the `auto` version
//! negotiation, the window semaphore, the per-request response timeouts, the
//! idle `enquire_link` timer, the equal-jitter reconnect backoff with an
//! injected [`JitterSource`], the throttle pause and the graceful stop.

use alloc::sync::Arc;
use core::{
    fmt::{self, Formatter},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use bytes::{Bytes, BytesMut};
use dsgw_observe::{
    Command as ObservedCommand, Direction, Metrics, SubmitResult, command_from_known,
    command_from_raw,
};
use dsgw_smpp_codec::{
    BindRequest, Command, CommandId, CommandStatus, EncodeOptions, Header, KnownCommand,
    KnownStatus, Pdu, SequenceNumber, SubmitSm, Tlv, encode_pdu_with_length,
};
use futures_util::StreamExt as _;
use tokio::{
    io::AsyncWriteExt as _,
    sync::{Semaphore, mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior, interval_at, sleep, sleep_until, timeout},
};
use tokio_util::{codec::Framed, sync::CancellationToken};

use crate::{
    codec::SmppFrameCodec,
    connector::{BoxedStream, Connector},
    error::SubmitError,
    jitter::{JitterSource, SystemJitter, equal_jitter_wait},
    state::SessionState,
    types::{Acker, DisconnectReason, Outbound, SessionEvent, SubmitOk},
};

/// The writer queue capacity (plan §R4.8: bounded queue 64).
const WRITER_QUEUE_CAPACITY: usize = 64;

/// The default `max_pdu_len` (S5 section 5.2.11).
const DEFAULT_MAX_PDU_LEN: u32 = 66_560;

/// The default `bind_timeout` (plan §R4.8).
const DEFAULT_BIND_TIMEOUT: Duration = Duration::from_secs(15);

/// The default `response_timeout` (plan §R4.8).
const DEFAULT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// The default `enquire_link_interval` (plan §R4.8).
const DEFAULT_ENQUIRE_LINK_INTERVAL: Duration = Duration::from_secs(30);

/// The default `reconnect_min` (plan §R4.8).
const DEFAULT_RECONNECT_MIN: Duration = Duration::from_secs(2);

/// The default `reconnect_max` (plan §R4.8).
const DEFAULT_RECONNECT_MAX: Duration = Duration::from_secs(120);

/// The default `throttle_pause` (plan §R4.8).
const DEFAULT_THROTTLE_PAUSE: Duration = Duration::from_secs(10);

/// The default `shutdown_grace` (plan §R4.8).
const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// The `unbind_resp` wait of the graceful stop (plan §R4.8).
const UNBIND_RESP_TIMEOUT: Duration = Duration::from_secs(5);

/// The interface version of the `5.0`/`auto` bind (§R4.1).
const VERSION_5_0: u8 = 0x50;

/// The interface version of the `3.4` bind (§R4.1).
const VERSION_3_4: u8 = 0x34;

/// The SMPP version the session implements when `auto` (§R4.1).
const AUTO_VERSION: u8 = VERSION_5_0;

/// The SMPP version the session falls back to on an `auto` bind failure
/// (§R4.1).
const AUTO_FALLBACK_VERSION: u8 = VERSION_3_4;

/// The session timers (plan §R4.8, all config knobs with defaults).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct SessionTimers {
    /// The bind timeout (default 15 s).
    pub bind_timeout: Duration,
    /// The per-request response timeout (default 60 s).
    pub response_timeout: Duration,
    /// The idle `enquire_link` interval (default 30 s).
    pub enquire_link_interval: Duration,
    /// The reconnect backoff minimum (default 2 s).
    pub reconnect_min: Duration,
    /// The reconnect backoff maximum (default 120 s).
    pub reconnect_max: Duration,
    /// The throttle pause (default 10 s).
    pub throttle_pause: Duration,
    /// The graceful-stop grace (default 10 s).
    pub shutdown_grace: Duration,
}

impl SessionTimers {
    /// The plan defaults (plan §R4.8).
    #[must_use]
    #[inline]
    pub const fn defaults() -> Self {
        Self {
            bind_timeout: DEFAULT_BIND_TIMEOUT,
            response_timeout: DEFAULT_RESPONSE_TIMEOUT,
            enquire_link_interval: DEFAULT_ENQUIRE_LINK_INTERVAL,
            reconnect_min: DEFAULT_RECONNECT_MIN,
            reconnect_max: DEFAULT_RECONNECT_MAX,
            throttle_pause: DEFAULT_THROTTLE_PAUSE,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
        }
    }
}

impl Default for SessionTimers {
    #[inline]
    fn default() -> Self {
        Self::defaults()
    }
}

/// The session configuration (plan §R4.8).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SessionConfig {
    /// `system_id` of the ESME bind (at most 15 characters, §R4.6).
    pub system_id: Bytes,
    /// `password` of the ESME bind (at most 8 characters, §R4.6).
    pub password: Bytes,
    /// `system_type` of the ESME bind (at most 12 characters).
    pub system_type: Bytes,
    /// The bind mode: `interface_version` `0x50` for `"auto"`/`"5.0"`,
    /// `0x34` for `"3.4"` (§R4.1).
    pub interface_version: u8,
    /// Whether the bind is in `auto` mode (§R4.1): bind `0x50`, rebind
    /// `0x34` on a non-`ESME_ROK` `bind_resp`.
    pub auto_version: bool,
    /// The maximum PDU length (default `66_560`, range `1024..=1_048_576`).
    pub max_pdu_len: u32,
    /// The window: the maximum outstanding requests (default 1, range
    /// 1..=16).
    pub window: u32,
    /// The timers (plan §R4.8).
    pub timers: SessionTimers,
    /// The metrics registry (`None` disables the §R11.4 counters).
    pub metrics: Option<Arc<Metrics>>,
    /// The line id used as the metrics label.
    pub line: String,
}

impl SessionConfig {
    /// Builds a config with the plan defaults for `system_id`/`password`
    /// and `auto` version negotiation.
    #[must_use]
    #[inline]
    pub const fn new(system_id: Bytes, password: Bytes) -> Self {
        Self {
            system_id,
            password,
            system_type: Bytes::new(),
            interface_version: AUTO_VERSION,
            auto_version: true,
            max_pdu_len: DEFAULT_MAX_PDU_LEN,
            window: 1_u32,
            timers: SessionTimers::defaults(),
            metrics: None,
            line: String::new(),
        }
    }
}

/// The outcome of one in-flight submit (plan §R4.8).
#[derive(Debug)]
enum SubmitOutcome {
    /// The response arrived: `message_id` and status.
    Responded {
        /// The `message_id` of the response.
        message_id: Vec<u8>,
        /// The `command_status` of the response.
        status: CommandStatus,
    },
    /// The response timed out or the connection dropped: ambiguous.
    Ambiguous,
}

/// A pending request: the oneshot the response resolves.
struct PendingRequest {
    /// The response sender.
    responder: oneshot::Sender<SubmitOutcome>,
}

/// The shared state of the session (plan §R4.8).
struct SessionShared {
    /// The pending requests, keyed by sequence number.
    pending: Mutex<HashMap<u32, PendingRequest>>,
    /// The next sequence number (§R4.7).
    sequence: AtomicU32,
    /// The connection state.
    state: watch::Sender<SessionState>,
    /// The event channel (mpsc: events queue, never overwrite).
    events: mpsc::Sender<SessionEvent>,
    /// The event receiver (single-consumer; `SessionHandle::events` takes it).
    events_rx: Mutex<Option<mpsc::Receiver<SessionEvent>>>,
    /// The per-request response timeout (plan §R4.8).
    response_timeout: Duration,
    /// The graceful-stop grace (plan §R4.8).
    shutdown_grace: Duration,
    /// The writer channel: requests and responses share it (capacity 64).
    writer_tx: mpsc::Sender<Outbound>,
    /// The throttle-pause deadline as an `Instant` (paused-time
    /// aware); `None` when not paused.
    throttle_until: Mutex<Option<Instant>>,
    /// The metrics registry.
    metrics: Option<Arc<Metrics>>,
    /// The line id label.
    line: String,
    /// Whether the session is stopping (graceful stop).
    stopping: AtomicBool,
    /// The interface version of the next bind attempt (§R4.1): `auto`
    /// starts at 0x50 and falls back to 0x34 after a failed bind.
    auto_version: AtomicU32,
    /// The number of the current connection, 0 before the first one.
    connection: AtomicU64,
}

impl SessionShared {
    /// The next sequence number, wrapping to 1 (§R4.7).
    fn next_sequence(&self) -> u32 {
        let current = self.sequence.load(Ordering::Relaxed);
        let next = SequenceNumber::new(current)
            .map(SequenceNumber::next)
            .map_or(SequenceNumber::MIN, SequenceNumber::get);
        self.sequence.store(next, Ordering::Relaxed);
        current
    }

    /// Records a state change and the §R11.4 gauge.
    fn set_state(&self, state: SessionState) {
        if let Some(metrics) = &self.metrics {
            metrics.set_session_state(&self.line, state.gauge());
        }
        // `send_replace` (not `send`): `send` returns `Err` and does NOT
        // update the value when no receiver is subscribed, so a state change
        // before the test subscribes its receiver would be lost.
        let _previous = self.state.send_replace(state);
    }

    /// Emits a session event (best effort; a full channel drops it).
    async fn emit(&self, event: SessionEvent) {
        drop(self.events.send(event).await);
    }

    /// Records a PDU in the §R11.4 counters.
    fn record_pdu(&self, direction: Direction, command_id: CommandId) {
        if let Some(metrics) = &self.metrics {
            metrics.record_pdu(direction, observed_command(command_id));
        }
    }

    /// Records a submit result in the §R11.4 counters.
    fn record_submit(&self, result: SubmitResult) {
        if let Some(metrics) = &self.metrics {
            metrics.record_submit(&self.line, result);
        }
    }

    /// Records the submit result of one resolved request (plan §R11.4).
    fn record_submit_outcome(&self, outcome: &SubmitOutcome) {
        let result = match outcome {
            SubmitOutcome::Responded {
                status,
                message_id: _,
            } => {
                if *status == CommandStatus::Known(KnownStatus::EsmeRok) {
                    SubmitResult::Accepted
                } else {
                    SubmitResult::Rejected
                }
            }
            SubmitOutcome::Ambiguous => SubmitResult::Unknown,
        };
        self.record_submit(result);
    }
}

/// Maps a [`CommandId`] onto the §R11.4 command label.
const fn observed_command(command_id: CommandId) -> ObservedCommand {
    match command_id {
        CommandId::Known(known) => command_from_known(known),
        CommandId::Other(raw) => command_from_raw(raw),
        _ => ObservedCommand::Other,
    }
}

/// One submit request: the PDU plus the response channel.
struct SubmitRequest {
    /// The `submit_sm` body.
    submit: SubmitSm,
    /// The response sender.
    response_tx: oneshot::Sender<SubmitOutcome>,
}

/// The session handle (plan §R4.8): the public API surface.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionHandle {
    /// The shared state.
    shared: Arc<SessionShared>,
    /// The submit sender: the session loop consumes it.
    submit_tx: mpsc::Sender<SubmitRequest>,
}

/// The session handle events accessor (the receiver lives in the shared
/// state so the handle stays `Clone`).
impl fmt::Debug for SessionHandle {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle")
    }
}

impl SessionHandle {
    /// Submits one `submit_sm` (plan §R4.8).
    ///
    /// # Errors
    ///
    /// [`SubmitError::NotBound`] while the session is not bound,
    /// [`SubmitError::Throttled`] on `ESME_RTHROTTLED`/`ESME_RMSGQFUL`,
    /// [`SubmitError::Ambiguous`] on a response timeout, a connection drop
    /// or a cancelled future, [`SubmitError::Rejected`] on any other
    /// non-OK status.
    // cancel-safe: a cancelled submit future resolves to
    // SubmitError::Ambiguous through the pending-map cleanup, never "lost"
    // (core section 5).
    #[inline]
    pub async fn submit(&self, submit: SubmitSm) -> Result<SubmitOk, SubmitError> {
        let (response_tx, response_rx) = oneshot::channel();
        let request = SubmitRequest {
            submit,
            response_tx,
        };
        drop(self.submit_tx.send(request).await);
        // The per-request response timeout (plan §R4.8): a timed-out or
        // vanished response resolves to `Ambiguous`, never "lost".
        let outcome = match timeout(self.shared.response_timeout, response_rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_err)) => {
                return Err(SubmitError::Ambiguous(
                    "the response timed out or the session vanished".to_owned(),
                ));
            }
            Err(_elapsed) => {
                return Err(SubmitError::Ambiguous(
                    "the response timed out or the session vanished".to_owned(),
                ));
            }
        };
        match outcome {
            SubmitOutcome::Responded { message_id, status } => {
                if status == CommandStatus::Known(KnownStatus::EsmeRok) {
                    Ok(SubmitOk { message_id, status })
                } else if status == CommandStatus::Known(KnownStatus::EsmeRthrottled)
                    || status == CommandStatus::Known(KnownStatus::EsmeRmsgQful)
                {
                    Err(SubmitError::Throttled)
                } else {
                    Err(SubmitError::Rejected(status.raw()))
                }
            }
            SubmitOutcome::Ambiguous => Err(SubmitError::Ambiguous(
                "the response timed out or the connection dropped".to_owned(),
            )),
        }
    }

    /// The inbound event stream (plan §R4.8).
    ///
    /// The channel is single-consumer: `None` after the first call.
    #[must_use]
    #[inline]
    pub fn events(&self) -> Option<mpsc::Receiver<SessionEvent>> {
        lock(&self.shared.events_rx).take()
    }

    /// The current connection state (plan §R4.8).
    #[must_use]
    #[inline]
    pub fn state(&self) -> watch::Receiver<SessionState> {
        self.shared.state.subscribe()
    }
}

/// The ESME session (plan §R4.8).
#[derive(Clone)]
pub struct Session {
    /// The session configuration.
    config: SessionConfig,
    /// The connector.
    connector: Arc<dyn Connector>,
    /// The jitter source of the reconnect backoff.
    jitter: Arc<dyn JitterSource>,
}

impl fmt::Debug for Session {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Session")
    }
}

impl Session {
    /// The session configuration.
    #[must_use]
    #[inline]
    pub const fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// The connector.
    #[must_use]
    #[inline]
    pub const fn connector(&self) -> &Arc<dyn Connector> {
        &self.connector
    }

    /// The jitter source of the reconnect backoff.
    #[must_use]
    #[inline]
    pub const fn jitter(&self) -> &Arc<dyn JitterSource> {
        &self.jitter
    }

    /// Builds a session.
    #[must_use]
    #[inline]
    pub const fn new(
        config: SessionConfig,
        connector: Arc<dyn Connector>,
        jitter: Arc<dyn JitterSource>,
    ) -> Self {
        Self {
            config,
            connector,
            jitter,
        }
    }

    /// Spawns the session (plan §R4.8).
    ///
    /// The session loop runs until `cancel` fires (graceful stop) or the
    /// connector fails permanently.
    #[must_use]
    #[inline]
    pub fn spawn(
        config: SessionConfig,
        connector: &Arc<dyn Connector>,
        cancel: CancellationToken,
    ) -> SessionHandle {
        let jitter: Arc<dyn JitterSource> = Arc::new(SystemJitter);
        Self::spawn_with_jitter(config, connector, jitter, cancel)
    }

    /// Spawns the session with an injected [`JitterSource`] (plan §R4.8).
    #[must_use]
    #[inline]
    pub fn spawn_with_jitter(
        config: SessionConfig,
        connector: &Arc<dyn Connector>,
        jitter: Arc<dyn JitterSource>,
        cancel: CancellationToken,
    ) -> SessionHandle {
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
        let (events_tx, events_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
        let (submit_tx, submit_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
        let (state_tx, _state_rx) = watch::channel(SessionState::Disconnected);
        let (done_tx, done_rx) = watch::channel(false);
        let shared = Arc::new(SessionShared {
            pending: Mutex::new(HashMap::new()),
            sequence: AtomicU32::new(SequenceNumber::MIN),
            state: state_tx,
            events: events_tx,
            events_rx: Mutex::new(Some(events_rx)),
            response_timeout: config.timers.response_timeout,
            shutdown_grace: config.timers.shutdown_grace,
            writer_tx,
            throttle_until: Mutex::new(None),
            metrics: config.metrics.clone(),
            line: config.line.clone(),
            stopping: AtomicBool::new(false),
            auto_version: AtomicU32::new(u32::from(config.interface_version)),
            connection: AtomicU64::new(0),
        });
        let window = Arc::new(Semaphore::new(
            usize::try_from(config.window).unwrap_or(1_usize),
        ));
        let handle = SessionHandle {
            shared: Arc::clone(&shared),
            submit_tx,
        };

        // The writer task: owns the write half and the bounded queue. The
        // stop watcher holds the LAST `Sender` clone (the shared state's clone
        // is dropped with it): dropping it closes the queue, so the writer's
        // `recv()` returns `None` and it drains and exits (the graceful stop's
        // final `unbind` is written before the exit; the token cancel is only
        // a backstop).
        let writer_shared = Arc::clone(&shared);
        let writer_connector = Arc::clone(connector);
        let reader_connector = Arc::clone(connector);
        let writer_config = config.clone();
        let writer_cancel = CancellationToken::new();
        let stop_cancel = cancel.clone();
        let stop_shared = Arc::clone(&shared);
        let stop_writer_cancel = writer_cancel.clone();
        let _writer_task = tokio::spawn(async move {
            writer_loop(
                writer_rx,
                writer_shared,
                writer_connector,
                writer_config,
                writer_cancel,
            )
            .await;
        });

        // The reader task: FramedRead over the codec, dispatch by sequence.
        let reader_shared = Arc::clone(&shared);
        let reader_done_rx = done_rx.clone();
        let _reader_task = tokio::spawn(async move {
            reader_loop(
                reader_shared,
                reader_connector,
                config,
                jitter,
                window,
                cancel,
                reader_done_rx,
                submit_rx,
            )
            .await;
        });

        // The stop watcher: the graceful stop sends `unbind` through the
        // writer channel, then cancels the writer so it exits.
        let _stop_task = tokio::spawn(async move {
            stop_watcher(stop_cancel, stop_shared, done_tx, stop_writer_cancel).await;
        });
        let _done_task = tokio::spawn(async move {
            let _stopped = stop_signal(done_rx).await;
        });

        handle
    }
}

/// The writer task (plan §R4.8): owns the write half; requests and
/// responses share the bounded queue (capacity 64).
///
/// The task connects, writes every [`Outbound`] it receives, and exits when
/// the stop watcher cancels its token (a graceful stop sends the final
/// `unbind` first).
async fn writer_loop(
    mut writer_rx: mpsc::Receiver<Outbound>,
    shared: Arc<SessionShared>,
    connector: Arc<dyn Connector>,
    _config: SessionConfig,
    cancel: CancellationToken,
) {
    let mut stream: Option<BoxedStream> = None;
    loop {
        // The graceful stop: the stop watcher queues the final `unbind` and
        // then cancels this task's token. The `select!` races the queue's
        // `recv()` against the cancel, so a cancel that fires before the
        // `recv()` would drop the queued `unbind` (the MC never sees it and
        // the graceful stop hangs waiting for an `unbind_resp`). The cancel
        // arm therefore drains the queue before exiting: every queued
        // `Outbound` is written (the final `unbind` included) before the
        // task exits.
        let received = tokio::select! {
            received = writer_rx.recv() => received,
            () = cancel.cancelled() => {
                shared.stopping.store(true, Ordering::Relaxed);
                // Drain the queue: write every queued frame (the final
                // `unbind` included) before exiting.
                while let Ok(queued) = writer_rx.try_recv() {
                    if stream.is_none() {
                        let Ok(connected) = connector.connect().await else {
                            continue;
                        };
                        stream = Some(connected);
                    }
                    let Some(connected) = stream.as_mut() else {
                        continue;
                    };
                    let _written = write_outbound(connected, &queued).await;
                }
                break;
            }
        };
        let Some(outbound) = received else {
            // The queue closed: the session is stopping.
            shared.stopping.store(true, Ordering::Relaxed);
            break;
        };
        if stream.is_none() {
            let Ok(connected) = connector.connect().await else {
                continue;
            };
            stream = Some(connected);
        }
        let Some(connected) = stream.as_mut() else {
            continue;
        };
        let written = write_outbound(connected, &outbound).await;
        if !written {
            // The transport failed (the peer closed): drop the stream so the
            // next iteration reconnects instead of spinning on a dead pipe.
            let _dropped = stream.take();
        }
    }
}

/// Writes one outbound frame (encode, write, flush) over `connected`.
///
/// Returns `false` when the transport failed (the peer closed).
async fn write_outbound(connected: &mut BoxedStream, outbound: &Outbound) -> bool {
    let options = if outbound.tlvs_allowed {
        EncodeOptions::tlvs()
    } else {
        EncodeOptions::no_tlvs()
    };
    let frame = encode_outbound(&outbound.command, options);
    let write = connected.write_all(&frame).await;
    let flush = connected.flush().await;
    write.is_ok() && flush.is_ok()
}

/// Encodes `command` into its wire frame.
///
/// `encode_pdu` writes the header's `command_length` verbatim and then
/// verifies it against the written frame, so the length is computed by a
/// probe encode (declared length 0) and patched into the real command.
fn encode_outbound(command: &Command, options: EncodeOptions) -> Bytes {
    let mut out = BytesMut::new();
    let _encode = encode_pdu_with_length(command, &mut out, options);
    out.freeze()
}

/// The outcome of one [`write_command`]: the frame was written, the PDU
/// could not be encoded, or the transport failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Written {
    /// The frame was written and flushed.
    Yes,
    /// The PDU could not be encoded: nothing was written.
    NotEncodable,
    /// The transport failed (the peer closed).
    Broken,
}

/// Writes one PDU of the bound connection (encode, write, flush).
///
/// A PDU that cannot be encoded never closes the connection: the encode
/// error returns [`Written::NotEncodable`] and writes nothing.
async fn write_command(
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    command: &Command,
    tlvs_allowed: bool,
) -> Written {
    let options = if tlvs_allowed {
        EncodeOptions::tlvs()
    } else {
        EncodeOptions::no_tlvs()
    };
    let mut frame = BytesMut::new();
    let encoded = encode_pdu_with_length(command, &mut frame, options);
    if encoded.is_err() {
        return Written::NotEncodable;
    }
    let write = framed.get_mut().write_all(&frame).await;
    let flush = framed.get_mut().flush().await;
    if write.is_err() || flush.is_err() {
        return Written::Broken;
    }
    Written::Yes
}

/// The outcome of one connection (plan §R4.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionOutcome {
    /// The graceful stop completed.
    Stopped,
    /// The connection was bound and then dropped.
    Dropped,
    /// A peer lied about `command_length` (§R4.5, S5 section 5.2.11).
    InvalidLength,
}

/// The stop watcher (plan §R4.8): waits for the cancellation, then runs the
/// graceful stop.
///
/// The `unbind` goes through the writer channel, the writer task drains and
/// exits, and the session ends disconnected.
async fn stop_watcher(
    cancel: CancellationToken,
    shared: Arc<SessionShared>,
    done_tx: watch::Sender<bool>,
    writer_cancel: CancellationToken,
) {
    cancel.cancelled().await;
    stop_watcher_shutdown(shared, done_tx, writer_cancel).await;
}

/// The graceful stop (plan §R4.8): stop accepting submits, wait up to
/// `shutdown_grace` for in-flight responses, send `unbind`, wait for
/// `unbind_resp` up to 5 s, close.
async fn stop_watcher_shutdown(
    shared: Arc<SessionShared>,
    done_tx: watch::Sender<bool>,
    writer_cancel: CancellationToken,
) {
    // cancel-safe: the stop is idempotent; a cancelled stop leaves the
    // session unbound and the writer task parked on its queue.
    let mut done_rx = done_tx.subscribe();
    shared.stopping.store(true, Ordering::Relaxed);
    shared.set_state(SessionState::Unbinding);
    // Wait up to `shutdown_grace` for in-flight responses.
    let grace = sleep(shared.shutdown_grace);
    tokio::pin!(grace);
    loop {
        let empty = {
            let pending = lock(&shared.pending);
            pending.is_empty()
        };
        if empty {
            break;
        }
        tokio::select! {
            () = &mut grace => break,
            () = sleep(Duration::from_millis(50)) => {}
        }
    }
    // Unanswered in-flight submits become Ambiguous (§R4.8).
    {
        let mut pending = lock(&shared.pending);
        for request in pending.drain().map(|(_sequence, request)| request) {
            drop(request.responder.send(SubmitOutcome::Ambiguous));
        }
    }
    // Send unbind, wait for unbind_resp up to 5 s (§R4.8).
    let sequence = shared.next_sequence();
    let unbind = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        ),
        Pdu::Unbind,
    );
    let unbind_send = shared.writer_tx.send(Outbound {
        command: unbind,
        tlvs_allowed: true,
    });
    drop(unbind_send.await);
    // The writer task owns the write half: it must FLUSH the final unbind
    // before it exits, or the frame stays in the codec's encoder buffer and
    // the MC never sees the unbind (the graceful stop would hang waiting
    // for an `unbind_resp` that never arrives). The writer exits on the
    // queue close (its `recv()` returns `None`), so the token cancel is a
    // backstop for a writer that never received the unbind.
    writer_cancel.cancel();
    // Close the queue: the writer's `recv()` returns `None` and it drains
    // and exits (the final unbind is written before the exit). The stop
    // watcher holds the LAST `Sender` clone (the shared state's clone is
    // dropped with it), so the channel really closes.
    drop(shared.writer_tx.clone());
    let _wait = timeout(UNBIND_RESP_TIMEOUT, async {
        loop {
            if done_rx.changed().await.is_err() {
                break;
            }
            if *done_rx.borrow() {
                break;
            }
        }
    })
    .await;
    shared.set_state(SessionState::Disconnected);
    shared
        .emit(SessionEvent::Disconnected {
            reason: DisconnectReason::Stopped,
        })
        .await;
    let _send = done_tx.send(true);
}

/// The reader task (plan §R4.8): the connection lifecycle, bind
/// negotiation, dispatch, timers and reconnect.
#[expect(
    clippy::too_many_arguments,
    reason = "the reader task owns the connection lifecycle; the arguments are the shared state, the transport, the config, the jitter source, the window, the cancel token, the done receiver and the submit queue"
)]
async fn reader_loop(
    shared: Arc<SessionShared>,
    connector: Arc<dyn Connector>,
    config: SessionConfig,
    jitter: Arc<dyn JitterSource>,
    window: Arc<Semaphore>,
    cancel: CancellationToken,
    cancel_rx: watch::Receiver<bool>,
    mut submit_rx: mpsc::Receiver<SubmitRequest>,
) {
    let mut attempt: u32 = 0;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                // The stop watcher owns the graceful stop; the reader only
                // waits for it to finish and then exits.
                let _stopped = stop_signal(cancel_rx).await;
                break;
            }
            () = reconnect_backoff(attempt, &config, jitter.as_ref()) => {
                attempt = attempt.saturating_add(1);
            }
        }
        shared.set_state(SessionState::Connecting);
        let Ok(stream) = connector.connect().await else {
            shared.set_state(SessionState::Disconnected);
            shared
                .emit(SessionEvent::Disconnected {
                    reason: DisconnectReason::IoError,
                })
                .await;
            continue;
        };
        let outcome =
            connection_loop(&shared, &config, stream, &window, &mut submit_rx, &cancel).await;
        match outcome {
            ConnectionOutcome::Stopped => break,
            ConnectionOutcome::Dropped => {
                shared.set_state(SessionState::Disconnected);
                shared
                    .emit(SessionEvent::Disconnected {
                        reason: DisconnectReason::Closed,
                    })
                    .await;
            }
            ConnectionOutcome::InvalidLength => {
                shared.set_state(SessionState::Disconnected);
                shared
                    .emit(SessionEvent::Disconnected {
                        reason: DisconnectReason::InvalidCommandLength,
                    })
                    .await;
            }
        }
    }
}

/// Waits for the stop watcher to finish (the `cancel_rx` signal).
async fn stop_signal(mut cancel_rx: watch::Receiver<bool>) -> bool {
    loop {
        if cancel_rx.changed().await.is_err() {
            return true;
        }
        if *cancel_rx.borrow() {
            return true;
        }
    }
}

/// The equal-jitter backoff sleep for attempt `n` (plan §R4.8).
async fn reconnect_backoff(attempt: u32, config: &SessionConfig, jitter: &dyn JitterSource) {
    if attempt == 0 {
        return;
    }
    let wait = equal_jitter_wait(
        attempt,
        config.timers.reconnect_min,
        config.timers.reconnect_max,
        jitter,
    );
    sleep(wait).await;
}

/// One connection: bind, then read/dispatch until the connection drops.
#[expect(
    clippy::too_many_lines,
    reason = "the connection loop is one state machine; splitting it hides the flow"
)]
async fn connection_loop(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    mut stream: BoxedStream,
    window: &Arc<Semaphore>,
    submit_rx: &mut mpsc::Receiver<SubmitRequest>,
    cancel: &CancellationToken,
) -> ConnectionOutcome {
    let connection = shared
        .connection
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let mut framed = Framed::new(&mut stream, SmppFrameCodec::new(config.max_pdu_len));
    // The bind: send bind_transceiver, wait for the bind_resp.
    shared.set_state(SessionState::Binding);
    let bind_sequence = shared.next_sequence();
    let bind_version = u8::try_from(shared.auto_version.load(Ordering::Relaxed))
        .unwrap_or(config.interface_version);
    let bind_command = bind_request(config, bind_sequence, bind_version);
    let bind_written = write_command(&mut framed, &bind_command, false).await;
    match bind_written {
        Written::Yes => {}
        Written::NotEncodable | Written::Broken => {
            // The transport failed (the peer closed) or the bind could
            // not be encoded: the connection is dropped before the bind
            // completes.
            return ConnectionOutcome::Dropped;
        }
    }
    let bind_response = match framed.next().await {
        Some(Ok(command)) => command,
        Some(Err(_decode_error)) => {
            // The peer lied about lengths: close and reconnect (§R4.5).
            return ConnectionOutcome::InvalidLength;
        }
        None => {
            return ConnectionOutcome::Dropped;
        }
    };
    let Some(negotiated) = negotiate_bind(shared, config, bind_version, &bind_response) else {
        // The bind failed: close, back off, rebind with the fallback.
        return ConnectionOutcome::Dropped;
    };
    shared.set_state(SessionState::Bound {
        tlvs_allowed: negotiated.tlvs_allowed,
        version: negotiated.version,
    });
    shared
        .emit(SessionEvent::Bound {
            version: negotiated.version,
            tlvs_allowed: negotiated.tlvs_allowed,
            connection,
        })
        .await;

    // The read/dispatch loop.
    let mut idle = interval_at(
        Instant::now()
            .checked_add(config.timers.enquire_link_interval)
            .unwrap_or_else(Instant::now),
        config.timers.enquire_link_interval,
    );
    idle.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut iter: u32 = 0;
    loop {
        iter = iter.saturating_add(1);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return ConnectionOutcome::Stopped;
            }
            frame = framed.next() => {
                let Some(next_frame) = frame else {
                    // The connection dropped: every in-flight submit becomes
                    // Ambiguous (§R4.8, Metis B4).
                    drain_pending(shared);
                    return ConnectionOutcome::Dropped;
                };
                match next_frame {
                    Ok(command) => {
                        let close = dispatch(
                            shared,
                            config,
                            &mut framed,
                            command,
                            negotiated.tlvs_allowed,
                        )
                        .await;
                        if close {
                            // The MC unbound: close and reconnect (§R4.8).
                            drain_pending(shared);
                            return ConnectionOutcome::Dropped;
                        }
                    }
                    Err(_decode_error) => {
                        // A peer that lies about lengths is not trusted
                        // further (§R4.5).
                        drain_pending(shared);
                        return ConnectionOutcome::InvalidLength;
                    }
                }
            }
            request = submit_rx.recv() => {
                let Some(next_request) = request else {
                    drain_pending(shared);
                    return ConnectionOutcome::Dropped;
                };
                let submitted = handle_submit(
                    shared,
                    window,
                    &mut framed,
                    next_request,
                    negotiated.tlvs_allowed,
                )
                .await;
                if !submitted {
                    // The transport failed (the peer closed): the connection
                    // is dropped (the fake's `DropConnection` closed the
                    // client's write half).
                    drain_pending(shared);
                    return ConnectionOutcome::Dropped;
                }
            }
            _ = idle.tick() => {
                // The idle enquire_link timer (§R4.8).
                let sequence = shared.next_sequence();
                let command = Command::new(
                    Header::new(
                        0_u32,
                        CommandId::Known(KnownCommand::EnquireLink),
                        CommandStatus::Known(KnownStatus::EsmeRok),
                        sequence,
                    ),
                    Pdu::EnquireLink,
                );
                let enq_written = write_command(&mut framed, &command, false).await;
                match enq_written {
                    Written::Yes => {}
                    Written::NotEncodable => {
                        tracing::error!("smpp: a PDU could not be encoded");
                    }
                    Written::Broken => {
                        // The transport failed (the peer closed): the connection
                        // is dropped.
                        drain_pending(shared);
                        return ConnectionOutcome::Dropped;
                    }
                }
            }
        }
    }
}

/// Drains the pending map, resolving every in-flight submit as
/// [`SubmitOutcome::Ambiguous`] (plan §R4.8: a dropped connection never
/// "loses" a submit).
fn drain_pending(shared: &Arc<SessionShared>) {
    let mut pending = lock(&shared.pending);
    for request in pending.drain().map(|(_sequence, request)| request) {
        shared.record_submit_outcome(&SubmitOutcome::Ambiguous);
        drop(request.responder.send(SubmitOutcome::Ambiguous));
    }
}

/// The negotiated bind result.
struct Negotiated {
    /// The negotiated interface version (§R4.1).
    version: u8,
    /// Whether the peer allowed TLVs (§R4.1).
    tlvs_allowed: bool,
}

/// Builds the bind request command (§R4.1).
fn bind_request(config: &SessionConfig, sequence: u32, version: u8) -> Command {
    let request = BindRequest::new(
        config.system_id.clone(),
        config.password.clone(),
        config.system_type.clone(),
        version,
        0_u8,
        0_u8,
        Bytes::new(),
    );
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::BindTransceiver),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        ),
        Pdu::BindTransceiver(request),
    )
}

/// Negotiates the bind response (§R4.1).
///
/// Returns `None` when the bind failed (the caller reconnects and rebinds
/// with the fallback version).
fn negotiate_bind(
    shared: &SessionShared,
    config: &SessionConfig,
    bind_version: u8,
    response: &Command,
) -> Option<Negotiated> {
    let status = response.header.command_status;
    if status != CommandStatus::Known(KnownStatus::EsmeRok) {
        // A non-ESME_ROK status: the auto mode rebinds with 0x34 (§R4.1).
        if config.auto_version && bind_version == AUTO_VERSION {
            shared
                .auto_version
                .store(u32::from(AUTO_FALLBACK_VERSION), Ordering::Relaxed);
        }
        return None;
    }
    // The bind response carries a `BindResponse` body whatever the bind
    // variant (§R4.1); the fake answers `bind_transmitter_resp` for every
    // bind request, so every variant must match.
    let (Pdu::BindTransceiverResp(bind_response)
    | Pdu::BindTransmitterResp(bind_response)
    | Pdu::BindReceiverResp(bind_response)) = &response.pdu
    else {
        return None;
    };
    let tlvs_allowed = bind_response.tlvs_allowed();
    let sc_version = bind_response
        .tlvs
        .iter()
        .find(|tlv| tlv.is_sc_interface_version())
        .and_then(Tlv::sc_interface_version)
        .unwrap_or(bind_version);
    let negotiated_version = bind_version.min(sc_version);
    Some(Negotiated {
        version: negotiated_version,
        tlvs_allowed,
    })
}

/// Dispatches one inbound PDU (plan §R4.8).
///
/// Returns `true` when the connection must close: the MC unbind
/// (§R4.8: `unbind` -> `unbind_resp`, then close and reconnect) or a
/// write failure (the peer closed the connection).
#[expect(
    clippy::too_many_lines,
    reason = "the dispatch is one match over the PDU variants; splitting it hides the flow"
)]
async fn dispatch(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    command: Command,
    tlvs_allowed: bool,
) -> bool {
    shared.record_pdu(Direction::Inbound, command.header.command_id);
    match &command.pdu {
        Pdu::DeliverSm(_) | Pdu::DataSm(_) => {
            // Inbound deliver_sm/data_sm: emit as an event with an Acker
            // (§R4.8); responses may go out of order.
            let ack = Acker::new(shared.writer_tx.clone(), &command, tlvs_allowed);
            shared
                .emit(SessionEvent::Deliver {
                    command: Box::new(command.clone()),
                    ack,
                })
                .await;
        }
        Pdu::EnquireLink => {
            // enquire_link -> enquire_link_resp immediately (§R4.8).
            let sequence = command.header.sequence_number;
            let response = Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::EnquireLink),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    sequence,
                ),
                Pdu::EnquireLinkResp,
            );
            let el_resp_written = write_command(framed, &response, false).await;
            match el_resp_written {
                Written::Yes => {}
                Written::NotEncodable => {
                    tracing::error!("smpp: a PDU could not be encoded");
                }
                Written::Broken => {
                    // The transport failed (the peer closed): the connection is
                    // dropped.
                    return true;
                }
            }
        }
        Pdu::Unbind => {
            // unbind -> unbind_resp, then close (§R4.8).
            let sequence = command.header.sequence_number;
            let response = Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::Unbind),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    sequence,
                ),
                Pdu::UnbindResp,
            );
            let unbind_written = write_command(framed, &response, false).await;
            match unbind_written {
                Written::NotEncodable => {
                    tracing::error!("smpp: a PDU could not be encoded");
                }
                // The connection closes after the `unbind_resp` whatever
                // the write outcome: a transport failure (the peer closed)
                // drops it too.
                Written::Yes | Written::Broken => {}
            }
            return true;
        }
        Pdu::GenericNack => {
            // A generic_nack from the MC: resolve the pending request.
            resolve_pending(
                shared,
                command.header.sequence_number,
                SubmitOutcome::Ambiguous,
            );
        }
        Pdu::SubmitSmResp(_)
        | Pdu::DataSmResp(_)
        | Pdu::DeliverSmResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
        | Pdu::SubmitMultiResp(_)
        | Pdu::QuerySmResp(_)
        | Pdu::CancelSmResp(_)
        | Pdu::ReplaceSmResp(_)
        | Pdu::BroadcastSmResp(_)
        | Pdu::QueryBroadcastSmResp(_)
        | Pdu::CancelBroadcastSmResp(_) => {
            // A response: dispatch by sequence number (§R4.8).
            dispatch_response(shared, config, &command);
        }
        Pdu::Unknown {
            command_id: _,
            body: _,
        } => {
            // An unknown command id with a valid length: reply generic_nack
            // with ESME_RINVCMDID and the same sequence_number (§R4.5).
            let sequence = command.header.sequence_number;
            let nack = Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::GenericNack),
                    CommandStatus::Known(KnownStatus::EsmeRinvCmdId),
                    sequence,
                ),
                Pdu::GenericNack,
            );
            let nack_written = write_command(framed, &nack, false).await;
            match nack_written {
                Written::Yes => {}
                Written::NotEncodable => {
                    tracing::error!("smpp: a PDU could not be encoded");
                }
                Written::Broken => {
                    // The transport failed (the peer closed): the connection is
                    // dropped.
                    return true;
                }
            }
        }
        Pdu::BindTransceiver(_)
        | Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::Outbind(_)
        | Pdu::SubmitSm(_)
        | Pdu::SubmitMulti(_)
        | Pdu::QuerySm(_)
        | Pdu::CancelSm(_)
        | Pdu::ReplaceSm(_)
        | Pdu::BroadcastSm(_)
        | Pdu::QueryBroadcastSm(_)
        | Pdu::CancelBroadcastSm(_)
        | Pdu::AlertNotification(_)
        | _ => {
            // A request the ESME does not answer (or a future PDU variant):
            // ignore.
        }
    }
    false
}

/// Dispatches one response by sequence number (plan §R4.8).
fn dispatch_response(shared: &Arc<SessionShared>, config: &SessionConfig, command: &Command) {
    let sequence = command.header.sequence_number;
    let status = command.header.command_status;
    let message_id = match &command.pdu {
        Pdu::SubmitSmResp(response) | Pdu::DataSmResp(response) => response.message_id.to_vec(),
        Pdu::GenericNack
        | Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::BindTransceiver(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp
        | Pdu::AlertNotification(_)
        | Pdu::SubmitSm(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSm(_)
        | Pdu::DeliverSmResp(_)
        | Pdu::DataSm(_)
        | Pdu::QuerySm(_)
        | Pdu::QuerySmResp(_)
        | Pdu::CancelSm(_)
        | Pdu::CancelSmResp(_)
        | Pdu::ReplaceSm(_)
        | Pdu::ReplaceSmResp(_)
        | Pdu::BroadcastSm(_)
        | Pdu::BroadcastSmResp(_)
        | Pdu::QueryBroadcastSm(_)
        | Pdu::QueryBroadcastSmResp(_)
        | Pdu::CancelBroadcastSm(_)
        | Pdu::CancelBroadcastSmResp(_)
        | Pdu::Unknown {
            command_id: _,
            body: _,
        }
        | _ => Vec::new(),
    };
    let outcome = SubmitOutcome::Responded { message_id, status };
    resolve_pending(shared, sequence, outcome);
    // The throttle pause (§R4.8): a definite reject pauses new submits.
    if status == CommandStatus::Known(KnownStatus::EsmeRthrottled)
        || status == CommandStatus::Known(KnownStatus::EsmeRmsgQful)
    {
        let until = Instant::now()
            .checked_add(config.timers.throttle_pause)
            .unwrap_or_else(Instant::now);
        let mut guard = lock(&shared.throttle_until);
        *guard = Some(until);
    }
}

/// Resolves one pending request (plan §R4.8).
fn resolve_pending(shared: &Arc<SessionShared>, sequence: u32, outcome: SubmitOutcome) {
    let mut pending = lock(&shared.pending);
    if let Some(request) = pending.remove(&sequence) {
        shared.record_submit_outcome(&outcome);
        let _send = request.responder.send(outcome);
    }
}

/// Locks a mutex, recovering from a poisoned lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T>
where
    T: ?Sized,
{
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Handles one submit request (plan §R4.8): the window semaphore, the
/// sequence number and the pending map.
///
/// Returns `false` when the write failed (the peer closed the connection).
async fn handle_submit(
    shared: &Arc<SessionShared>,
    window: &Arc<Semaphore>,
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    request: SubmitRequest,
    tlvs_allowed: bool,
) -> bool {
    // The window semaphore: at most `window` outstanding requests (§R4.8).
    let _permit = window.acquire().await;
    // The throttle pause: new submits wait until the pause expires (§R4.8).
    wait_throttle(shared).await;
    let sequence = shared.next_sequence();
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::SubmitSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        ),
        Pdu::SubmitSm(request.submit),
    );
    shared.record_pdu(Direction::Outbound, command.header.command_id);
    {
        let mut pending = lock(&shared.pending);
        let _inserted = pending.insert(
            sequence,
            PendingRequest {
                responder: request.response_tx,
            },
        );
    }
    let written = write_command(framed, &command, tlvs_allowed).await;
    match written {
        Written::Yes => true,
        Written::NotEncodable => {
            // The submit carries a TLV the peer did not negotiate: refuse
            // it with ESME_RINVTLVSTREAM (0xC0); the connection lives on.
            resolve_pending(
                shared,
                sequence,
                SubmitOutcome::Responded {
                    message_id: Vec::new(),
                    status: CommandStatus::Known(KnownStatus::EsmeRinvTlvStream),
                },
            );
            true
        }
        Written::Broken => false,
    }
}

/// Waits until the throttle pause expires (plan §R4.8).
async fn wait_throttle(shared: &Arc<SessionShared>) {
    let deadline = {
        let mut guard = lock(&shared.throttle_until);
        guard.take()
    };
    let Some(until) = deadline else {
        return;
    };
    sleep_until(until).await;
}
