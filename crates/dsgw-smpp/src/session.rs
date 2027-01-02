//! The ESME session (plan §R4.8).
//!
//! # Overview
//!
//! The session is one task per session that owns the stream, plus
//! the window, per-request response deadlines, the idle
//! `enquire_link` timer, the equal-jitter reconnect backoff, the throttle
//! pause and the graceful stop.
//!
//! # Connection task
//!
//! The connection task owns the stream and the bounded queue (capacity 64)
//! shared by requests and responses. It connects, writes every
//! [`Outbound`] it receives, decodes every PDU, dispatches responses by
//! sequence number to the oneshot of the pending request, answers inline
//! PDUs (`enquire_link` -> `enquire_link_resp`, `unbind` -> `unbind_resp`
//! then close) and emits `deliver_sm`/`data_sm` as
//! [`SessionEvent::Deliver`]. The task that owns the bound connection runs
//! the graceful stop itself: it drains the in-flight submits, writes the
//! final `unbind` and waits for the `unbind_resp`.
//!
//! # Policies
//!
//! On top of the connection loop sit the §R4.8 policies: the `auto` version
//! negotiation, the window, the per-request response deadlines, the
//! idle `enquire_link` timer, the equal-jitter reconnect backoff with an
//! injected [`JitterSource`], the throttle pause and the graceful stop.

use alloc::sync::Arc;
use core::{
    fmt::{self, Formatter},
    future::pending,
    sync::atomic::{AtomicU32, Ordering},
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
    BindRequest, Command, CommandId, CommandStatus, DecodeError, EncodeOptions, Header,
    KnownCommand, KnownStatus, Pdu, SequenceNumber, SubmitSm, Tlv, encode_pdu_with_length,
};
use futures_util::StreamExt as _;
use portable_atomic::AtomicU64;
use tokio::{
    io::AsyncWriteExt as _,
    sync::{mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior, interval_at, sleep, sleep_until, timeout},
};
use tokio_util::{codec::Framed, sync::CancellationToken};

use crate::{
    codec::{CodecError, SmppFrameCodec, is_delivery_request},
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

/// The longest write of the final `generic_nack` before the close (§R4.5).
const NACK_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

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
#[derive(Clone)]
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

/// Leaves out `password`: private data never reaches a log.
impl fmt::Debug for SessionConfig {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionConfig")
            .field("system_id", &self.system_id)
            .field("system_type", &self.system_type)
            .field("interface_version", &self.interface_version)
            .field("auto_version", &self.auto_version)
            .field("max_pdu_len", &self.max_pdu_len)
            .field("window", &self.window)
            .field("timers", &self.timers)
            .field("metrics", &self.metrics)
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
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
    /// The request was never written.
    NotSent,
}

/// A pending request: the oneshot the response resolves and the deadline
/// the session expires it at (plan §R4.8).
struct PendingRequest {
    /// The line of the SMS: the label of the submit counter.
    line: String,
    /// The response sender.
    responder: oneshot::Sender<SubmitOutcome>,
    /// The response deadline: the request expires at this instant.
    deadline: Instant,
}

/// The shared state of the session (plan §R4.8).
struct SessionShared {
    /// The pending requests, keyed by sequence number.
    pending: Mutex<HashMap<u32, PendingRequest>>,
    /// The next sequence number (§R4.7).
    sequence: AtomicU32,
    /// The connection state.
    state: watch::Sender<SessionState>,
    /// The current state, kept in sync with `state` so `submit` can check
    /// it without a borrow across an await.
    current: Mutex<SessionState>,
    /// The event channel (mpsc: events queue, never overwrite).
    events: mpsc::Sender<SessionEvent>,
    /// The event receiver (single-consumer; `SessionHandle::events` takes it).
    events_rx: Mutex<Option<mpsc::Receiver<SessionEvent>>>,
    /// The writer channel: requests and responses share it (capacity 64).
    writer_tx: mpsc::Sender<Outbound>,
    /// The throttle-pause deadline as an `Instant` (paused-time
    /// aware); `None` when not paused.
    throttle_until: Mutex<Option<Instant>>,
    /// The metrics registry.
    metrics: Option<Arc<Metrics>>,
    /// The line id label.
    line: String,
    /// The interface version of the next bind attempt (§R4.1): `auto`
    /// starts at 0x50 and falls back to 0x34 after a failed bind.
    auto_version: AtomicU32,
    /// The number of the current connection, 0 before the first one.
    connection: AtomicU64,
    /// The reconnect backoff counter (§R4.8): 0 connects at once (only
    /// the very first time), 1 waits `reconnect_min`, and so on. A
    /// successful bind stores 0; the connection loop raises it to at
    /// least 1 before the next backoff, so a gateway that binds and
    /// closes at once is not hit in a tight loop.
    attempt: AtomicU32,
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
        *lock(&self.current) = state;
        // `send_replace` (not `send`): `send` returns `Err` and does NOT
        // update the value when no receiver is subscribed, so a state change
        // before the test subscribes its receiver would be lost.
        let _previous = self.state.send_replace(state);
    }

    /// Emits a session event (best effort; a full channel drops it).
    // NOT cancel-safe: a cancelled emit drops the event.
    async fn emit(&self, event: SessionEvent) {
        drop(self.events.send(event).await);
    }

    /// Records a PDU in the §R11.4 counters.
    fn record_pdu(&self, direction: Direction, command_id: CommandId) {
        if let Some(metrics) = &self.metrics {
            metrics.record_pdu(direction, observed_command(command_id));
        }
    }

    /// Records a submit result of `line` in the §R11.4 counters.
    fn record_submit(&self, line: &str, result: SubmitResult) {
        if let Some(metrics) = &self.metrics {
            metrics.record_submit(line, result);
        }
    }

    /// Records the submit result of one resolved request (plan §R11.4).
    ///
    /// [`SubmitOutcome::NotSent`] is not counted at all: the submit was
    /// never written.
    fn record_submit_outcome(&self, line: &str, outcome: &SubmitOutcome) {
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
            SubmitOutcome::NotSent => return,
            SubmitOutcome::Ambiguous => SubmitResult::Unknown,
        };
        self.record_submit(line, result);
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
    /// The line of the SMS: the label of the submit counter.
    line: String,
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
    /// `line` is the line of the SMS. Several lines share one session, so
    /// the submit counter takes its label from here, not from the session.
    ///
    /// The session owns the deadline: this call waits for the answer
    /// without a timeout of its own.
    ///
    /// # Errors
    ///
    /// [`SubmitError::NotBound`] while the session is not bound,
    /// [`SubmitError::Throttled`] on `ESME_RTHROTTLED`/`ESME_RMSGQFUL`,
    /// [`SubmitError::Ambiguous`] on a response timeout (the session's
    /// deadline), a connection drop or a cancelled future,
    /// [`SubmitError::Rejected`] on any other non-OK status.
    // cancel-safe: a cancelled submit future resolves to
    // SubmitError::Ambiguous through the pending-map cleanup, never "lost"
    // (core section 5).
    #[inline]
    pub async fn submit(&self, line: &str, submit: SubmitSm) -> Result<SubmitOk, SubmitError> {
        // The session is not bound: the request is never written. The
        // borrow ends before the await below (no borrow across an await).
        if !matches!(
            *lock(&self.shared.current),
            SessionState::Bound {
                tlvs_allowed: _,
                version: _,
            }
        ) {
            return Err(SubmitError::NotBound);
        }
        let (response_tx, response_rx) = oneshot::channel();
        let request = SubmitRequest {
            line: line.to_owned(),
            submit,
            response_tx,
        };
        // A failed `send` is `NotBound` too: the request never reaches the
        // session.
        if self.submit_tx.send(request).await.is_err() {
            return Err(SubmitError::NotBound);
        }
        // The session owns the deadline (plan §R4.8): a vanished response
        // resolves to `Ambiguous`, never "lost".
        let outcome = match response_rx.await {
            Ok(outcome) => outcome,
            Err(_err) => {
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
            SubmitOutcome::NotSent => Err(SubmitError::NotBound),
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

    /// Resolves when the session task has ended.
    ///
    /// The session task owns the only receiver of the submit channel, so
    /// this future is ready when the task has ended: after a graceful stop,
    /// but also after a panic. The event channel does not show it, because
    /// the shared state holds a sender.
    // cancel-safe: it only waits for the end of the task.
    #[inline]
    pub async fn closed(&self) {
        self.submit_tx.closed().await;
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
        let shared = Arc::new(SessionShared {
            pending: Mutex::new(HashMap::new()),
            sequence: AtomicU32::new(SequenceNumber::MIN),
            state: state_tx,
            current: Mutex::new(SessionState::Disconnected),
            events: events_tx,
            events_rx: Mutex::new(Some(events_rx)),
            writer_tx,
            throttle_until: Mutex::new(None),
            metrics: config.metrics.clone(),
            line: config.line.clone(),
            auto_version: AtomicU32::new(u32::from(config.interface_version)),
            connection: AtomicU64::new(0),
            attempt: AtomicU32::new(0),
        });
        let handle = SessionHandle {
            shared: Arc::clone(&shared),
            submit_tx,
        };

        // The connection task: FramedRead over the codec, dispatch by
        // sequence. It owns the stream and writes every queued `Outbound`
        // (the graceful stop runs on the bound connection itself and writes
        // the final `unbind` there).
        let reader_shared = Arc::clone(&shared);
        let reader_connector = Arc::clone(connector);
        let _reader_task = tokio::spawn(async move {
            reader_loop(
                reader_shared,
                reader_connector,
                config,
                jitter,
                cancel,
                submit_rx,
                writer_rx,
            )
            .await;
        });

        handle
    }
}

/// Writes one queued response on the running connection.
///
/// A response of an old connection is dropped (that connection is gone,
/// the MC sends the PDU again). Returns `false` when the transport failed
/// (the peer closed).
// NOT cancel-safe: a cancelled write may leave half a frame on the wire; the
// caller then drops the connection.
async fn write_response(
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    outbound: &Outbound,
    connection: u64,
) -> bool {
    if outbound.connection != connection {
        tracing::debug!("smpp: a response of an old connection is dropped");
        return true;
    }
    let written = write_command(framed, &outbound.command, outbound.tlvs_allowed).await;
    match written {
        Written::Yes => true,
        Written::NotEncodable => {
            tracing::error!("smpp: a PDU could not be encoded");
            true
        }
        Written::Broken => false,
    }
}

/// The outcome of one [`write_command`]: the frame was written, the PDU
/// could not be encoded, or the transport failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Written {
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
// NOT cancel-safe: a cancelled write may leave half a frame on the wire; the
// caller then drops the connection.
pub(crate) async fn write_command(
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

/// The outcome of one connect attempt (plan §R4.8).
#[derive(Debug)]
enum ConnectOutcome {
    /// The connect produced a stream.
    Stream(BoxedStream),
    /// The session is stopping during the connect: end as during the
    /// backoff.
    Stopped,
    /// The connect failed or timed out: like a failed connect.
    IoError,
}

/// Connects with `bind_timeout` and the cancel token (plan §R4.8): a
/// cancel stops as during the backoff, a timeout or a failed connect is
/// an `IoError`.
// cancel-safe: a cancelled connect drops the unfinished stream.
async fn connect_with_timeout(
    shared: &SessionShared,
    connector: &dyn Connector,
    config: &SessionConfig,
    cancel: &CancellationToken,
) -> ConnectOutcome {
    let connected = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            // The session is stopping during the connect: end as
            // during the backoff (plan §R4.8).
            shared.set_state(SessionState::Disconnected);
            shared
                .emit(SessionEvent::Disconnected {
                    reason: DisconnectReason::Stopped,
                })
                .await;
            return ConnectOutcome::Stopped;
        }
        connected = timeout(config.timers.bind_timeout, connector.connect()) => connected,
    };
    let Ok(stream) = connected else {
        // The connect failed or timed out: like a failed connect.
        shared.set_state(SessionState::Disconnected);
        shared
            .emit(SessionEvent::Disconnected {
                reason: DisconnectReason::IoError,
            })
            .await;
        return ConnectOutcome::IoError;
    };
    let Ok(streamed) = stream else {
        shared.set_state(SessionState::Disconnected);
        shared
            .emit(SessionEvent::Disconnected {
                reason: DisconnectReason::IoError,
            })
            .await;
        return ConnectOutcome::IoError;
    };
    ConnectOutcome::Stream(streamed)
}

/// The graceful stop (plan §R4.8): stop accepting submits, wait up to
/// `shutdown_grace` for in-flight responses, send `unbind`, wait for
/// `unbind_resp` up to `UNBIND_RESP_TIMEOUT`, close.
///
/// The task that owns the bound connection runs this: the `unbind` is
/// written on the bound connection itself, the in-flight submits are
/// awaited during the grace, and the `unbind_resp` ends the stop.
// NOT cancel-safe: a cancelled stop may leave half a frame on the wire and
// open submits without an answer; the caller drops the connection.
async fn graceful_stop(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    tlvs_allowed: bool,
    connection: u64,
    writer_rx: &mut mpsc::Receiver<Outbound>,
) {
    shared.set_state(SessionState::Unbinding);
    // Phase 1: wait up to `shutdown_grace` for the in-flight responses
    // (the pending map empties when every response lands; the map is
    // checked before every turn).
    let grace_end = Instant::now()
        .checked_add(config.timers.shutdown_grace)
        .unwrap_or_else(Instant::now);
    loop {
        let empty = {
            let pending = lock(&shared.pending);
            pending.is_empty()
        };
        if empty {
            break;
        }
        tokio::select! {
            biased;
            frame = framed.next() => {
                let stop = match frame {
                    Some(Ok(command)) => {
                        dispatch(shared, config, framed, command, tlvs_allowed, connection).await
                    }
                    Some(Err(_)) | None => true,
                };
                if stop {
                    drain_pending(shared);
                    return;
                }
            }
            outbound = writer_rx.recv() => {
                // The shared state holds a sender, so `None` cannot happen.
                let Some(queued) = outbound else {
                    drain_pending(shared);
                    return;
                };
                let written = write_response(framed, &queued, connection).await;
                if !written {
                    // The transport failed (the peer closed): end the stop.
                    drain_pending(shared);
                    return;
                }
            }
            () = sleep_until(grace_end) => break,
        }
    }
    // Unanswered in-flight submits become Ambiguous (§R4.8).
    drain_pending(shared);
    // Write every response the queue still yields before the unbind.
    while let Ok(queued) = writer_rx.try_recv() {
        let _written = write_response(framed, &queued, connection).await;
    }
    // Send the unbind on the bound connection, wait for `unbind_resp` up
    // to `UNBIND_RESP_TIMEOUT` (§R4.8).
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
    let unbind_written = write_command(framed, &unbind, tlvs_allowed).await;
    if unbind_written != Written::Yes {
        return;
    }
    // Phase 2: wait for the `unbind_resp` (other commands go to
    // `dispatch`); the peer closing ends the stop.
    let _wait = timeout(UNBIND_RESP_TIMEOUT, async {
        loop {
            tokio::select! {
                frame = framed.next() => {
                    let Some(next_frame) = frame else {
                        break;
                    };
                    match next_frame {
                        Ok(command) => {
                            if matches!(command.pdu, Pdu::UnbindResp) {
                                break;
                            }
                            let _close =
                                dispatch(shared, config, framed, command, tlvs_allowed, connection)
                                    .await;
                        }
                        Err(_) => break,
                    }
                }
                outbound = writer_rx.recv() => {
                    // The shared state holds a sender, so `None` cannot happen.
                    let Some(queued) = outbound else {
                        break;
                    };
                    let written = write_response(framed, &queued, connection).await;
                    if !written {
                        // The transport failed (the peer closed): end the stop.
                        break;
                    }
                }
            }
        }
    })
    .await;
}

/// The connection task (plan §R4.8): the connection lifecycle, bind
/// negotiation, dispatch, timers, reconnect and the queued responses.
// NOT cancel-safe: it runs as its own task and ends through the cancel token.
async fn reader_loop(
    shared: Arc<SessionShared>,
    connector: Arc<dyn Connector>,
    config: SessionConfig,
    jitter: Arc<dyn JitterSource>,
    cancel: CancellationToken,
    mut submit_rx: mpsc::Receiver<SubmitRequest>,
    mut writer_rx: mpsc::Receiver<Outbound>,
) {
    loop {
        if !wait_for_backoff(&shared, &config, jitter.as_ref(), &cancel, &mut submit_rx).await {
            // The session is stopping: end disconnected.
            shared.set_state(SessionState::Disconnected);
            shared
                .emit(SessionEvent::Disconnected {
                    reason: DisconnectReason::Stopped,
                })
                .await;
            break;
        }
        // One more connection: the counter grows per connection
        // (plan §R4.8). The backoff future is rebuilt AFTER
        // `connection_loop` returned, when the counter is known.
        let _before_connect =
            shared
                .attempt
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |attempt| {
                    Some(attempt.saturating_add(1))
                });
        shared.set_state(SessionState::Connecting);
        let connect_outcome =
            connect_with_timeout(&shared, connector.as_ref(), &config, &cancel).await;
        let ConnectOutcome::Stream(stream) = connect_outcome else {
            match connect_outcome {
                ConnectOutcome::Stopped => break,
                ConnectOutcome::IoError => continue,
                ConnectOutcome::Stream(_stream) => {}
            }
            continue;
        };
        let outcome = connection_loop(
            &shared,
            &config,
            stream,
            &mut submit_rx,
            &mut writer_rx,
            &cancel,
        )
        .await;
        match outcome {
            ConnectionOutcome::Stopped => {
                // The graceful stop completed: end disconnected.
                shared.set_state(SessionState::Disconnected);
                refuse_queued(&mut submit_rx);
                shared
                    .emit(SessionEvent::Disconnected {
                        reason: DisconnectReason::Stopped,
                    })
                    .await;
                break;
            }
            ConnectionOutcome::Dropped => {
                shared.set_state(SessionState::Disconnected);
                refuse_queued(&mut submit_rx);
                shared
                    .emit(SessionEvent::Disconnected {
                        reason: DisconnectReason::Closed,
                    })
                    .await;
            }
            ConnectionOutcome::InvalidLength => {
                shared.set_state(SessionState::Disconnected);
                refuse_queued(&mut submit_rx);
                shared
                    .emit(SessionEvent::Disconnected {
                        reason: DisconnectReason::InvalidCommandLength,
                    })
                    .await;
            }
        }
        // The backoff counter is known only now (§R4.8): a successful
        // bind stored 0, so the next reconnect waits `reconnect_min`
        // (the first reconnect after a bound connection), and a second
        // failure in a row waits twice that. The counter is at least 1
        // before the next backoff: a gateway that binds and closes at
        // once is not hit in a tight loop. The backoff future is created
        // in `wait_for_backoff`, in one place, from the counter; a failed
        // connect has already counted.
        let _previous = shared.attempt.fetch_max(1, Ordering::Relaxed);
    }
}

/// Waits for the reconnect backoff (plan §R4.8).
///
/// During the wait the queued submits are refused at once, without
/// starting the backoff again. Returns `true` when the backoff elapsed
/// and the session should connect, `false` when the session is stopping.
// cancel-safe: it awaits only sleeps and `recv`; a cancelled backoff is
// rebuilt from the counter, a submit received in this select is refused in
// the arm body, and a submit still queued when the cancel branch wins
// (`biased;`) stays in the channel and ends with the session.
async fn wait_for_backoff(
    shared: &SessionShared,
    config: &SessionConfig,
    jitter: &dyn JitterSource,
    cancel: &CancellationToken,
    submit_rx: &mut mpsc::Receiver<SubmitRequest>,
) -> bool {
    let attempt = shared.attempt.load(Ordering::Relaxed);
    let mut backoff = Box::pin(reconnect_backoff(attempt, config, jitter));
    let mut submits_closed = false;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return false,
            request = submit_rx.recv(), if !submits_closed => match request {
                Some(next_request) => drop(next_request.response_tx.send(SubmitOutcome::NotSent)),
                None => submits_closed = true,
            },
            () = &mut backoff => return true,
        }
    }
}

/// The equal-jitter backoff sleep for attempt `n` (plan §R4.8).
// cancel-safe: it only sleeps.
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

/// Waits for the `bind_resp` (§R4.1, §R4.8): a cancel stops without an
/// unbind (nothing was bound), an elapsed timeout drops the connection.
///
/// # Errors
///
/// Returns how the connection ends when no response arrived.
// NOT cancel-safe: a cancelled wait may lose a frame; the caller then drops
// the connection.
async fn read_bind_response(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    cancel: &CancellationToken,
    bind_version: u8,
) -> Result<Command, ConnectionOutcome> {
    let bind_wait = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(ConnectionOutcome::Stopped),
        response = timeout(config.timers.bind_timeout, framed.next()) => response,
    };
    match bind_wait {
        Ok(Some(Ok(command))) => Ok(command),
        Ok(Some(Err(error))) => {
            // The peer lied about lengths: close and reconnect (§R4.5).
            nack_invalid_length(framed, &error).await;
            Err(ConnectionOutcome::InvalidLength)
        }
        Ok(None) => {
            // The connection closed before the bind response: the auto
            // mode falls back to 0x34 too (§R4.1).
            remember_fallback(shared, config, bind_version);
            Err(ConnectionOutcome::Dropped)
        }
        // The bind response did not arrive within `bind_timeout`.
        Err(_elapsed) => Err(ConnectionOutcome::Dropped),
    }
}

/// One connection: bind, then read/dispatch until the connection drops.
// NOT cancel-safe: a cancelled loop may leave half a frame on the wire; it ends
// through the cancel token.
#[expect(
    clippy::too_many_lines,
    reason = "the connection loop is one state machine; splitting it hides the flow"
)]
async fn connection_loop(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    mut stream: BoxedStream,
    submit_rx: &mut mpsc::Receiver<SubmitRequest>,
    writer_rx: &mut mpsc::Receiver<Outbound>,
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
    let bind_response =
        match read_bind_response(shared, config, &mut framed, cancel, bind_version).await {
            Ok(command) => command,
            Err(outcome) => return outcome,
        };
    let Some(negotiated) = negotiate_bind(shared, config, bind_version, &bind_response) else {
        // The bind failed: close, back off, rebind with the fallback.
        return ConnectionOutcome::Dropped;
    };
    // The backoff counter starts again after a successful bind (§R4.8).
    shared.attempt.store(0, Ordering::Relaxed);
    refuse_queued(submit_rx);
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
    // The enquire_link response deadline (§R4.8): `Some` while an
    // enquire_link waits for an answer, `None` otherwise.
    let mut enquire_deadline: Option<Instant> = None;
    loop {
        // The window (plan §R4.8): at most `config.window` outstanding
        // requests, and no submit is written while a throttle pause runs.
        let (window_open, earliest_deadline) = {
            let pending = lock(&shared.pending);
            let open = pending.len()
                < usize::try_from(config.window)
                    .unwrap_or(1_usize)
                    .max(1_usize);
            let earliest = pending.values().map(|request| request.deadline).min();
            drop(pending);
            (open, earliest)
        };
        let throttle = *lock(&shared.throttle_until);
        let wake = match (earliest_deadline, throttle) {
            (Some(deadline), Some(until)) => Some(deadline.min(until)),
            (Some(deadline), None) => Some(deadline),
            (None, Some(until)) => Some(until),
            (None, None) => None,
        };
        let may_submit = window_open && throttle.is_none();
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                graceful_stop(
                    shared,
                    config,
                    &mut framed,
                    negotiated.tlvs_allowed,
                    connection,
                    writer_rx,
                )
                .await;
                return ConnectionOutcome::Stopped;
            }
            outbound = writer_rx.recv() => {
                // The shared state holds a sender, so `None` cannot happen.
                let Some(queued) = outbound else {
                    drain_pending(shared);
                    return ConnectionOutcome::Dropped;
                };
                let written = write_response(&mut framed, &queued, connection).await;
                if !written {
                    // The transport failed (the peer closed): the connection
                    // is dropped.
                    drain_pending(shared);
                    refuse_queued(submit_rx);
                    return ConnectionOutcome::Dropped;
                }
            }
            frame = framed.next() => {
                let Some(next_frame) = frame else {
                    // The connection dropped: every in-flight submit becomes
                    // Ambiguous (§R4.8, Metis B4).
                    drain_pending(shared);
                    refuse_queued(submit_rx);
                    return ConnectionOutcome::Dropped;
                };
                match next_frame {
                    Ok(command) => {
                        // Every frame that arrives and decodes proves that
                        // the peer is alive (§R4.8): the idle timer starts
                        // again and a pending enquire_link_resp is no longer
                        // waited for.
                        enquire_deadline = None;
                        idle.reset();
                        let close = dispatch(
                            shared,
                            config,
                            &mut framed,
                            command,
                            negotiated.tlvs_allowed,
                            connection,
                        )
                        .await;
                        if close {
                            // The MC unbound: close and reconnect (§R4.8).
                            drain_pending(shared);
                            refuse_queued(submit_rx);
                            return ConnectionOutcome::Dropped;
                        }
                    }
                    Err(error) => {
                        nack_invalid_length(&mut framed, &error).await;
                        // A peer that lies about lengths is not trusted
                        // further (§R4.5).
                        drain_pending(shared);
                        refuse_queued(submit_rx);
                        return ConnectionOutcome::InvalidLength;
                    }
                }
            }
            request = submit_rx.recv(), if may_submit => {
                let Some(next_request) = request else {
                    drain_pending(shared);
                    refuse_queued(submit_rx);
                    return ConnectionOutcome::Dropped;
                };
                let submitted = handle_submit(
                    shared,
                    config,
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
                    refuse_queued(submit_rx);
                    return ConnectionOutcome::Dropped;
                }
            }
            () = wait_until(wake) => {
                // The deadline or the throttle pause expired: the expired
                // requests resolve `Ambiguous` and the pause ends (plan
                // §R4.8). The loop never sleeps for the throttle: reading
                // goes on.
                expire_pending(shared);
            }
            () = wait_until(enquire_deadline) => {
                // The enquire_link went unanswered within
                // `response_timeout`: the connection is dropped and the
                // session reconnects (§R4.8).
                tracing::warn!("smpp: no enquire_link_resp, reconnecting");
                drain_pending(shared);
                refuse_queued(submit_rx);
                return ConnectionOutcome::Dropped;
            }
            _ = idle.tick() => {
                // The idle enquire_link timer (§R4.8): only sent while no
                // enquire_link waits for an answer.
                if enquire_deadline.is_none() {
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
                        Written::Yes => {
                            // The peer has `response_timeout` to answer the
                            // enquire_link (§R4.8).
                            enquire_deadline = Instant::now()
                                .checked_add(config.timers.response_timeout);
                        }
                        Written::NotEncodable => {
                            tracing::error!("smpp: a PDU could not be encoded");
                        }
                        Written::Broken => {
                            // The transport failed (the peer closed): the connection
                            // is dropped.
                            drain_pending(shared);
                            refuse_queued(submit_rx);
                            return ConnectionOutcome::Dropped;
                        }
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
        shared.record_submit_outcome(&request.line, &SubmitOutcome::Ambiguous);
        drop(request.responder.send(SubmitOutcome::Ambiguous));
    }
}

/// Expires every pending request whose deadline passed (plan §R4.8): the
/// request resolves [`SubmitOutcome::Ambiguous`]. A throttle pause that is
/// over is cleared, so the next submit is written at once.
fn expire_pending(shared: &Arc<SessionShared>) {
    let now = Instant::now();
    let mut pending = lock(&shared.pending);
    let expired: Vec<(u32, PendingRequest)> = pending
        .extract_if(|_sequence, request| request.deadline <= now)
        .collect();
    drop(pending);
    for (_sequence, request) in expired {
        shared.record_submit_outcome(&request.line, &SubmitOutcome::Ambiguous);
        drop(request.responder.send(SubmitOutcome::Ambiguous));
    }
    let mut throttle = lock(&shared.throttle_until);
    if throttle.is_some_and(|until| until <= now) {
        *throttle = None;
    }
}

/// Sleeps until `deadline` (plan §R4.8); `None` sleeps forever.
// cancel-safe: it only sleeps.
async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(until) => sleep_until(until).await,
        None => pending().await,
    }
}

/// Answers every queued request with [`SubmitOutcome::NotSent`]: a submit
/// the caller was told anything about is never written later (plan §R4.8).
fn refuse_queued(submit_rx: &mut mpsc::Receiver<SubmitRequest>) {
    while let Ok(request) = submit_rx.try_recv() {
        drop(request.response_tx.send(SubmitOutcome::NotSent));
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
        remember_fallback(shared, config, bind_version);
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

/// Remembers the §R4.1 fallback: an auto bind that failed (a non-`ESME_ROK`
/// status or a connection close before the bind response) rebinds with
/// 0x34 for the process lifetime.
fn remember_fallback(shared: &SessionShared, config: &SessionConfig, bind_version: u8) {
    if config.auto_version && bind_version == AUTO_VERSION {
        shared
            .auto_version
            .store(u32::from(AUTO_FALLBACK_VERSION), Ordering::Relaxed);
    }
}

/// Emits an inbound message with its [`Acker`] (plan §R4.8).
// NOT cancel-safe: a cancelled emit drops the event; the dropped `Acker`
// answers `ESME_RX_T_APPN` and the MC sends the PDU again.
async fn emit_delivery(
    shared: &Arc<SessionShared>,
    command: Command,
    tlvs_allowed: bool,
    connection: u64,
) {
    let ack = Acker::new(shared.writer_tx.clone(), &command, tlvs_allowed, connection);
    shared
        .emit(SessionEvent::Deliver {
            command: Box::new(command),
            ack,
        })
        .await;
}

/// Answers a frame whose `command_length` is out of range with
/// `generic_nack` (sequence number 0, `ESME_RINVCMDLEN`, §R4.5); the caller
/// closes the connection afterwards, so a failed write is not an error.
// cancel-safe: the connection is closed after it in every case.
async fn nack_invalid_length(
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    error: &CodecError,
) {
    if !matches!(
        error,
        CodecError::Decode(DecodeError::InvalidCommandLength(_, _))
    ) {
        return;
    }
    let nack = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::GenericNack),
            CommandStatus::Known(KnownStatus::EsmeRinvCmdLen),
            0_u32,
        ),
        Pdu::GenericNack,
    );
    // Bounded: a peer that does not read must not hold up the reconnect.
    let _written = timeout(NACK_WRITE_TIMEOUT, write_command(framed, &nack, false)).await;
}

/// Dispatches one inbound PDU (plan §R4.8).
///
/// Returns `true` when the connection must close: the MC unbind
/// (§R4.8: `unbind` -> `unbind_resp`, then close and reconnect) or a
/// write failure (the peer closed the connection).
// NOT cancel-safe: a cancelled answer may leave half a frame on the wire.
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
    connection: u64,
) -> bool {
    shared.record_pdu(Direction::Inbound, command.header.command_id);
    match &command.pdu {
        Pdu::DeliverSm(_) | Pdu::DataSm(_) => {
            // Inbound deliver_sm/data_sm: emit as an event with an Acker
            // (§R4.8); responses may go out of order.
            emit_delivery(shared, command, tlvs_allowed, connection).await;
        }
        Pdu::Unknown {
            command_id,
            body: _,
        } if is_delivery_request(*command_id) => {
            // The body cannot be decoded: the consumer stores the raw PDU
            // and acknowledges it (§R4.13).
            tracing::warn!("smpp: the body of an inbound message could not be decoded");
            emit_delivery(shared, command, tlvs_allowed, connection).await;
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
        shared.record_submit_outcome(&request.line, &outcome);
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

/// Handles one submit request (plan §R4.8): the sequence number, the
/// response deadline and the pending map. The window and the throttle
/// pause are checked by the connection loop before this runs.
///
/// Returns `false` when the write failed (the peer closed the connection).
// NOT cancel-safe: a cancelled write may leave half a frame on the wire; the
// caller then drops the connection.
async fn handle_submit(
    shared: &Arc<SessionShared>,
    config: &SessionConfig,
    framed: &mut Framed<&mut BoxedStream, SmppFrameCodec>,
    request: SubmitRequest,
    tlvs_allowed: bool,
) -> bool {
    // The caller is gone: nothing is sent.
    if request.response_tx.is_closed() {
        return true;
    }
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
    // The per-request response deadline (plan §R4.8): the session expires
    // the request at this instant.
    let deadline = Instant::now()
        .checked_add(config.timers.response_timeout)
        .unwrap_or_else(Instant::now);
    {
        let mut pending = lock(&shared.pending);
        let _inserted = pending.insert(
            sequence,
            PendingRequest {
                line: request.line,
                responder: request.response_tx,
                deadline,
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
