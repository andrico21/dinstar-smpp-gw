//! The scriptable fake SMSC (plan §R18.5): serves one connection over any
//! `AsyncRead + AsyncWrite` and walks a [`ScriptStep`] sequence.

use alloc::sync::Arc;
use core::{fmt, time::Duration};
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindResponse, Command, CommandId, CommandStatus, DecodeError, DeliverSmResponse, EncodeOptions,
    Header, KnownCommand, KnownStatus, MessageResponse, Pdu, decode_pdu, encode_pdu_with_length,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::{Notify, oneshot},
    task::JoinHandle,
    time::{error::Elapsed, sleep, timeout},
};

use crate::{
    error::{FakeSmscError, PduShape},
    fixtures::fixture_header_len,
    script::ScriptStep,
};

/// The steps of one connection script, in order.
pub type Script = Vec<ScriptStep>;

/// The default `max_pdu_len` of the fake SMSC (S5 section 5.2.11).
pub const DEFAULT_MAX_PDU_LEN: u32 = 66_560;

/// The maximum number of connections one fake serves, as a `u32`.
///
/// Plan §R18.5: the session reconnects after every `DropConnection`, so the
/// fake re-accepts the same script on every connection up to this bound.
const MAX_CONNECTIONS_U32: u32 = 8_u32;

/// The drain-loop read timeout (plan §R18.5).
///
/// The fake gives the client a short window to send its in-flight replies
/// after the script ends, then closes. The timeout is a bound, not a
/// deadline: a frame that arrives within it is still read and recorded.
const DRAIN_TIMEOUT: Duration = Duration::from_millis(100);

/// The poll interval of [`FakeSmsc::wait_for`].
///
/// The wait re-checks the predicate on every poll instead of relying on a
/// `Notify` (a notification recorded between the predicate check and the
/// `notified()` registration is lost, which starves the wait under paused
/// time).
const WAIT_FOR_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// A received PDU frame together with its raw bytes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReceivedPdu {
    /// The decoded PDU; `None` when the frame's `command_length` lies
    /// (S5 section 5.2.11) and the body could not be decoded.
    pub command: Option<Command>,
    /// The raw frame bytes, exactly as received.
    pub raw: Bytes,
}

/// The shared state of a [`FakeSmsc`] handle and its server task.
struct Shared {
    /// Every PDU received from the client, in arrival order.
    received: Mutex<Vec<ReceivedPdu>>,
    /// The sequence number the next PDU written to the client carries.
    next_sequence: Mutex<u32>,
    /// Notified after every recorded PDU.
    recorded: Notify,
    /// The outcome of the server task, resolved when the script ends (the
    /// reconnect loop keeps serving after a `DropConnection`).
    done: Mutex<Option<oneshot::Sender<Result<(), FakeSmscError>>>>,
    /// The outcome channel of the server task: the handle's `done()`
    /// receiver, taken once.
    done_rx: Mutex<Option<oneshot::Receiver<Result<(), FakeSmscError>>>>,
    /// The server half of the CURRENT connection (the registry hands out a
    /// fresh pair per connection; the fake re-takes it after every
    /// `DropConnection`).
    stream: Mutex<Option<SharedStream>>,
    /// The script the fake walks on every connection.
    script: Vec<ScriptStep>,
    /// The maximum PDU length the fake accepts from the client.
    max_pdu_len: u32,
    /// Rotates the transport to a fresh pair after a `DropConnection`
    /// (the registry hands out a fresh pair per connection). Called by
    /// `run_connections` AFTER `run_script` returns, so the drain reads
    /// the OLD stream (the session's in-flight replies land there).
    rotate: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("received", &self.received)
            .field("next_sequence", &self.next_sequence)
            .field("done", &self.done)
            .field("done_rx", &self.done_rx)
            .field("stream", &self.stream)
            .field("script", &self.script)
            .field("max_pdu_len", &self.max_pdu_len)
            .field("rotate", &lock(&self.rotate).as_ref().map(|_| "..."))
            .finish_non_exhaustive()
    }
}

/// A boxed transport stream: the fake serves the current connection's
/// server half and re-takes it from the registry after every
/// `DropConnection`.
type SharedStream = Box<dyn Stream>;

/// The supertrait of the fake's transport stream: any
/// `AsyncRead + AsyncWrite + Unpin + Send + Debug` stream boxes into a
/// [`SharedStream`].
trait Stream: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug> Stream for T {}

/// The outcome of one connection: the script ran to completion, or a step
/// failed.
#[derive(Debug)]
enum ConnectionOutcome {
    /// The script ran to completion (the last step was `DropConnection`).
    Completed,
    /// A script step failed: the connection ends with the error.
    Failed(FakeSmscError),
}

/// The outcome of one connection script: the script ran to completion, or a
/// step failed with its error.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ScriptOutcome {
    /// Every step ran and the connection closed as scripted.
    Completed,
    /// A step failed with this error.
    Failed(FakeSmscError),
}

impl PartialEq for ScriptOutcome {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Completed, Self::Completed) => true,
            (Self::Failed(left), Self::Failed(right)) => left.to_string() == right.to_string(),
            _ => false,
        }
    }
}

/// The scriptable fake SMSC.
///
/// One fake serves the client's connections. The connection is any
/// `AsyncRead + AsyncWrite`: a `tokio::io::duplex` pair, a TCP stream or a
/// TLS stream all work. The fake walks a [`ScriptStep`] sequence:
/// `Expect*` steps wait for the matching client PDU, `Respond*`/`Inject*`/
/// `Send*` steps write a PDU back, and `DropConnection` closes the
/// connection. The session reconnects after every `DropConnection`, so the
/// fake re-accepts the same script on every connection (up to
/// `MAX_CONNECTIONS_U32`). Every received PDU is recorded;
/// [`FakeSmsc::wait_for`] blocks until a predicate holds.
///
/// # Example
///
/// ```no_run
/// # use std::time::Duration;
/// # use bytes::Bytes;
/// # use dsgw_smpp_codec::KnownStatus;
/// # use dsgw_testkit::{FakeSmsc, ScriptStep};
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
/// let fake = FakeSmsc::spawn(
///     server_stream,
///     vec![
///         ScriptStep::ExpectBind {
///             version: 0x34,
///             respond_status: KnownStatus::EsmeRok,
///             system_id: Bytes::from_static(b"mc"),
///             tlvs: Vec::new(),
///         },
///         ScriptStep::ExpectEnquireLink,
///         ScriptStep::DropConnection,
///     ],
/// );
/// let _ = &client_stream;
/// let _ = fake
///     .wait_for(|pdus| pdus.len() >= 1, Duration::from_secs(1))
///     .await;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct FakeSmsc {
    /// The shared state.
    shared: Arc<Shared>,
    /// The maximum PDU length the fake accepts from the client.
    max_pdu_len: u32,
    /// The server task's handle: the fake stays alive while the client
    /// keeps using it (the session reconnects on the same transport).
    #[expect(
        dead_code,
        reason = "the handle keeps the task alive; nothing reads it"
    )]
    task: Arc<JoinHandle<()>>,
    /// Resolves when the server task finishes, with its outcome.
    ///
    /// Unlike [`FakeSmsc::done`] (a one-shot receiver that races the
    /// script's end), this resolves even when the fake keeps serving the
    /// session's reconnects on the same transport.
    served: Mutex<Option<oneshot::Receiver<()>>>,
}

impl FakeSmsc {
    /// Spawns the fake SMSC over `stream` and returns its handle.
    ///
    /// The server task runs until the script is exhausted, the script
    /// fails, or the client closes the connection.
    #[must_use]
    #[inline]
    pub fn spawn<S>(stream: S, script: Vec<ScriptStep>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug + 'static,
    {
        Self::with_max_pdu_len(stream, script, DEFAULT_MAX_PDU_LEN)
    }

    /// Spawns the fake SMSC over `stream` with a custom `max_pdu_len`.
    #[must_use]
    #[inline]
    pub fn with_max_pdu_len<S>(stream: S, script: Vec<ScriptStep>, max_pdu_len: u32) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug + 'static,
    {
        let (done_tx, done_rx) = oneshot::channel();
        let shared = Arc::new(Shared {
            received: Mutex::new(Vec::new()),
            next_sequence: Mutex::new(1_u32),
            recorded: Notify::new(),
            done: Mutex::new(Some(done_tx)),
            done_rx: Mutex::new(Some(done_rx)),
            stream: Mutex::new(Some(Box::new(stream))),
            script,
            max_pdu_len,
            rotate: Mutex::new(None),
        });
        let task_shared = Arc::clone(&shared);
        let (served_tx, served_rx) = oneshot::channel();
        let task = Arc::new(tokio::spawn(async move {
            let _outcome = run_connections(task_shared).await;
            let _send = served_tx.send(());
        }));
        Self {
            shared,
            max_pdu_len,
            task,
            served: Mutex::new(Some(served_rx)),
        }
    }

    /// The maximum PDU length the fake accepts from the client.
    #[must_use]
    #[inline]
    pub const fn max_pdu_len(&self) -> u32 {
        self.max_pdu_len
    }

    /// Installs the transport-rotation callback: called by `run_connections`
    /// after every `DropConnection` (AFTER the drain), so the drain reads
    /// the OLD stream (the session's in-flight replies land there) and the
    /// next connection gets a fresh pair.
    #[inline]
    pub fn set_rotate<F>(&self, rotate: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut guard = lock(&self.shared.rotate);
        *guard = Some(Arc::new(rotate));
    }

    /// Every PDU received from the client so far, in arrival order.
    #[must_use]
    #[inline]
    pub fn received(&self) -> Vec<ReceivedPdu> {
        lock(&self.shared.received).clone()
    }

    /// The number of PDUs received from the client so far.
    #[must_use]
    #[inline]
    pub fn received_count(&self) -> usize {
        lock(&self.shared.received).len()
    }

    /// The sequence number the next PDU written to the client carries.
    #[must_use]
    #[inline]
    pub fn next_sequence(&self) -> u32 {
        *lock(&self.shared.next_sequence)
    }

    /// Blocks until `predicate` holds over the received PDUs, or `timeout`
    /// elapses.
    ///
    /// Returns `true` when the predicate held, `false` on timeout.
    ///
    /// The wait is poll-based (a short sleep between polls): a `Notify`-based
    /// wait loses the notification when a PDU is recorded between the
    /// predicate check and the `notified()` registration, which starves the
    /// wait under paused time (the session's reconnect backoff sleeps past
    /// the deadline).
    #[inline]
    pub async fn wait_for<F>(&self, predicate: F, timeout_duration: Duration) -> bool
    where
        F: Fn(&[ReceivedPdu]) -> bool,
    {
        let deadline = Instant::now()
            .checked_add(timeout_duration)
            .unwrap_or_else(deadline);
        loop {
            {
                let received = lock(&self.shared.received);
                if predicate(&received) {
                    return true;
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            sleep(WAIT_FOR_POLL_INTERVAL).await;
        }
    }

    /// Resolves when the server task finishes, with its outcome.
    ///
    /// The server task finishes when the script is exhausted, a step fails,
    /// or the client closes the connection. A fake whose script ends with a
    /// `DropConnection` serves the session's reconnects on the same
    /// transport: the task then stays alive until the connection bound
    /// (`MAX_CONNECTIONS_U32`) is reached or the client closes.
    ///
    /// The outcome is resolved as soon as the script ends (before the
    /// reconnect loop), so a test that awaits `done()` while the fake keeps
    /// serving its reconnects still resolves.
    ///
    /// # Errors
    ///
    /// Returns [`FakeSmscError::NoValue`] when the server task vanished
    /// before resolving its outcome.
    #[inline]
    pub async fn done(&self) -> Result<(), FakeSmscError> {
        let receiver_opt = lock(&self.shared.done_rx).take();
        let Some(receiver) = receiver_opt else {
            return Err(FakeSmscError::NoValue("server task vanished".to_owned()));
        };
        receiver
            .await
            .map_err(|_err| FakeSmscError::NoValue("server task vanished".to_owned()))?
    }

    /// Runs the server task to completion and returns its outcome.
    ///
    /// Unlike [`FakeSmsc::done`] (a one-shot receiver that races the
    /// script's end), this resolves even when the fake keeps serving the
    /// session's reconnects on the same transport.
    ///
    /// # Errors
    ///
    /// Returns [`FakeSmscError::NoValue`] when the server task vanished
    /// before resolving its outcome.
    #[inline]
    pub async fn serve(&self) -> Result<(), FakeSmscError> {
        let receiver_opt = lock(&self.served).take();
        let Some(receiver) = receiver_opt else {
            return Err(FakeSmscError::NoValue("server task vanished".to_owned()));
        };
        receiver
            .await
            .map_err(|_err| FakeSmscError::NoValue("server task vanished".to_owned()))?;
        self.done().await
    }

    /// Runs the server task to completion and returns its outcome as a
    /// [`ScriptOutcome`].
    ///
    /// The difference to [`FakeSmsc::serve`]: the outcome is a value the
    /// caller asserts on, not a `Result` the caller unwraps. A script that
    /// ran to completion is [`ScriptOutcome::Completed`]; a failed step is
    /// [`ScriptOutcome::Failed`] with its error. A vanished server task is
    /// [`ScriptOutcome::Failed`] with [`FakeSmscError::NoValue`].
    #[inline]
    pub async fn serve_outcome(&self) -> ScriptOutcome {
        let receiver_opt = lock(&self.served).take();
        let Some(receiver) = receiver_opt else {
            return ScriptOutcome::Failed(FakeSmscError::NoValue(
                "server task vanished".to_owned(),
            ));
        };
        match receiver.await {
            Ok(()) => {}
            Err(_err) => {
                return ScriptOutcome::Failed(FakeSmscError::NoValue(
                    "server task vanished".to_owned(),
                ));
            }
        }
        match self.done().await {
            Ok(()) => ScriptOutcome::Completed,
            Err(error) => ScriptOutcome::Failed(error),
        }
    }
}

/// A deadline `Instant` for the `checked_add` fallback (never reached).
fn deadline() -> Instant {
    Instant::now()
}

impl Shared {
    /// The outcome sender of the server task, taken out of the shared state
    /// (the sender is a field of the `Arc`-held state, so every send takes
    /// it; the script resolves the outcome exactly once).
    #[inline]
    fn done_send(&self) -> Option<oneshot::Sender<Result<(), FakeSmscError>>> {
        lock(&self.done).take()
    }
}

/// Locks a mutex, recovering from a poisoned lock (a fake never panics).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T>
where
    T: ?Sized,
{
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves the client's connections over `stream`.
///
/// The script runs on every connection (the session reconnects after every
/// `DropConnection`) until the script completes, a step fails, or the
/// connection bound is reached. The script cursor is shared across
/// connections: a `DropConnection` mid-script resumes the script at the
/// step after the drop on the next connection. The session's `unbind_resp`
/// (and any other in-flight reply) is drained after the script ends, so the
/// assertions see it.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn run_connections(shared: Arc<Shared>) -> Result<(), FakeSmscError> {
    let script = shared.script.clone();
    let max_pdu_len = shared.max_pdu_len;
    let mut cursor: usize = 0;
    let mut connections: u32 = 0;
    let mut resolved = false;
    loop {
        // The script runs on the CURRENT connection's stream: the registry
        // hands out a fresh duplex pair per connection, so the fake must
        // re-take the server half after every `DropConnection` (the
        // previous half is shut and the pair is recreated).
        let taken = lock(&shared.stream).take();
        let Some(mut stream) = taken else {
            // The registry holds no connection: the fake stops serving.
            if let Some(sender) = shared.done_send() {
                let _send = sender.send(Ok(()));
            }
            return Ok(());
        };
        let outcome = run_script(&mut stream, &script, cursor, max_pdu_len, &shared).await;
        // The connection ended: hand the (shut) half back so the next
        // iteration takes the fresh one.
        let _previous = lock(&shared.stream).replace(stream);
        // Rotate the transport to a fresh pair AFTER the drain (the drain
        // read the OLD stream, where the session's in-flight replies
        // landed). The next connection gets the fresh pair.
        let rotate = lock(&shared.rotate).clone();
        if let Some(rotate_fn) = rotate {
            rotate_fn();
        }
        let result = match outcome {
            Ok(result) => result,
            Err(error) => {
                // The script failed: resolve the outcome and finish.
                if let Some(sender) = shared.done_send() {
                    let _send = sender.send(Err(error.clone()));
                }
                return Err(error);
            }
        };
        cursor = result.cursor;
        match result.outcome {
            ConnectionOutcome::Completed => {
                connections = connections.saturating_add(1);
                if connections >= MAX_CONNECTIONS_U32 {
                    // The connection bound is reached: the fake stops serving.
                    if !resolved && let Some(sender) = shared.done_send() {
                        let _send = sender.send(Ok(()));
                    }
                    return Ok(());
                }
                if !ends_with_drop(&script) {
                    // The script's last step is terminal (the client closes
                    // after the script): the fake finishes.
                    if !resolved && let Some(sender) = shared.done_send() {
                        let _send = sender.send(Ok(()));
                    }
                    return Ok(());
                }
                if !resolved {
                    // The script ended: resolve the outcome now (the
                    // reconnect loop keeps serving, so a test that awaits
                    // `done()` while the fake serves its reconnects still
                    // resolves).
                    if let Some(sender) = shared.done_send() {
                        let _send = sender.send(Ok(()));
                    }
                    resolved = true;
                }
                // The connection dropped: the session reconnects on the same
                // transport (the test's connector hands out the one stream),
                // so the script resumes after the drop on the same stream.
            }
            ConnectionOutcome::Failed(error) => {
                if let Some(sender) = shared.done_send() {
                    let _send = sender.send(Err(error.clone()));
                }
                return Err(error);
            }
        }
    }
}

/// The result of one connection: the outcome plus the script cursor to
/// resume from on the next connection.
#[derive(Debug)]
struct ScriptResult {
    /// The connection outcome.
    outcome: ConnectionOutcome,
    /// The script cursor to resume from on the next connection.
    cursor: usize,
}

/// Runs the script over one connection from `cursor`, recording every
/// received PDU.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn run_script<S>(
    stream: &mut S,
    script: &[ScriptStep],
    cursor: usize,
    max_pdu_len: u32,
    shared: &Arc<Shared>,
) -> Result<ScriptResult, FakeSmscError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = BytesMut::new();
    let mut step_index: usize = cursor;
    while step_index < script.len() {
        let Some(step) = script.get(step_index) else {
            break;
        };
        if step.expects_pdu() {
            // Wait for the client's frame.
            let frame = match read_frame(stream, &mut buffer, max_pdu_len).await {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => return Err(error),
                None => {
                    // The client closed before the step's PDU arrived.
                    return Ok(ScriptResult {
                        outcome: ConnectionOutcome::Failed(FakeSmscError::NoValue(
                            "client closed".to_owned(),
                        )),
                        cursor: step_index,
                    });
                }
            };
            record(shared, &frame);
            if matches!(step, ScriptStep::ExpectRawFrame) {
                // The lying frame is recorded and echoed back to the client
                // (the session's reader only sees the fake's writes, so the
                // echo is what the session decodes); the script ends with
                // the frame's decode error (S5 section 5.2.11).
                write_raw(stream, &frame.raw).await?;
                let raw = frame.raw.clone();
                return Ok(ScriptResult {
                    outcome: ConnectionOutcome::Failed(
                        DecodeError::InvalidCommandLength(command_length_of(&raw), max_pdu_len)
                            .into(),
                    ),
                    cursor: step_index.saturating_add(1),
                });
            }
            let Some(command) = frame.command else {
                // The frame's `command_length` lies (S5 section 5.2.11):
                // the raw frame is recorded, the script ends with the
                // decode error.
                return Ok(ScriptResult {
                    outcome: ConnectionOutcome::Failed(
                        DecodeError::InvalidCommandLength(
                            command_length_of(&frame.raw),
                            max_pdu_len,
                        )
                        .into(),
                    ),
                    cursor: step_index,
                });
            };
            if is_enquire_link(&command) && !step.expects_enquire_link() {
                if matches!(step, ScriptStep::IgnoreEnquireLink) {
                    // The `IgnoreEnquireLink` step: the `enquire_link` is
                    // recorded and the cursor advances WITHOUT an answer.
                    step_index = step_index.saturating_add(1);
                    continue;
                }
                // The session's idle timer keeps the connection alive between
                // the scripted PDUs: answer the `enquire_link` and retry the
                // step (the cursor does not advance).
                answer_enquire_link(stream, &command, shared).await?;
                continue;
            }
            if let ScriptStep::ExpectDeliverResp { status } = step
                && matches!(command.pdu, Pdu::DeliverSmResp(_))
            {
                // The `ExpectDeliverResp` step: the client's
                // `deliver_sm_resp` must carry the scripted status; the
                // cursor advances on a match and the script ends with a
                // mismatch otherwise. Other responses are recorded and
                // skipped like any other client reply.
                if command.header.command_status == CommandStatus::Known(*status) {
                    step_index = step_index.saturating_add(1);
                    continue;
                }
                return Err(FakeSmscError::ScriptMismatch {
                    expected: "deliver_sm_resp",
                    received: "deliver_sm_resp",
                });
            }
            if is_response(&frame.raw)
                && !(matches!(step, ScriptStep::ExpectUnbind | ScriptStep::SendUnbind)
                    && is_unbind_resp(&command))
            {
                // The client's reply to an injected PDU (the session answers
                // every `deliver_sm` with a `deliver_sm_resp`): the scripted
                // steps answer requests, so the reply is recorded and
                // skipped (the cursor does not advance). The `ExpectUnbind`
                // and `SendUnbind` steps are the exceptions: the session's
                // `unbind_resp` carries the response bit and must advance
                // the cursor to the next step (the rebind of the reconnect
                // scenario). A reply that is NOT an `unbind_resp` (the
                // probe's `deliver_sm_resp` answering an injected deliver)
                // is skipped here too: only the `unbind_resp` advances the
                // cursor, so the probe's real `unbind` is not lost.
                continue;
            }
            if matches!(step, ScriptStep::ExpectUnbind) && is_unbind_resp(&command) {
                // The `ExpectUnbind` step: the session's `unbind_resp`
                // answer (the response bit set) advances the cursor to the
                // next step (the rebind of the reconnect scenario).
                step_index = step_index.saturating_add(1);
                continue;
            }
            let shape = PduShape::new(command.header.command_id, command.header.command_status);
            apply_expectation(step, &command, &shape, stream, shared).await?;
        } else if !writes_pdu(step) {
            // DropConnection: close the connection (the session's reader
            // sees EOF and reconnects); the script resumes after the drop on
            // the next connection.
            close_stream(stream).await?;
            // Drain the frames the client still has in flight (the session's
            // replies to the injected PDUs and its final unbind) BEFORE the
            // rotation, so the drain reads the OLD stream (where the
            // session's in-flight replies landed).
            drain_frames(stream, &mut buffer, max_pdu_len, shared).await;
            return Ok(ScriptResult {
                outcome: ConnectionOutcome::Completed,
                cursor: step_index.saturating_add(1),
            });
        } else {
            // A non-expecting write step (Inject*/Send*): write the PDU.
            let sequence = *lock(&shared.next_sequence);
            let command = step_pdu(step, sequence);
            write_command(stream, &command).await?;
            bump_sequence(shared);
        }
        step_index = step_index.saturating_add(1);
    }
    // The script is exhausted: drain the frames the client still has in
    // flight (the session's replies to the injected PDUs and its final
    // unbind), recording each like any other received PDU.
    drain_frames(stream, &mut buffer, max_pdu_len, shared).await;
    Ok(ScriptResult {
        outcome: ConnectionOutcome::Completed,
        cursor: step_index,
    })
}

/// Drains the frames the client still has in flight, recording each like
/// any other received PDU.
///
/// The drain is bounded: a frame that arrives within `DRAIN_TIMEOUT` is
/// read and recorded; when the client goes quiet the loop ends. A frame
/// that arrives with its `command_length` already in the buffer is recorded
/// and consumed immediately: the drain must not wait for the rest of the
/// frame (the session's `unbind_resp` can be split across writes, and the
/// quiet bound must not cut the frame short).
async fn drain_frames<S>(
    stream: &mut S,
    buffer: &mut BytesMut,
    max_pdu_len: u32,
    shared: &Arc<Shared>,
) where
    S: AsyncRead + Unpin,
{
    loop {
        if buffer.len() >= fixture_header_len() {
            let declared = match buffer.get(..4) {
                Some(head) => u32::from_be_bytes(head.try_into().unwrap_or([0_u8; 4])),
                None => {
                    return;
                }
            };
            let declared_usize: usize = usize::try_from(declared).unwrap_or(usize::MAX);
            if buffer.len() >= declared_usize {
                let raw = buffer.split_to(declared_usize).freeze();
                let command = decode_pdu(&raw, max_pdu_len).ok();
                record(shared, &ReceivedPdu { command, raw });
                continue;
            }
        }
        match read_frame_bounded(stream, buffer, max_pdu_len).await {
            Ok(Some(Ok(frame))) => {
                record(shared, &frame);
            }
            Ok(Some(Err(_error))) => return,
            Ok(None) => {
                break;
            }
            Err(_elapsed) => {
                break;
            }
        }
    }
}

/// Whether the script's last step is a `DropConnection` (the connection
/// drops and the session reconnects) or a terminal step (the fake finishes).
const fn ends_with_drop(script: &[ScriptStep]) -> bool {
    match script.last() {
        Some(step) => matches!(step, ScriptStep::DropConnection),
        None => false,
    }
}

/// Applies one expectation step after its PDU was received and recorded.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_expectation<S>(
    step: &ScriptStep,
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    match step {
        ScriptStep::ExpectBind {
            version: _,
            respond_status: _,
            system_id: _,
            tlvs: _,
        } => {
            apply_bind(step, command, shape, stream, shared).await?;
        }
        ScriptStep::RespondSubmit {
            status: _,
            message_id: _,
            tlvs: _,
            delay: _,
        } => {
            apply_submit(step, command, shape, stream, shared).await?;
        }
        ScriptStep::RespondDeliver { status: _ } => {
            apply_deliver(step, command, shape, stream, shared).await?;
        }
        ScriptStep::ExpectEnquireLink => {
            apply_enquire_link(command, shape, stream, shared).await?;
        }
        ScriptStep::ExpectUnbind | ScriptStep::SendUnbind => {
            apply_unbind(command, shape, stream, shared).await?;
        }
        ScriptStep::RespondDataSm {
            status: _,
            message_id: _,
        } => {
            apply_data_sm(step, command, shape, stream, shared).await?;
        }
        ScriptStep::ExpectDeliverResp { status: _ }
        | ScriptStep::IgnoreEnquireLink
        | ScriptStep::InjectDeliver(_)
        | ScriptStep::InjectAlertNotification(_)
        | ScriptStep::SendGenericNack(_)
        | ScriptStep::DropConnection
        | ScriptStep::ExpectRawFrame => {}
    }
    Ok(())
}

/// Applies the [`ExpectBind`](ScriptStep::ExpectBind) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_bind<S>(
    step: &ScriptStep,
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    let Some(version) = step.bind_version() else {
        return Err(FakeSmscError::NoValue("bind version".to_owned()));
    };
    let request_version = bind_request_version(command);
    if request_version != Some(version) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "bind request",
            received: shape_name(*shape),
        });
    }
    let Some((status, system_id, tlvs)) = step.bind_response() else {
        return Err(FakeSmscError::NoValue("bind response".to_owned()));
    };
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        status,
        Pdu::BindTransmitterResp(BindResponse::new(
            Bytes::copy_from_slice(system_id),
            tlvs.to_vec(),
        )),
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Applies the [`RespondSubmit`](ScriptStep::RespondSubmit) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_submit<S>(
    step: &ScriptStep,
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !is_submit_sm(command) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "submit_sm",
            received: shape_name(*shape),
        });
    }
    let Some((status, message_id, tlvs, delay)) = step.submit_response() else {
        return Err(FakeSmscError::NoValue("submit response".to_owned()));
    };
    if !delay.is_zero() {
        sleep(*delay).await;
    }
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        status,
        Pdu::SubmitSmResp(MessageResponse::new(
            Bytes::copy_from_slice(message_id),
            tlvs.to_vec(),
        )),
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Applies the [`RespondDeliver`](ScriptStep::RespondDeliver) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_deliver<S>(
    step: &ScriptStep,
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !is_deliver_sm(command) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "deliver_sm",
            received: shape_name(*shape),
        });
    }
    let Some(status) = step.deliver_status() else {
        return Err(FakeSmscError::NoValue("deliver response".to_owned()));
    };
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        *status,
        Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Applies the [`ExpectEnquireLink`](ScriptStep::ExpectEnquireLink) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_enquire_link<S>(
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !is_enquire_link(command) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "enquire_link",
            received: shape_name(*shape),
        });
    }
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        KnownStatus::EsmeRok,
        Pdu::EnquireLinkResp,
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Answers an `enquire_link` received while a step waits for another shape
/// (the session's idle timer keeps the connection alive between the
/// scripted PDUs).
///
/// # Errors
///
/// Propagates the write error.
async fn answer_enquire_link<S>(
    stream: &mut S,
    command: &Command,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        KnownStatus::EsmeRok,
        Pdu::EnquireLinkResp,
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Applies the [`ExpectUnbind`](ScriptStep::ExpectUnbind) or
/// [`SendUnbind`](ScriptStep::SendUnbind) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_unbind<S>(
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    // The step accepts the `unbind` request and the `unbind_resp` answer:
    // the `SendUnbind` step expects the request, the `ExpectUnbind` step
    // expects the answer (the session's graceful stop answers the MC's
    // `unbind` with an `unbind_resp`).
    let is_request = is_unbind(command);
    let is_response = is_unbind_resp(command);
    if !is_request && !is_response {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "unbind",
            received: shape_name(*shape),
        });
    }
    if is_request {
        let response = response_command(
            command,
            CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
            KnownStatus::EsmeRok,
            Pdu::UnbindResp,
        );
        write_command(stream, &response).await?;
        bump_sequence(shared);
    }
    Ok(())
}

/// Applies the [`RespondDataSm`](ScriptStep::RespondDataSm) step.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn apply_data_sm<S>(
    step: &ScriptStep,
    command: &Command,
    shape: &PduShape,
    stream: &mut S,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !is_data_sm(command) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "data_sm",
            received: shape_name(*shape),
        });
    }
    let Some((status, message_id)) = step.data_sm_response() else {
        return Err(FakeSmscError::NoValue("data_sm response".to_owned()));
    };
    let response = response_command(
        command,
        CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000),
        *status,
        Pdu::DataSmResp(MessageResponse::new(
            Bytes::copy_from_slice(message_id),
            Vec::new(),
        )),
    );
    write_command(stream, &response).await?;
    bump_sequence(shared);
    Ok(())
}

/// Builds the PDU a non-expecting step writes.
///
/// The scripted commands (`Inject*`, `SendGenericNack`) keep their own
/// sequence number: the client echoes it (the `generic_nack` reply of an
/// unknown command carries the same seq), so overwriting it with the fake's
/// outbound sequence would hide the echo.
fn step_pdu(step: &ScriptStep, sequence_number: u32) -> Command {
    match step {
        ScriptStep::InjectDeliver(command)
        | ScriptStep::InjectAlertNotification(command)
        | ScriptStep::SendGenericNack(command) => command.clone(),
        ScriptStep::SendUnbind => Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::Unbind),
                CommandStatus::Known(KnownStatus::EsmeRok),
                sequence_number,
            ),
            Pdu::Unbind,
        ),
        ScriptStep::ExpectBind {
            version: _,
            respond_status: _,
            system_id: _,
            tlvs: _,
        }
        | ScriptStep::RespondSubmit {
            status: _,
            message_id: _,
            tlvs: _,
            delay: _,
        }
        | ScriptStep::RespondDeliver { status: _ }
        | ScriptStep::ExpectEnquireLink
        | ScriptStep::ExpectDeliverResp { status: _ }
        | ScriptStep::IgnoreEnquireLink
        | ScriptStep::ExpectUnbind
        | ScriptStep::RespondDataSm {
            status: _,
            message_id: _,
        }
        | ScriptStep::DropConnection
        | ScriptStep::ExpectRawFrame => Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::GenericNack),
                CommandStatus::Known(KnownStatus::EsmeRok),
                sequence_number,
            ),
            Pdu::GenericNack,
        ),
    }
}

/// Whether a non-expecting step writes a PDU (every `Send*` step does;
/// `DropConnection` only closes).
const fn writes_pdu(step: &ScriptStep) -> bool {
    !matches!(step, ScriptStep::DropConnection)
}

/// A stable name of a received PDU shape for error messages.
const fn shape_name(shape: PduShape) -> &'static str {
    match CommandId::from_raw(shape.command_id()) {
        CommandId::Known(KnownCommand::BindReceiver) => "bind_receiver",
        CommandId::Known(KnownCommand::BindTransmitter) => "bind_transmitter",
        CommandId::Known(KnownCommand::QuerySm) => "query_sm",
        CommandId::Known(KnownCommand::SubmitSm) => "submit_sm",
        CommandId::Known(KnownCommand::DeliverSm) => "deliver_sm",
        CommandId::Known(KnownCommand::Unbind) => "unbind",
        CommandId::Known(KnownCommand::ReplaceSm) => "replace_sm",
        CommandId::Known(KnownCommand::CancelSm) => "cancel_sm",
        CommandId::Known(KnownCommand::BindTransceiver) => "bind_transceiver",
        CommandId::Known(KnownCommand::Outbind) => "outbind",
        CommandId::Known(KnownCommand::EnquireLink) => "enquire_link",
        CommandId::Known(KnownCommand::SubmitMulti) => "submit_multi",
        CommandId::Known(KnownCommand::AlertNotification) => "alert_notification",
        CommandId::Known(KnownCommand::DataSm) => "data_sm",
        CommandId::Known(KnownCommand::BroadcastSm) => "broadcast_sm",
        CommandId::Known(KnownCommand::QueryBroadcastSm) => "query_broadcast_sm",
        CommandId::Known(KnownCommand::CancelBroadcastSm) => "cancel_broadcast_sm",
        CommandId::Known(KnownCommand::GenericNack) => "generic_nack",
        CommandId::Other(_) | _ => "unknown",
    }
}

/// Records a received frame and notifies waiters.
fn record(shared: &Arc<Shared>, received: &ReceivedPdu) {
    {
        let mut received_lock = lock(&shared.received);
        received_lock.push(received.clone());
    }
    shared.recorded.notify_waiters();
}

/// Advances the fake's outbound sequence number.
fn bump_sequence(shared: &Arc<Shared>) {
    let mut guard = lock(&shared.next_sequence);
    *guard = guard.saturating_add(1);
}

/// Builds the response command for a request: the same sequence number,
/// the response command id, and the response body.
pub(crate) const fn response_command(
    request: &Command,
    command_id: CommandId,
    status: KnownStatus,
    pdu: Pdu,
) -> Command {
    Command::new(
        Header::new(
            0_u32,
            command_id,
            CommandStatus::Known(status),
            request.header.sequence_number,
        ),
        pdu,
    )
}

/// The `interface_version` of a bind request, when the PDU is one.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "Pdu is non_exhaustive with 30+ variants; every non-bind variant maps to None"
)]
const fn bind_request_version(command: &Command) -> Option<u8> {
    match &command.pdu {
        Pdu::BindTransmitter(request)
        | Pdu::BindReceiver(request)
        | Pdu::BindTransceiver(request) => Some(request.interface_version),
        _ => None,
    }
}

/// Whether the received PDU is a `submit_sm` request.
const fn is_submit_sm(command: &Command) -> bool {
    matches!(command.pdu, Pdu::SubmitSm(_))
}

/// Whether the received PDU is a `deliver_sm` request.
const fn is_deliver_sm(command: &Command) -> bool {
    matches!(command.pdu, Pdu::DeliverSm(_))
}

/// Whether the received PDU is a `data_sm` request.
const fn is_data_sm(command: &Command) -> bool {
    matches!(command.pdu, Pdu::DataSm(_))
}

/// Whether the received PDU is an `enquire_link` request.
const fn is_enquire_link(command: &Command) -> bool {
    matches!(command.pdu, Pdu::EnquireLink)
}

/// Whether the received PDU is an `unbind` request.
const fn is_unbind(command: &Command) -> bool {
    matches!(command.pdu, Pdu::Unbind)
}

/// Whether the received PDU is an `unbind_resp`.
const fn is_unbind_resp(command: &Command) -> bool {
    matches!(command.pdu, Pdu::UnbindResp)
}

/// Whether the received PDU is a response (the response bit of the
/// `command_id` is set).
///
/// The scripted steps answer requests, so a response frame is the client's
/// reply to an injected PDU and is skipped by the `expects_pdu` steps.
///
/// `decode_pdu` strips bit 31 from the decoded `command_id` (the response
/// bit only picks the PDU variant), so the check reads the RAW wire
/// `command_id` from the frame bytes, not the decoded header.
fn is_response(raw: &Bytes) -> bool {
    let Some(wire) = raw.get(4..8) else {
        return false;
    };
    let raw_command_id = u32::from_be_bytes(wire.try_into().unwrap_or([0_u8; 4]));
    raw_command_id & 0x8000_0000 != 0
}

/// Reads the declared `command_length` of a raw frame (the first 4 octets,
/// S5 section 3.4).
fn command_length_of(raw: &Bytes) -> u32 {
    let Some(head) = raw.get(..4) else {
        return 0_u32;
    };
    u32::from_be_bytes(head.try_into().unwrap_or([0_u8; 4]))
}

/// Reads one client frame from `stream` into `buffer`, decoding it.
///
/// Returns `None` when the client closed the connection (EOF). A frame
/// whose `command_length` lies (S5 section 5.2.11) is returned with
/// `command: None` and the raw bytes.
///
/// # Errors
///
/// Propagates the transport I/O errors.
pub(crate) async fn read_frame<S>(
    stream: &mut S,
    buffer: &mut BytesMut,
    max_pdu_len: u32,
) -> Option<Result<ReceivedPdu, FakeSmscError>>
where
    S: AsyncRead + Unpin,
{
    // The header: 16 octets (S5 section 3.4).
    while buffer.len() < fixture_header_len() {
        let read_result = timeout(Duration::from_millis(50), stream.read_buf(buffer)).await;
        let Ok(read) = read_result else {
            continue;
        };
        match read {
            Ok(0) => {
                return None;
            }
            Ok(_read) => {}
            Err(error) => return Some(Err(error.into())),
        }
    }
    let declared = if let Some(head) = buffer.get(..4) {
        u32::from_be_bytes(head.try_into().unwrap_or([0_u8; 4]))
    } else {
        let error = short_header(4, buffer.len());
        return Some(Err(error.into()));
    };
    let header_len: u32 = u32::try_from(fixture_header_len()).unwrap_or(u32::MAX);
    if declared < header_len || declared > max_pdu_len {
        // A client that lies about `command_length` (S5 section 5.2.11):
        // the frame is recorded with `command: None` and the raw bytes.
        let raw = buffer.split_to(buffer.len()).freeze();
        return Some(Ok(ReceivedPdu { command: None, raw }));
    }
    let declared_usize: usize = usize::try_from(declared).unwrap_or(usize::MAX);
    while buffer.len() < declared_usize {
        let read = stream.read_buf(buffer).await;
        match read {
            Ok(0) => return None,
            Ok(_read) => {}
            Err(error) => return Some(Err(error.into())),
        }
    }
    let raw = if let Some(slice) = buffer.get(..declared_usize) {
        Bytes::copy_from_slice(slice)
    } else {
        let error = short_header(declared, buffer.len());
        return Some(Err(error.into()));
    };
    let _split = buffer.split_to(declared_usize);
    let command = decode_pdu(&raw, max_pdu_len).ok();
    Some(Ok(ReceivedPdu { command, raw }))
}

/// Reads one client frame from `stream` into `buffer`, decoding it, with a
/// 100 ms bound on the read (the drain loop's quiet-detection bound).
///
/// Returns `None` when the client closed the connection (EOF); the
/// elapsed bound is `Err(_elapsed)`.
///
/// # Errors
///
/// Propagates the transport I/O errors and the elapsed bound.
async fn read_frame_bounded<S>(
    stream: &mut S,
    buffer: &mut BytesMut,
    max_pdu_len: u32,
) -> Result<Option<Result<ReceivedPdu, FakeSmscError>>, Elapsed>
where
    S: AsyncRead + Unpin,
{
    timeout(DRAIN_TIMEOUT, read_frame(stream, buffer, max_pdu_len)).await
}

/// Writes one command to `stream` with its `command_length` patched.
///
/// # Errors
///
/// Propagates the encode and transport I/O errors.
pub(crate) async fn write_command<S>(stream: &mut S, command: &Command) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    let mut frame = BytesMut::new();
    encode_pdu_with_length(command, &mut frame, EncodeOptions::tlvs())?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Writes one raw frame to `stream` verbatim.
///
/// # Errors
///
/// Propagates the transport I/O errors.
async fn write_raw<S>(stream: &mut S, frame: &Bytes) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Closes the client's write half: the session's reader sees EOF and
/// reconnects.
///
/// # Errors
///
/// Propagates the transport I/O errors.
async fn close_stream<S>(stream: &mut S) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    stream.shutdown().await?;
    Ok(())
}

/// Builds a [`DecodeError::ShortHeader`] with the given `need` and `have`.
fn short_header(need: u32, have: usize) -> DecodeError {
    DecodeError::ShortHeader {
        need,
        have: u32::try_from(have).unwrap_or(u32::MAX),
    }
}
