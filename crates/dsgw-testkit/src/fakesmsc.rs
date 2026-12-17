//! The scriptable fake SMSC (plan §R18.5): serves one connection over any
//! `AsyncRead + AsyncWrite` and walks a [`ScriptStep`] sequence.

use alloc::sync::Arc;
use core::time::Duration;
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DecodeError, EncodeOptions, Header, KnownCommand,
    KnownStatus, Pdu, decode_pdu, encode_pdu,
};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, oneshot},
    time::{sleep, timeout},
};
use tokio_util::codec::{Decoder, Encoder, Framed};

use crate::{
    error::{FakeSmscError, PduShape},
    fixtures::fixture_header_len,
    script::{
        ScriptStep, bind_response_command, data_sm_response_command, deliver_response_command,
        enquire_link_response_command, submit_response_command, unbind_command,
        unbind_response_command,
    },
};

/// The default `max_pdu_len` of the fake SMSC (S5 section 5.2.11).
pub const DEFAULT_MAX_PDU_LEN: u32 = 66_560;

/// A received PDU frame together with its raw bytes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ReceivedPdu {
    /// The decoded PDU.
    pub command: Command,
    /// The raw frame bytes, exactly as received.
    pub raw: Bytes,
}

/// The shared state of a [`FakeSmsc`] handle and its server task.
#[derive(Debug)]
struct Shared {
    /// Every PDU received from the client, in arrival order.
    received: Mutex<Vec<ReceivedPdu>>,
    /// The sequence number the next PDU written to the client carries.
    next_sequence: Mutex<u32>,
    /// Notified after every recorded PDU.
    recorded: Notify,
    /// The outcome of the server task, resolved when it finishes.
    done: Mutex<Option<oneshot::Receiver<Result<(), FakeSmscError>>>>,
}

/// The scriptable fake SMSC.
///
/// One fake serves exactly one connection. The connection is any
/// `AsyncRead + AsyncWrite`: a `tokio::io::duplex` pair, a TCP stream or a
/// TLS stream all work. The fake walks a [`ScriptStep`] sequence:
/// `Expect*` steps wait for the matching client PDU, `Respond*`/`Inject*`/
/// `Send*` steps write a PDU back, and `DropConnection` closes the
/// connection. Every received PDU is recorded; [`FakeSmsc::wait_for`] blocks
/// until a predicate holds.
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
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::with_max_pdu_len(stream, script, DEFAULT_MAX_PDU_LEN)
    }

    /// Spawns the fake SMSC over `stream` with a custom `max_pdu_len`.
    #[must_use]
    #[inline]
    pub fn with_max_pdu_len<S>(stream: S, script: Vec<ScriptStep>, max_pdu_len: u32) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (done_tx, done_rx) = oneshot::channel();
        let shared = Arc::new(Shared {
            received: Mutex::new(Vec::new()),
            next_sequence: Mutex::new(1_u32),
            recorded: Notify::new(),
            done: Mutex::new(Some(done_rx)),
        });
        let task_shared = Arc::clone(&shared);
        let _handle = tokio::spawn(async move {
            let outcome = run_script(stream, script, max_pdu_len, task_shared).await;
            let _send = done_tx.send(outcome);
        });
        Self {
            shared,
            max_pdu_len,
        }
    }

    /// The maximum PDU length the fake accepts from the client.
    #[must_use]
    #[inline]
    pub const fn max_pdu_len(&self) -> u32 {
        self.max_pdu_len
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
    /// Returns [`FakeSmscError::NoValue`] when the server task vanished
    /// before resolving its outcome.
    #[inline]
    pub async fn done(&self) -> Result<(), FakeSmscError> {
        let receiver_opt = lock(&self.shared.done).take();
        let Some(receiver) = receiver_opt else {
            return Err(FakeSmscError::NoValue("server task vanished".to_owned()));
        };
        receiver
            .await
            .map_err(|_err| FakeSmscError::NoValue("server task vanished".to_owned()))?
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

/// Runs the script over `stream`, recording every received PDU.
///
/// # Errors
///
/// Propagates the script's [`FakeSmscError`]s.
async fn run_script<S>(
    stream: S,
    script: Vec<ScriptStep>,
    max_pdu_len: u32,
    shared: Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = Framed::new(stream, PduCodec::new(max_pdu_len));

    for step in &script {
        if step.expects_pdu() {
            let received = match framed.next().await {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => return Err(error),
                None => return Err(FakeSmscError::NoValue("client closed".to_owned())),
            };
            record(&shared, &received);
            let command = decode_pdu(&received.raw, max_pdu_len)?;
            let shape = PduShape::new(command.header.command_id, command.header.command_status);
            apply_expectation(step, &command, &shape, &mut framed, &shared).await?;
        } else if !writes_pdu(step) {
            break;
        } else {
            let sequence = *lock(&shared.next_sequence);
            let command = step_pdu(step, sequence);
            framed.send(command).await?;
            framed.flush().await?;
            bump_sequence(&shared);
        }
    }

    // The script is exhausted: close the connection.
    framed.close().await?;
    Ok(())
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
    framed: &mut Framed<S, PduCodec>,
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
            apply_bind(step, command, shape, framed, shared).await?;
        }
        ScriptStep::RespondSubmit {
            status: _,
            message_id: _,
            tlvs: _,
            delay: _,
        } => {
            apply_submit(step, command, shape, framed, shared).await?;
        }
        ScriptStep::RespondDeliver { status: _ } => {
            apply_deliver(step, command, shape, framed, shared).await?;
        }
        ScriptStep::ExpectEnquireLink => {
            apply_enquire_link(command, shape, framed, shared).await?;
        }
        ScriptStep::ExpectUnbind | ScriptStep::SendUnbind => {
            apply_unbind(command, shape, framed, shared).await?;
        }
        ScriptStep::RespondDataSm {
            status: _,
            message_id: _,
        } => {
            apply_data_sm(step, command, shape, framed, shared).await?;
        }
        ScriptStep::InjectDeliver(_)
        | ScriptStep::InjectAlertNotification(_)
        | ScriptStep::SendGenericNack(_)
        | ScriptStep::DropConnection => {}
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    let Some(version) = step.bind_version() else {
        return Err(FakeSmscError::NoValue("bind version".to_owned()));
    };
    let request_version = bind_version(command);
    if request_version != Some(version) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "bind request",
            received: shape_name(*shape),
        });
    }
    let Some((status, system_id, tlvs)) = step.bind_response() else {
        return Err(FakeSmscError::NoValue("bind response".to_owned()));
    };
    let response = bind_response_command(command, status, system_id, tlvs);
    framed.send(response).await?;
    framed.flush().await?;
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !matches!(command.pdu, Pdu::SubmitSm(_)) {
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
    let response = submit_response_command(command, status, message_id, tlvs);
    framed.send(response).await?;
    framed.flush().await?;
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !matches!(command.pdu, Pdu::DeliverSm(_)) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "deliver_sm",
            received: shape_name(*shape),
        });
    }
    let Some(status) = step.deliver_status() else {
        return Err(FakeSmscError::NoValue("deliver response".to_owned()));
    };
    let response = deliver_response_command(command, *status);
    framed.send(response).await?;
    framed.flush().await?;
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !matches!(command.pdu, Pdu::EnquireLink) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "enquire_link",
            received: shape_name(*shape),
        });
    }
    let response = enquire_link_response_command(command);
    framed.send(response).await?;
    framed.flush().await?;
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !matches!(command.pdu, Pdu::Unbind) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "unbind",
            received: shape_name(*shape),
        });
    }
    let response = unbind_response_command(command);
    framed.send(response).await?;
    framed.flush().await?;
    bump_sequence(shared);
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
    framed: &mut Framed<S, PduCodec>,
    shared: &Arc<Shared>,
) -> Result<(), FakeSmscError>
where
    S: AsyncWrite + Unpin,
{
    if !matches!(command.pdu, Pdu::DataSm(_)) {
        return Err(FakeSmscError::ScriptMismatch {
            expected: "data_sm",
            received: shape_name(*shape),
        });
    }
    let Some((status, message_id)) = step.data_sm_response() else {
        return Err(FakeSmscError::NoValue("data_sm response".to_owned()));
    };
    let response = data_sm_response_command(command, *status, message_id);
    framed.send(response).await?;
    framed.flush().await?;
    bump_sequence(shared);
    Ok(())
}

/// Builds the PDU a non-expecting step writes.
fn step_pdu(step: &ScriptStep, sequence_number: u32) -> Command {
    match step {
        ScriptStep::InjectDeliver(command)
        | ScriptStep::InjectAlertNotification(command)
        | ScriptStep::SendGenericNack(command) => {
            let mut cloned = command.clone();
            cloned.header.sequence_number = sequence_number;
            cloned
        }
        ScriptStep::SendUnbind => unbind_command(sequence_number),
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
        | ScriptStep::ExpectUnbind
        | ScriptStep::RespondDataSm {
            status: _,
            message_id: _,
        }
        | ScriptStep::DropConnection => Command::new(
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

/// The `interface_version` of a bind request, when the PDU is one.
const fn bind_version(command: &Command) -> Option<u8> {
    match &command.pdu {
        Pdu::BindTransmitter(request)
        | Pdu::BindReceiver(request)
        | Pdu::BindTransceiver(request) => Some(request.interface_version),
        Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp
        | Pdu::AlertNotification(_)
        | Pdu::SubmitSm(_)
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSm(_)
        | Pdu::DeliverSmResp(_)
        | Pdu::DataSm(_)
        | Pdu::DataSmResp(_)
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
        | Pdu::GenericNack
        | Pdu::Unknown {
            command_id: _,
            body: _,
        }
        | _ => None,
    }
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
    tracing::debug!(
        command_length = received.raw.len(),
        "fake SMSC recorded a PDU from the client"
    );
}

/// Advances the fake's outbound sequence number.
fn bump_sequence(shared: &Arc<Shared>) {
    let mut guard = lock(&shared.next_sequence);
    *guard = guard.saturating_add(1);
}

/// A `tokio_util` codec over the SMPP wire format: decodes received frames
/// and encodes outgoing commands.
struct PduCodec {
    /// The maximum PDU length accepted.
    max_pdu_len: u32,
}

impl PduCodec {
    /// Creates a codec with the given `max_pdu_len`.
    const fn new(max_pdu_len: u32) -> Self {
        Self { max_pdu_len }
    }
}

impl Decoder for PduCodec {
    type Item = ReceivedPdu;
    type Error = FakeSmscError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let have: usize = src.len();
        if have < fixture_header_len() {
            return Ok(None);
        }
        let declared = u32::from_be_bytes(
            src.get(..4)
                .ok_or_else(|| short_header(4, have))?
                .try_into()
                .map_err(|_err| short_header(4, have))?,
        );
        let header_len: u32 = u32::try_from(fixture_header_len()).unwrap_or(u32::MAX);
        if declared < header_len || declared > self.max_pdu_len {
            return Err(DecodeError::InvalidCommandLength(declared, self.max_pdu_len).into());
        }
        let declared_usize: usize =
            usize::try_from(declared).map_err(|_err| DecodeError::LengthOverflow {
                detail: "command_length",
            })?;
        if have < declared_usize {
            return Ok(None);
        }
        let raw = Bytes::copy_from_slice(
            src.get(..declared_usize)
                .ok_or_else(|| short_header(declared, have))?,
        );
        let _split = src.split_to(declared_usize);
        let command = decode_pdu(&raw, self.max_pdu_len)?;
        Ok(Some(ReceivedPdu { command, raw }))
    }
}

/// Builds a [`DecodeError::ShortHeader`] with the given `need` and `have`.
fn short_header(need: u32, have: usize) -> DecodeError {
    DecodeError::ShortHeader {
        need,
        have: u32::try_from(have).unwrap_or(u32::MAX),
    }
}

impl Encoder<Command> for PduCodec {
    type Error = FakeSmscError;

    fn encode(&mut self, item: Command, dst: &mut BytesMut) -> Result<(), Self::Error> {
        encode_pdu(&item, dst, EncodeOptions::tlvs()).map_err(FakeSmscError::from)
    }
}
