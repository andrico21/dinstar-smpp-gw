//! The self-answering SMSC server (plan §R18.5): accepts every connection
//! on `127.0.0.1:0` and answers binds, submits, `enquire_link` and unbinds
//! by itself, walking a fixed [`SubmitAnswer`] script per `submit_sm`.

use alloc::sync::Arc;
use core::{
    fmt,
    net::SocketAddr,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindRequest, BindResponse, Command, CommandId, Header, KnownCommand, KnownStatus,
    MessageResponse, Pdu, SubmitSm,
};
use tokio::{
    io::AsyncWriteExt as _,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::sleep,
};

use crate::{
    error::FakeSmscError,
    fakesmsc::{DEFAULT_MAX_PDU_LEN, ReceivedPdu, read_frame, response_command, write_command},
    fixtures::sc_interface_version_tlv,
};

/// The poll interval of [`SmscServer::wait_for`].
const WAIT_FOR_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The `interface_version` that negotiates the `sc_interface_version` TLV.
const INTERFACE_VERSION_5_0: u8 = 0x50;

/// The `system_id` of every bind response.
const SYSTEM_ID: &[u8] = b"mc";

/// How the server answers one `submit_sm` (one entry per submit, FIFO).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubmitAnswer {
    /// `submit_sm_resp` with `ESME_ROK` and `message_id` `e2e-<n>`.
    Accept,
    /// `submit_sm_resp` with this status and an empty body.
    Reject(KnownStatus),
    /// Close the connection at once, without an answer.
    Drop,
    /// No answer; the connection stays open.
    Hold,
}

/// One command the server writes to the current bound connection, or the
/// close token that shuts the connection down.
///
/// The `Command` payload is boxed and the `Close` token carries the
/// connection id it closes, so both variants stay close in size (the
/// `variant_size_differences` bound compares the largest with the second
/// largest).
#[derive(Debug)]
enum Outgoing {
    /// A command to write.
    Command(Box<Command>),
    /// Close the connection with this id.
    Close(u64),
}

/// The shared state of a [`SmscServer`] handle and its tasks.
struct Shared {
    /// Every PDU received from any connection, in arrival order.
    received: Mutex<Vec<ReceivedPdu>>,
    /// The scripted submit answers, one per `submit_sm`, FIFO.
    answers: Mutex<Vec<SubmitAnswer>>,
    /// The number of successful binds so far.
    bind_count: Mutex<usize>,
    /// The sender of the CURRENT bound connection (stored AFTER its
    /// `bind_resp` is written).
    current: Mutex<Option<mpsc::UnboundedSender<Outgoing>>>,
    /// The server-wide outbound sequence counter, starting at 1.
    next_sequence: AtomicU32,
    /// The `message_id` counter of the `e2e-<n>` ids, starting at 1.
    next_message_id: AtomicU32,
    /// The close token of the accept loop and every connection task.
    shutdown: mpsc::UnboundedSender<()>,
    /// The receivers of the connection tasks: one token per task, sent on
    /// every shutdown so each connection task wakes up and closes.
    connection_close: Mutex<Vec<mpsc::UnboundedSender<()>>>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The received PDUs carry full phone numbers and message text: the
        // Debug output shows only their count (the privacy rule).
        let received_count = lock(&self.received).len();
        f.debug_struct("Shared")
            .field("received_count", &received_count)
            .field("answers", &self.answers)
            .field("bind_count", &self.bind_count)
            .field("current", &self.current)
            .field("next_sequence", &self.next_sequence)
            .field("next_message_id", &self.next_message_id)
            .finish_non_exhaustive()
    }
}

/// The self-answering SMSC server.
///
/// One server accepts every connection on `127.0.0.1:0` and answers by
/// itself: a bind request gets the matching `bind_resp` (`ESME_ROK`,
/// `system_id` `mc`, the `sc_interface_version` TLV for version `0x50`),
/// an `enquire_link` gets an `enquire_link_resp`, an `unbind` gets an
/// `unbind_resp` and then the connection closes, and a `submit_sm` is
/// answered by the [`SubmitAnswer`] script (one entry per submit, FIFO;
/// an empty queue answers `Accept`). Every PDU is recorded before it is
/// answered; [`SmscServer::wait_for`] blocks until a predicate holds.
#[derive(Debug)]
pub struct SmscServer {
    /// The shared state.
    shared: Arc<Shared>,
    /// The bound address of the listener.
    addr: SocketAddr,
}

impl SmscServer {
    /// Spawns the server on `127.0.0.1:0` and returns its handle.
    ///
    /// The accept loop runs until the handle is dropped (the `Drop` impl
    /// cancels the accept loop and every connection task).
    ///
    /// # Errors
    ///
    /// Returns [`FakeSmscError::Server`] when the loopback listener cannot
    /// be bound.
    #[inline]
    pub async fn spawn() -> Result<Self, FakeSmscError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            received: Mutex::new(Vec::new()),
            answers: Mutex::new(Vec::new()),
            bind_count: Mutex::new(0),
            current: Mutex::new(None),
            next_sequence: AtomicU32::new(1),
            next_message_id: AtomicU32::new(1),
            shutdown: shutdown_tx,
            connection_close: Mutex::new(Vec::new()),
        });
        let task_shared = Arc::clone(&shared);
        let _accept_handle = tokio::spawn(async move {
            accept_loop(listener, task_shared, shutdown_rx).await;
        });
        Ok(Self { shared, addr })
    }

    /// The bound address of the listener.
    #[must_use]
    #[inline]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Queues one scripted answer for the next `submit_sm` (FIFO; an empty
    /// queue answers [`SubmitAnswer::Accept`]).
    #[inline]
    pub fn queue_submit_answer(&self, answer: SubmitAnswer) {
        lock(&self.shared.answers).push(answer);
    }

    /// Every PDU received from any connection so far, in arrival order.
    #[must_use]
    #[inline]
    pub fn received(&self) -> Vec<ReceivedPdu> {
        lock(&self.shared.received).clone()
    }

    /// The decoded `submit_sm` bodies of [`received`](Self::received), in
    /// arrival order.
    #[must_use]
    #[inline]
    pub fn submits(&self) -> Vec<SubmitSm> {
        let received = lock(&self.shared.received);
        received
            .iter()
            .filter_map(|pdu| pdu.command.as_ref())
            .filter_map(|command| match &command.pdu {
                Pdu::SubmitSm(submit) => Some(submit.clone()),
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
                | Pdu::Unknown {
                    command_id: _,
                    body: _,
                }
                | _ => None,
            })
            .collect()
    }

    /// The number of successful binds so far.
    #[must_use]
    #[inline]
    pub fn bind_count(&self) -> usize {
        *lock(&self.shared.bind_count)
    }

    /// Writes `command` on the CURRENT bound connection with a fresh
    /// server-wide sequence number; `false` when no connection is bound.
    #[inline]
    pub fn deliver(&self, command: Command) -> bool {
        let current_sender = lock(&self.shared.current).clone();
        let Some(bound_sender) = current_sender else {
            return false;
        };
        let sequence = self.shared.next_sequence.fetch_add(1, Ordering::Relaxed);
        let header = Header::new(
            0_u32,
            command.header.command_id,
            command.header.command_status,
            sequence,
        );
        let resequenced = Command::new(header, command.pdu);
        bound_sender
            .send(Outgoing::Command(Box::new(resequenced)))
            .is_ok()
    }

    /// Closes the current connection (the current one becomes `None`).
    #[inline]
    pub fn drop_connection(&self) {
        let current_sender = lock(&self.shared.current).take();
        if let Some(bound_sender) = current_sender {
            let _close = bound_sender.send(Outgoing::Close(0_u64));
        }
    }

    /// Blocks until `predicate` holds over the server, or `limit` elapses.
    ///
    /// Returns `true` when the predicate held, `false` on timeout. The wait
    /// polls every 10 ms, like [`FakeSmsc::wait_for`](crate::FakeSmsc).
    #[inline]
    pub async fn wait_for<F>(&self, predicate: F, limit: Duration) -> bool
    where
        F: Fn(&Self) -> bool,
    {
        let deadline = Instant::now().checked_add(limit).unwrap_or_else(deadline);
        loop {
            if predicate(self) {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            sleep(WAIT_FOR_POLL_INTERVAL).await;
        }
    }
}

impl Drop for SmscServer {
    #[inline]
    fn drop(&mut self) {
        let _close = self.shared.shutdown.send(());
        let mut closers = lock(&self.shared.connection_close);
        for closer in closers.drain(..) {
            let _close_connection = closer.send(());
        }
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

/// Accepts connections until the shutdown token fires.
#[inline]
async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut shutdown_rx: mpsc::UnboundedReceiver<()>,
) {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let task_shared = Arc::clone(&shared);
                        let (connection_close_tx, connection_close_rx) = mpsc::unbounded_channel();
                        lock(&shared.connection_close).push(connection_close_tx);
                        let _connection = tokio::spawn(async move {
                            serve_connection(stream, task_shared, connection_close_rx).await;
                        });
                    }
                    Err(error) => {
                        tracing::debug!(%error, "SMSC server accept loop stopped");
                        break;
                    }
                }
            }
            _close = shutdown_rx.recv() => {
                break;
            }
        }
    }
}

/// Serves one connection: records every PDU and answers by itself.
#[inline]
async fn serve_connection(
    stream: TcpStream,
    shared: Arc<Shared>,
    mut connection_close_rx: mpsc::UnboundedReceiver<()>,
) {
    let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel::<Outgoing>();
    let mut connection = stream;
    let mut buffer = BytesMut::new();
    loop {
        tokio::select! {
            frame = read_frame(&mut connection, &mut buffer, DEFAULT_MAX_PDU_LEN) => {
                match frame {
                    Some(Ok(received)) => {
                        record(&shared, &received);
                        if !answer_frame(&shared, &mut connection, &outgoing_tx, &received).await {
                            break;
                        }
                    }
                    Some(Err(error)) => {
                        tracing::debug!(%error, "SMSC server connection read failed");
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }
            outgoing = outgoing_rx.recv() => {
                match outgoing {
                    Some(Outgoing::Command(command)) => {
                        if write_command(&mut connection, &command).await.is_err() {
                            break;
                        }
                    }
                    Some(Outgoing::Close(_connection_id)) => {
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }
            _close = connection_close_rx.recv() => {
                break;
            }
        }
    }
    let _shutdown = connection.shutdown().await;
    let mut current = lock(&shared.current);
    if current
        .as_ref()
        .is_some_and(|sender| sender.same_channel(&outgoing_tx))
    {
        *current = None;
    }
}

/// Records a received frame.
fn record(shared: &Arc<Shared>, received: &ReceivedPdu) {
    {
        let mut received_lock = lock(&shared.received);
        received_lock.push(received.clone());
    }
}

/// Answers one received frame; `false` when the connection must close.
async fn answer_frame(
    shared: &Arc<Shared>,
    stream: &mut TcpStream,
    outgoing_tx: &mpsc::UnboundedSender<Outgoing>,
    received: &ReceivedPdu,
) -> bool {
    let Some(command) = received.command.clone() else {
        return true;
    };
    match &command.pdu {
        Pdu::BindTransmitter(request)
        | Pdu::BindReceiver(request)
        | Pdu::BindTransceiver(request) => {
            answer_bind(shared, stream, outgoing_tx, &command, request).await
        }
        Pdu::EnquireLink => {
            let response = response_command(
                &command,
                CommandId::Known(KnownCommand::EnquireLink),
                KnownStatus::EsmeRok,
                Pdu::EnquireLinkResp,
            );
            write_command(stream, &response).await.is_ok()
        }
        Pdu::Unbind => {
            let response = response_command(
                &command,
                CommandId::Known(KnownCommand::Unbind),
                KnownStatus::EsmeRok,
                Pdu::UnbindResp,
            );
            let _written = write_command(stream, &response).await;
            false
        }
        Pdu::SubmitSm(_) => answer_submit(shared, stream, &command).await,
        Pdu::GenericNack
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
        | Pdu::AlertNotification(_)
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
        | Pdu::Unknown {
            command_id: _,
            body: _,
        }
        | _ => true,
    }
}

/// Answers a bind request: the matching `bind_resp`, then the connection
/// becomes the current one (its sender is stored AFTER the response is
/// written) and `bind_count` goes up.
async fn answer_bind(
    shared: &Arc<Shared>,
    stream: &mut TcpStream,
    outgoing_tx: &mpsc::UnboundedSender<Outgoing>,
    command: &Command,
    request: &BindRequest,
) -> bool {
    let response = bind_response(command, request);
    if write_command(stream, &response).await.is_err() {
        return false;
    }
    // The sender is stored BEFORE `bind_count` goes up: a test that waits
    // for `bind_count` must see the current connection already stored.
    let _store = lock(&shared.current).replace(outgoing_tx.clone());
    let mut bind_count = lock(&shared.bind_count);
    *bind_count = bind_count.saturating_add(1);
    true
}

/// Answers a `submit_sm` with the next scripted [`SubmitAnswer`].
async fn answer_submit(shared: &Arc<Shared>, stream: &mut TcpStream, command: &Command) -> bool {
    let answer = {
        let mut answers = lock(&shared.answers);
        if answers.is_empty() {
            SubmitAnswer::Accept
        } else {
            answers.remove(0)
        }
    };
    match answer {
        SubmitAnswer::Accept => {
            let message_id = shared.next_message_id.fetch_add(1, Ordering::Relaxed);
            let response = response_command(
                command,
                CommandId::Known(KnownCommand::SubmitSm),
                KnownStatus::EsmeRok,
                Pdu::SubmitSmResp(MessageResponse::new(
                    Bytes::from(format!("e2e-{message_id}")),
                    Vec::new(),
                )),
            );
            write_command(stream, &response).await.is_ok()
        }
        SubmitAnswer::Reject(status) => {
            let response = response_command(
                command,
                CommandId::Known(KnownCommand::SubmitSm),
                status,
                Pdu::SubmitSmResp(MessageResponse::new(Bytes::new(), Vec::new())),
            );
            write_command(stream, &response).await.is_ok()
        }
        SubmitAnswer::Drop => false,
        SubmitAnswer::Hold => true,
    }
}

/// Builds the `bind_resp` of a bind request: the matching response with
/// `ESME_ROK`, `system_id` `mc` and the `sc_interface_version` TLV when the
/// request carries version `0x50`.
fn bind_response(command: &Command, request: &BindRequest) -> Command {
    let tlvs = if request.interface_version == INTERFACE_VERSION_5_0 {
        vec![sc_interface_version_tlv()]
    } else {
        Vec::new()
    };
    let response_pdu = match &command.pdu {
        Pdu::BindTransmitter(_) => {
            Pdu::BindTransmitterResp(BindResponse::new(Bytes::from_static(SYSTEM_ID), tlvs))
        }
        Pdu::BindReceiver(_) => {
            Pdu::BindReceiverResp(BindResponse::new(Bytes::from_static(SYSTEM_ID), tlvs))
        }
        Pdu::BindTransceiver(_) => {
            Pdu::BindTransceiverResp(BindResponse::new(Bytes::from_static(SYSTEM_ID), tlvs))
        }
        Pdu::GenericNack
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
        | Pdu::Unknown {
            command_id: _,
            body: _,
        }
        | _ => Pdu::BindTransmitterResp(BindResponse::new(Bytes::new(), Vec::new())),
    };
    let response_id = CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000);
    response_command(command, response_id, KnownStatus::EsmeRok, response_pdu)
}
