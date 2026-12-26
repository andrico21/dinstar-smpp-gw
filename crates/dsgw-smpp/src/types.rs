//! The session event, submit and outbound types (plan §R4.8).

use alloc::sync::Arc;
use core::{
    fmt::{self, Formatter},
    sync::atomic::{AtomicBool, Ordering},
};

use bytes::Bytes;
use dsgw_smpp_codec::{
    BindResponse, Command, CommandId, CommandStatus, DeliverSmResponse, Header, KnownCommand,
    KnownStatus, MessageResponse, Pdu,
};
use tokio::sync::mpsc;

/// A session event (plan §R4.8).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SessionEvent {
    /// The bind succeeded.
    Bound {
        /// The negotiated interface version (§R4.1).
        version: u8,
        /// Whether the peer allowed TLVs (§R4.1).
        tlvs_allowed: bool,
        /// The number of the connection, starting at 1; it grows with every reconnect.
        connection: u64,
    },
    /// The connection dropped.
    Disconnected {
        /// Why the connection dropped.
        reason: DisconnectReason,
    },
    /// An inbound `deliver_sm` or `data_sm` with its acknowledgement handle.
    Deliver {
        /// The decoded PDU.
        command: Box<Command>,
        /// The acknowledgement handle (dropping it sends `ESME_RX_T_APPN`).
        ack: Acker,
    },
}

/// Why a session connection dropped (plan §R4.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// The peer closed the connection.
    Closed,
    /// A transport I/O error.
    IoError,
    /// A PDU frame could not be decoded (§R4.5).
    InvalidCommandLength,
    /// The graceful stop completed.
    Stopped,
}

/// The result of one accepted `submit_sm` (plan §R4.8).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitOk {
    /// The `message_id` of the `submit_sm_resp`.
    pub message_id: Vec<u8>,
    /// The `command_status` of the response (`ESME_ROK`).
    pub status: CommandStatus,
}

/// One outbound PDU plus the TLV encoding rule of the current negotiation
/// state (§R4.1). The connection loop owns the stream and encodes every
/// [`Outbound`] it receives.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub(crate) struct Outbound {
    /// The PDU to write.
    pub command: Command,
    /// Whether the peer negotiated TLV support (§R4.1).
    pub tlvs_allowed: bool,
    /// The number of the connection the PDU belongs to.
    pub connection: u64,
}

/// The acknowledgement handle of one inbound PDU (plan §R4.13).
///
/// Cloning the handle shares the acknowledgement state: the first
/// acknowledgement (or drop) wins, so exactly one response is sent per PDU.
///
/// Dropping the LAST handle without calling [`Acker::ok`],
/// [`Acker::temp_error`] or [`Acker::status`] sends `ESME_RX_T_APPN`
/// (0x64): the MC retries.
#[derive(Clone)]
#[non_exhaustive]
pub struct Acker {
    /// The shared acknowledgement state.
    state: Arc<AckerState>,
}

impl fmt::Debug for Acker {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Acker")
    }
}

/// The shared state of the clones of one [`Acker`]: the first answer wins.
struct AckerState {
    /// The writer channel the response command is sent through.
    writer: mpsc::Sender<Outbound>,
    /// The sequence number the response echoes.
    sequence: u32,
    /// The request command id the response answers.
    command_id: CommandId,
    /// Whether the peer negotiated TLV support (§R4.1).
    tlvs_allowed: bool,
    /// The number of the connection the PDU belongs to.
    connection: u64,
    /// Whether a response was already sent (the drop is then a no-op).
    acked: AtomicBool,
}

impl Acker {
    /// Builds an [`Acker`] over `writer` for the PDU `command` of the
    /// connection `connection`.
    #[must_use]
    #[inline]
    pub(crate) fn new(
        writer: mpsc::Sender<Outbound>,
        command: &Command,
        tlvs_allowed: bool,
        connection: u64,
    ) -> Self {
        Self {
            state: Arc::new(AckerState {
                writer,
                sequence: command.header.sequence_number,
                command_id: command.header.command_id,
                tlvs_allowed,
                connection,
                acked: AtomicBool::new(false),
            }),
        }
    }

    /// Acknowledges with `ESME_ROK`.
    #[inline]
    pub fn ok(&self) {
        self.state.respond(KnownStatus::EsmeRok.raw());
    }

    /// Acknowledges with `ESME_RX_T_APPN` (0x64, temporary failure).
    #[inline]
    pub fn temp_error(&self) {
        self.state.respond(KnownStatus::EsmeRxTAppn.raw());
    }

    /// Acknowledges with an explicit raw status.
    #[inline]
    pub fn status(&self, status: u32) {
        self.state.respond(status);
    }
}

impl AckerState {
    /// Sends the response command with `status` when nobody answered yet.
    fn respond(&self, status: u32) {
        if self.acked.swap(true, Ordering::AcqRel) {
            return;
        }
        let response_id = self.command_id.raw() | 0x8000_0000;
        let command = Command::new(
            Header::new(
                0_u32,
                CommandId::from_raw(response_id),
                CommandStatus::from_raw(status),
                self.sequence,
            ),
            response_pdu(self.command_id),
        );
        let send = self.writer.try_send(Outbound {
            command,
            tlvs_allowed: self.tlvs_allowed,
            connection: self.connection,
        });
        if send.is_err() {
            tracing::warn!("smpp: a response could not be queued, the MC will send the PDU again");
        }
    }
}

impl Drop for AckerState {
    /// Sends `ESME_RX_T_APPN` (0x64) when the last handle was dropped
    /// without acknowledging (plan §R4.13): the MC retries the PDU.
    #[inline]
    fn drop(&mut self) {
        self.respond(KnownStatus::EsmeRxTAppn.raw());
    }
}

/// The empty response body of the response PDU for `command_id`.
const fn response_pdu(command_id: CommandId) -> Pdu {
    match command_id {
        CommandId::Known(KnownCommand::DeliverSm) => {
            Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new()))
        }
        CommandId::Known(
            KnownCommand::DataSm
            | KnownCommand::SubmitSm
            | KnownCommand::SubmitMulti
            | KnownCommand::QuerySm
            | KnownCommand::CancelSm
            | KnownCommand::ReplaceSm
            | KnownCommand::BroadcastSm
            | KnownCommand::QueryBroadcastSm
            | KnownCommand::CancelBroadcastSm,
        ) => Pdu::DataSmResp(MessageResponse::new(Bytes::new(), Vec::new())),
        CommandId::Known(
            KnownCommand::BindReceiver
            | KnownCommand::BindTransmitter
            | KnownCommand::BindTransceiver,
        ) => Pdu::BindTransmitterResp(BindResponse::new(Bytes::new(), Vec::new())),
        CommandId::Known(_) | CommandId::Other(_) | _ => Pdu::GenericNack,
    }
}
