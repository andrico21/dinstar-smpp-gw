//! The connection of the SMPP probe (§R14).
//!
//! There is one receive path: whatever the gateway sends while the probe
//! waits, for an answer or for inbound SMS, is recorded and answered.

use core::{fmt, time::Duration};

use dsgw_smpp::{BoxedStream, Connector, SmppFrameCodec};
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSmResponse, Header, KnownCommand, KnownStatus,
    MessageResponse, Pdu,
};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::time::{Instant, timeout_at};
use tokio_util::codec::Framed;

use crate::probe::{
    SmppReport,
    record::record_inbound,
    runner::{ProbeError, Redactor},
};

/// How long the probe waits for the answer to one request (§R14).
///
/// 30 seconds is generous for a gateway in the LAN.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30_u64);

/// The bit that marks a response `command_id` (S5 section 4.7.5).
const RESPONSE_BIT: u32 = 0x8000_0000_u32;

/// What the probe needs to record an inbound PDU (§R14).
pub(crate) struct Recorder {
    /// The redaction of this report.
    pub redactor: Redactor,
    /// The numbers of the configured lines.
    pub msisdns: Vec<String>,
}

/// Leaves out `msisdns`: private data never reaches a log.
impl fmt::Debug for Recorder {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorder")
            .field("redactor", &self.redactor)
            .finish_non_exhaustive()
    }
}

/// One connection to the gateway.
#[derive(Debug)]
pub(crate) struct Link {
    /// The framed transport.
    framed: Framed<BoxedStream, SmppFrameCodec>,
    /// Whether the gateway answered a request on this connection.
    answered: bool,
}

impl Link {
    /// Connects to the gateway.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Io`] when the connection cannot be made.
    // cancel-safe: a cancelled call drops the unfinished connection.
    pub(crate) async fn open(
        connector: &dyn Connector,
        max_pdu_len: u32,
    ) -> Result<Self, ProbeError> {
        let stream = connector.connect().await?;
        Ok(Self {
            framed: Framed::new(stream, SmppFrameCodec::new(max_pdu_len)),
            answered: false,
        })
    }

    /// Whether the gateway answered a request on this connection.
    pub(crate) const fn answered(&self) -> bool {
        self.answered
    }

    /// Sends `request` and waits for its answer. Every other PDU that arrives
    /// in the meantime is recorded and answered. None of them extends the
    /// response timeout, else a gateway that sends `enquire_link` regularly
    /// but never answers would keep the probe waiting for ever.
    ///
    /// # Errors
    ///
    /// [`ProbeError`] when the transport or codec fails, the gateway closes
    /// the connection or does not answer in time.
    // NOT cancel-safe: half a frame may be on the wire; the caller drops the
    // connection.
    pub(crate) async fn exchange(
        &mut self,
        request: &Command,
        recorder: &Recorder,
        report: &mut SmppReport,
    ) -> Result<Command, ProbeError> {
        self.framed.send(request.clone()).await?;
        let deadline = after(RESPONSE_TIMEOUT);
        loop {
            let frame = timeout_at(deadline, self.framed.next())
                .await
                .map_err(|_elapsed| ProbeError::ResponseTimeout(RESPONSE_TIMEOUT))?
                .ok_or(ProbeError::ConnectionClosed)??;
            if is_answer(&frame, request) {
                self.answered = true;
                return Ok(frame);
            }
            self.accept(&frame, recorder, report).await?;
        }
    }

    /// Records and answers what the gateway sends for the time `wait`, and
    /// stops early as soon as `done` reports the wait over, also when that is
    /// so from the start.
    ///
    /// # Errors
    ///
    /// [`ProbeError`] when the transport or codec fails or the gateway closes
    /// the connection.
    // NOT cancel-safe: an answer may be half written; the caller drops the
    // connection.
    pub(crate) async fn listen(
        &mut self,
        wait: Duration,
        recorder: &Recorder,
        report: &mut SmppReport,
        done: impl Fn(&SmppReport) -> bool,
    ) -> Result<(), ProbeError> {
        let deadline = after(wait);
        while !done(report) {
            let Ok(received) = timeout_at(deadline, self.framed.next()).await else {
                return Ok(());
            };
            let frame = received.ok_or(ProbeError::ConnectionClosed)??;
            self.accept(&frame, recorder, report).await?;
        }
        Ok(())
    }

    /// Records one PDU of the gateway and answers it.
    ///
    /// # Errors
    ///
    /// [`ProbeError`] when the answer cannot be sent.
    // NOT cancel-safe: half a frame may be on the wire; the caller drops the
    // connection.
    async fn accept(
        &mut self,
        frame: &Command,
        recorder: &Recorder,
        report: &mut SmppReport,
    ) -> Result<(), ProbeError> {
        record_inbound(frame, recorder, report);
        let Some((status, pdu)) = answer_to(&frame.pdu) else {
            return Ok(());
        };
        let header = Header::new(
            0_u32,
            CommandId::from_raw(pdu.command_id_raw()),
            CommandStatus::Known(status),
            frame.header.sequence_number,
        );
        self.framed.send(Command::new(header, pdu)).await?;
        Ok(())
    }
}

/// The moment `wait` from now; now itself when `wait` does not fit.
fn after(wait: Duration) -> Instant {
    Instant::now()
        .checked_add(wait)
        .unwrap_or_else(Instant::now)
}

/// Whether `frame` answers `request`: the same sequence and the exact
/// response id of the request. A `generic_nack` with the same sequence is
/// the answer to any request.
///
/// Any of the three bind responses answers a bind request.
const fn is_answer(frame: &Command, request: &Command) -> bool {
    let response = frame.pdu.command_id_raw();
    let expected = request.pdu.command_id_raw() | RESPONSE_BIT;
    frame.header.sequence_number == request.header.sequence_number
        && (response == expected
            || response == KnownCommand::GenericNack.raw()
            || (is_bind_response(response) && is_bind_response(expected)))
}

/// Whether `raw` is the id of a bind response.
const fn is_bind_response(raw: u32) -> bool {
    raw == KnownCommand::BindTransceiver.raw() | RESPONSE_BIT
        || raw == KnownCommand::BindTransmitter.raw() | RESPONSE_BIT
        || raw == KnownCommand::BindReceiver.raw() | RESPONSE_BIT
}

/// The answer to a PDU of the gateway, `None` when SMPP knows none.
fn answer_to(pdu: &Pdu) -> Option<(KnownStatus, Pdu)> {
    let raw = pdu.command_id_raw();
    if raw & RESPONSE_BIT != 0_u32 {
        return None;
    }
    // A message with a broken body arrives as `Pdu::Unknown` with its own id.
    if raw == KnownCommand::DeliverSm.raw() {
        let answer = DeliverSmResponse::new(Vec::new());
        return Some((KnownStatus::EsmeRok, Pdu::DeliverSmResp(answer)));
    }
    if raw == KnownCommand::DataSm.raw() {
        let answer = MessageResponse::new([].as_slice().into(), Vec::new());
        return Some((KnownStatus::EsmeRok, Pdu::DataSmResp(answer)));
    }
    match pdu {
        Pdu::EnquireLink => Some((KnownStatus::EsmeRok, Pdu::EnquireLinkResp)),
        Pdu::Unbind => Some((KnownStatus::EsmeRok, Pdu::UnbindResp)),
        Pdu::AlertNotification(_) | Pdu::Outbind(_) => None,
        Pdu::GenericNack
        | Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::BindTransceiver(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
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
        | _ => Some((KnownStatus::EsmeRinvCmdId, Pdu::GenericNack)),
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use dsgw_smpp_codec::{
        Command, CommandId, CommandStatus, DeliverSmResponse, Header, KnownCommand, KnownStatus,
        MessageResponse, Pdu,
    };

    use super::{answer_to, is_answer};

    /// A command with `sequence`.
    fn command(pdu: Pdu, sequence: u32) -> Command {
        let header = Header::new(
            0_u32,
            CommandId::from_raw(pdu.command_id_raw()),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        );
        Command::new(header, pdu)
    }

    /// Pins what answers a request: its own response or a `generic_nack` with
    /// the same sequence, never a request of the gateway.
    ///
    /// # Panics
    ///
    /// When another PDU is taken for the answer.
    #[test]
    fn is_answer_needs_the_response_and_the_sequence() {
        let request = command(Pdu::EnquireLink, 1_u32);
        assert!(is_answer(&command(Pdu::EnquireLinkResp, 1_u32), &request));
        assert!(is_answer(&command(Pdu::GenericNack, 1_u32), &request));
        assert!(!is_answer(&command(Pdu::EnquireLinkResp, 2_u32), &request));
        assert!(
            !is_answer(&command(Pdu::EnquireLink, 1_u32), &request),
            "an enquire_link of the gateway is no answer"
        );
        assert!(!is_answer(&command(Pdu::UnbindResp, 1_u32), &request));
    }

    /// Pins the answers to the PDUs of the gateway.
    ///
    /// # Panics
    ///
    /// When an answer changes.
    #[test]
    fn answer_to_follows_the_request() {
        let ok = KnownStatus::EsmeRok;
        assert_eq!(
            answer_to(&Pdu::EnquireLink),
            Some((ok, Pdu::EnquireLinkResp))
        );
        assert_eq!(answer_to(&Pdu::Unbind), Some((ok, Pdu::UnbindResp)));
        assert_eq!(answer_to(&Pdu::EnquireLinkResp), None);
        let broken = |command_id: u32| Pdu::Unknown {
            command_id,
            body: Bytes::from_static(b"x"),
        };
        assert_eq!(
            answer_to(&broken(KnownCommand::DeliverSm.raw())),
            Some((ok, Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())))),
            "a broken SMS is acknowledged, else it comes again and again"
        );
        assert_eq!(
            answer_to(&broken(KnownCommand::DataSm.raw())),
            Some((
                ok,
                Pdu::DataSmResp(MessageResponse::new(Bytes::new(), Vec::new()))
            ))
        );
        assert_eq!(
            answer_to(&broken(0x0000_0777_u32)),
            Some((KnownStatus::EsmeRinvCmdId, Pdu::GenericNack))
        );
    }
}
