//! PDU dispatch skeleton: `decode_pdu` / `encode_pdu` (§R4.2, §R4.5).
//!
//! Typed PDU bodies land here in todos 8-10; the dispatch matches on
//! [`CommandId`] so new variants slot in without touching the framing.

use bytes::{Bytes, BytesMut};

use crate::{
    command::{CommandId, KnownCommand},
    error::{DecodeError, EncodeError},
    header::{HEADER_LEN, Header},
    primitives::{Reader, Writer},
    tlv::{Tlv, encode_tlvs},
};

pub(crate) mod ancillary;
pub(crate) mod message;
pub(crate) mod session;

pub use ancillary::{
    BroadcastSm, BroadcastSmResponse, CancelBroadcastSm, CancelBroadcastSmResponse, CancelSm,
    CancelSmResponse, QueryBroadcastSm, QueryBroadcastSmResponse, QuerySm, QuerySmResponse,
    ReplaceSm, ReplaceSmResponse,
};
pub use message::{
    DataSm, DeliverSm, DeliverSmResponse, DestAddress, DestFlag, MessageFields, MessageResponse,
    SubmitMulti, SubmitMultiResponse, SubmitSm, SubmitSmSpecific, UnsuccessSme, esm_class_udhi,
    esm_message_type,
};
pub use session::{AlertNotification, BindRequest, BindResponse, Outbind};

/// A decoded PDU: the header plus the typed (or raw) body.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Command {
    /// The decoded PDU header.
    pub header: Header,
    /// The PDU body.
    pub pdu: Pdu,
}

impl Command {
    /// Builds a [`Command`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(header: Header, pdu: Pdu) -> Self {
        Self { header, pdu }
    }
}

impl Pdu {
    /// The typed `deliver_sm` body, when this PDU is one (todo 28).
    #[must_use]
    #[inline]
    pub const fn deliver(&self) -> Option<&DeliverSm> {
        match self {
            Self::DeliverSm(deliver) => Some(deliver),
            Self::GenericNack
            | Self::BindTransmitter(_)
            | Self::BindReceiver(_)
            | Self::BindTransceiver(_)
            | Self::BindTransmitterResp(_)
            | Self::BindReceiverResp(_)
            | Self::BindTransceiverResp(_)
            | Self::Outbind(_)
            | Self::Unbind
            | Self::UnbindResp
            | Self::EnquireLink
            | Self::EnquireLinkResp
            | Self::AlertNotification(_)
            | Self::SubmitSm(_)
            | Self::SubmitSmResp(_)
            | Self::SubmitMulti(_)
            | Self::SubmitMultiResp(_)
            | Self::DeliverSmResp(_)
            | Self::DataSm(_)
            | Self::DataSmResp(_)
            | Self::QuerySm(_)
            | Self::QuerySmResp(_)
            | Self::CancelSm(_)
            | Self::CancelSmResp(_)
            | Self::ReplaceSm(_)
            | Self::ReplaceSmResp(_)
            | Self::BroadcastSm(_)
            | Self::BroadcastSmResp(_)
            | Self::QueryBroadcastSm(_)
            | Self::QueryBroadcastSmResp(_)
            | Self::CancelBroadcastSm(_)
            | Self::CancelBroadcastSmResp(_)
            | Self::Unknown {
                command_id: _,
                body: _,
            } => None,
        }
    }

    /// The `data_sm` body, when this PDU is one (todo 28, §R4.13).
    #[must_use]
    #[inline]
    pub const fn data_sm(&self) -> Option<&DataSm> {
        match self {
            Self::DataSm(data) => Some(data),
            Self::GenericNack
            | Self::BindTransmitter(_)
            | Self::BindReceiver(_)
            | Self::BindTransceiver(_)
            | Self::BindTransmitterResp(_)
            | Self::BindReceiverResp(_)
            | Self::BindTransceiverResp(_)
            | Self::Outbind(_)
            | Self::Unbind
            | Self::UnbindResp
            | Self::EnquireLink
            | Self::EnquireLinkResp
            | Self::AlertNotification(_)
            | Self::SubmitSm(_)
            | Self::SubmitSmResp(_)
            | Self::SubmitMulti(_)
            | Self::SubmitMultiResp(_)
            | Self::DeliverSm(_)
            | Self::DeliverSmResp(_)
            | Self::DataSmResp(_)
            | Self::QuerySm(_)
            | Self::QuerySmResp(_)
            | Self::CancelSm(_)
            | Self::CancelSmResp(_)
            | Self::ReplaceSm(_)
            | Self::ReplaceSmResp(_)
            | Self::BroadcastSm(_)
            | Self::BroadcastSmResp(_)
            | Self::QueryBroadcastSm(_)
            | Self::QueryBroadcastSmResp(_)
            | Self::CancelBroadcastSm(_)
            | Self::CancelBroadcastSmResp(_)
            | Self::Unknown {
                command_id: _,
                body: _,
            } => None,
        }
    }

    /// The raw wire `command_id` of this PDU body (S5 section 3.2.1.2):
    /// response variants carry bit 31, [`Pdu::Unknown`] carries the
    /// verbatim wire id.
    #[must_use]
    #[inline]
    pub const fn command_id_raw(&self) -> u32 {
        match self {
            Self::GenericNack => KnownCommand::GenericNack.raw(),
            Self::BindTransmitter(_) => KnownCommand::BindTransmitter.raw(),
            Self::BindReceiver(_) => KnownCommand::BindReceiver.raw(),
            Self::BindTransceiver(_) => KnownCommand::BindTransceiver.raw(),
            Self::BindTransmitterResp(_) => KnownCommand::BindTransmitter.raw() | 0x8000_0000,
            Self::BindReceiverResp(_) => KnownCommand::BindReceiver.raw() | 0x8000_0000,
            Self::BindTransceiverResp(_) => KnownCommand::BindTransceiver.raw() | 0x8000_0000,
            Self::Outbind(_) => KnownCommand::Outbind.raw(),
            Self::Unbind => KnownCommand::Unbind.raw(),
            Self::UnbindResp => KnownCommand::Unbind.raw() | 0x8000_0000,
            Self::EnquireLink => KnownCommand::EnquireLink.raw(),
            Self::EnquireLinkResp => KnownCommand::EnquireLink.raw() | 0x8000_0000,
            Self::AlertNotification(_) => KnownCommand::AlertNotification.raw(),
            Self::SubmitSm(_) => KnownCommand::SubmitSm.raw(),
            Self::SubmitSmResp(_) => KnownCommand::SubmitSm.raw() | 0x8000_0000,
            Self::SubmitMulti(_) => KnownCommand::SubmitMulti.raw(),
            Self::SubmitMultiResp(_) => KnownCommand::SubmitMulti.raw() | 0x8000_0000,
            Self::DeliverSm(_) => KnownCommand::DeliverSm.raw(),
            Self::DeliverSmResp(_) => KnownCommand::DeliverSm.raw() | 0x8000_0000,
            Self::DataSm(_) => KnownCommand::DataSm.raw(),
            Self::DataSmResp(_) => KnownCommand::DataSm.raw() | 0x8000_0000,
            Self::QuerySm(_) => KnownCommand::QuerySm.raw(),
            Self::QuerySmResp(_) => KnownCommand::QuerySm.raw() | 0x8000_0000,
            Self::CancelSm(_) => KnownCommand::CancelSm.raw(),
            Self::CancelSmResp(_) => KnownCommand::CancelSm.raw() | 0x8000_0000,
            Self::ReplaceSm(_) => KnownCommand::ReplaceSm.raw(),
            Self::ReplaceSmResp(_) => KnownCommand::ReplaceSm.raw() | 0x8000_0000,
            Self::BroadcastSm(_) => KnownCommand::BroadcastSm.raw(),
            Self::BroadcastSmResp(_) => KnownCommand::BroadcastSm.raw() | 0x8000_0000,
            Self::QueryBroadcastSm(_) => KnownCommand::QueryBroadcastSm.raw(),
            Self::QueryBroadcastSmResp(_) => KnownCommand::QueryBroadcastSm.raw() | 0x8000_0000,
            Self::CancelBroadcastSm(_) => KnownCommand::CancelBroadcastSm.raw(),
            Self::CancelBroadcastSmResp(_) => KnownCommand::CancelBroadcastSm.raw() | 0x8000_0000,
            Self::Unknown {
                command_id,
                body: _,
            } => *command_id,
        }
    }
}

/// A PDU body.
///
/// The session-management bodies (todo 8) are typed; the message and
/// ancillary bodies land in todos 9-10. Every other command id with a valid
/// length decodes to [`Pdu::Unknown`], preserving the raw body for later
/// dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Pdu {
    /// `generic_nack` (`0x8000_0000`): header only, no body (S5 section 4.1.4.1).
    GenericNack,
    /// `bind_transmitter` (`0x0000_0002`): the bind request body
    /// (S5 section 4.1.1.1).
    BindTransmitter(BindRequest),
    /// `bind_receiver` (`0x0000_0001`): the bind request body
    /// (S5 section 4.1.1.3).
    BindReceiver(BindRequest),
    /// `bind_transceiver` (`0x0000_0009`): the bind request body
    /// (S5 section 4.1.1.5).
    BindTransceiver(BindRequest),
    /// `bind_transmitter_resp` (`0x8000_0002`): the bind response body
    /// (S5 section 4.1.1.2).
    BindTransmitterResp(BindResponse),
    /// `bind_receiver_resp` (`0x8000_0001`): the bind response body
    /// (S5 section 4.1.1.4).
    BindReceiverResp(BindResponse),
    /// `bind_transceiver_resp` (`0x8000_0009`): the bind response body
    /// (S5 section 4.1.1.6).
    BindTransceiverResp(BindResponse),
    /// `outbind` (`0x0000_000B`): the outbind body (S5 section 4.1.1.7).
    Outbind(Outbind),
    /// `unbind` (`0x0000_0006`): header only (S5 section 4.1.1.8).
    Unbind,
    /// `unbind_resp` (`0x8000_0006`): header only (S5 section 4.1.1.9).
    UnbindResp,
    /// `enquire_link` (`0x0000_0015`): header only (S5 section 4.1.2.1).
    EnquireLink,
    /// `enquire_link_resp` (`0x8000_0015`): header only
    /// (S5 section 4.1.2.2).
    EnquireLinkResp,
    /// `alert_notification` (`0x0000_0102`): the alert notification body
    /// (S5 section 4.1.3.1); no response PDU exists.
    AlertNotification(AlertNotification),
    /// `submit_sm` (`0x0000_0004`): the `submit_sm` body
    /// (S5 section 4.2.1.1).
    SubmitSm(SubmitSm),
    /// `submit_sm_resp` (`0x8000_0004`): the `submit_sm` response body
    /// (S5 section 4.2.1.2).
    SubmitSmResp(MessageResponse),
    /// `submit_multi` (`0x0000_0021`): the `submit_multi` body
    /// (S5 section 4.2.3.1).
    SubmitMulti(SubmitMulti),
    /// `submit_multi_resp` (`0x8000_0021`): the `submit_multi` response body
    /// (S5 section 4.2.3.2).
    SubmitMultiResp(SubmitMultiResponse),
    /// `deliver_sm` (`0x0000_0005`): the `deliver_sm` body
    /// (S5 section 4.3.1.1).
    DeliverSm(DeliverSm),
    /// `deliver_sm_resp` (`0x8000_0005`): the `deliver_sm` response body
    /// (S5 section 4.3.1.2).
    DeliverSmResp(DeliverSmResponse),
    /// `data_sm` (`0x0000_0103`): the `data_sm` body
    /// (S5 section 4.2.2.1).
    DataSm(DataSm),
    /// `data_sm_resp` (`0x8000_0103`): the `data_sm` response body
    /// (S5 section 4.2.2.2).
    DataSmResp(MessageResponse),
    /// `query_sm` (`0x0000_0003`): the `query_sm` body
    /// (S5 section 4.5.2.1).
    QuerySm(QuerySm),
    /// `query_sm_resp` (`0x8000_0003`): the `query_sm` response body
    /// (S5 section 4.5.2.2).
    QuerySmResp(QuerySmResponse),
    /// `cancel_sm` (`0x0000_0008`): the `cancel_sm` body
    /// (S5 section 4.5.1.1).
    CancelSm(CancelSm),
    /// `cancel_sm_resp` (`0x8000_0008`): the `cancel_sm` response body
    /// (S5 section 4.5.1.2).
    CancelSmResp(CancelSmResponse),
    /// `replace_sm` (`0x0000_0007`): the `replace_sm` body
    /// (S5 section 4.5.3.1).
    ReplaceSm(ReplaceSm),
    /// `replace_sm_resp` (`0x8000_0007`): the `replace_sm` response body
    /// (S5 section 4.5.3.2).
    ReplaceSmResp(ReplaceSmResponse),
    /// `broadcast_sm` (`0x0000_0111`): the `broadcast_sm` body
    /// (S5 section 4.4.1.1).
    BroadcastSm(BroadcastSm),
    /// `broadcast_sm_resp` (`0x8000_0111`): the `broadcast_sm` response body
    /// (S5 section 4.4.1.2).
    BroadcastSmResp(BroadcastSmResponse),
    /// `query_broadcast_sm` (`0x0000_0112`): the `query_broadcast_sm` body
    /// (S5 section 4.6.1.1).
    QueryBroadcastSm(QueryBroadcastSm),
    /// `query_broadcast_sm_resp` (`0x8000_0112`): the `query_broadcast_sm`
    /// response body (S5 section 4.6.1.3).
    QueryBroadcastSmResp(QueryBroadcastSmResponse),
    /// `cancel_broadcast_sm` (`0x0000_0113`): the `cancel_broadcast_sm` body
    /// (S5 section 4.6.2.1).
    CancelBroadcastSm(CancelBroadcastSm),
    /// `cancel_broadcast_sm_resp` (`0x8000_0113`): the `cancel_broadcast_sm`
    /// response body (S5 section 4.6.2.3).
    CancelBroadcastSmResp(CancelBroadcastSmResponse),
    /// A command id whose typed body is not modelled yet (or a vendor id):
    /// the raw id and the body after the header, verbatim.
    Unknown {
        /// The raw `command_id` value.
        command_id: u32,
        /// The PDU body after the 16-octet header, verbatim.
        body: Bytes,
    },
}

/// Encoder options (§R4.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EncodeOptions {
    /// Whether the peer's `bind_resp` negotiated TLV support
    /// (`sc_interface_version >= 0x34`, §R4.1).
    pub tlvs_allowed: bool,
}

impl EncodeOptions {
    /// Options for a peer whose `bind_resp` did not carry
    /// `sc_interface_version`: no TLVs may be sent (§R4.1).
    #[must_use]
    #[inline]
    pub const fn no_tlvs() -> Self {
        Self {
            tlvs_allowed: false,
        }
    }

    /// Options for a peer that negotiated `sc_interface_version >= 0x34`.
    #[must_use]
    #[inline]
    pub const fn tlvs() -> Self {
        Self { tlvs_allowed: true }
    }
}

/// Encodes `command` into `out` with its `command_length` recomputed from
/// the actual frame length (§R4.5).
///
/// [`encode_pdu`] writes the header's `command_length` verbatim and then
/// verifies it against the written frame, so the header must carry the
/// frame's real length before the call. This helper computes the length by
/// a probe encode (declared length 0) and patches it into the real command
/// before the final encode; a caller that never pre-computes the length
/// calls this instead.
///
/// # Errors
///
/// Propagates the same errors as [`encode_pdu`].
#[inline]
pub fn encode_pdu_with_length(
    command: &Command,
    out: &mut BytesMut,
    options: EncodeOptions,
) -> Result<(), EncodeError> {
    let mut probe_out = BytesMut::new();
    let probe = Command::new(
        Header::new(
            0_u32,
            command.header.command_id,
            command.header.command_status,
            command.header.sequence_number,
        ),
        command.pdu.clone(),
    );
    let _probe = encode_pdu(&probe, &mut probe_out, options);
    let frame_len = u32::try_from(probe_out.len()).unwrap_or(u32::MAX);
    let mut patched = command.clone();
    patched.header.command_length = frame_len;
    encode_pdu(&patched, out, options)
}

/// Decodes one PDU frame: the header, then the body dispatched by
/// [`CommandId`] (§R4.2, §R4.5).
///
/// `max_pdu_len` bounds `command_length`; the frame must carry exactly
/// `command_length` octets.
///
/// # Errors
///
/// Propagates [`DecodeError::ShortHeader`], [`DecodeError::InvalidCommandLength`]
/// and the body decoders' errors.
#[inline]
pub fn decode_pdu(frame: &[u8], max_pdu_len: u32) -> Result<Command, DecodeError> {
    let mut reader = Reader::new(frame);
    let header = Header::decode(&mut reader, max_pdu_len)?;
    let total: usize = usize::try_from(header.command_length).unwrap_or(usize::MAX);
    let body_len: usize =
        total
            .checked_sub(HEADER_LEN)
            .ok_or(DecodeError::InvalidCommandLength(
                header.command_length,
                max_pdu_len,
            ))?;
    let body = reader.bytes(body_len)?;
    // The frame must carry exactly `command_length` octets (§R4.5): a peer
    // that lies about the length (a short frame, or one padded past its own
    // length) is not trusted further.
    if frame.len() != total {
        return Err(DecodeError::InvalidCommandLength(
            header.command_length,
            max_pdu_len,
        ));
    }
    let body_for_reader = body.clone();
    let mut body_reader = Reader::new(&body_for_reader);
    // `CommandId::from_raw` maps a response id onto the known request-form
    // command, so the response bit is recovered from the wire value before
    // the header parse loses it (S5 section 3.2.1.2).
    let mut probe = Reader::new(frame);
    let _command_length: u32 = probe.u32()?;
    let raw_command_id: u32 = probe.u32()?;
    let is_response = raw_command_id & 0x8000_0000 != 0;
    let pdu = match header.command_id {
        CommandId::Known(
            KnownCommand::QuerySm
            | KnownCommand::CancelSm
            | KnownCommand::ReplaceSm
            | KnownCommand::BroadcastSm
            | KnownCommand::QueryBroadcastSm
            | KnownCommand::CancelBroadcastSm,
        ) => decode_ancillary_body(header, &mut body_reader, is_response)?,
        CommandId::Known(
            KnownCommand::GenericNack
            | KnownCommand::BindReceiver
            | KnownCommand::BindTransmitter
            | KnownCommand::SubmitSm
            | KnownCommand::DeliverSm
            | KnownCommand::Unbind
            | KnownCommand::BindTransceiver
            | KnownCommand::Outbind
            | KnownCommand::EnquireLink
            | KnownCommand::SubmitMulti
            | KnownCommand::AlertNotification
            | KnownCommand::DataSm,
        )
        | CommandId::Other(_) => {
            decode_body(header, &mut body_reader, raw_command_id, is_response, body)?
        }
    };
    Ok(Command { header, pdu })
}

/// Decodes the PDU body dispatched by [`CommandId`] (S5 sections 4.1-4.6).
///
/// # Errors
///
/// Propagates the body decoders' errors and reports an untyped command id as
/// [`Pdu::Unknown`].
#[inline]
fn decode_body(
    header: Header,
    body_reader: &mut Reader<'_>,
    raw_command_id: u32,
    is_response: bool,
    body: Bytes,
) -> Result<Pdu, DecodeError> {
    match header.command_id {
        CommandId::Known(KnownCommand::GenericNack) => Ok(Pdu::GenericNack),
        CommandId::Known(KnownCommand::BindTransmitter) if !is_response => {
            Ok({ Pdu::BindTransmitter(BindRequest::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::BindReceiver) if !is_response => {
            Ok({ Pdu::BindReceiver(BindRequest::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::BindTransceiver) if !is_response => {
            Ok({ Pdu::BindTransceiver(BindRequest::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::BindTransmitter) if is_response => Ok(
            Pdu::BindTransmitterResp(BindResponse::decode(body_reader, header.command_status)?),
        ),
        CommandId::Known(KnownCommand::BindReceiver) if is_response => Ok(Pdu::BindReceiverResp(
            BindResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(KnownCommand::BindTransceiver) if is_response => Ok(
            Pdu::BindTransceiverResp(BindResponse::decode(body_reader, header.command_status)?),
        ),
        CommandId::Known(KnownCommand::Outbind) => Ok(Pdu::Outbind(Outbind::decode(body_reader)?)),
        CommandId::Known(KnownCommand::Unbind) if !is_response => Ok(Pdu::Unbind),
        CommandId::Known(KnownCommand::Unbind) if is_response => Ok(Pdu::UnbindResp),
        CommandId::Known(KnownCommand::EnquireLink) if !is_response => Ok(Pdu::EnquireLink),
        CommandId::Known(KnownCommand::EnquireLink) if is_response => Ok(Pdu::EnquireLinkResp),
        CommandId::Known(KnownCommand::AlertNotification) => {
            Ok({ Pdu::AlertNotification(AlertNotification::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::SubmitSm) if !is_response => {
            Ok({ Pdu::SubmitSm(SubmitSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::SubmitSm) if is_response => Ok(Pdu::SubmitSmResp(
            MessageResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(KnownCommand::SubmitMulti) if !is_response => {
            Ok({ Pdu::SubmitMulti(SubmitMulti::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::SubmitMulti) if is_response => Ok(Pdu::SubmitMultiResp(
            SubmitMultiResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(KnownCommand::DeliverSm) if !is_response => {
            Ok({ Pdu::DeliverSm(DeliverSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::DeliverSm) if is_response => Ok({
            Pdu::DeliverSmResp(DeliverSmResponse::decode(
                body_reader,
                header.command_status,
            )?)
        }),
        CommandId::Known(KnownCommand::DataSm) if !is_response => {
            Ok({ Pdu::DataSm(DataSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::DataSm) if is_response => Ok(Pdu::DataSmResp(
            MessageResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(_) | CommandId::Other(_) => Ok(Pdu::Unknown {
            command_id: raw_command_id,
            body,
        }),
    }
}

/// Decodes the ancillary PDU bodies dispatched by [`CommandId`]
/// (S5 sections 4.4-4.6).
///
/// # Errors
///
/// Propagates the body decoders' errors.
#[inline]
fn decode_ancillary_body(
    header: Header,
    body_reader: &mut Reader<'_>,
    is_response: bool,
) -> Result<Pdu, DecodeError> {
    match header.command_id {
        CommandId::Known(KnownCommand::QuerySm) if !is_response => {
            Ok({ Pdu::QuerySm(QuerySm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::QuerySm) if is_response => Ok(Pdu::QuerySmResp(
            QuerySmResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(KnownCommand::CancelSm) if !is_response => {
            Ok({ Pdu::CancelSm(CancelSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::CancelSm) if is_response => {
            Ok({ Pdu::CancelSmResp(CancelSmResponse::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::ReplaceSm) if !is_response => {
            Ok({ Pdu::ReplaceSm(ReplaceSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::ReplaceSm) if is_response => {
            Ok({ Pdu::ReplaceSmResp(ReplaceSmResponse::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::BroadcastSm) if !is_response => {
            Ok({ Pdu::BroadcastSm(BroadcastSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::BroadcastSm) if is_response => Ok(Pdu::BroadcastSmResp(
            BroadcastSmResponse::decode(body_reader, header.command_status)?,
        )),
        CommandId::Known(KnownCommand::QueryBroadcastSm) if !is_response => {
            Ok({ Pdu::QueryBroadcastSm(QueryBroadcastSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::QueryBroadcastSm) if is_response => Ok({
            Pdu::QueryBroadcastSmResp(QueryBroadcastSmResponse::decode(
                body_reader,
                header.command_status,
            )?)
        }),
        CommandId::Known(KnownCommand::CancelBroadcastSm) if !is_response => {
            Ok({ Pdu::CancelBroadcastSm(CancelBroadcastSm::decode(body_reader)?) })
        }
        CommandId::Known(KnownCommand::CancelBroadcastSm) if is_response => {
            Ok({ Pdu::CancelBroadcastSmResp(CancelBroadcastSmResponse::decode(body_reader)?) })
        }
        CommandId::Known(
            KnownCommand::GenericNack
            | KnownCommand::BindReceiver
            | KnownCommand::BindTransmitter
            | KnownCommand::SubmitSm
            | KnownCommand::DeliverSm
            | KnownCommand::Unbind
            | KnownCommand::BindTransceiver
            | KnownCommand::Outbind
            | KnownCommand::EnquireLink
            | KnownCommand::SubmitMulti
            | KnownCommand::AlertNotification
            | KnownCommand::DataSm
            | KnownCommand::QuerySm
            | KnownCommand::CancelSm
            | KnownCommand::ReplaceSm
            | KnownCommand::BroadcastSm
            | KnownCommand::QueryBroadcastSm
            | KnownCommand::CancelBroadcastSm,
        )
        | CommandId::Other(_) => Ok(Pdu::GenericNack),
    }
}

/// Encodes one PDU into `out` (S5 section 3.2.1: header first, then the body
/// and TLV parameters).
///
/// # Errors
///
/// Propagates [`EncodeError::TlvNotAllowed`], [`EncodeError::PayloadConflict`]
/// and the body encoders' errors.
#[inline]
pub fn encode_pdu(
    command: &Command,
    out: &mut BytesMut,
    options: EncodeOptions,
) -> Result<(), EncodeError> {
    let mut writer = Writer::new(out);
    writer.u32(command.header.command_length);
    writer.u32(raw_command_id(&command.pdu));
    writer.u32(command.header.command_status.raw());
    writer.u32(command.header.sequence_number);
    match &command.pdu {
        Pdu::BindTransmitter(request)
        | Pdu::BindReceiver(request)
        | Pdu::BindTransceiver(request) => {
            request.encode(&mut writer, &[], options.tlvs_allowed)?;
        }
        Pdu::BindTransmitterResp(response)
        | Pdu::BindReceiverResp(response)
        | Pdu::BindTransceiverResp(response) => {
            response.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::Outbind(outbind) => outbind.encode(&mut writer)?,
        Pdu::AlertNotification(alert) => {
            alert.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::SubmitSm(submit) => submit.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::SubmitSmResp(response) | Pdu::DataSmResp(response) => {
            response.encode_with_status(
                &mut writer,
                options.tlvs_allowed,
                command.header.command_status,
            )?;
        }
        Pdu::SubmitMulti(submit_multi) => {
            submit_multi.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::SubmitMultiResp(response) => {
            response.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::DeliverSm(deliver) => deliver.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::DeliverSmResp(response) => {
            response.encode_with_status(
                &mut writer,
                options.tlvs_allowed,
                command.header.command_status,
            )?;
        }
        Pdu::DataSm(data_sm) => data_sm.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::QuerySm(query) => query.encode(&mut writer)?,
        Pdu::QuerySmResp(response) => response.encode(&mut writer)?,
        Pdu::CancelSm(cancel) => cancel.encode(&mut writer)?,
        Pdu::CancelSmResp(_) => CancelSmResponse::encode(&mut writer)?,
        Pdu::ReplaceSm(replace) => replace.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::ReplaceSmResp(_) => ReplaceSmResponse::encode(&mut writer)?,
        Pdu::BroadcastSm(broadcast) => broadcast.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::BroadcastSmResp(response) => response.encode(&mut writer, options.tlvs_allowed)?,
        Pdu::QueryBroadcastSm(query_broadcast) => {
            query_broadcast.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::QueryBroadcastSmResp(response) => {
            response.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::CancelBroadcastSm(cancel_broadcast) => {
            cancel_broadcast.encode(&mut writer, options.tlvs_allowed)?;
        }
        Pdu::CancelBroadcastSmResp(_) => CancelBroadcastSmResponse::encode(&mut writer)?,
        Pdu::GenericNack
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp => {}
        Pdu::Unknown { command_id, body } => {
            debug_assert_eq!(
                *command_id & 0x7FFF_FFFF,
                command.header.command_id.raw() & 0x7FFF_FFFF,
                "the header and the body carry the same command id"
            );
            writer.raw(body);
        }
    }
    let frame_len: usize = out.len();
    let declared: usize = usize::try_from(command.header.command_length).unwrap_or(usize::MAX);
    if frame_len != declared {
        return Err(EncodeError::FrameTooLarge { need: declared });
    }
    Ok(())
}

/// The raw wire `command_id` of a PDU body: response variants carry bit 31
/// (S5 section 3.2.1.2), [`Pdu::Unknown`] carries the verbatim wire id.
#[must_use]
#[inline]
const fn raw_command_id(pdu: &Pdu) -> u32 {
    match pdu {
        Pdu::GenericNack => KnownCommand::GenericNack.raw(),
        Pdu::BindTransmitter(_) => KnownCommand::BindTransmitter.raw(),
        Pdu::BindReceiver(_) => KnownCommand::BindReceiver.raw(),
        Pdu::BindTransceiver(_) => KnownCommand::BindTransceiver.raw(),
        Pdu::BindTransmitterResp(_) => KnownCommand::BindTransmitter.raw() | 0x8000_0000,
        Pdu::BindReceiverResp(_) => KnownCommand::BindReceiver.raw() | 0x8000_0000,
        Pdu::BindTransceiverResp(_) => KnownCommand::BindTransceiver.raw() | 0x8000_0000,
        Pdu::Outbind(_) => KnownCommand::Outbind.raw(),
        Pdu::Unbind => KnownCommand::Unbind.raw(),
        Pdu::UnbindResp => KnownCommand::Unbind.raw() | 0x8000_0000,
        Pdu::EnquireLink => KnownCommand::EnquireLink.raw(),
        Pdu::EnquireLinkResp => KnownCommand::EnquireLink.raw() | 0x8000_0000,
        Pdu::AlertNotification(_) => KnownCommand::AlertNotification.raw(),
        Pdu::SubmitSm(_) => KnownCommand::SubmitSm.raw(),
        Pdu::SubmitSmResp(_) => KnownCommand::SubmitSm.raw() | 0x8000_0000,
        Pdu::SubmitMulti(_) => KnownCommand::SubmitMulti.raw(),
        Pdu::SubmitMultiResp(_) => KnownCommand::SubmitMulti.raw() | 0x8000_0000,
        Pdu::DeliverSm(_) => KnownCommand::DeliverSm.raw(),
        Pdu::DeliverSmResp(_) => KnownCommand::DeliverSm.raw() | 0x8000_0000,
        Pdu::DataSm(_) => KnownCommand::DataSm.raw(),
        Pdu::DataSmResp(_) => KnownCommand::DataSm.raw() | 0x8000_0000,
        Pdu::QuerySm(_) => KnownCommand::QuerySm.raw(),
        Pdu::QuerySmResp(_) => KnownCommand::QuerySm.raw() | 0x8000_0000,
        Pdu::CancelSm(_) => KnownCommand::CancelSm.raw(),
        Pdu::CancelSmResp(_) => KnownCommand::CancelSm.raw() | 0x8000_0000,
        Pdu::ReplaceSm(_) => KnownCommand::ReplaceSm.raw(),
        Pdu::ReplaceSmResp(_) => KnownCommand::ReplaceSm.raw() | 0x8000_0000,
        Pdu::BroadcastSm(_) => KnownCommand::BroadcastSm.raw(),
        Pdu::BroadcastSmResp(_) => KnownCommand::BroadcastSm.raw() | 0x8000_0000,
        Pdu::QueryBroadcastSm(_) => KnownCommand::QueryBroadcastSm.raw(),
        Pdu::QueryBroadcastSmResp(_) => KnownCommand::QueryBroadcastSm.raw() | 0x8000_0000,
        Pdu::CancelBroadcastSm(_) => KnownCommand::CancelBroadcastSm.raw(),
        Pdu::CancelBroadcastSmResp(_) => KnownCommand::CancelBroadcastSm.raw() | 0x8000_0000,
        Pdu::Unknown {
            command_id,
            body: _,
        } => *command_id,
    }
}

/// Encodes a TLV stream after the standard fields of a PDU body (§R4.1).
///
/// # Errors
///
/// Returns [`EncodeError::TlvNotAllowed`] when `options.tlvs_allowed` is
/// `false` and `tlvs` is non-empty.
#[inline]
pub fn encode_tlvs_checked(
    writer: &mut Writer<'_>,
    tlvs: &[Tlv],
    options: EncodeOptions,
) -> Result<(), EncodeError> {
    if !options.tlvs_allowed && !tlvs.is_empty() {
        return Err(EncodeError::TlvNotAllowed);
    }
    encode_tlvs(writer, tlvs)
}
