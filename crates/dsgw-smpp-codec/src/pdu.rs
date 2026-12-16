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

/// A decoded PDU: the header plus the typed (or raw) body.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Command {
    /// The decoded PDU header.
    pub header: Header,
    /// The PDU body.
    pub pdu: Pdu,
}

/// A PDU body.
///
/// `GenericNack` and `Unknown` are the only variants until todos 8-10 add
/// the typed bodies; every other command id with a valid length decodes to
/// [`Pdu::Unknown`], preserving the raw body for later dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Pdu {
    /// `generic_nack` (`0x8000_0000`): header only, no body (S5 section 4.1.4.1).
    GenericNack,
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
    let pdu = match header.command_id {
        CommandId::Known(KnownCommand::GenericNack) => Pdu::GenericNack,
        CommandId::Known(_) | CommandId::Other(_) => Pdu::Unknown {
            command_id: header.command_id.raw(),
            body,
        },
    };
    Ok(Command { header, pdu })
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
    writer.u32(command.header.command_id.raw());
    writer.u32(command.header.command_status.raw());
    writer.u32(command.header.sequence_number);
    match &command.pdu {
        Pdu::GenericNack => {}
        Pdu::Unknown { command_id, body } => {
            debug_assert_eq!(
                *command_id,
                command.header.command_id.raw(),
                "the header carries the same command id"
            );
            writer.raw(body);
        }
    }
    // The skeleton bodies carry no TLVs; typed bodies (todos 8-10) route
    // their TLV streams through `encode_tlvs_checked`.
    if !options.tlvs_allowed {
        // No TLVs to gate: the skeleton bodies never carry any.
    }
    let frame_len: usize = out.len();
    let declared: usize = usize::try_from(command.header.command_length).unwrap_or(usize::MAX);
    if frame_len != declared {
        return Err(EncodeError::FrameTooLarge { need: declared });
    }
    Ok(())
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
