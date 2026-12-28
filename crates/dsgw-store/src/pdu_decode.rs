//! PDU decoding helpers: the store's only consumer of `dsgw-smpp-codec`
//! and `dsgw-sms`.
//!
//! The binary decodes a `deliver_sm` frame before it reaches the store;
//! these helpers decode the user data (and receipts) of an
//! already-decoded body (§R4.13).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use dsgw_smpp_codec::{
    Command, DecodeError, DeliverSm, KnownTag, Pdu, Tlv, decode_pdu, esm_class_udhi,
    esm_message_type,
};
use dsgw_sms::{ConcatRef, Ucs2Error, Udh, UdhError, decode_unpacked, decode_utf16be, parse};

use crate::{error::StoreError, records::SCHEMA_VERSION};

/// The largest PDU the store accepts when decoding a raw frame.
pub const MAX_PDU_LEN: u32 = 66_560_u32;

/// The `message_state` value of a delivered receipt (SMPP v5.0
/// `deliver_sm`).
const MESSAGE_STATE_DELIVERED: u8 = 2_u8;

/// The `message_state` value of a failed receipt (SMPP v5.0
/// `deliver_sm`).
const MESSAGE_STATE_FAILED: u8 = 8_u8;

/// The `esm_class` message-type bits of a delivery receipt (SMPP v5.0
/// §4.7.12).
const MESSAGE_TYPE_DELIVERY: u8 = 0x04_u8;

/// The `data_coding` scheme of GSM 7-bit packed user data (§R4.7.7).
const DATA_CODING_GSM7: u8 = 0_u8;

/// The `data_coding` scheme of UCS-2 user data (§R4.7.7).
const DATA_CODING_UCS2: u8 = 8_u8;

/// The `data_coding` scheme mask (§R4.7.7).
const DATA_CODING_MASK: u8 = 0x0F_u8;

/// The NUL padding character of SMPP C-Octet strings.
const NUL: char = '\u{00}';

/// Decodes one raw SMPP frame into a [`Command`] (§R4.2).
///
/// # Errors
///
/// [`StoreError::Codec`] when the frame does not decode.
pub fn decode_frame(frame: &[u8]) -> Result<Command, StoreError> {
    Ok(decode_pdu(frame, MAX_PDU_LEN)?)
}

/// Decodes a `deliver_sm` body: the body itself, the UDH (when the UDHI
/// bit is set) and the user-data text (§R4.13).
///
/// # Errors
///
/// [`StoreError::Codec`] when the PDU is not a `deliver_sm`, the UDH
/// does not parse, or the user data does not decode under its
/// `data_coding`.
pub fn decode_deliver_sm(
    command: &Command,
) -> Result<(DeliverSm, Option<Udh>, String), StoreError> {
    let deliver = deliver_sm_of(command)?;
    let (udh, user_data) = if esm_class_udhi(deliver.fields.esm_class) {
        // The UDH is a concatenation element: IEI 0x00 (8-bit ref) or
        // 0x08 (16-bit ref), each a 5-octet header (IEI, length, ref,
        // total, sequence). Strip it; the remainder is the user data.
        let (udh_bytes, rest) = deliver.fields.short_message.split_at(UDH_CONCAT_LEN);
        (Some(parse(udh_bytes)?), rest)
    } else {
        (None, deliver.fields.short_message.as_ref())
    };
    let text = user_data_text(deliver.fields.data_coding, user_data)?;
    Ok((deliver, udh, text))
}

/// The length of a concatenation UDH element: IEI, length, reference,
/// total, sequence (5 octets for both the 8-bit and 16-bit ref forms).
const UDH_CONCAT_LEN: usize = 5_usize;

/// Decodes the user-data text of a `deliver_sm` under its `data_coding`
/// (§R4.13).
///
/// # Errors
///
/// [`StoreError::Codec`] when the coding scheme or the payload bytes
/// cannot be decoded.
pub fn user_data_text(data_coding: u8, user_data: &[u8]) -> Result<String, StoreError> {
    let text = match data_coding & DATA_CODING_MASK {
        DATA_CODING_GSM7 => decode_unpacked(user_data),
        DATA_CODING_UCS2 => decode_utf16be(user_data)?,
        other => {
            return Err(
                StoreError::Codec(postcard::Error::DeserializeBadEncoding).with_data_coding(other)
            );
        }
    };
    Ok(text.trim_end_matches(NUL).to_owned())
}

/// Decodes the UCS-2 text of user data (§R4.13).
///
/// # Errors
///
/// [`StoreError::Codec`] when the bytes do not decode.
pub fn ucs2_text(user_data: &[u8]) -> Result<String, StoreError> {
    Ok(decode_utf16be(user_data)?.trim_end_matches(NUL).to_owned())
}

/// Decodes the receipt TLVs of a `deliver_sm` receipt into a
/// [`crate::records::ReceiptRecord`] (§R4.12).
///
/// # Errors
///
/// [`StoreError::Codec`] when the PDU is not a `deliver_sm`, the
/// message type is not a delivery receipt, or no `message_state` TLV is
/// present.
pub fn decode_receipt(
    command: &Command,
    received_at: jiff::Timestamp,
) -> Result<crate::records::ReceiptRecord, StoreError> {
    let deliver = deliver_sm_of(command)?;
    if esm_message_type(deliver.fields.esm_class) != MESSAGE_TYPE_DELIVERY {
        return Err(StoreError::PduDecode(DecodeError::MissingTlv(
            KnownTag::MessageState.raw(),
        )));
    }
    let state = receipt_state(&deliver.tlvs)?;
    Ok(crate::records::ReceiptRecord {
        schema: SCHEMA_VERSION,
        state,
        message_id: deliver
            .tlvs
            .iter()
            .find_map(|tlv| tlv.receipted_message_id().ok().map(str::to_owned)),
        err: receipt_error_code(&deliver.tlvs),
        network_error_code: receipt_network_error_code(&deliver.tlvs),
        received_at,
    })
}

/// The UDH reference of a parsed [`Udh`] as a `u16` (§R4.11).
#[must_use]
pub fn udh_reference(udh: &Udh) -> u16 {
    match udh.concat.reference {
        ConcatRef::Eight(reference) => u16::from(reference),
        ConcatRef::Sixteen(reference) => reference,
        _ => 0_u16,
    }
}

/// The UDH total-part count of a parsed [`Udh`] (§R4.11).
#[must_use]
pub fn udh_total(udh: &Udh) -> u16 {
    u16::from(udh.concat.total)
}

/// The UDH 1-based sequence number of a parsed [`Udh`] (§R4.11).
#[must_use]
pub fn udh_sequence(udh: &Udh) -> u16 {
    u16::from(udh.concat.sequence)
}

/// The typed `deliver_sm` body of a [`Command`] (§R4.3).
///
/// # Errors
///
/// [`StoreError::Codec`] when the PDU is not a `deliver_sm`.
fn deliver_sm_of(command: &Command) -> Result<DeliverSm, StoreError> {
    match &command.pdu {
        Pdu::DeliverSm(deliver) => Ok(deliver.clone()),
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
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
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
        | _ => Err(StoreError::PduDecode(DecodeError::COctetOverflow {
            field: "deliver_sm",
            max: 0_usize,
        })),
    }
}

/// Maps the receipt `message_state` TLV onto a
/// [`crate::records::ReceiptState`] (§R4.12).
///
/// # Errors
///
/// [`StoreError::Codec`] when no `message_state` TLV is present.
fn receipt_state(tlvs: &[Tlv]) -> Result<crate::records::ReceiptState, StoreError> {
    let state = tlvs
        .iter()
        .find_map(|tlv| tlv.message_state().ok())
        .ok_or_else(|| {
            StoreError::PduDecode(DecodeError::MissingTlv(KnownTag::MessageState.raw()))
        })?;
    Ok(match state {
        MESSAGE_STATE_DELIVERED => crate::records::ReceiptState::Delivered,
        MESSAGE_STATE_FAILED => crate::records::ReceiptState::Failed,
        _ => crate::records::ReceiptState::EnRoute,
    })
}

/// The receipt `network_error_code` TLV, when present (§R4.12).
fn receipt_network_error_code(tlvs: &[Tlv]) -> Option<u32> {
    tlvs.iter().find_map(|tlv| {
        tlv.network_error_code()
            .ok()
            .map(|(_network_type, code)| u32::from(code))
    })
}

/// The receipt `message_state` value, when present (§R4.12).
fn receipt_error_code(tlvs: &[Tlv]) -> Option<u32> {
    tlvs.iter()
        .find_map(|tlv| tlv.message_state().ok().map(u32::from))
}

/// Attaches the offending `data_coding` to a codec error (§R4.7.7).
trait WithDataCoding {
    /// Attaches the offending `data_coding` to the error.
    fn with_data_coding(self, coding: u8) -> Self;
}

impl WithDataCoding for StoreError {
    fn with_data_coding(self, coding: u8) -> Self {
        match self {
            Self::Codec(postcard::Error::DeserializeBadEncoding) => {
                Self::PduDecode(DecodeError::COctetOverflow {
                    field: "data_coding",
                    max: usize::from(coding),
                })
            }
            Self::KeysFile { reason: _ }
            | Self::KeyMismatch
            | Self::Locked { path: _ }
            | Self::Schema {
                found: _,
                supported: _,
            }
            | Self::Redb(_)
            | Self::Database(_)
            | Self::Transaction(_)
            | Self::Table(_)
            | Self::Storage(_)
            | Self::Commit(_)
            | Self::Codec(_)
            | Self::PduDecode(_)
            | Self::Udh(_)
            | Self::Ucs2(_)
            | Self::Envelope { reason: _ }
            | Self::Base64(_)
            | Self::Uuid(_)
            | Self::Timestamp(_)
            | Self::Io(_)
            | Self::Writer(_)
            | Self::Dump { line: _ }
            | Self::NotEmpty => self,
        }
    }
}

/// The unused-import guard for `UdhError` (§R4.11).
const _: Option<UdhError> = None;

/// The unused-import guard for `Ucs2Error` (§R4.3).
const _: Option<Ucs2Error> = None;
