//! Ancillary PDU bodies (todo 10, §R4.2, S5 sections 4.4-4.6).
//!
//! Typed bodies for the message broadcast operations (`broadcast_sm` and its
//! response), the ancillary submission operations (`cancel_sm`, `query_sm`,
//! `replace_sm` and their responses) and the ancillary broadcast operations
//! (`query_broadcast_sm`, `cancel_broadcast_sm` and their responses).
//!
//! The `broadcast_sm` mandatory TLVs (S5 section 4.4.1.1) are
//! `broadcast_area_identifier`, `broadcast_content_type`,
//! `broadcast_rep_num`, `broadcast_frequency_interval` and `message_payload`;
//! a decode with one absent reports [`DecodeError::MissingTlv`] with the tag
//! of the first absent TLV (the `ESME_RMISSINGTLV` semantics of S5 section
//! 4.7.6, §R4.2).
//!
//! Field maxima are the S5 section 4.4-4.6 tables: `service_type` max 6,
//! `message_id` max 65, `source_addr`/`destination_addr` max 21,
//! `short_message` 0-255 octets (all C-Octet maxima include the NUL, §R4.6).

use core::fmt;

use bytes::Bytes;

use crate::{
    error::{DecodeError, EncodeError},
    primitives::{Reader, Writer},
    status::{CommandStatus, KnownStatus},
    tlv::{KnownTag, Tlv, TlvTag, decode_refused_body, decode_tlvs, encode_tlvs},
};

/// The `service_type` field maximum, including the NUL (S5 section 4.7.25).
const SERVICE_TYPE_MAX: usize = 6;
/// The `source_addr` / `destination_addr` field maximum, including the NUL
/// (S5 sections 4.7.29 and 4.7.8).
const ADDR_MAX: usize = 21;
/// The `message_id` field maximum, including the NUL (S5 section 4.7.14).
const MESSAGE_ID_MAX: usize = 65;
/// The `short_message` field maximum in octets (S5 section 4.7.26).
const SHORT_MESSAGE_MAX: usize = 255;
/// The `schedule_delivery_time` / `validity_period` field maximum, including
/// the NUL (S5 section 4.7.23: 1 or 17 octets).
const TIME_FIELD_MAX: usize = 17;

/// A decoded `broadcast_sm` body (S5 section 4.4.1.1).
///
/// `tlvs` carries the mandatory broadcast TLVs plus the optional broadcast
/// request TLVs in wire order; the decode side reports
/// [`DecodeError::MissingTlv`] when a mandatory TLV is absent.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct BroadcastSm {
    /// `service_type`: the CBS application service
    /// (S5 section 4.7.25).
    pub service_type: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// `message_id`: the MC message ID of the message being replaced in a
    /// broadcast replacement; empty when not replacing
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `priority_flag`: message priority level
    /// (S5 section 4.7.19).
    pub priority_flag: u8,
    /// `schedule_delivery_time`: absolute or relative time per S5 section
    /// 4.7.23.1; empty requests immediate broadcast.
    pub schedule_delivery_time: Bytes,
    /// `validity_period`: absolute or relative time per S5 section
    /// 4.7.23.2; empty derives the default from `broadcast_rep_num` and
    /// `broadcast_frequency_interval`.
    pub validity_period: Bytes,
    /// `replace_if_present_flag`: replacement flag
    /// (S5 section 4.7.22).
    pub replace_if_present_flag: u8,
    /// `data_coding`: encoding scheme of the user data
    /// (S5 section 4.7.7).
    pub data_coding: u8,
    /// `sm_default_msg_id`: index of a pre-defined canned message
    /// (S5 section 4.7.27).
    pub sm_default_msg_id: u8,
    /// The broadcast TLVs (mandatory and optional), in wire order
    /// (S5 sections 4.4.1.1 and 4.4.2).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr`: private data never reaches a log.
impl fmt::Debug for BroadcastSm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BroadcastSm")
            .field("service_type", &self.service_type)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("message_id", &self.message_id)
            .field("priority_flag", &self.priority_flag)
            .field("schedule_delivery_time", &self.schedule_delivery_time)
            .field("validity_period", &self.validity_period)
            .field("replace_if_present_flag", &self.replace_if_present_flag)
            .field("data_coding", &self.data_coding)
            .field("sm_default_msg_id", &self.sm_default_msg_id)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

impl BroadcastSm {
    /// Builds a [`BroadcastSm`] from its parts.
    #[must_use]
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the 12 wire fields of the S5 section 4.3.1.3 broadcast layout"
    )]
    pub const fn new(
        service_type: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        message_id: Bytes,
        priority_flag: u8,
        schedule_delivery_time: Bytes,
        validity_period: Bytes,
        replace_if_present_flag: u8,
        data_coding: u8,
        sm_default_msg_id: u8,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            message_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            tlvs,
        }
    }

    /// Decodes the `broadcast_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors, the TLV stream decode
    /// errors and [`DecodeError::MissingTlv`] when a mandatory broadcast TLV
    /// is absent (S5 section 4.4.1.1).
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let priority_flag = reader.u8()?;
        let schedule_delivery_time =
            reader.c_octet_string(TIME_FIELD_MAX, "schedule_delivery_time")?;
        let validity_period = reader.c_octet_string(TIME_FIELD_MAX, "validity_period")?;
        let replace_if_present_flag = reader.u8()?;
        let data_coding = reader.u8()?;
        let sm_default_msg_id = reader.u8()?;
        let tlvs = decode_tlvs(reader)?;
        require_broadcast_tlvs(&tlvs)?;
        Ok(Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            message_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            tlvs,
        })
    }

    /// Encodes the `broadcast_sm` body, then the TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.service_type, SERVICE_TYPE_MAX, "service_type")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.priority_flag);
        encode_c_octet(
            writer,
            &self.schedule_delivery_time,
            TIME_FIELD_MAX,
            "schedule_delivery_time",
        )?;
        encode_c_octet(
            writer,
            &self.validity_period,
            TIME_FIELD_MAX,
            "validity_period",
        )?;
        writer.u8(self.replace_if_present_flag);
        writer.u8(self.data_coding);
        writer.u8(self.sm_default_msg_id);
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `broadcast_sm_resp` body (S5 section 4.4.1.2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct BroadcastSmResponse {
    /// `message_id`: the MC message ID of the submitted message
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// The optional broadcast response TLVs, in wire order
    /// (S5 section 4.4.3).
    pub tlvs: Vec<Tlv>,
}

impl BroadcastSmResponse {
    /// Builds a [`BroadcastSmResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(message_id: Bytes, tlvs: Vec<Tlv>) -> Self {
        Self { message_id, tlvs }
    }

    /// Decodes the `broadcast_sm_resp` body after the 16-octet header.
    ///
    /// An empty body is permitted when `command_status != 0` (S5 section
    /// 3.2.1.2): a failed broadcast carries no `message_id`.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string and TLV stream decode errors.
    #[inline]
    pub fn decode(
        reader: &mut Reader<'_>,
        command_status: CommandStatus,
    ) -> Result<Self, DecodeError> {
        if command_status.raw() != KnownStatus::EsmeRok.raw() {
            return Ok(Self::new(Bytes::new(), decode_refused_body(reader)));
        }
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self { message_id, tlvs })
    }

    /// Encodes the `broadcast_sm_resp` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize `message_id`
    /// (never a truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `cancel_sm` body (S5 section 4.5.1.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct CancelSm {
    /// `service_type`: the SMS application service, set to cancel a group of
    /// application service messages; empty cancels one message
    /// (S5 section 4.7.25).
    pub service_type: Bytes,
    /// `message_id`: the MC message ID of the message to cancel; empty when
    /// cancelling a group (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// `dest_addr_ton`: type of number for the destination
    /// (S5 section 4.7.1).
    pub dest_addr_ton: u8,
    /// `dest_addr_npi`: numbering plan indicator for the destination
    /// (S5 section 4.7.2).
    pub dest_addr_npi: u8,
    /// `destination_addr`: address of the destination
    /// (S5 section 4.7.8).
    pub destination_addr: Bytes,
}

/// Leaves out `source_addr` and `destination_addr`: private data never reaches a log.
impl fmt::Debug for CancelSm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelSm")
            .field("service_type", &self.service_type)
            .field("message_id", &self.message_id)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("dest_addr_ton", &self.dest_addr_ton)
            .field("dest_addr_npi", &self.dest_addr_npi)
            .finish_non_exhaustive()
    }
}

impl CancelSm {
    /// Builds a [`CancelSm`] from its parts.
    #[must_use]
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the 8 wire fields of the S5 section 4.3.1.4 broadcast response layout"
    )]
    pub const fn new(
        service_type: Bytes,
        message_id: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        destination_addr: Bytes,
    ) -> Self {
        Self {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
        }
    }

    /// Decodes the `cancel_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let dest_addr_ton = reader.u8()?;
        let dest_addr_npi = reader.u8()?;
        let destination_addr = reader.c_octet_string(ADDR_MAX, "destination_addr")?;
        Ok(Self {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
        })
    }

    /// Encodes the `cancel_sm` body.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6).
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.service_type, SERVICE_TYPE_MAX, "service_type")?;
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        writer.u8(self.dest_addr_ton);
        writer.u8(self.dest_addr_npi);
        encode_c_octet(writer, &self.destination_addr, ADDR_MAX, "destination_addr")?;
        Ok(())
    }
}

/// A decoded `cancel_sm_resp` body (S5 section 4.5.1.2): the SMPP message
/// header only.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CancelSmResponse;

impl CancelSmResponse {
    /// Decodes the `cancel_sm_resp` body after the 16-octet header: no
    /// fields follow (S5 section 4.5.1.2).
    ///
    /// # Errors
    ///
    /// Propagates the TLV stream decode errors of a trailing stream.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        drop(decode_tlvs(reader)?);
        Ok(Self)
    }

    /// Encodes the `cancel_sm_resp` body: nothing follows the header
    /// (S5 section 4.5.1.2).
    ///
    /// # Errors
    ///
    /// Never fails: the body carries no fields.
    #[inline]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the PDU encode surface is uniformly Result; a header-only body has nothing to fail"
    )]
    pub const fn encode(_writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

/// A decoded `query_sm` body (S5 section 4.5.2.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct QuerySm {
    /// `message_id`: the MC message ID of the message whose state is
    /// queried (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
}

/// Leaves out `source_addr`: private data never reaches a log.
impl fmt::Debug for QuerySm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuerySm")
            .field("message_id", &self.message_id)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .finish_non_exhaustive()
    }
}

impl QuerySm {
    /// Builds a [`QuerySm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        message_id: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
    ) -> Self {
        Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
        }
    }

    /// Decodes the `query_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        Ok(Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
        })
    }

    /// Encodes the `query_sm` body.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6).
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        Ok(())
    }
}

/// A decoded `query_sm_resp` body (S5 section 4.5.2.2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct QuerySmResponse {
    /// `message_id`: the MC message ID of the queried message
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `final_date`: the date and time the queried message reached a final
    /// state; empty (a single NUL octet on the wire) while the message has
    /// not reached a final state (S5 section 4.7.23.3).
    pub final_date: Bytes,
    /// `message_state`: the state of the queried message per S5 section
    /// 4.7.15 (Table 4-49).
    pub message_state: u8,
    /// `error_code`: the network error code defining the reason for failure
    /// of message delivery, where appropriate (S5 section 4.7.6).
    pub error_code: u8,
}

impl QuerySmResponse {
    /// Builds a [`QuerySmResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        message_id: Bytes,
        final_date: Bytes,
        message_state: u8,
        error_code: u8,
    ) -> Self {
        Self {
            message_id,
            final_date,
            message_state,
            error_code,
        }
    }

    /// Decodes the `query_sm_resp` body after the 16-octet header.
    ///
    /// An empty body is permitted when `command_status != 0` (S5 section
    /// 3.2.1.2): a failed query carries no fields.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string and single-octet decode errors.
    #[inline]
    pub fn decode(
        reader: &mut Reader<'_>,
        command_status: CommandStatus,
    ) -> Result<Self, DecodeError> {
        if command_status.raw() != KnownStatus::EsmeRok.raw() {
            let _tlvs = decode_refused_body(reader);
            return Ok(Self {
                message_id: Bytes::new(),
                final_date: Bytes::new(),
                message_state: 0_u8,
                error_code: 0_u8,
            });
        }
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let final_date = reader.c_octet_string(TIME_FIELD_MAX, "final_date")?;
        let message_state = reader.u8()?;
        let error_code = reader.u8()?;
        Ok(Self {
            message_id,
            final_date,
            message_state,
            error_code,
        })
    }

    /// Encodes the `query_sm_resp` body.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6).
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        encode_c_octet(writer, &self.final_date, TIME_FIELD_MAX, "final_date")?;
        writer.u8(self.message_state);
        writer.u8(self.error_code);
        Ok(())
    }
}

/// A decoded `replace_sm` body (S5 section 4.5.3.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct ReplaceSm {
    /// `message_id`: the MC message ID of the message to replace
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// `schedule_delivery_time`: the new scheduled delivery time per S5
    /// section 4.7.23.1; empty preserves the original.
    pub schedule_delivery_time: Bytes,
    /// `validity_period`: the new expiry time per S5 section 4.7.23.2; empty
    /// preserves the original.
    pub validity_period: Bytes,
    /// `registered_delivery`: receipt request indicator
    /// (S5 section 4.7.21).
    pub registered_delivery: u8,
    /// `sm_default_msg_id`: index of a pre-defined canned message
    /// (S5 section 4.7.27).
    pub sm_default_msg_id: u8,
    /// `sm_length`: octet length of `short_message`
    /// (S5 section 4.7.28).
    pub sm_length: u8,
    /// `short_message`: up to 255 octets of user data, carried verbatim
    /// (S5 section 4.7.26); superseded by the `message_payload` TLV when
    /// present, in which case `sm_length` is 0.
    pub short_message: Bytes,
    /// The message replacement TLVs (`message_payload`), in wire order
    /// (S5 section 4.5.3.3).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr` and `short_message`: private data never reaches a log.
impl fmt::Debug for ReplaceSm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaceSm")
            .field("message_id", &self.message_id)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("schedule_delivery_time", &self.schedule_delivery_time)
            .field("validity_period", &self.validity_period)
            .field("registered_delivery", &self.registered_delivery)
            .field("sm_default_msg_id", &self.sm_default_msg_id)
            .field("sm_length", &self.sm_length)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

impl ReplaceSm {
    /// Builds a [`ReplaceSm`] from its parts.
    #[must_use]
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the 11 wire fields of the S5 section 4.3.1.5 cancel layout"
    )]
    pub const fn new(
        message_id: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        schedule_delivery_time: Bytes,
        validity_period: Bytes,
        registered_delivery: u8,
        sm_default_msg_id: u8,
        sm_length: u8,
        short_message: Bytes,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            sm_default_msg_id,
            sm_length,
            short_message,
            tlvs,
        }
    }

    /// Decodes the `replace_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string and single-octet decode errors and the
    /// TLV stream decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let schedule_delivery_time =
            reader.c_octet_string(TIME_FIELD_MAX, "schedule_delivery_time")?;
        let validity_period = reader.c_octet_string(TIME_FIELD_MAX, "validity_period")?;
        let registered_delivery = reader.u8()?;
        let sm_default_msg_id = reader.u8()?;
        let sm_length = reader.u8()?;
        let short_message = reader.octets(usize::from(sm_length), "short_message")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            sm_default_msg_id,
            sm_length,
            short_message,
            tlvs,
        })
    }

    /// Encodes the `replace_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        encode_c_octet(
            writer,
            &self.schedule_delivery_time,
            TIME_FIELD_MAX,
            "schedule_delivery_time",
        )?;
        encode_c_octet(
            writer,
            &self.validity_period,
            TIME_FIELD_MAX,
            "validity_period",
        )?;
        writer.u8(self.registered_delivery);
        writer.u8(self.sm_default_msg_id);
        writer.u8(self.sm_length);
        if self.short_message.len() > SHORT_MESSAGE_MAX {
            return Err(EncodeError::FieldTooLong {
                field: "short_message",
                have: self.short_message.len(),
                max: SHORT_MESSAGE_MAX,
            });
        }
        writer.raw(&self.short_message);
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `replace_sm_resp` body (S5 section 4.5.3.2): the SMPP message
/// header only.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ReplaceSmResponse;

impl ReplaceSmResponse {
    /// Decodes the `replace_sm_resp` body after the 16-octet header: no
    /// fields follow (S5 section 4.5.3.2).
    ///
    /// # Errors
    ///
    /// Propagates the TLV stream decode errors of a trailing stream.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        drop(decode_tlvs(reader)?);
        Ok(Self)
    }

    /// Encodes the `replace_sm_resp` body: nothing follows the header
    /// (S5 section 4.5.3.2).
    ///
    /// # Errors
    ///
    /// Never fails: the body carries no fields.
    #[inline]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the PDU encode surface is uniformly Result; a header-only body has nothing to fail"
    )]
    pub const fn encode(_writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

/// A decoded `query_broadcast_sm` body (S5 section 4.6.1.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct QueryBroadcastSm {
    /// `message_id`: the MC message ID of the queried broadcast; empty when
    /// the query uses the `user_message_reference` TLV
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// The query broadcast request TLVs (`user_message_reference`), in wire
    /// order (S5 section 4.6.1.2).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr`: private data never reaches a log.
impl fmt::Debug for QueryBroadcastSm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryBroadcastSm")
            .field("message_id", &self.message_id)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

impl QueryBroadcastSm {
    /// Builds a [`QueryBroadcastSm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        message_id: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        }
    }

    /// Decodes the `query_broadcast_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors and the TLV stream decode
    /// errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        })
    }

    /// Encodes the `query_broadcast_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `query_broadcast_sm_resp` body (S5 section 4.6.1.3).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct QueryBroadcastSmResponse {
    /// `message_id`: the MC message ID of the queried broadcast
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// The query broadcast response TLVs (`message_state`,
    /// `broadcast_area_identifier`, `broadcast_area_success`,
    /// `broadcast_end_time`, `user_message_reference`), in wire order
    /// (S5 sections 4.6.1.3 and 4.6.1.4).
    pub tlvs: Vec<Tlv>,
}

impl QueryBroadcastSmResponse {
    /// Builds a [`QueryBroadcastSmResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(message_id: Bytes, tlvs: Vec<Tlv>) -> Self {
        Self { message_id, tlvs }
    }

    /// Decodes the `query_broadcast_sm_resp` body after the 16-octet header.
    ///
    /// An empty body is permitted when `command_status != 0` (S5 section
    /// 3.2.1.2): a failed query carries no fields.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string and TLV stream decode errors.
    #[inline]
    pub fn decode(
        reader: &mut Reader<'_>,
        command_status: CommandStatus,
    ) -> Result<Self, DecodeError> {
        if command_status.raw() != KnownStatus::EsmeRok.raw() {
            return Ok(Self::new(Bytes::new(), decode_refused_body(reader)));
        }
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self { message_id, tlvs })
    }

    /// Encodes the `query_broadcast_sm_resp` body, then the optional TLV
    /// stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize `message_id`
    /// (never a truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `cancel_broadcast_sm` body (S5 section 4.6.2.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct CancelBroadcastSm {
    /// `service_type`: the CBS application service, set to cancel a group of
    /// application service messages; empty cancels one message
    /// (S5 section 4.7.25).
    pub service_type: Bytes,
    /// `message_id`: the MC message ID of the message to cancel; empty when
    /// the cancel uses the `user_message_reference` TLV
    /// (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `source_addr_ton`: type of number for the source address
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the source address
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the originating SME
    /// (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// The cancel broadcast optional TLVs (`broadcast_content_type`,
    /// `user_message_reference`), in wire order (S5 section 4.6.2.2).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr`: private data never reaches a log.
impl fmt::Debug for CancelBroadcastSm {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelBroadcastSm")
            .field("service_type", &self.service_type)
            .field("message_id", &self.message_id)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

impl CancelBroadcastSm {
    /// Builds a [`CancelBroadcastSm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        service_type: Bytes,
        message_id: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        }
    }

    /// Decodes the `cancel_broadcast_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors and the TLV stream decode
    /// errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        })
    }

    /// Encodes the `cancel_broadcast_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.service_type, SERVICE_TYPE_MAX, "service_type")?;
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// A decoded `cancel_broadcast_sm_resp` body (S5 section 4.6.2.3): the SMPP
/// message header only.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CancelBroadcastSmResponse;

impl CancelBroadcastSmResponse {
    /// Decodes the `cancel_broadcast_sm_resp` body after the 16-octet header:
    /// no fields follow (S5 section 4.6.2.3).
    ///
    /// # Errors
    ///
    /// Propagates the TLV stream decode errors of a trailing stream.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        drop(decode_tlvs(reader)?);
        Ok(Self)
    }

    /// Encodes the `cancel_broadcast_sm_resp` body: nothing follows the
    /// header (S5 section 4.6.2.3).
    ///
    /// # Errors
    ///
    /// Never fails: the body carries no fields.
    #[inline]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the PDU encode surface is uniformly Result; a header-only body has nothing to fail"
    )]
    pub const fn encode(_writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

/// The mandatory `broadcast_sm` TLV tags (S5 section 4.4.1.1): every one of
/// them must be present in a `broadcast_sm` body.
const BROADCAST_MANDATORY_TAGS: [KnownTag; 5] = [
    KnownTag::BroadcastAreaIdentifier,
    KnownTag::BroadcastContentType,
    KnownTag::BroadcastRepNum,
    KnownTag::BroadcastFrequencyInterval,
    KnownTag::MessagePayload,
];

/// Rejects a `broadcast_sm` TLV stream missing a mandatory TLV
/// (S5 section 4.4.1.1).
///
/// The first absent tag in [`BROADCAST_MANDATORY_TAGS`] order is reported,
/// mirroring the `ESME_RMISSINGTLV` semantics of S5 section 4.7.6.
///
/// # Errors
///
/// Returns [`DecodeError::MissingTlv`] with the raw tag of the first absent
/// mandatory TLV.
#[inline]
fn require_broadcast_tlvs(tlvs: &[Tlv]) -> Result<(), DecodeError> {
    for tag in BROADCAST_MANDATORY_TAGS {
        let present = tlvs.iter().any(|tlv| tlv.tag == TlvTag::Known(tag));
        if !present {
            return Err(DecodeError::MissingTlv(tag.raw()));
        }
    }
    Ok(())
}

/// Appends one C-Octet string after checking the field maximum (§R4.6).
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLong`] when `value` exceeds `max` octets
/// including the NUL; nothing is written in that case.
#[inline]
fn encode_c_octet(
    writer: &mut Writer<'_>,
    value: &[u8],
    max: usize,
    field: &'static str,
) -> Result<(), EncodeError> {
    if value.len() > max.saturating_sub(1) {
        return Err(EncodeError::FieldTooLong {
            field,
            have: value.len(),
            max,
        });
    }
    writer.c_octet_string(value);
    Ok(())
}

/// Appends a TLV stream when `tlvs_allowed`, and rejects a non-empty stream
/// otherwise (§R4.1, S5 section 2.11.2).
///
/// # Errors
///
/// Returns [`EncodeError::TlvNotAllowed`] when `tlvs_allowed` is `false` and
/// `tlvs` is non-empty; otherwise propagates the TLV encoder errors.
#[inline]
fn encode_tlvs_gated(
    writer: &mut Writer<'_>,
    tlvs: &[Tlv],
    tlvs_allowed: bool,
) -> Result<(), EncodeError> {
    if !tlvs_allowed && !tlvs.is_empty() {
        return Err(EncodeError::TlvNotAllowed);
    }
    encode_tlvs(writer, tlvs)
}
