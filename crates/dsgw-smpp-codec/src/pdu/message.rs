//! Message PDU bodies (todo 9, §R4.6, §R4.11-§R4.12, S5 sections 4.2-4.3).
//!
//! Typed bodies for the message submission family (`submit_sm`,
//! `submit_multi`, `deliver_sm`, `data_sm`) and their responses. The codec
//! never interprets the user data: `short_message` and the `message_payload`
//! TLV values are carried as raw octets.
//!
//! Field maxima are the S5 section 4.2-4.3 tables: `service_type` max 6,
//! `source_addr`/`destination_addr` max 21 (`submit_sm`, `submit_multi`,
//! `deliver_sm`) or max 65 (`data_sm`), `message_id` max 65, `short_message`
//! 0-255 octets (all C-Octet maxima include the NUL, §R4.6).

use core::fmt;

use bytes::Bytes;

use crate::{
    error::{DecodeError, EncodeError},
    primitives::{Reader, Writer},
    status::{CommandStatus, KnownStatus},
    tlv::{Tlv, decode_refused_body, decode_tlvs, encode_tlvs},
};

/// The `service_type` field maximum, including the NUL (S5 section 4.7.25).
const SERVICE_TYPE_MAX: usize = 6;
/// The `source_addr` / `destination_addr` field maximum, including the NUL,
/// for the `submit_sm`, `submit_multi` and `deliver_sm` PDUs (S5 sections
/// 4.7.29 and 4.7.8).
const ADDR_MAX: usize = 21;
/// The `source_addr` / `destination_addr` field maximum, including the NUL,
/// for the `data_sm` PDU (S5 sections 4.7.29 and 4.7.8).
const DATA_SM_ADDR_MAX: usize = 65;
/// The `message_id` field maximum, including the NUL (S5 section 4.7.14).
const MESSAGE_ID_MAX: usize = 65;
/// The `dl_name` field maximum, including the NUL (S5 section 4.7.10).
const DL_NAME_MAX: usize = 21;
/// The `short_message` field maximum in octets (S5 section 4.7.26).
const SHORT_MESSAGE_MAX: usize = 255;
/// The `schedule_delivery_time` / `validity_period` field maximum, including
/// the NUL (S5 section 4.7.23: 1 or 17 octets).
const TIME_FIELD_MAX: usize = 17;
/// The `dest_flag` value marking an SME address (S5 section 4.7.9).
const DEST_FLAG_SME: u8 = 0x01;
/// The `dest_flag` value marking a distribution list name
/// (S5 section 4.7.9).
const DEST_FLAG_DL: u8 = 0x02;
/// The `esm_class` UDHI bit (S5 section 4.7.12, §R4.11).
const ESM_CLASS_UDHI_BIT: u8 = 0x40;
/// The `esm_class` message-type mask (S5 section 4.7.12, §R4.11).
const ESM_CLASS_MESSAGE_TYPE_MASK: u8 = 0x3C;

/// The `dest_flag` of one `submit_multi` destination entry (S5 section 4.7.9).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DestFlag {
    /// `0x01`: the entry carries an SME address (S5 section 4.7.9).
    SmAddress,
    /// `0x02`: the entry carries a distribution list name
    /// (S5 section 4.7.9).
    DistributionList,
}

impl DestFlag {
    /// The raw `dest_flag` value (S5 section 4.7.9).
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u8 {
        match self {
            Self::SmAddress => DEST_FLAG_SME,
            Self::DistributionList => DEST_FLAG_DL,
        }
    }

    /// Maps a raw `dest_flag` onto a [`DestFlag`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::InvalidTlvValue`] with `tag: 0x0000` when the
    /// value is neither `0x01` nor `0x02`.
    #[inline]
    pub const fn from_raw(raw: u8) -> Result<Self, DecodeError> {
        match raw {
            DEST_FLAG_SME => Ok(Self::SmAddress),
            DEST_FLAG_DL => Ok(Self::DistributionList),
            _ => Err(DecodeError::InvalidTlvValue {
                tag: 0x0000,
                detail: "dest_flag is neither 0x01 (SME) nor 0x02 (DL)",
            }),
        }
    }
}

/// One `submit_multi` destination entry (S5 section 4.2.3.1, Table 4-18):
/// the composite `dest_address` field.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct DestAddress {
    /// `dest_flag`: SME address or distribution list name
    /// (S5 section 4.7.9).
    pub dest_flag: DestFlag,
    /// `dest_addr_ton`: type of number for the destination
    /// (S5 section 4.7.1).
    pub dest_addr_ton: u8,
    /// `dest_addr_npi`: numbering plan indicator for the destination
    /// (S5 section 4.7.2).
    pub dest_addr_npi: u8,
    /// `destination_addr` for an SME entry (S5 section 4.7.8); `dl_name`
    /// (S5 section 4.7.10) for a distribution list entry.
    pub address: Bytes,
}

/// Leaves out `address`: private data never reaches a log.
impl fmt::Debug for DestAddress {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DestAddress")
            .field("dest_flag", &self.dest_flag)
            .field("dest_addr_ton", &self.dest_addr_ton)
            .field("dest_addr_npi", &self.dest_addr_npi)
            .finish_non_exhaustive()
    }
}

impl DestAddress {
    /// Builds a [`DestAddress`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        dest_flag: DestFlag,
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        address: Bytes,
    ) -> Self {
        Self {
            dest_flag,
            dest_addr_ton,
            dest_addr_npi,
            address,
        }
    }
}

/// One `unsuccess_sme` entry of a `submit_multi_resp` (S5 section 4.2.3.2,
/// Table 4-19): the composite field reporting one failed destination.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct UnsuccessSme {
    /// `dest_addr_ton`: type of number for the destination
    /// (S5 section 4.7.1).
    pub dest_addr_ton: u8,
    /// `dest_addr_npi`: numbering plan indicator for the destination
    /// (S5 section 4.7.2).
    pub dest_addr_npi: u8,
    /// `destination_addr`: address of the failed SME
    /// (S5 section 4.7.8).
    pub destination_addr: Bytes,
    /// `error_status_code`: outcome of this destination
    /// (S5 section 4.7.6).
    pub error_status_code: CommandStatus,
}

/// Leaves out `destination_addr`: private data never reaches a log.
impl fmt::Debug for UnsuccessSme {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsuccessSme")
            .field("dest_addr_ton", &self.dest_addr_ton)
            .field("dest_addr_npi", &self.dest_addr_npi)
            .field("error_status_code", &self.error_status_code)
            .finish_non_exhaustive()
    }
}

impl UnsuccessSme {
    /// Builds an [`UnsuccessSme`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        destination_addr: Bytes,
        error_status_code: CommandStatus,
    ) -> Self {
        Self {
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
            error_status_code,
        }
    }
}

/// The shared mandatory fields of the `submit_sm`, `deliver_sm` and
/// `data_sm` bodies (S5 sections 4.2.1.1, 4.3.1.1 and 4.2.2.1).
///
/// `data_sm` carries a reduced field set: `protocol_id`, `priority_flag`,
/// the time fields, `replace_if_present_flag` and `sm_default_msg_id` are
/// `submit_sm`/`deliver_sm` fields only.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct MessageFields {
    /// `service_type`: the SMS application service (S5 section 4.7.25).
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
    /// `dest_addr_ton`: type of number for the destination
    /// (S5 section 4.7.1).
    pub dest_addr_ton: u8,
    /// `dest_addr_npi`: numbering plan indicator for the destination
    /// (S5 section 4.7.2).
    pub dest_addr_npi: u8,
    /// `destination_addr`: address of the destination
    /// (S5 section 4.7.8).
    pub destination_addr: Bytes,
    /// `esm_class`: message mode and message type
    /// (S5 section 4.7.12).
    pub esm_class: u8,
    /// `protocol_id`: network-specific protocol identifier
    /// (S5 section 4.7.20).
    pub protocol_id: u8,
    /// `priority_flag`: message priority level
    /// (S5 section 4.7.19).
    pub priority_flag: u8,
    /// `schedule_delivery_time`: absolute or relative time per S5 section
    /// 4.7.23.1; empty requests immediate delivery.
    pub schedule_delivery_time: Bytes,
    /// `validity_period`: absolute or relative time per S5 section
    /// 4.7.23.2; empty requests the MC default.
    pub validity_period: Bytes,
    /// `registered_delivery`: receipt request indicator
    /// (S5 section 4.7.21).
    pub registered_delivery: u8,
    /// `replace_if_present_flag`: replacement flag
    /// (S5 section 4.7.22).
    pub replace_if_present_flag: u8,
    /// `data_coding`: encoding scheme of the user data
    /// (S5 section 4.7.7).
    pub data_coding: u8,
    /// `sm_default_msg_id`: index of a pre-defined canned message
    /// (S5 section 4.7.27).
    pub sm_default_msg_id: u8,
    /// `sm_length`: octet length of `short_message`
    /// (S5 section 4.7.28).
    pub sm_length: u8,
    /// `short_message`: up to 255 octets of user data, carried verbatim
    /// (S5 section 4.7.26).
    pub short_message: Bytes,
}

/// Leaves out `source_addr`, `destination_addr` and `short_message`: private data never reaches a log.
impl fmt::Debug for MessageFields {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageFields")
            .field("service_type", &self.service_type)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("dest_addr_ton", &self.dest_addr_ton)
            .field("dest_addr_npi", &self.dest_addr_npi)
            .field("esm_class", &self.esm_class)
            .field("protocol_id", &self.protocol_id)
            .field("priority_flag", &self.priority_flag)
            .field("schedule_delivery_time", &self.schedule_delivery_time)
            .field("validity_period", &self.validity_period)
            .field("registered_delivery", &self.registered_delivery)
            .field("replace_if_present_flag", &self.replace_if_present_flag)
            .field("data_coding", &self.data_coding)
            .field("sm_default_msg_id", &self.sm_default_msg_id)
            .field("sm_length", &self.sm_length)
            .finish_non_exhaustive()
    }
}

/// The `submit_sm`-specific fields of [`MessageFields`]: the fields
/// `data_sm` does not carry.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitSmSpecific {
    /// `protocol_id`: network-specific protocol identifier
    /// (S5 section 4.7.20).
    pub protocol_id: u8,
    /// `priority_flag`: message priority level
    /// (S5 section 4.7.19).
    pub priority_flag: u8,
    /// `schedule_delivery_time`: absolute or relative time per S5 section
    /// 4.7.23.1; empty requests immediate delivery.
    pub schedule_delivery_time: Bytes,
    /// `validity_period`: absolute or relative time per S5 section
    /// 4.7.23.2; empty requests the MC default.
    pub validity_period: Bytes,
    /// `replace_if_present_flag`: replacement flag
    /// (S5 section 4.7.22).
    pub replace_if_present_flag: u8,
    /// `sm_default_msg_id`: index of a pre-defined canned message
    /// (S5 section 4.7.27).
    pub sm_default_msg_id: u8,
}

impl SubmitSmSpecific {
    /// Builds a [`SubmitSmSpecific`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        protocol_id: u8,
        priority_flag: u8,
        schedule_delivery_time: Bytes,
        validity_period: Bytes,
        replace_if_present_flag: u8,
        sm_default_msg_id: u8,
    ) -> Self {
        Self {
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            replace_if_present_flag,
            sm_default_msg_id,
        }
    }
}

/// A decoded `submit_sm` body (S5 section 4.2.1.1).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitSm {
    /// The mandatory fields shared with `deliver_sm` and `data_sm`.
    pub fields: MessageFields,
    /// The `submit_sm`-specific fields.
    pub specific: SubmitSmSpecific,
    /// The optional message submission TLVs, in wire order
    /// (S5 section 4.2.4).
    pub tlvs: Vec<Tlv>,
}

/// A decoded `deliver_sm` body (S5 section 4.3.1.1).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DeliverSm {
    /// The mandatory fields shared with `submit_sm` and `data_sm`.
    pub fields: MessageFields,
    /// The optional message delivery TLVs, in wire order
    /// (S5 section 4.3.3).
    pub tlvs: Vec<Tlv>,
}

/// A decoded `data_sm` body (S5 section 4.2.2.1): the reduced field set.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DataSm {
    /// The mandatory fields shared with `submit_sm` and `deliver_sm`;
    /// `protocol_id`, `priority_flag`, the time fields,
    /// `replace_if_present_flag`, `sm_default_msg_id`, `sm_length` and
    /// `short_message` are not part of the `data_sm` layout: the text of a
    /// `data_sm` is always in the `message_payload` TLV.
    pub fields: MessageFields,
    /// The optional message submission TLVs, in wire order
    /// (S5 section 4.2.4).
    pub tlvs: Vec<Tlv>,
}

/// A decoded `submit_multi` body (S5 section 4.2.3.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitMulti {
    /// `service_type`: the SMS application service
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
    /// `number_of_dests`: the number of destination entries that follow
    /// (S5 section 4.7.17).
    pub number_of_dests: u8,
    /// The destination entries, in wire order (S5 section 4.2.3.1).
    pub destinations: Vec<DestAddress>,
    /// `esm_class`: message mode and message type
    /// (S5 section 4.7.12).
    pub esm_class: u8,
    /// `protocol_id`: network-specific protocol identifier
    /// (S5 section 4.7.20).
    pub protocol_id: u8,
    /// `priority_flag`: message priority level
    /// (S5 section 4.7.19).
    pub priority_flag: u8,
    /// `schedule_delivery_time`: absolute or relative time per S5 section
    /// 4.7.23.1; empty requests immediate delivery.
    pub schedule_delivery_time: Bytes,
    /// `validity_period`: absolute or relative time per S5 section
    /// 4.7.23.2; empty requests the MC default.
    pub validity_period: Bytes,
    /// `registered_delivery`: receipt request indicator
    /// (S5 section 4.7.21).
    pub registered_delivery: u8,
    /// `replace_if_present_flag`: replacement flag
    /// (S5 section 4.7.22).
    pub replace_if_present_flag: u8,
    /// `data_coding`: encoding scheme of the user data
    /// (S5 section 4.7.7).
    pub data_coding: u8,
    /// `sm_default_msg_id`: index of a pre-defined canned message
    /// (S5 section 4.7.27).
    pub sm_default_msg_id: u8,
    /// `sm_length`: octet length of `short_message`
    /// (S5 section 4.7.28).
    pub sm_length: u8,
    /// `short_message`: up to 255 octets of user data, carried verbatim
    /// (S5 section 4.7.26).
    pub short_message: Bytes,
    /// The optional message submission TLVs, in wire order
    /// (S5 section 4.2.4).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr` and `short_message`: private data never reaches a log.
impl fmt::Debug for SubmitMulti {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitMulti")
            .field("service_type", &self.service_type)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("number_of_dests", &self.number_of_dests)
            .field("destinations", &self.destinations)
            .field("esm_class", &self.esm_class)
            .field("protocol_id", &self.protocol_id)
            .field("priority_flag", &self.priority_flag)
            .field("schedule_delivery_time", &self.schedule_delivery_time)
            .field("validity_period", &self.validity_period)
            .field("registered_delivery", &self.registered_delivery)
            .field("replace_if_present_flag", &self.replace_if_present_flag)
            .field("data_coding", &self.data_coding)
            .field("sm_default_msg_id", &self.sm_default_msg_id)
            .field("sm_length", &self.sm_length)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

/// A decoded `submit_sm_resp` / `data_sm_resp` body (S5 sections 4.2.1.2 and
/// 4.2.2.2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MessageResponse {
    /// `message_id`: the MC message identifier (S5 section 4.7.14).
    pub message_id: Bytes,
    /// The optional message submission response TLVs, in wire order
    /// (S5 section 4.2.5).
    pub tlvs: Vec<Tlv>,
}

/// A decoded `deliver_sm_resp` body (S5 section 4.3.1.2): `message_id` is
/// unused and set to NULL.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DeliverSmResponse {
    /// The optional message delivery response TLVs, in wire order
    /// (S5 section 4.3.4).
    pub tlvs: Vec<Tlv>,
}

/// A decoded `submit_multi_resp` body (S5 section 4.2.3.2).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitMultiResponse {
    /// `message_id`: the MC message identifier (S5 section 4.7.14).
    pub message_id: Bytes,
    /// `no_unsuccess`: the number of `unsuccess_sme` entries that follow
    /// (S5 section 4.7.16).
    pub no_unsuccess: u8,
    /// The unsuccessful SME entries, in wire order
    /// (S5 section 4.2.3.2).
    pub unsuccess: Vec<UnsuccessSme>,
    /// The optional message submission response TLVs, in wire order
    /// (S5 section 4.2.5).
    pub tlvs: Vec<Tlv>,
}

impl SubmitMultiResponse {
    /// Builds a [`SubmitMultiResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        message_id: Bytes,
        no_unsuccess: u8,
        unsuccess: Vec<UnsuccessSme>,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            message_id,
            no_unsuccess,
            unsuccess,
            tlvs,
        }
    }

    /// Decodes the `submit_multi_resp` body after the 16-octet header.
    ///
    /// An empty body is permitted when `command_status != 0` (S5 section
    /// 3.2.1.2): a failed submission carries no `message_id` and no
    /// `no_unsuccess` entries.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string, single-octet and TLV stream decode
    /// errors.
    #[inline]
    pub fn decode(
        reader: &mut Reader<'_>,
        command_status: CommandStatus,
    ) -> Result<Self, DecodeError> {
        if command_status.raw() != KnownStatus::EsmeRok.raw() {
            return Ok(Self {
                message_id: Bytes::new(),
                no_unsuccess: 0_u8,
                unsuccess: Vec::new(),
                tlvs: decode_refused_body(reader),
            });
        }
        let message_id = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        let no_unsuccess = reader.u8()?;
        let mut unsuccess = Vec::new();
        for _ in 0..no_unsuccess {
            let dest_addr_ton = reader.u8()?;
            let dest_addr_npi = reader.u8()?;
            let destination_addr = reader.c_octet_string(ADDR_MAX, "destination_addr")?;
            let error_status_code = CommandStatus::from_raw(reader.u32()?);
            unsuccess.push(UnsuccessSme {
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
                error_status_code,
            });
        }
        let tlvs = decode_tlvs(reader)?;
        Ok(Self {
            message_id,
            no_unsuccess,
            unsuccess,
            tlvs,
        })
    }

    /// Encodes the `submit_multi_resp` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize `message_id`
    /// (never a truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        writer.u8(self.no_unsuccess);
        for entry in &self.unsuccess {
            writer.u8(entry.dest_addr_ton);
            writer.u8(entry.dest_addr_npi);
            encode_c_octet(
                writer,
                &entry.destination_addr,
                ADDR_MAX,
                "destination_addr",
            )?;
            writer.u32(entry.error_status_code.raw());
        }
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

impl MessageFields {
    /// Builds a [`MessageFields`] from its parts, in wire field order.
    #[must_use]
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the 18 wire fields of the S5 section 4.2.1.1 layout"
    )]
    pub const fn new(
        service_type: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        destination_addr: Bytes,
        esm_class: u8,
        protocol_id: u8,
        priority_flag: u8,
        schedule_delivery_time: Bytes,
        validity_period: Bytes,
        registered_delivery: u8,
        replace_if_present_flag: u8,
        data_coding: u8,
        sm_default_msg_id: u8,
        sm_length: u8,
        short_message: Bytes,
    ) -> Self {
        Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
            esm_class,
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            sm_length,
            short_message,
        }
    }

    /// Decodes the fields shared by `submit_sm`, `deliver_sm` and `data_sm`,
    /// then the `submit_sm`/`deliver_sm`-specific fields.
    ///
    /// `addr_max` is the `source_addr`/`destination_addr` field maximum
    /// including the NUL: 21 for `submit_sm`/`deliver_sm`, 65 for `data_sm`
    /// (S5 sections 4.2.1.1, 4.3.1.1 and 4.2.2.1).
    ///
    /// # Errors
    ///
    /// Propagates the cursor errors of the C-Octet string and single-octet
    /// reads.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>, addr_max: usize) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(addr_max, "source_addr")?;
        let dest_addr_ton = reader.u8()?;
        let dest_addr_npi = reader.u8()?;
        let destination_addr = reader.c_octet_string(addr_max, "destination_addr")?;
        let esm_class = reader.u8()?;
        let protocol_id = reader.u8()?;
        let priority_flag = reader.u8()?;
        let schedule_delivery_time =
            reader.c_octet_string(TIME_FIELD_MAX, "schedule_delivery_time")?;
        let validity_period = reader.c_octet_string(TIME_FIELD_MAX, "validity_period")?;
        let registered_delivery = reader.u8()?;
        let replace_if_present_flag = reader.u8()?;
        let data_coding = reader.u8()?;
        let sm_default_msg_id = reader.u8()?;
        let sm_length = reader.u8()?;
        let short_message = reader.octets(usize::from(sm_length), "short_message")?;
        Ok(Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
            esm_class,
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            sm_length,
            short_message,
        })
    }

    /// Encodes the shared mandatory fields, then the
    /// `submit_sm`/`deliver_sm`-specific fields.
    ///
    /// `addr_max` is the `source_addr`/`destination_addr` field maximum
    /// including the NUL (§R4.6).
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the octet-string encoder errors.
    #[inline]
    pub fn encode(
        &self,
        writer: &mut Writer<'_>,
        addr_max: usize,
        specific: &SubmitSmSpecific,
    ) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.service_type, SERVICE_TYPE_MAX, "service_type")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, addr_max, "source_addr")?;
        writer.u8(self.dest_addr_ton);
        writer.u8(self.dest_addr_npi);
        encode_c_octet(writer, &self.destination_addr, addr_max, "destination_addr")?;
        writer.u8(self.esm_class);
        writer.u8(specific.protocol_id);
        writer.u8(specific.priority_flag);
        encode_c_octet(
            writer,
            &specific.schedule_delivery_time,
            TIME_FIELD_MAX,
            "schedule_delivery_time",
        )?;
        encode_c_octet(
            writer,
            &specific.validity_period,
            TIME_FIELD_MAX,
            "validity_period",
        )?;
        writer.u8(self.registered_delivery);
        writer.u8(specific.replace_if_present_flag);
        writer.u8(self.data_coding);
        writer.u8(specific.sm_default_msg_id);
        writer.u8(self.sm_length);
        if self.short_message.len() > SHORT_MESSAGE_MAX {
            return Err(EncodeError::FieldTooLong {
                field: "short_message",
                have: self.short_message.len(),
                max: SHORT_MESSAGE_MAX,
            });
        }
        writer.raw(&self.short_message);
        Ok(())
    }
}

impl SubmitSm {
    /// Builds a [`SubmitSm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(fields: MessageFields, specific: SubmitSmSpecific, tlvs: Vec<Tlv>) -> Self {
        Self {
            fields,
            specific,
            tlvs,
        }
    }

    /// Decodes the `submit_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates [`MessageFields::decode`] and the TLV stream decode
    /// errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let fields = MessageFields::decode(reader, ADDR_MAX)?;
        let specific = submit_sm_specific(&fields);
        let tlvs = decode_tlvs(reader)?;
        reject_payload_conflict_decode(&fields.short_message, &tlvs)?;
        Ok(Self {
            fields,
            specific,
            tlvs,
        })
    }

    /// Encodes the `submit_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadConflict`] when `short_message` is
    /// non-empty and a `message_payload` TLV is present (§R4.6),
    /// [`EncodeError::FieldTooLong`] for an oversize field, and propagates
    /// the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        reject_payload_conflict(&self.fields.short_message, &self.tlvs)?;
        self.fields.encode(writer, ADDR_MAX, &self.specific)?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

impl DeliverSm {
    /// Builds a [`DeliverSm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(fields: MessageFields, tlvs: Vec<Tlv>) -> Self {
        Self { fields, tlvs }
    }

    /// Decodes the `deliver_sm` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates [`MessageFields::decode`] and the TLV stream decode
    /// errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let fields = MessageFields::decode(reader, ADDR_MAX)?;
        let tlvs = decode_tlvs(reader)?;
        reject_payload_conflict_decode(&fields.short_message, &tlvs)?;
        Ok(Self { fields, tlvs })
    }

    /// Encodes the `deliver_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadConflict`] when `short_message` is
    /// non-empty and a `message_payload` TLV is present (§R4.6),
    /// [`EncodeError::FieldTooLong`] for an oversize field, and propagates
    /// the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        reject_payload_conflict(&self.fields.short_message, &self.tlvs)?;
        self.fields
            .encode(writer, ADDR_MAX, &submit_sm_specific(&self.fields))?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

impl DataSm {
    /// Builds a [`DataSm`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(fields: MessageFields, tlvs: Vec<Tlv>) -> Self {
        Self { fields, tlvs }
    }

    /// Decodes the `data_sm` body after the 16-octet header: the reduced
    /// field set of S5 section 4.2.2.1. The text of a `data_sm` is always in
    /// the `message_payload` TLV, so `short_message` stays empty and
    /// `sm_length` stays zero.
    ///
    /// # Errors
    ///
    /// Propagates the cursor errors of the C-Octet string and single-octet
    /// reads and the TLV stream decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(DATA_SM_ADDR_MAX, "source_addr")?;
        let dest_addr_ton = reader.u8()?;
        let dest_addr_npi = reader.u8()?;
        let destination_addr = reader.c_octet_string(DATA_SM_ADDR_MAX, "destination_addr")?;
        let esm_class = reader.u8()?;
        let registered_delivery = reader.u8()?;
        let data_coding = reader.u8()?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self {
            fields: MessageFields {
                service_type,
                source_addr_ton,
                source_addr_npi,
                source_addr,
                dest_addr_ton,
                dest_addr_npi,
                destination_addr,
                esm_class,
                protocol_id: 0_u8,
                priority_flag: 0_u8,
                schedule_delivery_time: Bytes::new(),
                validity_period: Bytes::new(),
                registered_delivery,
                replace_if_present_flag: 0_u8,
                data_coding,
                sm_default_msg_id: 0_u8,
                sm_length: 0_u8,
                short_message: Bytes::new(),
            },
            tlvs,
        })
    }

    /// Encodes the `data_sm` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field, for a
    /// non-empty `short_message` and for a non-zero `sm_length`, which a
    /// `data_sm` does not have, and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        if !self.fields.short_message.is_empty() {
            return Err(EncodeError::FieldTooLong {
                field: "short_message",
                have: self.fields.short_message.len(),
                max: 0_usize,
            });
        }
        if self.fields.sm_length != 0_u8 {
            return Err(EncodeError::FieldTooLong {
                field: "sm_length",
                have: usize::from(self.fields.sm_length),
                max: 0_usize,
            });
        }
        encode_c_octet(
            writer,
            &self.fields.service_type,
            SERVICE_TYPE_MAX,
            "service_type",
        )?;
        writer.u8(self.fields.source_addr_ton);
        writer.u8(self.fields.source_addr_npi);
        encode_c_octet(
            writer,
            &self.fields.source_addr,
            DATA_SM_ADDR_MAX,
            "source_addr",
        )?;
        writer.u8(self.fields.dest_addr_ton);
        writer.u8(self.fields.dest_addr_npi);
        encode_c_octet(
            writer,
            &self.fields.destination_addr,
            DATA_SM_ADDR_MAX,
            "destination_addr",
        )?;
        writer.u8(self.fields.esm_class);
        writer.u8(self.fields.registered_delivery);
        writer.u8(self.fields.data_coding);
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

impl SubmitMulti {
    /// Builds a [`SubmitMulti`] from its parts.
    #[must_use]
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the 18 wire fields of the S5 section 4.2.1.3 submit-multi layout"
    )]
    pub const fn new(
        service_type: Bytes,
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        number_of_dests: u8,
        destinations: Vec<DestAddress>,
        esm_class: u8,
        protocol_id: u8,
        priority_flag: u8,
        schedule_delivery_time: Bytes,
        validity_period: Bytes,
        registered_delivery: u8,
        replace_if_present_flag: u8,
        data_coding: u8,
        sm_default_msg_id: u8,
        sm_length: u8,
        short_message: Bytes,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            number_of_dests,
            destinations,
            esm_class,
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            sm_length,
            short_message,
            tlvs,
        }
    }

    /// Decodes the `submit_multi` body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the cursor errors of the C-Octet string and single-octet
    /// reads, [`DestFlag::from_raw`] and the TLV stream decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let service_type = reader.c_octet_string(SERVICE_TYPE_MAX, "service_type")?;
        let source_addr_ton = reader.u8()?;
        let source_addr_npi = reader.u8()?;
        let source_addr = reader.c_octet_string(ADDR_MAX, "source_addr")?;
        let number_of_dests = reader.u8()?;
        let mut destinations = Vec::new();
        for _ in 0..number_of_dests {
            let dest_flag = DestFlag::from_raw(reader.u8()?)?;
            let (dest_addr_ton, dest_addr_npi, address) = match dest_flag {
                DestFlag::SmAddress => (
                    reader.u8()?,
                    reader.u8()?,
                    reader.c_octet_string(ADDR_MAX, "destination_addr")?,
                ),
                DestFlag::DistributionList => {
                    (0_u8, 0_u8, reader.c_octet_string(DL_NAME_MAX, "dl_name")?)
                }
            };
            destinations.push(DestAddress {
                dest_flag,
                dest_addr_ton,
                dest_addr_npi,
                address,
            });
        }
        let esm_class = reader.u8()?;
        let protocol_id = reader.u8()?;
        let priority_flag = reader.u8()?;
        let schedule_delivery_time =
            reader.c_octet_string(TIME_FIELD_MAX, "schedule_delivery_time")?;
        let validity_period = reader.c_octet_string(TIME_FIELD_MAX, "validity_period")?;
        let registered_delivery = reader.u8()?;
        let replace_if_present_flag = reader.u8()?;
        let data_coding = reader.u8()?;
        let sm_default_msg_id = reader.u8()?;
        let sm_length = reader.u8()?;
        let short_message = reader.octets(usize::from(sm_length), "short_message")?;
        let tlvs = decode_tlvs(reader)?;
        reject_payload_conflict_decode(&short_message, &tlvs)?;
        Ok(Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            number_of_dests,
            destinations,
            esm_class,
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            sm_length,
            short_message,
            tlvs,
        })
    }

    /// Encodes the `submit_multi` body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::PayloadConflict`] when `short_message` is
    /// non-empty and a `message_payload` TLV is present (§R4.6),
    /// [`EncodeError::FieldTooLong`] for an oversize field, and propagates
    /// the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        reject_payload_conflict(&self.short_message, &self.tlvs)?;
        encode_c_octet(writer, &self.service_type, SERVICE_TYPE_MAX, "service_type")?;
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        writer.u8(self.number_of_dests);
        for destination in &self.destinations {
            writer.u8(destination.dest_flag.raw());
            match destination.dest_flag {
                DestFlag::SmAddress => {
                    writer.u8(destination.dest_addr_ton);
                    writer.u8(destination.dest_addr_npi);
                    encode_c_octet(writer, &destination.address, ADDR_MAX, "destination_addr")?;
                }
                DestFlag::DistributionList => {
                    encode_c_octet(writer, &destination.address, DL_NAME_MAX, "dl_name")?;
                }
            }
        }
        writer.u8(self.esm_class);
        writer.u8(self.protocol_id);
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
        writer.u8(self.registered_delivery);
        writer.u8(self.replace_if_present_flag);
        writer.u8(self.data_coding);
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

impl MessageResponse {
    /// Builds a [`MessageResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(message_id: Bytes, tlvs: Vec<Tlv>) -> Self {
        Self { message_id, tlvs }
    }

    /// Decodes the `submit_sm_resp` / `data_sm_resp` body after the
    /// 16-octet header.
    ///
    /// An empty body is permitted when `command_status != 0` (S5 section
    /// 3.2.1.2): a failed submission carries no `message_id`.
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

    /// Encodes the `submit_sm_resp` / `data_sm_resp` body, then the optional
    /// TLV stream.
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

    /// Encodes the `submit_sm_resp` / `data_sm_resp` body under the
    /// `command_status` gate, then the optional TLV stream.
    ///
    /// A non-`ESME_ROK` response carries no `message_id` on the wire (S5
    /// section 3.2.1.2), mirroring [`decode`](Self::decode); the frame
    /// stays decodable because the decoder applies the same gate.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize `message_id`
    /// (never a truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode_with_status(
        &self,
        writer: &mut Writer<'_>,
        tlvs_allowed: bool,
        command_status: CommandStatus,
    ) -> Result<(), EncodeError> {
        if command_status.raw() == KnownStatus::EsmeRok.raw() {
            encode_c_octet(writer, &self.message_id, MESSAGE_ID_MAX, "message_id")?;
        }
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

impl DeliverSmResponse {
    /// Builds a [`DeliverSmResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(tlvs: Vec<Tlv>) -> Self {
        Self { tlvs }
    }

    /// Decodes the `deliver_sm_resp` body after the 16-octet header. Its
    /// `message_id` is unused and set to NULL, one octet on the wire (S5
    /// section 4.3.1.2): it must be there, its value is ignored.
    ///
    /// `command_status` is the header status: a non-`ESME_ROK` status
    /// permits any body (S5 section 3.2.1.3), so the body is read as TLVs
    /// only when it consists of TLVs.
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
            return Ok(Self {
                tlvs: decode_refused_body(reader),
            });
        }
        let _unused = reader.c_octet_string(MESSAGE_ID_MAX, "message_id")?;
        Ok(Self {
            tlvs: decode_tlvs(reader)?,
        })
    }

    /// Encodes the `deliver_sm_resp` body under the `command_status` gate,
    /// then the optional TLV stream.
    ///
    /// The unused `message_id` is one NUL (S5 section 4.3.1.2); a refusal
    /// (`command_status != 0`) has none, like every other refusal (S5
    /// section 3.2.1.3), mirroring [`decode`](Self::decode); the frame
    /// stays decodable because the decoder applies the same gate.
    ///
    /// # Errors
    ///
    /// Propagates the TLV encoder errors.
    #[inline]
    pub fn encode_with_status(
        &self,
        writer: &mut Writer<'_>,
        tlvs_allowed: bool,
        command_status: CommandStatus,
    ) -> Result<(), EncodeError> {
        if command_status.raw() == KnownStatus::EsmeRok.raw() {
            writer.u8(0_u8);
        }
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
}

/// Whether the `esm_class` UDHI bit (`0x40`) is set (§R4.11, S5 section
/// 4.7.12): a bit test, never equality.
#[must_use]
#[inline]
pub const fn esm_class_udhi(esm_class: u8) -> bool {
    esm_class & ESM_CLASS_UDHI_BIT != 0
}

/// The message type bits (`& 0x3C`) of an `esm_class` (§R4.11, S5 section
/// 4.7.12).
#[must_use]
#[inline]
pub const fn esm_message_type(esm_class: u8) -> u8 {
    esm_class & ESM_CLASS_MESSAGE_TYPE_MASK
}

/// Builds the `submit_sm`/`deliver_sm`-specific field set from the shared
/// fields (the `data_sm` layout carries none of them).
#[must_use]
#[inline]
fn submit_sm_specific(fields: &MessageFields) -> SubmitSmSpecific {
    SubmitSmSpecific {
        protocol_id: fields.protocol_id,
        priority_flag: fields.priority_flag,
        schedule_delivery_time: fields.schedule_delivery_time.clone(),
        validity_period: fields.validity_period.clone(),
        replace_if_present_flag: fields.replace_if_present_flag,
        sm_default_msg_id: fields.sm_default_msg_id,
    }
}

/// Rejects the `short_message` + `message_payload` conflict (§R4.6): the
/// `message_payload` TLV supersedes `short_message`, so both present is an
/// error on encode and on decode.
///
/// # Errors
///
/// Returns [`EncodeError::PayloadConflict`] when `short_message` is
/// non-empty and `tlvs` carries a `message_payload` TLV.
#[inline]
fn reject_payload_conflict(short_message: &[u8], tlvs: &[Tlv]) -> Result<(), EncodeError> {
    if !short_message.is_empty() && tlvs.iter().any(Tlv::is_message_payload) {
        return Err(EncodeError::PayloadConflict);
    }
    Ok(())
}

/// The decode-side mirror of [`reject_payload_conflict`] (§R4.6).
///
/// # Errors
///
/// Returns [`DecodeError::PayloadConflict`] when `short_message` is
/// non-empty and `tlvs` carries a `message_payload` TLV.
#[inline]
fn reject_payload_conflict_decode(short_message: &[u8], tlvs: &[Tlv]) -> Result<(), DecodeError> {
    if !short_message.is_empty() && tlvs.iter().any(Tlv::is_message_payload) {
        return Err(DecodeError::PayloadConflict);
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
