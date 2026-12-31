//! Session-management PDU bodies (todo 8, §R4.1, S5 section 4.1).
//!
//! Typed bodies for the bind family, `outbind`, `alert_notification` and
//! their responses. The header-only bodies (`unbind`, `unbind_resp`,
//! `enquire_link`, `enquire_link_resp`, `generic_nack`) carry no fields of
//! their own and live as unit variants of [`Pdu`].
//!
//! Field maxima are the S5 section 4.1 tables: `system_id` max 16,
//! `password` max 9, `system_type` max 13, `address_range` max 41,
//! `source_addr`/`esme_addr` max 65 (all including the NUL, §R4.6).

use core::fmt;

use bytes::Bytes;

use crate::{
    error::{DecodeError, EncodeError},
    primitives::{Reader, Writer},
    status::{CommandStatus, KnownStatus},
    tlv::{Tlv, decode_refused_body, decode_tlvs, encode_tlvs},
};

/// The `system_id` field maximum, including the NUL (S5 section 4.7.30).
const SYSTEM_ID_MAX: usize = 16;
/// The `password` field maximum, including the NUL (S5 section 4.7.18).
const PASSWORD_MAX: usize = 9;
/// The `system_type` field maximum, including the NUL (S5 section 4.7.31).
const SYSTEM_TYPE_MAX: usize = 13;
/// The `address_range` field maximum, including the NUL (S5 section 4.7.3).
const ADDRESS_RANGE_MAX: usize = 41;
/// The `source_addr` / `esme_addr` field maximum, including the NUL
/// (S5 sections 4.7.29 and 4.7.11).
const ADDR_MAX: usize = 65;
/// The `sc_interface_version` value at or above which the peer supports
/// TLVs (S5 section 2.11.2, §R4.1).
const SC_INTERFACE_VERSION_TLV_THRESHOLD: u8 = 0x34;

/// A decoded `bind_transmitter` / `bind_receiver` / `bind_transceiver` body
/// (S5 sections 4.1.1.1, 4.1.1.3 and 4.1.1.5).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct BindRequest {
    /// `system_id`: identifies the ESME system requesting the bind
    /// (S5 section 4.7.30).
    pub system_id: Bytes,
    /// `password`: authenticates the ESME (S5 section 4.7.18).
    pub password: Bytes,
    /// `system_type`: categorises the ESME system (S5 section 4.7.31).
    pub system_type: Bytes,
    /// `interface_version`: the SMPP version the ESME implements
    /// (S5 section 4.7.13).
    pub interface_version: u8,
    /// `addr_ton`: type of number of the ESME address (S5 section 4.7.1).
    pub addr_ton: u8,
    /// `addr_npi`: numbering plan indicator of the ESME address
    /// (S5 section 4.7.2).
    pub addr_npi: u8,
    /// `address_range`: the ESME address range (S5 section 4.7.3).
    pub address_range: Bytes,
}

/// Leaves out `password` and `address_range`: private data never reaches a log.
impl fmt::Debug for BindRequest {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindRequest")
            .field("system_id", &self.system_id)
            .field("system_type", &self.system_type)
            .field("interface_version", &self.interface_version)
            .field("addr_ton", &self.addr_ton)
            .field("addr_npi", &self.addr_npi)
            .finish_non_exhaustive()
    }
}

impl BindRequest {
    /// Builds a [`BindRequest`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        system_id: Bytes,
        password: Bytes,
        system_type: Bytes,
        interface_version: u8,
        addr_ton: u8,
        addr_npi: u8,
        address_range: Bytes,
    ) -> Self {
        Self {
            system_id,
            password,
            system_type,
            interface_version,
            addr_ton,
            addr_npi,
            address_range,
        }
    }

    /// Decodes the bind request body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the cursor errors of the C-Octet string and single-octet
    /// reads.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            system_id: reader.c_octet_string(SYSTEM_ID_MAX, "system_id")?,
            password: reader.c_octet_string(PASSWORD_MAX, "password")?,
            system_type: reader.c_octet_string(SYSTEM_TYPE_MAX, "system_type")?,
            interface_version: reader.u8()?,
            addr_ton: reader.u8()?,
            addr_npi: reader.u8()?,
            address_range: reader.c_octet_string(ADDRESS_RANGE_MAX, "address_range")?,
        })
    }

    /// Encodes the bind request body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(
        &self,
        writer: &mut Writer<'_>,
        tlvs: &[Tlv],
        tlvs_allowed: bool,
    ) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.system_id, SYSTEM_ID_MAX, "system_id")?;
        encode_password(writer, &self.password)?;
        encode_c_octet(writer, &self.system_type, SYSTEM_TYPE_MAX, "system_type")?;
        writer.u8(self.interface_version);
        writer.u8(self.addr_ton);
        writer.u8(self.addr_npi);
        encode_c_octet(
            writer,
            &self.address_range,
            ADDRESS_RANGE_MAX,
            "address_range",
        )?;
        encode_tlvs_gated(writer, tlvs, tlvs_allowed)
    }
}

/// A decoded `bind_transmitter_resp` / `bind_receiver_resp` /
/// `bind_transceiver_resp` body (S5 sections 4.1.1.2, 4.1.1.4 and 4.1.1.6).
///
/// An empty body is permitted when `command_status != 0` (S5 section
/// 4.1.1.2): a failed bind carries no `system_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct BindResponse {
    /// `system_id`: identifies the MC to the ESME (S5 section 4.7.30).
    /// Empty when the bind failed (`command_status != 0`).
    pub system_id: Bytes,
    /// The optional TLV parameters, in wire order (S5 section 4.1.1.2).
    pub tlvs: Vec<Tlv>,
}

impl BindResponse {
    /// Builds a [`BindResponse`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(system_id: Bytes, tlvs: Vec<Tlv>) -> Self {
        Self { system_id, tlvs }
    }

    /// Decodes the bind response body after the 16-octet header.
    ///
    /// `command_status` is the header status: a non-`ESME_ROK` status
    /// permits an empty body (S5 section 4.1.1.2).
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
        let system_id = reader.c_octet_string(SYSTEM_ID_MAX, "system_id")?;
        let tlvs = decode_tlvs(reader)?;
        Ok(Self { system_id, tlvs })
    }

    /// Encodes the bind response body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize `system_id`
    /// (never a truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        if !self.system_id.is_empty() {
            encode_c_octet(writer, &self.system_id, SYSTEM_ID_MAX, "system_id")?;
        }
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }

    /// Whether the peer's `bind_resp` negotiated TLV support: it carries the
    /// `sc_interface_version` TLV (`0x0210`) with a value at or above
    /// `0x34` (S5 section 2.11.2, §R4.1).
    #[must_use]
    #[inline]
    pub fn tlvs_allowed(&self) -> bool {
        self.tlvs.iter().any(|tlv| {
            tlv.is_sc_interface_version()
                && tlv
                    .sc_interface_version()
                    .is_some_and(|version| version >= SC_INTERFACE_VERSION_TLV_THRESHOLD)
        })
    }
}

/// A decoded `outbind` body (S5 section 4.1.1.7).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Outbind {
    /// `system_id`: identifies the MC to the ESME (S5 section 4.7.30).
    pub system_id: Bytes,
    /// `password`: authenticates the MC originating the outbind
    /// (S5 section 4.7.18).
    pub password: Bytes,
}

/// Leaves out `password`: private data never reaches a log.
impl fmt::Debug for Outbind {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbind")
            .field("system_id", &self.system_id)
            .finish_non_exhaustive()
    }
}

impl Outbind {
    /// Builds an [`Outbind`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(system_id: Bytes, password: Bytes) -> Self {
        Self {
            system_id,
            password,
        }
    }

    /// Decodes the outbind body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            system_id: reader.c_octet_string(SYSTEM_ID_MAX, "system_id")?,
            password: reader.c_octet_string(PASSWORD_MAX, "password")?,
        })
    }

    /// Encodes the outbind body.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6).
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        encode_c_octet(writer, &self.system_id, SYSTEM_ID_MAX, "system_id")?;
        encode_password(writer, &self.password)
    }
}

/// A decoded `alert_notification` body (S5 section 4.1.3.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct AlertNotification {
    /// `source_addr_ton`: type of number for the alert SME
    /// (S5 section 4.7.1).
    pub source_addr_ton: u8,
    /// `source_addr_npi`: numbering plan indicator for the alert SME
    /// (S5 section 4.7.2).
    pub source_addr_npi: u8,
    /// `source_addr`: address of the alert SME (S5 section 4.7.29).
    pub source_addr: Bytes,
    /// `esme_addr_ton`: type of number for the ESME address that requested
    /// the alert (S5 section 4.7.1).
    pub esme_addr_ton: u8,
    /// `esme_addr_npi`: numbering plan indicator for the ESME address that
    /// requested the alert (S5 section 4.7.2).
    pub esme_addr_npi: u8,
    /// `esme_addr`: address for the ESME that requested the alert
    /// (S5 section 4.7.11).
    pub esme_addr: Bytes,
    /// The optional TLV parameters (`ms_availability_status`), in wire order
    /// (S5 section 4.1.3.1).
    pub tlvs: Vec<Tlv>,
}

/// Leaves out `source_addr` and `esme_addr`: private data never reaches a log.
impl fmt::Debug for AlertNotification {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertNotification")
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("esme_addr_ton", &self.esme_addr_ton)
            .field("esme_addr_npi", &self.esme_addr_npi)
            .field("tlvs", &self.tlvs)
            .finish_non_exhaustive()
    }
}

impl AlertNotification {
    /// Builds an [`AlertNotification`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        source_addr_ton: u8,
        source_addr_npi: u8,
        source_addr: Bytes,
        esme_addr_ton: u8,
        esme_addr_npi: u8,
        esme_addr: Bytes,
        tlvs: Vec<Tlv>,
    ) -> Self {
        Self {
            source_addr_ton,
            source_addr_npi,
            source_addr,
            esme_addr_ton,
            esme_addr_npi,
            esme_addr,
            tlvs,
        }
    }

    /// Decodes the alert notification body after the 16-octet header.
    ///
    /// # Errors
    ///
    /// Propagates the C-Octet string and TLV stream decode errors.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            source_addr_ton: reader.u8()?,
            source_addr_npi: reader.u8()?,
            source_addr: reader.c_octet_string(ADDR_MAX, "source_addr")?,
            esme_addr_ton: reader.u8()?,
            esme_addr_npi: reader.u8()?,
            esme_addr: reader.c_octet_string(ADDR_MAX, "esme_addr")?,
            tlvs: decode_tlvs(reader)?,
        })
    }

    /// Encodes the alert notification body, then the optional TLV stream.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] for an oversize field (never a
    /// truncation, §R4.6) and propagates the TLV encoder errors.
    #[inline]
    pub fn encode(&self, writer: &mut Writer<'_>, tlvs_allowed: bool) -> Result<(), EncodeError> {
        writer.u8(self.source_addr_ton);
        writer.u8(self.source_addr_npi);
        encode_c_octet(writer, &self.source_addr, ADDR_MAX, "source_addr")?;
        writer.u8(self.esme_addr_ton);
        writer.u8(self.esme_addr_npi);
        encode_c_octet(writer, &self.esme_addr, ADDR_MAX, "esme_addr")?;
        encode_tlvs_gated(writer, &self.tlvs, tlvs_allowed)
    }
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

/// Appends the `password` C-Octet string: at most 8 characters (§R4.6,
/// S5 section 4.7.18: max 9 octets including the NUL).
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLong`] with `max: 9` when the password
/// exceeds 8 characters; nothing is written in that case.
#[inline]
fn encode_password(writer: &mut Writer<'_>, value: &[u8]) -> Result<(), EncodeError> {
    if value.len() > PASSWORD_MAX.saturating_sub(1) {
        return Err(EncodeError::FieldTooLong {
            field: "password",
            have: value.len(),
            max: PASSWORD_MAX,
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
