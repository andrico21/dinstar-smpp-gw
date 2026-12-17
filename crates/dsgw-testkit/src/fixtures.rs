//! Canonical PDU fixtures (plan §R18.5): MO UCS-2, MO GSM7, concatenated
//! parts (UDH IEI `0x00`) and delivery receipts (ACCEPTD, DELIVRD).
//!
//! Every fixture is built through the codec's `encode_pdu`, so the bytes
//! are exactly what the wire carries.

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    AlertNotification, Command, CommandId, CommandStatus, DecodeError, DeliverSm, EncodeOptions,
    HEADER_LEN, Header, KnownCommand, KnownStatus, KnownTag, MessageFields, Pdu, Tlv, TlvTag,
    Writer, decode_pdu, encode_pdu, encode_tlvs, esm_class_udhi,
};

/// The maximum PDU length the fixtures decode with (S5 section 5.2.11).
pub const FIXTURE_MAX_PDU_LEN: u32 = 66_560;

/// Builds a `deliver_sm` command with the given sequence number.
const fn deliver_command(sequence_number: u32, fields: MessageFields, tlvs: Vec<Tlv>) -> Command {
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        Pdu::DeliverSm(DeliverSm::new(fields, tlvs)),
    )
}

/// The shared `deliver_sm` fields of a fixture.
fn fixture_fields(
    source: &[u8],
    destination: &[u8],
    esm_class: u8,
    data_coding: u8,
) -> MessageFields {
    MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::copy_from_slice(source),
        1_u8,
        1_u8,
        Bytes::copy_from_slice(destination),
        esm_class,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        data_coding,
        0_u8,
        0_u8,
        Bytes::new(),
    )
}

/// The UCS-2 big-endian bytes of `text`.
fn ucs2(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// The GSM 03.38 septet of `text` (unpacked, one octet per character).
fn gsm7(text: &str) -> Vec<u8> {
    text.chars().map(char_to_septet).collect()
}

/// Maps one GSM 03.38 character onto its septet.
///
/// The fixture texts are pure ASCII, and the GSM 03.38 base table maps every
/// ASCII character to its own code point (TS 23.038 section 6.2.1), so the
/// septet of an ASCII character is its code point.
fn char_to_septet(ch: char) -> u8 {
    if ch.is_ascii() {
        u8::try_from(u32::from(ch)).unwrap_or(0_u8)
    } else {
        0_u8
    }
}

/// The UDH bytes of one concatenated part: IEI `0x00`, length 3, reference,
/// total, sequence.
fn udh8(reference: u8, total: u8, sequence: u8) -> Vec<u8> {
    vec![0x00_u8, 0x03_u8, reference, total, sequence]
}

/// Encodes a `deliver_sm` command into its wire frame.
///
/// `encode_pdu` writes the header's `command_length` verbatim and then
/// verifies it against the written frame, so the length is computed by a
/// probe encode (declared length 0) and patched into the real command.
fn encode_fixture(command: &Command) -> Bytes {
    let mut out = BytesMut::new();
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
    let _probe = encode_pdu(&probe, &mut probe_out, EncodeOptions::tlvs());
    let frame_len = u32::try_from(probe_out.len()).unwrap_or(u32::MAX);
    let mut patched = command.clone();
    patched.header.command_length = frame_len;
    let result = encode_pdu(&patched, &mut out, EncodeOptions::tlvs());
    debug_assert!(
        result.is_ok(),
        "a fixture command always encodes: {result:?}"
    );
    out.freeze()
}

/// A canonical MO UCS-2 `deliver_sm` frame: `esm_class` 0, `data_coding` 8,
/// `short_message` = "Привет" in UCS-2.
#[must_use]
#[inline]
pub fn mo_ucs2() -> Bytes {
    let text = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}";
    let mut fields = fixture_fields(b"56982337484", b"00000000000", 0_u8, 8_u8);
    let payload = ucs2(text);
    fields.sm_length = u8::try_from(payload.len()).unwrap_or(u8::MAX);
    fields.short_message = Bytes::copy_from_slice(&payload);
    encode_fixture(&deliver_command(1_u32, fields, Vec::new()))
}

/// A canonical MO GSM7 `deliver_sm` frame: `esm_class` 0, `data_coding` 0,
/// `short_message` = "Hello" in GSM 03.38 septets.
#[must_use]
#[inline]
pub fn mo_gsm7() -> Bytes {
    let text = "Hello";
    let mut fields = fixture_fields(b"56982337484", b"00000000000", 0_u8, 0_u8);
    let payload = gsm7(text);
    fields.sm_length = u8::try_from(payload.len()).unwrap_or(u8::MAX);
    fields.short_message = Bytes::copy_from_slice(&payload);
    encode_fixture(&deliver_command(2_u32, fields, Vec::new()))
}

/// A canonical concatenated MO part: two `deliver_sm` frames, each with
/// `esm_class` 0x40 (UDH present), `data_coding` 0 and a UDH IEI `0x00`
/// element (reference 0x2A, total 2, sequence 1 and 2).
#[must_use]
#[inline]
pub fn mo_concatenated() -> [Bytes; 2] {
    let mut parts = [Bytes::new(), Bytes::new()];
    for (index, part) in parts.iter_mut().enumerate() {
        let sequence = u8::try_from(index).unwrap_or(u8::MAX).saturating_add(1_u8);
        let udh = udh8(0x2A_u8, 2_u8, sequence);
        let text = if index == 0 { "part1" } else { "part2" };
        let payload = gsm7(text);
        let mut user_data: Vec<u8> = udh;
        user_data.extend_from_slice(&payload);
        let mut fields = fixture_fields(b"56982337484", b"00000000000", 0x40_u8, 0_u8);
        fields.sm_length = u8::try_from(user_data.len()).unwrap_or(u8::MAX);
        fields.short_message = Bytes::copy_from_slice(&user_data);
        *part = encode_fixture(&deliver_command(
            u32::try_from(index)
                .unwrap_or(u32::MAX)
                .saturating_add(3_u32),
            fields,
            Vec::new(),
        ));
    }
    parts
}

/// A canonical delivery receipt `deliver_sm` frame for the ACCEPTD state:
/// `esm_class` 4 (delivery receipt), `data_coding` 0x04, `short_message` =
/// the receipt text `ID:56982337484 SUB:00000000000 DLR:1 ACCEPTD`.
#[must_use]
#[inline]
pub fn receipt_acceptd() -> Bytes {
    let text = "ID:56982337484 SUB:00000000000 DLR:1 ACCEPTD";
    let mut fields = fixture_fields(b"56982337484", b"00000000000", 4_u8, 0x04_u8);
    let payload = gsm7(text);
    fields.sm_length = u8::try_from(payload.len()).unwrap_or(u8::MAX);
    fields.short_message = Bytes::copy_from_slice(&payload);
    // The `message_state` TLV (0x0427): 6 = ACCEPTED (§R4.12, Table 4-50).
    let tlvs = vec![Tlv::new(
        TlvTag::Known(KnownTag::MessageState),
        Bytes::from_static(&[6_u8]),
    )];
    encode_fixture(&deliver_command(5_u32, fields, tlvs))
}

/// A canonical delivery receipt `deliver_sm` frame for the DELIVRD state:
/// `esm_class` 4, `data_coding` 0x04, `short_message` = the receipt text
/// `ID:56982337484 SUB:00000000000 DLR:1 DELIVRD`.
#[must_use]
#[inline]
pub fn receipt_delivrd() -> Bytes {
    let text = "ID:56982337484 SUB:00000000000 DLR:1 DELIVRD";
    let mut fields = fixture_fields(b"56982337484", b"00000000000", 4_u8, 0x04_u8);
    let payload = gsm7(text);
    fields.sm_length = u8::try_from(payload.len()).unwrap_or(u8::MAX);
    fields.short_message = Bytes::copy_from_slice(&payload);
    // The `message_state` TLV (0x0427): 2 = DELIVERED (§R4.12, Table 4-50).
    let tlvs = vec![Tlv::new(
        TlvTag::Known(KnownTag::MessageState),
        Bytes::from_static(&[2_u8]),
    )];
    encode_fixture(&deliver_command(6_u32, fields, tlvs))
}

/// A canonical `alert_notification` frame: `source_addr` 56982337484,
/// `esme_addr` 00000000000, `ms_availability_status` 0.
#[must_use]
#[inline]
pub fn alert_notification() -> Bytes {
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::AlertNotification),
            CommandStatus::Known(KnownStatus::EsmeRok),
            7_u32,
        ),
        Pdu::AlertNotification(AlertNotification::new(
            1_u8,
            1_u8,
            Bytes::from_static(b"56982337484"),
            1_u8,
            1_u8,
            Bytes::from_static(b"00000000000"),
            vec![Tlv::new(
                TlvTag::Known(KnownTag::MsAvailabilityStatus),
                Bytes::from_static(&[0x00_u8]),
            )],
        )),
    );
    encode_fixture(&command)
}

/// Whether the `esm_class` UDH bit (`0x40`) is set, as the concatenated
/// fixtures carry it.
#[must_use]
#[inline]
pub const fn concat_udh_bit() -> bool {
    esm_class_udhi(0x40_u8)
}

/// Decodes a fixture frame.
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[inline]
pub fn decode_fixture(frame: &[u8]) -> Result<Command, DecodeError> {
    decode_pdu(frame, FIXTURE_MAX_PDU_LEN)
}

/// The `sc_interface_version` TLV with value `0x34`.
#[must_use]
#[inline]
pub const fn sc_interface_version_tlv() -> Tlv {
    Tlv::new(
        TlvTag::Known(KnownTag::ScInterfaceVersion),
        Bytes::from_static(&[0x34_u8]),
    )
}

/// Encodes a TLV stream into its wire bytes.
#[must_use]
#[inline]
pub fn encode_tlvs_fixture(tlvs: &[Tlv]) -> Bytes {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    let result = encode_tlvs(&mut writer, tlvs);
    debug_assert!(result.is_ok(), "a fixture TLV stream always encodes");
    out.freeze()
}

/// The header length of a PDU frame.
#[must_use]
#[inline]
pub const fn fixture_header_len() -> usize {
    HEADER_LEN
}
