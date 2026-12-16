//! Unit tests for the SMPP codec foundations (todo 7).
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use core::error::Error;

use bytes::BytesMut;
use proptest::prelude::*;

use crate::{
    command::{CommandId, KnownCommand},
    error::{DecodeError, EncodeError},
    pdu::{Command, EncodeOptions, Pdu, decode_pdu, encode_pdu, encode_tlvs_checked},
    primitives::{Reader, Writer},
    sequence::SequenceNumber,
    status::{CommandStatus, KnownStatus},
    tlv::{KnownTag, Tlv, TlvTag, decode_tlvs, tlv_to_bytes},
};

/// Builds a PDU frame from its parts, computing `command_length`.
fn frame(command_id: u32, command_status: u32, sequence_number: u32, body: &[u8]) -> BytesMut {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    let body_len: u32 = u32::try_from(body.len()).unwrap_or(u32::MAX);
    writer.u32(16_u32.saturating_add(body_len));
    writer.u32(command_id);
    writer.u32(command_status);
    writer.u32(sequence_number);
    writer.raw(body);
    out
}

/// Pins the header decode of the `enquire_link_resp` golden frame
/// `00000010 80000015 00000000 00000001`.
#[test]
fn header_decodes_enquire_link_resp() -> Result<(), Box<dyn Error>> {
    let decoded = decode_pdu(
        &[
            0x00, 0x00, 0x00, 0x10, 0x80, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ],
        66_560,
    )?;
    assert_eq!(decoded.header.command_length, 16_u32);
    assert_eq!(
        decoded.header.command_id,
        CommandId::Known(KnownCommand::EnquireLink)
    );
    assert_eq!(
        decoded.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok)
    );
    assert_eq!(decoded.header.sequence_number, 1_u32);
    assert_eq!(
        decoded.pdu,
        Pdu::Unknown {
            command_id: 0x0000_0015,
            body: bytes::Bytes::new(),
        }
    );
    Ok(())
}

/// Pins the `command_length` bounds of §R4.5.
#[test]
fn command_length_bounds() {
    let short = decode_pdu(&[0x00, 0x00, 0x00, 0x0F], 66_560);
    assert_eq!(
        short,
        Err(DecodeError::InvalidCommandLength(15_u32, 66_560)),
        "command_length 15 must be rejected"
    );

    let over_max = decode_pdu(&[0x00, 0x00, 0x00, 0x11], 16);
    assert_eq!(
        over_max,
        Err(DecodeError::InvalidCommandLength(17_u32, 16)),
        "command_length max_pdu_len + 1 must be rejected"
    );

    let truncated = decode_pdu(
        &[
            0x00, 0x00, 0x00, 0x11, 0x80, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ],
        66_560,
    );
    assert!(
        truncated.is_err(),
        "a frame shorter than its own command_length must be rejected"
    );
}

/// Pins the C-Octet string boundary table: max-1, max and max+1 (§R4.6).
#[test]
fn c_octet_string_boundaries() {
    let max: usize = 9;

    // max - 1: "abcd\0" fits inside a 9-octet window. The window is the
    // first `max` octets of the buffer, so the buffer must be at least
    // `max` octets long even when the value ends earlier.
    let mut reader_short = Reader::new(b"abcd\0xxxxx");
    let value_short = reader_short.c_octet_string(max, "password");
    assert_eq!(value_short, Ok(bytes::Bytes::from_static(b"abcd")));

    // max: "abcdefgh\0" fills the window exactly.
    let mut reader_exact = Reader::new(b"abcdefgh\0");
    let value_exact = reader_exact.c_octet_string(max, "password");
    assert_eq!(value_exact, Ok(bytes::Bytes::from_static(b"abcdefgh")));

    // max + 1: no NUL within the window -> overflow, never truncation.
    let mut reader_over = Reader::new(b"abcdefghi\0");
    let value_over = reader_over.c_octet_string(max, "password");
    assert_eq!(
        value_over,
        Err(DecodeError::COctetOverflow {
            field: "password",
            max
        }),
        "a NUL beyond the maximum must be an error, not a truncation"
    );

    // No NUL at all within the window.
    let mut reader_nonul = Reader::new(b"abcdefghi");
    let value_nonul = reader_nonul.c_octet_string(max, "password");
    assert!(value_nonul.is_err(), "a missing NUL must be an error");
}

/// Pins the fixed-length octet string reads.
#[test]
fn fixed_octets_round_trip() {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    let result = writer.octets(b"ab", 4, "message_id");
    assert!(result.is_ok(), "2 octets fit a 4-octet field");
    let result_long = writer.octets(b"abcde", 4, "message_id");
    assert_eq!(
        result_long,
        Err(EncodeError::FieldTooLong {
            field: "message_id",
            have: 5,
            max: 4
        }),
        "oversize octets must error, never truncate"
    );
    assert_eq!(out, BytesMut::from(&b"ab\0\0"[..]));

    let mut reader = Reader::new(&out);
    let value = reader.octets(4, "message_id");
    assert_eq!(value, Ok(bytes::Bytes::from_static(b"ab\0\0")));
}

/// Pins the TLV stream decode, including the overrun case (§R4.4).
#[test]
fn tlv_decode_and_overrun() {
    // One valid TLV (sc_interface_version 0x34, 7 octets) followed by a
    // TLV header (0x0424) whose 4-octet length field overruns the
    // remaining body (3 octets left).
    let body: [u8; 12] = [
        0x02, 0x10, 0x00, 0x00, 0x00, 0x01, 0x34, 0x04, 0x24, 0x00, 0x00, 0x00,
    ];
    let mut reader = Reader::new(&body);
    let tlvs = decode_tlvs(&mut reader);
    assert_eq!(
        tlvs,
        Err(DecodeError::ShortHeader { need: 4, have: 3 }),
        "a TLV length field exceeding the body must error"
    );

    // The same stream truncated to the first complete TLV decodes cleanly.
    let mut reader_trunc = Reader::new(&body[..7]);
    let tlvs_trunc = decode_tlvs(&mut reader_trunc);
    assert_eq!(
        tlvs_trunc,
        Ok(vec![Tlv {
            tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
            value: bytes::Bytes::from_static(b"4"),
        }])
    );
}

/// Pins the typed TLV accessors of §R4.4.
#[test]
fn tlv_typed_accessors() {
    let payload = Tlv {
        tag: TlvTag::Known(KnownTag::MessagePayload),
        value: bytes::Bytes::from_static(b"hello"),
    };
    assert_eq!(
        payload.message_payload(),
        Some(&bytes::Bytes::from_static(b"hello"))
    );

    let sar = Tlv {
        tag: TlvTag::Known(KnownTag::SarMsgRefNum),
        value: bytes::Bytes::from_static(&[0x00, 0x07]),
    };
    assert_eq!(sar.sar_msg_ref_num(), Ok(7_u16));

    let state = Tlv {
        tag: TlvTag::Known(KnownTag::MessageState),
        value: bytes::Bytes::from_static(&[0x02]),
    };
    assert_eq!(state.message_state(), Ok(2_u8));

    let wrong = Tlv {
        tag: TlvTag::Known(KnownTag::MessageState),
        value: bytes::Bytes::from_static(&[0x02, 0x03]),
    };
    assert!(
        wrong.message_state().is_err(),
        "a 2-octet message_state must be rejected"
    );

    let receipt = Tlv {
        tag: TlvTag::Known(KnownTag::ReceiptedMessageId),
        value: bytes::Bytes::from_static(b"uuid-1"),
    };
    assert_eq!(receipt.receipted_message_id(), Ok("uuid-1"));
}

/// Pins the sequence number range and wrap rule (§R4.7).
#[test]
fn sequence_number_wraps_at_max() {
    let max = SequenceNumber::new(0x7FFF_FFFF);
    assert_eq!(max, SequenceNumber::new(0x7FFF_FFFF));
    let next = max.map(SequenceNumber::next);
    assert_eq!(next.map(SequenceNumber::get), Some(1_u32));

    assert_eq!(SequenceNumber::new(0), None, "0 is not representable");
    assert_eq!(SequenceNumber::new(0x8000_0000), None);
    assert_eq!(
        SequenceNumber::new(5)
            .map(SequenceNumber::next)
            .map(SequenceNumber::get),
        Some(6_u32)
    );
}

/// Pins the unknown-command-id path: valid length, `Pdu::Unknown` (§R4.5).
#[test]
fn unknown_command_id_decodes_to_unknown_pdu() -> Result<(), Box<dyn Error>> {
    let decoded = decode_pdu(&frame(0x0000_0099, 0, 7, b"raw-body"), 66_560)?;
    assert_eq!(
        decoded.pdu,
        Pdu::Unknown {
            command_id: 0x0000_0099,
            body: bytes::Bytes::from_static(b"raw-body"),
        }
    );
    assert_eq!(decoded.header.command_id, CommandId::Other(0x0000_0099));
    assert_eq!(decoded.header.sequence_number, 7_u32);
    Ok(())
}

/// Pins `CommandId::is_response` and `response_id` (§R4.2).
#[test]
fn command_id_response_mapping() {
    assert!(!CommandId::Known(KnownCommand::SubmitSm).is_response());
    assert!(CommandId::Known(KnownCommand::GenericNack).is_response());
    assert_eq!(
        CommandId::Known(KnownCommand::SubmitSm).response_id(),
        CommandId::Known(KnownCommand::SubmitSm)
    );
    assert_eq!(
        CommandId::Other(0x8000_0015).response_id(),
        CommandId::Known(KnownCommand::EnquireLink)
    );
    assert_eq!(
        CommandId::Known(KnownCommand::GenericNack)
            .response_id()
            .raw(),
        0x8000_0000
    );
}

/// Pins the status transcription spot checks (§R4.3).
#[test]
fn status_transcription_spot_checks() {
    assert_eq!(
        CommandStatus::from_raw(0x0000_0000),
        CommandStatus::Known(KnownStatus::EsmeRok)
    );
    assert_eq!(
        CommandStatus::from_raw(0x0000_0058),
        CommandStatus::Known(KnownStatus::EsmeRthrottled)
    );
    assert_eq!(
        CommandStatus::from_raw(0x0000_00C3),
        CommandStatus::Known(KnownStatus::EsmeRmissingTlv)
    );
    assert_eq!(
        CommandStatus::from_raw(0x0000_0401),
        CommandStatus::Other(0x0000_0401),
        "the vendor range stays Other"
    );
}

/// Pins the `encode_pdu` round trip of the skeleton dispatch.
#[test]
fn encode_pdu_round_trips_unknown() -> Result<(), Box<dyn Error>> {
    let original = decode_pdu(&frame(0x0000_0099, 0, 7, b"raw-body"), 66_560)?;
    let mut out = BytesMut::new();
    let result = encode_pdu(&original, &mut out, EncodeOptions::tlvs());
    assert!(result.is_ok(), "encoding must succeed");
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(decoded, original);
    Ok(())
}

/// Pins `EncodeOptions::tlvs_allowed == false` rejecting a TLV stream (§R4.1).
#[test]
fn tlvs_not_allowed_is_rejected() {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    let tlvs = vec![Tlv {
        tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
        value: bytes::Bytes::from_static(b"4"),
    }];
    let result = encode_tlvs_checked(&mut writer, &tlvs, EncodeOptions::no_tlvs());
    assert_eq!(result, Err(EncodeError::TlvNotAllowed));

    let result_ok = encode_tlvs_checked(&mut writer, &tlvs, EncodeOptions::tlvs());
    assert!(result_ok.is_ok(), "tlvs_allowed permits the stream");
    assert_eq!(
        out,
        tlv_to_bytes(tlvs.first().unwrap_or_else(|| {
            assert!(!tlvs.is_empty(), "the fixture has one TLV");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        })),
        "the encoded stream must equal the single-TLV fixture"
    );
}

/// Pins the TLV encode/decode identity for unknown tags (§R4.4).
#[test]
fn tlv_round_trip_preserves_unknown_tags() {
    let tlv = Tlv {
        tag: TlvTag::Other(0x7F00),
        value: bytes::Bytes::from_static(&[0xDE, 0xAD]),
    };
    let bytes = tlv_to_bytes(&tlv);
    let mut reader = Reader::new(&bytes);
    let decoded = decode_tlvs(&mut reader);
    assert_eq!(decoded, Ok(vec![tlv]));
}

proptest! {
    /// Pins that `decode_pdu` never panics over arbitrary frames (S5 section 4.5).
    #[test]
    fn decode_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let max: u32 = 1024;
        let _result: Result<Command, DecodeError> = decode_pdu(&data, max);
    }

    /// Pins that `decode_tlvs` never panics over arbitrary streams.
    #[test]
    fn decode_tlvs_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let mut reader = Reader::new(&data);
        let _result: Result<Vec<Tlv>, DecodeError> = decode_tlvs(&mut reader);
    }

    /// Pins that C-Octet string reads never panic (S5 section 4.6).
    #[test]
    fn c_octet_string_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..64),
        max in 0_usize..32,
    ) {
        let mut reader = Reader::new(&data);
        let _result: Result<bytes::Bytes, DecodeError> = reader.c_octet_string(max, "field");
    }
}
