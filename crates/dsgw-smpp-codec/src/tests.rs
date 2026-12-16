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
    header::Header,
    pdu::{
        AlertNotification, BindRequest, BindResponse, Command, DataSm, DeliverSm,
        DeliverSmResponse, DestAddress, DestFlag, EncodeOptions, MessageFields, MessageResponse,
        Outbind, Pdu, SubmitMulti, SubmitMultiResponse, SubmitSm, SubmitSmSpecific, UnsuccessSme,
        decode_pdu, encode_pdu, encode_tlvs_checked, esm_class_udhi, esm_message_type,
    },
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
    assert_eq!(decoded.pdu, Pdu::EnquireLinkResp);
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
    assert!(
        !CommandId::Known(KnownCommand::SubmitSm).is_response(),
        "a request-form command id is not a response"
    );
    assert!(
        CommandId::Known(KnownCommand::GenericNack).is_response(),
        "generic_nack is a response"
    );
    assert!(
        CommandId::Other(0x8000_0015).is_response(),
        "bit 31 marks a response"
    );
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

/// Pins the golden `bind_transceiver` encode of the plan (todo 8): the exact
/// 33-octet frame `000000210000000900000000000000016473677700736563726574000050000000`.
#[test]
fn golden_bind_transceiver_encodes() -> Result<(), Box<dyn Error>> {
    let command = Command {
        header: Header {
            command_length: 33_u32,
            command_id: CommandId::Known(KnownCommand::BindTransceiver),
            command_status: CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number: 1_u32,
        },
        pdu: Pdu::BindTransceiver(BindRequest {
            system_id: bytes::Bytes::from_static(b"dsgw"),
            password: bytes::Bytes::from_static(b"secret"),
            system_type: bytes::Bytes::new(),
            interface_version: 0x50_u8,
            addr_ton: 0_u8,
            addr_npi: 0_u8,
            address_range: bytes::Bytes::new(),
        }),
    };
    let mut out = BytesMut::new();
    let result = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
    assert!(result.is_ok(), "the golden bind must encode");
    let expected: [u8; 33] = [
        0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x64, 0x73, 0x67, 0x77, 0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00, 0x00, 0x50,
        0x00, 0x00, 0x00,
    ];
    assert_eq!(
        out.as_ref(),
        &expected,
        "the frame must equal the planner-verified golden bytes"
    );
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(
        decoded.header.command_length, 33_u32,
        "the golden frame declares command_length 33"
    );
    Ok(())
}

/// Pins the golden `bind_transceiver_resp` decode without TLVs:
/// `tlvs_allowed() == false` (§R4.1).
#[test]
fn golden_bind_transceiver_resp_without_tlvs() -> Result<(), Box<dyn Error>> {
    let decoded = decode_pdu(
        &[
            0x00, 0x00, 0x00, 0x15, 0x80, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x64, 0x73, 0x67, 0x77, 0x00,
        ],
        66_560,
    )?;
    let Pdu::BindTransceiverResp(response) = decoded.pdu else {
        let is_resp = matches!(decoded.pdu, Pdu::BindTransceiverResp(_));
        assert!(is_resp, "the frame must decode to a bind_transceiver_resp");
        #[expect(clippy::unreachable, reason = "the assert above always fails")]
        {
            unreachable!()
        }
    };
    assert_eq!(
        response.system_id,
        bytes::Bytes::from_static(b"dsgw"),
        "the MC system_id must decode"
    );
    assert!(response.tlvs.is_empty(), "no TLVs are present");
    assert!(
        !response.tlvs_allowed(),
        "a bind_resp without sc_interface_version forbids TLVs"
    );
    Ok(())
}

/// Pins the golden `bind_transceiver_resp` decode with the TLV
/// `0210 0001 34`: `tlvs_allowed() == true` (§R4.1).
#[test]
fn golden_bind_transceiver_resp_with_tlvs() -> Result<(), Box<dyn Error>> {
    let decoded = decode_pdu(
        &[
            0x00, 0x00, 0x00, 0x1C, 0x80, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x64, 0x73, 0x67, 0x77, 0x00, 0x02, 0x10, 0x00, 0x00, 0x00, 0x01, 0x34,
        ],
        66_560,
    )?;
    let Pdu::BindTransceiverResp(response) = decoded.pdu else {
        let is_resp = matches!(decoded.pdu, Pdu::BindTransceiverResp(_));
        assert!(is_resp, "the frame must decode to a bind_transceiver_resp");
        #[expect(clippy::unreachable, reason = "the assert above always fails")]
        {
            unreachable!()
        }
    };
    assert_eq!(
        response.tlvs.len(),
        1_usize,
        "the sc_interface_version TLV must decode"
    );
    assert!(
        response.tlvs_allowed(),
        "sc_interface_version 0x34 enables TLVs"
    );
    Ok(())
}

/// Pins the 9-octet password boundary: 9 characters fit, 10 characters are
/// `EncodeError::FieldTooLong { field: "password", max: 8 }` (§R4.6).
#[test]
fn password_over_eight_chars_is_rejected() -> Result<(), Box<dyn Error>> {
    let command = Command {
        header: Header {
            command_length: 37_u32,
            command_id: CommandId::Known(KnownCommand::BindTransceiver),
            command_status: CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number: 1_u32,
        },
        pdu: Pdu::BindTransceiver(BindRequest {
            system_id: bytes::Bytes::from_static(b"dsgw"),
            password: bytes::Bytes::from_static(b"secret1234"),
            system_type: bytes::Bytes::new(),
            interface_version: 0x50_u8,
            addr_ton: 0_u8,
            addr_npi: 0_u8,
            address_range: bytes::Bytes::new(),
        }),
    };
    let mut out = BytesMut::new();
    let result = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
    assert_eq!(
        result,
        Err(EncodeError::FieldTooLong {
            field: "password",
            have: 10_usize,
            max: 8_usize,
        }),
        "a 10-character password exceeds the 8-character maximum"
    );

    // The 8-character boundary encodes cleanly.
    let command_ok = Command {
        header: Header {
            command_length: 35_u32,
            command_id: CommandId::Known(KnownCommand::BindTransceiver),
            command_status: CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number: 1_u32,
        },
        pdu: Pdu::BindTransceiver(BindRequest {
            system_id: bytes::Bytes::from_static(b"dsgw"),
            password: bytes::Bytes::from_static(b"secret12"),
            system_type: bytes::Bytes::new(),
            interface_version: 0x50_u8,
            addr_ton: 0_u8,
            addr_npi: 0_u8,
            address_range: bytes::Bytes::new(),
        }),
    };
    let mut out_ok = BytesMut::new();
    encode_pdu(&command_ok, &mut out_ok, EncodeOptions::tlvs())?;
    assert_eq!(
        out_ok.len(),
        35_usize,
        "the 8-character password frame is 35 octets"
    );
    Ok(())
}

/// Pins that `encode_pdu` emits no TLV bytes when
/// `EncodeOptions.tlvs_allowed == false` (§R4.1).
#[test]
fn encode_pdu_gates_tlvs() -> Result<(), Box<dyn Error>> {
    let command = Command {
        header: Header {
            command_length: 28_u32,
            command_id: CommandId::Known(KnownCommand::BindTransceiver),
            command_status: CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number: 1_u32,
        },
        pdu: Pdu::BindTransceiverResp(BindResponse {
            system_id: bytes::Bytes::from_static(b"dsgw"),
            tlvs: vec![Tlv {
                tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
                value: bytes::Bytes::from_static(&[0x34_u8]),
            }],
        }),
    };
    let mut out = BytesMut::new();
    let result = encode_pdu(&command, &mut out, EncodeOptions::no_tlvs());
    assert_eq!(
        result,
        Err(EncodeError::TlvNotAllowed),
        "a TLV stream with tlvs_allowed == false must be rejected"
    );

    let mut out_allowed = BytesMut::new();
    let result_allowed = encode_pdu(&command, &mut out_allowed, EncodeOptions::tlvs());
    assert!(result_allowed.is_ok(), "tlvs_allowed permits the stream");
    assert_eq!(
        out_allowed.len(),
        28_usize,
        "the frame carries the header plus the 7-octet TLV"
    );
    let decoded = decode_pdu(&out_allowed, 66_560)?;
    let Pdu::BindTransceiverResp(response) = decoded.pdu else {
        let is_resp = matches!(decoded.pdu, Pdu::BindTransceiverResp(_));
        assert!(
            is_resp,
            "the gated frame must decode to a bind_transceiver_resp"
        );
        #[expect(clippy::unreachable, reason = "the assert above always fails")]
        {
            unreachable!()
        }
    };
    assert!(
        response.tlvs_allowed(),
        "the decoded TLV stream enables TLVs"
    );
    Ok(())
}

/// The session-management PDU cases of todo 8: `(command_id, body)`.
fn session_pdu_cases() -> Vec<(u32, Pdu)> {
    vec![
        (
            0x0000_0002_u32,
            Pdu::BindTransmitter(BindRequest {
                system_id: bytes::Bytes::from_static(b"esme"),
                password: bytes::Bytes::from_static(b"pw"),
                system_type: bytes::Bytes::from_static(b"VMS"),
                interface_version: 0x34_u8,
                addr_ton: 1_u8,
                addr_npi: 1_u8,
                address_range: bytes::Bytes::from_static(b"^1234"),
            }),
        ),
        (
            0x0000_0001_u32,
            Pdu::BindReceiver(BindRequest {
                system_id: bytes::Bytes::from_static(b"esme"),
                password: bytes::Bytes::from_static(b"pw"),
                system_type: bytes::Bytes::new(),
                interface_version: 0x50_u8,
                addr_ton: 0_u8,
                addr_npi: 0_u8,
                address_range: bytes::Bytes::new(),
            }),
        ),
        (
            0x0000_0009_u32,
            Pdu::BindTransceiver(BindRequest {
                system_id: bytes::Bytes::from_static(b"esme"),
                password: bytes::Bytes::from_static(b"pw"),
                system_type: bytes::Bytes::new(),
                interface_version: 0x50_u8,
                addr_ton: 0_u8,
                addr_npi: 0_u8,
                address_range: bytes::Bytes::new(),
            }),
        ),
        (
            0x8000_0002_u32,
            Pdu::BindTransmitterResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: vec![Tlv {
                    tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
                    value: bytes::Bytes::from_static(&[0x34_u8]),
                }],
            }),
        ),
        (
            0x8000_0001_u32,
            Pdu::BindReceiverResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: vec![],
            }),
        ),
        (
            0x8000_0009_u32,
            Pdu::BindTransceiverResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: vec![],
            }),
        ),
        (
            0x0000_000B_u32,
            Pdu::Outbind(Outbind {
                system_id: bytes::Bytes::from_static(b"mc"),
                password: bytes::Bytes::from_static(b"pw"),
            }),
        ),
        (0x0000_0006_u32, Pdu::Unbind),
        (0x8000_0006_u32, Pdu::UnbindResp),
        (0x0000_0015_u32, Pdu::EnquireLink),
        (0x8000_0015_u32, Pdu::EnquireLinkResp),
        (
            0x0000_0102_u32,
            Pdu::AlertNotification(AlertNotification {
                source_addr_ton: 1_u8,
                source_addr_npi: 1_u8,
                source_addr: bytes::Bytes::from_static(b"+1234567890"),
                esme_addr_ton: 1_u8,
                esme_addr_npi: 1_u8,
                esme_addr: bytes::Bytes::from_static(b"+0987654321"),
                tlvs: vec![Tlv {
                    tag: TlvTag::Known(KnownTag::MsAvailabilityStatus),
                    value: bytes::Bytes::from_static(&[0x00_u8]),
                }],
            }),
        ),
    ]
}

/// Pins the round trip of every session-management PDU of todo 8.
#[test]
fn session_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    for (command_id, pdu) in session_pdu_cases() {
        let command = session_command(command_id, pdu.clone());
        let mut out = BytesMut::new();
        let result = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
        assert!(
            result.is_ok(),
            "encoding command {command_id:#010x} must succeed: {result:?}"
        );
        let decoded = decode_pdu(&out, 66_560)?;
        assert_eq!(
            decoded.pdu, pdu,
            "the round trip of command {command_id:#010x} must preserve the body"
        );
    }
    Ok(())
}

/// A C-Octet string value of at most `max` octets, NUL-free.
fn arb_c_octet(max: usize) -> impl Strategy<Value = bytes::Bytes> {
    prop::collection::vec(
        any::<u8>().prop_filter("no NUL", |byte| *byte != 0_u8),
        0..max,
    )
    .prop_map(bytes::Bytes::from)
}

/// A TLV stream of 0..=2 TLVs with random tags and 0..=8-octet values.
fn arb_tlvs() -> impl Strategy<Value = Vec<Tlv>> {
    prop::collection::vec(
        (
            prop::sample::select(vec![
                TlvTag::Known(KnownTag::ScInterfaceVersion),
                TlvTag::Known(KnownTag::MessagePayload),
                TlvTag::Other(0x7F00),
            ]),
            prop::collection::vec(any::<u8>(), 0..8),
        ),
        0..3,
    )
    .prop_map(|pairs| {
        pairs
            .into_iter()
            .map(|(tag, value)| Tlv {
                tag,
                value: bytes::Bytes::from(value),
            })
            .collect()
    })
}

/// The wire length of one TLV: the 6-octet header plus the value.
fn tlv_len(tlv: &Tlv) -> u32 {
    u32::try_from(6_usize.saturating_add(tlv.value.len())).unwrap_or(u32::MAX)
}

/// The wire length of the `submit_sm`/`deliver_sm` shared mandatory fields
/// plus the `submit_sm`-specific fields and the TLV stream.
fn shared_message_body_len(fields: &MessageFields, specific_len: u32, tlvs_len: u32) -> u32 {
    specific_len.saturating_add(tlvs_len).saturating_add(
        u32::try_from(
            fields
                .service_type
                .len()
                .saturating_add(1)
                .saturating_add(2_usize)
                .saturating_add(fields.source_addr.len().saturating_add(1))
                .saturating_add(2_usize)
                .saturating_add(fields.destination_addr.len().saturating_add(1))
                .saturating_add(6_usize)
                .saturating_add(2_usize)
                .saturating_add(fields.short_message.len()),
        )
        .unwrap_or(u32::MAX),
    )
}

/// The wire length of the session-management PDU bodies (todo 8).
fn session_body_len(pdu: &Pdu) -> u32 {
    match pdu {
        Pdu::BindTransmitter(request)
        | Pdu::BindReceiver(request)
        | Pdu::BindTransceiver(request) => u32::try_from(
            request
                .system_id
                .len()
                .saturating_add(1)
                .saturating_add(request.password.len().saturating_add(1))
                .saturating_add(request.system_type.len().saturating_add(1))
                .saturating_add(3_usize)
                .saturating_add(request.address_range.len().saturating_add(1)),
        )
        .unwrap_or(u32::MAX),
        Pdu::BindTransmitterResp(response)
        | Pdu::BindReceiverResp(response)
        | Pdu::BindTransceiverResp(response) => {
            let system_id_len: u32 = if response.system_id.is_empty() {
                0_u32
            } else {
                u32::try_from(response.system_id.len().saturating_add(1)).unwrap_or(u32::MAX)
            };
            let tlvs_len: u32 = response.tlvs.iter().map(tlv_len).sum();
            system_id_len.saturating_add(tlvs_len)
        }
        Pdu::Outbind(outbind) => u32::try_from(
            outbind
                .system_id
                .len()
                .saturating_add(1)
                .saturating_add(outbind.password.len().saturating_add(1)),
        )
        .unwrap_or(u32::MAX),
        Pdu::AlertNotification(alert) => {
            alert.tlvs.iter().map(tlv_len).sum::<u32>().saturating_add(
                u32::try_from(
                    2_usize
                        .saturating_add(alert.source_addr.len().saturating_add(1))
                        .saturating_add(2_usize)
                        .saturating_add(alert.esme_addr.len().saturating_add(1)),
                )
                .unwrap_or(u32::MAX),
            )
        }
        Pdu::SubmitSm(_)
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSm(_)
        | Pdu::DeliverSmResp(_)
        | Pdu::DataSm(_)
        | Pdu::DataSmResp(_)
        | Pdu::GenericNack
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp => pdu_body_len(pdu),
        Pdu::Unknown {
            command_id: _,
            body,
        } => u32::try_from(body.len()).unwrap_or(u32::MAX),
    }
}

/// The wire length of the `submit_multi` body (S5 section 4.2.3.1).
fn submit_multi_body_len(submit_multi: &SubmitMulti) -> u32 {
    let destinations_len: u32 = submit_multi
        .destinations
        .iter()
        .map(|destination| match destination.dest_flag {
            DestFlag::SmAddress => {
                u32::try_from(3_usize.saturating_add(destination.address.len().saturating_add(1)))
                    .unwrap_or(u32::MAX)
            }
            DestFlag::DistributionList => {
                u32::try_from(1_usize.saturating_add(destination.address.len().saturating_add(1)))
                    .unwrap_or(u32::MAX)
            }
        })
        .sum();
    let specific_len: u32 = u32::try_from(
        submit_multi
            .schedule_delivery_time
            .len()
            .saturating_add(1)
            .saturating_add(submit_multi.validity_period.len().saturating_add(1)),
    )
    .unwrap_or(u32::MAX);
    let tlvs_len: u32 = submit_multi.tlvs.iter().map(tlv_len).sum();
    destinations_len
        .saturating_add(specific_len)
        .saturating_add(tlvs_len)
        .saturating_add(
            u32::try_from(
                submit_multi
                    .service_type
                    .len()
                    .saturating_add(1)
                    .saturating_add(2_usize)
                    .saturating_add(submit_multi.source_addr.len().saturating_add(1))
                    .saturating_add(9_usize)
                    .saturating_add(submit_multi.short_message.len()),
            )
            .unwrap_or(u32::MAX),
        )
}

/// The wire length of the `submit_multi_resp` body (S5 section 4.2.3.2).
fn submit_multi_resp_body_len(response: &SubmitMultiResponse) -> u32 {
    let message_id_len: u32 =
        u32::try_from(response.message_id.len().saturating_add(1)).unwrap_or(u32::MAX);
    let unsuccess_len: u32 = response
        .unsuccess
        .iter()
        .map(|entry| {
            u32::try_from(6_usize.saturating_add(entry.destination_addr.len().saturating_add(1)))
                .unwrap_or(u32::MAX)
        })
        .sum();
    message_id_len
        .saturating_add(1_u32)
        .saturating_add(unsuccess_len)
        .saturating_add(response.tlvs.iter().map(tlv_len).sum())
}

/// The wire length of the message PDU bodies (todo 9).
fn pdu_body_len(pdu: &Pdu) -> u32 {
    match pdu {
        Pdu::SubmitSm(submit) => {
            let specific_len: u32 = u32::try_from(
                submit
                    .specific
                    .schedule_delivery_time
                    .len()
                    .saturating_add(1)
                    .saturating_add(submit.specific.validity_period.len().saturating_add(1)),
            )
            .unwrap_or(u32::MAX);
            shared_message_body_len(
                &submit.fields,
                specific_len,
                submit.tlvs.iter().map(tlv_len).sum(),
            )
        }
        Pdu::SubmitSmResp(response) | Pdu::DataSmResp(response) => {
            let message_id_len: u32 =
                u32::try_from(response.message_id.len().saturating_add(1)).unwrap_or(u32::MAX);
            message_id_len.saturating_add(response.tlvs.iter().map(tlv_len).sum())
        }
        Pdu::SubmitMulti(submit_multi) => submit_multi_body_len(submit_multi),
        Pdu::SubmitMultiResp(response) => submit_multi_resp_body_len(response),
        Pdu::DeliverSm(deliver) => {
            let specific_len: u32 = u32::try_from(
                deliver
                    .fields
                    .schedule_delivery_time
                    .len()
                    .saturating_add(1)
                    .saturating_add(deliver.fields.validity_period.len().saturating_add(1)),
            )
            .unwrap_or(u32::MAX);
            shared_message_body_len(
                &deliver.fields,
                specific_len,
                deliver.tlvs.iter().map(tlv_len).sum(),
            )
        }
        Pdu::DeliverSmResp(response) => response.tlvs.iter().map(tlv_len).sum(),
        Pdu::DataSm(data_sm) => data_sm
            .tlvs
            .iter()
            .map(tlv_len)
            .sum::<u32>()
            .saturating_add(
                u32::try_from(
                    data_sm
                        .fields
                        .service_type
                        .len()
                        .saturating_add(1)
                        .saturating_add(2_usize)
                        .saturating_add(data_sm.fields.source_addr.len().saturating_add(1))
                        .saturating_add(2_usize)
                        .saturating_add(data_sm.fields.destination_addr.len().saturating_add(1))
                        .saturating_add(4_usize)
                        .saturating_add(data_sm.fields.short_message.len()),
                )
                .unwrap_or(u32::MAX),
            ),
        Pdu::GenericNack
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp => 0_u32,
        Pdu::Unknown {
            body,
            command_id: _,
        } => u32::try_from(body.len()).unwrap_or(u32::MAX),
        Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::BindTransceiver(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::AlertNotification(_) => session_body_len(pdu),
    }
}

/// Builds a `Command` with a valid `command_length` for a PDU.
fn session_command(command_id: u32, pdu: Pdu) -> Command {
    let body_len: u32 = pdu_body_len(&pdu);
    Command {
        header: Header {
            command_length: 16_u32.saturating_add(body_len),
            command_id: CommandId::from_raw(command_id),
            command_status: CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number: 1_u32,
        },
        pdu,
    }
}

proptest! {
    /// Pins that `decode_pdu` never panics over arbitrary frames (S5 section 4.5).
    #[test]
    fn decode_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let max: u32 = 1024;
        let _result: Result<Command, DecodeError> = decode_pdu(&data, max);
    }

    /// Pins the `bind_*` request round trip over random field values (todo 8).
    #[test]
    fn bind_request_round_trips(
        system_id in arb_c_octet(15),
        password in arb_c_octet(8),
        system_type in arb_c_octet(12),
        interface_version in any::<u8>(),
        addr_ton in any::<u8>(),
        addr_npi in any::<u8>(),
        address_range in arb_c_octet(40),
    ) {
        let request = BindRequest {
            system_id,
            password,
            system_type,
            interface_version,
            addr_ton,
            addr_npi,
            address_range,
        };
        let command = session_command(0x0000_0009_u32, Pdu::BindTransceiver(request.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::BindTransceiver(request));
    }

    /// Pins the `bind_*_resp` round trip over random TLV streams (todo 8).
    #[test]
    fn bind_response_round_trips(
        system_id in arb_c_octet(15).prop_map(|value| {
            if value.is_empty() {
                bytes::Bytes::from_static(b"mc")
            } else {
                value
            }
        }),
        tlvs in arb_tlvs(),
    ) {
        let response = BindResponse { system_id, tlvs };
        let command = session_command(0x8000_0009_u32, Pdu::BindTransceiverResp(response.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::BindTransceiverResp(response));
    }

    /// Pins the `outbind` round trip over random field values (todo 8).
    #[test]
    fn outbind_round_trips(
        system_id in arb_c_octet(15),
        password in arb_c_octet(8),
    ) {
        let outbind = Outbind { system_id, password };
        let command = session_command(0x0000_000B_u32, Pdu::Outbind(outbind.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::Outbind(outbind));
    }

    /// Pins the `alert_notification` round trip over random field values and
    /// TLV streams (todo 8).
    #[test]
    fn alert_notification_round_trips(
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(64),
        esme_addr_ton in any::<u8>(),
        esme_addr_npi in any::<u8>(),
        esme_addr in arb_c_octet(64),
        tlvs in arb_tlvs(),
    ) {
        let alert = AlertNotification {
            source_addr_ton,
            source_addr_npi,
            source_addr,
            esme_addr_ton,
            esme_addr_npi,
            esme_addr,
            tlvs,
        };
        let command = session_command(0x0000_0102_u32, Pdu::AlertNotification(alert.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::AlertNotification(alert));
    }

    /// Pins the header-only session PDUs round trip (todo 8).
    #[test]
    fn header_only_session_pdus_round_trip(
        command_id in prop::sample::select(vec![
            0x8000_0000_u32,
            0x0000_0006_u32,
            0x8000_0006_u32,
            0x0000_0015_u32,
            0x8000_0015_u32,
        ]),
    ) {
        let pdu = match command_id {
            0x8000_0000_u32 => Pdu::GenericNack,
            0x0000_0006_u32 => Pdu::Unbind,
            0x8000_0006_u32 => Pdu::UnbindResp,
            0x0000_0015_u32 => Pdu::EnquireLink,
            _ => Pdu::EnquireLinkResp,
        };
        let command = session_command(command_id, pdu.clone());
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, pdu);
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

    /// Pins the `submit_sm` round trip over random field values and TLV
    /// streams (todo 9).
    #[test]
    fn submit_sm_round_trips(
        service_type in arb_c_octet(5),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(20),
        dest_addr_ton in any::<u8>(),
        dest_addr_npi in any::<u8>(),
        destination_addr in arb_c_octet(20),
        esm_class in any::<u8>(),
        protocol_id in any::<u8>(),
        priority_flag in any::<u8>(),
        schedule_delivery_time in arb_c_octet(16),
        validity_period in arb_c_octet(16),
        registered_delivery in any::<u8>(),
        replace_if_present_flag in any::<u8>(),
        data_coding in any::<u8>(),
        sm_default_msg_id in any::<u8>(),
        (arb_short_message, tlvs) in prop::collection::vec(any::<u8>(), 0..255)
            .prop_flat_map(|raw_short_message| {
                let short_message: bytes::Bytes = bytes::Bytes::from(raw_short_message);
                let sm_length = u8::try_from(short_message.len()).unwrap_or(u8::MAX);
                let filtered = short_message.clone();
                (
                    Just((sm_length, short_message)),
                    arb_tlvs().prop_filter(
                        "no message_payload TLV alongside a non-empty short_message",
                        move |tlvs| {
                            filtered.is_empty() || !tlvs.iter().any(Tlv::is_message_payload)
                        },
                    ),
                )
            }),
    ) {
        let (sm_length, short_message) = arb_short_message;
        let submit = SubmitSm {
            fields: MessageFields {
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
                schedule_delivery_time: schedule_delivery_time.clone(),
                validity_period: validity_period.clone(),
                registered_delivery,
                replace_if_present_flag,
                data_coding,
                sm_default_msg_id,
                sm_length,
                short_message,
            },
            specific: SubmitSmSpecific {
                protocol_id,
                priority_flag,
                schedule_delivery_time,
                validity_period,
                replace_if_present_flag,
                sm_default_msg_id,
            },
            tlvs,
        };
        let command = session_command(0x0000_0004_u32, Pdu::SubmitSm(submit.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::SubmitSm(submit));
    }

    /// Pins the `deliver_sm` round trip over random field values and TLV
    /// streams (todo 9).
    #[test]
    fn deliver_sm_round_trips(
        service_type in arb_c_octet(5),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(20),
        dest_addr_ton in any::<u8>(),
        dest_addr_npi in any::<u8>(),
        destination_addr in arb_c_octet(20),
        esm_class in any::<u8>(),
        protocol_id in any::<u8>(),
        priority_flag in any::<u8>(),
        schedule_delivery_time in arb_c_octet(16),
        validity_period in arb_c_octet(16),
        registered_delivery in any::<u8>(),
        replace_if_present_flag in any::<u8>(),
        data_coding in any::<u8>(),
        sm_default_msg_id in any::<u8>(),
        (arb_short_message, tlvs) in prop::collection::vec(any::<u8>(), 0..255)
            .prop_flat_map(|raw_short_message| {
                let short_message: bytes::Bytes = bytes::Bytes::from(raw_short_message);
                let sm_length = u8::try_from(short_message.len()).unwrap_or(u8::MAX);
                let filtered = short_message.clone();
                (
                    Just((sm_length, short_message)),
                    arb_tlvs().prop_filter(
                        "no message_payload TLV alongside a non-empty short_message",
                        move |tlvs| {
                            filtered.is_empty() || !tlvs.iter().any(Tlv::is_message_payload)
                        },
                    ),
                )
            }),
    ) {
        let (sm_length, short_message) = arb_short_message;
        let deliver = DeliverSm {
            fields: MessageFields {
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
            },
            tlvs,
        };
        let command = session_command(0x0000_0005_u32, Pdu::DeliverSm(deliver.clone()));
        let body_len: u32 = pdu_body_len(&command.pdu);
        let mut out = BytesMut::new();
        let encoded = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
        let header_len: u32 = command.header.command_length;
        prop_assert!(
            encoded.is_ok(),
            "encode failed: {encoded:?} (body_len {body_len}, header_len {header_len})"
        );
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::DeliverSm(deliver));
    }

    /// Pins the `data_sm` round trip over random field values and TLV
    /// streams (todo 9).
    #[test]
    fn data_sm_round_trips(
        service_type in arb_c_octet(5),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(64),
        dest_addr_ton in any::<u8>(),
        dest_addr_npi in any::<u8>(),
        destination_addr in arb_c_octet(64),
        esm_class in any::<u8>(),
        registered_delivery in any::<u8>(),
        data_coding in any::<u8>(),
        (arb_short_message, tlvs) in prop::collection::vec(any::<u8>(), 0..255)
            .prop_flat_map(|raw_short_message| {
                let short_message: bytes::Bytes = bytes::Bytes::from(raw_short_message);
                let sm_length = u8::try_from(short_message.len()).unwrap_or(u8::MAX);
                let filtered = short_message.clone();
                (
                    Just((sm_length, short_message)),
                    arb_tlvs().prop_filter(
                        "no message_payload TLV alongside a non-empty short_message",
                        move |tlvs| {
                            filtered.is_empty() || !tlvs.iter().any(Tlv::is_message_payload)
                        },
                    ),
                )
            }),
    ) {
        let (sm_length, short_message) = arb_short_message;
        let data_sm = DataSm {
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
                schedule_delivery_time: bytes::Bytes::new(),
                validity_period: bytes::Bytes::new(),
                registered_delivery,
                replace_if_present_flag: 0_u8,
                data_coding,
                sm_default_msg_id: 0_u8,
                sm_length,
                short_message,
            },
            tlvs,
        };
        let command = session_command(0x0000_0103_u32, Pdu::DataSm(data_sm.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::DataSm(data_sm));
    }

    /// Pins the `submit_multi` round trip over random destinations and field
    /// values (todo 9).
    #[test]
    fn submit_multi_round_trips(
        service_type in arb_c_octet(5),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(20),
        destinations in prop::collection::vec(
            (
                prop::sample::select(vec![DestFlag::SmAddress, DestFlag::DistributionList]),
                any::<u8>(),
                any::<u8>(),
                arb_c_octet(20),
            ),
            1..8,
        ),
        esm_class in any::<u8>(),
        protocol_id in any::<u8>(),
        priority_flag in any::<u8>(),
        schedule_delivery_time in arb_c_octet(16),
        validity_period in arb_c_octet(16),
        registered_delivery in any::<u8>(),
        replace_if_present_flag in any::<u8>(),
        data_coding in any::<u8>(),
        sm_default_msg_id in any::<u8>(),
        (arb_short_message, tlvs) in prop::collection::vec(any::<u8>(), 0..255)
            .prop_flat_map(|raw_short_message| {
                let short_message: bytes::Bytes = bytes::Bytes::from(raw_short_message);
                let sm_length = u8::try_from(short_message.len()).unwrap_or(u8::MAX);
                let filtered = short_message.clone();
                (
                    Just((sm_length, short_message)),
                    arb_tlvs().prop_filter(
                        "no message_payload TLV alongside a non-empty short_message",
                        move |tlvs| {
                            filtered.is_empty() || !tlvs.iter().any(Tlv::is_message_payload)
                        },
                    ),
                )
            }),
    ) {
        let (sm_length, short_message) = arb_short_message;
        let number_of_dests = u8::try_from(destinations.len()).unwrap_or(u8::MAX);
        let dest_addresses = destinations
            .into_iter()
            .map(|(dest_flag, dest_addr_ton, dest_addr_npi, address)| {
                // A distribution-list entry carries no TON/NPI on the wire
                // (S5 section 4.2.3.1): the decode side normalises them to 0.
                let (wire_ton, wire_npi) = match dest_flag {
                    DestFlag::SmAddress => (dest_addr_ton, dest_addr_npi),
                    DestFlag::DistributionList => (0_u8, 0_u8),
                };
                DestAddress {
                    dest_flag,
                    dest_addr_ton: wire_ton,
                    dest_addr_npi: wire_npi,
                    address,
                }
            })
            .collect();
        let submit_multi = SubmitMulti {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            number_of_dests,
            destinations: dest_addresses,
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
        };
        let command = session_command(0x0000_0021_u32, Pdu::SubmitMulti(submit_multi.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::SubmitMulti(submit_multi));
    }

    /// Pins the `submit_sm_resp` / `data_sm_resp` round trip over random
    /// `message_id` values and TLV streams (todo 9).
    #[test]
    fn message_response_round_trips(
        message_id in arb_c_octet(64),
        tlvs in arb_tlvs(),
    ) {
        let response = MessageResponse { message_id, tlvs };
        let command = session_command(0x8000_0004_u32, Pdu::SubmitSmResp(response.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::SubmitSmResp(response));
    }

    /// Pins the `submit_multi_resp` round trip over random `unsuccess_sme`
    /// entries (todo 9).
    #[test]
    fn submit_multi_response_round_trips(
        message_id in arb_c_octet(64),
        unsuccess in prop::collection::vec(
            (
                any::<u8>(),
                any::<u8>(),
                arb_c_octet(20),
                prop::sample::select(vec![
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    CommandStatus::Known(KnownStatus::EsmeRmsgQful),
                    CommandStatus::Known(KnownStatus::EsmeRunKnownErr),
                ]),
            ),
            1..4,
        ),
        tlvs in arb_tlvs(),
    ) {
        let no_unsuccess = u8::try_from(unsuccess.len()).unwrap_or(u8::MAX);
        let entries = unsuccess
            .into_iter()
            .map(
                |(dest_addr_ton, dest_addr_npi, destination_addr, error_status_code)| UnsuccessSme {
                    dest_addr_ton,
                    dest_addr_npi,
                    destination_addr,
                    error_status_code,
                },
            )
            .collect();
        let response = SubmitMultiResponse {
            message_id,
            no_unsuccess,
            unsuccess: entries,
            tlvs,
        };
        let command = session_command(0x8000_0021_u32, Pdu::SubmitMultiResp(response.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::SubmitMultiResp(response));
    }

    /// Pins the `deliver_sm_resp` round trip (todo 9).
    #[test]
    fn deliver_sm_response_round_trips(tlvs in arb_tlvs()) {
        let response = DeliverSmResponse { tlvs };
        let command = session_command(0x8000_0005_u32, Pdu::DeliverSmResp(response.clone()));
        let mut out = BytesMut::new();
        prop_assert!(encode_pdu(&command, &mut out, EncodeOptions::tlvs()).is_ok());
        let decoded = decode_pdu(&out, 66_560)?;
        prop_assert_eq!(decoded.pdu, Pdu::DeliverSmResp(response));
    }
}

/// Pins the Diafaan-observed `submit_sm` golden frame (findings F5): it
/// decodes to the observed fields and re-encodes identically (todo 9).
#[test]
fn golden_diafaan_submit_sm() -> Result<(), Box<dyn Error>> {
    let hex: &[u8] = b"000000420000000400000000000000E200010130303030303030303030300001013536393832333337343834000000000000010000000B7465737420636173612035";
    let frame = hex_decode(hex);
    let decoded = decode_pdu(&frame, 66_560)?;
    assert_eq!(decoded.header.sequence_number, 0x00E2_u32);
    let Pdu::SubmitSm(submit) = &decoded.pdu else {
        return Err("the golden frame must decode as submit_sm".into());
    };
    assert!(
        submit.fields.service_type.is_empty(),
        "service_type must be empty"
    );
    assert_eq!(submit.fields.source_addr_ton, 1_u8);
    assert_eq!(submit.fields.source_addr_npi, 1_u8);
    assert_eq!(&*submit.fields.source_addr, b"00000000000");
    assert_eq!(submit.fields.dest_addr_ton, 1_u8);
    assert_eq!(submit.fields.dest_addr_npi, 1_u8);
    assert_eq!(&*submit.fields.destination_addr, b"56982337484");
    assert_eq!(submit.fields.esm_class, 0_u8);
    assert_eq!(submit.fields.registered_delivery, 1_u8);
    assert_eq!(submit.fields.data_coding, 0_u8);
    assert_eq!(submit.fields.sm_length, 11_u8);
    assert_eq!(&*submit.fields.short_message, b"test casa 5");
    assert!(submit.tlvs.is_empty(), "the golden frame carries no TLVs");

    let command = Command {
        header: decoded.header,
        pdu: decoded.pdu.clone(),
    };
    let mut reencoded = BytesMut::new();
    encode_pdu(&command, &mut reencoded, EncodeOptions::tlvs())?;
    assert_eq!(
        reencoded.as_ref(),
        frame.as_ref(),
        "the golden frame must re-encode identically"
    );
    Ok(())
}

/// Pins the `submit_sm_resp` golden frame with the 36-char UUID
/// `message_id` (findings F5): it round-trips (todo 9).
#[test]
fn golden_submit_sm_resp_uuid_round_trips() -> Result<(), Box<dyn Error>> {
    let message_id = b"83dd046d-4125-499b-ae02-346c1f469917";
    assert_eq!(
        message_id.len(),
        36_usize,
        "the Dinstar message_id is a 36-char UUID"
    );
    let response = MessageResponse {
        message_id: bytes::Bytes::from_static(message_id),
        tlvs: Vec::new(),
    };
    let command = session_command(0x8000_0004_u32, Pdu::SubmitSmResp(response.clone()));
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(
        decoded.pdu,
        Pdu::SubmitSmResp(response),
        "the 36-char UUID message_id must round-trip"
    );
    Ok(())
}

/// Pins the `esm_class` bit helpers: `0x04` is the MC delivery receipt
/// message type and `0x40` is the UDHI bit (§R4.11, todo 9).
#[test]
fn esm_class_helpers() -> Result<(), Box<dyn Error>> {
    let receipt = DeliverSm {
        fields: MessageFields {
            service_type: bytes::Bytes::new(),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"56982337484"),
            dest_addr_ton: 1_u8,
            dest_addr_npi: 1_u8,
            destination_addr: bytes::Bytes::from_static(b"00000000000"),
            esm_class: 0x44_u8,
            protocol_id: 0_u8,
            priority_flag: 0_u8,
            schedule_delivery_time: bytes::Bytes::new(),
            validity_period: bytes::Bytes::new(),
            registered_delivery: 1_u8,
            replace_if_present_flag: 0_u8,
            data_coding: 0_u8,
            sm_default_msg_id: 0_u8,
            sm_length: 0_u8,
            short_message: bytes::Bytes::new(),
        },
        tlvs: Vec::new(),
    };
    let command = session_command(0x0000_0005_u32, Pdu::DeliverSm(receipt));
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560)?;
    let Pdu::DeliverSm(deliver) = &decoded.pdu else {
        return Err("the frame must decode as deliver_sm".into());
    };
    assert_eq!(
        esm_message_type(deliver.fields.esm_class),
        0x04_u8,
        "esm_class 0x04 must report message type 0x04"
    );
    assert!(
        esm_class_udhi(deliver.fields.esm_class),
        "esm_class 0x44 must report the UDHI bit"
    );
    assert!(
        !esm_class_udhi(0x04_u8),
        "esm_class 0x04 must not report the UDHI bit"
    );
    Ok(())
}

/// Pins the §R4.6 payload-conflict checks on the encode side.
///
/// `sm_length` 0 with an empty `short_message` and no payload encodes and
/// decodes fine; a non-empty `short_message` plus a `message_payload` TLV
/// is a `PayloadConflict` (todo 9).
#[test]
fn payload_conflict_on_encode() -> Result<(), Box<dyn Error>> {
    let submit = SubmitSm {
        fields: MessageFields {
            service_type: bytes::Bytes::new(),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"00000000000"),
            dest_addr_ton: 1_u8,
            dest_addr_npi: 1_u8,
            destination_addr: bytes::Bytes::from_static(b"56982337484"),
            esm_class: 0_u8,
            protocol_id: 0_u8,
            priority_flag: 0_u8,
            schedule_delivery_time: bytes::Bytes::new(),
            validity_period: bytes::Bytes::new(),
            registered_delivery: 1_u8,
            replace_if_present_flag: 0_u8,
            data_coding: 0_u8,
            sm_default_msg_id: 0_u8,
            sm_length: 0_u8,
            short_message: bytes::Bytes::new(),
        },
        specific: SubmitSmSpecific {
            protocol_id: 0_u8,
            priority_flag: 0_u8,
            schedule_delivery_time: bytes::Bytes::new(),
            validity_period: bytes::Bytes::new(),
            replace_if_present_flag: 0_u8,
            sm_default_msg_id: 0_u8,
        },
        tlvs: Vec::new(),
    };
    let command = session_command(0x0000_0004_u32, Pdu::SubmitSm(submit));
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560);
    assert!(
        decoded.is_ok(),
        "sm_length 0 with no payload must decode: {decoded:?}"
    );

    let payload = Tlv {
        tag: TlvTag::Known(KnownTag::MessagePayload),
        value: bytes::Bytes::from_static(b"long user data"),
    };
    let conflicting_fields = MessageFields {
        service_type: bytes::Bytes::new(),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"00000000000"),
        dest_addr_ton: 1_u8,
        dest_addr_npi: 1_u8,
        destination_addr: bytes::Bytes::from_static(b"56982337484"),
        esm_class: 0_u8,
        protocol_id: 0_u8,
        priority_flag: 0_u8,
        schedule_delivery_time: bytes::Bytes::new(),
        validity_period: bytes::Bytes::new(),
        registered_delivery: 1_u8,
        replace_if_present_flag: 0_u8,
        data_coding: 0_u8,
        sm_default_msg_id: 0_u8,
        sm_length: 1_u8,
        short_message: bytes::Bytes::from_static(b"x"),
    };
    let conflicting = SubmitSm {
        fields: conflicting_fields,
        specific: SubmitSmSpecific {
            protocol_id: 0_u8,
            priority_flag: 0_u8,
            schedule_delivery_time: bytes::Bytes::new(),
            validity_period: bytes::Bytes::new(),
            replace_if_present_flag: 0_u8,
            sm_default_msg_id: 0_u8,
        },
        tlvs: vec![payload],
    };
    let conflict_command = session_command(0x0000_0004_u32, Pdu::SubmitSm(conflicting));
    let mut conflict_out = BytesMut::new();
    let encoded = encode_pdu(&conflict_command, &mut conflict_out, EncodeOptions::tlvs());
    assert_eq!(
        encoded,
        Err(EncodeError::PayloadConflict),
        "a non-empty short_message plus a payload TLV must conflict on encode"
    );
    Ok(())
}

/// Pins the §R4.6 payload-conflict check on the decode side: a hand-built
/// frame with a non-empty `short_message` plus a `message_payload` TLV is a
/// `DecodeError::PayloadConflict` (todo 9).
#[test]
fn payload_conflict_on_decode() {
    // The same frame, hand-built: the decode side rejects it too.
    let mut body = BytesMut::new();
    let mut writer = Writer::new(&mut body);
    writer.c_octet_string(b"");
    writer.u8(1_u8);
    writer.u8(1_u8);
    writer.c_octet_string(b"00000000000");
    writer.u8(1_u8);
    writer.u8(1_u8);
    writer.c_octet_string(b"56982337484");
    writer.u8(0_u8);
    writer.u8(0_u8);
    writer.u8(0_u8);
    writer.c_octet_string(b"");
    writer.c_octet_string(b"");
    writer.u8(1_u8);
    writer.u8(0_u8);
    writer.u8(0_u8);
    writer.u8(0_u8);
    writer.u8(1_u8);
    writer.raw(b"x");
    writer.u16(0x0424_u16);
    writer.u32(14_u32);
    writer.raw(b"long user data");
    let mut conflict_frame = BytesMut::new();
    let mut frame_writer = Writer::new(&mut conflict_frame);
    let body_len: u32 = u32::try_from(body.len()).unwrap_or(u32::MAX);
    frame_writer.u32(16_u32.saturating_add(body_len));
    frame_writer.u32(0x0000_0004_u32);
    frame_writer.u32(0_u32);
    frame_writer.u32(1_u32);
    frame_writer.raw(&body);
    let decoded_conflict = decode_pdu(&conflict_frame, 66_560);
    assert_eq!(
        decoded_conflict.err(),
        Some(DecodeError::PayloadConflict),
        "a non-empty short_message plus a payload TLV must conflict on decode"
    );
}

/// Decodes a hex string into its bytes.
fn hex_decode(hex: &[u8]) -> bytes::Bytes {
    let mut out = Vec::with_capacity(hex.len().saturating_div(2_usize));
    let mut rest = hex;
    while let Some((head, tail)) = rest.split_first_chunk::<2>() {
        let high = hex_digit(head[0]);
        let low = hex_digit(head[1]);
        out.push(u8::try_from(high.saturating_mul(16_u32).saturating_add(low)).unwrap_or(0_u8));
        rest = tail;
    }
    bytes::Bytes::from(out)
}

/// Maps one ASCII hex digit onto its value; an invalid digit is 0.
fn hex_digit(byte: u8) -> u32 {
    match byte {
        b'0'..=b'9' => u32::from(byte.saturating_sub(b'0')),
        b'a'..=b'f' => u32::from(byte.saturating_sub(b'a')).saturating_add(10_u32),
        b'A'..=b'F' => u32::from(byte.saturating_sub(b'A')).saturating_add(10_u32),
        _ => 0_u32,
    }
}
