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
        AlertNotification, BindRequest, BindResponse, BroadcastSm, BroadcastSmResponse,
        CancelBroadcastSm, CancelBroadcastSmResponse, CancelSm, CancelSmResponse, Command, DataSm,
        DeliverSm, DeliverSmResponse, DestAddress, DestFlag, EncodeOptions, MessageFields,
        MessageResponse, Outbind, Pdu, QueryBroadcastSm, QueryBroadcastSmResponse, QuerySm,
        QuerySmResponse, ReplaceSm, ReplaceSmResponse, SubmitMulti, SubmitMultiResponse, SubmitSm,
        SubmitSmSpecific, UnsuccessSme, decode_pdu, encode_pdu, encode_pdu_with_length,
        encode_tlvs_checked, esm_class_udhi, esm_message_type,
    },
    primitives::{Reader, Writer},
    sequence::SequenceNumber,
    status::{CommandStatus, KnownStatus},
    tlv::{KnownTag, Tlv, TlvTag, decode_tlvs, encode_tlv, tlv_to_bytes},
};

mod limits;
mod round_trips;
mod samples;
mod tables;

/// Pins `Pdu::deliver`: it returns the exact `deliver_sm` body of a
/// `DeliverSm` PDU and `None` for every other PDU.
#[test]
fn deliver_accessor_returns_the_exact_body() {
    let deliver = sample_deliver_sm();
    let pdu = Pdu::DeliverSm(deliver.clone());
    assert_eq!(pdu.deliver(), Some(&deliver));
    assert_eq!(Pdu::EnquireLink.deliver(), None);
}

/// Pins `Pdu::data_sm`: it returns the exact `data_sm` body of a `DataSm`
/// PDU and `None` for every other PDU.
#[test]
fn data_sm_accessor_returns_the_exact_body() {
    let data_sm = DataSm {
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
        tlvs: Vec::new(),
    };
    let pdu = Pdu::DataSm(data_sm.clone());
    assert_eq!(pdu.data_sm(), Some(&data_sm));
    assert_eq!(Pdu::EnquireLink.data_sm(), None);
}

/// The session-family PDU samples with their exact wire `command_id`
/// (S5 section 3.2.1.2): request ids verbatim, response ids with bit 31
/// set, and the verbatim id of `Pdu::Unknown`.
fn command_id_raw_session_cases() -> Vec<(Pdu, u32)> {
    vec![
        (Pdu::GenericNack, 0x8000_0000_u32),
        (
            sample_bind_pdu_for(KnownCommand::BindTransmitter),
            0x0000_0002_u32,
        ),
        (
            sample_bind_pdu_for(KnownCommand::BindReceiver),
            0x0000_0001_u32,
        ),
        (
            sample_bind_pdu_for(KnownCommand::BindTransceiver),
            0x0000_0009_u32,
        ),
        (
            Pdu::BindTransmitterResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            }),
            0x8000_0002_u32,
        ),
        (
            Pdu::BindReceiverResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            }),
            0x8000_0001_u32,
        ),
        (
            Pdu::BindTransceiverResp(BindResponse {
                system_id: bytes::Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            }),
            0x8000_0009_u32,
        ),
        (
            Pdu::Outbind(Outbind {
                system_id: bytes::Bytes::from_static(b"mc"),
                password: bytes::Bytes::from_static(b"pw"),
            }),
            0x0000_000B_u32,
        ),
        (Pdu::Unbind, 0x0000_0006_u32),
        (Pdu::UnbindResp, 0x8000_0006_u32),
        (Pdu::EnquireLink, 0x0000_0015_u32),
        (Pdu::EnquireLinkResp, 0x8000_0015_u32),
        (
            Pdu::AlertNotification(AlertNotification {
                source_addr_ton: 1_u8,
                source_addr_npi: 1_u8,
                source_addr: bytes::Bytes::from_static(b"+1234567890"),
                esme_addr_ton: 1_u8,
                esme_addr_npi: 1_u8,
                esme_addr: bytes::Bytes::from_static(b"+0987654321"),
                tlvs: Vec::new(),
            }),
            0x0000_0102_u32,
        ),
        (
            Pdu::Unknown {
                command_id: 0xDEAD_BEEF_u32,
                body: bytes::Bytes::new(),
            },
            0xDEAD_BEEF_u32,
        ),
    ]
}

/// The message-family PDU samples with their exact wire `command_id`
/// (S5 section 3.2.1.2): request ids verbatim, response ids with bit 31
/// set.
fn command_id_raw_message_cases() -> Vec<(Pdu, u32)> {
    vec![
        (sample_pdu_for(KnownCommand::SubmitSm), 0x0000_0004_u32),
        (
            sample_response_pdu_for(KnownCommand::SubmitSm),
            0x8000_0004_u32,
        ),
        (sample_pdu_for(KnownCommand::SubmitMulti), 0x0000_0021_u32),
        (
            sample_response_pdu_for(KnownCommand::SubmitMulti),
            0x8000_0021_u32,
        ),
        (Pdu::DeliverSm(sample_deliver_sm()), 0x0000_0005_u32),
        (
            sample_response_pdu_for(KnownCommand::DeliverSm),
            0x8000_0005_u32,
        ),
        (sample_pdu_for(KnownCommand::DataSm), 0x0000_0103_u32),
        (
            sample_response_pdu_for(KnownCommand::DataSm),
            0x8000_0103_u32,
        ),
        (Pdu::QuerySm(sample_query_sm()), 0x0000_0003_u32),
        (
            sample_response_pdu_for(KnownCommand::QuerySm),
            0x8000_0003_u32,
        ),
        (Pdu::CancelSm(sample_cancel_sm()), 0x0000_0008_u32),
        (Pdu::CancelSmResp(CancelSmResponse), 0x8000_0008_u32),
        (Pdu::ReplaceSm(sample_replace_sm()), 0x0000_0007_u32),
        (Pdu::ReplaceSmResp(ReplaceSmResponse), 0x8000_0007_u32),
        (
            sample_broadcast_pdu_for(KnownCommand::BroadcastSm),
            0x0000_0111_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::BroadcastSm),
            0x8000_0111_u32,
        ),
        (
            sample_broadcast_pdu_for(KnownCommand::QueryBroadcastSm),
            0x0000_0112_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::QueryBroadcastSm),
            0x8000_0112_u32,
        ),
        (
            sample_broadcast_pdu_for(KnownCommand::CancelBroadcastSm),
            0x0000_0113_u32,
        ),
        (
            Pdu::CancelBroadcastSmResp(CancelBroadcastSmResponse),
            0x8000_0113_u32,
        ),
    ]
}

/// The debug output of a message, a bind and a TLV shows no number, no text
/// and no password; bytes would be printed as `b"..."`.
#[test]
fn debug_output_hides_private_fields() {
    let mut fields = sample_deliver_sm().fields;
    fields.source_addr = bytes::Bytes::from_static(b"79991234512");
    fields.destination_addr = bytes::Bytes::from_static(b"79991234513");
    fields.short_message = bytes::Bytes::from_static(b"secret text");
    let message = format!("{fields:?}");
    assert!(
        message.starts_with("MessageFields { service_type: "),
        "{message}"
    );
    assert!(message.ends_with(", .. }"), "{message}");
    for private in [
        "7999",
        "secret",
        "source_addr:",
        "destination_addr:",
        "short_message:",
    ] {
        assert!(!message.contains(private), "{private} in {message}");
    }
    let bind = BindRequest::new(
        bytes::Bytes::from_static(b"user"),
        bytes::Bytes::from_static(b"hunter22"),
        bytes::Bytes::new(),
        0x34,
        0,
        0,
        bytes::Bytes::new(),
    );
    let shown = format!("{bind:?}");
    assert!(shown.contains("system_id: b\"user\""), "{shown}");
    assert!(!shown.contains("hunter22"), "{shown}");
    let tlv = Tlv::new(
        TlvTag::Other(0x0424),
        bytes::Bytes::from_static(b"secret text"),
    );
    assert_eq!(format!("{tlv:?}"), "Tlv { tag: Other(1060), .. }");
    let pdu = Pdu::Unknown {
        command_id: 0x0001_0203,
        body: bytes::Bytes::from_static(b"secret text"),
    };
    assert_eq!(format!("{pdu:?}"), "Pdu(0x00010203)");
}

/// Pins `Pdu::command_id_raw` against the exact wire id of every PDU
/// variant: request ids verbatim, response ids with bit 31 set, and the
/// verbatim id of `Pdu::Unknown` (S5 section 3.2.1.2).
#[test]
fn command_id_raw_returns_the_exact_wire_id() {
    let cases = command_id_raw_session_cases()
        .into_iter()
        .chain(command_id_raw_message_cases());
    for (pdu, expected) in cases {
        assert_eq!(
            pdu.command_id_raw(),
            expected,
            "command_id_raw of {pdu:?} must be 0x{expected:08X}"
        );
    }
}

/// Pins the exact wire `command_id` of the eight response variants whose
/// `| 0x8000_0000` bit was mutated.
///
/// The variants are `SubmitMultiResp`, `DeliverSmResp`, `DataSmResp`,
/// `QuerySmResp`, `CancelSmResp`, `ReplaceSmResp`, `BroadcastSmResp` and
/// `QueryBroadcastSmResp`. Replacing `|` with `&` clears bit 31, so
/// every assertion below fails with that change. Replacing `|` with `^`
/// is invisible for all eight: every base command id has bit 31 clear
/// (pinned by `mutated_response_base_ids_have_bit_31_clear`), so
/// `^ 0x8000_0000` equals `| 0x8000_0000` for them.
#[test]
fn command_id_raw_response_bit_31_is_set_for_every_mutated_response() {
    let cases = [
        (
            sample_response_pdu_for(KnownCommand::SubmitMulti),
            0x8000_0021_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::DeliverSm),
            0x8000_0005_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::DataSm),
            0x8000_0103_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::QuerySm),
            0x8000_0003_u32,
        ),
        (Pdu::CancelSmResp(CancelSmResponse), 0x8000_0008_u32),
        (Pdu::ReplaceSmResp(ReplaceSmResponse), 0x8000_0007_u32),
        (
            sample_response_pdu_for(KnownCommand::BroadcastSm),
            0x8000_0111_u32,
        ),
        (
            sample_response_pdu_for(KnownCommand::QueryBroadcastSm),
            0x8000_0112_u32,
        ),
    ];
    for (pdu, expected) in cases {
        assert_eq!(
            pdu.command_id_raw(),
            expected,
            "command_id_raw of {pdu:?} must be 0x{expected:08X}"
        );
    }
}

/// Pins that the base command ids of the eight mutated response
/// variants all have bit 31 clear.
///
/// With bit 31 clear, `base ^ 0x8000_0000` equals `base | 0x8000_0000`,
/// so a `|` -> `^` mutation is invisible to
/// `command_id_raw_response_bit_31_is_set_for_every_mutated_response`.
#[test]
fn mutated_response_base_ids_have_bit_31_clear() {
    let cases = [
        (KnownCommand::SubmitMulti, 0x0000_0021_u32),
        (KnownCommand::DeliverSm, 0x0000_0005_u32),
        (KnownCommand::DataSm, 0x0000_0103_u32),
        (KnownCommand::QuerySm, 0x0000_0003_u32),
        (KnownCommand::CancelSm, 0x0000_0008_u32),
        (KnownCommand::ReplaceSm, 0x0000_0007_u32),
        (KnownCommand::BroadcastSm, 0x0000_0111_u32),
        (KnownCommand::QueryBroadcastSm, 0x0000_0112_u32),
    ];
    for (command, expected) in cases {
        let base = command.raw();
        assert_eq!(base, expected, "{command:?} raw id");
        assert_eq!(
            base & 0x8000_0000,
            0,
            "{command:?} raw id must have bit 31 clear"
        );
    }
}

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

    // A frame padded past its own `command_length` (§R4.5: the frame must
    // carry exactly `command_length` octets) is rejected too.
    let padded = decode_pdu(
        &[
            0x00, 0x00, 0x00, 0x10, 0x80, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00,
        ],
        66_560,
    );
    assert_eq!(
        padded,
        Err(DecodeError::InvalidCommandLength(16_u32, 66_560)),
        "a frame longer than its own command_length must be rejected"
    );
}

/// Pins that `max_pdu_len` itself is an allowed `command_length` (§R4.5):
/// a 16-octet frame passes with the limit 16 and fails with the limit 15.
#[test]
fn command_length_equal_to_the_limit_is_accepted() -> Result<(), Box<dyn Error>> {
    let frame: [u8; 16] = [
        0x00, 0x00, 0x00, 0x10, 0x80, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    let decoded = decode_pdu(&frame, 16)?;
    assert_eq!(decoded.pdu, Pdu::EnquireLinkResp, "the limit is inclusive");
    assert_eq!(
        decode_pdu(&frame, 15),
        Err(DecodeError::InvalidCommandLength(16_u32, 15)),
        "one octet above the limit must be rejected"
    );
    Ok(())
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
    // One valid TLV (sc_interface_version 0x34, 5 octets) followed by a
    // TLV (0x0424) that declares 2 octets and has only 1.
    let body: [u8; 10] = [0x02, 0x10, 0x00, 0x01, 0x34, 0x04, 0x24, 0x00, 0x02, 0x41];
    let mut reader = Reader::new(&body);
    let tlvs = decode_tlvs(&mut reader);
    assert_eq!(
        tlvs,
        Err(DecodeError::InvalidTlvLength {
            length: 2_u32,
            offset: 5_usize,
            have: 1_usize,
            detail: "length exceeds the remaining body",
        }),
        "a TLV length field exceeding the body must error"
    );

    // The same stream truncated to the first complete TLV decodes cleanly.
    let mut reader_trunc = Reader::new(&body[..5]);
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

/// Pins that `encode_pdu` reports the exact mismatch of a frame whose
/// header length and body length differ: `need` is the octet count the
/// header declares, `have` the octet count the frame carries.
#[test]
fn frame_length_mismatch_reports_declared_and_actual() {
    let header = Header::new(
        20,
        CommandId::Known(KnownCommand::EnquireLink),
        CommandStatus::Known(KnownStatus::EsmeRok),
        7,
    );
    let command = Command::new(header, Pdu::EnquireLink);
    let mut out = BytesMut::new();
    let result = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
    assert_eq!(
        result,
        Err(EncodeError::FrameTooLarge { need: 20, have: 16 })
    );
    assert_eq!(out.len(), 16, "the frame carries header only");
}

/// Pins that `encode_pdu` reports the exact mismatch when the header
/// declares fewer octets than the frame has: `need` is the declared count,
/// `have` the actual count.
#[test]
fn frame_length_mismatch_reports_declared_and_actual_the_other_way() -> Result<(), Box<dyn Error>> {
    let original = decode_pdu(&frame(0x0000_0099, 0, 7, b"raw-body"), 66_560)?;
    let header = Header::new(
        19,
        original.header.command_id,
        original.header.command_status,
        original.header.sequence_number,
    );
    let command = Command::new(header, original.pdu);
    let mut out = BytesMut::new();
    let result = encode_pdu(&command, &mut out, EncodeOptions::tlvs());
    assert_eq!(
        result,
        Err(EncodeError::FrameTooLarge { need: 19, have: 24 })
    );
    assert_eq!(out.len(), 24, "the frame carries header and body");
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

/// Pins that a `data_sm` with a `short_message` is an error: the layout has no
/// place for it, and the text must not vanish (S5 section 4.2.2.1).
#[test]
fn data_sm_refuses_a_short_message() {
    let mut pdu = sample_pdu_for(KnownCommand::DataSm);
    if let Pdu::DataSm(data_sm) = &mut pdu {
        data_sm.fields.short_message = bytes::Bytes::from_static(b"ABC");
        data_sm.fields.sm_length = 3_u8;
    }
    let command = session_command(0x0000_0103_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "short_message",
            have: 3_usize,
            max: 0_usize,
        })
    );
}

/// Pins that a `data_sm` with a non-zero `sm_length` is an error: the layout
/// has no place for it, and the value must not vanish (S5 section 4.2.2.1).
#[test]
fn data_sm_refuses_a_nonzero_sm_length() {
    let mut pdu = sample_pdu_for(KnownCommand::DataSm);
    if let Pdu::DataSm(data_sm) = &mut pdu {
        data_sm.fields.sm_length = 3_u8;
    }
    let command = session_command(0x0000_0103_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "sm_length",
            have: 3_usize,
            max: 0_usize,
        })
    );
}
/// Pins the wire form of a TLV: tag 2 octets, length 2 octets, value.
///
/// The octets are written by hand from the field tables of the standard (SMPP
/// v3.4 section 3.2.4.1, S5 section 4.8), not by the encoder.
#[test]
fn tlv_tag_and_length_have_two_octets_each() {
    let wire: [u8; 9] = [0x00, 0x05, 0x00, 0x01, 0x04, 0x14, 0x01, 0x00, 0x00];
    let tlvs = vec![
        Tlv {
            tag: TlvTag::Known(KnownTag::DestAddrSubunit),
            value: bytes::Bytes::from_static(&[0x04_u8]),
        },
        Tlv {
            tag: TlvTag::from_raw(0x1401_u16),
            value: bytes::Bytes::new(),
        },
    ];
    let mut reader = Reader::new(&wire);
    assert_eq!(decode_tlvs(&mut reader), Ok(tlvs.clone()));
    let encoded: Vec<u8> = tlvs.iter().flat_map(tlv_to_bytes).collect();
    assert_eq!(encoded, wire);
}

/// Pins the largest TLV value: 65535 octets fit the length field, one more is
/// an error and is never cut.
#[test]
fn tlv_value_is_limited_by_its_length_field() {
    let tlv = |length: usize| Tlv {
        tag: TlvTag::Known(KnownTag::MessagePayload),
        value: bytes::Bytes::from(vec![0x41_u8; length]),
    };
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    assert_eq!(encode_tlv(&mut writer, &tlv(0xFFFF_usize)), Ok(()));
    assert_eq!(out.len(), 0x1_0003_usize);
    assert_eq!(out.get(..4), Some(&[0x04_u8, 0x24, 0xFF, 0xFF][..]));

    let mut rest = BytesMut::new();
    let mut rest_writer = Writer::new(&mut rest);
    assert_eq!(
        encode_tlv(&mut rest_writer, &tlv(0x1_0000_usize)),
        Err(EncodeError::TlvValueTooLarge(0x1_0000_u32))
    );
    assert!(rest.is_empty(), "nothing is written");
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
            0x00, 0x00, 0x00, 0x1A, 0x80, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x64, 0x73, 0x67, 0x77, 0x00, 0x02, 0x10, 0x00, 0x01, 0x34,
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

/// Pins the `tlvs_allowed` threshold of `bind_resp` (§R4.1, S5 section
/// 2.11.2): the `sc_interface_version` TLV enables TLVs only at or above
/// `0x34`, and a `0x33` peer does not.
#[test]
fn tlvs_allowed_needs_sc_interface_version_at_or_above_0x34() {
    let below = BindResponse::new(
        bytes::Bytes::from_static(b"mc"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ScInterfaceVersion),
            bytes::Bytes::from_static(&[0x33_u8]),
        )],
    );
    assert!(
        !below.tlvs_allowed(),
        "sc_interface_version 0x33 is below the 0x34 threshold"
    );

    let at_threshold = BindResponse::new(
        bytes::Bytes::from_static(b"mc"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ScInterfaceVersion),
            bytes::Bytes::from_static(&[0x34_u8]),
        )],
    );
    assert!(
        at_threshold.tlvs_allowed(),
        "sc_interface_version 0x34 is at the threshold"
    );

    let above = BindResponse::new(
        bytes::Bytes::from_static(b"mc"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ScInterfaceVersion),
            bytes::Bytes::from_static(&[0x50_u8]),
        )],
    );
    assert!(
        above.tlvs_allowed(),
        "sc_interface_version 0x50 is above the threshold"
    );

    let other_tag = BindResponse::new(
        bytes::Bytes::from_static(b"mc"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::MessagePayload),
            bytes::Bytes::from_static(&[0x50_u8]),
        )],
    );
    assert!(
        !other_tag.tlvs_allowed(),
        "a message_payload TLV is not sc_interface_version"
    );
}

/// Pins that a refusal is read whatever its body holds (S5 section 3.2.1.3):
/// no body, a single NUL, a whole body, or octets that make no sense.
///
/// An error here would close the connection and hide the status.
#[test]
fn a_refusal_is_read_with_every_body() -> Result<(), Box<dyn Error>> {
    let bodies: [&[u8]; 4] = [b"", b"\x00", b"mc\x00\x02\x10\x00\x01\x34", b"\xFF"];
    for command_id in [
        0x8000_0001_u32,
        0x8000_0002_u32,
        0x8000_0003_u32,
        0x8000_0004_u32,
        0x8000_0005_u32,
        0x8000_0009_u32,
        0x8000_0021_u32,
        0x8000_0103_u32,
        0x8000_0111_u32,
        0x8000_0112_u32,
    ] {
        for body in bodies {
            let decoded = decode_pdu(&frame(command_id, 0x58_u32, 7_u32, body), 66_560)?;
            assert_eq!(decoded.pdu.command_id_raw(), command_id);
            assert_eq!(
                decoded.header.command_status,
                CommandStatus::Known(KnownStatus::EsmeRthrottled)
            );
            assert_eq!(decoded.header.sequence_number, 7_u32);
        }
    }
    Ok(())
}

/// Pins that a refusal decodes to the exact typed body, never to
/// `Pdu::Unknown`: every refusal body field is empty and the TLVs are read
/// as TLVs (S5 section 3.2.1.3).
#[test]
fn a_refusal_decodes_to_the_exact_typed_body() -> Result<(), Box<dyn Error>> {
    let bodies: [&[u8]; 4] = [b"", b"\x00", b"mc\x00\x02\x10\x00\x01\x34", b"\xFF"];
    for body in bodies {
        let transmitter = decode_pdu(&frame(0x8000_0002_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            transmitter.pdu,
            Pdu::BindTransmitterResp(BindResponse::new(bytes::Bytes::new(), vec![]))
        );
        let receiver = decode_pdu(&frame(0x8000_0001_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            receiver.pdu,
            Pdu::BindReceiverResp(BindResponse::new(bytes::Bytes::new(), vec![]))
        );
        let query = decode_pdu(&frame(0x8000_0003_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            query.pdu,
            Pdu::QuerySmResp(QuerySmResponse::new(
                bytes::Bytes::new(),
                bytes::Bytes::new(),
                0_u8,
                0_u8,
            ))
        );
        let submit = decode_pdu(&frame(0x8000_0004_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            submit.pdu,
            Pdu::SubmitSmResp(MessageResponse::new(bytes::Bytes::new(), vec![]))
        );
        let deliver = decode_pdu(&frame(0x8000_0005_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            deliver.pdu,
            Pdu::DeliverSmResp(DeliverSmResponse::new(vec![]))
        );
        let transceiver = decode_pdu(&frame(0x8000_0009_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            transceiver.pdu,
            Pdu::BindTransceiverResp(BindResponse::new(bytes::Bytes::new(), vec![]))
        );
        let broadcast = decode_pdu(&frame(0x8000_0111_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            broadcast.pdu,
            Pdu::BroadcastSmResp(BroadcastSmResponse::new(bytes::Bytes::new(), vec![]))
        );
        let query_broadcast = decode_pdu(&frame(0x8000_0112_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            query_broadcast.pdu,
            Pdu::QueryBroadcastSmResp(QueryBroadcastSmResponse::new(bytes::Bytes::new(), vec![]))
        );
        let submit_multi = decode_pdu(&frame(0x8000_0021_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            submit_multi.pdu,
            Pdu::SubmitMultiResp(SubmitMultiResponse::new(
                bytes::Bytes::new(),
                0_u8,
                Vec::new(),
                vec![],
            ))
        );
        let data_sm = decode_pdu(&frame(0x8000_0103_u32, 0x58_u32, 7_u32, body), 66_560)?;
        assert_eq!(
            data_sm.pdu,
            Pdu::DataSmResp(MessageResponse::new(bytes::Bytes::new(), vec![]))
        );
    }
    Ok(())
}

/// Pins that an accepted request still needs its whole body.
#[test]
fn an_acceptance_without_its_body_is_an_error() {
    for (command_id, field, max) in [
        (0x8000_0004_u32, "message_id", 65_usize),
        (0x8000_0005_u32, "message_id", 65_usize),
        (0x8000_0009_u32, "system_id", 16_usize),
    ] {
        assert_eq!(
            decode_pdu(&frame(command_id, 0_u32, 7_u32, b""), 66_560),
            Err(DecodeError::COctetOverflow { field, max })
        );
    }
}

/// Pins the exact octets that confirm an inbound SMS (S5 section 4.3.1.2):
/// the unused `message_id` is one NUL. A refusal has no body.
#[test]
fn deliver_sm_resp_has_the_unused_message_id() -> Result<(), Box<dyn Error>> {
    for (status, wire) in [
        (
            KnownStatus::EsmeRok,
            b"\x00\x00\x00\x11\x80\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x13\x00".as_slice(),
        ),
        (
            KnownStatus::EsmeRxTAppn,
            b"\x00\x00\x00\x10\x80\x00\x00\x05\x00\x00\x00\x64\x00\x00\x00\x13".as_slice(),
        ),
    ] {
        let header = Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(status),
            0x13_u32,
        );
        let answer = Command::new(
            header,
            Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
        );
        let mut out = BytesMut::new();
        encode_pdu_with_length(&answer, &mut out, EncodeOptions::tlvs())?;
        assert_eq!(out.as_ref(), wire);
        assert_eq!(decode_pdu(&out, 66_560)?.pdu, answer.pdu);
    }
    Ok(())
}

/// Pins that `pdu_body_len` declares the `message_id` NUL only for
/// `ESME_ROK`: a refusal `deliver_sm_resp` with empty TLVs has a 0-octet
/// body, so `encode_pdu` accepts the 16-octet header (S5 section 3.2.1.3).
#[test]
fn a_refusal_deliver_sm_resp_declares_no_message_id() -> Result<(), Box<dyn Error>> {
    let pdu = Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new()));
    let refusal = CommandStatus::Known(KnownStatus::EsmeRxTAppn);
    assert_eq!(pdu_body_len(&pdu, refusal), 0_u32);
    assert_eq!(
        pdu_body_len(&pdu, CommandStatus::Known(KnownStatus::EsmeRok)),
        1_u32
    );
    let command = Command {
        header: Header::new(
            16_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            refusal,
            0x13_u32,
        ),
        pdu,
    };
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    assert_eq!(out.len(), 16);
    Ok(())
}

/// Pins that the unused `message_id` value is ignored (S5 section
/// 4.3.1.2): a peer that sends a non-empty `message_id` decodes to the
/// same typed body as the NULL one.
#[test]
fn a_nonempty_message_id_is_ignored() -> Result<(), Box<dyn Error>> {
    let nul = decode_pdu(&frame(0x8000_0005_u32, 0_u32, 7_u32, b"\x00"), 66_560)?;
    let with_value = decode_pdu(&frame(0x8000_0005_u32, 0_u32, 7_u32, b"A\x00"), 66_560)?;
    assert_eq!(nul.pdu, with_value.pdu);
    assert_eq!(
        with_value.pdu,
        Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new()))
    );
    Ok(())
}

/// Pins that the TLVs of a refusal without other fields are read.
#[test]
fn the_tlvs_of_a_refusal_are_read() -> Result<(), Box<dyn Error>> {
    let body = b"\x04\x28\x00\x01\x63";
    let decoded = decode_pdu(&frame(0x8000_0004_u32, 0x58_u32, 7_u32, body), 66_560)?;
    let expected = MessageResponse::new(
        bytes::Bytes::new(),
        vec![Tlv::new(
            TlvTag::from_raw(0x0428_u16),
            bytes::Bytes::from_static(b"\x63"),
        )],
    );
    assert_eq!(decoded.pdu, Pdu::SubmitSmResp(expected));
    Ok(())
}

/// Pins the 9-octet password boundary: 8 characters fit, 9 characters are
/// `EncodeError::FieldTooLong { field: "password", max: 9 }` (§R4.6).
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
            max: 9_usize,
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
            command_length: 26_u32,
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
        26_usize,
        "the frame carries the header, the system id and the 5-octet TLV"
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

/// Pins the C-Octet field boundary of the encoder.
///
/// A value of exactly `max - 1` octets (the maximum that fits with its
/// NUL) encodes, and `max` octets is
/// `EncodeError::FieldTooLong { field, have, max }` (§R4.6, S5 section
/// 4.7.30).
#[test]
fn c_octet_field_boundary_is_max_minus_one() -> Result<(), Box<dyn Error>> {
    // max - 1 = 15 octets: fits inside the 16-octet window with its NUL.
    let request = BindRequest::new(
        bytes::Bytes::from_static(b"abcdefghijklmno"),
        bytes::Bytes::from_static(b"secret"),
        bytes::Bytes::from_static(b""),
        0x34_u8,
        0_u8,
        0_u8,
        bytes::Bytes::new(),
    );
    let command = session_command(0x0000_0009_u32, Pdu::BindTransceiver(request.clone()));
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(
        decoded.pdu,
        Pdu::BindTransceiver(request),
        "the 15-octet system_id must round-trip"
    );

    // max = 16 octets: no room for the NUL, so the field is too long.
    let request_over = BindRequest::new(
        bytes::Bytes::from_static(b"abcdefghijklmnop"),
        bytes::Bytes::from_static(b"secret"),
        bytes::Bytes::from_static(b""),
        0x34_u8,
        0_u8,
        0_u8,
        bytes::Bytes::new(),
    );
    let command_over = session_command(0x0000_0009_u32, Pdu::BindTransceiver(request_over));
    let mut out_over = BytesMut::new();
    assert_eq!(
        encode_pdu(&command_over, &mut out_over, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "system_id",
            have: 16_usize,
            max: 16_usize,
        }),
        "a 16-octet system_id leaves no room for the NUL"
    );
    Ok(())
}

/// Pins the `short_message` boundary of `MessageFields::encode`: 254 and 255
/// octets encode and round-trip, 256 is
/// `FieldTooLong { field, have, max }` (§R4.6, S5 section 4.7.26).
#[test]
fn submit_sm_short_message_boundary_is_255() -> Result<(), Box<dyn Error>> {
    for length in [254_usize, 255_usize] {
        let short_message: bytes::Bytes = bytes::Bytes::from(vec![0x41_u8; length]);
        let mut pdu = sample_pdu_for(KnownCommand::SubmitSm);
        if let Pdu::SubmitSm(submit) = &mut pdu {
            submit.fields.short_message = short_message;
            submit.fields.sm_length = u8::try_from(length).unwrap_or(u8::MAX);
        }
        let expected = pdu.clone();
        let command = session_command(0x0000_0004_u32, pdu);
        let mut out = BytesMut::new();
        encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
        let decoded = decode_pdu(&out, 66_560)?;
        assert_eq!(
            decoded.pdu, expected,
            "a {length}-octet short_message must round-trip"
        );
    }

    let mut pdu = sample_pdu_for(KnownCommand::SubmitSm);
    if let Pdu::SubmitSm(submit) = &mut pdu {
        submit.fields.short_message = bytes::Bytes::from(vec![0x41_u8; 256]);
        submit.fields.sm_length = 255_u8;
    }
    let command = session_command(0x0000_0004_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "short_message",
            have: 256_usize,
            max: 255_usize,
        }),
        "a 256-octet short_message leaves no room"
    );
    Ok(())
}

/// Pins the `short_message` boundary of `ReplaceSm::encode`: 254 and 255
/// octets encode and round-trip, 255 is not rejected and 256 is
/// `FieldTooLong { field, have, max }` (§R4.6, S5 section 4.7.26).
#[test]
fn replace_sm_short_message_boundary_is_255() -> Result<(), Box<dyn Error>> {
    for length in [254_usize, 255_usize] {
        let short_message: bytes::Bytes = bytes::Bytes::from(vec![0x41_u8; length]);
        let mut pdu = sample_pdu_for(KnownCommand::ReplaceSm);
        if let Pdu::ReplaceSm(replace) = &mut pdu {
            replace.short_message = short_message;
            replace.sm_length = u8::try_from(length).unwrap_or(u8::MAX);
        }
        let expected = pdu.clone();
        let command = session_command(0x0000_0007_u32, pdu);
        let mut out = BytesMut::new();
        encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
        let decoded = decode_pdu(&out, 66_560)?;
        assert_eq!(
            decoded.pdu, expected,
            "a {length}-octet replace_sm short_message must round-trip"
        );
    }

    let mut pdu = sample_pdu_for(KnownCommand::ReplaceSm);
    if let Pdu::ReplaceSm(replace) = &mut pdu {
        replace.short_message = bytes::Bytes::from(vec![0x41_u8; 256]);
        replace.sm_length = 255_u8;
    }
    let command = session_command(0x0000_0007_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "short_message",
            have: 256_usize,
            max: 255_usize,
        }),
        "a 256-octet replace_sm short_message leaves no room"
    );
    Ok(())
}

/// Pins the C-Octet boundary of `encode_c_octet` on a field the ancillary
/// encoders reach with the maximum (§R4.6).
#[test]
fn ancillary_c_octet_boundary_is_max_minus_one() -> Result<(), Box<dyn Error>> {
    // max = 21: a 21-octet source_addr leaves no room for the NUL.
    let mut pdu_over = sample_pdu_for(KnownCommand::ReplaceSm);
    if let Pdu::ReplaceSm(replace) = &mut pdu_over {
        replace.source_addr = bytes::Bytes::from_static(b"0123456789abcdefghijk");
    }
    let command_over = session_command(0x0000_0007_u32, pdu_over);
    let mut out_over = BytesMut::new();
    assert_eq!(
        encode_pdu(&command_over, &mut out_over, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "source_addr",
            have: 21_usize,
            max: 21_usize,
        }),
        "a 21-octet source_addr leaves no room for the NUL"
    );

    // max - 1 = 20 octets: fits with its NUL and round-trips.
    let mut pdu = sample_pdu_for(KnownCommand::ReplaceSm);
    if let Pdu::ReplaceSm(replace) = &mut pdu {
        replace.source_addr = bytes::Bytes::from_static(b"0123456789abcdefghij");
    }
    let expected = pdu.clone();
    let command = session_command(0x0000_0007_u32, pdu);
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(
        decoded.pdu, expected,
        "a 20-octet source_addr must round-trip"
    );
    Ok(())
}

/// Pins that `encode_tlvs_gated` rejects a non-empty TLV stream on an
/// ancillary PDU when TLVs are not allowed (§R4.1).
#[test]
fn ancillary_tlvs_are_gated_by_tlvs_allowed() {
    let mut pdu = sample_pdu_for(KnownCommand::ReplaceSm);
    if let Pdu::ReplaceSm(replace) = &mut pdu {
        replace.tlvs = vec![Tlv {
            tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
            value: bytes::Bytes::from_static(b"4"),
        }];
    }
    let command = session_command(0x0000_0007_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::no_tlvs()),
        Err(EncodeError::TlvNotAllowed),
        "a non-empty TLV stream with tlvs_allowed == false must be rejected"
    );
}

/// Pins the `short_message` boundary of `SubmitMulti::encode`: 254 and 255
/// octets encode and round-trip, 256 is
/// `FieldTooLong { field, have, max }` (§R4.6, S5 section 4.7.26).
#[test]
fn submit_multi_short_message_boundary_is_255() -> Result<(), Box<dyn Error>> {
    for length in [254_usize, 255_usize] {
        let short_message: bytes::Bytes = bytes::Bytes::from(vec![0x41_u8; length]);
        let mut pdu = sample_pdu_for(KnownCommand::SubmitMulti);
        if let Pdu::SubmitMulti(submit_multi) = &mut pdu {
            submit_multi.short_message = short_message;
            submit_multi.sm_length = u8::try_from(length).unwrap_or(u8::MAX);
        }
        let expected = pdu.clone();
        let command = session_command(0x0000_0021_u32, pdu);
        let mut out = BytesMut::new();
        encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
        let decoded = decode_pdu(&out, 66_560)?;
        assert_eq!(
            decoded.pdu, expected,
            "a {length}-octet short_message must round-trip"
        );
    }

    let mut pdu = sample_pdu_for(KnownCommand::SubmitMulti);
    if let Pdu::SubmitMulti(submit_multi) = &mut pdu {
        submit_multi.short_message = bytes::Bytes::from(vec![0x41_u8; 256]);
        submit_multi.sm_length = 255_u8;
    }
    let command = session_command(0x0000_0021_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::tlvs()),
        Err(EncodeError::FieldTooLong {
            field: "short_message",
            have: 256_usize,
            max: 255_usize,
        }),
        "a 256-octet short_message leaves no room"
    );
    Ok(())
}

/// Builds a `MessageFields` with a fixed `source_addr` and all other fields
/// empty or zero, for the exact-bytes test.
fn message_fields_with_source_addr(source_addr: bytes::Bytes) -> MessageFields {
    MessageFields::new(
        bytes::Bytes::new(),
        1_u8,
        1_u8,
        source_addr,
        1_u8,
        1_u8,
        bytes::Bytes::new(),
        0_u8,
        0_u8,
        0_u8,
        bytes::Bytes::new(),
        bytes::Bytes::new(),
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        0_u8,
        bytes::Bytes::new(),
    )
}

/// Pins the exact wire bytes of `MessageFields::encode` for a 20-octet
/// `source_addr` and the C-Octet boundary at `max == 0` (§R4.6).
#[test]
fn c_octet_exact_bytes_and_max_zero() -> Result<(), Box<dyn Error>> {
    let specific = SubmitSmSpecific::new(
        0_u8,
        0_u8,
        bytes::Bytes::new(),
        bytes::Bytes::new(),
        0_u8,
        0_u8,
    );

    // 20 octets with max 21: fits with its NUL.
    let addr: bytes::Bytes = bytes::Bytes::from_static(b"0123456789abcdefghij");
    let fields = message_fields_with_source_addr(addr);
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    fields.encode(&mut writer, 21_usize, &specific)?;
    assert_eq!(
        out.freeze(),
        expected_fields_wire_bytes_20_octet_source_addr(),
        "the exact wire bytes of the 20-octet source_addr"
    );

    // 21 octets with max 21: no room for the NUL.
    let addr_over: bytes::Bytes = bytes::Bytes::from_static(b"0123456789abcdefghijk");
    let fields_over = message_fields_with_source_addr(addr_over);
    let mut out_over = BytesMut::new();
    let mut writer_over = Writer::new(&mut out_over);
    assert_eq!(
        fields_over.encode(&mut writer_over, 21_usize, &specific),
        Err(EncodeError::FieldTooLong {
            field: "source_addr",
            have: 21_usize,
            max: 21_usize,
        }),
        "a 21-octet source_addr leaves no room for the NUL"
    );

    // 21 octets with max 0: `max.saturating_sub(1)` is 0, so any value is too long.
    let mut out_zero = BytesMut::new();
    let mut writer_zero = Writer::new(&mut out_zero);
    assert_eq!(
        fields_over.encode(&mut writer_zero, 0_usize, &specific),
        Err(EncodeError::FieldTooLong {
            field: "source_addr",
            have: 21_usize,
            max: 0_usize,
        }),
        "max 0 leaves no room for the NUL"
    );

    // Empty value with max 0: the lone NUL is written.
    let fields_empty = message_fields_with_source_addr(bytes::Bytes::new());
    let mut out_empty = BytesMut::new();
    let mut writer_empty = Writer::new(&mut out_empty);
    fields_empty.encode(&mut writer_empty, 0_usize, &specific)?;
    assert_eq!(
        out_empty.freeze(),
        expected_fields_wire_bytes_empty_source_addr(),
        "the exact wire bytes of the empty source_addr with max 0"
    );
    Ok(())
}

/// The expected wire bytes of a `MessageFields` with a 20-octet
/// `source_addr` and all other fields empty or zero.
fn expected_fields_wire_bytes_20_octet_source_addr() -> bytes::Bytes {
    bytes::Bytes::from_static(&[
        0x00, 0x01, 0x01, b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'a', b'b',
        b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ])
}

/// The expected wire bytes of a `MessageFields` with an empty `source_addr`
/// and all other fields empty or zero.
fn expected_fields_wire_bytes_empty_source_addr() -> bytes::Bytes {
    bytes::Bytes::from_static(&[
        0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00,
    ])
}

/// Pins that `encode_tlvs_gated` rejects a non-empty TLV stream when TLVs
/// are not allowed and writes it when they are (§R4.1).
#[test]
fn submit_sm_tlvs_are_gated_by_tlvs_allowed() -> Result<(), Box<dyn Error>> {
    let tlvs = vec![Tlv {
        tag: TlvTag::Known(KnownTag::ScInterfaceVersion),
        value: bytes::Bytes::from_static(b"4"),
    }];
    let mut pdu = sample_pdu_for(KnownCommand::SubmitSm);
    if let Pdu::SubmitSm(submit) = &mut pdu {
        submit.tlvs = tlvs.clone();
    }
    let command = session_command(0x0000_0004_u32, pdu);
    let mut out = BytesMut::new();
    assert_eq!(
        encode_pdu(&command, &mut out, EncodeOptions::no_tlvs()),
        Err(EncodeError::TlvNotAllowed),
        "a non-empty TLV stream with tlvs_allowed == false must be rejected"
    );

    let mut out_allowed = BytesMut::new();
    encode_pdu(&command, &mut out_allowed, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out_allowed, 66_560)?;
    let Pdu::SubmitSm(submit) = decoded.pdu else {
        return Err("the gated frame must decode to a submit_sm".into());
    };
    assert_eq!(submit.tlvs, tlvs, "the allowed TLV stream must round-trip");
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

/// The wire length of one TLV: the 4-octet header plus the value.
fn tlv_len(tlv: &Tlv) -> u32 {
    u32::try_from(4_usize.saturating_add(tlv.value.len())).unwrap_or(u32::MAX)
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
fn session_body_len(pdu: &Pdu, command_status: CommandStatus) -> u32 {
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
        Pdu::QuerySm(_)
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
        | Pdu::SubmitSm(_)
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
        | Pdu::EnquireLinkResp => pdu_body_len(pdu, command_status),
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
fn pdu_body_len(pdu: &Pdu, command_status: CommandStatus) -> u32 {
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
        // The unused `message_id` is one NUL, written only for ESME_ROK
        // (S5 section 4.3.1.2); a refusal has no body (S5 section 3.2.1.3).
        Pdu::DeliverSmResp(response) => {
            let tlvs_len: u32 = response.tlvs.iter().map(tlv_len).sum();
            if command_status.raw() == KnownStatus::EsmeRok.raw() {
                tlvs_len.saturating_add(1_u32)
            } else {
                tlvs_len
            }
        }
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
                        .saturating_add(3_usize),
                )
                .unwrap_or(u32::MAX),
            ),
        Pdu::GenericNack
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLink
        | Pdu::EnquireLinkResp
        | Pdu::CancelSmResp(_)
        | Pdu::ReplaceSmResp(_)
        | Pdu::CancelBroadcastSmResp(_) => 0_u32,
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
        | Pdu::AlertNotification(_) => session_body_len(pdu, command_status),
        Pdu::QuerySm(_) => query_sm_body_len(pdu),
        Pdu::QuerySmResp(_) => query_sm_resp_body_len(pdu),
        Pdu::CancelSm(_) => cancel_sm_body_len(pdu),
        Pdu::ReplaceSm(_) => replace_sm_body_len(pdu),
        Pdu::BroadcastSm(_) => broadcast_sm_body_len(pdu),
        Pdu::BroadcastSmResp(_) => broadcast_sm_resp_body_len(pdu),
        Pdu::QueryBroadcastSm(_) => query_broadcast_sm_body_len(pdu),
        Pdu::QueryBroadcastSmResp(_) => query_broadcast_sm_resp_body_len(pdu),
        Pdu::CancelBroadcastSm(_) => cancel_broadcast_sm_body_len(pdu),
    }
}

/// The wire length of a `query_sm` body (S5 section 4.5.2.1).
fn query_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::QuerySm(query) = pdu else {
        return 0_u32;
    };
    u32::try_from(
        query
            .message_id
            .len()
            .saturating_add(1)
            .saturating_add(2_usize)
            .saturating_add(query.source_addr.len().saturating_add(1)),
    )
    .unwrap_or(u32::MAX)
}

/// The wire length of a `query_sm_resp` body (S5 section 4.5.2.2).
fn query_sm_resp_body_len(pdu: &Pdu) -> u32 {
    let Pdu::QuerySmResp(response) = pdu else {
        return 0_u32;
    };
    u32::try_from(
        response
            .message_id
            .len()
            .saturating_add(1)
            .saturating_add(response.final_date.len().saturating_add(1))
            .saturating_add(2_usize),
    )
    .unwrap_or(u32::MAX)
}

/// The wire length of a `cancel_sm` body (S5 section 4.5.1.1).
fn cancel_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::CancelSm(cancel) = pdu else {
        return 0_u32;
    };
    u32::try_from(
        cancel
            .service_type
            .len()
            .saturating_add(1)
            .saturating_add(cancel.message_id.len().saturating_add(1))
            .saturating_add(2_usize)
            .saturating_add(cancel.source_addr.len().saturating_add(1))
            .saturating_add(2_usize)
            .saturating_add(cancel.destination_addr.len().saturating_add(1)),
    )
    .unwrap_or(u32::MAX)
}

/// The wire length of a `replace_sm` body (S5 section 4.5.3.1).
fn replace_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::ReplaceSm(replace) = pdu else {
        return 0_u32;
    };
    let specific_len: u32 = u32::try_from(
        replace
            .schedule_delivery_time
            .len()
            .saturating_add(1)
            .saturating_add(replace.validity_period.len().saturating_add(1)),
    )
    .unwrap_or(u32::MAX);
    let tlvs_len: u32 = replace.tlvs.iter().map(tlv_len).sum();
    specific_len.saturating_add(tlvs_len).saturating_add(
        u32::try_from(
            replace
                .message_id
                .len()
                .saturating_add(1)
                .saturating_add(2_usize)
                .saturating_add(replace.source_addr.len().saturating_add(1))
                .saturating_add(2_usize)
                .saturating_add(replace.short_message.len())
                .saturating_add(1_usize),
        )
        .unwrap_or(u32::MAX),
    )
}

/// The wire length of a `broadcast_sm` body (S5 section 4.4.1.1).
fn broadcast_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::BroadcastSm(broadcast) = pdu else {
        return 0_u32;
    };
    let specific_len: u32 = u32::try_from(
        broadcast
            .schedule_delivery_time
            .len()
            .saturating_add(1)
            .saturating_add(broadcast.validity_period.len().saturating_add(1)),
    )
    .unwrap_or(u32::MAX);
    let tlvs_len: u32 = broadcast.tlvs.iter().map(tlv_len).sum();
    specific_len.saturating_add(tlvs_len).saturating_add(
        u32::try_from(
            broadcast
                .service_type
                .len()
                .saturating_add(1)
                .saturating_add(2_usize)
                .saturating_add(broadcast.source_addr.len().saturating_add(1))
                .saturating_add(broadcast.message_id.len().saturating_add(1))
                .saturating_add(4_usize),
        )
        .unwrap_or(u32::MAX),
    )
}

/// The wire length of a `broadcast_sm_resp` body (S5 section 4.4.1.2).
fn broadcast_sm_resp_body_len(pdu: &Pdu) -> u32 {
    let Pdu::BroadcastSmResp(response) = pdu else {
        return 0_u32;
    };
    let message_id_len: u32 =
        u32::try_from(response.message_id.len().saturating_add(1)).unwrap_or(u32::MAX);
    message_id_len.saturating_add(response.tlvs.iter().map(tlv_len).sum())
}

/// The wire length of a `query_broadcast_sm` body (S5 section 4.6.1.1).
fn query_broadcast_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::QueryBroadcastSm(query) = pdu else {
        return 0_u32;
    };
    let tlvs_len: u32 = query.tlvs.iter().map(tlv_len).sum();
    tlvs_len.saturating_add(
        u32::try_from(
            query
                .message_id
                .len()
                .saturating_add(1)
                .saturating_add(2_usize)
                .saturating_add(query.source_addr.len().saturating_add(1)),
        )
        .unwrap_or(u32::MAX),
    )
}

/// The wire length of a `query_broadcast_sm_resp` body
/// (S5 section 4.6.1.3).
fn query_broadcast_sm_resp_body_len(pdu: &Pdu) -> u32 {
    let Pdu::QueryBroadcastSmResp(response) = pdu else {
        return 0_u32;
    };
    let message_id_len: u32 =
        u32::try_from(response.message_id.len().saturating_add(1)).unwrap_or(u32::MAX);
    message_id_len.saturating_add(response.tlvs.iter().map(tlv_len).sum())
}

/// The wire length of a `cancel_broadcast_sm` body (S5 section 4.6.2.1).
fn cancel_broadcast_sm_body_len(pdu: &Pdu) -> u32 {
    let Pdu::CancelBroadcastSm(cancel) = pdu else {
        return 0_u32;
    };
    let tlvs_len: u32 = cancel.tlvs.iter().map(tlv_len).sum();
    tlvs_len.saturating_add(
        u32::try_from(
            cancel
                .service_type
                .len()
                .saturating_add(1)
                .saturating_add(cancel.message_id.len().saturating_add(1))
                .saturating_add(2_usize)
                .saturating_add(cancel.source_addr.len().saturating_add(1)),
        )
        .unwrap_or(u32::MAX),
    )
}

/// Builds a sample PDU for every `KnownCommand`: the input of the exhaustive
/// round-trip test (todo 10).
fn sample_pdu_for(command: KnownCommand) -> Pdu {
    match command {
        KnownCommand::GenericNack => Pdu::GenericNack,
        KnownCommand::BindReceiver
        | KnownCommand::BindTransmitter
        | KnownCommand::BindTransceiver => sample_bind_pdu_for(command),
        KnownCommand::QuerySm => Pdu::QuerySm(sample_query_sm()),
        KnownCommand::DeliverSm => Pdu::DeliverSm(sample_deliver_sm()),
        KnownCommand::Unbind => Pdu::Unbind,
        KnownCommand::ReplaceSm => Pdu::ReplaceSm(sample_replace_sm()),
        KnownCommand::CancelSm => Pdu::CancelSm(sample_cancel_sm()),
        KnownCommand::Outbind => Pdu::Outbind(Outbind {
            system_id: bytes::Bytes::from_static(b"mc"),
            password: bytes::Bytes::from_static(b"pw"),
        }),
        KnownCommand::EnquireLink => Pdu::EnquireLink,
        KnownCommand::AlertNotification => Pdu::AlertNotification(AlertNotification {
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"+1234567890"),
            esme_addr_ton: 1_u8,
            esme_addr_npi: 1_u8,
            esme_addr: bytes::Bytes::from_static(b"+0987654321"),
            tlvs: Vec::new(),
        }),
        KnownCommand::BroadcastSm
        | KnownCommand::QueryBroadcastSm
        | KnownCommand::CancelBroadcastSm => sample_broadcast_pdu_for(command),
        KnownCommand::SubmitSm | KnownCommand::SubmitMulti | KnownCommand::DataSm => {
            sample_message_pdu_for(command)
        }
    }
}

/// The `bind_receiver` / `bind_transmitter` / `bind_transceiver` sample of
/// `sample_pdu_for`: the input of the exhaustive round-trip test (todo 10).
fn sample_bind_pdu_for(command: KnownCommand) -> Pdu {
    match command {
        KnownCommand::BindReceiver => Pdu::BindReceiver(BindRequest {
            system_id: bytes::Bytes::from_static(b"esme"),
            password: bytes::Bytes::from_static(b"pw"),
            system_type: bytes::Bytes::new(),
            interface_version: 0x50_u8,
            addr_ton: 0_u8,
            addr_npi: 0_u8,
            address_range: bytes::Bytes::new(),
        }),
        KnownCommand::BindTransmitter => Pdu::BindTransmitter(BindRequest {
            system_id: bytes::Bytes::from_static(b"esme"),
            password: bytes::Bytes::from_static(b"pw"),
            system_type: bytes::Bytes::from_static(b"VMS"),
            interface_version: 0x34_u8,
            addr_ton: 1_u8,
            addr_npi: 1_u8,
            address_range: bytes::Bytes::from_static(b"^1234"),
        }),
        KnownCommand::BindTransceiver => Pdu::BindTransceiver(BindRequest {
            system_id: bytes::Bytes::from_static(b"esme"),
            password: bytes::Bytes::from_static(b"pw"),
            system_type: bytes::Bytes::new(),
            interface_version: 0x50_u8,
            addr_ton: 0_u8,
            addr_npi: 0_u8,
            address_range: bytes::Bytes::new(),
        }),
        KnownCommand::GenericNack
        | KnownCommand::QuerySm
        | KnownCommand::SubmitSm
        | KnownCommand::DeliverSm
        | KnownCommand::Unbind
        | KnownCommand::ReplaceSm
        | KnownCommand::CancelSm
        | KnownCommand::Outbind
        | KnownCommand::EnquireLink
        | KnownCommand::SubmitMulti
        | KnownCommand::AlertNotification
        | KnownCommand::DataSm
        | KnownCommand::BroadcastSm
        | KnownCommand::QueryBroadcastSm
        | KnownCommand::CancelBroadcastSm => Pdu::EnquireLink,
    }
}

/// The `query_sm` sample of `sample_pdu_for` (todo 10).
fn sample_query_sm() -> QuerySm {
    QuerySm {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
    }
}

/// The `deliver_sm` sample of `sample_pdu_for` (todo 10).
fn sample_deliver_sm() -> DeliverSm {
    DeliverSm {
        fields: MessageFields {
            service_type: bytes::Bytes::new(),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"56982337484"),
            dest_addr_ton: 1_u8,
            dest_addr_npi: 1_u8,
            destination_addr: bytes::Bytes::from_static(b"00000000000"),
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
        tlvs: Vec::new(),
    }
}

/// The `replace_sm` sample of `sample_pdu_for` (todo 10).
fn sample_replace_sm() -> ReplaceSm {
    ReplaceSm {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
        schedule_delivery_time: bytes::Bytes::new(),
        validity_period: bytes::Bytes::new(),
        registered_delivery: 1_u8,
        sm_default_msg_id: 0_u8,
        sm_length: 0_u8,
        short_message: bytes::Bytes::new(),
        tlvs: Vec::new(),
    }
}

/// The `cancel_sm` sample of `sample_pdu_for` (todo 10).
fn sample_cancel_sm() -> CancelSm {
    CancelSm {
        service_type: bytes::Bytes::new(),
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
        dest_addr_ton: 1_u8,
        dest_addr_npi: 1_u8,
        destination_addr: bytes::Bytes::from_static(b"00000000000"),
    }
}

/// The message-family sample of every message `KnownCommand`: the input of
/// the exhaustive round-trip test (todo 10).
fn sample_message_pdu_for(command: KnownCommand) -> Pdu {
    match command {
        KnownCommand::SubmitSm => Pdu::SubmitSm(SubmitSm {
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
        }),
        KnownCommand::SubmitMulti => Pdu::SubmitMulti(SubmitMulti {
            service_type: bytes::Bytes::new(),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"00000000000"),
            number_of_dests: 1_u8,
            destinations: vec![DestAddress {
                dest_flag: DestFlag::SmAddress,
                dest_addr_ton: 1_u8,
                dest_addr_npi: 1_u8,
                address: bytes::Bytes::from_static(b"56982337484"),
            }],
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
            tlvs: Vec::new(),
        }),
        KnownCommand::DataSm => Pdu::DataSm(DataSm {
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
            tlvs: Vec::new(),
        }),
        KnownCommand::GenericNack
        | KnownCommand::BindReceiver
        | KnownCommand::BindTransmitter
        | KnownCommand::QuerySm
        | KnownCommand::DeliverSm
        | KnownCommand::Unbind
        | KnownCommand::ReplaceSm
        | KnownCommand::CancelSm
        | KnownCommand::BindTransceiver
        | KnownCommand::Outbind
        | KnownCommand::EnquireLink
        | KnownCommand::AlertNotification
        | KnownCommand::BroadcastSm
        | KnownCommand::QueryBroadcastSm
        | KnownCommand::CancelBroadcastSm => Pdu::GenericNack,
    }
}

/// The broadcast-family sample of every broadcast `KnownCommand`: the input
/// of the exhaustive round-trip test (todo 10).
fn sample_broadcast_pdu_for(command: KnownCommand) -> Pdu {
    match command {
        KnownCommand::BroadcastSm => Pdu::BroadcastSm(BroadcastSm {
            service_type: bytes::Bytes::new(),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"56982337484"),
            message_id: bytes::Bytes::new(),
            priority_flag: 0_u8,
            schedule_delivery_time: bytes::Bytes::new(),
            validity_period: bytes::Bytes::new(),
            replace_if_present_flag: 0_u8,
            data_coding: 0_u8,
            sm_default_msg_id: 0_u8,
            tlvs: broadcast_mandatory_tlvs(),
        }),
        KnownCommand::QueryBroadcastSm => Pdu::QueryBroadcastSm(QueryBroadcastSm {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"56982337484"),
            tlvs: Vec::new(),
        }),
        KnownCommand::CancelBroadcastSm => Pdu::CancelBroadcastSm(CancelBroadcastSm {
            service_type: bytes::Bytes::new(),
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"56982337484"),
            tlvs: Vec::new(),
        }),
        KnownCommand::GenericNack
        | KnownCommand::BindReceiver
        | KnownCommand::BindTransmitter
        | KnownCommand::QuerySm
        | KnownCommand::SubmitSm
        | KnownCommand::DeliverSm
        | KnownCommand::Unbind
        | KnownCommand::ReplaceSm
        | KnownCommand::CancelSm
        | KnownCommand::BindTransceiver
        | KnownCommand::Outbind
        | KnownCommand::EnquireLink
        | KnownCommand::SubmitMulti
        | KnownCommand::AlertNotification
        | KnownCommand::DataSm => Pdu::GenericNack,
    }
}

/// The response-form sample of every `KnownCommand`: the input of the
/// exhaustive round-trip test (todo 10).
fn sample_response_pdu_for(command: KnownCommand) -> Pdu {
    match command {
        KnownCommand::GenericNack => Pdu::GenericNack,
        KnownCommand::BindReceiver => Pdu::BindReceiverResp(BindResponse {
            system_id: bytes::Bytes::from_static(b"mc"),
            tlvs: Vec::new(),
        }),
        KnownCommand::BindTransmitter => Pdu::BindTransmitterResp(BindResponse {
            system_id: bytes::Bytes::from_static(b"mc"),
            tlvs: Vec::new(),
        }),
        KnownCommand::QuerySm => Pdu::QuerySmResp(QuerySmResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            final_date: bytes::Bytes::new(),
            message_state: 2_u8,
            error_code: 0_u8,
        }),
        KnownCommand::SubmitSm => Pdu::SubmitSmResp(MessageResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            tlvs: Vec::new(),
        }),
        KnownCommand::DeliverSm => Pdu::DeliverSmResp(DeliverSmResponse { tlvs: Vec::new() }),
        KnownCommand::Unbind => Pdu::UnbindResp,
        KnownCommand::ReplaceSm => Pdu::ReplaceSmResp(ReplaceSmResponse),
        KnownCommand::CancelSm => Pdu::CancelSmResp(CancelSmResponse),
        KnownCommand::BindTransceiver => Pdu::BindTransceiverResp(BindResponse {
            system_id: bytes::Bytes::from_static(b"mc"),
            tlvs: Vec::new(),
        }),
        KnownCommand::Outbind => Pdu::Outbind(Outbind {
            system_id: bytes::Bytes::from_static(b"mc"),
            password: bytes::Bytes::from_static(b"pw"),
        }),
        KnownCommand::EnquireLink => Pdu::EnquireLinkResp,
        KnownCommand::SubmitMulti => Pdu::SubmitMultiResp(SubmitMultiResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            no_unsuccess: 0_u8,
            unsuccess: Vec::new(),
            tlvs: Vec::new(),
        }),
        KnownCommand::AlertNotification => Pdu::AlertNotification(AlertNotification {
            source_addr_ton: 1_u8,
            source_addr_npi: 1_u8,
            source_addr: bytes::Bytes::from_static(b"+1234567890"),
            esme_addr_ton: 1_u8,
            esme_addr_npi: 1_u8,
            esme_addr: bytes::Bytes::from_static(b"+0987654321"),
            tlvs: Vec::new(),
        }),
        KnownCommand::DataSm => Pdu::DataSmResp(MessageResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            tlvs: Vec::new(),
        }),
        KnownCommand::BroadcastSm => Pdu::BroadcastSmResp(BroadcastSmResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            tlvs: Vec::new(),
        }),
        KnownCommand::QueryBroadcastSm => Pdu::QueryBroadcastSmResp(QueryBroadcastSmResponse {
            message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
            tlvs: Vec::new(),
        }),
        KnownCommand::CancelBroadcastSm => Pdu::CancelBroadcastSmResp(CancelBroadcastSmResponse),
    }
}

/// The mandatory `broadcast_sm` TLV stream of S5 section 4.4.1.1:
/// `broadcast_area_identifier`, `broadcast_content_type`,
/// `broadcast_rep_num`, `broadcast_frequency_interval` and `message_payload`.
fn broadcast_mandatory_tlvs() -> Vec<Tlv> {
    vec![
        Tlv {
            tag: TlvTag::Known(KnownTag::BroadcastAreaIdentifier),
            value: bytes::Bytes::from_static(&[0x00_u8, 0x01, 0x02]),
        },
        Tlv {
            tag: TlvTag::Known(KnownTag::BroadcastContentType),
            value: bytes::Bytes::from_static(&[0x00_u8, 0x00, 0x10]),
        },
        Tlv {
            tag: TlvTag::Known(KnownTag::BroadcastRepNum),
            value: bytes::Bytes::from_static(&[0x00, 0x01]),
        },
        Tlv {
            tag: TlvTag::Known(KnownTag::BroadcastFrequencyInterval),
            value: bytes::Bytes::from_static(&[0x09, 0x00, 0x1F]),
        },
        Tlv {
            tag: TlvTag::Known(KnownTag::MessagePayload),
            value: bytes::Bytes::from_static(b"cell broadcast payload"),
        },
    ]
}

/// Builds a `Command` with a valid `command_length` for a PDU.
fn session_command(command_id: u32, pdu: Pdu) -> Command {
    let body_len: u32 = pdu_body_len(&pdu, CommandStatus::Known(KnownStatus::EsmeRok));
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
        let body_len: u32 = pdu_body_len(&command.pdu, command.header.command_status);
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
        tlvs in arb_tlvs(),
    ) {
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
                sm_length: 0_u8,
                short_message: bytes::Bytes::new(),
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
    writer.u16(14_u16);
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

/// Pins the exhaustive round trip: every `KnownCommand` (request and
/// response form) round-trips through `encode_pdu` / `decode_pdu` (todo 10).
///
/// The exhaustive match over `KnownCommand` forces a new command id to gain
/// a sample here, so a future variant cannot slip through untyped.
#[test]
fn every_known_command_round_trips() -> Result<(), Box<dyn Error>> {
    let commands = [
        KnownCommand::GenericNack,
        KnownCommand::BindReceiver,
        KnownCommand::BindTransmitter,
        KnownCommand::QuerySm,
        KnownCommand::SubmitSm,
        KnownCommand::DeliverSm,
        KnownCommand::Unbind,
        KnownCommand::ReplaceSm,
        KnownCommand::CancelSm,
        KnownCommand::BindTransceiver,
        KnownCommand::Outbind,
        KnownCommand::EnquireLink,
        KnownCommand::SubmitMulti,
        KnownCommand::AlertNotification,
        KnownCommand::DataSm,
        KnownCommand::BroadcastSm,
        KnownCommand::QueryBroadcastSm,
        KnownCommand::CancelBroadcastSm,
    ];
    for command in commands {
        for pdu in [sample_pdu_for(command), sample_response_pdu_for(command)] {
            let wire_id = raw_command_id_of(&pdu);
            let encoded = session_command(wire_id, pdu.clone());
            let mut out = BytesMut::new();
            let result = encode_pdu(&encoded, &mut out, EncodeOptions::tlvs());
            assert!(
                result.is_ok(),
                "encoding {command:?} must succeed: {result:?}"
            );
            let decoded = decode_pdu(&out, 66_560)?;
            assert_eq!(
                decoded.pdu, pdu,
                "the round trip of {command:?} must preserve the body"
            );
        }
    }
    Ok(())
}

/// The wire `command_id` a PDU encodes with: the request id, or the request
/// id with bit 31 set for a response variant (S5 section 3.2.1.2).
fn raw_command_id_of(pdu: &Pdu) -> u32 {
    match pdu {
        Pdu::GenericNack
        | Pdu::BindReceiver(_)
        | Pdu::BindTransmitter(_)
        | Pdu::BindTransceiver(_)
        | Pdu::Outbind(_)
        | Pdu::Unbind
        | Pdu::EnquireLink
        | Pdu::AlertNotification(_)
        | Pdu::SubmitSm(_)
        | Pdu::SubmitMulti(_)
        | Pdu::DeliverSm(_)
        | Pdu::DataSm(_)
        | Pdu::QuerySm(_)
        | Pdu::CancelSm(_)
        | Pdu::ReplaceSm(_)
        | Pdu::BroadcastSm(_)
        | Pdu::QueryBroadcastSm(_)
        | Pdu::CancelBroadcastSm(_) => pdu_command_id(pdu) & 0x7FFF_FFFF,
        Pdu::BindReceiverResp(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSmResp(_)
        | Pdu::DataSmResp(_)
        | Pdu::QuerySmResp(_)
        | Pdu::CancelSmResp(_)
        | Pdu::ReplaceSmResp(_)
        | Pdu::BroadcastSmResp(_)
        | Pdu::QueryBroadcastSmResp(_)
        | Pdu::CancelBroadcastSmResp(_) => pdu_command_id(pdu) | 0x8000_0000,
        Pdu::Unknown {
            command_id,
            body: _,
        } => *command_id,
    }
}

/// The request-form wire `command_id` of a PDU body.
fn pdu_command_id(pdu: &Pdu) -> u32 {
    match pdu {
        Pdu::GenericNack => KnownCommand::GenericNack.raw(),
        Pdu::BindReceiver(_) | Pdu::BindReceiverResp(_) => KnownCommand::BindReceiver.raw(),
        Pdu::BindTransmitter(_) | Pdu::BindTransmitterResp(_) => {
            KnownCommand::BindTransmitter.raw()
        }
        Pdu::BindTransceiver(_) | Pdu::BindTransceiverResp(_) => {
            KnownCommand::BindTransceiver.raw()
        }
        Pdu::Outbind(_) => KnownCommand::Outbind.raw(),
        Pdu::Unbind | Pdu::UnbindResp => KnownCommand::Unbind.raw(),
        Pdu::EnquireLink | Pdu::EnquireLinkResp => KnownCommand::EnquireLink.raw(),
        Pdu::AlertNotification(_) => KnownCommand::AlertNotification.raw(),
        Pdu::SubmitSm(_) | Pdu::SubmitSmResp(_) => KnownCommand::SubmitSm.raw(),
        Pdu::SubmitMulti(_) | Pdu::SubmitMultiResp(_) => KnownCommand::SubmitMulti.raw(),
        Pdu::DeliverSm(_) | Pdu::DeliverSmResp(_) => KnownCommand::DeliverSm.raw(),
        Pdu::DataSm(_) | Pdu::DataSmResp(_) => KnownCommand::DataSm.raw(),
        Pdu::QuerySm(_) | Pdu::QuerySmResp(_) => KnownCommand::QuerySm.raw(),
        Pdu::CancelSm(_) | Pdu::CancelSmResp(_) => KnownCommand::CancelSm.raw(),
        Pdu::ReplaceSm(_) | Pdu::ReplaceSmResp(_) => KnownCommand::ReplaceSm.raw(),
        Pdu::BroadcastSm(_) | Pdu::BroadcastSmResp(_) => KnownCommand::BroadcastSm.raw(),
        Pdu::QueryBroadcastSm(_) | Pdu::QueryBroadcastSmResp(_) => {
            KnownCommand::QueryBroadcastSm.raw()
        }
        Pdu::CancelBroadcastSm(_) | Pdu::CancelBroadcastSmResp(_) => {
            KnownCommand::CancelBroadcastSm.raw()
        }
        Pdu::Unknown {
            command_id,
            body: _,
        } => *command_id,
    }
}

/// Pins the `broadcast_sm` mandatory-TLV check on decode: a `broadcast_sm`
/// missing `broadcast_area_identifier` decodes to `MissingTlv(0x0606)`
/// (todo 10, S5 section 4.4.1.1).
#[test]
fn broadcast_sm_missing_area_identifier_is_missing_tlv() {
    let mut body = BytesMut::new();
    let mut writer = Writer::new(&mut body);
    writer.c_octet_string(b"");
    writer.u8(1_u8);
    writer.u8(1_u8);
    writer.c_octet_string(b"56982337484");
    writer.c_octet_string(b"");
    writer.u8(0_u8);
    writer.c_octet_string(b"");
    writer.c_octet_string(b"");
    writer.u8(0_u8);
    writer.u8(0_u8);
    writer.u8(0_u8);
    // The mandatory TLVs minus `broadcast_area_identifier`.
    for tlv in broadcast_mandatory_tlvs() {
        if tlv.tag == TlvTag::Known(KnownTag::BroadcastAreaIdentifier) {
            continue;
        }
        let encoded = tlv_to_bytes(&tlv);
        writer.raw(&encoded);
    }
    let mut frame = BytesMut::new();
    let mut frame_writer = Writer::new(&mut frame);
    let body_len: u32 = u32::try_from(body.len()).unwrap_or(u32::MAX);
    frame_writer.u32(16_u32.saturating_add(body_len));
    frame_writer.u32(0x0000_0111_u32);
    frame_writer.u32(0_u32);
    frame_writer.u32(1_u32);
    frame_writer.raw(&body);
    let decoded = decode_pdu(&frame, 66_560);
    assert_eq!(
        decoded.err(),
        Some(DecodeError::MissingTlv(0x0606_u16)),
        "a broadcast_sm without broadcast_area_identifier must report MissingTlv(0x0606)"
    );
}

/// Encodes `pdu` under `command_id` and asserts the decode returns the same
/// PDU (todo 10).
fn assert_round_trip(command_id: u32, pdu: &Pdu, label: &str) -> Result<(), Box<dyn Error>> {
    let command = session_command(command_id, pdu.clone());
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    let decoded = decode_pdu(&out, 66_560)?;
    assert_eq!(&decoded.pdu, pdu, "{label} must round-trip");
    Ok(())
}

/// Pins the `query_sm` / `query_sm_resp` round trips over random field
/// values (todo 10).
#[test]
fn query_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    assert_round_trip(
        0x0000_0003_u32,
        &Pdu::QuerySm(sample_query_sm()),
        "query_sm",
    )?;
    let query_resp = QuerySmResponse {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        final_date: bytes::Bytes::from_static(b"261217120000000"),
        message_state: 2_u8,
        error_code: 0_u8,
    };
    assert_round_trip(
        0x8000_0003_u32,
        &Pdu::QuerySmResp(query_resp),
        "query_sm_resp",
    )
}

/// Pins the `cancel_sm` / `cancel_sm_resp` round trips (todo 10).
#[test]
fn cancel_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    assert_round_trip(
        0x0000_0008_u32,
        &Pdu::CancelSm(sample_cancel_sm()),
        "cancel_sm",
    )?;
    assert_round_trip(
        0x8000_0008_u32,
        &Pdu::CancelSmResp(CancelSmResponse),
        "cancel_sm_resp",
    )
}

/// Pins the `replace_sm` / `replace_sm_resp` round trips (todo 10).
#[test]
fn replace_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    assert_round_trip(
        0x0000_0007_u32,
        &Pdu::ReplaceSm(sample_replace_sm()),
        "replace_sm",
    )?;
    assert_round_trip(
        0x8000_0007_u32,
        &Pdu::ReplaceSmResp(ReplaceSmResponse),
        "replace_sm_resp",
    )
}

/// Pins the `broadcast_sm` / `broadcast_sm_resp` round trips (todo 10).
#[test]
fn broadcast_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    let broadcast = BroadcastSm {
        service_type: bytes::Bytes::new(),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
        message_id: bytes::Bytes::new(),
        priority_flag: 0_u8,
        schedule_delivery_time: bytes::Bytes::new(),
        validity_period: bytes::Bytes::new(),
        replace_if_present_flag: 0_u8,
        data_coding: 0_u8,
        sm_default_msg_id: 0_u8,
        tlvs: broadcast_mandatory_tlvs(),
    };
    assert_round_trip(
        0x0000_0111_u32,
        &Pdu::BroadcastSm(broadcast),
        "broadcast_sm",
    )?;
    let broadcast_resp = BroadcastSmResponse {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        tlvs: Vec::new(),
    };
    assert_round_trip(
        0x8000_0111_u32,
        &Pdu::BroadcastSmResp(broadcast_resp),
        "broadcast_sm_resp",
    )
}

/// Pins the `query_broadcast_sm` / `query_broadcast_sm_resp` round trips
/// (todo 10).
#[test]
fn query_broadcast_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    let query_broadcast = QueryBroadcastSm {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
        tlvs: Vec::new(),
    };
    assert_round_trip(
        0x0000_0112_u32,
        &Pdu::QueryBroadcastSm(query_broadcast),
        "query_broadcast_sm",
    )?;
    let query_broadcast_resp = QueryBroadcastSmResponse {
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        tlvs: vec![Tlv {
            tag: TlvTag::Known(KnownTag::BroadcastAreaSuccess),
            value: bytes::Bytes::from_static(&[100_u8]),
        }],
    };
    assert_round_trip(
        0x8000_0112_u32,
        &Pdu::QueryBroadcastSmResp(query_broadcast_resp),
        "query_broadcast_sm_resp",
    )
}

/// Pins the `cancel_broadcast_sm` / `cancel_broadcast_sm_resp` round trips
/// (todo 10).
#[test]
fn cancel_broadcast_sm_pdus_round_trip() -> Result<(), Box<dyn Error>> {
    let cancel_broadcast = CancelBroadcastSm {
        service_type: bytes::Bytes::new(),
        message_id: bytes::Bytes::from_static(b"83dd046d-4125-499b-ae02-346c1f469917"),
        source_addr_ton: 1_u8,
        source_addr_npi: 1_u8,
        source_addr: bytes::Bytes::from_static(b"56982337484"),
        tlvs: Vec::new(),
    };
    assert_round_trip(
        0x0000_0113_u32,
        &Pdu::CancelBroadcastSm(cancel_broadcast),
        "cancel_broadcast_sm",
    )?;
    assert_round_trip(
        0x8000_0113_u32,
        &Pdu::CancelBroadcastSmResp(CancelBroadcastSmResponse),
        "cancel_broadcast_sm_resp",
    )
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
