//! Golden-vector corpus for the SMPP codec (todo 11, binary-wire-protocols
//! overlay "Test obligations" 1 and 6).
//!
//! Every fixture in `tests/fixtures/*.hex` is one PDU frame computed by hand
//! from the SMPP v5.0 field tables (S5 sections 4.1-4.7); each fixture file
//! records its spec section. Each fixture is decoded with [`decode_pdu`] and
//! asserted against the expected [`Pdu`] variant and key fields, then
//! round-tripped through [`encode_pdu`] and re-decoded.

#![cfg(test)]
#![expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "the golden tests match one Pdu variant and panic on the rest"
)]
#![expect(
    clippy::panic,
    reason = "a golden test fails by panicking with the fixture name"
)]
#![expect(
    clippy::ref_patterns,
    reason = "the golden tests borrow Pdu fields with ref patterns"
)]
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]

use core::error::Error;
use std::fs;

use bytes::{BufMut as _, Bytes, BytesMut};
use dsgw_smpp_codec::{
    Command, CommandId, DestFlag, EncodeOptions, KnownCommand, KnownStatus, KnownTag, Pdu, Tlv,
    TlvTag, decode_pdu, encode_pdu,
};

/// The `max_pdu_len` used across the workspace tests (config default, §R4.5).
const MAX_PDU_LEN: u32 = 66_560;

/// Reads one fixture file: skips `#` comment lines, decodes the hex body.
fn fixture(name: &str) -> BytesMut {
    let path = format!(
        "{dir}/{name}.hex",
        dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("fixture {name}: {error}"));
    let mut hex = String::new();
    for line in text.lines() {
        if !line.starts_with('#') {
            hex.push_str(line.trim());
        }
    }
    let mut out = BytesMut::new();
    let mut index = 0_usize;
    while index < hex.len() {
        let byte = u8::from_str_radix(hex.get(index..index.saturating_add(2)).unwrap_or("00"), 16)
            .unwrap_or_else(|error| panic!("fixture {name}: {error}"));
        out.put_u8(byte);
        index = index.saturating_add(2_usize);
    }
    out
}

/// Pins the `generic_nack` golden frame (S5 section 4.1.4.1).
#[test]
fn golden_generic_nack() -> Result<(), Box<dyn Error>> {
    let frame = fixture("generic_nack");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(
        decoded.header.command_length, 16_u32,
        "generic_nack is header only"
    );
    assert_eq!(
        decoded.header.command_id,
        CommandId::Known(KnownCommand::GenericNack)
    );
    assert_eq!(decoded.pdu, Pdu::GenericNack);
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_transmitter` golden frame (S5 section 4.1.1.1).
#[test]
fn golden_bind_transmitter() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_transmitter");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindTransmitter(ref request) => {
            assert_eq!(
                request.system_id,
                Bytes::from_static(b"DINSTAR"),
                "system_id"
            );
            assert_eq!(request.password, Bytes::from_static(b"secret"), "password");
            assert_eq!(
                request.system_type,
                Bytes::from_static(b"SMPP"),
                "system_type"
            );
            assert_eq!(request.interface_version, 0x34_u8, "interface_version");
            assert_eq!(request.addr_ton, 1_u8, "addr_ton");
            assert_eq!(request.addr_npi, 1_u8, "addr_npi");
            assert!(request.address_range.is_empty(), "address_range");
        }
        other => panic!("expected BindTransmitter, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_receiver` golden frame (S5 section 4.1.1.3).
#[test]
fn golden_bind_receiver() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_receiver");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindReceiver(ref request) => {
            assert_eq!(
                request.system_id,
                Bytes::from_static(b"DINSTAR"),
                "system_id"
            );
            assert_eq!(request.password, Bytes::from_static(b"secret"), "password");
            assert_eq!(request.interface_version, 0x34_u8, "interface_version");
        }
        other => panic!("expected BindReceiver, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_transceiver` golden frame (S5 section 4.1.1.5).
#[test]
fn golden_bind_transceiver() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_transceiver");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindTransceiver(ref request) => {
            assert_eq!(request.interface_version, 1_u8, "interface_version");
            assert_eq!(
                request.system_id,
                Bytes::from_static(b"DINSTAR"),
                "system_id"
            );
        }
        other => panic!("expected BindTransceiver, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_transmitter_resp` golden frame (S5 section 4.1.1.2).
#[test]
fn golden_bind_transmitter_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_transmitter_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindTransmitterResp(ref response) => {
            assert_eq!(
                response.system_id,
                Bytes::from_static(b"MC-DINSTAR"),
                "system_id"
            );
            assert!(
                response.tlvs_allowed(),
                "sc_interface_version 0x34 negotiates TLVs"
            );
        }
        other => panic!("expected BindTransmitterResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_receiver_resp` golden frame (S5 section 4.1.1.4): a failed
/// bind carries an empty body (S5 section 3.2.1.2).
#[test]
fn golden_bind_receiver_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_receiver_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindReceiverResp(ref response) => {
            assert!(
                response.system_id.is_empty(),
                "failed bind: empty system_id"
            );
            assert!(response.tlvs.is_empty(), "failed bind: no TLVs");
        }
        other => panic!("expected BindReceiverResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `bind_transceiver_resp` golden frame (S5 section 4.1.1.6).
#[test]
fn golden_bind_transceiver_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("bind_transceiver_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindTransceiverResp(ref response) => {
            assert_eq!(
                response.system_id,
                Bytes::from_static(b"MC-DINSTAR"),
                "system_id"
            );
            assert!(response.tlvs_allowed(), "sc_interface_version TLV");
        }
        other => panic!("expected BindTransceiverResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `outbind` golden frame (S5 section 4.1.1.7).
#[test]
fn golden_outbind() -> Result<(), Box<dyn Error>> {
    let frame = fixture("outbind");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::Outbind(ref outbind) => {
            assert_eq!(outbind.system_id, Bytes::from_static(b"MC"), "system_id");
            assert_eq!(outbind.password, Bytes::from_static(b"pw"), "password");
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `unbind` golden frame (S5 section 4.1.1.8).
#[test]
fn golden_unbind() -> Result<(), Box<dyn Error>> {
    let frame = fixture("unbind");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(decoded.pdu, Pdu::Unbind);
    round_trip(&decoded);
    Ok(())
}

/// Pins the `unbind_resp` golden frame (S5 section 4.1.1.9).
#[test]
fn golden_unbind_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("unbind_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(decoded.pdu, Pdu::UnbindResp);
    round_trip(&decoded);
    Ok(())
}

/// Pins the `enquire_link` golden frame (S5 section 4.1.2.1).
#[test]
fn golden_enquire_link() -> Result<(), Box<dyn Error>> {
    let frame = fixture("enquire_link");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(decoded.pdu, Pdu::EnquireLink);
    round_trip(&decoded);
    Ok(())
}

/// Pins the `enquire_link_resp` golden frame (S5 section 4.1.2.2).
#[test]
fn golden_enquire_link_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("enquire_link_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(decoded.pdu, Pdu::EnquireLinkResp);
    round_trip(&decoded);
    Ok(())
}

/// Pins the `alert_notification` golden frame (S5 section 4.1.3.1).
#[test]
fn golden_alert_notification() -> Result<(), Box<dyn Error>> {
    let frame = fixture("alert_notification");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::AlertNotification(ref alert) => {
            assert_eq!(alert.source_addr_ton, 1_u8, "source_addr_ton");
            assert_eq!(alert.source_addr_npi, 1_u8, "source_addr_npi");
            assert_eq!(
                alert.source_addr,
                Bytes::from_static(b"380501234567"),
                "source_addr"
            );
            assert_eq!(
                alert.esme_addr,
                Bytes::from_static(b"380671234567"),
                "esme_addr"
            );
            assert_eq!(alert.tlvs.len(), 1, "ms_availability_status TLV");
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the dinstar `bind_transceiver` golden frame (todo 36): the device
/// layout from the probe report with fixture numbers and ids.
#[test]
fn golden_dinstar_bind_transceiver() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-bind_transceiver");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BindTransceiver(ref request) => {
            assert_eq!(request.interface_version, 0x50_u8, "interface_version");
            assert_eq!(
                request.system_id,
                Bytes::from_static(b"fixture"),
                "system_id"
            );
        }
        other => panic!("expected BindTransceiver, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the dinstar `bind_transceiver_resp` golden frame (todo 36): status
/// 0, `system_id` "DWG" and no TLV at all (no `sc_interface_version`).
#[test]
fn golden_dinstar_bind_transceiver_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-bind_transceiver_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert_eq!(
        decoded.header.command_status,
        dsgw_smpp_codec::CommandStatus::Known(KnownStatus::EsmeRok),
        "command_status"
    );
    match decoded.pdu {
        Pdu::BindTransceiverResp(ref response) => {
            assert_eq!(response.system_id, Bytes::from_static(b"DWG"), "system_id");
            assert!(response.tlvs.is_empty(), "no TLV at all");
            assert!(!response.tlvs_allowed(), "sc_interface_version absent");
        }
        other => panic!("expected BindTransceiverResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins how the real device names the SIM of an inbound SMS: the port is the
/// whole `destination_addr`, with TON 2 and NPI 1 (decision 0001).
#[test]
fn golden_dinstar_deliver_sm_port() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-deliver_sm_port");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    let Pdu::DeliverSm(ref deliver) = decoded.pdu else {
        return Err("no deliver_sm".into());
    };
    assert_eq!(
        deliver.fields.source_addr,
        Bytes::from_static(b"79990000001")
    );
    assert_eq!(deliver.fields.dest_addr_ton, 2_u8, "dest_addr_ton");
    assert_eq!(deliver.fields.dest_addr_npi, 1_u8, "dest_addr_npi");
    assert_eq!(deliver.fields.destination_addr, Bytes::from_static(b"1"));
    assert_eq!(deliver.fields.protocol_id, 0x34_u8, "protocol_id");
    assert_eq!(deliver.fields.data_coding, 0_u8, "data_coding");
    assert_eq!(
        deliver.fields.short_message,
        Bytes::from_static(b"probe-port-1")
    );
    assert_eq!(deliver.tlvs, Vec::new(), "the device sends no TLV");
    round_trip(&decoded);
    Ok(())
}

/// Pins the dinstar `submit_sm` UCS-2 short golden frame (todo 36): TON 1,
/// NPI 1, destination "+79990000001" (12 octets), `data_coding` 8,
/// `esm_class` 0, `registered_delivery` 1, 12-octet `short_message`.
#[test]
fn golden_dinstar_submit_sm_ucs2_short() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-submit_sm_ucs2_short");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitSm(ref submit) => {
            assert_eq!(submit.fields.dest_addr_ton, 1_u8, "dest_addr_ton");
            assert_eq!(submit.fields.dest_addr_npi, 1_u8, "dest_addr_npi");
            assert_eq!(
                submit.fields.destination_addr,
                Bytes::from_static(b"+79990000001"),
                "destination_addr"
            );
            assert_eq!(submit.fields.data_coding, 8_u8, "data_coding");
            assert_eq!(submit.fields.esm_class, 0_u8, "esm_class");
            assert_eq!(
                submit.fields.registered_delivery, 1_u8,
                "registered_delivery"
            );
            assert_eq!(
                submit.fields.short_message,
                Bytes::from_static(&[
                    0x04, 0x1f, 0x04, 0x40, 0x04, 0x38, 0x04, 0x32, 0x04, 0x35, 0x04, 0x42,
                ]),
                "short_message"
            );
            assert_eq!(submit.fields.sm_length, 12_u8, "sm_length");
        }
        other => panic!("expected SubmitSm, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the dinstar `submit_sm` UCS-2 long UDH golden frame (todo 36): the
/// short frame's fields with `esm_class` 0x40 and a `short_message` that
/// starts with the UDH header `05 00 03 2A 02 01`.
#[test]
fn golden_dinstar_submit_sm_ucs2_udh8() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-submit_sm_ucs2_udh8");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitSm(ref submit) => {
            assert_eq!(submit.fields.dest_addr_ton, 1_u8, "dest_addr_ton");
            assert_eq!(submit.fields.dest_addr_npi, 1_u8, "dest_addr_npi");
            assert_eq!(
                submit.fields.destination_addr,
                Bytes::from_static(b"+79990000001"),
                "destination_addr"
            );
            assert_eq!(submit.fields.data_coding, 8_u8, "data_coding");
            assert_eq!(submit.fields.esm_class, 0x40_u8, "esm_class");
            assert_eq!(
                submit.fields.registered_delivery, 1_u8,
                "registered_delivery"
            );
            assert_eq!(
                submit.fields.short_message.get(..6),
                Some(&[0x05_u8, 0x00, 0x03, 0x2A, 0x02, 0x01][..]),
                "short_message UDH prefix"
            );
        }
        other => panic!("expected SubmitSm, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the dinstar `submit_sm_resp` golden frame (todo 36): the
/// `message_id` is a 36-character UUID.
#[test]
fn golden_dinstar_submit_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("dinstar-submit_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitSmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"01234567-89ab-cdef-0123-456789abcdef"),
                "message_id"
            );
            assert_eq!(response.message_id.len(), 36_usize, "36 characters");
        }
        other => panic!("expected SubmitSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `submit_sm` golden frame (S5 section 4.2.1.1).
#[test]
fn golden_submit_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("submit_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitSm(ref submit) => {
            assert_eq!(
                submit.fields.source_addr,
                Bytes::from_static(b"380501234567"),
                "source_addr"
            );
            assert_eq!(
                submit.fields.destination_addr,
                Bytes::from_static(b"380671234567"),
                "destination_addr"
            );
            assert_eq!(
                submit.fields.short_message,
                Bytes::from_static(b"Hello SMPP"),
                "short_message"
            );
            assert_eq!(submit.fields.sm_length, 10_u8, "sm_length");
            assert_eq!(
                submit.fields.registered_delivery, 1_u8,
                "registered_delivery"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `submit_sm_resp` golden frame (S5 section 4.2.1.2).
#[test]
fn golden_submit_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("submit_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitSmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0001"),
                "message_id"
            );
        }
        other => panic!("expected SubmitSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `submit_multi` golden frame (S5 section 4.2.3.1).
#[test]
fn golden_submit_multi() -> Result<(), Box<dyn Error>> {
    let frame = fixture("submit_multi");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitMulti(ref submit_multi) => {
            assert_eq!(submit_multi.number_of_dests, 2_u8, "number_of_dests");
            assert_eq!(submit_multi.destinations.len(), 2, "destinations");
            let sme = submit_multi.destinations.first();
            assert_eq!(
                sme.map(|entry| entry.dest_flag),
                Some(DestFlag::SmAddress),
                "SME destination flag"
            );
            assert_eq!(
                sme.map(|entry| &entry.address),
                Some(&Bytes::from_static(b"380671234567")),
                "SME destination address"
            );
            let dl = submit_multi.destinations.get(1);
            assert_eq!(
                dl.map(|entry| entry.dest_flag),
                Some(DestFlag::DistributionList),
                "distribution list destination flag"
            );
            assert_eq!(
                dl.map(|entry| &entry.address),
                Some(&Bytes::from_static(b"GROUP")),
                "distribution list name"
            );
            assert_eq!(
                submit_multi.short_message,
                Bytes::from_static(b"Mu"),
                "short_message"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `submit_multi_resp` golden frame (S5 section 4.2.3.2).
#[test]
fn golden_submit_multi_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("submit_multi_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::SubmitMultiResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0002"),
                "message_id"
            );
            assert_eq!(response.no_unsuccess, 1_u8, "no_unsuccess");
            let entry = response.unsuccess.first();
            assert_eq!(
                entry.map(|item| item.dest_addr_ton),
                Some(1_u8),
                "dest_addr_ton"
            );
            assert_eq!(
                entry.map(|item| &item.destination_addr),
                Some(&Bytes::from_static(b"380671234567")),
                "destination_addr"
            );
            assert_eq!(
                entry.map(|item| item.error_status_code),
                Some(dsgw_smpp_codec::CommandStatus::Known(
                    KnownStatus::EsmeRinvSrcAdr
                )),
                "error_status_code"
            );
        }
        other => panic!("expected SubmitMultiResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `deliver_sm` golden frame (S5 section 4.3.1.1).
#[test]
fn golden_deliver_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("deliver_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::DeliverSm(ref deliver) => {
            assert_eq!(
                deliver.fields.source_addr,
                Bytes::from_static(b"380671234567"),
                "source_addr"
            );
            assert_eq!(
                deliver.fields.short_message,
                Bytes::from_static(b"OK!!"),
                "short_message"
            );
            assert_eq!(deliver.tlvs.len(), 1, "receipted_message_id TLV");
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `deliver_sm_resp` golden frame (S5 section 4.3.1.2).
#[test]
fn golden_deliver_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("deliver_sm_resp");
    let expected: &[u8] = b"\x00\x00\x00\x11\x80\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x13\x00";
    assert_eq!(frame.as_ref(), expected, "the unused message_id is one NUL");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::DeliverSmResp(ref response) => {
            assert!(response.tlvs.is_empty(), "deliver_sm_resp: no TLVs");
        }
        other => panic!("expected DeliverSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `data_sm` golden frame (S5 section 4.2.2.1).
#[test]
fn golden_data_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("data_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::DataSm(ref data_sm) => {
            assert_eq!(
                data_sm.tlvs,
                vec![Tlv::new(
                    TlvTag::Known(KnownTag::MessagePayload),
                    Bytes::from_static(b"ABC")
                )],
                "the text is in the message_payload TLV"
            );
            assert!(data_sm.fields.short_message.is_empty(), "short_message");
            assert_eq!(data_sm.fields.data_coding, 0_u8, "data_coding");
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `data_sm_resp` golden frame (S5 section 4.2.2.2).
#[test]
fn golden_data_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("data_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::DataSmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0003"),
                "message_id"
            );
        }
        other => panic!("expected DataSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `query_sm` golden frame (S5 section 4.5.2.1).
#[test]
fn golden_query_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("query_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::QuerySm(ref query) => {
            assert_eq!(query.message_id, Bytes::from_static(b"0001"), "message_id");
            assert_eq!(
                query.source_addr,
                Bytes::from_static(b"380501234567"),
                "source_addr"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `query_sm_resp` golden frame (S5 section 4.5.2.2).
#[test]
fn golden_query_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("query_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::QuerySmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0001"),
                "message_id"
            );
            assert_eq!(
                response.final_date,
                Bytes::from_static(b"26121712000000+"),
                "final_date"
            );
            assert_eq!(response.message_state, 2_u8, "message_state DELIVERED");
            assert_eq!(response.error_code, 0_u8, "error_code");
        }
        other => panic!("expected QuerySmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `cancel_sm` golden frame (S5 section 4.5.1.1).
#[test]
fn golden_cancel_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("cancel_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::CancelSm(ref cancel) => {
            assert_eq!(cancel.message_id, Bytes::from_static(b"0001"), "message_id");
            assert_eq!(
                cancel.destination_addr,
                Bytes::from_static(b"380671234567"),
                "destination_addr"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `cancel_sm_resp` golden frame (S5 section 4.5.1.2).
#[test]
fn golden_cancel_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("cancel_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert!(
        matches!(decoded.pdu, Pdu::CancelSmResp(_)),
        "cancel_sm_resp: header only"
    );
    round_trip(&decoded);
    Ok(())
}

/// Pins the `replace_sm` golden frame (S5 section 4.5.3.1).
#[test]
fn golden_replace_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("replace_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::ReplaceSm(ref replace) => {
            assert_eq!(
                replace.message_id,
                Bytes::from_static(b"0001"),
                "message_id"
            );
            assert_eq!(
                replace.short_message,
                Bytes::from_static(b"NEW!!!"),
                "short_message"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `replace_sm_resp` golden frame (S5 section 4.5.3.2).
#[test]
fn golden_replace_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("replace_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert!(
        matches!(decoded.pdu, Pdu::ReplaceSmResp(_)),
        "replace_sm_resp: header only"
    );
    round_trip(&decoded);
    Ok(())
}

/// Pins the `broadcast_sm` golden frame (S5 section 4.4.1.1): all five
/// mandatory broadcast TLVs are present.
#[test]
fn golden_broadcast_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("broadcast_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BroadcastSm(ref broadcast) => {
            assert_eq!(broadcast.tlvs.len(), 5, "five mandatory broadcast TLVs");
            assert_eq!(
                broadcast.source_addr,
                Bytes::from_static(b"380501234567"),
                "source_addr"
            );
        }
        other => panic!("expected got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `broadcast_sm_resp` golden frame (S5 section 4.4.1.2).
#[test]
fn golden_broadcast_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("broadcast_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::BroadcastSmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0004"),
                "message_id"
            );
        }
        other => panic!("expected BroadcastSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `query_broadcast_sm` golden frame (S5 section 4.6.1.1).
#[test]
fn golden_query_broadcast_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("query_broadcast_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::QueryBroadcastSm(ref query_broadcast) => {
            assert_eq!(
                query_broadcast.message_id,
                Bytes::from_static(b"0004"),
                "message_id"
            );
            assert_eq!(query_broadcast.tlvs.len(), 1, "user_message_reference TLV");
        }
        other => panic!("expected Querygot {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `query_broadcast_sm_resp` golden frame (S5 section 4.6.1.3).
#[test]
fn golden_query_broadcast_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("query_broadcast_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::QueryBroadcastSmResp(ref response) => {
            assert_eq!(
                response.message_id,
                Bytes::from_static(b"0004"),
                "message_id"
            );
            assert_eq!(response.tlvs.len(), 3, "three broadcast response TLVs");
        }
        other => panic!("expected QueryBroadcastSmResp, got {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `cancel_broadcast_sm` golden frame (S5 section 4.6.2.1).
#[test]
fn golden_cancel_broadcast_sm() -> Result<(), Box<dyn Error>> {
    let frame = fixture("cancel_broadcast_sm");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    match decoded.pdu {
        Pdu::CancelBroadcastSm(ref cancel_broadcast) => {
            assert_eq!(
                cancel_broadcast.message_id,
                Bytes::from_static(b"0004"),
                "message_id"
            );
            assert_eq!(cancel_broadcast.tlvs.len(), 1, "broadcast_content_type TLV");
        }
        other => panic!("expected Cancelgot {other:?}"),
    }
    round_trip(&decoded);
    Ok(())
}

/// Pins the `cancel_broadcast_sm_resp` golden frame (S5 section 4.6.2.3).
#[test]
fn golden_cancel_broadcast_sm_resp() -> Result<(), Box<dyn Error>> {
    let frame = fixture("cancel_broadcast_sm_resp");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN)?;
    assert!(
        matches!(decoded.pdu, Pdu::CancelBroadcastSmResp(_)),
        "cancel_broadcast_sm_resp: header only"
    );
    round_trip(&decoded);
    Ok(())
}

/// Round-trips one decoded PDU: `encode_pdu` then `decode_pdu` must return
/// the identical [`Command`] (decode -> encode is the identity).
fn round_trip(decoded: &Command) {
    let mut out = BytesMut::new();
    encode_pdu(decoded, &mut out, EncodeOptions::tlvs())
        .unwrap_or_else(|error| panic!("encode: {error}"));
    let redecoded =
        decode_pdu(&out, MAX_PDU_LEN).unwrap_or_else(|error| panic!("re-decode: {error}"));
    assert_eq!(&redecoded, decoded, "round trip identity");
}

/// Pins that a corrupted frame (the sequence number's bit 31 flipped) no
/// longer round-trips: the round trip is not vacuous.
#[test]
fn round_trip_helper_rejects_corruption() {
    let frame = fixture("enquire_link");
    let decoded = decode_pdu(&frame, MAX_PDU_LEN).unwrap_or_else(|error| panic!("decode: {error}"));
    assert_eq!(decoded.pdu, Pdu::EnquireLink);
    let mut out = BytesMut::new();
    encode_pdu(&decoded, &mut out, EncodeOptions::tlvs())
        .unwrap_or_else(|error| panic!("encode: {error}"));
    // Flip bit 31 of the sequence number (the first octet of the last
    // four): the re-decoded frame carries a different sequence number, so
    // the round trip is not the identity.
    let mut tail = out.split_off(12);
    let rest = tail.split_off(1);
    let flipped = tail.first().copied().unwrap_or(0_u8) ^ 0x80_u8;
    let mut corrupted = out;
    corrupted.put_u8(flipped);
    corrupted.put_slice(&rest);
    let redecoded =
        decode_pdu(&corrupted, MAX_PDU_LEN).unwrap_or_else(|error| panic!("re-decode: {error}"));
    assert_ne!(
        redecoded.header.sequence_number, decoded.header.sequence_number,
        "corrupted frame must differ"
    );
}
