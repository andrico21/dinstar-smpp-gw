//! The record of one inbound PDU in the probe report (§R14, Metis M18).
//!
//! Numbers and message texts never reach the report: addresses become a
//! salted hash, texts become their length, and in the PDU hex both are `00`.

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    AlertNotification, Command, EncodeOptions, MessageFields, Pdu, Tlv, encode_pdu_with_length,
    esm_class_udhi,
};
use dsgw_sms::{
    MessageState, Receipt, ReceiptState, decode_ia5, decode_latin1, decode_unpacked,
    decode_utf16be, parse_receipt_text,
};

use crate::probe::{
    InboundFields, InboundRecord, SmppReport, TlvRecord, hex_encode, is_address_like,
    is_payload_tag, link::Recorder, report::ReceiptRecord, runner::Redactor,
};

/// The two octets that mark a redacted range while the PDU is encoded.
const FILL: [u8; 2] = [0x41_u8, 0x42_u8];

/// Records one inbound PDU, and the receipt it carries (§R14).
pub(crate) fn record_inbound(frame: &Command, recorder: &Recorder, report: &mut SmppReport) {
    let redactor = &recorder.redactor;
    let (command, fields, tlvs) = match &frame.pdu {
        Pdu::DeliverSm(sm) => (
            "deliver_sm".to_owned(),
            Some(message_fields(&sm.fields, &sm.tlvs, redactor)),
            sm.tlvs.as_slice(),
        ),
        Pdu::DataSm(sm) => (
            "data_sm".to_owned(),
            Some(message_fields(&sm.fields, &sm.tlvs, redactor)),
            sm.tlvs.as_slice(),
        ),
        Pdu::AlertNotification(alert) => (
            "alert_notification".to_owned(),
            Some(alert_fields(alert, redactor)),
            alert.tlvs.as_slice(),
        ),
        Pdu::EnquireLink => ("enquire_link".to_owned(), None, [].as_slice()),
        Pdu::GenericNack => ("generic_nack".to_owned(), None, [].as_slice()),
        Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::BindTransceiver(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::Unbind
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
        | Pdu::SubmitSm(_)
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSmResp(_)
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
        | _ => (
            format!("{:#010x}", frame.pdu.command_id_raw()),
            None,
            [].as_slice(),
        ),
    };
    if let Some(receipt) = message_of(&frame.pdu)
        .filter(|(message, _tlvs)| is_receipt(message.esm_class))
        .map(|(message, receipt_tlvs)| receipt_record(message, receipt_tlvs, report, redactor))
    {
        report.receipts.push(receipt);
    }
    report.inbound.push(InboundRecord {
        command,
        fields,
        tlvs: tlvs.iter().map(|tlv| tlv_record(tlv, redactor)).collect(),
        pdu_hex_redacted: redacted_hex(frame, redactor),
        dest_addr_matches_line_msisdn: message_of(&frame.pdu)
            .map(|(message, _tlvs)| names_a_line(&message.destination_addr, &recorder.msisdns)),
    });
}

/// Whether `esm_class` marks a delivery receipt or an intermediate
/// notification (S5 section 4.7.12).
pub(crate) const fn is_receipt(esm_class: u8) -> bool {
    matches!(esm_class & 0x3C_u8, 0x04_u8 | 0x20_u8)
}

/// The fields and TLVs of a PDU that carries a message.
const fn message_of(pdu: &Pdu) -> Option<(&MessageFields, &[Tlv])> {
    match pdu {
        Pdu::DeliverSm(sm) => Some((&sm.fields, sm.tlvs.as_slice())),
        Pdu::DataSm(sm) => Some((&sm.fields, sm.tlvs.as_slice())),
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
        | _ => None,
    }
}

/// Whether `address` is the number of a configured line, with or without `+`.
fn names_a_line(address: &[u8], msisdns: &[String]) -> bool {
    let digits = without_plus(address);
    msisdns
        .iter()
        .any(|msisdn| without_plus(msisdn.as_bytes()) == digits)
}

/// The address without its leading `+`.
fn without_plus(address: &[u8]) -> &[u8] {
    address.strip_prefix(b"+").unwrap_or(address)
}

/// The redacted form of an address: length, TON/NPI and the salted hash of
/// its digits, so that `+7...` and `7...` show the same hash.
///
/// A numeric address that is no phone number but a port of the gateway
/// (TON 2 = SMS-SUBMIT routing, NPI 1 = ISDN, value 0..=31 per §R6.1) stays
/// readable, because decision 0001 needs it.
pub(crate) fn redacted_address(redactor: &Redactor, address: &[u8], ton: u8, npi: u8) -> String {
    if ton == 2_u8 && npi == 1_u8 && is_port_index(address) {
        return format!("<port {}, {ton}/{npi}>", String::from_utf8_lossy(address));
    }
    let hash = redactor.hash(without_plus(address));
    format!("<{}, {ton}/{npi}, {hash}>", address.len())
}

/// Whether `address` is the decimal port index of a SIM line (0..=31, §R6.1).
fn is_port_index(address: &[u8]) -> bool {
    !address.is_empty()
        && address.iter().all(u8::is_ascii_digit)
        && address
            .iter()
            .try_fold(0_u32, |value, byte| {
                value
                    .checked_mul(10_u32)?
                    .checked_add(u32::from(byte.wrapping_sub(b'0')))
            })
            .is_some_and(|value| value <= 31_u32)
}

/// The recorded fields of a `deliver_sm` or `data_sm`.
fn message_fields(message: &MessageFields, tlvs: &[Tlv], redactor: &Redactor) -> InboundFields {
    InboundFields {
        service_type: String::from_utf8_lossy(&message.service_type).into_owned(),
        source_addr_ton: message.source_addr_ton,
        source_addr_npi: message.source_addr_npi,
        source_addr: redacted_address(
            redactor,
            &message.source_addr,
            message.source_addr_ton,
            message.source_addr_npi,
        ),
        dest_addr_ton: message.dest_addr_ton,
        dest_addr_npi: message.dest_addr_npi,
        destination_addr: redacted_address(
            redactor,
            &message.destination_addr,
            message.dest_addr_ton,
            message.dest_addr_npi,
        ),
        esm_class: message.esm_class,
        protocol_id: message.protocol_id,
        priority_flag: message.priority_flag,
        registered_delivery: message.registered_delivery,
        data_coding: message.data_coding,
        sm_length: message.sm_length,
        short_message: redacted_text(message, &message.short_message, redactor),
        message_payload: tlvs
            .iter()
            .find_map(Tlv::message_payload)
            .map(|payload| redacted_text(message, payload, redactor)),
    }
}

/// The recorded fields of an `alert_notification`: `source_addr` is the phone,
/// `esme_addr` the requester.
fn alert_fields(alert: &AlertNotification, redactor: &Redactor) -> InboundFields {
    InboundFields {
        source_addr_ton: alert.source_addr_ton,
        source_addr_npi: alert.source_addr_npi,
        source_addr: redacted_address(
            redactor,
            &alert.source_addr,
            alert.source_addr_ton,
            alert.source_addr_npi,
        ),
        dest_addr_ton: alert.esme_addr_ton,
        dest_addr_npi: alert.esme_addr_npi,
        destination_addr: redacted_address(
            redactor,
            &alert.esme_addr,
            alert.esme_addr_ton,
            alert.esme_addr_npi,
        ),
        ..InboundFields::default()
    }
}

/// The record of one TLV: an address-like value becomes its salted hash, a
/// `message_payload` only its length.
fn tlv_record(tlv: &Tlv, redactor: &Redactor) -> TlvRecord {
    let tag = tlv.tag_raw();
    let address_like = is_address_like(tag);
    TlvRecord {
        tag,
        len: tlv.value.len(),
        value_hex: (!address_like && !is_payload_tag(tag)).then(|| hex_encode(&tlv.value)),
        value_redacted: address_like
            .then(|| format!("<{}, {}>", tlv.value.len(), redactor.hash(&tlv.value))),
    }
}

/// The record of the receipt in `message` (§R14 step 5).
///
/// The line is the one whose send test got the same message id.
fn receipt_record(
    message: &MessageFields,
    tlvs: &[Tlv],
    report: &SmppReport,
    redactor: &Redactor,
) -> ReceiptRecord {
    let body = tlvs
        .iter()
        .find_map(Tlv::message_payload)
        .unwrap_or(&message.short_message);
    // Read exactly as the daemon reads it (`dsgw_core` inbound), whatever
    // `data_coding` says: the report must show what the daemon would see.
    let parsed = parse_receipt_text(&String::from_utf8_lossy(body));
    let message_state = tlvs.iter().find_map(|tlv| tlv.message_state().ok());
    let state = message_state.map_or(parsed.state, |raw| {
        Receipt::state_from_message_state(MessageState::from_raw(raw))
    });
    let id = tlvs
        .iter()
        .find_map(|tlv| tlv.receipted_message_id().ok().map(str::to_owned))
        .or(parsed.id);
    let line = report
        .sends
        .iter()
        .find(|send| id.as_deref() == Some(send.message_id.as_str()))
        .map_or_else(String::new, |send| send.line.clone());
    ReceiptRecord {
        line,
        receipted_message_id: id,
        message_state,
        is_final: matches!(state, ReceiptState::Delivered | ReceiptState::Failed),
        state: format!("{state:?}"),
        stat: short_code(parsed.stat),
        err: short_code(parsed.err),
        text: redacted_text(message, body, redactor),
    }
}

/// The `stat:` or `err:` of a receipt, when it is what the standard says: a
/// short code. Anything longer could be private and is left out.
///
/// A purely numeric value is a number, not a code: only 1-3 digits (the
/// `err:` network code of Appendix B) stay.
fn short_code(value: Option<String>) -> Option<String> {
    value.filter(|code| {
        (1_usize..=7_usize).contains(&code.len())
            && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && !(code.bytes().all(|byte| byte.is_ascii_digit()) && code.len() > 3_usize)
    })
}

/// The text of `octets` when the report may show it, else its length.
fn redacted_text(message: &MessageFields, octets: &[u8], redactor: &Redactor) -> String {
    kept_text(message, octets, redactor).unwrap_or_else(|| format!("<{} bytes>", octets.len()))
}

/// The decoded text of `octets`, when it is a probe marker or a text the
/// probe has sent.
fn kept_text(message: &MessageFields, octets: &[u8], redactor: &Redactor) -> Option<String> {
    let text = decode_user_data(message.data_coding, octets);
    redactor.is_kept(&text).then_some(text)
}

/// Decodes the user data of a message to text (§R4.10).
fn decode_user_data(data_coding: u8, user_data: &[u8]) -> String {
    match data_coding {
        1_u8 => decode_ia5(user_data),
        3_u8 => decode_latin1(user_data),
        0_u8 | 4_u8..=7_u8 => decode_unpacked(user_data),
        8_u8..=15_u8 => decode_utf16be(user_data).unwrap_or_default(),
        _ => String::new(),
    }
}

/// The hex of the whole PDU with every number and message text as `00`.
///
/// The PDU is encoded twice, each time with another octet in all redacted
/// places: where the two differ, the report shows `00`. The real octets are
/// never encoded.
fn redacted_hex(frame: &Command, redactor: &Redactor) -> String {
    let [first, second] = FILL.map(|fill| encoded(&filled(frame, redactor, fill)));
    let octets: Vec<u8> = first
        .iter()
        .zip(&second)
        .map(|(one, other)| if one == other { *one } else { 0_u8 })
        .collect();
    hex_encode(&octets)
}

/// The wire form of `command`, empty when it cannot be encoded.
fn encoded(command: &Command) -> Vec<u8> {
    let mut out = BytesMut::new();
    encode_pdu_with_length(command, &mut out, EncodeOptions::tlvs())
        .map_or_else(|_error| Vec::new(), |()| out.to_vec())
}

/// `frame` with `fill` in place of every octet that must not be shown.
fn filled(frame: &Command, redactor: &Redactor, fill: u8) -> Command {
    let mut command = frame.clone();
    let command_id = command.pdu.command_id_raw();
    match &mut command.pdu {
        Pdu::DeliverSm(sm) => fill_message(&mut sm.fields, &mut sm.tlvs, redactor, fill),
        Pdu::DataSm(sm) => fill_message(&mut sm.fields, &mut sm.tlvs, redactor, fill),
        Pdu::AlertNotification(alert) => {
            alert.source_addr = same_length(&alert.source_addr, 0_usize, fill);
            alert.esme_addr = same_length(&alert.esme_addr, 0_usize, fill);
            fill_tlvs(&mut alert.tlvs, false, fill);
        }
        Pdu::Unknown {
            command_id: _,
            body,
        } => *body = same_length(body, 0_usize, fill),
        Pdu::EnquireLink | Pdu::Unbind | Pdu::GenericNack => {}
        Pdu::BindTransmitter(_)
        | Pdu::BindReceiver(_)
        | Pdu::BindTransceiver(_)
        | Pdu::BindTransmitterResp(_)
        | Pdu::BindReceiverResp(_)
        | Pdu::BindTransceiverResp(_)
        | Pdu::Outbind(_)
        | Pdu::UnbindResp
        | Pdu::EnquireLinkResp
        | Pdu::SubmitSm(_)
        | Pdu::SubmitSmResp(_)
        | Pdu::SubmitMulti(_)
        | Pdu::SubmitMultiResp(_)
        | Pdu::DeliverSmResp(_)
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
        | _ => {
            command.pdu = Pdu::Unknown {
                command_id,
                body: Bytes::new(),
            };
        }
    }
    command
}

/// Fills the addresses and texts of a message. A user data header stays: it
/// holds only the part numbers.
fn fill_message(message: &mut MessageFields, tlvs: &mut [Tlv], redactor: &Redactor, fill: u8) {
    let keep_payload = tlvs
        .iter()
        .find_map(Tlv::message_payload)
        .is_some_and(|payload| kept_text(message, payload, redactor).is_some());
    fill_tlvs(tlvs, keep_payload, fill);
    message.source_addr = same_length(&message.source_addr, 0_usize, fill);
    message.destination_addr = same_length(&message.destination_addr, 0_usize, fill);
    if kept_text(message, &message.short_message, redactor).is_none() {
        let header = match message.short_message.first() {
            Some(length) if esm_class_udhi(message.esm_class) => {
                usize::from(*length).saturating_add(1_usize)
            }
            Some(_) | None => 0_usize,
        };
        message.short_message = same_length(&message.short_message, header, fill);
    }
}

/// Fills the values of the address-like TLVs and of the message text.
fn fill_tlvs(tlvs: &mut [Tlv], keep_payload: bool, fill: u8) {
    for tlv in tlvs {
        let tag = tlv.tag_raw();
        if is_address_like(tag) || (is_payload_tag(tag) && !keep_payload) {
            tlv.value = same_length(&tlv.value, 0_usize, fill);
        }
    }
}

/// `octets` with `fill` from position `keep` on.
fn same_length(octets: &[u8], keep: usize, fill: u8) -> Bytes {
    octets
        .iter()
        .enumerate()
        .map(|(index, octet)| if index < keep { *octet } else { fill })
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use bytes::Bytes;
    use dsgw_smpp_codec::{
        AlertNotification, Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand,
        KnownStatus, MessageFields, Pdu, Tlv, TlvTag,
    };
    use dsgw_sms::encode_unpacked;

    use super::{hex_encode, is_receipt, record_inbound, redacted_address, without_plus};
    use crate::probe::{
        SmppReport,
        link::Recorder,
        runner::{ProbeError, Redactor},
    };

    /// The `ProbeError` of a failed redactor as a boxed error.
    fn probe_error(error: ProbeError) -> Box<dyn Error> {
        Box::new(error)
    }

    /// A `deliver_sm` command carrying `fields` and `tlvs`.
    fn deliver(fields: MessageFields, tlvs: Vec<Tlv>) -> Command {
        let header = Header::new(
            0_u32,
            CommandId::from_raw(KnownCommand::DeliverSm.raw()),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        );
        Command::new(header, Pdu::DeliverSm(DeliverSm::new(fields, tlvs)))
    }

    /// A `deliver_sm` command with `esm_class` and the receipt body in
    /// `short_message`.
    fn deliver_with(esm_class: u8, short_message: Bytes, tlvs: Vec<Tlv>) -> Command {
        let fields = MessageFields::new(
            Bytes::new(),
            1_u8,
            1_u8,
            Bytes::from_static(b"12345"),
            1_u8,
            1_u8,
            Bytes::from_static(b"54321"),
            esm_class,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            u8::try_from(short_message.len()).unwrap_or_default(),
            short_message,
        );
        deliver(fields, tlvs)
    }

    /// A recorder with a fresh redactor and no lines.
    fn recorder() -> Result<Recorder, Box<dyn Error>> {
        Ok(Recorder {
            redactor: Redactor::new().map_err(probe_error)?,
            msisdns: Vec::new(),
        })
    }

    /// Pins that `is_receipt` reads the message-type bits (the 0x3C mask).
    ///
    /// The receipt message types 0x04 (MC delivery receipt) and 0x20
    /// (intermediate notification) are receipts; the UDHI bit 0x40 and the
    /// mobile-originated type 0x00 are not.
    ///
    /// # Panics
    ///
    /// When a message type is misclassified.
    #[test]
    fn is_receipt_reads_the_message_type_bits() {
        assert!(is_receipt(0x04_u8), "MC delivery receipt");
        assert!(is_receipt(0x20_u8), "intermediate notification");
        assert!(
            is_receipt(0x60_u8),
            "intermediate notification with the UDHI bit"
        );
        assert!(is_receipt(0x44_u8), "MC delivery receipt with the UDHI bit");
        assert!(!is_receipt(0x00_u8), "mobile-originated");
        assert!(!is_receipt(0x02_u8), "response path only");
        assert!(!is_receipt(0x08_u8), "SME delivery acknowledgement");
        assert!(!is_receipt(0x10_u8), "manual acknowledgement");
        assert!(!is_receipt(0x40_u8), "UDHI bit only");
        assert!(!is_receipt(0xC0_u8), "message mode bits only");
    }

    /// Pins that `record_inbound` pushes a `ReceiptRecord` only for a receipt
    /// message type: `esm_class` 0x04 is a receipt, `esm_class` 0x40 (UDHI)
    /// is not.
    ///
    /// # Panics
    ///
    /// When the classification changes.
    #[test]
    fn record_inbound_classifies_receipts_by_the_message_type() -> Result<(), Box<dyn Error>> {
        let udhi = deliver_with(0x40_u8, Bytes::from_static(b"hello"), Vec::new());
        let mut udhi_report = SmppReport::default();
        record_inbound(&udhi, &recorder()?, &mut udhi_report);
        assert!(
            udhi_report.receipts.is_empty(),
            "esm_class 0x40 is no receipt"
        );

        let receipt = deliver_with(0x04_u8, Bytes::from_static(b"hello"), Vec::new());
        let mut receipt_report = SmppReport::default();
        record_inbound(&receipt, &recorder()?, &mut receipt_report);
        assert_eq!(
            receipt_report.receipts.len(),
            1,
            "esm_class 0x04 is a receipt"
        );
        Ok(())
    }

    /// Pins that a receipt body is read as the daemon reads it, as UTF-8: the
    /// `_` of the message id is no `_` in the GSM 7-bit table of
    /// `data_coding` 0.
    ///
    /// # Panics
    ///
    /// When the body is decoded with `data_coding`.
    #[test]
    fn receipt_record_reads_the_body_like_the_daemon() -> Result<(), Box<dyn Error>> {
        let text = "id:abc_123 sub:001 dlvrd:001 submit date:2512290000 done date:2512290000 stat:DELIVRD err:000";
        let frame = deliver_with(0x04_u8, Bytes::from_static(text.as_bytes()), Vec::new());
        let mut report = SmppReport::default();
        record_inbound(&frame, &recorder()?, &mut report);
        let receipt = report.receipts.first().ok_or("no receipt")?;
        assert_eq!(receipt.receipted_message_id.as_deref(), Some("abc_123"));
        assert_eq!(receipt.state, "Delivered");
        Ok(())
    }

    /// Pins that the receipt text is kept when the probe sent it and redacted
    /// (its length) otherwise.
    ///
    /// # Panics
    ///
    /// When the redaction of the receipt text changes.
    #[test]
    fn receipt_record_keeps_a_probe_sent_text() -> Result<(), Box<dyn Error>> {
        let text = "id:abc123 sub:001 dlvrd:001 submit date:2512290000 done date:2512290000 stat:DELIVRD err:000";
        let body = encode_unpacked(text);
        let frame = deliver_with(0x04_u8, Bytes::from(body.clone()), Vec::new());

        let mut kept_recorder = recorder()?;
        kept_recorder.redactor.register_test_text(text);
        let mut kept_report = SmppReport::default();
        record_inbound(&frame, &kept_recorder, &mut kept_report);
        let kept = kept_report.receipts.first().ok_or("no receipt")?;
        assert_eq!(kept.text, text, "a probe-sent text is kept");

        let redacted_recorder = recorder()?;
        let mut redacted_report = SmppReport::default();
        record_inbound(&frame, &redacted_recorder, &mut redacted_report);
        let redacted = redacted_report.receipts.first().ok_or("no receipt")?;
        assert_eq!(
            redacted.text,
            format!("<{} bytes>", body.len()),
            "an unknown text is redacted"
        );
        Ok(())
    }

    /// The report names why the gateway failed (`stat`, `err`), and drops a
    /// value that is no short code: it could hold a number or a text.
    ///
    /// # Panics
    ///
    /// When a reason is lost or a private value is shown.
    #[test]
    fn a_receipt_names_its_reason_and_nothing_private() -> Result<(), Box<dyn Error>> {
        for (text, stat, err) in [
            ("id:a stat:UNDELIV err:005", Some("UNDELIV"), Some("005")),
            ("id:a stat:DELIVRD", Some("DELIVRD"), None),
            ("id:a stat: err:", None, None),
            ("id:a stat:+7999123 err:79991234", None, None),
            ("id:a stat:UNDELIV err:7999123", Some("UNDELIV"), None),
            ("id:a stat:UNDELIV err:799912", Some("UNDELIV"), None),
            ("id:a stat:UNDELIV err:no route", Some("UNDELIV"), None),
        ] {
            let frame = deliver_with(0x04_u8, Bytes::from_static(text.as_bytes()), Vec::new());
            let mut report = SmppReport::default();
            record_inbound(&frame, &recorder()?, &mut report);
            let receipt = report.receipts.first().ok_or("no receipt")?;
            assert_eq!(receipt.stat.as_deref(), stat, "{text}");
            assert_eq!(receipt.err.as_deref(), err, "{text}");
        }
        Ok(())
    }

    /// A port of the gateway stays readable, everything else is hashed: the
    /// port branch reads the TON/NPI and the value, and the hashed form keeps
    /// its length and its hash.
    ///
    /// # Panics
    ///
    /// When a port is hidden, a number is shown, or the hash is lost.
    #[test]
    fn only_a_port_is_readable_in_an_address() -> Result<(), Box<dyn Error>> {
        let redactor = Redactor::new()?;
        for (address, shown) in [
            ("0", "<port 0, 2/1>"),
            ("15", "<port 15, 2/1>"),
            ("31", "<port 31, 2/1>"),
        ] {
            assert_eq!(
                redacted_address(&redactor, address.as_bytes(), 2_u8, 1_u8),
                shown
            );
        }
        // A port over the index limit, and an alphanumeric TON: no port.
        for (address, ton, npi) in [("32", 2_u8, 1_u8), ("12", 5_u8, 1_u8), ("12", 2_u8, 0_u8)] {
            let shown = redacted_address(&redactor, address.as_bytes(), ton, npi);
            assert!(!shown.contains("port"), "{address}: {shown}");
        }
        for hidden in ["", "112", "+7", "MTS", "A1", "79991234567"] {
            let shown = redacted_address(&redactor, hidden.as_bytes(), 2_u8, 1_u8);
            assert!(!shown.contains("port"), "{hidden}: {shown}");
            assert!(
                hidden.is_empty() || !shown.contains(&format!("<{hidden}")),
                "{hidden}: {shown}"
            );
            assert!(
                shown.contains(&format!("<{}, 2/1, ", hidden.len())),
                "{hidden}: {shown}"
            );
            assert!(
                shown.contains(&redactor.hash(without_plus(hidden.as_bytes()))),
                "{hidden}: {shown}"
            );
        }
        Ok(())
    }

    /// The report after one inbound `pdu` with sequence 7.
    fn recorded(pdu: Pdu) -> Result<SmppReport, Box<dyn Error>> {
        let header = Header::new(
            0_u32,
            CommandId::from_raw(pdu.command_id_raw()),
            CommandStatus::Known(KnownStatus::EsmeRok),
            7_u32,
        );
        let mut report = SmppReport::default();
        record_inbound(&Command::new(header, pdu), &line_recorder()?, &mut report);
        Ok(report)
    }

    /// A recorder for the line `+79990000001`.
    fn line_recorder() -> Result<Recorder, Box<dyn Error>> {
        Ok(Recorder {
            redactor: Redactor::new()?,
            msisdns: vec!["+79990000001".to_owned()],
        })
    }

    /// A `deliver_sm` from `+4912` to `+79990000001`.
    fn deliver_pdu(esm_class: u8, short_message: &[u8], tlvs: Vec<Tlv>) -> Pdu {
        deliver_to(b"+79990000001", esm_class, short_message, tlvs)
    }

    /// A `deliver_sm` from `+4912` to `destination_addr`.
    fn deliver_to(
        destination_addr: &[u8],
        esm_class: u8,
        short_message: &[u8],
        tlvs: Vec<Tlv>,
    ) -> Pdu {
        let fields = MessageFields::new(
            Bytes::new(),
            1_u8,
            1_u8,
            Bytes::from_static(b"+4912"),
            1_u8,
            1_u8,
            Bytes::copy_from_slice(destination_addr),
            esm_class,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            0_u8,
            0_u8,
            0_u8,
            0_u8,
            u8::try_from(short_message.len()).unwrap_or(u8::MAX),
            Bytes::copy_from_slice(short_message),
        );
        Pdu::DeliverSm(DeliverSm::new(fields, tlvs))
    }

    /// A TLV with a raw tag.
    fn tlv(tag: u16, value: &'static [u8]) -> Tlv {
        Tlv::new(TlvTag::from_raw(tag), Bytes::from_static(value))
    }

    /// Pins the whole redacted frame: numbers and text are `00`, the user data
    /// header, the lengths and a harmless TLV stay.
    ///
    /// # Panics
    ///
    /// When an octet changes.
    #[test]
    fn the_hex_hides_numbers_and_text_only() -> Result<(), Box<dyn Error>> {
        let sms = deliver_pdu(
            0x40_u8,
            b"\x05\x00\x03\x2A\x02\x01hi",
            vec![tlv(0x0381_u16, b"\x01+4912"), tlv(0x0204_u16, b"\x00\x09")],
        );
        let report = recorded(sms)?;
        let record = report.inbound.first().ok_or("no record")?;
        let expected = [
            "0000004a000000050000000000000007", // header: 74 octets, deliver_sm
            "00",                               // service_type
            "0101000000000000",                 // source: TON 1, NPI 1, 5 octets, NUL
            "010100000000000000000000000000",   // destination: 12 octets, NUL
            "4000000000",                       // esm_class ... validity_period
            "0000000008",                       // registered_delivery ... sm_length
            "0500032a02010000",                 // the user data header, then the text
            "03810006000000000000",             // callback_num
            "020400020009",                     // user_message_reference
        ];
        assert_eq!(record.pdu_hex_redacted, expected.concat());
        Ok(())
    }

    /// Pins what a TLV shows: a harmless one its value, an address-like one
    /// a hash that is the same for the same value.
    ///
    /// # Panics
    ///
    /// When a value is shown, or equal values cannot be told.
    #[test]
    fn an_address_like_tlv_shows_only_its_hash() -> Result<(), Box<dyn Error>> {
        let report = recorded(deliver_pdu(
            0_u8,
            b"",
            vec![
                tlv(0x1401_u16, b"79990000001"),
                tlv(0x1402_u16, b"79990000001"),
                tlv(0x1403_u16, b"79990000002"),
                tlv(0x0204_u16, b"\x00\x09"),
            ],
        ))?;
        let record = report.inbound.first().ok_or("no record")?;
        let [one, same, other, harmless] = record.tlvs.as_slice() else {
            return Err("four TLVs expected".into());
        };
        assert_eq!(one.value_hex, None);
        assert!(one.value_redacted.is_some(), "the hash is shown");
        assert_eq!(one.value_redacted, same.value_redacted);
        assert_ne!(one.value_redacted, other.value_redacted);
        assert_eq!(harmless.value_hex.as_deref(), Some("0009"));
        assert_eq!(harmless.value_redacted, None);
        Ok(())
    }

    /// Pins the record of a receipt: the id and the state are read from the
    /// text, the text itself is not shown.
    ///
    /// # Panics
    ///
    /// When the receipt is lost or shows its text.
    #[test]
    fn a_receipt_is_recorded_without_its_text() -> Result<(), Box<dyn Error>> {
        let text = b"id:ab-1 sub:001 dlvrd:001 submit date:2612290101 done date:2612290102 stat:DELIVRD err:000 text:secret";
        let report = recorded(deliver_pdu(0x04_u8, text, Vec::new()))?;
        let [receipt] = report.receipts.as_slice() else {
            return Err("one receipt expected".into());
        };
        assert_eq!(receipt.receipted_message_id.as_deref(), Some("ab-1"));
        assert_eq!(receipt.state, "Delivered");
        assert_eq!(receipt.message_state, None);
        assert_eq!(receipt.text, format!("<{} bytes>", text.len()));

        let plain = recorded(deliver_pdu(0_u8, text, Vec::new()))?;
        assert!(plain.receipts.is_empty(), "a normal SMS is no receipt");
        Ok(())
    }

    /// Pins that the text of a `message_payload` is recorded like a
    /// `short_message`: a marker is kept, any other text is not.
    ///
    /// # Panics
    ///
    /// When a text is shown or the marker is lost.
    #[test]
    fn a_message_payload_is_recorded_redacted() -> Result<(), Box<dyn Error>> {
        for (text, shown, kept) in [
            (b"probe-port-3".as_slice(), "probe-port-3", true),
            (b"secret".as_slice(), "<6 bytes>", false),
        ] {
            let payload = Tlv::new(TlvTag::from_raw(0x0424_u16), Bytes::from_static(text));
            let report = recorded(deliver_pdu(0_u8, b"", vec![payload]))?;
            let record = report.inbound.first().ok_or("no record")?;
            let fields = record.fields.as_ref().ok_or("no fields")?;
            assert_eq!(fields.message_payload.as_deref(), Some(shown));
            let text_hex = hex_encode(text);
            if kept {
                assert!(
                    record.pdu_hex_redacted.contains(&text_hex),
                    "a kept marker stays in the hex"
                );
            } else {
                assert!(
                    !record.pdu_hex_redacted.contains(&text_hex),
                    "the hex shows no text"
                );
            }
        }
        Ok(())
    }

    /// Pins that a line is found with and without the leading `+`, that a
    /// number of no line is `false`, and that an `alert_notification` and an
    /// `enquire_link` name none.
    ///
    /// # Panics
    ///
    /// When a line is missed or invented.
    #[test]
    fn the_line_is_found_with_and_without_plus() -> Result<(), Box<dyn Error>> {
        let with_plus = recorded(deliver_pdu(0_u8, b"", Vec::new()))?;
        let first = with_plus.inbound.first().ok_or("no record")?;
        assert_eq!(first.dest_addr_matches_line_msisdn, Some(true));

        let without_plus = recorded(deliver_to(b"79990000001", 0_u8, b"", Vec::new()))?;
        let second = without_plus.inbound.first().ok_or("no record")?;
        assert_eq!(second.dest_addr_matches_line_msisdn, Some(true));

        let other_line = recorded(deliver_to(b"+79990000002", 0_u8, b"", Vec::new()))?;
        let third = other_line.inbound.first().ok_or("no record")?;
        assert_eq!(third.dest_addr_matches_line_msisdn, Some(false));

        let alert = AlertNotification::new(
            1_u8,
            1_u8,
            Bytes::from_static(b"79990000001"),
            1_u8,
            1_u8,
            Bytes::from_static(b"x"),
            Vec::new(),
        );
        for pdu in [Pdu::AlertNotification(alert), Pdu::EnquireLink] {
            let report = recorded(pdu)?;
            let record = report.inbound.first().ok_or("no record")?;
            assert_eq!(record.dest_addr_matches_line_msisdn, None);
        }
        Ok(())
    }
}
