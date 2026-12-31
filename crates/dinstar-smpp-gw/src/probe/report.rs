//! The probe report types (§R14): the JSON report shapes written by
//! `probe smpp` and `probe telegram-tls`.
//!
//! Every type is `Serialize` (the report file is JSON) and `#[non_exhaustive]`
//! (the workspace lint `exhaustive_structs`). The redaction (§R14, Metis M18)
//! happens in the runner: address octets and address-like TLV values become
//! `"<len, ton/npi, sha256-8 salted>"` and the user-data bytes become their
//! length unless the decoded text is a probe marker or a probe-sent test text.

use core::fmt;
use std::collections::HashMap;

use serde::Serialize;

/// The SMPP probe report (§R14): `bind`, `enquire_link_rtt_ms`, `inbound[]`,
/// `sends[]`, `receipts[]`, `observations`.
#[derive(Clone, Debug, Default, Serialize)]
#[non_exhaustive]
pub(crate) struct SmppReport {
    /// Why the probe ended early; the rest of the report holds what it saw
    /// until then.
    pub error: Option<String>,
    /// Why the wait for inbound SMS ended early, for example because the
    /// gateway closed the connection.
    pub wait_error: Option<String>,
    /// Why the wait for receipts ended early.
    pub receipts_error: Option<String>,
    /// The bind attempts, in order.
    pub bind: Vec<BindAttempt>,
    /// The `enquire_link` round-trip times, in milliseconds.
    pub enquire_link_rtt_ms: Vec<u64>,
    /// The inbound PDUs, in arrival order.
    pub inbound: Vec<InboundRecord>,
    /// The send-test submissions.
    pub sends: Vec<SendRecord>,
    /// The delivery receipts.
    pub receipts: Vec<ReceiptRecord>,
    /// The computed observations.
    pub observations: Observations,
}

/// One bind attempt (§R14).
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub(crate) struct BindAttempt {
    /// The bind PDU kind (`bind_transceiver`, `bind_transmitter`,
    /// `bind_receiver`).
    pub command: &'static str,
    /// The `interface_version` sent.
    pub interface_version_sent: u8,
    /// The `command_status` of the response.
    pub status: u32,
    /// The `sc_interface_version` TLV of the response, when present.
    pub sc_interface_version: Option<u8>,
    /// The `system_id` of the response.
    pub system_id: String,
    /// Whether the peer negotiated TLV support.
    pub tlvs_allowed: bool,
    /// Why there was no answer; `status` is then `0xFFFF_FFFF`.
    pub error: Option<String>,
}

/// One inbound PDU (§R14).
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub(crate) struct InboundRecord {
    /// The command name.
    pub command: String,
    /// The mandatory fields, structurally; none for a PDU without them.
    pub fields: Option<InboundFields>,
    /// The TLVs: tag, len, value hex (only for tags that are neither
    /// `message_payload` nor address-like).
    pub tlvs: Vec<TlvRecord>,
    /// The PDU with every redacted byte range replaced by `00`.
    pub pdu_hex_redacted: String,
    /// Whether `destination_addr` is the number of a line; none for a PDU
    /// without a message.
    pub dest_addr_matches_line_msisdn: Option<bool>,
}

/// The mandatory fields of an inbound PDU (§R14).
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub(crate) struct InboundFields {
    /// The `service_type`.
    pub service_type: String,
    /// The `source_addr_ton`.
    pub source_addr_ton: u8,
    /// The `source_addr_npi`.
    pub source_addr_npi: u8,
    /// The `source_addr` (redacted).
    pub source_addr: String,
    /// The `dest_addr_ton`.
    pub dest_addr_ton: u8,
    /// The `dest_addr_npi`.
    pub dest_addr_npi: u8,
    /// The `destination_addr` (redacted).
    pub destination_addr: String,
    /// The `esm_class`.
    pub esm_class: u8,
    /// The `protocol_id`.
    pub protocol_id: u8,
    /// The `priority_flag`.
    pub priority_flag: u8,
    /// The `registered_delivery`.
    pub registered_delivery: u8,
    /// The `data_coding`.
    pub data_coding: u8,
    /// The `sm_length`.
    pub sm_length: u8,
    /// The `short_message` (kept when a probe marker or test text, else the
    /// length).
    pub short_message: String,
    /// The `message_payload` TLV value (kept when a probe marker or test
    /// text, else the length).
    pub message_payload: Option<String>,
}

/// Leaves out `source_addr`, `destination_addr`, `short_message` and `message_payload`: private data never reaches a log.
impl fmt::Debug for InboundFields {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundFields")
            .field("service_type", &self.service_type)
            .field("source_addr_ton", &self.source_addr_ton)
            .field("source_addr_npi", &self.source_addr_npi)
            .field("dest_addr_ton", &self.dest_addr_ton)
            .field("dest_addr_npi", &self.dest_addr_npi)
            .field("esm_class", &self.esm_class)
            .field("protocol_id", &self.protocol_id)
            .field("priority_flag", &self.priority_flag)
            .field("registered_delivery", &self.registered_delivery)
            .field("data_coding", &self.data_coding)
            .field("sm_length", &self.sm_length)
            .finish_non_exhaustive()
    }
}

/// One TLV record (§R14).
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub(crate) struct TlvRecord {
    /// The raw tag value.
    pub tag: u16,
    /// The value length.
    pub len: usize,
    /// The value hex, when the tag is neither `message_payload` nor
    /// address-like.
    pub value_hex: Option<String>,
    /// The length and the salted hash of an address-like value.
    pub value_redacted: Option<String>,
}

/// One send-test submission (§R14).
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub(crate) struct SendRecord {
    /// The line id.
    pub line: String,
    /// The send-test name.
    pub test: &'static str,
    /// The number of this part, from 1.
    pub part: u32,
    /// How many parts the text has.
    pub parts: u32,
    /// The destination as it was sent (redacted).
    pub destination: String,
    /// The `command_status` of the response.
    pub status: u32,
    /// The `message_id` of the response.
    pub message_id: String,
    /// The elapsed time in milliseconds.
    pub elapsed_ms: u64,
    /// Why the part was not sent or has no answer; `status` is then
    /// `0xFFFF_FFFF`.
    pub error: Option<String>,
}

/// Leaves out `destination`: private data never reaches a log.
impl fmt::Debug for SendRecord {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendRecord")
            .field("line", &self.line)
            .field("test", &self.test)
            .field("part", &self.part)
            .field("parts", &self.parts)
            .field("status", &self.status)
            .field("message_id", &self.message_id)
            .field("elapsed_ms", &self.elapsed_ms)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// One delivery receipt (§R14).
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub(crate) struct ReceiptRecord {
    /// The line id.
    pub line: String,
    /// The `receipted_message_id` TLV, else the `id:` of the receipt text.
    pub receipted_message_id: Option<String>,
    /// The `message_state` TLV, when present.
    pub message_state: Option<u8>,
    /// The parsed receipt state name.
    pub state: String,
    /// The `stat:` of the receipt text, when it is a short code.
    pub stat: Option<String>,
    /// The `err:` of the receipt text, when it is a short code: why the
    /// gateway could not deliver.
    pub err: Option<String>,
    /// Whether no later receipt can follow: delivered or failed.
    pub is_final: bool,
    /// The receipt text (redacted).
    pub text: String,
}

/// Leaves out `text`: private data never reaches a log.
impl fmt::Debug for ReceiptRecord {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptRecord")
            .field("line", &self.line)
            .field("receipted_message_id", &self.receipted_message_id)
            .field("message_state", &self.message_state)
            .field("state", &self.state)
            .field("stat", &self.stat)
            .field("err", &self.err)
            .field("is_final", &self.is_final)
            .finish_non_exhaustive()
    }
}

/// The computed observations (§R14).
#[derive(Clone, Debug, Default, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the observation flags are independent device facts (§R14); a state machine would hide the per-flag semantics"
)]
pub(crate) struct Observations {
    /// Whether any `bind_resp` negotiated TLV support.
    pub tlvs_allowed: bool,
    /// Whether any inbound `destination_addr` equals a line MSISDN.
    pub dest_addr_matches_line_msisdn: bool,
    /// Whether any vendor TLV (0x1400-0x3FFF) was seen.
    pub vendor_tlvs_present: bool,
    /// Whether any `data_coding` 0 was seen.
    pub dc0_seen: bool,
    /// Whether any UDH was seen.
    pub udh_seen: bool,
    /// Whether any SAR TLV was seen.
    pub sar_seen: bool,
    /// Whether any `message_payload` TLV was seen.
    pub payload_seen: bool,
    /// Whether any receipt `receipted_message_id` matches a submit
    /// `message_id`.
    pub receipt_id_matches_submit_id: bool,
}

/// The Telegram PQ handshake probe report (§R9, todo 25).
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub(crate) struct TlsProbeReport {
    /// The number of handshake attempts.
    pub attempts: u32,
    /// The per-attempt results.
    pub handshakes: Vec<TlsHandshake>,
    /// The negotiated group counts, by group name.
    pub groups: HashMap<String, u32>,
    /// Whether the probe used the proxy.
    pub via_proxy: bool,
}

/// One TLS handshake attempt (§R9, todo 25).
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub(crate) struct TlsHandshake {
    /// The attempt index (0-based).
    pub attempt: u32,
    /// The negotiated group name, when the handshake completed.
    pub group: Option<String>,
    /// Whether the group is post-quantum secure.
    pub post_quantum: Option<bool>,
    /// The elapsed time in milliseconds.
    pub elapsed_ms: u64,
    /// The error, when the handshake failed.
    pub error: Option<String>,
}
