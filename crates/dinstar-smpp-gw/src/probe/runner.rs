//! The probe step runner (§R14): the SMPP probe over `SmppFrameCodec`.
//!
//! The runner uses [`SmppFrameCodec`] directly (not the reconnecting
//! session): sequential steps, every PDU recorded. The redaction (§R14,
//! Metis M18) replaces address octets and address-like TLV values with a
//! salted SHA-256-8 hash (the salt is per report, random, not stored, so
//! equality inside one report stays visible) and replaces `short_message` /
//! payload bytes with their length, unless the decoded text is a probe
//! marker or a probe-sent test text.

use alloc::sync::Arc;
use core::{
    net::{AddrParseError, IpAddr, SocketAddr},
    time::Duration,
};
use std::{io::Error as IoError, time::Instant};

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use dsgw_core::ValidConfig;
use dsgw_smpp::SmppFrameCodec;
use dsgw_smpp_codec::{
    AlertNotification, BindRequest, BindResponse, Command, CommandId, CommandStatus, DeliverSm,
    DeliverSmResponse, Header, KnownCommand, KnownStatus, KnownTag, MessageFields, Pdu, SubmitSm,
    SubmitSmSpecific, Tlv, TlvTag, esm_class_udhi,
};
use dsgw_sms::{
    ConcatMode, ConcatRef, Encoding, decode_ia5, decode_latin1, decode_unpacked, decode_utf16be,
    plan_segments,
};
use dsgw_store::{KeyRing, Store};
use futures_util::{SinkExt as _, StreamExt as _};
use secrecy::ExposeSecret as _;
use tokio::{net::TcpStream, time::timeout};
use tokio_util::codec::Framed;

use crate::{
    config_load::LoadedConfig,
    probe::{
        BindAttempt, InboundFields, InboundRecord, Observations, ProbeConfig, SendRecord,
        SmppReport, TlvRecord, VENDOR_TLV_MAX, VENDOR_TLV_MIN, is_address_like, is_payload_tag,
        is_probe_marker,
    },
};

/// The SMPP interface version of a 5.0 bind (§R4.1).
const INTERFACE_VERSION_50: u8 = 0x50_u8;

/// The SMPP interface version of a 3.4 bind (§R4.1).
const INTERFACE_VERSION_34: u8 = 0x34_u8;

/// The redaction hash length in hex chars (§R14).
const REDACTION_HASH_HEX_LEN: usize = 8_usize;

/// The `command_status` sentinel for a send with no response: the
/// connection closed or the response timed out before the response
/// arrived (§R14).
const SEND_NO_RESPONSE: u32 = 0xFFFF_FFFF_u32;

/// The probe error (§R14).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ProbeError {
    /// The gateway address could not be resolved.
    #[error("gateway address: {0}")]
    Address(#[source] AddrParseError),

    /// The instance lock is held by another process.
    #[error("instance lock: {0}")]
    Store(#[from] dsgw_store::StoreError),

    /// The transport failed.
    #[error("transport: {0}")]
    Io(#[from] IoError),

    /// The codec failed.
    #[error("codec: {0}")]
    Codec(#[from] dsgw_smpp::CodecError),

    /// The system RNG failed.
    #[error("random: {0}")]
    Random(#[source] getrandom::Error),

    /// Every bind attempt failed.
    #[error("bind failed: every attempt was rejected")]
    BindFailed,

    /// The connection closed before the response arrived.
    #[error("connection closed before the response arrived")]
    ConnectionClosed,

    /// Send tests were configured without test destinations.
    #[error("send tests configured without [[test_destinations]]")]
    SendWithoutDestinations,

    /// The response to a command did not arrive within the timeout.
    #[error("response timeout: no response within {0:?}")]
    ResponseTimeout(Duration),
}

/// Runs the SMPP probe (§R14 steps 1-6).
///
/// # Errors
///
/// [`ProbeError`] when the transport, codec, store or bind fails.
pub(crate) async fn run_smpp_probe(
    loaded: &LoadedConfig,
    probe_config: &ProbeConfig,
    wait: Duration,
) -> Result<SmppReport, ProbeError> {
    let valid = loaded.valid();
    let address = gateway_address(valid)?;
    let password = loaded.secrets().smpp_password.expose_secret();

    // The instance lock (§R14): the probe takes the lock so a concurrent
    // `run` cannot write the store while the probe reads the device.
    let keyring = Arc::new(KeyRing::load(&valid.crypto.storage_keys_file)?);
    let _store = Store::open(&valid.instance.data_dir, keyring)?;

    let stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    let mut framed = Framed::new(stream, SmppFrameCodec::new(valid.gateway.max_pdu_len));

    let mut redactor = Redactor::new()?;
    for marker in &probe_config.expected_inbound_markers {
        redactor.register_marker(marker);
    }
    let mut report = SmppReport {
        bind: Vec::new(),
        enquire_link_rtt_ms: Vec::new(),
        inbound: Vec::new(),
        sends: Vec::new(),
        receipts: Vec::new(),
        observations: Observations::default(),
    };

    // Step 2: bind (0x50 then 0x34, then transmitter/receiver).
    let bind_result = bind_phase(&mut framed, valid, password, &mut report).await?;

    // Step 3: three enquire_links, recording RTT.
    enquire_link_phase(&mut framed, &mut report).await?;

    // Step 4: wait for MC-initiated PDUs.
    inbound_phase(&mut framed, valid, wait, &mut report, &redactor).await?;

    // Step 5: send tests.
    send_phase(
        &mut framed,
        valid,
        probe_config,
        &mut report,
        &mut redactor,
        bind_result.tlvs_allowed,
    )
    .await?;

    // Step 6: unbind.
    unbind_phase(&mut framed).await?;

    compute_observations(&mut report);
    Ok(report)
}

/// Resolves the gateway address from the config.
///
/// # Errors
///
/// [`ProbeError::Address`] when the configured host is not an IP address.
fn gateway_address(valid: &ValidConfig) -> Result<SocketAddr, ProbeError> {
    let host = valid
        .gateway
        .host
        .parse::<IpAddr>()
        .map_err(ProbeError::Address)?;
    Ok((host, valid.gateway.port).into())
}

/// The redactor: a per-report random salt and the SHA-256-8 hash (§R14).
#[derive(Debug)]
struct Redactor {
    /// The per-report salt.
    salt: [u8; 16],
    /// The probe-sent test texts (kept in the report).
    test_texts: Vec<String>,
    /// The expected inbound markers (kept in the report).
    markers: Vec<String>,
}

impl Redactor {
    /// Builds a redactor with a fresh random salt.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Random`] when the system RNG fails.
    fn new() -> Result<Self, ProbeError> {
        let mut salt = [0_u8; 16];
        getrandom::fill(&mut salt).map_err(ProbeError::Random)?;
        Ok(Self {
            salt,
            test_texts: Vec::new(),
            markers: Vec::new(),
        })
    }

    /// Registers a probe-sent test text (kept in the report).
    fn register_test_text(&mut self, text: &str) {
        self.test_texts.push(text.to_owned());
    }

    /// Registers an expected inbound marker (kept in the report).
    fn register_marker(&mut self, marker: &str) {
        self.markers.push(marker.to_owned());
    }

    /// Whether `text` is a probe marker or an expected inbound marker.
    fn is_marker(&self, text: &str) -> bool {
        is_probe_marker(text) || self.markers.iter().any(|known| known == text)
    }

    /// Whether `text` is a probe-sent test text.
    fn is_test_text(&self, text: &str) -> bool {
        self.test_texts.iter().any(|known| known == text)
    }

    /// The salted SHA-256-8 hash of `bytes` (hex).
    fn hash(&self, bytes: &[u8]) -> String {
        let mut material = Vec::with_capacity(self.salt.len().saturating_add(bytes.len()));
        material.extend_from_slice(&self.salt);
        material.extend_from_slice(bytes);
        let digest = digest(&SHA256, &material);
        let hex = digest.as_ref();
        let mut out = String::with_capacity(REDACTION_HASH_HEX_LEN);
        for &byte in hex.iter().take(REDACTION_HASH_HEX_LEN.div_ceil(2)) {
            use core::fmt::Write as _;
            let _unused = write!(out, "{byte:02x}");
        }
        out.truncate(REDACTION_HASH_HEX_LEN);
        out
    }

    /// The redacted address form: `"<len, ton/npi if any, sha256-8 salted>"`.
    fn address(&self, bytes: &[u8], ton: u8, npi: u8) -> String {
        let hash = self.hash(bytes);
        format!("<{}, {ton}/{npi}, {hash}>", bytes.len())
    }
}

/// The bind phase result (§R14 step 2).
#[derive(Clone, Copy, Debug)]
struct BindResult {
    /// Whether the peer negotiated TLV support.
    tlvs_allowed: bool,
}

/// The bind phase (§R14 step 2).
///
/// # Errors
///
/// [`ProbeError`] when the transport, codec or bind fails.
async fn bind_phase(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    valid: &ValidConfig,
    password: &str,
    report: &mut SmppReport,
) -> Result<BindResult, ProbeError> {
    let system_id = Bytes::copy_from_slice(valid.gateway.system_id.as_bytes());
    let password_bytes = Bytes::copy_from_slice(password.as_bytes());
    let system_type = Bytes::copy_from_slice(valid.gateway.system_type.as_bytes());

    // bind_transceiver 0x50, then 0x34 if not OK.
    for version in [INTERFACE_VERSION_50, INTERFACE_VERSION_34] {
        let request = BindRequest::new(
            system_id.clone(),
            password_bytes.clone(),
            system_type.clone(),
            version,
            0_u8,
            0_u8,
            Bytes::new(),
        );
        let command = Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::BindTransceiver),
                CommandStatus::Known(KnownStatus::EsmeRok),
                1_u32,
            ),
            Pdu::BindTransceiver(request),
        );
        let response = send_and_await(framed, &command).await?;
        let attempt = record_bind("bind_transceiver", version, &response, report);
        if attempt.status == 0_u32 {
            return Ok(BindResult {
                tlvs_allowed: attempt.tlvs_allowed,
            });
        }
    }

    // Both transceiver binds failed: try transmitter and receiver.
    for (command_id, pdu_variant) in [
        (KnownCommand::BindTransmitter, PduKind::BindTransmitter),
        (KnownCommand::BindReceiver, PduKind::BindReceiver),
    ] {
        let request = BindRequest::new(
            system_id.clone(),
            password_bytes.clone(),
            system_type.clone(),
            INTERFACE_VERSION_34,
            0_u8,
            0_u8,
            Bytes::new(),
        );
        let command = Command::new(
            Header::new(
                0_u32,
                CommandId::Known(command_id),
                CommandStatus::Known(KnownStatus::EsmeRok),
                1_u32,
            ),
            pdu_variant.to_pdu(request),
        );
        let response = send_and_await(framed, &command).await?;
        let attempt = record_bind(pdu_variant.name(), INTERFACE_VERSION_34, &response, report);
        if attempt.status == 0_u32 {
            return Ok(BindResult {
                tlvs_allowed: attempt.tlvs_allowed,
            });
        }
    }

    Err(ProbeError::BindFailed)
}

/// The PDU kind of a bind request (§R14 step 2).
#[derive(Clone, Copy, Debug)]
enum PduKind {
    /// `bind_transmitter`.
    BindTransmitter,
    /// `bind_receiver`.
    BindReceiver,
}

impl PduKind {
    /// The command name.
    const fn name(self) -> &'static str {
        match self {
            Self::BindTransmitter => "bind_transmitter",
            Self::BindReceiver => "bind_receiver",
        }
    }

    /// The PDU variant.
    const fn to_pdu(self, request: BindRequest) -> Pdu {
        match self {
            Self::BindTransmitter => Pdu::BindTransmitter(request),
            Self::BindReceiver => Pdu::BindReceiver(request),
        }
    }
}

/// Records one bind attempt (§R14).
fn record_bind(
    command: &'static str,
    version: u8,
    response: &Command,
    report: &mut SmppReport,
) -> BindAttempt {
    let status = response.header.command_status.raw();
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Pdu is non_exhaustive with 30+ variants; only bind responses carry bind fields"
    )]
    let (sc_interface_version, system_id, tlvs_allowed) = match &response.pdu {
        Pdu::BindTransceiverResp(resp)
        | Pdu::BindTransmitterResp(resp)
        | Pdu::BindReceiverResp(resp) => bind_attempt_fields(resp),
        _ => (None, String::new(), false),
    };
    let attempt = BindAttempt {
        command,
        interface_version_sent: version,
        status,
        sc_interface_version,
        system_id,
        tlvs_allowed,
    };
    report.bind.push(attempt.clone());
    attempt
}

/// The fields of a bind response (§R14).
fn bind_attempt_fields(resp: &BindResponse) -> (Option<u8>, String, bool) {
    let sc_interface_version = resp.tlvs.iter().find_map(Tlv::sc_interface_version);
    let system_id = String::from_utf8_lossy(&resp.system_id).into_owned();
    let tlvs_allowed = resp.tlvs_allowed();
    (sc_interface_version, system_id, tlvs_allowed)
}

/// The `enquire_link` phase (§R14 step 3).
///
/// # Errors
///
/// [`ProbeError`] when the transport or codec fails.
async fn enquire_link_phase(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    report: &mut SmppReport,
) -> Result<(), ProbeError> {
    for sequence in 1_u32..=3_u32 {
        let command = Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::EnquireLink),
                CommandStatus::Known(KnownStatus::EsmeRok),
                sequence,
            ),
            Pdu::EnquireLink,
        );
        let start = Instant::now();
        let _response = send_and_await(framed, &command).await?;
        let elapsed = start.elapsed();
        let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        report.enquire_link_rtt_ms.push(millis);
    }
    Ok(())
}

/// The inbound phase (§R14 step 4).
///
/// # Errors
///
/// [`ProbeError`] when the transport or codec fails.
async fn inbound_phase(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    valid: &ValidConfig,
    wait: Duration,
    report: &mut SmppReport,
    redactor: &Redactor,
) -> Result<(), ProbeError> {
    let deadline = Instant::now()
        .checked_add(wait)
        .unwrap_or_else(Instant::now);
    let msisdns: Vec<String> = valid
        .lines
        .iter()
        .filter_map(|line| line.msisdn.clone())
        .collect();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let read = timeout(remaining, framed.next()).await;
        let Ok(result) = read else {
            break;
        };
        let Some(command) = result.transpose()? else {
            break;
        };
        record_inbound(&command, &msisdns, report, redactor);
        // Answer the MC-initiated PDU.
        answer_inbound(framed, &command).await?;
    }
    Ok(())
}

/// Records one inbound PDU (§R14).
fn record_inbound(
    command: &Command,
    msisdns: &[String],
    report: &mut SmppReport,
    redactor: &Redactor,
) {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Pdu is non_exhaustive with 30+ variants; only deliver_sm and alert_notification carry inbound fields"
    )]
    let (fields, tlvs, pdu_hex_redacted) = match &command.pdu {
        Pdu::DeliverSm(deliver) => inbound_deliver_fields(deliver, redactor),
        Pdu::AlertNotification(alert) => inbound_alert_fields(alert, redactor),
        _ => (InboundFields::default(), Vec::new(), String::new()),
    };
    let destination = command_destination(command);
    let dest_addr_matches = msisdns
        .iter()
        .any(|msisdn| destination.eq_ignore_ascii_case(msisdn.trim_start_matches('+').as_bytes()));
    let record = InboundRecord {
        command: command_name(command),
        fields,
        tlvs,
        pdu_hex_redacted,
        dest_addr_matches_line_msisdn: Some(dest_addr_matches),
    };
    report.inbound.push(record);
}

/// The destination address bytes of a command.
fn command_destination(command: &Command) -> Vec<u8> {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Pdu is non_exhaustive with 30+ variants; only deliver_sm and alert_notification carry a destination"
    )]
    match &command.pdu {
        Pdu::DeliverSm(deliver) => deliver.fields.destination_addr.to_vec(),
        Pdu::AlertNotification(alert) => alert.source_addr.to_vec(),
        _ => Vec::new(),
    }
}

/// The command name of a PDU.
fn command_name(command: &Command) -> String {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Pdu is non_exhaustive with 30+ variants; the fallback names the raw command id"
    )]
    match &command.pdu {
        Pdu::DeliverSm(_) => "deliver_sm".to_owned(),
        Pdu::AlertNotification(_) => "alert_notification".to_owned(),
        Pdu::EnquireLink => "enquire_link".to_owned(),
        Pdu::GenericNack => "generic_nack".to_owned(),
        _ => format!("{:?}", command.header.command_id),
    }
}

/// The inbound fields of a `deliver_sm` (§R14).
fn inbound_deliver_fields(
    deliver: &DeliverSm,
    redactor: &Redactor,
) -> (InboundFields, Vec<TlvRecord>, String) {
    let fields = deliver.fields.clone();
    let source_addr = redactor.address(
        &fields.source_addr,
        fields.source_addr_ton,
        fields.source_addr_npi,
    );
    let destination_addr = redactor.address(
        &fields.destination_addr,
        fields.dest_addr_ton,
        fields.dest_addr_npi,
    );
    let short_message = redact_user_data(&fields.short_message, fields.data_coding, redactor);
    let (tlvs, pdu_hex_redacted) = record_tlvs(&deliver.tlvs);
    let inbound = InboundFields {
        service_type: String::from_utf8_lossy(&fields.service_type).into_owned(),
        source_addr_ton: fields.source_addr_ton,
        source_addr_npi: fields.source_addr_npi,
        source_addr,
        dest_addr_ton: fields.dest_addr_ton,
        dest_addr_npi: fields.dest_addr_npi,
        destination_addr,
        esm_class: fields.esm_class,
        protocol_id: fields.protocol_id,
        priority_flag: fields.priority_flag,
        registered_delivery: fields.registered_delivery,
        data_coding: fields.data_coding,
        sm_length: fields.sm_length,
        short_message,
        message_payload: None,
    };
    (inbound, tlvs, pdu_hex_redacted)
}

/// The inbound fields of an `alert_notification` (§R14).
fn inbound_alert_fields(
    alert: &AlertNotification,
    redactor: &Redactor,
) -> (InboundFields, Vec<TlvRecord>, String) {
    let source_addr = redactor.address(
        &alert.source_addr,
        alert.source_addr_ton,
        alert.source_addr_npi,
    );
    let esme_addr = redactor.address(&alert.esme_addr, alert.esme_addr_ton, alert.esme_addr_npi);
    let (tlvs, pdu_hex_redacted) = record_tlvs(&alert.tlvs);
    let inbound = InboundFields {
        service_type: String::new(),
        source_addr_ton: alert.source_addr_ton,
        source_addr_npi: alert.source_addr_npi,
        source_addr,
        dest_addr_ton: alert.esme_addr_ton,
        dest_addr_npi: alert.esme_addr_npi,
        destination_addr: esme_addr,
        esm_class: 0_u8,
        protocol_id: 0_u8,
        priority_flag: 0_u8,
        registered_delivery: 0_u8,
        data_coding: 0_u8,
        sm_length: 0_u8,
        short_message: String::new(),
        message_payload: None,
    };
    (inbound, tlvs, pdu_hex_redacted)
}

/// Records the TLVs of a PDU (§R14).
fn record_tlvs(tlvs: &[Tlv]) -> (Vec<TlvRecord>, String) {
    let mut records = Vec::new();
    for tlv in tlvs {
        let tag = tlv.tag_raw();
        let value_hex = if is_payload_tag(tag) || is_address_like(tag) {
            None
        } else {
            Some(hex_encode(&tlv.value))
        };
        records.push(TlvRecord {
            tag,
            len: tlv.value.len(),
            value_hex,
        });
    }
    (records, String::new())
}

/// Redacts the user data of a message (§R14).
fn redact_user_data(user_data: &Bytes, data_coding: u8, redactor: &Redactor) -> String {
    let text = decode_user_data(data_coding, user_data);
    if redactor.is_marker(&text) || redactor.is_test_text(&text) {
        return text;
    }
    format!("<{} bytes>", user_data.len())
}

/// Decodes the user data of a `deliver_sm`/`submit_sm` to text (§R4.10).
fn decode_user_data(data_coding: u8, user_data: &[u8]) -> String {
    match data_coding {
        1_u8 => decode_ia5(user_data),
        3_u8 => decode_latin1(user_data),
        0_u8 | 4_u8..=7_u8 => decode_unpacked(user_data),
        8_u8..=15_u8 => decode_utf16be(user_data).unwrap_or_default(),
        _ => String::new(),
    }
}

/// The send phase (§R14 step 5).
///
/// # Errors
///
/// [`ProbeError::SendWithoutDestinations`] when send tests are configured
/// without `[[test_destinations]]`.
async fn send_phase(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    valid: &ValidConfig,
    probe_config: &ProbeConfig,
    report: &mut SmppReport,
    redactor: &mut Redactor,
    tlvs_allowed: bool,
) -> Result<(), ProbeError> {
    if probe_config.send_tests.is_empty() {
        return Ok(());
    }
    if probe_config.test_destinations.is_empty() {
        return Err(ProbeError::SendWithoutDestinations);
    }
    let mut sequence = 100_u32;
    for line in &valid.lines {
        let Some(number) = probe_config.destination_for(line.id.as_str()) else {
            continue;
        };
        for test in probe_config.send_tests_for(line.id.as_str()) {
            let text = test.text(line);
            redactor.register_test_text(&text);
            let submit = build_submit(valid, number, &test, &text, tlvs_allowed);
            let command = Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::SubmitSm),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    sequence,
                ),
                Pdu::SubmitSm(submit),
            );
            sequence = sequence.saturating_add(1);
            let start = Instant::now();
            let response = match send_and_await(framed, &command).await {
                Ok(response) => response,
                // The device closed the connection (or the response timed
                // out): record the send with a no-response sentinel and
                // continue to the next test (§R14: the probe is a
                // diagnostic tool, a silent gateway must not abort it).
                Err(_error) => {
                    let millis = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    report.sends.push(SendRecord {
                        line: line.id.to_string(),
                        test: test.name,
                        destination: redactor.address(number.as_bytes(), 1_u8, 1_u8),
                        status: SEND_NO_RESPONSE,
                        message_id: String::new(),
                        elapsed_ms: millis,
                    });
                    continue;
                }
            };
            let elapsed = start.elapsed();
            let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
            #[expect(
                clippy::wildcard_enum_match_arm,
                reason = "Pdu is non_exhaustive with 30+ variants; only submit_sm_resp carries a message id"
            )]
            let (status, message_id) = match &response.pdu {
                Pdu::SubmitSmResp(resp) => (
                    response.header.command_status.raw(),
                    String::from_utf8_lossy(&resp.message_id).into_owned(),
                ),
                _ => (response.header.command_status.raw(), String::new()),
            };
            report.sends.push(SendRecord {
                line: line.id.to_string(),
                test: test.name,
                destination: redactor.address(number.as_bytes(), 1_u8, 1_u8),
                status,
                message_id,
                elapsed_ms: millis,
            });
        }
    }
    Ok(())
}

/// Builds the `submit_sm` for one send test (§R14 step 5).
fn build_submit(
    valid: &ValidConfig,
    number: &str,
    test: &SendTest,
    body: &str,
    tlvs_allowed: bool,
) -> SubmitSm {
    let (encoding, concat) = test.encoding_concat();
    let reference = ConcatRef::Eight(0x2A_u8);
    let max_segments = usize::try_from(valid.limits.max_segments).unwrap_or(6_usize);
    let segments =
        plan_segments(body, encoding, concat, reference, max_segments).unwrap_or_default();
    let segment = segments.first();
    let user_data = segment.map_or_else(Vec::new, |first| {
        let mut bytes = first.user_data.clone();
        if let Some(udh) = &first.udh {
            let udh_bytes = dsgw_sms::encode(udh);
            let _splice = bytes.splice(..0, udh_bytes);
        }
        bytes
    });
    let data_coding = test.data_coding();
    let fields = MessageFields::new(
        Bytes::new(),
        valid.gateway.source_ton,
        valid.gateway.source_npi,
        Bytes::copy_from_slice(valid.gateway.source_addr.as_bytes()),
        valid.gateway.dest_ton,
        valid.gateway.dest_npi,
        Bytes::copy_from_slice(number.as_bytes()),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        data_coding,
        0_u8,
        u8::try_from(user_data.len()).unwrap_or(u8::MAX),
        Bytes::copy_from_slice(&user_data),
    );
    let specific = SubmitSmSpecific::new(0_u8, 0_u8, Bytes::new(), Bytes::new(), 0_u8, 0_u8);
    let tlvs = if test.uses_payload && tlvs_allowed {
        vec![Tlv::new(
            TlvTag::Known(KnownTag::MessagePayload),
            Bytes::copy_from_slice(&user_data),
        )]
    } else {
        Vec::new()
    };
    SubmitSm::new(fields, specific, tlvs)
}

/// The unbind phase (§R14 step 6).
///
/// The unbind is best-effort: a closed connection is not an error (the
/// probe is a diagnostic tool; the device may close before the unbind).
///
/// # Errors
///
/// Never: a closed connection is tolerated.
async fn unbind_phase(framed: &mut Framed<TcpStream, SmppFrameCodec>) -> Result<(), ProbeError> {
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            0xFFFF_FFFF_u32,
        ),
        Pdu::Unbind,
    );
    let _response = send_and_await(framed, &command).await.ok();
    Ok(())
}

/// The response timeout for the probe's `send_and_await` (§R14).
///
/// The probe is a diagnostic tool: a silent gateway must not hang the
/// probe forever. 30 seconds is generous for a LAN SMSC and short enough
/// that the owner's `timeout` wrapper never fires first.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30_u64);

/// Sends `command` and waits for the response with the same sequence.
///
/// A bind request is answered by any of the three bind response variants
/// (the fake SMSC always answers `bind_transmitter_resp`, S5 section
/// 4.1.1.2), so the bind response is matched by the sequence number and the
/// bind response command id family, not by the exact request command id.
///
/// # Errors
///
/// [`ProbeError`] when the transport, codec or response timeout fails.
async fn send_and_await(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    command: &Command,
) -> Result<Command, ProbeError> {
    framed.send(command.clone()).await?;
    loop {
        let received = timeout(RESPONSE_TIMEOUT, framed.next())
            .await
            .map_err(|_elapsed| ProbeError::ResponseTimeout(RESPONSE_TIMEOUT))?
            .transpose()?;
        let Some(frame) = received else {
            return Err(ProbeError::ConnectionClosed);
        };
        if frame.header.sequence_number != command.header.sequence_number {
            continue;
        }
        let is_bind = matches!(
            command.header.command_id,
            CommandId::Known(
                KnownCommand::BindTransceiver
                    | KnownCommand::BindTransmitter
                    | KnownCommand::BindReceiver
            )
        );
        if is_bind {
            // Any bind response variant answers a bind request.
            let is_bind_resp = matches!(
                frame.header.command_id,
                CommandId::Known(
                    KnownCommand::BindTransceiver
                        | KnownCommand::BindTransmitter
                        | KnownCommand::BindReceiver
                )
            );
            if is_bind_resp {
                return Ok(frame);
            }
            continue;
        }
        // `decode_pdu` strips bit 31 from the decoded `command_id` (the
        // response bit is only used to pick the PDU variant), so the
        // response's `command_id.raw()` equals the REQUEST's `command_id.raw()`.
        if frame.header.command_id.raw() == command.header.command_id.raw() {
            return Ok(frame);
        }
    }
}

/// Answers an MC-initiated PDU (§R14 step 4).
///
/// # Errors
///
/// [`ProbeError`] when the transport fails.
async fn answer_inbound(
    framed: &mut Framed<TcpStream, SmppFrameCodec>,
    command: &Command,
) -> Result<(), ProbeError> {
    let response_id = CommandId::from_raw(command.header.command_id.raw() | 0x8000_0000);
    let response = Command::new(
        Header::new(
            0_u32,
            response_id,
            CommandStatus::Known(KnownStatus::EsmeRok),
            command.header.sequence_number,
        ),
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "Pdu is non_exhaustive with 30+ variants; the wildcard answers the rest with generic_nack"
        )]
        match &command.pdu {
            Pdu::DeliverSm(_) => Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
            Pdu::EnquireLink => Pdu::EnquireLinkResp,
            _ => Pdu::GenericNack,
        },
    );
    framed.send(response).await?;
    Ok(())
}

/// Computes the observations (§R14).
fn compute_observations(report: &mut SmppReport) {
    report.observations.tlvs_allowed = report.bind.iter().any(|attempt| attempt.tlvs_allowed);
    report.observations.dest_addr_matches_line_msisdn = report
        .inbound
        .iter()
        .any(|record| record.dest_addr_matches_line_msisdn == Some(true));
    report.observations.vendor_tlvs_present = report.inbound.iter().any(|record| {
        record.tlvs.iter().any(|tlv| {
            is_address_like(tlv.tag) && tlv.tag >= VENDOR_TLV_MIN && tlv.tag <= VENDOR_TLV_MAX
        })
    });
    report.observations.dc0_seen = report
        .inbound
        .iter()
        .any(|record| record.fields.data_coding == 0_u8);
    report.observations.udh_seen = report
        .inbound
        .iter()
        .any(|record| esm_class_udhi(record.fields.esm_class));
    report.observations.sar_seen = report.inbound.iter().any(|record| {
        record
            .tlvs
            .iter()
            .any(|tlv| matches!(tlv.tag, 0x020C_u16 | 0x020E_u16 | 0x020F_u16))
    });
    report.observations.payload_seen = report
        .inbound
        .iter()
        .any(|record| record.tlvs.iter().any(|tlv| is_payload_tag(tlv.tag)));
    report.observations.receipt_id_matches_submit_id = report.receipts.iter().any(|receipt| {
        receipt
            .receipted_message_id
            .as_deref()
            .is_some_and(|id| report.sends.iter().any(|send| send.message_id == id))
    });
}

/// Hex-encodes `bytes`.
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        use core::fmt::Write as _;
        let _unused = write!(out, "{byte:02x}");
    }
    out
}

/// The send test (§R14).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SendTest {
    /// The test name.
    pub name: &'static str,
    /// Whether the test uses the `message_payload` TLV.
    pub uses_payload: bool,
}

impl SendTest {
    /// The test text for `line`.
    fn text(self, line: &dsgw_core::Line) -> String {
        match self.name {
            "ucs2-short" => format!("probe-ucs2-short {}", line.id.as_str()),
            "gsm7-short" => format!("probe-gsm7-short {}", line.id.as_str()),
            "ucs2-long-udh8" => "probe-ucs2-long-udh8 text that exceeds the single-segment capacity of UCS-2 with an 8-bit UDH reference and forces at least two segments to be planned and submitted by the probe".to_owned(),
            "ucs2-long-payload" => "probe-ucs2-long-payload text that exceeds the single-segment capacity of UCS-2 with the message_payload TLV and forces at least two segments to be planned and submitted by the probe".to_owned(),
            _ => format!("probe-{}", self.name),
        }
    }

    /// The encoding and concat mode of the test.
    fn encoding_concat(self) -> (Encoding, ConcatMode) {
        match self.name {
            "gsm7-short" => (Encoding::Gsm7Unpacked, ConcatMode::None),
            "ucs2-long-udh8" => (Encoding::Ucs2, ConcatMode::Udh8),
            "ucs2-long-payload" => (Encoding::Ucs2, ConcatMode::Payload),
            _ => (Encoding::Ucs2, ConcatMode::None),
        }
    }

    /// The `data_coding` of the test.
    fn data_coding(self) -> u8 {
        match self.name {
            "gsm7-short" => 0_u8,
            _ => 8_u8,
        }
    }
}
