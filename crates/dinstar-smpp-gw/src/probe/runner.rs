//! The probe step runner (§R14): the SMPP probe over `SmppFrameCodec`.
//!
//! The runner uses [`Link`](link::Link) directly (not the reconnecting
//! session): sequential steps, every PDU recorded. The redaction (§R14,
//! Metis M18) replaces address octets and address-like TLV values with a
//! salted SHA-256-8 hash (the salt is per report, random, not stored, so
//! equality inside one report stays visible) and replaces `short_message` /
//! payload bytes with their length, unless the decoded text is a probe
//! marker or a probe-sent test text.

use alloc::sync::Arc;
use core::{fmt::Write as _, time::Duration};
use std::{
    io::{Error as IoError, Write as _},
    time::Instant,
};

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use dsgw_core::ValidConfig;
use dsgw_smpp::Connector;
use dsgw_smpp_codec::{
    AlertNotification, BindRequest, BindResponse, Command, CommandId, CommandStatus, DeliverSm,
    Header, KnownCommand, KnownStatus, KnownTag, MessageFields, Pdu, SubmitSm, SubmitSmSpecific,
    Tlv, TlvTag, esm_class_udhi,
};
use dsgw_sms::{
    ConcatMode, ConcatRef, Encoding, decode_ia5, decode_latin1, decode_unpacked, decode_utf16be,
    plan_segments,
};
use dsgw_store::{KeyRing, Store};
use dsgw_tls::TlsError;
use secrecy::ExposeSecret as _;

use crate::{
    config_load::LoadedConfig,
    device::connector,
    env::Env,
    probe::{
        BindAttempt, InboundFields, InboundRecord, NoopKxObserver, ProbeConfig, SendRecord,
        SmppReport, TlvRecord, VENDOR_TLV_MAX, VENDOR_TLV_MIN, is_address_like, is_payload_tag,
        is_probe_marker,
        link::{Link, Recorder},
    },
};

/// The SMPP interface version of a 5.0 bind (§R4.1).
const INTERFACE_VERSION_50: u8 = 0x50_u8;

/// The SMPP interface version of a 3.4 bind (§R4.1).
const INTERFACE_VERSION_34: u8 = 0x34_u8;

/// The redaction hash length in hex chars (§R14).
const REDACTION_HASH_HEX_LEN: usize = 8_usize;

/// The `command_status` sentinel for a request with no response: the
/// connection closed or the response timed out before the response
/// arrived (§R14).
const NO_RESPONSE: u32 = 0xFFFF_FFFF_u32;

/// The probe error (§R14).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ProbeError {
    /// The TLS setting of the gateway cannot be used.
    #[error("gateway tls: {0}")]
    Tls(#[from] TlsError),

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

    /// The response to a command did not arrive within the timeout.
    #[error("response timeout: no response within {0:?}")]
    ResponseTimeout(Duration),
}

/// Runs the SMPP probe (§R14 steps 1-6).
///
/// A failure ends the probe, not the report: what was seen until then stays
/// in it, and [`SmppReport::error`] names the reason.
pub(crate) async fn run_smpp_probe(
    loaded: &LoadedConfig,
    probe_config: &ProbeConfig,
    wait: Duration,
    env: &dyn Env,
) -> SmppReport {
    let mut report = SmppReport::default();
    if let Err(error) = run_steps(loaded, probe_config, wait, &mut report, env).await {
        report.error = Some(error.to_string());
    }
    compute_observations(&mut report);
    report
}

/// The steps 1-6 of the SMPP probe (§R14), recorded in `report`.
///
/// # Errors
///
/// [`ProbeError`] when the transport, codec, store or bind fails.
async fn run_steps(
    loaded: &LoadedConfig,
    probe_config: &ProbeConfig,
    wait: Duration,
    report: &mut SmppReport,
    env: &dyn Env,
) -> Result<(), ProbeError> {
    let valid = loaded.valid();
    let connector = connector(valid, Arc::new(NoopKxObserver))?;
    let password = loaded.secrets().smpp_password.expose_secret();

    // The instance lock (§R14): the probe takes the lock so a concurrent
    // `run` cannot write the store while the probe reads the device.
    let keyring = Arc::new(KeyRing::load(&valid.crypto.storage_keys_file)?);
    let _store = Store::open(&valid.instance.data_dir, keyring)?;

    let mut redactor = Redactor::new()?;
    for marker in &probe_config.expected_inbound_markers {
        redactor.register_marker(marker);
    }
    let mut recorder = Recorder {
        redactor,
        msisdns: valid
            .lines
            .iter()
            .filter_map(|line| line.msisdn.clone())
            .collect(),
    };

    // Step 2: bind (0x50 then 0x34, then transmitter/receiver).
    let (mut link, tlvs_allowed) =
        bind_phase(connector.as_ref(), valid, password, &recorder, report).await?;

    // Step 3: three enquire_links, recording RTT.
    enquire_link_phase(&mut link, &recorder, report).await?;

    // Step 4: wait for MC-initiated PDUs. A gateway that closes the
    // connection here is a result; the send tests then have no answer.
    print_prompt(valid, wait, env);
    if let Err(error) = link.listen(wait, &recorder, report).await {
        report.wait_error = Some(error.to_string());
    }

    // Step 5: send tests.
    send_phase(
        &mut link,
        valid,
        probe_config,
        report,
        &mut recorder,
        tlvs_allowed,
    )
    .await;

    // Step 6: unbind.
    unbind_phase(&mut link, &recorder, report).await;
    Ok(())
}

/// Asks the owner on stderr for one SMS per line (§R14 step 4).
fn print_prompt(valid: &ValidConfig, wait: Duration, env: &dyn Env) {
    let mut text = format!("waiting {} s for inbound SMS\n", wait.as_secs());
    for line in &valid.lines {
        let port = line.port;
        let _unused = writeln!(
            text,
            "Send an SMS with text `probe-port-{port}` to the SIM in port {port} now."
        );
    }
    let _write = env.stderr().write_all(text.as_bytes());
}

/// The redactor: a per-report random salt and the SHA-256-8 hash (§R14).
#[derive(Debug)]
pub(crate) struct Redactor {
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

/// The bind attempts of §R14 step 2, in order.
const BIND_ATTEMPTS: [(BindKind, u8); 4] = [
    (BindKind::Transceiver, INTERFACE_VERSION_50),
    (BindKind::Transceiver, INTERFACE_VERSION_34),
    (BindKind::Transmitter, INTERFACE_VERSION_34),
    (BindKind::Receiver, INTERFACE_VERSION_34),
];

/// The bind phase (§R14 step 2): the first accepted `bind_transceiver` ends
/// it. Without one, transmitter and receiver are both tried, each on its own
/// connection when the first was accepted.
///
/// Returns the bound connection and whether the gateway allows TLVs.
///
/// # Errors
///
/// [`ProbeError::BindFailed`] when no attempt was accepted. A connection
/// that cannot be opened or a refused bind is recorded in `report.bind` with
/// `status` `0xFFFF_FFFF` and the attempt goes on.
async fn bind_phase(
    connector: &dyn Connector,
    valid: &ValidConfig,
    password: &str,
    recorder: &Recorder,
    report: &mut SmppReport,
) -> Result<(Link, bool), ProbeError> {
    let max_pdu_len = valid.gateway.max_pdu_len;
    let mut idle: Option<Link> = None;
    let mut bound: Option<(Link, bool)> = None;
    for (kind, version) in BIND_ATTEMPTS {
        let command = bind_command(kind, version, valid, password);
        let mut link = match idle.take() {
            Some(link) => link,
            None => match Link::open(connector, max_pdu_len).await {
                Ok(link) => link,
                Err(error) => {
                    // The gateway cannot be reached: record the attempt
                    // and go on; an accepted bind already in `bound`
                    // survives this failure.
                    report
                        .bind
                        .push(bind_attempt(kind.name(), version, Err(error)));
                    continue;
                }
            },
        };
        let mut answer = link.exchange(&command, recorder, report).await;
        let mut dead = false;
        if answer.is_err() && link.answered() {
            // Some gateways close the connection after a refused bind.
            match Link::open(connector, max_pdu_len).await {
                Ok(fresh) => {
                    link = fresh;
                    answer = link.exchange(&command, recorder, report).await;
                }
                Err(error) => {
                    // The reopen failed: the old link is dead and the
                    // attempt is recorded with the open error.
                    dead = true;
                    answer = Err(error);
                }
            }
        }
        // Only a closed connection is dead: a timeout or a codec error
        // leaves the link usable.
        let closed = dead || matches!(answer, Err(ProbeError::ConnectionClosed));
        let attempt = bind_attempt(kind.name(), version, answer);
        let accepted = attempt.status == 0_u32;
        let tlvs_allowed = attempt.tlvs_allowed;
        report.bind.push(attempt);
        if !accepted {
            idle = (!closed).then_some(link);
            continue;
        }
        if kind == BindKind::Transceiver {
            return Ok((link, tlvs_allowed));
        }
        let _first = bound.get_or_insert((link, tlvs_allowed));
    }
    bound.ok_or(ProbeError::BindFailed)
}

/// The bind request of one attempt (§R14 step 2).
fn bind_command(kind: BindKind, version: u8, valid: &ValidConfig, password: &str) -> Command {
    let request = BindRequest::new(
        Bytes::copy_from_slice(valid.gateway.system_id.as_bytes()),
        Bytes::copy_from_slice(password.as_bytes()),
        Bytes::copy_from_slice(valid.gateway.system_type.as_bytes()),
        version,
        0_u8,
        0_u8,
        Bytes::new(),
    );
    request_command(kind.to_pdu(request), 1_u32)
}

/// A request PDU with its header.
const fn request_command(pdu: Pdu, sequence: u32) -> Command {
    let header = Header::new(
        0_u32,
        CommandId::from_raw(pdu.command_id_raw()),
        CommandStatus::Known(KnownStatus::EsmeRok),
        sequence,
    );
    Command::new(header, pdu)
}

/// The kind of a bind request (§R14 step 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BindKind {
    /// `bind_transceiver`.
    Transceiver,
    /// `bind_transmitter`.
    Transmitter,
    /// `bind_receiver`.
    Receiver,
}

impl BindKind {
    /// The command name.
    const fn name(self) -> &'static str {
        match self {
            Self::Transceiver => "bind_transceiver",
            Self::Transmitter => "bind_transmitter",
            Self::Receiver => "bind_receiver",
        }
    }

    /// The PDU variant.
    const fn to_pdu(self, request: BindRequest) -> Pdu {
        match self {
            Self::Transceiver => Pdu::BindTransceiver(request),
            Self::Transmitter => Pdu::BindTransmitter(request),
            Self::Receiver => Pdu::BindReceiver(request),
        }
    }
}

/// The record of one bind attempt (§R14).
fn bind_attempt(
    command: &'static str,
    version: u8,
    answer: Result<Command, ProbeError>,
) -> BindAttempt {
    let response = match answer {
        Ok(response) => response,
        Err(error) => {
            return BindAttempt {
                command,
                interface_version_sent: version,
                status: NO_RESPONSE,
                sc_interface_version: None,
                system_id: String::new(),
                tlvs_allowed: false,
                error: Some(error.to_string()),
            };
        }
    };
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
    BindAttempt {
        command,
        interface_version_sent: version,
        status: response.header.command_status.raw(),
        sc_interface_version,
        system_id,
        tlvs_allowed,
        error: None,
    }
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
    link: &mut Link,
    recorder: &Recorder,
    report: &mut SmppReport,
) -> Result<(), ProbeError> {
    for sequence in 1_u32..=3_u32 {
        let command = request_command(Pdu::EnquireLink, sequence);
        let start = Instant::now();
        let _response = link.exchange(&command, recorder, report).await?;
        let millis = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        report.enquire_link_rtt_ms.push(millis);
    }
    Ok(())
}

/// Records one inbound PDU (§R14).
pub(crate) fn record_inbound(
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
/// A send without an answer is recorded, it does not end the probe.
async fn send_phase(
    link: &mut Link,
    valid: &ValidConfig,
    probe_config: &ProbeConfig,
    report: &mut SmppReport,
    recorder: &mut Recorder,
    tlvs_allowed: bool,
) {
    let mut sequence = 100_u32;
    for line in &valid.lines {
        let Some(number) = probe_config.destination_for(line.id.as_str()) else {
            continue;
        };
        for test in probe_config.send_tests_for(line.id.as_str()) {
            let text = test.text(line);
            recorder.redactor.register_test_text(&text);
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
            let response = match link.exchange(&command, recorder, report).await {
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
                        destination: recorder.redactor.address(number.as_bytes(), 1_u8, 1_u8),
                        status: NO_RESPONSE,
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
                destination: recorder.redactor.address(number.as_bytes(), 1_u8, 1_u8),
                status,
                message_id,
                elapsed_ms: millis,
            });
        }
    }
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
    let payload: Vec<u8> = if test.uses_payload && tlvs_allowed {
        let mut joined: Vec<u8> = Vec::new();
        for planned in &segments {
            joined.extend_from_slice(&planned.user_data);
        }
        joined
    } else {
        Vec::new()
    };
    let segment = segments.first();
    let user_data = segment.map_or_else(Vec::new, |first| {
        let mut bytes = first.user_data.clone();
        if let Some(udh) = &first.udh {
            let udh_bytes = dsgw_sms::encode_with_length(udh);
            let _splice = bytes.splice(..0, udh_bytes);
        }
        bytes
    });
    let data_coding = test.data_coding();
    let esm_class = if segment.is_some_and(|first| first.udh.is_some()) {
        0x40_u8
    } else {
        0_u8
    };
    let payload_only = test.uses_payload && tlvs_allowed;
    let fields = MessageFields::new(
        Bytes::new(),
        valid.gateway.source_ton,
        valid.gateway.source_npi,
        Bytes::copy_from_slice(valid.gateway.source_addr.as_bytes()),
        valid.gateway.dest_ton,
        valid.gateway.dest_npi,
        Bytes::copy_from_slice(number.as_bytes()),
        esm_class,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        data_coding,
        0_u8,
        if payload_only {
            0_u8
        } else {
            u8::try_from(user_data.len()).unwrap_or(u8::MAX)
        },
        if payload_only {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&user_data)
        },
    );
    let specific = SubmitSmSpecific::new(0_u8, 0_u8, Bytes::new(), Bytes::new(), 0_u8, 0_u8);
    let tlvs = if test.uses_payload && tlvs_allowed {
        vec![Tlv::new(
            TlvTag::Known(KnownTag::MessagePayload),
            Bytes::copy_from_slice(&payload),
        )]
    } else {
        Vec::new()
    };
    SubmitSm::new(fields, specific, tlvs)
}

/// The unbind phase (§R14 step 6): best effort, the gateway may have closed
/// the connection already.
async fn unbind_phase(link: &mut Link, recorder: &Recorder, report: &mut SmppReport) {
    let command = request_command(Pdu::Unbind, 0xFFFF_FFFF_u32);
    let _response = link.exchange(&command, recorder, report).await.ok();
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

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {

    use alloc::{collections::VecDeque, sync::Arc};
    use core::{
        error::Error,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use std::{
        fs::{self, File},
        io::{Error as IoError, Write as _},
        path::{Path, PathBuf},
    };

    use bytes::Bytes;
    use dsgw_core::{Config, ValidConfig, validate};
    use dsgw_smpp::{BoxedStream, Connector};
    use dsgw_smpp_codec::{KnownStatus, KnownTag, TlvTag};
    use dsgw_sms::encode_utf16be;
    use dsgw_testkit::{FakeSmsc, ScriptStep, sc_interface_version_tlv};
    use tempfile::TempDir;
    use tokio::{
        io::{DuplexStream, duplex},
        sync::Mutex,
    };
    use toml::from_str;

    use super::{
        INTERFACE_VERSION_34, INTERFACE_VERSION_50, NO_RESPONSE, Redactor, SendTest, bind_phase,
        build_submit,
    };
    use crate::probe::{
        MAX_SUMMARY_LINES, ProbeConfig, SmppReport, link::Recorder, truncate_lines,
    };

    /// The base config document of the probe test fixture: one line, one
    /// user, one direct destination. The secret paths are substituted by
    /// [`valid_config`].
    const BASE_CONFIG: &str = r#"
[instance]
data_dir = "@DATA_DIR@"
worker_threads = 2
allow_gid_zero = false
landlock = "best-effort"

[logging]
format = "json"
filter = "info"
pii = "masked"

[health]
listen = "0.0.0.0:9464"

[crypto]
storage_keys_file = "@STORAGE_KEYS@"
export_recipients = ["age1pq..."]

[gateway]
transport = "smpp"
host = "192.0.2.10"
port = 2775
system_id = "dsgw"
password_file = "@PASSWORD@"
system_type = ""
interface_version = "auto"
bind = "transceiver"
window = 1
bind_timeout = "15s"
response_timeout = "60s"
enquire_link_interval = "30s"
reconnect_min = "2s"
reconnect_max = "120s"
throttle_pause = "10s"
shutdown_grace = "10s"
max_pdu_len = 66560
dest_ton = 0
dest_npi = 1
dest_plus = false
source_addr = ""
source_ton = 0
source_npi = 0
dc0_alphabet = "gsm7-unpacked"
outbound_gsm7 = false
long_message = "udh8"
registered_delivery = true
inbound_line_resolution = "only-line"

[gateway.tls]
enabled = false

[[lines]]
id = "personal"
port = 0
label = "Personal SIM"
routing_prefix = ""
owner = 111111111
send_enabled = true
daily_send_cap = 200
national_prefix_8_to_plus7 = false

[telegram]
bot_token_file = "@BOT_TOKEN@"
api_base_url = "https://api.telegram.org"
poll_timeout = "50s"
display_time_zone = "UTC"
pq_mode = "prefer"
pq_fallback_cooldown = "1h"
min_tls = "1.3"

[[telegram.users]]
id = 111111111
name = "owner"
lines = ["personal"]
may_select_line = false
allowed_destination_prefixes = ["+7"]
per_minute = 5
per_day = 50

[[telegram.destinations]]
user = 111111111
line = "personal"
chat_id = 111111111
mode = "direct"
default_for_chat = true
allow_shared_chat = false
allowed_extra_member_ids = []

[limits]
max_segments = 6
inbound_backlog_max = 10000
outbound_pending_ttl = "30m"
dlr_wait = "48h"
reassembly_timeout = "10m"
dedup_ttl = "10m"

[retention]
metadata_ttl = "7d"
unknown_body_ttl = "7d"
conversation_ttl = "30d"
quarantine_ttl = "7d"
history = []
"#;

    /// Writes one secret file with the owner-only mode the config
    /// validation requires.
    fn write_secret(dir: &Path, name: &str, content: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.join(name);
        let mut file = File::create(&path)?;
        file.write_all(content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::{fs::Permissions, os::unix::fs::PermissionsExt as _};
            file.set_permissions(Permissions::from_mode(0o600_u32))?;
        }
        Ok(path)
    }

    /// Builds the [`ValidConfig`] of the probe tests: the base document
    /// with the secret files of a temp dir substituted.
    fn valid_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let password = write_secret(dir.path(), "smpp_password", "pw\n")?;
        let bot_token = write_secret(dir.path(), "bot_token", "token\n")?;
        let storage_keys = write_secret(
            dir.path(),
            "storage_keys",
            "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
        )?;
        let document = BASE_CONFIG
            .replace("@DATA_DIR@", &dir.path().display().to_string())
            .replace("@STORAGE_KEYS@", &storage_keys.display().to_string())
            .replace("@PASSWORD@", &password.display().to_string())
            .replace("@BOT_TOKEN@", &bot_token.display().to_string());
        let config: Config = from_str(&document)?;
        let valid = validate(&config).map_err(|violations| -> Box<dyn Error> {
            violations.into_iter().next().map_or_else(
                || Box::<dyn Error>::from("config invalid"),
                |violation| Box::new(violation),
            )
        })?;
        Ok(valid)
    }

    /// A test connector that hands out the given streams in order; when
    /// none is left, `connect` fails.
    struct TestConnector {
        /// The client halves still to hand out.
        streams: Arc<Mutex<VecDeque<DuplexStream>>>,
        /// The number of `connect` calls.
        connects: AtomicUsize,
    }

    impl TestConnector {
        /// Builds a connector over `streams`.
        fn new(streams: Vec<DuplexStream>) -> Self {
            Self {
                streams: Arc::new(Mutex::new(streams.into())),
                connects: AtomicUsize::new(0),
            }
        }
    }

    impl Connector for TestConnector {
        /// Hands out the next stream; fails when none is left.
        fn connect(&self) -> Pin<Box<dyn Future<Output = Result<BoxedStream, IoError>> + Send>> {
            let shared = Arc::clone(&self.streams);
            let _counted = self.connects.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let taken = {
                    let mut streams = shared.lock().await;
                    streams.pop_front()
                };
                let Some(stream) = taken else {
                    return Err(IoError::other("no stream was left"));
                };
                let boxed: BoxedStream = Box::new(stream);
                Ok(boxed)
            })
        }
    }

    /// The recorder of the bind-phase tests: a fresh redactor, no lines.
    fn test_recorder() -> Result<Recorder, Box<dyn Error>> {
        Ok(Recorder {
            redactor: Redactor::new()?,
            msisdns: Vec::new(),
        })
    }

    /// Pins that a bind accepted as transmitter survives a later failed
    /// connection: the receiver attempt is recorded with its error and the
    /// bound session is returned (§R14 step 2).
    ///
    /// # Panics
    ///
    /// When a bind attempt is lost or an accepted bind is dropped.
    #[tokio::test]
    async fn bind_phase_keeps_an_accepted_bind_when_a_later_connect_fails()
    -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let _fake = FakeSmsc::spawn(
            server,
            vec![
                ScriptStep::ExpectBind {
                    version: INTERFACE_VERSION_50,
                    respond_status: KnownStatus::EsmeRinvPaswd,
                    system_id: Bytes::new(),
                    tlvs: Vec::new(),
                },
                ScriptStep::ExpectBind {
                    version: INTERFACE_VERSION_34,
                    respond_status: KnownStatus::EsmeRinvPaswd,
                    system_id: Bytes::new(),
                    tlvs: Vec::new(),
                },
                ScriptStep::ExpectBind {
                    version: INTERFACE_VERSION_34,
                    respond_status: KnownStatus::EsmeRok,
                    system_id: Bytes::from_static(b"mc"),
                    tlvs: vec![sc_interface_version_tlv()],
                },
            ],
        );
        let recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let (_link, tlvs_allowed) =
            bind_phase(&connector, &valid, "pw", &recorder, &mut report).await?;
        assert!(
            tlvs_allowed,
            "the accepted transmitter bind negotiated TLVs"
        );
        assert_eq!(report.bind.len(), 4_usize);
        let accepted = report
            .bind
            .get(2)
            .ok_or("missing the transmitter attempt")?;
        assert_eq!(accepted.status, 0_u32);
        assert!(accepted.tlvs_allowed);
        let failed_open = report.bind.get(3).ok_or("missing the receiver attempt")?;
        assert_eq!(failed_open.status, NO_RESPONSE);
        assert!(failed_open.error.is_some());
        Ok(())
    }

    /// Pins that a bind attempt whose connection is reopened after a
    /// refused bind is recorded even when the reopen fails (§R14 step 2).
    ///
    /// # Panics
    ///
    /// When the reopened attempt vanishes from the report.
    #[tokio::test]
    async fn bind_phase_records_an_attempt_whose_reopen_fails() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let _fake = FakeSmsc::spawn(
            server,
            vec![
                ScriptStep::ExpectBind {
                    version: INTERFACE_VERSION_50,
                    respond_status: KnownStatus::EsmeRinvPaswd,
                    system_id: Bytes::new(),
                    tlvs: Vec::new(),
                },
                ScriptStep::DropConnection,
            ],
        );
        let recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let result = bind_phase(&connector, &valid, "pw", &recorder, &mut report).await;
        assert!(result.is_err(), "no attempt was accepted");
        assert_eq!(report.bind.len(), 4_usize);
        let refused = report.bind.first().ok_or("missing the first attempt")?;
        assert_eq!(refused.status, KnownStatus::EsmeRinvPaswd.raw());
        assert!(refused.error.is_none());
        let reopened = report.bind.get(1).ok_or("missing the reopened attempt")?;
        assert_eq!(reopened.status, NO_RESPONSE);
        assert!(
            reopened.error.is_some(),
            "the failed reopen must be recorded"
        );
        assert_eq!(reopened.command, "bind_transceiver");
        assert_eq!(reopened.interface_version_sent, INTERFACE_VERSION_34);
        Ok(())
    }

    /// Pins that a response timeout keeps the connection: the probe reuses
    /// the still-open link instead of opening a new one for every attempt
    /// (§R14 step 2).
    ///
    /// # Panics
    ///
    /// When the timed-out connection is dropped instead of reused.
    #[tokio::test(start_paused = true)]
    async fn bind_phase_keeps_a_link_whose_answer_timed_out() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let (client1, server1) = duplex(64 * 1024);
        let (client2, server2) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client1, client2]);
        let _fake = FakeSmsc::spawn(
            server1,
            vec![ScriptStep::ExpectBind {
                version: INTERFACE_VERSION_50,
                respond_status: KnownStatus::EsmeRinvPaswd,
                system_id: Bytes::new(),
                tlvs: Vec::new(),
            }],
        );
        // The second server half stays open: the client's second connection
        // gets no answer and burns the response timeout.
        let _server2 = server2;
        let recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let result = bind_phase(&connector, &valid, "pw", &recorder, &mut report).await;
        assert!(result.is_err(), "no attempt was accepted");
        assert_eq!(
            connector.connects.load(Ordering::Relaxed),
            2_usize,
            "the timed-out connection must be reused, not replaced by a new one"
        );
        assert_eq!(report.bind.len(), 4_usize);
        let timed_out = report.bind.get(1).ok_or("missing the second attempt")?;
        assert_eq!(timed_out.status, NO_RESPONSE);
        assert!(timed_out.error.is_some());
        Ok(())
    }

    /// Pins that the probe's `submit_sm` for a two-segment UCS-2 message
    /// carries the UDHL-prefixed 8-bit UDH (`05 00 03 2A 02 01`) at the
    /// front of `short_message` and sets the UDHI `esm_class` bit.
    ///
    /// # Panics
    ///
    /// Fails if the UDH encoding or the UDHI bit changes.
    #[test]
    fn build_submit_udh8_pins_udhl_and_udhi() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let test = SendTest {
            name: "ucs2-long-udh8",
            uses_payload: false,
        };
        let body = "\u{043F}".repeat(71);
        let submit = build_submit(&valid, "+10000000000", &test, &body, false);
        let expected_prefix: [u8; 6] = [0x05, 0x00, 0x03, 0x2A, 0x02, 0x01];
        assert!(
            submit.fields.short_message.starts_with(&expected_prefix),
            "short_message must start with the UDHL-prefixed UDH"
        );
        assert_eq!(
            submit.fields.esm_class, 0x40_u8,
            "esm_class must carry the UDHI bit for a UDH segment"
        );
        Ok(())
    }

    /// Pins that a single-segment UCS-2 probe message carries no UDHI bit
    /// and its `short_message` is exactly the UTF-16BE text.
    ///
    /// # Panics
    ///
    /// Fails if the `esm_class` or the `short_message` encoding changes.
    #[test]
    fn build_submit_short_pins_no_udhi_and_utf16be() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let test = SendTest {
            name: "ucs2-short",
            uses_payload: false,
        };
        let body = "probe-ucs2-short";
        let submit = build_submit(&valid, "+10000000000", &test, body, false);
        assert_eq!(
            submit.fields.esm_class, 0_u8,
            "esm_class must be 0 without a UDH"
        );
        assert_eq!(
            submit.fields.short_message,
            Bytes::copy_from_slice(&encode_utf16be(body)),
            "short_message must be the UTF-16BE text"
        );
        Ok(())
    }

    /// Pins that a payload probe message with negotiated TLVs moves the
    /// complete text (all segments joined) into the `message_payload` TLV
    /// and empties `sm_length` and `short_message`.
    ///
    /// # Panics
    ///
    /// Fails if the payload-only split changes.
    #[test]
    fn build_submit_payload_pins_tlv_only() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let test = SendTest {
            name: "ucs2-long-payload",
            uses_payload: true,
        };
        let body = "probe-ucs2-long-payload text that exceeds the single-segment capacity of UCS-2 with the message_payload TLV and forces at least two segments to be planned and submitted by the probe";
        let submit = build_submit(&valid, "+10000000000", &test, body, true);
        assert_eq!(
            submit.fields.sm_length, 0_u8,
            "sm_length must be 0 for a payload-only message"
        );
        assert!(
            submit.fields.short_message.is_empty(),
            "short_message must be empty for a payload-only message"
        );
        assert_eq!(
            submit.tlvs.len(),
            1_usize,
            "exactly one TLV must carry the payload"
        );
        let tlv = submit.tlvs.first().ok_or("missing payload TLV")?;
        assert_eq!(
            tlv.tag,
            TlvTag::Known(KnownTag::MessagePayload),
            "the TLV must be message_payload"
        );
        assert_eq!(
            tlv.value,
            Bytes::copy_from_slice(&encode_utf16be(body)),
            "the TLV must carry the complete text"
        );
        Ok(())
    }

    /// Pins that the summary has at most `MAX_SUMMARY_LINES` lines, the
    /// truncation marker included: the limit the program passes is the one
    /// the test uses, so changing the constant changes the test.
    ///
    /// # Panics
    ///
    /// When it has more, or a line is lost without the marker.
    #[test]
    fn truncate_lines_counts_its_marker() {
        let max = MAX_SUMMARY_LINES;
        let mut exact = vec!["x".to_owned(); max];
        truncate_lines(&mut exact, max);
        assert_eq!(exact, vec!["x".to_owned(); max]);

        let mut long = vec!["x".to_owned(); max.saturating_add(1_usize)];
        truncate_lines(&mut long, max);
        assert_eq!(long.len(), max);
        assert_eq!(long.last().map(String::as_str), Some("... (truncated)"));
    }

    /// Pins that a broken probe config is reported by its position, never
    /// with its text: the broken line may hold a phone number.
    ///
    /// # Panics
    ///
    /// When the message is another one.
    #[test]
    fn a_broken_probe_config_is_reported_without_its_text() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("probe.toml");
        fs::write(
            &path,
            "send_tests = []\n[[test_destinations]]\nnumber = +79991234567x\n",
        )?;
        let shown = match ProbeConfig::load(&path) {
            Ok(_) => return Err("the broken file was accepted".into()),
            Err(error) => error.to_string(),
        };
        assert_eq!(
            shown,
            format!(
                "probe config {} is invalid at line 3, column 10",
                path.display()
            )
        );
        Ok(())
    }

    /// Pins the inbound-wait precedence: the `--wait-inbound` flag wins
    /// over `inbound_wait` of the file, the file wins over the 10-minute
    /// default, and no setting means the 10-minute default.
    ///
    /// # Panics
    ///
    /// When the precedence is another one.
    #[test]
    fn wait_precedence_flag_over_file_over_default() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("probe.toml");
        fs::write(&path, "inbound_wait = \"1s\"\n")?;
        let configured = ProbeConfig::load(&path)?;
        assert_eq!(
            configured.wait(Some("10m"))?.as_secs(),
            600_u64,
            "the flag must win over the file"
        );
        assert_eq!(
            configured.wait(None)?.as_secs(),
            1_u64,
            "the file must win over the default"
        );
        let empty = dir.path().join("empty.toml");
        fs::write(&empty, "")?;
        let bare = ProbeConfig::load(&empty)?;
        assert_eq!(
            bare.wait(None)?.as_secs(),
            600_u64,
            "no setting must mean the 10-minute default"
        );
        Ok(())
    }

    /// Pins the inbound-wait grammar: `s`, `m`, `h` and `d` units parse,
    /// a unitless value is refused (the removed parser read it as minutes).
    ///
    /// # Panics
    ///
    /// When the grammar is another one.
    #[test]
    fn wait_grammar_pins_units_and_refuses_unitless() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("probe.toml");
        fs::write(&path, "")?;
        let config = ProbeConfig::load(&path)?;
        assert_eq!(config.wait(Some("1s"))?.as_secs(), 1_u64, "seconds");
        assert_eq!(config.wait(Some("10m"))?.as_secs(), 600_u64, "minutes");
        assert_eq!(config.wait(Some("2h"))?.as_secs(), 7_200_u64, "hours");
        assert_eq!(config.wait(Some("1d"))?.as_secs(), 86_400_u64, "days");
        assert!(
            config.wait(Some("600")).is_err(),
            "a unitless value must be refused"
        );
        Ok(())
    }
}
