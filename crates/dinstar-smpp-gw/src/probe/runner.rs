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
use core::{
    fmt::{self, Write as _},
    time::Duration,
};
use std::{
    io::{Error as IoError, Write as _},
    time::Instant,
};

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use dsgw_core::{Line, ModelError, MsisdnE164, ValidConfig, destination_address};
use dsgw_smpp::Connector;
use dsgw_smpp_codec::{
    BindRequest, BindResponse, Command, CommandId, CommandStatus, Header, KnownStatus, KnownTag,
    MessageFields, Pdu, SubmitSm, SubmitSmSpecific, Tlv, TlvTag, esm_class_udhi,
};
use dsgw_sms::{ConcatMode, ConcatRef, Encoding, encode_with_length, plan_segments};
use dsgw_store::{KeyRing, Store};
use dsgw_tls::TlsError;
use secrecy::ExposeSecret as _;

use crate::{
    config_load::LoadedConfig,
    device::connector,
    env::Env,
    probe::{
        BindAttempt, NoopKxObserver, ProbeConfig, SendRecord, SmppReport, VENDOR_TLV_MAX,
        VENDOR_TLV_MIN, is_address_like, is_payload_tag, is_probe_marker,
        link::{Link, Recorder},
        record::{is_receipt, redacted_address},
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

/// The sequence number of the first `submit_sm`, above those of the
/// `enquire_link`s.
const FIRST_SUBMIT_SEQUENCE: u32 = 100_u32;

/// The sequence of the `unbind`: the largest one SMPP allows (S5 section
/// 3.2.1.4), so it never meets that of a submit.
const UNBIND_SEQUENCE: u32 = 0x7FFF_FFFF_u32;

/// The failure of [`build_submits`]: the text cannot be planned, or the
/// configured destination is no E.164 number.
#[derive(Debug, thiserror::Error)]
enum BuildError {
    /// The text needs more parts than `max_segments` allows, or a character
    /// is not encodable.
    #[error(transparent)]
    Segment(#[from] dsgw_sms::SegmentError),
    /// The configured destination is no E.164 number.
    #[error(transparent)]
    Number(#[from] ModelError),
    /// The text plans no part at all.
    #[error("the text plans no part")]
    Empty,
}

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
// NOT cancel-safe: the probe runs it to its end.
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
// NOT cancel-safe: the probe runs it to its end.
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
    if let Err(error) = link.listen(wait, &recorder, report, never).await {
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

    if report.sends.iter().any(accepted) {
        say(
            env,
            &format!("waiting up to {} s for receipts\n", wait.as_secs()),
        );
        if let Err(error) = link.listen(wait, &recorder, report, all_final).await {
            report.receipts_error = Some(error.to_string());
        }
    }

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
    say(env, &text);
}

/// Shows `text` on stderr at once: the owner acts on it while the probe waits.
fn say(env: &dyn Env, text: &str) {
    let _write = env.stderr().write_all(text.as_bytes());
    env.flush();
}

/// The redactor: a per-report random salt and the SHA-256-8 hash (§R14).
pub(crate) struct Redactor {
    /// The per-report salt.
    salt: [u8; 16],
    /// The probe-sent test texts (kept in the report).
    test_texts: Vec<String>,
    /// The expected inbound markers (kept in the report).
    markers: Vec<String>,
}

/// Leaves out `salt` and `test_texts`: private data never reaches a log.
impl fmt::Debug for Redactor {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("markers", &self.markers)
            .finish_non_exhaustive()
    }
}

impl Redactor {
    /// Builds a redactor with a fresh random salt.
    ///
    /// # Errors
    ///
    /// [`ProbeError::Random`] when the system RNG fails.
    pub(crate) fn new() -> Result<Self, ProbeError> {
        let mut salt = [0_u8; 16];
        getrandom::fill(&mut salt).map_err(ProbeError::Random)?;
        Ok(Self {
            salt,
            test_texts: Vec::new(),
            markers: Vec::new(),
        })
    }

    /// Registers a probe-sent test text (kept in the report).
    pub(crate) fn register_test_text(&mut self, text: &str) {
        self.test_texts.push(text.to_owned());
    }

    /// Registers an expected inbound marker (kept in the report).
    fn register_marker(&mut self, marker: &str) {
        self.markers.push(marker.to_owned());
    }

    /// Whether the report may show `text`: a probe marker, an expected inbound
    /// marker or a text the probe has sent.
    pub(crate) fn is_kept(&self, text: &str) -> bool {
        is_probe_marker(text)
            || self
                .markers
                .iter()
                .chain(&self.test_texts)
                .any(|known| known == text)
    }

    /// The salted SHA-256-8 hash of `bytes` (hex).
    pub(crate) fn hash(&self, bytes: &[u8]) -> String {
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
// NOT cancel-safe: the probe runs it to its end.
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
        if answer.is_err() && link.answered() {
            // Some gateways close the connection after a refused bind.
            match Link::open(connector, max_pdu_len).await {
                Ok(fresh) => {
                    link = fresh;
                    answer = link.exchange(&command, recorder, report).await;
                }
                // The reopen failed: the attempt is recorded with that error.
                Err(error) => answer = Err(error),
            }
        }
        // A connection without an answer is never used again: every bind has
        // the sequence 1, so a late answer would be taken for the answer to
        // the next attempt.
        let failed = answer.is_err();
        let attempt = bind_attempt(kind.name(), version, answer);
        let accepted = attempt.status == 0_u32;
        let tlvs_allowed = attempt.tlvs_allowed;
        report.bind.push(attempt);
        if !accepted {
            idle = (!failed).then_some(link);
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
    let (sc_interface_version, system_id, tlvs_allowed) = if let Pdu::BindTransceiverResp(resp)
    | Pdu::BindTransmitterResp(resp)
    | Pdu::BindReceiverResp(resp) =
        &response.pdu
    {
        bind_attempt_fields(resp)
    } else {
        (None, String::new(), false)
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
// NOT cancel-safe: the probe runs it to its end.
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

/// Whether the gateway accepted this part.
const fn accepted(send: &SendRecord) -> bool {
    send.status == 0_u32
}

/// The wait of step 4 ends only with its timeout: no receipt has been sent
/// yet.
const fn never(_report: &SmppReport) -> bool {
    false
}

/// Whether every accepted part has its last receipt.
///
/// A part with no message id of its own (a response that is not a
/// `submit_sm_resp`) has no receipt to wait for.
fn all_final(report: &SmppReport) -> bool {
    report
        .sends
        .iter()
        .filter(|send| accepted(send) && !send.message_id.is_empty())
        .all(|send| {
            report.receipts.iter().any(|receipt| {
                receipt.is_final
                    && receipt.receipted_message_id.as_deref() == Some(&send.message_id)
            })
        })
}

/// The send phase (§R14 step 5): every part of every enabled test.
///
/// A send without an answer is recorded, it does not end the probe.
// NOT cancel-safe: the probe runs it to its end.
async fn send_phase(
    link: &mut Link,
    valid: &ValidConfig,
    probe_config: &ProbeConfig,
    report: &mut SmppReport,
    recorder: &mut Recorder,
    tlvs_allowed: bool,
) {
    for line in &valid.lines {
        let destination = probe_config.destination_for(line.id.as_str());
        for test in probe_config.send_tests_for(line.id.as_str()) {
            let text = test.text(line);
            recorder.redactor.register_test_text(&text);
            let mut record = SendRecord {
                line: line.id.to_string(),
                test: test.name,
                part: 1_u32,
                parts: 1_u32,
                destination: String::new(),
                status: NO_RESPONSE,
                message_id: String::new(),
                elapsed_ms: 0_u64,
                error: None,
            };
            if test.uses_payload && !tlvs_allowed {
                record.error = Some("not sent: the gateway does not allow TLVs".to_owned());
                report.sends.push(record);
                continue;
            }
            match build_submits(valid, line, destination, test, &text) {
                Ok(built) => {
                    let (ton, npi, address) =
                        destination_address(&valid.gateway, line, &built.number);
                    record.destination =
                        redacted_address(&recorder.redactor, address.as_bytes(), ton, npi);
                    record.parts = u32::try_from(built.submits.len()).unwrap_or(u32::MAX);
                    for submit in built.submits {
                        send_part(link, submit, record.clone(), recorder, report).await;
                        record.part = record.part.saturating_add(1_u32);
                    }
                }
                Err(error) => {
                    record.error = Some(format!("not sent: {error}"));
                    report.sends.push(record);
                }
            }
        }
    }
}

/// Sends one part and records the answer in `record`.
// NOT cancel-safe: the probe runs it to its end.
async fn send_part(
    link: &mut Link,
    submit: SubmitSm,
    mut record: SendRecord,
    recorder: &Recorder,
    report: &mut SmppReport,
) {
    let earlier = u32::try_from(report.sends.len()).unwrap_or(u32::MAX);
    let command = request_command(
        Pdu::SubmitSm(submit),
        FIRST_SUBMIT_SEQUENCE.saturating_add(earlier),
    );
    let start = Instant::now();
    match link.exchange(&command, recorder, report).await {
        Ok(response) => {
            record.status = response.header.command_status.raw();
            if let Pdu::SubmitSmResp(resp) = &response.pdu {
                record.message_id = String::from_utf8_lossy(&resp.message_id).into_owned();
            }
        }
        // The device closed the connection or did not answer: the record
        // says so and the next test follows (§R14: the probe is a
        // diagnostic tool, a silent gateway must not abort it).
        Err(error) => record.error = Some(error.to_string()),
    }
    record.elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    report.sends.push(record);
}

/// The `submit_sm`s of one send test, with the destination number they carry
/// (§R14 step 5).
#[derive(Clone)]
struct BuiltSubmits {
    /// The destination number the submits carry.
    number: MsisdnE164,
    /// The `submit_sm`s, one per part, or one with the whole text in the
    /// `message_payload` TLV.
    submits: Vec<SubmitSm>,
}

/// Builds the `submit_sm`s for one send test (§R14 step 5): one per part, or
/// a single one with the whole text in the `message_payload` TLV.
///
/// `destination` is the configured test destination of the line, verbatim:
/// it is parsed here, so a destination that is no E.164 number is a recorded
/// error, never a line that vanishes.
///
/// # Errors
///
/// [`BuildError::Segment`] when the text needs more parts than `max_segments`;
/// [`BuildError::Number`] when `destination` is no E.164 number;
/// [`BuildError::Empty`] when the text plans no part at all.
fn build_submits(
    valid: &ValidConfig,
    line: &Line,
    destination: Option<&str>,
    test: SendTest,
    body: &str,
) -> Result<BuiltSubmits, BuildError> {
    let (encoding, concat) = test.encoding_concat();
    let reference = ConcatRef::Eight(0x2A_u8);
    let max_segments = usize::try_from(valid.limits.max_segments).unwrap_or(6_usize);
    let segments = plan_segments(body, encoding, concat, reference, max_segments)?;
    if segments.is_empty() {
        return Err(BuildError::Empty);
    }
    let number = destination.map_or(Err(ModelError::NotE164), MsisdnE164::parse)?;
    let (ton, npi, address) = destination_address(&valid.gateway, line, &number);
    let build = |esm_class: u8, user_data: Vec<u8>, tlvs: Vec<Tlv>| {
        let fields = MessageFields::new(
            Bytes::new(),
            valid.gateway.source_ton,
            valid.gateway.source_npi,
            Bytes::copy_from_slice(valid.gateway.source_addr.as_bytes()),
            ton,
            npi,
            Bytes::copy_from_slice(address.as_bytes()),
            esm_class,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            1_u8,
            0_u8,
            test.data_coding(),
            0_u8,
            u8::try_from(user_data.len()).unwrap_or(u8::MAX),
            Bytes::from(user_data),
        );
        let specific = SubmitSmSpecific::new(0_u8, 0_u8, Bytes::new(), Bytes::new(), 0_u8, 0_u8);
        SubmitSm::new(fields, specific, tlvs)
    };
    if test.uses_payload {
        let whole: Vec<u8> = segments
            .into_iter()
            .flat_map(|segment| segment.user_data)
            .collect();
        let payload = Tlv::new(TlvTag::Known(KnownTag::MessagePayload), Bytes::from(whole));
        return Ok(BuiltSubmits {
            number,
            submits: vec![build(0_u8, Vec::new(), vec![payload])],
        });
    }
    Ok(BuiltSubmits {
        number,
        submits: segments
            .into_iter()
            .map(|segment| match segment.udh {
                Some(udh) => {
                    let mut user_data = encode_with_length(&udh);
                    user_data.extend_from_slice(&segment.user_data);
                    build(0x40_u8, user_data, Vec::new())
                }
                None => build(0_u8, segment.user_data, Vec::new()),
            })
            .collect(),
    })
}

/// The unbind phase (§R14 step 6): best effort, the gateway may have closed
/// the connection already.
// NOT cancel-safe: the probe runs it to its end.
async fn unbind_phase(link: &mut Link, recorder: &Recorder, report: &mut SmppReport) {
    let command = request_command(Pdu::Unbind, UNBIND_SEQUENCE);
    let _response = link.exchange(&command, recorder, report).await.ok();
}

/// Computes the observations (§R14).
fn compute_observations(report: &mut SmppReport) {
    // A receipt can be faster than the answer that names its message id.
    for receipt in &mut report.receipts {
        if receipt.line.is_empty() {
            let id = receipt.receipted_message_id.as_deref();
            let send = report
                .sends
                .iter()
                .find(|send| accepted(send) && id == Some(send.message_id.as_str()));
            receipt.line = send.map_or_else(String::new, |found| found.line.clone());
        }
    }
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
        .filter_map(|record| record.fields.as_ref())
        .any(|fields| fields.data_coding == 0_u8 && !is_receipt(fields.esm_class));
    report.observations.udh_seen = report
        .inbound
        .iter()
        .filter_map(|record| record.fields.as_ref())
        .any(|fields| esm_class_udhi(fields.esm_class));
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
    fn text(self, line: &Line) -> String {
        match self.name {
            "ucs2-short" => format!("probe-ucs2-short {}", line.id.as_str()),
            "gsm7-short" => format!("probe-gsm7-short {}", line.id.as_str()),
            "ucs2-long-udh8" => "probe-ucs2-long-udh8: longer than one SMS, it is sent in two parts and must arrive as one message".to_owned(),
            "ucs2-long-payload" => "probe-ucs2-long-payload: longer than one SMS, it is sent in one request and must arrive as one message".to_owned(),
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
        time::Duration,
    };
    use std::{
        fs::{self, File},
        io::{Error as IoError, Write as _},
        path::{Path, PathBuf},
        sync::PoisonError,
    };

    use bytes::Bytes;
    use dsgw_core::{Config, ValidConfig, validate};
    use dsgw_smpp::{BoxedStream, Connector, SmppFrameCodec};
    use dsgw_smpp_codec::{KnownStatus, KnownTag, Pdu, SubmitSm, TlvTag};
    use dsgw_sms::{ConcatRef, encode_utf16be, plan_segments};
    use dsgw_testkit::{FakeSmsc, ScriptStep, sc_interface_version_tlv};
    use futures_util::SinkExt as _;
    use tempfile::TempDir;
    use tokio::{
        io::{DuplexStream, duplex},
        sync::Mutex,
        time::{Instant, interval, timeout},
    };
    use tokio_util::codec::Framed;
    use toml::from_str;

    use super::{
        INTERFACE_VERSION_34, INTERFACE_VERSION_50, NO_RESPONSE, ProbeError, Redactor, SendTest,
        all_final, bind_phase, build_submits, print_prompt, request_command, say, send_phase,
        unbind_phase,
    };
    use crate::{
        TestEnv,
        probe::{
            MAX_SEND_TESTS, MAX_SUMMARY_LINES, ProbeConfig, SendRecord, SmppReport,
            config::{TestDestination, send_test_for},
            link::{Link, Recorder},
            record::redacted_address,
            report::ReceiptRecord,
            truncate_lines,
        },
    };

    /// Every prompt is flushed on its own: the owner has to act on it while
    /// the probe waits, not read it when the probe has ended.
    ///
    /// # Panics
    ///
    /// When a prompt stays in the buffer.
    #[test]
    fn a_prompt_is_shown_at_once() -> Result<(), Box<dyn Error>> {
        let env = TestEnv::new("");
        print_prompt(&valid_config()?, Duration::from_secs(5), &env);
        let first = env.stderr_bytes().len();
        assert!(first > 0, "the prompt is written");
        say(&env, "next\n");
        let flushes = env
            .flushes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(flushes, vec![first, first + "next\n".len()]);
        Ok(())
    }

    /// The base config document of the probe test fixture: one line, one
    /// user, one direct destination. The secret paths are substituted by
    /// [`valid_config`].
    const BASE_CONFIG: &str = r#"
[instance]
data_dir = "@DATA_DIR@"
worker_threads = 2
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
sim_identity = "only-line"

[gateway.tls]
enabled = false

[sim.personal]
port = 0
label = "Personal SIM"
routing_prefix = ""
allowlist_to = ["+7"]

[sim.personal.telegram]
user = 111111111

[telegram]
bot_token_file = "@BOT_TOKEN@"
api_base_url = "https://api.telegram.org"
poll_timeout = "50s"
display_time_zone = "UTC"
pq_mode = "prefer"
pq_fallback_cooldown = "1h"
min_tls = "1.3"

[limits]
max_segments = 6
inbound_backlog_max = 10000
outbound_pending_ttl = "30m"
dlr_wait = "48h"
reassembly_timeout = "10m"
dedup_ttl = "10m"
sms_per_minute = 5
sms_per_day = 50

[retention]
metadata_ttl = "7d"
unknown_body_ttl = "7d"
conversation_ttl = "30d"
quarantine_ttl = "7d"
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

    /// The `submit_sm`s of `test` with the text `body` for the only line,
    /// through the probe-config destination of that line.
    fn submits(
        valid: &ValidConfig,
        test: SendTest,
        body: &str,
    ) -> Result<Vec<SubmitSm>, Box<dyn Error>> {
        let line = valid.lines.first().ok_or("no line")?;
        let probe_config = probe_config()?;
        let destination = probe_config.destination_for(line.id.as_str());
        Ok(build_submits(valid, line, destination, test, body)?.submits)
    }

    /// The probe config of the tests: one test destination for the only
    /// line, `+10000000000`.
    fn probe_config() -> Result<ProbeConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("probe.toml");
        fs::write(
            &path,
            "send_tests = [\"ucs2-short\"]\n[[test_destinations]]\nline = \"personal\"\nnumber = \"+10000000000\"\n",
        )?;
        Ok(ProbeConfig::load(&path)?)
    }

    /// Pins that a final receipt for one accepted part ends the receipts
    /// wait.
    ///
    /// The other parts of a concatenated message share the one message id
    /// of the reassembled SMS, so a part with no id of its own must not
    /// keep the wait running.
    ///
    /// # Panics
    ///
    /// When the wait runs on for a part that can never answer.
    #[test]
    fn all_final_stops_when_a_final_receipt_covers_the_accepted_parts() {
        let mut report = SmppReport::default();
        report.sends.push(SendRecord {
            line: "personal".to_owned(),
            test: "ucs2-long-udh8",
            part: 1_u32,
            parts: 2_u32,
            destination: String::new(),
            status: 0_u32,
            message_id: "id-1".to_owned(),
            elapsed_ms: 0_u64,
            error: None,
        });
        report.sends.push(SendRecord {
            line: "personal".to_owned(),
            test: "ucs2-long-udh8",
            part: 2_u32,
            parts: 2_u32,
            destination: String::new(),
            status: 0_u32,
            message_id: String::new(),
            elapsed_ms: 0_u64,
            error: None,
        });
        assert!(!all_final(&report), "no receipt yet: the wait must run on");
        report.receipts.push(ReceiptRecord {
            line: "personal".to_owned(),
            receipted_message_id: Some("id-1".to_owned()),
            message_state: None,
            stat: None,
            err: None,
            state: "Delivered".to_owned(),
            is_final: true,
            text: String::new(),
        });
        assert!(
            all_final(&report),
            "the final receipt of the reassembled message ends the wait"
        );
    }

    /// Pins that both long texts need exactly two SMS.
    ///
    /// # Panics
    ///
    /// When a text is shorter or longer.
    #[test]
    fn long_texts_need_two_parts() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let line = valid.lines.first().ok_or("no line")?;
        for name in ["ucs2-long-udh8", "ucs2-long-payload"] {
            // The test the probe actually configures for this name, so the
            // payload test carries its `message_payload` TLV here too.
            let configured = send_test_for(name).ok_or("no configured test")?;
            let body = configured.text(line);
            let units = body.encode_utf16().count();
            assert!((71..=134).contains(&units), "{name} has {units} units");
            // The real planner, not a length window: both texts plan exactly
            // two segments at their configured capacity (67 with the 6-octet
            // concat UDH, 70 without).
            let (encoding, concat) = configured.encoding_concat();
            let segments =
                plan_segments(&body, encoding, concat, ConcatRef::Eight(0x2A_u8), 6_usize)?;
            assert_eq!(segments.len(), 2_usize, "{name} plans {segments:?}");
        }
        Ok(())
    }

    /// Pins that a configured destination that is no E.164 number is
    /// recorded as an error, not dropped: the line stays in `sends[]` with
    /// `NO_RESPONSE` and the reason (§R14 step 5).
    ///
    /// # Panics
    ///
    /// When the line vanishes or the record is silent.
    #[tokio::test(start_paused = true)]
    async fn send_phase_records_a_bad_destination() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let line = valid.lines.first().ok_or("no line")?;
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let _fake = FakeSmsc::spawn(server, vec![ScriptStep::DropConnection]);
        let mut connection = Link::open(&connector, valid.gateway.max_pdu_len).await?;
        let mut recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let probe_config = ProbeConfig {
            test_destinations: vec![TestDestination {
                line: line.id.to_string(),
                number: "10000000000".to_owned(),
            }],
            send_tests: vec!["ucs2-short".to_owned()],
            inbound_wait: None,
            expected_inbound_markers: Vec::new(),
        };
        send_phase(
            &mut connection,
            &valid,
            &probe_config,
            &mut report,
            &mut recorder,
            true,
        )
        .await;
        let [record] = report.sends.as_slice() else {
            return Err("one send record expected".into());
        };
        assert_eq!(record.line, "personal");
        assert_eq!(record.test, "ucs2-short");
        assert_eq!(record.status, NO_RESPONSE);
        assert!(
            record.error.is_some(),
            "the bad destination must be recorded"
        );
        Ok(())
    }

    /// Pins the whole send path of a good configured destination.
    ///
    /// The probe-config number is parsed, `destination_address` builds the
    /// daemon form and `redacted_address` records it, so the number shared
    /// between `send_phase` and `build_submits` is exercised by the real
    /// parts, not written by the test (§R14 step 5).
    ///
    /// # Panics
    ///
    /// When the destination is lost, the record is silent or the number is
    /// no longer the daemon form.
    #[tokio::test(start_paused = true)]
    async fn send_phase_records_the_configured_destination() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let line = valid.lines.first().ok_or("no line")?;
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let _fake = FakeSmsc::spawn(
            server,
            vec![
                ScriptStep::RespondSubmit {
                    status: KnownStatus::EsmeRok,
                    message_id: Bytes::from_static(b"msg-1"),
                    tlvs: Vec::new(),
                    delay: Duration::ZERO,
                },
                ScriptStep::DropConnection,
            ],
        );
        let mut connection = Link::open(&connector, valid.gateway.max_pdu_len).await?;
        let mut recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let probe_config = ProbeConfig {
            test_destinations: vec![TestDestination {
                line: line.id.to_string(),
                number: "+10000000000".to_owned(),
            }],
            send_tests: vec!["ucs2-short".to_owned()],
            inbound_wait: None,
            expected_inbound_markers: Vec::new(),
        };
        send_phase(
            &mut connection,
            &valid,
            &probe_config,
            &mut report,
            &mut recorder,
            true,
        )
        .await;
        let [record] = report.sends.as_slice() else {
            return Err("one send record expected".into());
        };
        assert_eq!(record.line, "personal");
        assert_eq!(record.test, "ucs2-short");
        assert_eq!(record.status, 0_u32);
        assert_eq!(record.message_id, "msg-1");
        assert_eq!(record.parts, 1_u32);
        assert_eq!(record.part, 1_u32);
        assert!(record.error.is_none());
        // The configured number is `+10000000000`; `dest_plus = false` and
        // the line has no routing prefix, so the daemon form is the digits.
        assert_eq!(
            record.destination,
            redacted_address(&recorder.redactor, b"10000000000", 0_u8, 1_u8),
            "the destination is the redacted daemon form of the configured number"
        );
        Ok(())
    }

    /// Pins that a text that plans no part is recorded as an error, not
    /// dropped: the test stays in `sends[]` with `NO_RESPONSE` and the
    /// reason, like every other outcome of `build_submits` (§R14 step 5).
    ///
    /// # Panics
    ///
    /// When the test vanishes or the record is silent.
    #[test]
    fn build_submits_refuses_an_empty_plan() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let line = valid.lines.first().ok_or("no line")?;
        let probe_config = probe_config()?;
        let destination = probe_config.destination_for(line.id.as_str());
        let test = SendTest {
            name: "ucs2-short",
            uses_payload: false,
        };
        let error = build_submits(&valid, line, destination, test, "")
            .err()
            .ok_or("an empty text must not plan a part")?;
        assert_eq!(
            error.to_string(),
            "the text plans no part",
            "the empty plan must be a named error"
        );
        Ok(())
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
    #[tokio::test(start_paused = true)]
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
    #[tokio::test(start_paused = true)]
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

    /// Pins that a connection whose bind got no answer in time is not used
    /// again (§R14 step 2).
    ///
    /// Every bind has the sequence 1: on the same connection a late answer
    /// would be recorded as the answer to the next attempt.
    ///
    /// # Panics
    ///
    /// When the next attempt runs on the silent connection.
    #[tokio::test(start_paused = true)]
    async fn bind_phase_leaves_a_connection_that_did_not_answer() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let (silent, _silent_server) = duplex(64 * 1024);
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![silent, client]);
        let _fake = FakeSmsc::spawn(
            server,
            vec![ScriptStep::ExpectBind {
                version: INTERFACE_VERSION_34,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            }],
        );
        let recorder = test_recorder()?;
        let mut report = SmppReport::default();
        let (_link, tlvs_allowed) =
            bind_phase(&connector, &valid, "pw", &recorder, &mut report).await?;
        assert!(!tlvs_allowed, "the gateway named no interface version");
        assert_eq!(connector.connects.load(Ordering::Relaxed), 2_usize);
        let attempts: Vec<_> = report
            .bind
            .iter()
            .map(|attempt| (attempt.interface_version_sent, attempt.status))
            .collect();
        assert_eq!(
            attempts,
            vec![
                (INTERFACE_VERSION_50, NO_RESPONSE),
                (INTERFACE_VERSION_34, 0_u32),
            ]
        );
        let timed_out = report.bind.first().ok_or("missing the timed-out attempt")?;
        assert!(
            timed_out.error.is_some(),
            "the timed-out attempt must record why it got no answer"
        );
        Ok(())
    }

    /// Pins the sequence of the `unbind`: SMPP allows 1 to `0x7FFF_FFFF`.
    ///
    /// # Panics
    ///
    /// When another sequence is sent.
    #[tokio::test(start_paused = true)]
    async fn unbind_has_an_allowed_sequence() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let fake = FakeSmsc::spawn(server, vec![ScriptStep::ExpectUnbind]);
        let mut link = Link::open(&connector, valid.gateway.max_pdu_len).await?;
        let mut report = SmppReport::default();
        unbind_phase(&mut link, &test_recorder()?, &mut report).await;
        let sequences: Vec<_> = fake
            .received()
            .into_iter()
            .filter_map(|pdu| pdu.command)
            .map(|command| command.header.sequence_number)
            .collect();
        assert_eq!(sequences, vec![0x7FFF_FFFF_u32]);
        Ok(())
    }

    /// Pins that the answer has 30 seconds, whatever else the gateway sends.
    ///
    /// # Panics
    ///
    /// When an `enquire_link` of the gateway extends the time.
    #[tokio::test(start_paused = true)]
    async fn other_pdus_do_not_extend_the_response_timeout() -> Result<(), Box<dyn Error>> {
        let (client, server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let mut link = Link::open(&connector, 4_096_u32).await?;
        let _gateway = tokio::spawn(async move {
            let mut gateway = Framed::new(server, SmppFrameCodec::new(4_096_u32));
            let mut ticks = interval(Duration::from_secs(10_u64));
            for sequence in 1_u32.. {
                let _tick = ticks.tick().await;
                let ping = request_command(Pdu::EnquireLink, sequence);
                if gateway.send(ping).await.is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        let mut report = SmppReport::default();
        let answer = timeout(
            Duration::from_secs(300_u64),
            link.exchange(
                &request_command(Pdu::Unbind, 9_000_u32),
                &test_recorder()?,
                &mut report,
            ),
        )
        .await?;
        assert!(matches!(answer, Err(ProbeError::ResponseTimeout(_))));
        assert_eq!(start.elapsed(), Duration::from_secs(30_u64));
        // The gateway really sent `enquire_link`s while the probe waited:
        // every one reached `Link::exchange` and was recorded, so the test
        // pins the timeout against a chatty gateway, not a silent one.
        let enquire_links = report
            .inbound
            .iter()
            .filter(|record| record.command == "enquire_link")
            .count();
        assert!(
            enquire_links >= 2_usize,
            "the gateway must have sent at least two enquire_links"
        );
        Ok(())
    }

    /// Pins that nothing is waited for when everything is there already, for
    /// example receipts that came before the last submit was answered.
    ///
    /// # Panics
    ///
    /// When the wait runs on.
    #[tokio::test(start_paused = true)]
    async fn listen_ends_at_once_when_nothing_is_missing() -> Result<(), Box<dyn Error>> {
        let (client, _server) = duplex(64 * 1024);
        let connector = TestConnector::new(vec![client]);
        let mut link = Link::open(&connector, 4_096_u32).await?;
        let start = Instant::now();
        let mut report = SmppReport::default();
        let wait = Duration::from_secs(600_u64);
        link.listen(wait, &test_recorder()?, &mut report, |_report| true)
            .await?;
        assert_eq!(start.elapsed(), Duration::ZERO);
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
        let parts = submits(&valid, test, &body)?;
        assert_eq!(parts.len(), 2_usize, "every part is sent");
        let mut joined = Vec::new();
        for (submit, sequence) in parts.iter().zip([1_u8, 2_u8]) {
            let (header, user_data) = submit
                .fields
                .short_message
                .split_at_checked(6_usize)
                .ok_or("no header")?;
            assert_eq!(
                header,
                [0x05, 0x00, 0x03, 0x2A, 0x02, sequence],
                "short_message must start with the UDHL-prefixed UDH"
            );
            joined.extend_from_slice(user_data);
            assert_eq!(
                submit.fields.esm_class, 0x40_u8,
                "esm_class must carry the UDHI bit for a UDH segment"
            );
            assert_eq!(
                submit.fields.destination_addr,
                Bytes::from_static(b"10000000000"),
                "the number has the form of the daemon: no `+` without dest_plus"
            );
        }
        assert_eq!(
            joined,
            encode_utf16be(&body),
            "the parts hold the whole text"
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
        let parts = submits(&valid, test, body)?;
        assert_eq!(parts.len(), 1_usize);
        let submit = parts.first().ok_or("no part")?;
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
        let line = valid.lines.first().ok_or("no line")?;
        let body = test.text(line);
        let parts = submits(&valid, test, &body)?;
        assert_eq!(parts.len(), 1_usize);
        let submit = parts.first().ok_or("no part")?;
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
            Bytes::copy_from_slice(&encode_utf16be(&body)),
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

    /// Pins the send-test budget boundary of [`ProbeConfig::check`]: exactly
    /// `MAX_SEND_TESTS` configured tests pass the check, one more is refused
    /// with its exact count in the message.
    ///
    /// # Panics
    ///
    /// When the boundary is not the budget.
    #[test]
    fn check_refuses_one_send_test_more_than_the_budget() -> Result<(), Box<dyn Error>> {
        let valid = valid_config()?;
        let dir = TempDir::new()?;
        let path = dir.path().join("probe.toml");
        let dest = "[[test_destinations]]\nline = \"personal\"\nnumber = \"+10000000000\"\n";
        let names = [
            "ucs2-short",
            "gsm7-short",
            "ucs2-long-udh8",
            "ucs2-long-payload",
        ];
        let list = |count: usize| -> String {
            let joined = names
                .iter()
                .cycle()
                .take(count)
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<String>>()
                .join(", ");
            format!("send_tests = [{joined}]\n{dest}")
        };
        fs::write(&path, list(MAX_SEND_TESTS))?;
        let at_budget = ProbeConfig::load(&path)?;
        at_budget.check(&valid)?;
        let over_budget = MAX_SEND_TESTS.saturating_add(1_usize);
        fs::write(&path, list(over_budget))?;
        let over_config = ProbeConfig::load(&path)?;
        let error = over_config
            .check(&valid)
            .err()
            .ok_or("one test more than the budget must be refused")?;
        assert_eq!(
            error.to_string(),
            format!("send_tests has {over_budget} entries, at most {MAX_SEND_TESTS} are allowed")
        );
        Ok(())
    }
}
