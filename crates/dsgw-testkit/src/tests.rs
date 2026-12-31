//! Unit tests of the testkit fakes (plan §R18.5).

#![expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic, reason = "a test fails by panicking")]

use alloc::sync::Arc;
use core::{error::Error, time::Duration};
use std::{
    fs, io,
    sync::{Mutex, PoisonError},
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindRequest, BindResponse, Command, CommandId, CommandStatus, DeliverSm, DeliverSmResponse,
    EncodeOptions, HEADER_LEN, Header, KnownCommand, KnownStatus, MessageFields, Pdu, SubmitSm,
    SubmitSmSpecific, Tlv, decode_pdu, encode_pdu, esm_class_udhi,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt as _, duplex},
    net::TcpStream,
    task::yield_now,
    time::timeout,
};
use tracing::dispatcher::with_default;
use tracing_subscriber::{fmt as tracing_fmt, fmt::MakeWriter};

use crate::{
    FakeBotApi, FakeSmsc, FakeSmscError, ScriptStep, ScriptedResponse, SmokeError, SmokeSyslog,
    SmscServer, SubmitAnswer, SyslogServer, alert_notification, concat_udh_bit, decode_fixture,
    fixture_header_len, mo_concatenated, mo_gsm7, mo_ucs2, receipt_acceptd, receipt_delivrd,
    run_smoke, sc_interface_version_tlv,
    script::bind_response_command,
    smoke::{Fakes, run_after_want_debug},
    syslogserver::{Seen, lock, note_accept_error},
};

/// A `MakeWriter` that writes every event into one shared `Vec<u8>`.
#[derive(Clone)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl SharedWriter {
    /// A fresh shared writer with an empty buffer.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    /// The text written so far.
    fn text(&self) -> String {
        let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&guard).into_owned()
    }
}

impl io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.extend_from_slice(buf);
        drop(guard);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for SharedWriter {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

/// The hang guard of every test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds a `bind_transmitter` command with the given sequence number.
#[must_use]
fn bind_transmitter(sequence_number: u32) -> Command {
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::BindTransmitter),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        Pdu::BindTransmitter(BindRequest::new(
            Bytes::from_static(b"esme"),
            Bytes::from_static(b"secret"),
            Bytes::from_static(b"type"),
            0x34_u8,
            0_u8,
            0_u8,
            Bytes::new(),
        )),
    )
}

/// Builds a `deliver_sm` command with the given sequence number and
/// `short_message`.
#[must_use]
fn deliver_command(sequence_number: u32) -> Command {
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"56982337484"),
        1_u8,
        1_u8,
        Bytes::from_static(b"00000000000"),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        4_u8,
        Bytes::from_static(b"ping"),
    );
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        Pdu::DeliverSm(DeliverSm::new(fields, Vec::new())),
    )
}

/// Builds a `submit_sm` command with the given sequence number.
#[must_use]
fn submit_sm(sequence_number: u32) -> Command {
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"56982337484"),
        1_u8,
        1_u8,
        Bytes::from_static(b"00000000000"),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        5_u8,
        Bytes::from_static(b"Hello"),
    );
    let specific = SubmitSmSpecific::new(
        fields.protocol_id,
        fields.priority_flag,
        fields.schedule_delivery_time.clone(),
        fields.validity_period.clone(),
        fields.replace_if_present_flag,
        fields.sm_default_msg_id,
    );
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::SubmitSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        Pdu::SubmitSm(SubmitSm::new(fields, specific, Vec::new())),
    )
}

/// Encodes a command into its wire frame.
///
/// `encode_pdu` writes the header's `command_length` verbatim and then
/// verifies it against the written frame, so the length is computed by a
/// probe encode (declared length 0) and patched into the real command.
///
/// # Errors
///
/// Propagates the codec's encode errors.
fn frame_of(command: &Command) -> Result<Bytes, Box<dyn Error>> {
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
    let frame_len = u32::try_from(probe_out.len())?;
    let mut patched = command.clone();
    patched.header.command_length = frame_len;
    let mut out = BytesMut::new();
    encode_pdu(&patched, &mut out, EncodeOptions::tlvs())?;
    Ok(out.freeze())
}

/// Reads one PDU frame from `stream`: the 4-byte length, then the body.
///
/// # Errors
///
/// Propagates the I/O and codec errors.
async fn read_frame<S>(stream: &mut S) -> Result<Bytes, Box<dyn Error>>
where
    S: AsyncReadExt + Unpin,
{
    // The codec frames by `command_length`: the first 4 octets ARE the total
    // frame length (header included), so read 4, then `command_length - 4`.
    let mut length_bytes = [0_u8; 4];
    let _length_read = stream.read_exact(&mut length_bytes).await?;
    let declared = u32::from_be_bytes(length_bytes);
    let declared_usize: usize = usize::try_from(declared)?;
    let rest = declared_usize.saturating_sub(4);
    let mut body = length_bytes.to_vec();
    let mut tail = vec![0_u8; rest];
    let _body_read = stream.read_exact(&mut tail).await?;
    body.extend_from_slice(&tail);
    Ok(Bytes::from(body))
}

/// Decodes a PDU frame.
///
/// # Errors
///
/// Propagates the codec's decode errors.
fn decode_frame(frame: &[u8]) -> Result<Command, Box<dyn Error>> {
    Ok(decode_pdu(frame, crate::FIXTURE_MAX_PDU_LEN)?)
}

/// Posts a JSON body to `/bot<token>/<method>` over a raw TCP stream and
/// returns `(status, body)`.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
async fn post_json(
    stream: &mut TcpStream,
    token: &str,
    method: &str,
    body: &Value,
) -> Result<(u16, Value), Box<dyn Error>> {
    let serialised = serde_json::to_string(body)?;
    let request = format!(
        "POST /bot{token}/{method} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{serialised}",
        length = serialised.len(),
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut response = Vec::new();
    let _response_read = stream.read_to_end(&mut response).await?;
    let mut lines = response.split(|byte| *byte == b'\n');
    let status_line = lines
        .next()
        .ok_or("the response has no status line")?
        .to_vec();
    let status = parse_status(&status_line)?;
    // The header terminator is `\r\n\r\n`; the body starts right after it.
    let terminator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("the response has no header terminator")?;
    let body_bytes = response
        .get((terminator.saturating_add(4))..)
        .ok_or("the response has no body")?;
    let parsed: Value = serde_json::from_slice(body_bytes)?;
    Ok((status, parsed))
}

/// Parses the status code of an HTTP status line.
///
/// # Errors
///
/// Returns an error when the line carries no digits.
fn parse_status(line: &[u8]) -> Result<u16, Box<dyn Error>> {
    let text = str::from_utf8(line)?;
    let mut parts = text.split(' ');
    let _version: Option<&str> = parts.next();
    let code = parts.next().ok_or("the status line has no code")?;
    Ok(code.parse()?)
}

/// The fake SMSC serves a bind + `enquire_link` script driven by a raw
/// codec client over a duplex stream (plan §R18.5 acceptance).
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn fakesmsc_bind_and_enquire_link() -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: vec![sc_interface_version_tlv()],
            },
            ScriptStep::ExpectEnquireLink,
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;

    // Bind: sequence 1, the fake answers with `ESME_ROK` + `sc_interface_version`.
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let bind_resp_frame = read_frame(&mut client).await?;
    let bind_resp = decode_frame(&bind_resp_frame)?;
    assert_eq!(
        bind_resp.header.command_id,
        CommandId::Known(KnownCommand::BindTransmitter),
        "the bind response carries the bind command id"
    );
    assert_eq!(
        bind_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the bind response is ESME_ROK"
    );
    assert_eq!(
        bind_resp.header.sequence_number, 1_u32,
        "the bind response echoes the request sequence number"
    );
    let Pdu::BindTransmitterResp(bind_response) = &bind_resp.pdu else {
        panic!("the bind response body is a bind response");
    };
    assert_eq!(
        bind_response.system_id.as_ref(),
        b"mc",
        "the bind response carries the scripted system_id"
    );
    assert_eq!(
        bind_response.tlvs.len(),
        1,
        "the bind response carries the scripted TLV"
    );
    assert_eq!(
        bind_response.tlvs.first().map_or(0_u16, Tlv::tag_raw),
        0x0210_u16,
        "the bind response TLV is sc_interface_version"
    );
    assert!(
        bind_response.tlvs_allowed(),
        "the bind response negotiated TLV support"
    );

    // Enquire link: sequence 2, the fake answers with `enquire_link_resp`.
    let enquire = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::EnquireLink),
            CommandStatus::Known(KnownStatus::EsmeRok),
            2_u32,
        ),
        Pdu::EnquireLink,
    );
    let enquire_frame = frame_of(&enquire)?;
    client.write_all(&enquire_frame).await?;
    let enquire_resp_frame = read_frame(&mut client).await?;
    let enquire_resp = decode_frame(&enquire_resp_frame)?;
    assert_eq!(
        enquire_resp.header.command_id,
        CommandId::Known(KnownCommand::EnquireLink),
        "the enquire_link response carries the enquire_link command id"
    );
    assert_eq!(
        enquire_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the enquire_link response is ESME_ROK"
    );
    assert_eq!(
        enquire_resp.header.sequence_number, 2_u32,
        "the enquire_link response echoes the request sequence number"
    );

    // The fake recorded both PDUs and finished its script cleanly.
    assert!(
        timeout(
            TEST_TIMEOUT,
            fake.wait_for(|pdus| pdus.len() >= 2, Duration::from_secs(5))
        )
        .await?,
        "the fake recorded the bind and the enquire_link"
    );
    assert_eq!(
        fake.received_count(),
        2,
        "the fake recorded exactly two PDUs"
    );
    timeout(TEST_TIMEOUT, fake.done()).await??;
    Ok(())
}

/// The `ExpectDeliverResp` step waits for the client's `deliver_sm_resp`
/// with the scripted status on the open connection (plan §R18.5).
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn fakesmsc_expect_deliver_resp() -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(decode_fixture(&mo_ucs2())?),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
        ],
    );
    let mut client = client_stream;

    // Bind: sequence 1, the fake answers with `ESME_ROK`.
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let bind_resp_frame = read_frame(&mut client).await?;
    let bind_resp = decode_frame(&bind_resp_frame)?;
    assert_eq!(
        bind_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the bind response is ESME_ROK"
    );

    // The fake injects the fixture `deliver_sm`; the client answers with a
    // `deliver_sm_resp` carrying `ESME_ROK`.
    let deliver_frame = read_frame(&mut client).await?;
    let deliver = decode_frame(&deliver_frame)?;
    assert_eq!(
        deliver.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the injected PDU is a deliver_sm"
    );
    let deliver_resp = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            deliver.header.sequence_number,
        ),
        Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
    );
    let deliver_resp_frame = frame_of(&deliver_resp)?;
    client.write_all(&deliver_resp_frame).await?;

    // The script ends cleanly and the fake recorded bind + deliver_sm_resp.
    timeout(TEST_TIMEOUT, fake.done()).await??;
    assert_eq!(
        fake.received_count(),
        2,
        "the fake recorded the bind and the deliver_sm_resp"
    );
    Ok(())
}

/// A `deliver_sm_resp` whose status differs from the scripted one ends the
/// script with [`FakeSmscError::ScriptMismatch`] (plan §R18.5).
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn fakesmsc_expect_deliver_resp_wrong_status() -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(decode_fixture(&mo_ucs2())?),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
        ],
    );
    let mut client = client_stream;

    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp_frame = read_frame(&mut client).await?;

    // The client answers the injected deliver with `ESME_RTXAPPN`, not the
    // scripted `ESME_ROK`.
    let deliver_frame = read_frame(&mut client).await?;
    let deliver = decode_frame(&deliver_frame)?;
    let deliver_resp = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRxTAppn),
            deliver.header.sequence_number,
        ),
        Pdu::DeliverSmResp(DeliverSmResponse::new(Vec::new())),
    );
    let deliver_resp_frame = frame_of(&deliver_resp)?;
    client.write_all(&deliver_resp_frame).await?;

    let outcome = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(
        matches!(
            outcome,
            Err(FakeSmscError::ScriptMismatch {
                expected: "deliver_sm_resp",
                received: "deliver_sm_resp",
            })
        ),
        "the wrong status is reported as ScriptMismatch: {outcome:?}"
    );
    Ok(())
}

/// The `IgnoreEnquireLink` step records the `enquire_link` WITHOUT answering
/// it: the next frame the client reads after the bind response is the
/// `unbind_resp` (plan §R18.5).
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn fakesmsc_ignore_enquire_link() -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::IgnoreEnquireLink,
            ScriptStep::ExpectUnbind,
        ],
    );
    let mut client = client_stream;

    // Bind: sequence 1, the fake answers with `ESME_ROK`.
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp_frame = read_frame(&mut client).await?;

    // Enquire link: sequence 2, the fake records it and does NOT answer.
    let enquire = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::EnquireLink),
            CommandStatus::Known(KnownStatus::EsmeRok),
            2_u32,
        ),
        Pdu::EnquireLink,
    );
    let enquire_frame = frame_of(&enquire)?;
    client.write_all(&enquire_frame).await?;

    // Unbind: sequence 3, the fake answers with `unbind_resp`: this is the
    // next frame the client reads (no `enquire_link_resp` came before it).
    let unbind = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            3_u32,
        ),
        Pdu::Unbind,
    );
    let unbind_frame = frame_of(&unbind)?;
    client.write_all(&unbind_frame).await?;
    let unbind_resp_frame = read_frame(&mut client).await?;
    let unbind_resp = decode_frame(&unbind_resp_frame)?;
    assert_eq!(
        unbind_resp.header.command_id,
        CommandId::Known(KnownCommand::Unbind),
        "the frame after the ignored enquire_link is the unbind_resp"
    );
    assert_eq!(
        unbind_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the unbind_resp is ESME_ROK"
    );
    assert_eq!(
        unbind_resp.header.sequence_number, 3_u32,
        "the unbind_resp echoes the unbind sequence number"
    );

    // The fake recorded bind, enquire_link and unbind, and finished cleanly.
    timeout(TEST_TIMEOUT, fake.done()).await??;
    assert_eq!(
        fake.received_count(),
        3,
        "the fake recorded the bind, the enquire_link and the unbind"
    );
    Ok(())
}

/// A script step mismatch (expect bind, receive submit) surfaces as
/// [`FakeSmscError::ScriptMismatch`] (plan §R18.5 QA failure).
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn fakesmsc_script_mismatch() -> Result<(), Box<dyn Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;

    let submit_frame = frame_of(&submit_sm(1_u32))?;
    client.write_all(&submit_frame).await?;

    let outcome = timeout(TEST_TIMEOUT, fake.done()).await?;
    assert!(
        matches!(
            outcome,
            Err(FakeSmscError::ScriptMismatch {
                expected: "bind request",
                received: "submit_sm",
            })
        ),
        "the mismatch is reported as ScriptMismatch: {outcome:?}"
    );
    assert_eq!(fake.received_count(), 1, "the fake recorded the submit_sm");
    Ok(())
}

/// The fake Bot API returns the queued update and logs the request (plan
/// §R18.5 acceptance).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_returns_queued_update_and_logs() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.push_update(json!({
        "update_id": 1_i32,
        "message": {
            "message_id": 10_i32,
            "chat": { "id": 100_i32, "type": "private" },
            "text": "hello",
        },
    }));

    let mut stream = TcpStream::connect(fake.addr()).await?;
    let (status, body) = post_json(&mut stream, "123", "getUpdates", &json!({})).await?;
    assert_eq!(status, 200_u16, "the fake answers with 200 OK");
    assert_eq!(
        body.get("ok"),
        Some(&json!(true)),
        "the fake answers ok: true"
    );
    assert_eq!(
        body.get("result")
            .and_then(|result| result.get(0))
            .and_then(|update| update.get("update_id")),
        Some(&json!(1_i32)),
        "the fake returns the queued update"
    );

    assert!(
        timeout(
            TEST_TIMEOUT,
            fake.wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        )
        .await?,
        "the fake recorded the request"
    );
    let requests = fake.requests();
    assert_eq!(requests.len(), 1, "the fake logged exactly one request");
    let recorded = requests.first().ok_or("the fake logged no request")?;
    assert_eq!(
        recorded.token, "123",
        "the recorded token is the path token"
    );
    assert_eq!(
        recorded.method, "getUpdates",
        "the recorded method is the path method"
    );
    Ok(())
}

/// A scripted `429 Too Many Requests` response carries `retry_after` (plan
/// §R18.5 QA failure).
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_scripted_error() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "sendMessage",
        ScriptedResponse::RetryAfter {
            retry_after: 3_u64,
            description: "Too Many Requests: retry after 3".to_owned(),
        },
    );

    let mut stream = TcpStream::connect(fake.addr()).await?;
    let (status, body) = post_json(
        &mut stream,
        "123",
        "sendMessage",
        &json!({"chat_id": 100_i32}),
    )
    .await?;
    assert_eq!(
        status, 429_u16,
        "the scripted response is 429 Too Many Requests"
    );
    assert_eq!(
        body.get("error_code"),
        Some(&json!(429_i32)),
        "the scripted response carries error_code 429"
    );
    assert_eq!(
        body.get("parameters")
            .and_then(|parameters| parameters.get("retry_after")),
        Some(&json!(3_i32)),
        "the scripted response carries retry_after 3"
    );
    assert!(
        timeout(
            TEST_TIMEOUT,
            fake.wait_for(|requests| !requests.is_empty(), Duration::from_secs(5))
        )
        .await?,
        "the fake recorded the request"
    );
    Ok(())
}

/// The fake answers `sendMessage` with real-looking messages whose
/// `message_id` counts up from 1000 over all chats and whose `chat.id`
/// and `message_thread_id` come from the request.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_send_message_ids_count_up() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;

    let (_status, body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "sendMessage",
        &json!({
            "chat_id": 100_i32,
            "text": "first",
            "message_thread_id": 42_i32,
        }),
    )
    .await?;
    assert_eq!(
        body.get("result")
            .and_then(|result| result.get("message_id")),
        Some(&json!(1000_i32)),
        "the first message_id is 1000"
    );
    assert_eq!(
        body.get("result")
            .and_then(|result| result.get("chat"))
            .and_then(|chat| chat.get("id")),
        Some(&json!(100_i32)),
        "the chat id is copied from the request"
    );
    assert_eq!(
        body.get("result")
            .and_then(|result| result.get("chat"))
            .and_then(|chat| chat.get("type")),
        Some(&json!("private")),
        "the chat type is private"
    );
    assert_eq!(
        body.get("result").and_then(|result| result.get("text")),
        Some(&json!("first")),
        "the text is copied from the request"
    );
    assert_eq!(
        body.get("result")
            .and_then(|result| result.get("message_thread_id")),
        Some(&json!(42_i32)),
        "the message_thread_id is copied from the request"
    );

    let (_second_status, second_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "sendMessage",
        &json!({
            "chat_id": 200_i32,
            "text": "second",
        }),
    )
    .await?;
    assert_eq!(
        second_body
            .get("result")
            .and_then(|result| result.get("message_id")),
        Some(&json!(1001_i32)),
        "the second message_id is 1001, counting up over all chats"
    );
    assert_eq!(
        second_body
            .get("result")
            .and_then(|result| result.get("chat"))
            .and_then(|chat| chat.get("id")),
        Some(&json!(200_i32)),
        "the second chat id is copied from the request"
    );
    assert!(
        second_body
            .get("result")
            .and_then(|result| result.get("message_thread_id"))
            .is_none(),
        "a request without message_thread_id gets none"
    );
    Ok(())
}

/// A sticky update is served by every `getUpdates` without an offset and
/// stops being served once an offset confirms it.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_sticky_update_until_confirmed() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.push_sticky_update(json!({
        "update_id": 7_i32,
        "message": {
            "message_id": 10_i32,
            "chat": { "id": 100_i32, "type": "private" },
            "text": "sticky",
        },
    }));

    let (_first_status, first_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "getUpdates",
        &json!({}),
    )
    .await?;
    let first = first_body
        .get("result")
        .and_then(|result| result.as_array())
        .ok_or("the first getUpdates returns an array")?;
    assert_eq!(
        first.len(),
        1_usize,
        "the first getUpdates serves the sticky update"
    );
    assert_eq!(
        first.first().and_then(|update| update.get("update_id")),
        Some(&json!(7_i32)),
        "the served update is the sticky one"
    );

    let (_status, second_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "getUpdates",
        &json!({}),
    )
    .await?;
    let second = second_body
        .get("result")
        .and_then(|result| result.as_array())
        .ok_or("the second getUpdates returns an array")?;
    assert_eq!(
        second.len(),
        1_usize,
        "the sticky update is served again without an offset"
    );

    let (_third_status, third_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "getUpdates",
        &json!({ "offset": 8_i32 }),
    )
    .await?;
    let third = third_body
        .get("result")
        .and_then(|result| result.as_array())
        .ok_or("the third getUpdates returns an array")?;
    assert!(
        third.is_empty(),
        "the offset 8 confirms the sticky update, nothing is left"
    );
    Ok(())
}

/// A scripted sequence answers in order and the default takes over
/// afterwards.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_script_sequence_then_default() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_sequence(
        "sendMessage",
        vec![
            ScriptedResponse::ServerError {
                description: "Bad Gateway".to_owned(),
            },
            ScriptedResponse::BadRequest {
                description: "Bad Request: chat not found".to_owned(),
            },
        ],
    );
    fake.set_default_response(json!({
        "ok": true,
        "result": { "message_id": 1_i32 },
    }));

    let request = json!({
        "chat_id": 100_i32,
        "text": "hi",
    });

    let (status, body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "sendMessage",
        &request,
    )
    .await?;
    assert_eq!(status, 500_u16, "the first sequence entry is a 500");
    assert_eq!(
        body.get("error_code"),
        Some(&json!(500_i32)),
        "the first sequence entry carries error_code 500"
    );

    let (second_status, second_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "sendMessage",
        &request,
    )
    .await?;
    assert_eq!(second_status, 400_u16, "the second sequence entry is a 400");
    assert_eq!(
        second_body.get("error_code"),
        Some(&json!(400_i32)),
        "the second sequence entry carries error_code 400"
    );

    let (third_status, third_body) = post_json(
        &mut TcpStream::connect(fake.addr()).await?,
        "123",
        "sendMessage",
        &request,
    )
    .await?;
    assert_eq!(
        third_status, 200_u16,
        "after the sequence the default answers"
    );
    assert_eq!(
        third_body
            .get("result")
            .and_then(|result| result.get("message_id")),
        Some(&json!(1_i32)),
        "the default response body is served"
    );
    Ok(())
}

/// The MO UCS-2 fixture round-trips through the codec (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[test]
fn fixtures_mo_ucs2_round_trip() -> Result<(), Box<dyn Error>> {
    let frame = mo_ucs2();
    let command = decode_fixture(&frame)?;
    assert_eq!(
        command.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the UCS-2 fixture is a deliver_sm"
    );
    let Pdu::DeliverSm(deliver) = &command.pdu else {
        panic!("the UCS-2 fixture body is a deliver_sm");
    };
    assert_eq!(
        deliver.fields.data_coding, 8_u8,
        "the UCS-2 fixture carries data_coding 8"
    );
    let expected: Vec<u8> = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    assert_eq!(
        deliver.fields.short_message.as_ref(),
        expected.as_slice(),
        "the UCS-2 fixture carries the UCS-2BE bytes of the text"
    );
    Ok(())
}

/// The MO GSM7 fixture round-trips through the codec (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[test]
fn fixtures_mo_gsm7_round_trip() -> Result<(), Box<dyn Error>> {
    let frame = mo_gsm7();
    let command = decode_fixture(&frame)?;
    let Pdu::DeliverSm(deliver) = &command.pdu else {
        panic!("the GSM7 fixture body is a deliver_sm");
    };
    assert_eq!(
        deliver.fields.data_coding, 0_u8,
        "the GSM7 fixture carries data_coding 0"
    );
    assert_eq!(
        deliver.fields.short_message.as_ref(),
        b"Hello",
        "the GSM7 fixture septets equal the ASCII codes"
    );
    Ok(())
}

/// The concatenated MO fixtures carry the UDH IEI `0x00` prefix and the
/// `esm_class` UDH bit (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[test]
fn fixtures_concatenated_round_trip() -> Result<(), Box<dyn Error>> {
    assert!(concat_udh_bit(), "the UDH bit of 0x40 is set");
    let parts = mo_concatenated();
    for (index, part) in parts.iter().enumerate() {
        let command = decode_fixture(part)?;
        let Pdu::DeliverSm(deliver) = &command.pdu else {
            panic!("the concatenated fixture body is a deliver_sm");
        };
        assert_eq!(
            deliver.fields.esm_class, 0x40_u8,
            "the concatenated fixture carries esm_class 0x40"
        );
        assert!(
            esm_class_udhi(deliver.fields.esm_class),
            "the concatenated fixture carries the UDH bit"
        );
        let sequence = u8::try_from(index).unwrap_or(u8::MAX).saturating_add(1_u8);
        let expected_udh = [0x00_u8, 0x03_u8, 0x2A_u8, 0x02_u8, sequence];
        assert_eq!(
            deliver.fields.short_message.get(..5),
            Some(&expected_udh[..]),
            "the concatenated fixture carries the UDH prefix"
        );
    }
    Ok(())
}

/// The receipt fixtures carry the ACCEPTD and DELIVRD states (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[test]
fn fixtures_receipts_round_trip() -> Result<(), Box<dyn Error>> {
    for (frame, expected) in [
        (receipt_acceptd(), "ACCEPTD"),
        (receipt_delivrd(), "DELIVRD"),
    ] {
        let command = decode_fixture(&frame)?;
        let Pdu::DeliverSm(deliver) = &command.pdu else {
            panic!("the receipt fixture body is a deliver_sm");
        };
        assert_eq!(
            deliver.fields.esm_class, 4_u8,
            "the receipt fixture carries esm_class 4"
        );
        let text = str::from_utf8(deliver.fields.short_message.as_ref())?;
        assert!(
            text.contains(expected),
            "the receipt fixture carries {expected}: {text}"
        );
    }
    Ok(())
}

/// The `alert_notification` fixture decodes (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's decode errors.
#[test]
fn fixtures_alert_notification_decodes() -> Result<(), Box<dyn Error>> {
    let frame = alert_notification();
    let command = decode_fixture(&frame)?;
    assert_eq!(
        command.header.command_id,
        CommandId::Known(KnownCommand::AlertNotification),
        "the fixture is an alert_notification"
    );
    let Pdu::AlertNotification(alert) = &command.pdu else {
        panic!("the alert fixture body is an alert_notification");
    };
    assert_eq!(
        alert.source_addr.as_ref(),
        b"56982337484",
        "the alert fixture carries the source address"
    );
    assert_eq!(
        alert.esme_addr.as_ref(),
        b"00000000000",
        "the alert fixture carries the ESME address"
    );
    Ok(())
}

/// The fixture header length equals the codec header length.
#[test]
fn fixtures_header_len() {
    assert_eq!(
        fixture_header_len(),
        HEADER_LEN,
        "the fixture header length is the codec header length"
    );
}

/// The bind and submit request builders encode to decodable frames.
///
/// # Errors
///
/// Propagates the codec's encode and decode errors.
#[test]
fn request_builders_encode() -> Result<(), Box<dyn Error>> {
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    let bind_command = decode_frame(&bind_frame)?;
    assert!(
        matches!(
            bind_command.pdu,
            Pdu::BindTransmitter(BindRequest {
                system_id: _,
                password: _,
                system_type: _,
                interface_version: _,
                addr_ton: _,
                addr_npi: _,
                address_range: _,
                ..
            })
        ),
        "the bind builder encodes a bind_transmitter"
    );
    let submit_frame = frame_of(&submit_sm(2_u32))?;
    let submit_command = decode_frame(&submit_frame)?;
    assert!(
        matches!(
            submit_command.pdu,
            Pdu::SubmitSm(SubmitSm {
                fields: _,
                specific: _,
                tlvs: _,
                ..
            })
        ),
        "the submit builder encodes a submit_sm"
    );
    Ok(())
}

/// The response builders echo sequence numbers and encode (plan §R18.5).
///
/// # Errors
///
/// Propagates the codec's encode and decode errors.
#[test]
fn response_builders_encode() -> Result<(), Box<dyn Error>> {
    let bind_request = bind_transmitter(1_u32);
    let bind_response = bind_response_command(
        &bind_request,
        KnownStatus::EsmeRok,
        b"mc",
        &[sc_interface_version_tlv()],
    );
    let bind_frame = frame_of(&bind_response)?;
    let bind_command = decode_frame(&bind_frame)?;
    assert!(
        matches!(
            bind_command.pdu,
            Pdu::BindTransmitterResp(BindResponse {
                system_id: _,
                tlvs: _,
                ..
            })
        ),
        "the bind response builder encodes a bind response"
    );
    assert_eq!(
        bind_command.header.sequence_number, 1_u32,
        "the bind response builder echoes the sequence number"
    );
    Ok(())
}

/// The forum fixture answers `getChat`, `getChatMemberCount` and
/// `getChatMember` from the chat tables.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_forum_fixture_answers_chat_methods() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.forum_fixture(100_i64, 42_i64, 7_i64);
    fake.set_member_count(100_i64, 3_i64);

    let mut chat_stream = TcpStream::connect(fake.addr()).await?;
    let (chat_status, chat_body) = post_json(
        &mut chat_stream,
        "123",
        "getChat",
        &json!({"chat_id": 100_i64}),
    )
    .await?;
    assert_eq!(chat_status, 200_u16, "getChat answers 200 OK");
    assert_eq!(
        chat_body
            .get("result")
            .and_then(|result| result.get("type")),
        Some(&json!("supergroup")),
        "getChat answers the forum supergroup"
    );
    assert_eq!(
        chat_body
            .get("result")
            .and_then(|result| result.get("is_forum")),
        Some(&json!(true)),
        "getChat answers is_forum true"
    );

    let mut count_stream = TcpStream::connect(fake.addr()).await?;
    let (count_status, count_body) = post_json(
        &mut count_stream,
        "123",
        "getChatMemberCount",
        &json!({"chat_id": 100_i64}),
    )
    .await?;
    assert_eq!(count_status, 200_u16, "getChatMemberCount answers 200 OK");
    assert_eq!(
        count_body.get("result"),
        Some(&json!(3_i64)),
        "getChatMemberCount answers the set count"
    );

    let mut member_stream = TcpStream::connect(fake.addr()).await?;
    let (member_status, member_body) = post_json(
        &mut member_stream,
        "123",
        "getChatMember",
        &json!({"chat_id": 100_i64, "user_id": 42_i64}),
    )
    .await?;
    assert_eq!(member_status, 200_u16, "getChatMember answers 200 OK");
    assert_eq!(
        member_body
            .get("result")
            .and_then(|result| result.get("status")),
        Some(&json!("administrator")),
        "getChatMember answers the bot as administrator"
    );
    assert_eq!(
        member_body
            .get("result")
            .and_then(|result| result.get("can_manage_topics")),
        Some(&json!(true)),
        "getChatMember answers can_manage_topics true"
    );
    assert_eq!(
        member_body
            .get("result")
            .and_then(|result| result.get("can_restrict_members")),
        Some(&json!(true)),
        "getChatMember answers can_restrict_members true"
    );
    Ok(())
}

/// A successful `banChatMember` in the fake sets the member to `kicked`
/// and lowers the member count from 3 to 2.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_ban_kicks_member_and_lowers_count() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.forum_fixture(100_i64, 42_i64, 7_i64);
    fake.set_member_count(100_i64, 3_i64);

    let mut ban_stream = TcpStream::connect(fake.addr()).await?;
    let (ban_status, ban_body) = post_json(
        &mut ban_stream,
        "123",
        "banChatMember",
        &json!({"chat_id": 100_i64, "user_id": 7_i64}),
    )
    .await?;
    assert_eq!(ban_status, 200_u16, "banChatMember answers 200 OK");
    assert_eq!(
        ban_body.get("result"),
        Some(&json!(true)),
        "banChatMember succeeds"
    );

    let mut kicked_stream = TcpStream::connect(fake.addr()).await?;
    let (kicked_status, kicked_body) = post_json(
        &mut kicked_stream,
        "123",
        "getChatMember",
        &json!({"chat_id": 100_i64, "user_id": 7_i64}),
    )
    .await?;
    assert_eq!(
        kicked_status, 200_u16,
        "getChatMember answers 200 OK after the ban"
    );
    assert_eq!(
        kicked_body
            .get("result")
            .and_then(|result| result.get("status")),
        Some(&json!("kicked")),
        "the banned member is kicked"
    );

    let mut after_stream = TcpStream::connect(fake.addr()).await?;
    let (after_status, after_body) = post_json(
        &mut after_stream,
        "123",
        "getChatMemberCount",
        &json!({"chat_id": 100_i64}),
    )
    .await?;
    assert_eq!(after_status, 200_u16, "getChatMemberCount answers 200 OK");
    assert_eq!(
        after_body.get("result"),
        Some(&json!(2_i64)),
        "the member count dropped from 3 to 2 after the ban"
    );
    Ok(())
}
/// Pins the fake `getChatMember` answers: a known chat with an unknown
/// member gives a `left` member object with the requested user id, and
/// an unknown chat gives `400 chat not found` instead of a member.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_chat_member_left_and_chat_not_found() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.set_chat(100_i64, json!({"id": 100_i64, "type": "private"}));

    let mut left_stream = TcpStream::connect(fake.addr()).await?;
    let (left_status, left_body) = post_json(
        &mut left_stream,
        "123",
        "getChatMember",
        &json!({"chat_id": 100_i64, "user_id": 7_i64}),
    )
    .await?;
    assert_eq!(
        left_status, 200_u16,
        "getChatMember answers 200 OK for a known chat"
    );
    assert_eq!(
        left_body
            .get("result")
            .and_then(|result| result.get("status")),
        Some(&json!("left")),
        "an unknown member of a known chat is `left`"
    );
    assert_eq!(
        left_body
            .get("result")
            .and_then(|result| result.get("user"))
            .and_then(|user| user.get("id")),
        Some(&json!(7_i64)),
        "the `left` member object carries the requested user id"
    );

    let mut unknown_stream = TcpStream::connect(fake.addr()).await?;
    let (unknown_status, unknown_body) = post_json(
        &mut unknown_stream,
        "123",
        "getChatMember",
        &json!({"chat_id": 999_i64, "user_id": 7_i64}),
    )
    .await?;
    assert_eq!(
        unknown_status, 400_u16,
        "an unknown chat gives 400, not the `left` member object"
    );
    assert_eq!(
        unknown_body.get("ok"),
        Some(&json!(false)),
        "the unknown chat response is not ok"
    );
    assert_eq!(
        unknown_body.get("error_code"),
        Some(&json!(400_i64)),
        "the unknown chat response carries error_code 400"
    );
    assert_eq!(
        unknown_body.get("description"),
        Some(&json!("Bad Request: chat not found")),
        "the unknown chat response says chat not found"
    );
    Ok(())
}

/// Pins that the fake answers the fire-and-forget methods with a real
/// `true` result, not the empty-array fallback of the handler.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn fakebotapi_real_result_true_for_ack_methods() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    for method in [
        "setMessageReaction",
        "answerCallbackQuery",
        "setMyCommands",
        "deleteWebhook",
        "unbanChatMember",
        "editMessageReplyMarkup",
    ] {
        let mut stream = TcpStream::connect(fake.addr()).await?;
        let (status, body) = post_json(
            &mut stream,
            "123",
            method,
            &json!({
                "chat_id": 1_i32,
                "message_id": 2_i32,
                "reaction": [{ "type": "emoji", "emoji": "x" }],
            }),
        )
        .await?;
        assert_eq!(status, 200_u16, "{method} answers 200 OK");
        if method == "editMessageReplyMarkup" {
            assert_eq!(
                body.get("result"),
                Some(&json!({
                    "message_id": 2_i32,
                    "date": 0_i32,
                    "chat": { "id": 1_i32, "type": "private" },
                })),
                "editMessageReplyMarkup answers a real message object"
            );
        } else {
            assert_eq!(
                body.get("result"),
                Some(&json!(true)),
                "{method} answers a real true result, not the empty-array fallback"
            );
        }
    }
    Ok(())
}

/// Pins that the fake refuses what the real Bot API refuses.
///
/// A `null` parameter gives 400 `can't parse parameters`, a reaction
/// entry without `type` gives 400 `can't parse reaction type`, and the
/// well-formed variants answer 200.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn the_fake_refuses_what_telegram_refuses() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;

    let mut null_stream = TcpStream::connect(fake.addr()).await?;
    let (null_status, null_body) = post_json(
        &mut null_stream,
        "123",
        "sendMessage",
        &json!({
            "chat_id": 1_i32,
            "text": "x",
            "reply_markup": null,
        }),
    )
    .await?;
    assert_eq!(
        null_status, 400_u16,
        "a null parameter is refused with 400 Bad Request"
    );
    assert_eq!(
        null_body.get("description"),
        Some(&json!("Bad Request: can't parse parameters")),
        "the refusal names the parse problem"
    );

    let mut bad_reaction_stream = TcpStream::connect(fake.addr()).await?;
    let (bad_reaction_status, bad_reaction_body) = post_json(
        &mut bad_reaction_stream,
        "123",
        "setMessageReaction",
        &json!({
            "chat_id": 1_i32,
            "message_id": 2_i32,
            "reaction": [{ "Emoji": { "emoji": "x" } }],
        }),
    )
    .await?;
    assert_eq!(
        bad_reaction_status, 400_u16,
        "a reaction entry without `type` is refused with 400 Bad Request"
    );
    assert_eq!(
        bad_reaction_body.get("description"),
        Some(&json!("Bad Request: can't parse reaction type")),
        "the refusal names the reaction problem"
    );

    let mut good_reaction_stream = TcpStream::connect(fake.addr()).await?;
    let (good_reaction_status, _good_reaction_body) = post_json(
        &mut good_reaction_stream,
        "123",
        "setMessageReaction",
        &json!({
            "chat_id": 1_i32,
            "message_id": 2_i32,
            "reaction": [{ "type": "emoji", "emoji": "x" }],
        }),
    )
    .await?;
    assert_eq!(
        good_reaction_status, 200_u16,
        "a well-formed emoji reaction answers 200 OK"
    );

    let mut empty_reaction_stream = TcpStream::connect(fake.addr()).await?;
    let (empty_reaction_status, _empty_reaction_body) = post_json(
        &mut empty_reaction_stream,
        "123",
        "setMessageReaction",
        &json!({
            "chat_id": 1_i32,
            "message_id": 2_i32,
            "reaction": [],
        }),
    )
    .await?;
    assert_eq!(
        empty_reaction_status, 200_u16,
        "an empty reaction array answers 200 OK"
    );
    Ok(())
}

/// Pins that a refused request does not use up a scripted answer.
///
/// The fake answers 400 before it consumes the script, so the next,
/// well-formed request still gets the scripted answer instead of the
/// real result.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn a_refused_request_does_not_use_up_a_script() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;
    fake.script_response(
        "setMessageReaction",
        ScriptedResponse::Fixed {
            body: json!({ "ok": true, "result": "scripted" }),
            status: 200_u16,
        },
    );

    let mut bad_stream = TcpStream::connect(fake.addr()).await?;
    let (bad_status, bad_body) = post_json(
        &mut bad_stream,
        "123",
        "setMessageReaction",
        &json!({
            "chat_id": 1_i32,
            "message_id": 2_i32,
            "reaction": [{ "Emoji": { "emoji": "x" } }],
        }),
    )
    .await?;
    assert_eq!(
        bad_status, 400_u16,
        "a bad reaction is refused with 400 Bad Request"
    );
    assert_eq!(
        bad_body.get("description"),
        Some(&json!("Bad Request: can't parse reaction type")),
        "the refusal names the reaction problem"
    );

    let mut good_stream = TcpStream::connect(fake.addr()).await?;
    let (good_status, good_body) = post_json(
        &mut good_stream,
        "123",
        "setMessageReaction",
        &json!({
            "chat_id": 1_i32,
            "message_id": 2_i32,
            "reaction": [{ "type": "emoji", "emoji": "x" }],
        }),
    )
    .await?;
    assert_eq!(
        good_status, 200_u16,
        "a well-formed reaction answers 200 OK"
    );
    assert_eq!(
        &good_body,
        &json!({ "ok": true, "result": "scripted" }),
        "the refused request left the scripted answer for the good one"
    );
    Ok(())
}

/// Pins that the parse refusal covers the whole body: a `null` nested
/// in arrays and objects is refused, and a body that is not a JSON
/// object is refused too.
///
/// # Errors
///
/// Propagates the I/O and JSON errors.
#[tokio::test(start_paused = true)]
async fn the_fake_refuses_nested_nulls_and_non_object_bodies() -> Result<(), Box<dyn Error>> {
    let fake = FakeBotApi::spawn().await?;

    let mut nested_stream = TcpStream::connect(fake.addr()).await?;
    let (nested_status, nested_body) = post_json(
        &mut nested_stream,
        "123",
        "sendMessage",
        &json!({
            "chat_id": 1_i32,
            "text": "x",
            "reply_markup": { "inline_keyboard": [[null]] },
        }),
    )
    .await?;
    assert_eq!(
        nested_status, 400_u16,
        "a null nested in an array is refused with 400 Bad Request"
    );
    assert_eq!(
        nested_body.get("description"),
        Some(&json!("Bad Request: can't parse parameters")),
        "the refusal names the parse problem"
    );

    for (label, body) in [
        ("null", json!(null)),
        ("an array", json!([])),
        ("a string", json!("x")),
    ] {
        let mut stream = TcpStream::connect(fake.addr()).await?;
        let (status, response_body) = post_json(&mut stream, "123", "sendMessage", &body).await?;
        assert_eq!(
            status, 400_u16,
            "a body of {label} is refused with 400 Bad Request"
        );
        assert_eq!(
            response_body.get("description"),
            Some(&json!("Bad Request: can't parse parameters")),
            "the body of {label} is refused as unparsable parameters"
        );
    }
    Ok(())
}

/// Pins that `SmscServer` accepts a bind (0x34) and answers it OK, and
/// that `bind_count` counts the successful bind.
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn smscserver_bind_answered_ok_and_counted() -> Result<(), Box<dyn Error>> {
    let server = SmscServer::spawn().await?;
    let mut client = TcpStream::connect(server.addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let bind_resp_frame = read_frame(&mut client).await?;
    let bind_resp = decode_frame(&bind_resp_frame)?;
    assert_eq!(
        bind_resp.header.command_id,
        CommandId::Known(KnownCommand::BindTransmitter),
        "the bind response carries the bind command id"
    );
    assert_eq!(
        bind_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the bind response is ESME_ROK"
    );
    assert_eq!(
        bind_resp.header.sequence_number, 1_u32,
        "the bind response echoes the request sequence number"
    );
    let Pdu::BindTransmitterResp(bind_response) = &bind_resp.pdu else {
        panic!("the bind response body is a bind response");
    };
    assert_eq!(
        bind_response.system_id.as_ref(),
        b"mc",
        "the bind response carries the system_id mc"
    );
    assert!(
        timeout(
            TEST_TIMEOUT,
            server.wait_for(|smsc| smsc.bind_count() == 1, Duration::from_secs(5))
        )
        .await?,
        "the server counts the bind"
    );
    assert_eq!(server.bind_count(), 1, "bind_count is 1");
    Ok(())
}

/// Pins that the scripted submit answers walk in order: `Reject` answers
/// the status (0x58) and `Accept` answers `e2e-1`.
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn smscserver_submit_answers_walk_the_script() -> Result<(), Box<dyn Error>> {
    let server = SmscServer::spawn().await?;
    server.queue_submit_answer(SubmitAnswer::Reject(KnownStatus::EsmeRthrottled));
    server.queue_submit_answer(SubmitAnswer::Accept);
    let mut client = TcpStream::connect(server.addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let reject_frame = frame_of(&submit_sm(2_u32))?;
    client.write_all(&reject_frame).await?;
    let reject_resp_frame = read_frame(&mut client).await?;
    let reject_resp = decode_frame(&reject_resp_frame)?;
    assert_eq!(
        reject_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRthrottled),
        "the first submit is rejected with 0x58"
    );
    let Pdu::SubmitSmResp(reject_body) = &reject_resp.pdu else {
        panic!("the rejected submit carries a submit_sm_resp body");
    };
    assert!(
        reject_body.message_id.is_empty(),
        "the rejected submit carries an empty message_id"
    );
    let accept_frame = frame_of(&submit_sm(3_u32))?;
    client.write_all(&accept_frame).await?;
    let accept_resp_frame = read_frame(&mut client).await?;
    let accept_resp = decode_frame(&accept_resp_frame)?;
    assert_eq!(
        accept_resp.header.command_status,
        CommandStatus::Known(KnownStatus::EsmeRok),
        "the second submit is accepted"
    );
    let Pdu::SubmitSmResp(accept_body) = &accept_resp.pdu else {
        panic!("the accepted submit carries a submit_sm_resp body");
    };
    assert_eq!(
        accept_body.message_id.as_ref(),
        b"e2e-1",
        "the accepted submit carries the message_id e2e-1"
    );
    assert_eq!(server.submits().len(), 2, "both submits are recorded");
    Ok(())
}

/// Pins that a `Drop` answer closes the connection at once (the client
/// reads 0 bytes) and the submit is still recorded.
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn smscserver_drop_answer_closes_the_connection() -> Result<(), Box<dyn Error>> {
    let server = SmscServer::spawn().await?;
    server.queue_submit_answer(SubmitAnswer::Drop);
    let mut client = TcpStream::connect(server.addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let drop_frame = frame_of(&submit_sm(2_u32))?;
    client.write_all(&drop_frame).await?;
    let mut closed = [0_u8; 1];
    let closed_read = client.read(&mut closed).await?;
    assert_eq!(closed_read, 0, "the Drop answer closes the connection");
    assert!(
        timeout(
            TEST_TIMEOUT,
            server.wait_for(|smsc| smsc.submits().len() == 1, Duration::from_secs(5))
        )
        .await?,
        "the dropped submit is recorded"
    );
    assert_eq!(server.submits().len(), 1, "the submit is recorded");
    Ok(())
}

/// Pins that `deliver` writes on the CURRENT bound connection: after a
/// second connection and bind the delivered command arrives at the SECOND
/// client, and `deliver` without a connection is `false`.
///
/// # Errors
///
/// Propagates the I/O and codec errors.
#[tokio::test(start_paused = true)]
async fn smscserver_deliver_reaches_the_second_client() -> Result<(), Box<dyn Error>> {
    let server = SmscServer::spawn().await?;
    assert!(
        !server.deliver(deliver_command(1_u32)),
        "deliver without a connection is false"
    );
    let mut first = TcpStream::connect(server.addr()).await?;
    let first_bind = frame_of(&bind_transmitter(1_u32))?;
    first.write_all(&first_bind).await?;
    let _first_resp = read_frame(&mut first).await?;
    assert!(
        timeout(
            TEST_TIMEOUT,
            server.wait_for(|smsc| smsc.bind_count() == 1, Duration::from_secs(5))
        )
        .await?,
        "the first bind is counted"
    );
    let mut second = TcpStream::connect(server.addr()).await?;
    let second_bind = frame_of(&bind_transmitter(2_u32))?;
    second.write_all(&second_bind).await?;
    let _second_resp = read_frame(&mut second).await?;
    assert!(
        timeout(
            TEST_TIMEOUT,
            server.wait_for(|smsc| smsc.bind_count() == 2, Duration::from_secs(5))
        )
        .await?,
        "the second bind is counted"
    );
    assert!(
        server.deliver(deliver_command(3_u32)),
        "deliver on the bound connection is true"
    );
    let delivered_frame = read_frame(&mut second).await?;
    let delivered = decode_frame(&delivered_frame)?;
    assert_eq!(
        delivered.header.command_id,
        CommandId::Known(KnownCommand::DeliverSm),
        "the delivered command is a deliver_sm"
    );
    assert_eq!(
        delivered.header.sequence_number, 1_u32,
        "deliver gives the command a fresh server-wide sequence number"
    );
    let Pdu::DeliverSm(delivered_body) = &delivered.pdu else {
        panic!("the delivered command is a deliver_sm body");
    };
    assert_eq!(
        delivered_body.fields.short_message.as_ref(),
        b"ping",
        "the delivered command carries its short message"
    );
    Ok(())
}

/// Connects to `server`, writes `octets` and closes the connection.
async fn send_plain(server: &SyslogServer, octets: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut stream = TcpStream::connect(server.addr()).await?;
    stream.write_all(octets).await?;
    stream.shutdown().await?;
    Ok(())
}

/// Pins that the collector splits a TCP stream by the octet counts, also
/// when a message contains spaces and digits.
#[tokio::test(start_paused = true)]
async fn syslog_server_splits_counted_frames() -> Result<(), Box<dyn Error>> {
    let mut server = SyslogServer::spawn_tcp().await?;
    send_plain(&server, b"5 <31>a11 <30>1 2 x y").await?;
    let arrived = server
        .wait_for(|frame| frame == b"<30>1 2 x y", TEST_TIMEOUT)
        .await;
    assert!(arrived, "the second frame arrives");
    assert_eq!(
        server.frames(),
        [b"<31>a".to_vec(), b"<30>1 2 x y".to_vec()],
        "both frames, in order"
    );
    assert_eq!(server.broken_count(), 0, "nothing is broken");
    server.stop().await;
    assert!(
        TcpStream::connect(server.addr()).await.is_err(),
        "a stopped collector accepts nothing"
    );
    Ok(())
}

/// Pins that a stream without octet counts, with a length of 0 or above the
/// limit, or cut inside a message is broken and gives no frame.
#[tokio::test(start_paused = true)]
async fn syslog_server_counts_broken_streams() -> Result<(), Box<dyn Error>> {
    let server = SyslogServer::spawn_tcp().await?;
    let streams: [&[u8]; 6] = [
        b"<30>1 x\n",
        b"0 ",
        b"65537 x",
        b"123456 x",
        b"9 short",
        b"12",
    ];
    for (index, octets) in streams.into_iter().enumerate() {
        send_plain(&server, octets).await?;
        let counted = timeout(TEST_TIMEOUT, async {
            while server.broken_count() <= index {
                yield_now().await;
            }
        })
        .await;
        assert!(counted.is_ok(), "stream {index} is counted as broken");
    }
    assert!(server.frames().is_empty(), "no frame came out of them");
    Ok(())
}

/// Pins that a stream whose first octet is not a digit is broken, and that
/// a stream with more than five length digits is broken.
///
/// The second case catches the `||` -> `&&` mutation in `read_length`: with
/// `&&` the condition `!is_ascii_digit || len >= MAX` becomes
/// `!is_ascii_digit && len >= MAX`, so a six-digit run is never cut off;
/// `"000002 ab"` would parse as length 2 and deliver a frame instead of
/// being counted broken.
#[tokio::test(start_paused = true)]
async fn syslog_server_read_length_rejects_non_digit_and_long_run() -> Result<(), Box<dyn Error>> {
    let server = SyslogServer::spawn_tcp().await?;
    // A non-digit first octet: `!is_ascii_digit` is true, so both `||` and
    // `&&` return `Broken`. This pins the first half of the condition.
    send_plain(&server, b"x5 hello").await?;
    let counted = timeout(TEST_TIMEOUT, async {
        while server.broken_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(counted.is_ok(), "a non-digit first octet is broken");

    // Six digits before the space: with `||` the sixth digit trips
    // `len >= MAX_LENGTH_DIGITS` and the stream is broken; with `&&` the
    // condition is false for every digit, so all six are pushed, `"000002"`
    // parses as 2, and a two-octet frame would arrive.
    send_plain(&server, b"000002 ab").await?;
    let second_counted = timeout(TEST_TIMEOUT, async {
        while server.broken_count() <= 1 {
            yield_now().await;
        }
    })
    .await;
    assert!(second_counted.is_ok(), "a six-digit length run is broken");
    assert_eq!(server.broken_count(), 2, "both streams are broken");
    assert!(server.frames().is_empty(), "no frame came out of them");
    Ok(())
}

/// Pins that the TLS collector takes no plain TCP, and that it refuses a
/// text that is no certificate. The real TLS sender is tested by the
/// container smoke.
#[tokio::test(start_paused = true)]
async fn syslog_server_with_tls_refuses_plain_frames() -> Result<(), Box<dyn Error>> {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let key = signing_key.serialize_pem();
    assert!(
        SyslogServer::spawn_tls("no pem", &key).await.is_err(),
        "a text without a certificate"
    );
    let server = SyslogServer::spawn_tls(&cert.pem(), &key).await?;
    send_plain(&server, b"5 <31>a").await?;
    let counted = timeout(TEST_TIMEOUT, async {
        while server.broken_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(counted.is_ok(), "the handshake fails");
    assert!(server.frames().is_empty(), "no frame without TLS");
    Ok(())
}

/// Pins that an accept error is counted and the loop keeps accepting: the
/// counter starts at 0, two errors count 2, a frame sent after them still
/// arrives, so the loop did not end with the errors.
#[tokio::test(start_paused = true)]
async fn syslog_server_accept_errors_are_counted_and_recovered() -> Result<(), Box<dyn Error>> {
    let mut server = SyslogServer::spawn_tcp().await?;
    assert_eq!(server.accept_errors(), 0, "no accept error before any");
    let seen = Arc::new(Mutex::new(Seen::default()));
    note_accept_error(&seen, &io::Error::other("EMFILE"));
    note_accept_error(&seen, &io::Error::other("ECONNABORTED"));
    assert_eq!(
        lock(&seen).accept_error_count(),
        2,
        "both accept errors are counted"
    );
    send_plain(&server, b"5 <31>a").await?;
    let arrived = server
        .wait_for(|frame| frame == b"<31>a", TEST_TIMEOUT)
        .await;
    assert!(arrived, "the frame arrives after the errors");
    assert_eq!(server.accept_errors(), 0, "the loop counts no error itself");
    server.stop().await;
    Ok(())
}

/// Pins that `note_accept_error` logs the first error and stays silent on
/// the second.
///
/// The `== 0` guard in `note_accept_error` is the only thing that keeps the
/// worker loop from logging the same error on every tick. Replacing `==`
/// with `!=` logs on every call after the first, so the second call would
/// log a second event.
#[tokio::test(start_paused = true)]
async fn note_accept_error_logs_only_the_first_error() -> Result<(), Box<dyn Error>> {
    let writer = SharedWriter::new();
    let subscriber = tracing_fmt()
        .with_writer(writer.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let dispatch = tracing::Dispatch::new(subscriber);
    let seen = Arc::new(Mutex::new(Seen::default()));
    with_default(&dispatch, || {
        note_accept_error(&seen, &io::Error::other("EMFILE"));
    });
    let after_first = writer.text();
    assert_eq!(
        after_first.matches("syslog accept failed").count(),
        1_usize,
        "the first accept error logs once: {after_first}"
    );
    with_default(&dispatch, || {
        note_accept_error(&seen, &io::Error::other("ECONNABORTED"));
    });
    let after_second = writer.text();
    assert_eq!(
        after_second.matches("syslog accept failed").count(),
        1_usize,
        "the second accept error does not log again: {after_second}"
    );
    assert_eq!(
        lock(&seen).accept_error_count(),
        2,
        "both errors are still counted"
    );
    Ok(())
}

/// Pins that `accept_errors()` on a live server returns the exact count of
/// accept errors the loop has recovered from, not a constant 0.
///
/// The mutation `accept_errors -> 0` would make this return 0 even after
/// the loop has seen errors.
#[tokio::test(start_paused = true)]
async fn syslog_server_accept_errors_returns_the_real_count() -> Result<(), Box<dyn Error>> {
    let mut server = SyslogServer::spawn_tcp().await?;
    // Drive the counter through the shared `Seen` the accept loop uses.
    note_accept_error(server.seen(), &io::Error::other("EMFILE"));
    note_accept_error(server.seen(), &io::Error::other("ECONNABORTED"));
    assert_eq!(
        server.accept_errors(),
        2,
        "accept_errors returns the exact count, not 0"
    );
    // A frame still arrives: the loop did not end with the errors.
    send_plain(&server, b"5 <31>a").await?;
    let arrived = server
        .wait_for(|frame| frame == b"<31>a", TEST_TIMEOUT)
        .await;
    assert!(arrived, "the frame arrives after the errors");
    assert_eq!(
        server.accept_errors(),
        2,
        "the count stays at 2 after a successful frame"
    );
    server.stop().await;
    Ok(())
}

/// Pins the start of the smoke scenario: `ports.json` holds the three ports,
/// and without a daemon the scenario fails at the first bind.
#[tokio::test(start_paused = true)]
async fn smoke_without_a_daemon_fails_at_the_first_bind() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let result = run_smoke(dir.path(), SmokeSyslog::Tcp, Duration::from_millis(50)).await;
    assert!(
        matches!(result, Err(SmokeError::Step("the first bind"))),
        "got {result:?}"
    );
    let ports: Value = serde_json::from_str(&fs::read_to_string(dir.path().join("ports.json"))?)?;
    for name in ["smpp", "bot_api", "syslog"] {
        assert!(
            ports.get(name).and_then(Value::as_u64) > Some(0),
            "the port of {name}: {ports}"
        );
    }
    Ok(())
}

/// The owner of the smoke scenario, as `smoke.rs` pins it.
const SMOKE_OWNER: i64 = 111_111_111;

/// The receipt text of the smoke scenario, as `smoke.rs` pins it.
const SMOKE_RECEIPT: &str = "id:e2e-1 sub:001 dlvrd:001 submit date:2612270900 done date:2612270901 stat:DELIVRD err:000 text:";

/// One octet-counted syslog frame of `message`.
fn counted(message: &str) -> Vec<u8> {
    format!("{} {message}", message.len()).into_bytes()
}

/// The fakes of one smoke run, with a short limit.
async fn smoke_fakes() -> Result<Fakes, Box<dyn Error>> {
    Ok(Fakes::new(
        SmscServer::spawn().await?,
        FakeBotApi::spawn().await?,
        SyslogServer::spawn_tcp().await?,
        Duration::from_millis(50),
    ))
}

/// One `sendMessage` of the owner with `text`, answered by the fake.
async fn post_owner_message(api: &FakeBotApi, chat: i64, text: &str) -> Result<(), Box<dyn Error>> {
    let mut stream = TcpStream::connect(api.addr()).await?;
    let (_status, _body) = post_json(
        &mut stream,
        "smoke",
        "sendMessage",
        &json!({ "chat_id": chat, "text": text }),
    )
    .await?;
    Ok(())
}

/// Pins that `Fakes::api_shows` needs the method, the owner's chat id and
/// the text part in ONE recorded request: a request that misses any of the
/// three is not enough.
#[tokio::test(start_paused = true)]
async fn smoke_api_shows_needs_method_chat_and_text() -> Result<(), Box<dyn Error>> {
    let full = smoke_fakes().await?;
    post_owner_message(full.api(), SMOKE_OWNER, "Smoke inbound sentence").await?;
    assert!(
        full.api_shows("the step", "sendMessage", "/text", "Smoke inbound")
            .await
            .is_ok(),
        "the full request is enough"
    );

    let wrong_method = smoke_fakes().await?;
    post_owner_message(wrong_method.api(), SMOKE_OWNER, "Smoke inbound sentence").await?;
    assert!(
        matches!(
            wrong_method
                .api_shows("the step", "setMessageReaction", "/text", "Smoke")
                .await,
            Err(SmokeError::Step("the step"))
        ),
        "another method is not enough"
    );

    let wrong_chat = smoke_fakes().await?;
    post_owner_message(wrong_chat.api(), 222_i64, "Smoke inbound sentence").await?;
    assert!(
        matches!(
            wrong_chat
                .api_shows("the step", "sendMessage", "/text", "Smoke")
                .await,
            Err(SmokeError::Step("the step"))
        ),
        "another chat is not enough"
    );

    let wrong_text = smoke_fakes().await?;
    post_owner_message(wrong_text.api(), SMOKE_OWNER, "another sentence").await?;
    assert!(
        matches!(
            wrong_text
                .api_shows("the step", "sendMessage", "/text", "Smoke")
                .await,
            Err(SmokeError::Step("the step"))
        ),
        "another text is not enough"
    );
    Ok(())
}

/// Pins that `Fakes::line` needs ONE frame with both parts: a frame with
/// only one of them, or with neither, is not enough.
#[tokio::test(start_paused = true)]
async fn smoke_line_needs_both_parts() -> Result<(), Box<dyn Error>> {
    let first_only = smoke_fakes().await?;
    send_plain(first_only.syslog(), &counted("alpha-one only")).await?;
    assert!(
        matches!(
            first_only.line("the step", "alpha-one", "alpha-two").await,
            Err(SmokeError::Step("the step"))
        ),
        "a frame with only the first part is not enough"
    );

    let second_only = smoke_fakes().await?;
    send_plain(second_only.syslog(), &counted("beta-two only")).await?;
    assert!(
        matches!(
            second_only.line("the step", "beta-one", "beta-two").await,
            Err(SmokeError::Step("the step"))
        ),
        "a frame with only the second part is not enough"
    );

    let both = smoke_fakes().await?;
    send_plain(both.syslog(), &counted("gamma-one gamma-two")).await?;
    wait_frames(both.syslog(), 1).await?;
    assert!(
        both.line("the step", "gamma-one", "gamma-two")
            .await
            .is_ok(),
        "a frame with both parts is enough"
    );

    let neither = smoke_fakes().await?;
    send_plain(neither.syslog(), &counted("delta-three delta-four")).await?;
    assert!(
        matches!(
            neither.line("the step", "delta-one", "delta-two").await,
            Err(SmokeError::Step("the step"))
        ),
        "a frame with neither part is not enough"
    );
    Ok(())
}

/// Pins that `Fakes::check_syslog` refuses a broken frame and a frame that
/// is no RFC 5424 line of the daemon.
///
/// A frame with a text of the scenario is refused, a stream without an info
/// line is refused and a clean stream is accepted.
#[tokio::test(start_paused = true)]
async fn smoke_check_syslog_refuses_and_accepts() -> Result<(), Box<dyn Error>> {
    let broken = smoke_fakes().await?;
    send_plain(broken.syslog(), b"9 short").await?;
    let counted_broken = timeout(TEST_TIMEOUT, async {
        while broken.syslog().broken_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(counted_broken.is_ok(), "the broken frame is counted");
    assert!(
        matches!(
            broken.check_syslog(),
            Err(SmokeError::Step("a syslog stream without broken frames"))
        ),
        "a broken frame is refused"
    );

    let no_priority = smoke_fakes().await?;
    send_plain(no_priority.syslog(), &counted("no-pri dinstar-smpp-gw x")).await?;
    wait_frames(no_priority.syslog(), 1).await?;
    assert!(
        matches!(
            no_priority.check_syslog(),
            Err(SmokeError::Step("RFC 5424 lines of the daemon only"))
        ),
        "a frame without `<` is refused"
    );

    let other_app = smoke_fakes().await?;
    send_plain(other_app.syslog(), &counted("<30>1 2 other-app")).await?;
    wait_frames(other_app.syslog(), 1).await?;
    assert!(
        matches!(
            other_app.check_syslog(),
            Err(SmokeError::Step("RFC 5424 lines of the daemon only"))
        ),
        "a frame without the app name is refused"
    );

    let private_text = smoke_fakes().await?;
    send_plain(
        private_text.syslog(),
        &counted("<30>1 2 dinstar-smpp-gw Smoke inbound sentence"),
    )
    .await?;
    wait_frames(private_text.syslog(), 1).await?;
    assert!(
        matches!(
            private_text.check_syslog(),
            Err(SmokeError::Step("a syslog without texts and numbers"))
        ),
        "a frame with a text of the scenario is refused"
    );

    let debug_only = smoke_fakes().await?;
    send_plain(
        debug_only.syslog(),
        &counted("<31>1 2 dinstar-smpp-gw dlmt: receipt applied"),
    )
    .await?;
    wait_frames(debug_only.syslog(), 1).await?;
    assert!(
        matches!(
            debug_only.check_syslog(),
            Err(SmokeError::Step("an info line in the syslog"))
        ),
        "a stream without an info line is refused"
    );

    let clean = smoke_fakes().await?;
    send_plain(clean.syslog(), &counted("<30>1 2 dinstar-smpp-gw started")).await?;
    send_plain(
        clean.syslog(),
        &counted("<31>1 2 dinstar-smpp-gw dlmt: receipt applied"),
    )
    .await?;
    wait_frames(clean.syslog(), 2).await?;
    assert!(clean.check_syslog().is_ok(), "a clean stream passes");
    Ok(())
}

/// Waits until `server` collected `count` frames.
///
/// # Errors
///
/// Returns an error when the limit of `TEST_TIMEOUT` runs out first.
async fn wait_frames(server: &SyslogServer, count: usize) -> Result<(), Box<dyn Error>> {
    let arrived = timeout(TEST_TIMEOUT, async {
        while server.frames().len() < count {
            yield_now().await;
        }
    })
    .await;
    assert!(arrived.is_ok(), "the frames arrive");
    Ok(())
}

/// Pins that `Fakes::receipt` delivers a `deliver_sm` with the receipt
/// `esm_class` 0x04 and the exact receipt text, and then waits for the
/// delivered reaction.
#[tokio::test(start_paused = true)]
async fn smoke_receipt_delivers_the_receipt() -> Result<(), Box<dyn Error>> {
    let fakes = smoke_fakes().await?;
    let mut client = TcpStream::connect(fakes.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(bound.is_ok(), "the bind is counted");
    assert!(
        matches!(
            fakes.receipt().await,
            Err(SmokeError::Step("the reaction for delivered"))
        ),
        "without a daemon the receipt waits for the reaction"
    );
    let receipt_frame = read_frame(&mut client).await?;
    let receipt = decode_frame(&receipt_frame)?;
    let Pdu::DeliverSm(body) = &receipt.pdu else {
        panic!("the deliver_sm body");
    };
    assert_eq!(body.fields.esm_class, 0x04_u8, "the receipt esm_class");
    assert_eq!(
        body.fields.short_message.as_ref(),
        SMOKE_RECEIPT.as_bytes(),
        "the receipt text"
    );
    Ok(())
}

/// The `esm_class` of an inbound SMS of the smoke scenario: no receipt.
const SMOKE_INBOUND_ESM_CLASS: u8 = 0_u8;

/// The `esm_class` of a receipt of the smoke scenario.
const SMOKE_RECEIPT_ESM_CLASS: u8 = 0x04_u8;

/// The `data_coding` of a receipt of the smoke scenario: the default
/// alphabet.
const SMOKE_RECEIPT_DATA_CODING: u8 = 1_u8;

/// The `data_coding` of an inbound SMS of the smoke scenario: UCS-2.
const SMOKE_TEXT_DATA_CODING: u8 = 8_u8;

/// The `sm_length` of the inbound text of the smoke scenario: the UCS-2
/// octet count of the text.
const SMOKE_INBOUND_SM_LENGTH: u8 = 44_u8;

/// The `sm_length` of the receipt text of the smoke scenario.
const SMOKE_RECEIPT_SM_LENGTH: u8 = 97_u8;

/// The sequence number of the smoke scenario headers.
const SMOKE_SEQUENCE_NUMBER: u32 = 1_u32;

/// The command id of a `deliver_sm` header.
const SMOKE_DELIVER_COMMAND_ID: u32 = 0x0000_0005_u32;

/// The command status of a `deliver_sm` header: `ESME_ROK`.
const SMOKE_ESME_ROK: u32 = 0x0000_0000_u32;

/// The command length of the inbound `deliver_sm` header: the frame length
/// the scenario declares.
const SMOKE_INBOUND_COMMAND_LENGTH: u32 = 89_u32;

/// The command length of the receipt `deliver_sm` header: the frame length
/// the scenario declares.
const SMOKE_RECEIPT_COMMAND_LENGTH: u32 = 142_u32;

/// Pins that `Fakes::check_syslog` refuses a stream whose only broken frame
/// was deleted: the broken check stays in the function.
#[tokio::test(start_paused = true)]
async fn smoke_check_syslog_notices_a_deleted_broken_check() -> Result<(), Box<dyn Error>> {
    let broken = smoke_fakes().await?;
    send_plain(broken.syslog(), b"9 short").await?;
    let counted_broken = timeout(TEST_TIMEOUT, async {
        while broken.syslog().broken_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(counted_broken.is_ok(), "the broken frame is counted");
    assert_eq!(
        broken.syslog().broken_count(),
        1_usize,
        "exactly one broken frame"
    );
    assert!(
        matches!(
            broken.check_syslog(),
            Err(SmokeError::Step("a syslog stream without broken frames"))
        ),
        "the broken frame is refused"
    );
    Ok(())
}

/// Pins that `Fakes::check_syslog` refuses a stream with no info line: the
/// info check stays in the function.
#[tokio::test(start_paused = true)]
async fn smoke_check_syslog_notices_a_deleted_info_check() -> Result<(), Box<dyn Error>> {
    let debug_only = smoke_fakes().await?;
    send_plain(
        debug_only.syslog(),
        &counted("<31>1 2 dinstar-smpp-gw dlmt: receipt applied"),
    )
    .await?;
    wait_frames(debug_only.syslog(), 1).await?;
    assert!(
        matches!(
            debug_only.check_syslog(),
            Err(SmokeError::Step("an info line in the syslog"))
        ),
        "a stream without an info line is refused"
    );
    Ok(())
}

/// Pins that `Fakes::unbind` waits for a recorded `unbind` PDU: an empty
/// record is not enough, a recorded `unbind` is.
#[tokio::test(start_paused = true)]
async fn smoke_unbind_needs_a_recorded_unbind() -> Result<(), Box<dyn Error>> {
    let empty = smoke_fakes().await?;
    assert!(
        matches!(
            empty.unbind().await,
            Err(SmokeError::Step("the unbind of the stopped daemon"))
        ),
        "an empty record is not enough"
    );

    let with_unbind = smoke_fakes().await?;
    let mut client = TcpStream::connect(with_unbind.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let unbind = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            2_u32,
        ),
        Pdu::Unbind,
    );
    let unbind_frame = frame_of(&unbind)?;
    client.write_all(&unbind_frame).await?;
    let arrived = timeout(TEST_TIMEOUT, async {
        while !with_unbind.smsc().received().iter().any(|pdu| {
            pdu.command.as_ref().is_some_and(|command| {
                command.header.command_id == CommandId::Known(KnownCommand::Unbind)
            })
        }) {
            yield_now().await;
        }
    })
    .await;
    assert!(arrived.is_ok(), "the unbind is recorded");
    assert!(
        with_unbind.unbind().await.is_ok(),
        "a recorded unbind is enough"
    );
    Ok(())
}

/// Pins the `deliver_sm` the smoke scenario builds for an inbound SMS.
///
/// `esm_class` 0, `data_coding` 8 (UCS-2), the exact UCS-2 text, the peer
/// and the line addresses, the zeroed header fields and the empty TLV list.
#[tokio::test(start_paused = true)]
async fn smoke_deliver_sm_inbound_fields() -> Result<(), Box<dyn Error>> {
    let fakes = smoke_fakes().await?;
    let mut client = TcpStream::connect(fakes.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(bound.is_ok(), "the bind is counted");
    assert!(
        matches!(
            fakes.inbound("Smoke inbound sentence", "the step").await,
            Err(SmokeError::Step("the step"))
        ),
        "without a daemon the inbound waits for the reaction"
    );
    let inbound_frame = read_frame(&mut client).await?;
    let inbound = decode_frame(&inbound_frame)?;
    let Pdu::DeliverSm(body) = &inbound.pdu else {
        panic!("the deliver_sm body");
    };
    assert_eq!(body.fields.esm_class, SMOKE_INBOUND_ESM_CLASS, "esm_class");
    assert_eq!(
        body.fields.data_coding, SMOKE_TEXT_DATA_CODING,
        "data_coding"
    );
    assert_eq!(
        body.fields.short_message.as_ref(),
        "Smoke inbound sentence"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<u8>>()
            .as_slice(),
        "the UCS-2 text"
    );
    assert_eq!(body.fields.sm_length, SMOKE_INBOUND_SM_LENGTH, "sm_length");
    assert_eq!(
        body.fields.source_addr.as_ref(),
        b"79991234512".as_slice(),
        "the source address"
    );
    assert_eq!(
        body.fields.destination_addr.as_ref(),
        b"0".as_slice(),
        "the destination address is the port"
    );
    assert_eq!(body.fields.dest_addr_ton, 2_u8, "the type of the port");
    assert!(body.tlvs.is_empty(), "the TLV list");
    assert_eq!(
        inbound.header.command_id.raw(),
        SMOKE_DELIVER_COMMAND_ID,
        "the command id"
    );
    assert_eq!(
        inbound.header.command_status.raw(),
        SMOKE_ESME_ROK,
        "the command status"
    );
    assert_eq!(
        inbound.header.sequence_number, SMOKE_SEQUENCE_NUMBER,
        "the sequence number"
    );
    assert_eq!(
        inbound.header.command_length, SMOKE_INBOUND_COMMAND_LENGTH,
        "the command length"
    );
    Ok(())
}

/// Pins the `deliver_sm` the smoke scenario builds for a receipt:
/// `esm_class` 0x04, `data_coding` 1 (the default alphabet), the exact
/// receipt text and the zeroed header fields.
#[tokio::test(start_paused = true)]
async fn smoke_deliver_sm_receipt_fields() -> Result<(), Box<dyn Error>> {
    let fakes = smoke_fakes().await?;
    let mut client = TcpStream::connect(fakes.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(bound.is_ok(), "the bind is counted");
    assert!(
        matches!(
            fakes.receipt().await,
            Err(SmokeError::Step("the reaction for delivered"))
        ),
        "without a daemon the receipt waits for the reaction"
    );
    let receipt_frame = read_frame(&mut client).await?;
    let receipt = decode_frame(&receipt_frame)?;
    let Pdu::DeliverSm(body) = &receipt.pdu else {
        panic!("the deliver_sm body");
    };
    assert_eq!(body.fields.esm_class, SMOKE_RECEIPT_ESM_CLASS, "esm_class");
    assert_eq!(
        body.fields.data_coding, SMOKE_RECEIPT_DATA_CODING,
        "data_coding"
    );
    assert_eq!(
        body.fields.short_message.as_ref(),
        SMOKE_RECEIPT.as_bytes(),
        "the receipt text"
    );
    assert_eq!(body.fields.sm_length, SMOKE_RECEIPT_SM_LENGTH, "sm_length");
    assert_eq!(
        body.fields.source_addr.as_ref(),
        b"79991234512".as_slice(),
        "the source address"
    );
    assert_eq!(
        body.fields.destination_addr.as_ref(),
        b"0".as_slice(),
        "the destination address is the port"
    );
    assert_eq!(body.fields.dest_addr_ton, 2_u8, "the type of the port");
    assert!(body.tlvs.is_empty(), "the TLV list");
    assert_eq!(
        receipt.header.command_id.raw(),
        SMOKE_DELIVER_COMMAND_ID,
        "the command id"
    );
    assert_eq!(
        receipt.header.command_status.raw(),
        SMOKE_ESME_ROK,
        "the command status"
    );
    assert_eq!(
        receipt.header.sequence_number, SMOKE_SEQUENCE_NUMBER,
        "the sequence number"
    );
    assert_eq!(
        receipt.header.command_length, SMOKE_RECEIPT_COMMAND_LENGTH,
        "the command length"
    );
    Ok(())
}

/// Pins the `deliver_sm` the smoke scenario builds for a text longer than
/// one SMS: the length check refuses it with the exact step.
#[tokio::test(start_paused = true)]
async fn smoke_deliver_sm_refuses_a_text_that_does_not_fit() -> Result<(), Box<dyn Error>> {
    let fakes = smoke_fakes().await?;
    let mut client = TcpStream::connect(fakes.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(bound.is_ok(), "the bind is counted");
    let too_long = "x".repeat(256_usize);
    assert!(
        matches!(
            fakes.inbound(&too_long, "the step").await,
            Err(SmokeError::Step("a text that fits"))
        ),
        "a text that does not fit is refused"
    );
    Ok(())
}

/// Pins that `run_after_want_debug` waits for the syslog line of the reload
/// and for the debug line that only appears when the new filter is applied.
///
/// The reload line alone is not enough: a file-only mount reloads the stale
/// inode, logs the reload line and keeps `filter = "info"`, so the debug
/// line never arrives and the step fails.
#[tokio::test(start_paused = true)]
async fn smoke_run_after_want_debug_needs_the_debug_line() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let fakes = smoke_fakes().await?;
    // The daemon connection: the steps deliver a receipt over it.
    let mut client = TcpStream::connect(fakes.smsc().addr()).await?;
    let bind_frame = frame_of(&bind_transmitter(1_u32))?;
    client.write_all(&bind_frame).await?;
    let _bind_resp = read_frame(&mut client).await?;
    let bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() == 0 {
            yield_now().await;
        }
    })
    .await;
    assert!(bound.is_ok(), "the bind is counted");

    // The reload line and the receipt, but no debug line: the stale inode.
    send_plain(
        fakes.syslog(),
        &counted("<30>1 2 dinstar-smpp-gw config reloaded"),
    )
    .await?;
    send_plain(
        fakes.syslog(),
        &counted("<30>1 2 dinstar-smpp-gw dlr: receipt applied"),
    )
    .await?;
    wait_frames(fakes.syslog(), 2).await?;
    let result = run_after_want_debug(&fakes, dir.path()).await;
    assert!(
        matches!(
            result,
            Err(SmokeError::Step("a debug line after the reload"))
        ),
        "without the debug line the step fails, got {result:?}"
    );

    // The debug line arrives: the new file was read.
    send_plain(
        fakes.syslog(),
        &counted("<31>1 2 dinstar-smpp-gw dlr: receipt applied without a final state"),
    )
    .await?;
    wait_frames(fakes.syslog(), 3).await?;
    // The daemon sends the unbind: the last step of the scenario.
    let unbind_frame = frame_of(&Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            2_u32,
        ),
        Pdu::Unbind,
    ))?;
    client.write_all(&unbind_frame).await?;
    let unbind_arrived = timeout(TEST_TIMEOUT, async {
        while !fakes.smsc().received().iter().any(|pdu| {
            pdu.command.as_ref().is_some_and(|command| {
                command.header.command_id == CommandId::Known(KnownCommand::Unbind)
            })
        }) {
            yield_now().await;
        }
    })
    .await;
    assert!(unbind_arrived.is_ok(), "the unbind is recorded");

    // A second connection: the steps of the second run deliver over it.
    let mut second = TcpStream::connect(fakes.smsc().addr()).await?;
    second
        .write_all(&frame_of(&bind_transmitter(2_u32))?)
        .await?;
    let _second_bind_resp = read_frame(&mut second).await?;
    let second_bound = timeout(TEST_TIMEOUT, async {
        while fakes.smsc().bind_count() < 2 {
            yield_now().await;
        }
    })
    .await;
    assert!(second_bound.is_ok(), "the second bind is counted");
    let passed = run_after_want_debug(&fakes, dir.path()).await;
    assert!(
        passed.is_ok(),
        "with the debug line the step passes, got {passed:?}"
    );
    Ok(())
}
