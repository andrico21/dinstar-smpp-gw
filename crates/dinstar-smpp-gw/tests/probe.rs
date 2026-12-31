//! Probe tests for the dinstar-smpp-gw binary (plan todo 25, §R14).
//!
//! Every test drives [`cli_main`] through a [`TestEnv`] with a
//! `/proc/self/status` fixture and a [`FakeSmsc`] over TCP loopback, so the
//! probe binds, enquires, records inbound PDUs, runs the send tests and
//! unbinds against a scriptable fake. The report JSON and the stdout summary
//! are asserted per §R14.
//!
//! The probe builds its own tokio runtime (§R10.1 steps 8-10), so the tests
//! are synchronous: the fake SMSC is served on a dedicated thread with its
//! own runtime while `cli_main` runs on the main thread.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic, reason = "a test fails by panicking")]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "the integration test file is the test module"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "test code indexes the report JSON by key"
)]
#![expect(
    clippy::absolute_paths,
    reason = "test code keeps fully-qualified paths for readability"
)]
#![expect(
    clippy::std_instead_of_core,
    reason = "test code imports from std for brevity"
)]
#![expect(
    clippy::shadow_reuse,
    reason = "the listener is re-bound from std to tokio in the serve thread"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, iter, time::Duration};
use std::{
    ffi::OsString,
    fs,
    io::Read as _,
    net::{SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
};

use bytes::Bytes;
use dinstar_smpp_gw::{TestEnv, cli_main};
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand, KnownStatus, MessageFields,
    Pdu,
};
use dsgw_testkit::{FakeSmsc, Script, ScriptOutcome, ScriptStep, sc_interface_version_tlv};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _},
    runtime::Runtime,
};

/// A `/proc/self/status` fixture for a bare-host user (UID 1000, full
/// bounding set, `no_new_privs` set): the normal `cargo run` case.
const BARE_HOST: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Threads:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
NoNewPrivs:\t1
";

/// The line MSISDN the inbound fixtures address (test (b)).
const LINE_MSISDN: &str = "+56982337484";

/// The fixture number asserted absent from the report bytes (redaction).
const FIXTURE_NUMBER: &str = "56982337484";

/// Writes one secret file with `content` and mode 0o600, returns its path.
fn secret_file(dir: &TempDir, name: &str, content: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap_or_else(|error| panic!("secret {name}: {error}"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|error| panic!("chmod {name}: {error}"));
    path
}

/// The storage-keys file with a valid kid-1 key (exactly 32 bytes).
fn keys_file(dir: &TempDir) -> PathBuf {
    secret_file(
        dir,
        "storage_keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    )
}

/// Builds the canonical config with the gateway and the Bot API pointed at
/// `host:port`, the line MSISDN set and every secret path rewritten to `dir`.
///
/// Returns the config path.
fn probe_config_file(dir: &TempDir, host: &str, port: u16) -> PathBuf {
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/config.example.toml"
    );
    let text = fs::read_to_string(source).unwrap_or_else(|error| panic!("example config: {error}"));
    let data_dir = dir.path().join("data");
    let rewritten = text
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &secret_file(dir, "smpp_password", "secret\n")
                .display()
                .to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &secret_file(dir, "telegram_bot_token", "token\n")
                .display()
                .to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &keys_file(dir).display().to_string(),
        )
        .replace("host = \"192.0.2.10\"", &format!("host = \"{host}\""))
        .replace("port = 2775", &format!("port = {port}"))
        .replace(
            "data_dir = \"/var/lib/dinstar-smpp-gw\"",
            &format!("data_dir = \"{}\"", data_dir.display()),
        )
        .replace(
            "# msisdn = \"+79990000001\"",
            &format!("msisdn = \"{LINE_MSISDN}\""),
        )
        .replace(
            "api_base_url = \"https://api.telegram.org\"",
            &format!("api_base_url = \"http://{host}:{port}\""),
        );
    let config_path = dir.path().join("config.toml");
    fs::write(&config_path, rewritten).unwrap_or_else(|error| panic!("config write: {error}"));
    config_path
}

/// Writes the probe-config TOML `content` to `dir`, returns its path.
fn probe_toml(dir: &TempDir, name: &str, content: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap_or_else(|error| panic!("probe config: {error}"));
    path
}

/// Builds one inbound `deliver_sm` with `dest` and GSM-7 `text`.
fn deliver_cmd(sequence: u32, dest: &[u8], text: &str) -> Command {
    let user_data: Vec<u8> = text.bytes().collect();
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"00000000000"),
        1_u8,
        1_u8,
        Bytes::copy_from_slice(dest),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        u8::try_from(user_data.len()).unwrap_or(u8::MAX),
        Bytes::copy_from_slice(&user_data),
    );
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        ),
        Pdu::DeliverSm(DeliverSm::new(fields, Vec::new())),
    )
}

/// The full probe script: bind 0x50 rejected, bind 0x34 accepted, three
/// `enquire_link`s, two inbound delivers (one to the line MSISDN with the
/// `probe-port-0` marker, one elsewhere with plain text), unbind, drop.
fn full_script() -> Script {
    vec![
        ScriptStep::ExpectBind {
            version: 0x50_u8,
            respond_status: KnownStatus::EsmeRbindFail,
            system_id: Bytes::new(),
            tlvs: Vec::new(),
        },
        ScriptStep::ExpectBind {
            version: 0x34_u8,
            respond_status: KnownStatus::EsmeRok,
            system_id: Bytes::from_static(b"mc"),
            tlvs: vec![sc_interface_version_tlv()],
        },
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectEnquireLink,
        ScriptStep::InjectDeliver(deliver_cmd(
            100_u32,
            FIXTURE_NUMBER.as_bytes(),
            "probe-port-0",
        )),
        ScriptStep::InjectDeliver(deliver_cmd(101_u32, b"00000000000", "secret text here")),
        ScriptStep::ExpectUnbind,
        ScriptStep::DropConnection,
    ]
}

/// Binds a loopback listener, returns it (nonblocking) and its address.
fn bind_loopback() -> Result<(TcpListener, SocketAddr), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}

/// Serves one script per accepted connection, in order, on a dedicated thread with
/// its own runtime; the handle joins when the last script ends.
///
/// The outcome of every script is sent back over `outcomes`: a test asserts
/// that its script ran to completion instead of the outcome being dropped.
fn serve_fake(
    listener: TcpListener,
    scripts: Vec<Script>,
    outcomes: Arc<Mutex<Vec<ScriptOutcome>>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let runtime = Runtime::new().unwrap_or_else(|error| panic!("runtime: {error}"));
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .unwrap_or_else(|error| panic!("from_std: {error}"));
            for script in scripts {
                let (stream, _peer) = listener
                    .accept()
                    .await
                    .unwrap_or_else(|error| panic!("accept: {error}"));
                let fake = FakeSmsc::spawn(stream, script);
                let outcome = fake.serve_outcome().await;
                let mut outcomes = lock(&outcomes);
                outcomes.push(outcome);
            }
        });
    })
}

/// The result of one probe run: the temp dir (kept alive so the report
/// survives), the exit code, the recorded stdout/stderr, the report path and
/// the outcome of every served script.
type ProbeRun = (
    TempDir,
    ExitCode,
    Vec<u8>,
    Vec<u8>,
    PathBuf,
    Vec<ScriptOutcome>,
);

/// Runs `cli_main` for `probe smpp` against a [`FakeSmsc`] on TCP loopback.
///
/// Returns [`ProbeRun`].
fn run_probe_cli(
    script: Script,
    probe_config: &str,
    wait_inbound: &str,
) -> Result<ProbeRun, Box<dyn Error>> {
    run_probe_scripts(vec![script], probe_config, wait_inbound)
}

/// [`run_probe_cli`] with one script per connection.
fn run_probe_scripts(
    scripts: Vec<Script>,
    probe_config: &str,
    wait_inbound: &str,
) -> Result<ProbeRun, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (listener, addr) = bind_loopback()?;
    let config = probe_config_file(&dir, "127.0.0.1", addr.port());
    let probe_config_path = probe_toml(&dir, "probe.toml", probe_config);
    let report = dir.path().join("report.json");
    let outcomes: Arc<Mutex<Vec<ScriptOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let accept = serve_fake(listener, scripts, Arc::clone(&outcomes));

    let env = TestEnv::new(BARE_HOST);
    let config_arg = config.display().to_string();
    let probe_arg = probe_config_path.display().to_string();
    let report_arg = report.display().to_string();
    let code = cli_main(
        iter::once(OsString::from("dinstar-smpp-gw")).chain(
            [
                "probe",
                "smpp",
                "--config",
                &config_arg,
                "--probe-config",
                &probe_arg,
                "--out",
                &report_arg,
                "--wait-inbound",
                wait_inbound,
            ]
            .into_iter()
            .map(OsString::from),
        ),
        &env,
    );
    let out = env.stdout_bytes();
    let err = env.stderr_bytes();
    let _join = accept.join();
    let outcomes = lock(&outcomes).clone();
    Ok((dir, code, out, err, report, outcomes))
}

/// Locks a mutex, recovering from a poisoned lock (a test never panics).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tests (a), (b), (c), (e) and the redaction rule in one full probe run.
#[test]
fn probe_smpp_full_run() -> Result<(), Box<dyn Error>> {
    let (_dir, code, out, _err, report, _outcomes) = run_probe_cli(full_script(), "", "1s")?;
    assert_eq!(code, ExitCode::SUCCESS, "the probe must succeed");

    let report_text = fs::read_to_string(&report)?;
    let report_json: serde_json::Value =
        serde_json::from_str(&report_text).unwrap_or_else(|error| panic!("report JSON: {error}"));

    // (a) the report shows both bind attempts: 0x50 rejected, 0x34 accepted.
    let bind = report_json["bind"]
        .as_array()
        .unwrap_or_else(|| panic!("bind must be an array"));
    assert!(
        bind.len() >= 2,
        "both bind attempts recorded, got {}",
        bind.len()
    );
    assert_eq!(
        bind[0]["interface_version_sent"].as_u64(),
        Some(0x50_u64),
        "the first attempt is 0x50"
    );
    assert_eq!(
        bind[0]["status"].as_u64(),
        Some(0x0D_u64),
        "the 0x50 attempt is rejected (ESME_RBINDFAIL)"
    );
    assert_eq!(
        bind[1]["interface_version_sent"].as_u64(),
        Some(0x34_u64),
        "the second attempt is 0x34"
    );
    assert_eq!(
        bind[1]["status"].as_u64(),
        Some(0x00_u64),
        "the 0x34 attempt is accepted"
    );
    assert_eq!(
        bind[1]["sc_interface_version"].as_u64(),
        Some(0x34_u64),
        "the accepted bind records sc_interface_version"
    );
    assert_eq!(
        bind[1]["tlvs_allowed"].as_bool(),
        Some(true),
        "the accepted bind negotiated TLV support"
    );

    // (b) an inbound destination_addr equals the line MSISDN.
    assert_eq!(
        report_json["observations"]["dest_addr_matches_line_msisdn"].as_bool(),
        Some(true),
        "the inbound destination matches the line MSISDN"
    );
    let inbound = report_json["inbound"]
        .as_array()
        .unwrap_or_else(|| panic!("inbound must be an array"));
    assert!(!inbound.is_empty(), "inbound PDUs are recorded");

    // (c) the probe-port-0 marker is kept, the other text is replaced.
    assert!(
        inbound
            .iter()
            .any(|record| { record["fields"]["short_message"].as_str() == Some("probe-port-0") }),
        "the probe-port-0 marker is kept"
    );
    assert!(
        inbound.iter().any(|record| {
            record["fields"]["short_message"]
                .as_str()
                .is_some_and(|text| text.starts_with('<') && text.ends_with(" bytes>"))
        }),
        "the other text is replaced by its length"
    );

    // (e) the stdout summary is at most 24 lines.
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.lines().count() <= 24_usize,
        "the summary must be <= 24 lines, got {}",
        stdout.lines().count()
    );

    // Redaction: the fixture number is absent from the report file bytes.
    assert!(
        !report_text.contains(FIXTURE_NUMBER),
        "the fixture number must be redacted from the report"
    );
    Ok(())
}

/// Runs `probe smpp` with `probe_config` against a listener that nobody
/// serves; returns the exit code, stderr and whether anybody connected.
fn run_refused(
    probe_config: &str,
    wait_inbound: &str,
) -> Result<(ExitCode, String, bool), Box<dyn Error>> {
    let dir = TempDir::new()?;
    run_unserved(probe_config, wait_inbound, &dir.path().join("report.json"))
}

/// [`run_refused`] with `report` as the `--out` file.
fn run_unserved(
    probe_config: &str,
    wait_inbound: &str,
    report: &Path,
) -> Result<(ExitCode, String, bool), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (listener, addr) = bind_loopback()?;
    let config = probe_config_file(&dir, "127.0.0.1", addr.port());
    let probe_path = probe_toml(&dir, "probe.toml", probe_config);
    let env = TestEnv::new(BARE_HOST);
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "probe",
            "smpp",
            "--config",
            &config.display().to_string(),
            "--probe-config",
            &probe_path.display().to_string(),
            "--out",
            &report.display().to_string(),
            "--wait-inbound",
            wait_inbound,
        ]
        .into_iter()
        .map(OsString::from),
        &env,
    );
    let stderr = String::from_utf8_lossy(&env.stderr_bytes()).into_owned();
    Ok((code, stderr, listener.accept().is_ok()))
}

/// Test (d): send tests without test destinations exit 2 with the message,
/// before the probe connects to the gateway.
#[test]
fn probe_smpp_send_without_destinations() -> Result<(), Box<dyn Error>> {
    let (code, stderr, connected) = run_refused("send_tests = [\"ucs2-short\"]\n", "1s")?;
    assert_eq!(
        code,
        ExitCode::from(2_u8),
        "send tests without destinations must exit 2"
    );
    assert_eq!(
        stderr,
        "probe config: send tests configured without [[test_destinations]]\n"
    );
    assert!(!connected, "the probe must not connect");
    Ok(())
}

/// The other mistakes of a probe config: exit 2 with the reason,
/// before the probe connects to the gateway.
#[test]
fn probe_smpp_refuses_a_wrong_probe_config() -> Result<(), Box<dyn Error>> {
    let dest = "[[test_destinations]]\nline = \"personal\"\nnumber = \"+79990000001\"\n";
    let cases = [
        (
            format!("send_tests = [\"ucs2-shrt\"]\n{dest}"),
            "1s",
            "send_tests names the unknown test \"ucs2-shrt\"",
        ),
        (
            format!(
                "send_tests = [\"ucs2-short\", \"ucs2-short\", \"ucs2-short\", \"ucs2-short\", \"ucs2-short\"]\n{dest}"
            ),
            "1s",
            "send_tests has 5 entries, at most 4 are allowed",
        ),
        (
            dest.replace("personal", "other"),
            "1s",
            "test_destinations names the unknown line \"other\"",
        ),
        (
            format!("{dest}{dest}"),
            "1s",
            "test_destinations names the line \"personal\" twice",
        ),
        (
            dest.replace("+79990000001", "89990000001"),
            "1s",
            "the test destination of line \"personal\" is no number of the form +<digits>",
        ),
        (
            String::new(),
            "10x",
            "the inbound wait \"10x\" is no duration such as 10m",
        ),
        // The file carries a good `inbound_wait`, the flag a bad one: the
        // flag wins, so the probe refuses with the flag's value.
        (
            "inbound_wait = \"1s\"\n".to_owned(),
            "10x",
            "the inbound wait \"10x\" is no duration such as 10m",
        ),
    ];
    for (probe_config, wait, reason) in cases {
        let (code, stderr, connected) = run_refused(&probe_config, wait)?;
        assert_eq!(code, ExitCode::from(2_u8), "exit code for {reason}");
        assert_eq!(stderr, format!("probe config: {reason}\n"));
        assert!(!connected, "the probe connected in spite of: {reason}");
    }
    Ok(())
}

/// A refused bind is a result, not a lost run: exit 1, and the report holds
/// all four attempts and the reason.
#[test]
fn probe_smpp_reports_a_refused_bind() -> Result<(), Box<dyn Error>> {
    let refuse = |version: u8| ScriptStep::ExpectBind {
        version,
        respond_status: KnownStatus::EsmeRbindFail,
        system_id: Bytes::new(),
        tlvs: Vec::new(),
    };
    let script = vec![
        refuse(0x50_u8),
        refuse(0x34_u8),
        refuse(0x34_u8),
        refuse(0x34_u8),
        ScriptStep::DropConnection,
    ];
    let (_dir, code, out, err, report, _outcomes) = run_probe_cli(script, "", "1s")?;
    assert_eq!(code, ExitCode::from(1_u8), "a refused bind exits 1");
    let reason = "bind failed: every attempt was rejected";
    assert_eq!(String::from_utf8_lossy(&err), format!("{reason}\n"));
    assert!(
        String::from_utf8_lossy(&out).contains("bind attempts: 4\n"),
        "the summary counts the attempts"
    );
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    assert_eq!(json["error"].as_str(), Some(reason));
    let commands: Vec<_> = json["bind"]
        .as_array()
        .ok_or("bind is no array")?
        .iter()
        .map(|attempt| (attempt["command"].as_str(), attempt["status"].as_u64()))
        .collect();
    assert_eq!(
        commands,
        vec![
            (Some("bind_transceiver"), Some(0x0D_u64)),
            (Some("bind_transceiver"), Some(0x0D_u64)),
            (Some("bind_transmitter"), Some(0x0D_u64)),
            (Some("bind_receiver"), Some(0x0D_u64)),
        ]
    );
    let mode = fs::metadata(&report)?.permissions().mode() & 0o777_u32;
    assert_eq!(mode, 0o600_u32, "only the owner reads the report");
    Ok(())
}

/// The script of a gateway that accepts the bind `version` and three
/// `enquire_link`s, with `inject` sent right after the bind.
fn bound_script(version: u8, inject: Option<Command>) -> Script {
    let mut script = vec![ScriptStep::ExpectBind {
        version,
        respond_status: KnownStatus::EsmeRok,
        system_id: Bytes::from_static(b"mc"),
        tlvs: Vec::new(),
    }];
    if let Some(command) = inject {
        script.push(ScriptStep::InjectDeliver(command));
        script.push(ScriptStep::ExpectEnquireLink);
        script.push(ScriptStep::ExpectDeliverResp {
            status: KnownStatus::EsmeRok,
        });
    } else {
        script.push(ScriptStep::ExpectEnquireLink);
    }
    script.extend([
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectUnbind,
        ScriptStep::DropConnection,
    ]);
    script
}

/// The sequence number of the injected `deliver_sm` and of the probe's
/// `deliver_sm_resp` answering it: the probe numbers the bind as its first
/// PDU, so the injected deliver carries 1 and the answer echoes 1.
const DELIVER_SEQUENCE: u32 = 1_u32;

/// An SMS that arrives while the probe waits for another answer is recorded
/// and answered. It has the sequence of the running `enquire_link`.
#[test]
fn probe_smpp_records_an_sms_between_request_and_answer() -> Result<(), Box<dyn Error>> {
    let sms = deliver_cmd(DELIVER_SEQUENCE, FIXTURE_NUMBER.as_bytes(), "probe-port-0");
    let script = bound_script(0x50_u8, Some(sms));
    let (_dir, code, _out, err, report, outcomes) = run_probe_cli(script, "", "1s")?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        String::from_utf8_lossy(&err),
        "waiting 1 s for inbound SMS\nSend an SMS with text `probe-port-0` to the SIM in port 0 now.\n",
        "the owner is asked for one SMS per line"
    );
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    assert_eq!(json["error"], serde_json::Value::Null);
    assert_eq!(json["wait_error"], serde_json::Value::Null);
    let texts: Vec<_> = json["inbound"]
        .as_array()
        .ok_or("inbound is no array")?
        .iter()
        .map(|record| record["fields"]["short_message"].as_str())
        .collect();
    assert_eq!(texts, vec![Some("probe-port-0")]);
    // The script ran to completion: the `deliver_sm_resp` the probe sent
    // carries the sequence of the injected deliver (the fake's
    // `ExpectDeliverResp` step only advances on it).
    assert_eq!(outcomes, vec![ScriptOutcome::Completed]);
    Ok(())
}

/// A gateway that closes the connection after a refused bind is asked again
/// on a new connection.
#[test]
fn probe_smpp_binds_again_after_a_closed_connection() -> Result<(), Box<dyn Error>> {
    let refused = vec![
        ScriptStep::ExpectBind {
            version: 0x50_u8,
            respond_status: KnownStatus::EsmeRbindFail,
            system_id: Bytes::new(),
            tlvs: Vec::new(),
        },
        ScriptStep::DropConnection,
    ];
    let scripts = vec![refused, bound_script(0x34_u8, None)];
    let (_dir, code, _out, _err, report, outcomes) = run_probe_scripts(scripts, "", "1s")?;
    assert_eq!(code, ExitCode::SUCCESS);
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    let attempts: Vec<_> = json["bind"]
        .as_array()
        .ok_or("bind is no array")?
        .iter()
        .map(|attempt| {
            (
                attempt["interface_version_sent"].as_u64(),
                attempt["status"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        attempts,
        vec![(Some(0x50), Some(0x0D)), (Some(0x34), Some(0))]
    );
    // Both scripts ran to completion: the refused bind closed its
    // connection and the second connection reached `ExpectUnbind`.
    assert_eq!(outcomes, vec![ScriptOutcome::Completed; 2]);
    Ok(())
}

/// With `gateway.tls` the first octets are a TLS handshake, not the bind with
/// the password.
#[test]
fn probe_smpp_uses_tls_when_configured() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let config = probe_config_file(&dir, "127.0.0.1", listener.local_addr()?.port());
    let text = fs::read_to_string(&config)?;
    let secure = text.replace(
        "[gateway.tls]\nenabled = false",
        "[gateway.tls]\nenabled = true",
    );
    assert_ne!(secure, text, "the example config has the TLS switch");
    fs::write(&config, secure)?;
    let probe_path = probe_toml(&dir, "probe.toml", "");
    let report = dir.path().join("report.json");
    let accept = thread::spawn(move || -> std::io::Result<u8> {
        let (mut stream, _peer) = listener.accept()?;
        let mut first = [0_u8; 1];
        stream.read_exact(&mut first)?;
        Ok(first[0])
    });
    let env = TestEnv::new(BARE_HOST);
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "probe",
            "smpp",
            "--config",
            &config.display().to_string(),
            "--probe-config",
            &probe_path.display().to_string(),
            "--out",
            &report.display().to_string(),
        ]
        .into_iter()
        .map(OsString::from),
        &env,
    );
    let stderr = String::from_utf8_lossy(&env.stderr_bytes()).into_owned();
    assert_eq!(
        code,
        ExitCode::from(1_u8),
        "the handshake was cut off: {stderr}"
    );
    let first = accept
        .join()
        .map_err(|_panic| "the accept thread failed")??;
    assert_eq!(first, 0x16_u8, "a TLS handshake record comes first");
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    assert!(json["error"].is_string(), "the report names the reason");
    Ok(())
}

/// An existing report is refused before the probe connects, and it is kept.
#[test]
fn probe_smpp_keeps_an_existing_report() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let old = probe_toml(&dir, "old.json", "old report");
    let (code, stderr, connected) = run_unserved("", "1s", &old)?;
    assert_eq!(code, ExitCode::from(1_u8));
    assert!(
        stderr.starts_with(&format!("report {}: ", old.display())),
        "stderr names the file: {stderr}"
    );
    assert!(!connected, "the probe must not connect");
    assert_eq!(fs::read_to_string(&old)?, "old report");
    Ok(())
}

/// The probe survives a device that closes the connection before the
/// `submit_sm_resp` arrives: the send is recorded with the no-response
/// sentinel (`0xFFFFFFFF`), the unbind is best-effort, the probe exits 0.
#[test]
fn probe_smpp_close_before_submit_resp() -> Result<(), Box<dyn Error>> {
    let script = vec![
        ScriptStep::ExpectBind {
            version: 0x50_u8,
            respond_status: KnownStatus::EsmeRok,
            system_id: Bytes::from_static(b"mc"),
            tlvs: vec![sc_interface_version_tlv()],
        },
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectEnquireLink,
        ScriptStep::ExpectEnquireLink,
        // The device closes after the enquire links: the probe's
        // `submit_sm` lands on a closed socket (the fake drains the
        // in-flight frames and finishes), the send is recorded with the
        // sentinel and the probe exits 0.
        ScriptStep::DropConnection,
    ];
    let (_dir, code, _out, _err, report, _outcomes) = run_probe_cli(
        script,
        "send_tests = [\"ucs2-short\"]\n\n[[test_destinations]]\nline = \"personal\"\nnumber = \"+79990000001\"\n",
        "1s",
    )?;
    assert_eq!(code, ExitCode::SUCCESS, "the probe must succeed");

    let report_text = fs::read_to_string(&report)?;
    let report_json: serde_json::Value =
        serde_json::from_str(&report_text).unwrap_or_else(|error| panic!("report JSON: {error}"));
    let sends = report_json["sends"]
        .as_array()
        .unwrap_or_else(|| panic!("sends must be an array"));
    assert_eq!(
        sends.len(),
        1_usize,
        "the send is recorded even without a response"
    );
    assert_eq!(
        sends[0]["status"].as_u64(),
        Some(0xFFFF_FFFF_u64),
        "the no-response sentinel marks the closed connection"
    );
    assert_eq!(
        sends[0]["message_id"].as_str(),
        Some(""),
        "the no-response record carries no message id"
    );
    assert_ne!(
        sends[0]["error"],
        serde_json::Value::Null,
        "the record names the reason"
    );
    Ok(())
}

/// Accepts a `submit_sm` with `message_id`.
const fn accept_submit(message_id: &'static [u8]) -> ScriptStep {
    ScriptStep::RespondSubmit {
        status: KnownStatus::EsmeRok,
        message_id: Bytes::from_static(message_id),
        tlvs: Vec::new(),
        delay: Duration::ZERO,
    }
}

/// A delivery receipt for `id` with the state `stat`.
fn receipt_cmd(sequence: u32, id: &str, stat: &str) -> Command {
    let text = format!(
        "id:{id} sub:001 dlvrd:001 submit date:2612290700 done date:2612290701 stat:{stat} err:000 text:"
    );
    let mut command = deliver_cmd(sequence, FIXTURE_NUMBER.as_bytes(), &text);
    if let Pdu::DeliverSm(deliver) = &mut command.pdu {
        deliver.fields.esm_class = 0x04_u8;
    }
    command
}

/// Both parts of a long SMS are sent, the test that the gateway cannot take
/// is named, and the probe ends as soon as every part has its last receipt.
#[test]
fn probe_smpp_sends_every_part_and_waits_for_the_receipts() -> Result<(), Box<dyn Error>> {
    let mut script = bound_script(0x50_u8, None);
    script.truncate(4_usize);
    script.extend([
        accept_submit(b"m1"),
        // Faster than the answer to the second part.
        ScriptStep::InjectDeliver(receipt_cmd(201_u32, "m1", "ENROUTE")),
        accept_submit(b"m2"),
        ScriptStep::InjectDeliver(receipt_cmd(202_u32, "m2", "UNDELIV")),
        ScriptStep::InjectDeliver(receipt_cmd(203_u32, "m1", "DELIVRD")),
        ScriptStep::ExpectUnbind,
        ScriptStep::DropConnection,
    ]);
    let start = std::time::Instant::now();
    let (_dir, code, _out, err, report, _outcomes) = run_probe_cli(
        script,
        "send_tests = [\"ucs2-long-udh8\", \"ucs2-long-payload\"]\n\n[[test_destinations]]\nline = \"personal\"\nnumber = \"+79990000001\"\n",
        "2s",
    )?;
    let elapsed = start.elapsed();
    assert_eq!(code, ExitCode::SUCCESS);
    // The step-4 inbound wait is the full 2 s; the receipts wait ends at the
    // last receipt, so the whole run stays well under the 4 s a burned
    // receipts wait would add.
    assert!(
        elapsed < Duration::from_millis(3500_u64),
        "the receipts wait must end at the last receipt, took {elapsed:?}"
    );
    assert!(
        String::from_utf8_lossy(&err).ends_with("waiting up to 2 s for receipts\n"),
        "the owner knows what the probe waits for"
    );
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    assert_send_records(&json)?;
    assert_receipt_records(&json)?;
    assert_eq!(
        json.get("receipts_error"),
        Some(&serde_json::Value::Null),
        "the report records the receipts error as null, not absent"
    );
    assert_eq!(
        json["observations"]["receipt_id_matches_submit_id"].as_bool(),
        Some(true)
    );
    Ok(())
}

/// Pins the `sends[]` records of the long-SMS probe: both parts of the UDH8
/// test are sent with their message ids, the payload test is named as not
/// sent, and every record carries the `error` key (null when there is no
/// error).
///
/// # Panics
///
/// When a record is missing, reordered or silent.
fn assert_send_records(json: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    let sends: Vec<_> = json["sends"]
        .as_array()
        .ok_or("sends is no array")?
        .iter()
        .map(|send| {
            (
                send["test"].as_str(),
                send["part"].as_u64(),
                send["parts"].as_u64(),
                send["message_id"].as_str(),
                send["error"].as_str(),
                send.get("error").is_some(),
            )
        })
        .collect();
    assert_eq!(
        sends,
        vec![
            (
                Some("ucs2-long-udh8"),
                Some(1),
                Some(2),
                Some("m1"),
                None,
                true
            ),
            (
                Some("ucs2-long-udh8"),
                Some(2),
                Some(2),
                Some("m2"),
                None,
                true
            ),
            (
                Some("ucs2-long-payload"),
                Some(1),
                Some(1),
                Some(""),
                Some("not sent: the gateway does not allow TLVs"),
                true
            ),
        ],
        "the sends records are the two parts and the named payload test"
    );
    Ok(())
}

/// Pins the `receipts[]` records of the long-SMS probe: the three receipts
/// in arrival order, with their line, message id and state.
///
/// # Panics
///
/// When a receipt is missing, reordered or stated wrong.
fn assert_receipt_records(json: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    let receipts: Vec<_> = json["receipts"]
        .as_array()
        .ok_or("receipts is no array")?
        .iter()
        .map(|receipt| {
            (
                receipt["line"].as_str(),
                receipt["receipted_message_id"].as_str(),
                receipt["state"].as_str(),
                receipt["stat"].as_str(),
                receipt["err"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        receipts,
        vec![
            (
                Some("personal"),
                Some("m1"),
                Some("EnRoute"),
                Some("ENROUTE"),
                Some("000")
            ),
            (
                Some("personal"),
                Some("m2"),
                Some("Failed"),
                Some("UNDELIV"),
                Some("000")
            ),
            (
                Some("personal"),
                Some("m1"),
                Some("Delivered"),
                Some("DELIVRD"),
                Some("000")
            ),
        ],
        "the receipts are the three in arrival order"
    );
    Ok(())
}

/// The Telegram TLS probe records every attempt and writes the report.
#[test]
fn probe_telegram_tls_attempts() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (listener, addr) = bind_loopback()?;
    let config = probe_config_file(&dir, "127.0.0.1", addr.port());
    let report = dir.path().join("tls-report.json");

    // Accept two connections and drop each: the TLS client sees EOF and the
    // handshake fails, which the probe records per attempt.
    let accept = thread::spawn(move || {
        let runtime = Runtime::new().unwrap_or_else(|error| panic!("runtime: {error}"));
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .unwrap_or_else(|error| panic!("from_std: {error}"));
            for _ in 0..2_u32 {
                if let Ok((stream, _peer)) = listener.accept().await {
                    drop(stream);
                }
            }
        });
    });

    let env = TestEnv::new(BARE_HOST);
    let config_arg = config.display().to_string();
    let report_arg = report.display().to_string();
    let code = cli_main(
        iter::once(OsString::from("dinstar-smpp-gw")).chain(
            [
                "probe",
                "telegram-tls",
                "--config",
                &config_arg,
                "--out",
                &report_arg,
                "--attempts",
                "2",
            ]
            .into_iter()
            .map(OsString::from),
        ),
        &env,
    );
    accept
        .join()
        .unwrap_or_else(|error| panic!("accept thread: {error:?}"));
    assert_eq!(code, ExitCode::SUCCESS, "the TLS probe must succeed");

    let report_text = fs::read_to_string(&report)?;
    let report_json: serde_json::Value =
        serde_json::from_str(&report_text).unwrap_or_else(|error| panic!("report JSON: {error}"));
    assert_eq!(
        report_json["attempts"].as_u64(),
        Some(2_u64),
        "both attempts are recorded"
    );
    assert_eq!(
        report_json["handshakes"]
            .as_array()
            .map_or(0_usize, Vec::len),
        2_usize,
        "one handshake record per attempt"
    );
    Ok(())
}

/// A failed TLS probe leaves no report behind: the file created before the
/// probe connects is removed on the error path, so the same `--out` can be
/// retried instead of failing with "File exists".
///
/// The failure is the TLS policy: a Bot API URL without a host makes
/// `probe` return `TlsProbeError` before any attempt.
#[test]
fn probe_telegram_tls_removes_the_report_when_the_probe_fails() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = probe_config_file(&dir, "127.0.0.1", 1_u16);
    let report = dir.path().join("tls-report.json");
    let before = fs::read_to_string(&config)?;
    let broken = before.replace(
        "api_base_url = \"http://127.0.0.1:1\"",
        "api_base_url = \"https://\"",
    );
    assert_ne!(
        broken, before,
        "the config must hold the broken `api_base_url`"
    );
    fs::write(&config, &broken)?;

    let env = TestEnv::new(BARE_HOST);
    let config_arg = config.display().to_string();
    let report_arg = report.display().to_string();
    let code = cli_main(
        iter::once(OsString::from("dinstar-smpp-gw")).chain(
            [
                "probe",
                "telegram-tls",
                "--config",
                &config_arg,
                "--out",
                &report_arg,
                "--attempts",
                "1",
            ]
            .into_iter()
            .map(OsString::from),
        ),
        &env,
    );
    assert_eq!(code, ExitCode::from(1_u8), "the failed probe exits 1");
    assert!(
        !report.exists(),
        "the failed probe must not leave a report: {}",
        report.display()
    );
    Ok(())
}

/// Runs `probe telegram-tls` with one attempt; returns the exit code and the
/// report.
fn run_tls_probe(
    dir: &TempDir,
    config: &Path,
) -> Result<(ExitCode, serde_json::Value), Box<dyn Error>> {
    let report = dir.path().join("tls-report.json");
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "probe",
            "telegram-tls",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
            "--attempts",
            "1",
        ]
        .into_iter()
        .map(OsString::from),
        &TestEnv::new(BARE_HOST),
    );
    Ok((code, serde_json::from_str(&fs::read_to_string(&report)?)?))
}

/// With a proxy the probe asks the proxy for the real host, and the report
/// does not show the proxy URL.
#[test]
fn probe_telegram_tls_goes_through_the_proxy() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (listener, proxy_addr) = bind_loopback()?;
    let proxy = format!("http://user:proxy-pass@{proxy_addr}\n");
    let proxy_file = secret_file(&dir, "telegram_proxy", &proxy);
    let config = probe_config_file(&dir, "127.0.0.1", 1_u16);
    let changed = rewrite_tls_probe_config(&config, "https://bot.invalid", Some(&proxy_file))?;
    assert_eq!(
        changed, 2_usize,
        "both the `api_base_url` and the `proxy_url_file` must be rewritten"
    );
    // A timeout keeps the test failing instead of hanging when the probe
    // never reaches the fake proxy.
    let accept = thread::spawn(move || -> std::io::Result<String> {
        let runtime = Runtime::new().unwrap_or_else(|error| panic!("runtime: {error}"));
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .unwrap_or_else(|error| panic!("from_std: {error}"));
            let (stream, _peer) =
                tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
                    .await
                    .map_err(|_elapsed| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the probe never reached the fake proxy",
                        )
                    })?
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
            let mut line = String::new();
            let _count = tokio::io::BufReader::new(stream)
                .read_line(&mut line)
                .await?;
            Ok(line)
        })
    });
    let (code, json) = run_tls_probe(&dir, &config)?;
    assert_eq!(code, ExitCode::SUCCESS, "a failed attempt is a result");
    let line = accept
        .join()
        .map_err(|_panic| "the proxy thread failed")??;
    assert_eq!(line, "CONNECT bot.invalid:443 HTTP/1.1\r\n");
    assert_eq!(json["via_proxy"].as_bool(), Some(true));
    assert!(json["handshakes"][0]["error"].is_string());
    assert!(!json.to_string().contains("proxy-pass"));
    Ok(())
}

/// Without a proxy an attempt that cannot connect is recorded too.
#[test]
fn probe_telegram_tls_records_a_refused_connection() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = probe_config_file(&dir, "127.0.0.1", 1_u16);
    let (code, json) = run_tls_probe(&dir, &config)?;
    assert_eq!(code, ExitCode::SUCCESS, "a failed attempt is a result");
    assert_eq!(json["via_proxy"].as_bool(), Some(false));
    assert_eq!(json["handshakes"][0]["group"], serde_json::Value::Null);
    assert!(json["handshakes"][0]["error"].is_string());
    Ok(())
}

/// The example file works as it is and sends nothing.
#[test]
fn the_example_probe_config_sends_no_sms() -> Result<(), Box<dyn Error>> {
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/probe.example.toml"
    );
    let script = bound_script(0x50_u8, None);
    let (_dir, code, _out, _err, report, _outcomes) =
        run_probe_cli(script, &fs::read_to_string(source)?, "1s")?;
    assert_eq!(code, ExitCode::SUCCESS);
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    assert_eq!(json["sends"].as_array().map(Vec::len), Some(0_usize));
    Ok(())
}

/// The example file's `send_tests` list, un-commented as the runbook says,
/// sends exactly four `submit_sm` requests, one per SMS: the §R14 budget of
/// 4 SMS per line. The long test is part of it.
///
/// # Panics
///
/// When the list sends another number of requests.
#[test]
fn the_example_probe_config_send_list_fits_the_sms_budget() -> Result<(), Box<dyn Error>> {
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/probe.example.toml"
    );
    let text = fs::read_to_string(source)?;
    let list = text
        .lines()
        .find_map(|line| {
            line.trim_start()
                .strip_prefix("# send_tests = ")
                .map(|rest| format!("send_tests = {rest}"))
        })
        .ok_or("the example file carries no commented send_tests list")?;
    let config =
        format!("{list}\n[[test_destinations]]\nline = \"personal\"\nnumber = \"+79990000001\"\n");
    // The receipts wait ends at the last receipt, so the script answers
    // every submit and injects one final receipt for each message id.
    let mut script = bound_script(0x50_u8, None);
    script.truncate(4_usize);
    script.extend([
        accept_submit(b"m1"),
        accept_submit(b"m2"),
        accept_submit(b"m3"),
        accept_submit(b"m4"),
        ScriptStep::InjectDeliver(receipt_cmd(201_u32, "m1", "DELIVRD")),
        ScriptStep::InjectDeliver(receipt_cmd(202_u32, "m2", "DELIVRD")),
        ScriptStep::InjectDeliver(receipt_cmd(203_u32, "m3", "DELIVRD")),
        ScriptStep::InjectDeliver(receipt_cmd(204_u32, "m4", "DELIVRD")),
        ScriptStep::ExpectUnbind,
        ScriptStep::DropConnection,
    ]);
    let (_dir, code, _out, _err, report, _outcomes) = run_probe_cli(script, &config, "1s")?;
    assert_eq!(code, ExitCode::SUCCESS);
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report)?)?;
    let sends: Vec<_> = json["sends"]
        .as_array()
        .ok_or("sends is no array")?
        .iter()
        .map(|send| {
            (
                send["test"].as_str(),
                send["part"].as_u64(),
                send["parts"].as_u64(),
            )
        })
        .collect();
    assert_eq!(
        sends,
        vec![
            (Some("ucs2-short"), Some(1), Some(1)),
            (Some("gsm7-short"), Some(1), Some(1)),
            (Some("ucs2-long-udh8"), Some(1), Some(2)),
            (Some("ucs2-long-udh8"), Some(2), Some(2)),
        ],
        "the list sends the four SMS that are allowed"
    );
    Ok(())
}

/// A key exchange that completes but whose connection then fails (a
/// certificate the client does not trust) is recorded with its error and no
/// group: the group and the error are mutually exclusive, and the group
/// counters stay empty.
#[test]
fn probe_telegram_tls_records_the_group_only_when_the_connection_completes()
-> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (listener, addr) = bind_loopback()?;
    let config = probe_config_file(&dir, "127.0.0.1", addr.port());
    // The self-signed certificate of the fake server is not in the webpki
    // roots: the client negotiates the key exchange, then fails verification.
    let text = fs::read_to_string(&config)?;
    let rewritten = text.replace(
        &format!("api_base_url = \"http://127.0.0.1:{}\"", addr.port()),
        &format!("api_base_url = \"https://127.0.0.1:{}\"", addr.port()),
    );
    assert_ne!(
        rewritten, text,
        "the config must hold the fake server address"
    );
    fs::write(&config, rewritten)?;
    let serve = thread::spawn(move || -> std::io::Result<()> {
        let runtime = Runtime::new().unwrap_or_else(|error| panic!("runtime: {error}"));
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .unwrap_or_else(|error| panic!("from_std: {error}"));
            let (stream, _peer) =
                tokio::time::timeout(Duration::from_secs(10_u64), listener.accept())
                    .await
                    .map_err(|_elapsed| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the probe never reached the fake server",
                        )
                    })?
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
            let (cert, key) =
                tls_server_identity().map_err(|error| std::io::Error::other(error.to_string()))?;
            let server = dsgw_tls::server_config(cert, key)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let accepted = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(stream)
                .await;
            // The client fails the certificate and sends the alert: the
            // server sees the end of the connection, which is the result
            // the test asserts on.
            match accepted {
                Ok(mut tls) => {
                    let mut sink = [0_u8; 4096];
                    while tokio::time::timeout(Duration::from_secs(10_u64), tls.read(&mut sink))
                        .await
                        .map_err(|_elapsed| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "the client went silent",
                            )
                        })?
                        .map_err(|error| std::io::Error::other(error.to_string()))?
                        > 0_usize
                    {}
                }
                Err(_error) => {}
            }
            Ok(())
        })
    });
    let (code, json) = run_tls_probe(&dir, &config)?;
    assert_eq!(code, ExitCode::SUCCESS, "a failed attempt is a result");
    assert_eq!(json["handshakes"][0]["group"], serde_json::Value::Null);
    assert_eq!(
        json["handshakes"][0]["post_quantum"],
        serde_json::Value::Null
    );
    assert!(json["handshakes"][0]["error"].is_string());
    assert_eq!(json["groups"], serde_json::json!({}), "no group is counted");
    serve
        .join()
        .map_err(|_panic| "the server thread failed")??;
    Ok(())
}

/// The certificate and the private key of the fake TLS server: a
/// self-signed certificate for `127.0.0.1` with the IP SAN the client
/// verifies against.
///
/// # Panics
///
/// When the key or the certificate cannot be generated.
fn tls_server_identity() -> Result<
    (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    Box<dyn Error>,
> {
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::IpAddress(
        "127.0.0.1"
            .parse()
            .unwrap_or_else(|error| panic!("IP address: {error}")),
    )];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    let key = rcgen::KeyPair::generate()?;
    let certificate = params.self_signed(&key)?;
    let key: rustls::pki_types::PrivateKeyDer<'static> = key.into();
    Ok((certificate.der().clone(), key))
}

/// Rewrites `api_base_url` and, when `proxy_file` is given, the commented
/// `proxy_url_file` of the config at `config`; writes the result back.
///
/// Returns how many of the two rewrites changed the file, so a test can fail
/// when the config it drives is not the one it names.
fn rewrite_tls_probe_config(
    config: &Path,
    api_base_url: &str,
    proxy_file: Option<&Path>,
) -> Result<usize, Box<dyn Error>> {
    let text = fs::read_to_string(config)?;
    let after_api = text.replace(
        "api_base_url = \"http://127.0.0.1:1\"",
        &format!("api_base_url = \"{api_base_url}\""),
    );
    let after_proxy = proxy_file.map_or_else(
        || after_api.clone(),
        |proxy| {
            after_api.replace(
                "# proxy_url_file = \"/run/secrets/dsgw_telegram_proxy\"",
                &format!("proxy_url_file = \"{}\"", proxy.display()),
            )
        },
    );
    let changed =
        usize::from(after_api != text).saturating_add(usize::from(after_proxy != after_api));
    fs::write(config, after_proxy)?;
    Ok(changed)
}
