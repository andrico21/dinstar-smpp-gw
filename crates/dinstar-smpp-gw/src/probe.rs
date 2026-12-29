//! The device probe (plan §R14, todo 25): `probe smpp` and
//! `probe telegram-tls`.
//!
//! `probe smpp` connects to the gateway, binds (0x50 then 0x34, then
//! transmitter/receiver), sends three `enquire_link`s, waits for
//! MC-initiated PDUs, runs the configured send tests, unbinds and writes a
//! redacted JSON report. `probe telegram-tls` performs N TLS handshakes to
//! the Bot API (through the optional proxy) and records the negotiated
//! key-exchange group per attempt.
//!
//! The step runner uses [`SmppFrameCodec`] directly (not the reconnecting
//! session): sequential steps, every PDU recorded. The redaction (§R14,
//! Metis M18) replaces address octets and address-like TLV values with a
//! salted SHA-256-8 hash (the salt is per report, random, not stored, so
//! equality inside one report stays visible) and replaces `short_message` /
//! payload bytes with their length, unless the decoded text is a probe
//! marker or a probe-sent test text.

use core::fmt::Write as _;
use std::{
    fs::{self, File, OpenOptions},
    io::{Error as IoError, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    process::ExitCode,
};

use serde::Serialize;
use tokio::runtime::Builder;

use crate::{
    cli::ProbeKind,
    config_load::{EXIT_INVALID_CONFIG, LoadedConfig},
    env::Env,
};

mod config;
mod link;
mod record;
mod report;
mod runner;
mod telegram;

pub(crate) use config::ProbeConfig;
pub(crate) use report::{
    BindAttempt, InboundFields, InboundRecord, SendRecord, SmppReport, TlsHandshake,
    TlsProbeReport, TlvRecord,
};
pub(crate) use runner::{SendTest, run_smpp_probe};
pub(crate) use telegram::{NoopKxObserver, TlsProbeError, probe as run_tls_probe};

/// The exit code of a probe that could not finish or lost its report (§R10.4).
const EXIT_FAILED: u8 = 1_u8;

/// The maximum number of stdout summary lines (§R14).
const MAX_SUMMARY_LINES: usize = 24_usize;

/// The maximum number of SMS per line (§R14).
const MAX_SEND_TESTS: usize = 4_usize;

/// The vendor TLV range that is address-like (§R14, Metis M18).
const VENDOR_TLV_MIN: u16 = 0x1400_u16;

/// The vendor TLV range that is address-like (§R14, Metis M18).
const VENDOR_TLV_MAX: u16 = 0x3FFF_u16;

/// The report file mode (§R14).
const REPORT_MODE: u32 = 0o600_u32;

/// Runs the `probe smpp` subcommand (§R14).
///
/// # Errors
///
/// Never; the exit code encodes the outcome.
pub(crate) fn run_probe_smpp(
    loaded: &LoadedConfig,
    probe_config: &Path,
    out: &Path,
    wait_inbound: Option<&str>,
    env: &dyn Env,
) -> ExitCode {
    let checked = ProbeConfig::load(probe_config).and_then(|config| {
        config.check(loaded.valid())?;
        let wait = config.wait(wait_inbound)?;
        Ok((config, wait))
    });
    let (config, wait) = match checked {
        Ok(pair) => pair,
        Err(error) => {
            let _write = env
                .stderr()
                .write_all(format!("probe config: {error}\n").as_bytes());
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
    };

    let Some(file) = create_report(out, env) else {
        return ExitCode::from(EXIT_FAILED);
    };
    let runtime = match Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _remove = fs::remove_file(out);
            return fail(&format!("runtime: {error}"), env);
        }
    };
    let report = runtime.block_on(run_smpp_probe(loaded, &config, wait, env));

    let written = write_report(file, out, &report, env);
    print_summary(&report, env);
    match &report.error {
        Some(error) => fail(error, env),
        None if written => ExitCode::SUCCESS,
        None => ExitCode::from(EXIT_FAILED),
    }
}

/// Runs the `probe telegram-tls` subcommand (§R9, todo 25).
///
/// # Errors
///
/// Never; the exit code encodes the outcome.
pub(crate) fn run_probe_telegram_tls(
    loaded: &LoadedConfig,
    out: &Path,
    attempts: u32,
    env: &dyn Env,
) -> ExitCode {
    let proxy = loaded
        .secrets()
        .telegram_proxy_url
        .as_ref()
        .map(secrecy::ExposeSecret::expose_secret);
    let Some(file) = create_report(out, env) else {
        return ExitCode::from(EXIT_FAILED);
    };
    let outcome = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| TlsProbeError::Runtime { source })
        .and_then(|runtime| runtime.block_on(run_tls_probe(loaded.telegram(), proxy, attempts)));

    match outcome {
        Ok(report) => {
            let written = write_report(file, out, &report, env);
            print_tls_summary(&report, env);
            if written {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_FAILED)
            }
        }
        Err(error) => {
            let _remove = fs::remove_file(out);
            fail(&error.to_string(), env)
        }
    }
}

/// Prints `reason` on stderr; the exit code of a failed probe.
fn fail(reason: &str, env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(format!("{reason}\n").as_bytes());
    ExitCode::from(EXIT_FAILED)
}

/// Runs the probe dispatch from `cli_main` (§R10.1 step 10).
///
/// # Errors
///
/// Never; the exit code encodes the outcome.
pub(crate) fn run_probe_dispatch(
    kind: &ProbeKind,
    loaded: &LoadedConfig,
    env: &dyn Env,
) -> ExitCode {
    match kind {
        ProbeKind::Smpp {
            probe_config,
            out,
            wait_inbound,
            config: _,
        } => run_probe_smpp(loaded, probe_config, out, wait_inbound.as_deref(), env),
        ProbeKind::TelegramTls {
            out,
            attempts,
            config: _,
        } => run_probe_telegram_tls(loaded, out, *attempts, env),
    }
}

/// Creates the report file with mode 0o600 (§R14). An existing file is never
/// overwritten.
///
/// The probe does this before it connects: a report that cannot be written
/// must not cost a maintenance window or real SMS.
fn create_report(out: &Path, env: &dyn Env) -> Option<File> {
    match OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(REPORT_MODE)
        .open(out)
    {
        Ok(file) => Some(file),
        Err(source) => {
            let _write = env
                .stderr()
                .write_all(format!("report {}: {source}\n", out.display()).as_bytes());
            None
        }
    }
}

/// Writes `report` as JSON; `false` (with the reason on stderr) when it is
/// lost.
fn write_report<T>(mut file: File, out: &Path, report: &T, env: &dyn Env) -> bool
where
    T: Serialize,
{
    let written = serde_json::to_vec_pretty(report)
        .map_err(IoError::from)
        .and_then(|json| file.write_all(&json));
    if let Err(source) = &written {
        let _write = env
            .stderr()
            .write_all(format!("report {}: {source}\n", out.display()).as_bytes());
    }
    written.is_ok()
}

/// Prints the SMPP stdout summary (at most [`MAX_SUMMARY_LINES`] lines).
fn print_summary(report: &SmppReport, env: &dyn Env) {
    let mut lines: Vec<String> = Vec::new();
    lines.push("probe smpp".to_owned());
    lines.push(format!("bind attempts: {}", report.bind.len()));
    for attempt in &report.bind {
        lines.push(format!(
            "  {} v{:#04x} status {:#010x} sc_iv {:?} tlvs {}",
            attempt.command,
            attempt.interface_version_sent,
            attempt.status,
            attempt.sc_interface_version,
            attempt.tlvs_allowed,
        ));
    }
    lines.push(format!(
        "enquire_link RTT: {} sample(s)",
        report.enquire_link_rtt_ms.len()
    ));
    lines.push(format!("inbound PDUs: {}", report.inbound.len()));
    lines.push(format!("sends: {}", report.sends.len()));
    lines.push(format!("receipts: {}", report.receipts.len()));
    lines.push(format!(
        "observations: tlvs={} dest_match={} vendor={} dc0={} udh={} sar={} payload={} receipt_match={}",
        report.observations.tlvs_allowed,
        report.observations.dest_addr_matches_line_msisdn,
        report.observations.vendor_tlvs_present,
        report.observations.dc0_seen,
        report.observations.udh_seen,
        report.observations.sar_seen,
        report.observations.payload_seen,
        report.observations.receipt_id_matches_submit_id,
    ));
    truncate_lines(&mut lines, MAX_SUMMARY_LINES);
    let mut stdout = env.stdout();
    for line in &lines {
        let _w1 = stdout.write_all(line.as_bytes());
        let _w2 = stdout.write_all(b"\n");
    }
}

/// Prints the TLS stdout summary (at most [`MAX_SUMMARY_LINES`] lines).
fn print_tls_summary(report: &TlsProbeReport, env: &dyn Env) {
    let mut lines: Vec<String> = Vec::new();
    lines.push("probe telegram-tls".to_owned());
    lines.push(format!("attempts: {}", report.attempts));
    lines.push(format!("via proxy: {}", report.via_proxy));
    let mut groups: Vec<(&String, &u32)> = report.groups.iter().collect();
    groups.sort_unstable();
    for (group, count) in groups {
        lines.push(format!("  {group}: {count}"));
    }
    truncate_lines(&mut lines, MAX_SUMMARY_LINES);
    let mut stdout = env.stdout();
    for line in &lines {
        let _w1 = stdout.write_all(line.as_bytes());
        let _w2 = stdout.write_all(b"\n");
    }
}

/// Truncates `lines` to at most `max` lines, the truncation marker included.
fn truncate_lines(lines: &mut Vec<String>, max: usize) {
    if lines.len() <= max {
        return;
    }
    lines.truncate(max.saturating_sub(1_usize));
    lines.push("... (truncated)".to_owned());
}

/// Whether a TLV tag is address-like (§R14, Metis M18).
const fn is_address_like(tag: u16) -> bool {
    matches!(tag, 0x0381_u16 | 0x0202_u16 | 0x0203_u16)
        || (tag >= VENDOR_TLV_MIN && tag <= VENDOR_TLV_MAX)
}

/// Whether a TLV tag carries the `message_payload` value.
const fn is_payload_tag(tag: u16) -> bool {
    tag == 0x0424_u16
}

/// Hex-encodes `bytes`.
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for byte in bytes {
        let _unused = write!(out, "{byte:02x}");
    }
    out
}

/// The probe marker pattern: `^probe-port-\d{1,2}$`.
fn is_probe_marker(text: &str) -> bool {
    let Some(body) = text.strip_prefix("probe-port-") else {
        return false;
    };
    let len = body.len();
    (1_usize..=2_usize).contains(&len) && body.bytes().all(|byte| byte.is_ascii_digit())
}
