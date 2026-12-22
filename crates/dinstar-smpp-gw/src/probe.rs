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

use core::time::Duration;
use std::{
    fs::{self, OpenOptions},
    io::{Error as IoError, Write as _},
    path::Path,
    process::ExitCode,
};

use tokio::runtime::Builder;

use crate::{
    cli::ProbeKind,
    config_load::{EXIT_INVALID_CONFIG, LoadedConfig},
    env::Env,
};

mod config;
mod report;
mod runner;
mod telegram;

pub(crate) use config::ProbeConfig;
pub(crate) use report::{
    BindAttempt, InboundFields, InboundRecord, Observations, SendRecord, SmppReport, TlsHandshake,
    TlsProbeReport, TlvRecord,
};
pub(crate) use runner::{ProbeError, SendTest, run_smpp_probe};
pub(crate) use telegram::{TlsProbeError, probe as run_tls_probe};

/// The maximum number of stdout summary lines (§R14).
const MAX_SUMMARY_LINES: usize = 24_usize;

/// The maximum number of SMS per line (§R14).
const MAX_SEND_TESTS: usize = 4_usize;

/// The vendor TLV range that is address-like (§R14, Metis M18).
const VENDOR_TLV_MIN: u16 = 0x1400_u16;

/// The vendor TLV range that is address-like (§R14, Metis M18).
const VENDOR_TLV_MAX: u16 = 0x3FFF_u16;

/// The report file mode (§R14).
#[cfg(unix)]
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
    wait_inbound: &str,
    env: &dyn Env,
) -> ExitCode {
    let config = match ProbeConfig::load(probe_config) {
        Ok(config) => config,
        Err(error) => {
            let _write = env
                .stderr()
                .write_all(format!("probe config: {error}\n").as_bytes());
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
    };

    let wait = parse_wait_inbound(config.inbound_wait.as_deref().unwrap_or(wait_inbound));
    let outcome = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_err| ProbeError::ConnectionClosed)
        .and_then(|runtime| runtime.block_on(run_smpp_probe(loaded, &config, wait)));

    match outcome {
        Ok(report) => {
            write_report(out, &report, env);
            print_summary(&report, env);
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::from(EXIT_INVALID_CONFIG)
        }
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
    let outcome = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_err| TlsProbeError::Io(IoError::other("runtime build failed")))
        .and_then(|runtime| runtime.block_on(run_tls_probe(loaded.telegram(), proxy, attempts)));

    match outcome {
        Ok(report) => {
            write_tls_report(out, &report, env);
            print_tls_summary(&report, env);
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::from(EXIT_INVALID_CONFIG)
        }
    }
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
        } => run_probe_smpp(loaded, probe_config, out, wait_inbound, env),
        ProbeKind::TelegramTls {
            out,
            attempts,
            config: _,
        } => run_probe_telegram_tls(loaded, out, *attempts, env),
    }
}

/// Parses the `--wait-inbound` duration (§R14).
fn parse_wait_inbound(value: &str) -> Duration {
    let (digits, unit) = value.split_at(
        value
            .find(|ch: char| !ch.is_ascii_digit())
            .unwrap_or(value.len()),
    );
    let seconds: u64 = digits.parse().unwrap_or(600_u64);
    let multiplier = match unit {
        "s" => 1_u64,
        "h" => 3_600_u64,
        "d" => 86_400_u64,
        _ => 60_u64,
    };
    Duration::from_secs(seconds.saturating_mul(multiplier))
}

/// Writes the SMPP report to `out` (mode 0o600, `create_new`).
fn write_report(out: &Path, report: &SmppReport, env: &dyn Env) {
    let json = serde_json::to_vec_pretty(report).unwrap_or_default();
    write_report_file(out, &json, env);
}

/// Writes the TLS report to `out` (mode 0o600, `create_new`).
fn write_tls_report(out: &Path, report: &TlsProbeReport, env: &dyn Env) {
    let json = serde_json::to_vec_pretty(report).unwrap_or_default();
    write_report_file(out, &json, env);
}

/// Writes `bytes` to `out` with mode 0o600 and `create_new`.
fn write_report_file(out: &Path, bytes: &[u8], env: &dyn Env) {
    let opened = OpenOptions::new().create_new(true).write(true).open(out);
    let mut file = match opened {
        Ok(file) => file,
        Err(source) => {
            let _write = env
                .stderr()
                .write_all(format!("report {}: {source}\n", out.display()).as_bytes());
            return;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _set = file.set_permissions(fs::Permissions::from_mode(REPORT_MODE));
    }
    let _write = file.write_all(bytes);
    let _flush = file.flush();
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

/// Truncates `lines` to at most `max` lines, appending a truncation marker.
fn truncate_lines(lines: &mut Vec<String>, max: usize) {
    if lines.len() <= max {
        return;
    }
    lines.truncate(max);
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

/// The probe marker pattern: `^probe-port-\d{1,2}$`.
fn is_probe_marker(text: &str) -> bool {
    let Some(body) = text.strip_prefix("probe-port-") else {
        return false;
    };
    let len = body.len();
    (1_usize..=2_usize).contains(&len) && body.bytes().all(|byte| byte.is_ascii_digit())
}
