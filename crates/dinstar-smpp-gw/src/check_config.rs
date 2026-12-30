//! The `check-config` subcommand (plan §R12): validate the config, print at
//! most 24 lines to stdout, and optionally write the full effective config
//! and all violations to `--out <file>`.
//!
//! Output format: `OK` or `INVALID`, the count of violations, the first
//! violations (one line each, truncated to fit), the keys whose value differs
//! from the default (one line each, secrets shown as `<from file: path>`),
//! and the hint `full report: <path>` when `--out` is given.

use core::fmt::Write as _;
use std::{
    fs::{OpenOptions, Permissions},
    io::{self, Write as _},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::Path,
    process::ExitCode,
};

use dsgw_core::ConfigViolation;

use crate::{
    config_load::{EXIT_INVALID_CONFIG, LoadedConfig},
    env::Env,
    warnings::StartupWarning,
};

/// The maximum number of stdout lines (§R12).
const MAX_OUTPUT_LINES: usize = 24_usize;

/// Runs the `check-config` subcommand on the valid config `loaded`.
///
/// The config was read before Landlock (§R10.1 step 3); nothing is read
/// here, because the ruleset is already enforced.
pub(crate) fn run_check_config(
    loaded: &LoadedConfig,
    out_path: Option<&Path>,
    env: &dyn Env,
) -> ExitCode {
    let warnings = loaded.warnings();
    let mut lines: Vec<String> = Vec::new();
    lines.push("OK".to_owned());
    lines.push("violations: 0".to_owned());
    lines.push(format!("warnings: {}", warnings.len()));
    for warning in warnings {
        lines.push(format!("  {warning}"));
    }
    for (key, value) in effective_diff_keys(loaded.valid()) {
        lines.push(format!("  {key} = {value}"));
    }
    let report = match out_path
        .map(|_path| build_report(loaded.valid(), warnings))
        .transpose()
    {
        Ok(report) => report,
        Err(error) => {
            let message = format!("the report is not written: {error}\n");
            let _w0 = env.stderr().write_all(message.as_bytes());
            return ExitCode::from(1_u8);
        }
    };
    if print_screen(lines, report.as_deref(), out_path, env) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1_u8)
    }
}

/// Runs `check-config` on an invalid config (§R12): the `INVALID` transcript,
/// every violation in the report, exit code 2, or 1 when the report is lost.
pub(crate) fn print_invalid(
    violations: &[ConfigViolation],
    out_path: Option<&Path>,
    env: &dyn Env,
) -> ExitCode {
    let mut lines: Vec<String> = Vec::new();
    lines.push("INVALID".to_owned());
    lines.push(format!("violations: {}", violations.len()));
    for violation in violations {
        lines.push(format!("  {violation}"));
    }
    let mut report = String::from("# dinstar-smpp-gw check-config report\nstatus: INVALID\n");
    let _w1 = writeln!(report, "violations: {}", violations.len());
    for violation in violations {
        let _w2 = writeln!(report, "  {violation}");
    }
    if print_screen(lines, Some(&report), out_path, env) {
        ExitCode::from(EXIT_INVALID_CONFIG)
    } else {
        ExitCode::from(1_u8)
    }
}

/// Writes `report` to `out_path` when given, then prints `lines` and the hint
/// to the report, together at most [`MAX_OUTPUT_LINES`] lines.
///
/// Returns `false` when the report could not be written; stderr names the
/// reason and the hint is left out.
fn print_screen(
    mut lines: Vec<String>,
    report: Option<&str>,
    out_path: Option<&Path>,
    env: &dyn Env,
) -> bool {
    let mut hint = None;
    let mut written = true;
    if let (Some(out), Some(text)) = (out_path, report) {
        match write_report(out, text) {
            Ok(()) => hint = Some(format!("full report: {}", out.display())),
            Err(error) => {
                written = false;
                let message = format!("the report {} is not written: {error}\n", out.display());
                let _w1 = env.stderr().write_all(message.as_bytes());
            }
        }
    }
    let room = MAX_OUTPUT_LINES.saturating_sub(usize::from(hint.is_some()));
    if lines.len() > room {
        lines.truncate(room.saturating_sub(1_usize));
        lines.push("... (truncated)".to_owned());
    }
    lines.extend(hint);
    let mut stdout = env.stdout();
    for line in &lines {
        let _w2 = stdout.write_all(line.as_bytes());
        let _w3 = stdout.write_all(b"\n");
    }
    drop(stdout);
    written
}

/// Writes the report readable by its owner only: it names phone numbers and
/// chat ids.
///
/// # Errors
///
/// The underlying open or write failure.
fn write_report(path: &Path, text: &str) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600_u32)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600_u32))?;
    file.write_all(text.as_bytes())
}

/// Builds the full report text for `--out`: the effective config is JSON,
/// with masked phone numbers and the secrets named by their files.
///
/// # Errors
///
/// Fails when the config cannot be written as JSON.
fn build_report(
    valid: &dsgw_core::ValidConfig,
    warnings: &[StartupWarning],
) -> Result<String, serde_json::Error> {
    let mut report = String::new();
    report.push_str("# dinstar-smpp-gw check-config report\n");
    report.push_str("status: OK\n");
    let _w1 = writeln!(report, "warnings: {}", warnings.len());
    for warning in warnings {
        let _w2 = writeln!(report, "  {warning}");
    }
    report.push_str("\n# effective config\n");
    report.push_str(&serde_json::to_string_pretty(valid)?);
    report.push('\n');
    Ok(report)
}

/// The keys whose value differs from the default (§R12).
///
/// Secrets are shown as `<from file: path>`.
fn effective_diff_keys(valid: &dsgw_core::ValidConfig) -> Vec<(String, String)> {
    let mut keys: Vec<(String, String)> = Vec::new();
    keys.push((
        "instance.data_dir".to_owned(),
        valid.instance.data_dir.display().to_string(),
    ));
    keys.push((
        "instance.worker_threads".to_owned(),
        valid.instance.worker_threads.to_string(),
    ));
    keys.push((
        "instance.allow_gid_zero".to_owned(),
        valid.instance.allow_gid_zero.to_string(),
    ));
    keys.push((
        "instance.landlock".to_owned(),
        format!("{:?}", valid.instance.landlock),
    ));
    keys.push(("gateway.host".to_owned(), valid.gateway.host.clone()));
    keys.push(("gateway.port".to_owned(), valid.gateway.port.to_string()));
    keys.push((
        "gateway.system_id".to_owned(),
        valid.gateway.system_id.clone(),
    ));
    keys.push((
        "gateway.password_file".to_owned(),
        format!("<from file: {}>", valid.gateway.password_file.display()),
    ));
    keys.push((
        "gateway.window".to_owned(),
        valid.gateway.window.to_string(),
    ));
    keys.push((
        "telegram.users".to_owned(),
        format!("{} user(s)", valid.users.len()),
    ));
    keys.push((
        "telegram.destinations".to_owned(),
        format!("{} destination(s)", valid.destinations.len()),
    ));
    keys.push((
        "crypto.storage_keys_file".to_owned(),
        format!("<from file: {}>", valid.crypto.storage_keys_file.display()),
    ));
    keys.push(("health.listen".to_owned(), valid.health.listen.clone()));
    keys.push((
        "logging.format".to_owned(),
        format!("{:?}", valid.logging.format),
    ));
    keys.push(("logging.filter".to_owned(), valid.logging.filter.clone()));
    keys.push(("logging.pii".to_owned(), format!("{:?}", valid.logging.pii)));
    for line in &valid.lines {
        keys.push((format!("lines[{}].id", line.id), line.id.to_string()));
        keys.push((
            format!("lines[{}].port", line.id),
            line.port.get().to_string(),
        ));
    }
    keys
}
