//! The `check-config` subcommand (plan §R12): validate the config, print at
//! most 24 lines to stdout, and optionally write the full effective config
//! and all violations to `--out <file>`.
//!
//! Output format: `OK` or `INVALID`, the count of violations, the first
//! violations (one line each, truncated to fit), the keys whose value differs
//! from the default (one line each, secrets shown as `<from file: path>`),
//! and the hint `full report: <path>` when `--out` is given.

use core::fmt::Write as _;
use std::{fs, io::Write as _, path::Path, process::ExitCode};

use dsgw_core::ConfigViolation;

use crate::{
    config_load::{LoadError, load_config},
    env::Env,
    warnings::StartupWarning,
};

/// The maximum number of stdout lines (§R12).
const MAX_OUTPUT_LINES: usize = 24_usize;

/// Runs the `check-config` subcommand.
///
/// # Errors
///
/// Never; the exit code encodes the outcome.
pub(crate) fn run_check_config(
    config_path: &Path,
    out_path: Option<&Path>,
    env: &dyn Env,
) -> ExitCode {
    let loaded = match load_config(config_path) {
        Ok(loaded) => loaded,
        Err(LoadError::Violations {
            violations,
            path: _,
            count: _,
        }) => {
            return print_invalid(&violations, out_path, env);
        }
        Err(other) => {
            let _write = env
                .stderr()
                .write_all(format!("check-config: {other}\n").as_bytes());
            return ExitCode::from(other.exit_code());
        }
    };

    let warnings = loaded.warnings();
    print_ok(loaded.valid(), warnings, out_path, env);

    if let Some(out) = out_path {
        let report = build_report(loaded.valid(), warnings);
        let _write = fs::write(out, report);
    }

    ExitCode::SUCCESS
}

/// Prints the `OK` transcript (§R12, at most [`MAX_OUTPUT_LINES`] lines).
fn print_ok(
    valid: &dsgw_core::ValidConfig,
    warnings: &[StartupWarning],
    out_path: Option<&Path>,
    env: &dyn Env,
) {
    let mut lines: Vec<String> = Vec::new();
    lines.push("OK".to_owned());
    lines.push("violations: 0".to_owned());
    lines.push(format!("warnings: {}", warnings.len()));
    for warning in warnings {
        lines.push(format!("  {warning}"));
    }
    for (key, value) in effective_diff_keys(valid) {
        lines.push(format!("  {key} = {value}"));
    }
    if let Some(out) = out_path {
        lines.push(format!("full report: {}", out.display()));
    }
    truncate_lines(&mut lines, MAX_OUTPUT_LINES);
    let mut stdout = env.stdout();
    for line in &lines {
        let _w1 = stdout.write_all(line.as_bytes());
        let _w2 = stdout.write_all(b"\n");
    }
}

/// Prints the `INVALID` transcript (§R12, at most [`MAX_OUTPUT_LINES`] lines).
fn print_invalid(
    violations: &[ConfigViolation],
    out_path: Option<&Path>,
    env: &dyn Env,
) -> ExitCode {
    let mut lines: Vec<String> = Vec::new();
    lines.push("INVALID".to_owned());
    lines.push(format!("violations: {}", violations.len()));
    for violation in violations.iter().take(MAX_OUTPUT_LINES) {
        lines.push(format!("  {violation}"));
    }
    if let Some(out) = out_path {
        lines.push(format!("full report: {}", out.display()));
    }
    truncate_lines(&mut lines, MAX_OUTPUT_LINES);
    let mut stdout = env.stdout();
    for line in &lines {
        let _w1 = stdout.write_all(line.as_bytes());
        let _w2 = stdout.write_all(b"\n");
    }
    drop(stdout);
    ExitCode::from(2_u8)
}

/// Truncates `lines` to at most `max` lines, appending a truncation marker.
fn truncate_lines(lines: &mut Vec<String>, max: usize) {
    if lines.len() <= max {
        return;
    }
    lines.truncate(max);
    lines.push("... (truncated)".to_owned());
}

/// Builds the full report text for `--out`.
fn build_report(valid: &dsgw_core::ValidConfig, warnings: &[StartupWarning]) -> String {
    let mut report = String::new();
    report.push_str("# dinstar-smpp-gw check-config report\n");
    report.push_str("status: OK\n");
    let _w1 = writeln!(report, "warnings: {}", warnings.len());
    for warning in warnings {
        let _w2 = writeln!(report, "  {warning}");
    }
    report.push_str("\n# effective config\n");
    #[expect(
        clippy::use_debug,
        reason = "the effective config is written verbatim as Debug"
    )]
    let _w3 = write!(report, "{valid:#?}");
    report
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
