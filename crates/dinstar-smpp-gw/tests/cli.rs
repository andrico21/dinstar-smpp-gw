//! In-process CLI tests for the dinstar-smpp-gw binary (plan todo 24, §R10,
//! §R12, §R13).
//!
//! Every test drives [`cli_main`] through a [`TestEnv`] with a
//! `/proc/self/status` fixture, so no privileges are dropped and no Landlock
//! ruleset is applied to the test process. The `check-config` tests run the
//! canonical `deploy/config.example.toml` with the three `*_file` secret paths
//! rewritten to temp files.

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
    clippy::unnecessary_wraps,
    reason = "test fns keep the Result shape for uniformity"
)]
#![expect(
    unsafe_code,
    reason = "std::env::set_var/remove_var are unsafe in edition 2024"
)]

use core::{error::Error, iter};
use std::{
    env, ffi::OsString, fs, os::unix::fs::PermissionsExt as _, path::PathBuf, process::ExitCode,
};

use dinstar_smpp_gw::{TestEnv, cli_main};
use tempfile::TempDir;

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

/// A `/proc/self/status` fixture for a root process: every UID field is 0.
const ROOT: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
Threads:\t1
CapInh:\t00000000a80425fb
CapPrm:\t00000000a80425fb
CapEff:\t00000000a80425fb
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
NoNewPrivs:\t0
";

/// The canonical example config, with the three `*_file` secret paths
/// rewritten to `dir`. Returns the config path.
fn example_config(dir: &TempDir) -> PathBuf {
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/config.example.toml"
    );
    let text = fs::read_to_string(source).unwrap_or_else(|error| panic!("example config: {error}"));
    let rewritten = text
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &secret_path(dir, "smpp_password").display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &secret_path(dir, "telegram_bot_token").display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &secret_path(dir, "storage_keys").display().to_string(),
        );
    let config_path = dir.path().join("config.toml");
    fs::write(&config_path, rewritten).unwrap_or_else(|error| panic!("config write: {error}"));
    config_path
}

/// Writes one secret file with `content` and mode `mode`, returns its path.
fn secret_file(dir: &TempDir, name: &str, content: &str, mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap_or_else(|error| panic!("secret {name}: {error}"));
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("chmod {name}: {error}"));
    path
}

/// The default secret path inside `dir` for `name` (mode 0o600).
fn secret_path(dir: &TempDir, name: &str) -> PathBuf {
    secret_file(dir, name, "secret\n", 0o600_u32)
}

/// Runs `cli_main` with `args` and a `TestEnv` on `fixture`, returns the
/// exit code plus the recorded stdout/stderr bytes.
fn run_cli_capture(fixture: &str, args: &[&str]) -> (ExitCode, Vec<u8>, Vec<u8>) {
    let env = TestEnv::new(fixture);
    // `Cli::parse_from` consumes argv[0] as the binary name, so the first
    // element is the bin name and the rest are the real arguments.
    let code = cli_main(
        iter::once(OsString::from("dinstar-smpp-gw"))
            .chain(args.iter().map(|arg| OsString::from(*arg))),
        &env,
    );
    let out = env.stdout_bytes();
    let err = env.stderr_bytes();
    (code, out, err)
}

/// `check-config` on the example config (temp secrets) exits 0 and prints OK.
#[test]
fn check_config_example_ok() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let (code, out, _err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(code, ExitCode::SUCCESS, "check-config must succeed");
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.starts_with("OK"),
        "stdout must start with OK: {stdout}"
    );
    Ok(())
}

/// A world-writable secret file exits 3 with a one-line message.
#[test]
fn world_writable_secret_exit_3() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    // Make the SMPP password file world-writable (0o602).
    let pw = secret_path(&dir, "smpp_password");
    fs::set_permissions(&pw, fs::Permissions::from_mode(0o602_u32))?;
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(
        code,
        ExitCode::from(3_u8),
        "world-writable secret must exit 3"
    );
    let stderr = String::from_utf8_lossy(&err);
    assert!(
        stderr.contains("world-writable"),
        "stderr must name world-writable: {stderr}"
    );
    Ok(())
}

/// An unknown key under `[instance]` exits 2 and names the key.
#[test]
fn unknown_key_exit_2() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let text = fs::read_to_string(&config)?;
    let mutated = text.replace("[instance]", "[instance]\nbogus = 1\n");
    fs::write(&config, mutated)?;
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(code, ExitCode::from(2_u8), "unknown key must exit 2");
    let stderr = String::from_utf8_lossy(&err);
    assert!(
        stderr.contains("bogus"),
        "stderr must name the key: {stderr}"
    );
    Ok(())
}

/// `DSGW__GATEWAY__WINDOW=2` overlay is applied (shown in the effective config).
#[test]
fn env_overlay_window() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let out_report = dir.path().join("report.txt");
    // SAFETY: edition 2024 marks set_var/remove_var unsafe; the test process
    // is single-threaded per nextest, so no concurrent env access.
    unsafe {
        env::set_var("DSGW__GATEWAY__WINDOW", "2");
    }
    let (code, out, _err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &out_report.display().to_string(),
        ],
    );
    // SAFETY: same single-threaded rationale as the set_var above.
    unsafe {
        env::remove_var("DSGW__GATEWAY__WINDOW");
    }
    assert_eq!(code, ExitCode::SUCCESS, "overlay check-config must succeed");
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("gateway.window = 2"),
        "stdout must show window = 2: {stdout}"
    );
    Ok(())
}

/// A password over 8 bytes exits 2 and names the password file.
#[test]
fn password_too_long_exit_2() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    // Overwrite the SMPP password file with 9 bytes.
    let pw = secret_path(&dir, "smpp_password");
    fs::write(&pw, "123456789\n")?;
    let (code, out, _err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(code, ExitCode::from(2_u8), "password too long must exit 2");
    // The INVALID transcript (naming the password file) goes to stdout.
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("smpp_password"),
        "stdout must name the password file: {stdout}"
    );
    Ok(())
}

/// `version` prints a semver on the first line.
#[test]
fn version_prints_semver() -> Result<(), Box<dyn Error>> {
    let (code, out, _err) = run_cli_capture(BARE_HOST, &["version"]);
    assert_eq!(code, ExitCode::SUCCESS, "version must succeed");
    let stdout = String::from_utf8_lossy(&out);
    let first = stdout.lines().next().unwrap_or("");
    let parts: Vec<&str> = first.split('.').collect();
    assert_eq!(parts.len(), 3, "semver must have 3 parts: {first}");
    for part in &parts {
        assert!(!part.is_empty(), "semver part must be non-empty: {first}");
        assert!(
            part.chars().all(|ch| ch.is_ascii_digit()),
            "semver part must be digits: {part}"
        );
    }
    Ok(())
}

/// The ROOT status fixture exits 4 with the root-refusal message.
#[test]
fn root_fixture_exit_4() -> Result<(), Box<dyn Error>> {
    let (code, _out, err) = run_cli_capture(ROOT, &["version"]);
    assert_eq!(code, ExitCode::from(4_u8), "root fixture must exit 4");
    let stderr = String::from_utf8_lossy(&err);
    assert!(
        stderr.contains("refusing to run: running as root"),
        "stderr must name root: {stderr}"
    );
    Ok(())
}

/// The `check-config` transcript is at most 24 lines.
#[test]
fn check_config_transcript_max_24_lines() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let (_code, out, _err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    let stdout = String::from_utf8_lossy(&out);
    let line_count = stdout.lines().count();
    assert!(
        line_count <= 24_usize,
        "transcript must be <= 24 lines: {line_count}"
    );
    Ok(())
}
