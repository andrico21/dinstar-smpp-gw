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

use core::{error::Error, iter, time::Duration};
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read as _, Write as _},
    net::TcpListener,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Mutex, MutexGuard, PoisonError, mpsc},
    thread,
    time::Instant,
};

use dinstar_smpp_gw::{
    Env, Harden, HardenDrop, HardenError, HardenLandlock, RealHarden, TestEnv, cli_main,
};
use dsgw_harden::{LandlockMode, LandlockPlan};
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

/// Runs `cli_main` with `args` and a `TestEnv` on `fixture`, returns the
/// exit code, the recorded stdout/stderr bytes, the recorded hardening calls
/// and the recorded plan rules.
fn run_cli_capture_env(
    fixture: &str,
    args: &[&str],
) -> (
    ExitCode,
    Vec<u8>,
    Vec<u8>,
    Vec<String>,
    Vec<dsgw_harden::LandlockRule>,
) {
    let env = TestEnv::new(fixture);
    let code = cli_main(
        iter::once(OsString::from("dinstar-smpp-gw"))
            .chain(args.iter().map(|arg| OsString::from(*arg))),
        &env,
    );
    let out = env.stdout_bytes();
    let err = env.stderr_bytes();
    let calls = env
        .harden
        .calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let rules = env
        .harden
        .last_plan_rules
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    (code, out, err, calls, rules)
}

/// An environment whose Landlock step removes `config`: the config file is
/// gone after the step, so any read of it fails while the ruleset that names
/// it (read-only) is still recorded.
///
/// With `seal_fails`, the config is removed before the step instead, so the
/// step's own removal fails and the error must name the config file.
struct SealedEnv {
    /// The recording environment that does everything else.
    inner: TestEnv,
    /// The config file that is gone after the Landlock step.
    config: PathBuf,
    /// When true, the config is removed before the Landlock step, so the
    /// step's own removal of it fails.
    seal_fails: bool,
}

impl SealedEnv {
    /// Runs `cli_main` with `config_text` and this environment, returns the
    /// exit code and the recorded stderr bytes.
    fn run(&self, config_text: &str) -> (ExitCode, Vec<u8>) {
        let code = cli_main(
            ["dinstar-smpp-gw", "check-config", "--config", config_text]
                .into_iter()
                .map(OsString::from),
            self,
        );
        (code, self.inner.stderr_bytes())
    }
}

impl Env for SealedEnv {
    fn read_status(&self) -> io::Result<String> {
        self.inner.read_status()
    }

    fn stdout(&self) -> MutexGuard<'_, Vec<u8>> {
        self.inner.stdout()
    }

    fn stderr(&self) -> MutexGuard<'_, Vec<u8>> {
        self.inner.stderr()
    }

    fn harden(&self) -> &dyn Harden {
        self
    }
}

impl Harden for SealedEnv {
    fn refuse_privileged_identity(&self, status: &str) -> Result<(), HardenError> {
        self.inner.harden.refuse_privileged_identity(status)
    }

    fn check_gid(&self, status: &str) -> Result<(), HardenError> {
        self.inner.harden.check_gid(status)
    }

    fn drop_privileges(&self) -> Result<HardenDrop, HardenError> {
        self.inner.harden.drop_privileges()
    }

    fn verify(&self, bounding_cleared: bool) -> Result<(), HardenError> {
        self.inner.harden.verify(bounding_cleared)
    }

    fn apply_landlock(
        &self,
        plan: &LandlockPlan,
        mode: LandlockMode,
    ) -> Result<HardenLandlock, HardenError> {
        if self.seal_fails {
            // The config is gone already, so the step's own removal fails.
            let _removed = fs::remove_file(&self.config);
        }
        fs::remove_file(&self.config).map_err(|source| HardenError::RemoveFailed {
            path: self.config.clone(),
            source,
        })?;
        self.inner.harden.apply_landlock(plan, mode)
    }
}

/// An environment that records, at every hardening call, whether `data_dir`
/// exists at that moment: the order of the floor and of the `data_dir`
/// creation is then observable from the recorded pairs.
struct DataDirOrderEnv {
    /// The recording environment that does everything else.
    inner: TestEnv,
    /// The `instance.data_dir` the subcommand creates in step 3.
    data_dir: PathBuf,
    /// One `(call, data_dir exists)` pair per hardening call, in order.
    seen: Mutex<Vec<(String, bool)>>,
}

impl DataDirOrderEnv {
    /// Records the call `name` and whether `data_dir` exists at that moment.
    fn record(&self, name: &str) {
        let exists = self.data_dir.exists();
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name.to_owned(), exists));
    }
}

impl Env for DataDirOrderEnv {
    fn read_status(&self) -> io::Result<String> {
        self.inner.read_status()
    }

    fn stdout(&self) -> MutexGuard<'_, Vec<u8>> {
        self.inner.stdout()
    }

    fn stderr(&self) -> MutexGuard<'_, Vec<u8>> {
        self.inner.stderr()
    }

    fn harden(&self) -> &dyn Harden {
        self
    }
}

impl Harden for DataDirOrderEnv {
    fn refuse_privileged_identity(&self, status: &str) -> Result<(), HardenError> {
        self.record("refuse_privileged_identity");
        self.inner.harden.refuse_privileged_identity(status)
    }

    fn check_gid(&self, status: &str) -> Result<(), HardenError> {
        self.record("check_gid");
        self.inner.harden.check_gid(status)
    }

    fn drop_privileges(&self) -> Result<HardenDrop, HardenError> {
        self.record("drop_privileges");
        self.inner.harden.drop_privileges()
    }

    fn verify(&self, bounding_cleared: bool) -> Result<(), HardenError> {
        self.record("verify");
        self.inner.harden.verify(bounding_cleared)
    }

    fn apply_landlock(
        &self,
        plan: &LandlockPlan,
        mode: LandlockMode,
    ) -> Result<HardenLandlock, HardenError> {
        self.record("apply_landlock");
        self.inner.harden.apply_landlock(plan, mode)
    }
}

/// `check-config` reads nothing after the Landlock step, and its ruleset
/// names the config file.
#[test]
fn check_config_reads_nothing_after_landlock() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let config_text = config.display().to_string();
    let env = SealedEnv {
        inner: TestEnv::new(BARE_HOST),
        config: config.clone(),
        seal_fails: false,
    };
    let code = cli_main(
        ["dinstar-smpp-gw", "check-config", "--config", &config_text]
            .into_iter()
            .map(OsString::from),
        &env,
    );
    let err = env.inner.stderr_bytes();
    let stderr = String::from_utf8_lossy(&err);
    assert_eq!(code, ExitCode::SUCCESS, "check-config must pass: {stderr}");
    let out = env.inner.stdout_bytes();
    assert!(
        String::from_utf8_lossy(&out).starts_with("OK"),
        "stdout must start with OK"
    );
    let rules = env
        .inner
        .harden
        .last_plan_rules
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        rules
            .iter()
            .any(|rule| rule.path == config && !rule.read_write),
        "the ruleset must name the config file read-only: {rules:?}"
    );
    Ok(())
}

/// The seal failure of [`SealedEnv`] names the config file, not
/// `/proc/self/status`: a removed config file exits 4 and the stderr line
/// carries the config path.
#[test]
fn check_config_seal_failure_names_the_config_file() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let config_text = config.display().to_string();
    let env = SealedEnv {
        inner: TestEnv::new(BARE_HOST),
        config: config.clone(),
        seal_fails: true,
    };
    // The config is removed before the Landlock step, so the step's own
    // removal of it fails.
    let (code, err) = env.run(&config_text);
    assert!(!config.exists(), "the config must be gone after the run");
    let stderr = String::from_utf8_lossy(&err);
    assert_eq!(
        code,
        ExitCode::from(4_u8),
        "the seal failure must exit 4: {stderr}"
    );
    assert!(
        stderr.contains(&config.display().to_string()),
        "stderr must name the config file: {stderr}"
    );
    assert!(
        !stderr.contains("/proc/self/status"),
        "stderr must not name /proc/self/status: {stderr}"
    );
    Ok(())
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

/// The report shows the whole effective config: every section, durations as
/// they are written, secrets by their files, and phone numbers masked.
#[test]
fn the_report_masks_phone_numbers() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let mut text = fs::read_to_string(&config)?.replacen(
        "[sim.personal]\n",
        "[sim.personal]\nmsisdn = \"+79990000001\"\n",
        1,
    );
    text.push_str("\n[sim.personal.history]\nenabled = true\nkeep_days = 90\nallowlist = [\"+79990000002\"]\ndenylist = [\"+79990000003\"]\n");
    fs::write(&config, text)?;
    let report = dir.path().join("report.txt");
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{}", String::from_utf8_lossy(&err));
    let written = fs::read_to_string(&report)?;
    let (_head, json) = written
        .split_once("# effective config\n")
        .ok_or("the report has the config")?;
    let shown: serde_json::Value = serde_json::from_str(json)?;
    for section in [
        "instance",
        "logging",
        "health",
        "crypto",
        "gateway",
        "lines",
        "telegram",
        "limits",
        "retention",
    ] {
        assert!(shown.get(section).is_some(), "the section {section}");
    }
    assert_eq!(
        shown.pointer("/lines/0/msisdn"),
        Some(&"+7********01".into()),
        "the own number is masked"
    );
    assert_eq!(
        shown.pointer("/retention/history/0/allowlist/0"),
        Some(&"+7********02".into()),
        "the other numbers are masked"
    );
    assert_eq!(
        shown.pointer("/retention/history/0/denylist/0"),
        Some(&"+7********03".into()),
        "the numbers of the denylist too"
    );
    assert_eq!(
        shown.pointer("/gateway/response_timeout"),
        Some(&"60s".into()),
        "a duration as it is written"
    );
    assert!(!written.contains("7999000000"), "no whole number");
    Ok(())
}

/// A line without `msisdn` serializes as `null`, not as an empty list: an
/// absent number is not confused with a list of numbers.
#[test]
fn the_report_keeps_an_absent_msisdn_null() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let report = dir.path().join("report.txt");
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{}", String::from_utf8_lossy(&err));
    let written = fs::read_to_string(&report)?;
    let (_head, json) = written
        .split_once("# effective config\n")
        .ok_or("the report has the config")?;
    let shown: serde_json::Value = serde_json::from_str(json)?;
    assert_eq!(
        shown.pointer("/lines/0/msisdn"),
        Some(&serde_json::Value::Null),
        "an absent msisdn is null"
    );
    Ok(())
}

/// The secrets stay file names: the report names the three secret files and
/// never holds their contents.
#[test]
fn the_report_names_secrets_by_their_files() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let report = dir.path().join("report.txt");
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{}", String::from_utf8_lossy(&err));
    let written = fs::read_to_string(&report)?;
    let (_head, json) = written
        .split_once("# effective config\n")
        .ok_or("the report has the config")?;
    let shown: serde_json::Value = serde_json::from_str(json)?;
    assert_eq!(
        shown.pointer("/gateway/password_file"),
        Some(
            &dir.path()
                .join("smpp_password")
                .display()
                .to_string()
                .into()
        ),
        "the password is named by its file"
    );
    assert_eq!(
        shown.pointer("/telegram/bot_token_file"),
        Some(
            &dir.path()
                .join("telegram_bot_token")
                .display()
                .to_string()
                .into()
        ),
        "the bot token is named by its file"
    );
    assert_eq!(
        shown.pointer("/crypto/storage_keys_file"),
        Some(&dir.path().join("storage_keys").display().to_string().into()),
        "the storage keys are named by their file"
    );
    assert!(!written.contains("secret"), "no secret content");
    Ok(())
}

/// The time zone of the daily caps is in the report; a wrong name exits 2.
#[test]
fn the_cap_time_zone_is_checked_and_reported() -> Result<(), Box<dyn Error>> {
    let line = "daily_cap_time_zone = \"UTC\"";
    for (name, expected) in [("Europe/Moscow", 0_u8), ("Europe/Moskau", 2_u8)] {
        let dir = TempDir::new()?;
        let config = example_config(&dir);
        let text = fs::read_to_string(&config)?;
        assert_eq!(text.matches(line).count(), 1, "the example has the setting");
        fs::write(&config, text.replace(line, &line.replace("UTC", name)))?;
        let report = dir.path().join("report.json");
        let args = [
            "check-config",
            "--config",
            config.to_str().ok_or("the path is not UTF-8")?,
            "--out",
            report.to_str().ok_or("the path is not UTF-8")?,
        ];
        let (code, _stdout, stderr) = run_cli_capture(BARE_HOST, &args);
        let errors = String::from_utf8(stderr)?;
        assert_eq!(code, ExitCode::from(expected), "{name}: {errors}");
        if expected == 0_u8 {
            let written = fs::read_to_string(&report)?;
            assert!(written.contains(name), "{name} is in the report");
        } else {
            assert!(errors.contains("daily_cap_time_zone"), "{errors}");
            assert!(!errors.contains(name), "no value of the config: {errors}");
        }
    }
    Ok(())
}

/// `DSGW__GATEWAY__WINDOW=2` overlay is applied (shown in the effective config).
#[test]
fn env_overlay_window() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let out_report = dir.path().join("report.txt");
    let mut env = TestEnv::new(BARE_HOST);
    let _none = env
        .variables
        .insert("DSGW__GATEWAY__WINDOW".to_owned(), "2".to_owned());
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &out_report.display().to_string(),
        ]
        .into_iter()
        .map(OsString::from),
        &env,
    );
    let out = env.stdout_bytes();
    assert_eq!(code, ExitCode::SUCCESS, "overlay check-config must succeed");
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("gateway.window = 2"),
        "stdout must show window = 2: {stdout}"
    );
    Ok(())
}

/// An empty `TestEnv::variables` map means the process environment: the
/// `None` branch of [`Env::variables`], the one [`RealEnv`] uses.
#[test]
fn env_overlay_reads_the_process_environment_when_no_variables_are_set()
-> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let out_report = dir.path().join("report.txt");
    let env = TestEnv::new(BARE_HOST);
    assert!(
        env.variables.is_empty(),
        "the fixture must start with no variables"
    );
    // The process environment reaches the overlay through the `None` branch,
    // the same way `RealEnv` does in production.
    assert_eq!(
        env.variables(),
        None,
        "an empty variable map must mean the process environment"
    );
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &out_report.display().to_string(),
        ]
        .into_iter()
        .map(OsString::from),
        &env,
    );
    let out = env.stdout_bytes();
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "process-environment check-config must succeed"
    );
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stdout.contains("gateway.window = 1"),
        "stdout must show the TOML window = 1: {stdout}"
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
fn version_prints_semver() {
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
}

/// `version` prints exactly three lines: the version, the git sha and the
/// rustc version of the build. A build without the two variables says
/// `unknown` instead of inventing a value.
#[test]
fn version_prints_the_build_values() -> Result<(), Box<dyn Error>> {
    let (code, out, _err) = run_cli_capture(BARE_HOST, &["version"]);
    assert_eq!(code, ExitCode::SUCCESS, "version must succeed");
    let expected = format!(
        "{}\n{}\n{}\n",
        env!("CARGO_PKG_VERSION"),
        option_env!("DSGW_GIT_SHA").unwrap_or("unknown"),
        option_env!("DSGW_RUSTC_VERSION").unwrap_or("rustc unknown"),
    );
    assert_eq!(String::from_utf8(out)?, expected);
    Ok(())
}

/// A broken config is reported by its position or its key, never with its
/// text: the output of the daemon goes to the journal, and the broken line
/// may hold a number or a secret.
#[test]
fn a_broken_config_is_reported_without_its_text() -> Result<(), Box<dyn Error>> {
    let cases = [
        (
            "port = 2775",
            "port = 2775\npassword = \"my-secret-pw\" oops",
            "is not valid TOML at line 37, column 27",
        ),
        (
            "port = 2775",
            "port = +79991234567x",
            "is not valid TOML at line 36, column 8",
        ),
        (
            "port = 2775",
            "port = \"+79991234567\"",
            "is invalid: wrong type, expected an unsigned 16 bit integer for key `gateway.port`",
        ),
        (
            "transport = \"smpp\"",
            "transport = \"my-secret-pw\"",
            "is invalid: a value is not allowed",
        ),
        (
            "port = 2775",
            "port = 2775\npassword = \"my-secret-pw\"",
            "is invalid: unknown field `password`",
        ),
        (
            "api_base_url = \"https://api.telegram.org\"   # https required unless host is loopback",
            "api_base_url = \"https://api.telegram.org\"   # https required unless host is loopback\napi_base_url = \"http://127.0.0.1:1\"",
            "is not valid TOML at line 98, column 1",
        ),
    ];
    for (old, new, expected) in cases {
        let dir = TempDir::new()?;
        let config = example_config(&dir);
        let text = fs::read_to_string(&config)?;
        let broken = text.replacen(old, new, 1_usize);
        assert_ne!(text, broken, "the example has no {old}");
        fs::write(&config, broken)?;
        let (code, out, err) = run_cli_capture(
            BARE_HOST,
            &["check-config", "--config", &config.display().to_string()],
        );
        assert_eq!(code, ExitCode::from(2_u8), "{new} must exit 2");
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        assert!(shown.contains(expected), "{new}: {shown}");
        assert!(!shown.contains("my-secret-pw"), "a secret leaked: {shown}");
        assert!(!shown.contains("9991234567"), "a number leaked: {shown}");
    }
    Ok(())
}

/// The ROOT status fixture exits 4 with the root-refusal message.
#[test]
fn root_fixture_exit_4() {
    let (code, _out, err) = run_cli_capture(ROOT, &["version"]);
    assert_eq!(code, ExitCode::from(4_u8), "root fixture must exit 4");
    let stderr = String::from_utf8_lossy(&err);
    assert!(
        stderr.contains("refusing to run: running as root"),
        "stderr must name root: {stderr}"
    );
}

/// The program refuses GID 0 with exit 4 before it drops anything.
#[test]
fn gid_zero_exits_4() -> Result<(), Box<dyn Error>> {
    let gid_zero = BARE_HOST.replace("Gid:\t1000\t1000\t1000\t1000", "Gid:\t0\t0\t0\t0");
    assert_ne!(gid_zero, BARE_HOST, "the fixture has GID 0");
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let config_arg = config.display().to_string();
    let args = ["check-config", "--config", config_arg.as_str()];

    let (refused, _out, err, calls, _rules) = run_cli_capture_env(&gid_zero, &args);
    assert_eq!(refused, ExitCode::from(4_u8), "GID 0 must exit 4");
    assert_eq!(
        String::from_utf8_lossy(&err),
        "refusing to run: running as gid 0 (gid/egid/sgid/fsgid contains 0)\n",
        "stderr"
    );
    assert_eq!(
        calls,
        ["refuse_privileged_identity", "check_gid"],
        "nothing runs after the refusal"
    );
    Ok(())
}

/// The privilege floor runs before anything else, for every command: also
/// before a usage error and before a config file that does not exist.
#[test]
fn the_privilege_floor_comes_first() {
    const FLOOR: [&str; 4] = [
        "refuse_privileged_identity",
        "check_gid",
        "drop_privileges",
        "verify",
    ];
    let root = BARE_HOST.replace("Uid:\t1000", "Uid:\t0");
    for (args, code) in [
        (vec!["no-such-command"], 64_u8),
        (vec!["version"], 0_u8),
        (vec!["check-config", "--config", "/nonexistent.toml"], 2_u8),
        (vec!["run", "--config", "/nonexistent.toml"], 2_u8),
    ] {
        let (exit, _out, _err, calls, _rules) = run_cli_capture_env(BARE_HOST, &args);
        assert_eq!(exit, ExitCode::from(code), "{args:?}");
        assert_eq!(calls, FLOOR, "{args:?}");
        let (refused, _root_out, _root_err, root_calls, _root_rules) =
            run_cli_capture_env(&root, &args);
        assert_eq!(refused, ExitCode::from(4_u8), "root: {args:?}");
        assert_eq!(root_calls, ["refuse_privileged_identity"], "root: {args:?}");
    }
}

/// The `data_dir` is created after the privilege floor and before Landlock:
/// the floor's `drop_privileges` sees it missing, the Landlock step sees the
/// directory with mode 0o700 (§R10.1 steps 1 and 3).
#[test]
fn the_data_dir_is_created_after_the_floor() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let data_dir = dir.path().join("data");
    let text = fs::read_to_string(&config)?
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());
    fs::write(&config, text)?;
    let env = DataDirOrderEnv {
        inner: TestEnv::new(BARE_HOST),
        data_dir: data_dir.clone(),
        seen: Mutex::new(Vec::new()),
    };
    let code = cli_main(
        [
            "dinstar-smpp-gw",
            "import",
            "--config",
            &config.display().to_string(),
            "--input",
            &dir.path().join("none.age").display().to_string(),
            "--private-key-file",
            &dir.path().join("none.key").display().to_string(),
        ]
        .into_iter()
        .map(OsString::from),
        &env,
    );
    assert_eq!(
        code,
        ExitCode::from(3_u8),
        "the private key file is missing"
    );
    let seen = env.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let at = |name: &str| {
        seen.iter()
            .find(|(call, _)| call.as_str() == name)
            .map(|(_, exists)| *exists)
            .ok_or_else(|| format!("{name} is missing: {seen:?}"))
    };
    assert!(
        !at("drop_privileges")?,
        "the floor runs before the data_dir is created: {seen:?}"
    );
    assert!(
        at("apply_landlock")?,
        "Landlock runs after the data_dir is created: {seen:?}"
    );
    drop(seen);
    let mode = fs::metadata(&data_dir)?.permissions().mode() & 0o777_u32;
    assert_eq!(mode, 0o700_u32, "only the owner opens the data folder");
    Ok(())
}

/// Pins the name of the option: `import` knows only `--private-key-file`.
#[test]
fn import_refuses_the_old_option_name() {
    for (name, code) in [("--identity-file", 64_u8), ("--private-key-file", 2_u8)] {
        let args = [
            "import",
            "--config",
            "/nonexistent.toml",
            "--input",
            "a",
            name,
            "b",
        ];
        let (exit, _out, _err) = run_cli_capture(BARE_HOST, &args);
        assert_eq!(exit, ExitCode::from(code), "{name}");
    }
}

/// The healthcheck goes through the privilege floor like every other
/// command: a GID-0 healthcheck is refused with exit 4 before it drops
/// anything and before it connects to the port.
#[test]
fn healthcheck_gid_zero_exits_4() {
    let gid_zero = BARE_HOST.replace("Gid:\t1000\t1000\t1000\t1000", "Gid:\t0\t0\t0\t0");
    assert_ne!(gid_zero, BARE_HOST, "the fixture has GID 0");
    let (code, _out, err, calls, _rules) =
        run_cli_capture_env(&gid_zero, &["healthcheck", "--port", "9464"]);
    assert_eq!(code, ExitCode::from(4_u8), "GID 0 must exit 4");
    assert_eq!(
        String::from_utf8_lossy(&err),
        "refusing to run: running as gid 0 (gid/egid/sgid/fsgid contains 0)\n",
        "stderr"
    );
    assert_eq!(
        calls,
        ["refuse_privileged_identity", "check_gid"],
        "nothing runs after the refusal"
    );
}

/// The real hardening delegate, not only the fake of the other tests,
/// refuses a 0 in each GID field and in each UID field.
#[test]
fn the_real_delegate_refuses_a_zero_in_every_id_field() -> Result<(), Box<dyn Error>> {
    let harden = RealHarden::new();
    harden.refuse_privileged_identity(BARE_HOST)?;
    harden.check_gid(BARE_HOST)?;
    for ids in [
        "0\t1000\t1000\t1000",
        "1000\t0\t1000\t1000",
        "1000\t1000\t0\t1000",
        "1000\t1000\t1000\t0",
    ] {
        let gid = BARE_HOST.replace("Gid:\t1000\t1000\t1000\t1000", &format!("Gid:\t{ids}"));
        assert!(
            matches!(harden.check_gid(&gid), Err(HardenError::GidZero)),
            "gid {ids}"
        );
        let uid = BARE_HOST.replace("Uid:\t1000\t1000\t1000\t1000", &format!("Uid:\t{ids}"));
        assert!(
            matches!(
                harden.refuse_privileged_identity(&uid),
                Err(HardenError::Root)
            ),
            "uid {ids}"
        );
    }
    Ok(())
}

/// The `check-config` transcript is at most 24 lines, without the lists of
/// the SIMs, which are never cut.
#[test]
fn check_config_transcript_max_24_lines() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let (_code, out, _err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    let stdout = String::from_utf8_lossy(&out);
    let (status, _setup) = stdout
        .split_once("\nGATEWAY SETUP")
        .ok_or("the lists of the SIMs are missing")?;
    let line_count = status.lines().count();
    assert!(
        line_count <= 24_usize,
        "transcript must be <= 24 lines: {line_count}"
    );
    Ok(())
}

/// The lists of the SIMs: what belongs on the pages of the gateway and who
/// gets what. They are complete on the screen and in the report.
#[test]
fn check_config_prints_the_setup_of_the_gateway() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let text = fs::read_to_string(&config)?.replacen(
        "[telegram]\n",
        "[sim.work]\nport = 11\nrouting_prefix = \"0011\"\nallowlist_to = [\"+7\", \"+971\"]\n\
         telegram = { user = 222222222, chat = -1001234567890 }\n\
         [sim.listen]\nport = 2\nrouting_prefix = \"00002\"\nallowlist_to = [\"+\"]\n\
         can_send = false\ntelegram = { user = 333333333 }\n\n[telegram]\n",
        1_usize,
    );
    fs::write(&config, text)?;
    let report = dir.path().join("report.txt");
    let (code, out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{}", String::from_utf8_lossy(&err));
    let expected = "
GATEWAY SETUP: enter this on the pages of the gateway. The program cannot check it.
  Destination Address in Deliver_sm: Port
  SMS Routing, one rule for each SIM:
    Source  Destination Number  Destination Port  Digits to be Deleted  Prefix to Add
    SMPP    00000               port-0            5                     +
    SMPP    00002               port-2            5                     +
    SMPP    0011                port-11           4                     +

WHO GETS WHAT
    SIM       Port  Telegram user  Chat                  May send to
    personal  0     111111111      private chat          +7
    listen    2     333333333      private chat          nobody (can_send = false)
    work      11    222222222      group -1001234567890  +7, +971
";
    let screen = String::from_utf8(out)?;
    assert!(screen.ends_with(expected), "{screen}");
    let written = fs::read_to_string(&report)?;
    assert!(written.contains(expected), "{written}");
    Ok(())
}

/// An empty `allowlist_to` with `can_send = true` reads as `nobody
/// (allowlist_to = [])`, the text of the empty allowlist, and not as the
/// text of a disabled send.
#[test]
fn check_config_names_an_empty_allowlist() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let text = fs::read_to_string(&config)?.replace("allowlist_to = [\"+7\"]", "allowlist_to = []");
    fs::write(&config, text)?;
    let (code, out, err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{}", String::from_utf8_lossy(&err));
    let screen = String::from_utf8(out)?;
    assert!(
        screen.contains("nobody (allowlist_to = [])"),
        "the empty allowlist must be named: {screen}"
    );
    assert!(
        !screen.contains("nobody (can_send = false)"),
        "can_send = true must not read as disabled: {screen}"
    );
    Ok(())
}

/// `landlock = "off"` records no `apply_landlock` call; `"best-effort"`
/// records exactly one.
#[test]
fn landlock_off_records_no_apply() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let text = fs::read_to_string(&config)?;
    let off = text.replace("landlock = \"best-effort\"", "landlock = \"off\"");
    fs::write(&config, off)?;
    let (off_code, _off_out, _off_err, off_calls, _off_rules) = run_cli_capture_env(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(off_code, ExitCode::SUCCESS, "check-config must succeed");
    assert!(
        !off_calls.contains(&"apply_landlock".to_owned()),
        "off must record no apply_landlock: {off_calls:?}"
    );

    let on = text.replace("landlock = \"off\"", "landlock = \"best-effort\"");
    fs::write(&config, on)?;
    let (on_code, _on_out, _on_err, on_calls, _on_rules) = run_cli_capture_env(
        BARE_HOST,
        &["check-config", "--config", &config.display().to_string()],
    );
    assert_eq!(on_code, ExitCode::SUCCESS, "check-config must succeed");
    let apply_count = on_calls
        .iter()
        .filter(|call| call.as_str() == "apply_landlock")
        .count();
    assert_eq!(
        apply_count, 1_usize,
        "best-effort records exactly one: {on_calls:?}"
    );
    Ok(())
}

/// The recorded plan of `run` contains the bot token file.
///
/// `run` starts the real daemon, so it must fail early and never connect: a
/// taken health port (bound before the store is opened and before Telegram)
/// gives exit 1.
#[test]
fn run_plan_contains_bot_token_file() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let bot_token = secret_path(&dir, "telegram_bot_token");
    // A taken health port: the daemon fails before it opens the store or
    // contacts Telegram.
    let taken = TcpListener::bind("127.0.0.1:0")?;
    let taken_addr = taken.local_addr()?;
    let text = fs::read_to_string(&config)?;
    let rewritten = text
        .replace(
            "/var/lib/dinstar-smpp-gw",
            &dir.path().join("data").display().to_string(),
        )
        .replace(
            "listen = \"0.0.0.0:9464\"",
            &format!("listen = \"{taken_addr}\""),
        );
    fs::write(&config, rewritten)?;
    // The storage key file: a valid 32-byte key, so the store would open.
    fs::write(
        dir.path().join("storage_keys"),
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=",
    )?;
    let (code, _out, err, _calls, rules) = run_cli_capture_env(
        BARE_HOST,
        &["run", "--config", &config.display().to_string()],
    );
    assert_eq!(code, ExitCode::from(1_u8), "run must exit 1");
    let stderr = String::from_utf8_lossy(&err);
    assert!(
        stderr.contains("health listener"),
        "stderr must name the health listener: {stderr}"
    );
    let paths: Vec<&Path> = rules.iter().map(|rule| rule.path.as_path()).collect();
    assert!(
        paths.contains(&bot_token.as_path()),
        "plan must contain the bot token file: {paths:?}"
    );
    for resolver in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
        let resolver_rules: Vec<&dsgw_harden::LandlockRule> = rules
            .iter()
            .filter(|rule| rule.path == Path::new(resolver))
            .collect();
        assert_eq!(
            resolver_rules.len(),
            1_usize,
            "plan must contain {resolver} exactly once: {paths:?}"
        );
        assert!(
            !resolver_rules
                .first()
                .ok_or("resolver rule missing")?
                .read_write,
            "{resolver} must be read-only: {paths:?}"
        );
    }
    Ok(())
}

/// A missing bot token file exits 3 and its path is in the message.
#[test]
fn missing_bot_token_file_exit_3() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let bot_token = secret_path(&dir, "telegram_bot_token");
    let text = fs::read_to_string(&config)?;
    let rewritten = text
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &bot_token.display().to_string(),
        )
        .replace(
            "/var/lib/dinstar-smpp-gw",
            &dir.path().join("data").display().to_string(),
        );
    fs::write(&config, rewritten)?;
    fs::remove_file(&bot_token)?;
    let password = secret_path(&dir, "smpp_password");
    let (code, _out, err) = run_cli_capture(
        BARE_HOST,
        &["run", "--config", &config.display().to_string()],
    );
    let stderr = String::from_utf8_lossy(&err);
    assert_eq!(
        code,
        ExitCode::from(3_u8),
        "missing secret must exit 3: {stderr}"
    );
    assert!(
        stderr.contains("telegram_bot_token"),
        "stderr must name the bot token file: {stderr}"
    );
    assert!(
        !stderr.contains(
            password
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or("password file name")?
        ),
        "stderr must not name the password file: {stderr}"
    );
    assert_eq!(
        stderr.matches("is unreadable").count(),
        1_usize,
        "stderr must say \"is unreadable\" exactly once: {stderr}"
    );
    Ok(())
}

/// The healthcheck against a loopback thread that answers `HTTP/1.1 200 OK`
/// and keeps the connection open exits 0 well below 3 s.
#[test]
fn healthcheck_answers_200_and_keeps_connection_open() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let _thread = thread::spawn(move || {
        let Ok((mut stream, _addr)) = listener.accept() else {
            return;
        };
        let _ready = ready_tx.send(());
        let mut buffer = [0_u8; 256];
        let _read = stream.read(&mut buffer);
        let _write = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let _done = done_tx.send(());
        let _hold = stream.read(&mut buffer);
    });
    let start = Instant::now();
    let (code, _out, _err) =
        run_cli_capture(BARE_HOST, &["healthcheck", "--port", &port.to_string()]);
    let elapsed = start.elapsed();
    assert_eq!(code, ExitCode::SUCCESS, "healthcheck must exit 0");
    assert!(
        elapsed < Duration::from_secs(3_u64),
        "healthcheck must finish below 3 s: {elapsed:?}"
    );
    let _ready = ready_rx.recv_timeout(Duration::from_secs(10_u64));
    let _done = done_rx.recv_timeout(Duration::from_secs(10_u64));
    Ok(())
}

/// The healthcheck against a loopback thread that accepts and never answers
/// exits 1.
#[test]
fn healthcheck_accepts_and_never_answers() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let _thread = thread::spawn(move || {
        let Ok((_stream, _addr)) = listener.accept() else {
            return;
        };
        let _ready = ready_tx.send(());
        thread::park();
    });
    let (code, _out, _err) =
        run_cli_capture(BARE_HOST, &["healthcheck", "--port", &port.to_string()]);
    assert_eq!(code, ExitCode::from(1_u8), "healthcheck must exit 1");
    let _ready = ready_rx.recv_timeout(Duration::from_secs(10_u64));
    Ok(())
}

/// The healthcheck against a loopback thread that writes a 200 status line
/// in two TCP writes exits 0.
///
/// The first write is only `HTTP/1.1 2`, shorter than the `HTTP/1.1 200`
/// prefix, so a read loop that stops at the first chunk would answer 1
/// instead of 0.
#[test]
fn healthcheck_reads_status_line_across_two_writes() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let (gate_tx, gate_rx) = mpsc::channel::<()>();
    let _thread = thread::spawn(move || {
        let Ok((mut stream, _addr)) = listener.accept() else {
            return;
        };
        let _ready = ready_tx.send(());
        let _first = stream.write_all(b"HTTP/1.1 2");
        let _gate = gate_rx.recv_timeout(Duration::from_millis(5_000_u64));
        let _second = stream.write_all(b"00 OK\r\nContent-Length: 0\r\n\r\n");
        let _hold = stream.read(&mut [0_u8; 256]);
    });
    let _gate_thread = thread::spawn(move || {
        let _ready = ready_rx.recv_timeout(Duration::from_millis(10_000_u64));
        let _send = gate_tx.send(());
    });
    let (code, _out, err) =
        run_cli_capture(BARE_HOST, &["healthcheck", "--port", &port.to_string()]);
    assert_eq!(code, ExitCode::SUCCESS, "healthcheck must exit 0");
    assert!(
        err.is_empty(),
        "stderr must be empty on success: {}",
        String::from_utf8_lossy(&err)
    );
    Ok(())
}

/// A `[sim.*]` block with an empty label, which is a violation.
fn unnamed_sim(number: u32) -> String {
    let port = number.saturating_add(1_u32);
    format!(
        "\n[sim.extra{number}]\nport = {port}\nrouting_prefix = \"{port:05}\"\n\
         allowlist_to = []\nlabel = \"\"\ntelegram = {{ user = {port} }}\n"
    )
}

/// An invalid config with `--out`: every violation is in the report, which
/// only its owner can read, and the screen keeps its 24 lines.
#[test]
fn check_config_reports_an_invalid_config() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let mut text = fs::read_to_string(&config)?.replace("window = 1\n", "window = 99\n");
    for number in 0_u32..30_u32 {
        text.push_str(&unnamed_sim(number));
    }
    fs::write(&config, text)?;
    let report = dir.path().join("report.txt");
    let (code, out, _err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::from(2_u8), "an invalid config exits 2");
    let stdout = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.first(), Some(&"INVALID"), "first line: {stdout}");
    assert_eq!(lines.len(), 24_usize, "one screen: {stdout}");
    assert_eq!(
        lines.last(),
        Some(&format!("full report: {}", report.display()).as_str()),
        "the hint is the last line: {stdout}"
    );
    let written = fs::read_to_string(&report)?;
    for number in 0_u32..30_u32 {
        assert!(
            written.contains(&format!("sim extra{number} label is empty")),
            "the report must name extra{number}: {written}"
        );
    }
    let mode = fs::metadata(&report)?.permissions().mode() & 0o777_u32;
    assert_eq!(mode, 0o600_u32, "only the owner reads the report");
    Ok(())
}

/// An invalid config with an unwritable `--out` exits 1 like the valid path,
/// not 2: a lost report is an error on both paths.
#[test]
fn check_config_invalid_config_with_unwritable_report_exits_1() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let mut text = fs::read_to_string(&config)?.replace("window = 1\n", "window = 99\n");
    text.push_str(&unnamed_sim(0_u32));
    fs::write(&config, text)?;
    let report = dir.path().join("missing").join("report.txt");
    let (code, out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::from(1_u8), "a lost report exits 1");
    assert!(
        String::from_utf8_lossy(&err).contains("is not written"),
        "stderr must say so"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("full report"),
        "no hint to a file that does not exist"
    );
    Ok(())
}

/// `--out` never overwrites a file, not even the config itself.
#[test]
fn check_config_never_overwrites_a_file() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let before = fs::read_to_string(&config)?;
    let path = config.display().to_string();
    let (code, out, err) = run_cli_capture(
        BARE_HOST,
        &["check-config", "--config", &path, "--out", &path],
    );
    assert_eq!(code, ExitCode::from(1_u8), "no report exits 1");
    assert_eq!(fs::read_to_string(&config)?, before, "the config is intact");
    assert!(
        String::from_utf8_lossy(&err).contains("is not written: File exists"),
        "stderr names the reason"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("full report"),
        "no hint to a report"
    );
    Ok(())
}

/// A report that cannot be written is an error, not a silent success.
#[test]
fn check_config_names_an_unwritable_report() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let report = dir.path().join("missing").join("report.txt");
    let (code, out, err) = run_cli_capture(
        BARE_HOST,
        &[
            "check-config",
            "--config",
            &config.display().to_string(),
            "--out",
            &report.display().to_string(),
        ],
    );
    assert_eq!(code, ExitCode::from(1_u8), "a lost report exits 1");
    assert!(
        String::from_utf8_lossy(&err).contains("is not written"),
        "stderr must say so"
    );
    assert!(
        !String::from_utf8_lossy(&out).contains("full report"),
        "no hint to a file that does not exist"
    );
    Ok(())
}

/// A usage error exits 64 with its message on stderr; `--help` exits 0 with
/// the help on stdout (§R10.4).
#[test]
fn a_usage_error_exits_64() {
    let (code, out, err) = run_cli_capture(BARE_HOST, &["nonsense"]);
    assert_eq!(code, ExitCode::from(64_u8), "a usage error exits 64");
    assert!(out.is_empty(), "nothing on stdout");
    assert!(
        String::from_utf8_lossy(&err).contains("nonsense"),
        "stderr must name the argument"
    );
    let (help_code, help_out, help_err) = run_cli_capture(BARE_HOST, &["--help"]);
    assert_eq!(help_code, ExitCode::SUCCESS, "--help exits 0");
    assert!(
        String::from_utf8_lossy(&help_out).contains("check-config"),
        "stdout must show the help"
    );
    assert!(help_err.is_empty(), "nothing on stderr");
}

/// A `data_dir` that the program creates is open to its owner only (§R10.1).
#[test]
fn a_new_data_dir_has_mode_700() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let config = example_config(&dir);
    let data_dir = dir.path().join("data");
    let text = fs::read_to_string(&config)?
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());
    fs::write(&config, text)?;
    let (code, _out, _err) = run_cli_capture(
        BARE_HOST,
        &[
            "import",
            "--config",
            &config.display().to_string(),
            "--input",
            &dir.path().join("none.age").display().to_string(),
            "--private-key-file",
            &dir.path().join("none.key").display().to_string(),
        ],
    );
    assert_eq!(
        code,
        ExitCode::from(3_u8),
        "the private key file is missing"
    );
    // Control: `fs::create_dir_all` (the pre-change call) creates with
    // 0o777 & ~umask. If the umask masks those bits away (e.g. 0o077), the
    // assertion below could hold without the fix, so fail loudly here.
    let control = dir.path().join("control");
    fs::create_dir_all(&control)?;
    let control_mode = fs::metadata(&control)?.permissions().mode() & 0o777_u32;
    assert_ne!(
        control_mode, 0o700_u32,
        "umask {control_mode:o} masks the control directory; the mode check below would pass vacuously"
    );
    let mode = fs::metadata(&data_dir)?.permissions().mode() & 0o777_u32;
    assert_eq!(mode, 0o700_u32, "only the owner opens the data folder");
    Ok(())
}
