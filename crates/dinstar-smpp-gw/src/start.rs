//! The `run` subcommand start (plan §R10.1, todo 33): the command line really
//! starts the daemon.
//!
//! [`start_run`] is steps 8-10 of the startup order: it maps the `[logging]`
//! section onto the observability config (honouring `RUST_LOG`), installs the
//! logging registry, logs the startup warnings and the Landlock outcome,
//! builds the tokio runtime and runs [`run_daemon`] under real process
//! signals. The hostname is read before Landlock (in [`crate::startup`]) and
//! handed in through [`StartFacts`].

use alloc::sync::Arc;
use core::time::Duration;
use std::{
    env,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use dsgw_observe::{LogHandle, SyslogSender};
use dsgw_telegram::SystemClock;
use tokio::runtime::Builder;
use tracing::{error, info, warn};

use crate::{
    config_load::{EXIT_INVALID_CONFIG, LoadedConfig},
    env::{Env, HardenLandlock},
    reload::pii_mode,
    run::{RunDeps, RunError, run_daemon},
    signals::UnixSignals,
    syslog::observe_syslog,
    warnings::StartupWarning,
};

/// Everything the start needs from the hardening steps.
pub(crate) struct StartFacts {
    /// The Landlock outcome of step 7, `None` when Landlock is off.
    landlock: Option<HardenLandlock>,
    /// The hostname read from `/etc/hostname` before Landlock.
    hostname: Option<String>,
}

impl StartFacts {
    /// Builds the facts from the step-7 Landlock outcome and the hostname.
    #[must_use]
    #[inline]
    pub(crate) const fn new(landlock: Option<HardenLandlock>, hostname: Option<String>) -> Self {
        Self { landlock, hostname }
    }

    /// The Landlock outcome of step 7, `None` when Landlock is off.
    #[must_use]
    #[inline]
    pub(crate) const fn landlock(&self) -> Option<HardenLandlock> {
        self.landlock
    }

    /// The hostname read from `/etc/hostname` before Landlock.
    #[must_use]
    #[inline]
    pub(crate) fn hostname(&self) -> Option<String> {
        self.hostname.clone()
    }
}

/// Maps the core `[logging]` section onto the observability config: the
/// format, the filter (overridden by `RUST_LOG`), the PII mode and the syslog
/// sink (only when `enabled`).
fn observe_config(
    logging: &dsgw_core::LoggingConfig,
    hostname: Option<String>,
    rust_log: Option<String>,
) -> dsgw_observe::LoggingConfig {
    let mut observed = dsgw_observe::LoggingConfig::default();
    observed.format = match logging.format {
        dsgw_core::LogFormat::Json => dsgw_observe::LogFormat::Json,
        dsgw_core::LogFormat::Text | _ => dsgw_observe::LogFormat::Text,
    };
    observed.filter = rust_log.unwrap_or_else(|| logging.filter.clone());
    observed.pii = pii_mode(logging.pii);
    observed.syslog = logging
        .syslog
        .as_ref()
        .filter(|section| section.enabled)
        .map(|section| observe_syslog(section, hostname));
    observed
}

/// Logs the startup warnings, the Landlock outcome and a filter that hides the
/// audit events (§R11.6).
///
/// Rules that the kernel does not enforce are a
/// warning; Landlock that is switched off is the owner's choice.
fn log_start(facts: &StartFacts, warnings: &[StartupWarning], filter: &str) {
    for warning in warnings {
        warn!(warning = %warning, "startup warning");
    }
    if let Some(landlock) = facts.landlock() {
        if landlock.enforced {
            info!(abi = landlock.abi, enforced = true, "landlock");
        } else {
            warn!(
                abi = landlock.abi,
                enforced = false,
                "the kernel does not enforce all file rules (landlock)"
            );
        }
    } else {
        info!(mode = "off", "landlock");
    }
    if dsgw_observe::hides_target(filter, "dsgw_core::audit") {
        warn!("logging.filter hides the audit events (dsgw_core::audit at info)");
    }
}

/// Runs the daemon under real process signals: the signal receivers are
/// registered here, because they need the runtime.
///
/// # Errors
///
/// [`StartError::Signals`] when a signal receiver cannot be registered and
/// [`StartError::Run`] when the daemon stops with an error.
// NOT cancel-safe: it runs to its end; a stop goes through the cancel token.
async fn run_signalled(
    config_path: PathBuf,
    loaded: LoadedConfig,
    log: LogHandle,
    syslog: SyslogSender,
) -> Result<(), StartError> {
    let signals = UnixSignals::new().map_err(StartError::Signals)?;
    let mut deps = RunDeps::new(Arc::new(SystemClock::new()), Box::new(signals));
    deps.config_path = Some(config_path);
    deps.log = Some(log);
    deps.syslog = Some(syslog);
    let (valid, secrets, _warnings) = loaded.into_parts();
    run_daemon(valid, secrets, deps)
        .await
        .map_err(StartError::Run)
}

/// Why the start failed (§R10.4).
#[derive(Debug, thiserror::Error)]
enum StartError {
    /// The signal handlers could not be registered.
    #[error("signal handlers: {0}")]
    Signals(#[source] io::Error),
    /// The daemon stopped.
    #[error(transparent)]
    Run(#[from] RunError),
}

impl StartError {
    /// The process exit code of this error (§R10.4).
    #[must_use]
    const fn exit_code(&self) -> u8 {
        match self {
            Self::Signals(_) => 1_u8,
            Self::Run(error) => error.exit_code(),
        }
    }
}

/// Runs the `run` subcommand through steps 8-10 (§R10.1): logging, the
/// startup log, the tokio runtime and the daemon.
pub(crate) fn start_run(
    config_path: &Path,
    loaded: LoadedConfig,
    facts: &StartFacts,
    env: &dyn Env,
) -> ExitCode {
    // Step 8: init logging. The clone goes to the logging, the original into
    // the daemon (only the original holds the receiver).
    let rust_log = env::var("RUST_LOG").ok().filter(|value| !value.is_empty());
    let observed = observe_config(&loaded.valid().logging, facts.hostname(), rust_log);
    let sender = SyslogSender::new();
    let logging_sender = observed.syslog.is_some().then(|| sender.clone());
    let log = match dsgw_observe::init_logging(&observed, logging_sender) {
        Ok(handle) => handle,
        Err(error) => {
            let _write = env
                .stderr()
                .write_all(format!("logging: {error}\n").as_bytes());
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
    };

    // The startup log, before the loaded config is taken apart.
    log_start(facts, loaded.warnings(), &observed.filter);

    // Step 9: build the tokio runtime.
    let configured_threads = loaded.valid().instance.worker_threads;
    let worker_threads = configured_threads.max(1_u32);
    let Ok(worker_count) = usize::try_from(worker_threads) else {
        let _write = env.stderr().write_all(b"runtime: worker thread count\n");
        return ExitCode::from(1_u8);
    };
    let runtime = match Builder::new_multi_thread()
        .worker_threads(worker_count)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _write = env
                .stderr()
                .write_all(format!("runtime: {error}\n").as_bytes());
            return ExitCode::from(1_u8);
        }
    };

    // Step 10: run the daemon under the signals.
    let result = runtime.block_on(run_signalled(
        config_path.to_path_buf(),
        loaded,
        log,
        sender,
    ));
    runtime.shutdown_timeout(Duration::from_secs(1_u64));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(error = %error, "the daemon stopped");
            let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
            ExitCode::from(error.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

    use alloc::sync::Arc;
    use core::error::Error;
    use std::{
        fs::{self, File},
        io,
        path::PathBuf,
    };

    use dsgw_core::{LogFormat, PiiMode, ValidConfig};
    use dsgw_observe::{LogFormat as ObserveLogFormat, PiiMode as ObservePiiMode};
    use dsgw_store::StoreError;
    use tempfile::TempDir;
    use tracing::{Dispatch, dispatcher::with_default};

    use super::{StartError, StartFacts, log_start, observe_config};
    use crate::{config_load::load_valid, env::HardenLandlock, run::RunError};

    /// The log lines of [`log_start`] for a Landlock outcome.
    fn start_log(landlock: Option<HardenLandlock>) -> io::Result<String> {
        let dir = TempDir::new()?;
        let path = dir.path().join("log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Arc::new(File::create(&path)?))
            .finish();
        with_default(&Dispatch::new(subscriber), || {
            log_start(&StartFacts::new(landlock, None), &[], "info");
        });
        fs::read_to_string(&path)
    }

    /// Pins that file rules the kernel does not enforce are a warning, and
    /// that enforced or switched-off ones are not.
    #[test]
    fn incomplete_landlock_is_a_warning() -> io::Result<()> {
        let outcome = |enforced| {
            Some(HardenLandlock {
                abi: 1_u32,
                enforced,
            })
        };
        let incomplete = start_log(outcome(false))?;
        assert!(
            incomplete.contains("WARN") && incomplete.contains("does not enforce all file rules"),
            "a warning: {incomplete}"
        );
        for landlock in [outcome(true), None] {
            let quiet = start_log(landlock)?;
            assert!(quiet.contains("INFO"), "one line: {quiet}");
            assert!(!quiet.contains("WARN"), "no warning: {quiet}");
        }
        Ok(())
    }

    /// Writes one secret file with mode 0o600 inside `dir`, returns its path.
    fn secret_path(dir: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, "secret\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
        }
        Ok(path)
    }

    /// The base `ValidConfig` for the start tests: the example config loaded
    /// and validated through the same path `reload` uses.
    fn base_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        let document = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(&dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(&dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(&dir, "storage_keys")?.display().to_string(),
            );
        let path = dir.path().join("config.toml");
        fs::write(&path, &document)?;
        Ok(load_valid(&path)?)
    }

    /// Pins that [`observe_config`] takes every field: the format, the filter,
    /// the PII mode and the syslog section when `enabled = true`.
    #[test]
    fn observe_config_takes_every_field() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        config.logging.format = LogFormat::Text;
        config.logging.filter = "info".to_owned();
        config.logging.pii = PiiMode::Hashed;
        let syslog = config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?;
        syslog.enabled = true;
        syslog.address = "127.0.0.1:601".to_owned();
        let observed = observe_config(&config.logging, Some("bridge-1".to_owned()), None);
        assert_eq!(observed.format, ObserveLogFormat::Text, "format");
        assert_eq!(observed.filter, "info", "filter");
        assert_eq!(observed.pii, ObservePiiMode::Hashed, "pii");
        let syslog_observed = observed
            .syslog
            .as_ref()
            .ok_or("an enabled syslog section must be mapped")?;
        assert_eq!(syslog_observed.address, "127.0.0.1:601", "syslog address");
        assert_eq!(
            syslog_observed.hostname.as_deref(),
            Some("bridge-1"),
            "syslog hostname"
        );
        Ok(())
    }

    /// Pins that [`observe_config`] maps no syslog sink when `enabled = false`.
    #[test]
    fn observe_config_without_syslog() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?
            .enabled = false;
        let observed = observe_config(&config.logging, None, None);
        assert!(
            observed.syslog.is_none(),
            "enabled = false is no syslog sink"
        );
        Ok(())
    }

    /// Pins that `RUST_LOG` overrides the configured filter.
    #[test]
    fn rust_log_overrides_the_filter() -> Result<(), Box<dyn Error>> {
        let config = base_config()?;
        let observed = observe_config(&config.logging, None, Some("debug".to_owned()));
        assert_eq!(observed.filter, "debug", "RUST_LOG wins over the config");
        Ok(())
    }

    /// Pins the exit codes of [`StartError`]: a locked store is 5, a key
    /// mismatch is 3 and a signal failure is 1.
    #[test]
    fn exit_codes() {
        let locked = StartError::Run(RunError::Store(StoreError::Locked {
            path: "lock".to_owned(),
        }));
        assert_eq!(locked.exit_code(), 5_u8, "a locked store exits 5");
        let mismatch = StartError::Run(RunError::Store(StoreError::KeyMismatch));
        assert_eq!(mismatch.exit_code(), 3_u8, "a key mismatch exits 3");
        let signals = StartError::Signals(io::Error::other("signal"));
        assert_eq!(signals.exit_code(), 1_u8, "a signal failure exits 1");
    }
}
