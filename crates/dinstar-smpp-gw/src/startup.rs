//! The startup ordering (plan §R10.1): `cli_main` implements steps 1-7 for
//! every subcommand.
//!
//! The exact order:
//! 1. the privilege floor, before anything else: read `/proc/self/status`,
//!    refuse any UID 0 and any GID 0, `harden::drop_privileges()` and
//!    `harden::verify()` (exit 4). No operator-named path is opened before;
//! 2. parse argv with clap (no file I/O);
//! 3. for subcommands that take `--config`: read the config file, the secret
//!    files, validate (exit 2 on invalid config); then, for `run`/`probe`/
//!    `import` only, create `instance.data_dir` (mode 0o700) if missing;
//! 4. `harden::apply_landlock(ruleset_for_subcommand)`;
//! 5. init logging (stdout and syslog sinks);
//! 6. build the tokio runtime;
//! 7. `block_on(run(...))`.
//!
//! Errors before step 5 are written to stderr via [`std::io::Write`], one
//! line, and the process returns an [`ExitCode`].

use std::{
    ffi::OsString,
    fs::{self, DirBuilder},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    path::{Path, PathBuf, absolute},
    process::ExitCode,
};

use clap::Error as ClapError;
use dsgw_core::ValidConfig;
use dsgw_harden::{
    LandlockMode as HardenLandlockMode, LandlockPlan, Subcommand as HardenSubcommand,
};

use crate::{
    check_config::{print_invalid, run_check_config},
    cli::{Command, HistoryArgs, ProbeKind, parse_args},
    config_load::{EXIT_INVALID_CONFIG, LoadError, LoadedConfig, load_config},
    env::{Env, HardenError, HardenLandlock},
    export::run_export,
    healthcheck::run_healthcheck,
    history::{run_backup_history, run_history},
    import::run_import,
    probe::run_probe_dispatch,
    start::{StartFacts, start_run},
    version::run_version,
};

/// The exit code for a privilege floor violation (§R10.4).
const EXIT_PRIVILEGE: u8 = 4_u8;

/// The exit code for a CLI usage error (§R10.4).
const EXIT_USAGE: u8 = 64_u8;

/// The files that name lookup reads (§R10.2).
const RESOLVER_FILES: [&str; 3] = ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"];

/// The main entry point: parses `args`, runs the §R10.1 startup order for the
/// selected subcommand, and returns the process exit code.
///
/// # Panics
///
/// Never; every failure path returns an [`ExitCode`].
#[inline]
pub fn cli_main<A>(args: A, env: &dyn Env) -> ExitCode
where
    A: Iterator<Item = OsString>,
{
    // Step 1: the privilege floor. Nothing may run before it.
    if let Err(error) = privilege_floor(env) {
        let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
        env.flush();
        return ExitCode::from(EXIT_PRIVILEGE);
    }

    // Step 2: parse argv with clap (no file I/O).
    let cli = match parse_args(args) {
        Ok(cli) => cli,
        Err(error) => return report_usage(&error, env),
    };

    let code = match cli.selected() {
        Command::Version => {
            run_version(env);
            ExitCode::SUCCESS
        }
        Command::Healthcheck { port } => {
            // healthcheck skips step 3 (§R10.1).
            run_healthcheck_subcommand(*port, env)
        }
        Command::Run { config } => {
            run_subcommand(config, ExtraPaths::default(), env, HardenSubcommand::Run)
        }
        Command::CheckConfig { config, out } => {
            run_check_config_subcommand(config, out.as_deref(), env)
        }
        Command::Probe { kind } => match kind {
            ProbeKind::Smpp {
                config,
                probe_config,
                out,
                wait_inbound: _,
            } => run_subcommand(
                config,
                ExtraPaths {
                    probe_config: Some(probe_config),
                    probe_kind: Some(kind),
                    out: Some(out),
                    input: None,
                    private_key_file: None,
                    history: None,
                },
                env,
                HardenSubcommand::Probe,
            ),
            ProbeKind::TelegramTls {
                config,
                out,
                attempts: _,
            } => run_subcommand(
                config,
                ExtraPaths {
                    probe_config: None,
                    probe_kind: Some(kind),
                    out: Some(out),
                    input: None,
                    private_key_file: None,
                    history: None,
                },
                env,
                HardenSubcommand::Probe,
            ),
        },
        Command::Export { config, out } => run_subcommand(
            config,
            ExtraPaths {
                probe_config: None,
                probe_kind: None,
                out: Some(out),
                input: None,
                private_key_file: None,
                history: None,
            },
            env,
            HardenSubcommand::Export,
        ),
        Command::Import {
            config,
            input,
            private_key_file,
        } => run_subcommand(
            config,
            ExtraPaths {
                probe_config: None,
                probe_kind: None,
                out: None,
                input: Some(input),
                private_key_file: Some(private_key_file),
                history: None,
            },
            env,
            HardenSubcommand::Import,
        ),
        Command::History(wanted) => run_history_subcommand(wanted, env),
    };
    env.flush();
    code
}

/// Refuses UID 0 and GID 0, drops every privilege and verifies the result.
///
/// # Errors
///
/// The first unmet requirement. The program must not go on then.
fn privilege_floor(env: &dyn Env) -> Result<(), HardenError> {
    let status = env
        .read_status()
        .map_err(|source| HardenError::StatusUnreadable { source })?;
    let harden = env.harden();
    harden.refuse_privileged_identity(&status)?;
    harden.check_gid(&status)?;
    let dropped = harden.drop_privileges()?;
    harden.verify(dropped.bounding_cleared)
}

/// Prints a clap result that is no command: a usage error goes to stderr
/// with exit 64, `--help` and `--version` go to stdout with exit 0 (§R10.4).
fn report_usage(error: &ClapError, env: &dyn Env) -> ExitCode {
    let text = error.render().to_string();
    let code = if error.use_stderr() {
        let _w1 = env.stderr().write_all(text.as_bytes());
        ExitCode::from(EXIT_USAGE)
    } else {
        let _w2 = env.stdout().write_all(text.as_bytes());
        ExitCode::SUCCESS
    };
    env.flush();
    code
}

/// The optional operator-named paths of a subcommand (§R10.2).
#[derive(Clone, Copy, Default)]
struct ExtraPaths<'paths> {
    /// The `--probe-config` file of the SMPP probe.
    probe_config: Option<&'paths Path>,
    /// The selected probe kind.
    probe_kind: Option<&'paths ProbeKind>,
    /// The `--out` file of probe, export and check-config.
    out: Option<&'paths Path>,
    /// The `--input` file of import.
    input: Option<&'paths Path>,
    /// The `--private-key-file` of import.
    private_key_file: Option<&'paths Path>,
    /// The arguments of history.
    history: Option<&'paths HistoryArgs>,
}

/// Runs a config-taking subcommand through steps 3-7 (§R10.1).
fn run_subcommand(
    config_path: &Path,
    extra: ExtraPaths<'_>,
    env: &dyn Env,
    harden_subcommand: HardenSubcommand,
) -> ExitCode {
    // Step 3: read the config file and the secret files, validate.
    let loaded = match load_config(config_path, env.variables()) {
        Ok(loaded) => loaded,
        Err(LoadError::Violations {
            violations,
            path: _,
            count: _,
        }) => {
            let _w1 = env.stderr().write_all(
                format!("invalid config: {} violation(s)\n", violations.len()).as_bytes(),
            );
            for violation in &violations {
                let _w2 = env
                    .stderr()
                    .write_all(format!("  {violation}\n").as_bytes());
            }
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
        Err(other) => {
            let _write = env.stderr().write_all(format!("{other}\n").as_bytes());
            return ExitCode::from(other.exit_code());
        }
    };

    // Step 3 (continued): create instance.data_dir for run/probe/import.
    let needs_data_dir = matches!(
        harden_subcommand,
        HardenSubcommand::Run | HardenSubcommand::Probe | HardenSubcommand::Import
    );
    if needs_data_dir {
        let data_dir = &loaded.valid().instance.data_dir;
        if !data_dir.exists()
            && let Err(source) = create_data_dir(data_dir)
        {
            let _write = env.stderr().write_all(
                format!("cannot create data_dir {}: {source}\n", data_dir.display()).as_bytes(),
            );
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
    }

    // Export and history read an existing data_dir and never create it.
    if matches!(
        harden_subcommand,
        HardenSubcommand::Export | HardenSubcommand::History
    ) {
        let data_dir = &loaded.valid().instance.data_dir;
        if !data_dir.exists() {
            let _write = env
                .stderr()
                .write_all(format!("data_dir {} does not exist\n", data_dir.display()).as_bytes());
            return ExitCode::from(EXIT_INVALID_CONFIG);
        }
    }

    // The hostname is read before Landlock, so the read is not restricted.
    let hostname = read_hostname();

    // Step 4: apply Landlock.
    let plan = build_landlock_plan(
        harden_subcommand,
        config_path,
        &loaded,
        extra.probe_config,
        extra.out,
        extra.input,
        extra.private_key_file,
    );
    let landlock = match enforce_landlock(env, loaded.valid().instance.landlock, &plan) {
        Ok(outcome) => outcome,
        Err(error) => {
            let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
            return ExitCode::from(EXIT_PRIVILEGE);
        }
    };

    run_body(
        config_path,
        loaded,
        extra,
        landlock,
        hostname,
        env,
        harden_subcommand,
    )
}

/// Creates `path` and its missing parents with mode 0o700 (§R10.1 step 3).
///
/// # Errors
///
/// The underlying failure.
fn create_data_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700_u32)
        .create(path)
}

/// Steps 5-7 of the startup order (§R10.1): logging, the tokio runtime and
/// the subcommand body.
fn run_body(
    config_path: &Path,
    loaded: LoadedConfig,
    extra: ExtraPaths<'_>,
    landlock: Option<HardenLandlock>,
    hostname: Option<String>,
    env: &dyn Env,
    harden_subcommand: HardenSubcommand,
) -> ExitCode {
    match harden_subcommand {
        HardenSubcommand::Run => start_run(
            config_path,
            loaded,
            &StartFacts::new(landlock, hostname),
            env,
        ),
        HardenSubcommand::Probe => extra.probe_kind.map_or(ExitCode::SUCCESS, |kind| {
            run_probe_dispatch(kind, &loaded, env)
        }),
        HardenSubcommand::Export => {
            let Some(out) = extra.out else {
                return ExitCode::from(1_u8);
            };
            run_export(&loaded, out, env)
        }
        HardenSubcommand::Import => {
            let Some(input) = extra.input else {
                return ExitCode::from(1_u8);
            };
            let Some(private_key_file) = extra.private_key_file else {
                return ExitCode::from(1_u8);
            };
            run_import(&loaded, input, private_key_file, env)
        }
        HardenSubcommand::History => extra.history.map_or_else(
            || ExitCode::from(1_u8),
            |args| run_history(&loaded, args, env),
        ),
        HardenSubcommand::CheckConfig | HardenSubcommand::Healthcheck | _ => ExitCode::SUCCESS,
    }
}

/// Reads `/etc/hostname`, trimmed; `None` on an error or when empty. This runs
/// before Landlock, so the read is not restricted.
fn read_hostname() -> Option<String> {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// Runs the `check-config` subcommand through steps 3-4 (§R10.1).
fn run_check_config_subcommand(
    config_path: &Path,
    out_path: Option<&Path>,
    env: &dyn Env,
) -> ExitCode {
    // Step 3: read the config file and the secret files, validate.
    let loaded = match load_config(config_path, env.variables()) {
        Ok(loaded) => loaded,
        Err(LoadError::Violations {
            violations,
            path: _,
            count: _,
        }) => {
            return print_invalid(&violations, out_path, env);
        }
        Err(other) => {
            let _write = env.stderr().write_all(format!("{other}\n").as_bytes());
            return ExitCode::from(other.exit_code());
        }
    };

    // Step 4: apply Landlock.
    let mut files = config_files(loaded.valid());
    files.push(config_path.to_path_buf());
    let plan = LandlockPlan::for_check_config(files, out_path.map(PathBuf::from));
    if let Err(error) = enforce_landlock(env, loaded.valid().instance.landlock, &plan) {
        let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
        return ExitCode::from(EXIT_PRIVILEGE);
    }

    // Steps 5-7: the check-config output.
    run_check_config(&loaded, out_path, env)
}

/// Runs the `history` subcommand. A backup needs no config, so its Landlock
/// plan has only the two given files.
fn run_history_subcommand(args: &HistoryArgs, env: &dyn Env) -> ExitCode {
    let (Some(input), Some(private_key_file)) = (&args.input, &args.private_key_file) else {
        return run_subcommand(
            &args.config,
            ExtraPaths {
                history: Some(args),
                ..ExtraPaths::default()
            },
            env,
            HardenSubcommand::History,
        );
    };
    let plan = LandlockPlan::build(
        HardenSubcommand::History,
        [input.clone(), private_key_file.clone()],
        None,
        None,
        None,
        None,
        None,
    );
    if let Err(error) = env
        .harden()
        .apply_landlock(&plan, HardenLandlockMode::BestEffort)
    {
        let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
        return ExitCode::from(EXIT_PRIVILEGE);
    }
    run_backup_history(input, private_key_file, args, env)
}

/// Runs the `healthcheck` subcommand through step 4 (§R10.1).
fn run_healthcheck_subcommand(port: u16, env: &dyn Env) -> ExitCode {
    // Step 4: apply Landlock (empty ruleset for healthcheck).
    let plan = LandlockPlan::healthcheck();
    if let Err(error) = env
        .harden()
        .apply_landlock(&plan, HardenLandlockMode::BestEffort)
    {
        let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
        return ExitCode::from(EXIT_PRIVILEGE);
    }

    // Steps 5-7: the healthcheck.
    run_healthcheck(port, env)
}

/// Builds the Landlock plan for `harden_subcommand` (§R10.2).
fn build_landlock_plan(
    harden_subcommand: HardenSubcommand,
    config_path: &Path,
    loaded: &LoadedConfig,
    probe_config: Option<&Path>,
    out: Option<&Path>,
    input: Option<&Path>,
    private_key_file: Option<&Path>,
) -> LandlockPlan {
    let mut read_only: Vec<PathBuf> = vec![config_path.to_path_buf()];
    if harden_subcommand == HardenSubcommand::Run {
        read_only.extend(config_folder(config_path));
    }
    read_only.extend(config_files(loaded.valid()));
    read_only.extend(RESOLVER_FILES.iter().map(PathBuf::from));
    if let Some(probe) = probe_config {
        read_only.push(probe.to_path_buf());
    }

    LandlockPlan::build(
        harden_subcommand,
        read_only,
        Some(loaded.valid().instance.data_dir.clone()),
        probe_config.map(PathBuf::from),
        out.map(PathBuf::from),
        input.map(PathBuf::from),
        private_key_file.map(PathBuf::from),
    )
}

/// The folder of the config file, or `None` when it has none.
///
/// A reload then also reads a file that replaced the one of the start. `None`
/// for `/`, also behind a link: that rule would open the whole disk. The root
/// is known by its device and inode, because `canonicalize` needs `readlink`,
/// which `deploy/seccomp.json` refuses. `..` and links stay in the path: the
/// kernel resolves them for the rule exactly as it does for the file.
fn config_folder(config_path: &Path) -> Option<PathBuf> {
    let file = absolute(config_path).ok()?;
    let folder = file.parent()?;
    let found = fs::metadata(folder).ok()?;
    let root = fs::metadata("/").ok()?;
    ((found.dev(), found.ino()) != (root.dev(), root.ino())).then(|| folder.to_path_buf())
}

/// Every file the config names that the process must read (§R10.2): the
/// secret files, the syslog TLS files and the roots file.
fn config_files(valid: &ValidConfig) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = vec![
        valid.gateway.password_file.clone(),
        valid.telegram.bot_token_file.clone(),
        valid.crypto.storage_keys_file.clone(),
    ];
    if let Some(proxy) = valid.telegram.proxy_url_file.as_ref() {
        files.push(proxy.clone());
    }
    if let Some(tls) = valid
        .logging
        .syslog
        .as_ref()
        .and_then(|syslog| syslog.tls.as_ref())
    {
        if let Some(ca_file) = tls.ca_file.as_ref() {
            files.push(ca_file.clone());
        }
        if let Some(client_cert_file) = tls.client_cert_file.as_ref() {
            files.push(client_cert_file.clone());
        }
        if let Some(client_key_file) = tls.client_key_file.as_ref() {
            files.push(client_key_file.clone());
        }
    }
    files
}

/// Applies the Landlock ruleset for `plan` in the configured `config_mode`
/// (§R10.1 step 7). `Off` means off: `apply_landlock` is not called.
///
/// # Errors
///
/// [`HardenError::Landlock`] when the ruleset or a path rule fails.
fn enforce_landlock(
    env: &dyn Env,
    config_mode: dsgw_core::LandlockMode,
    plan: &LandlockPlan,
) -> Result<Option<HardenLandlock>, HardenError> {
    let landlock_mode = match config_mode {
        dsgw_core::LandlockMode::Off => return Ok(None),
        dsgw_core::LandlockMode::Required => HardenLandlockMode::Required,
        dsgw_core::LandlockMode::BestEffort | _ => HardenLandlockMode::BestEffort,
    };
    env.harden().apply_landlock(plan, landlock_mode).map(Some)
}

#[cfg(test)]
mod tests {
    use core::error::Error;
    use std::{fs, io, os::unix::fs::symlink, path::Path};

    use dsgw_harden::Subcommand as HardenSubcommand;
    use tempfile::TempDir;

    use super::{build_landlock_plan, config_folder, read_hostname};
    use crate::config_load::{LoadedConfig, load_config};

    /// The loaded config of the plan tests: the example config with the
    /// secret files of `folder` substituted and `data_dir` set to `folder`.
    ///
    /// # Errors
    ///
    /// When the example config cannot be read, a secret file cannot be
    /// written or the config cannot be loaded.
    fn loaded_config(folder: &Path) -> Result<LoadedConfig, Box<dyn Error>> {
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(example)?;
        let secrets = folder.join("secrets");
        fs::create_dir_all(&secrets)?;
        for (name, content) in [
            ("smpp_password", "pw\n"),
            ("bot_token", "token\n"),
            ("storage_keys", "keys\n"),
        ] {
            let path = secrets.join(name);
            fs::write(&path, content)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
            }
        }
        let document = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secrets.join("smpp_password").display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secrets.join("bot_token").display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secrets.join("storage_keys").display().to_string(),
            )
            .replace("/var/lib/dinstar-smpp-gw", &folder.display().to_string());
        let config_path = folder.join("config.toml");
        fs::write(&config_path, &document)?;
        Ok(load_config(&config_path, None)?)
    }

    /// Pins the folder that a reload may read: the one of the config file,
    /// also for a relative path, and never `/` or a folder that is missing.
    ///
    /// # Panics
    ///
    /// When another folder is returned.
    #[test]
    fn the_config_folder_is_never_the_root() {
        assert_eq!(
            config_folder(Path::new("/etc/hostname")).as_deref(),
            Some(Path::new("/etc")),
            "the folder of the file"
        );
        assert_eq!(config_folder(Path::new("/config.toml")), None, "the root");
        assert_eq!(
            config_folder(Path::new("/etc/../config.toml")),
            None,
            "the root by a detour"
        );
        assert_eq!(
            config_folder(Path::new("/missing/config.toml")),
            None,
            "a missing folder"
        );
        assert_eq!(
            config_folder(Path::new("Cargo.toml")),
            fs::canonicalize(".").ok(),
            "a relative path"
        );
    }

    /// Pins that a link to `/` does not open the whole disk either.
    ///
    /// # Errors
    ///
    /// When the link cannot be made, or its target becomes a rule.
    #[test]
    fn the_root_behind_a_link_is_no_config_folder() -> Result<(), Box<dyn Error>> {
        let temp = TempDir::new()?;
        let link = temp.path().join("link");
        symlink("/", &link)?;
        if config_folder(&link.join("config.toml")).is_some() {
            return Err(Box::new(io::Error::other("the root must not get a rule")));
        }
        Ok(())
    }

    /// Pins that `..` behind a link means the folder next to the target of the
    /// link, as for the kernel, and not the one next to the link.
    ///
    /// # Errors
    ///
    /// When the folders cannot be made, or another folder is returned.
    #[test]
    fn dots_behind_a_link_follow_the_link() -> io::Result<()> {
        let temp = TempDir::new()?;
        let real = temp.path().join("real");
        fs::create_dir_all(real.join("inner"))?;
        let link = temp.path().join("link");
        symlink(real.join("inner"), &link)?;
        let found = config_folder(&link.join("..").join("config.toml"));
        let resolved = found.map(fs::canonicalize).transpose()?;
        if resolved != Some(fs::canonicalize(&real)?) {
            return Err(io::Error::other(format!(
                "expected the folder of the target, got {resolved:?}"
            )));
        }
        Ok(())
    }

    /// Pins that `build_landlock_plan` gives `run` a read-only rule on the
    /// folder of the config file and gives every other subcommand none.
    ///
    /// The folder rule is what lets a reload read a file that replaced the
    /// one of the start; the other subcommands never reload.
    ///
    /// # Errors
    ///
    /// When the temp dir cannot be created, a secret file cannot be written,
    /// the config cannot be loaded, or a plan holds another set of
    /// read-only paths.
    #[test]
    fn the_plan_gives_run_the_config_folder_and_others_none() -> Result<(), Box<dyn Error>> {
        let temp = TempDir::new()?;
        let folder = fs::canonicalize(temp.path())?;
        let config_path = folder.join("config.toml");
        let loaded = loaded_config(&folder)?;
        let run = build_landlock_plan(
            HardenSubcommand::Run,
            &config_path,
            &loaded,
            None,
            None,
            None,
            None,
        );
        if !run.read_only.contains(&folder) {
            return Err(Box::new(io::Error::other(format!(
                "run reads the folder of the config file, got {:?}",
                run.read_only
            ))));
        }
        for subcommand in [
            HardenSubcommand::Probe,
            HardenSubcommand::Export,
            HardenSubcommand::Import,
            HardenSubcommand::History,
            HardenSubcommand::CheckConfig,
            HardenSubcommand::Healthcheck,
        ] {
            let plan =
                build_landlock_plan(subcommand, &config_path, &loaded, None, None, None, None);
            if plan.read_only.contains(&folder) {
                return Err(Box::new(io::Error::other(format!(
                    "{subcommand:?} keeps its rules and reads no folder, got {:?}",
                    plan.read_only
                ))));
            }
        }
        Ok(())
    }

    /// Pins that [`read_hostname`] returns the trimmed content of
    /// `/etc/hostname` and nothing else: `None` when the file is missing or
    /// trims to empty, otherwise exactly the trimmed text.
    ///
    /// # Panics
    ///
    /// When `/etc/hostname` disagrees with the trimmed read.
    #[test]
    fn read_hostname_returns_the_trimmed_hostname() {
        let expected = fs::read_to_string("/etc/hostname")
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        assert_eq!(read_hostname(), expected);
    }
}
