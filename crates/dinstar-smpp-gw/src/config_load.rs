//! Config loading (plan §R12): TOML + `DSGW__` env overlay, file secrets,
//! and the secret-file checks.
//!
//! The `config` crate merges the TOML source with the env overlay; the
//! overlay is applied before deserialization so `DSGW__` keys override the
//! file. The secret files are read after validation so a missing secret
//! never masks a config violation. The warnings are collected after the
//! secret files are read so the world-readable check sees the final mode.
//!
//! Returns `(ValidConfig, Secrets, Vec<StartupWarning>)`.
//!
//! The `config` crate merges the TOML source with the env overlay; the
//! overlay is applied before deserialization so `DSGW__` keys override the
//! file. The secret files are read after validation so a missing secret
//! never masks a config violation. The warnings are collected after the
//! secret files are read so the world-readable check sees the final mode.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use config::{Config as ConfigCrate, ConfigError, Environment, File, FileFormat};
use dsgw_core::{Config, TelegramConfig, ValidConfig, validate};
use toml::de::Error as TomlError;

use crate::{
    secrets::{SecretReadError, Secrets},
    warnings::StartupWarning,
};

/// The exit code for an invalid config (§R10.4).
pub(crate) const EXIT_INVALID_CONFIG: u8 = 2_u8;

/// The exit code for a key/secret problem (§R10.4).
pub(crate) const EXIT_SECRET: u8 = 3_u8;

/// Loads the config from `path` with the `DSGW__` env overlay, reads the
/// secret files and validates (§R12).
///
/// # Errors
///
/// [`LoadError`] when the config file cannot be read, the env overlay
/// cannot be applied, a secret file cannot be read, or validation fails.
pub(crate) fn load_config(path: &Path) -> Result<LoadedConfig, LoadError> {
    let valid = load_valid(path)?;

    let secrets = Secrets::load(
        &valid.gateway.password_file,
        &valid.telegram.bot_token_file,
        &valid.crypto.storage_keys_file,
        valid.telegram.proxy_url_file.as_deref(),
    )
    .map_err(|source| LoadError::SecretRead { source })?;

    let warnings = collect_warnings(&valid);
    let telegram = valid.telegram.clone();

    Ok(LoadedConfig {
        valid,
        telegram,
        secrets,
        warnings,
    })
}

/// The line and the column, both from 1, where `text` is not valid TOML.
///
/// Only the position is reported: the text of the line may hold a number or a
/// secret that was typed into the wrong place, and the error goes to the log.
pub(crate) fn broken_at(text: &str, error: &TomlError) -> (usize, usize) {
    let start = error.span().map_or(0_usize, |span| span.start);
    let before = text.get(..start).unwrap_or(text);
    let line = before.matches('\n').count().saturating_add(1_usize);
    let last = before.rsplit('\n').next().unwrap_or(before);
    (line, last.chars().count().saturating_add(1_usize))
}

/// Says what is wrong with a config value without the value itself: the key
/// and what was expected are safe to log, the value is not.
fn safe_problem(error: &ConfigError) -> String {
    if let ConfigError::At {
        error: inner,
        origin: _,
        key,
    } = error
    {
        let problem = safe_problem(inner);
        return key.as_ref().map_or_else(
            || problem.clone(),
            |name| format!("{problem} for key `{name}`"),
        );
    }
    if let ConfigError::Type {
        origin: _,
        unexpected: _,
        expected,
        key,
    } = error
    {
        let name = key.as_deref().unwrap_or("unknown");
        return format!("wrong type, expected {expected} for key `{name}`");
    }
    if let ConfigError::NotFound(name) = error {
        return format!("missing field `{name}`");
    }
    if let ConfigError::Message(text) = error {
        if text.starts_with("unknown field `")
            || text.starts_with("missing field `")
            || text.starts_with("duplicate field `")
        {
            return text.clone();
        }
        if let Some((_value, expected)) = text.rsplit_once(", expected ") {
            return format!("a value is not allowed, expected {expected}");
        }
    }
    if let ConfigError::Foreign(cause) = error {
        return cause.to_string();
    }
    "a value is not allowed".to_owned()
}

/// Loads, merges the `DSGW__` overlay and validates the config at `path`,
/// WITHOUT reading any secret (§R12, §R10.3).
///
/// This is the part of [`load_config`] that reads the file, applies the env
/// overlay and validates; the secret files are read only by [`load_config`].
///
/// # Errors
///
/// [`LoadError`] when the config file cannot be read, the env overlay
/// cannot be applied, or validation fails.
pub(crate) fn load_valid(path: &Path) -> Result<ValidConfig, LoadError> {
    let raw = fs::read_to_string(path).map_err(|source| LoadError::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;

    let _table: toml::Table = toml::from_str(&raw).map_err(|error| {
        let (line, column) = broken_at(&raw, &error);
        LoadError::ConfigSyntax {
            path: path.to_path_buf(),
            line,
            column,
        }
    })?;

    let toml_file = File::from_str(&raw, FileFormat::Toml);
    let env_overlay = Environment::with_prefix("DSGW").separator("__");

    let config_crate = ConfigCrate::builder()
        .add_source(toml_file)
        .add_source(env_overlay)
        .build()
        .map_err(|error| LoadError::ConfigBuild {
            path: path.to_path_buf(),
            problem: safe_problem(&error),
        })?;

    let mut config: Config =
        config_crate
            .try_deserialize()
            .map_err(|error| LoadError::ConfigDeserialize {
                path: path.to_path_buf(),
                problem: safe_problem(&error),
            })?;
    config.raw = raw;

    let valid = validate(&config).map_err(|violations| {
        // A world-writable secret is a key/secret problem (exit 3), not an
        // invalid config (exit 2): the first such violation wins.
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "ConfigViolation is #[non_exhaustive]; the wildcard covers future variants"
        )]
        let world_writable = violations.iter().find_map(|violation| match violation {
            dsgw_core::ConfigViolation::SecretFileWorldWritable { path: secret_path } => {
                Some(secret_path.clone())
            }
            _ => None,
        });
        if let Some(secret_path) = world_writable {
            return LoadError::SecretWorldWritable { path: secret_path };
        }
        // A missing secret file is a key/secret problem (exit 3) too.
        if let Some(missing_path) = missing_secret(&violations) {
            return LoadError::SecretRead {
                source: SecretReadError {
                    path: missing_path,
                    source: io::Error::new(io::ErrorKind::NotFound, "secret file is missing"),
                },
            };
        }
        let count = violations.len();
        LoadError::Violations {
            path: path.to_path_buf(),
            violations,
            count,
        }
    })?;

    Ok(valid)
}

/// The first secret file that validation found missing (§R12).
fn missing_secret(violations: &[dsgw_core::ConfigViolation]) -> Option<PathBuf> {
    for violation in violations {
        if let dsgw_core::ConfigViolation::SecretFileMissing { path } = violation {
            return Some(path.clone());
        }
    }
    None
}

/// The successfully loaded configuration (§R12).
pub(crate) struct LoadedConfig {
    /// The validated configuration.
    valid: ValidConfig,
    /// The telegram configuration (the probe reads `api_base_url`, `min_tls`
    /// and `pq_mode` from it; `ValidConfig` carries the section too).
    telegram: TelegramConfig,
    /// The secret material.
    secrets: Secrets,
    /// The startup warnings.
    warnings: Vec<StartupWarning>,
}

impl LoadedConfig {
    /// The validated configuration.
    #[must_use]
    #[inline]
    pub(crate) const fn valid(&self) -> &ValidConfig {
        &self.valid
    }

    /// The telegram configuration.
    #[must_use]
    #[inline]
    pub(crate) const fn telegram(&self) -> &TelegramConfig {
        &self.telegram
    }

    /// The secret material.
    #[must_use]
    #[inline]
    pub(crate) const fn secrets(&self) -> &Secrets {
        &self.secrets
    }

    /// The startup warnings.
    #[must_use]
    #[inline]
    pub(crate) fn warnings(&self) -> &[StartupWarning] {
        &self.warnings
    }

    /// Takes the parts apart: the validated configuration, the secret
    /// material and the startup warnings.
    #[inline]
    pub(crate) fn into_parts(self) -> (ValidConfig, Secrets, Vec<StartupWarning>) {
        (self.valid, self.secrets, self.warnings)
    }
}

/// Collects the non-fatal startup warnings (§R12).
fn collect_warnings(config: &ValidConfig) -> Vec<StartupWarning> {
    let mut warnings = Vec::new();
    let secret_files = [
        config.crypto.storage_keys_file.clone(),
        config.gateway.password_file.clone(),
        config.telegram.bot_token_file.clone(),
    ];
    for path in secret_files {
        if is_world_readable(&path) {
            warnings.push(StartupWarning::WorldReadableSecret {
                path: path.display().to_string(),
            });
        }
    }
    if let Some(proxy) = config.telegram.proxy_url_file.as_deref()
        && is_world_readable(proxy)
    {
        warnings.push(StartupWarning::WorldReadableSecret {
            path: proxy.display().to_string(),
        });
    }
    if !config
        .crypto
        .export_recipients
        .iter()
        .any(|recipient| recipient.starts_with("age1pq"))
    {
        warnings.push(StartupWarning::NoPqRecipient);
    }
    warnings
}

/// Whether `path` is world-readable (mode bit `0o004`).
fn is_world_readable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode();
        mode & 0o004_u32 != 0_u32
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

/// A config-loading failure (§R12).
#[derive(Debug, thiserror::Error)]
pub(crate) enum LoadError {
    /// The config file could not be read.
    #[error("config file {path} is unreadable: {source}")]
    ConfigRead {
        /// The config file path.
        path: PathBuf,
        /// The underlying read failure.
        #[source]
        source: io::Error,
    },

    /// The config file is not valid TOML.
    #[error("config {path} is not valid TOML at line {line}, column {column}")]
    ConfigSyntax {
        /// The config file path.
        path: PathBuf,
        /// The broken line, from 1.
        line: usize,
        /// The broken column, from 1.
        column: usize,
    },

    /// The config crate could not build the merged config.
    #[error("config {path} could not be merged: {problem}")]
    ConfigBuild {
        /// The config file path.
        path: PathBuf,
        /// What is wrong, without any value of the config.
        problem: String,
    },

    /// The merged config could not be deserialized into [`Config`].
    #[error("config {path} is invalid: {problem}")]
    ConfigDeserialize {
        /// The config file path.
        path: PathBuf,
        /// What is wrong, without any value of the config.
        problem: String,
    },

    /// Validation produced violations (§R12).
    #[error("config {path} is invalid: {count} violation(s)")]
    Violations {
        /// The config file path.
        path: PathBuf,
        /// The violations.
        violations: Vec<dsgw_core::ConfigViolation>,
        /// The violation count.
        count: usize,
    },

    /// A secret file could not be read.
    #[error("{source}")]
    SecretRead {
        /// The underlying read failure.
        #[source]
        source: SecretReadError,
    },

    /// A secret file is world-writable (§R12: exit 3, not 2).
    #[error("secret file {path} is world-writable")]
    SecretWorldWritable {
        /// The secret file path.
        path: PathBuf,
    },
}

impl LoadError {
    /// The exit code for this error (§R10.4).
    #[must_use]
    pub(crate) const fn exit_code(&self) -> u8 {
        match self {
            Self::SecretRead { source: _ } | Self::SecretWorldWritable { path: _ } => EXIT_SECRET,
            Self::Violations {
                path: _,
                violations: _,
                count: _,
            }
            | Self::ConfigRead { path: _, source: _ }
            | Self::ConfigSyntax {
                path: _,
                line: _,
                column: _,
            }
            | Self::ConfigBuild {
                path: _,
                problem: _,
            }
            | Self::ConfigDeserialize {
                path: _,
                problem: _,
            } => EXIT_INVALID_CONFIG,
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]
mod tests {
    use core::error::Error;
    use std::{
        fs, io,
        os::unix::fs::PermissionsExt as _,
        path::{Path, PathBuf},
    };

    use tempfile::TempDir;

    use super::{LoadedConfig, collect_warnings, is_world_readable, load_config, load_valid};
    use crate::{StartupWarning, secrets::Secrets};

    /// Pins that `is_world_readable` looks at mode bit `0o004` only: a
    /// world-readable file is true, a private file is false and a missing
    /// file is false.
    #[test]
    fn world_readable_reads_only_bit_004() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let readable = dir.path().join("readable");
        fs::write(&readable, b"x")?;
        fs::set_permissions(&readable, fs::Permissions::from_mode(0o644))?;
        assert!(is_world_readable(&readable));
        let private = dir.path().join("private");
        fs::write(&private, b"x")?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
        assert!(!is_world_readable(&private));
        let missing = dir.path().join("missing");
        assert!(!is_world_readable(&missing));
        Ok(())
    }

    /// Writes one secret file with `content` and `mode`, returns its path.
    fn secret_file(
        dir: &Path,
        name: &str,
        content: &str,
        mode: u32,
    ) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.join(name);
        fs::write(&path, content)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    }

    /// Writes the three secret files with mode 0o600 and returns their paths.
    fn secret_files(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn Error>> {
        let password = secret_file(dir, "smpp_password", "pw\n", 0o600_u32)?;
        let token = secret_file(dir, "bot_token", "token\n", 0o600_u32)?;
        let keys = secret_file(dir, "storage_keys", "keys\n", 0o600_u32)?;
        Ok((password, token, keys))
    }

    /// Renders the example config with the secret paths substituted,
    /// `export_recipients` replaced by `recipients` and `proxy_url_file`
    /// uncommented and pointed at `proxy`.
    fn config_document(
        dir: &Path,
        password: &Path,
        token: &Path,
        keys: &Path,
        proxy: &Path,
        recipients: &str,
    ) -> Result<String, Box<dyn Error>> {
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(example)?;
        let document = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &password.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &token.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &keys.display().to_string(),
            )
            .replace(
                "/var/lib/dinstar-smpp-gw",
                &dir.join("data").display().to_string(),
            )
            .replace(
                "# proxy_url_file = \"/run/secrets/dsgw_telegram_proxy\"",
                &format!("proxy_url_file = \"{}\"", proxy.display()),
            )
            .replace("age1pq...", recipients);
        Ok(document)
    }

    /// Pins that `collect_warnings` warns `NoPqRecipient` exactly when no
    /// recipient starts with `age1pq`, and warns for every world-readable
    /// secret file: all four `*_file` paths, in check order, and only once
    /// the files became world-readable.
    ///
    /// The `!` on the recipient check and the mode-bit test both flip a
    /// warning here.
    ///
    /// The check sees the final mode, not the mode at load time.
    ///
    /// The four files are written with mode 0o600 and the config is loaded
    /// while they are private.
    ///
    /// The warning order is the order `collect_warnings` checks the files:
    /// storage keys, password, bot token, proxy.
    ///
    /// The proxy file is only checked when the key is set: the example
    /// config comments it out, so the test document uncomments it.
    ///
    /// The world-writable check is separate: it is a violation, not a
    /// warning, so a 0o644 file never trips it.
    ///
    /// The `readable_document` is written and loaded through `load_valid`,
    /// so the paths in the config and the paths in the warnings are the
    /// same values the code sees.
    ///
    /// The first `assert_eq!` on the private files pins the empty-warning
    /// case: a broken `is_world_readable` that returns true for every file
    /// warns here too.
    ///
    /// The second `assert_eq!` on the non-pq recipient pins `NoPqRecipient`
    /// alone: a broken `!` on the recipient check adds it to the empty case.
    ///
    /// The third `assert_eq!` on the four readable files pins the exact
    /// warning list: dropping one file from `secret_files` or the proxy
    /// branch loses one entry, and a wrong order reorders them.
    #[test]
    fn collect_warnings_lists_the_exact_warnings() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let (password, token, keys) = secret_files(dir.path())?;
        let proxy = secret_file(
            dir.path(),
            "proxy_url",
            "socks5h://127.0.0.1:1080\n",
            0o600_u32,
        )?;
        let path = dir.path().join("config.toml");
        let document = config_document(dir.path(), &password, &token, &keys, &proxy, "age1pq...")?;
        fs::write(&path, &document)?;
        let mut valid = load_config(&path)?.valid().clone();
        assert!(
            collect_warnings(&valid).is_empty(),
            "a pq recipient and private secret files warn nothing"
        );

        valid.crypto.export_recipients = vec!["age1...".to_owned()];
        assert_eq!(
            collect_warnings(&valid),
            vec![StartupWarning::NoPqRecipient],
            "a non-pq recipient warns NoPqRecipient"
        );

        let readable_keys = secret_file(dir.path(), "readable_keys", "keys\n", 0o600_u32)?;
        let readable_password = secret_file(dir.path(), "readable_password", "pw\n", 0o600_u32)?;
        let readable_token = secret_file(dir.path(), "readable_token", "token\n", 0o600_u32)?;
        let readable_proxy = secret_file(
            dir.path(),
            "readable_proxy",
            "socks5h://127.0.0.1:1080\n",
            0o600_u32,
        )?;
        let readable_document = config_document(
            dir.path(),
            &readable_password,
            &readable_token,
            &readable_keys,
            &readable_proxy,
            "age1pq...",
        )?;
        fs::write(&path, &readable_document)?;
        let readable_valid = load_valid(&path)?;
        assert!(
            collect_warnings(&readable_valid).is_empty(),
            "the secret files are private while the config is loaded"
        );
        for file in [
            &readable_keys,
            &readable_password,
            &readable_token,
            &readable_proxy,
        ] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o644_u32))?;
        }
        assert_eq!(
            collect_warnings(&readable_valid),
            vec![
                StartupWarning::WorldReadableSecret {
                    path: readable_keys.display().to_string(),
                },
                StartupWarning::WorldReadableSecret {
                    path: readable_password.display().to_string(),
                },
                StartupWarning::WorldReadableSecret {
                    path: readable_token.display().to_string(),
                },
                StartupWarning::WorldReadableSecret {
                    path: readable_proxy.display().to_string(),
                },
            ],
            "every world-readable secret file warns with its exact path, in check order"
        );
        Ok(())
    }

    /// Pins that `LoadedConfig::warnings` returns the warnings `collect_warnings`
    /// produced: a `Vec::leak(Vec::new())` in the accessor empties this list.
    #[test]
    fn warnings_accessor_returns_the_collected_warnings() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let (password, token, keys) = secret_files(dir.path())?;
        let proxy = secret_file(
            dir.path(),
            "proxy_url",
            "socks5h://127.0.0.1:1080\n",
            0o600_u32,
        )?;
        let path = dir.path().join("config.toml");
        let document = config_document(dir.path(), &password, &token, &keys, &proxy, "age1pq...")?;
        fs::write(&path, &document)?;
        let loaded = load_config(&path)?;
        let mut non_pq_valid = loaded.valid().clone();
        non_pq_valid.crypto.export_recipients = vec!["age1...".to_owned()];
        let warnings = collect_warnings(&non_pq_valid);
        let rebuilt = LoadedConfig {
            valid: loaded.valid().clone(),
            telegram: loaded.telegram().clone(),
            secrets: Secrets::load(
                &loaded.valid().gateway.password_file,
                &loaded.valid().telegram.bot_token_file,
                &loaded.valid().crypto.storage_keys_file,
                loaded.valid().telegram.proxy_url_file.as_deref(),
            )?,
            warnings,
        };
        assert_eq!(
            rebuilt.warnings(),
            &[StartupWarning::NoPqRecipient],
            "the accessor must return the collected warnings"
        );
        Ok(())
    }

    use config::ConfigError;

    use super::{broken_at, safe_problem};

    /// Pins that `broken_at` reports the exact line and column of the broken
    /// character: a `None` span or a failed `text.get(..start)` would report
    /// line 1, column 1 for every input.
    #[test]
    fn broken_at_reports_the_exact_position() -> Result<(), Box<dyn Error>> {
        let text = "a = 1\nb = @\n";
        let error = toml::from_str::<toml::Table>(text)
            .err()
            .ok_or("the text must be broken")?;
        let (line, column) = broken_at(text, &error);
        assert_eq!((line, column), (2_usize, 5_usize), "the @ is at 2:5");

        let daemon_text = "password = \"my-secret-pw\" +79991234567\nport = 2775\n";
        let daemon_error = toml::from_str::<toml::Table>(daemon_text)
            .err()
            .ok_or("the daemon text must be broken")?;
        let (daemon_line, daemon_column) = broken_at(daemon_text, &daemon_error);
        assert_eq!(
            (daemon_line, daemon_column),
            (1_usize, 27_usize),
            "daemon actual: {daemon_line}:{daemon_column}"
        );

        let cli_text = "port = 2775\npassword = \"my-secret-pw\" oops\n";
        let cli_error = toml::from_str::<toml::Table>(cli_text)
            .err()
            .ok_or("the cli text must be broken")?;
        let (cli_line, cli_column) = broken_at(cli_text, &cli_error);
        assert_eq!(
            (cli_line, cli_column),
            (2_usize, 27_usize),
            "cli actual: {cli_line}:{cli_column}"
        );

        let plus_text = "port = +79991234567x\n";
        let plus_error = toml::from_str::<toml::Table>(plus_text)
            .err()
            .ok_or("the plus text must be broken")?;
        let (plus_line, plus_column) = broken_at(plus_text, &plus_error);
        assert_eq!(
            (plus_line, plus_column),
            (1_usize, 8_usize),
            "plus actual: {plus_line}:{plus_column}"
        );
        Ok(())
    }

    /// Pins that `safe_problem` names the key and what was expected without
    /// the value: a duplicate field keeps its key, a foreign error keeps its
    /// cause, and a message with neither is "a value is not allowed".
    #[test]
    fn safe_problem_names_the_key_without_the_value() {
        let duplicate = ConfigError::Message("duplicate field `password`".to_owned());
        assert_eq!(
            safe_problem(&duplicate),
            "duplicate field `password`",
            "the duplicate must name the key"
        );
        let unknown = ConfigError::Message("unknown field `password`".to_owned());
        assert_eq!(
            safe_problem(&unknown),
            "unknown field `password`",
            "the unknown field must name the key"
        );
        let foreign = ConfigError::Foreign(Box::new(io::Error::new(
            io::ErrorKind::NotFound,
            "the file is gone",
        )));
        assert_eq!(
            safe_problem(&foreign),
            "the file is gone",
            "the foreign cause must be kept"
        );
        let structural = ConfigError::Message(
            "value of enum GatewayTransport should be represented by either string or table with exactly one key".to_owned(),
        );
        assert_eq!(
            safe_problem(&structural),
            "a value is not allowed",
            "the structural message must not leak"
        );
    }
}
