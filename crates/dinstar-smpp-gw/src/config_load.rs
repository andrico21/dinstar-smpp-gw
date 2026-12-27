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

use config::{Config as ConfigCrate, Environment, File, FileFormat};
use dsgw_core::{Config, TelegramConfig, ValidConfig, validate};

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
    .map_err(|error| LoadError::SecretRead {
        path: valid.gateway.password_file.clone(),
        source: error,
    })?;

    let warnings = collect_warnings(&valid);
    let telegram = valid.telegram.clone();

    Ok(LoadedConfig {
        valid,
        telegram,
        secrets,
        warnings,
    })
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

    let toml_file = File::from(path).format(FileFormat::Toml);
    let env_overlay = Environment::with_prefix("DSGW").separator("__");

    let config_crate = ConfigCrate::builder()
        .add_source(toml_file)
        .add_source(env_overlay)
        .build()
        .map_err(|source| LoadError::ConfigBuild {
            path: path.to_path_buf(),
            source,
        })?;

    let mut config: Config =
        config_crate
            .try_deserialize()
            .map_err(|source| LoadError::ConfigDeserialize {
                path: path.to_path_buf(),
                source,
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
                path: config.gateway.password_file.clone(),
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

    /// The config crate could not build the merged config.
    #[error("config {path} could not be merged: {source}")]
    ConfigBuild {
        /// The config file path.
        path: PathBuf,
        /// The underlying build failure.
        #[source]
        source: config::ConfigError,
    },

    /// The merged config could not be deserialized into [`Config`].
    #[error("config {path} is invalid: {source}")]
    ConfigDeserialize {
        /// The config file path.
        path: PathBuf,
        /// The underlying deserialize failure.
        #[source]
        source: config::ConfigError,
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

    /// A secret file could not be read (always names the password file).
    #[error("secret file {path} is unreadable: {source}")]
    SecretRead {
        /// The secret file path.
        path: PathBuf,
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
            Self::SecretRead { path: _, source: _ } | Self::SecretWorldWritable { path: _ } => {
                EXIT_SECRET
            }
            Self::Violations {
                path: _,
                violations: _,
                count: _,
            }
            | Self::ConfigRead { path: _, source: _ }
            | Self::ConfigBuild { path: _, source: _ }
            | Self::ConfigDeserialize { path: _, source: _ } => EXIT_INVALID_CONFIG,
        }
    }
}
