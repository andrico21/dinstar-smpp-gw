//! The probe-config parser (§R14): `[[test_destinations]]`, `send_tests`,
//! `inbound_wait`, `expected_inbound_markers`.
//!
//! The probe refuses send tests without `[[test_destinations]]` (§R14: the
//! probe "refuses send tests without it").

use std::{
    fs,
    io::Error as IoError,
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::{
    config_load::broken_at,
    probe::{MAX_SEND_TESTS, SendTest},
};

/// The probe configuration (`deploy/probe.example.toml`, §R14).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub(crate) struct ProbeConfig {
    /// The owner-owned test destinations (required for send tests).
    #[serde(default)]
    pub test_destinations: Vec<TestDestination>,
    /// The enabled send tests (at most [`MAX_SEND_TESTS`] per line).
    #[serde(default)]
    pub send_tests: Vec<String>,
    /// How long to wait for inbound PDUs (default 10m).
    #[serde(default)]
    pub inbound_wait: Option<String>,
    /// The expected inbound markers (default `["probe-port-<n>"]` per line).
    #[serde(default)]
    pub expected_inbound_markers: Vec<String>,
}

/// One `[[test_destinations]]` entry (§R14).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub(crate) struct TestDestination {
    /// The line id.
    pub line: String,
    /// The owner-owned destination number.
    pub number: String,
}

impl ProbeConfig {
    /// Loads the probe config from `path`.
    ///
    /// # Errors
    ///
    /// [`ProbeConfigError::Read`] when the file cannot be read,
    /// [`ProbeConfigError::Parse`] when the TOML is invalid.
    pub(crate) fn load(path: &Path) -> Result<Self, ProbeConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ProbeConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|error| {
            let (line, column) = broken_at(&text, &error);
            ProbeConfigError::Parse {
                path: path.to_path_buf(),
                line,
                column,
            }
        })?;
        Ok(config)
    }

    /// The destination number for `line`.
    #[must_use]
    pub(crate) fn destination_for(&self, line: &str) -> Option<&str> {
        self.test_destinations
            .iter()
            .find(|dest| dest.line == line)
            .map(|dest| dest.number.as_str())
    }

    /// The enabled send tests for `line` (at most [`MAX_SEND_TESTS`]).
    #[must_use]
    pub(crate) fn send_tests_for(&self, _line: &str) -> Vec<SendTest> {
        self.send_tests
            .iter()
            .take(MAX_SEND_TESTS)
            .filter_map(|name| send_test_for(name))
            .collect()
    }
}

/// Maps a send-test name onto a [`SendTest`].
#[must_use]
pub(crate) fn send_test_for(name: &str) -> Option<SendTest> {
    match name {
        "ucs2-short" => Some(SendTest {
            name: "ucs2-short",
            uses_payload: false,
        }),
        "gsm7-short" => Some(SendTest {
            name: "gsm7-short",
            uses_payload: false,
        }),
        "ucs2-long-udh8" => Some(SendTest {
            name: "ucs2-long-udh8",
            uses_payload: false,
        }),
        "ucs2-long-payload" => Some(SendTest {
            name: "ucs2-long-payload",
            uses_payload: true,
        }),
        _ => None,
    }
}

/// A probe-config load failure (§R14).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ProbeConfigError {
    /// The probe-config file could not be read.
    #[error("probe config {path} is unreadable: {source}")]
    Read {
        /// The probe-config file path.
        path: PathBuf,
        /// The underlying read failure.
        #[source]
        source: IoError,
    },

    /// The probe-config TOML is invalid.
    #[error("probe config {path} is invalid at line {line}, column {column}")]
    Parse {
        /// The probe-config file path.
        path: PathBuf,
        /// The invalid line, from 1.
        line: usize,
        /// The invalid column, from 1.
        column: usize,
    },
}
