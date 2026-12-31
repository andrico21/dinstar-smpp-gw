//! The probe-config parser (§R14): `[[test_destinations]]`, `send_tests`,
//! `inbound_wait`, `expected_inbound_markers`.
//!
//! The probe refuses send tests without `[[test_destinations]]` (§R14: the
//! probe "refuses send tests without it").

use core::{fmt, str::FromStr as _, time::Duration};
use std::{
    fs,
    io::Error as IoError,
    path::{Path, PathBuf},
};

use dsgw_core::{DurationStr, MsisdnE164, ValidConfig};
use serde::Deserialize;

use crate::{
    config_load::broken_at,
    probe::{MAX_SEND_TESTS, SendTest},
};

/// How long the probe waits for inbound PDUs without a setting (§R14).
const DEFAULT_INBOUND_WAIT: Duration = Duration::from_mins(10_u64);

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
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub(crate) struct TestDestination {
    /// The line id.
    pub line: String,
    /// The owner-owned destination number.
    pub number: String,
}

/// Leaves out `number`: private data never reaches a log.
impl fmt::Debug for TestDestination {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestDestination")
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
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

    /// Refuses a probe config that cannot do what it says (§R14): the probe
    /// checks it before it connects or sends anything.
    ///
    /// # Errors
    ///
    /// The first mistake found, as a [`ProbeConfigError`].
    pub(crate) fn check(&self, valid: &ValidConfig) -> Result<(), ProbeConfigError> {
        if self.send_tests.len() > MAX_SEND_TESTS {
            return Err(ProbeConfigError::TooManyTests {
                count: self.send_tests.len(),
            });
        }
        if let Some(name) = self
            .send_tests
            .iter()
            .find(|name| send_test_for(name).is_none())
        {
            return Err(ProbeConfigError::UnknownTest { name: name.clone() });
        }
        if !self.send_tests.is_empty() && self.test_destinations.is_empty() {
            return Err(ProbeConfigError::NoDestinations);
        }
        for (index, dest) in self.test_destinations.iter().enumerate() {
            if !valid.lines.iter().any(|line| line.id.as_str() == dest.line) {
                return Err(ProbeConfigError::UnknownLine {
                    line: dest.line.clone(),
                });
            }
            let earlier = self.test_destinations.iter().take(index);
            if earlier.into_iter().any(|other| other.line == dest.line) {
                return Err(ProbeConfigError::DoubledLine {
                    line: dest.line.clone(),
                });
            }
            if MsisdnE164::parse(&dest.number).is_err() {
                return Err(ProbeConfigError::BadNumber {
                    line: dest.line.clone(),
                });
            }
        }
        Ok(())
    }

    /// How long to wait for inbound PDUs: the `--wait-inbound` flag, else
    /// `inbound_wait`, else 10 minutes (§R14).
    ///
    /// # Errors
    ///
    /// [`ProbeConfigError::BadWait`] when the value is no duration.
    pub(crate) fn wait(&self, flag: Option<&str>) -> Result<Duration, ProbeConfigError> {
        let Some(value) = flag.or(self.inbound_wait.as_deref()) else {
            return Ok(DEFAULT_INBOUND_WAIT);
        };
        DurationStr::from_str(value)
            .map(|wait| Duration::from_secs(wait.as_secs()))
            .map_err(|_violation| ProbeConfigError::BadWait {
                value: value.to_owned(),
            })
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

    /// Send tests were configured without test destinations.
    #[error("send tests configured without [[test_destinations]]")]
    NoDestinations,

    /// More send tests than the probe may send per line.
    #[error("send_tests has {count} entries, at most {MAX_SEND_TESTS} are allowed")]
    TooManyTests {
        /// The number of configured tests.
        count: usize,
    },

    /// A send test that does not exist.
    #[error("send_tests names the unknown test {name:?}")]
    UnknownTest {
        /// The configured name.
        name: String,
    },

    /// A test destination for a line that the config does not have.
    #[error("test_destinations names the unknown line {line:?}")]
    UnknownLine {
        /// The configured line id.
        line: String,
    },

    /// Two test destinations for one line.
    #[error("test_destinations names the line {line:?} twice")]
    DoubledLine {
        /// The configured line id.
        line: String,
    },

    /// A test destination that is no E.164 number; the number is not shown.
    #[error("the test destination of line {line:?} is no number of the form +<digits>")]
    BadNumber {
        /// The configured line id.
        line: String,
    },

    /// The inbound wait is no duration.
    #[error("the inbound wait {value:?} is no duration such as 10m")]
    BadWait {
        /// The given value.
        value: String,
    },
}
