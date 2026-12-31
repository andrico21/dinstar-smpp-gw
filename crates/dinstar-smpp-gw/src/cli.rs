//! The command-line interface (plan §R13): the clap derive definitions for
//! every subcommand.
//!
//! `cli_main` parses argv with clap (no file I/O), then runs the §R10.1
//! startup order for the selected subcommand.

use core::fmt::{Debug, Formatter, Result as FmtResult};
use std::{ffi::OsString, path::PathBuf};

use clap::{Args, Error as ClapError, Parser, Subcommand};

/// The dinstar-smpp-gw command line (§R13).
#[derive(Debug, Parser)]
#[command(
    name = "dinstar-smpp-gw",
    version,
    about = "Hardened Dinstar UC2000-VE-4G gateway to Telegram SMS bridge"
)]
pub(crate) struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// The subcommand to run.
    #[must_use]
    #[inline]
    pub(crate) const fn selected(&self) -> &Command {
        &self.command
    }
}

/// One subcommand (§R13).
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the daemon.
    Run {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,
    },

    /// Validate the configuration and exit.
    CheckConfig {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,

        /// Write the full effective config and all violations here.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Container health check: TCP connect + HTTP/1.1 GET /healthz.
    Healthcheck {
        /// The health port to probe.
        #[arg(long, default_value_t = 9_464_u16)]
        port: u16,
    },

    /// The device probe.
    Probe {
        /// The probe kind.
        #[command(subcommand)]
        kind: ProbeKind,
    },

    /// Age-encrypted logical backup.
    Export {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,

        /// The output file.
        #[arg(long)]
        out: PathBuf,
    },

    /// Restore into an empty `data_dir`.
    Import {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,

        /// The input file.
        #[arg(long)]
        input: PathBuf,

        /// The file with the private key (age) that opens the backup.
        #[arg(long)]
        private_key_file: PathBuf,
    },

    /// Show the saved texts of the stopped daemon or of a backup.
    History(HistoryArgs),

    /// Print the version, git sha and rustc version.
    Version,
}

/// The arguments of `history`: where the texts come from and which ones.
#[derive(Args)]
pub(crate) struct HistoryArgs {
    /// The configuration file; not needed for a backup.
    #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
    pub config: PathBuf,

    /// Read this backup instead of the store.
    #[arg(long, requires = "private_key_file", conflicts_with = "config")]
    pub input: Option<PathBuf>,

    /// The file with the private key (age) that opens the backup.
    #[arg(long, requires = "input")]
    pub private_key_file: Option<PathBuf>,

    /// Only this SIM, by its name in the configuration.
    #[arg(long)]
    pub sim: Option<String>,

    /// Only this other side: + and the start of a number, or a whole sender.
    #[arg(long)]
    pub number: Option<String>,

    /// The first day, like 2026-12-01, in UTC.
    #[arg(long)]
    pub since: Option<String>,

    /// The last day, like 2026-12-31, in UTC.
    #[arg(long)]
    pub until: Option<String>,
}

/// Leaves out `number`: private data never reaches a log.
impl Debug for HistoryArgs {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("HistoryArgs").finish_non_exhaustive()
    }
}

/// The probe kind (§R13).
#[derive(Debug, Subcommand)]
pub(crate) enum ProbeKind {
    /// The SMPP device probe.
    Smpp {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,

        /// The probe configuration file.
        #[arg(long)]
        probe_config: PathBuf,

        /// The report file.
        #[arg(long)]
        out: PathBuf,

        /// How long to wait for inbound PDUs; wins over `inbound_wait` of the
        /// probe configuration. The default is 10m.
        #[arg(long)]
        wait_inbound: Option<String>,
    },

    /// The Telegram PQ handshake probe.
    TelegramTls {
        /// The configuration file.
        #[arg(long, default_value = "/etc/dinstar-smpp-gw/config.toml")]
        config: PathBuf,

        /// The report file.
        #[arg(long)]
        out: PathBuf,

        /// The number of handshake attempts.
        #[arg(long, default_value_t = 50_u32)]
        attempts: u32,
    },
}

/// Parses `args` into a [`Cli`].
///
/// # Errors
///
/// A usage error, and also the text of `--help` and `--version`: the caller
/// prints it and picks the exit code (§R10.4).
pub(crate) fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Cli, ClapError> {
    Cli::try_parse_from(args)
}
