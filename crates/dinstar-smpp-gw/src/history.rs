//! The `history` subcommand: shows the saved texts (§R8.7).
//!
//! They come from the store, which the running daemon keeps locked (exit 5),
//! or from a backup, which needs only the backup and the private `age` key and
//! no configuration. The texts go to stdout and never to the log.

use alloc::sync::Arc;
use core::fmt::Write as _;
use std::{io::Write as _, path::Path, process::ExitCode};

use dsgw_store::{
    BackupError, BackupReader, HistoryDirection, HistoryFilter, HistoryFound, HistoryRecord,
    KeyRing, Store,
};
use jiff::{
    ToSpan as _,
    civil::Date,
    tz::{Offset, TimeZone},
};
use secrecy::ExposeSecret as _;

use crate::{cli::HistoryArgs, config_load::LoadedConfig, env::Env, export::fail};

/// The exit code of a wrong argument (§R10.4).
const EXIT_USAGE: u8 = 64;

/// The filter of the arguments: whole days in UTC, `--until` included.
///
/// # Errors
///
/// The name of the argument that is no date.
fn filter_of(args: &HistoryArgs) -> Result<HistoryFilter, &'static str> {
    let start = |date: Date| {
        TimeZone::fixed(Offset::UTC)
            .to_timestamp(date.at(0, 0, 0, 0))
            .ok()
    };
    let since = match args.since.as_deref() {
        None => None,
        Some(text) => Some(text.parse().ok().and_then(start).ok_or("--since")?),
    };
    let before = match args.until.as_deref() {
        None => None,
        Some(text) => {
            let date = text.parse::<Date>().ok().ok_or("--until")?;
            // The day after `--until` is the exclusive bound; the top of the
            // date range has no day after it, so the bound stays open.
            date.checked_add(1_i32.day()).ok().and_then(start)
        }
    };
    Ok(HistoryFilter {
        line: args.sim.clone(),
        remote: args.number.clone(),
        since,
        before,
    })
}

/// Shows the saved texts of the store.
pub(crate) fn run_history(loaded: &LoadedConfig, args: &HistoryArgs, env: &dyn Env) -> ExitCode {
    show(args, env, |filter| {
        let keyring = KeyRing::parse(loaded.secrets().storage_keys.expose_secret())?;
        let store = Store::open(&loaded.valid().instance.data_dir, Arc::new(keyring))?;
        Ok(store.history(filter)?)
    })
}

/// Shows the saved texts of a backup.
pub(crate) fn run_backup_history(
    input: &Path,
    private_key_file: &Path,
    args: &HistoryArgs,
    env: &dyn Env,
) -> ExitCode {
    show(args, env, |filter| {
        BackupReader::open(input, private_key_file)?.history(filter)
    })
}

/// Reads with `read` and prints one line for each text; the number of texts
/// goes to stderr.
fn show(
    args: &HistoryArgs,
    env: &dyn Env,
    read: impl FnOnce(&HistoryFilter) -> Result<HistoryFound, BackupError>,
) -> ExitCode {
    let filter = match filter_of(args) {
        Ok(filter) => filter,
        Err(name) => {
            let _write = env
                .stderr()
                .write_all(format!("{name} is no date like 2026-12-31\n").as_bytes());
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let found = match read(&filter) {
        Ok(found) => found,
        Err(error) => return fail(env, &error),
    };
    let lines: String = found.rows.iter().map(line_of).collect();
    let _written = env.stdout().write_all(lines.as_bytes());
    let _count = env
        .stderr()
        .write_all(format!("{} SMS\n", found.rows.len()).as_bytes());
    if found.unreadable > 0_u64 {
        let _err = env.stderr().write_all(
            format!(
                "{} rows were not readable and are missing\n",
                found.unreadable
            )
            .as_bytes(),
        );
        return ExitCode::from(1_u8);
    }
    ExitCode::SUCCESS
}

/// One text as one line: time in UTC, SIM, direction, the other side, text.
fn line_of(record: &HistoryRecord) -> String {
    let direction = match record.direction {
        HistoryDirection::Inbound => "from",
        HistoryDirection::Outbound => "to",
    };
    format!(
        "{:.0} {} {direction} {}: {}\n",
        record.created_at,
        harmless(&record.line),
        harmless(&record.remote),
        harmless(&record.text)
    )
}

/// `text` without anything that a terminal obeys: control characters and
/// the marks that turn the direction of writing are shown as escapes. A
/// stranger wrote the text.
fn harmless(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for letter in text.chars() {
        let turns = matches!(
            letter,
            '\u{61c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if letter.is_control() || turns {
            let _infallible = write!(shown, "{}", letter.escape_default());
        } else {
            shown.push(letter);
        }
    }
    shown
}
