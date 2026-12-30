//! `cargo xtask lint-policy`: the lint policy gate (plan section R3.5).
//!
//! Six checks, one `PASS`, `FAIL` or `SKIP` line each; the exit code is
//! 0 only when none failed:
//!
//! - (a) the lint tables of the root manifest equal the profile of the
//!   guidelines, read from `$RUST_GUIDELINES_DIR/RUST_GUIDELINES.md`, or from
//!   `$HOME/rust-guidelines/RUST_GUIDELINES.md` when the variable is unset;
//! - (b) every member manifest inherits them;
//! - (c) the lint tables of `fuzz/Cargo.toml` equal the root ones;
//! - (d) there is no `allow` attribute in `crates/` and `fuzz/`;
//! - (e) the lints that the profile does not set are exactly those of the
//!   exclusions table of the guidelines;
//! - (f) every `expect` attribute has a sanctioned form or an approved entry
//!   in `docs/exceptions.toml`.
//!
//! This crate is a tool for developers and CI. It is not part of the daemon.

extern crate alloc;

use core::error::Error;
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use jiff::{Timestamp, tz::TimeZone};

use crate::verdict::Verdict;

mod attributes;
mod complete;
mod tables;
#[cfg(test)]
mod tests;
mod tools;
mod verdict;

/// Any error: the tool prints it and ends with exit code 1.
type BoxError = Box<dyn Error>;

/// The workspace root: two levels up from this crate's manifest directory.
const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// Reads a file; the error names it.
///
/// # Errors
///
/// Fails when the file cannot be read as text.
fn read(path: &Path) -> Result<String, BoxError> {
    fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()).into())
}

/// The checkout of the guidelines: `configured` (`$RUST_GUIDELINES_DIR`), or
/// `rust-guidelines` in the home directory.
fn guidelines_dir(configured: Option<OsString>, home: Option<OsString>) -> PathBuf {
    configured.map_or_else(
        || PathBuf::from(home.unwrap_or_default()).join("rust-guidelines"),
        PathBuf::from,
    )
}

/// Runs the six checks.
///
/// # Errors
///
/// Fails when a check cannot be made, for example without the guidelines.
fn lint_policy(root: &Path) -> Result<Vec<Verdict>, BoxError> {
    let directory = guidelines_dir(env::var_os("RUST_GUIDELINES_DIR"), env::var_os("HOME"));
    let guidelines = read(&directory.join("RUST_GUIDELINES.md")).map_err(|err| {
        format!("{err}; set RUST_GUIDELINES_DIR to a checkout of the commit in RUST_GUIDELINES.md")
    })?;
    let manifest = read(&root.join("Cargo.toml"))?;
    let known = tools::known_lints()?;
    let today = TimeZone::UTC.to_datetime(Timestamp::now()).date();
    Ok(vec![
        tables::root_equals_profile(&manifest, &guidelines)?,
        tables::members_inherit(root, &manifest)?,
        tables::fuzz_equals_root(root, &manifest)?,
        attributes::no_allow(root)?,
        complete::profile_is_complete(&manifest, &guidelines, &known)?,
        attributes::expects_are_approved(root, today)?,
    ])
}

/// Runs the check named by the only argument.
///
/// # Errors
///
/// Fails with another argument and when a check cannot be made.
fn main() -> Result<ExitCode, BoxError> {
    let mut arguments = env::args().skip(1);
    if (arguments.next().as_deref(), arguments.next()) != (Some("lint-policy"), None) {
        return Err("usage: cargo xtask lint-policy".into());
    }
    let verdicts = lint_policy(Path::new(ROOT))?;
    let mut out = io::stdout().lock();
    for verdict in &verdicts {
        writeln!(out, "{verdict}")?;
    }
    Ok(if verdicts.iter().any(Verdict::failed) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
