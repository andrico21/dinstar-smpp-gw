//! `cargo xtask lint-policy`: the lint policy gate (plan section R3.5).
//!
//! One `PASS` or `FAIL` line for each check; the exit code is 0 only when
//! none failed:
//!
//! - (a) the lint tables of the root manifest equal the profile of the
//!   guidelines, read from `$RUST_GUIDELINES_DIR/RUST_GUIDELINES.md`;
//! - (b) every member manifest inherits them;
//! - (c) the lint tables of `fuzz/Cargo.toml` equal the root ones.
//!
//! This crate is a tool for developers and CI. It is not part of the daemon.

use core::{error::Error, fmt};
use std::{
    env, fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use crate::verdict::Verdict;

mod tables;
#[cfg(test)]
mod tests;
mod verdict;

/// Any error: the tool prints it and ends with exit code 1.
type BoxError = Box<dyn Error>;

/// An error that prints as a plain sentence: `Box<dyn Error>` would print
/// the `String` with `{:?}`, quoted.
#[derive(Debug)]
struct Fail(String);

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for Fail {}

/// The error of a check that cannot be made, boxed again.
trait AsBox {
    /// The error as a `BoxError`.
    fn as_box(&self) -> BoxError;
}

impl AsBox for BoxError {
    fn as_box(&self) -> BoxError {
        format!("{self}").into()
    }
}

/// The guidelines text, or the error that names the directory.
///
/// # Errors
///
/// Fails when the guidelines cannot be read.
fn guidelines_of(guidelines: &Result<String, BoxError>) -> Result<&str, BoxError> {
    guidelines.as_deref().map_err(AsBox::as_box)
}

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

/// The guidelines directory: `$RUST_GUIDELINES_DIR` when set, else the
/// `rust-guidelines` checkout beside the repository, which the pointer
/// `RUST_GUIDELINES.md` names. No path of one machine is pinned.
///
/// # Errors
///
/// Fails when the pointer file cannot be read or names no commit.
fn guidelines_dir(root: &Path) -> Result<PathBuf, BoxError> {
    if let Some(directory) = env::var_os("RUST_GUIDELINES_DIR") {
        return Ok(PathBuf::from(directory));
    }
    let pointer = read(&root.join("RUST_GUIDELINES.md"))?;
    let pinned = pointer.lines().any(|line| {
        line.split('`').nth(1).is_some_and(|token| {
            token.len() == 40 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    });
    if !pinned {
        return Err(BoxError::from(Fail(
            "no pinned guideline commit in RUST_GUIDELINES.md".to_owned(),
        )));
    }
    let sibling = root
        .parent()
        .ok_or("the workspace root has a parent")?
        .join("rust-guidelines");
    if sibling.is_dir() {
        return Ok(sibling);
    }
    let home = env::var_os("HOME")
        .ok_or("the guidelines checkout is not beside the repository and $HOME is unset")?;
    Ok(PathBuf::from(home).join("rust-guidelines"))
}

/// The guidelines text: from the directory, or an error that names it.
///
/// # Errors
///
/// Fails when the directory cannot be found or the file cannot be read.
fn guidelines_text(root: &Path) -> Result<String, BoxError> {
    let directory = guidelines_dir(root)?;
    read(&directory.join("RUST_GUIDELINES.md")).map_err(|err| {
        BoxError::from(Fail(format!(
            "{err}\nset RUST_GUIDELINES_DIR to a checkout of the commit in RUST_GUIDELINES.md"
        )))
    })
}

/// Runs one check; an error becomes a `FAIL` verdict that names the error,
/// so that the other checks keep their verdicts.
fn attempt(name: &str, check: impl FnOnce() -> Result<Verdict, BoxError>) -> Verdict {
    match check() {
        Ok(verdict) => verdict,
        Err(err) => Verdict::of(name, vec![format!("the check cannot be made: {err}")]),
    }
}

/// Runs the checks.
///
/// # Errors
///
/// Fails when the root manifest cannot be read.
fn lint_policy(root: &Path) -> Result<Vec<Verdict>, BoxError> {
    let guidelines = guidelines_text(root);
    let manifest = read(&root.join("Cargo.toml"))?;
    Ok(vec![
        attempt(tables::ROOT_VS_PROFILE, || {
            tables::root_equals_profile(&manifest, guidelines_of(&guidelines)?)
        }),
        attempt(tables::MEMBERS_INHERIT, || {
            tables::members_inherit(root, &manifest)
        }),
        attempt(tables::FUZZ_VS_ROOT, || {
            tables::fuzz_equals_root(root, &manifest)
        }),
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
        return Err(BoxError::from(Fail(
            "usage: cargo xtask lint-policy".to_owned(),
        )));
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
