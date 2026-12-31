//! Check (e): the profile decides about every lint (guidelines, core
//! section 9, "Keeping the profile complete").

use alloc::collections::BTreeSet;

use crate::{BoxError, verdict::Verdict};

/// The number of lints that the profile leaves out on purpose.
const EXCLUSIONS: usize = 29;

/// Rows of the exclusions table that the profile does list, at `allow`.
const LISTED_AT_ALLOW: [&str; 2] = ["clippy::redundant_pub_crate", "cargo::manual_readme"];

/// The groups of Cargo lints that the profile denies as a whole.
const DENIED_CARGO_GROUPS: [&str; 6] = [
    "correctness",
    "style",
    "suspicious",
    "complexity",
    "perf",
    "pedantic",
];

/// What the toolchain says about its lints.
#[derive(Debug)]
pub(crate) struct KnownLints {
    /// The output of `rustc -W help`.
    rustc: String,
    /// The output of `clippy-driver -W help`.
    clippy: String,
    /// The page about Cargo's lints in the `rust-docs` component.
    cargo: String,
}

impl KnownLints {
    /// The two outputs and the page.
    pub(crate) const fn new(rustc: String, clippy: String, cargo: String) -> Self {
        Self {
            rustc,
            clippy,
            cargo,
        }
    }
}

/// The lints that `rustc` allows by default.
fn rustc_allowed(help: &str) -> BTreeSet<String> {
    help.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            (fields.next() == Some("allow")).then(|| name.replace('-', "_"))
        })
        .collect()
}

/// The lints of the group `clippy::restriction`.
fn clippy_restriction(help: &str) -> BTreeSet<String> {
    help.lines()
        .filter_map(|line| line.trim_start().strip_prefix("clippy::restriction "))
        .flat_map(|names| names.split(','))
        .map(|name| name.trim().trim_start_matches("clippy::").replace('-', "_"))
        .filter(|name| !name.is_empty())
        .collect()
}

/// The Cargo lints outside the denied groups. Every lint has a heading of
/// the second level and below it a line `Group: <code>...</code>`.
fn cargo_ungrouped(page: &str) -> BTreeSet<String> {
    page.split("<h2 id=\"")
        .skip(1)
        .filter_map(|section| {
            let (name, body) = section.split_once('"')?;
            let (_before, code) = body.split_once("Group: <code")?;
            let (group, _after) = code.split_once('>')?.1.split_once('<')?;
            (!DENIED_CARGO_GROUPS.contains(&group)).then(|| name.replace('-', "_"))
        })
        .collect()
}

/// The names of the lints a manifest sets: the key of every line that
/// assigns to a name of lower-case letters, digits and underscores, at any
/// indentation.
fn manifest_names(manifest: &str) -> BTreeSet<String> {
    manifest
        .lines()
        .filter_map(|line| {
            let (raw, _value) = line.trim_start().split_once('=')?;
            let key = raw.trim_end();
            let lint = !key.is_empty()
                && key.chars().all(|found| {
                    found.is_ascii_lowercase() || found.is_ascii_digit() || found == '_'
                });
            lint.then(|| key.to_owned())
        })
        .collect()
}

/// The names in the exclusions table of the guidelines, without the prefix
/// of the tool.
///
/// # Errors
///
/// Fails when the table is missing.
fn excluded(guidelines: &str) -> Result<BTreeSet<String>, BoxError> {
    let (_before, rest) = guidelines
        .split_once("### Exclusions\n")
        .ok_or("the exclusions table of the guidelines is missing")?;
    Ok(rest
        .lines()
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` |"))
        .map(|(name, _reason)| name)
        .filter(|name| !LISTED_AT_ALLOW.contains(name))
        .map(|name| {
            name.trim_start_matches("clippy::")
                .trim_start_matches("cargo::")
                .replace('-', "_")
        })
        .collect())
}

/// (e) The lints that the profile does not set are exactly the excluded ones.
///
/// # Errors
///
/// Fails when the exclusions table is missing.
pub(crate) fn profile_is_complete(
    manifest: &str,
    guidelines: &str,
    known: &KnownLints,
) -> Result<Verdict, BoxError> {
    let expected = excluded(guidelines)?;
    let set = manifest_names(manifest);
    let mut open = rustc_allowed(&known.rustc);
    open.extend(clippy_restriction(&known.clippy));
    open.extend(cargo_ungrouped(&known.cargo));
    open.retain(|name| !set.contains(name));
    let mut problems: Vec<String> = expected
        .difference(&open)
        .map(|name| format!("excluded, but the profile sets it or it does not exist: {name}"))
        .chain(
            open.difference(&expected)
                .map(|name| format!("neither in the profile nor excluded: {name}")),
        )
        .collect();
    if expected.len() != EXCLUSIONS {
        problems.push(format!(
            "the exclusions table has {} names, not {EXCLUSIONS}",
            expected.len()
        ));
    }
    Ok(Verdict::of(
        format!("e: profile completeness == {EXCLUSIONS} exclusion names"),
        problems,
    ))
}
