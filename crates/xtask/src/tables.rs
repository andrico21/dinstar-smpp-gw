//! Checks (a) to (c): the four lint tables are the same everywhere.

use std::{fs, path::Path};

use toml::{Table, Value};

use crate::{BoxError, read, verdict::Verdict};

/// The lint tables of the profile.
const TABLES: [&str; 4] = ["rust", "rustdoc", "clippy", "cargo"];

/// The lines of `[workspace.lints.<name>]`, exactly as written, up to the
/// next table or the end of the fenced block.
///
/// # Errors
///
/// Fails when the table is missing.
fn lint_table(text: &str, name: &str) -> Result<String, BoxError> {
    let header = format!("[workspace.lints.{name}]");
    let mut lines = text.lines().skip_while(|line| *line != header);
    let _header = lines.next().ok_or_else(|| format!("{header} is missing"))?;
    let table: Vec<&str> = lines
        .take_while(|line| !line.starts_with('[') && !line.starts_with("```"))
        .collect();
    Ok(table.join("\n").trim_end().to_owned())
}

/// A line for every lint table that differs between two texts.
///
/// # Errors
///
/// Fails when a table is missing.
fn differences(left: &str, right: &str) -> Result<Vec<String>, BoxError> {
    let mut found = Vec::new();
    for name in TABLES {
        if lint_table(left, name)? != lint_table(right, name)? {
            found.push(format!("[workspace.lints.{name}] differs"));
        }
    }
    Ok(found)
}

/// (a) The lint tables of the root manifest equal the guideline profile.
///
/// # Errors
///
/// Fails when a table is missing.
pub(crate) fn root_equals_profile(manifest: &str, guidelines: &str) -> Result<Verdict, BoxError> {
    Ok(Verdict::of(
        "a: root lint tables == guideline profile",
        differences(manifest, guidelines)?,
    ))
}

/// The entries of one table without `unsafe_code`.
fn without_unsafe_code(table: Option<&Value>) -> Table {
    let mut entries = table.and_then(Value::as_table).cloned().unwrap_or_default();
    let _unsafe_code = entries.remove("unsafe_code");
    entries
}

/// Whether a member inherits the profile: `workspace = true`, or its own
/// tables equal the profile. Only `unsafe_code` may be `deny` there instead
/// of `forbid`: a test of the binary needs an exception from it.
fn inherits(lints: &Table, profile: &Table) -> bool {
    if lints.get("workspace").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let level = lints
        .get("rust")
        .and_then(|rust| rust.get("unsafe_code"))
        .and_then(Value::as_str);
    matches!(level, Some("deny" | "forbid"))
        && TABLES.iter().all(|name| {
            without_unsafe_code(lints.get(*name)) == without_unsafe_code(profile.get(*name))
        })
}

/// (b) Every member manifest inherits the profile.
///
/// # Errors
///
/// Fails when a manifest cannot be read.
pub(crate) fn members_inherit(root: &Path, manifest: &str) -> Result<Verdict, BoxError> {
    let workspace: Table = toml::from_str(manifest)?;
    let profile = workspace
        .get("workspace")
        .and_then(|table| table.get("lints"))
        .and_then(Value::as_table)
        .ok_or("[workspace.lints] is missing")?;
    let mut problems = Vec::new();
    for entry in fs::read_dir(root.join("crates"))? {
        let path = entry?.path().join("Cargo.toml");
        if !path.is_file() {
            continue;
        }
        let member: Table = toml::from_str(&read(&path)?)?;
        let lints = member.get("lints").and_then(Value::as_table);
        if !lints.is_some_and(|table| inherits(table, profile)) {
            problems.push(format!(
                "{}: [lints] workspace = true missing",
                path.strip_prefix(root)?.display()
            ));
        }
    }
    problems.sort();
    Ok(Verdict::of(
        "b: every member inherits the profile",
        problems,
    ))
}

/// (c) The lint tables of the fuzz workspace equal the root ones.
///
/// # Errors
///
/// Fails when the manifest cannot be read or a table is missing.
pub(crate) fn fuzz_equals_root(root: &Path, manifest: &str) -> Result<Verdict, BoxError> {
    let path = root.join("fuzz/Cargo.toml");
    if !path.is_file() {
        return Ok(Verdict::skipped("c: fuzz tables == root tables, no fuzz/"));
    }
    Ok(Verdict::of(
        "c: fuzz tables == root tables",
        differences(manifest, &read(&path)?)?,
    ))
}
