//! Checks (a) to (c): the four lint tables are the same everywhere.

use std::{fs, path::Path};

use toml::{Table, Value};

use crate::{BoxError, read, verdict::Verdict};

/// The lint tables of the profile.
const TABLES: [&str; 4] = ["rust", "rustdoc", "clippy", "cargo"];

/// The name of check (a).
pub(crate) const ROOT_VS_PROFILE: &str = "a: root lint tables == guideline profile";

/// The name of check (b).
pub(crate) const MEMBERS_INHERIT: &str = "b: every member inherits the profile";

/// The name of check (c).
pub(crate) const FUZZ_VS_ROOT: &str = "c: fuzz tables == root tables";

/// The crate that owns the binary: its integration tests lower `unsafe_code`
/// from `forbid` to `deny` for the edition-2024 `std::env::set_var`, so only
/// it may set that level.
const BINARY_CRATE: &str = "dinstar-smpp-gw";

/// The crate name of a member manifest, read from its `[package]` table.
///
/// # Errors
///
/// Fails when the manifest has no `[package]` or no `name`.
fn package_name(member: &Table) -> Result<String, BoxError> {
    member
        .get("package")
        .and_then(Value::as_table)
        .and_then(|package| package.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| BoxError::from("[package] name is missing"))
}

/// The `unsafe_code` level a member may set: `deny` only for the binary
/// crate, `forbid` everywhere else.
///
/// # Errors
///
/// Fails when the member has no package name.
fn allowed_unsafe_code(member: &Table) -> Result<&'static str, BoxError> {
    Ok(if package_name(member)? == BINARY_CRATE {
        "deny"
    } else {
        "forbid"
    })
}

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

/// The lines of one table without the comments and the blank lines: only
/// the lint entries take part in the comparison.
///
/// # Errors
///
/// Fails when the table is missing.
fn lint_entries(text: &str, name: &str) -> Result<Vec<String>, BoxError> {
    Ok(lint_table(text, name)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

/// A line for every lint table that differs between two texts, naming the
/// lines that differ.
///
/// # Errors
///
/// Fails when a table is missing.
fn differences(left: &str, right: &str) -> Result<Vec<String>, BoxError> {
    let mut found = Vec::new();
    for name in TABLES {
        let left_entries = lint_entries(left, name)?;
        let right_entries = lint_entries(right, name)?;
        if left_entries != right_entries {
            found.push(format!("[workspace.lints.{name}] differs"));
            for line in left_entries
                .iter()
                .filter(|line| !right_entries.contains(line))
            {
                found.push(format!("only in the left text: {line}"));
            }
            for line in right_entries
                .iter()
                .filter(|line| !left_entries.contains(line))
            {
                found.push(format!("only in the right text: {line}"));
            }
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
        ROOT_VS_PROFILE,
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
/// tables equal the profile.
///
/// Only the binary crate may set `unsafe_code` to `deny` there instead of
/// `forbid`: a test of the binary needs an exception from it; every other
/// member keeps the profile level.
///
/// # Errors
///
/// Fails when the member has no package name.
fn inherits(lints: &Table, profile: &Table, member: &Table) -> Result<bool, BoxError> {
    if lints.get("workspace").and_then(Value::as_bool) == Some(true) {
        return Ok(true);
    }
    let level = lints
        .get("rust")
        .and_then(|rust| rust.get("unsafe_code"))
        .and_then(Value::as_str);
    Ok(level == Some(allowed_unsafe_code(member)?)
        && TABLES.iter().all(|name| {
            without_unsafe_code(lints.get(*name)) == without_unsafe_code(profile.get(*name))
        }))
}

/// (b) Every member manifest inherits the profile.
///
/// # Errors
///
/// Fails when a manifest cannot be read or a member has no package name.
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
        let inherits = match lints {
            Some(table) => inherits(table, profile, &member)?,
            None => false,
        };
        if !inherits {
            problems.push(format!(
                "{}: [lints] workspace = true missing or its tables differ from the profile",
                path.strip_prefix(root)?.display()
            ));
        }
    }
    problems.sort();
    Ok(Verdict::of(MEMBERS_INHERIT, problems))
}

/// (c) The lint tables of the fuzz workspace equal the root ones.
///
/// # Errors
///
/// Fails when the manifest cannot be read or a table is missing.
pub(crate) fn fuzz_equals_root(root: &Path, manifest: &str) -> Result<Verdict, BoxError> {
    let path = root.join("fuzz/Cargo.toml");
    if !path.is_file() {
        return Ok(Verdict::skipped(format!("{FUZZ_VS_ROOT}, no fuzz/")));
    }
    Ok(Verdict::of(
        FUZZ_VS_ROOT,
        differences(manifest, &read(&path)?)?,
    ))
}
