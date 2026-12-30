//! Every check once with a right tree and with each mistake it has to find.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use std::{fs, path::Path};

use tempfile::TempDir;

use crate::{BoxError, Fail, attempt, guidelines_dir, lint_policy, tables, verdict::Verdict};

/// Four small lint tables.
const PROFILE: &str = "\
[workspace.lints.rust]
unsafe_code = \"forbid\"
missing_docs = \"deny\"

[workspace.lints.rustdoc]
all = \"deny\"

[workspace.lints.clippy]
panic = \"deny\"

[workspace.lints.cargo]
default = \"deny\"
";

/// The same tables in a member that does not inherit them.
const OWN_TABLES: &str = "\
[package]
name = \"one\"

[lints.rust]
unsafe_code = \"deny\"
missing_docs = \"deny\"
[lints.rustdoc]
all = \"deny\"
[lints.clippy]
panic = \"deny\"
[lints.cargo]
default = \"deny\"
";

/// Writes `text` into `path` below `root`.
///
/// # Errors
///
/// Fails when the file cannot be written.
fn write(root: &Path, path: &str, text: &str) -> Result<(), BoxError> {
    let file = root.join(path);
    fs::create_dir_all(file.parent().ok_or("a file has a directory")?)?;
    fs::write(file, text)?;
    Ok(())
}

/// Pins the printed form of the results: `PASS` or `FAIL` only, a skipped
/// check prints `PASS`, and a failed check lists its problems.
#[test]
fn verdicts_are_printed() {
    let passed = Verdict::of("a: x", Vec::new());
    assert_eq!(
        passed.to_string(),
        "PASS (a: x)",
        "a check without problems"
    );
    assert!(!passed.failed(), "a passed check does not fail");
    let failed = Verdict::of("b: y", vec!["one".to_owned(), "two".to_owned()]);
    assert_eq!(failed.to_string(), "FAIL (b: y)\n  one\n  two", "problems");
    assert!(failed.failed(), "a problem fails the check");
    let skipped = Verdict::skipped("c: z".to_owned());
    assert_eq!(skipped.to_string(), "PASS (c: z)", "nothing to check");
    assert!(!skipped.failed(), "a skipped check passes");
}

/// Pins that an error prints as a plain sentence, without the quotes that
/// `String`'s `Debug` would add.
#[test]
fn errors_print_without_quotes() {
    let error = Fail("usage: cargo xtask lint-policy".to_owned());
    assert_eq!(error.to_string(), "usage: cargo xtask lint-policy");
}

/// Pins that a check which cannot be made becomes a `FAIL` verdict that
/// names the error, and that the other checks keep their verdicts.
#[test]
fn an_error_keeps_the_other_verdicts() -> Result<(), BoxError> {
    let verdict = attempt("a: x", || Err(BoxError::from("broken")));
    assert_eq!(
        verdict.to_string(),
        "FAIL (a: x)\n  the check cannot be made: broken"
    );
    let temp = TempDir::new()?;
    write(temp.path(), "Cargo.toml", PROFILE)?;
    write(
        temp.path(),
        "crates/one/Cargo.toml",
        "[package]\nname = \"one\"\n\n[lints]\nworkspace = true\n",
    )?;
    let verdicts = lint_policy(temp.path())?;
    assert_eq!(verdicts.len(), 3, "every check has a verdict");
    let (first, second, third) = (
        verdicts.first().ok_or("check (a) is missing")?,
        verdicts.get(1).ok_or("check (b) is missing")?,
        verdicts.get(2).ok_or("check (c) is missing")?,
    );
    assert!(
        first.failed() && first.to_string().contains("RUST_GUIDELINES.md"),
        "the broken check fails with its error: {first}"
    );
    assert!(
        !second.failed(),
        "the member check keeps its verdict: {second}"
    );
    assert!(!third.failed(), "the fuzz check keeps its verdict: {third}");
    Ok(())
}

/// Pins that the guidelines directory is `$RUST_GUIDELINES_DIR` when set,
/// else the `rust-guidelines` checkout beside the repository, and that the
/// pointer file must name a commit.
#[test]
fn guidelines_dir_needs_no_path_of_one_machine() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    let root = temp.path().join("repo");
    write(
        &root,
        "RUST_GUIDELINES.md",
        "# Rust guidelines\n\nPinned at commit\n`65dd1ab8e040995bbc55c60617e524dcacb50d28`\n",
    )?;
    let directory = guidelines_dir(&root)?;
    assert!(
        directory.ends_with("rust-guidelines"),
        "the default is the checkout beside the repository: {}",
        directory.display()
    );
    write(
        &root,
        "RUST_GUIDELINES.md",
        "# Rust guidelines\n\nNo commit pinned.\n",
    )?;
    let unpinned = guidelines_dir(&root)
        .err()
        .ok_or("a pointer without a commit must fail")?;
    assert_eq!(
        unpinned.to_string(),
        "no pinned guideline commit in RUST_GUIDELINES.md"
    );
    let no_pointer = guidelines_dir(temp.path())
        .err()
        .ok_or("a missing pointer must fail")?;
    assert!(
        no_pointer.to_string().contains("RUST_GUIDELINES.md"),
        "the error names the pointer file: {no_pointer}"
    );
    Ok(())
}

/// Pins that (a) compares the lint entries only: comments and blank lines
/// inside a table do not make it differ, and a real difference names the
/// lines.
#[test]
fn root_tables_compare_entries_not_formatting() -> Result<(), BoxError> {
    let guidelines = format!("text\n```toml\n{PROFILE}```\n[other]\n");
    assert!(
        !tables::root_equals_profile(PROFILE, &guidelines)?.failed(),
        "equal tables pass"
    );
    let commented = PROFILE.replace(
        "[workspace.lints.rustdoc]",
        "# Plan \u{a7}R3.4: warnings are errors everywhere\n\n[workspace.lints.rustdoc]",
    );
    assert!(
        !tables::root_equals_profile(&commented, &guidelines)?.failed(),
        "a comment and a blank line are no difference"
    );
    let changed = PROFILE.replace("missing_docs = \"deny\"", "missing_docs = \"warn\"");
    assert_eq!(
        tables::root_equals_profile(&changed, &guidelines)?.to_string(),
        "FAIL (a: root lint tables == guideline profile)\n  [workspace.lints.rust] differs\n  \
         only in the left text: missing_docs = \"warn\"\n  \
         only in the right text: missing_docs = \"deny\"",
        "the differing lines are named"
    );
    let less = PROFILE.replace("[workspace.lints.cargo]", "");
    assert!(
        tables::root_equals_profile(&less, &guidelines).is_err(),
        "a missing table is an error"
    );
    Ok(())
}

/// Pins that (b) accepts `workspace = true`, equal tables of its own, and
/// the `unsafe_code = "deny"` downgrade only for the binary crate; every
/// other problem names the manifest and the real cause.
#[test]
fn members_inherit_the_profile() -> Result<(), BoxError> {
    let bad = "FAIL (b: every member inherits the profile)\n  \
               crates/one/Cargo.toml: [lints] workspace = true missing or its tables differ \
               from the profile";
    let good = "PASS (b: every member inherits the profile)";
    let temp = TempDir::new()?;
    for (lints, expected) in [
        (
            "[package]\nname = \"one\"\n\n[lints]\nworkspace = true\n".to_owned(),
            good,
        ),
        (OWN_TABLES.to_owned(), bad),
        (
            OWN_TABLES.replace("unsafe_code = \"deny\"", "unsafe_code = \"forbid\""),
            good,
        ),
        ("[package]\nname = \"one\"\n".to_owned(), bad),
        (
            "[package]\nname = \"one\"\n\n[lints]\nworkspace = false\n".to_owned(),
            bad,
        ),
        (
            OWN_TABLES.replace("panic = \"deny\"", "panic = \"warn\""),
            bad,
        ),
        (OWN_TABLES.replace("unsafe_code = \"deny\"", ""), bad),
        (
            OWN_TABLES.replace("unsafe_code = \"deny\"", "unsafe_code = \"allow\""),
            bad,
        ),
    ] {
        write(temp.path(), "crates/one/Cargo.toml", &lints)?;
        assert_eq!(
            tables::members_inherit(temp.path(), PROFILE)?.to_string(),
            expected,
            "the member with {lints:?}"
        );
    }
    write(
        temp.path(),
        "crates/dinstar-smpp-gw/Cargo.toml",
        &OWN_TABLES.replace("name = \"one\"", "name = \"dinstar-smpp-gw\""),
    )?;
    write(
        temp.path(),
        "crates/one/Cargo.toml",
        &OWN_TABLES.replace("unsafe_code = \"deny\"", "unsafe_code = \"forbid\""),
    )?;
    let verdict = tables::members_inherit(temp.path(), PROFILE)?;
    assert!(
        !verdict.failed(),
        "the binary crate may lower unsafe_code to deny, another member may not: {verdict}"
    );
    Ok(())
}

/// Pins that (c) compares the fuzz tables with the root ones and prints a
/// `PASS` line without a `fuzz/` directory.
#[test]
fn fuzz_tables_equal_the_root() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    assert_eq!(
        tables::fuzz_equals_root(temp.path(), PROFILE)?.to_string(),
        "PASS (c: fuzz tables == root tables, no fuzz/)",
        "without fuzz/"
    );
    write(temp.path(), "fuzz/Cargo.toml", PROFILE)?;
    assert!(
        !tables::fuzz_equals_root(temp.path(), PROFILE)?.failed(),
        "equal tables pass"
    );
    let changed = PROFILE.replace("panic = \"deny\"", "panic = \"warn\"");
    write(temp.path(), "fuzz/Cargo.toml", &changed)?;
    assert_eq!(
        tables::fuzz_equals_root(temp.path(), PROFILE)?.to_string(),
        "FAIL (c: fuzz tables == root tables)\n  [workspace.lints.clippy] differs\n  \
         only in the left text: panic = \"deny\"\n  \
         only in the right text: panic = \"warn\"",
        "a changed level"
    );
    Ok(())
}
