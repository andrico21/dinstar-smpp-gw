//! Every check once with a right tree and with each mistake it has to find.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use std::{ffi::OsString, fs, path::Path};

use tempfile::TempDir;

use crate::{BoxError, guidelines_dir, read, tables, verdict::Verdict};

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

/// Pins the printed form of the three results.
#[test]
fn verdicts_are_printed() {
    let passed = Verdict::of("a: x", Vec::new());
    assert_eq!(passed.to_string(), "PASS (a: x)", "no problem");
    assert!(!passed.failed(), "it passed");
    let failed = Verdict::of("b: y", vec!["one".to_owned(), "two".to_owned()]);
    assert_eq!(failed.to_string(), "FAIL (b: y)\n  one\n  two", "problems");
    assert!(failed.failed(), "a problem fails the check");
    let skipped = Verdict::skipped("c: z");
    assert_eq!(skipped.to_string(), "SKIP (c: z)", "nothing to check");
    assert!(!skipped.failed(), "a skipped check passes");
}

/// Pins that a skipped check prints `SKIP` and does not fail the run, the
/// third word the module doc of `main.rs` names.
#[test]
fn a_skipped_check_does_not_fail_the_run() -> Result<(), BoxError> {
    let verdicts = [
        Verdict::of("a: x", Vec::new()),
        Verdict::skipped("c: z, no fuzz/"),
    ];
    assert!(
        !verdicts.iter().any(Verdict::failed),
        "the run exits with success"
    );
    assert_eq!(
        verdicts.get(1).ok_or("the skipped verdict")?.to_string(),
        "SKIP (c: z, no fuzz/)",
        "it prints SKIP"
    );
    Ok(())
}

/// (a) A difference in any table is found.
#[test]
fn root_tables_equal_the_profile() -> Result<(), BoxError> {
    let guidelines = format!("text\n```toml\n{PROFILE}```\n[other]\n");
    assert!(
        !tables::root_equals_profile(PROFILE, &guidelines)?.failed(),
        "equal tables pass"
    );
    for (line, table) in [
        ("missing_docs = \"deny\"", "rust"),
        ("all = \"deny\"", "rustdoc"),
        ("panic = \"deny\"", "clippy"),
        ("default = \"deny\"", "cargo"),
    ] {
        let changed = PROFILE.replace(line, "# gone");
        assert_eq!(
            tables::root_equals_profile(&changed, &guidelines)?.to_string(),
            format!(
                "FAIL (a: root lint tables == guideline profile)\n  [workspace.lints.{table}] differs"
            ),
            "the table {table}"
        );
    }
    Ok(())
}

/// (a) The comparison is exact: a changed comment is a difference, too.
#[test]
fn root_tables_are_compared_verbatim() -> Result<(), BoxError> {
    let commented = PROFILE.replace("panic = ", "# A comment.\npanic = ");
    assert!(
        tables::root_equals_profile(&commented, PROFILE)?.failed(),
        "a comment more"
    );
    Ok(())
}

/// A missing table is an error, not a difference.
#[test]
fn a_missing_table_is_an_error() {
    let less = PROFILE.replace("[workspace.lints.cargo]", "");
    assert!(
        tables::root_equals_profile(&less, PROFILE).is_err(),
        "missing in the manifest"
    );
    assert!(
        tables::root_equals_profile(PROFILE, &less).is_err(),
        "missing in the guidelines"
    );
}

/// The guidelines are where the variable says, else in the home directory.
#[test]
fn the_guidelines_have_a_default_place() {
    let home = || Some(OsString::from("/home/x"));
    assert_eq!(
        guidelines_dir(Some(OsString::from("/g")), home()),
        Path::new("/g"),
        "configured"
    );
    assert_eq!(
        guidelines_dir(None, home()),
        Path::new("/home/x/rust-guidelines"),
        "the default"
    );
}

/// Pins that without `RUST_GUIDELINES_DIR` the guidelines are read from
/// `rust-guidelines/RUST_GUIDELINES.md` in the home directory, the default
/// the module doc of `main.rs` names.
#[test]
fn the_default_guidelines_file_is_read() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(temp.path(), "rust-guidelines/RUST_GUIDELINES.md", PROFILE)?;
    let directory = guidelines_dir(None, Some(OsString::from(temp.path())));
    assert_eq!(
        read(&directory.join("RUST_GUIDELINES.md"))?,
        PROFILE,
        "the default place is read"
    );
    Ok(())
}

/// (b) A member inherits the profile or has equal tables of its own.
#[test]
fn members_inherit_the_profile() -> Result<(), BoxError> {
    let bad = "FAIL (b: every member inherits the profile)\n  crates/one/Cargo.toml: [lints] workspace = true missing";
    let good = "PASS (b: every member inherits the profile)";
    let temp = TempDir::new()?;
    for (lints, expected) in [
        ("[lints]\nworkspace = true\n".to_owned(), good),
        (OWN_TABLES.to_owned(), good),
        (String::new(), bad),
        ("[lints]\nworkspace = false\n".to_owned(), bad),
        (OWN_TABLES.replace("panic = \"deny\"", ""), bad),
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
    Ok(())
}

/// (c) The fuzz workspace has the same tables; without it nothing is checked.
#[test]
fn fuzz_tables_equal_the_root() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    assert_eq!(
        tables::fuzz_equals_root(temp.path(), PROFILE)?.to_string(),
        "SKIP (c: fuzz tables == root tables, no fuzz/)",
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
        "FAIL (c: fuzz tables == root tables)\n  [workspace.lints.clippy] differs",
        "a changed level"
    );
    Ok(())
}
