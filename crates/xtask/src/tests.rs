//! Every check once with a right tree and with each mistake it has to find.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use std::{ffi::OsString, fs, path::Path};

use jiff::civil::{Date, date};
use tempfile::TempDir;

use crate::{
    BoxError, attributes,
    complete::{self, KnownLints},
    guidelines_dir, read, tables,
    verdict::Verdict,
};

/// The day on which the checks run.
const TODAY: Date = date(2026, 12, 30);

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

/// A register with one approved entry for `clippy::panic` in `crates/one`.
const REGISTER: &str = "\
[[entry]]
id = \"OR-1\"
location = \"crates/one/**\"
lint_or_item = \"clippy::panic\"
owner_ruling_date = \"2026-12-30\"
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

/// An attribute with `list` in its parentheses. Built here, so that the real
/// check does not find it in this file.
fn expecting(list: &str) -> String {
    format!("#[{}({list})]", "expect")
}

/// Pins the printed form of the three results.
#[test]
fn verdicts_are_printed() {
    let passed = Verdict::of("a: x", Vec::new()).with_note("note".to_owned());
    assert_eq!(passed.to_string(), "PASS (a: x)\n  note", "a note");
    assert!(!passed.failed(), "a note is no problem");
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

/// (d) Both forms of the attribute are found in both directories.
#[test]
fn allow_attributes_are_found() -> Result<(), BoxError> {
    for (path, mark) in [
        ("crates/one/src/lib.rs", "#"),
        ("crates/one/tests/deep/two.rs", "#!"),
        ("fuzz/fuzz_targets/one.rs", "#"),
    ] {
        let temp = TempDir::new()?;
        write(temp.path(), "crates/one/src/main.rs", "fn main() {}\n")?;
        write(
            temp.path(),
            "fuzz/target/out.rs",
            &format!("#[{}(unused)]\n", "allow"),
        )?;
        assert!(
            !attributes::no_allow(temp.path())?.failed(),
            "a clean tree passes, build output does not count"
        );
        let attribute = format!("{mark}[{}(unused)]", "allow");
        write(temp.path(), path, &format!("//! Text.\n  {attribute}\n"))?;
        assert_eq!(
            attributes::no_allow(temp.path())?.to_string(),
            format!("FAIL (d: no allow attributes in crates/ fuzz/)\n  {path}:2: {attribute}"),
            "the file {path}"
        );
    }
    Ok(())
}

/// (e) A lint that nobody decided about, and an exclusion that is none.
#[test]
fn an_undecided_lint_is_found() -> Result<(), BoxError> {
    let names: Vec<String> = (0..26_u8)
        .map(|number| format!("made_up_{number}"))
        .collect();
    let rows: String = names
        .iter()
        .map(String::as_str)
        .chain([
            "clippy::exit",
            "cargo::cargo_one",
            "clippy::redundant_pub_crate",
        ])
        .chain(["unsafe_one"])
        .flat_map(|name| ["| `", name, "` | reason |\n"])
        .collect();
    let guidelines = format!("### Exclusions\n\n| Lint | Why |\n{rows}\n### Next\n| `x` | y |\n");
    let rustc = "  unsafe-one  allow  text\n  missing-docs  allow  text\n  dead-code  warn  text\n";
    let restriction = names
        .iter()
        .map(|name| format!("clippy::{}", name.replace('_', "-")))
        .chain(["clippy::exit".to_owned(), "clippy::panic".to_owned()])
        .collect::<Vec<_>>()
        .join(", ");
    let clippy = format!("  clippy::style  clippy::a\n  clippy::restriction  {restriction}\n");
    let cargo = "<h2 id=\"cargo_one\">x</h2><p>Group: <code class=\"a\">restriction</code>\
        <h2 id=\"cargo_two\">x</h2><p>Group: <code>style</code></main>";
    let known = KnownLints::new(rustc.to_owned(), clippy, cargo.to_owned());
    let verdict = |manifest: &str, text: &str| {
        complete::profile_is_complete(manifest, text, &known).map(|found| found.to_string())
    };
    let name = "(e: profile completeness == 29 exclusion names)";
    assert_eq!(
        verdict(PROFILE, &guidelines)?,
        format!("PASS {name}"),
        "complete"
    );
    assert_eq!(
        verdict(&PROFILE.replace("missing_docs", "# "), &guidelines)?,
        format!("FAIL {name}\n  neither in the profile nor excluded: missing_docs"),
        "a lint that nobody decided about"
    );
    assert_eq!(
        verdict(&format!("{PROFILE}exit = \"deny\"\n"), &guidelines)?,
        format!("FAIL {name}\n  excluded, but the profile sets it or it does not exist: exit"),
        "a lint that is excluded and set"
    );
    assert_eq!(
        verdict(
            PROFILE,
            &guidelines.replace("| `cargo::cargo_one` | reason |\n", "")
        )?,
        format!(
            "FAIL {name}\n  neither in the profile nor excluded: cargo_one\n  the exclusions table has 28 names, not 29"
        ),
        "a row less"
    );
    assert!(verdict(PROFILE, "no table").is_err(), "no exclusions table");
    Ok(())
}

/// (e) A dashed heading id, an indented lint line and a second-level heading
/// after the exclusions table are read as the guidelines and the manifest
/// write them.
#[test]
fn the_names_are_read_as_written() -> Result<(), BoxError> {
    let names: Vec<String> = (0..26_u8)
        .map(|number| format!("made_up_{number}"))
        .collect();
    let rows: String = names
        .iter()
        .map(String::as_str)
        .chain([
            "clippy::exit",
            "cargo::cargo-common-metadata",
            "clippy::redundant_pub_crate",
        ])
        .chain(["unsafe_one"])
        .flat_map(|name| ["| `", name, "` | reason |\n"])
        .collect();
    let guidelines = format!("### Exclusions\n\n| Lint | Why |\n{rows}\n## Next\n| `x` | y |\n");
    let rustc = "  unsafe-one  allow  text\n  missing-docs  allow  text\n  dead-code  warn  text\n";
    let restriction = names
        .iter()
        .map(|name| format!("clippy::{}", name.replace('_', "-")))
        .chain(["clippy::exit".to_owned(), "clippy::panic".to_owned()])
        .collect::<Vec<_>>()
        .join(", ");
    let clippy = format!("  clippy::style  clippy::a\n  clippy::restriction  {restriction}\n");
    let cargo = "<h2 id=\"cargo-common-metadata\">x</h2><p>Group: <code class=\"a\">restriction</code>\
        <h2 id=\"cargo_two\">x</h2><p>Group: <code>style</code></main>";
    let known = KnownLints::new(rustc.to_owned(), clippy, cargo.to_owned());
    let verdict = |manifest: &str, text: &str| {
        complete::profile_is_complete(manifest, text, &known).map(|found| found.to_string())
    };
    let name = "(e: profile completeness == 29 exclusion names)";
    assert_eq!(
        verdict(PROFILE, &guidelines)?,
        format!("PASS {name}"),
        "a dashed id and a second-level heading"
    );
    assert_eq!(
        verdict(
            &PROFILE.replace("missing_docs", "  missing_docs"),
            &guidelines
        )?,
        format!("PASS {name}"),
        "an indented lint line"
    );
    Ok(())
}

/// (f) What a source line needs to pass.
#[test]
fn unapproved_expects_are_found() -> Result<(), BoxError> {
    let sanctioned = "clippy::panic_in_result_fn, reason = \"a test fails by panicking\"";
    for (path, list, passes) in [
        ("crates/one/src/a.rs", sanctioned, true),
        ("fuzz/a.rs", sanctioned, true),
        (
            "crates/one/src/a.rs",
            "clippy::panic_in_result_fn, reason = \"x\"",
            false,
        ),
        (
            "crates/one/src/a.rs",
            "clippy::missing_panics_doc, clippy::missing_errors_doc, reason = \"test code is not rendered API documentation\"",
            true,
        ),
        (
            "crates/one/src/a.rs",
            "clippy::panic, reason = \"any (text)\"",
            true,
        ),
        (
            "crates/one2/src/a.rs",
            "clippy::panic, reason = \"x\"",
            false,
        ),
        (
            "crates/one/src/a.rs",
            "clippy::unwrap_used, reason = \"x\"",
            false,
        ),
        (
            "crates/one/src/a.rs",
            "clippy::panic, dead_code, reason = \"x\"",
            false,
        ),
    ] {
        let temp = TempDir::new()?;
        write(temp.path(), "docs/exceptions.toml", REGISTER)?;
        write(temp.path(), path, &format!("{}\n", expecting(list)))?;
        let verdict = attributes::expects_are_approved(temp.path(), TODAY)?;
        assert_eq!(!verdict.failed(), passes, "{path}: {list}: {verdict}");
        assert!(
            verdict.to_string().contains("(1 occurrences)"),
            "one attribute: {verdict}"
        );
    }
    Ok(())
}

/// (f) A list that goes on in the next line is counted, and it needs the
/// entry with the empty item.
#[test]
fn unread_expects_are_counted() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    let text = expecting("\n    dead_code,\n    reason = \"x\"\n");
    write(temp.path(), "crates/one/src/a.rs", &text)?;
    assert!(
        attributes::expects_are_approved(temp.path(), TODAY)?.failed(),
        "nothing covers it"
    );
    let register = REGISTER.replace("clippy::panic", "");
    write(temp.path(), "docs/exceptions.toml", &register)?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (1 occurrences))\n  1 of them go on in the next line and are not read",
        "covered and counted"
    );
    Ok(())
}

/// (f) An entry without a past day fails the check, also when unused.
#[test]
fn entries_need_a_ruling() -> Result<(), BoxError> {
    for (day, passes) in [
        ("2026-12-30", true),
        ("2026-12-31", false),
        ("PENDING", false),
        ("", false),
        ("20261216", false),
        ("2026-02-30", false),
    ] {
        let temp = TempDir::new()?;
        let register = REGISTER.replace("2026-12-30", day);
        write(temp.path(), "docs/exceptions.toml", &register)?;
        let verdict = attributes::expects_are_approved(temp.path(), TODAY)?;
        assert_eq!(!verdict.failed(), passes, "the day {day:?}: {verdict}");
    }
    Ok(())
}

/// (f) A list that closes on its line is read, also when it holds no
/// lint-shaped entry: it is not counted as going on in the next line.
#[test]
fn closed_lists_are_read() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    let register = REGISTER.replace("clippy::panic", "");
    write(temp.path(), "docs/exceptions.toml", &register)?;
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &format!("{}\n", expecting("rustfmt::*, reason = \"x\"")),
    )?;
    write(
        temp.path(),
        "crates/one/src/b.rs",
        &format!("let x = f().{}(\"text\");\n", "expect"),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (2 occurrences))",
        "both lists close on their line, no note"
    );
    Ok(())
}

/// (f) Without any attribute the check prints no note.
#[test]
fn a_clean_tree_prints_no_note() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(temp.path(), "crates/one/src/a.rs", "fn main() {}\n")?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (0 occurrences))",
        "nothing to say"
    );
    Ok(())
}
