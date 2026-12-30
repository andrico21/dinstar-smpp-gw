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
unsafe_code = \"forbid\"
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
    let passed = Verdict::of("a: x", Vec::new());
    assert_eq!(passed.to_string(), "PASS (a: x)", "no problems");
    assert!(!passed.failed(), "no problem passes the check");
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
        (OWN_TABLES.replace("unsafe_code = \"forbid\"", ""), bad),
        (
            OWN_TABLES.replace("unsafe_code = \"forbid\"", "unsafe_code = \"deny\""),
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

/// (d) An attribute over several lines, one inside `cfg_attr` and one in a
/// function are found as well; a comment and a string are none.
#[test]
fn hidden_allow_attributes_are_found() -> Result<(), BoxError> {
    let word = "allow";
    for (text, line) in [
        (
            format!("#[\n    {word}(\n        unused\n    )\n]\nfn one() {{}}\n"),
            2_u32,
        ),
        (
            format!("#[cfg_attr(test, {word}(unused))]\nfn one() {{}}\n"),
            1_u32,
        ),
        (
            format!(
                "#![cfg_attr(\n    not(test),\n    deny(missing_docs),\n    {word}(unused)\n)]\n"
            ),
            4_u32,
        ),
        (
            format!("fn one() {{\n    #[{word}(unused)]\n    let x = 1;\n}}\n"),
            2_u32,
        ),
        (format!("# [ {word} (unused) ]\nfn one() {{}}\n"), 1_u32),
    ] {
        let temp = TempDir::new()?;
        write(temp.path(), "crates/one/src/a.rs", &text)?;
        let verdict = attributes::no_allow(temp.path())?.to_string();
        assert!(
            verdict.starts_with("FAIL")
                && verdict.contains(&format!("\n  crates/one/src/a.rs:{line}: ")),
            "{text}: {verdict}"
        );
    }
    let temp = TempDir::new()?;
    let text = format!(
        "// #[{word}(unused)]\n/// #[{word}(unused)]\nfn {word}(x: [u8; 1]) -> &'static str {{\n    {word}(x);\n    \"#[{word}(unused)]\"\n}}\n"
    );
    write(temp.path(), "crates/one/src/a.rs", &text)?;
    assert!(!attributes::no_allow(temp.path())?.failed(), "{text}");
    Ok(())
}

/// (d) and (f) A path segment named `allow` or `expect` is no attribute:
/// only the attribute itself counts.
#[test]
fn a_path_segment_is_no_attribute() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &format!(
            "#[dinstar::{word}(unused)]\nfn one() {{}}\n",
            word = "allow"
        ),
    )?;
    assert_eq!(
        attributes::no_allow(temp.path())?.to_string(),
        "PASS (d: no allow attributes in crates/ fuzz/)",
        "a path segment"
    );
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &format!(
            "#[cfg::{word}(dead_code)]\nfn one() {{}}\n",
            word = "expect"
        ),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (0 occurrences))",
        "a path segment"
    );
    Ok(())
}

/// A file that is not Rust is an error, not a file without attributes.
#[test]
fn a_file_that_is_not_rust_is_an_error() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(temp.path(), "crates/one/src/a.rs", "fn one( {}\n")?;
    assert!(attributes::no_allow(temp.path()).is_err(), "check (d)");
    assert!(
        attributes::expects_are_approved(temp.path(), TODAY).is_err(),
        "check (f)"
    );
    Ok(())
}

/// (f) A list over several lines is read like one in a line, also inside
/// `cfg_attr`: every lint in it needs an approval.
#[test]
fn expects_over_several_lines_are_read() -> Result<(), BoxError> {
    for (lints, passes) in [
        ("clippy::panic", true),
        ("clippy::panic_in_result_fn", false),
        ("clippy::panic,\n    dead_code", false),
        ("dead_code", false),
    ] {
        let list = format!("\n    {lints},\n    reason = \"x\"\n");
        let inner = format!("#![cfg_attr(\n    test,\n    {}({list})\n)]", "expect");
        for text in [expecting(&list), inner] {
            let temp = TempDir::new()?;
            write(temp.path(), "docs/exceptions.toml", REGISTER)?;
            write(temp.path(), "crates/one/src/a.rs", &text)?;
            let verdict = attributes::expects_are_approved(temp.path(), TODAY)?;
            assert_eq!(!verdict.failed(), passes, "{text}: {verdict}");
        }
    }
    Ok(())
}

/// (f) An entry with places approves exactly the number of attributes it
/// names in each file: one more, one less and another file are found.
#[test]
fn places_are_counted() -> Result<(), BoxError> {
    let register = format!(
        "{}\n[entry.places]\n\"crates/one/src/a.rs\" = 2\n",
        REGISTER.replace("clippy::panic", "dead_code")
    );
    let one = format!(
        "{}\nfn one() {{}}\n",
        expecting("\n    dead_code,\n    reason = \"x\"\n")
    );
    for (first, second, problem) in [
        (2, 0, None),
        (
            3,
            0,
            Some("a.rs: dead_code: 2 approved, 3 found, lines [1, 6, 11]"),
        ),
        (
            1,
            0,
            Some("a.rs: dead_code: 2 approved, 1 found, lines [1]"),
        ),
        (
            2,
            1,
            Some("b.rs: dead_code: 0 approved, 1 found, lines [1]"),
        ),
    ] {
        let temp = TempDir::new()?;
        write(temp.path(), "docs/exceptions.toml", &register)?;
        write(temp.path(), "crates/one/src/a.rs", &one.repeat(first))?;
        write(temp.path(), "crates/one/src/b.rs", &one.repeat(second))?;
        let verdict = attributes::expects_are_approved(temp.path(), TODAY)?.to_string();
        let name = format!("(f: expect gate ({} occurrences))", first + second);
        assert_eq!(
            verdict,
            problem.map_or_else(
                || format!("PASS {name}"),
                |text| format!("FAIL {name}\n  crates/one/src/{text}")
            ),
            "{first} and {second}"
        );
    }
    Ok(())
}

/// (f) A plain entry and a places entry that approve the same lint in one
/// file: the attribute is counted once, against the places entry.
#[test]
fn a_plain_and_a_places_entry_count_one_attribute() -> Result<(), BoxError> {
    let register = format!(
        "{}\n[[entry]]\nid = \"OR-2\"\nlocation = \"crates/one/src/a.rs\"\nlint_or_item = \"dead_code\"\nowner_ruling_date = \"2026-12-30\"\n[entry.places]\n\"crates/one/src/a.rs\" = 1\n",
        REGISTER.replace("clippy::panic", "dead_code")
    );
    let temp = TempDir::new()?;
    write(temp.path(), "docs/exceptions.toml", &register)?;
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &format!(
            "{}\nfn one() {{}}\n",
            expecting("\n    dead_code,\n    reason = \"x\"\n")
        ),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (1 occurrences))",
        "one attribute, one places entry"
    );
    Ok(())
}

/// (f) A `[entry.places]` value that is not an integer is named, not read
/// as 0.
#[test]
fn a_places_value_that_is_not_an_integer_is_named() -> Result<(), BoxError> {
    let register = format!(
        "{}\n[entry.places]\n\"crates/one/src/a.rs\" = \"2\"\n",
        REGISTER.replace("clippy::panic", "dead_code")
    );
    let temp = TempDir::new()?;
    write(temp.path(), "docs/exceptions.toml", &register)?;
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &format!(
            "{}\nfn one() {{}}\n",
            expecting("\n    dead_code,\n    reason = \"x\"\n")
        ),
    )?;
    let verdict = attributes::expects_are_approved(temp.path(), TODAY)?.to_string();
    assert!(
        verdict.contains("OR-1: places of crates/one/src/a.rs is not an integer: \"2\""),
        "{verdict}"
    );
    assert!(
        verdict.contains("crates/one/src/a.rs: dead_code: 0 approved, 1 found, lines [1]"),
        "{verdict}"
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

/// (f) A list without a lint is a problem; a call of a function with the
/// same name is no attribute.
#[test]
fn a_list_needs_a_lint() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(
        temp.path(),
        "crates/one/src/b.rs",
        &format!("fn one() {{\n    f().{}(\"text\");\n}}\n", "expect"),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (0 occurrences))",
        "a call"
    );
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &expecting("reason = \"x\""),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "FAIL (f: expect gate (1 occurrences))\n  crates/one/src/a.rs:1: no lint is named",
        "only a reason"
    );
    write(
        temp.path(),
        "crates/one/src/a.rs",
        &expecting("rustfmt::*, reason = \"x\""),
    )?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "FAIL (f: expect gate (1 occurrences))\n  crates/one/src/a.rs: rustfmt::*: 0 approved, 1 found, lines [1]",
        "a lint-shaped name is no filter"
    );
    Ok(())
}

/// (f) Without any attribute the check passes.
#[test]
fn a_clean_tree_passes() -> Result<(), BoxError> {
    let temp = TempDir::new()?;
    write(temp.path(), "crates/one/src/a.rs", "fn main() {}\n")?;
    assert_eq!(
        attributes::expects_are_approved(temp.path(), TODAY)?.to_string(),
        "PASS (f: expect gate (0 occurrences))",
        "nothing to say"
    );
    Ok(())
}
