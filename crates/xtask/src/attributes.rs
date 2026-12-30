//! Checks (d) and (f): the lint attributes in the source files.

use std::{fs, path::Path};

use jiff::civil::Date;
use toml::Table;

use crate::{BoxError, read, verdict::Verdict};

/// The start of an attribute that check (d) forbids. Split, so that this
/// file does not contain it.
const ALLOW: [&str; 2] = [concat!("#", "[allow("), concat!("#", "![allow(")];

/// The start of the list of an attribute that check (f) reads.
const EXPECT: &str = concat!("expect", "(");

/// The register item that covers the sanctioned lint sets with any reason.
const SANCTIONED_ITEM: &str = "sanctioned core \u{A7}9 expect forms";

/// The sanctioned forms (plan section R3.6): the lints, sorted and joined
/// with commas, and the exact reason.
const SANCTIONED: [(&str, &str); 5] = [
    (
        "clippy::missing_errors_doc,clippy::missing_panics_doc",
        "test code is not rendered API documentation",
    ),
    (
        "clippy::missing_errors_doc,clippy::missing_panics_doc,clippy::too_long_first_doc_paragraph",
        "test code is not rendered API documentation",
    ),
    ("clippy::panic_in_result_fn", "a test fails by panicking"),
    (
        "missing_copy_implementations",
        "secret material must not be implicitly copied",
    ),
    ("clippy::pub_use", "public facade"),
];

/// One line of a source file.
struct Line {
    /// The path below the workspace root.
    file: String,
    /// The number, from 1.
    number: usize,
    /// The text.
    text: String,
}

/// Collects the lines of the Rust files below `directory`, in the order of
/// the names, without build output.
///
/// # Errors
///
/// Fails when a directory or file cannot be read.
fn collect(root: &Path, directory: &Path, lines: &mut Vec<Line>) -> Result<(), BoxError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        paths.push(entry?.path());
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if !path.ends_with("target") {
                collect(root, &path, lines)?;
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let file = path.strip_prefix(root)?.display().to_string();
            lines.extend(read(&path)?.lines().zip(1..).map(|(text, number)| Line {
                file: file.clone(),
                number,
                text: text.to_owned(),
            }));
        } else {
            // Not a source file.
        }
    }
    Ok(())
}

/// The lines of all Rust files in `crates/` and `fuzz/`.
///
/// # Errors
///
/// Fails when a directory or file cannot be read.
fn source_lines(root: &Path) -> Result<Vec<Line>, BoxError> {
    let mut lines = Vec::new();
    for name in ["crates", "fuzz"] {
        let directory = root.join(name);
        if directory.is_dir() {
            collect(root, &directory, &mut lines)?;
        }
    }
    Ok(lines)
}

/// (d) No attribute in `crates/` and `fuzz/` switches a lint off.
///
/// # Errors
///
/// Fails when a file cannot be read.
pub(crate) fn no_allow(root: &Path) -> Result<Verdict, BoxError> {
    let problems = source_lines(root)?
        .iter()
        .filter(|line| ALLOW.iter().any(|start| line.text.contains(start)))
        .map(|line| format!("{}:{}: {}", line.file, line.number, line.text.trim()))
        .collect();
    Ok(Verdict::of(
        "d: no allow attributes in crates/ fuzz/",
        problems,
    ))
}

/// The text up to the parenthesis that closes the list, and whether that
/// parenthesis is on this line.
fn list_body(text: &str) -> (String, bool) {
    let mut depth = 1_usize;
    let body: String = text
        .chars()
        .take_while(|found| {
            match found {
                '(' => depth = depth.saturating_add(1),
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth > 0
        })
        .collect();
    (body, depth == 0)
}

/// Whether `name` is a lint: `name` or `tool::name`.
fn is_lint(name: &str) -> bool {
    name.split("::").all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|found| found.is_ascii_lowercase() || found.is_ascii_digit() || found == '_')
    })
}

/// The lints (sorted, joined with commas), the reason and the flag whether
/// the list goes on in the next line, of every list in one line.
///
/// A list that goes on in the next line has neither lints nor reason: the
/// register entry with the empty item stands for these.
fn expects(line: &str) -> Vec<(String, String, bool)> {
    line.split(EXPECT)
        .skip(1)
        .map(|rest| {
            let (body, closed) = list_body(rest);
            let (names, tail) = body.split_once("reason").unwrap_or((&body, ""));
            let mut lints: Vec<&str> = names
                .split(',')
                .map(str::trim)
                .filter(|name| is_lint(name))
                .collect();
            lints.sort_unstable();
            let reason = tail
                .split_once('"')
                .and_then(|(_equals, text)| text.rsplit_once('"'))
                .map_or("", |(text, _end)| text);
            (lints.join(","), reason.to_owned(), !closed)
        })
        .collect()
}

/// An entry of `docs/exceptions.toml`, as far as check (f) needs it.
struct Entry {
    /// The number of the entry.
    id: String,
    /// A file, or a directory with `/**`.
    location: String,
    /// The lint, or lints, it approves.
    item: String,
    /// Whether the date of the approval is a day up to today.
    approved: bool,
}

impl Entry {
    /// Reads one entry; a missing field is empty.
    fn new(table: &Table, today: Date) -> Self {
        let field = |name: &str| {
            table
                .get(name)
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let date = field("owner_ruling_date");
        Self {
            id: field("id"),
            location: field("location"),
            item: field("lint_or_item"),
            approved: date
                .parse::<Date>()
                .is_ok_and(|day| day <= today && day.to_string() == date),
        }
    }

    /// Whether the entry approves `lints` in `file`.
    fn covers(&self, file: &str, lints: &str) -> bool {
        let place = self.location == file
            || self
                .location
                .strip_suffix("**")
                .is_some_and(|directory| directory.ends_with('/') && file.starts_with(directory));
        let item = self.item == lints
            || (self.item == SANCTIONED_ITEM && SANCTIONED.iter().any(|(form, _)| *form == lints));
        self.approved && place && item
    }
}

/// The entries of the register; none without the file.
///
/// # Errors
///
/// Fails when the register cannot be read.
fn register(root: &Path, today: Date) -> Result<Vec<Entry>, BoxError> {
    let path = root.join("docs/exceptions.toml");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let document: Table = toml::from_str(&read(&path)?)?;
    Ok(document
        .get("entry")
        .and_then(|entries| entries.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_table())
        .map(|entry| Entry::new(entry, today))
        .collect())
}

/// (f) Every attribute that expects a lint has a sanctioned form or an
/// approved entry in the register, and no entry waits for its approval.
///
/// # Errors
///
/// Fails when a file cannot be read.
pub(crate) fn expects_are_approved(root: &Path, today: Date) -> Result<Verdict, BoxError> {
    let entries = register(root, today)?;
    let mut problems: Vec<String> = entries
        .iter()
        .filter(|entry| !entry.approved)
        .map(|entry| format!("{}: owner_ruling_date is not a past day", entry.id))
        .collect();
    let mut total = 0_usize;
    let mut unread = 0_usize;
    for line in source_lines(root)? {
        for (lints, reason, goes_on) in expects(&line.text) {
            total = total.saturating_add(1);
            if goes_on {
                unread = unread.saturating_add(1);
            }
            let approved = SANCTIONED.contains(&(&lints, &reason))
                || entries.iter().any(|entry| entry.covers(&line.file, &lints));
            if !approved {
                problems.push(format!(
                    "{}:{}: {lints}, reason \"{reason}\"",
                    line.file, line.number
                ));
            }
        }
    }
    let verdict = Verdict::of(format!("f: expect gate ({total} occurrences)"), problems);
    if unread == 0 {
        return Ok(verdict);
    }
    Ok(verdict.with_note(format!(
        "{unread} of them go on in the next line and are not read"
    )))
}
