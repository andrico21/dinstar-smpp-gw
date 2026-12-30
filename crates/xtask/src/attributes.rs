//! Checks (d) and (f): the lint attributes in the source files.
//!
//! The files are read as Rust tokens, not as lines: an attribute may span
//! several lines or stand inside `cfg_attr`, and a comment or a string that
//! only looks like one does not count.

use alloc::collections::{BTreeMap, BTreeSet};
use std::{
    fs,
    path::{Path, PathBuf},
};

use jiff::civil::Date;
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use toml::Table;

use crate::{BoxError, read, verdict::Verdict};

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

/// The attribute `word(...)` that sets the level of lints.
struct Attribute {
    /// The path below the workspace root.
    file: String,
    /// The line of the word, from 1.
    line: usize,
    /// That line.
    text: String,
    /// The lints, sorted, without spaces.
    lints: Vec<String>,
    /// The reason; empty without one.
    reason: String,
}

/// Collects the paths of the Rust files below `directory`, in the order of
/// the names, without build output.
///
/// # Errors
///
/// Fails when a directory cannot be read.
fn collect(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), BoxError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        paths.push(entry?.path());
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if !path.ends_with("target") {
                collect(&path, files)?;
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        } else {
            // Not a source file.
        }
    }
    Ok(())
}

/// Every attribute `word(...)` in the Rust files of `crates/` and `fuzz/`.
///
/// # Errors
///
/// Fails when a file cannot be read or is not Rust.
fn attributes(root: &Path, word: &str) -> Result<Vec<Attribute>, BoxError> {
    let mut files = Vec::new();
    for name in ["crates", "fuzz"] {
        let directory = root.join(name);
        if directory.is_dir() {
            collect(&directory, &mut files)?;
        }
    }
    let mut found = Vec::new();
    for path in files {
        let file = path.strip_prefix(root)?.display().to_string();
        let source = read(&path)?;
        let tokens: TokenStream = source
            .parse()
            .map_err(|error| format!("{file} is not Rust: {error}"))?;
        let mut lists = Vec::new();
        find_attributes(tokens, word, &mut lists);
        for (line, content) in lists {
            let (names, reason) = lints_and_reason(content);
            found.push(Attribute {
                file: file.clone(),
                line,
                text: source
                    .lines()
                    .nth(line.saturating_sub(1))
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                lints: names,
                reason,
            });
        }
    }
    Ok(found)
}

/// Finds `#[...]` and `#![...]` at any depth, and the lists `word(...)` in
/// them.
fn find_attributes(tokens: TokenStream, word: &str, lists: &mut Vec<(usize, TokenStream)>) {
    let mut hash = false;
    for token in tokens {
        match token {
            TokenTree::Punct(mark) => {
                hash = mark.as_char() == '#' || (hash && mark.as_char() == '!');
            }
            TokenTree::Group(group) => {
                if hash && group.delimiter() == Delimiter::Bracket {
                    find_lists(group.stream(), word, lists);
                } else {
                    find_attributes(group.stream(), word, lists);
                }
                hash = false;
            }
            TokenTree::Ident(_) | TokenTree::Literal(_) => hash = false,
        }
    }
}

/// Finds `word(...)` in one attribute, also inside `cfg_attr(...)`. Only
/// the attribute itself counts: a path segment named `word` is no
/// attribute.
fn find_lists(attribute: TokenStream, word: &str, lists: &mut Vec<(usize, TokenStream)>) {
    let mut start = None;
    let mut in_path = false;
    for token in attribute {
        match token {
            TokenTree::Ident(name) => {
                start = (!in_path && name == word).then(|| name.span().start().line);
                in_path = true;
            }
            TokenTree::Group(group) => {
                if let Some(line) = start.take() {
                    lists.push((line, group.stream()));
                } else {
                    find_lists(group.stream(), word, lists);
                }
                in_path = false;
            }
            TokenTree::Punct(punct) => {
                if punct.as_char() != ':' || !in_path {
                    in_path = false;
                    start = None;
                }
            }
            TokenTree::Literal(_) => {
                in_path = false;
                start = None;
            }
        }
    }
}

/// The lints, sorted, and the reason of one list.
fn lints_and_reason(list: TokenStream) -> (Vec<String>, String) {
    let mut items = vec![String::new()];
    for token in list {
        let text = token.to_string();
        if text == "," {
            items.push(String::new());
        } else if let Some(item) = items.last_mut() {
            item.push_str(&text);
        } else {
            // There is always a last item.
        }
    }
    let mut reason = String::new();
    let mut lints = Vec::new();
    for item in items {
        if let Some(text) = item.strip_prefix("reason=") {
            text.trim_matches('"').clone_into(&mut reason);
        } else if !item.is_empty() {
            lints.push(item);
        } else {
            // The end of a list with a comma after its last item.
        }
    }
    lints.sort_unstable();
    (lints, reason)
}

/// (d) No attribute in `crates/` and `fuzz/` switches a lint off.
///
/// # Errors
///
/// Fails when a file cannot be read or is not Rust.
pub(crate) fn no_allow(root: &Path) -> Result<Verdict, BoxError> {
    let problems = attributes(root, "allow")?
        .iter()
        .map(|found| format!("{}:{}: {}", found.file, found.line, found.text))
        .collect();
    Ok(Verdict::of(
        "d: no allow attributes in crates/ fuzz/",
        problems,
    ))
}

/// An entry of `docs/exceptions.toml`, as far as check (f) needs it.
struct Entry {
    /// The number of the entry.
    id: String,
    /// A file, or a directory with `/**`.
    location: String,
    /// The lint it approves.
    item: String,
    /// The files with the value it approves in each, as written; the
    /// location does not count then.
    places: BTreeMap<String, toml::Value>,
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
            places: table
                .get("places")
                .and_then(|places| places.as_table())
                .into_iter()
                .flatten()
                .map(|(file, number)| (file.clone(), number.clone()))
                .collect(),
            approved: date
                .parse::<Date>()
                .is_ok_and(|day| day <= today && day.to_string() == date),
        }
    }

    /// Whether the entry approves `item` everywhere in its location, and
    /// `file` is there.
    fn covers(&self, file: &str, item: &str) -> bool {
        let place = self.location == file
            || self
                .location
                .strip_suffix("**")
                .is_some_and(|directory| directory.ends_with('/') && file.starts_with(directory));
        self.approved && self.places.is_empty() && place && self.item == item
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

/// Whether `found` has a sanctioned form.
fn is_sanctioned(found: &Attribute, entries: &[Entry]) -> bool {
    let lints = found.lints.join(",");
    SANCTIONED.iter().any(|(form, reason)| {
        *form == lints
            && (*reason == found.reason
                || entries
                    .iter()
                    .any(|entry| entry.covers(&found.file, SANCTIONED_ITEM)))
    })
}

/// (f) Every attribute that expects a lint has a sanctioned form or an
/// approved entry in the register, no entry waits for its approval, and
/// where an entry names its places, exactly that many are there.
///
/// # Errors
///
/// Fails when a file cannot be read or is not Rust.
pub(crate) fn expects_are_approved(root: &Path, today: Date) -> Result<Verdict, BoxError> {
    let entries = register(root, today)?;
    let mut problems: Vec<String> = entries
        .iter()
        .filter(|entry| !entry.approved)
        .map(|entry| format!("{}: owner_ruling_date is not a past day", entry.id))
        .collect();
    let mut approved: BTreeMap<(&str, &str), i64> = BTreeMap::new();
    for entry in entries.iter().filter(|entry| entry.approved) {
        for (path, count) in &entry.places {
            match count.as_integer() {
                Some(number) => {
                    let sum = approved.entry((path, &entry.item)).or_default();
                    *sum = sum.saturating_add(number);
                }
                None => problems.push(format!(
                    "{}: places of {path} is not an integer: {count}",
                    entry.id
                )),
            }
        }
    }
    let attributes = attributes(root, "expect")?;
    let mut found: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for attribute in &attributes {
        if attribute.lints.is_empty() {
            problems.push(format!(
                "{}:{}: no lint is named",
                attribute.file, attribute.line
            ));
        }
        if is_sanctioned(attribute, &entries) {
            continue;
        }
        for lint in &attribute.lints {
            let covered = entries
                .iter()
                .any(|entry| entry.covers(&attribute.file, lint));
            if !covered || approved.contains_key(&(attribute.file.as_str(), lint.as_str())) {
                found
                    .entry((&attribute.file, lint))
                    .or_default()
                    .push(attribute.line);
            }
        }
    }
    let places: BTreeSet<_> = approved.keys().chain(found.keys()).copied().collect();
    for place in places {
        let (file, lint) = place;
        let number = approved.get(&place).copied().unwrap_or_default();
        let lines = found.get(&place).map_or(&[][..], Vec::as_slice);
        if i64::try_from(lines.len()).ok() != Some(number) {
            problems.push(format!(
                "{file}: {lint}: {number} approved, {} found, lines {lines:?}",
                lines.len()
            ));
        }
    }
    Ok(Verdict::of(
        format!("f: expect gate ({} occurrences)", attributes.len()),
        problems,
    ))
}
