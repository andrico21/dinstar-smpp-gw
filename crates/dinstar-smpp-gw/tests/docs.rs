//! Checks of the documents: every relative link of the Markdown pages leads
//! somewhere, and `docs/configuration.md` describes exactly the keys of
//! `deploy/config.example.toml`.

#[cfg(test)]
extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::collections::BTreeSet;
    use core::error::Error;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use tempfile::TempDir;

    /// The workspace root: two levels up from this crate's manifest directory.
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

    /// The directories whose Markdown pages are checked. The root counts
    /// with its `README.md` only.
    const PAGE_DIRS: [&str; 5] = [
        "deploy",
        "deploy/quadlet",
        "docs",
        "docs/decisions",
        "docs/research",
    ];

    type BoxError = Box<dyn Error>;

    /// The text without its fenced code blocks, indented or not.
    fn strip_fences(text: &str) -> String {
        let mut kept = String::new();
        let mut open: Option<(char, usize)> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((mark, length)) = open {
                if trimmed.chars().all(|found| found == mark) && trimmed.len() >= length {
                    open = None;
                }
                continue;
            }
            open = ['`', '~'].into_iter().find_map(|mark| {
                let length = trimmed.chars().take_while(|found| *found == mark).count();
                (length >= 3).then_some((mark, length))
            });
            if open.is_none() {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        kept
    }

    /// The anchors GitHub makes from the headings.
    fn anchors(text: &str) -> BTreeSet<String> {
        strip_fences(text)
            .lines()
            .filter(|line| line.starts_with('#'))
            .filter_map(|line| line.trim_start_matches('#').strip_prefix(' '))
            .map(|heading| {
                heading
                    .to_lowercase()
                    .chars()
                    .filter(|found| found.is_alphanumeric() || matches!(found, '_' | '-' | ' '))
                    .map(|found| if found == ' ' { '-' } else { found })
                    .collect()
            })
            .collect()
    }

    /// The target at the start of `text`, the part of an inline link behind
    /// `](`: up to a space or the closing parenthesis, without `<` and `>`.
    fn inline_target(text: &str) -> String {
        let mut depth = 0_usize;
        text.trim_start()
            .trim_start_matches('<')
            .chars()
            .take_while(|found| {
                match found {
                    '(' => depth = depth.saturating_add(1),
                    ')' if depth == 0 => return false,
                    ')' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                !found.is_whitespace() && *found != '>'
            })
            .collect()
    }

    /// The label and the target of a line `[label]: target`. The label holds
    /// no `]`; the target no `)`, whitespace or `>`. The label is in lower
    /// case, as GitHub matches it.
    fn definition_parts(line: &str) -> Option<(String, String)> {
        let rest = line.trim_start().strip_prefix('[')?;
        let (label, tail) = rest.split_once("]:")?;
        if label.is_empty() || label.contains(']') {
            return None;
        }
        let target = tail.trim();
        (!target.is_empty()
            && !target.contains([')', '>'])
            && !target.contains(char::is_whitespace))
        .then(|| {
            (
                label.to_lowercase(),
                target
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_owned(),
            )
        })
    }

    /// Whether a link names a scheme, for example `https:`.
    fn has_scheme(link: &str) -> bool {
        link.split_once(':').is_some_and(|(scheme, _rest)| {
            scheme.starts_with(|found: char| found.is_ascii_lowercase())
                && scheme.chars().all(|found| {
                    found.is_ascii_lowercase()
                        || found.is_ascii_digit()
                        || matches!(found, '+' | '.' | '-')
                })
        })
    }

    /// A message for every broken relative link of the page.
    fn broken(page: &Path) -> Result<Vec<String>, BoxError> {
        let text = strip_fences(&fs::read_to_string(page)?);
        let used: BTreeSet<String> = text
            .split("][")
            .skip(1)
            .filter_map(|rest| rest.split_once(']'))
            .map(|(label, _rest)| label.to_lowercase())
            .collect();
        let links = text
            .split("](")
            .skip(1)
            .map(inline_target)
            .chain(text.lines().filter_map(|line| {
                let (label, target) = definition_parts(line)?;
                used.contains(&label).then_some(target)
            }));
        let mut problems = Vec::new();
        for link in links.filter(|link| !has_scheme(link)) {
            let (path, anchor) = link.split_once('#').unwrap_or((&link, ""));
            let target = if path.is_empty() {
                page.to_path_buf()
            } else {
                page.parent().ok_or("a page has a directory")?.join(path)
            };
            if !target.exists() {
                problems.push(format!("{}: {link}: no such file", page.display()));
            } else if !anchor.is_empty()
                && (target.is_dir() || !anchors(&fs::read_to_string(&target)?).contains(anchor))
            {
                problems.push(format!("{}: {link}: no such heading", page.display()));
            } else {
                // The link leads somewhere.
            }
        }
        Ok(problems)
    }

    /// The Markdown pages of the project, sorted.
    fn pages() -> Result<BTreeSet<PathBuf>, BoxError> {
        let root = Path::new(ROOT);
        let mut found = BTreeSet::from([root.join("README.md")]);
        for directory in PAGE_DIRS {
            for entry in fs::read_dir(root.join(directory))? {
                let path = entry?.path();
                if path.extension().is_some_and(|extension| extension == "md") {
                    let _new: bool = found.insert(path);
                }
            }
        }
        Ok(found)
    }

    /// Whether `name` consists of `a-z`, `0-9` and `_` and starts with a
    /// letter.
    fn is_key(name: &str) -> bool {
        name.starts_with(|found: char| found.is_ascii_lowercase())
            && name
                .chars()
                .all(|found| found.is_ascii_lowercase() || found.is_ascii_digit() || found == '_')
    }

    /// Whether `text` is exactly `[section]` or `[[section]]`, with lower
    /// case letters, `.` and `_` inside. Digits and unbalanced brackets are
    /// refused.
    fn is_section(text: &str) -> bool {
        let name = text
            .strip_prefix("[[")
            .and_then(|rest| rest.strip_suffix("]]"))
            .or_else(|| {
                let rest = text.strip_prefix('[')?;
                rest.strip_suffix(']')
            })
            .unwrap_or_default();
        !name.is_empty()
            && name
                .chars()
                .all(|found| found.is_ascii_lowercase() || matches!(found, '.' | '_'))
    }

    /// `"<section> <key>"` for every key of the example, also a commented one.
    /// A comment removes exactly one `#` and at most one space behind it; an
    /// indented line is no key and no section.
    fn example_keys(text: &str) -> BTreeSet<String> {
        let mut section = String::new();
        let mut found = BTreeSet::new();
        for line in text.lines() {
            let code = line
                .strip_prefix("# ")
                .or_else(|| line.strip_prefix('#'))
                .unwrap_or(line);
            let head = code.split('#').next().unwrap_or_default().trim_end();
            if is_section(head) {
                head.clone_into(&mut section);
            } else if let Some((key, _value)) = code.split_once('=')
                && is_key(key.trim_end())
            {
                let _new: bool = found.insert(format!("{section} {}", key.trim_end()));
            } else {
                // A comment, an empty line or the middle of a value.
            }
        }
        found
    }

    /// `"<section> <key>"` for every table row of the page. A heading counts
    /// only when it is exactly ``## `[section]` ``; anything else leaves the
    /// section as it was.
    fn page_keys(text: &str) -> BTreeSet<String> {
        let mut section = String::new();
        let mut found = BTreeSet::new();
        for line in text.lines() {
            if let Some(heading) = line
                .strip_prefix("## `")
                .and_then(|rest| rest.strip_suffix('`'))
                && is_section(heading)
            {
                heading.clone_into(&mut section);
            } else if let Some((key, _rest)) = line
                .strip_prefix("| `")
                .and_then(|rest| rest.split_once("` |"))
                && is_key(key)
            {
                let _new: bool = found.insert(format!("{section} {key}"));
            } else {
                // Not a row of a settings table.
            }
        }
        found
    }

    /// The example configuration and the page about it.
    fn example_and_page() -> Result<(String, String), BoxError> {
        let root = Path::new(ROOT);
        Ok((
            fs::read_to_string(root.join("deploy/config.example.toml"))?,
            fs::read_to_string(root.join("docs/configuration.md"))?,
        ))
    }

    /// Writes `text` into a page and returns its problems without the path.
    fn problems_of(text: &str) -> Result<Vec<String>, BoxError> {
        let temp = TempDir::new()?;
        fs::create_dir_all(temp.path().join("docs"))?;
        let page = temp.path().join("page.md");
        fs::write(&page, text)?;
        let prefix = format!("{}: ", page.display());
        Ok(broken(&page)?
            .into_iter()
            .map(|problem| problem.replace(&prefix, ""))
            .collect())
    }

    /// Pins that no page of the project has a broken relative link.
    #[test]
    fn the_pages_have_no_broken_link() -> Result<(), BoxError> {
        let found = pages()?;
        assert!(
            found.len() > PAGE_DIRS.len(),
            "pages are missing: {found:?}"
        );
        let mut problems = Vec::new();
        for page in &found {
            problems.extend(broken(page)?);
        }
        assert_eq!(problems, Vec::<String>::new(), "broken links");
        Ok(())
    }

    /// Pins the verdict for every form of a link.
    #[test]
    fn broken_links_are_found() -> Result<(), BoxError> {
        for (text, expected) in [
            ("[a](nope.md)\n", vec!["nope.md: no such file"]),
            ("# A b\n[a](#a-b) [b](#c)\n", vec!["#c: no such heading"]),
            ("[a](docs/#intro)\n", vec!["docs/#intro: no such heading"]),
            ("[a](docs/)\n", vec![]),
            (
                "[a](nope.toml \"title\")\n",
                vec!["nope.toml: no such file"],
            ),
            ("[a](<nope.md>)\n", vec!["nope.md: no such file"]),
            ("[a](no(p)e.md)\n", vec!["no(p)e.md: no such file"]),
            ("[a][f]\n\n[f]: nope.md\n", vec!["nope.md: no such file"]),
            ("[a][F]\n\n[f]: nope.md\n", vec!["nope.md: no such file"]),
            ("[f]: docs/research/missing.md\n", vec![]),
            ("[see] [f]: docs/research/missing.md\n", vec![]),
            ("[a]: (docs/x.md)\n\n[x][a]\n", vec![]),
            ("- step\n\n  ```\n  [x](nope.md)\n  ```\n", vec![]),
            ("````\n```\n[x](nope.md)\n````\n", vec![]),
            ("```\n```\n[x](nope.md)\n", vec!["nope.md: no such file"]),
            ("```\n# A\n```\n[x](#a)\n", vec!["#a: no such heading"]),
            ("[a](https://example.org/nope)\n", vec![]),
        ] {
            assert_eq!(problems_of(text)?, expected, "the page {text:?}");
        }
        Ok(())
    }

    /// Pins that the page describes exactly the keys of the example.
    #[test]
    fn every_setting_is_documented() -> Result<(), BoxError> {
        let (example, page) = example_and_page()?;
        let wanted = example_keys(&example);
        assert!(
            wanted.contains("[sim.personal.history] keep_days"),
            "a commented key counts: {wanted:?}"
        );
        assert_eq!(
            wanted.len(),
            90,
            "the example has this many keys: {wanted:?}"
        );
        assert_eq!(page_keys(&page), wanted, "docs/configuration.md");
        Ok(())
    }

    /// Pins that a key that is missing on one side is found.
    #[test]
    fn a_missing_setting_is_found() -> Result<(), BoxError> {
        let (example, page) = example_and_page()?;
        let without = |text: &str, start: &str| {
            text.lines()
                .filter(|line| !line.starts_with(start))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let key = BTreeSet::from(["[instance] data_dir".to_owned()]);
        let example_all = example_keys(&example);
        let page_less = page_keys(&without(&page, "| `data_dir` |"));
        assert_eq!(&example_all - &page_less, key, "not documented");
        let example_less = example_keys(&without(&example, "data_dir"));
        assert_eq!(&page_keys(&page) - &example_less, key, "not in the example");
        Ok(())
    }

    /// Pins that an indented key line is not a key and that a section the
    /// old script refused (digits, unbalanced brackets) keeps the section
    /// it had.
    #[test]
    fn indented_and_odd_forms_are_not_keys() {
        let text = "[instance]\n  keep_days = 30\n#  data_dir = 1\n[smpp2]\nport = 2775\n[instance]]\nhost = \"h\"\n";
        let expected: BTreeSet<String> = ["[instance] port", "[instance] host"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(example_keys(text), expected, "the script read only these");
    }

    /// Pins that a heading that is not exactly a section does not change the
    /// section of the rows below it.
    #[test]
    fn a_heading_that_is_no_section_is_not_a_section() {
        let text = "## `[instance]`\n\n| `data_dir` | path |\n\n## `[instance]` (reload: yes)\n\n| `worker_threads` | number |\n";
        let expected: BTreeSet<String> = ["[instance] data_dir", "[instance] worker_threads"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(page_keys(text), expected, "the script read only these");
    }

    /// Pins the forms of a key and of a section in the example.
    #[test]
    fn keys_of_the_example_are_read() {
        let text = "a=1\n[one] # note\nb = \"x = y\"\n# c = 2\n#d = 3\n# A text = no key\n# [[two.x]]\n# e = 4\n";
        let expected: BTreeSet<String> = [" a", "[one] b", "[one] c", "[one] d", "[[two.x]] e"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(example_keys(text), expected, "the keys with their sections");
    }
}
