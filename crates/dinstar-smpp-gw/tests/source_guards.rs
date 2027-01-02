//! Source-tree guards (todo 33): invariants the lints cannot express.
//!
//! Every check walks the source tree from the workspace root and returns
//! the violations as `"file:line"`; the assert prints the list. The
//! `prctl` self-test feeds a made-up text to the checker and proves a
//! violation is found.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::collections::BTreeSet;
    use core::error::Error;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use serde_json::Value;
    use toml::Table;

    /// The workspace root: two levels up from this crate's manifest directory.
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

    /// The needles the harden check looks for.
    const HARDEN_NEEDLES: [&str; 4] = ["caps::", "prctl", "setrlimit", "umask("];

    /// The needles the TLS-builder check looks for.
    const TLS_NEEDLES: [&str; 2] = ["ClientConfig::builder", "ServerConfig::builder"];

    /// Names of fields that hold message text, numbers or passwords.
    const PRIVATE_FIELDS: [&str; 19] = [
        "allowlist_to",
        "destination",
        "destination_addr",
        "esme_addr",
        "first_name",
        "imsi",
        "message_payload",
        "msisdn",
        "msisdns",
        "number",
        "numbers",
        "password",
        "raw_pdu",
        "remote",
        "short_message",
        "source",
        "source_addr",
        "text",
        "user_data",
    ];

    /// Types that hold readable content.
    const READABLE_TYPES: [&str; 4] = ["String", "str", "Bytes", "Vec<u8>"];

    /// The guard file itself: its needle literals belong to the checker,
    /// not to the checked code, so the tree walks skip it.
    const GUARD_FILE: &str = "tests/source_guards.rs";

    type BoxError = Box<dyn Error>;

    /// A source line with its 1-based number.
    struct Line {
        number: usize,
        text: String,
    }

    /// A violation as `file:line`.
    type Violation = String;

    /// Whether a line is a doc comment (`///` or `//!`).
    fn is_doc(text: &str) -> bool {
        let trimmed = text.trim_start();
        trimmed.starts_with("///") || trimmed.starts_with("//!")
    }

    /// Whether a line is any `//` comment, doc or not.
    fn is_comment(text: &str) -> bool {
        text.trim_start().starts_with("//")
    }

    /// Whether a line is a code line (not a `//` comment).
    fn is_code(text: &str) -> bool {
        !is_comment(text)
    }

    /// A line predicate that counts code lines only.
    fn code_line(line: &Line) -> bool {
        is_code(&line.text)
    }

    /// Whether `rel` is a test file: under a `tests` directory or named
    /// `tests.rs`.
    fn is_test_file(rel: &Path) -> bool {
        rel.components()
            .any(|component| component.as_os_str().to_str() == Some("tests"))
            || rel
                .file_name()
                .is_some_and(|name| name.to_str() == Some("tests.rs"))
    }

    /// Reads every `.rs` file under `root`, skipping `target` directories.
    ///
    /// `workspace_root` is the root every relative path is computed
    /// against, so the guard-file skip works at every recursion level.
    fn collect(
        root: &Path,
        workspace_root: &Path,
        files: &mut Vec<PathBuf>,
    ) -> Result<(), BoxError> {
        for dir_entry in fs::read_dir(root)? {
            let entry = dir_entry?;
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|name| name.to_str() == Some("target"))
                {
                    continue;
                }
                collect(&path, workspace_root, files)?;
                continue;
            }
            if path
                .extension()
                .is_some_and(|ext| ext.to_str() == Some("rs"))
            {
                let rel = relative(workspace_root, &path)?;
                if rel.ends_with(GUARD_FILE) {
                    continue;
                }
                files.push(path);
            }
        }
        Ok(())
    }

    /// The sorted list of every `.rs` file under the `crates` and `fuzz`
    /// directories of `root`; a missing `fuzz` is no error.
    fn source_files(root: &Path) -> Result<Vec<PathBuf>, BoxError> {
        let mut files = Vec::new();
        for dir in ["crates", "fuzz"] {
            let path = root.join(dir);
            if path.is_dir() {
                collect(&path, root, &mut files)?;
            }
        }
        files.sort();
        Ok(files)
    }

    /// The path of `path` relative to `root`.
    fn relative(root: &Path, path: &Path) -> Result<PathBuf, BoxError> {
        Ok(path.strip_prefix(root)?.to_owned())
    }

    /// Scans one text for `needle` and returns the violations as `file:line`.
    fn check_text(
        rel: &Path,
        text: &str,
        needle: &str,
        counts: fn(&Line) -> bool,
        allowed: bool,
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        if allowed {
            return out;
        }
        for (index, line_text) in text.lines().enumerate() {
            let line = Line {
                number: index.saturating_add(1),
                text: line_text.to_owned(),
            };
            if counts(&line) && line.text.contains(needle) {
                out.push(format!("{}:{}", rel.display(), line.number));
            }
        }
        out
    }

    /// Scans every file for `needle` and returns the violations.
    fn scan(
        root: &Path,
        files: &[PathBuf],
        needle: &str,
        counts: fn(&Line) -> bool,
        allowed: fn(&Path) -> bool,
    ) -> Result<Vec<Violation>, BoxError> {
        let mut out = Vec::new();
        for path in files {
            let rel = relative(root, path)?;
            let text = fs::read_to_string(path)?;
            out.extend(check_text(&rel, &text, needle, counts, allowed(&rel)));
        }
        Ok(out)
    }

    /// The harden needles live only in `crates/dsgw-harden`.
    fn harden_allowed(rel: &Path) -> bool {
        rel.starts_with("crates/dsgw-harden")
    }

    /// The client builder lives only in `crates/dsgw-tls/src` and in the
    /// sanctioned test code of dsgw-tls, dsgw-testkit and dsgw-observe.
    ///
    /// The server builder is also allowed in the syslog collector, see
    /// `tls_server_allowed`.
    fn tls_allowed(rel: &Path) -> bool {
        if rel.starts_with("crates/dsgw-tls/src") {
            return true;
        }
        is_test_file(rel)
            && (rel.starts_with("crates/dsgw-tls")
                || rel.starts_with("crates/dsgw-testkit")
                || rel.starts_with("crates/dsgw-observe"))
    }

    /// The server builder is also allowed in the syslog collector of the
    /// test fakes (plan todo 15: "`ServerConfig` only in `dsgw-tls` tests and
    /// `dsgw-testkit`"), which is not a test file by its name.
    fn tls_server_allowed(rel: &Path) -> bool {
        tls_allowed(rel) || rel == Path::new("crates/dsgw-testkit/src/syslogserver.rs")
    }

    /// Whether a line declares a private field with readable content.
    fn is_private_field(text: &str) -> bool {
        let Some((left, kind)) = text.trim().split_once(": ") else {
            return false;
        };
        let name = left.rsplit(' ').next().unwrap_or(left);
        PRIVATE_FIELDS.contains(&name) && READABLE_TYPES.iter().any(|part| kind.contains(part))
    }

    /// The private fields of every type with a derived `Debug`, as
    /// `file:line`. It relies on the layout of rustfmt.
    fn derived_debug_fields(rel: &Path, text: &str) -> Vec<Violation> {
        let mut out = Vec::new();
        let mut in_derive = false;
        let mut has_debug = false;
        let mut end_of_type: Option<String> = None;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if is_comment(line) {
                continue;
            }
            if let Some(end) = &end_of_type {
                if is_private_field(line) {
                    out.push(format!("{}:{}", rel.display(), index.saturating_add(1)));
                }
                if line == end.as_str() {
                    end_of_type = None;
                }
                continue;
            }
            in_derive = in_derive || trimmed.starts_with("#[derive(");
            if in_derive {
                has_debug = has_debug || line.contains("Debug");
                in_derive = !line.contains(")]");
                continue;
            }
            let is_type = ["struct ", "enum "].iter().any(|word| {
                trimmed.starts_with(word)
                    || (trimmed.starts_with("pub") && trimmed.contains(&format!(" {word}")))
            });
            if is_type {
                if has_debug && line.ends_with('{') {
                    let indent = line.len().saturating_sub(trimmed.len());
                    end_of_type = Some(format!("{}}}", " ".repeat(indent)));
                }
                has_debug = false;
            }
        }
        out
    }

    /// No type with message text, numbers or passwords derives `Debug`: one
    /// careless log line would print them (plan, Must NOT have: PII).
    #[test]
    fn private_fields_have_no_derived_debug() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let mut violations = Vec::new();
        for path in &source_files(root)? {
            let rel = relative(root, path)?;
            if is_test_file(&rel) || rel.starts_with("crates/dsgw-testkit") {
                continue;
            }
            violations.extend(derived_debug_fields(&rel, &fs::read_to_string(path)?));
        }
        assert!(
            violations.is_empty(),
            "private fields in a derived Debug: {}",
            violations.join(", ")
        );
        Ok(())
    }

    /// The check finds a private field behind a derive of one or several
    /// lines, and accepts a harmless field, a harmless type and a type
    /// without `Debug`.
    #[test]
    fn a_derived_debug_with_a_private_field_is_found() {
        let text = concat!(
            "#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct A {
",
            "    /// text: String
    pub text: String,
    pub line: String,
}
",
            "#[derive(
    Clone,
    Debug,
)]
pub(crate) enum B {
",
            "    Wrong {
        number: Option<String>,
    },
}
",
            "#[derive(Debug)]
struct C {
    text: SmsText,
}
",
            "#[derive(Clone)]
struct D {
    password: Bytes,
}
",
            "#[derive(Debug)]
struct E;
struct F {
    password: Bytes,
}
",
        );
        assert_eq!(
            derived_debug_fields(Path::new("a.rs"), text),
            vec!["a.rs:5".to_owned(), "a.rs:14".to_owned()]
        );
    }

    /// The async functions of a program file without a cancel note, as
    /// `file:line`.
    ///
    /// The note is a `//` comment between the doc comment and the function:
    /// `cancel-safe:` or `NOT cancel-safe:` and what a cancelled call does.
    /// The tests at the end of a file need none.
    fn async_without_note(rel: &Path, text: &str) -> Vec<Violation> {
        let mut out = Vec::new();
        let mut noted = false;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if line == "mod tests {" {
                break;
            }
            if trimmed.is_empty() {
                noted = false;
            } else if trimmed.starts_with("// cancel-safe: ")
                || trimmed.starts_with("// NOT cancel-safe: ")
            {
                noted = true;
            } else if is_code(line)
                && (trimmed.starts_with("async fn ")
                    || (trimmed.starts_with("pub") && trimmed.contains(" async fn ")))
            {
                if !noted {
                    out.push(format!("{}:{}", rel.display(), index.saturating_add(1)));
                }
                noted = false;
            } else {
                // An attribute or a doc line may stand between the two.
            }
        }
        out
    }

    /// Every async function says what happens when a `select!`, a timeout or
    /// an abort drops it in the middle (guidelines, section 5).
    #[test]
    fn async_functions_have_a_cancel_note() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let mut violations = Vec::new();
        for path in &source_files(root)? {
            let rel = relative(root, path)?;
            if is_test_file(&rel) || rel.starts_with("crates/dsgw-testkit") {
                continue;
            }
            violations.extend(async_without_note(&rel, &fs::read_to_string(path)?));
        }
        assert!(
            violations.is_empty(),
            "async functions without a cancel-safe note: {}",
            violations.join(", ")
        );
        Ok(())
    }

    /// The note check finds a missing note, a note of another function and a
    /// note without a reason, and accepts both forms of a note.
    #[test]
    fn a_missing_cancel_note_is_found() {
        let rel = Path::new("a.rs");
        for text in [
            "async fn one() {}",
            "    pub async fn one() {}",
            "pub(crate) async fn one() {}",
            "// cancel-safe: it only reads.\nasync fn zero() {}\nasync fn one() {}",
            "// cancel-safe: it only reads.\n\nasync fn one() {}",
            "// cancel-safe\nasync fn one() {}",
            "/// It is cancel-safe: really.\nasync fn one() {}",
        ] {
            let last = text.lines().count();
            assert_eq!(
                async_without_note(rel, text),
                vec![format!("a.rs:{last}")],
                "{text}"
            );
        }
        for text in [
            "/// Reads.\n// cancel-safe: it only reads.\nasync fn one() {}",
            "// NOT cancel-safe: it\n// writes.\n#[inline]\npub async fn one() {}",
            "// async fn one() {}",
            "fn one() {}",
            "mod tests {\n    async fn one() {}",
        ] {
            assert_eq!(
                async_without_note(rel, text),
                Vec::<String>::new(),
                "{text}"
            );
        }
    }

    /// `caps::`, `prctl`, `setrlimit` and `umask(` appear only in
    /// `crates/dsgw-harden` code lines.
    #[test]
    fn harden_guard() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let files = source_files(root)?;
        let mut violations = Vec::new();
        for needle in HARDEN_NEEDLES {
            violations.extend(scan(root, &files, needle, code_line, harden_allowed)?);
        }
        assert!(
            violations.is_empty(),
            "harden violations: {}",
            violations.join(", ")
        );
        Ok(())
    }

    /// `ClientConfig::builder` appears only in `crates/dsgw-tls/src` and the
    /// sanctioned test code.
    ///
    /// `ServerConfig::builder` is also allowed in the syslog collector of
    /// dsgw-testkit (`tls_server_allowed`).
    #[test]
    fn tls_builder_guard() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let files = source_files(root)?;
        let mut violations = Vec::new();
        let [client, server] = TLS_NEEDLES;
        violations.extend(scan(root, &files, client, code_line, tls_allowed)?);
        violations.extend(scan(root, &files, server, code_line, tls_server_allowed)?);
        assert!(
            violations.is_empty(),
            "tls builder violations: {}",
            violations.join(", ")
        );
        Ok(())
    }

    /// `parse_mode` in non-test code appears only in a doc comment of
    /// `crates/dsgw-telegram`; a plain `//` comment counts as a violation.
    #[test]
    fn parse_mode_guard() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let files = source_files(root)?;
        let mut violations = Vec::new();
        for path in &files {
            let rel = relative(root, path)?;
            if is_test_file(&rel) {
                continue;
            }
            let in_telegram = rel.starts_with("crates/dsgw-telegram");
            let text = fs::read_to_string(path)?;
            for (index, line_text) in text.lines().enumerate() {
                if !line_text.contains("parse_mode") {
                    continue;
                }
                if is_doc(line_text) && in_telegram {
                    continue;
                }
                violations.push(format!("{}:{}", rel.display(), index.saturating_add(1)));
            }
        }
        assert!(
            violations.is_empty(),
            "parse_mode violations: {}",
            violations.join(", ")
        );
        Ok(())
    }

    /// In `startup.rs`, `cli_main` calls the privilege floor before it parses
    /// the arguments, and both come before the first `load_config(`.
    #[test]
    fn startup_order_guard() -> Result<(), BoxError> {
        let startup = Path::new(ROOT).join("crates/dinstar-smpp-gw/src/startup.rs");
        let text = fs::read_to_string(&startup)?;
        let first = |needle: &str| {
            text.lines()
                .enumerate()
                .find(|(index, line_text)| {
                    code_line(&Line {
                        number: index.saturating_add(1),
                        text: (*line_text).to_owned(),
                    }) && line_text.contains(needle)
                })
                .map(|(index, _line)| index.saturating_add(1))
                .ok_or_else(|| format!("{needle} is missing in startup.rs"))
        };
        let order = [
            first("pub fn cli_main")?,
            first("privilege_floor(env)")?,
            first("parse_args(args)")?,
            first("load_config(")?,
        ];
        // Strictly increasing: two needles on one line, or one needle that is
        // a substring of another, must not pass as an order.
        let mut previous = 0_usize;
        for line in &order {
            assert!(previous < *line, "the order of the lines: {order:?}");
            previous = *line;
        }
        Ok(())
    }

    /// `main.rs` has no `tokio::main` and the first statement of `main`
    /// calls `cli_main`.
    #[test]
    fn main_rs_guard() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let main_rs = root.join("crates/dinstar-smpp-gw/src/main.rs");
        let text = fs::read_to_string(&main_rs)?;
        let lines: Vec<Line> = text
            .lines()
            .enumerate()
            .map(|(index, line_text)| Line {
                number: index.saturating_add(1),
                text: line_text.to_owned(),
            })
            .collect();
        let mut violations = Vec::new();
        for line in &lines {
            if code_line(line) && line.text.contains("tokio::main") {
                violations.push(format!("main.rs:{}", line.number));
            }
        }
        assert!(
            violations.is_empty(),
            "tokio::main violations: {}",
            violations.join(", ")
        );
        let main_start = lines
            .iter()
            .find(|line| code_line(line) && line.text.contains("fn main"))
            .ok_or("fn main missing in main.rs")?;
        let first_statement = lines
            .iter()
            .skip_while(|line| line.number <= main_start.number)
            .find(|line| code_line(line) && !line.text.trim().is_empty() && line.text.trim() != "{")
            .ok_or("main has no body")?;
        assert!(
            first_statement.text.contains("cli_main"),
            "first statement of main must call cli_main, saw {}",
            first_statement.text.trim()
        );
        Ok(())
    }

    /// Pins that the server-builder exception is exactly the syslog
    /// collector.
    ///
    /// `tls_allowed` refuses it (it is no test file by its name) and
    /// `tls_server_allowed` allows it, while the client builder stays
    /// under `tls_allowed` alone.
    #[test]
    fn tls_server_exception_is_the_syslog_collector() {
        let syslog = Path::new("crates/dsgw-testkit/src/syslogserver.rs");
        assert!(
            !tls_allowed(syslog),
            "the collector is no test file, the client builder stays refused"
        );
        assert!(
            tls_server_allowed(syslog),
            "the server builder is allowed in the collector"
        );
        assert!(
            tls_allowed(Path::new("crates/dsgw-testkit/src/tests.rs")),
            "the testkit test code stays allowed for both builders"
        );
        assert!(
            !tls_server_allowed(Path::new("crates/dsgw-testkit/src/fixtures.rs")),
            "a non-test file without the exception is refused"
        );
    }

    /// A made-up text with `prctl` is found by the checker: the code line
    /// is a hit, the `// prctl(1)` comment is not, and a file inside
    /// `crates/dsgw-harden` is allowed.
    #[test]
    fn made_up_prctl_is_found() {
        let text = "fn helper() {\n    prctl(1);\n    // prctl(1)\n}\n";
        let hits = check_text(
            Path::new("crates/dinstar-smpp-gw/src/fake.rs"),
            text,
            "prctl",
            code_line,
            false,
        );
        assert_eq!(
            hits,
            vec!["crates/dinstar-smpp-gw/src/fake.rs:2".to_owned()]
        );
        assert!(harden_allowed(Path::new("crates/dsgw-harden/src/lib.rs")));
        let allowed_hits = check_text(
            Path::new("crates/dsgw-harden/src/lib.rs"),
            text,
            "prctl",
            code_line,
            true,
        );
        assert_eq!(allowed_hits, Vec::<Violation>::new());
    }

    /// Pins that the walk finds the sources: more than 50 `.rs` files.
    #[test]
    fn the_walk_finds_the_sources() -> Result<(), BoxError> {
        let files = source_files(Path::new(ROOT))?;
        assert!(files.len() > 50, "the walk found too few source files");
        Ok(())
    }

    /// The last line of each deploy file, exactly as its step wrote it.
    const DEPLOY_LAST_LINES: [(&str, &str); 8] = [
        (
            "deploy/Containerfile",
            r#"CMD ["run", "--config", "/etc/dinstar-smpp-gw/config.toml"]"#,
        ),
        (
            "deploy/Containerfile.prebuilt",
            r#"CMD ["run", "--config", "/etc/dinstar-smpp-gw/config.toml"]"#,
        ),
        (".containerignore", "**/*.bak"),
        ("deploy/seccomp.json", "}"),
        (
            "deploy/seccomp.md",
            "A profile with `SCMP_ACT_LOG` is not used: a rootless user cannot read the audit log, and `strace` gives the same list.",
        ),
        (
            "deploy/quadlet/README.md",
            "It prints the units and ends with exit code 0. Never publish the health port beyond `127.0.0.1`, and never add `--privileged` or `Network=host`.",
        ),
        (
            "deploy/quadlet/dinstar-smpp-gw-data.volume",
            "VolumeName=dinstar-smpp-gw-data",
        ),
        (
            "deploy/quadlet/dinstar-smpp-gw.container",
            "WantedBy=default.target",
        ),
    ];

    /// Pins that every deploy file ends with one newline after its exact
    /// last line, so any appended line starts on a new line instead of
    /// gluing onto the last pattern.
    #[test]
    fn deploy_files_end_with_a_newline() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        for (rel, last_line) in DEPLOY_LAST_LINES {
            let text = fs::read_to_string(root.join(rel))?;
            let without_final_newline = text
                .strip_suffix('\n')
                .ok_or_else(|| format!("{rel} does not end with a newline"))?;
            assert!(
                !without_final_newline.ends_with('\n'),
                "{rel} ends with a blank line"
            );
            let actual_last = without_final_newline
                .lines()
                .last()
                .ok_or_else(|| format!("{rel} has no lines"))?;
            assert_eq!(actual_last, last_line, "{rel} last line drifted");
        }
        Ok(())
    }

    /// Every line of `text` with its 1-based number.
    fn numbered(text: &str) -> Vec<Line> {
        text.lines()
            .enumerate()
            .map(|(index, line_text)| Line {
                number: index.saturating_add(1),
                text: line_text.to_owned(),
            })
            .collect()
    }

    /// The keyword of a Containerfile line, `#` comment lines skipped.
    fn starts_with_keyword(text: &str, keyword: &str) -> bool {
        let trimmed = text.trim_start();
        !trimmed.starts_with('#') && trimmed.starts_with(keyword)
    }

    /// The JSON array of the `ENTRYPOINT` line or of the `HEALTHCHECK ... CMD`
    /// line of a Containerfile, as its arguments.
    fn json_array_line(text: &str, keyword: &str) -> Result<Vec<String>, BoxError> {
        let line = numbered(text)
            .into_iter()
            .find(|line| starts_with_keyword(&line.text, keyword))
            .ok_or_else(|| -> BoxError { format!("no {keyword} line").into() })?;
        let after_keyword = line
            .text
            .trim_start()
            .strip_prefix(keyword)
            .ok_or_else(|| -> BoxError { format!("the {keyword} line lost its keyword").into() })?
            .trim();
        // `HEALTHCHECK` carries its own options before the `CMD`.
        let arguments = if let Some((_, after_cmd)) = after_keyword.rsplit_once("CMD ") {
            after_cmd.trim()
        } else if keyword == "ENTRYPOINT" {
            after_keyword
        } else {
            return Err(format!("the {keyword} line carries no CMD").into());
        };
        let value: Value = serde_json::from_str(arguments).map_err(|error| -> BoxError {
            format!("the {keyword} arguments are not a JSON array: {error}").into()
        })?;
        let Some(items) = value.as_array() else {
            return Err(format!("the {keyword} arguments are not a JSON array").into());
        };
        items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("the {keyword} arguments hold a non-string").into())
            })
            .collect()
    }

    /// The subcommand names clap derives from the `Command` enum of `cli.rs`.
    fn cli_subcommands(text: &str) -> Result<Vec<String>, BoxError> {
        let lines = numbered(text);
        let start = lines
            .iter()
            .position(|line| {
                is_code(&line.text) && starts_with_keyword(&line.text, "pub(crate) enum Command")
            })
            .ok_or("the Command enum is missing")?;
        let mut names = Vec::new();
        for line in lines.into_iter().skip(start.saturating_add(1)) {
            if !is_code(&line.text) {
                continue;
            }
            if line.text == "}" {
                break;
            }
            let trimmed = line.text.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            // A variant stands at the four spaces of the enum body.
            if line.text.len().saturating_sub(trimmed.len()) != 4 {
                continue;
            }
            let name = trimmed
                .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                .next()
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            names.push(kebab_case(name));
        }
        if names.is_empty() {
            return Err("the Command enum holds no variant".into());
        }
        Ok(names)
    }

    /// `name` as clap spells a subcommand: lower case, `-` before every
    /// upper-case letter.
    fn kebab_case(name: &str) -> String {
        let mut out = String::new();
        for (index, ch) in name.chars().enumerate() {
            if ch.is_ascii_uppercase() && index > 0 {
                out.push('-');
            }
            out.extend(ch.to_lowercase());
        }
        out
    }

    /// The `default_value_t` of the `--port` of the `healthcheck` subcommand.
    fn cli_healthcheck_default_port(text: &str) -> Result<u16, BoxError> {
        let lines = numbered(text);
        let start = lines
            .iter()
            .position(|line| {
                is_code(&line.text) && starts_with_keyword(&line.text, "Healthcheck {")
            })
            .ok_or("the Healthcheck variant is missing")?;
        for line in lines.into_iter().skip(start.saturating_add(1)) {
            if is_code(&line.text) && line.text.trim_start() == "}," {
                break;
            }
            if let Some((_, value)) = line.text.trim_start().split_once("default_value_t = ") {
                let digits: String = value
                    .chars()
                    .take_while(|ch| ch.is_ascii_digit() || *ch == '_')
                    .collect::<String>()
                    .replace('_', "");
                return digits.parse::<u16>().map_err(|error| -> BoxError {
                    format!("the healthcheck port default: {error}").into()
                });
            }
        }
        Err("the healthcheck port has no default".into())
    }

    /// The port of `[health] listen` of the example config.
    fn example_health_port(text: &str) -> Result<u16, BoxError> {
        let doc: Table = toml::from_str(text)?;
        let health = doc.get("health").ok_or("[health] listen is missing")?;
        let listen = health
            .get("listen")
            .and_then(|value| value.as_str())
            .ok_or("[health] listen is missing")?;
        let (_, port) = listen
            .rsplit_once(':')
            .ok_or_else(|| -> BoxError { format!("no port in {listen}").into() })?;
        port.parse::<u16>().map_err(|error| -> BoxError {
            format!("the health port of the config: {error}").into()
        })
    }

    /// The health check of the image: the program it runs is the entrypoint,
    /// the subcommand it names exists in the CLI, and the port it probes is
    /// the port of `[health] listen` (given or defaulted).
    fn containerfile_healthcheck_violations(
        containerfile: &str,
        cli: &str,
        config: &str,
    ) -> Result<Vec<Violation>, BoxError> {
        let mut out = Vec::new();
        let entrypoint = json_array_line(containerfile, "ENTRYPOINT")?;
        let program = entrypoint
            .first()
            .ok_or("the ENTRYPOINT names no program")?;
        let healthcheck = json_array_line(containerfile, "HEALTHCHECK")?;
        let check_program = healthcheck
            .first()
            .ok_or("the HEALTHCHECK CMD names no program")?;
        if check_program != program {
            out.push(format!(
                "the health check runs {check_program}, the entrypoint runs {program}"
            ));
        }
        let Some(subcommand) = healthcheck.get(1) else {
            out.push("the health check names no subcommand".to_owned());
            return Ok(out);
        };
        let names = cli_subcommands(cli)?;
        if !names.iter().any(|name| name == subcommand) {
            out.push(format!(
                "the health check runs the subcommand {subcommand}, the CLI has {names:?}"
            ));
        }
        let port = example_health_port(config)?;
        let given = healthcheck
            .iter()
            .position(|argument| argument == "--port")
            .and_then(|index| healthcheck.get(index.saturating_add(1)));
        if let Some(value) = given {
            let probed = value
                .parse::<u16>()
                .map_err(|error| format!("the health check port {value}: {error}"))?;
            if probed != port {
                out.push(format!(
                    "the health check probes port {probed}, the config listens on {port}"
                ));
            }
        } else {
            let default = cli_healthcheck_default_port(cli)?;
            if default != port {
                out.push(format!(
                    "the health check has no --port and the CLI defaults to {default}, the config listens on {port}"
                ));
            }
        }
        Ok(out)
    }

    /// Pins that the `HEALTHCHECK` of the image runs a subcommand the CLI
    /// really has and probes the port of `[health] listen`: Docker runs it,
    /// Podman does not, so a wrong name or port would only show up there.
    #[test]
    fn the_image_health_check_matches_the_cli_and_the_config() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let containerfile = fs::read_to_string(root.join("deploy/Containerfile"))?;
        let cli = fs::read_to_string(root.join("crates/dinstar-smpp-gw/src/cli.rs"))?;
        let config = fs::read_to_string(root.join("deploy/config.example.toml"))?;
        let violations = containerfile_healthcheck_violations(&containerfile, &cli, &config)?;
        assert!(
            violations.is_empty(),
            "the image health check: {}",
            violations.join(", ")
        );
        assert_eq!(
            example_health_port(&config)?,
            9_464_u16,
            "the example config listens on the documented port"
        );
        assert_eq!(
            cli_healthcheck_default_port(&cli)?,
            9_464_u16,
            "the CLI defaults to the documented port"
        );
        Ok(())
    }

    /// The self-test of the health check guard: a made-up image whose check
    /// names a subcommand that does not exist and a port nothing listens on.
    #[test]
    fn a_made_up_image_health_check_is_found() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let cli = fs::read_to_string(root.join("crates/dinstar-smpp-gw/src/cli.rs"))?;
        let config = fs::read_to_string(root.join("deploy/config.example.toml"))?;
        let containerfile = concat!(
            "ENTRYPOINT [\"/usr/local/bin/dinstar-smpp-gw\"]\n",
            "CMD [\"run\", \"--config\", \"/etc/dinstar-smpp-gw/config.toml\"]\n",
            "HEALTHCHECK CMD [\"/usr/local/bin/dinstar-smpp-gw\", \"healthy\", \"--port\", \"1\"]\n",
        );
        assert_eq!(
            containerfile_healthcheck_violations(containerfile, &cli, &config)?,
            vec![
                "the health check runs the subcommand healthy, the CLI has [\"run\", \"check-config\", \"healthcheck\", \"probe\", \"export\", \"import\", \"history\", \"version\"]".to_owned(),
                "the health check probes port 1, the config listens on 9464".to_owned(),
            ],
            "both faults of the made-up image"
        );
        // The same image with the real subcommand and no `--port` is clean,
        // because the CLI default is the port of the config.
        let fixed = concat!(
            "ENTRYPOINT [\"/usr/local/bin/dinstar-smpp-gw\"]\n",
            "HEALTHCHECK CMD [\"/usr/local/bin/dinstar-smpp-gw\", \"healthcheck\"]\n",
        );
        assert_eq!(
            containerfile_healthcheck_violations(fixed, &cli, &config)?,
            Vec::<Violation>::new(),
            "the fixed image"
        );
        Ok(())
    }

    /// The body of `check_export` in the smoke script: from its definition to
    /// the closing brace at column zero.
    fn check_export_body(text: &str) -> Result<String, BoxError> {
        let lines = numbered(text);
        let start = lines
            .iter()
            .position(|line| is_code(&line.text) && line.text.starts_with("check_export() {"))
            .ok_or("check_export is missing")?;
        let mut body = String::new();
        for line in lines.into_iter().skip(start.saturating_add(1)) {
            if line.text == "}" {
                break;
            }
            body.push_str(&line.text);
            body.push('\n');
        }
        if body.is_empty() {
            return Err("check_export has no body".into());
        }
        Ok(body)
    }

    /// The violations of the export check of the smoke script: it reads the
    /// volume through `podman unshare`, and it tells the exit status of
    /// `podman unshare` apart from the exit status of `test`.
    fn check_export_violations(text: &str) -> Result<Vec<Violation>, BoxError> {
        let body = check_export_body(text)?;
        let mut out = Vec::new();
        if !body.contains("podman unshare test -s \"${mount}/smoke-$1.age\"") {
            out.push("the check does not read the volume through `podman unshare`".to_owned());
        }
        if !body.contains("|| status=$?") {
            out.push("the check does not keep the exit status".to_owned());
        }
        let mut missing_branch = true;
        let mut other_branch = String::new();
        for line in body.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("1)") && trimmed.contains("the export wrote no file") {
                missing_branch = false;
            }
            if trimmed.starts_with("*)") {
                other_branch = trimmed.to_owned();
            }
        }
        if missing_branch {
            out.push("no branch reports the export of status 1".to_owned());
        }
        if other_branch.is_empty() {
            out.push("no branch reports a failure of `podman unshare` itself".to_owned());
        } else if other_branch.contains("the export wrote no file") {
            out.push("the `*)` branch reports the export instead of the check".to_owned());
        } else {
            // A branch of its own: nothing to report.
        }
        Ok(out)
    }

    /// Pins that the export check of the smoke script tells "the export wrote
    /// no file" (status 1 of `test`) apart from a `podman unshare` that could
    /// not run at all.
    #[test]
    fn the_smoke_export_check_reports_a_broken_check_apart() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let script = fs::read_to_string(root.join("scripts/container-smoke.sh"))?;
        let violations = check_export_violations(&script)?;
        assert!(
            violations.is_empty(),
            "the export check: {}",
            violations.join(", ")
        );
        let body = check_export_body(&script)?;
        assert_eq!(
            check_export_violations(&format!("check_export() {{\n{body}\n}}\n"))?,
            Vec::<Violation>::new(),
            "the body of the real script"
        );
        Ok(())
    }

    /// The self-test of the export check guard: the old one-liner folds every
    /// failure of `podman unshare` into the export message.
    #[test]
    fn a_made_up_smoke_export_check_is_found() -> Result<(), BoxError> {
        let script = concat!(
            "check_export() {\n",
            "    local mount\n",
            "    mount=\"$(podman volume inspect --format '{{.Mountpoint}}' \"${VOLUME}\")\" ||\n",
            "        fail \"$1: podman volume inspect\"\n",
            "    podman unshare test -s \"${mount}/smoke-$1.age\" || fail \"$1: the export wrote no file\"\n",
            "}\n",
            "\n",
            "other() {\n",
            "    return 0\n",
            "}\n",
        );
        assert_eq!(
            check_export_violations(script)?,
            vec![
                "the check does not keep the exit status".to_owned(),
                "no branch reports the export of status 1".to_owned(),
                "no branch reports a failure of `podman unshare` itself".to_owned(),
            ],
            "the three faults of the made-up check"
        );
        Ok(())
    }
    /// The `CLONE_NEW*` flags of `clone` (linux/sched.h), including
    /// `CLONE_NEWTIME` (0x80).
    const CLONE_NEW_FLAGS: [u64; 8] = [
        0x0000_0080_u64,
        0x0002_0000_u64,
        0x0200_0000_u64,
        0x0400_0000_u64,
        0x0800_0000_u64,
        0x1000_0000_u64,
        0x2000_0000_u64,
        0x4000_0000_u64,
    ];

    /// The rule of the profile whose `names` list holds `name`.
    fn rule<'profile>(
        profile: &'profile Value,
        name: &'profile str,
    ) -> Result<&'profile Value, BoxError> {
        let syscalls = profile
            .get("syscalls")
            .and_then(Value::as_array)
            .ok_or("the profile has no syscalls list")?;
        syscalls
            .iter()
            .find(|candidate| {
                candidate
                    .get("names")
                    .and_then(Value::as_array)
                    .is_some_and(|names| names.iter().any(|entry| entry.as_str() == Some(name)))
            })
            .ok_or_else(|| "no rule names the call".into())
    }

    /// Pins that the `clone` mask covers every `CLONE_NEW*` flag, that the
    /// mask is the one the document names, and that the `clone3` rule fails
    /// with ENOSYS (38).
    #[test]
    fn clone_rules_match_the_document() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let profile: Value =
            serde_json::from_str(&fs::read_to_string(root.join("deploy/seccomp.json"))?)?;
        let clone = rule(&profile, "clone")?;
        let args = clone
            .get("args")
            .and_then(Value::as_array)
            .ok_or("the clone rule has no args")?;
        let arg = args.first().ok_or("the clone rule has no arg")?;
        let mask = arg
            .get("value")
            .and_then(Value::as_u64)
            .ok_or("the clone arg has no value")?;
        assert_eq!(mask, 0x7E02_0080_u64, "the clone mask drifted");
        for flag in CLONE_NEW_FLAGS {
            assert_ne!(
                mask & flag,
                0,
                "the clone mask misses the flag {flag:#010x}"
            );
        }
        let clone3 = rule(&profile, "clone3")?;
        assert_eq!(
            clone3.get("errnoRet").and_then(Value::as_i64),
            Some(38),
            "the clone3 errno drifted"
        );
        let doc = fs::read_to_string(root.join("deploy/seccomp.md"))?;
        assert!(
            doc.contains("0x7E020080"),
            "the document does not name the clone mask"
        );
        Ok(())
    }

    /// The call names the "Added by hand" table of the document lists.
    fn added_by_hand(doc: &str) -> Vec<String> {
        doc.lines()
            .take_while(|line| *line != "## Other processors")
            .filter(|line| line.starts_with("| `"))
            .flat_map(|line| {
                line.split('|')
                    .nth(1)
                    .unwrap_or_default()
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_owned)
            })
            .collect()
    }

    /// The rules of the profile for every processor. The rules for routers,
    /// which carry `includes`, have a test of their own.
    fn rules(profile: &Value) -> Result<Vec<&Value>, BoxError> {
        let list = profile
            .get("syscalls")
            .and_then(Value::as_array)
            .ok_or("the profile has no syscalls list")?;
        Ok(list
            .iter()
            .filter(|rule| rule.get("includes").is_none())
            .collect())
    }

    /// Every allowed call once, without `clone`, which the document counts
    /// as a special rule.
    fn allowed_names(profile: &Value) -> Result<BTreeSet<&str>, BoxError> {
        Ok(rules(profile)?
            .iter()
            .filter(|rule| rule.get("action").and_then(Value::as_str) == Some("SCMP_ACT_ALLOW"))
            .filter_map(|rule| rule.get("names").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| *name != "clone")
            .collect())
    }

    /// The argument checks of every allowing rule for `name`: index,
    /// operator, value and second value. A rule without a check gives an
    /// empty string.
    ///
    /// The set drops the order of the rules, which seccomp evaluates in
    /// any order, and a rule with another action.
    fn argument_checks(profile: &Value, name: &str) -> Result<BTreeSet<String>, BoxError> {
        let mut found = BTreeSet::new();
        for rule in rules(profile)? {
            if rule.get("action").and_then(Value::as_str) != Some("SCMP_ACT_ALLOW") {
                continue;
            }
            let names = rule.get("names").and_then(Value::as_array);
            if !names.is_some_and(|list| list.iter().any(|entry| entry.as_str() == Some(name))) {
                continue;
            }
            let checks: String = rule
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|arg| {
                    let number = |key: &str| arg.get(key).and_then(Value::as_u64);
                    format!(
                        "{:?} {:?} {:?} {:?}",
                        number("index"),
                        arg.get("op").and_then(Value::as_str),
                        number("value"),
                        number("valueTwo"),
                    )
                })
                .collect::<Vec<_>>()
                .join(" and ");
            let _inserted: bool = found.insert(checks);
        }
        Ok(found)
    }

    /// The argument values the profile allows for `name` at `index`: the
    /// `value` (or `valueTwo` for a masked comparison) of the arg at that
    /// index of every allowing rule.
    fn arg_values(
        profile: &Value,
        name: &str,
        index: u64,
        key: &str,
    ) -> Result<BTreeSet<u64>, BoxError> {
        let mut values = BTreeSet::new();
        for rule in rules(profile)? {
            if rule.get("action").and_then(Value::as_str) != Some("SCMP_ACT_ALLOW") {
                continue;
            }
            let names = rule.get("names").and_then(Value::as_array);
            if !names.is_some_and(|list| list.iter().any(|entry| entry.as_str() == Some(name))) {
                continue;
            }
            for arg in rule
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let at_index = arg.get("index").and_then(Value::as_u64) == Some(index);
                if let Some(value) = arg.get(key).and_then(Value::as_u64).filter(|_| at_index) {
                    let _inserted: bool = values.insert(value);
                }
            }
        }
        Ok(values)
    }

    /// The line of the document that starts with the bullet for `name`.
    fn bullet<'doc>(doc: &'doc str, name: &str) -> Result<&'doc str, BoxError> {
        let prefix = format!("- `{name}`");
        doc.lines()
            .find(|line| line.starts_with(prefix.as_str()))
            .ok_or_else(|| format!("the document has no bullet for {name}").into())
    }

    /// A number the document names: decimal, or hexadecimal with a `0x`
    /// prefix.
    fn parse_number(text: &str) -> Result<u64, BoxError> {
        text.strip_prefix("0x")
            .map_or_else(|| text.parse::<u64>(), |hex| u64::from_str_radix(hex, 16))
            .map_err(|error| error.to_string())
            .map_err(Into::into)
    }

    /// The numbers the document names on a bullet line, in brackets.
    fn document_numbers(line: &str) -> Result<Vec<u64>, BoxError> {
        let mut numbers = Vec::new();
        let mut rest = line;
        while let Some((_, tail)) = rest.split_once('(') {
            let (value, after) = tail
                .split_once(')')
                .ok_or("the bullet has an open bracket")?;
            numbers.push(parse_number(value.trim())?);
            rest = after;
        }
        Ok(numbers)
    }

    /// The number a count word stands for.
    fn count_number(word: &str) -> Result<u64, BoxError> {
        match word {
            "one" => Ok(1),
            "two" => Ok(2),
            "three" => Ok(3),
            "four" => Ok(4),
            "five" => Ok(5),
            "six" => Ok(6),
            "seven" => Ok(7),
            "eight" => Ok(8),
            "nine" => Ok(9),
            "ten" => Ok(10),
            _ => Err(format!("the document states the count as {word}").into()),
        }
    }

    /// The count the document states for the operations of a call: the word
    /// after "has " on the bullet line.
    fn stated_count(line: &str) -> Result<u64, BoxError> {
        let after_has = line
            .split_once("has ")
            .map(|(_, rest)| rest)
            .ok_or("the bullet does not state a count")?;
        let word = after_has
            .split_whitespace()
            .next()
            .ok_or("the bullet states no count word")?
            .trim_end_matches(|ch: char| !ch.is_alphanumeric());
        count_number(word)
    }

    /// Pins the calls that are allowed with some arguments only: no socket
    /// but TCP, UDP and a Unix pair, no executable memory, six operations
    /// of `prctl` and three of `ioctl`.
    #[test]
    fn seccomp_arguments_stay_limited() -> Result<(), BoxError> {
        let profile: Value = serde_json::from_str(&fs::read_to_string(
            Path::new(ROOT).join("deploy/seccomp.json"),
        )?)?;
        let equal = |index: u64, value: u64| {
            format!("Some({index}) Some(\"SCMP_CMP_EQ\") Some({value}) Some(0)")
        };
        let masked = |index: u64, mask: u64, value: u64| {
            format!("Some({index}) Some(\"SCMP_CMP_MASKED_EQ\") Some({mask}) Some({value})")
        };
        let socket =
            |family: u64, kind: u64| format!("{} and {}", equal(0, family), masked(1, 15, kind));
        let expected: [(&str, BTreeSet<String>); 6] = [
            (
                "socket",
                [socket(2, 1), socket(2, 2), socket(10, 1), socket(10, 2)].into(),
            ),
            ("socketpair", [equal(0, 1)].into()),
            ("mmap", [masked(2, 4, 0)].into()),
            ("mprotect", [masked(2, 4, 0)].into()),
            (
                "prctl",
                [4, 15, 23, 24, 38, 47]
                    .map(|value| equal(0, value))
                    .into_iter()
                    .collect(),
            ),
            (
                "ioctl",
                [0x5401, 0x5413, 0x5421]
                    .map(|value| equal(1, value))
                    .into_iter()
                    .collect(),
            ),
        ];
        for (name, checks) in expected {
            assert_eq!(argument_checks(&profile, name)?, checks, "{name}");
        }
        Ok(())
    }

    /// The rules the profile adds for 32-bit ARM and MIPS: the processors,
    /// the calls and the compared argument.
    fn router_rules(profile: &Value) -> Result<Vec<String>, BoxError> {
        let list = profile
            .get("syscalls")
            .and_then(Value::as_array)
            .ok_or("the profile has no syscalls list")?;
        Ok(list
            .iter()
            .filter_map(|rule| {
                let arches = rule.pointer("/includes/arches")?;
                let (names, action) = (rule.get("names")?, rule.get("action")?);
                let check = rule.get("args").map_or_else(String::new, |args| {
                    format!(
                        " {} {} {}",
                        args.pointer("/0/index").unwrap_or(&Value::Null),
                        args.pointer("/0/op").unwrap_or(&Value::Null),
                        args.pointer("/0/value").unwrap_or(&Value::Null),
                    )
                });
                Some(format!("{arches} {action} {names}{check}").replace('"', ""))
            })
            .collect())
    }

    /// Pins the rules for routers, each with both names of little-endian
    /// MIPS: Podman says `mipsel`, Go and the images say `mipsle`.
    #[test]
    fn the_rules_for_routers_are_exact() -> Result<(), BoxError> {
        let profile: Value = serde_json::from_str(&fs::read_to_string(
            Path::new(ROOT).join("deploy/seccomp.json"),
        )?)?;
        assert_eq!(
            router_rules(&profile)?,
            [
                "[arm,mips,mipsle,mipsel] SCMP_ACT_ALLOW [_llseek,clock_gettime64,clock_nanosleep_time64,fcntl64,fstat64,fstatat64,ftruncate64,futex_time64,ppoll_time64,recv,send,sigreturn,stat64]",
                "[arm] SCMP_ACT_ALLOW [set_tls]",
                "[mips,mipsle,mipsel] SCMP_ACT_ALLOW [set_thread_area]",
                "[arm,mips,mipsle,mipsel] SCMP_ACT_ALLOW [mmap2] 2 SCMP_CMP_MASKED_EQ 4",
                "[mips,mipsle,mipsel] SCMP_ACT_ALLOW [ioctl] 1 SCMP_CMP_EQ 21517",
                "[mips,mipsle,mipsel] SCMP_ACT_ALLOW [ioctl] 1 SCMP_CMP_EQ 1074295912",
                "[mips,mipsle,mipsel] SCMP_ACT_ALLOW [ioctl] 1 SCMP_CMP_EQ 26238",
                "[mips,mipsle,mipsel] SCMP_ACT_ALLOW [ioctl] 1 SCMP_CMP_EQ 1074024960",
            ]
        );
        let processors: Vec<&str> = profile
            .get("archMap")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("architecture").and_then(Value::as_str))
            .collect();
        assert_eq!(
            processors,
            [
                "SCMP_ARCH_X86_64",
                "SCMP_ARCH_AARCH64",
                "SCMP_ARCH_ARM",
                "SCMP_ARCH_MIPS",
                "SCMP_ARCH_MIPSEL",
            ]
        );
        assert!(
            profile.get("architectures").is_none(),
            "Podman refuses a profile with both lists"
        );
        Ok(())
    }

    /// Pins that both images are the same but for the way the program gets
    /// in: everything from `FROM scratch` on, and the user and data folder.
    #[test]
    fn the_image_for_routers_is_the_same() -> Result<(), BoxError> {
        let read = |name: &str| fs::read_to_string(Path::new(ROOT).join("deploy").join(name));
        let (image, router) = (read("Containerfile")?, read("Containerfile.prebuilt")?);
        for start in ["    install -d -m 0755 /rootfs/etc", "FROM scratch\n"] {
            let tail = |text: &str| text.split_once(start).map(|(_, rest)| rest.to_owned());
            let expected = tail(&image).ok_or("the image lacks the line")?;
            assert_eq!(tail(&router), Some(expected), "after {start}");
        }
        Ok(())
    }

    /// Pins that the publish job joins every image the workflow builds:
    /// the join loop reads one digest file per architecture, and every
    /// architecture of the `image` and `router-image` jobs is in the loop.
    #[test]
    fn publish_joins_every_image_the_workflow_builds() -> Result<(), BoxError> {
        let workflow = fs::read_to_string(Path::new(ROOT).join(RELEASE_WORKFLOW))?;
        let mut looped: Vec<&str> = Vec::new();
        let mut loop_line = None;
        for line in workflow.lines() {
            if let Some(rest) = line.trim().strip_prefix("for arch in ") {
                looped = rest
                    .split_whitespace()
                    .map(|word| word.trim_end_matches(';'))
                    .take_while(|word| !word.is_empty() && !["do", "done"].contains(word))
                    .collect();
                loop_line = Some(line.to_owned());
            }
        }
        if loop_line.is_none() {
            return Err("the publish job has no join loop".into());
        }
        assert!(
            workflow.contains(r#"$(cat "digest-${arch}")"#),
            "the join loop does not read the digest of each architecture"
        );
        let mut built: Vec<String> = Vec::new();
        for line in workflow.lines() {
            let trimmed = line.trim();
            let entry = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some(rest) = entry.strip_prefix("arch: ") {
                built.push(rest.trim().to_owned());
            }
        }
        built.sort();
        let mut looped_sorted: Vec<&str> = looped.into_iter().collect();
        looped_sorted.sort_unstable();
        assert_eq!(
            looped_sorted,
            built.iter().map(String::as_str).collect::<Vec<_>>(),
            "the join loop and the image jobs disagree about the architectures"
        );
        assert_eq!(built.len(), 5, "the workflow builds five images");
        Ok(())
    }

    /// Pins that the router section of the operations page offers both
    /// runtimes and tells how each one gets the secrets.
    ///
    /// The section names Podman and Docker, its command uses Podman's
    /// `--secret` flags, and the text says Docker's `run` has none of them.
    #[test]
    fn the_router_section_serves_both_runtimes() -> Result<(), BoxError> {
        let page = fs::read_to_string(Path::new(ROOT).join("docs/operations.md"))?;
        let (_before, section) = page
            .split_once("## On a router\n")
            .ok_or("the operations page has no router section")?;
        let router_section = section
            .split_once("\n## ")
            .map_or(section, |(head, _rest)| head);
        assert!(
            router_section.contains("Podman") && router_section.contains("Docker"),
            "the section does not offer both runtimes"
        );
        assert!(
            router_section.contains("--secret dsgw_telegram_bot_token"),
            "the command does not use Podman's --secret flags"
        );
        assert!(
            router_section.contains("Docker's `run` has no `--secret`"),
            "the section does not say how Docker gets the secrets"
        );
        Ok(())
    }

    /// Pins that `argument_checks` reads only the allowing rules: a rule
    /// with another action is invisible, even when the same name stays
    /// allowed through another rule.
    #[test]
    fn an_errno_rule_is_invisible_to_the_argument_checks() -> Result<(), BoxError> {
        let profile: Value = serde_json::from_str(
            r#"{
                "syscalls": [
                    {
                        "names": ["socket"],
                        "action": "SCMP_ACT_ALLOW",
                        "args": [{"index": 0, "value": 2, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    },
                    {
                        "names": ["socket"],
                        "action": "SCMP_ACT_ERRNO",
                        "args": [{"index": 0, "value": 10, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    }
                ]
            }"#,
        )?;
        let expected: BTreeSet<String> =
            [r#"Some(0) Some("SCMP_CMP_EQ") Some(2) Some(0)"#.to_owned()].into();
        assert_eq!(argument_checks(&profile, "socket")?, expected);
        Ok(())
    }

    /// Pins that the order of the rules does not matter: two profiles that
    /// allow the same calls with the same arguments in a different rule
    /// order give the same argument checks.
    #[test]
    fn the_rule_order_does_not_matter() -> Result<(), BoxError> {
        let first: Value = serde_json::from_str(
            r#"{
                "syscalls": [
                    {
                        "names": ["prctl"],
                        "action": "SCMP_ACT_ALLOW",
                        "args": [{"index": 0, "value": 4, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    },
                    {
                        "names": ["prctl"],
                        "action": "SCMP_ACT_ALLOW",
                        "args": [{"index": 0, "value": 15, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    }
                ]
            }"#,
        )?;
        let second: Value = serde_json::from_str(
            r#"{
                "syscalls": [
                    {
                        "names": ["prctl"],
                        "action": "SCMP_ACT_ALLOW",
                        "args": [{"index": 0, "value": 15, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    },
                    {
                        "names": ["prctl"],
                        "action": "SCMP_ACT_ALLOW",
                        "args": [{"index": 0, "value": 4, "valueTwo": 0, "op": "SCMP_CMP_EQ"}]
                    }
                ]
            }"#,
        )?;
        assert_eq!(
            argument_checks(&first, "prctl")?,
            argument_checks(&second, "prctl")?
        );
        Ok(())
    }

    /// Pins that the special-rule bullets of `deploy/seccomp.md` describe
    /// the profile.
    ///
    /// The operations and numbers the document names for `prctl` and
    /// `ioctl` are the ones the profile allows, and the counts the
    /// document states match the rule counts. The families, types and the
    /// executable-memory claim of the `socket`, `socketpair`, `mmap` and
    /// `mprotect` bullets match the profile too.
    #[test]
    fn seccomp_document_matches_the_profile() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let profile: Value =
            serde_json::from_str(&fs::read_to_string(root.join("deploy/seccomp.json"))?)?;
        let doc = fs::read_to_string(root.join("deploy/seccomp.md"))?;

        // The socket bullet names the families and the socket types.
        let socket_line = bullet(&doc, "socket")?;
        let families = arg_values(&profile, "socket", 0, "value")?;
        let kinds = arg_values(&profile, "socket", 1, "valueTwo")?;
        for (family, word) in [(2_u64, "IPv4"), (10_u64, "IPv6")] {
            assert_eq!(
                socket_line.contains(word),
                families.contains(&family),
                "the socket bullet and the profile disagree about {word}"
            );
        }
        for (kind, word) in [(1_u64, "TCP"), (2_u64, "UDP")] {
            assert_eq!(
                socket_line.contains(word),
                kinds.contains(&kind),
                "the socket bullet and the profile disagree about {word}"
            );
        }

        // The socketpair claim sits on the socket bullet.
        let socketpair = arg_values(&profile, "socketpair", 0, "value")?;
        assert_eq!(
            socket_line.contains("Unix pair"),
            socketpair.contains(&1_u64),
            "the socket bullet and the profile disagree about the Unix pair"
        );

        // The mmap bullet covers mmap and mprotect: neither makes memory
        // executable, which the profile enforces with the PROT_EXEC mask.
        let mmap_line = bullet(&doc, "mmap")?;
        for name in ["mmap", "mprotect"] {
            let values = arg_values(&profile, name, 2, "value")?;
            assert_eq!(
                mmap_line.contains("executable"),
                values.contains(&4_u64),
                "the mmap bullet and the profile disagree about {name}"
            );
        }

        // The prctl and ioctl bullets name every operation with its number,
        // decimal for prctl and hexadecimal for ioctl, and state the count.
        for (name, index, hex) in [("prctl", 0_u64, false), ("ioctl", 1_u64, true)] {
            let line = bullet(&doc, name)?;
            let values = arg_values(&profile, name, index, "value")?;
            for value in &values {
                let shown = if hex {
                    format!("({value:#06x})")
                } else {
                    format!("({value})")
                };
                assert!(
                    line.contains(&shown),
                    "the {name} bullet does not name operation {value}"
                );
            }
            for number in document_numbers(line)? {
                assert!(
                    values.contains(&number),
                    "the {name} bullet names {number} but the profile does not allow it"
                );
            }
            assert_eq!(
                stated_count(line)?,
                u64::try_from(values.len()).map_err(|error| error.to_string())?,
                "the {name} bullet states the wrong count"
            );
        }
        Ok(())
    }

    /// Pins that the accounting closes: the profile holds 92 allowed names,
    /// the table lists 44 of them, the 48 that remain are the observed-only
    /// names, and 48 + 12 gives the 60 names the strace run reported.
    #[test]
    fn seccomp_accounting_closes() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let profile: Value =
            serde_json::from_str(&fs::read_to_string(root.join("deploy/seccomp.json"))?)?;
        let names = allowed_names(&profile)?;
        assert_eq!(names.len(), 92, "the allowed name count drifted");
        let doc = fs::read_to_string(root.join("deploy/seccomp.md"))?;
        let added = added_by_hand(&doc);
        assert_eq!(added.len(), 44, "the table name count drifted");
        let added_names: Vec<&str> = added.iter().map(String::as_str).collect();
        for name in &added_names {
            assert!(
                names.contains(name),
                "{name} is in the table but not in the profile"
            );
        }
        let observed_only = names
            .iter()
            .filter(|name| !added_names.contains(&**name))
            .count();
        assert_eq!(observed_only, 48, "the observed-only count drifted");
        let total = observed_only
            .checked_add(added_names.len())
            .ok_or("the counts overflow")?;
        assert_eq!(total, names.len(), "the counts do not add up");
        let strace = observed_only.checked_add(12).ok_or("the counts overflow")?;
        assert_eq!(strace, 60, "the strace count does not close");
        assert!(
            doc.contains("92 names"),
            "the document does not claim 92 names"
        );
        assert!(
            doc.contains("60 names"),
            "the document does not claim 60 names"
        );
        assert!(
            doc.contains("12 of these 18"),
            "the document does not say 12 were observed"
        );
        Ok(())
    }

    /// The secret files the README secrets block writes, in the order the
    /// block writes them.
    const README_SECRET_FILES: [&str; 3] = ["storage_keys", "smpp_password", "telegram_bot_token"];

    /// The secret names the README secrets block creates, in the order the
    /// block creates them.
    const README_SECRET_NAMES: [&str; 3] = [
        "dsgw_storage_keys",
        "dsgw_smpp_password",
        "dsgw_telegram_bot_token",
    ];

    /// Pins that the README secrets block is self-contained.
    ///
    /// It writes every file it creates a secret from, creates each secret
    /// from its file, and deletes every file it wrote, so running the block
    /// verbatim in an empty directory leaves no file behind.
    #[test]
    fn readme_secrets_block_is_self_contained() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let doc = fs::read_to_string(root.join("deploy/quadlet/README.md"))?;
        let mut writes: Vec<&str> = Vec::new();
        let mut creates: Vec<(&str, &str)> = Vec::new();
        let mut removes: Vec<&str> = Vec::new();
        for line in doc.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("printf ") {
                if let Some((_quote, target)) = rest.split_once(" > ") {
                    writes.push(target.trim());
                }
            } else if let Some(rest) = trimmed.strip_prefix("podman secret create ") {
                let (name, file) = rest.split_once(' ').ok_or_else(|| {
                    format!("the block creates a secret without a file: {trimmed}")
                })?;
                creates.push((name, file.trim()));
            } else if let Some(rest) = trimmed.strip_prefix("rm ") {
                removes.extend(rest.split_whitespace());
            } else {
                // Any other line of the block is not a write, a create or a delete.
            }
        }
        assert_eq!(
            writes, README_SECRET_FILES,
            "the block does not write the files it names"
        );
        let expected_creates: Vec<(&str, &str)> = README_SECRET_NAMES
            .iter()
            .copied()
            .zip(README_SECRET_FILES)
            .collect();
        assert_eq!(
            creates, expected_creates,
            "the block does not create each secret from its file"
        );
        assert_eq!(
            removes, README_SECRET_FILES,
            "the block does not delete the files it wrote"
        );
        Ok(())
    }

    /// The release workflow: its tag check reads the program version from
    /// the crate manifest.
    const RELEASE_WORKFLOW: &str = ".github/workflows/release.yml";

    /// The manifest the release workflow reads the version from.
    const PROGRAM_MANIFEST: &str = "crates/dinstar-smpp-gw/Cargo.toml";

    /// The sed range that restricts the version read to the `[package]`
    /// table: from the `[package]` header to the next table header.
    const PACKAGE_RANGE: &str = "/^\\[package\\]/,/^\\[/";

    /// The version a `version = "<value>"` line carries, as the sed
    /// substitution captures it.
    fn version_line(line: &str) -> Option<String> {
        let rest = line.strip_prefix("version = \"")?;
        let value = rest.strip_suffix('"')?;
        Some(value.to_owned())
    }

    /// The versions the release sed prints for `text`: every line matching
    /// `^version = "<value>"$`, restricted to the `[package]` table when
    /// `package_only` is true and to the whole file when it is false.
    fn version_lines(text: &str, package_only: bool) -> Vec<String> {
        let mut in_package = false;
        let mut out = Vec::new();
        for line in text.lines() {
            if package_only {
                if !in_package {
                    if line == "[package]" {
                        in_package = true;
                    }
                    continue;
                }
                if line.starts_with('[') {
                    in_package = false;
                    continue;
                }
            }
            if let Some(value) = version_line(line) {
                out.push(value);
            }
        }
        out
    }

    /// The shell expansion of `name`: `${name}`, as the workflow writes it.
    ///
    /// Built inside a `format!` macro so the `{name}` is a real argument
    /// and `literal_string_with_formatting_args` stays quiet.
    fn shell_var(name: &str) -> String {
        format!("${{{name}}}")
    }

    /// Pins that the release workflow reads the version with a sed
    /// restricted to the `[package]` table of the program manifest, refuses
    /// an empty version, compares the tag with it, and that the restricted
    /// sed prints exactly the version the manifest declares.
    #[test]
    #[expect(
        clippy::too_long_first_doc_paragraph,
        reason = "one paragraph names every part of the check"
    )]
    fn release_version_check_reads_the_package_version() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let workflow = fs::read_to_string(root.join(RELEASE_WORKFLOW))?;
        let sed_lines: Vec<&str> = workflow
            .lines()
            .filter(|line| line.contains("sed -n") && line.contains("Cargo.toml"))
            .collect();
        let [sed_line] = sed_lines.as_slice() else {
            return Err(format!("the workflow holds {} sed lines", sed_lines.len()).into());
        };
        assert!(
            sed_line.contains(PACKAGE_RANGE),
            "the sed is not restricted to the [package] table: {sed_line}"
        );
        assert!(
            sed_line.contains(PROGRAM_MANIFEST),
            "the sed does not read the program manifest: {sed_line}"
        );
        let version_expansion = shell_var("version");
        assert!(
            workflow.contains(&format!("test -n \"{version_expansion}\"")),
            "an empty version is not refused"
        );
        let tag_expansion = shell_var("GITHUB_REF_NAME");
        assert!(
            workflow.contains(&format!(
                "test \"{tag_expansion}\" = \"v{version_expansion}\""
            )),
            "the tag is not compared with the version"
        );
        let manifest = fs::read_to_string(root.join(PROGRAM_MANIFEST))?;
        let versions = version_lines(&manifest, true);
        let [version] = versions.as_slice() else {
            return Err(format!("the restricted sed prints {} versions", versions.len()).into());
        };
        let doc: Table = toml::from_str(&manifest)?;
        let package = doc
            .get("package")
            .ok_or("the manifest has no [package] table")?;
        let parsed = package
            .get("version")
            .and_then(|value| value.as_str())
            .ok_or("the manifest has no package version")?;
        assert_eq!(version, parsed, "the sed version drifted from the manifest");
        Ok(())
    }

    /// A manifest whose dependency table carries its own `version = "..."`
    /// line: the reviewer's example of a manifest that grows.
    const DEPENDENCY_VERSION_MANIFEST: &str = concat!(
        "[package]\n",
        "name = \"dinstar-smpp-gw\"\n",
        "version = \"0.1.0\"\n",
        "\n",
        "[dependencies.smpp]\n",
        "version = \"5.0.0\"\n",
    );

    /// Pins that the restricted sed keeps the dependency version out: the
    /// example manifest yields only the package version, while the
    /// unrestricted sed (the form the reviewer removed) yields both.
    #[test]
    fn release_version_check_ignores_dependency_versions() {
        let restricted = version_lines(DEPENDENCY_VERSION_MANIFEST, true);
        assert_eq!(
            restricted,
            vec!["0.1.0".to_owned()],
            "the restricted sed must print only the package version"
        );
        let unrestricted = version_lines(DEPENDENCY_VERSION_MANIFEST, false);
        assert_eq!(
            unrestricted,
            vec!["0.1.0".to_owned(), "5.0.0".to_owned()],
            "the unrestricted sed must print both versions"
        );
    }
}
