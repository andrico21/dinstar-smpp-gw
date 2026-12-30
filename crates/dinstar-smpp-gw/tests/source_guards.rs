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
    use core::error::Error;
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    /// The workspace root: two levels up from this crate's manifest directory.
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

    /// The needles the harden check looks for.
    const HARDEN_NEEDLES: [&str; 4] = ["caps::", "prctl", "setrlimit", "umask("];

    /// The needles the TLS-builder check looks for.
    const TLS_NEEDLES: [&str; 2] = ["ClientConfig::builder", "ServerConfig::builder"];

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

    /// In `startup.rs`, `refuse_privileged_identity` comes before the first
    /// `load_config(`.
    #[test]
    fn startup_order_guard() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        let startup = root.join("crates/dinstar-smpp-gw/src/startup.rs");
        let text = fs::read_to_string(&startup)?;
        let mut refuse_line = None;
        let mut load_line = None;
        for (index, line_text) in text.lines().enumerate() {
            let line = Line {
                number: index + 1,
                text: line_text.to_owned(),
            };
            if !code_line(&line) {
                continue;
            }
            if refuse_line.is_none() && line_text.contains("refuse_privileged_identity") {
                refuse_line = Some(line.number);
            }
            if load_line.is_none() && line_text.contains("load_config(") {
                load_line = Some(line.number);
            }
        }
        let refuse = refuse_line.ok_or("refuse_privileged_identity( missing in startup.rs")?;
        let load = load_line.ok_or("load_config( missing in startup.rs")?;
        assert!(
            refuse < load,
            "refuse_privileged_identity (line {refuse}) must precede load_config (line {load})"
        );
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

    /// The last line of each container file, exactly as todo 37 wrote it.
    const CONTAINER_LAST_LINES: [(&str, &str); 2] = [
        (
            "deploy/Containerfile",
            r#"CMD ["run", "--config", "/etc/dinstar-smpp-gw/config.toml"]"#,
        ),
        (".containerignore", "**/*.bak"),
    ];

    /// Pins that `deploy/Containerfile` and `.containerignore` end with one
    /// newline after their exact last line, so any appended line starts on
    /// a new line instead of gluing onto the last pattern.
    #[test]
    fn container_files_end_with_a_newline() -> Result<(), BoxError> {
        let root = Path::new(ROOT);
        for (rel, last_line) in CONTAINER_LAST_LINES {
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
}
