//! The result of one check.

use core::fmt;

/// What a check found.
#[derive(Debug)]
pub(crate) struct Verdict {
    /// `PASS`, `FAIL` or `SKIP`.
    word: &'static str,
    /// The letter of the check and what it checks.
    name: String,
    /// The reasons or notes, one line each.
    details: Vec<String>,
}

impl Verdict {
    /// `PASS` without problems, `FAIL` with them.
    pub(crate) fn of(name: impl Into<String>, problems: Vec<String>) -> Self {
        Self {
            word: if problems.is_empty() { "PASS" } else { "FAIL" },
            name: name.into(),
            details: problems,
        }
    }

    /// Nothing to check; counts as passed.
    pub(crate) fn skipped(name: impl Into<String>) -> Self {
        Self {
            word: "SKIP",
            name: name.into(),
            details: Vec::new(),
        }
    }

    /// Adds a line that does not change the result.
    pub(crate) fn with_note(mut self, note: String) -> Self {
        self.details.push(note);
        self
    }

    /// Whether the check failed.
    pub(crate) fn failed(&self) -> bool {
        self.word == "FAIL"
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.word, self.name)?;
        for line in &self.details {
            write!(f, "\n  {line}")?;
        }
        Ok(())
    }
}
