//! Reading the saved texts back: from the store or from a backup (§R8.7).

use core::fmt::{Debug, Formatter, Result as FmtResult};

use jiff::Timestamp;

use crate::{records::HistoryRecord, store::names_sender};

/// Which saved texts are wanted; an empty filter wants all of them.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct HistoryFilter {
    /// The name of the SIM.
    pub line: Option<String>,
    /// The other side: `+` and the start of a number, or the whole sender.
    pub remote: Option<String>,
    /// The first moment.
    pub since: Option<Timestamp>,
    /// The first moment that is too late.
    pub before: Option<Timestamp>,
}

/// Leaves out `remote`: private data never reaches a log.
impl Debug for HistoryFilter {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("HistoryFilter")
            .field("line", &self.line)
            .field("since", &self.since)
            .field("before", &self.before)
            .finish_non_exhaustive()
    }
}

impl HistoryFilter {
    /// Whether `record` is wanted.
    #[must_use]
    pub fn wants(&self, record: &HistoryRecord) -> bool {
        self.line.as_ref().is_none_or(|line| *line == record.line)
            && self
                .remote
                .as_ref()
                .is_none_or(|entry| names_sender(entry, &record.remote))
            && self.since.is_none_or(|since| record.created_at >= since)
            && self.before.is_none_or(|before| record.created_at < before)
    }
}

/// The saved texts that were found, the oldest first.
#[derive(Default)]
pub struct HistoryFound {
    /// The wanted rows.
    pub rows: Vec<HistoryRecord>,
    /// The number of rows that could not be opened.
    pub unreadable: u64,
}

/// Leaves out the rows: private data never reaches a log.
impl Debug for HistoryFound {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("HistoryFound")
            .field("rows", &self.rows.len())
            .field("unreadable", &self.unreadable)
            .finish()
    }
}

impl HistoryFound {
    /// Keeps `record` when `filter` wants it.
    pub(crate) fn offer(&mut self, record: HistoryRecord, filter: &HistoryFilter) {
        if filter.wants(&record) {
            self.rows.push(record);
        }
    }

    /// Sorts the rows by their time.
    #[must_use]
    pub(crate) fn sorted(mut self) -> Self {
        self.rows
            .sort_by_key(|record| (record.created_at, record.id));
        self
    }
}
