//! The startup warnings emitted during config loading (plan §R12).
//!
//! A [`StartupWarning`] is a non-fatal observation the operator should see:
//! a world-readable secret file, an export recipient that is no `age1pq` key, and
//! so on. Warnings are printed by `check-config` and logged at WARN by `run`.

use core::fmt::{Display, Formatter, Result as FmtResult};

/// One startup warning (§R12).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StartupWarning {
    /// A secret file is world-readable (mode bit `0o004`).
    WorldReadableSecret {
        /// The secret file path.
        path: String,
    },

    /// An export recipient is no valid `age1pq` key: `export` will refuse to
    /// write a backup.
    BadRecipient {
        /// The place in `crypto.export_recipients`, counted from 1.
        index: usize,
    },
}

impl Display for StartupWarning {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::WorldReadableSecret { path } => {
                write!(f, "secret file {path} is world-readable")
            }
            Self::BadRecipient { index } => write!(
                f,
                "export recipient {index} is not a valid age1pq key: `export` cannot write a backup"
            ),
        }
    }
}
