//! The startup warnings emitted during config loading (plan §R12).
//!
//! A [`StartupWarning`] is a non-fatal observation the operator should see:
//! a world-readable secret file, a missing `age1pq` export recipient, and so
//! on. Warnings are printed by `check-config` and logged at WARN by `run`.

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

    /// No `age1pq` export recipient is configured.
    NoPqRecipient,
}

impl Display for StartupWarning {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::WorldReadableSecret { path } => {
                write!(f, "secret file {path} is world-readable")
            }
            Self::NoPqRecipient => f.write_str("no age1pq export recipient (warning)"),
        }
    }
}
