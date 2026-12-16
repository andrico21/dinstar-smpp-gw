//! Errors of the observability crate (plan §R11).

extern crate alloc;

use alloc::fmt;

use tracing_subscriber::{
    EnvFilter,
    filter::ParseError,
    registry::Registry,
    reload::{Error as ReloadError, Handle},
    util::TryInitError,
};

/// Why logging initialisation failed.
///
/// Typed rather than a formatted `String`: the binary crate (todo 24) matches
/// on the variant to pick the exit code.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ObserveError {
    /// The `logging.filter` string is not valid `EnvFilter` syntax.
    #[error("logging filter {filter:?}: {source}")]
    Filter {
        /// The filter string that failed to parse.
        filter: String,
        /// The underlying `EnvFilter` parse failure.
        #[source]
        source: ParseError,
    },

    /// The filter reload failed (the subscriber is gone or the filter lock
    /// is poisoned).
    #[error("logging filter reload {filter:?}")]
    Reload {
        /// The filter string that failed to reload.
        filter: String,
        /// The underlying reload failure.
        #[source]
        source: ReloadError,
    },

    /// The global tracing registry was already installed (a second
    /// [`crate::init_logging`] call in the same process).
    #[error("logging registry already installed: {source}")]
    RegistryInstalled {
        /// The underlying registry-install failure.
        #[source]
        source: TryInitError,
    },

    /// The Prometheus text exposition failed to render.
    #[error("metrics encoding failed: {source}")]
    Encode {
        /// The underlying formatter failure.
        #[source]
        source: fmt::Error,
    },
}

impl ObserveError {
    /// Builds [`ObserveError::Filter`] for `filter` and `source`.
    #[inline]
    pub(crate) fn filter(filter: &str, source: ParseError) -> Self {
        Self::Filter {
            filter: filter.into(),
            source,
        }
    }

    /// Builds [`ObserveError::Reload`] for `filter` and `source`.
    #[inline]
    pub(crate) fn reload(filter: &str, source: ReloadError) -> Self {
        Self::Reload {
            filter: filter.into(),
            source,
        }
    }

    /// Builds [`ObserveError::RegistryInstalled`] for `source`.
    #[inline]
    pub(crate) const fn registry_installed(source: TryInitError) -> Self {
        Self::RegistryInstalled { source }
    }
}

/// Type alias for the reload handle of the global registry.
pub(crate) type FilterReloadHandle = Handle<EnvFilter, Registry>;
