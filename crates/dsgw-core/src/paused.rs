//! The paused-destinations registry (plan §R6.8).
//!
/// Written by the guard (todo 32), read by the delivery worker (todo 28):
/// a paused destination's deliveries wait (fail closed). The registry is
/// an `Arc<ArcSwap<HashSet<DestinationKey>>>` wrapper, so the guard can
/// swap the whole set without locking the delivery worker.
use alloc::sync::Arc;
use std::collections::HashSet;

use arc_swap::ArcSwap;

use crate::model::DestinationKey;

/// The paused-destinations registry (plan §R6.8).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PausedDestinations {
    /// The paused destination keys.
    paused: Arc<ArcSwap<HashSet<DestinationKey>>>,
}

impl PausedDestinations {
    /// Builds an empty registry.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self {
            paused: Arc::new(ArcSwap::from_pointee(HashSet::new())),
        }
    }

    /// Whether `key` is paused.
    #[must_use]
    #[inline]
    pub fn is_paused(&self, key: &DestinationKey) -> bool {
        self.paused.load().contains(key)
    }

    /// Pauses `key`.
    #[inline]
    pub fn pause(&self, key: DestinationKey) {
        let mut next = HashSet::new();
        next.extend(self.paused.load().iter().cloned());
        let _inserted: bool = next.insert(key);
        self.paused.store(Arc::new(next));
    }

    /// Resumes `key`.
    #[inline]
    pub fn resume(&self, key: &DestinationKey) {
        let mut next = HashSet::new();
        next.extend(self.paused.load().iter().cloned());
        let _removed: bool = next.remove(key);
        self.paused.store(Arc::new(next));
    }

    /// The paused keys.
    #[must_use]
    #[inline]
    pub fn paused_keys(&self) -> Vec<DestinationKey> {
        self.paused.load().iter().cloned().collect()
    }
}

impl Default for PausedDestinations {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
