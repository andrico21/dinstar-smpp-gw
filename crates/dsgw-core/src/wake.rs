//! The DLR wake-up (plan §R19).
//!
//! Notified by todos 28 and 29 (a receipt stored, a submit recorded),
//! awaited by todo 30 (the DLR processor). A newtype over
//! `Arc<tokio::sync::Notify>` so every pipeline shares one wake-up.

use alloc::sync::Arc;

use tokio::sync::Notify;

/// The DLR wake-up (plan §R19).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DlrWake {
    /// The shared wake-up notification.
    notify: Arc<Notify>,
}

impl DlrWake {
    /// Builds a fresh wake-up.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self {
            notify: Arc::new(Notify::new()),
        }
    }

    /// Wakes one waiter.
    #[inline]
    pub fn notify_one(&self) {
        self.notify.notify_one();
    }

    /// Waits for one notification.
    // cancel-safe: `Notify::notified` is cancel-safe.
    #[inline]
    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

impl Default for DlrWake {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
