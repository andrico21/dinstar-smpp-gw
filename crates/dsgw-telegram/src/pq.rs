//! The PQ fallback state machine (plan §R9.6, todo 20).
//!
//! Three consecutive connect failures whose source chain is a handshake
//! reset ([`dsgw_tls::is_handshake_reset`]) **and** with no recorded
//! key-exchange completion downgrade the Telegram client to
//! `pq_mode = off` for `pq_fallback_cooldown`. Any recorded completion
//! resets the counter; `require` never falls back.

use alloc::sync::Arc;
use core::{
    fmt::{self, Formatter, Result as FmtResult},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use dsgw_tls::KxObserver;
use rustls::NamedGroup;

/// The number of consecutive handshake resets that trigger the downgrade.
const FALLBACK_THRESHOLD: u32 = 3_u32;

/// The PQ fallback state: counts resets and the cooldown window.
#[derive(Debug)]
pub struct PqFallback {
    /// The endpoint label (for the WARN log and the metric).
    endpoint: &'static str,
    /// The number of consecutive handshake resets without a completion.
    resets: AtomicU32,
    /// The instant the downgrade expires (`None` while `prefer`).
    downgraded_until: Mutex<Option<Instant>>,
    /// The cooldown duration.
    cooldown: Duration,
}

impl PqFallback {
    /// Builds the fallback state for `endpoint` with the given cooldown.
    #[must_use]
    #[inline]
    pub const fn new(endpoint: &'static str, cooldown: Duration) -> Self {
        Self {
            endpoint,
            resets: AtomicU32::new(0_u32),
            downgraded_until: Mutex::new(None),
            cooldown,
        }
    }

    /// Whether the client is currently downgraded to `pq_mode = off`.
    #[must_use]
    #[inline]
    pub fn is_downgraded(&self) -> bool {
        let guard = lock(&self.downgraded_until);
        guard.is_some_and(|until| until > Instant::now())
    }

    /// Records the outcome of one connect attempt.
    ///
    /// `completed` is `true` when a key-exchange completion was recorded
    /// for the attempt; `reset` is [`dsgw_tls::is_handshake_reset`] over
    /// the error chain. Returns `true` when this call triggered the
    /// downgrade (the caller logs the WARN and increments the metric).
    #[inline]
    pub fn record(&self, completed: bool, reset: bool) -> bool {
        if completed {
            self.resets.store(0_u32, Ordering::Relaxed);
            return false;
        }
        if !reset {
            return false;
        }
        let count = self
            .resets
            .fetch_add(1_u32, Ordering::Relaxed)
            .saturating_add(1_u32);
        if count < FALLBACK_THRESHOLD {
            return false;
        }
        let mut guard = lock(&self.downgraded_until);
        let already = guard.is_some_and(|until| until > Instant::now());
        let until = Instant::now()
            .checked_add(self.cooldown)
            .unwrap_or_else(Instant::now);
        *guard = Some(until);
        !already
    }

    /// The endpoint label.
    #[must_use]
    #[inline]
    pub const fn endpoint(&self) -> &'static str {
        self.endpoint
    }
}

/// An observer that counts completions and forwards them to the real
/// observer (the Telegram client's own observer).
pub struct CountingObserver {
    /// The real observer.
    inner: Arc<dyn KxObserver>,
    /// The completion counter.
    count: AtomicU32,
}

impl fmt::Debug for CountingObserver {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("CountingObserver")
            .field("count", &self.count())
            .finish_non_exhaustive()
    }
}

impl CountingObserver {
    /// Wraps `inner`, counting every completion.
    #[must_use]
    #[inline]
    pub fn new(inner: Arc<dyn KxObserver>) -> Self {
        Self {
            inner,
            count: AtomicU32::new(0_u32),
        }
    }

    /// The number of completions recorded so far.
    #[must_use]
    #[inline]
    pub fn count(&self) -> u32 {
        self.count.load(Ordering::Relaxed)
    }
}

impl KxObserver for CountingObserver {
    #[inline]
    fn completed(&self, endpoint: &str, group: NamedGroup) {
        let _: u32 = self.count.fetch_add(1_u32, Ordering::Relaxed);
        self.inner.completed(endpoint, group);
    }
}

/// Locks a mutex, recovering from a poisoned lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
