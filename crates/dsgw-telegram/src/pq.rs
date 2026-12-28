//! The PQ fallback state machine (plan §R9.6, todo 20).
//!
//! Three consecutive connect failures whose source chain is a handshake
//! reset ([`dsgw_tls::is_handshake_reset`]) **and** with no recorded
//! key-exchange completion downgrade the Telegram client to
//! `pq_mode = off` for `pq_fallback_cooldown`. Any recorded completion
//! resets the counter. `require` never falls back: its client is built
//! without a second TLS config.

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

/// The mutable part of the fallback state, behind one lock.
#[derive(Debug)]
struct FallbackState {
    /// The handshake resets in a row, without a completion in between.
    resets: u32,
    /// The completion count at the last recorded failure.
    seen: u32,
    /// The instant the downgrade expires (`None` while `prefer`).
    downgraded_until: Option<Instant>,
}

/// The PQ fallback state: counts resets and the cooldown window.
#[derive(Debug)]
pub struct PqFallback {
    /// The endpoint label (for the WARN log and the metric).
    endpoint: &'static str,
    /// The counters and the cooldown end.
    state: Mutex<FallbackState>,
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
            state: Mutex::new(FallbackState {
                resets: 0_u32,
                seen: 0_u32,
                downgraded_until: None,
            }),
            cooldown,
        }
    }

    /// Whether the client is currently downgraded to `pq_mode = off`.
    #[must_use]
    #[inline]
    pub fn is_downgraded(&self) -> bool {
        lock(&self.state)
            .downgraded_until
            .is_some_and(|until| until > Instant::now())
    }

    /// Records one failed request.
    ///
    /// `before` and `after` are the completion counts at the start and at
    /// the end of the request; `reset` says whether it was a connect error
    /// with a handshake reset ([`dsgw_tls::is_handshake_reset`]). A
    /// completion since the last failure starts a new row, and a request
    /// with a completion of its own never counts. Returns `true` when this
    /// call triggered the downgrade (the caller logs the WARN and
    /// increments the metric). While downgraded nothing is counted, so the
    /// cooldown is never extended.
    #[inline]
    pub fn record(&self, before: u32, after: u32, reset: bool) -> bool {
        let now = Instant::now();
        let mut state = lock(&self.state);
        if after != state.seen {
            state.seen = after;
            state.resets = 0_u32;
        }
        let downgraded = state.downgraded_until.is_some_and(|until| until > now);
        if downgraded || !reset || after != before {
            return false;
        }
        state.resets = state.resets.saturating_add(1_u32);
        if state.resets < FALLBACK_THRESHOLD {
            return false;
        }
        state.resets = 0_u32;
        state.downgraded_until = now.checked_add(self.cooldown);
        true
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
