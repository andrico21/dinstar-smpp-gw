//! The token-bucket rate limiter (plan todo 20).
//!
//! Per chat: 1 message/s for private chats, 20 messages/min for group
//! chats. Global: 30 messages/s. Every bucket refills at its constant
//! rate and is drained by one token per send; the wait is computed from
//! the injected [`Clock`], never from real time.

use alloc::sync::Arc;
use core::{
    fmt::{self, Formatter, Result as FmtResult},
    time::Duration,
};
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use crate::clock::Clock;

/// The per-chat rate for private chats: 1 message per second.
const PRIVATE_REFILL: Duration = Duration::from_secs(1_u64);

/// The per-chat rate for group chats: 20 messages per minute.
const GROUP_REFILL: Duration = Duration::from_millis(3_000_u64);

/// The global rate: 30 messages per second.
const GLOBAL_REFILL: Duration = Duration::from_millis(33_u64);

/// One token bucket, kept as the instant at which it is full again.
///
/// Every token taken moves that instant one refill period ahead, so no
/// fraction of a token is ever computed.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// The instant at which the bucket is full; in the past when it is.
    full_at: Instant,
    /// The refill period (one token per period).
    refill: Duration,
    /// How far ahead `full_at` may be while a token is still available:
    /// one period less than the capacity.
    burst: Duration,
}

impl Bucket {
    /// A full bucket refilling at `refill` with room for `capacity` tokens.
    #[must_use]
    #[inline]
    const fn new(now: Instant, refill: Duration, capacity: u32) -> Self {
        Self {
            full_at: now,
            refill,
            burst: refill.saturating_mul(capacity.saturating_sub(1_u32)),
        }
    }

    /// The instant at which one token becomes available (or `now` when a
    /// token is available).
    fn wait_until(&self, now: Instant) -> Instant {
        self.full_at.checked_sub(self.burst).unwrap_or(now).max(now)
    }

    /// Takes one token at `now`; without one, the bucket goes into debt.
    ///
    /// When `full_at` plus one refill period saturates, the debt stops at
    /// the largest representable instant, so the token is never silently
    /// lost.
    fn take(&mut self, now: Instant) {
        let from = self.full_at.max(now);
        self.full_at = from
            .checked_add(self.refill)
            .unwrap_or_else(|| largest_instant(from));
    }
}

/// The largest instant this platform can represent: the largest `delta`
/// such that `instant + delta` is still an instant, added to `instant`.
fn largest_instant(instant: Instant) -> Instant {
    let mut delta = Duration::from_secs(1_u64);
    while instant.checked_add(delta).is_some() {
        delta = delta.saturating_mul(2_u32);
    }
    let mut low = Duration::ZERO;
    let mut high = delta;
    while let Some(step) = high
        .checked_sub(low)
        .and_then(|span| span.checked_div(2_u32))
    {
        if step.is_zero() {
            break;
        }
        let mid = low.saturating_add(step);
        if instant.checked_add(mid).is_some() {
            low = mid;
        } else {
            high = mid;
        }
    }
    instant.checked_add(low).unwrap_or(instant)
}

/// The rate limiter: per-chat buckets plus the global bucket.
pub struct RateLimiter {
    /// The injected clock.
    clock: Arc<dyn Clock>,
    /// The per-chat buckets, keyed by chat id.
    chats: Mutex<HashMap<i64, Bucket>>,
    /// The global bucket.
    global: Mutex<Bucket>,
}

impl fmt::Debug for RateLimiter {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        let chats = self.chats.lock().map(|count| count.len());
        f.debug_struct("RateLimiter")
            .field("chats", &chats)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Builds a limiter on `clock`: private chats 1/s, group chats 20/min,
    /// global 30/s.
    #[must_use]
    #[inline]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let now = clock.now();
        Self {
            clock,
            chats: Mutex::new(HashMap::new()),
            global: Mutex::new(Bucket::new(now, GLOBAL_REFILL, 30_u32)),
        }
    }

    /// The instant the next send for `chat_id` may proceed (the latest of
    /// the per-chat and the global bucket deadlines).
    #[must_use]
    #[inline]
    pub fn wait_until(&self, chat_id: i64, is_group: bool) -> Instant {
        let now = self.clock.now();
        let refill = if is_group {
            GROUP_REFILL
        } else {
            PRIVATE_REFILL
        };
        let mut chats = lock(&self.chats);
        let bucket = chats
            .entry(chat_id)
            .or_insert_with(|| Bucket::new(now, refill, 1_u32));
        let chat_deadline = bucket.wait_until(now);
        drop(chats);
        chat_deadline.max(self.wait_until_global())
    }

    /// The instant the next call that posts nothing into a chat may
    /// proceed (the global bucket only).
    #[must_use]
    #[inline]
    pub fn wait_until_global(&self) -> Instant {
        let now = self.clock.now();
        lock(&self.global).wait_until(now)
    }

    /// Records that one send for `chat_id` proceeded (takes one token
    /// from both buckets).
    #[inline]
    pub fn record_send(&self, chat_id: i64, is_group: bool) {
        let now = self.clock.now();
        let refill = if is_group {
            GROUP_REFILL
        } else {
            PRIVATE_REFILL
        };
        let mut chats = lock(&self.chats);
        let bucket = chats
            .entry(chat_id)
            .or_insert_with(|| Bucket::new(now, refill, 1_u32));
        bucket.take(now);
        drop(chats);
        self.record_global();
    }

    /// Records one call that posts nothing into a chat (one global token).
    #[inline]
    pub fn record_global(&self) {
        let now = self.clock.now();
        lock(&self.global).take(now);
    }

    /// The clock the limiter waits on (for tests).
    #[must_use]
    #[inline]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// How long each per-chat bucket needs until it is full (for tests and
    /// diagnostics).
    #[must_use]
    #[inline]
    pub fn chat_buckets(&self) -> Vec<(i64, Duration)> {
        let now = self.clock.now();
        lock(&self.chats)
            .iter()
            .map(|(id, bucket)| (*id, bucket.full_at.saturating_duration_since(now)))
            .collect()
    }
}

/// Locks a mutex, recovering from a poisoned lock (the limiter never
/// panics on a poisoned lock).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
