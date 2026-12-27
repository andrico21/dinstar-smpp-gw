//! The token-bucket rate limiter (plan todo 20).
//!
//! Per chat: 1 message/s for private chats, 20 messages/min for group
//! chats. Global: 30 messages/s. Every bucket refills at its constant
//! rate and is drained by one token per send; the wait is computed from
//! the injected [`Clock`], never from real time.

#![expect(
    clippy::float_arithmetic,
    reason = "token buckets refill proportionally to elapsed time; a fractional token count is the natural model"
)]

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

/// One token bucket.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// The tokens currently available (may exceed 1 after idle).
    tokens: f64,
    /// The instant the tokens were last refilled.
    last: Instant,
    /// The refill period (one token per period).
    refill: Duration,
    /// The bucket capacity (1 token for the per-chat buckets, 30 for the
    /// global one).
    capacity: f64,
}

impl Bucket {
    /// A full bucket refilling at `refill` with `capacity` tokens.
    #[must_use]
    #[inline]
    const fn new(now: Instant, refill: Duration, capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last: now,
            refill,
            capacity,
        }
    }

    /// Refills the bucket up to `now` and returns the updated bucket.
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        let gained = elapsed / self.refill.as_secs_f64();
        self.tokens = (self.tokens + gained).min(self.capacity);
        self.last = now;
    }

    /// The instant at which one token becomes available (or `now` when a
    /// token is available).
    fn wait_until(&self, now: Instant) -> Instant {
        let mut probe = *self;
        probe.refill(now);
        if probe.tokens >= 1_f64 {
            return now;
        }
        let missing = 1_f64 - probe.tokens;
        let wait = Duration::from_secs_f64(missing * probe.refill.as_secs_f64());
        now.checked_add(wait).unwrap_or(now)
    }

    /// Takes one token (the bucket must have one).
    fn take(&mut self) {
        self.tokens -= 1_f64;
    }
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
            global: Mutex::new(Bucket::new(now, GLOBAL_REFILL, 30.0)),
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
            .or_insert_with(|| Bucket::new(now, refill, 1.0));
        bucket.refill(now);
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
        let mut global = lock(&self.global);
        global.refill(now);
        global.wait_until(now)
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
            .or_insert_with(|| Bucket::new(now, refill, 1.0));
        bucket.refill(now);
        bucket.take();
        drop(chats);
        self.record_global();
    }

    /// Records one call that posts nothing into a chat (one global token).
    #[inline]
    pub fn record_global(&self) {
        let now = self.clock.now();
        let mut global = lock(&self.global);
        global.refill(now);
        global.take();
    }

    /// The clock the limiter waits on (for tests).
    #[must_use]
    #[inline]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// The per-chat bucket states (for tests and diagnostics).
    #[must_use]
    #[inline]
    pub fn chat_buckets(&self) -> Vec<(i64, f64)> {
        let chats = lock(&self.chats);
        chats
            .iter()
            .map(|(id, bucket)| (*id, bucket.tokens))
            .collect()
    }
}

/// Locks a mutex, recovering from a poisoned lock (the limiter never
/// panics on a poisoned lock).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
