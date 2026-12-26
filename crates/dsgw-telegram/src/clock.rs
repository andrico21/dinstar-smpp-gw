//! The injected clock (plan todo 20: every wait goes through a `Clock`).

use core::pin::Pin;
use std::time::Instant;

use tokio::{
    runtime::Handle,
    task::block_in_place,
    time::{Instant as TokioInstant, sleep, sleep_until},
};

/// A monotonic clock the client waits on.
///
/// The rate limiter and the 429 `retry_after` wait take a `Clock` so the
/// tests can inject a fake clock and assert the exact wait without real
/// time. Implementations must be `Send + Sync` (the client is shared).
pub trait Clock: Send + Sync {
    /// The monotonic instant "now".
    fn now(&self) -> Instant;

    /// Sleeps until `deadline`.
    ///
    /// # Panics
    ///
    /// A clock that cannot sleep panics (the real clock cannot fail).
    fn sleep(&self, deadline: Instant);

    /// Sleeps until `deadline` without blocking the worker thread.
    ///
    /// The default implementation blocks the current thread through
    /// [`Clock::sleep`]; implementations that can await return a `Send`
    /// future so waiting never blocks a worker thread.
    #[inline]
    fn sleep_async(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { self.sleep(deadline) })
    }
}

/// The real monotonic clock ([`Instant::now`] and [`tokio::time::sleep`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct SystemClock;

impl SystemClock {
    /// The system clock.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    #[inline]
    fn now(&self) -> Instant {
        Instant::now()
    }

    #[inline]
    fn sleep(&self, deadline: Instant) {
        let now = Instant::now();
        if deadline > now {
            let duration = deadline.saturating_duration_since(now);
            block_on_sleep(sleep(duration));
        }
    }

    #[inline]
    fn sleep_async(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(sleep_until(TokioInstant::from_std(deadline)))
    }
}

/// Runs `future` to completion on the current tokio runtime.
///
/// The clock trait is sync, so the sleep future is driven with
/// `block_in_place` + `Handle::current().block_on` (works on multi-thread
/// runtimes; panics without a runtime, which the client always has).
fn block_on_sleep<F>(future: F) -> F::Output
where
    F: Future,
{
    block_in_place(|| Handle::current().block_on(future))
}
