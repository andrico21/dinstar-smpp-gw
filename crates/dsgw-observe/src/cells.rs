//! The 64-bit cells behind the metrics.
//!
//! 32-bit MIPS has no 64-bit atomics, and `prometheus-client` counts with
//! 32 bits there. These cells count with 64 bits everywhere.

use core::sync::atomic::Ordering;

use portable_atomic::{AtomicI64, AtomicU64};
use prometheus_client::metrics::{counter, gauge};

/// The value of a counter.
#[derive(Debug, Default)]
pub(crate) struct CounterCell(AtomicU64);

/// The value of a gauge.
#[derive(Debug, Default)]
pub(crate) struct GaugeCell(AtomicI64);

/// A counter with 64 bits on every platform.
pub(crate) type Counter = counter::Counter<u64, CounterCell>;

/// A gauge with 64 bits on every platform.
pub(crate) type Gauge = gauge::Gauge<i64, GaugeCell>;

impl counter::Atomic<u64> for CounterCell {
    fn inc(&self) -> u64 {
        self.inc_by(1_u64)
    }

    fn inc_by(&self, v: u64) -> u64 {
        self.0.fetch_add(v, Ordering::Relaxed)
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl gauge::Atomic<i64> for GaugeCell {
    fn inc(&self) -> i64 {
        self.inc_by(1_i64)
    }

    fn inc_by(&self, v: i64) -> i64 {
        self.0.fetch_add(v, Ordering::Relaxed)
    }

    fn dec(&self) -> i64 {
        self.dec_by(1_i64)
    }

    fn dec_by(&self, v: i64) -> i64 {
        self.0.fetch_sub(v, Ordering::Relaxed)
    }

    fn set(&self, v: i64) -> i64 {
        self.0.swap(v, Ordering::Relaxed)
    }

    fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}
