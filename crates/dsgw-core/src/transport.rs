//! Shared seams: the device transport, the messenger, the paused registry,
//! the DLR wake-up and the audit events (plan §R11.6, §R19).
//!
//! These are trait + type definitions only in todo 22; the pipeline todos
//! 28-32 fill the module bodies.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use tokio::sync::mpsc;

use crate::model::{OutboundSms, SubmitError, SubmitReceipt, TransportEvent, TransportState};

/// The device transport seam (plan §R19).
///
/// Used with generics, not `dyn`. Implementations: `SmppTransport`
/// (todo 28, `transport_smpp.rs`), `LegacyTransport` (todo 43) and
/// `FakeTransport` (tests).
pub trait DeviceTransport {
    /// Submits one segment of an outbound SMS.
    ///
    /// # Errors
    ///
    /// [`SubmitError`] variants: a definite reject, throttling, an
    /// ambiguous outcome (connection lost mid-submit) or an unbound
    /// session.
    fn submit(
        &self,
        sms: OutboundSms,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send;

    /// The inbound event stream.
    fn events(&self) -> mpsc::Receiver<TransportEvent>;

    /// The current connection state.
    fn state(&self) -> TransportState;
}

/// The shared-state helper (plan §R19): an `Arc<ArcSwap<T>>` wrapper.
#[derive(Debug)]
#[non_exhaustive]
pub struct Shared<T>(Arc<ArcSwap<T>>);

impl<T> Shared<T> {
    /// Builds a shared state from `value`.
    #[must_use]
    #[inline]
    pub fn new(value: T) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(value)))
    }

    /// Loads the current value.
    #[must_use]
    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<T>> {
        self.0.load()
    }

    /// Stores a new value.
    #[inline]
    pub fn store(&self, value: T) {
        self.0.store(Arc::new(value));
    }
}

/// A flag shared across tasks (plan §R19 seams).
#[derive(Debug)]
#[non_exhaustive]
pub struct SharedFlag(AtomicBool);

impl SharedFlag {
    /// Builds a flag with `value`.
    #[must_use]
    #[inline]
    pub const fn new(value: bool) -> Self {
        Self(AtomicBool::new(value))
    }

    /// Reads the flag.
    #[must_use]
    #[inline]
    pub fn get(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Sets the flag.
    #[inline]
    pub fn set(&self, value: bool) {
        self.0.store(value, Ordering::SeqCst);
    }
}
