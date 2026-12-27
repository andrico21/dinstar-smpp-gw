//! Process signals for the run loop (plan §R10.3).
//!
//! [`UnixSignals`] maps SIGTERM and SIGINT to [`Signal::Stop`] and SIGHUP to
//! [`Signal::Reload`]. [`ChannelSignals`] feeds the same signals from an
//! unbounded channel, for the tests and the end-to-end suite.

use core::pin::Pin;
use std::io;

use tokio::{
    signal::unix::{Signal as UnixSignal, SignalKind, signal},
    sync::mpsc,
};

/// A signal the run loop reacts to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Signal {
    /// SIGTERM or SIGINT: stop the run loop.
    Stop,
    /// SIGHUP: reload the configuration.
    Reload,
}

/// A source of [`Signal`]s.
///
/// [`Signals::next`] yields `None` when the source is exhausted and the run
/// loop stops listening for signals.
pub trait Signals: Send {
    /// The next signal, or `None` when no more signals will arrive.
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Signal>> + Send + '_>>;
}

/// Real process signals over [`tokio::signal::unix`].
#[derive(Debug)]
pub struct UnixSignals {
    /// The SIGTERM receiver.
    terminate: UnixSignal,
    /// The SIGINT receiver.
    interrupt: UnixSignal,
    /// The SIGHUP receiver.
    hangup: UnixSignal,
}

impl UnixSignals {
    /// Registers the SIGTERM, SIGINT and SIGHUP receivers.
    ///
    /// # Errors
    ///
    /// [`io::Error`] when a receiver cannot be registered.
    #[inline]
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }
}

impl Signals for UnixSignals {
    #[inline]
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Signal>> + Send + '_>> {
        Box::pin(async move {
            tokio::select! {
                terminated = self.terminate.recv() => terminated.map(|()| Signal::Stop),
                interrupted = self.interrupt.recv() => interrupted.map(|()| Signal::Stop),
                hung_up = self.hangup.recv() => hung_up.map(|()| Signal::Reload),
            }
        })
    }
}

/// Signals fed from an unbounded channel, for the tests and the end-to-end
/// suite.
#[derive(Debug)]
pub struct ChannelSignals {
    /// The receiver of the signals.
    receiver: mpsc::UnboundedReceiver<Signal>,
}

impl ChannelSignals {
    /// Creates a source from `receiver`.
    #[must_use]
    #[inline]
    pub const fn new(receiver: mpsc::UnboundedReceiver<Signal>) -> Self {
        Self { receiver }
    }
}

impl Signals for ChannelSignals {
    #[inline]
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<Signal>> + Send + '_>> {
        Box::pin(async move { self.receiver.recv().await })
    }
}
