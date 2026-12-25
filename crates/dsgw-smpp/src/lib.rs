//! Tokio SMPP ESME session: framing, bind negotiation, windowing, timers,
//! reconnect and explicit acknowledgement (plan §R4).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! # Architecture
//!
//! [`Session::spawn`] starts two tasks per connection:
//!
//! - a **reader** task (`FramedRead` with [`SmppFrameCodec`]) that decodes
//!   every PDU, dispatches responses by sequence number to the oneshot of
//!   the pending request, answers inline PDUs (`enquire_link` ->
//!   `enquire_link_resp`, `unbind` -> `unbind_resp` then close) and emits
//!   `deliver_sm`/`data_sm` as [`SessionEvent::Deliver`] with an [`Acker`];
//! - a **writer** task that owns the write half and the bounded queue
//!   (capacity 64) shared by requests and responses.
//!
//! On top of the connection loop sit the §R4.8 policies: the `auto` version
//! negotiation (bind `0x50`, rebind `0x34` on a non-`ESME_ROK` `bind_resp`),
//! the window semaphore, per-request response timeouts, the idle
//! `enquire_link` timer, the equal-jitter reconnect backoff with an injected
//! [`JitterSource`], the throttle pause and the graceful stop.
//!
//! # Cancel safety (core section 5)
//!
//! Every `async fn` carries a `// cancel-safe:` or `// NOT cancel-safe:`
//! doc line. The submit path persists nothing itself; a cancelled
//! [`SessionHandle::submit`] future resolves to
//! [`SubmitError::Ambiguous`] through the pending-map cleanup, never
//! "lost".

#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "untrusted 0.7.1 (aws-lc-rs) and windows-sys 0.52.0 (ring) are forced by the §R2 crypto set (OR-28)"
)]

extern crate alloc;

mod codec;
mod connector;
mod error;
mod facade;
mod jitter;
mod session;
mod state;
mod types;

#[cfg(test)]
mod tests;

pub use facade::{
    Acker, BoxedStream, CodecError, Connector, DisconnectReason, JitterSource, Outbound, Session,
    SessionConfig, SessionError, SessionEvent, SessionHandle, SessionState, SessionTimers,
    SmppFrameCodec, Stream, SubmitError, SubmitOk, SystemJitter, TcpConnector, TlsConnector,
    equal_jitter_wait, session_state_gauge,
};
