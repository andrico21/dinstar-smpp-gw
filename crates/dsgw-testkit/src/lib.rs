//! Test-only fakes for dinstar-smpp-gw (plan §R18.5): a scriptable fake
//! SMSC ([`FakeSmsc`]), a scriptable fake Bot API ([`FakeBotApi`]) and
//! canonical PDU fixtures (the `fixtures` module).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! # Dependency rule
//!
//! `dsgw-testkit` is a dependency of no non-test code: only
//! `[dev-dependencies]` and the `dsgw-fakes` bin of todo 38 use it.
//!
//! # `FakeSmsc`
//!
//! [`FakeSmsc`] serves one connection over any `AsyncRead + AsyncWrite`
//! (duplex or TCP) and walks a [`ScriptStep`] sequence: expect a bind and
//! respond, respond to a submit, inject a deliver, expect an
//! `enquire_link`, drop the connection. Every received PDU is recorded;
//! [`FakeSmsc::wait_for`] blocks until a predicate holds.
//!
//! # `FakeBotApi`
//!
//! [`FakeBotApi`] runs an axum server on `127.0.0.1:0` with routes
//! `/bot<token>/<method>`, `serde_json::Value` bodies, a scripted updates
//! queue, scripted error responses per method and a request log. It does
//! not depend on `dsgw-telegram`, so no dev-dependency cycle exists.
//!
//! # `SyslogServer`
//!
//! [`SyslogServer`] collects octet-counted syslog frames over plain TCP or
//! TLS on `127.0.0.1:0`.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the response builders are used by the testkit tests only"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "untrusted 0.7.1 (aws-lc-rs) and windows-sys 0.52.0 (ring) are forced by the §R2 crypto set (OR-28)"
)]

extern crate alloc;

mod error;
mod facade;
mod fakebotapi;
mod fakesmsc;
mod fixtures;
mod script;
mod smoke;
mod smscserver;
mod syslogserver;

#[cfg(test)]
mod tests;

pub use facade::*;
