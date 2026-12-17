//! Domain configuration and model, authorization, routing and isolation,
//! bridge pipelines, Telegram UX and future seams.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! Todo 22 lands the configuration model and validation (§R6.2, §R12), the
//! isolation and authorization rules (§R6.3-§R6.5), the shared seams
//! (§R19: [`DeviceTransport`], [`Messenger`], [`PausedDestinations`],
//! [`DlrWake`], [`audit_send_attempt`]) and the test fakes (`FakeTransport`,
//! `FakeMessenger`). The pipeline modules (`inbound`, `outbound`, `dlr`,
//! `telegram_ui`, `guard`, `retention`, `transport_smpp`) are filled by
//! todos 28-32 and 35.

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

// dsgw-smpp, dsgw-store and dsgw-telegram are consumed by the pipeline
// todos 28-32, which never edit this manifest; the use-as-underscore keeps
// `cargo::unused_dependencies` satisfied until then (guidelines section 9).
use dsgw_smpp as _;
use dsgw_store as _;
use dsgw_telegram as _;

mod audit;
mod authz;
mod config;
mod dlr;
mod facade;
mod guard;
mod inbound;
mod messenger;
mod model;
mod outbound;
mod paused;
mod resolve;
mod retention;
mod telegram_ui;
mod transport;
mod transport_smpp;
mod wake;

#[cfg(any(test, feature = "test-fakes"))]
mod fakes;

#[cfg(test)]
mod tests;

pub use facade::*;
#[cfg(any(test, feature = "test-fakes"))]
pub use fakes::{
    DeliverScript, FakeMessenger, FakeTransport, MessengerCall, SubmitCall, SubmitScript,
};
