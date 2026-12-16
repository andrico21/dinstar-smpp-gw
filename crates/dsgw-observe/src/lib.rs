//! Logging initialisation (stdout JSON/text, reloadable filter, RFC 5424
//! syslog) and the metrics registry.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! [`init_logging`] installs the global tracing registry with a reloadable
//! `EnvFilter` (SIGHUP re-reads the filter without a restart, plan §R11.1)
//! plus the stdout layer (`json` or `text`), and optionally the RFC 5424
//! syslog sink ([`SyslogConfig`], plan §R11.2). The returned [`LogHandle`]
//! carries the reload handle and the syslog drop counter.
//!
//! # PII rules (plan §R11.3)
//!
//! Message texts never appear in any log: `SmsText` and `TelegramText`
//! (todo 14) have a manual `Debug` printing `"<redacted N chars>"`, and
//! [`MaskedNumber`] prints `+`, the first digit after `+`, one `*` per
//! remaining digit except the last two, then the last two digits
//! (`+79991234512` -> `+7********12`).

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

mod error;
mod facade;
mod logging;
mod metrics;
mod pii;
mod syslog;

#[cfg(test)]
mod tests;

pub use facade::*;
