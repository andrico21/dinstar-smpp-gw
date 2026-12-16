//! Privilege floor (refuse, drop, verify) and Landlock rulesets for the
//! dinstar-smpp-gw daemon.
//!
//! Ported from `krb-passwd-ui` `crates/portal/src/privileges.rs` and adapted
//! to plan `.omo/plans/dinstar-smpp-gw.md` §R10 and the
//! `hardened-linux-daemons` overlay: the drop is split from the verification
//! (`drop_privileges` -> `verify`), the GID-0 check is a separate
//! [`check_gid`] that the configuration decides, and the Landlock rulesets are
//! built per subcommand by [`LandlockPlan`].
//!
//! This module is the only place in the workspace that calls capability,
//! `prctl`, `setrlimit` or `umask` functions (a source guard in the binary
//! crate enforces this).
//!
//! Everything runs before the tokio runtime is built: capability sets are
//! per-task and nothing broadcasts them across threads, so a clear performed
//! once worker threads exist silently applies to the calling thread only.
//!
//! # Testing limits
//!
//! - The test harness is multi-threaded, so [`verify`] on the live process
//!   cannot pass `Threads == 1`; the live drop + verify is therefore exercised
//!   only in the container smoke (plan todo 38).
//! - The unit tests here test the pure functions on captured fixtures, plus
//!   [`apply_landlock`] in its own test: nextest runs each test in its own
//!   process, so that test allows only a `TempDir` and then asserts that
//!   reading `/etc/hostname` fails with `PermissionDenied` when the reported
//!   ABI is enforced (the outcome is recorded either way).

#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]

extern crate alloc;

/// The public facade: every item the binary crate uses.
mod facade;
mod landlock_plan;
mod privileges;

#[cfg(test)]
mod tests;

pub use facade::*;
