//! The dinstar-smpp-gw binary crate: CLI, config loading with file secrets,
//! `check-config`, and the startup ordering for every subcommand (plan §R10,
//! §R12, §R13).
//!
//! The package is split into `src/lib.rs` (all logic) and a thin
//! `src/main.rs`. `main()` only calls [`cli_main`], where [`RealEnv`] provides
//! the `/proc/self/status` reader, the stdout/stderr writers, and a
//! [`Harden`] trait object performing the drop, verify and Landlock steps
//! (real: `dsgw-harden`). [`TestEnv`] provides a recording fake [`Harden`], so
//! in-process tests never drop privileges or apply Landlock to the test
//! process.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "embedded-io 0.4/0.6, getrandom 0.2/0.4, untrusted 0.7/0.9, windows-link 0.2/0.100 and windows-sys 0.52/0.61 are forced by the §R2 crypto set (OR-28)"
)]

extern crate alloc;

mod check_config;
mod cli;
mod config_load;
mod device;
mod env;
mod export;
mod gateway_setup;
mod health;
mod healthcheck;
mod history;
mod import;
mod probe;
mod reload;
mod run;
mod secrets;
mod signals;
mod start;
mod startup;
mod supervise;
mod syslog;
mod version;
mod warnings;

pub use device::{Device, DeviceError, DeviceStatus, start_device};
pub use env::{
    Env, FakeHarden, Harden, HardenDrop, HardenError, HardenLandlock, RealEnv, RealHarden, TestEnv,
};
pub use health::{HealthState, router, serve};
pub use reload::reload;
pub use run::{RunDeps, RunError, run_daemon};
pub use secrets::{SecretReadError, Secrets};
pub use signals::{ChannelSignals, Signal, Signals, UnixSignals};
pub use startup::cli_main;
pub use supervise::{Stage, SuperviseError, Supervisor};
pub use warnings::StartupWarning;
