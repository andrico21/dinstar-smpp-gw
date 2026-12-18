//! The dinstar-smpp-gw binary: CLI, config loading, startup ordering and the
//! daemon.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#![expect(
    clippy::multiple_crate_versions,
    reason = "embedded-io 0.4/0.6, getrandom 0.2/0.4, untrusted 0.7/0.9, windows-link 0.2/0.100 and windows-sys 0.52/0.61 are forced by the §R2 crypto set (OR-28)"
)]

use std::{env, process::ExitCode};

/// Process entry point.
///
/// The real CLI, hardening and daemon land in later todos; this skeleton
/// exists so the workspace builds from the first commit.
fn main() -> ExitCode {
    dinstar_smpp_gw::cli_main(env::args_os(), &dinstar_smpp_gw::RealEnv::new())
}
