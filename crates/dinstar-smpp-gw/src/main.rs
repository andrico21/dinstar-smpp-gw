//! The dinstar-smpp-gw binary: CLI, config loading, startup ordering and the daemon.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use std::process::ExitCode;

/// Process entry point.
///
/// The real CLI, hardening and daemon land in later todos; this skeleton
/// exists so the workspace builds from the first commit.
const fn main() -> ExitCode {
    ExitCode::SUCCESS
}
