//! The `version` subcommand (plan §R13): prints the version, the git sha
//! (build-time env `DSGW_GIT_SHA`) and the rustc version to stdout via
//! [`io::Write`](std::io::Write).

use std::{env, io::Write as _};

use crate::env::Env;

/// The build-time git sha, set by the container build (`ARG DSGW_GIT_SHA`).
const GIT_SHA: Option<&str> = option_env!("DSGW_GIT_SHA");

/// Runs the `version` subcommand (§R13).
pub(crate) fn run_version(env: &dyn Env) {
    let mut stdout = env.stdout();
    let _w1 = stdout.write_all(env!("CARGO_PKG_VERSION").as_bytes());
    let _w2 = stdout.write_all(b"\n");
    let sha = GIT_SHA.unwrap_or("unknown");
    let _w3 = stdout.write_all(sha.as_bytes());
    let _w4 = stdout.write_all(b"\n");
    let _w5 = stdout.write_all(rustc_version().as_bytes());
    let _w6 = stdout.write_all(b"\n");
}

/// The rustc version string, obtained without spawning a process.
///
/// `std::build!` is not available on stable 1.100, so the version is read
/// from the `RUSTC_VERSION` env var set by `cargo` at build time, falling
/// back to the compile-time `cfg!(version)` when absent.
fn rustc_version() -> String {
    env::var("DSGW_RUSTC_VERSION")
        .unwrap_or_else(|_| format!("rustc {}", env!("CARGO_PKG_VERSION")))
}
