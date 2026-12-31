//! The `version` subcommand (plan §R13): prints the version, the git sha
//! (build-time env `DSGW_GIT_SHA`) and the rustc version (build-time env
//! `DSGW_RUSTC_VERSION`) to stdout via [`io::Write`](std::io::Write).

use std::io::Write as _;

use crate::env::Env;

/// The build-time git sha, set by the container build (`ARG DSGW_GIT_SHA`).
const GIT_SHA: Option<&str> = option_env!("DSGW_GIT_SHA");

/// The output of `rustc --version` at build time, set by the container build.
const RUSTC_VERSION: Option<&str> = option_env!("DSGW_RUSTC_VERSION");

/// Runs the `version` subcommand (§R13).
pub(crate) fn run_version(env: &dyn Env) {
    let mut stdout = env.stdout();
    let _w1 = stdout.write_all(env!("CARGO_PKG_VERSION").as_bytes());
    let _w2 = stdout.write_all(b"\n");
    let sha = GIT_SHA.unwrap_or("unknown");
    let _w3 = stdout.write_all(sha.as_bytes());
    let _w4 = stdout.write_all(b"\n");
    let _w5 = stdout.write_all(RUSTC_VERSION.unwrap_or("rustc unknown").as_bytes());
    let _w6 = stdout.write_all(b"\n");
}
