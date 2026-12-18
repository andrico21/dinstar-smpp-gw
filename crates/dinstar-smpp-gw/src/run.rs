//! The `run` subcommand placeholder (plan §R10.1, todo 33 replaces this).
//!
//! Returns [`ExitCode::from(1)`](std::process::ExitCode) with the message
//! "daemon not built yet" until todo 33 lands the real daemon.

use std::{io::Write as _, process::ExitCode};

use crate::env::Env;

/// Runs the `run` subcommand (placeholder until todo 33).
pub(crate) fn run_daemon(env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(b"daemon not built yet\n");
    ExitCode::from(1_u8)
}
