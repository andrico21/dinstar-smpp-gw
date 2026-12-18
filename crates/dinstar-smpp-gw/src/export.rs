//! The `export` subcommand placeholder (plan §R8.8, todo 34 replaces this).

use std::{io::Write as _, process::ExitCode};

use crate::env::Env;

/// Runs the `export` subcommand (placeholder until todo 34).
pub(crate) fn run_export(env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(b"export not built yet\n");
    ExitCode::from(1_u8)
}
