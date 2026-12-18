//! The `import` subcommand placeholder (plan §R8.8, todo 34 replaces this).

use std::{io::Write as _, process::ExitCode};

use crate::env::Env;

/// Runs the `import` subcommand (placeholder until todo 34).
pub(crate) fn run_import(env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(b"import not built yet\n");
    ExitCode::from(1_u8)
}
