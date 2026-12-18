//! The `probe` subcommand placeholders (plan §R14, todo 25 replaces these).

use std::{io::Write as _, process::ExitCode};

use crate::env::Env;

/// Runs the `probe smpp` subcommand (placeholder until todo 25).
pub(crate) fn run_probe_smpp(env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(b"probe smpp not built yet\n");
    ExitCode::from(1_u8)
}

/// Runs the `probe telegram-tls` subcommand (placeholder until todo 25).
#[expect(dead_code, reason = "used by later todos (25+)")]
pub(crate) fn run_probe_telegram_tls(env: &dyn Env) -> ExitCode {
    let _write = env
        .stderr()
        .write_all(b"probe telegram-tls not built yet\n");
    ExitCode::from(1_u8)
}
