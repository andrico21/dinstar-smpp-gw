//! What the installed toolchain knows about lints, for check (e).

use std::{path::Path, process::Command};

use crate::{BoxError, complete::KnownLints, read};

/// Runs a program of the toolchain and returns its standard output.
///
/// # Errors
///
/// Fails when the program cannot be started or reports an error.
#[expect(
    clippy::disallowed_methods,
    reason = "a developer tool, not the daemon"
)]
fn output(program: &str, arguments: &[&str]) -> Result<String, BoxError> {
    let result = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|err| format!("{program}: {err}"))?;
    if !result.status.success() {
        let reason = String::from_utf8_lossy(&result.stderr);
        return Err(format!("{program} {}: {reason}", arguments.join(" ")).into());
    }
    Ok(String::from_utf8(result.stdout)?)
}

/// Asks the toolchain for its lints.
///
/// # Errors
///
/// Fails when `clippy` or `rust-docs` is not installed.
pub(crate) fn known_lints() -> Result<KnownLints, BoxError> {
    let sysroot = output("rustc", &["--print", "sysroot"])?;
    let page = Path::new(sysroot.trim()).join("share/doc/rust/html/cargo/reference/lints.html");
    Ok(KnownLints::new(
        output("rustc", &["-W", "help"])?,
        output("clippy-driver", &["-W", "help"])?,
        read(&page)?,
    ))
}
