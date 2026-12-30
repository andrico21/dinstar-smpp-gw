//! `dsgw-fakes <dir>`: the fakes and the scenario of the container smoke
//! test (plan todo 38), started by `scripts/container-smoke.sh`.
//!
//! With `<dir>/syslog.crt` and `<dir>/syslog.key` the syslog collector
//! speaks TLS, without them plain TCP. The exit code is 0 only if every step
//! of the scenario happened.

use core::{error::Error, time::Duration};
use std::{env, fs, path::PathBuf};

use dsgw_testkit::{SmokeSyslog, run_smoke};
use tokio::runtime::Builder;

/// How long every single wait of the scenario may take. The container has to
/// start within the first one.
const STEP_LIMIT: Duration = Duration::from_mins(1);

/// Reads the directory from the only argument and runs the scenario.
///
/// # Errors
///
/// Fails without the argument, without the key of a certificate and with the
/// first step of the scenario that did not happen.
fn main() -> Result<(), Box<dyn Error>> {
    let dir = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: dsgw-fakes <dir>")?;
    let cert_path = dir.join("syslog.crt");
    let pems = if cert_path.exists() {
        Some((
            fs::read_to_string(cert_path)?,
            fs::read_to_string(dir.join("syslog.key"))?,
        ))
    } else {
        None
    };
    let syslog = pems
        .as_ref()
        .map_or(SmokeSyslog::Tcp, |(cert, key)| SmokeSyslog::Tls {
            cert,
            key,
        });
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(run_smoke(&dir, syslog, STEP_LIMIT))?;
    Ok(())
}
