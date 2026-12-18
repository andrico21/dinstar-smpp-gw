//! The `healthcheck` subcommand (plan §R11.5): a TCP connect to
//! `127.0.0.1:<port>` with a raw HTTP/1.1 `GET /healthz`, 3s timeout; exit 0
//! on 200, 1 otherwise. No reqwest.

use core::time::Duration;
use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    process::ExitCode,
};

use crate::env::Env;

/// The healthcheck timeout (§R11.5).
const TIMEOUT: Duration = Duration::from_secs(3_u64);

/// The raw HTTP/1.1 request sent to `/healthz`.
const HEALTHZ_REQUEST: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// Runs the `healthcheck` subcommand (§R11.5).
pub(crate) fn run_healthcheck(port: u16, env: &dyn Env) -> ExitCode {
    let address = format!("127.0.0.1:{port}");
    let stream = TcpStream::connect(&address);
    let Ok(mut connected) = stream else {
        let _write = env
            .stderr()
            .write_all(format!("healthcheck: connect {address} failed\n").as_bytes());
        return ExitCode::from(1_u8);
    };
    let _r1 = connected.set_read_timeout(Some(TIMEOUT));
    let _w1 = connected.set_write_timeout(Some(TIMEOUT));

    if connected.write_all(HEALTHZ_REQUEST).is_err() {
        let _write = env
            .stderr()
            .write_all(format!("healthcheck: write to {address} failed\n").as_bytes());
        return ExitCode::from(1_u8);
    }

    let mut response = Vec::new();
    if connected.read_to_end(&mut response).is_err() {
        let _write = env
            .stderr()
            .write_all(format!("healthcheck: read from {address} failed\n").as_bytes());
        return ExitCode::from(1_u8);
    }

    let response_text = String::from_utf8_lossy(&response);
    if response_text.starts_with("HTTP/1.1 200") || response_text.starts_with("HTTP/1.0 200") {
        ExitCode::SUCCESS
    } else {
        let _write = env.stderr().write_all(b"healthcheck: non-200 response\n");
        ExitCode::from(1_u8)
    }
}
