//! The `healthcheck` subcommand (plan §R11.5): a TCP connect to
//! `127.0.0.1:<port>` with a raw HTTP/1.1 `GET /healthz`, 3s timeout; exit 0
//! on 200, 1 otherwise. No reqwest.

use core::{net::SocketAddr, time::Duration};
use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    process::ExitCode,
    time::Instant,
};

use crate::env::Env;

/// The healthcheck timeout (§R11.5).
const TIMEOUT: Duration = Duration::from_secs(3_u64);

/// The largest response prefix read (the status line plus headers).
const MAX_RESPONSE_BYTES: usize = 64_usize;

/// The raw HTTP/1.1 request sent to `/healthz`.
const HEALTHZ_REQUEST: &[u8] =
    b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

/// Runs the `healthcheck` subcommand (§R11.5).
pub(crate) fn run_healthcheck(port: u16, env: &dyn Env) -> ExitCode {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = TcpStream::connect_timeout(&address, TIMEOUT);
    let Ok(mut connected) = stream else {
        let _write = env.stderr().write_all(b"healthcheck: connect failed\n");
        return ExitCode::from(1_u8);
    };
    let _r1 = connected.set_read_timeout(Some(TIMEOUT));
    let _w1 = connected.set_write_timeout(Some(TIMEOUT));

    if connected.write_all(HEALTHZ_REQUEST).is_err() {
        let _write = env.stderr().write_all(b"healthcheck: write failed\n");
        return ExitCode::from(1_u8);
    }

    let Some(deadline) = Instant::now().checked_add(TIMEOUT) else {
        let _write = env.stderr().write_all(b"healthcheck: read failed\n");
        return ExitCode::from(1_u8);
    };
    let mut response: Vec<u8> = Vec::new();
    let mut buffer = [0_u8; 16];
    let complete = loop {
        if Instant::now() >= deadline {
            break false;
        }
        let read_result = connected.read(&mut buffer);
        if Instant::now() >= deadline {
            break false;
        }
        match read_result {
            Ok(0) => break true,
            Ok(read) => {
                if let Some(chunk) = buffer.get(..read) {
                    response.extend_from_slice(chunk);
                }
                if response.len() >= MAX_RESPONSE_BYTES || response.contains(&b'\n') {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    if !complete {
        let _write = env.stderr().write_all(b"healthcheck: read failed\n");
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
