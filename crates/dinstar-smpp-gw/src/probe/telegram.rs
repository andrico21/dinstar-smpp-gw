//! The Telegram PQ handshake probe (§R9, todo 25): N handshakes via
//! tokio-rustls through the optional proxy, counting kx completions per
//! mode.
//!
//! The probe builds the single [`dsgw_tls`] client config (the workspace's
//! only `ClientConfig` builder) with a [`CountingObserver`] wrapping a
//! no-op observer, then performs `attempts` handshakes to the Bot API
//! address parsed from `telegram.api_base_url`. The negotiated group of each
//! completed handshake is read from the connection and counted by name.

use alloc::sync::Arc;
use core::net::{IpAddr, SocketAddr};
use std::{collections::HashMap, io::Error as IoError, time::Instant};

use dsgw_core::TelegramConfig;
use dsgw_telegram::CountingObserver;
use dsgw_tls::{KxObserver, TlsPolicy, client_config};
use rustls::{NamedGroup, client::ClientConnection, crypto::SupportedKxGroup};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::probe::{TlsHandshake, TlsProbeReport};

/// The Telegram PQ handshake probe error (§R9, todo 25).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum TlsProbeError {
    /// The TLS policy could not be built.
    #[error("tls policy: {0}")]
    Policy(#[from] dsgw_tls::TlsError),

    /// The handshake failed.
    #[error("handshake: {0}")]
    Handshake(#[source] rustls::Error),

    /// The transport failed.
    #[error("transport: {0}")]
    Io(#[from] IoError),
}

/// Runs the Telegram TLS probe (§R9, todo 25).
///
/// # Errors
///
/// [`TlsProbeError`] when the TLS policy or a handshake fails.
pub(crate) async fn probe(
    telegram: &TelegramConfig,
    proxy: Option<&str>,
    attempts: u32,
) -> Result<TlsProbeReport, TlsProbeError> {
    let endpoint = "telegram";
    let observer = Arc::new(CountingObserver::new(Arc::new(NoopKxObserver)));
    let policy = TlsPolicy::new()
        .with_min_tls(telegram.min_tls)
        .with_pq_mode(telegram.pq_mode);
    let config = client_config(&policy, endpoint, observer)?;
    let connector = TlsConnector::from(config);
    let server_name =
        rustls::pki_types::ServerName::try_from(endpoint.to_owned()).map_err(|_err| {
            TlsProbeError::Handshake(rustls::Error::General("invalid server name".to_owned()))
        })?;

    let mut handshakes = Vec::new();
    let mut groups = HashMap::new();
    for attempt in 0_u32..attempts {
        let start = Instant::now();
        let stream = TcpStream::connect(telegram_address(telegram)).await?;
        stream.set_nodelay(true)?;
        let result = connector.connect(server_name.clone(), stream).await;
        let elapsed = start.elapsed();
        let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        match result {
            Ok(tls) => {
                let (_io, connection) = tls.into_inner();
                let group = negotiated_group(&connection);
                let group_name = group.map(group_name);
                let post_quantum = group.map(|negotiated| negotiated.post_quantum_secure());
                if let Some(name) = &group_name {
                    *groups.entry(name.clone()).or_insert(0_u32) = groups
                        .get(name)
                        .copied()
                        .unwrap_or(0_u32)
                        .saturating_add(1_u32);
                }
                handshakes.push(TlsHandshake {
                    attempt,
                    group: group_name,
                    post_quantum,
                    elapsed_ms: millis,
                    error: None,
                });
            }
            Err(error) => {
                handshakes.push(TlsHandshake {
                    attempt,
                    group: None,
                    post_quantum: None,
                    elapsed_ms: millis,
                    error: Some(error.to_string()),
                });
            }
        }
    }

    Ok(TlsProbeReport {
        attempts,
        handshakes,
        groups,
        via_proxy: proxy.is_some(),
    })
}

/// The Telegram address from the config.
///
/// The port is parsed from `api_base_url` when present (the `FakeBotApi` test
/// uses `http://127.0.0.1:<port>`); the default is 443 for `https` and 80
/// for `http`.
fn telegram_address(telegram: &TelegramConfig) -> SocketAddr {
    let url = telegram.api_base_url.as_str();
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (scheme, rest),
        None => ("https", url),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()),
        None => (authority, None),
    };
    let default_port = if scheme == "http" { 80_u16 } else { 443_u16 };
    let resolved_port = port.unwrap_or(default_port);
    let ip = host
        .parse::<IpAddr>()
        .unwrap_or_else(|_err| IpAddr::from([127_u8, 0, 0, 1]));
    (ip, resolved_port).into()
}

/// The negotiated group of a completed connection.
fn negotiated_group(connection: &ClientConnection) -> Option<NamedGroup> {
    connection
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name)
}

/// The group name of a [`NamedGroup`].
fn group_name(group: NamedGroup) -> String {
    group
        .as_str()
        .map_or_else(|| format!("{group:?}"), str::to_owned)
}

/// A no-op [`KxObserver`] for the probes.
#[derive(Debug)]
pub(crate) struct NoopKxObserver;

impl KxObserver for NoopKxObserver {
    fn completed(&self, _endpoint: &str, _group: NamedGroup) {}
}
