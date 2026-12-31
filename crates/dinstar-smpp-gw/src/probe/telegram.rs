//! The Telegram PQ handshake probe (§R9, todo 25): N new connections to the
//! Bot API, with the negotiated group of each one.
//!
//! The probe builds the single [`dsgw_tls`] client config (the workspace's
//! only `ClientConfig` builder) with an observer that keeps the group of the
//! last key exchange. Without a proxy it performs the handshakes itself;
//! with `telegram.proxy_url_file` it uses the HTTP client of the daemon, so
//! that every proxy type of the daemon works. No bot token is ever sent.

use alloc::sync::Arc;
use core::time::Duration;
use std::{
    collections::HashMap,
    io::Error as IoError,
    sync::{Mutex, PoisonError},
    time::Instant,
};

use dsgw_core::TelegramConfig;
use dsgw_telegram::try_connection;
use dsgw_tls::{KxObserver, TlsPolicy, client_config};
use rustls::{Error as RustlsError, NamedGroup, client::ClientConfig, pki_types::ServerName};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;

use crate::probe::{TlsHandshake, TlsProbeReport};

/// How long one attempt may take, the name lookup included.
const ATTEMPT_LIMIT: Duration = Duration::from_secs(15_u64);

/// The Telegram PQ handshake probe error (§R9, todo 25).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum TlsProbeError {
    /// The TLS policy could not be built.
    #[error("tls policy: {0}")]
    Policy(#[from] dsgw_tls::TlsError),

    /// The runtime of the probe could not be started.
    #[error("runtime: {source}")]
    Runtime {
        /// The underlying runtime failure.
        #[source]
        source: IoError,
    },
}

/// Runs the Telegram TLS probe (§R9, todo 25).
///
/// An attempt that fails is a result: it is recorded with its error and the
/// next one follows.
///
/// # Errors
///
/// [`TlsProbeError`] when the TLS policy or the Bot API server name cannot
/// be built.
// cancel-safe: it only opens connections and closes them.
pub(crate) async fn probe(
    telegram: &TelegramConfig,
    proxy: Option<&str>,
    attempts: u32,
) -> Result<TlsProbeReport, TlsProbeError> {
    let observer = Arc::new(LastGroup::default());
    let policy = TlsPolicy::new()
        .with_min_tls(telegram.min_tls)
        .with_pq_mode(telegram.pq_mode);
    let seen: Arc<dyn KxObserver> = Arc::<LastGroup>::clone(&observer);
    let config = client_config(&policy, "telegram", seen)?;
    let (scheme, host, port) = host_and_port(telegram.api_base_url.as_str());
    // The server name is per host, not per attempt: one parse, and a host
    // that cannot be a server name fails the whole probe instead of every
    // attempt.
    let server_name = ServerName::try_from(host.to_owned()).map_err(|error| {
        TlsProbeError::Policy(dsgw_tls::TlsError::Config {
            source: RustlsError::General(error.to_string()),
        })
    })?;

    let mut handshakes = Vec::new();
    let mut groups = HashMap::new();
    for attempt in 0_u32..attempts {
        let start = Instant::now();
        let result = if proxy.is_some() {
            connect_through(proxy, scheme, host, port, &config).await
        } else {
            connect_directly(server_name.clone(), host, port, &config).await
        };
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let negotiated = observer.take().filter(|_| result.is_ok());
        let group = negotiated.map(group_name);
        if let Some(name) = &group {
            let count = groups.entry(name.clone()).or_insert(0_u32);
            *count = count.saturating_add(1_u32);
        }
        handshakes.push(TlsHandshake {
            attempt,
            group,
            post_quantum: negotiated.map(is_post_quantum),
            elapsed_ms,
            error: result.err(),
        });
    }

    Ok(TlsProbeReport {
        attempts,
        handshakes,
        groups,
        via_proxy: proxy.is_some(),
    })
}

/// One handshake without a proxy, with the real host name in the SNI.
///
/// # Errors
///
/// The reason as text when there is no complete handshake.
// cancel-safe: a cancelled call drops the unfinished connection.
async fn connect_directly(
    name: ServerName<'static>,
    host: &str,
    port: u16,
    config: &Arc<ClientConfig>,
) -> Result<(), String> {
    let handshake = async {
        let stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        TlsConnector::from(Arc::clone(config))
            .connect(name, stream)
            .await
    };
    match timeout(ATTEMPT_LIMIT, handshake).await {
        Ok(Ok(_stream)) => Ok(()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_elapsed) => Err(format!("no answer within {ATTEMPT_LIMIT:?}")),
    }
}

/// One connection through the proxy, with the HTTP client of the daemon.
///
/// # Errors
///
/// The reason as text, without the proxy URL, when there is no answer.
// cancel-safe: a cancelled call drops the unfinished connection.
async fn connect_through(
    proxy: Option<&str>,
    scheme: &str,
    host: &str,
    port: u16,
    config: &Arc<ClientConfig>,
) -> Result<(), String> {
    let origin = if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    try_connection(&origin, proxy, config, ATTEMPT_LIMIT)
        .await
        .map_err(|error| error.to_string())
}

/// The scheme, the host and the port of the Bot API; the port defaults to
/// 443 for `https` and 80 for `http`.
fn host_and_port(url: &str) -> (&str, &str, u16) {
    let (scheme, default_port, rest) = url.strip_prefix("http://").map_or_else(
        || {
            (
                "https",
                443_u16,
                url.strip_prefix("https://").unwrap_or(url),
            )
        },
        |rest| ("http", 80_u16, rest),
    );
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // An IPv6 literal has brackets: `[::1]:8443`.
    let (host, port) = authority.strip_prefix('[').map_or_else(
        || {
            authority
                .find(':')
                .map_or((authority, ""), |colon| authority.split_at(colon))
        },
        |literal| literal.split_once(']').unwrap_or((literal, "")),
    );
    let given = port.strip_prefix(':').and_then(|value| value.parse().ok());
    (scheme, host, given.unwrap_or(default_port))
}

/// The group name of a [`NamedGroup`].
fn group_name(group: NamedGroup) -> String {
    group
        .as_str()
        .map_or_else(|| format!("{group:?}"), str::to_owned)
}

/// Whether `group` has a post-quantum part.
///
/// [`NamedGroup::post_quantum_secure`] of rustls 0.23.49 leaves
/// `secp384r1MLKEM1024` out, which `pq_mode = "require"` offers.
fn is_post_quantum(group: NamedGroup) -> bool {
    group.post_quantum_secure() || group == NamedGroup::secp384r1MLKEM1024
}

/// Keeps the group of the last completed key exchange.
#[derive(Debug, Default)]
struct LastGroup {
    /// The group, until it is taken.
    group: Mutex<Option<NamedGroup>>,
}

impl LastGroup {
    /// Takes the group of the attempt that has just ended.
    fn take(&self) -> Option<NamedGroup> {
        self.group
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl KxObserver for LastGroup {
    fn completed(&self, _endpoint: &str, group: NamedGroup) {
        *self.group.lock().unwrap_or_else(PoisonError::into_inner) = Some(group);
    }
}

/// A no-op [`KxObserver`] for the SMPP probe.
#[derive(Debug)]
pub(crate) struct NoopKxObserver;

impl KxObserver for NoopKxObserver {
    fn completed(&self, _endpoint: &str, _group: NamedGroup) {}
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::{host_and_port, is_post_quantum};

    /// Pins which of the offered groups count as post-quantum.
    ///
    /// # Panics
    ///
    /// When one differs.
    #[test]
    fn hybrids_are_post_quantum_and_curves_are_not() {
        for (group, expected) in [
            (NamedGroup::X25519MLKEM768, true),
            (NamedGroup::secp256r1MLKEM768, true),
            (NamedGroup::secp384r1MLKEM1024, true),
            (NamedGroup::X25519, false),
            (NamedGroup::secp256r1, false),
            (NamedGroup::secp384r1, false),
        ] {
            assert_eq!(is_post_quantum(group), expected, "{group:?}");
        }
    }

    /// Pins the scheme, the host and the port of every form of
    /// `api_base_url`.
    ///
    /// # Panics
    ///
    /// When one differs.
    #[test]
    fn host_and_port_of_the_base_url() {
        for (url, expected) in [
            (
                "https://api.telegram.org",
                ("https", "api.telegram.org", 443_u16),
            ),
            (
                "https://bot.example:8443/x",
                ("https", "bot.example", 8_443_u16),
            ),
            ("http://localhost", ("http", "localhost", 80_u16)),
            ("http://127.0.0.1:8081/", ("http", "127.0.0.1", 8_081_u16)),
            ("http://[::1]:8081", ("http", "::1", 8_081_u16)),
            ("https://[::1]", ("https", "::1", 443_u16)),
        ] {
            assert_eq!(host_and_port(url), expected, "{url}");
        }
    }
}
