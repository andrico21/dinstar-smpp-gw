//! The transport connectors (plan §R4.8): TCP and TLS.

use alloc::sync::Arc;
use core::{fmt, net::SocketAddr, pin::Pin};
use std::io;

use dsgw_tls::{KxObserver, TlsError, TlsPolicy, client_config};
use rustls::pki_types;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::client::TlsStream;

/// A duplex transport stream: the supertrait of [`BoxedStream`].
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug + ?Sized> Stream for T {}

/// A boxed, unpinable, duplex transport stream.
pub type BoxedStream = Box<dyn Stream>;

/// Establishes one transport connection (plan §R4.8).
///
/// Implementations: [`TcpConnector`] (plain TCP with `TCP_NODELAY`) and
/// [`TlsConnector`] (tokio-rustls over a [`dsgw_tls`] config).
pub trait Connector: Send + Sync {
    /// Connects to the device.
    ///
    /// # Errors
    ///
    /// Propagates the transport-level I/O errors (TCP connect, TLS
    /// handshake).
    // cancel-safe: the connect future is cancelled by dropping; no state is
    // mutated, so a cancelled connect simply retries.
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>>;
}

/// A plain TCP connector with `TCP_NODELAY` (plan §R4.8).
#[derive(Clone, Copy, Debug)]
pub struct TcpConnector {
    /// The device address.
    address: SocketAddr,
}

impl TcpConnector {
    /// Builds a TCP connector for `address`.
    #[must_use]
    #[inline]
    pub const fn new(address: SocketAddr) -> Self {
        Self { address }
    }

    /// The device address.
    #[must_use]
    #[inline]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Connector for TcpConnector {
    /// Connects over TCP and sets `TCP_NODELAY`.
    ///
    /// # Errors
    ///
    /// Propagates the connect and `set_nodelay` I/O errors.
    // cancel-safe: the connect future is cancelled by dropping; no state is
    // mutated, so a cancelled connect simply retries.
    #[inline]
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>> {
        let address = self.address;
        Box::pin(async move {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            let boxed: BoxedStream = Box::new(stream);
            Ok(boxed)
        })
    }
}

/// A connector that resolves the device BY NAME (plan §R4.8): the name is
/// looked up again at EVERY connect.
///
/// With `tls` the connection is wrapped in a TLS handshake with the host as
/// the SNI `ServerName`; an invalid name is an I/O error of kind
/// [`io::ErrorKind::InvalidInput`].
#[derive(Clone, Debug)]
pub struct HostConnector {
    /// The device host name.
    host: String,
    /// The device port.
    port: u16,
    /// The TLS client configuration, when the device speaks TLS.
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl HostConnector {
    /// Builds a host-name connector for `host` and `port`.
    #[must_use]
    #[inline]
    pub const fn new(host: String, port: u16, tls: Option<Arc<rustls::ClientConfig>>) -> Self {
        Self { host, port, tls }
    }
}

impl Connector for HostConnector {
    /// Connects to `host:port` (the name is looked up again at every
    /// connect) and sets `TCP_NODELAY`; with `tls` the handshake runs with
    /// the host as the SNI name.
    ///
    /// # Errors
    ///
    /// Propagates the connect, `set_nodelay` and TLS handshake errors; an
    /// invalid host name is [`io::ErrorKind::InvalidInput`].
    // cancel-safe: the connect future is cancelled by dropping; no state is
    // mutated, so a cancelled connect simply retries.
    #[inline]
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>> {
        let host = self.host.clone();
        let port = self.port;
        let tls = self.tls.clone();
        Box::pin(async move {
            let stream = TcpStream::connect((host.as_str(), port)).await?;
            stream.set_nodelay(true)?;
            let Some(config) = tls else {
                let boxed: BoxedStream = Box::new(stream);
                return Ok(boxed);
            };
            let server_name = pki_types::ServerName::try_from(host).map_err(|_err| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid server name")
            })?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let secure: TlsStream<TcpStream> = connector.connect(server_name, stream).await?;
            let boxed: BoxedStream = Box::new(secure);
            Ok(boxed)
        })
    }
}

/// A TLS connector over a [`dsgw_tls`] [`TlsPolicy`] (plan §R4.8, §R9).
///
/// The [`rustls::ClientConfig`] is built once (the single crypto policy of
/// [`dsgw_tls::client_config`]) and reused for every connection.
#[derive(Clone, Debug)]
pub struct TlsConnector {
    /// The device address.
    address: SocketAddr,
    /// The TLS client configuration.
    config: Arc<rustls::ClientConfig>,
    /// The SNI server name of the device.
    server_name: pki_types::ServerName<'static>,
}

impl TlsConnector {
    /// Builds a TLS connector for `address` and `server_name` from `policy`.
    ///
    /// # Errors
    ///
    /// Propagates [`dsgw_tls::client_config`] errors (PEM and rustls
    /// builder failures) and an invalid server name.
    #[inline]
    pub fn new(
        policy: &TlsPolicy,
        address: SocketAddr,
        server_name: &str,
    ) -> Result<Self, TlsError> {
        let observer: Arc<dyn KxObserver> = Arc::new(NoopKxObserver);
        let config = client_config(policy, "smpp", observer)?;
        let sni_server_name =
            pki_types::ServerName::try_from(server_name.to_owned()).map_err(|_err| {
                TlsError::Config {
                    source: rustls::Error::General("invalid server name".to_owned()),
                }
            })?;
        Ok(Self {
            address,
            config,
            server_name: sni_server_name,
        })
    }

    /// The device address.
    #[must_use]
    #[inline]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The TLS client configuration.
    #[must_use]
    #[inline]
    pub const fn config(&self) -> &Arc<rustls::ClientConfig> {
        &self.config
    }
}

impl Connector for TlsConnector {
    /// Connects over TLS: TCP connect, then the rustls handshake.
    ///
    /// # Errors
    ///
    /// Propagates the TCP connect and the TLS handshake errors.
    // cancel-safe: the connect future is cancelled by dropping; no state is
    // mutated, so a cancelled connect simply retries.
    #[inline]
    fn connect(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>> {
        let address = self.address;
        let config = Arc::clone(&self.config);
        let server_name = self.server_name.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(address).await?;
            tcp.set_nodelay(true)?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let stream: TlsStream<TcpStream> = connector.connect(server_name, tcp).await?;
            let boxed: BoxedStream = Box::new(stream);
            Ok(boxed)
        })
    }
}

/// A [`KxObserver`] that records nothing (the SMPP TLS endpoint).
#[derive(Debug)]
struct NoopKxObserver;

impl KxObserver for NoopKxObserver {
    #[inline]
    fn completed(&self, _endpoint: &str, _group: rustls::NamedGroup) {}
}
