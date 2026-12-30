//! The syslog collector (plan §R18.5, todo 38): accepts every connection
//! on `127.0.0.1:0`, plain or with TLS, and keeps every frame.
//!
//! The framing is octet counting (RFC 6587 section 3.4.1, RFC 5425 section
//! 4.3): `<length> <message>`. A connection that breaks the framing is
//! closed and counted.

use alloc::sync::Arc;
use core::{fmt, future::pending, net::SocketAddr, time::Duration};
use std::{
    io,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    net::TcpListener,
    task::JoinSet,
    time::sleep,
};
use tokio_rustls::TlsAcceptor;
use tracing::warn;

use crate::error::SyslogServerError;

/// The poll interval of [`SyslogServer::wait_for`].
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The longest frame the collector accepts, in octets.
const MAX_FRAME_LEN: usize = 0x0001_0000;

/// The most digits of a frame length.
const MAX_LENGTH_DIGITS: usize = 5;

/// What the collector has seen.
#[derive(Default)]
pub(crate) struct Seen {
    /// Every complete message, without its length, in arrival order.
    frames: Vec<Vec<u8>>,
    /// The connections that ended with a broken frame or a failed handshake.
    broken: usize,
    /// The accept errors the loop has recovered from.
    accept_errors: usize,
}

impl Seen {
    /// The number of accept errors the loop has recovered from.
    pub(crate) const fn accept_error_count(&self) -> usize {
        self.accept_errors
    }
}

/// A syslog collector on a loopback port.
pub struct SyslogServer {
    /// The bound address of the listener.
    addr: SocketAddr,
    /// What the connections have delivered.
    seen: Arc<Mutex<Seen>>,
    /// The accept loop, aborted with all its connections on drop.
    tasks: JoinSet<()>,
}

impl fmt::Debug for SyslogServer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The frames are log lines of the daemon: only their count is shown.
        let count = lock(&self.seen).frames.len();
        f.debug_struct("SyslogServer")
            .field("addr", &self.addr)
            .field("frames", &count)
            .finish_non_exhaustive()
    }
}

impl SyslogServer {
    /// Spawns a collector for plain TCP on `127.0.0.1:0`.
    ///
    /// # Errors
    ///
    /// Returns [`SyslogServerError::Io`] when the port cannot be bound.
    #[inline]
    pub async fn spawn_tcp() -> Result<Self, SyslogServerError> {
        Self::spawn(None).await
    }

    /// Spawns a collector for TLS on `127.0.0.1:0` with the certificate and
    /// the private key of two PEM texts.
    ///
    /// # Errors
    ///
    /// Returns [`SyslogServerError::Pem`] or [`SyslogServerError::Tls`] when
    /// the certificate or the key cannot be read or used, and
    /// [`SyslogServerError::Io`] when the port cannot be bound.
    #[inline]
    pub async fn spawn_tls(cert_pem: &str, key_pem: &str) -> Result<Self, SyslogServerError> {
        let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)?;
        Self::spawn(Some(TlsAcceptor::from(Arc::new(config)))).await
    }

    /// Binds the port and starts the accept loop.
    ///
    /// # Errors
    ///
    /// Returns [`SyslogServerError::Io`] when the port cannot be bound.
    async fn spawn(acceptor: Option<TlsAcceptor>) -> Result<Self, SyslogServerError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Seen::default()));
        let mut tasks = JoinSet::new();
        let _accept_loop = tasks.spawn(accept_loop(listener, acceptor, Arc::clone(&seen)));
        Ok(Self { addr, seen, tasks })
    }

    /// The bound address of the listener.
    #[must_use]
    #[inline]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Every complete message so far, without its length.
    #[must_use]
    #[inline]
    pub fn frames(&self) -> Vec<Vec<u8>> {
        lock(&self.seen).frames.clone()
    }

    /// The number of connections that ended with a broken frame or a failed
    /// TLS handshake.
    #[must_use]
    #[inline]
    pub fn broken_count(&self) -> usize {
        lock(&self.seen).broken
    }

    /// The number of accept errors the loop has recovered from.
    #[must_use]
    #[inline]
    pub(crate) fn accept_errors(&self) -> usize {
        lock(&self.seen).accept_errors
    }

    /// The shared state of the collector, for tests that drive the counters.
    #[must_use]
    #[inline]
    pub(crate) const fn seen(&self) -> &Arc<Mutex<Seen>> {
        &self.seen
    }

    /// Stops the collector: the port and every connection are closed.
    #[inline]
    pub async fn stop(&mut self) {
        self.tasks.shutdown().await;
    }

    /// Blocks until one message satisfies `predicate`, or `limit` elapses.
    ///
    /// Returns `true` when a message was found, `false` on timeout.
    #[inline]
    pub async fn wait_for<F>(&self, predicate: F, limit: Duration) -> bool
    where
        F: Fn(&[u8]) -> bool,
    {
        let start = Instant::now();
        loop {
            if lock(&self.seen).frames.iter().any(|frame| predicate(frame)) {
                return true;
            }
            if start.elapsed() >= limit {
                return false;
            }
            sleep(POLL_INTERVAL).await;
        }
    }
}

/// Locks a mutex, recovering from a poisoned lock (a fake never panics).
pub(crate) fn lock(mutex: &Mutex<Seen>) -> MutexGuard<'_, Seen> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts one accept error and logs the first one only: a worker loop must
/// not log the same error on every tick.
pub(crate) fn note_accept_error(seen: &Mutex<Seen>, error: &io::Error) {
    let mut guard = lock(seen);
    if guard.accept_errors == 0 {
        warn!(%error, "syslog accept failed");
    }
    guard.accept_errors = guard.accept_errors.saturating_add(1);
}

/// Accepts connections until the task is aborted; the connections live in
/// a set of their own that ends with it.
///
/// An accept error (EMFILE, ECONNABORTED, a signal) is transient: it is
/// counted, the first one is logged, and the loop keeps accepting.
async fn accept_loop(listener: TcpListener, acceptor: Option<TlsAcceptor>, seen: Arc<Mutex<Seen>>) {
    let mut connections = JoinSet::new();
    loop {
        // The loop ends only when the task is aborted, never by an error.
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => {
                    let task_seen = Arc::clone(&seen);
                    let task_acceptor = acceptor.clone();
                    let _connection = connections.spawn(async move {
                        let clean = match task_acceptor {
                            None => read_frames(stream, &task_seen).await,
                            Some(tls) => match tls.accept(stream).await {
                                Ok(tls_stream) => read_frames(tls_stream, &task_seen).await,
                                Err(_handshake) => false,
                            },
                        };
                        if !clean {
                            let mut guard = lock(&task_seen);
                            guard.broken = guard.broken.saturating_add(1);
                        }
                    });
                }
                Err(error) => {
                    note_accept_error(&seen, &error);
                }
            },
            () = pending::<()>() => {}
        }
    }
}

/// Reads frames until the connection ends. Returns `false` when it ended
/// inside a frame or with something that is not a frame.
async fn read_frames<S>(mut stream: S, seen: &Mutex<Seen>) -> bool
where
    S: AsyncRead + Unpin,
{
    loop {
        let length = match read_length(&mut stream).await {
            Length::Of(length) => length,
            Length::End => return true,
            Length::Broken => return false,
        };
        let mut frame = vec![0_u8; length];
        if stream.read_exact(&mut frame).await.is_err() {
            return false;
        }
        lock(seen).frames.push(frame);
    }
}

/// What stands before a message.
enum Length {
    /// The length of the message that follows.
    Of(usize),
    /// The connection ended between two frames.
    End,
    /// Not a length, or a length out of range.
    Broken,
}

/// Reads `<length> ` octet by octet.
async fn read_length<S>(stream: &mut S) -> Length
where
    S: AsyncRead + Unpin,
{
    let mut digits = String::new();
    loop {
        let Ok(octet) = stream.read_u8().await else {
            return if digits.is_empty() {
                Length::End
            } else {
                Length::Broken
            };
        };
        if octet == b' ' {
            return match digits.parse::<usize>() {
                Ok(length) if (1..=MAX_FRAME_LEN).contains(&length) => Length::Of(length),
                Ok(_) | Err(_) => Length::Broken,
            };
        }
        if !octet.is_ascii_digit() || digits.len() >= MAX_LENGTH_DIGITS {
            return Length::Broken;
        }
        digits.push(char::from(octet));
    }
}
