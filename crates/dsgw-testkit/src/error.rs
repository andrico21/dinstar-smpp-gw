//! Error types of the test fakes.

use alloc::sync::Arc;
use core::fmt;
use std::io;

use dsgw_smpp_codec::{CommandId, CommandStatus, DecodeError, EncodeError};
use rustls::pki_types::pem;

/// Errors produced by [`FakeSmsc`](crate::FakeSmsc) and its script.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FakeSmscError {
    /// The script expects one PDU shape and receives another: the test's
    /// script and the client's behaviour disagree.
    #[error("script mismatch: expected {expected}, received {received}")]
    ScriptMismatch {
        /// The shape the script step expects.
        expected: &'static str,
        /// The shape the client actually sent.
        received: &'static str,
    },
    /// A PDU frame could not be decoded.
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    /// A PDU could not be encoded.
    #[error("encode: {0}")]
    Encode(#[from] EncodeError),
    /// The connection failed at the transport level.
    #[error("io: {0}")]
    Io(Arc<io::Error>),
    /// The fake was asked for a value the script never produced.
    #[error("fake SMSC: {0}")]
    NoValue(String),
}

impl From<io::Error> for FakeSmscError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}

/// Errors produced by [`FakeBotApi`](crate::FakeBotApi).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FakeBotApiError {
    /// The listener could not be bound or the server task failed.
    #[error("bot API server: {0}")]
    Server(#[from] io::Error),
    /// A scripted response could not be serialised.
    #[error("bot API response: {0}")]
    Response(#[from] serde_json::Error),
    /// The server task vanished before resolving its outcome.
    #[error("bot API server task vanished")]
    ServerVanished,
}

/// Errors produced by [`SyslogServer`](crate::SyslogServer).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyslogServerError {
    /// The listener could not be bound.
    #[error("syslog server: {0}")]
    Io(#[from] io::Error),
    /// The certificate or the key is not a PEM text.
    #[error("syslog certificate: {0}")]
    Pem(#[from] pem::Error),
    /// The certificate or the key was refused by the TLS library.
    #[error("syslog tls: {0}")]
    Tls(#[from] rustls::Error),
}

/// Why [`run_smoke`](crate::run_smoke) failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SmokeError {
    /// This step of the scenario did not happen in time.
    #[error("smoke: missing: {0}")]
    Step(&'static str),
    /// A file of the scenario could not be written.
    #[error("smoke files: {0}")]
    Io(#[from] io::Error),
    /// The fake SMSC did not start.
    #[error(transparent)]
    Smsc(#[from] FakeSmscError),
    /// The fake Bot API did not start.
    #[error(transparent)]
    BotApi(#[from] FakeBotApiError),
    /// The syslog collector did not start.
    #[error(transparent)]
    Syslog(#[from] SyslogServerError),
}

/// A human-readable shape of a received PDU, for error messages.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PduShape {
    /// The raw command id.
    command_id: u32,
    /// The raw command status.
    command_status: u32,
}

impl PduShape {
    /// Builds a shape from a decoded header.
    #[must_use]
    pub(crate) const fn new(command_id: CommandId, command_status: CommandStatus) -> Self {
        Self {
            command_id: command_id.raw(),
            command_status: command_status.raw(),
        }
    }

    /// The raw command id.
    #[must_use]
    pub(crate) const fn command_id(self) -> u32 {
        self.command_id
    }
}

impl fmt::Display for PduShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "command {:#010x} status {:#010x}",
            self.command_id, self.command_status
        )
    }
}
