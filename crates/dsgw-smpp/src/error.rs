//! Session error types (plan §R4.8).

use std::io;

use dsgw_smpp_codec::DecodeError;

/// Why a [`Session`](crate::Session) connection attempt or operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// The connector failed to establish the transport.
    #[error("connect: {0}")]
    Connect(#[from] io::Error),
    /// A PDU frame could not be decoded.
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    /// A PDU could not be encoded.
    #[error("encode: {0}")]
    Encode(#[from] dsgw_smpp_codec::EncodeError),
    /// The session was stopped while an operation was in flight.
    #[error("session stopped")]
    Stopped,
}

/// Why one `submit_sm` did not resolve to `ESME_ROK` (plan §R4.8).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SubmitError {
    /// A definite non-OK `command_status` (S5 section 4.7.6).
    #[error("rejected with status {0:#010x}")]
    Rejected(u32),
    /// `ESME_RTHROTTLED` or `ESME_RMSGQFUL`: a definite reject, the MC asks
    /// the ESME to slow down (§R4.8).
    #[error("throttled by the MC")]
    Throttled,
    /// The outcome is unknown: the connection dropped, the response timed
    /// out, or the submit future was cancelled (Metis B4, §R4.8).
    #[error("ambiguous: {0}")]
    Ambiguous(String),
    /// The session is not bound.
    #[error("session not bound")]
    NotBound,
}
