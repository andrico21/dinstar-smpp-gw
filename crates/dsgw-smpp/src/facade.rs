//! The public facade of the session crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    codec::{CodecError, SmppFrameCodec},
    connector::{BoxedStream, Connector, HostConnector, Stream, TcpConnector, TlsConnector},
    error::{SessionError, SubmitError},
    jitter::{JitterSource, SystemJitter, equal_jitter_wait},
    session::{Session, SessionConfig, SessionHandle, SessionTimers},
    state::{SessionState, session_state_gauge},
    types::{Acker, DisconnectReason, SessionEvent, SubmitOk},
};
