//! The session state machine (plan §R7.4): `Disconnected -> Connecting ->
//! Binding -> Bound -> Unbinding -> Disconnected`.

/// The connection state of the ESME session (plan §R7.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SessionState {
    /// Not connected.
    Disconnected,
    /// Connecting (TCP/TLS).
    Connecting,
    /// Binding: the bind request was sent, the `bind_resp` has not arrived.
    Binding,
    /// Bound; `tlvs_allowed` reflects the `bind_resp` TLV rule (§R4.1).
    Bound {
        /// Whether the peer allowed TLVs (`bind_resp` carried
        /// `sc_interface_version >= 0x34`).
        tlvs_allowed: bool,
        /// The negotiated interface version (§R4.1):
        /// `min(our version, sc_interface_version)`.
        version: u8,
    },
    /// Unbinding: the graceful stop sent `unbind`, awaiting `unbind_resp`.
    Unbinding,
}

impl SessionState {
    /// The gauge value of the state (plan §R7.4: `0..=4`).
    #[must_use]
    #[inline]
    pub const fn gauge(self) -> i64 {
        match self {
            Self::Disconnected => 0,
            Self::Connecting => 1,
            Self::Binding => 2,
            Self::Bound {
                tlvs_allowed: _,
                version: _,
            } => 3,
            Self::Unbinding => 4,
        }
    }

    /// The state name used by `/lines` and the logs.
    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Binding => "binding",
            Self::Bound {
                tlvs_allowed: _,
                version: _,
            } => "bound",
            Self::Unbinding => "unbinding",
        }
    }
}

/// The `dsgw_smpp_session_state` gauge value of a state (plan §R7.4).
#[must_use]
#[inline]
pub const fn session_state_gauge(state: SessionState) -> i64 {
    state.gauge()
}
