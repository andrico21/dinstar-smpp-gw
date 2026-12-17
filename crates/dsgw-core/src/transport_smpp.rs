//! SMPP transport adapter (todo 28): `SmppTransport` implementing
//! [`crate::transport::DeviceTransport`] over `dsgw_smpp::SessionHandle`
//! (plan §R19).
//!
//! The session handle is the seam between the core pipelines and the ESME
//! session (todo 23): `SmppTransport::submit` forwards one [`OutboundSms`]
//! segment as a `submit_sm`, and the session's `SessionEvent` stream is
//! mapped onto [`TransportEvent`].
//!
//! Module body filled by todo 28.

use dsgw_smpp_codec::CommandStatus;

use crate::model::{SubmitError, TransportState};

/// The acknowledgement status of a segment result (todo 28 maps the
/// submit outcome onto the SMPP status).
#[must_use]
#[inline]
pub const fn ack_status(outcome: &SubmitError) -> CommandStatus {
    match outcome {
        SubmitError::Rejected(status) => CommandStatus::from_raw(*status),
        SubmitError::Throttled => CommandStatus::from_raw(0x0000_0058_u32),
        SubmitError::Ambiguous(_) => CommandStatus::from_raw(0x0000_0064_u32),
        SubmitError::NotBound => CommandStatus::from_raw(0x0000_000B_u32),
    }
}

/// The SMPP session state of a transport state (plan §R7.4): the
/// `dsgw_smpp::SessionState` variant names, for the `/lines` command and
/// the state gauge.
#[must_use]
#[inline]
pub const fn session_state_name(state: TransportState) -> &'static str {
    match state {
        TransportState::Disconnected => "disconnected",
        TransportState::Connecting => "connecting",
        TransportState::Binding => "binding",
        TransportState::Bound { tlvs_allowed: _ } => "bound",
        TransportState::Unbinding => "unbinding",
    }
}
