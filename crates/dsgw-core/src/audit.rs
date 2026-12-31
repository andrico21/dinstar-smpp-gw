//! The audit event helpers (plan §R11.6).
//!
//! Target `dsgw_core::audit`, level INFO, never filtered out by the default
//! filter (the default `logging.filter` is `"info"`; operators who lower it
//! are warned at startup if `dsgw_core::audit` would be suppressed). One
//! event per send attempt, denial and submit result. Telegram user ids are
//! not phone numbers and may be logged; message text never is.

use uuid::Uuid;

use crate::{
    config::{LineId, TgUserId},
    resolve::Denial,
};

/// The audit target (plan §R11.6).
pub const AUDIT_TARGET: &str = "dsgw_core::audit";

/// Logs one `sms_send_attempt` event (plan §R11.6).
#[inline]
pub fn audit_send_attempt(
    user: TgUserId,
    line: &LineId,
    destination: &str,
    outbound_id: Uuid,
    retry: bool,
) {
    tracing::info!(
        target: AUDIT_TARGET,
        event = "sms_send_attempt",
        user = user.get(),
        line = %line,
        destination = %format!("{:?}", dsgw_observe::MaskedNumber::new(destination)),
        %outbound_id,
        retry,
    );
}

/// Logs one `sms_send_denied` event (plan §R11.6).
#[inline]
pub fn audit_send_denied(
    user: TgUserId,
    chat: i64,
    line: Option<&LineId>,
    destination: Option<&str>,
    reason: &Denial,
) {
    let line_name = line.map(ToString::to_string);
    let masked = destination.map(dsgw_observe::MaskedNumber::new);
    let masked_name = masked.map(|number| format!("{number:?}"));
    tracing::info!(
        target: AUDIT_TARGET,
        event = "sms_send_denied",
        user = user.get(),
        chat,
        line = line_name.as_deref(),
        destination = masked_name.as_deref(),
        reason = reason.variant_name(),
    );
}

/// Logs one `sms_submit_result` event (plan §R11.6).
#[inline]
pub fn audit_submit_result(
    outbound_id: Uuid,
    line: &str,
    destination: &str,
    outcome: SubmitOutcome,
    segments_accepted: u32,
    segments_total: u32,
    command_status: Option<u32>,
) {
    let status = command_status.map(|status| format!("{status:#010x}"));
    tracing::info!(
        target: AUDIT_TARGET,
        event = "sms_submit_result",
        %outbound_id,
        line,
        destination = %format!("{:?}", dsgw_observe::MaskedNumber::new(destination)),
        outcome = outcome.as_str(),
        segments_accepted,
        segments_total,
        command_status = status.as_deref(),
    );
}

/// The submit outcome (plan §R11.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubmitOutcome {
    /// All segments submitted.
    Submitted,
    /// A definite reject.
    Rejected,
    /// Throttled by the MC.
    Throttled,
    /// The outcome is unknown.
    Unknown,
    /// Expired without a bound session.
    Expired,
}

impl SubmitOutcome {
    /// The audit field value.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Rejected => "rejected",
            Self::Throttled => "throttled",
            Self::Unknown => "unknown",
            Self::Expired => "expired",
        }
    }
}
