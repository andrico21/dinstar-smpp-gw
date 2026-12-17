//! Inbound routing (plan §R6.3).
//!
//! `route_inbound` maps an inbound PDU onto its destination: the line is
//! resolved from the PDU (decision 0001's method), the conversation
//! `(line, source)` is looked up (existing -> its owner; new ->
//! `line.owner` becomes owner), and the delivery goes to
//! `Destination(owner, line)`. An unresolvable line quarantines
//! (fail closed). Pure: no I/O.

use crate::{
    config::{LineId, TgUserId, ValidConfig},
    model::Destination,
};

/// The inbound routing decision (plan §R6.3).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Routing {
    /// Deliver to the destination of `owner` on `line`.
    Deliver {
        /// The destination.
        destination: Destination,
        /// The conversation owner.
        owner: TgUserId,
    },
    /// Quarantine: the line is unknown (fail closed, never delivered).
    Quarantine {
        /// The quarantine reason.
        reason: QuarantineReason,
    },
}

/// The quarantine reason of an inbound PDU (plan §R6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum QuarantineReason {
    /// The line could not be resolved.
    UnknownLine,
    /// The PDU could not be decoded.
    Undecodable,
}

/// Routes an inbound PDU to its destination (plan §R6.3).
///
/// The conversation owner is resolved by the caller (the store lookup of
/// `(line, source)`); `None` means a new conversation, whose owner becomes
/// `line.owner`.
#[must_use]
#[inline]
pub fn route_inbound(
    config: &ValidConfig,
    line: &LineId,
    conversation_owner: Option<TgUserId>,
) -> Routing {
    let Some(line_config) = config.line(line) else {
        return Routing::Quarantine {
            reason: QuarantineReason::UnknownLine,
        };
    };
    let owner = conversation_owner.unwrap_or(line_config.owner);
    let Some(destination) = config.destination(owner, line) else {
        return Routing::Quarantine {
            reason: QuarantineReason::UnknownLine,
        };
    };
    Routing::Deliver {
        destination: destination.clone(),
        owner,
    }
}
