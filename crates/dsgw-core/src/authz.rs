//! Outbound authorization (plan §R6.4).
//!
//! `authorize_outbound` implements the §R6.4 validation order: user
//! configured, chat is a destination of that user, the target
//! conversation/line is resolved, the line is in `user.lines` and
//! `send_enabled`, the destination matches one of
//! `allowed_destination_prefixes`, the rate limits hold, and the text is
//! non-empty and segments within `max_segments`. Each failure produces a
//! specific [`Denial`] with a user-facing message. Pure: no I/O.

use dsgw_sms::{ConcatMode, ConcatRef, Encoding, SmsText, plan_segments};

use crate::{
    config::{LineId, LongMessageMode, TgUserId, ValidConfig},
    model::{Destination, MsisdnE164},
    resolve::{Denial, MessageContext, ResolvedTarget, resolve_target},
};

/// The rate counters of one user and line (plan §R6.4, `rate_counters`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CountersView {
    /// The sends this user made in the current minute.
    pub user_per_minute: u32,
    /// The sends this user made today (UTC day).
    pub user_per_day: u32,
    /// The sends this line made today (UTC day).
    pub line_per_day: u32,
}

/// An authorized outbound request (plan §R6.4).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Authorized {
    /// The requesting user.
    pub user: TgUserId,
    /// The destination chat.
    pub chat: i64,
    /// The resolved line.
    pub line: LineId,
    /// The resolved destination number.
    pub destination: MsisdnE164,
    /// The resolved conversation, when the request targets one.
    pub conversation: Option<ResolvedTarget>,
    /// The message text.
    pub text: SmsText,
}

/// Authorizes one outbound request (plan §R6.4 order).
///
/// # Errors
///
/// The first failing check, as a [`Denial`] with a user-facing message.
#[inline]
pub fn authorize_outbound(
    config: &ValidConfig,
    user: TgUserId,
    chat: i64,
    request: &MessageContext,
    counters: CountersView,
) -> Result<Authorized, Denial> {
    let user_config = config.user(user).ok_or(Denial::UserNotConfigured)?;
    let _destination: &Destination = config
        .destinations
        .iter()
        .find(|dest| dest.user == user && dest.chat_id == chat)
        .ok_or(Denial::ChatNotDestination)?;
    let target = resolve_target(config, request)?;
    let line = target.line.clone();
    if !user_config.lines.contains(&line) {
        return Err(Denial::LineNotBound {
            line: line.to_string(),
        });
    }
    let line_config = config
        .line(&line)
        .ok_or_else(|| Denial::LineNotConfigured {
            line: line.to_string(),
        })?;
    if !line_config.send_enabled {
        return Err(Denial::LineSendDisabled {
            line: line.to_string(),
        });
    }
    if user_config.allowed_destination_prefixes.is_empty() {
        return Err(Denial::SendingDisabled);
    }
    if !destination_matches_prefixes(
        target.destination.digits(),
        &user_config.allowed_destination_prefixes,
    ) {
        return Err(Denial::PrefixNotAllowed {
            prefix: target.destination.masked(),
        });
    }
    if counters.user_per_minute >= user_config.per_minute {
        return Err(Denial::RateLimitPerMinute);
    }
    if counters.user_per_day >= user_config.per_day {
        return Err(Denial::RateLimitPerDayUser);
    }
    if counters.line_per_day >= line_config.daily_send_cap {
        return Err(Denial::RateLimitPerDayLine);
    }
    let text = request.text.clone();
    if text.expose_for_delivery().trim().is_empty() {
        return Err(Denial::EmptyText);
    }
    let encoding = if config.gateway.outbound_gsm7 {
        Encoding::Gsm7Unpacked
    } else {
        Encoding::Ucs2
    };
    let concat = match config.gateway.long_message {
        LongMessageMode::Udh8 => ConcatMode::Udh8,
        LongMessageMode::Udh16 => ConcatMode::Udh16,
        LongMessageMode::Sar => ConcatMode::Sar,
        LongMessageMode::Payload => ConcatMode::Payload,
    };
    if plan_segments(
        text.expose_for_delivery(),
        encoding,
        concat,
        ConcatRef::Eight(0_u8),
        usize::try_from(config.limits.max_segments).unwrap_or(usize::MAX),
    )
    .is_err()
    {
        return Err(Denial::TooManySegments {
            max: config.limits.max_segments,
        });
    }
    let destination = target.destination.clone();
    Ok(Authorized {
        user,
        chat,
        line,
        destination,
        conversation: Some(target),
        text,
    })
}

/// Whether `digits` matches one of the allowed prefixes (§R6.4).
///
/// `"+"` alone matches any number; an entry is a prefix of the number.
#[must_use]
fn destination_matches_prefixes(digits: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| {
        if prefix == "+" {
            return true;
        }
        let body = prefix.strip_prefix('+').unwrap_or(prefix);
        digits.starts_with(body)
    })
}

/// The user-facing message of a denial (plan §R6.4).
#[must_use]
#[inline]
pub fn denial_message(denial: &Denial) -> String {
    denial.message()
}
