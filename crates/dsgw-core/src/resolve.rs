//! Line and conversation resolution (plan §R6.5).
//!
//! `resolve_target` maps a message from user U in chat C onto the line and
//! conversation it targets: forum topics and direct replies are sticky to
//! their conversation; `/sms` uses the chat's line (or the
//! `default_for_chat` destination when the chat is shared); `/sms @<line-id>`
//! needs a line of the user that is bound to the chat. Pure: no I/O.

use core::fmt;

use dsgw_sms::SmsText;

use crate::{
    config::{LineId, TgUserId, ValidConfig},
    model::{Destination, MsisdnE164},
};

/// One inbound message context (plan §R6.5).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct MessageContext {
    /// The requesting user.
    pub user: TgUserId,
    /// The chat the message arrived in.
    pub chat: i64,
    /// The forum topic id, when the message arrived in a forum topic.
    pub topic_id: Option<i32>,
    /// The replied-to Telegram message id, when the message is a reply.
    pub reply_to: Option<i32>,
    /// The topic or the replied-to message resolved by the caller.
    pub conversation: Option<ConversationRef>,
    /// The `/sms` command arguments: `[<number> <text>]` or
    /// `[@<line-id> <number> <text>]`.
    pub args: Vec<String>,
    /// The message text (the SMS body for `/sms`).
    pub text: SmsText,
}

/// Leaves out `args`: private data never reaches a log.
impl fmt::Debug for MessageContext {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageContext")
            .field("user", &self.user)
            .field("chat", &self.chat)
            .field("topic_id", &self.topic_id)
            .field("reply_to", &self.reply_to)
            .field("conversation", &self.conversation)
            .field("text", &self.text)
            .finish_non_exhaustive()
    }
}

/// The resolved target of a message (plan §R6.5).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ResolvedTarget {
    /// The resolved line.
    pub line: LineId,
    /// The existing conversation, when the message targets one.
    pub conversation: Option<ConversationRef>,
    /// The destination number, when the message carries one.
    pub destination: MsisdnE164,
}

/// A reference to an existing conversation (plan §R6.1).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct ConversationRef {
    /// The conversation line.
    pub line: LineId,
    /// The remote address.
    pub remote: String,
    /// The owning user.
    pub owner: TgUserId,
}

/// Leaves out `remote`: private data never reaches a log.
impl fmt::Debug for ConversationRef {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversationRef")
            .field("line", &self.line)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

/// A denial of an outbound request (plan §R6.4, §R6.5).
///
/// Every variant carries a user-facing message (plan §R6.4: "Each failure
/// produces a specific plain-text reply").
#[derive(Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Denial {
    /// The user is not configured.
    #[error("You are not configured for this bridge")]
    UserNotConfigured,
    /// The chat is not a destination of that user.
    #[error("This chat is not bound to you")]
    ChatNotDestination,
    /// The line is not configured.
    #[error("Line {line} is not configured")]
    LineNotConfigured {
        /// The line id.
        line: String,
    },
    /// The line is not bound to the user.
    #[error("Line {line} is not bound to you")]
    LineNotBound {
        /// The line id.
        line: String,
    },
    /// The line has `send_enabled = false`.
    #[error("Line {line} is not sending")]
    LineSendDisabled {
        /// The line id.
        line: String,
    },
    /// The `allowlist_to` of the line is empty.
    #[error("Sending is disabled for you")]
    SendingDisabled,
    /// The destination does not match an allowed prefix.
    #[error("Destination {prefix} is not allowed for you")]
    PrefixNotAllowed {
        /// The masked destination.
        prefix: String,
    },
    /// The per-minute rate limit is reached.
    #[error("Rate limit: too many messages per minute")]
    RateLimitPerMinute,
    /// The per-day user cap is reached.
    #[error("Daily cap reached for you")]
    RateLimitPerDayUser,
    /// The per-day line cap is reached.
    #[error("Daily cap reached for this line")]
    RateLimitPerDayLine,
    /// The text is empty.
    #[error("Not sent: empty message")]
    EmptyText,
    /// The text needs more segments than `max_segments`.
    #[error("Not sent: too many segments (max {max})")]
    TooManySegments {
        /// The configured maximum.
        max: u32,
    },
    /// The text has characters this gateway cannot send (GSM 7-bit).
    #[error("Not sent: the text has characters that this gateway cannot send")]
    NotEncodable,
    /// `/sms @<line-id>` but the line is not bound to this chat.
    #[error("Line {line} is not available in this chat")]
    LineNotAvailableInChat {
        /// The line id.
        line: String,
    },
    /// The conversation belongs to another user.
    #[error("This conversation belongs to another user")]
    ConversationOwnerMismatch,
    /// The reply targets an alphanumeric sender.
    #[error("This sender cannot receive replies")]
    NotReplyable,
    /// The message is an edited message.
    #[error("Edits are not sent; send a new message")]
    EditedMessage,
    /// The message carries no text.
    #[error("Not sent: only text messages are supported")]
    NoText,
    /// The number is not a valid E.164 MSISDN.
    #[error("Not a valid number: {number:?}")]
    BadNumber {
        /// The offending number.
        number: String,
    },
    /// The `/sms` command has no number.
    #[error("Usage: /sms <number> <text>")]
    MissingNumber,
    /// The `/sms` command has no text.
    #[error("Usage: /sms <number> <text>")]
    MissingText,
    /// The line cannot be resolved (unknown line).
    #[error("Line {line} is unknown")]
    UnknownLine {
        /// The line id.
        line: String,
    },
}

/// Shows the variant only: a wrong number is still a private number.
impl fmt::Debug for Denial {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.variant_name())
    }
}

impl Denial {
    /// The variant name (the audit field value, plan §R11.6).
    #[must_use]
    #[inline]
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::UserNotConfigured => "UserNotConfigured",
            Self::ChatNotDestination => "ChatNotDestination",
            Self::LineNotConfigured { line: _ } => "LineNotConfigured",
            Self::LineNotBound { line: _ } => "LineNotBound",
            Self::LineSendDisabled { line: _ } => "LineSendDisabled",
            Self::SendingDisabled => "SendingDisabled",
            Self::PrefixNotAllowed { prefix: _ } => "PrefixNotAllowed",
            Self::RateLimitPerMinute => "RateLimitPerMinute",
            Self::RateLimitPerDayUser => "RateLimitPerDayUser",
            Self::RateLimitPerDayLine => "RateLimitPerDayLine",
            Self::EmptyText => "EmptyText",
            Self::TooManySegments { max: _ } => "TooManySegments",
            Self::NotEncodable => "NotEncodable",
            Self::LineNotAvailableInChat { line: _ } => "LineNotAvailableInChat",
            Self::ConversationOwnerMismatch => "ConversationOwnerMismatch",
            Self::NotReplyable => "NotReplyable",
            Self::EditedMessage => "EditedMessage",
            Self::NoText => "NoText",
            Self::BadNumber { number: _ } => "BadNumber",
            Self::MissingNumber => "MissingNumber",
            Self::MissingText => "MissingText",
            Self::UnknownLine { line: _ } => "UnknownLine",
        }
    }

    /// The user-facing message (plan §R6.4).
    #[must_use]
    #[inline]
    pub fn message(&self) -> String {
        self.to_string()
    }
}

/// Resolves the line and conversation of a message (plan §R6.5).
///
/// # Errors
///
/// A [`Denial`] when the line or conversation cannot be resolved.
#[inline]
pub fn resolve_target(
    config: &ValidConfig,
    context: &MessageContext,
) -> Result<ResolvedTarget, Denial> {
    let user_config = config.user(context.user).ok_or(Denial::UserNotConfigured)?;
    let destinations = config.destinations_for_chat(context.chat);
    let mine: Vec<&Destination> = destinations
        .iter()
        .copied()
        .filter(|destination| {
            let same_user = destination.user == context.user;
            let same_chat = destination.chat_id == context.chat;
            same_user && same_chat
        })
        .collect();
    let Some(destination) = mine.first() else {
        return Err(Denial::ChatNotDestination);
    };
    if let Some(conversation) = context.conversation.as_ref() {
        if conversation.owner != context.user {
            return Err(Denial::ConversationOwnerMismatch);
        }
        if !mine.iter().any(|dest| dest.line == conversation.line) {
            return Err(Denial::ChatNotDestination);
        }
        let destination_number =
            MsisdnE164::parse(&conversation.remote).map_err(|_parse_error| Denial::NotReplyable)?;
        let text = context.text.clone();
        if text.expose_for_delivery().trim().is_empty() {
            return Err(Denial::MissingText);
        }
        return Ok(ResolvedTarget {
            line: conversation.line.clone(),
            conversation: Some(conversation.clone()),
            destination: destination_number,
        });
    }
    let mut line = if mine.len() > 1 {
        mine.iter()
            .find(|dest| dest.default_for_chat)
            .map(|dest| dest.line.clone())
            .ok_or(Denial::ChatNotDestination)?
    } else {
        destination.line.clone()
    };
    let arg_index = if let Some(first) = context.args.first()
        && let Some(line_id) = first.strip_prefix('@')
    {
        let requested: LineId = line_id
            .parse()
            .map_err(|_parse_error| Denial::UnknownLine {
                line: line_id.to_owned(),
            })?;
        if !user_config.lines.contains(&requested) {
            return Err(Denial::LineNotAvailableInChat {
                line: line_id.to_owned(),
            });
        }
        if !mine.iter().any(|dest| dest.line == requested) {
            return Err(Denial::LineNotAvailableInChat {
                line: line_id.to_owned(),
            });
        }
        line = requested;
        1_usize
    } else {
        0_usize
    };
    let number = context.args.get(arg_index).ok_or(Denial::MissingNumber)?;
    let destination_number =
        MsisdnE164::parse(number).map_err(|_parse_error| Denial::BadNumber {
            number: number.clone(),
        })?;
    if destination_number.digits().len() < 7 {
        return Err(Denial::BadNumber {
            number: number.clone(),
        });
    }
    let text = context.text.clone();
    if text.expose_for_delivery().trim().is_empty() {
        return Err(Denial::MissingText);
    }
    Ok(ResolvedTarget {
        line,
        conversation: None,
        destination: destination_number,
    })
}
