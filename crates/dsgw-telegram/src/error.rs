//! The typed error model (plan todo 20).

use std::io;

/// Why a Bot API call failed.
///
/// Typed rather than a formatted `String`: callers match on
/// [`ApiError::ThreadNotFound`] (the forum-topic recreation path, §R6.6)
/// and on [`TelegramError::Conflict409`] (another `getUpdates` consumer, §R6.9).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TelegramError {
    /// The Bot API answered `ok: false` (or a non-2xx status with a
    /// parseable body).
    #[error("telegram api error {code}: {description}")]
    Api {
        /// The Bot API error code.
        code: u16,
        /// The Bot API error description.
        description: String,
        /// The `retry_after` seconds of a 429, when present.
        retry_after: Option<u64>,
        /// The `migrate_to_chat_id` of a chat that became a supergroup.
        migrate_to_chat_id: Option<i64>,
        /// The typed classification of the error.
        kind: ApiError,
    },

    /// HTTP 409: another consumer is reading `getUpdates` (§R6.9).
    ///
    /// Never retried internally; the caller backs off 60s.
    #[error("telegram conflict: another getUpdates consumer is active")]
    Conflict409,

    /// A network, TLS or connect failure.
    ///
    /// The source [`reqwest::Error`] is logged through
    /// [`reqwest::Error::without_url`] so no URL (and with it no bot
    /// token) ever reaches a log line.
    #[error("telegram network: {kind}")]
    Network {
        /// The [`io::ErrorKind`] of the failure.
        kind: io::ErrorKind,
        /// The underlying reqwest failure (URL stripped).
        #[source]
        source: reqwest::Error,
    },

    /// A response body that did not decode into the expected type.
    #[error("telegram decode: {0}")]
    Decode(#[from] serde_json::Error),

    /// The request (send + body read) exceeded its time limit.
    ///
    /// Never retried inside the client; the caller decides.
    #[error("telegram request timed out")]
    Timeout,
}

/// The typed classification of a Bot API error (plan todo 20 QA).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ApiError {
    /// HTTP 400 "message thread not found": the forum topic was deleted
    /// (§R6.6 recreates and remaps it).
    ThreadNotFound,
    /// HTTP 400 "chat not found".
    ChatNotFound,
    /// HTTP 400 "bot was blocked by the user" (§R6.8 pauses the
    /// destination).
    BotBlocked,
    /// HTTP 403 (forbidden).
    Forbidden,
    /// HTTP 429 (rate limited; `retry_after` is on the [`TelegramError`]).
    RateLimited,
    /// HTTP 400 with any other description.
    BadRequest,
    /// Any other error code.
    Other,
}

impl ApiError {
    /// Classifies a Bot API `error_code` + `description` pair.
    #[must_use]
    #[inline]
    pub fn classify(code: u16, description: &str) -> Self {
        if description.contains("message thread not found") {
            Self::ThreadNotFound
        } else if description.contains("chat not found") {
            Self::ChatNotFound
        } else if description.contains("bot was blocked by the user") {
            Self::BotBlocked
        } else if code == 403_u16 {
            Self::Forbidden
        } else if code == 429_u16 {
            Self::RateLimited
        } else if code == 400_u16 {
            Self::BadRequest
        } else {
            Self::Other
        }
    }
}
