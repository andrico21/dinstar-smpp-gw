//! Typed Telegram Bot API subset client with rate limiting, retry-after
//! handling and PQ fallback.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).
//!
//! Todo 20 lands the typed Bot API client (plan todo 20, §R6.6-§R6.9,
//! §R9.6, §R12):
//!
//! - the typed subset of the Bot API objects ([`Update`], [`Message`],
//!   [`Chat`], [`User`], [`CallbackQuery`], [`ChatMemberUpdated`],
//!   [`ForumTopic`], [`ReactionType`], the inline-keyboard and reply
//!   types, [`ApiResponse`] and [`ResponseParameters`]);
//! - the fourteen allowed methods (getMe, deleteWebhook, getUpdates,
//!   sendMessage, setMessageReaction, answerCallbackQuery,
//!   editMessageReplyMarkup, createForumTopic, getChat, getChatMember,
//!   getChatMemberCount, banChatMember, unbanChatMember, setMyCommands)
//!   on [`BotClient`];
//! - the error model [`TelegramError`] with the typed [`ApiError`]
//!   (including [`ApiError::ThreadNotFound`]) and [`TelegramError::Conflict409`];
//! - the token-bucket rate limiter ([`RateLimiter`]: 1/s private chats,
//!   20/min group chats, 30/s global) on the injected [`Clock`];
//! - the bounded 429 retry (wait `retry_after` via the clock, then retry
//!   once per call);
//! - the PQ fallback of §R9.6 (three consecutive handshake resets with no
//!   recorded key-exchange completion downgrade the Telegram client to
//!   `pq_mode = off` for `pq_fallback_cooldown`).
//!
//! # Must NOTs (plan todo 20)
//!
//! - No URL is ever logged: every logged [`reqwest::Error`] goes through
//!   [`reqwest::Error::without_url`].
//! - No webhooks: only long polling ([`BotClient::get_updates`]).
//! - No teloxide/frankenstein.
//! - Every send omits `parse_mode` (plain text only, D3).

#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "untrusted 0.7.1 (aws-lc-rs) and windows-sys 0.52.0 (ring) are forced by the §R2 crypto set (OR-28)"
)]
extern crate alloc;

mod api;
mod client;
mod clock;
mod error;
mod facade;
mod limiter;
mod pq;
mod types;

#[cfg(test)]
mod tests;

pub use facade::{
    AnswerCallbackQuery, ApiError, ApiResponse, BanChatMember, BotClient, BotCommand,
    BotCommandScope, CallbackQuery, Chat, ChatMember, ChatMemberUpdated, Clock, CountingObserver,
    CreateForumTopic, DEFAULT_PQ_COOLDOWN, DeleteWebhook, EditMessageReplyMarkup, ForceReply,
    ForumTopic, GetChat, GetChatMember, GetChatMemberCount, GetMe, GetUpdates,
    InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Message, MessageEntity,
    PqFallback, RateLimiter, ReactionType, ReplyMarkup, ReplyParameters, ResponseParameters,
    SendMessage, SetMessageReaction, SetMyCommands, SystemClock, TELEGRAM_ENDPOINT, TelegramError,
    UnbanChatMember, Update, User, try_connection,
};
