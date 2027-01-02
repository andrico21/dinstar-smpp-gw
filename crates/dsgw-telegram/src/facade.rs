//! The public facade of the telegram crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    api::{
        AnswerCallbackQuery, BanChatMember, BotCommand, BotCommandScope, CreateForumTopic,
        DeleteWebhook, EditMessageReplyMarkup, GetChat, GetChatMember, GetChatMemberCount, GetMe,
        GetUpdates, SendMessage, SetMessageReaction, SetMyCommands, UnbanChatMember,
    },
    client::{BotClient, DEFAULT_PQ_COOLDOWN, TELEGRAM_ENDPOINT, try_connection},
    clock::{Clock, SystemClock},
    error::{ApiError, TelegramError},
    limiter::RateLimiter,
    pq::{CountingObserver, PqFallback},
    types::{
        ApiResponse, CallbackQuery, Chat, ChatMember, ChatMemberUpdated, ForceReply, ForumTopic,
        InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Message, MessageEntity,
        ReactionType, ReplyMarkup, ReplyParameters, ResponseParameters, Update, User,
    },
};
