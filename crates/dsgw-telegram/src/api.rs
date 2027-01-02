//! The typed Bot API method requests (plan todo 20: only these methods).

use core::fmt;

use serde::Serialize;

use crate::types::{
    ForceReply, InlineKeyboardMarkup, LinkPreviewOptions, ReactionType, ReplyMarkup,
    ReplyParameters,
};

/// The `getMe` request (no parameters).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetMe;

impl GetMe {
    /// The `getMe` request.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

/// The `deleteWebhook` request (§R6.9: long polling requires no webhook).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DeleteWebhook {
    /// Whether pending updates are dropped (always `false` here).
    pub drop_pending_updates: bool,
}

impl DeleteWebhook {
    /// The `deleteWebhook` request.
    #[must_use]
    #[inline]
    pub const fn new(drop_pending_updates: bool) -> Self {
        Self {
            drop_pending_updates,
        }
    }
}

/// The `getUpdates` request (long polling, §R6.9).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetUpdates {
    /// The offset: only updates with a higher `update_id` are returned.
    pub offset: Option<i64>,
    /// The long-poll timeout in seconds.
    pub timeout: Option<u32>,
    /// The allowed update types (defaults to the five the bridge reads).
    pub allowed_updates: Option<Vec<String>>,
    /// The limit of returned updates.
    pub limit: Option<u32>,
}

impl GetUpdates {
    /// The `getUpdates` request.
    #[must_use]
    #[inline]
    pub const fn new(
        offset: Option<i64>,
        timeout: Option<u32>,
        allowed_updates: Option<Vec<String>>,
        limit: Option<u32>,
    ) -> Self {
        Self {
            offset,
            timeout,
            allowed_updates,
            limit,
        }
    }
}

/// The `sendMessage` request.
///
/// Every send omits `parse_mode` (plain text only, D3, §R6.6) and
/// disables link previews.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SendMessage {
    /// The target chat.
    pub chat_id: i64,
    /// The message text.
    pub text: String,
    /// The message thread (forum topic) to post into.
    pub message_thread_id: Option<i32>,
    /// Reply parameters.
    pub reply_parameters: Option<ReplyParameters>,
    /// Link-preview options (always disabled).
    pub link_preview_options: Option<LinkPreviewOptions>,
    /// The inline keyboard (the Retry button, §R6.7) or the reply field.
    pub reply_markup: Option<ReplyMarkup>,
}

/// Leaves out `text`: private data never reaches a log.
impl fmt::Debug for SendMessage {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendMessage")
            .field("chat_id", &self.chat_id)
            .field("message_thread_id", &self.message_thread_id)
            .field("reply_parameters", &self.reply_parameters)
            .field("link_preview_options", &self.link_preview_options)
            .field("reply_markup", &self.reply_markup)
            .finish_non_exhaustive()
    }
}

impl SendMessage {
    /// A plain-text send to `chat_id` with link previews disabled.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64, text: String) -> Self {
        Self {
            chat_id,
            text,
            message_thread_id: None,
            reply_parameters: None,
            link_preview_options: Some(LinkPreviewOptions {
                is_disabled: Some(true),
            }),
            reply_markup: None,
        }
    }

    /// Sets the forum topic (message thread) to post into.
    #[must_use]
    #[inline]
    pub const fn in_thread(mut self, message_thread_id: Option<i32>) -> Self {
        self.message_thread_id = message_thread_id;
        self
    }

    /// Sets the message id to reply to (the chat defaults to the target
    /// chat).
    #[must_use]
    #[inline]
    pub fn reply_to(mut self, message_id: Option<i64>) -> Self {
        self.reply_parameters = message_id.map(ReplyParameters::new);
        self
    }

    /// Sets the inline keyboard.
    #[must_use]
    #[inline]
    pub fn with_keyboard(mut self, reply_markup: InlineKeyboardMarkup) -> Self {
        self.reply_markup = Some(ReplyMarkup::Keyboard(reply_markup));
        self
    }

    /// Asks the user to reply; `placeholder` is the hint in the empty field.
    #[must_use]
    #[inline]
    pub fn asking_for_reply(mut self, placeholder: &str) -> Self {
        self.reply_markup = Some(ReplyMarkup::ForceReply(ForceReply::new(
            placeholder.to_owned(),
        )));
        self
    }
}

/// The `setMessageReaction` request (§R6.7).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SetMessageReaction {
    /// The target chat.
    pub chat_id: i64,
    /// The message to react to.
    pub message_id: i64,
    /// The reactions (at most one emoji here).
    pub reaction: Vec<ReactionType>,
    /// Whether the reaction replaces the existing ones.
    pub is_big: Option<bool>,
}

impl SetMessageReaction {
    /// The `setMessageReaction` request.
    #[must_use]
    #[inline]
    pub const fn new(
        chat_id: i64,
        message_id: i64,
        reaction: Vec<ReactionType>,
        is_big: Option<bool>,
    ) -> Self {
        Self {
            chat_id,
            message_id,
            reaction,
            is_big,
        }
    }
}

/// The `answerCallbackQuery` request (§R6.7).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct AnswerCallbackQuery {
    /// The callback-query identifier.
    pub callback_query_id: String,
    /// The notification text shown to the user.
    pub text: Option<String>,
    /// Whether the notification is shown as an alert.
    pub show_alert: Option<bool>,
}

/// Leaves out `text`: private data never reaches a log.
impl fmt::Debug for AnswerCallbackQuery {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerCallbackQuery")
            .field("callback_query_id", &self.callback_query_id)
            .field("show_alert", &self.show_alert)
            .finish_non_exhaustive()
    }
}

impl AnswerCallbackQuery {
    /// The `answerCallbackQuery` request.
    #[must_use]
    #[inline]
    pub const fn new(
        callback_query_id: String,
        text: Option<String>,
        show_alert: Option<bool>,
    ) -> Self {
        Self {
            callback_query_id,
            text,
            show_alert,
        }
    }
}

/// The `editMessageReplyMarkup` request (removes the Retry button).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct EditMessageReplyMarkup {
    /// The target chat.
    pub chat_id: i64,
    /// The message to edit.
    pub message_id: i64,
    /// The new inline keyboard (empty = removed).
    pub reply_markup: Option<InlineKeyboardMarkup>,
}

impl EditMessageReplyMarkup {
    /// The `editMessageReplyMarkup` request.
    #[must_use]
    #[inline]
    pub const fn new(
        chat_id: i64,
        message_id: i64,
        reply_markup: Option<InlineKeyboardMarkup>,
    ) -> Self {
        Self {
            chat_id,
            message_id,
            reply_markup,
        }
    }
}

/// The `createForumTopic` request (§R6.6).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CreateForumTopic {
    /// The supergroup chat.
    pub chat_id: i64,
    /// The topic name (at most 128 chars, §R6.6).
    pub name: String,
    /// The topic icon colour.
    pub icon_color: Option<u32>,
}

/// Leaves out `name`: private data never reaches a log.
impl fmt::Debug for CreateForumTopic {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateForumTopic")
            .field("chat_id", &self.chat_id)
            .field("icon_color", &self.icon_color)
            .finish_non_exhaustive()
    }
}

impl CreateForumTopic {
    /// The `createForumTopic` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64, name: String, icon_color: Option<u32>) -> Self {
        Self {
            chat_id,
            name,
            icon_color,
        }
    }
}

/// The `getChat` request (§R6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetChat {
    /// The chat to fetch.
    pub chat_id: i64,
}

impl GetChat {
    /// The `getChat` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64) -> Self {
        Self { chat_id }
    }
}

/// The `getChatMember` request (§R6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetChatMember {
    /// The chat.
    pub chat_id: i64,
    /// The user to inspect.
    pub user_id: i64,
}

impl GetChatMember {
    /// The `getChatMember` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64, user_id: i64) -> Self {
        Self { chat_id, user_id }
    }
}

/// The `getChatMemberCount` request (§R6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetChatMemberCount {
    /// The chat.
    pub chat_id: i64,
}

impl GetChatMemberCount {
    /// The `getChatMemberCount` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64) -> Self {
        Self { chat_id }
    }
}

/// The `banChatMember` request (§R6.8 kick).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BanChatMember {
    /// The chat.
    pub chat_id: i64,
    /// The user to ban.
    pub user_id: i64,
}

impl BanChatMember {
    /// The `banChatMember` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64, user_id: i64) -> Self {
        Self { chat_id, user_id }
    }
}

/// The `unbanChatMember` request (§R6.8 unban after kick).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct UnbanChatMember {
    /// The chat.
    pub chat_id: i64,
    /// The user to unban.
    pub user_id: i64,
    /// Whether only banned members are unbanned (always `true` here).
    pub only_if_banned: bool,
}

impl UnbanChatMember {
    /// The `unbanChatMember` request.
    #[must_use]
    #[inline]
    pub const fn new(chat_id: i64, user_id: i64, only_if_banned: bool) -> Self {
        Self {
            chat_id,
            user_id,
            only_if_banned,
        }
    }
}

/// The `setMyCommands` request (§R6.6 command registration).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SetMyCommands {
    /// The commands to register.
    pub commands: Vec<BotCommand>,
    /// The scope of the command list.
    pub scope: Option<BotCommandScope>,
}

impl SetMyCommands {
    /// The `setMyCommands` request.
    #[must_use]
    #[inline]
    pub const fn new(commands: Vec<BotCommand>, scope: Option<BotCommandScope>) -> Self {
        Self { commands, scope }
    }
}

/// One registered bot command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BotCommand {
    /// The command name (`/start`, `/sms`, ...).
    pub command: String,
    /// The human-readable description.
    pub description: String,
}

impl BotCommand {
    /// One registered bot command.
    #[must_use]
    #[inline]
    pub const fn new(command: String, description: String) -> Self {
        Self {
            command,
            description,
        }
    }
}

/// The scope of a command list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BotCommandScope {
    /// The scope type (`default`, `all_private_chats`, ...).
    #[serde(rename = "type")]
    pub kind: String,
}

impl BotCommandScope {
    /// The scope of a command list.
    #[must_use]
    #[inline]
    pub const fn new(kind: String) -> Self {
        Self { kind }
    }
}
