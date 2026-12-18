//! The typed Bot API method requests (plan todo 20: only these methods).

use serde::Serialize;

use crate::types::{InlineKeyboardMarkup, LinkPreviewOptions, ReactionType, ReplyParameters};

/// The `getMe` request (no parameters).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetMe;

/// The `deleteWebhook` request (§R6.9: long polling requires no webhook).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DeleteWebhook {
    /// Whether pending updates are dropped (always `false` here).
    pub drop_pending_updates: bool,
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

/// The `sendMessage` request.
///
/// Every send omits `parse_mode` (plain text only, D3, §R6.6) and
/// disables link previews.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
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
    /// The inline keyboard (the Retry button, §R6.7).
    pub reply_markup: Option<InlineKeyboardMarkup>,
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

/// The `answerCallbackQuery` request (§R6.7).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct AnswerCallbackQuery {
    /// The callback-query identifier.
    pub callback_query_id: String,
    /// The notification text shown to the user.
    pub text: Option<String>,
    /// Whether the notification is shown as an alert.
    pub show_alert: Option<bool>,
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

/// The `createForumTopic` request (§R6.6).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CreateForumTopic {
    /// The supergroup chat.
    pub chat_id: i64,
    /// The topic name (at most 128 chars, §R6.6).
    pub name: String,
    /// The topic icon colour.
    pub icon_color: Option<u32>,
}

/// The `getChat` request (§R6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetChat {
    /// The chat to fetch.
    pub chat_id: i64,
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

/// The `getChatMemberCount` request (§R6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GetChatMemberCount {
    /// The chat.
    pub chat_id: i64,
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

/// The `setMyCommands` request (§R6.6 command registration).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SetMyCommands {
    /// The commands to register.
    pub commands: Vec<BotCommand>,
    /// The scope of the command list.
    pub scope: Option<BotCommandScope>,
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

/// The scope of a command list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BotCommandScope {
    /// The scope type (`default`, `all_private_chats`, ...).
    #[serde(rename = "type")]
    pub kind: String,
}
