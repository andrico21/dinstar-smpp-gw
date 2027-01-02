//! The typed Bot API object subset (plan todo 20).
//!
//! Unknown fields are ignored and every optional field is
//! `#[serde(default)]`, so a Bot API that grows fields never breaks the
//! client.

use core::fmt;

use serde::{Deserialize, Serialize};

/// One Telegram update (`getUpdates` element).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::struct_field_names,
    reason = "the Bot API wire names are `update_id` and the struct name"
)]
pub struct Update {
    /// The update identifier (the offset is `update_id + 1`).
    pub update_id: i64,
    /// The new message.
    pub message: Option<Message>,
    /// The edited message.
    pub edited_message: Option<Message>,
    /// The callback query (an inline-button press).
    pub callback_query: Option<CallbackQuery>,
    /// The chat-member change (join/leave/promote).
    pub chat_member: Option<ChatMemberUpdated>,
    /// The bot's own chat-member change.
    pub my_chat_member: Option<ChatMemberUpdated>,
}

/// A Telegram message.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::struct_field_names,
    reason = "the Bot API wire names start or end with the struct name `Message`"
)]
pub struct Message {
    /// The message identifier.
    pub message_id: i64,
    /// The chat the message belongs to.
    pub chat: Chat,
    /// The sender (may be absent for anonymous posts).
    pub from: Option<User>,
    /// The message text.
    pub text: Option<String>,
    /// The topic (forum message thread) the message belongs to.
    pub message_thread_id: Option<i32>,
    /// The entities (link, bot command, ...) of the text.
    pub entities: Vec<MessageEntity>,
    /// The message this one replies to.
    pub reply_to_message: Option<Box<Self>>,
    /// Whether the message is a forum-topic message.
    pub is_topic_message: Option<bool>,
}

/// Leaves out `text`: private data never reaches a log.
impl fmt::Debug for Message {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("message_id", &self.message_id)
            .field("chat", &self.chat)
            .field("from", &self.from)
            .field("message_thread_id", &self.message_thread_id)
            .field("entities", &self.entities)
            .field("reply_to_message", &self.reply_to_message)
            .field("is_topic_message", &self.is_topic_message)
            .finish_non_exhaustive()
    }
}

/// A Telegram chat.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Chat {
    /// The chat identifier.
    pub id: i64,
    /// The chat type (`private`, `group`, `supergroup`, `channel`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The chat title (supergroups and groups).
    pub title: Option<String>,
    /// The chat username.
    pub username: Option<String>,
    /// Whether the supergroup has forum topics enabled.
    pub is_forum: Option<bool>,
}

/// Leaves out `title` and `username`: private data never reaches a log.
impl fmt::Debug for Chat {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chat")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("is_forum", &self.is_forum)
            .finish_non_exhaustive()
    }
}

/// A Telegram user.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct User {
    /// The user identifier.
    pub id: i64,
    /// The user's first name.
    pub first_name: String,
    /// The user's username.
    pub username: Option<String>,
    /// Whether the user is a bot.
    pub is_bot: Option<bool>,
}

/// Leaves out `first_name` and `username`: private data never reaches a log.
impl fmt::Debug for User {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("is_bot", &self.is_bot)
            .finish_non_exhaustive()
    }
}

/// A message entity (a link, a bot command, ...).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct MessageEntity {
    /// The entity type (`bold`, `italic`, `bot_command`, ...).
    #[serde(rename = "type")]
    pub kind: String,
    /// The UTF-16 offset of the entity start.
    pub offset: u32,
    /// The UTF-16 length of the entity.
    pub length: u32,
}

/// A callback query (an inline-button press, §R6.7).
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct CallbackQuery {
    /// The callback-query identifier.
    pub id: String,
    /// The user who pressed the button.
    pub from: User,
    /// The message the button belongs to.
    pub message: Option<Message>,
    /// The `callback_data` of the pressed button.
    pub data: Option<String>,
}

/// Leaves out `data`: private data never reaches a log.
impl fmt::Debug for CallbackQuery {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackQuery")
            .field("id", &self.id)
            .field("from", &self.from)
            .field("message", &self.message)
            .finish_non_exhaustive()
    }
}

/// A chat-member change update (§R6.8).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ChatMemberUpdated {
    /// The chat the change happened in.
    pub chat: Chat,
    /// The user whose membership changed.
    pub from: User,
    /// The new member state.
    pub new_chat_member: ChatMember,
    /// The old member state.
    pub old_chat_member: ChatMember,
}

/// A chat member (the union of the Bot API member states).
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ChatMember {
    /// The member state (`creator`, `administrator`, `member`, `left`,
    /// `kicked`).
    pub status: String,
    /// The user.
    pub user: User,
    /// Whether the member is an administrator.
    pub is_anonymous: Option<bool>,
    /// The custom title of an administrator.
    pub custom_title: Option<String>,
    /// Whether the member can manage topics (forum supergroups).
    pub can_manage_topics: Option<bool>,
    /// Whether the member can restrict members.
    pub can_restrict_members: Option<bool>,
    /// Whether the member is still in the chat (only for status
    /// "restricted").
    pub is_member: Option<bool>,
}

/// Leaves out `custom_title`: private data never reaches a log.
impl fmt::Debug for ChatMember {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatMember")
            .field("status", &self.status)
            .field("user", &self.user)
            .field("is_anonymous", &self.is_anonymous)
            .field("can_manage_topics", &self.can_manage_topics)
            .field("can_restrict_members", &self.can_restrict_members)
            .field("is_member", &self.is_member)
            .finish_non_exhaustive()
    }
}

impl ChatMember {
    /// Whether the member is in the chat: `creator`, `administrator` and
    /// `member` always are, `restricted` only when `is_member` is
    /// `Some(true)`, every other state (`left`, `kicked`, ...) is not.
    #[must_use]
    #[inline]
    pub fn is_in_chat(&self) -> bool {
        match self.status.as_str() {
            "creator" | "administrator" | "member" => true,
            "restricted" => matches!(self.is_member, Some(true)),
            _ => false,
        }
    }
}

/// A forum topic (§R6.6).
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ForumTopic {
    /// The topic identifier.
    pub message_thread_id: i32,
    /// The topic name.
    pub name: String,
    /// The topic icon colour.
    pub icon_color: Option<u32>,
}

/// Leaves out `name`: private data never reaches a log.
impl fmt::Debug for ForumTopic {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForumTopic")
            .field("message_thread_id", &self.message_thread_id)
            .field("icon_color", &self.icon_color)
            .finish_non_exhaustive()
    }
}

/// A reaction type (emoji or custom-emoji id).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReactionType {
    /// An emoji reaction (e.g. `\u{1F44D}`).
    Emoji {
        /// The emoji.
        emoji: String,
    },
    /// A custom-emoji reaction.
    CustomEmoji {
        /// The custom-emoji identifier.
        #[serde(rename = "custom_emoji_id")]
        id: String,
    },
}

impl ReactionType {
    /// An emoji reaction.
    #[must_use]
    #[inline]
    pub const fn emoji(emoji: String) -> Self {
        Self::Emoji { emoji }
    }

    /// A custom-emoji reaction.
    #[must_use]
    #[inline]
    pub const fn custom_emoji(id: String) -> Self {
        Self::CustomEmoji { id }
    }
}

/// An inline keyboard (§R6.7 Retry button).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct InlineKeyboardMarkup {
    /// The rows of buttons.
    pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

impl InlineKeyboardMarkup {
    /// A keyboard with the given rows.
    #[must_use]
    #[inline]
    pub const fn new(inline_keyboard: Vec<Vec<InlineKeyboardButton>>) -> Self {
        Self { inline_keyboard }
    }
}

/// A request to reply: the app of the user opens the reply field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ForceReply {
    /// Always true: the Bot API needs the field.
    #[serde(rename = "force_reply")]
    pub enabled: bool,
    /// Only the user the message answers sees the reply field.
    pub selective: bool,
    /// The hint inside the empty field, at most 64 characters.
    pub input_field_placeholder: String,
}

impl ForceReply {
    /// Asks the user the message answers to reply.
    #[must_use]
    #[inline]
    pub const fn new(input_field_placeholder: String) -> Self {
        Self {
            enabled: true,
            selective: true,
            input_field_placeholder,
        }
    }
}

/// What a message shows below its text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(untagged)]
pub enum ReplyMarkup {
    /// Buttons.
    Keyboard(InlineKeyboardMarkup),
    /// The reply field.
    ForceReply(ForceReply),
}

/// One inline-button.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct InlineKeyboardButton {
    /// The button text.
    pub text: String,
    /// The `callback_data` (24 chars for the Retry button, §R6.7).
    pub callback_data: Option<String>,
    /// The URL (for link buttons).
    pub url: Option<String>,
}

/// Leaves out `text`, `callback_data` and `url`: private data never reaches a log.
impl fmt::Debug for InlineKeyboardButton {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InlineKeyboardButton")
            .finish_non_exhaustive()
    }
}

impl InlineKeyboardButton {
    /// A button with text and `callback_data`.
    #[must_use]
    #[inline]
    pub const fn new(text: String, callback_data: Option<String>) -> Self {
        Self {
            text,
            callback_data,
            url: None,
        }
    }

    /// A button with text and a URL.
    #[must_use]
    #[inline]
    pub const fn url(text: String, url: Option<String>) -> Self {
        Self {
            text,
            callback_data: None,
            url,
        }
    }
}

/// Reply parameters (a reply to a message).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ReplyParameters {
    /// The message to reply to.
    pub message_id: i64,
    /// The chat of that message (defaults to the target chat).
    pub chat_id: Option<i64>,
}

impl ReplyParameters {
    /// Reply parameters for `message_id` (the chat defaults to the target
    /// chat).
    #[must_use]
    #[inline]
    pub const fn new(message_id: i64) -> Self {
        Self {
            message_id,
            chat_id: None,
        }
    }
}

/// Link-preview options (every send disables them, §R6.6).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LinkPreviewOptions {
    /// Whether previews are disabled (always `true` here).
    pub is_disabled: Option<bool>,
}

/// The `parameters` object of a 429 error.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ResponseParameters {
    /// The seconds to wait before retrying.
    pub retry_after: Option<u64>,
    /// The chat id the message migrated to.
    pub migrate_to_chat_id: Option<i64>,
}

/// One Bot API response envelope.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ApiResponse<T> {
    /// Whether the call succeeded.
    pub ok: bool,
    /// The result (present when `ok`).
    pub result: Option<T>,
    /// The error code (present when `!ok`).
    #[serde(default)]
    pub error_code: Option<u16>,
    /// The error description (present when `!ok`).
    #[serde(default)]
    pub description: Option<String>,
    /// The error parameters (present on 429 and migrations).
    #[serde(default)]
    pub parameters: Option<ResponseParameters>,
}
