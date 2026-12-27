//! Update ingestion: one update, one write (plan todo 31, §R6.4).
//!
//! [`UpdateIngest`] turns every Telegram update that sends no SMS into one
//! `Command::IngestUpdate` with the right reply: the offset moves and the
//! reply is queued in the same transaction. The `/sms` commands and the
//! replies to a conversation follow in the next steps; until then `/sms`
//! gets the answer of an unknown command.

use alloc::sync::Arc;
use core::fmt::Debug;

use dsgw_store::{Command, CommandResult, IngestAction, IngestOutcome, StoreError, TgOutboxRecord};
use dsgw_telegram::{Message, Update};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    config::{LineId, TgUserId, ValidConfig},
    inbound::{StorePort, format_received},
    model::{TelegramUser, TransportState},
    resolve::Denial,
    transport::Shared,
};

/// The outbox row schema version.
const TG_OUTBOX_SCHEMA: u16 = 1;

/// The `/help` and `/start` usage text (plan §R6.6).
const USAGE: &str = "/sms <number> <text> - send an SMS\n\
/sms @<line-id> <number> <text> - send on another line\n\
/lines - lines of this chat\n\
/whoami - your settings\n\
/help - this text";

/// The answer of a plain text message (plan §R6.6).
const USE_SMS: &str = "Use /sms <number> <text>, or reply to a message";

/// The answer of an unknown command (plan §R6.6).
const UNKNOWN_COMMAND: &str = "Unknown command. Send /help";

/// The session state of one line, reported by the transport layer.
pub trait LineStatus: Send + Sync + Debug {
    /// The state of `line` and, when known, its last bound time.
    fn line_status(&self, line: &LineId) -> (TransportState, Option<Timestamp>);
}

/// Where a message came from (plan §R6.4).
#[derive(Clone, Copy, Debug)]
struct Origin {
    /// The sender.
    user: TgUserId,
    /// The chat the message arrived in.
    chat: i64,
    /// The forum topic, only for a topic message.
    thread: Option<i32>,
    /// The message id (the reply target).
    msg_id: i64,
}

/// What one update does (plan §R6.4).
#[derive(Clone, Debug)]
struct Planned {
    /// The store action.
    action: IngestAction,
    /// The Telegram reply, when the update gets one.
    reply: Option<TgOutboxRecord>,
}

/// Ingests Telegram updates (plan todo 31, §R6.4).
#[derive(Debug)]
pub struct UpdateIngest {
    /// The store port.
    store: Arc<dyn StorePort>,
    /// The shared configuration.
    config: Arc<Shared<ValidConfig>>,
    /// The line session states.
    status: Arc<dyn LineStatus>,
}

impl UpdateIngest {
    /// Builds the ingester.
    #[must_use]
    #[inline]
    pub fn new(
        store: Arc<dyn StorePort>,
        config: Arc<Shared<ValidConfig>>,
        status: Arc<dyn LineStatus>,
    ) -> Self {
        Self {
            store,
            config,
            status,
        }
    }

    /// Processes one update: plans it and writes it in one store command.
    ///
    /// # Errors
    ///
    /// Propagates the store errors; the offset does not move on a store
    /// error, so the update is retried.
    #[inline]
    pub async fn process(&self, update: &Update) -> Result<IngestOutcome, StoreError> {
        let config = Arc::clone(&self.config.load());
        let planned = self.plan(update, &config);
        let tg_replies = planned.reply.into_iter().collect::<Vec<_>>();
        let command = Command::IngestUpdate {
            offset: update.update_id.saturating_add(1),
            action: planned.action,
            tg_replies,
        };
        let CommandResult::IngestUpdate(outcome) = self.store.send(command).await? else {
            return Err(StoreError::Writer(
                "unexpected answer to IngestUpdate".to_owned(),
            ));
        };
        Ok(outcome)
    }

    /// Plans one update (plan §R6.4, in this order).
    fn plan(&self, update: &Update, config: &ValidConfig) -> Planned {
        let Some(message) = update.message.as_ref().or(update.edited_message.as_ref()) else {
            return Planned {
                action: IngestAction::None,
                reply: None,
            };
        };
        let Some(sender) = message.from.as_ref() else {
            return Planned {
                action: IngestAction::None,
                reply: None,
            };
        };
        if sender.is_bot == Some(true) {
            return Planned {
                action: IngestAction::None,
                reply: None,
            };
        }
        let Some(user) = config.users.iter().find(|user| user.id.get() == sender.id) else {
            tracing::warn!(
                user = sender.id,
                chat = message.chat.id,
                "telegram: message from an unknown user"
            );
            return Planned {
                action: IngestAction::None,
                reply: None,
            };
        };
        let origin = Origin {
            user: user.id,
            chat: message.chat.id,
            thread: topic_thread(message),
            msg_id: message.message_id,
        };
        if update.edited_message.is_some() {
            return answer(config, origin, &Denial::EditedMessage.message());
        }
        let Some(message_text) = message.text.as_ref() else {
            return answer(config, origin, &Denial::NoText.message());
        };
        let text = message_text.trim_start();
        if text.starts_with('/') {
            let command = command_word(text);
            match command {
                "start" | "help" => answer(config, origin, USAGE),
                "whoami" => answer(config, origin, &whoami_text(user)),
                "lines" => answer(
                    config,
                    origin,
                    &lines_text(config, origin.chat, user, &*self.status),
                ),
                _ => answer(config, origin, UNKNOWN_COMMAND),
            }
        } else {
            answer(config, origin, USE_SMS)
        }
    }
}

/// Builds the planned reply of `text` (plan §R6.4): when the chat is not a
/// destination of this user, the reply is [`Denial::ChatNotDestination`]
/// instead.
#[must_use]
fn answer(config: &ValidConfig, origin: Origin, text: &str) -> Planned {
    let mine = config
        .destinations_for_chat(origin.chat)
        .iter()
        .any(|destination| destination.user == origin.user);
    let reply_text = if mine {
        text.to_owned()
    } else {
        Denial::ChatNotDestination.message()
    };
    Planned {
        action: IngestAction::None,
        reply: Some(TgOutboxRecord {
            schema: TG_OUTBOX_SCHEMA,
            id: Uuid::now_v7(),
            chat: origin.chat,
            thread: origin.thread,
            text: reply_text,
            reply_to: Some(origin.msg_id),
            keyboard: None,
        }),
    }
}

/// The topic of a message: `message_thread_id` only for a topic message
/// (a thread id in a group without topics makes `sendMessage` fail).
#[must_use]
fn topic_thread(message: &Message) -> Option<i32> {
    if message.is_topic_message == Some(true) {
        message.message_thread_id
    } else {
        None
    }
}

/// The command word of a command text: ends at the first whitespace, the
/// leading `/` and the `@<bot>` suffix are cut (plan §R6.6).
#[must_use]
fn command_word(text: &str) -> &str {
    let word = text.split_whitespace().next().unwrap_or_default();
    let bare = word.strip_prefix('/').unwrap_or(word);
    bare.split('@').next().unwrap_or_default()
}

/// The `/whoami` text (plan §R6.6).
#[must_use]
fn whoami_text(user: &TelegramUser) -> String {
    let lines = user
        .lines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let prefixes = if user.allowed_destination_prefixes.is_empty() {
        "none".to_owned()
    } else {
        user.allowed_destination_prefixes.join(", ")
    };
    format!(
        "User id: {}\nLines: {lines}\nMay select a line: {}\nAllowed prefixes: {prefixes}",
        user.id,
        if user.may_select_line { "yes" } else { "no" },
    )
}

/// The `/lines` text: one row per destination of the user in this chat
/// (plan §R6.6).
#[must_use]
fn lines_text(
    config: &ValidConfig,
    chat: i64,
    user: &TelegramUser,
    status: &dyn LineStatus,
) -> String {
    let mut rows = Vec::new();
    for destination in config.destinations_for_chat(chat) {
        if destination.user != user.id {
            continue;
        }
        let line_id = destination.line.as_str();
        let label = config
            .line(&destination.line)
            .map_or_else(String::new, |line_config| line_config.label.clone());
        let (state, last_bound) = status.line_status(&destination.line);
        let word = state_word(state);
        let mut row = format!("{line_id} ({label}): {word}");
        if let Some(bound_at) = last_bound {
            row.push_str(", last bound ");
            row.push_str(&format_received(bound_at, &config.display_time_zone));
        }
        rows.push(row);
    }
    rows.join("\n")
}

/// The state word of a line (plan §R6.6).
#[must_use]
#[inline]
const fn state_word(state: TransportState) -> &'static str {
    match state {
        TransportState::Bound { tlvs_allowed: _ } => "bound",
        TransportState::Connecting | TransportState::Binding => "connecting",
        TransportState::Disconnected | TransportState::Unbinding => "down",
    }
}
