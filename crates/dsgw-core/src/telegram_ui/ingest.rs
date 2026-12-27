//! Update ingestion: one update, one write (plan todo 31, §R6.4).
//!
//! [`UpdateIngest`] turns every Telegram update that sends no SMS into one
//! `Command::IngestUpdate` with the right reply: the offset moves and the
//! reply is queued in the same transaction. The `/sms` command plans one
//! outbound row; the replies to a conversation follow in the next steps.

use alloc::sync::Arc;
use core::fmt::Debug;

use dsgw_sms::SmsText;
use dsgw_store::{
    Command, CommandResult, ConversationRecord, IngestAction, IngestOutcome, NewOutboundRequest,
    OutboundRecord, OutboundState, RateCheckOutcome, RateScope, SCHEMA_VERSION, StoreError,
    TgOutboxRecord,
};
use dsgw_telegram::{Message, Update};
use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    audit::{audit_send_attempt, audit_send_denied},
    authz::{CountersView, authorize_outbound},
    config::{LineId, TgUserId, ValidConfig},
    inbound::{StorePort, TimeSource, format_received},
    model::{TelegramUser, TransportState},
    resolve::{ConversationRef, Denial, MessageContext, ResolvedTarget, resolve_target},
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
    /// The audit event, logged after the commit.
    audit: Option<Audit>,
}

/// The audit event of one planned update (plan §R11.6).
#[derive(Clone, Debug)]
enum Audit {
    /// One send attempt was committed.
    Attempt {
        /// The requesting user.
        user: TgUserId,
        /// The resolved line.
        line: LineId,
        /// The destination number.
        destination: String,
        /// The outbound row id.
        id: Uuid,
    },
    /// One send was denied.
    Denied {
        /// The requesting user.
        user: TgUserId,
        /// The chat the message arrived in.
        chat: i64,
        /// The resolved line, when there is one.
        line: Option<LineId>,
        /// The destination number, when there is one.
        destination: Option<String>,
        /// The denial.
        denial: Denial,
    },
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
    /// The clock.
    time: TimeSource,
}

impl UpdateIngest {
    /// Builds the ingester.
    #[must_use]
    #[inline]
    pub fn new(
        store: Arc<dyn StorePort>,
        config: Arc<Shared<ValidConfig>>,
        status: Arc<dyn LineStatus>,
        time: TimeSource,
    ) -> Self {
        Self {
            store,
            config,
            status,
            time,
        }
    }

    /// Processes one update: plans it and writes it in one store command.
    ///
    /// # Errors
    ///
    /// Propagates the store errors; the offset does not move on a store
    /// error, so the update is retried. A conversation owner mismatch is
    /// planned and committed once more; a second mismatch is an error.
    #[inline]
    pub async fn process(&self, update: &Update) -> Result<IngestOutcome, StoreError> {
        let config = Arc::clone(&self.config.load());
        for _attempt in 0..2_usize {
            let planned = self.plan(update, &config).await?;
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
            if outcome == IngestOutcome::OwnerMismatch {
                continue;
            }
            log_audit(planned.audit.as_ref(), outcome);
            return Ok(outcome);
        }
        Err(StoreError::Writer("conversation owner mismatch".to_owned()))
    }

    /// Plans one update (plan §R6.4, in this order).
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the rate check.
    async fn plan(&self, update: &Update, config: &ValidConfig) -> Result<Planned, StoreError> {
        let Some(message) = update.message.as_ref().or(update.edited_message.as_ref()) else {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
            });
        };
        let Some(sender) = message.from.as_ref() else {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
            });
        };
        if sender.is_bot == Some(true) {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
            });
        }
        let Some(user) = config.users.iter().find(|user| user.id.get() == sender.id) else {
            tracing::warn!(
                user = sender.id,
                chat = message.chat.id,
                "telegram: message from an unknown user"
            );
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
            });
        };
        let origin = Origin {
            user: user.id,
            chat: message.chat.id,
            thread: topic_thread(message),
            msg_id: message.message_id,
        };
        if update.edited_message.is_some() {
            return Ok(answer(config, origin, &Denial::EditedMessage.message()));
        }
        let Some(message_text) = message.text.as_ref() else {
            return Ok(answer(config, origin, &Denial::NoText.message()));
        };
        let text = message_text.trim_start();
        if text.starts_with('/') {
            let command = command_word(text);
            let (_, rest) = take_word(text);
            match command {
                "start" | "help" => Ok(answer(config, origin, USAGE)),
                "whoami" => Ok(answer(config, origin, &whoami_text(user))),
                "lines" => Ok(answer(
                    config,
                    origin,
                    &lines_text(config, origin.chat, user, &*self.status),
                )),
                "sms" => {
                    let (args, sms_text) = parse_sms(rest);
                    let context = MessageContext {
                        user: origin.user,
                        chat: origin.chat,
                        topic_id: origin.thread,
                        reply_to: None,
                        conversation: None,
                        args,
                        text: SmsText::new(&sms_text),
                    };
                    self.plan_send(config, origin, context).await
                }
                _ => Ok(answer(config, origin, UNKNOWN_COMMAND)),
            }
        } else {
            self.plan_reply(config, origin, message, text).await
        }
    }

    /// Plans a plain text message (plan §R6.4): a topic message or a reply
    /// targets the conversation of its topic or replied-to message; when
    /// that conversation is found, the message is sent to its number.
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the lookups and the rate check.
    async fn plan_reply(
        &self,
        config: &ValidConfig,
        origin: Origin,
        message: &Message,
        text: &str,
    ) -> Result<Planned, StoreError> {
        let lookup = origin.thread.map_or_else(
            || {
                message
                    .reply_to_message
                    .as_ref()
                    .map(|replied| Command::LookupTgMessage {
                        chat: origin.chat,
                        msg_id: replied.message_id,
                    })
            },
            |topic_id| {
                Some(Command::LookupTgTopic {
                    chat: origin.chat,
                    topic_id,
                })
            },
        );
        let Some(command) = lookup else {
            return Ok(answer(config, origin, USE_SMS));
        };
        let Some(record) = self.conversation_of(command).await? else {
            return Ok(answer(config, origin, USE_SMS));
        };
        let Some(conversation) = conversation_ref(&record) else {
            tracing::error!("telegram: unreadable conversation row");
            return Ok(answer(config, origin, USE_SMS));
        };
        let context = MessageContext {
            user: origin.user,
            chat: origin.chat,
            topic_id: origin.thread,
            reply_to: None,
            conversation: Some(conversation),
            args: Vec::new(),
            text: SmsText::new(text),
        };
        self.plan_send(config, origin, context).await
    }

    /// Looks up one conversation by its store command.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    async fn conversation_of(
        &self,
        command: Command,
    ) -> Result<Option<ConversationRecord>, StoreError> {
        let CommandResult::Lookup(record) = self.store.send(command).await? else {
            return Err(StoreError::Writer(
                "unexpected answer to a lookup".to_owned(),
            ));
        };
        Ok(record)
    }

    /// Plans one `/sms` send (plan §R6.4, §R6.5): resolve, authorize, rate
    /// limit, then one `NewOutbound` row.
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the rate check.
    async fn plan_send(
        &self,
        config: &ValidConfig,
        origin: Origin,
        context: MessageContext,
    ) -> Result<Planned, StoreError> {
        let resolved = match resolve_target(config, &context) {
            Ok(resolved) => resolved,
            Err(denial) => return Ok(denied(origin, None, denial)),
        };
        let target = resolved;
        if context.conversation.is_none() {
            let command = Command::LookupConversation {
                line: target.line.as_str().to_owned(),
                remote: target.destination.as_str().to_owned(),
            };
            if let Some(record) = self.conversation_of(command).await?
                && record.owner != origin.user.get()
            {
                return Ok(denied(
                    origin,
                    Some(&target),
                    Denial::ConversationOwnerMismatch,
                ));
            }
        }
        let counters = CountersView {
            user_per_minute: 0,
            user_per_day: 0,
            line_per_day: 0,
        };
        if let Err(denial) =
            authorize_outbound(config, origin.user, origin.chat, &context, counters)
        {
            return Ok(denied(origin, Some(&target), denial));
        }
        let Some(user_config) = config.user(origin.user) else {
            return Ok(denied(origin, Some(&target), Denial::UserNotConfigured));
        };
        let Some(line_config) = config.line(&target.line) else {
            return Ok(denied(
                origin,
                Some(&target),
                Denial::LineNotConfigured {
                    line: target.line.to_string(),
                },
            ));
        };
        let now = self.time.now();
        let unix_minute = now.as_second().div_euclid(60);
        let day = now.as_second().div_euclid(86_400);
        let scopes = vec![
            RateScope {
                name: format!("user-minute:{}:{unix_minute}", origin.user),
                day,
            },
            RateScope {
                name: format!("user-day:{}", origin.user),
                day,
            },
            RateScope {
                name: format!("line-day:{}", target.line),
                day,
            },
        ];
        let limits = vec![
            user_config.per_minute,
            user_config.per_day,
            line_config.daily_send_cap,
        ];
        let command = Command::CheckAndIncrement { scopes, limits };
        let CommandResult::CheckAndIncrement(outcome) = self.store.send(command).await? else {
            return Err(StoreError::Writer(
                "unexpected answer to CheckAndIncrement".to_owned(),
            ));
        };
        let rate_denial = match outcome {
            RateCheckOutcome::Allowed => None,
            RateCheckOutcome::Denied(0) => Some(Denial::RateLimitPerMinute),
            RateCheckOutcome::Denied(1) => Some(Denial::RateLimitPerDayUser),
            RateCheckOutcome::Denied(_) => Some(Denial::RateLimitPerDayLine),
        };
        if let Some(denial) = rate_denial {
            return Ok(denied(origin, Some(&target), denial));
        }
        Ok(new_outbound_plan(origin, &target, &context, now))
    }
}

/// Builds the [`ConversationRef`] of one conversation row: the line and the
/// owner must parse, or the row is unreadable and the result is `None`.
#[must_use]
fn conversation_ref(record: &ConversationRecord) -> Option<ConversationRef> {
    let line = record.line.parse::<LineId>().ok()?;
    let owner = record.owner.to_string().parse::<TgUserId>().ok()?;
    Some(ConversationRef {
        line,
        remote: record.remote.clone(),
        owner,
    })
}

/// Builds the `NewOutbound` plan of one authorized `/sms` (plan §R6.4).
fn new_outbound_plan(
    origin: Origin,
    target: &ResolvedTarget,
    context: &MessageContext,
    now: Timestamp,
) -> Planned {
    let id = Uuid::now_v7();
    let record = OutboundRecord {
        schema: SCHEMA_VERSION,
        id,
        line: target.line.as_str().to_owned(),
        user: origin.user.get(),
        chat: origin.chat,
        tg_message: origin.msg_id,
        destination: target.destination.as_str().to_owned(),
        text: context.text.expose_for_delivery().to_owned(),
        state: OutboundState::Pending,
        created_at: now,
        pending_since: now,
        submitted_at: None,
        final_at: None,
        not_before: None,
        message_ids: Vec::new(),
        receipts: Vec::new(),
        concat_ref: None,
        accepted_ids: Vec::new(),
        next_segment: None,
        pause_started_at: None,
    };
    Planned {
        action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
            record,
            chat: origin.chat,
            tg_message: origin.msg_id,
        })),
        reply: None,
        audit: Some(Audit::Attempt {
            user: origin.user,
            line: target.line.clone(),
            destination: target.destination.as_str().to_owned(),
            id,
        }),
    }
}

/// Logs the audit event of one committed update (plan §R11.6).
#[inline]
fn log_audit(audit: Option<&Audit>, outcome: IngestOutcome) {
    match outcome {
        IngestOutcome::Inserted => {
            if let Some(Audit::Attempt {
                user,
                line,
                destination,
                id,
            }) = audit
            {
                audit_send_attempt(*user, line, destination, *id, false);
            }
        }
        IngestOutcome::Done => {
            let denied = audit.and_then(|event| match event {
                Audit::Denied {
                    user,
                    chat,
                    line,
                    destination,
                    denial,
                } => Some((user, chat, line, destination, denial)),
                Audit::Attempt {
                    user: _,
                    line: _,
                    destination: _,
                    id: _,
                } => None,
            });
            if let Some((user, chat, line, destination, denial)) = denied {
                audit_send_denied(*user, *chat, line.as_ref(), destination.as_deref(), denial);
            }
        }
        IngestOutcome::Duplicate
        | IngestOutcome::OwnerMismatch
        | IngestOutcome::Retried
        | IngestOutcome::RetryRefused => {}
    }
}

/// Builds the planned denial of `origin` (plan §R6.4): action `None`, the
/// denial message as reply, and a `Denied` audit. Line and destination come
/// only from `target`; without a target both are `None`.
fn denied(origin: Origin, target: Option<&ResolvedTarget>, denial: Denial) -> Planned {
    let (line, destination) = target.map_or((None, None), |resolved| {
        (
            Some(resolved.line.clone()),
            Some(resolved.destination.as_str().to_owned()),
        )
    });
    Planned {
        action: IngestAction::None,
        reply: Some(reply_record(origin, denial.message())),
        audit: Some(Audit::Denied {
            user: origin.user,
            chat: origin.chat,
            line,
            destination,
            denial,
        }),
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
        reply: Some(reply_record(origin, reply_text)),
        audit: None,
    }
}

/// Builds one Telegram outbox reply record for `origin`.
#[must_use]
fn reply_record(origin: Origin, text: String) -> TgOutboxRecord {
    TgOutboxRecord {
        schema: TG_OUTBOX_SCHEMA,
        id: Uuid::now_v7(),
        chat: origin.chat,
        thread: origin.thread,
        text,
        reply_to: Some(origin.msg_id),
        keyboard: None,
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

/// Takes exactly one word: the leading whitespace is cut, the word ends at
/// the first whitespace, and exactly one whitespace character behind the
/// word is consumed. Returns the word and the rest behind it.
#[must_use]
fn take_word(text: &str) -> (&str, &str) {
    let trimmed = text.trim_start();
    trimmed
        .split_once(char::is_whitespace)
        .unwrap_or((trimmed, ""))
}

/// Parses the arguments of `/sms` (plan §R6.5).
///
/// The first word; when it starts with `@` it is pushed to the args and
/// the next word is taken; that word is the number, pushed when it is not
/// empty; the text is the rest behind it, unchanged. No checks here.
#[must_use]
fn parse_sms(rest: &str) -> (Vec<String>, String) {
    let (word, behind) = take_word(rest);
    let mut args = Vec::new();
    let text = if word.starts_with('@') {
        args.push(word.to_owned());
        let (number, tail) = take_word(behind);
        if !number.is_empty() {
            args.push(number.to_owned());
        }
        tail
    } else {
        if !word.is_empty() {
            args.push(word.to_owned());
        }
        behind
    };
    (args, text.to_owned())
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
