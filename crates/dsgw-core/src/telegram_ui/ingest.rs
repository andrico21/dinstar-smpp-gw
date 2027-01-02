//! Update ingestion: one update, one write (plan todo 31, §R6.4).
//!
//! [`UpdateIngest`] turns every Telegram update that sends no SMS into one
//! `Command::IngestUpdate` with the right reply: the offset moves and the
//! reply is queued in the same transaction. The `/sms` command plans one
//! outbound row; the replies to a conversation follow in the next steps.

use alloc::sync::Arc;
use core::{
    fmt::{self, Debug},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dsgw_sms::SmsText;
use dsgw_store::{
    Command, CommandResult, ConversationRecord, IngestAction, IngestOutcome, NewOutboundRequest,
    OutboundRecord, OutboundState, RateCheckOutcome, RateScope, RetryCasRequest, SCHEMA_VERSION,
    StoreError, TgOutboxRecord,
};
use dsgw_telegram::{
    AnswerCallbackQuery, BotClient, BotCommand, CallbackQuery, ChatMemberUpdated,
    EditMessageReplyMarkup, InlineKeyboardMarkup, Message, SetMyCommands, TelegramError, Update,
};
use jiff::Timestamp;
use tokio::{
    sync::{mpsc, watch},
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::TelegramMessenger;
use crate::{
    audit::{audit_send_attempt, audit_send_denied},
    authz::{CountersView, authorize_outbound, authorize_target},
    config::{LineId, TgUserId, ValidConfig},
    inbound::{StorePort, TimeSource, format_received},
    model::{MsisdnE164, TelegramUser, TransportState},
    resolve::{ConversationRef, Denial, MessageContext, ResolvedTarget, resolve_target},
    transport::Shared,
};

/// The outbox row schema version.
const TG_OUTBOX_SCHEMA: u16 = 1;

/// The per-batch context of [`UpdateIngest::process_batch`]: the bot
/// client and the messenger of the polling loop.
struct BatchContext<'ctx> {
    /// The Bot API client.
    bot: &'ctx BotClient,
    /// The Telegram messenger.
    messenger: &'ctx TelegramMessenger,
}

/// The `/help` and `/start` usage text (plan §R6.6).
const USAGE: &str = "/sms <number> <text> - send an SMS\n\
/sms @<line-id> <number> <text> - send from this line\n\
/lines - lines of this chat\n\
/whoami - your settings\n\
/help - this text";

/// The question after a bare `/sms`. A reply to exactly this text is read
/// like the arguments of `/sms`.
pub(super) const ASK_SMS: &str = "Reply to this message with the number and the text. \
Write the number without spaces, for example:\n+79991234567 Hello";

/// The answer of a plain text message (plan §R6.6).
const USE_SMS: &str = "Use /sms <number> <text>, or reply to a message";

/// The answer of an unknown command (plan §R6.6).
const UNKNOWN_COMMAND: &str = "Unknown command. Send /help";

/// The answer of a Retry whose row is gone (plan §R6.7).
const RETRY_UNAVAILABLE: &str = "This message is not available any more";

/// The answer of a Retry by another user (plan §R6.7).
const RETRY_NOT_ALLOWED: &str = "Not allowed";

/// The answer of a Retry of a row that is not Unknown (plan §R6.7).
const RETRY_ALREADY_RETRIED: &str = "Already retried";

/// The answer of a Retry that was denied (plan §R6.7).
const RETRY_NOT_SENT: &str = "Not sent";

/// The answer of a Retry that was committed (plan §R6.7).
const RETRY_RETRYING: &str = "Retrying";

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
    /// The callback answer, when the update gets one.
    callback: Option<PlannedAnswer>,
}

/// The planned callback answer of one update (plan §R6.7).
#[derive(Clone)]
struct PlannedAnswer {
    /// The callback-query id.
    id: String,
    /// The answer text.
    text: String,
    /// The chat and message id of the message with the button, when the
    /// button is removed.
    remove_button: Option<(i64, i64)>,
}

/// Leaves out `text`: private data never reaches a log.
impl Debug for PlannedAnswer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlannedAnswer")
            .field("id", &self.id)
            .field("remove_button", &self.remove_button)
            .finish_non_exhaustive()
    }
}

/// The audit event of one planned update (plan §R11.6).
#[derive(Clone)]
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
        /// Whether the attempt is a Retry (plan §R6.7).
        retry: bool,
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

/// Shows no content: some variants hold a number.
impl Debug for Audit {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Audit").finish_non_exhaustive()
    }
}

/// The result of one processed update (plan §R6.4, §R6.7).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Processed {
    /// The ingest outcome.
    pub outcome: IngestOutcome,
    /// The callback answer, when the update gets one.
    pub callback: Option<CallbackAnswer>,
}

/// The callback answer of one update (plan §R6.7).
#[derive(Clone)]
#[non_exhaustive]
pub struct CallbackAnswer {
    /// The callback-query id.
    pub id: String,
    /// The answer text.
    pub text: String,
    /// The chat and message id of the message with the button, when the
    /// button is removed.
    pub remove_button: Option<(i64, i64)>,
}

/// Leaves out `text`: private data never reaches a log.
impl Debug for CallbackAnswer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackAnswer")
            .field("id", &self.id)
            .field("remove_button", &self.remove_button)
            .finish_non_exhaustive()
    }
}

/// The wait durations of the polling loop (plan todo 31).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Waits {
    /// The wait after a store error (offset read and batch ingest).
    pub store: Duration,
    /// The wait after a `409` conflict.
    pub conflict: Duration,
    /// The initial error wait; it doubles up to [`Waits::error_max`].
    pub error_first: Duration,
    /// The maximum error wait.
    pub error_max: Duration,
    /// The `getUpdates` long-poll timeout.
    pub poll: Duration,
}

/// The channels the ingest hands its membership updates over.
///
/// `chat_members` carries every `chat_member` and `my_chat_member` update
/// after its commit; `polled` counts every successful `getUpdates` answer
/// (the daemon uses it for `/readyz`).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct IngestLinks {
    /// The membership updates of the guard.
    pub chat_members: mpsc::UnboundedSender<ChatMemberUpdated>,
    /// The count of successful `getUpdates` answers.
    pub polled: watch::Sender<u64>,
}

impl IngestLinks {
    /// Builds the links.
    #[must_use]
    #[inline]
    pub const fn new(
        chat_members: mpsc::UnboundedSender<ChatMemberUpdated>,
        polled: watch::Sender<u64>,
    ) -> Self {
        Self {
            chat_members,
            polled,
        }
    }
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
    // NOT cancel-safe: the SMS may count for the limits without being sent;
    // Telegram offers the update again.
    #[inline]
    pub async fn process(&self, update: &Update) -> Result<Processed, StoreError> {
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
            let callback = planned.callback.map(|answer| {
                let text = if outcome == IngestOutcome::RetryRefused {
                    RETRY_ALREADY_RETRIED.to_owned()
                } else {
                    answer.text
                };
                CallbackAnswer {
                    id: answer.id,
                    text,
                    remove_button: answer.remove_button,
                }
            });
            return Ok(Processed { outcome, callback });
        }
        Err(StoreError::Writer("conversation owner mismatch".to_owned()))
    }

    /// Plans one update (plan §R6.4, in this order).
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the rate check.
    // NOT cancel-safe: the SMS may count for the limits without being sent.
    async fn plan(&self, update: &Update, config: &ValidConfig) -> Result<Planned, StoreError> {
        if let Some(query) = update.callback_query.as_ref() {
            return self.plan_callback(config, query).await;
        }
        let Some(message) = update.message.as_ref().or(update.edited_message.as_ref()) else {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
                callback: None,
            });
        };
        let Some(sender) = message.from.as_ref() else {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
                callback: None,
            });
        };
        if sender.is_bot == Some(true) {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
                callback: None,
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
                callback: None,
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
                "whoami" => Ok(answer(config, origin, &whoami_text(config, user))),
                "lines" => Ok(answer(
                    config,
                    origin,
                    &lines_text(config, origin.chat, user, &*self.status),
                )),
                // Not in a topic: a message there goes to the contact of the
                // topic when the user closes the reply field.
                "sms" if rest.trim().is_empty() && origin.thread.is_none() => {
                    Ok(answer(config, origin, ASK_SMS))
                }
                "sms" => self.plan_sms(config, origin, rest).await,
                _ => Ok(answer(config, origin, UNKNOWN_COMMAND)),
            }
        } else {
            self.plan_reply(config, origin, message, text).await
        }
    }

    /// Plans one Retry callback (plan §R6.7): only the owner of the row in
    /// the chat of the SMS may retry, and the retry is authorized again
    /// with the current config.
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the row lookup and the rate check.
    // NOT cancel-safe: the retry may count for the limits without being sent.
    async fn plan_callback(
        &self,
        config: &ValidConfig,
        query: &CallbackQuery,
    ) -> Result<Planned, StoreError> {
        if query.from.is_bot == Some(true) {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
                callback: None,
            });
        }
        let Some(user) = config
            .users
            .iter()
            .find(|user| user.id.get() == query.from.id)
        else {
            return Ok(Planned {
                action: IngestAction::None,
                reply: None,
                audit: None,
                callback: None,
            });
        };
        let Some(data) = query.data.as_deref() else {
            return Ok(callback_planned(
                query,
                RETRY_UNAVAILABLE,
                true,
                IngestAction::None,
                None,
            ));
        };
        let Some(outbound_id) = retry_id(data) else {
            return Ok(callback_planned(
                query,
                RETRY_UNAVAILABLE,
                true,
                IngestAction::None,
                None,
            ));
        };
        let CommandResult::Outbound(row) = self
            .store
            .send(Command::GetOutbound { id: outbound_id })
            .await?
        else {
            return Err(StoreError::Writer(
                "unexpected answer to GetOutbound".to_owned(),
            ));
        };
        let Some(record) = row else {
            return Ok(callback_planned(
                query,
                RETRY_UNAVAILABLE,
                true,
                IngestAction::None,
                None,
            ));
        };
        if record.user != user.id.get() {
            return Ok(callback_planned(
                query,
                RETRY_NOT_ALLOWED,
                false,
                IngestAction::None,
                None,
            ));
        }
        let Some(message) = query.message.as_ref() else {
            return Ok(callback_planned(
                query,
                RETRY_NOT_ALLOWED,
                false,
                IngestAction::None,
                None,
            ));
        };
        if message.chat.id != record.chat {
            return Ok(callback_planned(
                query,
                RETRY_NOT_ALLOWED,
                false,
                IngestAction::None,
                None,
            ));
        }
        if record.state != OutboundState::Unknown {
            return Ok(callback_planned(
                query,
                RETRY_ALREADY_RETRIED,
                true,
                IngestAction::None,
                None,
            ));
        }
        let origin = callback_origin(user.id, message);
        if record.text.trim().is_empty() {
            return Ok(retry_denied(origin, &record, query, Denial::EmptyText));
        }
        self.plan_retry(config, origin, &record, query).await
    }

    /// Plans the retry of one Unknown row (plan §R6.7): authorize again
    /// with the current config, then one `RetryCas`.
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the rate check.
    // NOT cancel-safe: the retry may count for the limits without being sent.
    async fn plan_retry(
        &self,
        config: &ValidConfig,
        origin: Origin,
        record: &OutboundRecord,
        query: &CallbackQuery,
    ) -> Result<Planned, StoreError> {
        let row_chat = record.chat;
        let row_line = record.line.as_str();
        let Some(_destination) = config.destinations.iter().find(|dest| {
            dest.user == origin.user && dest.chat_id == row_chat && dest.line.as_str() == row_line
        }) else {
            return Ok(retry_denied(
                origin,
                record,
                query,
                Denial::ChatNotDestination,
            ));
        };
        let line: LineId = record
            .line
            .parse()
            .map_err(|_parse_error| StoreError::Writer("unreadable retry line".to_owned()))?;
        let destination_number =
            MsisdnE164::parse(&record.destination).map_err(|_parse_error| Denial::NotReplyable);
        let target = ResolvedTarget {
            line: line.clone(),
            conversation: None,
            destination: match destination_number {
                Ok(number) => number,
                Err(denial) => return Ok(retry_denied(origin, record, query, denial)),
            },
        };
        let counters = CountersView {
            user_per_minute: 0,
            user_per_day: 0,
            line_per_day: 0,
        };
        if let Err(denial) = authorize_target(
            config,
            origin.user,
            record.chat,
            target.clone(),
            &SmsText::new(&record.text),
            counters,
        ) {
            return Ok(retry_denied(origin, record, query, denial));
        }
        let now = self.time.now();
        let rate_denial = self
            .check_and_increment(config, origin.user, &line, now)
            .await?;
        if let Some(denial) = rate_denial {
            return Ok(retry_denied(origin, record, query, denial));
        }
        Ok(Planned {
            action: IngestAction::RetryCas(Box::new(RetryCasRequest {
                outbound_id: record.id,
                user: origin.user.get(),
                now,
            })),
            reply: None,
            audit: Some(Audit::Attempt {
                user: origin.user,
                line: line.clone(),
                destination: record.destination.clone(),
                id: record.id,
                retry: true,
            }),
            callback: Some(PlannedAnswer {
                id: query.id.clone(),
                text: RETRY_RETRYING.to_owned(),
                remove_button: query
                    .message
                    .as_ref()
                    .map(|message| (message.chat.id, message.message_id)),
            }),
        })
    }

    /// Plans the send of `<number> <text>`, with `@<line-id>` in front when
    /// given: behind `/sms`, or as the reply to [`ASK_SMS`].
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the lookup and the rate check.
    // NOT cancel-safe: the SMS may count for the limits without being sent.
    async fn plan_sms(
        &self,
        config: &ValidConfig,
        origin: Origin,
        rest: &str,
    ) -> Result<Planned, StoreError> {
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

    /// Plans a plain text message (plan §R6.4): a topic message or a reply
    /// targets the conversation of its topic or replied-to message; when
    /// that conversation is found, the message is sent to its number.
    ///
    /// # Errors
    ///
    /// Propagates the store errors of the lookups and the rate check.
    // NOT cancel-safe: the SMS may count for the limits without being sent.
    async fn plan_reply(
        &self,
        config: &ValidConfig,
        origin: Origin,
        message: &Message,
        text: &str,
    ) -> Result<Planned, StoreError> {
        if origin.thread.is_none() && answers_the_question(message) {
            return self.plan_sms(config, origin, text).await;
        }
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
    // cancel-safe: it only reads; a cancelled call changes nothing.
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
    // NOT cancel-safe: the SMS may count for the limits without being sent.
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
        let now = self.time.now();
        let rate_denial = self
            .check_and_increment(config, origin.user, &target.line, now)
            .await?;
        if let Some(denial) = rate_denial {
            return Ok(denied(origin, Some(&target), denial));
        }
        Ok(new_outbound_plan(origin, &target, &context, now))
    }

    /// Checks and increments the rate counters of one user and line
    /// (plan §R6.4): the same `CheckAndIncrement` both a new SMS and a
    /// Retry use.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // NOT cancel-safe: the SMS may be counted although the caller never learns
    // it.
    async fn check_and_increment(
        &self,
        config: &ValidConfig,
        user: TgUserId,
        line: &LineId,
        now: Timestamp,
    ) -> Result<Option<Denial>, StoreError> {
        let Some(user_config) = config.user(user) else {
            return Ok(Some(Denial::UserNotConfigured));
        };
        let Some(line_config) = config.line(line) else {
            return Ok(Some(Denial::LineNotConfigured {
                line: line.to_string(),
            }));
        };
        let unix_minute = now.as_second().div_euclid(60);
        let cap_day = Command::CapDay {
            now,
            zone: config.limits.daily_cap_time_zone.zone().clone(),
        };
        let CommandResult::CapDay(day) = self.store.send(cap_day).await? else {
            return Err(StoreError::Writer("unexpected answer to CapDay".to_owned()));
        };
        let scopes = vec![
            RateScope {
                name: format!("user-minute:{user}:{unix_minute}"),
                day,
            },
            RateScope {
                name: format!("user-day:{user}"),
                day,
            },
            RateScope {
                name: format!("line-day:{line}"),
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
        Ok(rate_denial)
    }

    /// Runs the polling loop until `cancel` (plan todo 31): registers the
    /// commands, reads the offset, then polls `getUpdates` and ingests every
    /// update.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(
        self,
        bot: Arc<BotClient>,
        messenger: Arc<TelegramMessenger>,
        links: IngestLinks,
        cancel: CancellationToken,
    ) {
        let poll = Duration::from_secs(self.config.load().telegram.poll_timeout.as_secs());
        self.run_with(
            bot,
            messenger,
            links,
            cancel,
            Waits {
                store: Duration::from_secs(5),
                conflict: Duration::from_secs(60),
                error_first: Duration::from_secs(1),
                error_max: Duration::from_secs(60),
                poll,
            },
        )
        .await;
    }

    /// The polling loop with injected waits (plan todo 31, tests).
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    pub(crate) async fn run_with(
        self,
        bot: Arc<BotClient>,
        messenger: Arc<TelegramMessenger>,
        links: IngestLinks,
        cancel: CancellationToken,
        waits: Waits,
    ) {
        set_my_commands(&bot).await;
        let Some(mut offset) = self.load_offset(&waits, &cancel).await else {
            return;
        };
        let timeout_secs = u32::try_from(waits.poll.as_secs()).unwrap_or(u32::MAX);
        let mut error_wait = waits.error_first;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let polled = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                result = bot.get_updates(Some(offset), Some(timeout_secs), None) => result,
            };
            let updates = match polled {
                Ok(polled_updates) => {
                    error_wait = waits.error_first;
                    links
                        .polled
                        .send_modify(|count| *count = count.saturating_add(1));
                    polled_updates
                }
                Err(err) => {
                    if matches!(err, TelegramError::Conflict409) {
                        tracing::error!("telegram: getUpdates conflict");
                        wait_cancel(&cancel, waits.conflict).await;
                    } else {
                        tracing::warn!(%err, "telegram: getUpdates failed");
                        wait_cancel(&cancel, error_wait).await;
                        error_wait = error_wait.saturating_mul(2).min(waits.error_max);
                    }
                    continue;
                }
            };
            let context = BatchContext {
                bot: &bot,
                messenger: &messenger,
            };
            match self
                .process_batch(&context, &links, &updates, offset, &cancel, &waits)
                .await
            {
                Some(next) => offset = next,
                None => break,
            }
        }
    }

    /// Reads the stored offset (plan todo 31): a store error logs, waits
    /// `waits.store` and reads again; `None` counts as 0. Returns `None`
    /// when `cancel` fires first.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    async fn load_offset(&self, waits: &Waits, cancel: &CancellationToken) -> Option<i64> {
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            match self.store.send(Command::TgOffset).await {
                Ok(CommandResult::TgOffset(offset)) => return Some(offset.unwrap_or(0)),
                Ok(_) => {
                    tracing::warn!("telegram: TgOffset answered otherwise");
                    wait_cancel(cancel, waits.store).await;
                }
                Err(err) => {
                    tracing::warn!(%err, "telegram: TgOffset failed");
                    wait_cancel(cancel, waits.store).await;
                }
            }
        }
    }

    /// Ingests one batch of updates (plan todo 31): every update in the
    /// order of the answer, `update_id < offset` skipped; a `process` error
    /// logs, waits `waits.store` and returns the old offset so the batch is
    /// asked again. Returns `None` when `cancel` fires between two updates.
    // NOT cancel-safe: the answer to a button or a member change may get lost;
    // Telegram offers the other updates again.
    async fn process_batch(
        &self,
        context: &BatchContext<'_>,
        links: &IngestLinks,
        updates: &[Update],
        mut offset: i64,
        cancel: &CancellationToken,
        waits: &Waits,
    ) -> Option<i64> {
        for update in updates {
            if cancel.is_cancelled() {
                return None;
            }
            if update.update_id < offset {
                continue;
            }
            match self.process(update).await {
                Ok(processed) => {
                    offset = update.update_id.saturating_add(1);
                    context.messenger.outbox_wake();
                    answer_callback(context.bot, processed.callback.as_ref()).await;
                    if let Some(change) = Self::membership_of(update) {
                        let _sent = links.chat_members.send(change.clone());
                    }
                }
                Err(err) => {
                    tracing::warn!(%err, "telegram: ingest failed");
                    wait_cancel(cancel, waits.store).await;
                    return Some(offset);
                }
            }
        }
        Some(offset)
    }

    /// The membership change of one update, after its commit: the
    /// `chat_member` update or the `my_chat_member` update.
    fn membership_of(update: &Update) -> Option<&ChatMemberUpdated> {
        update
            .chat_member
            .as_ref()
            .or(update.my_chat_member.as_ref())
    }
}

/// Registers the bot commands (plan todo 31); an error is logged and does
/// not stop anything.
// NOT cancel-safe: Telegram may have carried out the request already.
async fn set_my_commands(bot: &BotClient) {
    let commands = vec![
        BotCommand::new("start".to_owned(), "Start the bot".to_owned()),
        BotCommand::new("help".to_owned(), "Show the usage".to_owned()),
        BotCommand::new("sms".to_owned(), "Send an SMS".to_owned()),
        BotCommand::new("lines".to_owned(), "Show the lines".to_owned()),
        BotCommand::new("whoami".to_owned(), "Show your settings".to_owned()),
    ];
    let request = SetMyCommands::new(commands, None);
    if let Err(err) = bot.set_my_commands(&request).await {
        tracing::warn!(%err, "telegram: setMyCommands failed");
    }
}

/// Answers one callback (plan todo 31): `answerCallbackQuery`, and when the
/// button is removed, `editMessageReplyMarkup` with an empty markup. Errors
/// are only logged as a warning.
// NOT cancel-safe: the button may stay although the press is answered.
async fn answer_callback(bot: &BotClient, callback: Option<&CallbackAnswer>) {
    let Some(answer) = callback else {
        return;
    };
    let request = AnswerCallbackQuery::new(answer.id.clone(), Some(answer.text.clone()), None);
    if let Err(err) = bot.answer_callback_query(&request).await {
        tracing::warn!(%err, "telegram: answerCallbackQuery failed");
    }
    if let Some((chat, message_id)) = answer.remove_button {
        let markup = EditMessageReplyMarkup::new(
            chat,
            message_id,
            Some(InlineKeyboardMarkup::new(Vec::new())),
        );
        if let Err(err) = bot.edit_message_reply_markup(&markup).await {
            tracing::warn!(%err, "telegram: editMessageReplyMarkup failed");
        }
    }
}

/// Waits `duration`, ending early when `cancel` fires (plan todo 31).
// cancel-safe: it only sleeps.
async fn wait_cancel(cancel: &CancellationToken, duration: Duration) {
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        () = sleep(duration) => {}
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
            retry: false,
        }),
        callback: None,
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
                retry,
            }) = audit
            {
                audit_send_attempt(*user, line, destination, *id, *retry);
            }
        }
        IngestOutcome::Retried => {
            if let Some(Audit::Attempt {
                user,
                line,
                destination,
                id,
                retry: _,
            }) = audit
            {
                audit_send_attempt(*user, line, destination, *id, true);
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
                    retry: _,
                } => None,
            });
            if let Some((user, chat, line, destination, denial)) = denied {
                audit_send_denied(*user, *chat, line.as_ref(), destination.as_deref(), denial);
            }
        }
        IngestOutcome::Duplicate | IngestOutcome::OwnerMismatch | IngestOutcome::RetryRefused => {}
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
        callback: None,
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
        callback: None,
    }
}

/// Builds the planned callback answer (plan §R6.7): the action and the
/// audit of the update, the answer text, and whether the button is removed.
#[must_use]
fn callback_planned(
    query: &CallbackQuery,
    text: &str,
    remove_button: bool,
    action: IngestAction,
    audit: Option<Audit>,
) -> Planned {
    let remove = query
        .message
        .as_ref()
        .map(|message| (message.chat.id, message.message_id));
    Planned {
        action,
        reply: None,
        audit,
        callback: Some(PlannedAnswer {
            id: query.id.clone(),
            text: text.to_owned(),
            remove_button: if remove_button { remove } else { None },
        }),
    }
}

/// Parses the Retry callback data: `"r:"` + base64url without padding of
/// exactly 16 octets (plan §R6.7).
#[must_use]
fn retry_id(data: &str) -> Option<Uuid> {
    let body = data.strip_prefix("r:")?;
    let bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
    let uuid_bytes: [u8; 16] = bytes.try_into().ok()?;
    Uuid::from_slice(&uuid_bytes).ok()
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

/// Whether `message` replies to the question of a bot after a bare `/sms`.
/// The question carries no number: number and text come from the reply alone,
/// so nobody else can choose where the SMS goes.
#[must_use]
fn answers_the_question(message: &Message) -> bool {
    message.reply_to_message.as_ref().is_some_and(|question| {
        question.text.as_deref() == Some(ASK_SMS)
            && question
                .from
                .as_ref()
                .is_some_and(|sender| sender.is_bot == Some(true))
    })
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

/// The `/whoami` text (plan §R6.6): one row per line with the starts of the
/// numbers it may send to.
#[must_use]
fn whoami_text(config: &ValidConfig, user: &TelegramUser) -> String {
    let mut rows = vec![format!("User id: {}", user.id)];
    for line in user.lines.iter().filter_map(|id| config.line(id)) {
        let allowed = if line.allowlist_to.is_empty() {
            "nobody".to_owned()
        } else {
            line.allowlist_to.join(", ")
        };
        rows.push(format!("Line {} may send to: {allowed}", line.id));
    }
    rows.join("\n")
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

/// The `Origin` of one callback message: the user, the chat and the
/// message id of the message with the button.
#[must_use]
fn callback_origin(user: TgUserId, message: &Message) -> Origin {
    Origin {
        user,
        chat: message.chat.id,
        thread: topic_thread(message),
        msg_id: message.message_id,
    }
}

/// Builds the planned denial of one retry (plan §R6.7): the answer
/// `Not sent`, the button stays, and one `Denied` audit with the line and
/// the number of the row.
#[must_use]
fn retry_denied(
    origin: Origin,
    record: &OutboundRecord,
    query: &CallbackQuery,
    denial: Denial,
) -> Planned {
    let line = record.line.parse::<LineId>().ok();
    Planned {
        action: IngestAction::None,
        reply: Some(TgOutboxRecord {
            schema: TG_OUTBOX_SCHEMA,
            id: Uuid::now_v7(),
            chat: record.chat,
            thread: None,
            text: denial.message(),
            reply_to: Some(record.tg_message),
            keyboard: None,
        }),
        audit: Some(Audit::Denied {
            user: origin.user,
            chat: record.chat,
            line,
            destination: Some(record.destination.clone()),
            denial,
        }),
        callback: Some(PlannedAnswer {
            id: query.id.clone(),
            text: RETRY_NOT_SENT.to_owned(),
            remove_button: None,
        }),
    }
}
