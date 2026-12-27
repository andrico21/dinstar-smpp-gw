//! The Telegram messenger over [`BotClient`] (plan todo 31, §R6.4-§R6.9).
//!
//! [`TelegramMessenger`] implements the [`Messenger`] seam: `deliver`
//! splits the text and sends one `sendMessage` per chunk, `ensure_topic`
//! creates the forum topic, `reply` queues a [`TgOutboxRecord`] and wakes
//! the sender, `react` sends the status reaction, and `notify_paused`
//! posts the paused notice.
//!
//! [`OutboxSender`] is the single background task that drains `tg_outbox`
//! (status replies survive a restart) and runs the job queue (`reply`,
//! `react`).

use alloc::sync::Arc;
use core::{
    fmt,
    pin::Pin,
    task::{Context, Waker},
    time::Duration,
};

use dsgw_sms::SmsText;
use dsgw_store::{Command, CommandResult, TgOutboxRecord};
use dsgw_telegram::{
    ApiError, BotClient, CreateForumTopic, InlineKeyboardButton, InlineKeyboardMarkup,
    ReactionType, SendMessage, SetMessageReaction, TelegramError,
};
use tokio::{
    sync::{Notify, mpsc},
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    inbound::StorePort,
    messenger::{Messenger, Reaction, RetryButton, TopicId},
    model::{DeliverError, DeliveryIds, Destination, InboundRender},
};

/// The maximum number of characters in a forum topic name (§R6.6).
const TOPIC_NAME_MAX: usize = 128;

/// The number of attempts for a reaction (§R6.7).
const REACTION_TRIES: usize = 3;

/// The delay between reaction attempts (§R6.7).
const REACTION_DELAY: Duration = Duration::from_secs(2);

/// The initial outbox round interval (§R6.4).
const OUTBOX_ROUND_INITIAL: Duration = Duration::from_secs(5);

/// The maximum outbox round interval (§R6.4).
const OUTBOX_ROUND_MAX: Duration = Duration::from_secs(300);

/// The outbox row schema version.
const TG_OUTBOX_SCHEMA: u16 = 1;

/// The paused notice text (§R6.8).
const PAUSED_NOTICE: &str = "Delivery paused: unexpected chat members or missing bot rights";

/// The reaction emoji for each [`Reaction`] variant (§R6.7).
const fn reaction_emoji(reaction: Reaction) -> Option<&'static str> {
    match reaction {
        Reaction::None => None,
        Reaction::ThumbsUp => Some("\u{1F44D}"),
        Reaction::ThumbsUpDouble => Some("\u{1F44C}"),
        Reaction::ThumbsDown => Some("\u{1F44E}"),
        Reaction::Thinking => Some("\u{1F914}"),
    }
}

/// A job handed to the [`OutboxSender`] (plan todo 31).
enum Job {
    /// A reaction to set (plan §R6.7).
    React {
        /// The chat id.
        chat: i64,
        /// The message id.
        message_id: i32,
        /// The reaction.
        reaction: Reaction,
    },
}

impl fmt::Debug for Job {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::React {
                chat,
                message_id,
                reaction: _,
            } => f
                .debug_struct("Job::React")
                .field("chat", chat)
                .field("message_id", message_id)
                .finish_non_exhaustive(),
        }
    }
}

/// Maps a [`TelegramError`] to a [`DeliverError`] (plan todo 31).
///
/// `ThreadNotFound` -> [`DeliverError::TopicGone`]; `ChatNotFound`,
/// `BotBlocked`, `Forbidden`, `BadRequest` -> [`DeliverError::Permanent`];
/// everything else (429, 5xx, network, timeout, decode) ->
/// [`DeliverError::Retryable`]. The `String` is the kind only, never a
/// description or a URL.
#[must_use]
#[inline]
pub fn deliver_error(error: &TelegramError) -> DeliverError {
    match error {
        TelegramError::Api {
            kind,
            code: _,
            description: _,
            retry_after: _,
            migrate_to_chat_id: _,
        } => match kind {
            ApiError::ThreadNotFound => DeliverError::TopicGone,
            ApiError::ChatNotFound
            | ApiError::BotBlocked
            | ApiError::Forbidden
            | ApiError::BadRequest => DeliverError::Permanent("permanent".to_owned()),
            ApiError::RateLimited | ApiError::Other | _ => {
                DeliverError::Retryable("retryable".to_owned())
            }
        },
        TelegramError::Conflict409
        | TelegramError::Network { kind: _, source: _ }
        | TelegramError::Decode(_)
        | TelegramError::Timeout
        | _ => DeliverError::Retryable("retryable".to_owned()),
    }
}

/// The Telegram messenger (plan todo 31, §R6.4-§R6.9).
pub struct TelegramMessenger {
    /// The Bot API client.
    bot: Arc<BotClient>,
    /// The store port.
    store: Arc<dyn StorePort>,
    /// The job queue sender.
    jobs: mpsc::UnboundedSender<Job>,
    /// The wake notification (shared with the sender).
    wake: Arc<Notify>,
}

impl fmt::Debug for TelegramMessenger {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramMessenger")
            .field("bot", &self.bot)
            .finish_non_exhaustive()
    }
}

impl TelegramMessenger {
    /// Builds the messenger and the outbox sender (plan todo 31).
    #[must_use]
    #[inline]
    pub fn new(bot: Arc<BotClient>, store: Arc<dyn StorePort>) -> (Self, OutboxSender) {
        let (jobs, jobs_rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let messenger = Self {
            bot: Arc::clone(&bot),
            store: Arc::clone(&store),
            jobs,
            wake: Arc::clone(&wake),
        };
        let sender = OutboxSender {
            bot,
            store,
            jobs_rx,
            wake,
        };
        (messenger, sender)
    }

    /// Wakes the outbox sender so it runs a round immediately (plan todo
    /// 31): the ingest calls this after a `Transition` saved a
    /// `StatusReply` in `tg_outbox`.
    #[inline]
    pub fn outbox_wake(&self) {
        self.wake.notify_waiters();
    }
}

impl Messenger for TelegramMessenger {
    #[inline]
    fn deliver(
        &self,
        destination: Destination,
        render: InboundRender,
    ) -> Pin<Box<dyn Future<Output = Result<DeliveryIds, DeliverError>> + Send + '_>> {
        Box::pin(async move {
            let chunks = dsgw_sms::split_for_telegram(
                render.text.expose_for_delivery(),
                dsgw_sms::TELEGRAM_MAX_UNITS,
            );
            let mut message_ids = Vec::with_capacity(chunks.len());
            for chunk in chunks {
                let request =
                    SendMessage::new(destination.chat_id, chunk).in_thread(render.topic_id);
                let message = self
                    .bot
                    .send_message(&request)
                    .await
                    .map_err(|error| deliver_error(&error))?;
                let message_id = i32::try_from(message.message_id).unwrap_or_default();
                message_ids.push(message_id);
            }
            Ok(DeliveryIds {
                chat_id: destination.chat_id,
                message_ids,
            })
        })
    }

    #[inline]
    fn react(&self, chat: i64, message_id: i32, reaction: Reaction) {
        let _result = self.jobs.send(Job::React {
            chat,
            message_id,
            reaction,
        });
    }

    #[inline]
    fn reply(&self, chat: i64, message_id: i32, text: SmsText, retry: Option<RetryButton>) {
        let keyboard = retry.map(|button| {
            let markup = InlineKeyboardMarkup::new(vec![vec![InlineKeyboardButton::new(
                "Retry".to_owned(),
                Some(button.callback_data().to_owned()),
            )]]);
            serde_json::to_string(&markup).unwrap_or_default()
        });
        let record = TgOutboxRecord {
            schema: TG_OUTBOX_SCHEMA,
            id: Uuid::now_v7(),
            chat,
            thread: None,
            text: text.expose_for_delivery().to_owned(),
            reply_to: Some(i64::from(message_id)),
            keyboard,
        };
        // Write to the store first, then wake: the row must be in
        // `tg_outbox` before the sender's round lists it.
        let store = Arc::clone(&self.store);
        let wake = Arc::clone(&self.wake);
        drop(tokio::spawn(async move {
            let _result = store.send(Command::QueueTgOutbox { record }).await;
            wake.notify_one();
        }));
    }

    #[inline]
    fn reply_queued(
        &self,
        _chat: i64,
        _message_id: i32,
        _text: SmsText,
        _retry: Option<RetryButton>,
    ) {
        self.outbox_wake();
    }

    #[inline]
    fn ensure_topic(
        &self,
        chat: i64,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<TopicId, DeliverError>> + Send + '_>> {
        Box::pin(async move {
            let cut = name.char_indices().nth(TOPIC_NAME_MAX).map_or_else(
                || name.clone(),
                |(index, _)| {
                    name.get(..index)
                        .map_or_else(|| name.clone(), str::to_owned)
                },
            );
            let request = CreateForumTopic::new(chat, cut, None);
            let topic = self
                .bot
                .create_forum_topic(&request)
                .await
                .map_err(|error| deliver_error(&error))?;
            Ok(TopicId::new(topic.message_thread_id))
        })
    }

    #[inline]
    fn notify_paused(&self, destination: Destination) {
        let request = SendMessage::new(destination.chat_id, PAUSED_NOTICE.to_owned());
        let bot = Arc::clone(&self.bot);
        drop(tokio::spawn(async move {
            let _result = bot.send_message(&request).await;
        }));
    }
}

/// The background task that drains `tg_outbox` and runs the job queue
/// (plan todo 31).
pub struct OutboxSender {
    /// The Bot API client.
    bot: Arc<BotClient>,
    /// The store port.
    store: Arc<dyn StorePort>,
    /// The job queue receiver.
    jobs_rx: mpsc::UnboundedReceiver<Job>,
    /// The wake notification (shared with the messenger).
    wake: Arc<Notify>,
}

impl fmt::Debug for OutboxSender {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxSender")
            .field("bot", &self.bot)
            .finish_non_exhaustive()
    }
}

impl OutboxSender {
    /// Sends a reaction with retries (plan §R6.7).
    ///
    /// `ApiError::BadRequest` sends the status as a reply: `ThumbsUp`
    /// "Sent", `ThumbsUpDouble` "Delivered"; for the other two nothing, a
    /// reply with the reason comes anyway. Network, 429, 5xx: up to 3
    /// tries, 2 s apart, then a warning.
    async fn send_reaction(&self, chat: i64, message_id: i32, reaction: Reaction) {
        let emoji = reaction_emoji(reaction);
        let reactions: Vec<ReactionType> =
            emoji.map_or_default(|value| vec![ReactionType::emoji(value.to_owned())]);
        let request = SetMessageReaction::new(chat, i64::from(message_id), reactions, None);
        let mut attempt = 0_usize;
        loop {
            match self.bot.set_message_reaction(&request).await {
                Ok(_) => return,
                Err(err) => {
                    let is_bad_request = matches!(
                        &err,
                        TelegramError::Api {
                            kind: ApiError::BadRequest,
                            code: _,
                            description: _,
                            retry_after: _,
                            migrate_to_chat_id: _,
                        }
                    );
                    if is_bad_request {
                        let status_text = match reaction {
                            Reaction::ThumbsUp => "Sent",
                            Reaction::ThumbsUpDouble => "Delivered",
                            Reaction::None | Reaction::ThumbsDown | Reaction::Thinking => "",
                        };
                        if !status_text.is_empty() {
                            let msg = SendMessage::new(chat, status_text.to_owned())
                                .reply_to(Some(i64::from(message_id)));
                            drop(self.bot.send_message(&msg).await);
                        }
                        return;
                    }
                    attempt = attempt.saturating_add(1);
                    if attempt >= REACTION_TRIES {
                        tracing::warn!(chat, message_id, "telegram: reaction failed");
                        return;
                    }
                    sleep(REACTION_DELAY).await;
                }
            }
        }
    }

    /// Runs the sender until `cancel` fires (plan todo 31).
    ///
    /// At the start, after each job and every 5 s: `ListTgOutbox`, send
    /// in order. Sent -> `AckTgOutbox`. `BadRequest` with a `reply_to` ->
    /// once more without `reply_to`. `ChatNotFound`, `BotBlocked`,
    /// `Forbidden` or a second `BadRequest` -> `AckTgOutbox` and a warning
    /// with the
    /// chat id. Any other error -> the rest waits until the next round;
    /// the wait doubles from 5 s to 5 min. If `AckTgOutbox` fails, the id
    /// is remembered in memory and not sent again in this process.
    #[inline]
    pub async fn run(mut self, cancel: CancellationToken) {
        let mut interval = OUTBOX_ROUND_INITIAL;
        let mut acked_ids: Vec<Uuid> = Vec::new();
        self.run_outbox_round(&mut acked_ids).await;
        loop {
            // Register the wake waiter BEFORE the round: a `notify_waiters`
            // that fires during the round must wake the next iteration (a
            // waiter registered only after the round would miss it).
            let notified = self.wake.notified();
            tokio::pin!(notified);
            // Poll the wake future once so the waiter registers before the
            // round starts.
            let _poll = Future::poll(notified.as_mut(), &mut Context::from_waker(Waker::noop()));
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                job = self.jobs_rx.recv() => {
                    match job {
                        Some(Job::React { chat, message_id, reaction }) => {
                            self.send_reaction(chat, message_id, reaction).await;
                        }
                        None => break,
                    }
                }
                () = &mut notified => {}
                () = sleep(interval) => {}
            }
            self.run_outbox_round(&mut acked_ids).await;
            interval = interval.saturating_mul(2).min(OUTBOX_ROUND_MAX);
        }
    }

    /// Runs one round of the outbox sender (plan todo 31).
    async fn run_outbox_round(&self, acked_ids: &mut Vec<Uuid>) {
        let rows = match self.store.send(Command::ListTgOutbox).await {
            Ok(CommandResult::TgOutbox(rows)) => rows,
            Ok(_) => Vec::new(),
            Err(err) => {
                tracing::error!(%err, "telegram: list outbox failed");
                return;
            }
        };
        for record in rows {
            if acked_ids.contains(&record.id) {
                continue;
            }
            let mut request = SendMessage::new(record.chat, record.text.clone())
                .in_thread(record.thread)
                .reply_to(record.reply_to);
            if let Some(keyboard_json) = &record.keyboard
                && let Ok(markup) = serde_json::from_str::<InlineKeyboardMarkup>(keyboard_json)
            {
                request = request.with_keyboard(markup);
            }
            match self.bot.send_message(&request).await {
                Ok(_) => {
                    self.ack_outbox(record.id, acked_ids).await;
                }
                Err(err) => {
                    let is_bad_request = matches!(
                        &err,
                        TelegramError::Api {
                            kind: ApiError::BadRequest,
                            code: _,
                            description: _,
                            retry_after: _,
                            migrate_to_chat_id: _,
                        }
                    );
                    let is_permanent = matches!(
                        &err,
                        TelegramError::Api {
                            kind: ApiError::ChatNotFound
                                | ApiError::BotBlocked
                                | ApiError::Forbidden,
                            code: _,
                            description: _,
                            retry_after: _,
                            migrate_to_chat_id: _,
                        }
                    );
                    if is_bad_request && record.reply_to.is_some() {
                        // The message may be deleted: retry without reply_to.
                        let retry = SendMessage::new(record.chat, record.text.clone())
                            .in_thread(record.thread);
                        match self.bot.send_message(&retry).await {
                            Ok(_) => self.ack_outbox(record.id, acked_ids).await,
                            Err(second) => {
                                let second_bad_request = matches!(
                                    &second,
                                    TelegramError::Api {
                                        kind: ApiError::BadRequest,
                                        code: _,
                                        description: _,
                                        retry_after: _,
                                        migrate_to_chat_id: _,
                                    }
                                );
                                if is_permanent || second_bad_request {
                                    self.ack_outbox(record.id, acked_ids).await;
                                    tracing::warn!(
                                        chat = record.chat,
                                        "telegram: outbox send failed permanently"
                                    );
                                }
                            }
                        }
                    } else if is_permanent || is_bad_request {
                        self.ack_outbox(record.id, acked_ids).await;
                        tracing::warn!(
                            chat = record.chat,
                            "telegram: outbox send failed permanently"
                        );
                    } else {
                        // Any other error: the rest waits until the next round.
                    }
                }
            }
        }
    }

    /// Acks one outbox row; on failure the id is remembered in memory so
    /// it is not sent again in this process.
    async fn ack_outbox(&self, id: Uuid, acked_ids: &mut Vec<Uuid>) {
        acked_ids.push(id);
        match self.store.send(Command::AckTgOutbox { id }).await {
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(%err, "telegram: ack outbox failed");
            }
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::*;

    #[test]
    fn job_debug_does_not_leak_text() {
        let job = Job::React {
            chat: 42_i64,
            message_id: 7_i32,
            reaction: Reaction::ThumbsUp,
        };
        let debug = format!("{job:?}");
        assert!(debug.contains("chat"), "debug must contain chat");
        assert!(debug.contains("42"), "debug must contain chat id");
    }

    #[test]
    fn reaction_emoji_maps_variants() {
        assert_eq!(reaction_emoji(Reaction::None), None);
        assert_eq!(reaction_emoji(Reaction::ThumbsUp), Some("\u{1F44D}"));
        assert_eq!(reaction_emoji(Reaction::ThumbsUpDouble), Some("\u{1F44C}"));
        assert_eq!(reaction_emoji(Reaction::ThumbsDown), Some("\u{1F44E}"));
        assert_eq!(reaction_emoji(Reaction::Thinking), Some("\u{1F914}"));
    }

    #[test]
    fn deliver_error_maps_thread_not_found() {
        let err = TelegramError::Api {
            code: 400_u16,
            description: "message thread not found".to_owned(),
            retry_after: None,
            migrate_to_chat_id: None,
            kind: ApiError::ThreadNotFound,
        };
        assert!(matches!(deliver_error(&err), DeliverError::TopicGone));
    }

    #[test]
    fn deliver_error_maps_permanent() {
        for kind in [
            ApiError::ChatNotFound,
            ApiError::BotBlocked,
            ApiError::Forbidden,
            ApiError::BadRequest,
        ] {
            let err = TelegramError::Api {
                code: 400_u16,
                description: "test".to_owned(),
                retry_after: None,
                migrate_to_chat_id: None,
                kind,
            };
            assert!(matches!(deliver_error(&err), DeliverError::Permanent(_)));
        }
    }

    #[test]
    fn deliver_error_maps_retryable() {
        let err = TelegramError::Timeout;
        assert!(matches!(deliver_error(&err), DeliverError::Retryable(_)));
    }
}
