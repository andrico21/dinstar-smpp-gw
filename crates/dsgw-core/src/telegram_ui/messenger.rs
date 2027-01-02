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
use core::{fmt, pin::Pin, time::Duration};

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
    telegram_ui::ingest::ASK_SMS,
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

/// Builds the Retry button markup for `callback_data` (plan §R6.7).
#[must_use]
fn retry_markup(callback_data: &str) -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![InlineKeyboardButton::new(
        "Retry".to_owned(),
        Some(callback_data.to_owned()),
    )]])
}

/// Builds the `sendMessage` request of one outbox row (plan todo 31).
///
/// `reply_to` is `None` for the second send of a row (the message may be
/// deleted); the Retry button markup stays on both sends.
#[must_use]
fn outbox_request(record: &TgOutboxRecord, reply_to: Option<i64>) -> SendMessage {
    let request = SendMessage::new(record.chat, record.text.clone())
        .in_thread(record.thread)
        .reply_to(reply_to);
    match &record.keyboard {
        Some(callback_data) => request.with_keyboard(retry_markup(callback_data)),
        None if record.text == ASK_SMS => request.asking_for_reply("number text"),
        None => request,
    }
}

/// The result of one outbox round (plan todo 31).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Round {
    /// Every row was sent or acked: the wait resets to 5 s.
    Clean,
    /// A row (or the list) failed: the wait doubles, at most 5 min.
    Failed,
}

/// The next wait after a round (plan todo 31).
///
/// `Clean` -> [`OUTBOX_ROUND_INITIAL`] from any value; `Failed` -> the
/// current wait doubled, at most [`OUTBOX_ROUND_MAX`].
#[must_use]
fn next_interval(current: Duration, round: Round) -> Duration {
    match round {
        Round::Clean => OUTBOX_ROUND_INITIAL,
        Round::Failed => current.saturating_mul(2).min(OUTBOX_ROUND_MAX),
    }
}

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
    ///
    /// `notify_one` stores one permit, so a wake that arrives while a
    /// round is running wakes the next iteration instead of being lost.
    #[inline]
    pub fn outbox_wake(&self) {
        self.wake.notify_one();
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
        // The field stores the callback data itself; the sender builds
        // the markup from it (`retry_markup`).
        let keyboard = retry.map(|button| button.callback_data().to_owned());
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
    // NOT cancel-safe: the reaction is lost.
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
    /// with the chat id. Any other error -> the rest waits until the next
    /// round. A round that ended `Clean` resets the wait to 5 s; a round
    /// that ended `Failed` doubles it, at most 5 min. If `AckTgOutbox`
    /// fails, the id is remembered in memory and not sent again in this
    /// process.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(mut self, cancel: CancellationToken) {
        let mut interval = OUTBOX_ROUND_INITIAL;
        let mut acked_ids: Vec<Uuid> = Vec::new();
        let first_round = self.run_outbox_round(&mut acked_ids).await;
        interval = next_interval(interval, first_round);
        loop {
            // `notify_one` stores one permit, so a wake that arrives
            // during a round wakes the next iteration.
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
                () = self.wake.notified() => {}
                () = sleep(interval) => {}
            }
            let round = self.run_outbox_round(&mut acked_ids).await;
            interval = next_interval(interval, round);
        }
    }

    /// Runs one round of the outbox sender (plan todo 31).
    // NOT cancel-safe: an answer that Telegram has already may be sent again.
    async fn run_outbox_round(&self, acked_ids: &mut Vec<Uuid>) -> Round {
        let rows = match self.store.send(Command::ListTgOutbox).await {
            Ok(CommandResult::TgOutbox(rows)) => rows,
            Ok(_) => {
                tracing::error!("telegram: unexpected answer to ListTgOutbox");
                return Round::Failed;
            }
            Err(err) => {
                tracing::error!(%err, "telegram: list outbox failed");
                return Round::Failed;
            }
        };
        for record in rows {
            if acked_ids.contains(&record.id) {
                continue;
            }
            if self.send_row(&record, acked_ids).await == Round::Failed {
                // The rest waits until the next round: a failed row ends
                // the round, the rows behind it are not sent now.
                return Round::Failed;
            }
        }
        Round::Clean
    }

    /// Sends one outbox row (plan todo 31).
    ///
    /// Sent -> `AckTgOutbox` and [`Round::Clean`]. `BadRequest` with a
    /// `reply_to` -> once more without `reply_to`. `ChatNotFound`,
    /// `BotBlocked`, `Forbidden` or a second `BadRequest` ->
    /// `AckTgOutbox`, a warning with the chat id and [`Round::Clean`].
    /// Any other error (429, 5xx, network, timeout) -> the row waits
    /// until the next round and the round ends [`Round::Failed`].
    // NOT cancel-safe: an answer that Telegram has already may be sent again.
    async fn send_row(&self, record: &TgOutboxRecord, acked_ids: &mut Vec<Uuid>) -> Round {
        let request = outbox_request(record, record.reply_to);
        match self.bot.send_message(&request).await {
            Ok(_) => {
                self.ack_outbox(record.id, acked_ids).await;
                Round::Clean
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
                        kind: ApiError::ChatNotFound | ApiError::BotBlocked | ApiError::Forbidden,
                        code: _,
                        description: _,
                        retry_after: _,
                        migrate_to_chat_id: _,
                    }
                );
                if is_bad_request && record.reply_to.is_some() {
                    // The message may be deleted: retry without reply_to.
                    let retry = outbox_request(record, None);
                    match self.bot.send_message(&retry).await {
                        Ok(_) => {
                            self.ack_outbox(record.id, acked_ids).await;
                            Round::Clean
                        }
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
                                Round::Clean
                            } else {
                                // Not permanent: the row waits until the
                                // next round.
                                Round::Failed
                            }
                        }
                    }
                } else if is_permanent || is_bad_request {
                    self.ack_outbox(record.id, acked_ids).await;
                    tracing::warn!(
                        chat = record.chat,
                        "telegram: outbox send failed permanently"
                    );
                    Round::Clean
                } else {
                    // Any other error: the row waits until the next round.
                    Round::Failed
                }
            }
        }
    }

    /// Acks one outbox row; on failure the id is remembered in memory so
    /// it is not sent again in this process.
    // cancel-safe: it sends one store command, and the writer carries it out
    // whole.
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

    /// Pins that `next_interval` resets to 5 s after a `Clean` round from
    /// any value and doubles a `Failed` round, at most 300 s.
    #[test]
    fn next_interval_resets_on_clean_and_doubles_on_failed() {
        // Clean -> 5 s from any value.
        assert_eq!(
            next_interval(Duration::from_secs(5), Round::Clean),
            Duration::from_secs(5)
        );
        assert_eq!(
            next_interval(Duration::from_secs(300), Round::Clean),
            Duration::from_secs(5)
        );
        assert_eq!(
            next_interval(Duration::from_secs(1_000), Round::Clean),
            Duration::from_secs(5)
        );

        // Failed -> 5, 10, 20 .. at most 300 s.
        assert_eq!(
            next_interval(Duration::from_secs(5), Round::Failed),
            Duration::from_secs(10)
        );
        assert_eq!(
            next_interval(Duration::from_secs(10), Round::Failed),
            Duration::from_secs(20)
        );
        assert_eq!(
            next_interval(Duration::from_secs(20), Round::Failed),
            Duration::from_secs(40)
        );
        assert_eq!(
            next_interval(Duration::from_secs(160), Round::Failed),
            Duration::from_secs(300)
        );
        assert_eq!(
            next_interval(Duration::from_secs(300), Round::Failed),
            Duration::from_secs(300)
        );
    }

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
