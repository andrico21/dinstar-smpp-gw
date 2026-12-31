//! Membership guard and Telegram startup checks (todo 32).
//!
//! `Guard::start` and `Guard::check_all` at startup and every 10 minutes,
//! the `PausedDestinations` registry writes and the `chat_member` kick
//! handler (plan §R6.8-§R6.9).

use alloc::sync::Arc;
use core::{error::Error, fmt, time::Duration};
use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, PoisonError},
};

use dsgw_observe::Metrics;
use dsgw_telegram::{
    ApiError, BanChatMember, BotClient, Chat, ChatMember, ChatMemberUpdated, GetChat,
    GetChatMember, GetChatMemberCount, TelegramError, UnbanChatMember,
};
use tokio::{
    sync::mpsc,
    time::{Instant, MissedTickBehavior, interval_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{LineId, ValidConfig},
    messenger::Messenger,
    model::{ChatMode, Destination, DestinationKey},
    paused::PausedDestinations,
    transport::Shared,
};

/// The guard tick interval (§R6.8: every 10 minutes).
const GUARD_TICK: Duration = Duration::from_secs(600);

/// Why a destination is paused, or why the startup check failed.
///
/// `Display` carries the chat id and never a Telegram description or URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GuardError {
    /// `getMe` failed.
    GetMe,
    /// `deleteWebhook` failed.
    DeleteWebhook,
    /// The chat could not be reached.
    ChatUnreachable(i64),
    /// A forum destination is not a forum supergroup.
    NotAForum(i64),
    /// A direct destination is not a private chat.
    NotPrivate(i64),
    /// The bot is not an administrator of the chat.
    NotAnAdministrator(i64),
    /// The bot lacks a right in the chat.
    MissingBotRight(&'static str, i64),
    /// The chat has more members than allowed.
    TooManyMembers(i64),
    /// The owner has left the chat.
    OwnerNotInChat(i64),
    /// The user blocked the bot.
    Blocked(i64),
    /// The chat has a member that is not allowed and could not be removed.
    UnexpectedMember(i64),
}

impl fmt::Display for GuardError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GetMe => f.write_str("getMe failed"),
            Self::DeleteWebhook => f.write_str("deleteWebhook failed"),
            Self::ChatUnreachable(chat) => write!(f, "chat {chat} unreachable"),
            Self::NotAForum(chat) => write!(f, "chat {chat} is not a forum"),
            Self::NotPrivate(chat) => write!(f, "chat {chat} is not private"),
            Self::NotAnAdministrator(chat) => {
                write!(f, "bot is not an administrator of chat {chat}")
            }
            Self::MissingBotRight(right, chat) => {
                write!(f, "bot lacks {right} in chat {chat}")
            }
            Self::TooManyMembers(chat) => write!(f, "chat {chat} has too many members"),
            Self::OwnerNotInChat(chat) => write!(f, "owner is not in chat {chat}"),
            Self::Blocked(chat) => write!(f, "chat {chat} blocked the bot"),
            Self::UnexpectedMember(chat) => {
                write!(f, "chat {chat} has an unexpected member")
            }
        }
    }
}

impl Error for GuardError {}

/// A problem found for one chat or destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    /// The chat is not a forum supergroup.
    NotAForum,
    /// The chat is not private.
    NotPrivate,
    /// The bot is not an administrator.
    NotAnAdministrator,
    /// The bot lacks a right.
    MissingBotRight(&'static str),
    /// The chat could not be reached.
    ChatUnreachable,
    /// The user blocked the bot.
    Blocked,
    /// The chat has too many members.
    TooManyMembers,
    /// The owner has left the chat.
    OwnerNotInChat,
    /// A stranger is in the chat and was not removed.
    UnexpectedMember,
}

/// The verdict of one destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    /// The destination is good.
    Good,
    /// The destination violates one rule.
    Violation(Problem),
    /// The API answer was unclear.
    Unsure,
}

/// How one Telegram API read failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fail {
    /// HTTP 403.
    Forbidden,
    /// The user blocked the bot.
    BotBlocked,
    /// The chat was not found.
    NotFound,
    /// A network, timeout, 429, 5xx or decode failure.
    Unsure,
}

/// The facts of one chat, read once per chat.
#[derive(Debug)]
struct ChatFacts {
    /// The `getChat` answer.
    chat: Result<Chat, Fail>,
    /// The `getChatMember(bot)` answer.
    bot_member: Result<ChatMember, Fail>,
    /// The `getChatMember(user)` answers, keyed by user id.
    members: HashMap<i64, Result<ChatMember, Fail>>,
    /// The `getChatMemberCount` answer.
    count: Result<u32, Fail>,
}

/// The membership guard and the Telegram startup checks.
pub struct Guard {
    /// The Bot API client.
    bot: Arc<BotClient>,
    /// The validated config (reloadable).
    config: Arc<Shared<ValidConfig>>,
    /// The paused-destinations registry.
    paused: PausedDestinations,
    /// The messenger (the paused notice).
    messenger: Arc<dyn Messenger>,
    /// The metrics registry.
    metrics: Arc<Metrics>,
    /// The bot id from `getMe`.
    bot_id: i64,
    /// The forum chats already notified (one notice per chat).
    notified: Mutex<HashSet<i64>>,
    /// The strangers seen joining and not removed yet (chat id, user id).
    strangers: Mutex<HashSet<(i64, i64)>>,
}

impl fmt::Debug for Guard {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard")
            .field("bot_id", &self.bot_id)
            .finish_non_exhaustive()
    }
}

impl Guard {
    /// Reads the bot identity, drops the webhook and checks every
    /// destination.
    ///
    /// # Errors
    ///
    /// [`GuardError::GetMe`] or [`GuardError::DeleteWebhook`] when the
    /// startup calls fail, and the named error of the first fatal
    /// destination violation otherwise.
    // NOT cancel-safe: Telegram may have deleted the webhook already.
    #[inline]
    pub async fn start(
        bot: Arc<BotClient>,
        config: Arc<Shared<ValidConfig>>,
        paused: PausedDestinations,
        messenger: Arc<dyn Messenger>,
        metrics: Arc<Metrics>,
    ) -> Result<Self, GuardError> {
        let me = bot.get_me().await.map_err(|_error| GuardError::GetMe)?;
        let bot_id = me.id;
        bot.delete_webhook(false)
            .await
            .map_err(|_error| GuardError::DeleteWebhook)?;
        let guard = Self {
            bot,
            config,
            paused,
            messenger,
            metrics,
            bot_id,
            notified: Mutex::new(HashSet::new()),
            strangers: Mutex::new(HashSet::new()),
        };
        guard.start_check().await?;
        Ok(guard)
    }

    /// The startup check: every destination is checked once, the fatal
    /// violations end the start and the pausing ones pause.
    ///
    /// # Errors
    ///
    /// The named error of the first fatal destination violation.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    async fn start_check(&self) -> Result<(), GuardError> {
        let config = self.config.load();
        let facts = self.read_facts(&config, None).await;
        for destination in &config.destinations {
            let key = destination.key();
            let verdict = judge(facts.get(&destination.chat_id), destination);
            match verdict {
                Verdict::Good => {
                    self.update_gauge(&key.line);
                }
                Verdict::Violation(problem) => {
                    let error = guard_error(problem, destination.chat_id);
                    match problem {
                        Problem::TooManyMembers
                        | Problem::OwnerNotInChat
                        | Problem::Blocked
                        | Problem::UnexpectedMember => {
                            self.pause(&key, destination, &error);
                        }
                        Problem::NotAForum
                        | Problem::NotPrivate
                        | Problem::NotAnAdministrator
                        | Problem::MissingBotRight(_)
                        | Problem::ChatUnreachable => return Err(error),
                    }
                }
                Verdict::Unsure => return Err(GuardError::ChatUnreachable(destination.chat_id)),
            }
        }
        Ok(())
    }

    /// Re-checks every destination: a good destination that was paused is
    /// resumed, a violated destination that was running is paused, an
    /// unclear answer changes nothing.
    // NOT cancel-safe: a cancelled kick may leave the stranger banned.
    #[inline]
    pub async fn check_all(&self) {
        let config = self.config.load();
        // Retry: every known stranger is removed again, unless its chat is
        // not configured any more or the user is allowed now.
        let pairs: Vec<(i64, i64)> = self
            .strangers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .collect();
        for (chat_id, user_id) in pairs {
            let Some(destinations) = destinations_of_chat(&config, chat_id) else {
                let _removed: bool = self
                    .strangers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(chat_id, user_id));
                continue;
            };
            let allowed = allowed_ids(self.bot_id, &destinations);
            if allowed.contains(&user_id) {
                let _removed: bool = self
                    .strangers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(chat_id, user_id));
                continue;
            }
            self.kick(chat_id, user_id).await;
        }
        let facts = self.read_facts(&config, None).await;
        for destination in &config.destinations {
            let verdict = self.verdict_of(&facts, destination);
            self.apply(destination, verdict);
        }
        // A destination the config does not have any more is resumed and
        // forgotten.
        for key in self.paused.paused_keys() {
            let still_configured = config
                .destinations
                .iter()
                .any(|destination| destination.key() == key);
            if !still_configured {
                self.resume(&key);
            }
        }
    }

    /// Reads the facts of every chat once; with `only` only that chat is
    /// read. Every user of a chat is checked (§R6.2 shared chats).
    // cancel-safe: it only reads; a cancelled call changes nothing.
    async fn read_facts(&self, config: &ValidConfig, only: Option<i64>) -> HashMap<i64, ChatFacts> {
        let mut facts: HashMap<i64, ChatFacts> = HashMap::new();
        for destination in &config.destinations {
            let chat_id = destination.chat_id;
            if only.is_some_and(|only_chat| only_chat != chat_id) {
                continue;
            }
            if facts.contains_key(&chat_id) {
                continue;
            }
            let mut members: Vec<i64> = Vec::new();
            for other in &config.destinations {
                if other.chat_id != chat_id {
                    continue;
                }
                let user = other.user.get();
                if !members.contains(&user) {
                    members.push(user);
                }
            }
            let read = read_chat_facts(&self.bot, chat_id, self.bot_id, &members).await;
            let _inserted: Option<ChatFacts> = facts.insert(chat_id, read);
        }
        facts
    }

    /// Pauses one destination: the registry, the gauge, the ERROR log and
    /// one paused notice per forum chat.
    fn pause(&self, key: &DestinationKey, destination: &Destination, error: &GuardError) {
        self.paused.pause(key.clone());
        self.update_gauge(&key.line);
        tracing::error!(
            line = key.line.as_str(),
            chat = destination.chat_id,
            reason = %error,
            "destination paused"
        );
        let first_notice = {
            let mut notified = self.notified.lock().unwrap_or_else(PoisonError::into_inner);
            notified.insert(destination.chat_id)
        };
        if destination.mode == ChatMode::Forum && first_notice {
            self.messenger.notify_paused(destination.clone());
        }
    }

    /// Pauses one destination silently: the registry, the gauge and the
    /// ERROR log, but no notice and no `notified` mark (the short pause
    /// before a kick; a later [`Guard::pause`] still posts the notice).
    fn pause_silent(&self, key: &DestinationKey, destination: &Destination) {
        self.paused.pause(key.clone());
        self.update_gauge(&key.line);
        tracing::error!(
            line = key.line.as_str(),
            chat = destination.chat_id,
            "destination paused"
        );
    }

    /// Resumes one destination: the registry, the gauge and the INFO log;
    /// when no paused key of the chat is left, the chat leaves `notified`.
    fn resume(&self, key: &DestinationKey) {
        self.paused.resume(key);
        {
            let mut notified = self.notified.lock().unwrap_or_else(PoisonError::into_inner);
            let still_paused = self
                .paused
                .paused_keys()
                .iter()
                .any(|paused| paused.chat_id == key.chat_id);
            if !still_paused {
                let _removed: bool = notified.remove(&key.chat_id);
            }
        }
        self.update_gauge(&key.line);
        tracing::info!(
            line = key.line.as_str(),
            chat = key.chat_id,
            "destination resumed"
        );
    }

    /// The gauge of `line`: 1 while any paused key has this line, else 0.
    fn update_gauge(&self, line: &LineId) {
        let paused = self
            .paused
            .paused_keys()
            .iter()
            .any(|key| key.line == *line);
        let value = i64::from(paused);
        self.metrics.set_destination_paused(line.as_str(), value);
    }

    /// Applies one verdict to one destination: a good destination that was
    /// paused is resumed, a violated destination is paused when it runs or
    /// when its chat has no notice yet, an unclear answer changes nothing.
    fn apply(&self, destination: &Destination, verdict: Verdict) {
        let key = destination.key();
        match verdict {
            Verdict::Good => {
                if self.paused.is_paused(&key) {
                    self.resume(&key);
                }
            }
            Verdict::Violation(problem) => {
                let notified = self
                    .notified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(&destination.chat_id);
                if !self.paused.is_paused(&key) || !notified {
                    let error = guard_error(problem, destination.chat_id);
                    self.pause(&key, destination, &error);
                }
            }
            Verdict::Unsure => {}
        }
    }

    /// The paused destination keys.
    #[must_use]
    #[inline]
    pub fn paused_keys(&self) -> Vec<DestinationKey> {
        self.paused.paused_keys()
    }

    /// Handles one `chat_member` change (plan §R6.8): a stranger in a
    /// forum destination is paused (silently, so nothing is shown to the
    /// stranger), banned and unbanned; every chat is checked again
    /// afterwards.
    // NOT cancel-safe: a cancelled kick may leave the stranger banned.
    #[inline]
    pub async fn on_chat_member(&self, change: &ChatMemberUpdated) {
        let config = self.config.load();
        let Some(destinations) = destinations_of_chat(&config, change.chat.id) else {
            return;
        };
        let user_id = change.new_chat_member.user.id;
        let allowed = allowed_ids(self.bot_id, &destinations);
        if change.new_chat_member.is_in_chat() {
            if !allowed.contains(&user_id) {
                let _inserted: bool = self
                    .strangers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert((change.chat.id, user_id));
                for destination in &destinations {
                    self.pause_silent(&destination.key(), destination);
                }
                self.kick(change.chat.id, user_id).await;
            }
        } else {
            let _removed: bool = self
                .strangers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&(change.chat.id, user_id));
        }
        self.check_chat(change.chat.id).await;
    }

    /// Bans and unbans `user_id` in `chat_id`; on a successful ban the pair
    /// leaves `strangers` (also when the unban fails afterwards).
    // NOT cancel-safe: cancelled between the two calls, the stranger stays
    // banned.
    async fn kick(&self, chat_id: i64, user_id: i64) {
        let ban = BanChatMember::new(chat_id, user_id);
        if let Err(err) = self.bot.ban_chat_member(&ban).await {
            tracing::error!(
                chat = chat_id,
                user = user_id,
                reason = %err,
                "guard: banChatMember failed"
            );
        } else {
            let _removed: bool = self
                .strangers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&(chat_id, user_id));
            let unban = UnbanChatMember::new(chat_id, user_id, true);
            if let Err(err) = self.bot.unban_chat_member(&unban).await {
                tracing::error!(
                    chat = chat_id,
                    user = user_id,
                    reason = %err,
                    "guard: unbanChatMember failed"
                );
            }
        }
    }

    /// The verdict of one destination: a known stranger in the chat is a
    /// violation whatever the member count says, otherwise the facts judge.
    fn verdict_of(&self, facts: &HashMap<i64, ChatFacts>, destination: &Destination) -> Verdict {
        let stranger = self
            .strangers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(chat, _)| *chat == destination.chat_id);
        if stranger {
            return Verdict::Violation(Problem::UnexpectedMember);
        }
        judge(facts.get(&destination.chat_id), destination)
    }

    /// Checks one chat again like [`Guard::check_all`]: a good destination
    /// that was paused is resumed, a violated destination stays paused with
    /// one notice, an unclear answer changes nothing.
    // cancel-safe: it only reads; a cancelled call changes nothing.
    async fn check_chat(&self, chat_id: i64) {
        let config = self.config.load();
        let facts = self.read_facts(&config, Some(chat_id)).await;
        for destination in config
            .destinations
            .iter()
            .filter(|destination| destination.chat_id == chat_id)
        {
            let verdict = self.verdict_of(&facts, destination);
            self.apply(destination, verdict);
        }
    }

    /// Runs the guard loop until `cancel` (plan §R6.8): every membership
    /// change is handled and every 10 minutes every destination is checked.
    ///
    /// # Errors
    ///
    /// Never fails; the loop ends with `cancel` or with the membership
    /// channel.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(
        self,
        changes: mpsc::UnboundedReceiver<ChatMemberUpdated>,
        cancel: CancellationToken,
    ) -> Result<(), GuardError> {
        self.run_with(changes, cancel, GUARD_TICK).await
    }

    /// The guard loop with an injected tick (plan §R6.8, tests).
    ///
    /// # Errors
    ///
    /// Never fails; the loop ends with `cancel` or with the membership
    /// channel.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    pub(crate) async fn run_with(
        self,
        mut changes: mpsc::UnboundedReceiver<ChatMemberUpdated>,
        cancel: CancellationToken,
        tick: Duration,
    ) -> Result<(), GuardError> {
        let start = Instant::now()
            .checked_add(tick)
            .unwrap_or_else(Instant::now);
        let mut timer = interval_at(start, tick);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break Ok(()),
                _tick = timer.tick() => {
                    // A Bot API call can take 30 s: the check ends on
                    // cancel, not after it.
                    match cancel.run_until_cancelled(self.check_all()).await {
                        Some(()) => {}
                        None => break Ok(()),
                    }
                }
                change = changes.recv() => {
                    match change {
                        Some(received) => {
                            match cancel.run_until_cancelled(self.on_chat_member(&received)).await {
                                Some(()) => {}
                                None => break Ok(()),
                            }
                        }
                        // The channel is closed: the arm is disabled and
                        // the loop must not spin.
                        None => break Ok(()),
                    }
                }
            }
        }
    }
}

/// The destinations of `chat_id`, in config order.
fn destinations_of_chat(config: &ValidConfig, chat_id: i64) -> Option<Vec<&Destination>> {
    let destinations = config
        .destinations
        .iter()
        .filter(|destination| destination.chat_id == chat_id)
        .collect::<Vec<_>>();
    if destinations.is_empty() {
        None
    } else {
        Some(destinations)
    }
}

/// The allowed user ids of `destinations`: their owner users, the bot and
/// all `allowed_extra_member_ids`.
fn allowed_ids(bot_id: i64, destinations: &[&Destination]) -> HashSet<i64> {
    let mut allowed = HashSet::new();
    let _bot: bool = allowed.insert(bot_id);
    for destination in destinations {
        let _owner: bool = allowed.insert(destination.user.get());
        for extra in &destination.allowed_extra_member_ids {
            let _extra: bool = allowed.insert(extra.get());
        }
    }
    allowed
}

/// Maps a [`Problem`] to its [`GuardError`].
const fn guard_error(problem: Problem, chat_id: i64) -> GuardError {
    match problem {
        Problem::NotAForum => GuardError::NotAForum(chat_id),
        Problem::NotPrivate => GuardError::NotPrivate(chat_id),
        Problem::NotAnAdministrator => GuardError::NotAnAdministrator(chat_id),
        Problem::MissingBotRight(right) => GuardError::MissingBotRight(right, chat_id),
        Problem::ChatUnreachable => GuardError::ChatUnreachable(chat_id),
        Problem::Blocked => GuardError::Blocked(chat_id),
        Problem::TooManyMembers => GuardError::TooManyMembers(chat_id),
        Problem::OwnerNotInChat => GuardError::OwnerNotInChat(chat_id),
        Problem::UnexpectedMember => GuardError::UnexpectedMember(chat_id),
    }
}

/// Classifies a [`TelegramError`] into a [`Fail`].
const fn classify_fail(error: &TelegramError) -> Fail {
    match error {
        TelegramError::Api {
            kind: ApiError::Forbidden,
            code: _,
            description: _,
            retry_after: _,
            migrate_to_chat_id: _,
        } => Fail::Forbidden,
        TelegramError::Api {
            kind: ApiError::BotBlocked,
            code: _,
            description: _,
            retry_after: _,
            migrate_to_chat_id: _,
        } => Fail::BotBlocked,
        TelegramError::Api {
            kind: ApiError::ChatNotFound,
            code: _,
            description: _,
            retry_after: _,
            migrate_to_chat_id: _,
        } => Fail::NotFound,
        TelegramError::Api {
            code: _,
            description: _,
            retry_after: _,
            migrate_to_chat_id: _,
            kind: _,
        }
        | TelegramError::Conflict409
        | TelegramError::Network { kind: _, source: _ }
        | TelegramError::Decode(_)
        | TelegramError::Timeout
        | _ => Fail::Unsure,
    }
}

/// Reads the facts of one chat (the member reads of the bot and of every
/// owner user, and the count).
// cancel-safe: it only asks Telegram; a cancelled call changes nothing.
async fn read_chat_facts(bot: &BotClient, chat_id: i64, bot_id: i64, members: &[i64]) -> ChatFacts {
    let chat = bot
        .get_chat(&GetChat::new(chat_id))
        .await
        .map_err(|error| classify_fail(&error));
    let bot_member = bot
        .get_chat_member(&GetChatMember::new(chat_id, bot_id))
        .await
        .map_err(|error| classify_fail(&error));
    let mut member_reads: HashMap<i64, Result<ChatMember, Fail>> = HashMap::new();
    for user in members {
        let read = bot
            .get_chat_member(&GetChatMember::new(chat_id, *user))
            .await
            .map_err(|error| classify_fail(&error));
        let _inserted: Option<Result<ChatMember, Fail>> = member_reads.insert(*user, read);
    }
    let count = bot
        .get_chat_member_count(&GetChatMemberCount::new(chat_id))
        .await
        .map_err(|error| classify_fail(&error));
    ChatFacts {
        chat,
        bot_member,
        members: member_reads,
        count,
    }
}

/// Judges one destination on the facts of its chat.
fn judge(facts: Option<&ChatFacts>, destination: &Destination) -> Verdict {
    let Some(chat_facts) = facts else {
        return Verdict::Unsure;
    };
    if destination.mode == ChatMode::Forum {
        judge_forum(chat_facts, destination)
    } else {
        judge_direct(chat_facts)
    }
}

/// The forum judgment (§R6.8 item 8).
fn judge_forum(facts: &ChatFacts, destination: &Destination) -> Verdict {
    match &facts.chat {
        Ok(chat) => {
            if chat.kind != "supergroup" || chat.is_forum != Some(true) {
                return Verdict::Violation(Problem::NotAForum);
            }
        }
        Err(Fail::Forbidden | Fail::BotBlocked | Fail::NotFound) => {
            return Verdict::Violation(Problem::ChatUnreachable);
        }
        Err(Fail::Unsure) => return Verdict::Unsure,
    }
    match &facts.bot_member {
        Ok(member) => {
            if member.status != "administrator" && member.status != "creator" {
                return Verdict::Violation(Problem::NotAnAdministrator);
            }
            if member.can_manage_topics != Some(true) {
                return Verdict::Violation(Problem::MissingBotRight("can_manage_topics"));
            }
            if member.can_restrict_members != Some(true) {
                return Verdict::Violation(Problem::MissingBotRight("can_restrict_members"));
            }
        }
        Err(Fail::Forbidden | Fail::BotBlocked | Fail::NotFound) => {
            return Verdict::Violation(Problem::ChatUnreachable);
        }
        Err(Fail::Unsure) => return Verdict::Unsure,
    }
    match &facts.count {
        Ok(count) => {
            let allowed = 2_u32.saturating_add(
                u32::try_from(destination.allowed_extra_member_ids.len()).unwrap_or(u32::MAX),
            );
            if *count > allowed {
                return Verdict::Violation(Problem::TooManyMembers);
            }
        }
        Err(Fail::Forbidden | Fail::BotBlocked | Fail::NotFound) => {
            return Verdict::Violation(Problem::ChatUnreachable);
        }
        Err(Fail::Unsure) => return Verdict::Unsure,
    }
    let owner = destination.user.get();
    match facts.members.get(&owner) {
        Some(Ok(member)) => {
            if !member.is_in_chat() {
                return Verdict::Violation(Problem::OwnerNotInChat);
            }
        }
        Some(Err(Fail::Forbidden | Fail::BotBlocked | Fail::NotFound)) => {
            return Verdict::Violation(Problem::ChatUnreachable);
        }
        Some(Err(Fail::Unsure)) | None => return Verdict::Unsure,
    }
    Verdict::Good
}

/// The direct judgment (§R6.8 item 8).
fn judge_direct(facts: &ChatFacts) -> Verdict {
    match &facts.chat {
        Ok(chat) => {
            if chat.kind == "private" {
                Verdict::Good
            } else {
                Verdict::Violation(Problem::NotPrivate)
            }
        }
        Err(Fail::Forbidden | Fail::BotBlocked) => Verdict::Violation(Problem::Blocked),
        Err(Fail::NotFound) => Verdict::Violation(Problem::ChatUnreachable),
        Err(Fail::Unsure) => Verdict::Unsure,
    }
}
