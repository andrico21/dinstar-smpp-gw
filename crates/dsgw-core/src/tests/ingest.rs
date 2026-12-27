//! UpdateIngest tests (todo 31): every update that sends no SMS is one
//! `IngestUpdate` with the right reply, the stored offset and the reply
//! record (plan §R6.4, §R6.6).

use std::{
    error::Error,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use dsgw_store::{
    Command as StoreCommand, CommandResult, InboundRecord, IngestOutcome, OutboundRecord,
    OutboundState, StoreError, StoreHandle, TgOutboxRecord,
};
use dsgw_telegram::{Chat, Message, Update, User};
use jiff::Timestamp;
use uuid::Uuid;

use super::{OWNER, PipelineFixture, SECOND, ScriptedStore, advance};
use crate::{
    config::LineId,
    inbound::StorePort,
    model::TransportState,
    telegram_ui::{LineStatus, UpdateIngest},
    transport::Shared,
};

/// A fixed [`LineStatus`]: every line reports the same state and bound
/// time.
#[derive(Debug)]
struct FixedStatus {
    /// The state every line reports.
    state: TransportState,
    /// The last bound time every line reports.
    bound: Option<Timestamp>,
}

impl LineStatus for FixedStatus {
    fn line_status(&self, _line: &LineId) -> (TransportState, Option<Timestamp>) {
        (self.state, self.bound)
    }
}

/// Builds the ingester on the fixture store and config.
fn ingest(fixture: &PipelineFixture) -> UpdateIngest {
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    )
}

/// Builds a text update from the owner in the owner's chat.
fn text_update(update_id: i64, message_id: i64, text: &str) -> Update {
    let mut update = Update::default();
    update.update_id = update_id;
    let mut message = Message::default();
    message.message_id = message_id;
    let mut chat = Chat::default();
    chat.id = OWNER;
    message.chat = chat;
    let mut from = User::default();
    from.id = OWNER;
    message.from = Some(from);
    message.text = Some(text.to_owned());
    update.message = Some(message);
    update
}

/// Reads every Telegram outbox row.
async fn outbox(fixture: &PipelineFixture) -> Result<Vec<TgOutboxRecord>, Box<dyn Error>> {
    let CommandResult::TgOutbox(rows) = fixture.port().send(StoreCommand::ListTgOutbox).await?
    else {
        return Err("ListTgOutbox answered otherwise".into());
    };
    Ok(rows)
}

/// Reads the stored Telegram offset.
async fn offset(fixture: &PipelineFixture) -> Result<Option<i64>, Box<dyn Error>> {
    let CommandResult::TgOffset(offset) = fixture.port().send(StoreCommand::TgOffset).await? else {
        return Err("TgOffset answered otherwise".into());
    };
    Ok(offset)
}

/// Reads every outbound row.
async fn rows(fixture: &PipelineFixture) -> Result<Vec<OutboundRecord>, Box<dyn Error>> {
    let CommandResult::OutboundRows(rows) = fixture
        .port()
        .send(StoreCommand::ListOutbound {
            now: Timestamp::now(),
        })
        .await?
    else {
        return Err("ListOutbound answered otherwise".into());
    };
    Ok(rows)
}

/// Builds a text update from `user` in `chat`, optionally a reply to
/// `reply_to` and a topic message in `thread`.
fn user_update(
    update_id: i64,
    message_id: i64,
    user: i64,
    chat: i64,
    reply_to: Option<i64>,
    thread: Option<i32>,
    text: &str,
) -> Update {
    let mut update = Update::default();
    update.update_id = update_id;
    let mut message = Message::default();
    message.message_id = message_id;
    let mut chat_object = Chat::default();
    chat_object.id = chat;
    message.chat = chat_object;
    let mut from = User::default();
    from.id = user;
    message.from = Some(from);
    message.text = Some(text.to_owned());
    if let Some(replied_id) = reply_to {
        let mut replied = Message::default();
        replied.message_id = replied_id;
        message.reply_to_message = Some(Box::new(replied));
    }
    if let Some(topic) = thread {
        message.message_thread_id = Some(topic);
        message.is_topic_message = Some(true);
    }
    update.message = Some(message);
    update
}

/// The conversation key bytes of `(line, remote)`: `line ++ [0x00] ++ remote`.
fn conv_key(line: &str, remote: &str) -> Vec<u8> {
    super::conversation_bytes(line, remote)
}

/// Creates the conversation `(line, remote)` owned by `owner` and maps
/// `chat`/`msg_id` (or `chat`/`topic_id`) to it.
async fn create_conversation(
    fixture: &PipelineFixture,
    owner: i64,
    line: &str,
    remote: &str,
    chat: i64,
    msg_id: i64,
    topic_id: Option<i32>,
) -> Result<(), Box<dyn Error>> {
    let CommandResult::Conversation(record) = fixture
        .port()
        .send(StoreCommand::ResolveConversation {
            line: line.to_owned(),
            remote: remote.to_owned(),
            owner,
        })
        .await?
    else {
        return Err("ResolveConversation answered otherwise".into());
    };
    assert_eq!(record.owner, owner, "the conversation is owned by {owner}");
    let key = conv_key(line, remote);
    match topic_id {
        Some(topic) => {
            let CommandResult::MapTgTopic = fixture
                .port()
                .send(StoreCommand::MapTgTopic {
                    chat,
                    topic_id: topic,
                    conversation: key,
                })
                .await?
            else {
                return Err("MapTgTopic answered otherwise".into());
            };
        }
        None => {
            let CommandResult::MapTgMessage = fixture
                .port()
                .send(StoreCommand::MapTgMessage {
                    chat,
                    msg_id,
                    conversation: key,
                })
                .await?
            else {
                return Err("MapTgMessage answered otherwise".into());
            };
        }
    }
    Ok(())
}

/// The outbound rows whose `tg_message` is one of `ids` (the rows made by
/// the ingest, not by the conversation helper).
fn rows_by_tg_message(rows: &[OutboundRecord], ids: &[i64]) -> Vec<OutboundRecord> {
    rows.iter()
        .filter(|row| ids.contains(&row.tg_message))
        .cloned()
        .collect()
}

/// A store port that inserts the conversation `(personal, +79994444444)`
/// for SECOND through the inner store before it forwards the FIRST
/// `CheckAndIncrement` (the owner race).
struct RaceStore {
    /// The inner store.
    inner: StoreHandle,
    /// Whether the race conversation was inserted.
    inserted: AtomicBool,
}

impl std::fmt::Debug for RaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RaceStore")
    }
}

impl StorePort for RaceStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = self.inner.clone();
        let inserted = &self.inserted;
        Box::pin(async move {
            if matches!(
                command,
                StoreCommand::CheckAndIncrement {
                    scopes: _,
                    limits: _,
                }
            ) && !inserted.swap(true, Ordering::SeqCst)
            {
                let CommandResult::Conversation(record) = inner
                    .send(StoreCommand::ResolveConversation {
                        line: "personal".to_owned(),
                        remote: "+79994444444".to_owned(),
                        owner: SECOND,
                    })
                    .await?
                else {
                    return Err(StoreError::Writer(
                        "ResolveConversation answered otherwise".to_owned(),
                    ));
                };
                assert_eq!(record.owner, SECOND, "the race conversation");
            }
            inner.send(command).await
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// Pins that an unknown user (999) gets no reply and no row, the offset
/// moves and the log names the unknown user without the message text.
#[tokio::test]
async fn ingest_unknown_user_moves_offset_without_reply() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    let mut update = text_update(7, 100, "secret text");
    let mut from = User::default();
    from.id = 999;
    let mut message = update.message.take().ok_or("message missing")?;
    message.from = Some(from);
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done, "the offset moves");
    assert!(
        outbox(&fixture).await?.is_empty(),
        "no reply for a stranger"
    );
    assert!(rows(&fixture).await?.is_empty(), "no row for a stranger");
    assert_eq!(offset(&fixture).await?, Some(8), "the offset moved");
    let log = capture.text();
    assert!(
        log.contains("unknown user"),
        "the log names the unknown user: {log}"
    );
    assert!(
        !log.contains("secret text"),
        "the log carries no text: {log}"
    );
    Ok(())
}

/// Pins that a bot sender and an update with only `update_id` ingest as
/// `None` with no reply and move the offset.
#[tokio::test]
async fn ingest_bot_and_empty_update_do_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut bot_update = text_update(11, 100, "/help");
    let mut bot = User::default();
    bot.is_bot = Some(true);
    let mut message = bot_update.message.take().ok_or("message missing")?;
    message.from = Some(bot);
    bot_update.message = Some(message);
    let outcome = ingest(&fixture).process(&bot_update).await?;
    assert_eq!(outcome, IngestOutcome::Done, "the bot update is Done");
    assert_eq!(offset(&fixture).await?, Some(12), "the offset moved");

    let mut bare = Update::default();
    bare.update_id = 20;
    let bare_outcome = ingest(&fixture).process(&bare).await?;
    assert_eq!(bare_outcome, IngestOutcome::Done, "the bare update is Done");
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(21), "the offset moved");
    Ok(())
}

/// Pins that an edited message answers `EditedMessage` and a message
/// without text answers `NoText`, each with the exact text.
#[tokio::test]
async fn ingest_edited_and_textless_reply() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut edited = text_update(31, 100, "/help");
    let message = edited.message.take().ok_or("message missing")?;
    edited.edited_message = Some(message);
    let outcome = ingest(&fixture).process(&edited).await?;
    assert_eq!(outcome, IngestOutcome::Done, "the edited update is Done");
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the edited reply is missing")?;
    assert_eq!(row.text, "Edits are not sent; send a new message");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(32));

    let mut textless = text_update(41, 101, "");
    let mut textless_message = textless.message.take().ok_or("message missing")?;
    textless_message.text = None;
    textless.message = Some(textless_message);
    let textless_outcome = ingest(&fixture).process(&textless).await?;
    assert_eq!(
        textless_outcome,
        IngestOutcome::Done,
        "the textless update is Done"
    );
    let textless_rows = outbox(&fixture).await?;
    let textless_row = textless_rows
        .last()
        .ok_or("the textless reply is missing")?;
    assert_eq!(
        textless_row.text,
        "Not sent: only text messages are supported"
    );
    assert_eq!(textless_row.reply_to, Some(101));
    assert_eq!(textless_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(42));
    Ok(())
}

/// Pins the exact `/whoami` text of the base config owner.
#[tokio::test]
async fn ingest_whoami_answers_the_settings() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(51, 100, "/whoami");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the whoami reply is missing")?;
    assert_eq!(
        row.text,
        "User id: 111111111\nLines: personal\nMay select a line: no\nAllowed prefixes: +7"
    );
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(52));
    Ok(())
}

/// Pins the `/lines` rows: bound without a time, connecting, and down
/// with the last bound time.
#[tokio::test]
async fn ingest_lines_reports_states() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(61, 100, "/lines");

    let bound = FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    };
    let bound_status: Arc<dyn LineStatus> = Arc::new(bound);
    let bound_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        bound_status,
        fixture.time_source(),
    );
    let bound_outcome = bound_ingester.process(&update).await?;
    assert_eq!(bound_outcome, IngestOutcome::Done);
    let bound_rows = outbox(&fixture).await?;
    let bound_row = bound_rows.first().ok_or("the lines reply is missing")?;
    assert_eq!(bound_row.text, "personal (Personal SIM): bound");
    assert_eq!(bound_row.reply_to, Some(100));
    assert_eq!(bound_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(62));

    let connecting = FixedStatus {
        state: TransportState::Connecting,
        bound: None,
    };
    let connecting_status: Arc<dyn LineStatus> = Arc::new(connecting);
    let connecting_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        connecting_status,
        fixture.time_source(),
    );
    let connecting_update = text_update(63, 101, "/lines");
    let connecting_outcome = connecting_ingester.process(&connecting_update).await?;
    assert_eq!(connecting_outcome, IngestOutcome::Done);
    let connecting_rows = outbox(&fixture).await?;
    let connecting_row = connecting_rows.last().ok_or("the lines reply is missing")?;
    assert_eq!(connecting_row.text, "personal (Personal SIM): connecting");
    assert_eq!(connecting_row.reply_to, Some(101));
    assert_eq!(connecting_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(64));

    let bound_at = Timestamp::from_second(1_800_000_000)?;
    let down = FixedStatus {
        state: TransportState::Disconnected,
        bound: Some(bound_at),
    };
    let down_status: Arc<dyn LineStatus> = Arc::new(down);
    let down_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(fixture.config.clone())),
        down_status,
        fixture.time_source(),
    );
    let down_update = text_update(65, 102, "/lines");
    let down_outcome = down_ingester.process(&down_update).await?;
    assert_eq!(down_outcome, IngestOutcome::Done);
    let down_rows = outbox(&fixture).await?;
    let down_row = down_rows.last().ok_or("the lines reply is missing")?;
    assert!(
        down_row
            .text
            .starts_with("personal (Personal SIM): down, last bound "),
        "the down row: {}",
        down_row.text
    );
    assert_eq!(down_row.reply_to, Some(102));
    assert_eq!(down_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(66));
    Ok(())
}

/// Pins that `/help@some_bot` answers the usage text, `/foo` answers the
/// unknown command with no row, and plain text answers the `/sms` hint.
#[tokio::test]
async fn ingest_commands_and_plain_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);

    let help = text_update(71, 100, "/help@some_bot");
    let outcome = ingester.process(&help).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let help_replies = outbox(&fixture).await?;
    let help_row = help_replies.first().ok_or("the help reply is missing")?;
    assert_eq!(
        help_row.text,
        "/sms <number> <text> - send an SMS\n\
/sms @<line-id> <number> <text> - send on another line\n\
/lines - lines of this chat\n\
/whoami - your settings\n\
/help - this text"
    );
    assert_eq!(help_row.reply_to, Some(100));
    assert_eq!(help_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(72));

    let foo = text_update(73, 101, "/foo +79991234567 hi");
    let foo_outcome = ingester.process(&foo).await?;
    assert_eq!(foo_outcome, IngestOutcome::Done);
    let foo_replies = outbox(&fixture).await?;
    let foo_row = foo_replies.last().ok_or("the foo reply is missing")?;
    assert_eq!(foo_row.text, "Unknown command. Send /help");
    assert_eq!(foo_row.reply_to, Some(101));
    assert_eq!(foo_row.chat, OWNER);
    let foo_outbound = rows(&fixture).await?;
    assert!(foo_outbound.is_empty(), "no outbound row: {foo_outbound:?}");
    assert_eq!(offset(&fixture).await?, Some(74));

    let hello = text_update(75, 102, "hello");
    let hello_outcome = ingester.process(&hello).await?;
    assert_eq!(hello_outcome, IngestOutcome::Done);
    let hello_rows = outbox(&fixture).await?;
    let hello_row = hello_rows.last().ok_or("the hello reply is missing")?;
    assert_eq!(
        hello_row.text,
        "Use /sms <number> <text>, or reply to a message"
    );
    assert_eq!(hello_row.reply_to, Some(102));
    assert_eq!(hello_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(76));
    Ok(())
}

/// Pins that `/whoami` in a chat that is not a destination of the user
/// answers `ChatNotDestination`.
#[tokio::test]
async fn ingest_whoami_in_foreign_chat_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(81, 100, "/whoami");
    let mut message = update.message.take().ok_or("message missing")?;
    let mut chat = Chat::default();
    chat.id = -100;
    message.chat = chat;
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the denial reply is missing")?;
    assert_eq!(row.text, "This chat is not bound to you");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, -100);
    assert_eq!(offset(&fixture).await?, Some(82));
    Ok(())
}

/// Pins that `message_thread_id` becomes the reply thread only when
/// `is_topic_message` is true.
#[tokio::test]
async fn ingest_thread_only_for_topic_messages() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(91, 100, "/help");
    let mut message = update.message.take().ok_or("message missing")?;
    message.message_thread_id = Some(5);
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let rows = outbox(&fixture).await?;
    let row = rows.first().ok_or("the reply is missing")?;
    assert_eq!(row.thread, None, "a thread id without a topic is dropped");
    assert_eq!(row.reply_to, Some(100));
    assert_eq!(row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(92));

    let mut topic_update = text_update(93, 101, "/help");
    let mut topic_message = topic_update.message.take().ok_or("message missing")?;
    topic_message.message_thread_id = Some(5);
    topic_message.is_topic_message = Some(true);
    topic_update.message = Some(topic_message);
    let topic_outcome = ingest(&fixture).process(&topic_update).await?;
    assert_eq!(topic_outcome, IngestOutcome::Done);
    let topic_rows = outbox(&fixture).await?;
    let topic_row = topic_rows.last().ok_or("the reply is missing")?;
    assert_eq!(
        topic_row.thread,
        Some(5),
        "a topic message keeps its thread"
    );
    assert_eq!(topic_row.reply_to, Some(101));
    assert_eq!(topic_row.chat, OWNER);
    assert_eq!(offset(&fixture).await?, Some(94));
    Ok(())
}

/// Fails `IngestUpdate` commands (the scripted store predicate).
fn fails_ingest(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::IngestUpdate {
            offset: _,
            action: _,
            tg_replies: _,
        }
    )
}

/// Fails `CheckAndIncrement` commands (the scripted store predicate).
fn fails_rate_check(command: &StoreCommand) -> bool {
    matches!(
        command,
        StoreCommand::CheckAndIncrement {
            scopes: _,
            limits: _,
        }
    )
}

/// Pins that `/sms +79991234567 hello  world\nline 2` inserts exactly one
/// Pending row with the data of this message, an empty outbox and the moved
/// offset.
#[tokio::test]
async fn ingest_sms_inserts_one_row() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(101, 42, "/sms +79991234567 hello  world\nline 2");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    assert_eq!(outbound.len(), 1, "exactly one row");
    let row = outbound.first().ok_or("the outbound row is missing")?;
    assert_eq!(row.destination, "+79991234567");
    assert_eq!(row.line, "personal");
    assert_eq!(row.user, OWNER);
    assert_eq!(row.chat, OWNER);
    assert_eq!(row.tg_message, 42);
    assert_eq!(row.text, "hello  world\nline 2");
    assert_eq!(row.state, OutboundState::Pending);
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(102));
    Ok(())
}

/// Pins that the same `/sms` update twice inserts once and answers
/// `Duplicate` the second time, with one row.
#[tokio::test]
async fn ingest_sms_duplicate_is_not_inserted_twice() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let update = text_update(103, 43, "/sms +79991234567 hi");
    let first = ingester.process(&update).await?;
    assert_eq!(first, IngestOutcome::Inserted);
    let second = ingester.process(&update).await?;
    assert_eq!(second, IngestOutcome::Duplicate);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that `/sms @work ...` without `may_select_line` answers
/// `LineSelectionDisabled` with the exact text and inserts no row.
#[tokio::test]
async fn ingest_sms_line_selection_disabled() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = text_update(105, 44, "/sms @work +79991234567 hi");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "Line selection is not enabled for you");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the `/sms` usage and bad-number denials: the exact texts, no rows.
#[tokio::test]
async fn ingest_sms_usage_and_bad_number() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    let cases = [
        (501, 500, "/sms", "Usage: /sms <number> <text>"),
        (503, 502, "/sms +79991234567", "Usage: /sms <number> <text>"),
        (
            505,
            504,
            "/sms +7 999 1234567 hi",
            "Not a valid number: \"+7\"",
        ),
    ];
    for (update_id, message_id, text, expected) in cases {
        let update = text_update(update_id, message_id, text);
        let outcome = ingester.process(&update).await?;
        assert_eq!(outcome, IngestOutcome::Done);
        let replies = outbox(&fixture).await?;
        let reply = replies.last().ok_or("the denial reply is missing")?;
        assert_eq!(reply.text, expected);
        assert_eq!(reply.reply_to, Some(message_id));
    }
    assert!(rows(&fixture).await?.is_empty(), "no rows");
    Ok(())
}

/// Pins that `/sms` in a chat that is not a destination answers
/// `ChatNotDestination` and inserts no row.
#[tokio::test]
async fn ingest_sms_foreign_chat_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let mut update = text_update(511, 510, "/sms +79991234567 hi");
    let mut message = update.message.take().ok_or("message missing")?;
    let mut chat = Chat::default();
    chat.id = -100;
    message.chat = chat;
    update.message = Some(message);
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the per-minute rate limit: six `/sms` give five rows and the sixth
/// answers `RateLimitPerMinute`; after `advance(&fixture, 60)` the seventh
/// is inserted.
#[tokio::test]
async fn ingest_sms_rate_limit_per_minute() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let ingester = ingest(&fixture);
    for index in 0..6 {
        let update = text_update(601 + index, 701 + index, "/sms +79991234567 hi");
        let outcome = ingester.process(&update).await?;
        if index < 5 {
            assert_eq!(outcome, IngestOutcome::Inserted);
        } else {
            assert_eq!(outcome, IngestOutcome::Done);
        }
    }
    assert_eq!(rows(&fixture).await?.len(), 5, "five rows");
    let replies = outbox(&fixture).await?;
    let last = replies.last().ok_or("the rate limit reply is missing")?;
    assert_eq!(last.text, "Rate limit: too many messages per minute");
    advance(&fixture, 60);
    let seventh = text_update(610, 710, "/sms +79991234567 hi");
    let outcome = ingester.process(&seventh).await?;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 6, "six rows");
    Ok(())
}

/// Pins the audit privacy of `/sms`: one `sms_send_attempt` and one
/// `sms_send_denied`, the masked number twice, the text and the full number
/// never.
#[tokio::test]
async fn ingest_sms_audit_masks_destination_and_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    let update = text_update(801, 800, "/sms +79991234567 sekret");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Inserted);

    let mut denied_config = fixture.config.clone();
    denied_config.users[0].allowed_destination_prefixes = vec!["+56".to_owned()];
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let denied_ingester = UpdateIngest::new(
        fixture.port(),
        Arc::new(Shared::new(denied_config)),
        status,
        fixture.time_source(),
    );
    let denied_update = text_update(803, 802, "/sms +79991234567 sekret");
    let denied_outcome = denied_ingester.process(&denied_update).await?;
    assert_eq!(denied_outcome, IngestOutcome::Done);

    let log = capture.text();
    assert_eq!(log.matches("sms_send_attempt").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("+7********67").count(), 2, "{log}");
    assert!(!log.contains("sekret"), "no text: {log}");
    assert!(!log.contains("79991234567"), "no full number: {log}");
    Ok(())
}

/// Pins that a denied `/sms` logs one `sms_send_denied` without the message
/// text.
#[tokio::test]
async fn ingest_sms_denied_audit_has_no_text() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    let update = text_update(811, 810, "/sms sekret words here");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let log = capture.text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert!(!log.contains("sekret"), "no text: {log}");
    Ok(())
}

/// Pins that a failing `IngestUpdate` leaves `process` as Err with no row,
/// no reply, the old offset and no audit; the second call inserts one row.
#[tokio::test]
async fn ingest_sms_store_failure_is_not_swallowed() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(fails_ingest);
    let scripted_port: Arc<ScriptedStore> = Arc::clone(&scripted);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        scripted_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = text_update(821, 820, "/sms +79991234567 hi");
    let failed = ingester.process(&update).await;
    assert!(failed.is_err(), "the store error leaves");
    assert_eq!(scripted.failures_left(), 0, "the failure was used");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    assert!(outbox(&fixture).await?.is_empty(), "no reply");
    assert_eq!(offset(&fixture).await?, Some(0), "the offset did not move");
    let log = capture.text();
    assert!(!log.contains("sms_send_attempt"), "no audit: {log}");
    let outcome = ingester.process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that a failing `CheckAndIncrement` leaves `process` as Err with no
/// row; the second call inserts one row.
#[tokio::test]
async fn ingest_sms_rate_check_failure_is_not_swallowed() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(fails_rate_check);
    let scripted_port: Arc<ScriptedStore> = Arc::clone(&scripted);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        scripted_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = text_update(831, 830, "/sms +79991234567 hi");
    let failed = ingester.process(&update).await;
    assert!(failed.is_err(), "the store error leaves");
    assert_eq!(scripted.failures_left(), 0, "the failure was used");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let outcome = ingester.process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Inserted);
    assert_eq!(rows(&fixture).await?.len(), 1, "one row");
    Ok(())
}

/// Pins that a reply to a mapped message goes to the number of its own
/// conversation: two conversations, one reply to each, one row per reply
/// with the exact destination and text.
#[tokio::test]
async fn ingest_reply_to_message_targets_its_conversation() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "+79991111111", OWNER, 71, None).await?;
    create_conversation(&fixture, OWNER, "personal", "+79992222222", OWNER, 72, None).await?;
    let ingester = ingest(&fixture);
    let first = user_update(901, 100, OWNER, OWNER, Some(71), None, "answer one");
    let first_outcome = ingester.process(&first).await?;
    assert_eq!(first_outcome, IngestOutcome::Inserted);
    let second = user_update(903, 101, OWNER, OWNER, Some(72), None, "answer two");
    let second_outcome = ingester.process(&second).await?;
    assert_eq!(second_outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    let made = rows_by_tg_message(&outbound, &[100, 101]);
    assert_eq!(made.len(), 2, "exactly two rows: {made:?}");
    let first_row = made
        .iter()
        .find(|row| row.tg_message == 100)
        .ok_or("the reply to 71 is missing")?;
    assert_eq!(first_row.destination, "+79991111111");
    assert_eq!(first_row.text, "answer one");
    assert_eq!(first_row.line, "personal");
    assert_eq!(first_row.user, OWNER);
    let second_row = made
        .iter()
        .find(|row| row.tg_message == 101)
        .ok_or("the reply to 72 is missing")?;
    assert_eq!(second_row.destination, "+79992222222");
    assert_eq!(second_row.text, "answer two");
    assert_eq!(offset(&fixture).await?, Some(904));
    Ok(())
}

/// Pins that a topic message goes to the number of its conversation, even
/// when its `reply_to_message` points to an unknown message.
#[tokio::test]
async fn ingest_topic_message_targets_its_conversation() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(
        &fixture,
        OWNER,
        "personal",
        "+79991111111",
        OWNER,
        0,
        Some(5),
    )
    .await?;
    create_conversation(
        &fixture,
        OWNER,
        "personal",
        "+79992222222",
        OWNER,
        0,
        Some(6),
    )
    .await?;
    let ingester = ingest(&fixture);
    let first = user_update(911, 100, OWNER, OWNER, Some(999), Some(5), "topic one");
    let first_outcome = ingester.process(&first).await?;
    assert_eq!(first_outcome, IngestOutcome::Inserted);
    let second = user_update(913, 101, OWNER, OWNER, Some(999), Some(6), "topic two");
    let second_outcome = ingester.process(&second).await?;
    assert_eq!(second_outcome, IngestOutcome::Inserted);
    let outbound = rows(&fixture).await?;
    let made = rows_by_tg_message(&outbound, &[100, 101]);
    assert_eq!(made.len(), 2, "exactly two rows: {made:?}");
    let first_row = made
        .iter()
        .find(|row| row.tg_message == 100)
        .ok_or("the topic 5 row is missing")?;
    assert_eq!(first_row.destination, "+79991111111");
    assert_eq!(first_row.text, "topic one");
    let second_row = made
        .iter()
        .find(|row| row.tg_message == 101)
        .ok_or("the topic 6 row is missing")?;
    assert_eq!(second_row.destination, "+79992222222");
    assert_eq!(second_row.text, "topic two");
    Ok(())
}

/// Pins that the same message id in another chat finds no conversation:
/// the reply is `ChatNotDestination` and no row is made.
#[tokio::test]
async fn ingest_reply_in_another_chat_finds_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "+79991111111", OWNER, 71, None).await?;
    let update = user_update(921, 100, OWNER, -100, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the reply is missing")?;
    assert_eq!(reply.text, "This chat is not bound to you");
    assert_eq!(reply.chat, -100);
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins that a reply to an unknown message answers the `/sms` hint and
/// makes no row.
#[tokio::test]
async fn ingest_reply_to_unknown_message_uses_sms_hint() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let update = user_update(931, 100, OWNER, OWNER, Some(77), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the reply is missing")?;
    assert_eq!(
        reply.text,
        "Use /sms <number> <text>, or reply to a message"
    );
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins that `/sms` to the number of a conversation of SECOND is denied
/// with `ConversationOwnerMismatch`: one denial reply, no row, one
/// `sms_send_denied`.
#[tokio::test]
async fn ingest_sms_foreign_conversation_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    create_conversation(&fixture, SECOND, "personal", "+79993333333", OWNER, 0, None).await?;
    let update = user_update(941, 100, OWNER, OWNER, None, None, "/sms +79993333333 hi");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let log = capture.text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    Ok(())
}

/// Pins that a reply to a message of a conversation of SECOND is denied
/// with `ConversationOwnerMismatch`.
#[tokio::test]
async fn ingest_reply_to_foreign_conversation_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    create_conversation(
        &fixture,
        SECOND,
        "personal",
        "+79993333333",
        OWNER,
        71,
        None,
    )
    .await?;
    let update = user_update(951, 100, OWNER, OWNER, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    let log = capture.text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    Ok(())
}

/// Pins that a reply to a message of a conversation whose remote is
/// alphanumeric answers `NotReplyable`.
#[tokio::test]
async fn ingest_reply_to_alphanumeric_sender_cannot_receive() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    create_conversation(&fixture, OWNER, "personal", "MYBANK", OWNER, 71, None).await?;
    let update = user_update(961, 100, OWNER, OWNER, Some(71), None, "answer");
    let outcome = ingest(&fixture).process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done);
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This sender cannot receive replies");
    assert!(rows(&fixture).await?.is_empty(), "no row");
    Ok(())
}

/// Pins the owner race: the conversation of the target appears after the
/// lookup, so the `/sms` is denied with `ConversationOwnerMismatch`, the
/// outcome is Done, no row of OWNER, one `sms_send_denied`, no
/// `sms_send_attempt`, and the offset moves.
#[tokio::test]
async fn ingest_sms_owner_race_is_denied() -> Result<(), Box<dyn Error>> {
    let fixture = PipelineFixture::new();
    let capture = super::LogCapture::start();
    let race = Arc::new(RaceStore {
        inner: fixture.handle.clone(),
        inserted: AtomicBool::new(false),
    });
    let race_port: Arc<RaceStore> = Arc::clone(&race);
    let status: Arc<dyn LineStatus> = Arc::new(FixedStatus {
        state: TransportState::Bound { tlvs_allowed: true },
        bound: None,
    });
    let ingester = UpdateIngest::new(
        race_port,
        Arc::new(Shared::new(fixture.config.clone())),
        status,
        fixture.time_source(),
    );
    let update = user_update(971, 100, OWNER, OWNER, None, None, "/sms +79994444444 hi");
    let outcome = ingester.process(&update).await?;
    assert_eq!(outcome, IngestOutcome::Done, "the race is committed");
    assert!(race.inserted.load(Ordering::SeqCst), "the race ran");
    let replies = outbox(&fixture).await?;
    let reply = replies.first().ok_or("the denial reply is missing")?;
    assert_eq!(reply.text, "This conversation belongs to another user");
    let outbound = rows(&fixture).await?;
    assert!(
        rows_by_tg_message(&outbound, &[100]).is_empty(),
        "no row of OWNER: {outbound:?}"
    );
    let log = capture.text();
    assert_eq!(log.matches("sms_send_denied").count(), 1, "{log}");
    assert_eq!(log.matches("sms_send_attempt").count(), 0, "{log}");
    assert_eq!(offset(&fixture).await?, Some(972));
    Ok(())
}
