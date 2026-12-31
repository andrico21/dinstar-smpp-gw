//! Membership guard tests (todo 32): the startup checks and `check_all`
//! over a `FakeBotApi` with its own fake clock (plan §R6.8-§R6.9).

use std::{
    error::Error,
    sync::Arc,
    time::{Duration, Instant},
};

use dsgw_observe::Metrics;
use dsgw_store::{Command as StoreCommand, CommandResult, InboundState};
use dsgw_telegram::{Chat, ChatMember, ChatMemberUpdated, User};
use dsgw_testkit::ScriptedResponse;
use serde_json::json;
use tokio::{
    sync::{mpsc, watch},
    time::{interval, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{
    LINE_ID, OWNER, PipelineFixture, assert_deliver_count, base_valid,
    ingest::{ingest, test_waits},
    line_id, owner_id, send_sms,
    telegram::{TgFixture, run_outbox},
    wait_rows,
};
use crate::{
    fakes::{FakeMessenger, MessengerCall},
    guard::{Guard, GuardError},
    messenger::Messenger,
    model::{ChatMode, Destination, DestinationKey},
    paused::PausedDestinations,
    telegram_ui::IngestLinks,
    transport::Shared,
};

/// The bot id the fake `getMe` answers (the guard reads it as `bot_id`).
const BOT_ID: i64 = 42;

/// The first forum chat id of the tests.
const FORUM: i64 = -1_001_234_567_890;

/// The second forum chat id of the tests.
const FORUM2: i64 = -1_001_234_567_891;

/// The stranger user id of the tests.
const STRANGER: i64 = 333_333_333;

/// The hang guard of every test (10 s).
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds a `ChatMemberUpdated` for `user` in `chat` with the given status.
fn member_change(chat: i64, user: i64, status: &str) -> ChatMemberUpdated {
    let mut change = ChatMemberUpdated::default();
    let mut chat_object = Chat::default();
    chat_object.id = chat;
    chat_object.kind = "supergroup".to_owned();
    chat_object.title = Some("Forum".to_owned());
    chat_object.is_forum = Some(true);
    change.chat = chat_object;
    let mut user_object = User::default();
    user_object.id = user;
    user_object.first_name = "user".to_owned();
    user_object.is_bot = Some(false);
    change.from = user_object.clone();
    let mut new_member = ChatMember::default();
    new_member.status = status.to_owned();
    new_member.user = user_object.clone();
    change.new_chat_member = new_member;
    let mut old_member = ChatMember::default();
    old_member.status = "left".to_owned();
    old_member.user = user_object;
    change.old_chat_member = old_member;
    change
}

/// The methods of the recorded requests, in arrival order.
fn methods(api: &dsgw_testkit::FakeBotApi) -> Vec<String> {
    api.requests()
        .iter()
        .map(|request| request.method.clone())
        .collect()
}

/// Builds a config whose only destination is the forum `chat`.
fn forum_config(chat: i64, extras: Vec<crate::config::TgUserId>) -> crate::config::ValidConfig {
    let mut config = base_valid();
    config.destinations = vec![Destination {
        user: owner_id(),
        line: line_id(),
        chat_id: chat,
        mode: ChatMode::Forum,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: extras,
    }];
    config
}

/// Builds a config whose only destination is the forum `chat` of the
/// shared-chat test: `user` owns it, the chat is shared and every user of
/// the chat is an allowed extra member.
fn shared_forum_config(chat: i64, user: crate::config::TgUserId) -> crate::config::ValidConfig {
    let mut config = base_valid();
    config.destinations = vec![
        Destination {
            user: owner_id(),
            line: line_id(),
            chat_id: chat,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: true,
            allowed_extra_member_ids: vec![user],
        },
        Destination {
            user,
            line: line_id(),
            chat_id: chat,
            mode: ChatMode::Forum,
            default_for_chat: false,
            allow_shared_chat: true,
            allowed_extra_member_ids: vec![user],
        },
    ];
    config
}

/// Builds a config whose destinations are the two forum chats.
fn two_forum_config() -> crate::config::ValidConfig {
    let mut config = base_valid();
    config.destinations = vec![
        Destination {
            user: owner_id(),
            line: line_id(),
            chat_id: FORUM,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: false,
            allowed_extra_member_ids: Vec::new(),
        },
        Destination {
            user: owner_id(),
            line: line_id(),
            chat_id: FORUM2,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: false,
            allowed_extra_member_ids: Vec::new(),
        },
    ];
    config
}

/// Builds a guard over `tg.bot` with the given config, registry, messenger
/// and metrics.
///
/// # Errors
///
/// Propagates the [`Guard::start`] errors.
async fn guard_with(
    tg: &TgFixture,
    config: crate::config::ValidConfig,
    paused: PausedDestinations,
    messenger: Arc<FakeMessenger>,
    metrics: Arc<Metrics>,
) -> Result<Guard, GuardError> {
    let view = Arc::new(Shared::new(config));
    let dyn_messenger: Arc<dyn Messenger> = messenger;
    Guard::start(Arc::clone(&tg.bot), view, paused, dyn_messenger, metrics).await
}

/// The rendered `dsgw_destination_paused` line of `line`.
fn paused_gauge(metrics: &Metrics, line: &str) -> String {
    let text = metrics.encode_text().unwrap_or_else(|_| unreachable!());
    text.lines()
        .find(|entry| {
            entry.starts_with("dsgw_destination_paused")
                && entry.contains(&format!("line=\"{line}\""))
        })
        .unwrap_or_else(|| unreachable!())
        .to_owned()
}

/// The number of `NotifyPaused` calls of `messenger`.
fn notice_count(messenger: &FakeMessenger) -> usize {
    messenger
        .calls()
        .iter()
        .filter(|call| matches!(call, MessengerCall::NotifyPaused { destination: _ }))
        .count()
}

/// The `dsgw_destination_paused` value of `line` as a number; 0 when the
/// family has no sample for the line yet.
fn paused_gauge_value(metrics: &Metrics, line: &str) -> i64 {
    let text = metrics.encode_text().unwrap_or_else(|_| unreachable!());
    text.lines()
        .find(|entry| {
            entry.starts_with("dsgw_destination_paused")
                && entry.contains(&format!("line=\"{line}\""))
        })
        .map_or(0, |entry| {
            entry
                .rsplit_once(' ')
                .and_then(|(_, value)| value.parse::<i64>().ok())
                .unwrap_or_else(|| unreachable!())
        })
}

/// The paused key of the forum chat `chat` (the base line and owner).
fn forum_key(chat: i64) -> DestinationKey {
    DestinationKey {
        user: owner_id(),
        line: line_id(),
        chat_id: chat,
    }
}

/// The paused key of the direct chat `chat` (the base line and owner).
fn direct_key(chat: i64) -> DestinationKey {
    DestinationKey {
        user: owner_id(),
        line: line_id(),
        chat_id: chat,
    }
}

/// (a) A forum chat with member count 3 and no extra ids: the start is Ok,
/// the destination is paused, the gauge is 1 and exactly one paused notice
/// is posted.
#[tokio::test(start_paused = true)]
async fn guard_forum_count_three_without_extras_pauses() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 1"),
        "the gauge must be 1: {}",
        paused_gauge(&metrics, LINE_ID)
    );
    assert_eq!(notice_count(&messenger), 1, "exactly one paused notice");
    Ok(())
}

/// (a) A forum chat with member count 3 and one extra id: the destination
/// is not paused and the gauge is 0.
#[tokio::test(start_paused = true)]
async fn guard_forum_count_three_with_extra_id_is_not_paused() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let extra = OWNER
        .to_string()
        .parse::<crate::config::TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, vec![extra]),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must not be paused"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 0"),
        "the gauge must be 0: {}",
        paused_gauge(&metrics, LINE_ID)
    );
    assert_eq!(notice_count(&messenger), 0, "no paused notice");
    Ok(())
}

/// (b) The bot lacks `can_restrict_members`: the start fails with
/// `MissingBotRight("can_restrict_members", chat)`.
#[tokio::test(start_paused = true)]
async fn guard_missing_can_restrict_members_is_a_named_error() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member(
        FORUM,
        BOT_ID,
        json!({
            "status": "administrator",
            "user": { "id": BOT_ID, "first_name": "bot", "is_bot": true },
            "can_manage_topics": true,
        }),
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let started = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused,
        Arc::clone(&messenger),
        metrics,
    )
    .await;
    assert_eq!(
        started.err(),
        Some(GuardError::MissingBotRight("can_restrict_members", FORUM)),
        "the start must name the missing right"
    );
    Ok(())
}

/// Pins the bot status check: the bot is only a `member` of the forum
/// (not `administrator`, not `creator`): the start fails with exactly
/// `NotAnAdministrator(chat)`, the destination is not paused and the gauge
/// stays 0.
#[tokio::test(start_paused = true)]
async fn guard_bot_not_administrator_is_a_named_error() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member(
        FORUM,
        BOT_ID,
        json!({
            "status": "member",
            "user": { "id": BOT_ID, "first_name": "bot", "is_bot": true },
        }),
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let started = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused,
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    assert_eq!(
        started.err(),
        Some(GuardError::NotAnAdministrator(FORUM)),
        "the start must name the bot as not an administrator"
    );
    assert_eq!(
        paused_gauge_value(&metrics, LINE_ID),
        0,
        "the gauge must stay 0"
    );
    Ok(())
}

/// Pins the accepted `creator` status: the bot is the `creator` of the
/// forum with both rights and the member count is 2: the start succeeds,
/// the destination is not paused and the gauge is 0.
#[tokio::test(start_paused = true)]
async fn guard_bot_creator_is_not_a_violation() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member(
        FORUM,
        BOT_ID,
        json!({
            "status": "creator",
            "user": { "id": BOT_ID, "first_name": "bot", "is_bot": true },
            "can_manage_topics": true,
            "can_restrict_members": true,
        }),
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must not be paused"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 0"),
        "the gauge must be 0: {}",
        paused_gauge(&metrics, LINE_ID)
    );
    assert_eq!(notice_count(&messenger), 0, "no paused notice");
    Ok(())
}

/// (d) A direct chat whose `getChat` answers 403 "bot was blocked by the
/// user": the destination is paused and no notice is posted (a direct chat
/// never posts one).
#[tokio::test(start_paused = true)]
async fn guard_direct_chat_blocked_is_paused_without_notice() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.private_fixture(OWNER);
    tg.api.script_response(
        "getChat",
        ScriptedResponse::Forbidden {
            description: "Forbidden: bot was blocked by the user".to_owned(),
        },
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        base_valid(),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&direct_key(OWNER)),
        "the destination must be paused"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 1"),
        "the gauge must be 1"
    );
    assert_eq!(notice_count(&messenger), 0, "a direct chat posts no notice");
    Ok(())
}

/// (e) A forum destination whose `getChat` is not a forum supergroup: the
/// start fails with `NotAForum(chat)`.
#[tokio::test(start_paused = true)]
async fn guard_not_a_forum_is_a_named_error() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.set_chat(
        FORUM,
        json!({
            "id": FORUM,
            "type": "supergroup",
            "title": "Forum",
            "is_forum": false,
        }),
    );
    tg.api.set_member_count(FORUM, 2);
    tg.api.set_member(
        FORUM,
        BOT_ID,
        json!({
            "status": "administrator",
            "user": { "id": BOT_ID, "first_name": "bot", "is_bot": true },
            "can_manage_topics": true,
            "can_restrict_members": true,
        }),
    );
    tg.api.set_member(
        FORUM,
        OWNER,
        json!({ "status": "member", "user": { "id": OWNER, "first_name": "user" } }),
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let started = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused,
        Arc::clone(&messenger),
        metrics,
    )
    .await;
    assert_eq!(started.err(), Some(GuardError::NotAForum(FORUM)));
    Ok(())
}

/// (f) The member count is 2 again: `check_all` resumes the destination and
/// an SMS the real `DeliveryWorker` holds is delivered exactly once.
#[tokio::test(start_paused = true)]
async fn guard_resume_delivers_a_held_sms_once() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let fixture = &tg.fixture;
    tg.api.private_fixture(OWNER);
    tg.api.script_response(
        "getChat",
        ScriptedResponse::Forbidden {
            description: "Forbidden: bot was blocked by the user".to_owned(),
        },
    );
    let paused: PausedDestinations = (*fixture.paused).clone();
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        fixture.config.clone(),
        paused.clone(),
        Arc::clone(&fixture.messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&direct_key(OWNER)),
        "the destination must be paused before the SMS"
    );

    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let held = wait_rows(fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Held)
    })
    .await;
    assert_eq!(held.len(), 1, "the SMS must be held while paused");
    assert_deliver_count(fixture, 0, "no delivery while paused").await;

    // The user unblocked the bot: `getChat` answers private again.
    tg.api.script_response(
        "getChat",
        ScriptedResponse::Fixed {
            body: json!({
                "ok": true,
                "result": { "id": OWNER, "type": "private", "first_name": "user" },
            }),
            status: 200_u16,
        },
    );
    started_guard.check_all().await;
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must be resumed"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 0"),
        "the gauge must be 0 after the resume"
    );

    let delivered = wait_rows(fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(delivered.len(), 1, "the held SMS must be delivered");
    assert_deliver_count(fixture, 1, "the SMS is delivered exactly once").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// (g) `getChatMemberCount` answers 500: a paused destination stays paused
/// and a running one keeps running (an unclear answer changes nothing).
#[tokio::test(start_paused = true)]
async fn guard_unclear_count_changes_nothing() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    tg.api.forum_fixture(FORUM2, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM2, 2);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        two_forum_config(),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "FORUM must be paused"
    );
    assert!(
        !started_guard.paused_keys().contains(&forum_key(FORUM2)),
        "FORUM2 must run"
    );

    tg.api.script_sequence(
        "getChatMemberCount",
        vec![
            ScriptedResponse::ServerError {
                description: "Bad Gateway".to_owned(),
            },
            ScriptedResponse::ServerError {
                description: "Bad Gateway".to_owned(),
            },
        ],
    );
    started_guard.check_all().await;
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the paused destination must stay paused"
    );
    assert!(
        !started_guard.paused_keys().contains(&forum_key(FORUM2)),
        "the running destination must keep running"
    );
    Ok(())
}

/// (h) Ten checks with the same violation: exactly one paused notice.
#[tokio::test(start_paused = true)]
async fn guard_ten_checks_post_one_notice() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    for _ in 0..9 {
        started_guard.check_all().await;
    }
    assert_eq!(notice_count(&messenger), 1, "one notice for ten checks");
    Ok(())
}

/// Pins the per-line gauge: two forum destinations on one line, one
/// violated at the start: the gauge is 1 while any destination of the line
/// is paused; after the violation is fixed and `check_all` runs, it is 0.
#[tokio::test(start_paused = true)]
async fn guard_gauge_is_one_while_any_destination_of_the_line_is_paused()
-> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    tg.api.forum_fixture(FORUM2, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM2, 2);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        two_forum_config(),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 1"),
        "the gauge must be 1: {}",
        paused_gauge(&metrics, LINE_ID)
    );
    tg.api.set_member_count(FORUM, 2);
    started_guard.check_all().await;
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 0"),
        "the gauge must be 0: {}",
        paused_gauge(&metrics, LINE_ID)
    );
    Ok(())
}

/// Pins the second notice: a forum chat violated at the start posts one
/// notice; after the chat is good again and violated once more, the next
/// `check_all` posts a second notice.
#[tokio::test(start_paused = true)]
async fn guard_second_incident_posts_a_second_notice() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert_eq!(notice_count(&messenger), 1, "the start posts one notice");
    tg.api.set_member_count(FORUM, 2);
    started_guard.check_all().await;
    assert_eq!(
        notice_count(&messenger),
        1,
        "the good check posts no notice"
    );
    tg.api.set_member_count(FORUM, 3);
    started_guard.check_all().await;
    assert_eq!(
        notice_count(&messenger),
        2,
        "the second incident posts a second notice"
    );
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused"
    );
    Ok(())
}

/// Pins the shared chat: two destinations of one chat, one owned by the
/// second user; when the second user leaves, only the key of the second
/// user is paused (the first user's key stays running).
#[tokio::test(start_paused = true)]
async fn guard_shared_chat_checks_every_owner() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let second = 444_444_444_i64
        .to_string()
        .parse::<crate::config::TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        shared_forum_config(FORUM, second),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    tg.api.set_member(
        FORUM,
        444_444_444,
        json!({ "status": "left", "user": { "id": 444_444_444, "first_name": "user" } }),
    );
    started_guard.check_all().await;
    let second_key = DestinationKey {
        user: second,
        line: line_id(),
        chat_id: FORUM,
    };
    assert!(
        started_guard.paused_keys().contains(&second_key),
        "the key of the second user must be paused"
    );
    assert!(
        !started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the key of the first user must stay running"
    );
    Ok(())
}

/// (i) Two forum chats, one violated: only the violated one is paused.
#[tokio::test(start_paused = true)]
async fn guard_two_forum_chats_only_the_violated_is_paused() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    tg.api.forum_fixture(FORUM2, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM2, 2);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        two_forum_config(),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the violated chat must be paused"
    );
    assert!(
        !started_guard.paused_keys().contains(&forum_key(FORUM2)),
        "the good chat must run"
    );
    Ok(())
}

/// (i) The owner has left the chat: the destination is paused with
/// `OwnerNotInChat`.
#[tokio::test(start_paused = true)]
async fn guard_owner_left_pauses() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 2);
    tg.api.set_member(
        FORUM,
        OWNER,
        json!({ "status": "left", "user": { "id": OWNER, "first_name": "user" } }),
    );
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused"
    );
    assert!(
        paused_gauge(&metrics, LINE_ID).ends_with(" 1"),
        "the gauge must be 1"
    );
    Ok(())
}

/// (c) A stranger joins (member count 3): the requests are
/// `banChatMember`, then `unbanChatMember` with `only_if_banned` true,
/// then `getChat` again, in this order; the destination is running
/// afterwards and no notice is posted.
#[tokio::test(start_paused = true)]
async fn guard_stranger_join_is_banned_and_unbanned() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused before the join"
    );

    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "member"))
        .await;

    let methods = methods(&tg.api);
    let ban_index = methods
        .iter()
        .position(|method| method == "banChatMember")
        .ok_or("the banChatMember is missing")?;
    let unban_index = methods
        .iter()
        .position(|method| method == "unbanChatMember")
        .ok_or("the unbanChatMember is missing")?;
    let get_chat_index = methods
        .iter()
        .rposition(|method| method == "getChat")
        .ok_or("the getChat is missing")?;
    assert!(
        ban_index < unban_index && unban_index < get_chat_index,
        "the order must be ban, unban, getChat: {methods:?}"
    );
    let requests = tg.api.requests();
    let unban = requests
        .iter()
        .find(|request| request.method == "unbanChatMember")
        .ok_or("the unban request is missing")?;
    assert_eq!(
        unban
            .body
            .get("only_if_banned")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "the unban uses only_if_banned = true"
    );
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must be running afterwards"
    );
    assert_eq!(
        notice_count(&messenger),
        1,
        "the join posts no notice (the one notice is the start pause)"
    );
    Ok(())
}

/// (c) The ban answers 400: no unban, the destination stays paused and
/// exactly one notice is posted.
#[tokio::test(start_paused = true)]
async fn guard_stranger_join_ban_fails_stays_paused() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };

    tg.api.script_response(
        "banChatMember",
        ScriptedResponse::BadRequest {
            description: "Bad Request: not enough rights".to_owned(),
        },
    );
    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "member"))
        .await;

    let methods = methods(&tg.api);
    assert!(
        methods.contains(&"banChatMember".to_owned()),
        "the ban must be requested: {methods:?}"
    );
    assert!(
        !methods.contains(&"unbanChatMember".to_owned()),
        "the unban must not be requested after a failed ban: {methods:?}"
    );
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must stay paused"
    );
    assert_eq!(notice_count(&messenger), 1, "exactly one notice is posted");
    Ok(())
}

/// Pins the unused extra slot: a forum with one `allowed_extra_member_ids`
/// entry who is NOT in the chat (member count 3, 3 allowed) leaves the
/// destination running at the start; a stranger join with a failing ban
/// pauses it with one notice; the next `check_all` retries the ban (a second
/// `banChatMember` plus one `unbanChatMember`) and resumes the destination.
#[tokio::test(start_paused = true)]
async fn guard_stranger_in_an_unused_extra_slot_keeps_the_pause() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let extra = 444_444_444_i64
        .to_string()
        .parse::<crate::config::TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, vec![extra]),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().is_empty(),
        "the start must leave the destination running"
    );

    tg.api.script_response(
        "banChatMember",
        ScriptedResponse::BadRequest {
            description: "Bad Request: not enough rights".to_owned(),
        },
    );
    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "member"))
        .await;
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused after the failed ban"
    );
    assert_eq!(notice_count(&messenger), 1, "exactly one notice is posted");

    tg.api.script_response(
        "banChatMember",
        ScriptedResponse::Fixed {
            body: json!({"ok": true, "result": true}),
            status: 200_u16,
        },
    );
    tg.api.set_member_count(FORUM, 2);
    started_guard.check_all().await;

    let methods = methods(&tg.api);
    let bans = methods
        .iter()
        .filter(|method| method.as_str() == "banChatMember")
        .count();
    let unbans = methods
        .iter()
        .filter(|method| method.as_str() == "unbanChatMember")
        .count();
    assert_eq!(bans, 2, "check_all retries the ban: {methods:?}");
    assert_eq!(unbans, 1, "the successful ban is unbanned: {methods:?}");
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must be running after the retry"
    );
    Ok(())
}

/// Pins the stranger who left: after a failed ban the `left` update removes
/// the pair, so `check_chat` resumes the destination and no further
/// `banChatMember` is requested (exactly 1).
#[tokio::test(start_paused = true)]
async fn guard_stranger_who_left_ends_the_pause() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let extra = 444_444_444_i64
        .to_string()
        .parse::<crate::config::TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, vec![extra]),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };

    tg.api.script_response(
        "banChatMember",
        ScriptedResponse::BadRequest {
            description: "Bad Request: not enough rights".to_owned(),
        },
    );
    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "member"))
        .await;
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused after the failed ban"
    );

    tg.api.set_member_count(FORUM, 2);
    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "left"))
        .await;

    let methods = methods(&tg.api);
    let bans = methods
        .iter()
        .filter(|method| method.as_str() == "banChatMember")
        .count();
    assert_eq!(bans, 1, "no further ban is requested: {methods:?}");
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must be running after the stranger left"
    );
    Ok(())
}

/// (j) Joins of the owner, of the bot and of an allowed extra id are not
/// banned; a member who LEAVES is not banned; an update from a chat that
/// is no destination makes no request at all.
#[tokio::test(start_paused = true)]
async fn guard_allowed_and_leaving_joins_are_not_banned() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let extra = OWNER
        .to_string()
        .parse::<crate::config::TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, vec![extra]),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };

    for user in [OWNER, BOT_ID, extra.get()] {
        started_guard
            .on_chat_member(&member_change(FORUM, user, "member"))
            .await;
    }
    started_guard
        .on_chat_member(&member_change(FORUM, STRANGER, "left"))
        .await;
    started_guard
        .on_chat_member(&member_change(FORUM2, STRANGER, "member"))
        .await;

    let methods = methods(&tg.api);
    assert!(
        !methods.contains(&"banChatMember".to_owned()),
        "no join is banned: {methods:?}"
    );
    assert!(
        !methods.contains(&"unbanChatMember".to_owned()),
        "no join is unbanned: {methods:?}"
    );
    assert!(
        started_guard.paused_keys().is_empty(),
        "the destination must keep running"
    );
    assert_eq!(notice_count(&messenger), 0, "no notice is posted");
    Ok(())
}

/// (j) Through `UpdateIngest` with `FakeBotApi`: a `chat_member` update
/// moves the offset and reaches the guard; `polled` counts up with every
/// successful `getUpdates` and does not change when it answers 500.
#[tokio::test(start_paused = true)]
async fn guard_ingest_chat_member_reaches_the_guard() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    let ingester = ingest(&tg.fixture);
    let (messenger, sender) = tg.messenger();
    let (chat_members_tx, mut chat_members_rx) = mpsc::unbounded_channel();
    let (polled_tx, mut polled_rx) = watch::channel(0_u64);
    let links = IngestLinks::new(chat_members_tx, polled_tx);
    let cancel = CancellationToken::new();
    let outbox = run_outbox(sender, cancel.clone());
    let task_cancel = cancel.clone();
    let ingester_task = tokio::spawn(async move {
        ingester
            .run_with(
                Arc::clone(&tg.bot),
                Arc::new(messenger),
                links,
                task_cancel,
                test_waits(),
            )
            .await;
    });

    tg.api.push_sticky_update(json!({
        "update_id": 601,
        "chat_member": {
            "chat": { "id": FORUM, "type": "supergroup", "title": "Forum", "is_forum": true },
            "from": { "id": STRANGER, "first_name": "stranger" },
            "new_chat_member": {
                "status": "member",
                "user": { "id": STRANGER, "first_name": "stranger" },
            },
            "old_chat_member": {
                "status": "left",
                "user": { "id": STRANGER, "first_name": "stranger" },
            },
        },
    }));

    let change = timeout(TEST_TIMEOUT, chat_members_rx.recv())
        .await
        .map_err(|_elapsed| "the membership update never arrived")?
        .ok_or("the membership channel closed")?;
    assert_eq!(change.chat.id, FORUM, "the update is the one pushed");
    assert_eq!(
        change.new_chat_member.user.id, STRANGER,
        "the update carries the stranger"
    );

    let offset = timeout(TEST_TIMEOUT, offset_of(&tg.fixture))
        .await
        .map_err(|_elapsed| "the offset never moved")?;
    assert_eq!(offset, Some(602), "the offset moved past the update");

    let polled = timeout(TEST_TIMEOUT, polled_rx.changed())
        .await
        .map_err(|_elapsed| "the polled counter never changed")?;
    assert!(polled.is_ok(), "the polled counter changed");
    assert!(
        *polled_rx.borrow_and_update() >= 1,
        "polled counts at least 1"
    );

    // A sequence: one scripted answer serves one request, and the loop
    // asks again after every answer.
    tg.api.script_sequence(
        "getUpdates",
        vec![
            ScriptedResponse::ServerError {
                description: "Bad Gateway".to_owned(),
            };
            6
        ],
    );
    let sent = tg
        .api
        .requests()
        .iter()
        .filter(|request| request.method == "getUpdates")
        .count();
    wait_get_updates(&tg.api, sent.saturating_add(2)).await;
    let before = *polled_rx.borrow_and_update();
    wait_get_updates(&tg.api, sent.saturating_add(4)).await;
    assert_eq!(
        *polled_rx.borrow_and_update(),
        before,
        "polled stays {before} on 500"
    );

    cancel.cancel();
    drop(timeout(TEST_TIMEOUT, ingester_task).await);
    drop(timeout(TEST_TIMEOUT, outbox).await);
    Ok(())
}

/// The loop re-checks on its own timer: after the change to count 2 the
/// destination resumes and after the change back to count 3 it pauses
/// again, and cancel ends the loop at once.
#[tokio::test(start_paused = true)]
async fn guard_loop_checks_again_by_itself() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused"
    );

    let (changes_tx, changes_rx) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let task =
        tokio::spawn(started_guard.run_with(changes_rx, cancel.clone(), Duration::from_millis(20)));

    tg.api.set_member_count(FORUM, 2);
    wait_paused(&paused, &forum_key(FORUM), false).await;
    tg.api.set_member_count(FORUM, 3);
    wait_paused(&paused, &forum_key(FORUM), true).await;

    cancel.cancel();
    let joined = timeout(TEST_TIMEOUT, task)
        .await
        .map_err(|_elapsed| "the guard task never ended")?;
    let outcome = joined.map_err(|err| -> Box<dyn Error> { Box::new(err) })?;
    assert_eq!(outcome, Ok(()), "the loop ends Ok on cancel");
    drop(changes_tx);
    Ok(())
}

/// The loop handles a membership change that arrives while the timer is
/// far away: the stranger is banned and unbanned without any tick.
#[tokio::test(start_paused = true)]
async fn guard_loop_handles_a_join() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 2);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };

    let (changes_tx, changes_rx) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let task =
        tokio::spawn(started_guard.run_with(changes_rx, cancel.clone(), Duration::from_secs(3600)));

    changes_tx
        .send(member_change(FORUM, STRANGER, "member"))
        .map_err(|_send| "the membership channel closed")?;
    assert!(
        tg.api
            .wait_for(
                |requests| requests
                    .iter()
                    .any(|request| request.method == "unbanChatMember"),
                TEST_TIMEOUT,
            )
            .await,
        "the stranger must be unbanned"
    );

    cancel.cancel();
    let joined = timeout(TEST_TIMEOUT, task)
        .await
        .map_err(|_elapsed| "the guard task never ended")?;
    let outcome = joined.map_err(|err| -> Box<dyn Error> { Box::new(err) })?;
    assert_eq!(outcome, Ok(()), "the loop ends Ok on cancel");
    drop(changes_tx);
    Ok(())
}

/// A stream of membership changes of an unconfigured chat does not
/// postpone the periodic check: the configured destination still resumes
/// on its own tick.
#[tokio::test(start_paused = true)]
async fn guard_loop_check_is_not_postponed_by_changes() -> Result<(), Box<dyn Error>> {
    let tg = TgFixture::new().await?;
    tg.api.forum_fixture(FORUM, BOT_ID, OWNER);
    tg.api.set_member_count(FORUM, 3);
    let paused = PausedDestinations::new();
    let messenger = Arc::new(FakeMessenger::new());
    let metrics = Arc::new(Metrics::new("0.1.0-test"));
    let guard = guard_with(
        &tg,
        forum_config(FORUM, Vec::new()),
        paused.clone(),
        Arc::clone(&messenger),
        Arc::clone(&metrics),
    )
    .await;
    let Ok(started_guard) = guard else {
        panic!("the start must succeed");
    };
    assert!(
        started_guard.paused_keys().contains(&forum_key(FORUM)),
        "the destination must be paused"
    );

    let (changes_tx, changes_rx) = mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let task =
        tokio::spawn(started_guard.run_with(changes_rx, cancel.clone(), Duration::from_millis(50)));
    let spam_cancel = cancel.clone();
    let spam_changes_tx = changes_tx.clone();
    let spammer = tokio::spawn(async move {
        let mut ticker = interval(Duration::from_millis(5));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _sent = spam_changes_tx.send(member_change(FORUM2, STRANGER, "member"));
                }
                () = spam_cancel.cancelled() => break,
            }
        }
    });

    tg.api.set_member_count(FORUM, 2);
    wait_paused(&paused, &forum_key(FORUM), false).await;

    cancel.cancel();
    let joined = timeout(TEST_TIMEOUT, task)
        .await
        .map_err(|_elapsed| "the guard task never ended")?;
    let outcome = joined.map_err(|err| -> Box<dyn Error> { Box::new(err) })?;
    assert_eq!(outcome, Ok(()), "the loop ends Ok on cancel");
    let spam_joined = timeout(TEST_TIMEOUT, spammer)
        .await
        .map_err(|_elapsed| "the spammer task never ended")?;
    spam_joined.map_err(|err| -> Box<dyn Error> { Box::new(err) })?;
    drop(changes_tx);
    Ok(())
}

/// Waits until `paused` holds `key` exactly as `wanted`, then panics.
async fn wait_paused(paused: &PausedDestinations, key: &DestinationKey, wanted: bool) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        if paused.is_paused(key) == wanted {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "paused({key:?}) must become {wanted}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the fake recorded `count` `getUpdates` requests (the hang
/// guard), then panics with the recorded count.
async fn wait_get_updates(api: &dsgw_testkit::FakeBotApi, count: usize) {
    let deadline = Instant::now()
        .checked_add(TEST_TIMEOUT)
        .unwrap_or_else(|| unreachable!());
    loop {
        let updates = api
            .requests()
            .iter()
            .filter(|request| request.method == "getUpdates")
            .count();
        if updates >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the fake must record {count} getUpdates, recorded: {updates}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Reads the stored Telegram offset.
async fn offset_of(fixture: &PipelineFixture) -> Option<i64> {
    let CommandResult::TgOffset(offset) = fixture
        .port()
        .send(StoreCommand::TgOffset)
        .await
        .unwrap_or_else(|_| unreachable!())
    else {
        unreachable!()
    };
    offset
}
