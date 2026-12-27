//! Membership guard tests (todo 32): the startup checks and `check_all`
//! over a `FakeBotApi` with its own fake clock (plan §R6.8-§R6.9).

use std::{error::Error, sync::Arc};

use dsgw_observe::Metrics;
use dsgw_store::InboundState;
use dsgw_testkit::ScriptedResponse;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    LINE_ID, OWNER, assert_deliver_count, base_valid, line_id, owner_id, send_sms,
    telegram::TgFixture, wait_rows,
};
use crate::{
    fakes::{FakeMessenger, MessengerCall},
    guard::{Guard, GuardError},
    messenger::Messenger,
    model::{ChatMode, Destination, DestinationKey},
    paused::PausedDestinations,
    transport::Shared,
};

/// The bot id the fake `getMe` answers (the guard reads it as `bot_id`).
const BOT_ID: i64 = 42;

/// The first forum chat id of the tests.
const FORUM: i64 = -1_001_234_567_890;

/// The second forum chat id of the tests.
const FORUM2: i64 = -1_001_234_567_891;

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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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

/// (d) A direct chat whose `getChat` answers 403 "bot was blocked by the
/// user": the destination is paused and no notice is posted (a direct chat
/// never posts one).
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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

/// (i) Two forum chats, one violated: only the violated one is paused.
#[tokio::test]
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
#[tokio::test]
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
