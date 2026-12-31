//! Retention sweeper tests (todo 35): the sweeper runs at the start and
//! every [`SWEEP_INTERVAL`], builds its policy from the CURRENT shared
//! config, ends on cancel and goes on after an error.
//!
//! No real store: the [`RecordingStore`] keeps every `Sweep` policy and
//! answers `Ok(CommandResult::Sweep(report))` with the report set through
//! `set_report` (an empty report by default).

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant as StdInstant},
};

use dsgw_store::{
    Command as StoreCommand, CommandResult, HistoryPolicy, StoreError, SweepPolicy, SweepReport,
    default_sweep_policy,
};
use dsgw_telegram::Clock;
use jiff::Timestamp;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Base, LINE_ID, LogCapture, captured_text};
use crate::{
    RetentionSweeper, SWEEP_INTERVAL, Shared,
    config::{RetentionHistoryConfig, ValidConfig},
    inbound::{StorePort, TimeSource},
    sweep_policy,
};

/// A `StorePort` that records every `Sweep` policy and answers with the
/// report set through `set_report` (an empty report by default).
#[derive(Debug)]
struct RecordingStore {
    /// Every `Sweep` policy, in send order.
    policies: Mutex<Vec<SweepPolicy>>,
    /// The number of `Sweep` commands answered with an error.
    errors: Mutex<usize>,
    /// The report every `Sweep` answers with.
    report: Mutex<SweepReport>,
}

impl RecordingStore {
    /// A fresh recording store.
    fn new() -> Self {
        Self {
            policies: Mutex::new(Vec::new()),
            errors: Mutex::new(0),
            report: Mutex::new(SweepReport::default()),
        }
    }

    /// Sets the report every `Sweep` answers with.
    fn set_report(&self, report: SweepReport) {
        *self.report.lock().unwrap_or_else(PoisonError::into_inner) = report;
    }

    /// The recorded policies, in send order.
    fn policies(&self) -> Vec<SweepPolicy> {
        self.policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The number of recorded policies.
    fn len(&self) -> usize {
        self.policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The number of injected errors.
    fn errors(&self) -> usize {
        *self.errors.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StorePort for RecordingStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let policies = &self.policies;
        let errors = &self.errors;
        Box::pin(async move {
            if let StoreCommand::Sweep { policy, now: _ } = &command {
                let mut guard = policies.lock().unwrap_or_else(PoisonError::into_inner);
                guard.push(policy.clone());
            }
            let failed = {
                let mut guard = errors.lock().unwrap_or_else(PoisonError::into_inner);
                if *guard > 0 {
                    *guard = guard.saturating_sub(1);
                    true
                } else {
                    false
                }
            };
            if failed {
                return Err(StoreError::Writer("injected sweep failure".to_owned()));
            }
            let report = *self.report.lock().unwrap_or_else(PoisonError::into_inner);
            Ok(CommandResult::Sweep(report))
        })
    }

    fn due_inbound(
        &self,
        _now: Timestamp,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<(Uuid, dsgw_store::InboundRecord)>, StoreError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// A clock that never sleeps and never advances: the sweeper's
/// `tokio::time::sleep` is the only real wait.
#[derive(Debug)]
struct FrozenClock;

impl Clock for FrozenClock {
    fn now(&self) -> StdInstant {
        StdInstant::now()
    }

    fn sleep(&self, _deadline: StdInstant) {}
}

/// Waits until `store` has at least `count` recorded policies, in rounds of
/// 10 ms with a 10 s hang guard; panics with what it saw.
async fn wait_policies(store: &RecordingStore, count: usize) {
    for _ in 0..1_000 {
        if store.len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the sweeper must record {count} policies, saw {}",
        store.len()
    );
}

/// Waits until the captured log contains `needle` at least once, in rounds
/// of 10 ms with a 10 s hang guard; panics with what it saw.
async fn wait_logged(needle: &str) {
    for _ in 0..1_000 {
        if captured_text().contains(needle) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the log must contain {needle:?}, saw: {}", captured_text());
}

/// A `ValidConfig` whose history has one rule for the
/// test line.
fn config_with_history() -> ValidConfig {
    let base = Base::new();
    let mut config = base.config();
    config.retention.history = vec![RetentionHistoryConfig {
        line: LINE_ID.parse().unwrap_or_else(|_| unreachable!()),
        enabled: true,
        allowlist: vec![],
        denylist: Vec::new(),
        keep_days: 90,
    }];
    crate::config::validate(&config).unwrap_or_else(|_| unreachable!())
}

/// The sweeper sweeps once before any time has passed, still once after
/// 899 s and twice after 900 s.
#[tokio::test(start_paused = true)]
async fn sweeper_runs_at_the_start_and_every_15_minutes() {
    let store = Arc::new(RecordingStore::new());
    let config = Arc::new(Shared::new(config_with_history()));
    let dyn_clock: Arc<dyn Clock> = Arc::new(FrozenClock);
    let time = TimeSource::new(dyn_clock);
    let cancel = CancellationToken::new();
    let task = {
        let sweeper_store = Arc::clone(&store);
        let sweeper_config = Arc::clone(&config);
        let sweeper_cancel = cancel.clone();
        tokio::spawn(async move {
            RetentionSweeper::run(sweeper_store, sweeper_config, time, sweeper_cancel).await;
        })
    };
    // The first round runs at t=0 (no timer has fired yet) and arms the
    // 900 s timer there; the yields only let the runtime poll the task.
    for _ in 0..10 {
        tokio::task::yield_now().await;
        if store.len() >= 1 {
            break;
        }
    }
    assert_eq!(store.len(), 1, "the first sweep must happen at the start");
    tokio::time::advance(Duration::from_secs(899)).await;
    assert_eq!(
        store.len(),
        1,
        "the second sweep must wait for the full interval"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_policies(&store, 2).await;
    cancel.cancel();
    let _joined = task.await;
}

/// The sweeper builds its policy from the CURRENT shared config in every
/// round: the first policy has the old values, the second has the reloaded
/// `metadata_ttl` and the history rule.
#[tokio::test(start_paused = true)]
async fn reloaded_values_apply_at_the_next_sweep() {
    let store = Arc::new(RecordingStore::new());
    let shared = Arc::new(Shared::new(config_with_history()));
    let dyn_clock: Arc<dyn Clock> = Arc::new(FrozenClock);
    let time = TimeSource::new(dyn_clock);
    let cancel = CancellationToken::new();
    let task = {
        let sweeper_store = Arc::clone(&store);
        let sweeper_shared = Arc::clone(&shared);
        let sweeper_cancel = cancel.clone();
        tokio::spawn(async move {
            RetentionSweeper::run(sweeper_store, sweeper_shared, time, sweeper_cancel).await;
        })
    };
    wait_policies(&store, 1).await;
    let mut reloaded = config_with_history();
    reloaded.retention.metadata_ttl = "1d".parse().unwrap_or_else(|_| unreachable!());
    shared.store(reloaded);
    tokio::time::sleep(SWEEP_INTERVAL).await;
    wait_policies(&store, 2).await;
    let policies = store.policies();
    let first_result = policies.first().ok_or("the first policy is missing");
    let second_result = policies.get(1).ok_or("the second policy is missing");
    let (Ok(first), Ok(second)) = (first_result, second_result) else {
        panic!("the sweep policies must be recorded: {policies:?}");
    };
    assert_eq!(
        first.metadata_ttl_secs, 604_800,
        "the first policy must keep the old metadata_ttl"
    );
    assert_eq!(
        first.history,
        vec![HistoryPolicy {
            line: LINE_ID.to_owned(),
            enabled: true,
            allowlist: vec![],
            denylist: Vec::new(),
            keep_days: 90,
        }],
        "the first policy must carry the configured history rule"
    );
    assert_eq!(
        second.metadata_ttl_secs, 86_400,
        "the second policy must carry the reloaded metadata_ttl"
    );
    assert_eq!(
        second.history,
        vec![HistoryPolicy {
            line: LINE_ID.to_owned(),
            enabled: true,
            allowlist: vec![],
            denylist: Vec::new(),
            keep_days: 90,
        }],
        "the second policy must carry the history rule"
    );
    cancel.cancel();
    let _joined = task.await;
}

/// The sweeper ends when its token is cancelled.
#[tokio::test(start_paused = true)]
async fn sweeper_ends_on_cancel() {
    let store = Arc::new(RecordingStore::new());
    let config = Arc::new(Shared::new(config_with_history()));
    let dyn_clock: Arc<dyn Clock> = Arc::new(FrozenClock);
    let time = TimeSource::new(dyn_clock);
    let cancel = CancellationToken::new();
    let task = {
        let sweeper_store = Arc::clone(&store);
        let sweeper_config = Arc::clone(&config);
        let sweeper_cancel = cancel.clone();
        tokio::spawn(async move {
            RetentionSweeper::run(sweeper_store, sweeper_config, time, sweeper_cancel).await;
        })
    };
    wait_policies(&store, 1).await;
    cancel.cancel();
    // A sweeper that ignored the cancel would sweep again at the next
    // interval; the assert must fire before the join, never hang.
    tokio::time::advance(SWEEP_INTERVAL).await;
    assert_eq!(
        store.len(),
        1,
        "the sweeper must not sweep after the cancel"
    );
    let _joined = task.await;
}

/// The sweeper goes on after an error: the first answer is an `Err`, and a
/// second sweep comes after the interval.
#[tokio::test(start_paused = true)]
async fn sweeper_goes_on_after_an_error() {
    let store = Arc::new(RecordingStore::new());
    *store.errors.lock().unwrap_or_else(PoisonError::into_inner) = 1;
    let config = Arc::new(Shared::new(config_with_history()));
    let dyn_clock: Arc<dyn Clock> = Arc::new(FrozenClock);
    let time = TimeSource::new(dyn_clock);
    let cancel = CancellationToken::new();
    let task = {
        let sweeper_store = Arc::clone(&store);
        let sweeper_config = Arc::clone(&config);
        let sweeper_cancel = cancel.clone();
        tokio::spawn(async move {
            RetentionSweeper::run(sweeper_store, sweeper_config, time, sweeper_cancel).await;
        })
    };
    wait_policies(&store, 1).await;
    tokio::time::sleep(SWEEP_INTERVAL).await;
    wait_policies(&store, 2).await;
    let policies = store.policies();
    assert_eq!(policies.len(), 2, "the sweeper must retry after the error");
    assert_eq!(store.errors(), 0, "the injected error must have been used");
    cancel.cancel();
    let _joined = task.await;
}

/// A sweep report with every count set to the given value.
fn report_with(count: u64) -> SweepReport {
    SweepReport {
        inbound_deleted: count,
        outbound_deleted: count,
        unknown_expired: count,
        conversations_deleted: count,
        dedup_deleted: count,
        pending_dlr_deleted: count,
        quarantine_deleted: count,
        rate_deleted: count,
        history_deleted: count,
        index_deleted: count,
    }
}

/// `log_report` logs one INFO line with every count when at least one
/// count is not zero, and nothing when every count is zero: the `total == 0`
/// gate must not flip.
#[tokio::test(start_paused = true)]
async fn log_report_logs_only_when_a_count_is_not_zero() -> Result<(), Box<dyn core::error::Error>>
{
    let capture = LogCapture::start();
    let store = Arc::new(RecordingStore::new());
    store.set_report(report_with(7));
    let config = Arc::new(Shared::new(config_with_history()));
    let dyn_clock: Arc<dyn Clock> = Arc::new(FrozenClock);
    let time = TimeSource::new(dyn_clock);
    let cancel = CancellationToken::new();
    let task = {
        let sweeper_store = Arc::clone(&store);
        let sweeper_config = Arc::clone(&config);
        let sweeper_cancel = cancel.clone();
        tokio::spawn(async move {
            RetentionSweeper::run(sweeper_store, sweeper_config, time, sweeper_cancel).await;
        })
    };
    wait_policies(&store, 1).await;
    wait_logged("retention: the sweep deleted rows").await;
    let logged = captured_text();
    assert_eq!(
        logged.matches("retention: the sweep deleted rows").count(),
        1,
        "exactly one INFO line: {logged}"
    );
    assert!(
        logged.contains("inbound=7"),
        "the log must carry the exact count: {logged}"
    );
    assert!(
        logged.contains("index=7"),
        "the log must carry the exact count: {logged}"
    );
    store.set_report(SweepReport::default());
    tokio::time::sleep(SWEEP_INTERVAL).await;
    wait_policies(&store, 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_zero = captured_text();
    assert_eq!(
        after_zero
            .matches("retention: the sweep deleted rows")
            .count(),
        1,
        "the zero report must log nothing: {after_zero}"
    );
    cancel.cancel();
    let _joined = task.await;
    drop(capture);
    Ok(())
}

/// `sweep_policy` maps every config field onto the policy: the four
/// retention TTLs, the dedup TTL from `[limits]` and the history rules;
/// every other field keeps the value of `default_sweep_policy`.
#[test]
fn sweep_policy_maps_every_config_field() {
    let base = Base::new();
    let mut config = base.config();
    config.retention.metadata_ttl = "2d".parse().unwrap_or_else(|_| unreachable!());
    config.retention.unknown_body_ttl = "1d".parse().unwrap_or_else(|_| unreachable!());
    config.retention.conversation_ttl = "6d".parse().unwrap_or_else(|_| unreachable!());
    config.retention.quarantine_ttl = "5d".parse().unwrap_or_else(|_| unreachable!());
    config.limits.dedup_ttl = "11m".parse().unwrap_or_else(|_| unreachable!());
    config.retention.history = vec![RetentionHistoryConfig {
        line: LINE_ID.parse().unwrap_or_else(|_| unreachable!()),
        enabled: false,
        allowlist: vec!["+7".to_owned()],
        denylist: vec!["900".to_owned()],
        keep_days: 90,
    }];
    let valid = crate::config::validate(&config).unwrap_or_else(|_| unreachable!());
    let policy = sweep_policy(&valid);
    assert_eq!(
        policy.metadata_ttl_secs, 172_800,
        "metadata_ttl must come from config.retention"
    );
    assert_eq!(
        policy.unknown_body_ttl_secs, 86_400,
        "unknown_body_ttl must come from config.retention"
    );
    assert_eq!(
        policy.conversation_ttl_secs, 518_400,
        "conversation_ttl must come from config.retention"
    );
    assert_eq!(
        policy.quarantine_ttl_secs, 432_000,
        "quarantine_ttl must come from config.retention"
    );
    assert_eq!(
        policy.dedup_ttl_secs, 660,
        "dedup_ttl must come from config.limits"
    );
    assert_eq!(
        policy.history,
        vec![HistoryPolicy {
            line: LINE_ID.to_owned(),
            enabled: false,
            allowlist: vec!["+7".to_owned()],
            denylist: vec!["900".to_owned()],
            keep_days: 90,
        }],
        "the history rules must come from config.retention.history"
    );
    let defaults = default_sweep_policy();
    assert_eq!(
        policy.pending_dlr_ttl_secs, defaults.pending_dlr_ttl_secs,
        "pending_dlr_ttl must keep the default"
    );
    assert_eq!(
        policy.rate_counter_ttl_days, defaults.rate_counter_ttl_days,
        "rate_counter_ttl must keep the default"
    );
}
