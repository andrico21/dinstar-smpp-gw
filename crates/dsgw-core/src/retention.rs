//! Retention sweeper (todo 35): the §R8.7 retention classes, run every
//! 15 minutes plus at startup.
//!
//! [`RetentionSweeper::run`] builds a [`SweepPolicy`] from the CURRENT
//! shared config in every round, sends one `Command::Sweep` and waits
//! [`SWEEP_INTERVAL`]; the history rules are pushed into the store through
//! [`history_rules`] before the first SMS is handled and again after a
//! reload.

use alloc::sync::Arc;
use core::{any::type_name_of_val, time::Duration};

use dsgw_store::{
    Command as StoreCommand, CommandResult, HistoryPolicy, SweepPolicy, SweepReport,
    default_sweep_policy,
};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::{
    config::ValidConfig,
    inbound::{StorePort, TimeSource},
    transport::Shared,
};

/// The sweep interval: 15 minutes (§R8.7).
pub const SWEEP_INTERVAL: Duration = Duration::from_mins(15);

/// Builds the sweep policy from `config` (§R8.7).
///
/// The four retention TTLs and the dedup TTL come from the config, the
/// history rules from [`history_rules`]; every other field keeps the value
/// of [`default_sweep_policy`].
#[must_use]
#[inline]
pub fn sweep_policy(config: &ValidConfig) -> SweepPolicy {
    let mut policy = default_sweep_policy();
    policy.metadata_ttl_secs = config.retention.metadata_ttl.as_secs();
    policy.unknown_body_ttl_secs = config.retention.unknown_body_ttl.as_secs();
    policy.conversation_ttl_secs = config.retention.conversation_ttl.as_secs();
    policy.quarantine_ttl_secs = config.retention.quarantine_ttl.as_secs();
    policy.dedup_ttl_secs = config.limits.dedup_ttl.as_secs();
    policy.history = history_rules(config);
    policy
}

/// Builds one [`HistoryPolicy`] per `[sim.<name>.history]` block (§R8.7).
#[must_use]
#[inline]
pub fn history_rules(config: &ValidConfig) -> Vec<HistoryPolicy> {
    config
        .retention
        .history
        .iter()
        .map(|entry| HistoryPolicy {
            line: entry.line.to_string(),
            enabled: entry.enabled,
            allowlist: entry.allowlist.clone(),
            denylist: entry.denylist.clone(),
            keep_days: entry.keep_days,
        })
        .collect()
}

/// The retention sweeper task (§R8.7): one sweep at the start, then one
/// every [`SWEEP_INTERVAL`], always with the current shared config.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct RetentionSweeper;

impl RetentionSweeper {
    /// Runs the sweeper until `cancel`.
    ///
    /// Every round builds the policy from `config.load()` fresh, sends one
    /// `Command::Sweep` and logs the report counts when at least one is not
    /// zero; a failed round is logged and the next round tries again.
    // cancel-safe: every sweep is one store command, and the writer carries it
    // out whole.
    #[inline]
    pub async fn run(
        store: Arc<dyn StorePort>,
        config: Arc<Shared<ValidConfig>>,
        time: TimeSource,
        cancel: CancellationToken,
    ) {
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let policy = {
                let guard = config.load();
                sweep_policy(&guard)
            };
            let now = time.now();
            let command = store.send(StoreCommand::Sweep { now, policy });
            match command.await {
                Ok(CommandResult::Sweep(report)) => {
                    log_report(&report);
                }
                Ok(other) => {
                    tracing::error!(
                        result = type_name_of_val(&other),
                        "retention: the sweep answered another result"
                    );
                }
                Err(error) => {
                    tracing::error!(error = %error, "retention: the sweep failed");
                }
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = sleep(SWEEP_INTERVAL) => {}
            }
        }
    }
}

/// Logs one sweep report: one `tracing::info!` with the counts, only when
/// at least one count is not zero.
fn log_report(report: &SweepReport) {
    let total = report
        .inbound_deleted
        .saturating_add(report.outbound_deleted)
        .saturating_add(report.unknown_expired)
        .saturating_add(report.conversations_deleted)
        .saturating_add(report.dedup_deleted)
        .saturating_add(report.pending_dlr_deleted)
        .saturating_add(report.quarantine_deleted)
        .saturating_add(report.rate_deleted)
        .saturating_add(report.history_deleted)
        .saturating_add(report.index_deleted);
    if total == 0 {
        return;
    }
    tracing::info!(
        inbound = report.inbound_deleted,
        outbound = report.outbound_deleted,
        unknown_expired = report.unknown_expired,
        conversations = report.conversations_deleted,
        dedup = report.dedup_deleted,
        pending_dlr = report.pending_dlr_deleted,
        quarantine = report.quarantine_deleted,
        rate = report.rate_deleted,
        history = report.history_deleted,
        index = report.index_deleted,
        "retention: the sweep deleted rows"
    );
}
