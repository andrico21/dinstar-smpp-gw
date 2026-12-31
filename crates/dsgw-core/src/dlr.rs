//! Delivery-receipt correlation and final-state aggregation (todo 30):
//! correlate receipts per §R4.12, aggregate per §R7.1, react per §R6.7.
//!
//! The [`DlrProcessor`] wakes on [`DlrWake`] (a receipt stored, a submit
//! recorded) and on a 60 s tick. One pass lists the pending receipts,
//! applies every receipt whose target is known, expires the receipts
//! without a message (1 h TTL, §R8.7) and expires the rows that waited
//! longer than `limits.dlr_wait` (§R7.1). Only a `BecameFinal` outcome is
//! visible: Delivered reacts U+1F44C, Failed reacts U+1F44E and queues the
//! "Not delivered" reply (the store saved it with the state).

use alloc::sync::Arc;
use core::{fmt, time::Duration};

use dsgw_observe::Metrics;
use dsgw_sms::SmsText;
use dsgw_store::{
    ApplyOutcome, Command as StoreCommand, CommandResult, OutboundState, ReceiptState, StatusReply,
    StoreError,
};
use dsgw_telegram::Clock;
use jiff::SignedDuration;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::{
    config::ValidConfig,
    inbound::{StorePort, TimeSource},
    messenger::{Messenger, Reaction},
    wake::DlrWake,
};

/// The DLR tick interval (§R7.1): the processor also runs on a 60 s tick.
const DLR_TICK: Duration = Duration::from_secs(60);

/// The delivery-receipt processor error (todo 30, like `InboundError`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DlrError {
    /// A store failure.
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// A messenger failure.
    #[error("messenger: {0}")]
    Messenger(String),
}

/// The delivery-receipt processor (todo 30, plan §R4.12, §R7.1, §R7.2).
///
/// Correlates the pending receipts per segment, aggregates the per-segment
/// states (§R7.1) and reacts per §R6.7.
pub struct DlrProcessor {
    /// The store.
    store: Arc<dyn StorePort>,
    /// The messenger.
    messenger: Arc<dyn Messenger>,
    /// The validated config.
    config: Arc<ValidConfig>,
    /// The metrics.
    metrics: Arc<Metrics>,
    /// The time source.
    time: TimeSource,
}

impl fmt::Debug for DlrProcessor {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DlrProcessor")
    }
}

impl DlrProcessor {
    /// Builds a processor.
    #[must_use]
    #[inline]
    pub fn new(
        store: Arc<dyn StorePort>,
        messenger: Arc<dyn Messenger>,
        config: Arc<ValidConfig>,
        metrics: Arc<Metrics>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            messenger,
            config,
            metrics,
            time: TimeSource::new(clock),
        }
    }

    /// Runs the delivery-receipt processor until `cancel` (todo 30).
    ///
    /// # Errors
    ///
    /// Propagates the processor errors (the store and the messenger).
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(
        dlr_wake: DlrWake,
        store: Arc<dyn StorePort>,
        messenger: Arc<dyn Messenger>,
        config: Arc<ValidConfig>,
        metrics: Arc<Metrics>,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
    ) -> Result<(), DlrError> {
        let processor = Self::new(store, messenger, config, metrics, clock);
        processor.run_loop(dlr_wake, cancel).await
    }

    /// The processor loop: one pass at the start, then a wake or a tick.
    ///
    /// # Errors
    ///
    /// Propagates the processor errors (the store and the messenger).
    // NOT cancel-safe: the receipt is applied whole, but the reaction or the
    // metric may be missing.
    #[inline]
    async fn run_loop(&self, dlr_wake: DlrWake, cancel: CancellationToken) -> Result<(), DlrError> {
        self.run_pass().await;
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break Ok(()),
                () = dlr_wake.notified() => {}
                () = sleep(DLR_TICK) => {}
            }
            self.run_pass().await;
        }
    }

    /// One pass (todo 30): list, apply, expire the receipts, expire the
    /// rows without a report.
    // NOT cancel-safe: the receipt is applied whole, but the reaction or the
    // metric may be missing.
    #[inline]
    async fn run_pass(&self) {
        let now = self.time.now();
        let listed = match self.store.send(StoreCommand::ListPendingReceipts).await {
            Ok(CommandResult::PendingReceipts(rows)) => rows,
            Ok(_) => Vec::new(),
            Err(err) => {
                tracing::error!(%err, "dlr: list pending receipts failed");
                return;
            }
        };
        let mut failed = 0_u32;
        let mut last = String::new();
        for entry in listed {
            let Some((outbound_id, segment)) = entry.target else {
                // The submit result may not be recorded yet: the entry
                // stays and a later pass applies it.
                continue;
            };
            let failed_text = (entry.receipt.state == ReceiptState::Failed)
                .then(|| failed_reply_text(entry.receipt.err, entry.receipt.network_error_code));
            let failed_reply = failed_text.clone().map(|text| StatusReply {
                text,
                keyboard: None,
            });
            match self
                .store
                .send(StoreCommand::ApplyReceipt {
                    key: entry.key,
                    outbound_id,
                    segment,
                    failed_reply,
                })
                .await
            {
                Ok(CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
                    state,
                    chat,
                    tg_message,
                })) => {
                    self.react_final(chat, tg_message, state, failed_text);
                }
                Ok(CommandResult::ApplyReceipt(
                    ApplyOutcome::Applied
                    | ApplyOutcome::Waiting
                    | ApplyOutcome::Ignored
                    | ApplyOutcome::AlreadyFinal
                    | ApplyOutcome::Missing,
                )) => {
                    tracing::debug!("dlr: receipt applied without a final state");
                }
                Ok(_) => {}
                Err(err) => {
                    failed = failed.saturating_add(1);
                    last = err.to_string();
                }
            }
        }
        if failed != 0_u32 {
            tracing::error!(count = failed, error = %last, "dlr: apply receipt failed");
        }
        let expired = match self
            .store
            .send(StoreCommand::ExpirePendingDlr { now })
            .await
        {
            Ok(CommandResult::ExpirePendingDlr(count)) => count,
            Ok(_) => 0_u64,
            Err(err) => {
                tracing::error!(%err, "dlr: expire pending receipts failed");
                return;
            }
        };
        if expired > 0_u64 {
            tracing::debug!(count = expired, "dlr: receipts without a message expired");
            self.metrics.record_dlr_unmatched(expired);
        }
        let wait_secs = i64::try_from(self.config.limits.dlr_wait.as_secs()).unwrap_or(0_i64);
        let before = now
            .checked_sub(SignedDuration::from_secs(wait_secs))
            .unwrap_or(now);
        match self
            .store
            .send(StoreCommand::ExpireNoReport { before })
            .await
        {
            Ok(CommandResult::ExpireNoReport(count)) => {
                if count != 0_u64 {
                    tracing::info!(count, "dlr: rows expired without a report");
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::error!(%err, "dlr: expire no-report failed");
            }
        }
    }

    /// The reaction and reply of one final state (§R6.7).
    fn react_final(
        &self,
        chat: i64,
        tg_message: i64,
        state: OutboundState,
        failed_text: Option<String>,
    ) {
        let Ok(message_id) = i32::try_from(tg_message) else {
            tracing::error!(
                tg_message = tg_message,
                "dlr: telegram message id does not fit"
            );
            return;
        };
        if message_id == 0_i32 {
            tracing::error!(tg_message = tg_message, "dlr: telegram message id is zero");
            return;
        }
        match state {
            OutboundState::Delivered => {
                self.messenger
                    .react(chat, message_id, Reaction::ThumbsUpDouble);
            }
            OutboundState::Failed => {
                self.messenger.react(chat, message_id, Reaction::ThumbsDown);
                if let Some(text) = failed_text {
                    self.messenger
                        .reply_queued(chat, message_id, SmsText::new(text), None);
                }
            }
            OutboundState::Submitted
            | OutboundState::Accepted
            | OutboundState::EnRoute
            | OutboundState::ReportUnknown
            | OutboundState::Pending
            | OutboundState::Submitting
            | OutboundState::Rejected
            | OutboundState::Unknown
            | OutboundState::Expired
            | OutboundState::NoReport => {}
        }
    }
}

/// The "Not delivered" reply text of a failed receipt (§R7.1).
#[must_use]
fn failed_reply_text(err: Option<u32>, network_error_code: Option<u32>) -> String {
    let mut text = String::from("Not delivered");
    match (err, network_error_code) {
        (Some(error), Some(network)) => {
            text.push_str(" (error ");
            text.push_str(&error.to_string());
            text.push_str(", network error ");
            text.push_str(&network.to_string());
            text.push(')');
        }
        (Some(error), None) => {
            text.push_str(" (error ");
            text.push_str(&error.to_string());
            text.push(')');
        }
        (None, Some(network)) => {
            text.push_str(" (network error ");
            text.push_str(&network.to_string());
            text.push(')');
        }
        (None, None) => {}
    }
    text
}
