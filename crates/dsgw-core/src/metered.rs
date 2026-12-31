//! The metrics decorator around the store (plan §R11.4, todo 33).
//!
//! [`MeteredStore`] wraps a [`StoreHandle`] and counts at ONE place what
//! the pipelines do, so no pipeline changes: every inbound, outbound,
//! backlog and store-error counter of §R11.4 follows the real results of
//! the store.

use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};

use dsgw_observe::{FinalState, Metrics, SmsKind, StoreOp};
use dsgw_store::{
    ApplyOutcome, Command as StoreCommand, CommandResult, DeliverOutcome, OutboundState,
    StoreHandle, TransitionOutcome,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::inbound::{DueInboundFuture, SendFuture, StorePort};

/// The metrics decorator around the store (plan §R11.4, todo 33).
pub struct MeteredStore {
    /// The wrapped store.
    handle: StoreHandle,
    /// The metrics registry.
    metrics: Arc<Metrics>,
}

impl Debug for MeteredStore {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("MeteredStore")
    }
}

impl MeteredStore {
    /// Wraps `handle` with `metrics`.
    #[must_use]
    #[inline]
    pub const fn new(handle: StoreHandle, metrics: Arc<Metrics>) -> Self {
        Self { handle, metrics }
    }

    /// Counts one delivery outcome on `line` (§R11.4).
    fn count_deliver(&self, line: &str, outcome: &DeliverOutcome) {
        match outcome {
            DeliverOutcome::Stored(_) | DeliverOutcome::ReassemblyComplete(_) => {
                self.metrics.record_inbound_sms(line, SmsKind::Mo);
            }
            DeliverOutcome::Quarantined(_) => {
                self.metrics.record_inbound_sms(line, SmsKind::Quarantine);
            }
            DeliverOutcome::ReceiptStored => {
                self.metrics.record_inbound_sms(line, SmsKind::Receipt);
            }
            DeliverOutcome::BacklogFull => self.metrics.record_backlog_full(),
            DeliverOutcome::Duplicate
            | DeliverOutcome::ReassemblyPending
            | DeliverOutcome::Acknowledged => {}
        }
    }

    /// Counts what one command result counts, from the [`Watch`] of the
    /// command (todo 33).
    fn count_result(&self, watch: &Watch, result: &CommandResult) {
        if let Watch::Inbound { line } = watch
            && let CommandResult::Deliver(outcome) = result
        {
            self.count_deliver(line, outcome);
        }
        if let CommandResult::ExpireNoReport(count) = result
            && *count > 0
        {
            self.metrics
                .add_outbound_sms("all", FinalState::NoReport, *count);
        }
    }

    /// Reads the row `id` back and counts its [`FinalState`]; an error or
    /// a missing row counts nothing (todo 33).
    // cancel-safe: a cancelled call only leaves the metric out.
    async fn count_final(&self, id: Uuid, state: FinalState) {
        let row = self
            .handle
            .send(StoreCommand::GetOutbound { id })
            .await
            .ok();
        if let Some(CommandResult::Outbound(Some(record))) = row {
            self.metrics.record_outbound_sms(&record.line, state);
        }
    }
}

/// What a command's result counts (private, todo 33).
#[derive(Debug)]
enum Watch {
    /// A delivery on `line` (an empty line is "unknown").
    Inbound {
        /// The SIM line of the delivery.
        line: String,
    },
    /// A final outbound row `id` in `state`.
    Final {
        /// The outbound row id.
        id: Uuid,
        /// The final state the command moves the row to.
        state: FinalState,
    },
    /// An outbound row `id` a receipt may make final.
    Receipt {
        /// The outbound row id.
        id: Uuid,
    },
    /// Nothing counts.
    Nothing,
}

/// Maps an [`OutboundState`] onto its [`FinalState`] label (§R7.1);
/// the non-final states map to `None`.
const fn final_state_of(state: OutboundState) -> Option<FinalState> {
    match state {
        OutboundState::Delivered => Some(FinalState::Delivered),
        OutboundState::Failed => Some(FinalState::Failed),
        OutboundState::Rejected => Some(FinalState::Rejected),
        OutboundState::Unknown => Some(FinalState::Unknown),
        OutboundState::NoReport => Some(FinalState::NoReport),
        OutboundState::Expired => Some(FinalState::Expired),
        OutboundState::Pending
        | OutboundState::Submitting
        | OutboundState::Submitted
        | OutboundState::Accepted
        | OutboundState::EnRoute
        | OutboundState::ReportUnknown => None,
    }
}

/// Takes the [`Watch`] of one command by reference (todo 33): one `if let`
/// per counted variant, the last expression for everything else.
fn watch_of(command: &StoreCommand) -> Watch {
    if let StoreCommand::RecordDeliver { delivery }
    | StoreCommand::CommitReassembly {
        reference: _,
        total: _,
        expected_parts: _,
        delivery,
    } = command
    {
        return Watch::Inbound {
            line: delivery.line.clone(),
        };
    }
    if let StoreCommand::Transition {
        id,
        from: _,
        to,
        reply: _,
    } = command
        && let Some(state) = final_state_of(*to)
    {
        return Watch::Final { id: *id, state };
    }
    if let StoreCommand::ApplyReceipt {
        key: _,
        outbound_id,
        segment: _,
        failed_reply: _,
    } = command
    {
        return Watch::Receipt { id: *outbound_id };
    }
    Watch::Nothing
}

/// Maps one command onto the [`StoreOp`] label of its errors (todo 33):
/// one `matches!` per counted group, the last expression for everything
/// else.
const fn store_op_of(command: &StoreCommand) -> StoreOp {
    if matches!(
        command,
        StoreCommand::RecordDeliver { delivery: _ }
            | StoreCommand::CommitReassembly {
                reference: _,
                total: _,
                expected_parts: _,
                delivery: _,
            }
            | StoreCommand::ReassemblyPeek {
                line: _,
                source: _,
                reference: _,
                total: _,
            }
            | StoreCommand::ReassemblyGroups { older_than: _ }
            | StoreCommand::MarkInbound {
                id: _,
                from: _,
                to: _,
                retry_at: _,
                tg_ids: _,
                delete_body: _,
            }
            | StoreCommand::DeleteInboundBody { id: _ }
    ) {
        return StoreOp::Inbound;
    }
    if matches!(
        command,
        StoreCommand::ApplyReceipt {
            key: _,
            outbound_id: _,
            segment: _,
            failed_reply: _,
        } | StoreCommand::ExpirePendingDlr { now: _ }
            | StoreCommand::ListPendingReceipts
            | StoreCommand::ExpireNoReport { before: _ }
    ) {
        return StoreOp::Receipt;
    }
    if matches!(
        command,
        StoreCommand::RecoverDelivering | StoreCommand::ListSubmitting
    ) {
        return StoreOp::StartupScan;
    }
    if matches!(
        command,
        StoreCommand::Sweep { now: _, policy: _ }
            | StoreCommand::RecordHistoryIfOptedIn {
                record: _,
                policy: _,
            }
    ) {
        return StoreOp::Sweep;
    }
    StoreOp::Outbound
}

/// The final row a result makes, if any (todo 33): the state comes from
/// the command or from the answer, never from the row that is read
/// afterwards, because the row can already have changed again.
fn became_final(watch: &Watch, result: &CommandResult) -> Option<(Uuid, FinalState)> {
    if let Watch::Final { id, state } = watch
        && matches!(
            result,
            CommandResult::Transition(TransitionOutcome::Transitioned)
        )
    {
        return Some((*id, *state));
    }
    if let Watch::Receipt { id } = watch
        && let CommandResult::ApplyReceipt(ApplyOutcome::BecameFinal {
            state,
            chat: _,
            tg_message: _,
        }) = result
    {
        return final_state_of(*state).map(|label| (*id, label));
    }
    None
}

impl StorePort for MeteredStore {
    #[inline]
    fn send(&self, command: StoreCommand) -> SendFuture<'_> {
        Box::pin(async move {
            let watch = watch_of(&command);
            let op = store_op_of(&command);
            let sent = self.handle.send(command).await;
            let result = match sent {
                Ok(ok) => ok,
                Err(error) => {
                    self.metrics.record_store_error(op);
                    return Err(error);
                }
            };
            self.count_result(&watch, &result);
            if let Some((id, state)) = became_final(&watch, &result) {
                self.count_final(id, state).await;
            }
            Ok(result)
        })
    }

    #[inline]
    fn due_inbound(&self, now: Timestamp) -> DueInboundFuture<'_> {
        Box::pin(async move {
            let result = self.handle.due_inbound(now).await;
            if result.is_err() {
                self.metrics.record_store_error(StoreOp::Inbound);
            }
            result
        })
    }
}
