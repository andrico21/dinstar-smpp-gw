//! Outbound pipeline (todo 29): at-most-once submission with segment-level
//! ambiguity handling (plan §R7.1).
//!
//! Module doc only in todo 22; filled by todo 29.

use alloc::sync::Arc;
use core::{fmt, time::Duration};
#[cfg(test)]
use std::path::PathBuf;
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use dsgw_sms::{ConcatMode, ConcatRef, Encoding, Segment, SegmentError, SmsText, plan_segments};
use dsgw_store::{
    Command as StoreCommand, CommandResult, OutboundRecord, OutboundState, StatusReply, StoreError,
    TransitionOutcome,
};
use dsgw_telegram::Clock;
use jiff::Timestamp;
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(test)]
use crate::config::{
    BindMode, DigitString, DurationStr, GatewayTransport, InboundLineResolution, InterfaceVersion,
    PortIndex, TgUserId,
};
use crate::{
    audit::{SubmitOutcome, audit_submit_result},
    config::{Dc0Alphabet, GatewayConfig, LineId, LongMessageMode, ValidConfig},
    inbound::{StorePort, TimeSource},
    messenger::{Messenger, Reaction, RetryButton},
    model::{Line, MsisdnE164, OutboundSms, SubmitError, TransportState},
    transport::DeviceTransport,
    wake::DlrWake,
};

/// The outbound pipeline errors (plan §R7.1).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OutboundError {
    /// The store rejected a command.
    #[error("store: {0}")]
    Store(StoreError),
}

/// The outbound pipeline tick interval (§R7.1).
const OUTBOUND_TICK: Duration = Duration::from_millis(100);

/// The notice of an Unknown row (plan §R7.1).
const UNKNOWN_NOTICE: &str = "Outcome unknown: the gateway connection was lost before it confirmed. The recipient may already have received it.";

/// The notice text of an Expired row (plan §R7.1).
const EXPIRED_NOTICE: &str = "Not sent: gateway unavailable";

/// The outcome of one outbound submit, carried from the submit to the
/// finish (plan §R7.1).
struct Verdict {
    /// The state the row ends in.
    to: OutboundState,
    /// The submit outcome for the audit event.
    outcome: SubmitOutcome,
    /// The number of accepted segments.
    accepted: u32,
    /// The total number of segments.
    total: u32,
    /// The SMPP command status, when rejected.
    status: Option<u32>,
    /// The notice to the owner, when the row is not Submitted.
    notice: Option<String>,
}

/// The outbound pipeline (plan §R7.1).
pub struct OutboundPipeline<T> {
    /// The store port.
    store: Arc<dyn StorePort>,
    /// The device transport.
    transport: Arc<T>,
    /// The messenger.
    messenger: Arc<dyn Messenger>,
    /// The validated configuration.
    config: Arc<ValidConfig>,
    /// The DLR wake-up (plan §R19).
    dlr_wake: DlrWake,
    /// The shared time source.
    time: TimeSource,
    /// The last `ListOutbound` failure that was logged (at most once per minute).
    last_store_error_log: Mutex<Option<Timestamp>>,
    /// The rows a send task works on, mapped to their line.
    active: Mutex<HashMap<Uuid, String>>,
    /// Lines that refuse a new submission before this time (plan §R7.1).
    line_pause: Mutex<HashMap<String, Timestamp>>,
}

/// The parsed, validated context of one outbound row, shared by the fresh
/// and the resumed send paths (plan §R7.1).
struct SendContext {
    /// The SIM line.
    line_id: LineId,
    /// The destination number.
    destination: MsisdnE164,
    /// The number of segments the text plans into.
    total: u32,
}

/// Removes the row from [`OutboundPipeline::active`] when the send task ends.
struct ActiveGuard<T> {
    /// The pipeline.
    pipeline: Arc<OutboundPipeline<T>>,
    /// The row id.
    id: Uuid,
}

impl<T> Drop for ActiveGuard<T> {
    fn drop(&mut self) {
        let mut active = self
            .pipeline
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _removed = active.remove(&self.id);
    }
}

impl<T> fmt::Debug for OutboundPipeline<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutboundPipeline")
    }
}

impl<T> OutboundPipeline<T>
where
    T: DeviceTransport + Send + Sync + 'static,
{
    /// Builds the pipeline and runs it until `cancel` (plan §R7.1).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(
        store: Arc<dyn StorePort>,
        transport: Arc<T>,
        messenger: Arc<dyn Messenger>,
        config: Arc<ValidConfig>,
        dlr_wake: DlrWake,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
    ) -> Result<(), OutboundError> {
        let pipeline = Arc::new(Self {
            store,
            transport,
            messenger,
            config,
            dlr_wake,
            time: TimeSource::new(clock),
            last_store_error_log: Mutex::new(None),
            active: Mutex::new(HashMap::new()),
            line_pause: Mutex::new(HashMap::new()),
        });
        let _scanned = pipeline.startup_scan(cancel.clone()).await;
        pipeline.run_loop(cancel).await
    }

    /// The startup scan: every Submitting row becomes Unknown (plan §R7.1).
    ///
    /// Returns `false` when cancelled.
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn startup_scan(&self, cancel: CancellationToken) -> bool {
        loop {
            if cancel.is_cancelled() {
                return false;
            }
            let listed = self.store.send(StoreCommand::ListSubmitting).await;
            let rows = match listed {
                Ok(CommandResult::SubmittingRows(rows)) => rows,
                Ok(_) => Vec::new(),
                Err(err) => {
                    tracing::error!(%err, "outbound: startup scan: list submitting failed");
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return false,
                        () = sleep(OUTBOUND_TICK) => {}
                    }
                    continue;
                }
            };
            let mut repeat = false;
            for record in rows {
                let verdict = Verdict {
                    to: OutboundState::Unknown,
                    outcome: SubmitOutcome::Unknown,
                    accepted: u32::try_from(record.message_ids.len()).unwrap_or(u32::MAX),
                    total: u32::try_from(record.message_ids.len()).unwrap_or(u32::MAX),
                    status: None,
                    notice: Some(UNKNOWN_NOTICE.to_owned()),
                };
                let finished = self
                    .finish(&record, OutboundState::Submitting, verdict)
                    .await;
                if finished.is_err() {
                    repeat = true;
                }
            }
            if repeat {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return false,
                    () = sleep(OUTBOUND_TICK) => {}
                }
                continue;
            }
            return true;
        }
    }

    /// The pipeline loop (plan §R7.1).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    async fn run_loop(self: &Arc<Self>, cancel: CancellationToken) -> Result<(), OutboundError> {
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = sleep(OUTBOUND_TICK) => {}
            }
            self.pass(&mut tasks, &cancel).await;
        }
        let grace = Duration::from_secs(self.config.gateway.shutdown_grace.as_secs());
        let _grace = timeout(grace, async { while tasks.join_next().await.is_some() {} }).await;
        tasks.abort_all();
        Ok(())
    }

    /// One outbound pass (plan §R7.1).
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn pass(self: &Arc<Self>, tasks: &mut JoinSet<()>, cancel: &CancellationToken) {
        while tasks.try_join_next().is_some() {}
        let now = self.time.now();
        let listed = self.store.send(StoreCommand::ListOutbound { now }).await;
        let rows = match listed {
            Ok(CommandResult::OutboundRows(rows)) => rows,
            Ok(_) => return,
            Err(err) => {
                let log_now = self.time.now();
                let mut last = self
                    .last_store_error_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let due = last.is_none_or(|previous| {
                    log_now
                        .as_second()
                        .checked_sub(previous.as_second())
                        .is_some_and(|seconds| seconds >= 60)
                });
                if due {
                    *last = Some(log_now);
                }
                drop(last);
                if due {
                    tracing::error!(%err, "outbound: list outbound failed");
                }
                return;
            }
        };
        let expired = self.expire_pending(&rows, now).await;
        if !matches!(
            self.transport.state(),
            TransportState::Bound { tlvs_allowed: _ }
        ) {
            self.throttle_watchdog(cancel).await;
            return;
        }
        tracing::trace!(count = rows.len(), "outbound: pass");
        for record in rows {
            if expired.contains(&record.id) {
                continue;
            }
            if !self.claim(&record) {
                continue;
            }
            let guard = ActiveGuard {
                pipeline: Arc::clone(self),
                id: record.id,
            };
            let task = Arc::clone(self);
            let task_cancel = cancel.clone();
            let _handle = tasks.spawn(async move {
                task.send_message(record, task_cancel).await;
                drop(guard);
            });
        }
    }

    /// The throttle watchdog (plan §R7.1): while the transport is NOT bound,
    /// every Submitting row whose throttle pause started before
    /// `now - outbound_pending_ttl` and that is not active becomes Unknown
    /// with the Retry reply (never Expired).
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn throttle_watchdog(&self, cancel: &CancellationToken) {
        let now = self.time.now();
        let ttl = Duration::from_secs(self.config.limits.outbound_pending_ttl.as_secs());
        let older_than = now.checked_sub(ttl).unwrap_or(now);
        let listed = self
            .store
            .send(StoreCommand::ListThrottleResumeOlderThan { older_than })
            .await;
        let rows = match listed {
            Ok(CommandResult::SubmittingRows(rows)) => rows,
            Ok(_) => Vec::new(),
            Err(err) => {
                tracing::error!(%err, "outbound: throttle watchdog list failed");
                return;
            }
        };
        for record in rows {
            if cancel.is_cancelled() {
                return;
            }
            if self
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&record.id)
            {
                continue;
            }
            let verdict = Verdict {
                to: OutboundState::Unknown,
                outcome: SubmitOutcome::Unknown,
                accepted: u32::try_from(record.accepted_ids.len()).unwrap_or(u32::MAX),
                total: u32::try_from(record.accepted_ids.len()).unwrap_or(u32::MAX),
                status: None,
                notice: Some(UNKNOWN_NOTICE.to_owned()),
            };
            let _result = self
                .finish(&record, OutboundState::Submitting, verdict)
                .await;
        }
    }

    /// Expires every Pending row of this pass whose `pending_since` plus the
    /// outbound TTL is at most `now` and that is not active: `finish` is a
    /// compare-and-set, so a row that was started meanwhile is not touched.
    /// Returns the ids of the expired rows; an expired row is not submitted
    /// in the same pass.
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn expire_pending(&self, rows: &[OutboundRecord], now: Timestamp) -> Vec<Uuid> {
        let ttl = Duration::from_secs(self.config.limits.outbound_pending_ttl.as_secs());
        let expired: Vec<Uuid> = {
            let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            let mut expired: Vec<Uuid> = Vec::new();
            for record in rows {
                if record.state != OutboundState::Pending {
                    continue;
                }
                if active.contains_key(&record.id) {
                    continue;
                }
                let deadline = record
                    .pending_since
                    .checked_add(ttl)
                    .unwrap_or(record.pending_since);
                if deadline <= now {
                    expired.push(record.id);
                }
            }
            drop(active);
            expired
        };
        for record in rows {
            if !expired.contains(&record.id) {
                continue;
            }
            let verdict = Verdict {
                to: OutboundState::Expired,
                outcome: SubmitOutcome::Expired,
                accepted: 0_u32,
                total: 1_u32,
                status: None,
                notice: Some(EXPIRED_NOTICE.to_owned()),
            };
            let _result = self.finish(record, OutboundState::Pending, verdict).await;
        }
        expired
    }

    /// Claims `record` for a send task: `false` when the row is already
    /// active, its line is paused or its line already fills the window.
    fn claim(&self, record: &OutboundRecord) -> bool {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if active.contains_key(&record.id) {
            return false;
        }
        let now = self.time.now();
        let paused = self
            .line_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(record.line.as_str())
            .is_some_and(|until| *until > now);
        if paused {
            return false;
        }
        let window = self.config.gateway.window.max(1_u32);
        let on_line = active
            .values()
            .filter(|line| line.as_str() == record.line)
            .count();
        if u32::try_from(on_line).unwrap_or(u32::MAX) >= window {
            return false;
        }
        let _inserted = active.insert(record.id, record.line.clone());
        true
    }

    /// Pauses new submissions on `line` until `until` (plan §R7.1).
    fn pause_line(&self, line: &str, until: Timestamp) {
        let mut pause = self
            .line_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _inserted = pause.insert(line.to_owned(), until);
    }

    /// Sends `record` as one or more segments (plan §R7.1).
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn send_message(self: Arc<Self>, record: OutboundRecord, cancel: CancellationToken) {
        let line_id = match record.line.parse::<LineId>() {
            Ok(line_id) => line_id,
            Err(_parse_error) => {
                self.refuse(&record, "Not sent: this line is not configured any more")
                    .await;
                return;
            }
        };
        if self.config.line(&line_id).is_none() {
            self.refuse(&record, "Not sent: this line is not configured any more")
                .await;
            return;
        }
        let destination = match MsisdnE164::parse(record.destination.as_str()) {
            Ok(destination) => destination,
            Err(_parse_error) => {
                self.refuse(&record, "Not sent: the number is not valid")
                    .await;
                return;
            }
        };
        let transmissions = match transmission_count(&self.config, record.text.as_str()) {
            Ok(transmissions) => transmissions,
            Err(_segment_error) => {
                self.refuse(&record, "Not sent: the text cannot be sent as an SMS")
                    .await;
                return;
            }
        };
        let context = SendContext {
            line_id,
            destination,
            total: transmissions,
        };
        if let Some(next_segment) = record.next_segment {
            self.resume_message(&record, context, next_segment, cancel)
                .await;
            return;
        }
        let reference = if transmissions > 1_u32 {
            match self.udh_reference().await {
                Ok(reference) => reference,
                Err(err) => {
                    tracing::error!(%err, "outbound: udh reference failed");
                    let now = self.time.now();
                    let until = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
                    self.pause_line(record.line.as_str(), until);
                    return;
                }
            }
        } else {
            None
        };
        if cancel.is_cancelled() {
            return;
        }
        let id = record.id;
        let answer = self
            .store
            .send(StoreCommand::BeginSubmit { id, reference })
            .await;
        if !matches!(
            answer,
            Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
        ) {
            if let Err(err) = answer {
                tracing::error!(%id, %err, "outbound: begin submit failed");
                let now = self.time.now();
                let until = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
                self.pause_line(record.line.as_str(), until);
            }
            return;
        }
        self.send_segments(&record, &context, reference, 1_u32, Vec::new(), cancel)
            .await;
    }

    /// Resumes a throttled row at segment `next_segment` (plan §R7.1):
    /// `ResumeSubmit`, then the same send loop with the row's reference and
    /// accepted ids. `total` is recomputed; a `next_segment` of 0 or above
    /// `total` finishes the row from Submitting to Unknown.
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn resume_message(
        self: Arc<Self>,
        record: &OutboundRecord,
        context: SendContext,
        next_segment: u16,
        cancel: CancellationToken,
    ) {
        let id = record.id;
        if cancel.is_cancelled() {
            return;
        }
        let answer = self.store.send(StoreCommand::ResumeSubmit { id }).await;
        if !matches!(
            answer,
            Ok(CommandResult::Transition(TransitionOutcome::Transitioned))
        ) {
            if let Err(err) = answer {
                tracing::error!(%id, %err, "outbound: resume submit failed");
                let now = self.time.now();
                let until = now.checked_add(Duration::from_secs(5)).unwrap_or(now);
                self.pause_line(record.line.as_str(), until);
            }
            return;
        }
        let start = u32::from(next_segment);
        if start == 0_u32 || start > context.total {
            let verdict = Verdict {
                to: OutboundState::Unknown,
                outcome: SubmitOutcome::Unknown,
                accepted: u32::try_from(record.accepted_ids.len()).unwrap_or(u32::MAX),
                total: context.total,
                status: None,
                notice: Some(UNKNOWN_NOTICE.to_owned()),
            };
            let _result = self
                .finish(record, OutboundState::Submitting, verdict)
                .await;
            return;
        }
        let reference = record.concat_ref;
        let accepted_ids = record.accepted_ids.clone();
        self.send_segments(record, &context, reference, start, accepted_ids, cancel)
            .await;
    }

    /// Takes the next concatenation reference for the line (plan §R7.1):
    /// `NextUdh8Ref` in [`ConcatMode::Udh8`], `NextUdh16Ref` in
    /// [`ConcatMode::Udh16`] and [`ConcatMode::Sar`]; `None` in
    /// [`ConcatMode::Payload`].
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // NOT cancel-safe: the reference may be used up; the next message takes the
    // next one.
    async fn udh_reference(&self) -> Result<Option<u16>, StoreError> {
        match outbound_concat(&self.config.gateway) {
            ConcatMode::Udh8 => {
                let answer = self.store.send(StoreCommand::NextUdh8Ref).await;
                match answer {
                    Ok(CommandResult::NextUdh8Ref(reference)) => Ok(Some(u16::from(reference))),
                    Ok(_) => Ok(None),
                    Err(err) => Err(err),
                }
            }
            ConcatMode::Udh16 | ConcatMode::Sar => {
                let answer = self.store.send(StoreCommand::NextUdh16Ref).await;
                match answer {
                    Ok(CommandResult::NextUdh16Ref(reference)) => Ok(Some(reference)),
                    Ok(_) => Ok(None),
                    Err(err) => Err(err),
                }
            }
            ConcatMode::Payload | ConcatMode::None | _ => Ok(None),
        }
    }

    /// Sends every segment of `record` in order with one reference
    /// (plan §R7.1): no segment follows an unclear answer. A definite
    /// `Throttled` or `NotBound` answer pauses the row at the current
    /// segment instead of finishing it.
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn send_segments(
        &self,
        record: &OutboundRecord,
        context: &SendContext,
        reference: Option<u16>,
        start_segment: u32,
        mut accepted_ids: Vec<String>,
        cancel: CancellationToken,
    ) {
        let id = record.id;
        let total = context.total;
        let mut segment = start_segment;
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let sms = OutboundSms {
                outbound_id: id,
                line: context.line_id.clone(),
                destination: context.destination.clone(),
                text: SmsText::new(record.text.clone()),
                segment,
                segments_total: total,
                udh_ref: reference,
            };
            let receipt = self.transport.submit(sms).await;
            match receipt {
                Ok(accepted_receipt) => {
                    let message_id = accepted_receipt.message_id.clone();
                    let recorded = self
                        .store
                        .send(StoreCommand::RecordMessageIds {
                            id,
                            segment: u16::try_from(segment).unwrap_or(u16::MAX),
                            message_id,
                        })
                        .await;
                    if !matches!(recorded, Ok(CommandResult::RecordMessageIds)) {
                        tracing::error!(%id, "outbound: record message ids failed");
                        return;
                    }
                    accepted_ids.push(accepted_receipt.message_id);
                    if segment == total {
                        self.submit_finished(record, total).await;
                        return;
                    }
                    segment = segment.saturating_add(1_u32);
                }
                Err(SubmitError::Rejected(status)) => {
                    self.rejected_segment(record, segment, total, status).await;
                    return;
                }
                Err(SubmitError::Throttled | SubmitError::NotBound) => {
                    let throttled = matches!(receipt, Err(SubmitError::Throttled));
                    self.throttle_pause(
                        record,
                        reference,
                        segment,
                        &accepted_ids,
                        total,
                        throttled,
                    )
                    .await;
                    return;
                }
                Err(SubmitError::Ambiguous(_)) => {
                    let accepted = segment.saturating_sub(1_u32);
                    let verdict = Verdict {
                        to: OutboundState::Unknown,
                        outcome: SubmitOutcome::Unknown,
                        accepted,
                        total,
                        status: None,
                        notice: Some(UNKNOWN_NOTICE.to_owned()),
                    };
                    let _result = self
                        .finish(record, OutboundState::Submitting, verdict)
                        .await;
                    return;
                }
            }
        }
    }

    /// Finishes `record` as Rejected after a definite reject at `segment`
    /// (plan §R7.1).
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn rejected_segment(
        &self,
        record: &OutboundRecord,
        segment: u32,
        total: u32,
        status: u32,
    ) {
        let notice = if segment == 1_u32 {
            format!("Not sent: rejected by the gateway ({status:#010x})")
        } else {
            let accepted = segment.saturating_sub(1_u32);
            format!(
                "Partially sent: {accepted}/{total} segments accepted, then rejected ({status:#010x})"
            )
        };
        let verdict = Verdict {
            to: OutboundState::Rejected,
            outcome: SubmitOutcome::Rejected,
            accepted: segment.saturating_sub(1_u32),
            total,
            status: Some(status),
            notice: Some(notice),
        };
        let _result = self
            .finish(record, OutboundState::Submitting, verdict)
            .await;
    }

    /// Pauses `record` at `segment` after a definite `Throttled` or
    /// `NotBound` answer (plan §R7.1): the first segment goes back to
    /// Pending with a backoff, a later segment persists a throttle resume.
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn throttle_pause(
        &self,
        record: &OutboundRecord,
        reference: Option<u16>,
        segment: u32,
        accepted_ids: &[String],
        total: u32,
        throttled: bool,
    ) {
        let id = record.id;
        let now = self.time.now();
        let until = now
            .checked_add(Duration::from_secs(
                self.config.gateway.throttle_pause.as_secs(),
            ))
            .unwrap_or(now);
        if segment == 1_u32 {
            let answer = self
                .store
                .send(StoreCommand::PendingBackoff {
                    id,
                    not_before: until,
                })
                .await;
            if let Err(err) = answer {
                tracing::error!(%id, %err, "outbound: pending backoff failed");
            }
        } else if let Some(pause_reference) = reference {
            let next = u16::try_from(segment).unwrap_or(u16::MAX);
            let answer = self
                .store
                .send(StoreCommand::PersistThrottleResume {
                    id,
                    accepted_ids: accepted_ids.to_vec(),
                    next_segment: next,
                    reference: pause_reference,
                    pause_started_at: now,
                    not_before: until,
                })
                .await;
            if let Err(err) = answer {
                tracing::error!(%id, %err, "outbound: persist throttle resume failed");
            }
        } else {
            tracing::error!(%id, "outbound: throttle pause without a reference");
        }
        self.pause_line(record.line.as_str(), until);
        if throttled {
            audit_submit_result(
                id,
                record.line.as_str(),
                record.destination.as_str(),
                SubmitOutcome::Throttled,
                segment.saturating_sub(1_u32),
                total,
                None,
            );
        }
    }

    /// Finishes `record` as Submitted after its last segment (plan §R7.1).
    // NOT cancel-safe: a cancelled send leaves the row `Submitting`; the next
    // start turns it into `Unknown` and never sends it again.
    async fn submit_finished(&self, record: &OutboundRecord, total: u32) {
        let verdict = Verdict {
            to: OutboundState::Submitted,
            outcome: SubmitOutcome::Submitted,
            accepted: total,
            total,
            status: None,
            notice: None,
        };
        let finished = self
            .finish(record, OutboundState::Submitting, verdict)
            .await;
        match finished {
            Ok(true) => self.dlr_wake.notify_one(),
            Ok(false) => {}
            Err(_err) => {}
        }
    }

    /// Refuses `record` from Pending with `notice` (plan §R7.1).
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn refuse(&self, record: &OutboundRecord, notice: &str) {
        let verdict = Verdict {
            to: OutboundState::Rejected,
            outcome: SubmitOutcome::Rejected,
            accepted: 0_u32,
            total: 1_u32,
            status: None,
            notice: Some(notice.to_owned()),
        };
        let _result = self.finish(record, OutboundState::Pending, verdict).await;
    }

    /// Finishes one outbound row: transitions it and answers the owner
    /// (plan §R7.1).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    // NOT cancel-safe: the state is saved whole, but the audit line or the
    // metric may be missing.
    async fn finish(
        &self,
        record: &OutboundRecord,
        from: OutboundState,
        verdict: Verdict,
    ) -> Result<bool, StoreError> {
        let id = record.id;
        let tg_message = i32::try_from(record.tg_message);
        let message_id = tg_message.unwrap_or(0_i32);
        if tg_message.is_err() || message_id == 0_i32 {
            tracing::error!(%id, "outbound: the Telegram message id does not fit");
        }
        let retry =
            matches!(verdict.to, OutboundState::Unknown).then(|| RetryButton::for_outbound(id));
        let reply = verdict
            .notice
            .as_ref()
            .filter(|_| tg_message.is_ok() && message_id != 0_i32)
            .map(|notice| StatusReply {
                text: notice.clone(),
                keyboard: retry
                    .as_ref()
                    .map(RetryButton::callback_data)
                    .map(str::to_owned),
            });
        let transition = self
            .store
            .send(StoreCommand::Transition {
                id,
                from: vec![from],
                to: verdict.to,
                reply,
            })
            .await;
        let outcome = match transition {
            Ok(CommandResult::Transition(TransitionOutcome::Transitioned)) => true,
            Ok(
                CommandResult::Transition(TransitionOutcome::Conflict)
                | CommandResult::IngestUpdate(_)
                | CommandResult::SegmentResult
                | CommandResult::Deliver(_)
                | CommandResult::ApplyReceipt(_)
                | CommandResult::ExpirePendingDlr(_)
                | CommandResult::PendingReceipts(_)
                | CommandResult::ExpireNoReport(_)
                | CommandResult::MarkInbound(_)
                | CommandResult::RecoverDelivering(_)
                | CommandResult::ReassemblyGroup(_)
                | CommandResult::ReassemblyGroups(_)
                | CommandResult::RecordMessageIds
                | CommandResult::MapTgMessage
                | CommandResult::MapTgTopic
                | CommandResult::AckTgOutbox
                | CommandResult::CheckAndIncrement(_)
                | CommandResult::CapDay(_)
                | CommandResult::NextUdh8Ref(_)
                | CommandResult::NextUdh16Ref(_)
                | CommandResult::RecordHistoryIfOptedIn
                | CommandResult::Sweep(_)
                | CommandResult::Conversation(_)
                | CommandResult::TgOffset(_)
                | CommandResult::Lookup(_)
                | CommandResult::Outbound(_)
                | CommandResult::TgOutbox(_)
                | CommandResult::DeleteInboundBody
                | CommandResult::OutboundRows(_)
                | CommandResult::SubmittingRows(_)
                | CommandResult::Shutdown,
            ) => return Ok(false),
            Err(err) => {
                tracing::error!(%id, %err, "outbound: the result of a message was not saved");
                return Err(err);
            }
        };
        audit_submit_result(
            id,
            record.line.as_str(),
            record.destination.as_str(),
            verdict.outcome,
            verdict.accepted,
            verdict.total,
            verdict.status,
        );
        let reaction = match verdict.outcome {
            SubmitOutcome::Submitted => Reaction::ThumbsUp,
            SubmitOutcome::Rejected | SubmitOutcome::Expired => Reaction::ThumbsDown,
            SubmitOutcome::Unknown => Reaction::Thinking,
            SubmitOutcome::Throttled => Reaction::None,
        };
        if tg_message.is_ok() && message_id != 0_i32 {
            self.messenger.react(record.chat, message_id, reaction);
            if let Some(notice) = verdict.notice {
                self.messenger
                    .reply_queued(record.chat, message_id, SmsText::new(notice), retry);
            }
        }
        Ok(outcome)
    }
}

/// The destination addressing of one outbound SMS (plan §R4.9).
///
/// Returns `(dest_ton, dest_npi, value)`: the value carries the leading `+`
/// when `gateway.dest_plus`, otherwise the line's `routing_prefix` is
/// prepended to the digits.
#[must_use]
#[inline]
pub fn destination_address(
    gateway: &GatewayConfig,
    line: &Line,
    msisdn: &MsisdnE164,
) -> (u8, u8, String) {
    let value = if gateway.dest_plus {
        format!("+{}", msisdn.digits())
    } else {
        format!("{}{}", line.routing_prefix.as_str(), msisdn.digits())
    };
    (gateway.dest_ton, gateway.dest_npi, value)
}

/// The outbound text encoding (plan §R5.4, §R12).
#[must_use]
#[inline]
pub fn outbound_encoding(gateway: &GatewayConfig) -> Encoding {
    if gateway.outbound_gsm7 && gateway.dc0_alphabet == Dc0Alphabet::Gsm7Unpacked {
        Encoding::Gsm7Unpacked
    } else if gateway.outbound_gsm7 && gateway.dc0_alphabet == Dc0Alphabet::Gsm7Packed {
        Encoding::Gsm7Packed
    } else {
        Encoding::Ucs2
    }
}

/// The outbound concatenation mode (plan §R5.4, §R12).
#[must_use]
#[inline]
pub const fn outbound_concat(gateway: &GatewayConfig) -> ConcatMode {
    match gateway.long_message {
        LongMessageMode::Udh8 => ConcatMode::Udh8,
        LongMessageMode::Udh16 => ConcatMode::Udh16,
        LongMessageMode::Sar => ConcatMode::Sar,
        LongMessageMode::Payload => ConcatMode::Payload,
    }
}

/// The outbound `data_coding` byte (plan §R5.4, §R12).
#[must_use]
#[inline]
pub const fn outbound_data_coding(encoding: Encoding) -> u8 {
    match encoding {
        Encoding::Ucs2 => 0x08_u8,
        Encoding::Gsm7Unpacked | Encoding::Gsm7Packed | _ => 0x00_u8,
    }
}

/// Plans the segments of one outbound message (todo 29).
///
/// The encoding, the concatenation mode, the `ConcatRef` and
/// `limits.max_segments` come from the config, so the pipeline and the
/// transport can never disagree about the parts of a message.
///
/// # Errors
///
/// The [`SegmentError`] of [`plan_segments`]: [`SegmentError::TooLong`] when
/// the text needs more than `limits.max_segments` segments,
/// [`SegmentError::NotEncodable`] for a character outside the selected
/// encoding.
pub(crate) fn plan_outbound(
    config: &ValidConfig,
    text: &str,
    reference: Option<u16>,
) -> Result<Vec<Segment>, SegmentError> {
    let gateway = &config.gateway;
    let encoding = outbound_encoding(gateway);
    let concat = outbound_concat(gateway);
    let concat_ref = match reference {
        Some(sixteen) if concat == ConcatMode::Udh16 => ConcatRef::Sixteen(sixteen),
        Some(eight) => ConcatRef::Eight(u8::try_from(eight).unwrap_or(u8::MAX)),
        None => ConcatRef::Eight(0_u8),
    };
    let max_segments = usize::try_from(config.limits.max_segments).unwrap_or(usize::MAX);
    plan_segments(text, encoding, concat, concat_ref, max_segments)
}

/// The number of `submit_sm` transmissions of one outbound message (todo
/// 29).
///
/// 1 in [`ConcatMode::Payload`] (one `submit_sm` carries the WHOLE text in
/// the `message_payload` TLV), otherwise the number of planned segments.
///
/// # Errors
///
/// The [`SegmentError`] of [`plan_outbound`].
pub(crate) fn transmission_count(config: &ValidConfig, text: &str) -> Result<u32, SegmentError> {
    let segments = plan_outbound(config, text, None)?;
    if outbound_concat(&config.gateway) == ConcatMode::Payload {
        return Ok(1_u32);
    }
    Ok(u32::try_from(segments.len()).unwrap_or(u32::MAX))
}

/// Builds the [`LineId`] of the test line (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_line_id() -> LineId {
    "personal"
        .parse::<LineId>()
        .unwrap_or_else(|_err| unreachable!())
}

/// Builds the [`Line`] of the test line (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_line(prefix: &str) -> Line {
    Line {
        id: test_line_id(),
        port: "0"
            .parse::<PortIndex>()
            .unwrap_or_else(|_err| unreachable!()),
        label: "Personal SIM".to_owned(),
        msisdn: None,
        imsi: None,
        routing_prefix: prefix
            .parse::<DigitString>()
            .unwrap_or_else(|_err| unreachable!()),
        owner: "111111111"
            .parse::<TgUserId>()
            .unwrap_or_else(|_err| unreachable!()),
        send_enabled: true,
        daily_send_cap: 200_u32,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    }
}

/// Builds the [`GatewayConfig`] of the test gateway (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_gateway() -> GatewayConfig {
    GatewayConfig {
        transport: GatewayTransport::Smpp,
        host: "192.0.2.10".to_owned(),
        port: 2775_u16,
        system_id: "dsgw".to_owned(),
        password_file: PathBuf::new(),
        system_type: String::new(),
        interface_version: InterfaceVersion::Auto,
        bind: BindMode::Transceiver,
        window: 1_u32,
        bind_timeout: "15s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        response_timeout: "60s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        enquire_link_interval: "30s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        reconnect_min: "2s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        reconnect_max: "120s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        throttle_pause: "10s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        shutdown_grace: "10s"
            .parse::<DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        max_pdu_len: 66_560_u32,
        dest_ton: 0_u8,
        dest_npi: 1_u8,
        dest_plus: false,
        source_addr: String::new(),
        source_ton: 0_u8,
        source_npi: 0_u8,
        dc0_alphabet: Dc0Alphabet::Gsm7Unpacked,
        outbound_gsm7: false,
        long_message: LongMessageMode::Udh8,
        registered_delivery: true,
        inbound_line_resolution: InboundLineResolution::OnlyLine,
        inbound_line_tlv: None,
        tls: None,
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
mod tests {
    use dsgw_sms::{ConcatMode, Encoding};

    use super::{
        destination_address, outbound_concat, outbound_data_coding, outbound_encoding,
        test_gateway, test_line,
    };
    use crate::{
        config::{Dc0Alphabet, LongMessageMode},
        model::MsisdnE164,
    };

    /// `destination_address` builds the plus and prefix forms (§R4.9).
    #[test]
    fn destination_address_covers_plus_and_prefix() {
        let msisdn = MsisdnE164::parse("+79991234567").unwrap_or_else(|_err| unreachable!());

        // `dest_plus = false`: the routing prefix is prepended.
        let mut gateway = test_gateway();
        gateway.dest_plus = false;
        let line = test_line("91");
        let (ton, npi, value) = destination_address(&gateway, &line, &msisdn);
        assert_eq!(ton, 0_u8, "dest_ton mismatch");
        assert_eq!(npi, 1_u8, "dest_npi mismatch");
        assert_eq!(value, "9179991234567", "value mismatch");

        // `dest_plus = true`: the leading `+` is kept, the prefix is not.
        gateway.dest_plus = true;
        let (plus_ton, plus_npi, plus_value) = destination_address(&gateway, &line, &msisdn);
        assert_eq!(plus_ton, 0_u8, "dest_ton mismatch");
        assert_eq!(plus_npi, 1_u8, "dest_npi mismatch");
        assert_eq!(plus_value, "+79991234567", "value mismatch");
    }

    /// `outbound_encoding` maps the DC0 alphabet (§R5.4).
    #[test]
    fn outbound_encoding_maps_alphabets() {
        let mut gateway = test_gateway();
        gateway.outbound_gsm7 = false;
        assert_eq!(outbound_encoding(&gateway), Encoding::Ucs2, "ucs2 mismatch");

        gateway.outbound_gsm7 = true;
        gateway.dc0_alphabet = Dc0Alphabet::Gsm7Unpacked;
        assert_eq!(
            outbound_encoding(&gateway),
            Encoding::Gsm7Unpacked,
            "gsm7 unpacked mismatch"
        );

        gateway.dc0_alphabet = Dc0Alphabet::Gsm7Packed;
        assert_eq!(
            outbound_encoding(&gateway),
            Encoding::Gsm7Packed,
            "gsm7 packed mismatch"
        );
    }

    /// `outbound_concat` maps the long-message mode (§R5.4).
    #[test]
    fn outbound_concat_maps_modes() {
        let mut gateway = test_gateway();
        gateway.long_message = LongMessageMode::Udh8;
        assert_eq!(outbound_concat(&gateway), ConcatMode::Udh8, "udh8 mismatch");
        gateway.long_message = LongMessageMode::Udh16;
        assert_eq!(
            outbound_concat(&gateway),
            ConcatMode::Udh16,
            "udh16 mismatch"
        );
        gateway.long_message = LongMessageMode::Sar;
        assert_eq!(outbound_concat(&gateway), ConcatMode::Sar, "sar mismatch");
        gateway.long_message = LongMessageMode::Payload;
        assert_eq!(
            outbound_concat(&gateway),
            ConcatMode::Payload,
            "payload mismatch"
        );
    }

    /// `outbound_data_coding` maps the encoding (§R5.4).
    #[test]
    fn outbound_data_coding_maps_encodings() {
        assert_eq!(
            outbound_data_coding(Encoding::Ucs2),
            0x08_u8,
            "ucs2 mismatch"
        );
        assert_eq!(
            outbound_data_coding(Encoding::Gsm7Unpacked),
            0x00_u8,
            "gsm7 unpacked mismatch"
        );
        assert_eq!(
            outbound_data_coding(Encoding::Gsm7Packed),
            0x00_u8,
            "gsm7 packed mismatch"
        );
    }
}
