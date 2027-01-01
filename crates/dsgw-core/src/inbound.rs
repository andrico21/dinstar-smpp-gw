//! Inbound routing and the durable inbound pipeline (plan §R4.10-§R4.14,
//! §R5.5-§R5.7, §R6.3, §R6.6, §R7.3).
//!
//! `route_inbound` maps an inbound PDU onto its destination (pure). The
//! [`InboundPipeline`] consumes [`TransportEvent::Deliver`], classifies each
//! PDU (§R4.12), decodes the user data (§R4.10), resolves the line
//! (decision 0001), records the delivery in one store transaction
//! (§R4.13: dedup, backlog, reassembly, inbox) and acks according to the
//! outcome. The [`DeliveryWorker`] loads `Stored` rows, renders them
//! (§R6.6, §R5.7), resolves the destination (§R6.3), calls
//! [`Messenger::deliver`] (forum: `ensure_topic` first), records the message
//! ids, maps the Telegram message, deletes the body and sets `Delivered`;
//! failed rows carry a retry time (2s..10min) and never block the others; a
//! paused destination holds the row.
//!
//! # Must NOTs
//!
//! - Never ack before the store commit (§R4.13).
//! - Never log text or numbers unmasked (§R11.3).

use alloc::sync::Arc;
use core::{
    fmt::{self, Write as _},
    pin::Pin,
    str::FromStr as _,
    time::Duration,
};
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::Instant,
};

use bytes::Bytes;
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSm, EncodeOptions, HEADER_LEN, Header, KnownCommand,
    KnownStatus, Pdu, esm_message_type,
};
use dsgw_sms::{
    Receipt, SmsText, decode_ia5, decode_latin1, decode_unpacked, decode_utf16be,
    normalize_national_8, parse_receipt_text, sanitize_for_telegram, unpack,
};
use dsgw_store::{
    Command as StoreCommand, CommandResult, DeliverOutcome, DeliverRequest, InboundRecord,
    InboundState, ReceiptRecord, ReceiptState, StoreError, StoreHandle, TransitionOutcome,
};
use dsgw_telegram::Clock;
use jiff::{SignedDuration, Timestamp, tz::TimeZone};
use tokio::{sync::mpsc, time::sleep};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    config::{Dc0Alphabet, InboundLineResolution, LineId, TgUserId, ValidConfig},
    messenger::Messenger,
    model::{
        AckHandle, ChatMode, DeliverError, Destination, DestinationKey, InboundRender, RawDeliver,
        TransportEvent,
    },
    paused::PausedDestinations,
    transport_smpp::session_state_name,
    wake::DlrWake,
};

/// The inbound routing decision (plan §R6.3).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Routing {
    /// Deliver to the destination of `owner` on `line`.
    Deliver {
        /// The destination.
        destination: Destination,
        /// The conversation owner.
        owner: TgUserId,
    },
    /// Quarantine: the line is unknown (fail closed, never delivered).
    Quarantine {
        /// The quarantine reason.
        reason: QuarantineReason,
    },
}

/// The quarantine reason of an inbound PDU (plan §R6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum QuarantineReason {
    /// The line could not be resolved.
    UnknownLine,
    /// The PDU could not be decoded.
    Undecodable,
}

/// Routes an inbound PDU to its destination (plan §R6.3).
///
/// The conversation owner is resolved by the caller (the store lookup of
/// `(line, source)`); `None` means a new conversation, whose owner becomes
/// `line.owner`.
#[must_use]
#[inline]
pub fn route_inbound(
    config: &ValidConfig,
    line: &LineId,
    conversation_owner: Option<TgUserId>,
) -> Routing {
    let Some(line_config) = config.line(line) else {
        return Routing::Quarantine {
            reason: QuarantineReason::UnknownLine,
        };
    };
    let owner = conversation_owner.unwrap_or(line_config.owner);
    let Some(destination) = config.destination(owner, line) else {
        return Routing::Quarantine {
            reason: QuarantineReason::UnknownLine,
        };
    };
    Routing::Deliver {
        destination: destination.clone(),
        owner,
    }
}

// ---------------------------------------------------------------------------
// Store port (the pipeline's store seam, injectable for the failure tests).
// ---------------------------------------------------------------------------

/// The boxed future of [`StorePort::send`].
pub(crate) type SendFuture<'future> =
    Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + 'future>>;

/// The boxed future of [`StorePort::due_inbound`].
pub(crate) type DueInboundFuture<'future> =
    Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + 'future>>;

/// The store port of the inbound pipeline (todo 28): the writer command
/// surface plus the read handles, so a test can inject a failing store.
pub trait StorePort: Send + Sync + fmt::Debug {
    /// Sends one store command and awaits the reply.
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    fn send(&self, command: StoreCommand) -> SendFuture<'_>;

    /// The inbound rows that are due for delivery (§R7.3).
    ///
    /// # Errors
    ///
    /// Propagates the store errors.
    fn due_inbound(&self, now: Timestamp) -> DueInboundFuture<'_>;
}

impl StorePort for StoreHandle {
    #[inline]
    fn send(&self, command: StoreCommand) -> SendFuture<'_> {
        Box::pin(Self::send(self, command))
    }

    #[inline]
    fn due_inbound(&self, now: Timestamp) -> DueInboundFuture<'_> {
        Box::pin(Self::due_inbound(self, now))
    }
}

// ---------------------------------------------------------------------------
// Time source (the injected clock mapped onto jiff timestamps).
// ---------------------------------------------------------------------------

/// A jiff timestamp source over the injected [`Clock`] (todo 28).
///
/// The monotonic clock is anchored to a jiff timestamp once, so paused-time
/// tests advance the store's `received_at` and the reassembly cutoff
/// together.
#[derive(Clone)]
pub struct TimeSource {
    /// The injected clock.
    clock: Arc<dyn Clock>,
    /// The anchor instant.
    origin_instant: Instant,
    /// The anchor timestamp.
    origin_jiff: Timestamp,
}

impl fmt::Debug for TimeSource {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TimeSource")
    }
}

impl TimeSource {
    /// Anchors `clock` at "now".
    #[must_use]
    #[inline]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let now = clock.now();
        Self {
            clock,
            origin_instant: now,
            origin_jiff: Timestamp::now(),
        }
    }

    /// The current timestamp.
    #[must_use]
    #[inline]
    pub fn now(&self) -> Timestamp {
        let elapsed = self
            .clock
            .now()
            .saturating_duration_since(self.origin_instant);
        let secs = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
        self.origin_jiff
            .checked_add(SignedDuration::from_secs(secs))
            .unwrap_or(self.origin_jiff)
    }

    /// The injected clock.
    #[must_use]
    #[inline]
    pub const fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }
}

// ---------------------------------------------------------------------------
// User-data decoding (§R4.10).
// ---------------------------------------------------------------------------

/// The decoded user data of an inbound PDU (§R4.10).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Decoded {
    /// Decodable text.
    Text(String),
    /// 8-bit binary: `[binary SMS, N bytes]`.
    Binary(usize),
    /// Unsupported `data_coding`: `[unsupported data_coding 0xNN, N bytes]`.
    Unsupported(u8, usize),
    /// The bytes are not valid text for their `data_coding`; carries the
    /// readable rest, broken units replaced by U+FFFD.
    Broken(String),
}

impl Decoded {
    /// The rendered marker text of a binary or unsupported payload.
    #[must_use]
    #[inline]
    pub fn marker(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Binary(len) => format!("[binary SMS, {len} bytes]"),
            Self::Unsupported(coding, len) => {
                format!("[unsupported data_coding {coding:#04x}, {len} bytes]")
            }
            Self::Broken(rest) => rest.clone(),
        }
    }

    /// Whether the payload decoded to text.
    #[must_use]
    #[inline]
    pub const fn is_text(&self) -> bool {
        matches!(self, Self::Text(_))
    }
}

/// Decodes GSM 7-bit user data under the DC0 alphabet hint: unpacked bytes
/// are decoded directly; packed bytes are unpacked into septets first.
///
/// The `latin1` setting is handled by the caller for `data_coding` `0x00` only.
fn decode_gsm7(user_data: &[u8], dc0: Dc0Alphabet) -> Decoded {
    match dc0 {
        Dc0Alphabet::Gsm7Unpacked | Dc0Alphabet::Latin1 => {
            Decoded::Text(decode_unpacked(user_data))
        }
        Dc0Alphabet::Gsm7Packed => {
            let bits = user_data.len().saturating_mul(8);
            let septet_count = bits.div_euclid(7);
            // The fill bits are padding before the first septet; they are
            // zero for a message without a UDH.
            unpack(user_data, 0_u32, septet_count)
                .map_or(Decoded::Broken(String::new()), |septets| {
                    Decoded::Text(decode_unpacked(&septets))
                })
        }
    }
}

/// Decodes the user data of an inbound PDU under its `data_coding`
/// (§R4.10, S5 section 4.7.7 Table 4-46).
///
/// `0x00`-`0x0E` match exactly (never mask `0x00`-`0xBF`); `0xC0`-`0xDF` are
/// GSM 7-bit; `0xE0`-`0xEF` are UCS-2; `0xF0`-`0xFF` split on bit 2 (clear =
/// GSM 7-bit, set = 8-bit binary); every other value is unsupported.
#[must_use]
#[inline]
pub fn decode_user_data(data_coding: u8, dc0: Dc0Alphabet, user_data: &[u8]) -> Decoded {
    let len = user_data.len();
    match data_coding {
        0x00 => match dc0 {
            Dc0Alphabet::Gsm7Unpacked | Dc0Alphabet::Gsm7Packed => decode_gsm7(user_data, dc0),
            Dc0Alphabet::Latin1 => Decoded::Text(decode_latin1(user_data)),
        },
        0x01 => Decoded::Text(decode_ia5(user_data)),
        0x02 | 0x04 => Decoded::Binary(len),
        0x03 => Decoded::Text(decode_latin1(user_data)),
        0x08 | 0xE0..=0xEF => match decode_utf16be(user_data) {
            Ok(text) => Decoded::Text(text),
            Err(_err) => Decoded::Broken(lossy_utf16(user_data)),
        },
        0x05..=0x07 | 0x09..=0x0E | 0x10..=0xBF | 0x0F => Decoded::Unsupported(data_coding, len),
        0xC0..=0xDF => decode_gsm7(user_data, dc0),
        0xF0..=0xFF => {
            if data_coding & 0x04 == 0 {
                decode_gsm7(user_data, dc0)
            } else {
                Decoded::Binary(len)
            }
        }
    }
}

/// Decodes UCS-2 bytes lossily for a broken text: the bytes are taken in
/// pairs, an odd last octet is ignored, broken units become U+FFFD.
fn lossy_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The line id or the empty string (the store's line field is a `String`).
#[must_use]
#[inline]
fn line_id_or_empty(line: Option<&LineId>) -> &str {
    line.map_or("", LineId::as_str)
}

// ---------------------------------------------------------------------------
// Line resolution (decision 0001).
// ---------------------------------------------------------------------------

/// Resolves the line an inbound PDU arrived on (decision 0001).
///
/// `only-line` when exactly one line is configured, `destination-addr`
/// matches `line.msisdn`, `port` matches `line.port`, `imsi` matches
/// `line.imsi`, `tlv` matches the configured vendor TLV tag.
///
/// For `port` and `imsi` the address must be exactly the decimal port or the
/// digits of the IMSI: a gateway that names no SIM, or one without a line,
/// must not reach any line.
///
/// For `destination-addr` a leading plus sign is ignored on both sides,
/// everything else must be equal.
#[must_use]
#[inline]
pub fn resolve_line(config: &ValidConfig, pdu: &DeliverSm) -> Option<LineId> {
    let destination = String::from_utf8_lossy(&pdu.fields.destination_addr).into_owned();
    match config.gateway.inbound_line_resolution {
        InboundLineResolution::OnlyLine => {
            if config.lines.len() == 1 {
                config.lines.first().map(|line| line.id.clone())
            } else {
                None
            }
        }
        InboundLineResolution::DestinationAddr => {
            let number = destination.strip_prefix('+').unwrap_or(&destination);
            config
                .lines
                .iter()
                .find(|line| {
                    line.msisdn
                        .as_deref()
                        .is_some_and(|msisdn| msisdn.strip_prefix('+').unwrap_or(msisdn) == number)
                })
                .map(|line| line.id.clone())
        }
        InboundLineResolution::Port => config
            .lines
            .iter()
            .find(|line| line.port.to_string() == destination)
            .map(|line| line.id.clone()),
        InboundLineResolution::Imsi => config
            .lines
            .iter()
            .find(|line| line.imsi.as_deref() == Some(destination.as_str()))
            .map(|line| line.id.clone()),
        InboundLineResolution::Tlv => {
            let tag = config.gateway.inbound_line_tlv?;
            pdu.tlvs
                .iter()
                .find(|tlv| tlv.tag_raw() == tag)
                .and_then(|tlv| {
                    let value = String::from_utf8_lossy(&tlv.value).into_owned();
                    value.parse::<LineId>().ok()
                })
        }
    }
}

// ---------------------------------------------------------------------------
// The inbound pipeline.
// ---------------------------------------------------------------------------

/// The inbound pipeline error (todo 28).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InboundError {
    /// A store failure.
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// A messenger failure.
    #[error("messenger: {0}")]
    Messenger(String),
}

/// The inbound pipeline (todo 28, plan §R4.10-§R4.14, §R6.3).
///
/// Consumes [`TransportEvent::Deliver`], classifies and decodes each PDU,
/// records it in one store transaction and acks according to the outcome
/// (§R4.13: never ack before the commit).
pub struct InboundPipeline {
    /// The store.
    store: Arc<dyn StorePort>,
    /// The validated config.
    config: Arc<ValidConfig>,
    /// The messenger (the quarantine notice, §R7.3).
    messenger: Arc<dyn Messenger>,
    /// The paused destinations.
    paused: PausedDestinations,
    /// The DLR wake.
    dlr_wake: DlrWake,
    /// The time source.
    time: TimeSource,
}

impl fmt::Debug for InboundPipeline {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InboundPipeline")
    }
}

impl InboundPipeline {
    /// The paused destinations.
    #[must_use]
    #[inline]
    pub const fn paused(&self) -> &PausedDestinations {
        &self.paused
    }

    /// Builds a pipeline.
    #[must_use]
    #[inline]
    pub fn new(
        store: Arc<dyn StorePort>,
        config: Arc<ValidConfig>,
        messenger: Arc<dyn Messenger>,
        paused: PausedDestinations,
        dlr_wake: DlrWake,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            config,
            messenger,
            paused,
            dlr_wake,
            time: TimeSource::new(clock),
        }
    }

    /// Runs the inbound pipeline until `cancel` (todo 28).
    ///
    /// # Errors
    ///
    /// Propagates the pipeline errors (the store and the messenger).
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the pipeline's seams are injected individually (plan §R19)"
    )]
    pub async fn run(
        transport_events: mpsc::Receiver<TransportEvent>,
        store: Arc<dyn StorePort>,
        config_view: Arc<ValidConfig>,
        messenger: Arc<dyn Messenger>,
        paused: PausedDestinations,
        dlr_wake: DlrWake,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
    ) -> Result<(), InboundError> {
        let pipeline = Self::new(store, config_view, messenger, paused, dlr_wake, clock);
        pipeline.run_loop(transport_events, cancel).await
    }

    /// The pipeline loop.
    ///
    /// # Errors
    ///
    /// Propagates the pipeline errors (the store and the messenger).
    // NOT cancel-safe: without an answer the gateway sends the SMS again; the
    // dedup row keeps it single.
    #[inline]
    async fn run_loop(
        &self,
        mut transport_events: mpsc::Receiver<TransportEvent>,
        cancel: CancellationToken,
    ) -> Result<(), InboundError> {
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break Ok(()),
                event = transport_events.recv() => {
                    match event {
                        Some(TransportEvent::Deliver { raw, ack }) => {
                            self.handle_deliver(*raw, &ack).await;
                        }
                        Some(TransportEvent::Malformed { frame, ack }) => {
                            self.handle_malformed(&frame, &ack).await;
                        }
                        Some(TransportEvent::StateChanged(state)) => {
                            let lines: Vec<&str> =
                                self.config.lines.iter().map(|line| line.id.as_str()).collect();
                            tracing::debug!(
                                line = %lines.join(","),
                                state = session_state_name(state),
                                "inbound: transport state changed",
                            );
                        }
                        None => break Ok(()),
                    }
                }
            }
        }
    }

    /// Handles one inbound PDU (§R4.12, §R4.13).
    // NOT cancel-safe: without an answer the gateway sends the SMS again; the
    // dedup row keeps it single.
    #[inline]
    #[expect(
        clippy::too_many_lines,
        reason = "the classification is one linear pass over the PDU (plan §R4.12)"
    )]
    async fn handle_deliver(&self, raw: RawDeliver, ack: &AckHandle) {
        let pdu = &raw.pdu;
        let line = resolve_line(&self.config, pdu);
        let esm_class = pdu.fields.esm_class;
        let message_type = esm_message_type(esm_class);
        let received_at = self.time.now();

        // SME ack (esm_class 0x08 / 0x10): ack only, never delivered (§R4.12).
        if message_type == 0x08 || message_type == 0x10 {
            tracing::debug!(
                line = line_id_or_empty(line.as_ref()),
                "inbound: SME acknowledgement",
            );
            ack.ok();
            return;
        }

        // Receipt (esm_class 0x04 MC delivery receipt, 0x20 intermediate).
        if message_type == 0x04 || message_type == 0x20 {
            // The receipt text (`id: ... stat: DELIVRD err: ...`) is the
            // fallback when no `message_state` TLV carries the state.
            let body = body_of(pdu);
            let receipt = parse_receipt_text(&String::from_utf8_lossy(body));
            let state = receipt_state_from_tlvs(pdu)
                .or_else(|| {
                    receipt
                        .stat
                        .as_deref()
                        .map(Receipt::state_from_stat)
                        .map(store_receipt_state)
                })
                .unwrap_or(if message_type == 0x20 {
                    ReceiptState::EnRoute
                } else {
                    ReceiptState::ReportUnknown
                });
            let message_id = pdu
                .tlvs
                .iter()
                .find_map(|tlv| tlv.receipted_message_id().ok().map(str::to_owned))
                .or_else(|| receipt.id.clone());
            // A receipt without a correlation id can never be matched
            // against an outbound row: acknowledge and drop it (§R8.6).
            let has_id = message_id.as_deref().is_some_and(|id| {
                !id.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0')
                    .is_empty()
            });
            if !has_id {
                tracing::warn!(
                    line = line_id_or_empty(line.as_ref()),
                    "inbound: receipt without a message id",
                );
                ack.ok();
                return;
            }
            let request = DeliverRequest {
                line: line_id_or_empty(line.as_ref()).to_owned(),
                source: c_octet(&pdu.fields.source_addr),
                destination: c_octet(&pdu.fields.destination_addr),
                data_coding: pdu.fields.data_coding,
                esm_class,
                udh_ref: None,
                udh_total: None,
                udh_seq: None,
                user_data: body.to_vec(),
                text: None,
                receipt: Some(ReceiptRecord {
                    schema: dsgw_store::SCHEMA_VERSION,
                    state,
                    message_id,
                    err: receipt.err.as_deref().and_then(|err| err.parse().ok()),
                    network_error_code: pdu.tlvs.iter().find_map(|tlv| {
                        tlv.network_error_code()
                            .ok()
                            .map(|(_network_type, code)| u32::from(code))
                    }),
                    received_at,
                }),
                raw_pdu: None,
                quarantine_reason: None,
                backlog_max: u64::from(self.config.limits.inbound_backlog_max),
                dedup_ttl_secs: self.config.limits.dedup_ttl.as_secs(),
                received_at,
                segments_missing: None,
            };
            match self
                .store
                .send(StoreCommand::RecordDeliver { delivery: request })
                .await
            {
                Ok(CommandResult::Deliver(DeliverOutcome::ReceiptStored)) => {
                    self.dlr_wake.notify_one();
                    ack.ok();
                }
                Ok(_) => ack.ok(),
                Err(_err) => ack.temp_error(),
            }
            return;
        }

        // Unsupported esm_class: quarantine (§R4.12).
        if message_type != 0x00 {
            self.quarantine(
                &raw,
                line.as_ref(),
                "unsupported-esm-class",
                received_at,
                ack,
            )
            .await;
            return;
        }

        // An unresolvable line: quarantine `unknown-line` (§R6.3, fail
        // closed, never delivered).
        if line.is_none() {
            self.quarantine(&raw, line.as_ref(), "unknown-line", received_at, ack)
                .await;
            return;
        }

        // Mobile-originated: decode (§R4.10, §R5). esm_class 0x40 is the
        // UDHI bit (a concatenated message), not a message type: the
        // `esm_message_type` mask (0x3C) never sees it.
        // A long message may arrive with `sm_length = 0` and the body in a
        // `message_payload` TLV; `split_udh` reads that form and strips a
        // UDH from it exactly as from `short_message`.
        let (udh_ref, udh_total, udh_seq, user_data) = split_udh(pdu);
        let decoded = decode_user_data(
            pdu.fields.data_coding,
            self.config.gateway.dc0_alphabet,
            &user_data,
        );
        let single = !is_concat_part(udh_ref, udh_total, udh_seq);
        warn_impossible_part(line.as_ref(), udh_total, udh_seq);
        // Broken text: quarantine `undecodable` (§R7.3). Binary and
        // unsupported payloads are delivered with their marker text; a
        // concatenated part is decoded after the join.
        if matches!(decoded, Decoded::Broken(_)) && single {
            self.quarantine(&raw, line.as_ref(), "undecodable", received_at, ack)
                .await;
            return;
        }
        let text = match &decoded {
            Decoded::Text(text) => Some(text.clone()),
            Decoded::Binary(_) | Decoded::Unsupported(_, _) => single.then(|| decoded.marker()),
            Decoded::Broken(_) => None,
        };

        let request = DeliverRequest {
            line: line_id_or_empty(line.as_ref()).to_owned(),
            source: canonical_sender(
                line.as_ref(),
                pdu.fields.source_addr_ton,
                &c_octet(&pdu.fields.source_addr),
                &self.config,
            ),
            destination: c_octet(&pdu.fields.destination_addr),
            data_coding: pdu.fields.data_coding,
            esm_class,
            udh_ref,
            udh_total,
            udh_seq,
            user_data: user_data.clone(),
            text,
            receipt: None,
            raw_pdu: None,
            quarantine_reason: None,
            backlog_max: u64::from(self.config.limits.inbound_backlog_max),
            dedup_ttl_secs: self.config.limits.dedup_ttl.as_secs(),
            received_at,
            segments_missing: None,
        };

        match self
            .store
            .send(StoreCommand::RecordDeliver { delivery: request })
            .await
        {
            Ok(CommandResult::Deliver(DeliverOutcome::Stored(row_id))) => {
                tracing::info!(
                    line = line_id_or_empty(line.as_ref()),
                    %row_id,
                    "inbound: stored",
                );
                ack.ok();
            }
            Ok(CommandResult::Deliver(DeliverOutcome::Duplicate)) => {
                tracing::debug!(
                    line = line_id_or_empty(line.as_ref()),
                    "inbound: duplicate within the dedup TTL",
                );
                ack.ok();
                // A repeated last part whose group commit failed before is
                // a Duplicate: finish the group here instead of waiting for
                // the timeout ticker. `complete_reassembly` returns at once
                // for a message without parts and for a group that is gone
                // or incomplete, so a normal duplicate stays a duplicate.
                self.complete_reassembly(&raw, line.as_ref(), received_at)
                    .await;
            }
            Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull)) => {
                tracing::error!(
                    line = line_id_or_empty(line.as_ref()),
                    "inbound: backlog full",
                );
                ack.temp_error();
            }
            Ok(CommandResult::Deliver(DeliverOutcome::ReassemblyPending)) => {
                ack.ok();
                self.complete_reassembly(&raw, line.as_ref(), received_at)
                    .await;
            }
            Ok(CommandResult::Deliver(DeliverOutcome::ReceiptStored)) => {
                self.dlr_wake.notify_one();
                ack.ok();
            }
            Ok(_) => ack.ok(),
            Err(_err) => ack.temp_error(),
        }
    }

    /// Quarantines an undecodable or unsupported PDU (§R7.3).
    // NOT cancel-safe: without an answer the gateway sends the SMS again; the
    // dedup row keeps it single.
    #[inline]
    async fn quarantine(
        &self,
        raw: &RawDeliver,
        line: Option<&LineId>,
        reason: &str,
        received_at: Timestamp,
        ack: &AckHandle,
    ) {
        let frame = encode_deliver_frame(&raw.pdu);
        let request = DeliverRequest {
            line: line_id_or_empty(line).to_owned(),
            source: c_octet(&raw.pdu.fields.source_addr),
            destination: c_octet(&raw.pdu.fields.destination_addr),
            data_coding: raw.pdu.fields.data_coding,
            esm_class: raw.pdu.fields.esm_class,
            udh_ref: None,
            udh_total: None,
            udh_seq: None,
            user_data: raw.pdu.fields.short_message.to_vec(),
            text: None,
            receipt: None,
            raw_pdu: Some(frame),
            quarantine_reason: Some(reason.to_owned()),
            backlog_max: u64::from(self.config.limits.inbound_backlog_max),
            dedup_ttl_secs: self.config.limits.dedup_ttl.as_secs(),
            received_at,
            segments_missing: None,
        };
        self.record_quarantine(request, line, reason, ack).await;
    }

    /// Quarantines a PDU whose body cannot be decoded (§R4.13). Nothing in
    /// it can be trusted, so the line is known only when there is one line.
    // NOT cancel-safe: without an answer the gateway sends the SMS again; the
    // dedup row keeps it single.
    #[inline]
    async fn handle_malformed(&self, frame: &Bytes, ack: &AckHandle) {
        let line = match self.config.gateway.inbound_line_resolution {
            InboundLineResolution::OnlyLine => self.config.lines.first().map(|line| &line.id),
            InboundLineResolution::DestinationAddr
            | InboundLineResolution::Port
            | InboundLineResolution::Imsi
            | InboundLineResolution::Tlv => None,
        };
        let request = DeliverRequest {
            line: line_id_or_empty(line).to_owned(),
            source: String::new(),
            destination: String::new(),
            data_coding: 0_u8,
            esm_class: 0_u8,
            udh_ref: None,
            udh_total: None,
            udh_seq: None,
            user_data: frame.get(HEADER_LEN..).unwrap_or_default().to_vec(),
            text: None,
            receipt: None,
            raw_pdu: Some(frame.to_vec()),
            quarantine_reason: Some("undecodable".to_owned()),
            backlog_max: u64::from(self.config.limits.inbound_backlog_max),
            dedup_ttl_secs: self.config.limits.dedup_ttl.as_secs(),
            received_at: self.time.now(),
            segments_missing: None,
        };
        self.record_quarantine(request, line, "undecodable", ack)
            .await;
    }

    /// Stores one quarantine row, posts the owner notice and acknowledges.
    // NOT cancel-safe: without an answer the gateway sends the SMS again; the
    // dedup row keeps it single.
    #[inline]
    async fn record_quarantine(
        &self,
        request: DeliverRequest,
        line: Option<&LineId>,
        reason: &str,
        ack: &AckHandle,
    ) {
        match self
            .store
            .send(StoreCommand::RecordDeliver { delivery: request })
            .await
        {
            Ok(CommandResult::Deliver(DeliverOutcome::Quarantined(row_id))) => {
                tracing::error!(
                    line = line_id_or_empty(line),
                    %row_id,
                    reason,
                    "inbound: quarantined",
                );
                // The owner notice (§R7.3): "An SMS could not be decoded
                // (stored for diagnosis, id <uuid>)".
                if let Some(notice_line) = line {
                    let _notice = quarantine_notice(
                        Arc::clone(&self.messenger),
                        Arc::clone(&self.config),
                        notice_line,
                        row_id,
                    )
                    .await;
                }
                ack.ok();
            }
            Ok(_) => ack.ok(),
            Err(_err) => ack.temp_error(),
        }
    }

    /// Completes a reassembly group once every part has arrived (§R5.5).
    // NOT cancel-safe: the parts stay in the store; the ticker puts them
    // together later.
    #[inline]
    async fn complete_reassembly(
        &self,
        raw: &RawDeliver,
        line: Option<&LineId>,
        received_at: Timestamp,
    ) {
        let (Some(udh_ref), Some(total), Some(_seq)) =
            (udh_ref_of(raw), udh_total_of(raw), udh_seq_of(raw))
        else {
            return;
        };
        if total <= 1 {
            return;
        }
        let Some(reassembly_line) = line else { return };
        let source = canonical_sender(
            Some(reassembly_line),
            raw.pdu.fields.source_addr_ton,
            &c_octet(&raw.pdu.fields.source_addr),
            &self.config,
        );
        let peek = self
            .store
            .send(StoreCommand::ReassemblyPeek {
                line: reassembly_line.as_str().to_owned(),
                source: source.clone(),
                reference: udh_ref,
                total,
            })
            .await;
        let Ok(CommandResult::ReassemblyGroup(parts)) = peek else {
            return;
        };
        if u16::try_from(parts.len()).unwrap_or(0) != total {
            return;
        }
        self.store_group(
            reassembly_line,
            &source,
            udh_ref,
            total,
            parts.len(),
            received_at,
        )
        .await;
    }

    /// Joins and decodes a reassembly group, then stores the joined message
    /// and deletes the parts in one transaction (§R5.5).
    // cancel-safe: the group is stored whole by one store command, or its parts
    // stay for the ticker.
    #[inline]
    async fn store_group(
        &self,
        line: &LineId,
        source: &str,
        reference: u16,
        total: u16,
        expected_parts: usize,
        received_at: Timestamp,
    ) {
        let peek = self
            .store
            .send(StoreCommand::ReassemblyPeek {
                line: line.as_str().to_owned(),
                source: source.to_owned(),
                reference,
                total,
            })
            .await;
        let Ok(CommandResult::ReassemblyGroup(parts)) = peek else {
            return;
        };
        if parts.is_empty() {
            return;
        }
        let Some(first) = parts.first() else {
            return;
        };
        let data_coding = first.data_coding;
        let joined: Vec<u8> = parts
            .iter()
            .flat_map(|part| part.user_data.clone())
            .collect();
        let decoded = decode_user_data(data_coding, self.config.gateway.dc0_alphabet, &joined);
        let text = match &decoded {
            Decoded::Text(text) => Some(text.clone()),
            Decoded::Binary(_) | Decoded::Unsupported(_, _) | Decoded::Broken(_) => {
                Some(decoded.marker())
            }
        };
        // The group is complete: `parts.len() == total`, so nothing is
        // missing. The partial path (the timeout ticker) sets the marker.
        let missing = if parts.len() == usize::from(total) {
            None
        } else {
            let missing_count = total.saturating_sub(u16::try_from(parts.len()).unwrap_or(0));
            Some((u32::from(missing_count), u32::from(total)))
        };
        let request = DeliverRequest {
            line: line.as_str().to_owned(),
            source: source.to_owned(),
            destination: String::new(),
            data_coding,
            esm_class: 0x40,
            udh_ref: Some(reference),
            udh_total: Some(total),
            udh_seq: None,
            user_data: joined,
            text,
            receipt: None,
            raw_pdu: None,
            quarantine_reason: None,
            backlog_max: u64::from(self.config.limits.inbound_backlog_max),
            dedup_ttl_secs: self.config.limits.dedup_ttl.as_secs(),
            received_at,
            segments_missing: missing,
        };
        let result = self
            .store
            .send(StoreCommand::CommitReassembly {
                reference,
                total,
                expected_parts,
                delivery: request,
            })
            .await;
        match result {
            Ok(CommandResult::Deliver(DeliverOutcome::Stored(row_id))) => {
                tracing::info!(
                    line = line.as_str(),
                    %row_id,
                    parts = expected_parts,
                    "inbound: stored",
                );
            }
            Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull)) => {
                tracing::error!(
                    line = line.as_str(),
                    reference,
                    "inbound: reassembly backlog full",
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::error!(
                    line = line.as_str(),
                    reference,
                    %err,
                    "inbound: reassembly commit failed",
                );
            }
        }
    }
}

/// Reads the UDH reference of a raw PDU (for the reassembly completion).
#[inline]
fn udh_ref_of(raw: &RawDeliver) -> Option<u16> {
    udh_fields(raw).map(|(reference, _, _)| reference)
}

/// Reads the UDH total of a raw PDU.
#[inline]
fn udh_total_of(raw: &RawDeliver) -> Option<u16> {
    udh_fields(raw).map(|(_, total, _)| total)
}

/// Reads the UDH sequence of a raw PDU.
#[inline]
fn udh_seq_of(raw: &RawDeliver) -> Option<u16> {
    udh_fields(raw).map(|(_, _, seq)| seq)
}

/// The `(reference, total, seq)` of a raw PDU's UDH or SAR TLVs.
#[inline]
fn udh_fields(raw: &RawDeliver) -> Option<(u16, u16, u16)> {
    let pdu = &raw.pdu;
    if dsgw_smpp_codec::esm_class_udhi(pdu.fields.esm_class)
        && let Some((_, Some(concat))) = parse_udh(body_of(pdu))
    {
        return Some(concat);
    }
    // SAR TLVs.
    let reference = pdu.tlvs.iter().find_map(|tlv| tlv.sar_msg_ref_num().ok())?;
    let total = u16::from(
        pdu.tlvs
            .iter()
            .find_map(|tlv| tlv.sar_total_segments().ok())?,
    );
    let seq = u16::from(
        pdu.tlvs
            .iter()
            .find_map(|tlv| tlv.sar_segment_seqnum().ok())?,
    );
    Some((reference, total, seq))
}

/// The message body of a `deliver_sm`: `short_message`, or the
/// `message_payload` TLV value when `short_message` is empty.
#[inline]
fn body_of(pdu: &DeliverSm) -> &[u8] {
    if !pdu.fields.short_message.is_empty() {
        return &pdu.fields.short_message;
    }
    pdu.tlvs
        .iter()
        .find_map(|tlv| tlv.message_payload())
        .map_or(&[], |payload| payload.as_ref())
}

/// Splits the UDH (or SAR) from the user data of a `deliver_sm`.
#[inline]
fn split_udh(pdu: &DeliverSm) -> (Option<u16>, Option<u16>, Option<u16>, Vec<u8>) {
    let body = body_of(pdu);
    let mut user_data = body.to_vec();
    if dsgw_smpp_codec::esm_class_udhi(pdu.fields.esm_class)
        && let Some((stripped, concat)) = parse_udh(body)
    {
        // The header is never text: strip it with or without a
        // concatenation element.
        user_data = stripped;
        if let Some((reference, total, seq)) = concat {
            return (Some(reference), Some(total), Some(seq), user_data);
        }
    }
    let reference = pdu.tlvs.iter().find_map(|tlv| tlv.sar_msg_ref_num().ok());
    let total = pdu
        .tlvs
        .iter()
        .find_map(|tlv| tlv.sar_total_segments().ok())
        .map(u16::from);
    let seq = pdu
        .tlvs
        .iter()
        .find_map(|tlv| tlv.sar_segment_seqnum().ok())
        .map(u16::from);
    (reference, total, seq, user_data)
}

/// Whether the UDH numbers describe a real part of a long SMS: the same
/// rule as `is_part` in the store writer.
pub(crate) const fn is_concat_part(
    reference: Option<u16>,
    total: Option<u16>,
    seq: Option<u16>,
) -> bool {
    if let (Some(_), Some(part_total), Some(part_seq)) = (reference, total, seq) {
        part_total > 1_u16 && part_seq >= 1_u16 && part_seq <= part_total
    } else {
        false
    }
}

/// Logs the §R5.5 WARN for impossible part numbers: no sender, no text.
fn warn_impossible_part(line: Option<&LineId>, total: Option<u16>, seq: Option<u16>) {
    if let (Some(part_total), Some(part_seq)) = (total, seq)
        && (part_total == 0_u16 || part_seq == 0_u16 || part_seq > part_total)
    {
        tracing::warn!(
            line = line_id_or_empty(line),
            total = part_total,
            seq = part_seq,
            "inbound: impossible part numbers, treated as a single message"
        );
    }
}

/// The `(reference, total, seq)` of a parsed concatenation element.
type ConcatFields = (u16, u16, u16);

/// Splits a `short_message` with the UDHI bit into the user data and the
/// `(reference, total, seq)` of its concatenation element, if it has one.
///
/// The first octet is the UDHL (the header length in octets, excluding
/// itself): the header is `UDHL + 1` octets and the user data follows it
/// (TS 23.040 section 9.2.3.24). `None` when the header is truncated.
#[inline]
fn parse_udh(short_message: &[u8]) -> Option<(Vec<u8>, Option<ConcatFields>)> {
    let udhl = *short_message.first()?;
    let header_len = usize::from(udhl).checked_add(1_usize)?;
    let (header, user_data) = short_message.split_at_checked(header_len)?;
    let (_, elements) = header.split_at_checked(1_usize)?;
    Some((user_data.to_vec(), find_concat(elements)))
}

/// Finds the first concatenation element (IEI `0x00` or `0x08`) in the
/// `IEI, length, data` elements of a UDH; [`dsgw_sms::parse`] parses it.
#[inline]
fn find_concat(elements: &[u8]) -> Option<(u16, u16, u16)> {
    let mut cursor = elements;
    while let [iei, data_len, rest @ ..] = cursor {
        if matches!(*iei, dsgw_sms::IEI_CONCAT_8BIT | dsgw_sms::IEI_CONCAT_16BIT) {
            return dsgw_sms::parse(cursor).ok().map(|udh| concat_fields(&udh));
        }
        cursor = rest.split_at_checked(usize::from(*data_len))?.1;
    }
    None
}

/// The `(reference, total, seq)` of a parsed concatenation element.
#[must_use]
#[inline]
fn concat_fields(udh: &dsgw_sms::Udh) -> ConcatFields {
    let reference = match udh.concat.reference {
        dsgw_sms::ConcatRef::Eight(reference) => u16::from(reference),
        dsgw_sms::ConcatRef::Sixteen(reference) => reference,
        _ => 0_u16,
    };
    (
        reference,
        u16::from(udh.concat.total),
        u16::from(udh.concat.sequence),
    )
}

/// The receipt state from the `message_state` TLV (§R4.12, Table 4-50),
/// or `None` when no `message_state` TLV is present.
fn receipt_state_from_tlvs(pdu: &DeliverSm) -> Option<ReceiptState> {
    let state = pdu.tlvs.iter().find_map(|tlv| tlv.message_state().ok())?;
    Some(match state {
        0 | 1 => ReceiptState::EnRoute,
        2 => ReceiptState::Delivered,
        3 | 4 | 5 | 8 | 9 => ReceiptState::Failed,
        6 => ReceiptState::Accepted,
        _ => ReceiptState::ReportUnknown,
    })
}

/// Maps the parsed receipt state onto the persisted state (§R4.12).
const fn store_receipt_state(state: dsgw_sms::ReceiptState) -> ReceiptState {
    match state {
        dsgw_sms::ReceiptState::Accepted => ReceiptState::Accepted,
        dsgw_sms::ReceiptState::EnRoute => ReceiptState::EnRoute,
        dsgw_sms::ReceiptState::Delivered => ReceiptState::Delivered,
        dsgw_sms::ReceiptState::Failed => ReceiptState::Failed,
        dsgw_sms::ReceiptState::ReportUnknown | _ => ReceiptState::ReportUnknown,
    }
}

/// The C-Octet string of an address field (NUL-trimmed).
fn c_octet(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\u{00}')
        .to_owned()
}

/// The stored sender of a mobile-originated message (plan §R5.6): a reply
/// goes to the number stored as the sender, so a numeric international
/// sender is stored in E.164 form.
///
/// Trim; TON 5 or not (optional `+`, then only ASCII digits) leaves the
/// value unchanged; otherwise the `national_prefix_8_to_plus7` knob of the
/// line applies, then: starts with `+` unchanged; TON 1 (international), 7 to
/// 15 digits, first digit not 0 becomes `+` + digits; everything else
/// unchanged. A sender whose country code cannot be guessed stays as it is:
/// such a sender cannot be answered, but `/sms` works.
///
/// With the knob on, TON 1 and 11 digits `8...` other than `89...` are such a
/// case: `84912345678` is Vietnam (+84) or Ryazan (8 491), and a wrong guess
/// sends the reply to a stranger. No country code starts with 89.
pub(crate) fn canonical_sender(
    line: Option<&LineId>,
    ton: u8,
    source: &str,
    config: &ValidConfig,
) -> String {
    let trimmed = source.trim();
    let stripped = trimmed.strip_prefix('+').unwrap_or(trimmed);
    let numeric = !stripped.is_empty() && stripped.bytes().all(|byte| byte.is_ascii_digit());
    if ton == 5 || !numeric {
        return trimmed.to_owned();
    }
    let national_8 = line
        .and_then(|line_id| config.line(line_id))
        .is_some_and(|line_config| line_config.national_prefix_8_to_plus7);
    let foreign_or_russian =
        trimmed.len() == 11 && trimmed.starts_with('8') && !trimmed.starts_with("89");
    if national_8 && ton == 1 && foreign_or_russian {
        return trimmed.to_owned();
    }
    let knobbed = if national_8 {
        normalize_national_8(trimmed)
    } else {
        trimmed.to_owned()
    };
    if knobbed.starts_with('+') {
        return knobbed;
    }
    if ton == 1 && knobbed.len() >= 7 && knobbed.len() <= 15 && !knobbed.starts_with('0') {
        return format!("+{knobbed}");
    }
    knobbed
}

/// Encodes a `deliver_sm` into its wire frame (the quarantine raw PDU).
fn encode_deliver_frame(pdu: &DeliverSm) -> Vec<u8> {
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::DeliverSm(pdu.clone()),
    );
    let mut out = bytes::BytesMut::new();
    match dsgw_smpp_codec::encode_pdu_with_length(&command, &mut out, EncodeOptions::tlvs()) {
        Ok(()) => {}
        Err(err) => tracing::error!(%err, "inbound: quarantine frame encode failed"),
    }
    out.to_vec()
}

// ---------------------------------------------------------------------------
// The delivery worker.
// ---------------------------------------------------------------------------

/// A row change that the store could not save after a successful Telegram
/// answer: the message was delivered, only the store write failed.
///
/// The worker resends it at most once per second (`save_pending_marks`).
#[derive(Clone)]
enum PendingMark {
    /// The row must be marked `Delivered` and its body deleted.
    Delivered {
        /// The Telegram message ids.
        messages: Vec<i64>,
        /// Whether the body must be deleted (history not opted in).
        delete_body: bool,
    },
    /// The row must go back to `Stored` carrying its retry time: the
    /// failure mark of a failed delivery could not be saved.
    Stored {
        /// The retry time (the in-memory `not_before` value, or now).
        retry_at: Timestamp,
    },
}

/// The delivery worker (todo 28, §R6.6, §R5.7, §R6.3, §R7.3).
///
/// Loads `Stored` rows, renders them, resolves the destination, calls
/// [`Messenger::deliver`] (forum: `ensure_topic` first), records the message
/// ids, maps the Telegram message, deletes the body and sets `Delivered`.
/// Failed rows carry a retry time (2s..10min) and never block the others; a
/// paused destination holds the row.
pub struct DeliveryWorker {
    /// The store.
    store: Arc<dyn StorePort>,
    /// The validated config.
    config: Arc<ValidConfig>,
    /// The messenger.
    messenger: Arc<dyn Messenger>,
    /// The paused destinations.
    paused: PausedDestinations,
    /// The time source.
    time: TimeSource,
    /// The per-row retry attempts (the backoff schedule).
    attempts: Arc<Mutex<HashMap<Uuid, u32>>>,
    /// Rows that must wait although the store could not save it: the
    /// in-memory retry time of `mark_stored_with_backoff` (in memory only,
    /// never persisted).
    not_before: Mutex<HashMap<Uuid, Timestamp>>,
    /// The destination keys of the Held rows: a waiting row costs no store
    /// transaction while it waits (in memory only, never persisted).
    held: Mutex<HashMap<Uuid, DestinationKey>>,
    /// The last `due_inbound` failure that was logged (at most once per minute).
    last_store_error_log: Mutex<Option<Timestamp>>,
    /// Row changes that the store could not save after a successful
    /// Telegram answer: `save_pending_marks` resends them (todo 29). A
    /// saved entry leaves the map, so the row is delivered again once the
    /// change is saved.
    unsaved: Mutex<HashMap<Uuid, PendingMark>>,
    /// The last `save_pending_marks` pass: at most once per second of
    /// `self.time.now()`, so a store that is down does not get hundreds of
    /// commands. `None` means the pass is due.
    last_save: Mutex<Option<Timestamp>>,
}

impl fmt::Debug for DeliveryWorker {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveryWorker")
    }
}

impl DeliveryWorker {
    /// Builds a worker.
    #[must_use]
    #[inline]
    pub fn new(
        store: Arc<dyn StorePort>,
        config: Arc<ValidConfig>,
        messenger: Arc<dyn Messenger>,
        paused: PausedDestinations,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            config,
            messenger,
            paused,
            time: TimeSource::new(clock),
            attempts: Arc::new(Mutex::new(HashMap::new())),
            not_before: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            last_store_error_log: Mutex::new(None),
            unsaved: Mutex::new(HashMap::new()),
            last_save: Mutex::new(None),
        }
    }

    /// Runs the delivery worker until `cancel` (todo 28).
    ///
    /// # Errors
    ///
    /// Propagates the worker errors (the store and the messenger).
    // NOT cancel-safe: it runs as its own task and ends through the cancel
    // token.
    #[inline]
    pub async fn run(
        store: Arc<dyn StorePort>,
        config: Arc<ValidConfig>,
        messenger: Arc<dyn Messenger>,
        paused: PausedDestinations,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
    ) -> Result<(), InboundError> {
        let worker = Self::new(store, config, messenger, paused, clock);
        worker.run_loop(cancel).await
    }

    /// The worker loop.
    ///
    /// # Errors
    ///
    /// Propagates the worker errors (the store and the messenger).
    // NOT cancel-safe: cancelled between Telegram and the store, the SMS is
    // shown again after the next start.
    #[inline]
    async fn run_loop(&self, cancel: CancellationToken) -> Result<(), InboundError> {
        // Startup recovery: rows left in `Delivering` go back to `Stored`
        // (§R7.3, test (k)).
        let _recovered = self
            .store
            .send(StoreCommand::RecoverDelivering)
            .await
            .unwrap_or(CommandResult::RecoverDelivering(0));
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break Ok(()),
                () = sleep(WORKER_TICK) => {
                    self.drain_once().await;
                }
            }
        }
    }

    /// One delivery pass.
    // NOT cancel-safe: cancelled between Telegram and the store, the SMS is
    // shown again after the next start.
    #[inline]
    async fn drain_once(&self) {
        // Row changes that the store could not save are resent first
        // (todo 29): at most once per second.
        self.save_pending_marks().await;
        let rows = match self.store.due_inbound(self.time.now()).await {
            Ok(rows) => rows,
            Err(err) => {
                let now = self.time.now();
                let mut last = self
                    .last_store_error_log
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let due = last.is_none_or(|previous| {
                    now.duration_since(previous) >= SignedDuration::from_secs(60)
                });
                if due {
                    *last = Some(now);
                }
                drop(last);
                if due {
                    tracing::error!(%err, "inbound: due_inbound failed");
                }
                return;
            }
        };
        for (id, record) in rows {
            self.deliver_row(id, &record).await;
        }
    }

    /// Delivers one inbound row.
    // NOT cancel-safe: cancelled between Telegram and the store, the SMS is
    // shown again after the next start.
    #[inline]
    async fn deliver_row(&self, id: Uuid, record: &InboundRecord) {
        // A row whose delivered state the store could not save: the
        // message was answered already, `save_pending_marks` resends the
        // change, so the row is never delivered again.
        {
            let unsaved = self.unsaved.lock().unwrap_or_else(PoisonError::into_inner);
            if unsaved.contains_key(&id) {
                return;
            }
        }
        // A row that must wait although the store could not save its retry
        // time (in memory only): a later entry holds it, an over entry is
        // removed.
        {
            let mut not_before = self
                .not_before
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = not_before.get(&id).copied() {
                if entry > self.time.now() {
                    return;
                }
                let _removed: Option<Timestamp> = not_before.remove(&id);
            }
        }
        let state = record.state;
        self.deliver_row_state(id, record, state).await;
    }

    /// The row state machine of `deliver_row` (the `Delivered` and `Held`
    /// rows, the retry backoff, the conversation, the forum topic and the
    /// delivery).
    // NOT cancel-safe: cancelled between Telegram and the store, the SMS is
    // shown again after the next start.
    #[expect(
        clippy::too_many_lines,
        reason = "the row state machine is one straight-line sequence per state"
    )]
    async fn deliver_row_state(&self, id: Uuid, record: &InboundRecord, state: InboundState) {
        if state == InboundState::Delivered {
            return;
        }
        if state == InboundState::Held {
            // Held rows resume once the destination is unpaused. The
            // destination key is remembered in memory while the row
            // waits, so a waiting row costs no store transaction.
            let held_key = {
                let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                held.get(&id).cloned()
            };
            if let Some(key) = held_key {
                if self.paused.is_paused(&key) {
                    return;
                }
                // Unpaused: Held -> Stored, and the entry is removed
                // only once the store confirms the transition.
                let mark = self
                    .store
                    .send(StoreCommand::MarkInbound {
                        id,
                        from: vec![InboundState::Held],
                        to: InboundState::Stored,
                        retry_at: None,
                        tg_ids: Vec::new(),
                        delete_body: false,
                    })
                    .await;
                if matches!(
                    mark,
                    Ok(CommandResult::MarkInbound(TransitionOutcome::Transitioned))
                ) {
                    let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                    let _removed: Option<DestinationKey> = held.remove(&id);
                }
                return;
            }
            // The entry is gone (a restart): resolve the conversation
            // once, with the line owner as the default owner, and
            // remember the key for the ticks to come.
            let Ok(line) = record.line.parse::<LineId>() else {
                return;
            };
            let default_owner = self
                .config
                .line(&line)
                .map_or(0_i64, |line_config| line_config.owner.get());
            let conversation = self
                .store
                .send(StoreCommand::ResolveConversation {
                    line: record.line.clone(),
                    remote: record.source.clone(),
                    owner: default_owner,
                })
                .await;
            let Ok(CommandResult::Conversation(resolved)) = &conversation else {
                // The store could not resolve: one error, then a
                // 60 s wait before the next try.
                tracing::error!(%id, "inbound: held row: the conversation could not be resolved");
                let now = self.time.now();
                let retry_at = now
                    .checked_add(SignedDuration::from_secs(60))
                    .unwrap_or(now);
                {
                    let mut not_before = self
                        .not_before
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let _previous: Option<Timestamp> = not_before.insert(id, retry_at);
                }
                return;
            };
            if let Some(key) = destination_key(&self.config, resolved.owner, &line) {
                let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                let _previous: Option<DestinationKey> = held.insert(id, key);
            } else {
                // The owner has no destination: one error, then
                // the full backoff before the next try.
                tracing::error!(
                    %id,
                    line = line.as_str(),
                    "inbound: held row: the owner has no destination"
                );
                let now = self.time.now();
                let backoff_secs = i64::try_from(MAX_BACKOFF.as_secs()).unwrap_or(600_i64);
                let retry_at = now
                    .checked_add(SignedDuration::from_secs(backoff_secs))
                    .unwrap_or(now);
                let mut not_before = self
                    .not_before
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let _previous: Option<Timestamp> = not_before.insert(id, retry_at);
            }
            return;
        }
        if state != InboundState::Stored {
            return;
        }
        // Retry backoff (§R7.3).
        if let Some(retry_at) = record.retry_at
            && retry_at > self.time.now()
        {
            return;
        }
        let Ok(line) = record.line.parse::<LineId>() else {
            tracing::error!(%id, line = %record.line, "inbound: row line unparsable, skipped");
            let now = self.time.now();
            let backoff_secs = i64::try_from(MAX_BACKOFF.as_secs()).unwrap_or(600_i64);
            let retry_at = now
                .checked_add(SignedDuration::from_secs(backoff_secs))
                .unwrap_or(now);
            let _mark = self
                .store
                .send(StoreCommand::MarkInbound {
                    id,
                    from: vec![InboundState::Stored],
                    to: InboundState::Stored,
                    retry_at: Some(retry_at),
                    tg_ids: Vec::new(),
                    delete_body: false,
                })
                .await;
            return;
        };
        // Resolve the conversation and the destination (§R6.3).
        let default_owner = self
            .config
            .line(&line)
            .map_or(0_i64, |line_config| line_config.owner.get());
        let conversation = self
            .store
            .send(StoreCommand::ResolveConversation {
                line: record.line.clone(),
                remote: record.source.clone(),
                owner: default_owner,
            })
            .await;
        // The store could not resolve the conversation: never guess an
        // owner, the row is retried with the short backoff.
        let Ok(CommandResult::Conversation(resolved)) = &conversation else {
            self.mark_stored_with_backoff(id, &line, false).await;
            return;
        };
        let owner = resolved.owner;
        let history_opt_in = resolved.history_opt_in;
        let topic_id = resolved.topic_id;
        let Routing::Deliver {
            destination,
            owner: _owner,
        } = route_inbound(
            &self.config,
            &line,
            TgUserId::from_str(&owner.to_string()).ok(),
        )
        else {
            // The owner has no destination on this line: log it and retry
            // every 10 minutes (the row is never lost).
            tracing::error!(
                line = line.as_str(),
                %id,
                "inbound: the owner has no destination on this line"
            );
            self.mark_stored_with_backoff(id, &line, true).await;
            return;
        };
        // Paused destination: hold the row (§R6.8). The key is
        // remembered in memory, so the Held branch costs no store
        // transaction while the row waits.
        if self.paused.is_paused(&destination.key()) {
            let mark = self
                .store
                .send(StoreCommand::MarkInbound {
                    id,
                    from: vec![InboundState::Stored],
                    to: InboundState::Held,
                    retry_at: None,
                    tg_ids: Vec::new(),
                    delete_body: false,
                })
                .await;
            match mark {
                Ok(CommandResult::MarkInbound(TransitionOutcome::Transitioned)) => {
                    let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                    let _previous: Option<DestinationKey> = held.insert(id, destination.key());
                }
                Ok(CommandResult::MarkInbound(TransitionOutcome::Conflict)) => {}
                _ => {
                    self.mark_stored_with_backoff(id, &line, false).await;
                }
            }
            return;
        }
        // Render (§R6.6, §R5.7).
        let mut render = self.render(record, &line, destination.mode);
        // Forum: one topic per conversation (§R6.6). The conversation
        // record carries the topic; `None` means the topic must be
        // created and saved onto the conversation before the delivery.
        if destination.mode == ChatMode::Forum {
            let topic = match topic_id {
                Some(existing) => Some(existing),
                None => {
                    self.ensure_forum_topic(id, &line, &destination, &render, record)
                        .await
                }
            };
            match topic {
                Some(created) => render.topic_id = Some(created),
                None => return,
            }
        }
        // Deliver only after the store has confirmed `Delivering`: a
        // `Conflict` means another worker owns the row, an error means the
        // row keeps its retry backoff (§R7.3).
        let mark = self
            .store
            .send(StoreCommand::MarkInbound {
                id,
                from: vec![InboundState::Stored],
                to: InboundState::Delivering,
                retry_at: None,
                tg_ids: Vec::new(),
                delete_body: false,
            })
            .await;
        match mark {
            Ok(CommandResult::MarkInbound(TransitionOutcome::Transitioned)) => {}
            Ok(CommandResult::MarkInbound(TransitionOutcome::Conflict)) => return,
            _ => {
                self.mark_stored_with_backoff(id, &line, false).await;
                return;
            }
        }
        self.deliver_and_record(id, &line, &destination, &render, history_opt_in, record)
            .await;
    }

    /// Ensures the forum topic of `destination` (§R6.6): creates the topic
    /// and saves it onto the conversation in one store command. Returns
    /// the topic id, or `None` when the topic could not be created or the
    /// conversation could not be saved (the row is retried; the next try
    /// creates one more topic, but the SMS is not lost in an unknown one).
    // NOT cancel-safe: a topic that Telegram made already may stay empty; the
    // next try makes another one.
    async fn ensure_forum_topic(
        &self,
        id: Uuid,
        line: &LineId,
        destination: &Destination,
        render: &InboundRender,
        record: &InboundRecord,
    ) -> Option<i32> {
        match self
            .messenger
            .ensure_topic(destination.chat_id, render.topic_name.clone())
            .await
        {
            Ok(topic) => {
                let set = self
                    .store
                    .send(StoreCommand::SetConversationTopic {
                        line: record.line.clone(),
                        remote: record.source.clone(),
                        chat: destination.chat_id,
                        topic_id: Some(topic.get()),
                    })
                    .await;
                if set.is_err() {
                    tracing::error!(%id, "inbound: the conversation topic could not be saved");
                    self.mark_stored_with_backoff(id, line, false).await;
                    return None;
                }
                Some(topic.get())
            }
            Err(err) => {
                let permanent = matches!(err, DeliverError::Permanent(_));
                tracing::error!(
                    line = line.as_str(),
                    %id,
                    permanent,
                    "inbound: ensure_topic failed, will retry",
                );
                self.mark_stored_with_backoff(id, line, permanent).await;
                None
            }
        }
    }

    /// Delivers the rendered row and records the outcome (§R6.6).
    // NOT cancel-safe: cancelled between Telegram and the store, the SMS is
    // shown again after the next start.
    async fn deliver_and_record(
        &self,
        id: Uuid,
        line: &LineId,
        destination: &Destination,
        render: &InboundRender,
        history_opt_in: bool,
        record: &InboundRecord,
    ) {
        match self
            .messenger
            .deliver(destination.clone(), render.clone())
            .await
        {
            Ok(ids) => {
                // Every Telegram message of the SMS is mapped BEFORE the
                // row is Delivered: a crash in between would lose the
                // mapping, so a reply could never find its number. If a
                // map fails, log it (id only) and still mark the row
                // Delivered, or the SMS would be delivered twice.
                let conversation = conversation_key(&record.line, &record.source);
                for message_id in &ids.message_ids {
                    let map_result = self
                        .store
                        .send(StoreCommand::MapTgMessage {
                            chat: ids.chat_id,
                            msg_id: i64::from(*message_id),
                            conversation: conversation.clone(),
                        })
                        .await;
                    if map_result.is_err() {
                        tracing::error!(%id, "inbound: tg message map failed");
                    }
                }
                let messages: Vec<i64> = ids
                    .message_ids
                    .iter()
                    .map(|message_id| i64::from(*message_id))
                    .collect();
                let delete_body = !history_opt_in;
                let mark_result = self
                    .store
                    .send(StoreCommand::MarkInbound {
                        id,
                        from: vec![InboundState::Delivering],
                        to: InboundState::Delivered,
                        retry_at: None,
                        tg_ids: messages.clone(),
                        delete_body,
                    })
                    .await;
                // The row must not depend on one successful store write:
                // a failed mark (with the body delete in the same
                // transaction) is remembered and resent by
                // `save_pending_marks`. The message is NOT delivered again.
                let mut unsaved: Option<PendingMark> = None;
                match mark_result {
                    // Another worker already saved the row, or the row is
                    // saved now: nothing to do.
                    Ok(CommandResult::MarkInbound(
                        TransitionOutcome::Transitioned | TransitionOutcome::Conflict,
                    )) => {}
                    // The store could not save the delivered state.
                    _ => {
                        unsaved = Some(PendingMark::Delivered {
                            messages,
                            delete_body,
                        });
                    }
                }
                if let Some(mark) = unsaved {
                    self.remember_unsaved(id, mark);
                }
                let _removed: Option<u32> = self
                    .attempts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                let _removed_wait: Option<Timestamp> = self
                    .not_before
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
            }
            Err(err) => {
                // The forum topic was deleted: forget it on the
                // conversation, the next try creates a new one.
                if err == DeliverError::TopicGone {
                    let _set = self
                        .store
                        .send(StoreCommand::SetConversationTopic {
                            line: record.line.clone(),
                            remote: record.source.clone(),
                            chat: destination.chat_id,
                            topic_id: None,
                        })
                        .await;
                }
                // Never wait here: the row carries its retry time, and the
                // loop goes on with the other rows (§R7.3, test (h)). The
                // error detail is not logged: it may carry a request URL.
                let permanent = matches!(err, DeliverError::Permanent(_));
                self.mark_stored_with_backoff(id, line, permanent).await;
            }
        }
    }

    /// Remembers a row change the store could not save (todo 29).
    ///
    /// When the map was empty before the insert, `last_save` is set to
    /// `now`: the first resend comes one second later. The two locks are
    /// never held at the same time.
    fn remember_unsaved(&self, id: Uuid, mark: PendingMark) {
        let first = {
            let mut unsaved = self.unsaved.lock().unwrap_or_else(PoisonError::into_inner);
            let first = unsaved.is_empty();
            let _previous: Option<PendingMark> = unsaved.insert(id, mark);
            first
        };
        if first {
            let mut last = self
                .last_save
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *last = Some(self.time.now());
        }
        tracing::error!(%id, "inbound: a row change waits for the store");
    }

    /// Resends the row changes that the store could not save after a
    /// successful Telegram answer (todo 29).
    ///
    /// At most once per second of `self.time.now()`: a store that is down
    /// does not get hundreds of commands. `Conflict` counts as saved for
    /// the mark (it was saved before). An entry that fails again stays,
    /// and the pass ends (the store is down). An entry leaves `unsaved`
    /// when the mark answered `Transitioned` or `Conflict`.
    // cancel-safe: an entry stays in memory until the store has saved it.
    async fn save_pending_marks(&self) {
        let entries: Vec<(Uuid, PendingMark)> = {
            let unsaved = self.unsaved.lock().unwrap_or_else(PoisonError::into_inner);
            if unsaved.is_empty() {
                return;
            }
            unsaved
                .iter()
                .map(|(id, mark)| (*id, mark.clone()))
                .collect()
        };
        let now = self.time.now();
        {
            let mut last = self
                .last_save
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let due = last.is_none_or(|previous| {
                now < previous || now.duration_since(previous) >= SignedDuration::from_secs(1)
            });
            if !due {
                return;
            }
            *last = Some(now);
        }
        let mut saved = 0_usize;
        for (id, mark) in entries {
            let command = match mark {
                PendingMark::Delivered {
                    messages,
                    delete_body,
                } => StoreCommand::MarkInbound {
                    id,
                    from: vec![InboundState::Delivering],
                    to: InboundState::Delivered,
                    retry_at: None,
                    tg_ids: messages,
                    delete_body,
                },
                PendingMark::Stored { retry_at } => StoreCommand::MarkInbound {
                    id,
                    from: vec![InboundState::Delivering],
                    to: InboundState::Stored,
                    retry_at: Some(retry_at),
                    tg_ids: Vec::new(),
                    delete_body: false,
                },
            };
            let mark_result = self.store.send(command).await;
            // `Conflict` counts as saved: the row was saved before.
            let mark_saved = matches!(
                mark_result,
                Ok(CommandResult::MarkInbound(
                    TransitionOutcome::Transitioned | TransitionOutcome::Conflict
                ))
            );
            if !mark_saved {
                // The store is down: the pass ends, the entry stays.
                break;
            }
            let _removed: Option<PendingMark> = self
                .unsaved
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
            saved = saved.saturating_add(1);
        }
        if saved > 0 {
            tracing::info!(count = saved, "inbound: waiting row changes were saved");
        }
    }

    /// Counts one more failed attempt of `id` and returns its number.
    fn next_attempt(&self, id: Uuid) -> u32 {
        let mut attempts = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        let attempt = attempts
            .get(&id)
            .copied()
            .unwrap_or(0_u32)
            .saturating_add(1_u32);
        let _previous: Option<u32> = attempts.insert(id, attempt);
        attempt
    }

    /// Marks the row `id` back to `Stored` carrying its retry backoff
    /// (§R7.3). Used by both the `ensure_topic` and the `deliver` error
    /// arms. Never waits here: the row carries its retry time, and the
    /// loop goes on with the other rows. The error detail is not logged:
    /// it may carry a request URL.
    // NOT cancel-safe: the row stays `Delivering`; the next start delivers it.
    async fn mark_stored_with_backoff(&self, id: Uuid, line: &LineId, permanent: bool) {
        let backoff = if permanent {
            // The SMS is kept: a person has to fix the cause (for example
            // the bot rights), so it is tried rarely.
            MAX_BACKOFF
        } else {
            backoff_duration(self.next_attempt(id))
        };
        tracing::error!(
            line = line.as_str(),
            %id,
            permanent,
            backoff_secs = backoff.as_secs(),
            "inbound: delivery failed, will retry",
        );
        let now = self.time.now();
        let backoff_secs = i64::try_from(backoff.as_secs()).unwrap_or(600_i64);
        let retry_at = now
            .checked_add(SignedDuration::from_secs(backoff_secs))
            .unwrap_or(now);
        // The retry time is kept in memory first: if the store could not
        // save it, the row still waits (never a tight loop).
        {
            let mut not_before = self
                .not_before
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _previous: Option<Timestamp> = not_before.insert(id, retry_at);
        }
        let stored = self
            .store
            .send(StoreCommand::MarkInbound {
                id,
                from: vec![InboundState::Stored, InboundState::Delivering],
                to: InboundState::Stored,
                retry_at: Some(retry_at),
                tg_ids: Vec::new(),
                delete_body: false,
            })
            .await;
        // The failure mark failed with an error and the row may be
        // Delivering: remember it, `save_pending_marks` resends it.
        if stored.is_err() {
            self.remember_unsaved(id, PendingMark::Stored { retry_at });
        }
    }

    /// Renders one inbound row (§R6.6, §R5.7).
    #[inline]
    fn render(&self, record: &InboundRecord, line: &LineId, mode: ChatMode) -> InboundRender {
        let line_config = self.config.line(line);
        let label = line_config.map_or("", |found| found.label.as_str());
        let port = line_config.map_or(0_u32, |found| found.port.get());
        let sender = record.source.clone();
        let received = format_received(record.created_at, &self.config.display_time_zone);
        let sanitized = sanitize_for_telegram(&record.text);
        let mut header = match mode {
            ChatMode::Direct => {
                format!("SMS | {label} (port {port})\nFrom: {sender}\nReceived: {received}\n")
            }
            ChatMode::Forum => format!("Received: {received}\n"),
        };
        if let Some((missing, total)) = record.segments_missing {
            let _written =
                header.write_fmt(format_args!("[segments missing: {missing}/{total}]\n"));
        }
        header.push('\n');
        let text = format!("{header}{sanitized}");
        let topic_name: String = sender.chars().take(128).collect();
        InboundRender {
            text: SmsText::new(text),
            topic_name,
            topic_id: None,
            segments_missing: record.segments_missing,
        }
    }
}

/// The longest delivery backoff (§R7.3).
const MAX_BACKOFF: Duration = Duration::from_secs(600);

/// The backoff duration of retry attempt `attempt` (§R7.3: 2s..10min).
#[must_use]
#[inline]
pub fn backoff_duration(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1_u32).min(16_u32);
    let millis = 2_000_u64.checked_shl(shift).unwrap_or(600_000_u64);
    Duration::from_millis(millis.min(600_000_u64))
}

/// The conversation key bytes of `(line, remote)`.
fn conversation_key(line: &str, remote: &str) -> Vec<u8> {
    let mut key = line.as_bytes().to_vec();
    key.push(0_u8);
    key.extend_from_slice(remote.as_bytes());
    key
}

/// The destination key of `(owner, line)`, when configured.
#[inline]
fn destination_key(config: &ValidConfig, owner: i64, line: &LineId) -> Option<DestinationKey> {
    let user = TgUserId::from_str(&owner.to_string()).ok()?;
    config.destination(user, line).map(Destination::key)
}

/// Formats a timestamp for the `Received:` header (§R6.6).
#[inline]
pub(crate) fn format_received(timestamp: Timestamp, display_time_zone: &str) -> String {
    let zone = TimeZone::get(display_time_zone).unwrap_or(TimeZone::UTC);
    let zoned = timestamp.to_zoned_datetime(zone);
    zoned.strftime("%Y-%m-%d %H:%M:%S %Z").to_string()
}

// ---------------------------------------------------------------------------
// The reassembly timeout ticker.
// ---------------------------------------------------------------------------

/// The reassembly timeout tick interval (§R5.5: every 30s).
const REASSEMBLY_TICK: Duration = Duration::from_secs(30);

/// The delivery worker's drain interval (§R7.3).
const WORKER_TICK: Duration = Duration::from_millis(20);

/// The reassembly timeout ticker (todo 28, §R5.5): every 30s (injected
/// clock), delivers the partials of timed-out groups with the
/// `[segments missing: k/n]` marker.
///
/// The ticker shares the pipeline's [`TimeSource`], so the cutoff and the
/// parts' `received_at` live on one epoch (a paused-time test advances the
/// injected clock and both move together).
///
/// # Errors
///
/// Propagates the store errors.
// cancel-safe: every group is committed whole by one store command.
#[inline]
pub async fn reassembly_timeout_ticker(
    store: Arc<dyn StorePort>,
    time: TimeSource,
    config: Arc<ValidConfig>,
    cancel: CancellationToken,
) -> Result<(), InboundError> {
    reassembly_timeout_ticker_with(store, time, REASSEMBLY_TICK, config, cancel).await
}

/// The reassembly timeout ticker with an explicit tick interval.
///
/// The timeout comes from `config.limits.reassembly_timeout`, read once
/// before the loop.
///
/// # Errors
///
/// Propagates the store errors.
// cancel-safe: every group is committed whole by one store command.
#[inline]
pub async fn reassembly_timeout_ticker_with(
    store: Arc<dyn StorePort>,
    time: TimeSource,
    tick: Duration,
    config: Arc<ValidConfig>,
    cancel: CancellationToken,
) -> Result<(), InboundError> {
    let timeout_secs = i64::try_from(config.limits.reassembly_timeout.as_secs()).unwrap_or(600_i64);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            () = sleep(tick) => {
                let now = time.now();
                let cutoff = now
                    .checked_sub(SignedDuration::from_secs(timeout_secs))
                    .unwrap_or(now);
                let result = store
                    .send(StoreCommand::ReassemblyGroups { older_than: cutoff })
                    .await;
                if let Ok(CommandResult::ReassemblyGroups(timed_out)) = result {
                    for group in timed_out {
                        deliver_partial(&store, &time, &config, group).await;
                    }
                }
            }
        }
    }
}

/// Delivers one timed-out partial group (§R5.5).
// cancel-safe: it sends one store command, and the writer carries it out whole.
#[inline]
async fn deliver_partial(
    store: &Arc<dyn StorePort>,
    time: &TimeSource,
    config: &ValidConfig,
    group: dsgw_store::ReassemblyGroup,
) {
    let Some(first) = group.parts.first() else {
        return;
    };
    let data_coding = first.data_coding;
    let joined: Vec<u8> = group
        .parts
        .iter()
        .flat_map(|part| part.user_data.clone())
        .collect();
    let received = group.oldest;
    let missing_count = u16::try_from(group.parts.len()).unwrap_or(0);
    let missing = group.total.saturating_sub(missing_count);
    // Decode the joined user data (§R5.5): the partial is delivered with the
    // `[segments missing: k/n]` marker, so the text must be present.
    let text = decode_user_data(data_coding, config.gateway.dc0_alphabet, &joined).marker();
    // A complete group that could not be committed is retried by the ticker:
    // when `parts.len() == total`, nothing is missing.
    let segments_missing = if group.parts.len() == usize::from(group.total) {
        None
    } else {
        Some((u32::from(missing), u32::from(group.total)))
    };
    let request = DeliverRequest {
        line: group.line.clone(),
        source: group.source.clone(),
        destination: String::new(),
        data_coding,
        esm_class: 0x40,
        udh_ref: Some(group.reference),
        udh_total: Some(group.total),
        udh_seq: None,
        user_data: joined,
        text: Some(text),
        receipt: None,
        raw_pdu: None,
        quarantine_reason: None,
        backlog_max: u64::from(config.limits.inbound_backlog_max),
        dedup_ttl_secs: config.limits.dedup_ttl.as_secs(),
        received_at: received,
        segments_missing,
    };
    let result = store
        .send(StoreCommand::CommitReassembly {
            reference: group.reference,
            total: group.total,
            expected_parts: group.parts.len(),
            delivery: request,
        })
        .await;
    match result {
        Ok(CommandResult::Deliver(DeliverOutcome::Stored(row_id))) => {
            tracing::info!(
                line = group.line.as_str(),
                %row_id,
                parts = group.parts.len(),
                "inbound: stored",
            );
        }
        Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull)) => {
            tracing::error!(
                line = group.line.as_str(),
                reference = group.reference,
                "inbound: reassembly backlog full",
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::error!(
                line = group.line.as_str(),
                reference = group.reference,
                %err,
                "inbound: reassembly commit failed",
            );
        }
    }
    // The time source is shared with the pipeline; the partial's
    // `received_at` is the group's oldest part (§R5.5).
    let _epoch = time.now();
}

// ---------------------------------------------------------------------------
// The quarantine notice.
// ---------------------------------------------------------------------------

/// The quarantine notice to the line owner (todo 28, §R7.3):
/// `"An SMS could not be decoded (stored for diagnosis, id <uuid>)"`.
///
/// # Errors
///
/// Propagates the messenger errors.
// cancel-safe: it never waits.
#[inline]
pub async fn quarantine_notice(
    messenger: Arc<dyn Messenger>,
    config: Arc<ValidConfig>,
    line: &LineId,
    quarantine_id: Uuid,
) -> Result<(), InboundError> {
    let Some(line_config) = config.line(line) else {
        return Ok(());
    };
    let owner = line_config.owner;
    let Some(destination) = config.destination(owner, line) else {
        return Ok(());
    };
    let text = SmsText::new(format!(
        "An SMS could not be decoded (stored for diagnosis, id {quarantine_id})"
    ));
    messenger.reply(destination.chat_id, 0_i32, text, None);
    Ok(())
}
