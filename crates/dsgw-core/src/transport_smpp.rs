//! SMPP transport adapter (todo 28): `SmppTransport` implementing
//! [`crate::transport::DeviceTransport`] over `dsgw_smpp::SessionHandle`
//! (plan §R19).
//!
//! The session handle is the seam between the core pipelines and the ESME
//! session (todo 23): `SmppTransport::submit` forwards one [`OutboundSms`]
//! segment as a `submit_sm`, and the session's `SessionEvent` stream is
//! mapped onto [`TransportEvent`].
//!
//! Module body filled by todo 28.

use alloc::sync::Arc;
use core::fmt;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use dsgw_smpp::{SessionEvent, SessionHandle, SessionState};
use dsgw_smpp_codec::{
    CommandStatus, KnownTag, MessageFields, Pdu, SubmitSm, SubmitSmSpecific, Tlv, TlvTag,
};
use dsgw_sms::{ConcatMode, ConcatRef, plan_segments};
use tokio::sync::mpsc;

use crate::{
    config::{LineId, ValidConfig},
    model::{
        AckHandle, OutboundSms, RawDeliver, SubmitError, SubmitReceipt, TransportEvent,
        TransportState,
    },
    outbound::{destination_address, outbound_concat, outbound_data_coding, outbound_encoding},
    transport::DeviceTransport,
};

/// The acknowledgement status of a segment result (todo 28 maps the
/// submit outcome onto the SMPP status).
#[must_use]
#[inline]
pub const fn ack_status(outcome: &SubmitError) -> CommandStatus {
    match outcome {
        SubmitError::Rejected(status) => CommandStatus::from_raw(*status),
        SubmitError::Throttled => CommandStatus::from_raw(0x0000_0058_u32),
        SubmitError::Ambiguous(_) => CommandStatus::from_raw(0x0000_0064_u32),
        SubmitError::NotBound => CommandStatus::from_raw(0x0000_000B_u32),
    }
}

/// The SMPP session state of a transport state (plan §R7.4): the
/// `dsgw_smpp::SessionState` variant names, for the `/lines` command and
/// the state gauge.
#[must_use]
#[inline]
pub const fn session_state_name(state: TransportState) -> &'static str {
    match state {
        TransportState::Disconnected => "disconnected",
        TransportState::Connecting => "connecting",
        TransportState::Binding => "binding",
        TransportState::Bound { tlvs_allowed: _ } => "bound",
        TransportState::Unbinding => "unbinding",
    }
}

/// The SMPP transport adapter (todo 28, plan §R19).
///
/// Wraps a [`SessionHandle`]: `submit` forwards one [`OutboundSms`] segment
/// as a `submit_sm` (the session maps its outcome onto
/// [`SubmitError`] 1:1), and the session's [`SessionEvent`] stream is mapped
/// onto [`TransportEvent`]. The session state watch is mapped onto
/// [`TransportState`].
pub struct SmppTransport {
    /// The underlying session.
    session: SessionHandle,
    /// The line the session belongs to (the event mapping labels it).
    line: LineId,
    /// The validated configuration (the submit addressing and encoding).
    config: Arc<ValidConfig>,
    /// The mapped transport-event receiver (taken once by `events`).
    events_rx: Mutex<Option<mpsc::Receiver<TransportEvent>>>,
}

impl fmt::Debug for SmppTransport {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SmppTransport")
    }
}

impl SmppTransport {
    /// Wraps a session handle (todo 28).
    #[must_use]
    #[inline]
    pub const fn new(session: SessionHandle, line: LineId, config: Arc<ValidConfig>) -> Self {
        Self {
            session,
            line,
            config,
            events_rx: Mutex::new(None),
        }
    }

    /// The session handle.
    #[must_use]
    #[inline]
    pub const fn session(&self) -> &SessionHandle {
        &self.session
    }

    /// The line of this transport.
    #[must_use]
    #[inline]
    pub const fn line(&self) -> &LineId {
        &self.line
    }

    /// Spawns the event-mapping task (todo 28): maps
    /// [`SessionEvent::Deliver`] onto [`TransportEvent::Deliver`] and the
    /// session state watch onto [`TransportState`].
    ///
    /// The mapped receiver is stored in the transport's slot and taken by
    /// [`DeviceTransport::events`].
    #[inline]
    pub fn spawn_event_mapper(this: &Arc<Self>) {
        let session = this.session.clone();
        let line = this.line.clone();
        let slot = &this.events_rx;
        let (events_tx, events_rx) = mpsc::channel(64);
        let Some(session_events) = session.events() else {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(events_rx);
            return;
        };
        let state_rx = session.state();
        let _mapper = tokio::spawn(async move {
            #[expect(
                clippy::shadow_same,
                reason = "the mut bindings are the async-move copies of the outer ones"
            )]
            let mut session_events = session_events;
            #[expect(
                clippy::shadow_same,
                reason = "the mut bindings are the async-move copies of the outer ones"
            )]
            let mut state_rx = state_rx;
            loop {
                tokio::select! {
                    received = session_events.recv() => {
                        let Some(event) = received else { break };
                        if let SessionEvent::Deliver { command, ack } = event {
                            let Pdu::DeliverSm(pdu) = command.pdu else {
                                continue;
                            };
                            let raw = RawDeliver {
                                pdu,
                                line: line.clone(),
                            };
                            // The core `AckHandle` acknowledges with a
                            // `CommandStatus`; the session `Acker` writes
                            // the response PDU. Forward one to the other.
                            let (status_tx, mut status_rx) =
                                mpsc::channel::<CommandStatus>(4);
                            let forwarder = ack.clone();
                            let _forwarder = tokio::spawn(async move {
                                while let Some(status) = status_rx.recv().await {
                                    match status.raw() {
                                        0x0000_0000_u32 => forwarder.ok(),
                                        0x0000_0064_u32 => forwarder.temp_error(),
                                        other => forwarder.status(other),
                                    }
                                }
                            });
                            let mapped = TransportEvent::Deliver {
                                raw: Box::new(raw),
                                ack: AckHandle::new(status_tx),
                            };
                            if events_tx.send(mapped).await.is_err() {
                                break;
                            }
                        }
                    }
                    result = state_rx.changed() => {
                        if result.is_err() {
                            break;
                        }
                        let state = *state_rx.borrow_and_update();
                        let mapped = TransportEvent::StateChanged(map_session_state(state));
                        if events_tx.send(mapped).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(events_rx);
    }
}

/// Maps a [`SessionState`] onto a [`TransportState`] (plan §R7.4).
#[must_use]
#[inline]
pub const fn map_session_state(state: SessionState) -> TransportState {
    match state {
        SessionState::Connecting => TransportState::Connecting,
        SessionState::Binding => TransportState::Binding,
        SessionState::Bound {
            tlvs_allowed,
            version: _,
        } => TransportState::Bound { tlvs_allowed },
        SessionState::Unbinding => TransportState::Unbinding,
        SessionState::Disconnected | _ => TransportState::Disconnected,
    }
}

/// Maps a session [`SubmitError`] onto the model [`SubmitError`] (1:1).
#[inline]
fn model_error(error: dsgw_smpp::SubmitError) -> SubmitError {
    match error {
        dsgw_smpp::SubmitError::Rejected(status) => SubmitError::Rejected(status),
        dsgw_smpp::SubmitError::Throttled => SubmitError::Throttled,
        dsgw_smpp::SubmitError::Ambiguous(detail) => SubmitError::Ambiguous(detail),
        dsgw_smpp::SubmitError::NotBound | _ => SubmitError::NotBound,
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the submit_pdu helper is a separate inherent impl for readability"
)]
impl SmppTransport {
    /// Submits one ready `submit_sm` and maps the outcome (todo 28).
    ///
    /// The outbound pipeline (todo 29) builds the PDU: the addressing
    /// (§R4.9) and the segments (§R5.4) need the config.
    ///
    /// # Errors
    ///
    /// The session outcome, mapped 1:1 onto the model [`SubmitError`].
    #[inline]
    pub async fn submit_pdu(
        &self,
        submit: SubmitSm,
    ) -> Result<SubmitReceipt, SubmitError> {
        let receipt = self.session.submit(submit).await.map_err(model_error)?;
        Ok(SubmitReceipt {
            message_id: String::from_utf8_lossy(&receipt.message_id).into_owned(),
        })
    }
}

impl DeviceTransport for SmppTransport {
    /// Submits one segment of an outbound SMS as a `submit_sm` (todo 29).
    ///
    /// The addressing (§R4.9), the encoding and the concatenation (§R5.4)
    /// come from the config; the session maps its outcome onto
    /// [`SubmitError`] 1:1.
    #[inline]
    async fn submit(&self, sms: OutboundSms) -> Result<SubmitReceipt, SubmitError> {
        let gateway = &self.config.gateway;
        let Some(line) = self.config.line(&sms.line) else {
            return Err(SubmitError::NotBound);
        };
        let (dest_ton, dest_npi, destination_addr) =
            destination_address(gateway, line, &sms.destination);
        let encoding = outbound_encoding(gateway);
        let concat = outbound_concat(gateway);
        let data_coding = outbound_data_coding(encoding);
        let reference = match sms.udh_ref {
            Some(reference) if concat == ConcatMode::Udh16 => {
                ConcatRef::Sixteen(reference)
            }
            Some(reference) => ConcatRef::Eight(u8::try_from(reference).unwrap_or(u8::MAX)),
            None => ConcatRef::Eight(0_u8),
        };
        let max_segments =
            usize::try_from(self.config.limits.max_segments).unwrap_or(usize::MAX);
        let segments = plan_segments(
            sms.text.expose_for_delivery(),
            encoding,
            concat,
            reference,
            max_segments,
        )
        .map_err(|_segment_error| SubmitError::NotBound)?;
        let segment = segments
            .get(usize::try_from(sms.segment).unwrap_or(usize::MAX).saturating_sub(1))
            .ok_or(SubmitError::NotBound)?;
        let user_data = segment.udh.as_ref().map_or_else(
            || segment.user_data.clone(),
            |udh| {
                let mut user_data = dsgw_sms::encode(udh);
                user_data.extend_from_slice(&segment.user_data);
                user_data
            },
        );
        let esm_class = if matches!(
            concat,
            ConcatMode::Udh8 | ConcatMode::Udh16
        ) {
            0x40_u8
        } else {
            0_u8
        };
        let registered_delivery = u8::from(gateway.registered_delivery);
        let fields = MessageFields::new(
            Bytes::new(),
            gateway.source_ton,
            gateway.source_npi,
            Bytes::from(gateway.source_addr.clone()),
            dest_ton,
            dest_npi,
            Bytes::from(destination_addr),
            esm_class,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            registered_delivery,
            0_u8,
            data_coding,
            0_u8,
            u8::try_from(user_data.len()).unwrap_or(u8::MAX),
            Bytes::from(user_data),
        );
        let specific = SubmitSmSpecific::new(
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            0_u8,
            0_u8,
        );
        let tlvs = match (concat, self.state()) {
            (ConcatMode::Payload, TransportState::Bound { tlvs_allowed: true }) => {
                vec![Tlv::new(
                    TlvTag::Known(KnownTag::MessagePayload),
                    Bytes::from(segment.user_data.clone()),
                )]
            }
            _ => Vec::new(),
        };
        let submit = SubmitSm::new(fields, specific, tlvs);
        self.submit_pdu(submit).await
    }

    #[inline]
    fn events(&self) -> mpsc::Receiver<TransportEvent> {
        // The mapper task stores the receiver into the slot; `events` takes
        // it. A caller that runs `events` before `spawn_event_mapper` gets a
        // fresh receiver the mapper will not fill (the session is the only
        // producer), so the slot is created here and the mapper overwrites
        // it when it runs.
        self.events_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| {
                let (events_tx, events_rx) = mpsc::channel(64);
                let _unused = events_tx;
                events_rx
            })
    }

    #[inline]
    fn state(&self) -> TransportState {
        map_session_state(*self.session.state().borrow())
    }
}
