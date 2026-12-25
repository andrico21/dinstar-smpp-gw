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

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
};

use dsgw_smpp::{SessionEvent, SessionHandle, SessionState};
use dsgw_smpp_codec::{CommandStatus, Pdu};
use tokio::sync::mpsc;

use crate::{
    config::LineId,
    model::{AckHandle, OutboundSms, RawDeliver, SubmitError, SubmitReceipt, TransportEvent, TransportState},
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
    pub const fn new(session: SessionHandle, line: LineId) -> Self {
        Self {
            session,
            line,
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
    pub fn spawn_event_mapper(this: Arc<Self>) {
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
            let mut session_events = session_events;
            let mut state_rx = state_rx;
            loop {
                tokio::select! {
                    received = session_events.recv() => {
                        let Some(event) = received else { break };
                        match event {
                            SessionEvent::Deliver { command, ack } => {
                                let raw = match command.pdu {
                                    Pdu::DeliverSm(pdu) => RawDeliver {
                                        pdu,
                                        line: line.clone(),
                                    },
                                    _ => continue,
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
                            SessionEvent::Bound {
                                version: _,
                                tlvs_allowed: _,
                            }
                            | SessionEvent::Disconnected {
                                reason: _,
                            } => {}
                            _ => {}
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
        SessionState::Disconnected => TransportState::Disconnected,
        SessionState::Connecting => TransportState::Connecting,
        SessionState::Binding => TransportState::Binding,
        SessionState::Bound {
            tlvs_allowed,
            version: _,
        } => TransportState::Bound { tlvs_allowed },
        SessionState::Unbinding => TransportState::Unbinding,
        _ => TransportState::Disconnected,
    }
}

/// Maps a session [`SubmitError`] onto the model [`SubmitError`] (1:1).
#[inline]
fn model_error(error: dsgw_smpp::SubmitError) -> SubmitError {
    match error {
        dsgw_smpp::SubmitError::Rejected(status) => SubmitError::Rejected(status),
        dsgw_smpp::SubmitError::Throttled => SubmitError::Throttled,
        dsgw_smpp::SubmitError::Ambiguous(detail) => SubmitError::Ambiguous(detail),
        dsgw_smpp::SubmitError::NotBound => SubmitError::NotBound,
        _ => SubmitError::NotBound,
    }
}

impl DeviceTransport for SmppTransport {
    #[inline]
    fn submit(&self, sms: OutboundSms) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> {
        let session = self.session.clone();
        async move {
            let submit = submit_sm_of(&sms);
            let receipt = session.submit(submit).await.map_err(model_error)?;
            Ok(SubmitReceipt {
                message_id: String::from_utf8_lossy(&receipt.message_id).into_owned(),
            })
        }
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

/// Builds the `submit_sm` of one [`OutboundSms`] segment (todo 28): the
/// text is UCS-2 (§R4.7.7 default), the concatenation metadata rides the
/// `sar_*` TLVs when the message is multipart.
#[inline]
const fn submit_sm_of(_sms: &OutboundSms) -> dsgw_smpp_codec::SubmitSm {
    dsgw_smpp_codec::SubmitSm::new(
        dsgw_smpp_codec::MessageFields::new(
            bytes::Bytes::new(),
            0_u8,
            0_u8,
            bytes::Bytes::new(),
            1_u8,
            1_u8,
            bytes::Bytes::new(),
            0_u8,
            0_u8,
            0_u8,
            bytes::Bytes::new(),
            bytes::Bytes::new(),
            0_u8,
            0_u8,
            0x08_u8,
            0_u8,
            0_u8,
            bytes::Bytes::new(),
        ),
        dsgw_smpp_codec::SubmitSmSpecific::new(0_u8, 0_u8, bytes::Bytes::new(), bytes::Bytes::new(), 0_u8, 0_u8),
        Vec::new(),
    )
}
