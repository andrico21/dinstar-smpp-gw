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

use bytes::{Bytes, BytesMut};
use dsgw_smpp::{Acker, SessionEvent, SessionHandle, SessionState};
use dsgw_smpp_codec::{
    Command, CommandStatus, DeliverSm, EncodeOptions, KnownStatus, KnownTag, MessageFields, Pdu,
    SubmitSm, SubmitSmSpecific, Tlv, TlvTag, encode_pdu_with_length,
};
use dsgw_sms::ConcatMode;
use tokio::sync::mpsc;

use crate::{
    config::{LineId, ValidConfig},
    model::{
        AckHandle, OutboundSms, RawDeliver, SubmitError, SubmitReceipt, TransportEvent,
        TransportState,
    },
    outbound::{
        destination_address, outbound_concat, outbound_data_coding, outbound_encoding,
        plan_outbound, transmission_count,
    },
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

    /// Submits one ready `submit_sm` of `line` and maps the outcome (todo 28).
    ///
    /// The outbound pipeline (todo 29) builds the PDU: the addressing
    /// (§R4.9) and the segments (§R5.4) need the config.
    ///
    /// # Errors
    ///
    /// The session outcome, mapped 1:1 onto the model [`SubmitError`].
    // NOT cancel-safe: the PDU may be on the wire; the outcome is unknown.
    #[inline]
    pub async fn submit_pdu(
        &self,
        line: &LineId,
        submit: SubmitSm,
    ) -> Result<SubmitReceipt, SubmitError> {
        let receipt = self
            .session
            .submit(line.as_str(), submit)
            .await
            .map_err(model_error)?;
        Ok(SubmitReceipt {
            message_id: String::from_utf8_lossy(&receipt.message_id).into_owned(),
        })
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
            let mut inbound_events = session_events;
            let mut state_watch = state_rx;
            loop {
                tokio::select! {
                    received = inbound_events.recv() => {
                        let Some(event) = received else { break };
                        if let SessionEvent::Deliver { command, ack } = event {
                            let Some(mapped) = inbound_event(&command, ack, &line) else {
                                continue;
                            };
                            if events_tx.send(mapped).await.is_err() {
                                break;
                            }
                        }
                    }
                    result = state_watch.changed() => {
                        if result.is_err() {
                            break;
                        }
                        let state = *state_watch.borrow_and_update();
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

/// Maps an inbound message onto its [`TransportEvent`]: a decoded one onto
/// [`TransportEvent::Deliver`], one with a broken body onto
/// [`TransportEvent::Malformed`]. `None` drops the `Acker`: the MC sends the
/// PDU again.
fn inbound_event(command: &Command, ack: Acker, line: &LineId) -> Option<TransportEvent> {
    if matches!(
        command.pdu,
        Pdu::Unknown {
            command_id: _,
            body: _
        }
    ) {
        let mut frame = BytesMut::new();
        if encode_pdu_with_length(command, &mut frame, EncodeOptions::tlvs()).is_err() {
            tracing::error!("inbound: a malformed PDU could not be copied");
            return None;
        }
        return Some(TransportEvent::Malformed {
            frame: frame.freeze(),
            ack: forward_ack(ack),
        });
    }
    let pdu = inbound_body(&command.pdu)?;
    Some(TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line.clone(),
        }),
        ack: forward_ack(ack),
    })
}

/// Forwards the status of the core [`AckHandle`] to the session [`Acker`],
/// which writes the response PDU.
fn forward_ack(ack: Acker) -> AckHandle {
    let (status_tx, mut status_rx) = mpsc::channel::<CommandStatus>(4);
    let _forwarder = tokio::spawn(async move {
        while let Some(status) = status_rx.recv().await {
            match status.raw() {
                0x0000_0000_u32 => ack.ok(),
                0x0000_0064_u32 => ack.temp_error(),
                other => ack.status(other),
            }
        }
    });
    AckHandle::new(status_tx)
}

/// Maps an inbound PDU onto the `deliver_sm` body (plan §R4.13).
///
/// An inbound `data_sm` is stored like a `deliver_sm`: both PDUs use
/// [`MessageFields`], a `data_sm` carries its text in the
/// `message_payload` TLV, and the inbound pipeline reads that TLV when
/// `sm_length` is 0. Everything else is `None`: the command id is warned
/// and the session `Acker` is dropped.
#[must_use]
pub(crate) fn inbound_body(pdu: &Pdu) -> Option<DeliverSm> {
    if let Some(deliver) = pdu.deliver() {
        return Some(deliver.clone());
    }
    if let Some(data) = pdu.data_sm() {
        return Some(DeliverSm::new(data.fields.clone(), data.tlvs.clone()));
    }
    tracing::warn!(
        command_id = pdu.command_id_raw(),
        "inbound PDU is neither deliver_sm nor data_sm"
    );
    None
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

/// The definite `submit_sm` refusals of [`build_submit`]: nothing was sent
/// and trying again would never help, so they are never `NotBound`.
#[must_use]
#[inline]
const fn refusal(status: KnownStatus) -> SubmitError {
    SubmitError::Rejected(status.raw())
}

/// The wire form of one planned segment's user data (todo 28): the UDH
/// (with its length octet) followed by the text when the segment carries a
/// UDH, the text alone otherwise.
#[must_use]
fn segment_wire(segment: &dsgw_sms::Segment) -> Vec<u8> {
    let mut wire = segment
        .udh
        .as_ref()
        .map_or_else(Vec::new, dsgw_sms::encode_with_length);
    wire.extend_from_slice(&segment.user_data);
    wire
}

/// The `esm_class`, user data and TLVs of one planned segment in the UDH
/// concatenation modes (todo 28): the `esm_class` depends on the segment's
/// UDH, not on the mode.
#[must_use]
fn udh_mode_parts(segment: &dsgw_sms::Segment) -> (u8, Vec<u8>, Vec<Tlv>) {
    if segment.udh.is_some() {
        (0x40_u8, segment_wire(segment), Vec::new())
    } else {
        (0_u8, segment.user_data.clone(), Vec::new())
    }
}

/// The SAR `esm_class`, user data and TLVs of one planned segment (todo 28).
///
/// With one segment only the text, no TLVs; with more, the peer must allow
/// TLVs, and the TLVs are `SarMsgRefNum` (2 octets big-endian),
/// `SarTotalSegments` (1 octet) and `SarSegmentSeqnum` (1 octet), in this
/// order.
///
/// # Errors
///
/// [`SubmitError::Rejected`] with the raw value of `EsmeRinvTlvStream` when
/// the message has more segments and the peer disallows TLVs.
fn sar_mode_parts(
    segments: &[dsgw_sms::Segment],
    segment: &dsgw_sms::Segment,
    sms: &OutboundSms,
    tlvs_allowed: bool,
) -> Result<(u8, Vec<u8>, Vec<Tlv>), SubmitError> {
    if segments.len() == 1 {
        return Ok((0_u8, segment.user_data.clone(), Vec::new()));
    }
    if !tlvs_allowed {
        return Err(refusal(KnownStatus::EsmeRinvTlvStream));
    }
    let reference_num = sms.udh_ref.unwrap_or(0_u16);
    let total_segments = u8::try_from(segments.len()).unwrap_or(u8::MAX);
    let sequence = u8::try_from(sms.segment).unwrap_or(u8::MAX);
    Ok((
        0_u8,
        segment.user_data.clone(),
        vec![
            Tlv::new(
                TlvTag::Known(KnownTag::SarMsgRefNum),
                Bytes::from(reference_num.to_be_bytes().to_vec()),
            ),
            Tlv::new(
                TlvTag::Known(KnownTag::SarTotalSegments),
                Bytes::from(vec![total_segments]),
            ),
            Tlv::new(
                TlvTag::Known(KnownTag::SarSegmentSeqnum),
                Bytes::from(vec![sequence]),
            ),
        ],
    ))
}

/// The payload `esm_class`, user data and TLVs of one planned segment
/// (todo 28).
///
/// When the text fits one segment, a normal `short_message` without TLV;
/// otherwise the peer must allow TLVs, `sm_length` is 0, the
/// `short_message` is empty and one `MessagePayload` TLV carries the text
/// encoded by joining the `user_data` of all planned segments.
///
/// # Errors
///
/// [`SubmitError::Rejected`] with the raw value of `EsmeRinvTlvStream` when
/// the message has more segments and the peer disallows TLVs.
fn payload_mode_parts(
    segments: &[dsgw_sms::Segment],
    segment: &dsgw_sms::Segment,
    tlvs_allowed: bool,
) -> Result<(u8, Vec<u8>, Vec<Tlv>), SubmitError> {
    if segments.len() == 1 {
        return Ok((0_u8, segment.user_data.clone(), Vec::new()));
    }
    if !tlvs_allowed {
        return Err(refusal(KnownStatus::EsmeRinvTlvStream));
    }
    let mut payload = Vec::new();
    for planned in segments {
        payload.extend_from_slice(&planned.user_data);
    }
    Ok((
        0_u8,
        Vec::new(),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::MessagePayload),
            Bytes::from(payload),
        )],
    ))
}

/// Builds the `submit_sm` of one outbound segment (todo 28): the addressing
/// (§R4.9), the encoding and the concatenation (§R5.4) come from the config.
///
/// The definite refusals ([`SubmitError::Rejected`]) are: an unknown line
/// (`EsmeRinvDstAdr`), unplannable text or a missing segment or a
/// `segments_total` that disagrees with the plan (`EsmeRinvMsgLen`), a
/// multi-segment SAR or payload PDU when the peer disallows TLVs
/// (`EsmeRinvTlvStream`), and a `short_message` that does not fit `sm_length`
/// (`EsmeRinvMsgLen`).
///
/// # Errors
///
/// The refusals above; never [`SubmitError::NotBound`].
pub(crate) fn build_submit(
    config: &ValidConfig,
    sms: &OutboundSms,
    tlvs_allowed: bool,
) -> Result<SubmitSm, SubmitError> {
    let gateway = &config.gateway;
    let Some(line) = config.line(&sms.line) else {
        return Err(refusal(KnownStatus::EsmeRinvDstAdr));
    };
    let (dest_ton, dest_npi, destination_addr) =
        destination_address(gateway, line, &sms.destination);
    let encoding = outbound_encoding(gateway);
    let concat = outbound_concat(gateway);
    let data_coding = outbound_data_coding(encoding);
    let text = sms.text.expose_for_delivery();
    let segments = plan_outbound(config, text, sms.udh_ref)
        .map_err(|_segment_error| refusal(KnownStatus::EsmeRinvMsgLen))?;
    let transmissions = transmission_count(config, text)
        .map_err(|_segment_error| refusal(KnownStatus::EsmeRinvMsgLen))?;
    let total = sms.segments_total;
    if total != transmissions {
        return Err(refusal(KnownStatus::EsmeRinvMsgLen));
    }
    let segment = segments
        .get(
            usize::try_from(sms.segment)
                .unwrap_or(usize::MAX)
                .saturating_sub(1),
        )
        .ok_or_else(|| refusal(KnownStatus::EsmeRinvMsgLen))?;
    let (esm_class, user_data, tlvs) = match concat {
        ConcatMode::Udh8 | ConcatMode::Udh16 => udh_mode_parts(segment),
        ConcatMode::Sar => sar_mode_parts(&segments, segment, sms, tlvs_allowed)?,
        ConcatMode::Payload => payload_mode_parts(&segments, segment, tlvs_allowed)?,
        ConcatMode::None | _ => (0_u8, segment.user_data.clone(), Vec::new()),
    };
    let sm_length = u8::try_from(user_data.len())
        .map_err(|_length_error| refusal(KnownStatus::EsmeRinvMsgLen))?;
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
        sm_length,
        Bytes::from(user_data),
    );
    let specific = SubmitSmSpecific::new(0_u8, 0_u8, Bytes::new(), Bytes::new(), 0_u8, 0_u8);
    Ok(SubmitSm::new(fields, specific, tlvs))
}

impl DeviceTransport for SmppTransport {
    /// Submits one segment of an outbound SMS as a `submit_sm` (todo 29).
    ///
    /// The addressing (§R4.9), the encoding and the concatenation (§R5.4)
    /// come from the config (`build_submit`); the session maps its outcome
    /// onto [`SubmitError`] 1:1.
    // NOT cancel-safe: the PDU may be on the wire; the outcome is unknown.
    #[inline]
    async fn submit(&self, sms: OutboundSms) -> Result<SubmitReceipt, SubmitError> {
        let state = self.state();
        let TransportState::Bound { tlvs_allowed } = state else {
            return Err(SubmitError::NotBound);
        };
        let submit = build_submit(&self.config, &sms, tlvs_allowed)?;
        self.submit_pdu(&sms.line, submit).await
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
