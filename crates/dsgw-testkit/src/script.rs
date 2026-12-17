//! The script of [`FakeSmsc`](crate::FakeSmsc): ordered expectations and
//! actions the fake SMSC walks through (plan §R18.5).

use core::time::Duration;

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindResponse, Command, CommandId, CommandStatus, DecodeError, DeliverSm, DeliverSmResponse,
    EncodeOptions, Header, KnownCommand, KnownStatus, MessageFields, MessageResponse, Pdu,
    SubmitSm, SubmitSmSpecific, Tlv, decode_pdu, encode_pdu,
};

use crate::fixtures::FIXTURE_MAX_PDU_LEN;

/// One step of the [`FakeSmsc`](crate::FakeSmsc) script.
///
/// The fake walks the script in order. `Expect*` steps wait for the client
/// to send a matching PDU; `Respond*`/`Inject*`/`Send*` steps write a PDU
/// back to the client. A mismatch between an expectation and the received
/// PDU is [`FakeSmscError::ScriptMismatch`](crate::FakeSmscError::ScriptMismatch).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ScriptStep {
    /// Expect a bind request (`bind_transmitter`, `bind_receiver` or
    /// `bind_transceiver`) whose `interface_version` equals `version`, then
    /// respond with `respond_status`, `system_id` and the given TLVs.
    ///
    /// When `respond_status` is [`KnownStatus::EsmeRok`] the response
    /// carries `system_id` and the TLVs; a failed bind carries an empty
    /// body (S5 section 4.1.1.2).
    ExpectBind {
        /// The `interface_version` the request must carry.
        version: u8,
        /// The `command_status` of the response.
        respond_status: KnownStatus,
        /// The `system_id` of a successful response.
        system_id: Bytes,
        /// The TLVs of a successful response (for example
        /// `sc_interface_version`).
        tlvs: Vec<Tlv>,
    },
    /// Expect a `submit_sm`, then respond with `status`, `message_id` and
    /// the given TLVs after `delay`.
    RespondSubmit {
        /// The `command_status` of the response.
        status: KnownStatus,
        /// The `message_id` of the response.
        message_id: Bytes,
        /// The TLVs of the response.
        tlvs: Vec<Tlv>,
        /// How long to wait before writing the response.
        delay: Duration,
    },
    /// Expect a `deliver_sm`, then respond with `status`.
    RespondDeliver {
        /// The `command_status` of the response.
        status: KnownStatus,
    },
    /// Expect an `enquire_link`, then respond with `enquire_link_resp`.
    ExpectEnquireLink,
    /// Expect an `unbind`, then respond with `unbind_resp`.
    ExpectUnbind,
    /// Expect a `data_sm`, then respond with `status` and `message_id`.
    RespondDataSm {
        /// The `command_status` of the response.
        status: KnownStatus,
        /// The `message_id` of the response.
        message_id: Bytes,
    },
    /// Write a `deliver_sm` to the client without expecting anything.
    ///
    /// The client is expected to answer with `deliver_sm_resp`; the fake
    /// records that answer like any other received PDU.
    InjectDeliver(Command),
    /// Write an `alert_notification` to the client.
    InjectAlertNotification(Command),
    /// Write an `unbind` to the client and expect the `unbind_resp` back.
    SendUnbind,
    /// Write a `generic_nack` to the client.
    SendGenericNack(Command),
    /// Close the connection without any further step.
    DropConnection,
}

impl ScriptStep {
    /// The human-readable shape this step expects from the client.
    #[must_use]
    #[expect(dead_code, reason = "used by tests")]
    pub(crate) const fn expected_shape(&self) -> &'static str {
        match self {
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            } => "bind request",
            Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            } => "submit_sm",
            Self::RespondDeliver { status: _ } => "deliver_sm",
            Self::ExpectEnquireLink => "enquire_link",
            Self::ExpectUnbind => "unbind",
            Self::RespondDataSm {
                status: _,
                message_id: _,
            } => "data_sm",
            Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => "",
        }
    }

    /// Whether the step expects a PDU from the client.
    #[must_use]
    pub(crate) const fn expects_pdu(&self) -> bool {
        match self {
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::SendUnbind => true,
            Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendGenericNack(_)
            | Self::DropConnection => false,
        }
    }

    /// The expected `interface_version` of an [`ExpectBind`](Self::ExpectBind)
    /// step.
    #[must_use]
    pub(crate) const fn bind_version(&self) -> Option<u8> {
        match self {
            Self::ExpectBind {
                version,
                respond_status: _,
                system_id: _,
                tlvs: _,
            } => Some(*version),
            Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The response fields of an [`ExpectBind`](Self::ExpectBind) step.
    #[must_use]
    pub(crate) const fn bind_response(&self) -> Option<(KnownStatus, &Bytes, &[Tlv])> {
        match self {
            Self::ExpectBind {
                version: _,
                respond_status,
                system_id,
                tlvs,
            } => Some((*respond_status, system_id, tlvs.as_slice())),
            Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The response fields of a [`RespondSubmit`](Self::RespondSubmit) step.
    #[must_use]
    pub(crate) const fn submit_response(&self) -> Option<(KnownStatus, &Bytes, &[Tlv], &Duration)> {
        match self {
            Self::RespondSubmit {
                status,
                message_id,
                tlvs,
                delay,
            } => Some((*status, message_id, tlvs.as_slice(), delay)),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The status of a [`RespondDeliver`](Self::RespondDeliver) step.
    #[must_use]
    pub(crate) const fn deliver_status(&self) -> Option<&KnownStatus> {
        match self {
            Self::RespondDeliver { status } => Some(status),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The response fields of a [`RespondDataSm`](Self::RespondDataSm) step.
    #[must_use]
    pub(crate) const fn data_sm_response(&self) -> Option<(&KnownStatus, &Bytes)> {
        match self {
            Self::RespondDataSm { status, message_id } => Some((status, message_id)),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The PDU of an [`InjectDeliver`](Self::InjectDeliver) step.
    #[must_use]
    #[expect(dead_code, reason = "used by tests")]
    pub(crate) const fn inject_deliver(&self) -> Option<&Command> {
        match self {
            Self::InjectDeliver(command) => Some(command),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The PDU of an [`InjectAlertNotification`](Self::InjectAlertNotification)
    /// step.
    #[must_use]
    #[expect(dead_code, reason = "used by tests")]
    pub(crate) const fn inject_alert(&self) -> Option<&Command> {
        match self {
            Self::InjectAlertNotification(command) => Some(command),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::SendUnbind
            | Self::SendGenericNack(_)
            | Self::DropConnection => None,
        }
    }

    /// The PDU of a [`SendGenericNack`](Self::SendGenericNack) step.
    #[must_use]
    #[expect(dead_code, reason = "used by tests")]
    pub(crate) const fn generic_nack(&self) -> Option<&Command> {
        match self {
            Self::SendGenericNack(command) => Some(command),
            Self::ExpectBind {
                version: _,
                respond_status: _,
                system_id: _,
                tlvs: _,
            }
            | Self::RespondSubmit {
                status: _,
                message_id: _,
                tlvs: _,
                delay: _,
            }
            | Self::RespondDeliver { status: _ }
            | Self::ExpectEnquireLink
            | Self::ExpectUnbind
            | Self::RespondDataSm {
                status: _,
                message_id: _,
            }
            | Self::InjectDeliver(_)
            | Self::InjectAlertNotification(_)
            | Self::SendUnbind
            | Self::DropConnection => None,
        }
    }
}

/// Builds a `bind_*_resp` command echoing the request's sequence number.
#[must_use]
pub(crate) fn bind_response_command(
    request: &Command,
    status: KnownStatus,
    system_id: &[u8],
    tlvs: &[Tlv],
) -> Command {
    let response_id = request.header.command_id.raw() | 0x8000_0000;
    let body = BindResponse::new(Bytes::copy_from_slice(system_id), tlvs.to_vec());
    command_with_body(
        request,
        CommandId::from_raw(response_id),
        status,
        Pdu::BindTransmitterResp(body),
    )
}

/// Builds a `submit_sm_resp` command echoing the request's sequence number.
#[must_use]
pub(crate) fn submit_response_command(
    request: &Command,
    status: KnownStatus,
    message_id: &[u8],
    tlvs: &[Tlv],
) -> Command {
    let body = MessageResponse::new(Bytes::copy_from_slice(message_id), tlvs.to_vec());
    command_with_body(
        request,
        CommandId::Known(KnownCommand::SubmitSm),
        status,
        Pdu::SubmitSmResp(body),
    )
}

/// Builds a `deliver_sm_resp` command echoing the request's sequence number.
#[must_use]
pub(crate) fn deliver_response_command(request: &Command, status: KnownStatus) -> Command {
    let body = DeliverSmResponse::new(Vec::new());
    command_with_body(
        request,
        CommandId::Known(KnownCommand::DeliverSm),
        status,
        Pdu::DeliverSmResp(body),
    )
}

/// Builds a `data_sm_resp` command echoing the request's sequence number.
#[must_use]
pub(crate) fn data_sm_response_command(
    request: &Command,
    status: KnownStatus,
    message_id: &[u8],
) -> Command {
    let body = MessageResponse::new(Bytes::copy_from_slice(message_id), Vec::new());
    command_with_body(
        request,
        CommandId::Known(KnownCommand::DataSm),
        status,
        Pdu::DataSmResp(body),
    )
}

/// Builds an `enquire_link_resp` command echoing the request's sequence
/// number.
#[must_use]
pub(crate) fn enquire_link_response_command(request: &Command) -> Command {
    command_with_body(
        request,
        CommandId::Known(KnownCommand::EnquireLink),
        KnownStatus::EsmeRok,
        Pdu::EnquireLinkResp,
    )
}

/// Builds an `unbind_resp` command echoing the request's sequence number.
#[must_use]
pub(crate) fn unbind_response_command(request: &Command) -> Command {
    command_with_body(
        request,
        CommandId::Known(KnownCommand::Unbind),
        KnownStatus::EsmeRok,
        Pdu::UnbindResp,
    )
}

/// Builds an `unbind` command with the given sequence number.
#[must_use]
pub(crate) fn unbind_command(sequence_number: u32) -> Command {
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::Unbind),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        Pdu::Unbind,
    );
    with_command_length(command)
}

/// Builds a `deliver_sm` command with the given sequence number.
#[must_use]
#[expect(dead_code, reason = "used by tests")]
pub(crate) fn deliver_command(sequence_number: u32, pdu: Pdu) -> Command {
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence_number,
        ),
        pdu,
    );
    with_command_length(command)
}

/// Builds a response command for `request`: the same sequence number, the
/// response command id, and `command_length` computed from the body.
fn command_with_body(
    request: &Command,
    command_id: CommandId,
    status: KnownStatus,
    pdu: Pdu,
) -> Command {
    let command = Command::new(
        Header::new(
            0_u32,
            command_id,
            CommandStatus::Known(status),
            request.header.sequence_number,
        ),
        pdu,
    );
    with_command_length(command)
}

/// Patches `command.header.command_length` to the length the codec encoder
/// writes for the command.
///
/// `encode_pdu` writes the header's `command_length` verbatim and then
/// verifies it against the written frame, so the length is computed by a
/// probe encode (declared length 0) and patched into the real command.
fn with_command_length(command: Command) -> Command {
    let mut scratch = BytesMut::new();
    let probe = Command::new(
        Header::new(
            0_u32,
            command.header.command_id,
            command.header.command_status,
            command.header.sequence_number,
        ),
        command.pdu.clone(),
    );
    let _probe = encode_pdu(&probe, &mut scratch, EncodeOptions::tlvs());
    let frame_len = u32::try_from(scratch.len()).unwrap_or(u32::MAX);
    let mut patched = command;
    patched.header.command_length = frame_len;
    patched
}

/// The `submit_sm`-specific fields of a `deliver_sm` body (the codec
/// derives them from the shared fields).
#[must_use]
#[expect(dead_code, reason = "used by tests")]
pub(crate) fn deliver_specific(fields: &MessageFields) -> SubmitSmSpecific {
    SubmitSmSpecific::new(
        fields.protocol_id,
        fields.priority_flag,
        fields.schedule_delivery_time.clone(),
        fields.validity_period.clone(),
        fields.replace_if_present_flag,
        fields.sm_default_msg_id,
    )
}

/// The `submit_sm` body of a fixture.
#[must_use]
#[expect(dead_code, reason = "used by tests")]
pub(crate) fn submit_sm_body(fields: &MessageFields) -> SubmitSm {
    SubmitSm::new(fields.clone(), deliver_specific(fields), Vec::new())
}

/// The `deliver_sm` body of a fixture.
#[must_use]
#[expect(dead_code, reason = "used by tests")]
pub(crate) const fn deliver_sm_body(fields: MessageFields) -> DeliverSm {
    DeliverSm::new(fields, Vec::new())
}

/// Decodes a PDU frame with the fixture maximum PDU length.
///
/// # Errors
///
/// Propagates the codec's [`DecodeError`]s.
#[expect(dead_code, reason = "used by tests")]
pub(crate) fn decode_frame(frame: &[u8]) -> Result<Command, DecodeError> {
    decode_pdu(frame, FIXTURE_MAX_PDU_LEN)
}
