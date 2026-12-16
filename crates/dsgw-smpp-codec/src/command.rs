//! SMPP command ids (§R4.2, S5 section 4.7.5).

/// The request command ids defined by SMPP v5.0 (§R4.2).
///
/// Response ids are request ids with bit 31 set (S5 section 3.2.1.2);
/// `generic_nack` is the exception whose request id is already
/// `0x8000_0000`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KnownCommand {
    /// `generic_nack`, `0x8000_0000`.
    GenericNack,
    /// `bind_receiver`, `0x0000_0001`.
    BindReceiver,
    /// `bind_transmitter`, `0x0000_0002`.
    BindTransmitter,
    /// `query_sm`, `0x0000_0003`.
    QuerySm,
    /// `submit_sm`, `0x0000_0004`.
    SubmitSm,
    /// `deliver_sm`, `0x0000_0005`.
    DeliverSm,
    /// `unbind`, `0x0000_0006`.
    Unbind,
    /// `replace_sm`, `0x0000_0007`.
    ReplaceSm,
    /// `cancel_sm`, `0x0000_0008`.
    CancelSm,
    /// `bind_transceiver`, `0x0000_0009`.
    BindTransceiver,
    /// `outbind`, `0x0000_000B`.
    Outbind,
    /// `enquire_link`, `0x0000_0015`.
    EnquireLink,
    /// `submit_multi`, `0x0000_0021`.
    SubmitMulti,
    /// `alert_notification`, `0x0000_0102` (no response PDU).
    AlertNotification,
    /// `data_sm`, `0x0000_0103`.
    DataSm,
    /// `broadcast_sm`, `0x0000_0111`.
    BroadcastSm,
    /// `query_broadcast_sm`, `0x0000_0112`.
    QueryBroadcastSm,
    /// `cancel_broadcast_sm`, `0x0000_0113`.
    CancelBroadcastSm,
}

impl KnownCommand {
    /// The raw `command_id` value of this command (§R4.2).
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u32 {
        match self {
            Self::GenericNack => 0x8000_0000,
            Self::BindReceiver => 0x0000_0001,
            Self::BindTransmitter => 0x0000_0002,
            Self::QuerySm => 0x0000_0003,
            Self::SubmitSm => 0x0000_0004,
            Self::DeliverSm => 0x0000_0005,
            Self::Unbind => 0x0000_0006,
            Self::ReplaceSm => 0x0000_0007,
            Self::CancelSm => 0x0000_0008,
            Self::BindTransceiver => 0x0000_0009,
            Self::Outbind => 0x0000_000B,
            Self::EnquireLink => 0x0000_0015,
            Self::SubmitMulti => 0x0000_0021,
            Self::AlertNotification => 0x0000_0102,
            Self::DataSm => 0x0000_0103,
            Self::BroadcastSm => 0x0000_0111,
            Self::QueryBroadcastSm => 0x0000_0112,
            Self::CancelBroadcastSm => 0x0000_0113,
        }
    }

    /// Maps a raw `command_id` onto a known command.
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0x8000_0000 => Some(Self::GenericNack),
            0x0000_0001 => Some(Self::BindReceiver),
            0x0000_0002 => Some(Self::BindTransmitter),
            0x0000_0003 => Some(Self::QuerySm),
            0x0000_0004 => Some(Self::SubmitSm),
            0x0000_0005 => Some(Self::DeliverSm),
            0x0000_0006 => Some(Self::Unbind),
            0x0000_0007 => Some(Self::ReplaceSm),
            0x0000_0008 => Some(Self::CancelSm),
            0x0000_0009 => Some(Self::BindTransceiver),
            0x0000_000B => Some(Self::Outbind),
            0x0000_0015 => Some(Self::EnquireLink),
            0x0000_0021 => Some(Self::SubmitMulti),
            0x0000_0102 => Some(Self::AlertNotification),
            0x0000_0103 => Some(Self::DataSm),
            0x0000_0111 => Some(Self::BroadcastSm),
            0x0000_0112 => Some(Self::QueryBroadcastSm),
            0x0000_0113 => Some(Self::CancelBroadcastSm),
            _ => None,
        }
    }
}

/// A `command_id` from the wire: known commands stay typed, everything else
/// keeps its raw value (§R4.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
#[expect(
    variant_size_differences,
    reason = "the Other(u32) variant preserves any vendor command value verbatim; the size gap is inherent to the superset design"
)]
pub enum CommandId {
    /// A command id defined by SMPP v5.0.
    Known(KnownCommand),
    /// A vendor or future command id, preserved verbatim.
    Other(u32),
}

/// The raw value of a [`CommandId`].
#[must_use]
#[inline]
pub const fn command_id_raw(command_id: CommandId) -> u32 {
    command_id.raw()
}

impl CommandId {
    /// Maps a raw `command_id` onto a [`CommandId`].
    ///
    /// A response id (bit 31 set, S5 section 3.2.1.2) maps to the known
    /// command of its request form, so `0x8000_0015` is
    /// [`CommandId::Known`]; `generic_nack`
    /// (`0x8000_0000`) is its own request form.
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        // `generic_nack` (`0x8000_0000`) is its own request form: mask the
        // response bit only for the commands that have a distinct request
        // form (S5 section 3.2.1.2).
        match KnownCommand::from_raw(if raw == 0x8000_0000 {
            raw
        } else {
            raw & 0x7FFF_FFFF
        }) {
            Some(command) => Self::Known(command),
            None => Self::Other(raw),
        }
    }

    /// The raw `command_id` value.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Known(command) => command.raw(),
            Self::Other(raw) => raw,
        }
    }

    /// Whether this is a response PDU (bit 31 set, S5 section 3.2.1.2).
    ///
    /// `generic_nack` (`0x8000_0000`) is a response: it acknowledges another
    /// PDU and carries no request form.
    #[must_use]
    #[inline]
    pub const fn is_response(self) -> bool {
        match self {
            Self::Known(KnownCommand::GenericNack) => true,
            Self::Known(command) => command.raw() & 0x8000_0000 != 0,
            Self::Other(raw) => raw & 0x8000_0000 != 0,
        }
    }

    /// The request `command_id` this response answers (bit 31 cleared).
    ///
    /// `generic_nack` maps to itself: its request form is the same id.
    #[must_use]
    #[inline]
    pub const fn response_id(self) -> Self {
        match self {
            Self::Known(KnownCommand::GenericNack) => self,
            Self::Known(command) => Self::from_raw(command.raw() & 0x7FFF_FFFF),
            Self::Other(raw) => Self::from_raw(raw & 0x7FFF_FFFF),
        }
    }
}
