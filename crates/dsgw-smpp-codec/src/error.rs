//! Decode and encode errors of the SMPP codec.

/// Errors produced while decoding a PDU frame from an untrusted peer.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The frame is shorter than the 16-octet PDU header.
    #[error("short frame: need {need} octets for the header, have {have}")]
    ShortHeader {
        /// Octets the header needs.
        need: u32,
        /// Octets actually available.
        have: u32,
    },
    /// `command_length` is outside `16..=max_pdu_len`, or the frame does not
    /// carry exactly `command_length` octets (§R4.5).
    #[error("invalid command length {0} (max {1})")]
    InvalidCommandLength(u32, u32),
    /// A length field does not fit a `usize`.
    #[error("length overflow: {detail}")]
    LengthOverflow {
        /// The conversion failure detail.
        detail: &'static str,
    },
    /// A C-Octet string has no NUL within its maximum, or exceeds it.
    #[error("C-octet string overflow: field {field} exceeds {max} octets including the NUL")]
    COctetOverflow {
        /// Field name from the PDU layout table.
        field: &'static str,
        /// Field maximum, NUL included.
        max: usize,
    },
    /// A fixed-length octet string is shorter than declared.
    #[error("short octets: field {field} needs {need} octets, have {have}")]
    ShortOctets {
        /// Field name from the PDU layout table.
        field: &'static str,
        /// Octets the field needs.
        need: usize,
        /// Octets actually available.
        have: usize,
    },
    /// A TLV length exceeds the remaining PDU body (§R4.4).
    #[error("invalid TLV length {length} at offset {offset}: {have} octets remain")]
    InvalidTlvLength {
        /// Length the TLV header declares.
        length: u32,
        /// Offset of the TLV inside the PDU body.
        offset: usize,
        /// Octets remaining when the TLV header was read.
        have: usize,
        /// The failure detail.
        detail: &'static str,
    },
    /// A typed TLV value is shorter than its declared width.
    #[error("short TLV value: tag {tag:#06x} needs {need} octets, has {have}")]
    ShortTlvValue {
        /// The TLV tag.
        tag: u16,
        /// Octets the typed value needs.
        need: usize,
        /// Octets the TLV value carries.
        have: usize,
    },
    /// A mandatory TLV is absent (S5 section 4.5, broadcast operations).
    #[error("missing mandatory TLV {0:#06x}")]
    MissingTlv(u16),
    /// A typed TLV value is not valid for its type (for example non-UTF-8
    /// `receipted_message_id`).
    #[error("invalid TLV value for tag {tag:#06x}")]
    InvalidTlvValue {
        /// The TLV tag.
        tag: u16,
        /// The failure detail.
        detail: &'static str,
    },
    /// `short_message` and the `message_payload` TLV are both present (§R4.6).
    #[error("payload conflict: short_message and the message_payload TLV are mutually exclusive")]
    PayloadConflict,
}

/// Errors produced while encoding a PDU into a frame buffer.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// A field exceeds its protocol maximum (never truncated, §R4.6).
    #[error("field {field} too long: {have} octets, maximum {max}")]
    FieldTooLong {
        /// Field name from the PDU layout table.
        field: &'static str,
        /// Octets the value carries.
        have: usize,
        /// Field maximum, NUL included for C-Octet strings.
        max: usize,
    },
    /// A TLV value exceeds the 2-octet length field of the wire format.
    #[error("TLV value of {0} octets exceeds the 2-octet length field")]
    TlvValueTooLarge(u32),
    /// The encoded frame has another length than its header declares.
    #[error("the header declares {need} octets, the frame has {have}")]
    FrameTooLarge {
        /// Octets the header declares.
        need: usize,
        /// Octets the frame has.
        have: usize,
    },
    /// A TLV was requested but the peer's `bind_resp` did not allow TLVs (§R4.1).
    #[error("TLVs not allowed by the negotiated interface version")]
    TlvNotAllowed,
    /// `short_message` and the `message_payload` TLV are both present (§R4.6).
    #[error("payload conflict: short_message and the message_payload TLV are mutually exclusive")]
    PayloadConflict,
    /// A PDU body exceeds the frame buffer.
    #[error("PDU body of {have} octets exceeds the frame buffer")]
    BodyTooLarge {
        /// Octets the body needs.
        have: usize,
    },
}
