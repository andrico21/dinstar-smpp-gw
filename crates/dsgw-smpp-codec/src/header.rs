//! The SMPP PDU header (§R4.5, S5 section 3.2.1).

use crate::{command::CommandId, error::DecodeError, primitives::Reader, status::CommandStatus};

/// The size of an SMPP PDU header in octets (S5 section 3.2.1).
pub const HEADER_LEN: usize = 16;

/// A decoded SMPP PDU header (S5 section 3.2.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Header {
    /// The overall PDU length, `16..=max_pdu_len` (§R4.5).
    pub command_length: u32,
    /// The command id (§R4.2).
    pub command_id: CommandId,
    /// The command status (§R4.3).
    pub command_status: CommandStatus,
    /// The sequence number (§R4.7).
    pub sequence_number: u32,
}

impl Header {
    /// Builds a [`Header`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(
        command_length: u32,
        command_id: CommandId,
        command_status: CommandStatus,
        sequence_number: u32,
    ) -> Self {
        Self {
            command_length,
            command_id,
            command_status,
            sequence_number,
        }
    }

    /// Decodes a header from the front of `reader`.
    ///
    /// `max_pdu_len` bounds `command_length` (§R4.5): a peer that lies about
    /// lengths is not trusted further.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortHeader`] when fewer than 16 octets remain,
    /// and [`DecodeError::InvalidCommandLength`] when `command_length` is
    /// outside `16..=max_pdu_len`.
    #[inline]
    pub fn decode(reader: &mut Reader<'_>, max_pdu_len: u32) -> Result<Self, DecodeError> {
        let command_length = reader.u32()?;
        let min_len: u32 = HEADER_LEN.try_into().unwrap_or(u32::MAX);
        if !(min_len..=max_pdu_len).contains(&command_length) {
            return Err(DecodeError::InvalidCommandLength(
                command_length,
                max_pdu_len,
            ));
        }
        let command_id = CommandId::from_raw(reader.u32()?);
        let command_status = CommandStatus::from_raw(reader.u32()?);
        let sequence_number = reader.u32()?;
        Ok(Self {
            command_length,
            command_id,
            command_status,
            sequence_number,
        })
    }
}
