//! The SMPP frame codec over `tokio-util` (plan §R4.5).
//!
//! [`SmppFrameCodec`] implements [`Decoder`] and [`Encoder`] on top of
//! [`dsgw-smpp-codec`]: `command_length` (the first 4 octets) IS the total
//! frame length, bounded by `max_pdu_len` (§R4.5). A peer that lies about
//! lengths is not trusted further: the decode error ends the connection.

use std::io;

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    Command, DecodeError, EncodeError, EncodeOptions, HEADER_LEN, Header, KnownCommand, Pdu,
    Reader, decode_pdu, encode_pdu_with_length,
};
use tokio_util::codec::{Decoder, Encoder};

/// The codec error: a decode or encode failure, or a transport I/O error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CodecError {
    /// A PDU frame could not be decoded.
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    /// A PDU could not be encoded.
    #[error("encode: {0}")]
    Encode(#[from] EncodeError),
    /// The transport failed.
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

/// The minimum PDU length: the 16-octet header (§R4.5).
const MIN_PDU_LEN: u32 = 16;

/// The SMPP frame codec: decodes received frames and encodes outgoing
/// commands (plan §R4.5).
#[derive(Clone, Copy, Debug)]
pub struct SmppFrameCodec {
    /// The maximum PDU length accepted from the peer (`gateway.max_pdu_len`).
    max_pdu_len: u32,
}

impl SmppFrameCodec {
    /// Builds a codec with the given `max_pdu_len` (default `66_560`,
    /// S5 section 5.2.11).
    #[must_use]
    #[inline]
    pub const fn new(max_pdu_len: u32) -> Self {
        Self { max_pdu_len }
    }

    /// The maximum PDU length the codec accepts.
    #[must_use]
    #[inline]
    pub const fn max_pdu_len(self) -> u32 {
        self.max_pdu_len
    }
}

/// Whether the wire `command_id` is a `deliver_sm` or `data_sm` request.
pub(crate) const fn is_delivery_request(command_id: u32) -> bool {
    command_id == KnownCommand::DeliverSm.raw() || command_id == KnownCommand::DataSm.raw()
}

/// The command of a `deliver_sm`/`data_sm` request with a valid length and a
/// body that cannot be decoded: its body stays raw in [`Pdu::Unknown`].
///
/// Such a PDU is stored and acknowledged like every other one (§R4.13).
/// Closing the connection instead would make the MC send it again after
/// every bind. `None` for every other PDU.
fn malformed_delivery(raw: &Bytes, max_pdu_len: u32) -> Option<Command> {
    let header = Header::decode(&mut Reader::new(raw), max_pdu_len).ok()?;
    let command_id = u32::from_be_bytes(raw.get(4..8)?.try_into().ok()?);
    if !is_delivery_request(command_id) {
        return None;
    }
    let body = Bytes::copy_from_slice(raw.get(HEADER_LEN..)?);
    Some(Command::new(header, Pdu::Unknown { command_id, body }))
}

impl Decoder for SmppFrameCodec {
    type Item = Command;
    type Error = CodecError;

    #[inline]
    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let have: usize = src.len();
        let min_len: usize = usize::try_from(MIN_PDU_LEN).unwrap_or(usize::MAX);
        if have < min_len {
            return Ok(None);
        }
        let declared = u32::from_be_bytes(
            src.get(..4)
                .ok_or_else(|| DecodeError::ShortHeader {
                    need: 4,
                    have: u32::try_from(have).unwrap_or(u32::MAX),
                })?
                .try_into()
                .map_err(|_err| DecodeError::ShortHeader {
                    need: 4,
                    have: u32::try_from(have).unwrap_or(u32::MAX),
                })?,
        );
        if declared < MIN_PDU_LEN || declared > self.max_pdu_len {
            return Err(CodecError::Decode(DecodeError::InvalidCommandLength(
                declared,
                self.max_pdu_len,
            )));
        }
        let declared_usize: usize =
            usize::try_from(declared).map_err(|_err| DecodeError::LengthOverflow {
                detail: "command_length",
            })?;
        if have < declared_usize {
            return Ok(None);
        }
        let raw = Bytes::copy_from_slice(src.get(..declared_usize).ok_or_else(|| {
            DecodeError::ShortHeader {
                need: declared,
                have: u32::try_from(have).unwrap_or(u32::MAX),
            }
        })?);
        let _split = src.split_to(declared_usize);
        match decode_pdu(&raw, self.max_pdu_len) {
            Ok(command) => Ok(Some(command)),
            Err(error) => malformed_delivery(&raw, self.max_pdu_len)
                .map(Some)
                .ok_or(CodecError::Decode(error)),
        }
    }
}

impl Encoder<Command> for SmppFrameCodec {
    type Error = CodecError;

    #[inline]
    fn encode(&mut self, item: Command, dst: &mut BytesMut) -> Result<(), Self::Error> {
        // `encode_pdu` writes the header's `command_length` verbatim and
        // then verifies it against the written frame, so the length is
        // computed by a probe encode (declared length 0) and patched into
        // the real command (§R4.5).
        encode_pdu_with_length(&item, dst, EncodeOptions::tlvs())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use bytes::{BufMut as _, Bytes, BytesMut};
    use dsgw_smpp_codec::{
        Command, CommandId, CommandStatus, DecodeError, Header, KnownCommand, KnownStatus, Pdu,
    };
    use tokio_util::codec::{Decoder as _, Encoder as _};

    use super::SmppFrameCodec;
    use crate::codec::CodecError;

    /// Builds a frame whose `command_length` is `declared` and whose body
    /// is `command_id` `0x0000_0015` (`enquire_link`), status 0, seq 0.
    #[must_use]
    fn frame(declared: u32) -> BytesMut {
        let mut out = BytesMut::new();
        out.put_u32(declared);
        out.put_u32(0x0000_0015_u32);
        out.put_u32(0_u32);
        out.put_u32(0_u32);
        out
    }

    /// Pins that `max_pdu_len()` returns the exact value the codec was
    /// built with (a codec built with 17 must not report 0 or 1).
    ///
    /// # Panics
    ///
    /// Panics when the codec reports a different value.
    #[test]
    fn max_pdu_len_is_the_exact_value() {
        assert_eq!(SmppFrameCodec::new(17_u32).max_pdu_len(), 17_u32);
        assert_eq!(SmppFrameCodec::new(66_560_u32).max_pdu_len(), 66_560_u32);
    }

    /// Pins the exact `command_length` bounds of `decode` (§R4.5).
    ///
    /// A frame declaring 16 decodes; 15 and 17 are rejected with the exact
    /// `InvalidCommandLength` error; a 16-octet frame with
    /// `max_pdu_len = 16` decodes (the `>` boundary, not `>=`).
    ///
    /// # Errors
    ///
    /// Propagates the decode errors of the codec.
    ///
    /// # Panics
    ///
    /// Panics when a decoded command or a decode error differs from the
    /// exact expected value.
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    #[test]
    fn decode_bounds_are_exact() -> Result<(), Box<dyn Error>> {
        let mut codec = SmppFrameCodec::new(16_u32);
        let mut src = frame(16_u32);
        let command = codec.decode(&mut src)?.ok_or("a 16-octet frame decodes")?;
        assert_eq!(
            command.header.command_id,
            CommandId::Known(KnownCommand::EnquireLink),
            "the decoded command is enquire_link"
        );
        assert_eq!(command.header.command_length, 16_u32);
        assert_eq!(command.pdu, Pdu::EnquireLink);
        assert!(src.is_empty(), "the frame is consumed");

        let mut short_codec = SmppFrameCodec::new(66_560_u32);
        let mut short_src = frame(15_u32);
        let short_error = short_codec
            .decode(&mut short_src)
            .err()
            .ok_or("the frame is rejected")?;
        assert!(
            matches!(
                short_error,
                CodecError::Decode(DecodeError::InvalidCommandLength(15_u32, 66_560))
            ),
            "command_length 15 is rejected with the exact error: {short_error:?}"
        );

        let mut over_codec = SmppFrameCodec::new(16_u32);
        let mut over_src = frame(17_u32);
        let over_error = over_codec
            .decode(&mut over_src)
            .err()
            .ok_or("the frame is rejected")?;
        assert!(
            matches!(
                over_error,
                CodecError::Decode(DecodeError::InvalidCommandLength(17_u32, 16))
            ),
            "command_length 17 with max 16 is rejected with the exact error: {over_error:?}"
        );
        Ok(())
    }

    /// Pins that `encode` writes the exact frame: the 16-octet
    /// `enquire_link` header with `command_length` 16, `command_id`
    /// `0x0000_0015`, status 0 and seq 0.
    ///
    /// # Errors
    ///
    /// Propagates the encode error of the codec.
    ///
    /// # Panics
    ///
    /// Panics when the encoded frame differs from the exact expected
    /// bytes.
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    #[test]
    fn encode_writes_the_exact_frame() -> Result<(), Box<dyn Error>> {
        let mut codec = SmppFrameCodec::new(66_560_u32);
        let mut dst = BytesMut::new();
        codec.encode(
            Command::new(
                Header::new(
                    0_u32,
                    CommandId::Known(KnownCommand::EnquireLink),
                    CommandStatus::Known(KnownStatus::EsmeRok),
                    0_u32,
                ),
                Pdu::EnquireLink,
            ),
            &mut dst,
        )?;
        assert_eq!(
            dst,
            Bytes::from_static(&[
                0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]),
            "the encoded frame is the exact 16-octet enquire_link"
        );
        Ok(())
    }
}
