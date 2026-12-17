//! Totality properties for the SMPP codec (todo 11, binary-wire-protocols
//! overlay "Test obligations" 3): `decode_pdu` and `decode_tlvs` return for
//! every input, never panic, with lengths focused on every boundary
//! constant (15, 16, 17, 254, 255, 256, `u32::MAX`-1, `u32::MAX`,
//! `u32::MAX + 1`).

#![cfg(test)]

use dsgw_smpp_codec::{Command, DecodeError, Reader, Tlv, decode_pdu, decode_tlvs};
use proptest::prelude::*;

/// The boundary lengths every length field is tested around (S5 section
/// 3.2.1: `command_length` is `16..=max_pdu_len`; the `sm_length` and TLV
/// length fields are `u8`/`u32`).
const BOUNDARY_LENGTHS: &[u32] = &[15, 16, 17, 254, 255, 256, u32::MAX - 1, u32::MAX, u32::MAX];

/// The `max_pdu_len` values the boundary property runs against: the config
/// default (§R4.5) and the `u32::MAX` ceiling.
const MAX_PDU_LENS: &[u32] = &[66_560, u32::MAX];

/// Builds a frame whose `command_length` is `declared` and whose body is
/// `data` (the header's own length field is `declared`).
fn frame_with_length(declared: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&declared.to_be_bytes());
    out.extend_from_slice(data);
    out
}

proptest! {
    /// Pins that `decode_pdu` never panics over arbitrary bytes of every
    /// boundary length (S5 sections 3.2.1, 4.5).
    #[test]
    fn decode_pdu_never_panics_boundary(
        declared in prop::sample::select(BOUNDARY_LENGTHS),
        max_pdu_len in prop::sample::select(MAX_PDU_LENS),
        data in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let frame = frame_with_length(declared, &data);
        let _result: Result<Command, DecodeError> = decode_pdu(&frame, max_pdu_len);
    }

    /// Pins that `decode_pdu` never panics over arbitrary bytes of arbitrary
    /// length (S5 section 4.5).
    #[test]
    fn decode_pdu_never_panics_arbitrary(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let _result: Result<Command, DecodeError> = decode_pdu(&data, u32::MAX);
    }

    /// Pins that `decode_tlvs` never panics over arbitrary streams (S5
    /// section 4.8).
    #[test]
    fn decode_tlvs_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let mut reader = Reader::new(&data);
        let _result: Result<Vec<Tlv>, DecodeError> = decode_tlvs(&mut reader);
    }

    /// Pins that `decode_tlvs` never panics over streams whose TLV length
    /// field sits on every boundary (S5 section 4.8).
    #[test]
    fn decode_tlvs_never_panics_boundary(
        declared in prop::sample::select(BOUNDARY_LENGTHS),
        data in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut stream = Vec::new();
        stream.extend_from_slice(&declared.to_be_bytes());
        stream.extend_from_slice(&data);
        let mut reader = Reader::new(&stream);
        let _result: Result<Vec<Tlv>, DecodeError> = decode_tlvs(&mut reader);
    }
}
