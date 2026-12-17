//! Fuzz target: `decode_pdu` over arbitrary bytes (todo 11, GAP-1/GAP-2).
//!
//! Every input is fed through the full PDU decode path (header bound check,
//! per-PDU field decode, TLV decode) with the widest `max_pdu_len`; the
//! target only requires that decoding never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _decoded = dsgw_smpp_codec::decode_pdu(data, u32::MAX);
});
