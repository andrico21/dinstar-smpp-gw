//! Fuzz target: `decode_tlvs` over arbitrary bytes (todo 11, GAP-1/GAP-2).
//!
//! Every input is fed through the TLV decode loop (tag/length framing,
//! per-tag body decode); the target only requires that decoding never
//! panics.

#![no_main]

use dsgw_smpp_codec::{Reader, decode_tlvs};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader::new(data);
    let _tlvs = decode_tlvs(&mut reader);
});
