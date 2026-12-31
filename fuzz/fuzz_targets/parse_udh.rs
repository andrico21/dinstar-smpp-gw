//! Fuzz target: the header of a long SMS over arbitrary bytes.
//!
//! A header is either refused or read completely: written again it has the
//! same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(udh) = dsgw_sms::parse(data) {
        assert_eq!(dsgw_sms::encode(&udh), data);
    }
});
