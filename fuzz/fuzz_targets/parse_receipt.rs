//! Fuzz target: the text of a delivery receipt over arbitrary text.
//!
//! The target only requires that reading never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _receipt = dsgw_sms::parse_receipt_text(text);
});
