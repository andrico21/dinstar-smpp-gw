//! SMS text model: GSM 03.38 7-bit, UCS-2/UTF-16, segmentation, UDH/SAR,
//! reassembly, delivery-receipt parsing, Telegram-safe rendering.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]

mod address;
mod gsm7;
mod reassembly;
mod receipt;
mod render;
mod segment;
mod text;
mod ucs2;
mod udh;

mod facade;

pub use facade::*;
