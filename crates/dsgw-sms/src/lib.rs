//! SMS text model: GSM 03.38 7-bit, UCS-2/UTF-16, segmentation, UDH/SAR,
//! reassembly, delivery-receipt parsing, Telegram-safe rendering.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#![expect(clippy::pub_use, reason = "public facade")]

mod gsm7;
mod ucs2;

mod facade;

pub use facade::*;
