//! Sans-IO SMPP v5.0 PDU and TLV encode/decode (superset of v3.4). No tokio,
//! no logging of payloads.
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

mod command;
mod error;
mod header;
mod pdu;
mod primitives;
mod sequence;
mod status;
mod tlv;

mod facade;

#[cfg(test)]
mod tests;

pub use facade::*;
