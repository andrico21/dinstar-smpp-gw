//! Outbound pipeline (todo 29): at-most-once submission with segment-level
//! ambiguity handling (plan §R7.1).
//!
//! Module doc only in todo 22; filled by todo 29.

use alloc::sync::Arc;
use core::fmt;

use dsgw_sms::{ConcatMode, ConcatRef, Encoding, Segment, SegmentError, plan_segments};
use dsgw_store::StoreError;

use crate::{
    config::{Dc0Alphabet, GatewayConfig, LongMessageMode, ValidConfig},
    inbound::StorePort,
    model::{Line, MsisdnE164},
};

/// The outbound pipeline errors (plan §R7.1).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OutboundError {
    /// The store rejected a command.
    #[error("store: {0}")]
    Store(StoreError),
}

/// The outbound pipeline (plan §R7.1).
pub struct OutboundPipeline {
    /// The store port.
    #[expect(
        dead_code,
        reason = "the pipeline body lands in todo 30; the fields are read there"
    )]
    store: Arc<dyn StorePort>,
    /// The validated configuration.
    #[expect(
        dead_code,
        reason = "the pipeline body lands in todo 30; the fields are read there"
    )]
    config: Arc<ValidConfig>,
}

impl fmt::Debug for OutboundPipeline {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutboundPipeline")
    }
}

impl OutboundPipeline {
    /// Builds the pipeline over `store` and `config`.
    #[must_use]
    #[inline]
    pub const fn new(store: Arc<dyn StorePort>, config: Arc<ValidConfig>) -> Self {
        Self { store, config }
    }
}

/// The destination addressing of one outbound SMS (plan §R4.9).
///
/// Returns `(dest_ton, dest_npi, value)`: the value carries the leading `+`
/// when `gateway.dest_plus`, otherwise the line's `routing_prefix` is
/// prepended to the digits.
#[must_use]
#[inline]
pub fn destination_address(
    gateway: &GatewayConfig,
    line: &Line,
    msisdn: &MsisdnE164,
) -> (u8, u8, String) {
    let value = if gateway.dest_plus {
        format!("+{}", msisdn.digits())
    } else {
        format!("{}{}", line.routing_prefix.as_str(), msisdn.digits())
    };
    (gateway.dest_ton, gateway.dest_npi, value)
}

/// The outbound text encoding (plan §R5.4, §R12).
#[must_use]
#[inline]
pub fn outbound_encoding(gateway: &GatewayConfig) -> Encoding {
    if gateway.outbound_gsm7 && gateway.dc0_alphabet == Dc0Alphabet::Gsm7Unpacked {
        Encoding::Gsm7Unpacked
    } else if gateway.outbound_gsm7 && gateway.dc0_alphabet == Dc0Alphabet::Gsm7Packed {
        Encoding::Gsm7Packed
    } else {
        Encoding::Ucs2
    }
}

/// The outbound concatenation mode (plan §R5.4, §R12).
#[must_use]
#[inline]
pub const fn outbound_concat(gateway: &GatewayConfig) -> ConcatMode {
    match gateway.long_message {
        LongMessageMode::Udh8 => ConcatMode::Udh8,
        LongMessageMode::Udh16 => ConcatMode::Udh16,
        LongMessageMode::Sar => ConcatMode::Sar,
        LongMessageMode::Payload => ConcatMode::Payload,
    }
}

/// The outbound `data_coding` byte (plan §R5.4, §R12).
#[must_use]
#[inline]
pub const fn outbound_data_coding(encoding: Encoding) -> u8 {
    match encoding {
        Encoding::Ucs2 => 0x08_u8,
        Encoding::Gsm7Unpacked | Encoding::Gsm7Packed | _ => 0x00_u8,
    }
}

/// Plans the segments of one outbound message (todo 29).
///
/// The encoding, the concatenation mode, the `ConcatRef` and
/// `limits.max_segments` come from the config, so the pipeline and the
/// transport can never disagree about the parts of a message.
///
/// # Errors
///
/// The [`SegmentError`] of [`plan_segments`]: [`SegmentError::TooLong`] when
/// the text needs more than `limits.max_segments` segments,
/// [`SegmentError::NotEncodable`] for a character outside the selected
/// encoding.
pub(crate) fn plan_outbound(
    config: &ValidConfig,
    text: &str,
    reference: Option<u16>,
) -> Result<Vec<Segment>, SegmentError> {
    let gateway = &config.gateway;
    let encoding = outbound_encoding(gateway);
    let concat = outbound_concat(gateway);
    let concat_ref = match reference {
        Some(sixteen) if concat == ConcatMode::Udh16 => ConcatRef::Sixteen(sixteen),
        Some(eight) => ConcatRef::Eight(u8::try_from(eight).unwrap_or(u8::MAX)),
        None => ConcatRef::Eight(0_u8),
    };
    let max_segments = usize::try_from(config.limits.max_segments).unwrap_or(usize::MAX);
    plan_segments(text, encoding, concat, concat_ref, max_segments)
}

/// The number of `submit_sm` transmissions of one outbound message (todo
/// 29).
///
/// 1 in [`ConcatMode::Payload`] (one `submit_sm` carries the WHOLE text in
/// the `message_payload` TLV), otherwise the number of planned segments.
///
/// # Errors
///
/// The [`SegmentError`] of [`plan_outbound`].
pub(crate) fn transmission_count(config: &ValidConfig, text: &str) -> Result<u32, SegmentError> {
    let segments = plan_outbound(config, text, None)?;
    if outbound_concat(&config.gateway) == ConcatMode::Payload {
        return Ok(1_u32);
    }
    Ok(u32::try_from(segments.len()).unwrap_or(u32::MAX))
}

/// Builds the [`LineId`] of the test line (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::absolute_paths,
    reason = "test helpers keep fully-qualified paths for readability"
)]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_line_id() -> crate::config::LineId {
    "personal"
        .parse::<crate::config::LineId>()
        .unwrap_or_else(|_err| unreachable!())
}

/// Builds the [`Line`] of the test line (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::absolute_paths,
    reason = "test helpers keep fully-qualified paths for readability"
)]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_line(prefix: &str) -> Line {
    Line {
        id: test_line_id(),
        port: "0"
            .parse::<crate::config::PortIndex>()
            .unwrap_or_else(|_err| unreachable!()),
        label: "Personal SIM".to_owned(),
        msisdn: None,
        routing_prefix: prefix
            .parse::<crate::config::DigitString>()
            .unwrap_or_else(|_err| unreachable!()),
        owner: "111111111"
            .parse::<crate::config::TgUserId>()
            .unwrap_or_else(|_err| unreachable!()),
        send_enabled: true,
        daily_send_cap: 200_u32,
        national_prefix_8_to_plus7: false,
    }
}

/// Builds the [`GatewayConfig`] of the test gateway (todo 29 tests).
#[cfg(test)]
#[must_use]
#[inline]
#[expect(
    clippy::absolute_paths,
    reason = "test helpers keep fully-qualified paths for readability"
)]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
fn test_gateway() -> GatewayConfig {
    GatewayConfig {
        transport: crate::config::GatewayTransport::Smpp,
        host: "192.0.2.10".to_owned(),
        port: 2775_u16,
        system_id: "dsgw".to_owned(),
        password_file: std::path::PathBuf::new(),
        system_type: String::new(),
        interface_version: crate::config::InterfaceVersion::Auto,
        bind: crate::config::BindMode::Transceiver,
        window: 1_u32,
        bind_timeout: "15s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        response_timeout: "60s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        enquire_link_interval: "30s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        reconnect_min: "2s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        reconnect_max: "120s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        throttle_pause: "10s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        shutdown_grace: "10s"
            .parse::<crate::config::DurationStr>()
            .unwrap_or_else(|_err| unreachable!()),
        max_pdu_len: 66_560_u32,
        dest_ton: 0_u8,
        dest_npi: 1_u8,
        dest_plus: false,
        source_addr: String::new(),
        source_ton: 0_u8,
        source_npi: 0_u8,
        dc0_alphabet: Dc0Alphabet::Gsm7Unpacked,
        outbound_gsm7: false,
        long_message: LongMessageMode::Udh8,
        registered_delivery: true,
        inbound_line_resolution: crate::config::InboundLineResolution::OnlyLine,
        inbound_line_tlv: None,
        tls: None,
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
mod tests {
    use dsgw_sms::{ConcatMode, Encoding};

    use super::{
        destination_address, outbound_concat, outbound_data_coding, outbound_encoding,
        test_gateway, test_line,
    };
    use crate::{
        config::{Dc0Alphabet, LongMessageMode},
        model::MsisdnE164,
    };

    /// `destination_address` builds the plus and prefix forms (§R4.9).
    #[test]
    fn destination_address_covers_plus_and_prefix() {
        let msisdn = MsisdnE164::parse("+79991234567").unwrap_or_else(|_err| unreachable!());

        // `dest_plus = false`: the routing prefix is prepended.
        let mut gateway = test_gateway();
        gateway.dest_plus = false;
        let line = test_line("91");
        let (ton, npi, value) = destination_address(&gateway, &line, &msisdn);
        assert_eq!(ton, 0_u8, "dest_ton mismatch");
        assert_eq!(npi, 1_u8, "dest_npi mismatch");
        assert_eq!(value, "9179991234567", "value mismatch");

        // `dest_plus = true`: the leading `+` is kept, the prefix is not.
        gateway.dest_plus = true;
        let (plus_ton, plus_npi, plus_value) = destination_address(&gateway, &line, &msisdn);
        assert_eq!(plus_ton, 0_u8, "dest_ton mismatch");
        assert_eq!(plus_npi, 1_u8, "dest_npi mismatch");
        assert_eq!(plus_value, "+79991234567", "value mismatch");
    }

    /// `outbound_encoding` maps the DC0 alphabet (§R5.4).
    #[test]
    fn outbound_encoding_maps_alphabets() {
        let mut gateway = test_gateway();
        gateway.outbound_gsm7 = false;
        assert_eq!(outbound_encoding(&gateway), Encoding::Ucs2, "ucs2 mismatch");

        gateway.outbound_gsm7 = true;
        gateway.dc0_alphabet = Dc0Alphabet::Gsm7Unpacked;
        assert_eq!(
            outbound_encoding(&gateway),
            Encoding::Gsm7Unpacked,
            "gsm7 unpacked mismatch"
        );

        gateway.dc0_alphabet = Dc0Alphabet::Gsm7Packed;
        assert_eq!(
            outbound_encoding(&gateway),
            Encoding::Gsm7Packed,
            "gsm7 packed mismatch"
        );
    }

    /// `outbound_concat` maps the long-message mode (§R5.4).
    #[test]
    fn outbound_concat_maps_modes() {
        let mut gateway = test_gateway();
        gateway.long_message = LongMessageMode::Udh8;
        assert_eq!(outbound_concat(&gateway), ConcatMode::Udh8, "udh8 mismatch");
        gateway.long_message = LongMessageMode::Udh16;
        assert_eq!(
            outbound_concat(&gateway),
            ConcatMode::Udh16,
            "udh16 mismatch"
        );
        gateway.long_message = LongMessageMode::Sar;
        assert_eq!(outbound_concat(&gateway), ConcatMode::Sar, "sar mismatch");
        gateway.long_message = LongMessageMode::Payload;
        assert_eq!(
            outbound_concat(&gateway),
            ConcatMode::Payload,
            "payload mismatch"
        );
    }

    /// `outbound_data_coding` maps the encoding (§R5.4).
    #[test]
    fn outbound_data_coding_maps_encodings() {
        assert_eq!(
            outbound_data_coding(Encoding::Ucs2),
            0x08_u8,
            "ucs2 mismatch"
        );
        assert_eq!(
            outbound_data_coding(Encoding::Gsm7Unpacked),
            0x00_u8,
            "gsm7 unpacked mismatch"
        );
        assert_eq!(
            outbound_data_coding(Encoding::Gsm7Packed),
            0x00_u8,
            "gsm7 packed mismatch"
        );
    }
}
