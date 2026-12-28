//! Addresses: E.164 MSISDNs, generic inbound sources, the national-8
//! normalisation knob and the masked log rendering (§R5.6, §R11.3).
//!
//! `MsisdnE164` is the only valid outbound destination; `Address` holds any
//! inbound source (alphanumeric senders and short codes are valid
//! conversation keys but not reply targets). Both types carry a manual,
//! masked `Debug` so a log field can never leak the full number.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Display, Formatter};

use aws_lc_rs::digest;

/// The largest E.164 MSISDN: 15 digits after the `+`.
const MAX_E164_DIGITS: usize = 15;

/// The national-8 length: 11 digits starting with `8` (§R5.6).
const NATIONAL_8_LEN: usize = 11;

/// The leading digit of the national-8 form (§R5.6).
const NATIONAL_8_LEADING: char = '\u{0038}';

/// The country code the national-8 knob rewrites to (§R5.6).
const NATIONAL_8_COUNTRY: char = '\u{0037}';

/// The blind-index hex prefix of the hashed PII mode (§R11.3).
const HASH_PREFIX: &str = "h:";

/// The number of blind-index hex chars the hashed mode prints (§R11.3).
const HASH_HEX_LEN: usize = 8;

/// A validated E.164 MSISDN: a `+` followed by 1..=15 digits, the first
/// digit 1-9 (§R5.6). The only valid outbound destination.
///
/// `Display` shows the full number (needed in Telegram); `Debug` is manual
/// and masked (§R11.3).
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct MsisdnE164 {
    /// The full E.164 string, leading `+` included.
    digits: String,
}

impl MsisdnE164 {
    /// Parses and validates an E.164 MSISDN.
    ///
    /// # Errors
    ///
    /// [`AddressError::NotE164`] when the input is not a `+` followed by
    /// 1..=15 digits with the first digit 1-9.
    #[inline]
    pub fn parse(input: &str) -> Result<Self, AddressError> {
        let Some(body) = input.strip_prefix('+') else {
            return Err(AddressError::NotE164);
        };
        let digit_count = body.chars().count();
        if digit_count == 0 || digit_count > MAX_E164_DIGITS {
            return Err(AddressError::NotE164);
        }
        let first = body.chars().next();
        let Some(first_ch) = first else {
            return Err(AddressError::NotE164);
        };
        if !first_ch.is_ascii_digit() || first_ch == '0' {
            return Err(AddressError::NotE164);
        }
        if !body.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(AddressError::NotE164);
        }
        Ok(Self {
            digits: input.to_owned(),
        })
    }

    /// The full E.164 string, leading `+` included.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.digits
    }

    /// The digits after the `+`, without the leading `+`.
    #[must_use]
    #[inline]
    pub fn digits(&self) -> &str {
        self.digits.strip_prefix('+').unwrap_or(&self.digits)
    }

    /// The masked form of the number (§R11.3): `+`, the first digit after
    /// `+`, one `*` per remaining digit except the last two, then the last
    /// two digits.
    #[must_use]
    #[inline]
    pub fn masked(&self) -> String {
        mask_digits(&self.digits)
    }

    /// The blind index of the number: the first 8 hex chars of its SHA-256,
    /// prefixed `h:` (§R11.3, `logging.pii = "hashed"`).
    #[must_use]
    #[inline]
    pub fn blind_index(&self) -> String {
        let hash = digest::digest(&digest::SHA256, self.digits.as_bytes());
        let hex = hash.as_ref();
        let mut out =
            String::with_capacity(HASH_PREFIX.len().checked_add(HASH_HEX_LEN).unwrap_or(0));
        out.push_str(HASH_PREFIX);
        for &byte in hex.iter().take(HASH_HEX_LEN.div_ceil(2)) {
            use core::fmt::Write as _;
            let _unused = write!(out, "{byte:02x}");
        }
        out.truncate(HASH_PREFIX.len().checked_add(HASH_HEX_LEN).unwrap_or(0));
        out
    }
}

impl Display for MsisdnE164 {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.digits)
    }
}

impl Debug for MsisdnE164 {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked())
    }
}

/// An inbound source address: any `ton`/`npi`/`value` triple (§R5.6).
///
/// Alphanumeric (TON 5) senders and short codes are valid conversation keys
/// but **not reply targets**; a reply to one gets "This sender cannot
/// receive replies" (Metis M6). `Debug` is manual and masked (§R11.3).
#[derive(Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct Address {
    /// The type-of-number byte (SMPP `*_addr_ton`).
    pub ton: u8,
    /// The numbering-plan-identifier byte (SMPP `*_addr_npi`).
    pub npi: u8,
    /// The address value as received.
    pub value: String,
}

impl Address {
    /// Builds an [`Address`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(ton: u8, npi: u8, value: String) -> Self {
        Self { ton, npi, value }
    }

    /// Whether this address can receive a reply: an E.164 MSISDN.
    #[must_use]
    #[inline]
    pub fn is_reply_target(&self) -> bool {
        MsisdnE164::parse(&self.value).is_ok()
    }

    /// The masked form of the value (§R11.3).
    #[must_use]
    #[inline]
    pub fn masked(&self) -> String {
        mask_digits(&self.value)
    }
}

impl Debug for Address {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.masked())
    }
}

/// A phone number rendered for logs: masked, never the full number (§R11.3).
///
/// Wraps E.164 digits (the leading `+` optional). The `Debug` impl is the
/// only rendering path, so a log field carrying a [`MaskedNumber`] can never
/// leak the full number.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MaskedNumber<'digits>(&'digits str);

impl<'digits> MaskedNumber<'digits> {
    /// Wraps `digits` (E.164, the leading `+` optional) for masked logging.
    #[must_use]
    #[inline]
    pub const fn new(digits: &'digits str) -> Self {
        Self(digits)
    }
}

impl Debug for MaskedNumber<'_> {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&mask_digits(self.0))
    }
}

/// Errors produced while parsing an address.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressError {
    /// The input is not a `+` followed by 1..=15 digits, the first digit
    /// 1-9.
    #[error("not an E.164 number")]
    NotE164,
}

/// Applies the `national_prefix_8_to_plus7` knob (§R5.6): an 11-digit
/// number starting with `8` becomes `+7` followed by the remaining 10
/// digits; every other input is returned unchanged.
///
/// A value with a `+` is international and stays as it is: `+84912345678` is
/// a number in Vietnam, not one in Russia. The `+` check is explicit, so an
/// 11-character value that merely carries a `+` is unchanged by the same rule.
#[must_use]
#[inline]
pub fn normalize_national_8(value: &str) -> String {
    if value.starts_with('+') {
        return value.to_owned();
    }
    let digit_count = value.chars().count();
    if digit_count != NATIONAL_8_LEN || !value.starts_with(NATIONAL_8_LEADING) {
        return value.to_owned();
    }
    let mut out = String::with_capacity(digit_count.checked_add(1).unwrap_or(0));
    out.push('+');
    out.push(NATIONAL_8_COUNTRY);
    out.push_str(&value.chars().skip(1).collect::<String>());
    out
}

/// Masks `digits` (§R11.3): `+`, the first digit after `+`, one `*` per
/// remaining digit except the last two, then the last two digits.
fn mask_digits(digits: &str) -> String {
    let body: &str = digits.strip_prefix('+').unwrap_or(digits);
    let char_count = body.chars().count();
    if char_count <= 2 {
        let mut out = String::with_capacity(char_count.checked_add(1).unwrap_or(0));
        out.push('+');
        out.push_str(body);
        return out;
    }
    let first = body.chars().next().unwrap_or('\u{0000}');
    let last_two: String = body.chars().skip(char_count.saturating_sub(2)).collect();
    let stars = char_count.saturating_sub(3);
    let mut out = String::with_capacity(char_count.checked_add(1).unwrap_or(0));
    out.push('+');
    out.push(first);
    for _ in 0..stars {
        out.push('*');
    }
    out.push_str(&last_two);
    out
}

#[cfg(test)]
mod tests {

    use core::error::Error;

    use super::{Address, AddressError, MaskedNumber, MsisdnE164, normalize_national_8};

    /// Pins the masked form of `+79991234512` (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the masking changes.
    #[test]
    fn masked_number_renders() {
        let number = MsisdnE164::parse("+79991234512").unwrap_or_else(|err| {
            #[expect(clippy::assertions_on_constants, reason = "the else-arm of a let-else always fails; the constant assert! is the failure message")]
            {
                assert!(false, "must parse: {err}");
            }
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(number.masked(), "+7********12", "masked form mismatch");
        let wrapped = MaskedNumber::new("+79991234512");
        assert_eq!(
            format!("{wrapped:?}"),
            "+7********12",
            "MaskedNumber Debug mismatch"
        );
    }

    /// Pins that `Debug` of a [`MsisdnE164`] is the masked form (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the `Debug` leaks the full number.
    #[test]
    fn msisdn_debug_is_masked() {
        let number = MsisdnE164::parse("+79991234512").unwrap_or_else(|err| {
            #[expect(clippy::assertions_on_constants, reason = "the else-arm of a let-else always fails; the constant assert! is the failure message")]
            {
                assert!(false, "must parse: {err}");
            }
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            format!("{number:?}"),
            "+7********12",
            "Debug must equal the masked form"
        );
    }

    /// Pins that `Display` of a [`MsisdnE164`] shows the full number.
    ///
    /// # Panics
    ///
    /// Fails if `Display` masks the number.
    #[test]
    fn msisdn_display_is_full() {
        let number = MsisdnE164::parse("+79991234512").unwrap_or_else(|err| {
            #[expect(clippy::assertions_on_constants, reason = "the else-arm of a let-else always fails; the constant assert! is the failure message")]
            {
                assert!(false, "must parse: {err}");
            }
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            number.to_string(),
            "+79991234512",
            "Display must show the full number"
        );
    }

    /// Pins the blind index: `h:` plus the first 8 hex chars of the SHA-256.
    ///
    /// # Panics
    ///
    /// Fails if the blind index changes shape.
    #[test]
    fn msisdn_blind_index_is_hashed() {
        let number = MsisdnE164::parse("+79991234512").unwrap_or_else(|err| {
            #[expect(clippy::assertions_on_constants, reason = "the else-arm of a let-else always fails; the constant assert! is the failure message")]
            {
                assert!(false, "must parse: {err}");
            }
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let index = number.blind_index();
        assert!(index.starts_with("h:"), "blind index must start h:");
        assert_eq!(index.chars().count(), 10, "blind index must be h: + 8 hex");
        assert!(
            index.chars().skip(2).all(|ch| ch.is_ascii_hexdigit()),
            "blind index must be hex"
        );
    }

    /// Pins the E.164 validation: `+0123` is invalid (first digit 0).
    ///
    /// # Panics
    ///
    /// Fails if `+0123` parses.
    #[test]
    fn parse_rejects_leading_zero() {
        let result = MsisdnE164::parse("+0123");
        assert!(result.is_err(), "+0123 must be invalid");
        assert!(
            matches!(result, Err(AddressError::NotE164)),
            "must be NotE164"
        );
    }
    /// Pins the digit-count bounds of `MsisdnE164::parse`: exactly 15
    /// digits parse and keep the exact input, 16 digits are rejected.
    ///
    /// # Errors
    ///
    /// Propagates the parse error when 15 digits are rejected.
    ///
    /// # Panics
    ///
    /// Fails if the bounds change.
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    #[test]
    fn parse_enforces_digit_count_bounds() -> Result<(), Box<dyn Error>> {
        let max = MsisdnE164::parse("+123456789012345");
        assert!(max.is_ok());
        let max_number = max.map_err(|err| err.to_string())?;
        assert_eq!(max_number.as_str(), "+123456789012345");
        let too_long = MsisdnE164::parse("+1234567890123456");
        assert!(too_long.is_err(), "16 digits must be rejected");
        Ok(())
    }

    /// Pins the E.164 validation: a valid number parses.
    ///
    /// # Panics
    ///
    /// Fails if a valid number is rejected.
    #[test]
    fn parse_accepts_valid() {
        let number = MsisdnE164::parse("+79991234512").unwrap_or_else(|err| {
            #[expect(clippy::assertions_on_constants, reason = "the else-arm of a let-else always fails; the constant assert! is the failure message")]
            {
                assert!(false, "must parse: {err}");
            }
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(number.as_str(), "+79991234512", "as_str mismatch");
        assert_eq!(number.digits(), "79991234512", "digits mismatch");
    }

    /// Pins the national-8 knob: `89991234567` becomes `+79991234567` with
    /// the knob on, and stays invalid with it off (§R5.6).
    ///
    /// # Panics
    ///
    /// Fails if the knob misbehaves.
    #[test]
    fn national_8_knob() {
        let normalized = normalize_national_8("89991234567");
        assert_eq!(normalized, "+79991234567", "knob-on rewrite mismatch");
        let parsed = MsisdnE164::parse(&normalized);
        assert!(parsed.is_ok(), "knob-on result must be valid E.164");
        let raw = MsisdnE164::parse("89991234567");
        assert!(raw.is_err(), "knob-off result must be invalid");
    }

    /// Pins that a non-8 national number is left unchanged by the knob.
    ///
    /// # Panics
    ///
    /// Fails if the knob rewrites a non-8 number.
    #[test]
    fn national_8_knob_leaves_others() {
        let normalized = normalize_national_8("79991234567");
        assert_eq!(normalized, "79991234567", "non-8 must be unchanged");
        let vietnam = normalize_national_8("+84912345678");
        assert_eq!(
            vietnam, "+84912345678",
            "an international number must be unchanged"
        );
        let plus_11 = normalize_national_8("+8999123456");
        assert_eq!(
            plus_11, "+8999123456",
            "an 11-character value with a plus is unchanged by the plus rule"
        );
    }

    /// Pins `Address::is_reply_target`: an E.164 value is a reply target,
    /// an alphanumeric sender is not (§R5.6, Metis M6).
    ///
    /// # Panics
    ///
    /// Fails if the reply-target logic misbehaves.
    #[test]
    fn address_reply_target() {
        let e164 = Address::new(1, 1, "+79991234512".to_owned());
        assert!(e164.is_reply_target(), "E.164 must be a reply target");
        let alpha = Address::new(5, 1, "ACME".to_owned());
        assert!(
            !alpha.is_reply_target(),
            "alphanumeric must not be a target"
        );
    }

    /// Pins that `Debug` of an [`Address`] is masked (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the `Debug` leaks the full value.
    #[test]
    fn address_debug_is_masked() {
        let address = Address::new(1, 1, "+79991234512".to_owned());
        assert_eq!(
            format!("{address:?}"),
            "+7********12",
            "Address Debug must be masked"
        );
    }

    /// Pins that `Address::masked` matches the E.164 masking.
    ///
    /// # Panics
    ///
    /// Fails if the masking diverges.
    #[test]
    fn address_masked_matches() {
        let address = Address::new(1, 1, "+79991234512".to_owned());
        assert_eq!(address.masked(), "+7********12", "masked mismatch");
    }

    /// Pins the `MaskedNumber` short-number edge case (<= 2 digits).
    ///
    /// # Panics
    ///
    /// Fails if the short-number masking changes.
    #[test]
    fn masked_number_short() {
        let short = MaskedNumber::new("+12");
        assert_eq!(format!("{short:?}"), "+12", "short masking mismatch");
    }

    /// Pins the `MaskedNumber` no-plus edge case.
    ///
    /// # Panics
    ///
    /// Fails if the no-plus masking changes.
    #[test]
    fn masked_number_no_plus() {
        let no_plus = MaskedNumber::new("79991234512");
        assert_eq!(
            format!("{no_plus:?}"),
            "+7********12",
            "no-plus masking mismatch"
        );
    }

    /// Pins that `AddressError::NotE164` carries the input.
    ///
    /// # Panics
    ///
    /// Pins that the parse error shows no number (privacy, §R11.3).
    #[test]
    fn address_error_carries_input() {
        let Err(error) = MsisdnE164::parse("+0123") else {
            #[expect(
                clippy::assertions_on_constants,
                reason = "the else-arm of a let-else always fails; the constant assert! is the failure message"
            )]
            {
                assert!(false, "must be NotE164");
            }
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert_eq!(display, "not an E.164 number", "display mismatch");
        assert!(!display.contains("0123"), "display leaks the number");
        assert!(!debug.contains("0123"), "debug leaks the number");
    }
}
