//! UCS-2 (UTF-16 big-endian) codec for SMS user data, plus the Latin-1 and
//! IA5 decoders for `data_coding` 0x03 and 0x01.

/// Errors produced while decoding UCS-2 user data.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Ucs2Error {
    /// The buffer has an odd length: a UTF-16 code unit is two octets.
    #[error("odd length: {0} octets cannot form whole UTF-16 code units")]
    OddLength(usize),
    /// A high surrogate is not followed by a low surrogate (or vice versa).
    #[error("unpaired surrogate at code unit index {0}")]
    UnpairedSurrogate(usize),
}

/// Encodes `text` as UTF-16 big-endian octets (UCS-2 in SMS terms).
#[must_use]
#[inline]
pub fn encode_utf16be(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Decodes UTF-16 big-endian octets via `String::from_utf16be`.
///
/// # Errors
///
/// - [`Ucs2Error::OddLength`] when `bytes.len()` is odd;
/// - [`Ucs2Error::UnpairedSurrogate`] when a surrogate pair is unpaired.
#[inline]
pub fn decode_utf16be(bytes: &[u8]) -> Result<String, Ucs2Error> {
    if bytes.len().checked_rem(2) == Some(1_usize) {
        return Err(Ucs2Error::OddLength(bytes.len()));
    }
    String::from_utf16be(bytes).map_err(|_err| {
        // Odd length was rejected above, so every remaining failure of
        // `String::from_utf16be` is a lone surrogate. `FromUtf16Error`
        // carries no index, so the variant reports the code-unit count.
        let units: usize = bytes.len() >> 1;
        Ucs2Error::UnpairedSurrogate(units)
    })
}

/// Decodes UTF-16 big-endian octets lossily for display, keeping the
/// "this input was malformed" signal (core section 10).
///
/// Returns the display text and whether the input was malformed.
#[must_use]
#[inline]
pub fn decode_lossy_for_display(bytes: &[u8]) -> (String, bool) {
    String::from_utf16be(bytes).map_or_else(
        |_| (String::from_utf16be_lossy(bytes), true),
        |text| (text, false),
    )
}

/// Decodes Latin-1 (ISO 8859-1) octets for `data_coding` 0x03: every octet
/// maps to the code point of the same value.
#[must_use]
#[inline]
pub fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&octet| char::from(octet)).collect()
}

/// Decodes IA5 (ASCII) octets for `data_coding` 0x01; octets >= 0x80 become
/// U+FFFD.
#[must_use]
#[inline]
pub fn decode_ia5(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&octet| {
            if octet < 0x80 {
                char::from(octet)
            } else {
                '\u{FFFD}'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {

    use proptest::prelude::*;

    use super::{
        Ucs2Error, decode_ia5, decode_latin1, decode_lossy_for_display, decode_utf16be,
        encode_utf16be,
    };

    /// Pins the U+1F600 surrogate pair decoding.
    ///
    /// # Panics
    ///
    /// Fails if the surrogate pair stops decoding.
    #[test]
    fn decode_surrogate_pair() {
        let decoded = decode_utf16be(&[0xD8, 0x3D, 0xDE, 0x00]);
        assert_eq!(
            decoded,
            Ok(String::from("\u{1F600}")),
            "U+1F600 must decode"
        );
    }

    /// Pins that an odd length is an error.
    ///
    /// # Panics
    ///
    /// Fails if odd lengths are accepted.
    #[test]
    fn decode_odd_length_errors() {
        let decoded = decode_utf16be(&[0x00, 0x41, 0x00]);
        assert_eq!(
            decoded,
            Err(Ucs2Error::OddLength(3)),
            "odd length must error"
        );
    }

    /// Pins the QA scenario: unpaired high surrogate `[0xD8, 0x00]` ->
    /// `Ucs2Error::UnpairedSurrogate`.
    ///
    /// # Panics
    ///
    /// Fails if the unpaired surrogate is not rejected.
    #[test]
    fn decode_unpaired_high_surrogate() {
        let decoded = decode_utf16be(&[0xD8, 0x00]);
        assert_eq!(
            decoded,
            Err(Ucs2Error::UnpairedSurrogate(1)),
            "unpaired high surrogate must report the code-unit count, got {decoded:?}"
        );
    }

    /// Pins the encode/decode round-trip including emoji.
    ///
    /// # Panics
    ///
    /// Fails if the round-trip breaks.
    #[test]
    fn encode_decode_round_trip() {
        let text = "hello \u{41F}\u{440}\u{438}\u{432}\u{435}\u{442} \u{1F600}";
        let encoded = encode_utf16be(text);
        let decoded = decode_utf16be(&encoded);
        assert_eq!(decoded, Ok(String::from(text)), "round-trip must hold");
    }

    /// Pins the lossy display decode keeping the malformed signal.
    ///
    /// # Panics
    ///
    /// Fails if the malformed signal is lost.
    #[test]
    fn lossy_display_decode() {
        let (malformed_text, malformed) = decode_lossy_for_display(&[0xD8, 0x00]);
        assert!(malformed, "unpaired surrogate must be flagged malformed");
        assert_eq!(
            malformed_text, "\u{FFFD}",
            "unpaired surrogate must become U+FFFD"
        );
        let (valid_text, valid_malformed) = decode_lossy_for_display(&[0x00, 0x41]);
        assert!(!valid_malformed, "valid input must not be flagged");
        assert_eq!(valid_text, "A");
    }

    /// Pins the Latin-1 decoder for `data_coding` 0x03.
    ///
    /// # Panics
    ///
    /// Fails if Latin-1 decoding breaks.
    #[test]
    fn latin1_decode() {
        assert_eq!(decode_latin1(&[0x41, 0xE9, 0xDF]), "A\u{00E9}\u{00DF}");
    }

    /// Pins the IA5 decoder for `data_coding` 0x01.
    ///
    /// # Panics
    ///
    /// Fails if IA5 decoding breaks.
    #[test]
    fn ia5_decode() {
        assert_eq!(decode_ia5(&[0x41, 0x80, 0x42]), "A\u{FFFD}B");
    }

    proptest! {
        /// Pins the UCS-2 round-trip over arbitrary Unicode text.
        #[test]
        fn ucs2_round_trip(text in "\\PC*") {
            let encoded = encode_utf16be(&text);
            let decoded = decode_utf16be(&encoded);
            prop_assert_eq!(decoded, Ok(text), "UCS-2 round-trip must hold");
        }
    }
}
