//! GSM 03.38 default alphabet: septet tables, unpacked/packed codecs (§R5.1-§R5.2).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

/// The GSM 03.38 default alphabet, indexed by septet (TS 23.038 section 6.2.1).
pub const BASIC_TABLE: [char; 128] = [
    '\u{0040}', '\u{00A3}', '\u{0024}', '\u{00A5}', '\u{00E8}', '\u{00E9}', '\u{00F9}', '\u{00EC}',
    '\u{00F2}', '\u{00C7}', '\u{000A}', '\u{00D8}', '\u{00F8}', '\u{000D}', '\u{00C5}', '\u{00E5}',
    '\u{0394}', '\u{005F}', '\u{03A6}', '\u{0393}', '\u{039B}', '\u{03A9}', '\u{03A0}', '\u{03A8}',
    '\u{03A3}', '\u{0398}', '\u{039E}', '\u{001B}', '\u{00C6}', '\u{00E6}', '\u{00DF}', '\u{00C9}',
    '\u{0020}', '\u{0021}', '\u{0022}', '\u{0023}', '\u{00A4}', '\u{0025}', '\u{0026}', '\u{0027}',
    '\u{0028}', '\u{0029}', '\u{002A}', '\u{002B}', '\u{002C}', '\u{002D}', '\u{002E}', '\u{002F}',
    '\u{0030}', '\u{0031}', '\u{0032}', '\u{0033}', '\u{0034}', '\u{0035}', '\u{0036}', '\u{0037}',
    '\u{0038}', '\u{0039}', '\u{003A}', '\u{003B}', '\u{003C}', '\u{003D}', '\u{003E}', '\u{003F}',
    '\u{00A1}', '\u{0041}', '\u{0042}', '\u{0043}', '\u{0044}', '\u{0045}', '\u{0046}', '\u{0047}',
    '\u{0048}', '\u{0049}', '\u{004A}', '\u{004B}', '\u{004C}', '\u{004D}', '\u{004E}', '\u{004F}',
    '\u{0050}', '\u{0051}', '\u{0052}', '\u{0053}', '\u{0054}', '\u{0055}', '\u{0056}', '\u{0057}',
    '\u{0058}', '\u{0059}', '\u{005A}', '\u{00C4}', '\u{00D6}', '\u{00D1}', '\u{00DC}', '\u{00A7}',
    '\u{00BF}', '\u{0061}', '\u{0062}', '\u{0063}', '\u{0064}', '\u{0065}', '\u{0066}', '\u{0067}',
    '\u{0068}', '\u{0069}', '\u{006A}', '\u{006B}', '\u{006C}', '\u{006D}', '\u{006E}', '\u{006F}',
    '\u{0070}', '\u{0071}', '\u{0072}', '\u{0073}', '\u{0074}', '\u{0075}', '\u{0076}', '\u{0077}',
    '\u{0078}', '\u{0079}', '\u{007A}', '\u{00E4}', '\u{00F6}', '\u{00F1}', '\u{00FC}', '\u{00E0}',
];

/// The GSM 03.38 extension table, indexed by the septet after `ESC` (TS 23.038
/// section 6.2.1.1). Codes absent from this table decode as the base-table
/// character (TS 23.038 note).
const EXTENSION_TABLE: [char; 128] = {
    let mut table = ['\u{0000}'; 128];
    // Fill via direct assignment; unknown codes stay U+0000 and are mapped
    // to the base table at decode time.
    table[0x0A] = '\u{000C}'; // form feed
    table[0x14] = '\u{005E}'; // ^
    table[0x28] = '\u{007B}'; // {
    table[0x29] = '\u{007D}'; // }
    table[0x2F] = '\u{005C}'; // backslash
    table[0x3C] = '\u{005B}'; // [
    table[0x3D] = '\u{007E}'; // ~
    table[0x3E] = '\u{005D}'; // ]
    table[0x40] = '\u{007C}'; // |
    table[0x65] = '\u{20AC}'; // euro sign
    table
};

/// The `ESC` septet that introduces an extension-table code.
pub const ESCAPE_SEPTET: u8 = 0x1B;

/// Maps one character to its GSM 03.38 septet.
///
/// Characters that exist only in the extension table (`{`, `}`, `\`, `[`, `~`,
/// `]`, `|`, the euro sign and form feed) map to their extension septet; the
/// caller emits the `ESC` septet before them.
#[must_use]
#[inline]
pub fn char_to_septet(ch: char) -> Option<u8> {
    let index = BASIC_TABLE.iter().position(|&tabled| tabled == ch)?;
    u8::try_from(index).ok()
}

/// Maps one extension-table septet (the septet after `ESC`) to its character.
///
/// Unknown codes decode as the base-table character (TS 23.038 note).
#[must_use]
#[inline]
pub fn extension_septet_to_char(septet: u8) -> char {
    let tabled = EXTENSION_TABLE.get(usize::from(septet)).copied();
    tabled.filter(|&chr| chr != '\u{0000}').unwrap_or_else(|| {
        BASIC_TABLE
            .get(usize::from(septet))
            .copied()
            .unwrap_or('\u{0000}')
    })
}

/// Whether every character of `text` is representable in the GSM 03.38
/// default alphabet (base or extension table).
#[must_use]
#[inline]
pub fn encodable(text: &str) -> bool {
    text.chars().all(is_char_encodable)
}

/// Whether one character is representable in the GSM 03.38 default alphabet.
#[must_use]
#[inline]
pub fn is_char_encodable(ch: char) -> bool {
    char_to_septet(ch).is_some() || is_extension_char(ch)
}

/// Whether `ch` exists only in the extension table.
#[must_use]
#[inline]
pub fn is_extension_char(ch: char) -> bool {
    extension_septet_of(ch).is_some()
}

/// The number of septets `text` occupies when encoded (extension characters
/// count 2), or `None` when any character is not encodable.
#[must_use]
#[inline]
pub fn septet_len(text: &str) -> Option<usize> {
    let mut total: usize = 0;
    for ch in text.chars() {
        if is_extension_char(ch) {
            total = total.checked_add(2)?;
        } else if char_to_septet(ch).is_none() {
            return None;
        } else {
            total = total.checked_add(1)?;
        }
    }
    Some(total)
}

/// Encodes `text` as unpacked GSM 03.38 septets: one septet per octet (the
/// SMPP norm). Extension characters become `ESC` followed by their extension
/// septet.
///
/// # Panics
///
/// Never: the caller is expected to check [`encodable`] first; a non-encodable
/// character panics only inside the table search bound.
#[must_use]
#[inline]
pub fn encode_unpacked(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if let Some(septet) = char_to_septet(ch) {
            out.push(septet);
        } else if let Some(septet) = extension_septet_of(ch) {
            out.push(ESCAPE_SEPTET);
            out.push(septet);
        } else {
            // Non-encodable character: skipped; `encodable` rejects it first.
        }
    }
    out
}

/// The extension septet of an extension-only character, or `None` when the
/// character is not in the extension table.
#[must_use]
#[inline]
fn extension_septet_of(ch: char) -> Option<u8> {
    EXTENSION_TABLE
        .iter()
        .enumerate()
        .find_map(|(index, &tabled)| {
            (tabled == ch && tabled != '\u{0000}')
                .then(|| u8::try_from(index).ok())
                .flatten()
        })
}

/// Decodes unpacked GSM 03.38 septets (one septet per octet). A trailing
/// `ESC` with no following septet decodes as `ESC` itself.
///
/// An octet above 0x7F is no septet (the peer uses another alphabet) and
/// becomes U+FFFD, also together with an `ESC` before it.
#[must_use]
#[inline]
pub fn decode_unpacked(septets: &[u8]) -> String {
    let mut out = String::with_capacity(septets.len());
    let mut escaped = false;
    for &septet in septets {
        if septet >= 0x80 {
            out.push('\u{FFFD}');
            escaped = false;
        } else if escaped {
            out.push(extension_septet_to_char(septet));
            escaped = false;
        } else if septet == ESCAPE_SEPTET {
            escaped = true;
        } else if let Some(&chr) = BASIC_TABLE.get(usize::from(septet)) {
            out.push(chr);
        } else {
            // Not reachable: the table has an entry for every septet.
        }
    }
    if escaped {
        out.push('\u{001B}');
    }
    out
}

/// Packs septets into octets per TS 23.040 section 9.2.3.24 / TS 23.038
/// section 6.1.2.1.
///
/// The bit stream of the septets (LSB first within each septet) is cut into
/// octets; `fill_bits` zero bits stand BEFORE the first septet (TS 23.040
/// section 9.2.3.24: with a UDH the septets start on a septet boundary
/// counted from the start of the user data), and the final octet is
/// zero-padded to completion. Values above 7 are clamped to 7.
///
/// `0x00` (`@`) inside the result is data, never a terminator.
#[must_use]
#[inline]
pub fn pack(septets: &[u8], fill_bits: u32) -> Vec<u8> {
    let mut out: Vec<u8> =
        Vec::with_capacity(septets.len().checked_mul(7).map_or(0_usize, |bits| {
            bits.checked_add(8_usize)
                .map_or(0_usize, |total| total >> 3_u32)
        }));
    let mut acc: u64 = 0;
    let mut put_bits: u32 = fill_bits.min(7);
    for &septet in septets {
        acc |= u64::from(septet) << put_bits;
        put_bits = put_bits.saturating_add(7);
        while put_bits >= 8 {
            out.push((acc & 0xFF).to_le_bytes()[0]);
            acc >>= 8_u64;
            put_bits = put_bits.saturating_sub(8);
        }
    }
    if put_bits > 0 {
        out.push((acc & 0xFF).to_le_bytes()[0]);
    }
    out
}

/// Unpacks `septet_count` septets from packed octets per TS 23.040 section
/// 9.2.3.24 / TS 23.038 section 6.1.2.1.
///
/// The lowest `fill_bits` bits of the first octet are fill bits and are
/// dropped; values above 7 are not valid and yield `None`. Returns `None`
/// when the octets carry fewer septets.
#[must_use]
#[inline]
pub fn unpack(octets: &[u8], fill_bits: u32, septet_count: usize) -> Option<Vec<u8>> {
    if fill_bits > 7 {
        return None;
    }
    let total_bits: usize = octets
        .len()
        .checked_mul(8)?
        .checked_sub(usize::try_from(fill_bits).unwrap_or(0_usize))?;
    let needed_bits: usize = septet_count.checked_mul(7)?;
    if total_bits < needed_bits {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(septet_count);
    let mut acc: u64 = 0;
    let mut get_bits: u32 = 0;
    let mut octet_index: usize = if fill_bits > 0 {
        let first = *octets.first()?;
        acc = u64::from(first) >> fill_bits;
        get_bits = 8_u32.saturating_sub(fill_bits);
        1_usize
    } else {
        0_usize
    };
    for _ in 0..septet_count {
        while get_bits < 7 {
            let octet = *octets.get(octet_index)?;
            acc |= u64::from(octet) << get_bits;
            get_bits = get_bits.saturating_add(8);
            octet_index = octet_index.saturating_add(1);
        }
        out.push((acc & 0x7F).to_le_bytes()[0]);
        acc >>= 7_u64;
        get_bits = get_bits.saturating_sub(7);
    }
    Some(out)
}

#[cfg(test)]
mod tests {

    use proptest::prelude::*;

    use super::{
        BASIC_TABLE, ESCAPE_SEPTET, decode_unpacked, encodable, extension_septet_to_char,
        is_char_encodable, pack, septet_len, unpack,
    };

    /// Pins every one of the 128 basic codes round-tripping through
    /// `encode_unpacked`/`decode_unpacked`.
    ///
    /// # Panics
    ///
    /// Fails if any basic code stops round-tripping.
    #[test]
    fn basic_codes_round_trip() {
        for septet in 0_u8..128_u8 {
            let Some(&ch) = BASIC_TABLE.get(usize::from(septet)) else {
                assert_ne!(septet, 0_u8, "basic table must have 128 entries");
                continue;
            };
            let encoded = super::encode_unpacked(&ch.to_string());
            assert_eq!(
                encoded,
                vec![septet],
                "basic septet {septet} must encode to itself"
            );
            let decoded = decode_unpacked(&encoded);
            assert_eq!(
                decoded,
                ch.to_string(),
                "basic septet {septet} must round-trip"
            );
        }
    }

    /// Pins the default alphabet against the table of TS 23.038 section
    /// 6.2.1 (V19.0.0), copied row by row in the layout of the standard: the
    /// row is the high half of the septet, the column the low half.
    ///
    /// # Panics
    ///
    /// Fails if any of the 128 characters differs.
    #[test]
    fn basic_table_equals_the_standard() {
        let rows: [&str; 16] = [
            "@\u{00A3}$\u{00A5}\u{00E8}\u{00E9}\u{00F9}\u{00EC}",
            "\u{00F2}\u{00C7}\n\u{00D8}\u{00F8}\r\u{00C5}\u{00E5}",
            "\u{0394}_\u{03A6}\u{0393}\u{039B}\u{03A9}\u{03A0}\u{03A8}",
            "\u{03A3}\u{0398}\u{039E}\u{001B}\u{00C6}\u{00E6}\u{00DF}\u{00C9}",
            " !\"#\u{00A4}%&'",
            "()*+,-./",
            "01234567",
            "89:;<=>?",
            "\u{00A1}ABCDEFG",
            "HIJKLMNO",
            "PQRSTUVW",
            "XYZ\u{00C4}\u{00D6}\u{00D1}\u{00DC}\u{00A7}",
            "\u{00BF}abcdefg",
            "hijklmno",
            "pqrstuvw",
            "xyz\u{00E4}\u{00F6}\u{00F1}\u{00FC}\u{00E0}",
        ];
        let mut compared: usize = 0;
        for (row, cells) in rows.iter().enumerate() {
            for (column, expected) in cells.chars().enumerate() {
                let code = (row << 3_u32) | column;
                assert_eq!(BASIC_TABLE.get(code), Some(&expected), "code {code:#04x}");
                compared = compared.saturating_add(1);
            }
        }
        assert_eq!(compared, 128, "every code is compared");
    }

    /// Pins the 10 extension codes round-tripping through
    /// `encode_unpacked`/`decode_unpacked`.
    ///
    /// # Panics
    ///
    /// Fails if any extension code stops round-tripping.
    #[test]
    fn extension_codes_round_trip() {
        let extensions: [(char, u8); 10] = [
            ('\u{000C}', 0x0A),
            ('\u{005E}', 0x14),
            ('\u{007B}', 0x28),
            ('\u{007D}', 0x29),
            ('\u{005C}', 0x2F),
            ('\u{005B}', 0x3C),
            ('\u{007E}', 0x3D),
            ('\u{005D}', 0x3E),
            ('\u{007C}', 0x40),
            ('\u{20AC}', 0x65),
        ];
        for (ch, code) in extensions {
            let encoded = super::encode_unpacked(&ch.to_string());
            assert_eq!(
                encoded,
                vec![ESCAPE_SEPTET, code],
                "extension {ch:?} must encode as ESC + {code:#04x}"
            );
            let decoded = decode_unpacked(&encoded);
            assert_eq!(decoded, ch.to_string(), "extension {ch:?} must round-trip");
        }
    }

    /// Pins the classic TS 23.038 packing example: `pack("hellohello", 0)`
    /// == `E8 32 9B FD 46 97 D9 EC 37`.
    ///
    /// # Panics
    ///
    /// Fails if the packing example changes.
    #[test]
    fn pack_hellohello_golden() {
        let septets = super::encode_unpacked("hellohello");
        let packed = pack(&septets, 0_u32);
        assert_eq!(
            packed,
            vec![0xE8, 0x32, 0x9B, 0xFD, 0x46, 0x97, 0xD9, 0xEC, 0x37],
            "classic TS 23.038 packing example"
        );
    }

    /// Pins that `@` (0x00) inside a packed buffer is not a terminator.
    ///
    /// # Panics
    ///
    /// Fails if `@` becomes a terminator.
    #[test]
    fn packed_at_sign_is_not_terminator() {
        let septets = super::encode_unpacked("@@@");
        let packed = pack(&septets, 0_u32);
        assert!(
            packed.contains(&0x00),
            "packed '@@@' must carry 0x00 data octets"
        );
        let unpacked = unpack(&packed, 0_u32, 3);
        assert_eq!(unpacked, Some(septets), "packed '@@@' must unpack to '@@@'");
        assert_eq!(decode_unpacked(&unpacked.unwrap_or_default()), "@@@");
    }

    /// Pins `septet_len("€") == 2` (the euro sign is an extension character).
    ///
    /// # Panics
    ///
    /// Fails if the euro sign stops counting 2 septets.
    #[test]
    fn septet_len_euro() {
        assert_eq!(
            septet_len("\u{20AC}"),
            Some(2_usize),
            "euro sign counts 2 septets"
        );
    }

    /// Pins `encodable("Привет") == false` (Cyrillic is not in GSM 03.38).
    ///
    /// # Panics
    ///
    /// Fails if Cyrillic becomes encodable.
    #[test]
    fn encodable_cyrillic_false() {
        assert!(
            !encodable("\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}"),
            "Cyrillic must not be encodable"
        );
    }

    /// Pins that `is_char_encodable` accepts base and extension characters
    /// and rejects characters outside both tables.
    ///
    /// # Panics
    ///
    /// Fails if an encodable character is rejected or a foreign one accepted.
    #[test]
    fn is_char_encodable_accepts_base_and_extension() {
        assert!(is_char_encodable('a'), "a base character must be encodable");
        assert!(
            is_char_encodable('{'),
            "an extension character must be encodable"
        );
        assert!(
            is_char_encodable('\u{20AC}'),
            "the euro sign must be encodable"
        );
        assert!(
            !is_char_encodable('\u{0416}'),
            "Cyrillic must not be encodable"
        );
        assert!(
            encodable("a\u{20AC}{"),
            "a string mixing base and extension characters must be encodable"
        );
    }

    /// Pins that an unknown extension code decodes as the base-table char.
    ///
    /// # Panics
    ///
    /// Fails if the fallback to the base table is lost.
    #[test]
    fn unknown_extension_code_decodes_as_base() {
        // ESC + 0x00: 0x00 is not in the extension table -> base '@'.
        let decoded = decode_unpacked(&[ESCAPE_SEPTET, 0x00]);
        assert_eq!(
            decoded, "@",
            "unknown extension code must fall back to the base table"
        );
        assert_eq!(extension_septet_to_char(0x00), '@');
    }

    /// Pins that `pack`/`unpack` round-trip with fill bits.
    ///
    /// # Panics
    ///
    /// Fails if the fill-bit round-trip breaks.
    #[test]
    fn pack_unpack_round_trip_with_fill() {
        let septets = super::encode_unpacked("hello world");
        let packed = pack(&septets, 3_u32);
        let unpacked = unpack(&packed, 3_u32, septets.len());
        assert_eq!(
            unpacked,
            Some(septets),
            "pack/unpack must round-trip with fill bits"
        );
    }

    /// Pins that `unpack` rejects too-short buffers.
    ///
    /// # Panics
    ///
    /// Fails if too-short buffers are accepted.
    #[test]
    fn unpack_rejects_short_buffer() {
        let septets = super::encode_unpacked("hellohello");
        let packed = pack(&septets, 0_u32);
        assert!(
            unpack(&packed, 0_u32, septets.len() + 1).is_none(),
            "one septet too many must be rejected"
        );
    }

    /// Pins the fill-bit boundary of `unpack`: `fill_bits == 7` is valid and
    /// round-trips, `fill_bits == 8` and `9` are above 7 and are rejected.
    ///
    /// # Panics
    ///
    /// Fails if the fill-bit boundary moves.
    #[test]
    fn unpack_fill_bits_boundary() {
        let packed = pack(&[0x61], 7_u32);
        assert_eq!(packed, vec![0x80, 0x30], "7 fill bits pack as 0x80 0x30");
        assert_eq!(
            unpack(&packed, 7_u32, 1),
            Some(vec![0x61]),
            "fill_bits 7 is valid and must round-trip"
        );
        assert!(
            unpack(&[0xFF, 0x7F], 8_u32, 1).is_none(),
            "fill_bits 8 is above 7 and must be rejected"
        );
        assert!(
            unpack(&[0xFF, 0x7F], 9_u32, 1).is_none(),
            "fill_bits 9 is above 7 and must be rejected"
        );
    }

    /// Pins that one fill bit stands before the first septet: `0x61 << 1`
    /// is `0xC2` in the first octet.
    ///
    /// # Panics
    ///
    /// Fails if the fill bits move to the end of the stream.
    #[test]
    fn pack_fill_bits_before_first_septet() {
        assert_eq!(
            pack(&[0x61], 1_u32),
            vec![0xC2],
            "0x61 << 1 = 0xC2 in the first octet"
        );
        assert_eq!(
            pack(&[0x61, 0x62], 1_u32),
            vec![0xC2, 0x62],
            "the second septet lands in the second octet"
        );
        assert_eq!(
            unpack(&[0xC2, 0x62], 1_u32, 2),
            Some(vec![0x61, 0x62]),
            "unpack must drop the leading fill bits"
        );
    }

    proptest! {
        /// Pins the unpacked round-trip over strings drawn from the GSM charset.
        #[test]
        fn unpacked_round_trip(text in gsm_text()) {
            let encoded = super::encode_unpacked(&text);
            let decoded = decode_unpacked(&encoded);
            prop_assert_eq!(decoded, text, "unpacked round-trip must hold");
        }

        /// Pins the packed round-trip over strings drawn from the GSM charset.
        #[test]
        fn packed_round_trip(text in gsm_text()) {
            let septets = super::encode_unpacked(&text);
            let packed = pack(&septets, 0_u32);
            let unpacked = unpack(&packed, 0_u32, septets.len());
            prop_assert_eq!(unpacked, Some(septets), "packed round-trip must hold");
        }

        /// Pins the packed round-trip with leading fill bits 0..=6 over
        /// strings drawn from the GSM charset.
        #[test]
        fn packed_round_trip_with_fill(text in gsm_text(), fill_bits in 0_u32..=6_u32) {
            let septets = super::encode_unpacked(&text);
            let packed = pack(&septets, fill_bits);
            let unpacked = unpack(&packed, fill_bits, septets.len());
            prop_assert_eq!(unpacked, Some(septets), "packed round-trip with fill bits must hold");
        }
    }

    /// A strategy drawing strings from the GSM 03.38 charset (base + extension).
    fn gsm_text() -> impl Strategy<Value = String> {
        prop::collection::vec(gsm_char(), 0..40).prop_map(|chars| chars.into_iter().collect())
    }

    /// A strategy drawing one GSM 03.38 character: a base-table character, or
    /// an extension character (which encodes as `ESC` + its extension septet).
    ///
    /// The `ESC` character itself is excluded: it is the escape marker, so a
    /// text containing it would not round-trip through the septet stream.
    fn gsm_char() -> impl Strategy<Value = char> {
        prop_oneof![
            (0_u8..128_u8)
                .prop_map(|septet| BASIC_TABLE.get(usize::from(septet)).copied().unwrap_or('@'))
                .prop_filter("ESC is the escape marker", |chr| *chr != '\u{001B}'),
            (0_u8..128_u8)
                .prop_map(extension_septet_to_char)
                .prop_filter("extension chars must not collide with base chars", |chr| {
                    *chr != '\u{0000}' && !BASIC_TABLE.contains(chr)
                }),
        ]
    }

    /// Pins that an octet that is no septet stays visible as U+FFFD, also
    /// behind an `ESC`: the text must not lose a character silently.
    ///
    /// # Panics
    ///
    /// Fails if such an octet disappears.
    #[test]
    fn an_octet_above_127_is_visible() {
        assert_eq!(decode_unpacked(b"Jos\xE9!"), "Jos\u{FFFD}!");
        assert_eq!(decode_unpacked(&[0x61, 0x1B, 0xE9, 0x62]), "a\u{FFFD}b");
    }
}
