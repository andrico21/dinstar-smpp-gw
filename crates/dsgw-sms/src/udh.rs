//! User Data Header (UDH) build and parse: concatenation information elements
//! IEI `0x00` (8-bit reference) and IEI `0x08` (16-bit reference), with
//! unknown IEIs preserved on parse (§R5.4, §R4.11).
//!
//! The wire forms follow TS 23.040 sections 9.2.3.24.1 and 9.2.3.24.8.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

/// The Information-Element Identifier of the 8-bit reference concatenation
/// element (TS 23.040 section 9.2.3.24.1).
pub const IEI_CONCAT_8BIT: u8 = 0x00;

/// The Information-Element Identifier of the 16-bit reference concatenation
/// element (TS 23.040 section 9.2.3.24.8).
pub const IEI_CONCAT_16BIT: u8 = 0x08;

/// The concatenation reference carried by a User Data Header.
///
/// The reference counter itself is supplied by the caller (persisted in the
/// store `meta` table, §R4.11); this type only carries it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConcatRef {
    /// Modulo-256 reference (IEI `0x00`).
    Eight(u8),
    /// Modulo-65536 reference (IEI `0x08`).
    Sixteen(u16),
}

/// A parsed User Data Header: one concatenation element plus every
/// information element that follows it.
///
/// Unknown IEIs are preserved verbatim on parse, so a re-encode of a parsed
/// UDH is byte-identical.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Udh {
    /// The concatenation element (reference, total, sequence).
    pub concat: ConcatElement,
    /// The information elements after the concatenation element, as
    /// `(IEI, IEI-data)` pairs in wire order.
    pub trailing: Vec<(u8, Vec<u8>)>,
}

/// The concatenation element inside a User Data Header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ConcatElement {
    /// The reference number, constant for every part of one message.
    pub reference: ConcatRef,
    /// The total number of parts; `0` means "ignore the whole element".
    pub total: u8,
    /// The 1-based sequence number of this part.
    pub sequence: u8,
}

/// Errors produced while parsing a User Data Header.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UdhError {
    /// The header is shorter than the concatenation element it must start
    /// with (4 octets for IEI `0x00`, 5 for IEI `0x08`).
    #[error("UDH too short: need {need} octets for the concatenation element, have {have}")]
    ShortHeader {
        /// Octets the element needs.
        need: usize,
        /// Octets actually available.
        have: usize,
    },
    /// A trailing information element declares more data than remains.
    #[error("truncated trailing IEI {iei:#04x}: need {need} octets, have {have}")]
    TruncatedTrailing {
        /// The information-element identifier.
        iei: u8,
        /// Octets the element declares.
        need: usize,
        /// Octets actually available.
        have: usize,
    },
    /// The first element is not a concatenation element (IEI `0x00`/`0x08`).
    #[error("first IEI {iei:#04x} is not a concatenation element")]
    ForeignFirstIei {
        /// The information-element identifier.
        iei: u8,
        /// Total octets available.
        have: usize,
    },
}

/// Builds the User Data Header for one segment: the concatenation element
/// (`reference`, `total`, `sequence`) followed by `trailing` elements.
///
/// # Panics
///
/// Never: the output length is bounded by the inputs.
#[must_use]
#[inline]
pub fn build(reference: ConcatRef, total: u8, sequence: u8, trailing: &[(u8, Vec<u8>)]) -> Udh {
    let concat = ConcatElement {
        reference,
        total,
        sequence,
    };
    Udh {
        concat,
        trailing: trailing.to_vec(),
    }
}

/// Encodes a User Data Header into its wire form.
///
/// # Panics
///
/// Never: the output length is bounded by the inputs.
#[must_use]
#[inline]
pub fn encode(udh: &Udh) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    match udh.concat.reference {
        ConcatRef::Eight(reference) => {
            out.push(IEI_CONCAT_8BIT);
            out.push(0x03);
            out.push(reference);
            out.push(udh.concat.total);
            out.push(udh.concat.sequence);
        }
        ConcatRef::Sixteen(reference) => {
            out.push(IEI_CONCAT_16BIT);
            out.push(0x04);
            out.extend_from_slice(&reference.to_be_bytes());
            out.push(udh.concat.total);
            out.push(udh.concat.sequence);
        }
    }
    for (iei, data) in &udh.trailing {
        out.push(*iei);
        out.push(u8::try_from(data.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(data);
    }
    out
}

/// Encodes a User Data Header in the form that stands in front of the text
/// in the user data: one octet UDHL holding the length of [`encode`]
/// (TS 23.040 section 9.2.3.24), followed by the encoded header.
///
/// # Panics
///
/// Never: the output length is bounded by the inputs.
#[must_use]
#[inline]
pub fn encode_with_length(udh: &Udh) -> Vec<u8> {
    let encoded = encode(udh);
    let mut out: Vec<u8> = Vec::with_capacity(encoded.len().saturating_add(1));
    out.push(u8::try_from(encoded.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(&encoded);
    out
}

/// Parses a User Data Header. The first element must be a concatenation
/// element (IEI `0x00` or `0x08`); every element after it is kept verbatim.
///
/// # Errors
///
/// - [`UdhError::ShortHeader`] when the header is shorter than the
///   concatenation element;
/// - [`UdhError::TruncatedTrailing`] when a trailing element declares more
///   data than remains.
#[inline]
pub fn parse(bytes: &[u8]) -> Result<Udh, UdhError> {
    let (first_iei, rest) = split_first_chunk(bytes).ok_or(UdhError::ShortHeader {
        need: 1,
        have: bytes.len(),
    })?;
    let (concat, tail) = match *first_iei {
        IEI_CONCAT_8BIT => parse_concat_8bit(rest, bytes.len())?,
        IEI_CONCAT_16BIT => parse_concat_16bit(rest, bytes.len())?,
        other => {
            return Err(UdhError::ForeignFirstIei {
                iei: other,
                have: bytes.len(),
            });
        }
    };
    let mut trailing: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut cursor = tail;
    while !cursor.is_empty() {
        let (iei, rest2) = split_first_chunk(cursor).ok_or(UdhError::TruncatedTrailing {
            iei: 0,
            need: 1,
            have: 0,
        })?;
        let (len, rest3) = split_first_chunk(rest2).ok_or(UdhError::TruncatedTrailing {
            iei: *iei,
            need: 1,
            have: rest2.len(),
        })?;
        let need = usize::from(*len);
        let (data, rest4) = take_chunk(rest3, need).ok_or(UdhError::TruncatedTrailing {
            iei: *iei,
            need,
            have: rest3.len(),
        })?;
        trailing.push((*iei, data.to_vec()));
        cursor = rest4;
    }
    Ok(Udh { concat, trailing })
}

/// Parses the 8-bit reference concatenation element (IEI `0x00`, TS 23.040
/// section 9.2.3.24.1): `IEI len ref total seq`.
///
/// # Errors
///
/// - [`UdhError::ShortHeader`] when the element is truncated or declares a
///   length other than 3.
fn parse_concat_8bit(rest: &[u8], have: usize) -> Result<(ConcatElement, &[u8]), UdhError> {
    let (len, after_iei) =
        split_first_chunk(rest).ok_or(UdhError::ShortHeader { need: 2, have })?;
    if usize::from(*len) != 0x03 {
        return Err(UdhError::ShortHeader { need: 5, have });
    }
    let (data, after_data) =
        take_chunk(after_iei, 3).ok_or(UdhError::ShortHeader { need: 5, have })?;
    let (reference, after_ref) = take_u8(data).ok_or(UdhError::ShortHeader { need: 5, have })?;
    let (total, after_total) = take_u8(after_ref).ok_or(UdhError::ShortHeader { need: 5, have })?;
    let (sequence, _) = take_u8(after_total).ok_or(UdhError::ShortHeader { need: 5, have })?;
    let concat = ConcatElement {
        reference: ConcatRef::Eight(reference),
        total,
        sequence,
    };
    Ok((concat, after_data))
}

/// Parses the 16-bit reference concatenation element (IEI `0x08`, TS 23.040
/// section 9.2.3.24.8): `IEI len ref-be total seq`.
///
/// # Errors
///
/// - [`UdhError::ShortHeader`] when the element is truncated or declares a
///   length other than 4.
fn parse_concat_16bit(rest: &[u8], have: usize) -> Result<(ConcatElement, &[u8]), UdhError> {
    let (len, after_iei) =
        split_first_chunk(rest).ok_or(UdhError::ShortHeader { need: 2, have })?;
    if usize::from(*len) != 0x04 {
        return Err(UdhError::ShortHeader { need: 5, have });
    }
    let (data, after_data) =
        take_chunk(after_iei, 4).ok_or(UdhError::ShortHeader { need: 6, have })?;
    let (reference, after_ref) = take_u16(data).ok_or(UdhError::ShortHeader { need: 6, have })?;
    let (total, after_total) = take_u8(after_ref).ok_or(UdhError::ShortHeader { need: 6, have })?;
    let (sequence, _) = take_u8(after_total).ok_or(UdhError::ShortHeader { need: 6, have })?;
    let concat = ConcatElement {
        reference: ConcatRef::Sixteen(reference),
        total,
        sequence,
    };
    Ok((concat, after_data))
}

/// Returns the first octet of `bytes` and the rest, or `None` when empty.
#[must_use]
fn split_first_chunk(bytes: &[u8]) -> Option<(&u8, &[u8])> {
    let first = bytes.first()?;
    let (_, rest) = bytes.split_at(1);
    Some((first, rest))
}

/// Takes the first `n` octets of `bytes` and the rest, or `None` when
/// `bytes` is shorter.
const fn take_chunk(bytes: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    if bytes.len() < n {
        return None;
    }
    Some(bytes.split_at(n))
}

/// Takes the first octet of `bytes` and the rest, or `None` when empty.
fn take_u8(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (first, rest) = split_first_chunk(bytes)?;
    Some((*first, rest))
}

/// Takes the first two octets of `bytes` and the rest, or `None` when
/// `bytes` is shorter.
fn take_u16(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let (data, rest) = take_chunk(bytes, 2)?;
    let (first, rest2) = data.split_first()?;
    let (second, _) = rest2.split_first()?;
    Some((u16::from_be_bytes([*first, *second]), rest))
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {

    use core::error::Error;

    use proptest::prelude::*;

    use super::{
        ConcatElement, ConcatRef, IEI_CONCAT_8BIT, UdhError, build, encode, encode_with_length,
        parse,
    };

    /// Pins the wire form of the 8-bit reference element (TS 23.040
    /// section 9.2.3.24.1).
    ///
    /// # Panics
    ///
    /// Fails if the 8-bit encoding changes.
    #[test]
    fn encode_8bit_golden() {
        let udh = build(ConcatRef::Eight(0x0A), 2, 1, &[]);
        assert_eq!(
            encode(&udh),
            vec![0x00, 0x03, 0x0A, 0x02, 0x01],
            "IEI 0x00 element must be 00 03 ref total seq"
        );
    }

    /// Pins the wire form of the 16-bit reference element (TS 23.040
    /// section 9.2.3.24.8).
    ///
    /// # Panics
    ///
    /// Fails if the 16-bit encoding changes.
    #[test]
    fn encode_16bit_golden() {
        let udh = build(ConcatRef::Sixteen(0x0102), 3, 2, &[]);
        assert_eq!(
            encode(&udh),
            vec![0x08, 0x04, 0x01, 0x02, 0x03, 0x02],
            "IEI 0x08 element must be 08 04 ref-be total seq"
        );
    }

    /// Pins the UDHL-prefixed wire form of the 8-bit reference element
    /// (TS 23.040 section 9.2.3.24): the length octet precedes the header.
    ///
    /// # Panics
    ///
    /// Fails if the UDHL form changes.
    #[test]
    fn encode_with_length_8bit() -> Result<(), Box<dyn Error>> {
        let udh = build(ConcatRef::Eight(0x2A), 2, 1, &[]);
        let encoded = encode_with_length(&udh);
        assert_eq!(
            encoded,
            vec![0x05, 0x00, 0x03, 0x2A, 0x02, 0x01],
            "UDHL octet must precede the encoded header"
        );
        let (udhl, body) = encoded.split_first_chunk::<1>().ok_or("empty encoding")?;
        assert_eq!(udhl, &[0x05], "UDHL must be the header length");
        assert_eq!(parse(body)?.concat, udh.concat, "body must parse back");
        Ok(())
    }

    /// Pins the UDHL-prefixed wire form of the 16-bit reference element
    /// (TS 23.040 section 9.2.3.24): the length octet precedes the header.
    ///
    /// # Panics
    ///
    /// Fails if the UDHL form changes.
    #[test]
    fn encode_with_length_16bit() -> Result<(), Box<dyn Error>> {
        let udh = build(ConcatRef::Sixteen(0x1234), 3, 2, &[]);
        let encoded = encode_with_length(&udh);
        assert_eq!(
            encoded,
            vec![0x06, 0x08, 0x04, 0x12, 0x34, 0x03, 0x02],
            "UDHL octet must precede the encoded header"
        );
        let (udhl, body) = encoded.split_first_chunk::<1>().ok_or("empty encoding")?;
        assert_eq!(udhl, &[0x06], "UDHL must be the header length");
        assert_eq!(parse(body)?.concat, udh.concat, "body must parse back");
        Ok(())
    }

    /// Pins that unknown IEIs are preserved verbatim on parse and survive a
    /// re-encode byte-identically.
    ///
    /// # Panics
    ///
    /// Fails if trailing elements are dropped or reordered.
    #[test]
    fn parse_preserves_unknown_ieis() -> Result<(), Box<dyn Error>> {
        let wire = vec![
            0x00, 0x03, 0x11, 0x02, 0x01, // concat 8-bit
            0x05, 0x02, 0xAA, 0xBB, // unknown IEI 0x05
            0x06, 0x00, // empty unknown IEI 0x06
        ];
        let udh = parse(&wire)?;
        assert_eq!(
            udh.concat,
            ConcatElement {
                reference: ConcatRef::Eight(0x11),
                total: 2,
                sequence: 1,
            },
            "concat element must parse"
        );
        assert_eq!(
            udh.trailing,
            vec![(0x05, vec![0xAA, 0xBB]), (0x06, vec![]),],
            "unknown IEIs must be preserved"
        );
        assert_eq!(encode(&udh), wire, "re-encode must be byte-identical");
        Ok(())
    }

    /// Pins the 16-bit parse path including a 16-bit reference.
    ///
    /// # Panics
    ///
    /// Fails if the 16-bit parse changes.
    #[test]
    fn parse_16bit() -> Result<(), Box<dyn Error>> {
        let udh = parse(&[0x08, 0x04, 0xAB, 0xCD, 0x04, 0x03])?;
        assert_eq!(
            udh.concat.reference,
            ConcatRef::Sixteen(0xABCD),
            "16-bit reference must be big-endian"
        );
        assert_eq!(udh.concat.total, 4, "total must parse");
        assert_eq!(udh.concat.sequence, 3, "sequence must parse");
        Ok(())
    }

    /// Pins the short-header error (QA: empty and truncated headers).
    ///
    /// # Panics
    ///
    /// Fails if truncation stops erroring.
    #[test]
    fn parse_short_header_errors() {
        assert!(parse(&[]).is_err(), "empty header must be an error");
        assert!(
            parse(&[0x00, 0x03, 0x01]).is_err(),
            "truncated 8-bit element must be an error"
        );
        assert!(
            parse(&[0x08, 0x04, 0x00]).is_err(),
            "truncated 16-bit element must be an error"
        );
        let Err(UdhError::ShortHeader { need: _, have: _ }) = parse(&[]) else {
            assert!(parse(&[]).is_err(), "empty header must yield ShortHeader");
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
    }

    /// Pins the truncated-trailing error.
    ///
    /// # Panics
    ///
    /// Fails if a truncated trailing element stops erroring.
    #[test]
    fn parse_truncated_trailing_errors() {
        let Err(UdhError::TruncatedTrailing {
            iei,
            need: _,
            have: _,
        }) = parse(&[0x00, 0x03, 0x01, 0x01, 0x01, 0x07, 0x02, 0xFF])
        else {
            assert!(
                parse(&[0x00, 0x03, 0x01, 0x01, 0x01, 0x07, 0x02, 0xFF]).is_err(),
                "truncated trailing must yield TruncatedTrailing"
            );
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
        assert_eq!(iei, 0x07, "the offending IEI must be reported");
    }

    /// Pins that a first element that is not a concatenation element errors.
    ///
    /// # Panics
    ///
    /// Fails if a foreign first IEI is accepted.
    #[test]
    fn parse_foreign_first_iei_errors() {
        let Err(UdhError::ForeignFirstIei { iei, have: _ }) = parse(&[0x06, 0x05, 0x01, 0x02])
        else {
            assert!(
                parse(&[0x06, 0x05, 0x01, 0x02]).is_err(),
                "a non-concat first element must be ForeignFirstIei"
            );
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
        assert_eq!(iei, 0x06, "the offending IEI must be reported");
        assert!(
            parse(&[IEI_CONCAT_8BIT, 0x02, 0x01, 0x02]).is_err(),
            "wrong element length must be an error"
        );
    }

    /// Pins that the real header starts parse and read back byte-identical:
    /// the "read completely" half of `a_header_is_refused_or_read_completely`
    /// must not pass on a parser that refuses everything.
    ///
    /// # Panics
    ///
    /// Fails if a valid header stops parsing or re-encodes differently.
    #[test]
    fn parse_accepts_real_header_starts() -> Result<(), Box<dyn Error>> {
        for wire in [
            vec![0x00, 0x03, 0x0A, 0x02, 0x01],
            vec![0x08, 0x04, 0x01, 0x0A, 0x02, 0x01],
        ] {
            let udh = parse(&wire)?;
            assert_eq!(
                encode(&udh),
                wire,
                "a real header must read back byte-identical"
            );
        }
        Ok(())
    }

    /// Any octets, four times out of five behind the start of a real header.
    fn header_like() -> impl Strategy<Value = Vec<u8>> {
        let start = prop::sample::select(vec![
            Vec::new(),
            vec![0x00, 0x03, 0x0A, 0x02, 0x01],
            vec![0x08, 0x04, 0x01, 0x0A, 0x02, 0x01],
            vec![0x00, 0x03],
            vec![0x08],
        ]);
        (start, prop::collection::vec(any::<u8>(), 0..140)).prop_map(|(mut bytes, tail)| {
            bytes.extend(tail);
            bytes
        })
    }

    proptest! {
        /// Pins that a header is either refused or read completely: written
        /// again it has the same octets.
        #[test]
        fn a_header_is_refused_or_read_completely(bytes in header_like()) {
            if let Ok(udh) = parse(&bytes) {
                prop_assert_eq!(encode(&udh), bytes);
            }
        }

        /// Pins that a header with any elements behind the first one is read
        /// back unchanged.
        #[test]
        fn a_written_header_is_read_back(
            wide in any::<bool>(),
            reference in any::<u16>(),
            total in any::<u8>(),
            sequence in any::<u8>(),
            trailing in prop::collection::vec(
                (any::<u8>(), prop::collection::vec(any::<u8>(), 0..20)),
                1..5,
            ),
        ) {
            let [_, low] = reference.to_be_bytes();
            let number = if wide {
                ConcatRef::Sixteen(reference)
            } else {
                ConcatRef::Eight(low)
            };
            let udh = build(number, total, sequence, &trailing);
            prop_assert_eq!(parse(&encode(&udh)), Ok(udh));
        }
    }
}
