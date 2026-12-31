//! Grapheme-aware segmentation of SMS text into segments with UDH/SAR
//! concatenation metadata (§R5.3-§R5.4).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

use unicode_segmentation::UnicodeSegmentation as _;

use crate::{
    gsm7::{ESCAPE_SEPTET, char_to_septet, encode_unpacked, is_extension_char, pack},
    ucs2::encode_utf16be,
    udh::{ConcatRef, Udh, build},
};

/// The text encoding a segment plan is built for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Encoding {
    /// GSM 03.38 default alphabet, one septet per octet (the SMPP norm).
    Gsm7Unpacked,
    /// GSM 03.38 default alphabet, packed seven septets per octet.
    Gsm7Packed,
    /// UCS-2 / UTF-16 big-endian.
    Ucs2,
}

/// How the segments of one message are concatenated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConcatMode {
    /// No concatenation: a single segment, no UDH.
    None,
    /// UDH IEI `0x00` with an 8-bit reference (the outbound default).
    Udh8,
    /// UDH IEI `0x08` with a 16-bit reference.
    Udh16,
    /// SMPP SAR TLVs: no UDH, full segment capacities.
    Sar,
    /// SMPP `message_payload`: no UDH, full segment capacities.
    Payload,
}

/// One planned segment: its user-data bytes and, for the UDH modes, the
/// User Data Header to prepend.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Segment {
    /// The segment's user-data bytes (septets, packed septets or UTF-16BE).
    pub user_data: Vec<u8>,
    /// The UDH to prepend, when the concatenation mode carries one.
    pub udh: Option<Udh>,
}

/// Manual: the user data is the text of the SMS (§R11.3), so only its length is
/// shown.
impl Debug for Segment {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Segment")
            .field("user_data_len", &self.user_data.len())
            .field("udh", &self.udh)
            .finish_non_exhaustive()
    }
}

/// Errors produced while planning segments.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    /// The text needs more segments than `max_segments` allows.
    #[error("text needs {segments_needed} segments, max is {max_segments}")]
    TooLong {
        /// Segments the text actually needs.
        segments_needed: usize,
        /// The configured maximum.
        max_segments: usize,
    },
    /// A character is not encodable in the selected encoding.
    #[error("character {ch:?} (U+{code:#06x}) is not encodable in {encoding:?}")]
    NotEncodable {
        /// The offending character.
        ch: char,
        /// The code point of the offending character.
        code: u32,
        /// The selected encoding.
        encoding: Encoding,
    },
}

/// The largest `max_segments` value (TS 23.040: 255 parts).
const MAX_SEGMENTS_LIMIT: usize = 255;

/// The default `limits.max_segments` value (§R5.4).
pub const DEFAULT_MAX_SEGMENTS: usize = 6;

/// Plans the segments of `text` in `encoding` with `concat` concatenation.
///
/// The algorithm (§R5.4): walk the grapheme clusters; append a cluster while
/// it fits the current segment; when a cluster does not fit an **empty**
/// segment, split it at Unicode-scalar boundaries (never inside a surrogate
/// pair or a GSM `ESC` pair). When more segments than `max_segments` are
/// needed, the result is [`SegmentError::TooLong`].
///
/// The reference counter is supplied by the caller through `reference`.
///
/// The reference and the UDH are only for messages with more than one part:
/// a text that fits a single segment (160 septets / 70 UTF-16 code units,
/// §R5.3) is planned with [`ConcatMode::None`] and carries no UDH.
///
/// # Errors
///
/// - [`SegmentError::TooLong`] when the text needs more than `max_segments`
///   segments;
/// - [`SegmentError::NotEncodable`] for a character outside the GSM 03.38
///   alphabet in a GSM encoding.
#[inline]
pub fn plan_segments(
    text: &str,
    encoding: Encoding,
    concat: ConcatMode,
    reference: ConcatRef,
    max_segments: usize,
) -> Result<Vec<Segment>, SegmentError> {
    let limit = max_segments.min(MAX_SEGMENTS_LIMIT);
    if encoding != Encoding::Ucs2 {
        for ch in text.chars() {
            if char_to_septet(ch).is_none() && !is_extension_char(ch) {
                return Err(SegmentError::NotEncodable {
                    ch,
                    code: u32::from(ch),
                    encoding,
                });
            }
        }
    }
    // The reference and the UDH are only for messages with more than one
    // part (§R5.3: single 160 septets / 70 units): count first with the
    // capacity of `ConcatMode::None`; a text that fits one segment is
    // planned without a UDH.
    let effective = match concat {
        ConcatMode::Udh8 | ConcatMode::Udh16 => {
            let single_capacity = capacity_for(encoding, ConcatMode::None);
            if count_segments(text, encoding, single_capacity) <= 1 {
                ConcatMode::None
            } else {
                concat
            }
        }
        ConcatMode::None | ConcatMode::Sar | ConcatMode::Payload => concat,
    };
    let capacity = capacity_for(encoding, effective);
    // Pass 1: count the segments the text needs (the UDH `total` field and
    // the `TooLong` check both need the count before any UDH is built).
    let needed = count_segments(text, encoding, capacity);
    if needed > limit {
        return Err(SegmentError::TooLong {
            segments_needed: needed,
            max_segments: limit,
        });
    }
    // Pass 2: build the segments with the known total.
    let total = u8::try_from(needed).unwrap_or(u8::MAX);
    let mut segments: Vec<Segment> = Vec::new();
    let mut current: Vec<Cluster> = Vec::new();
    let mut used: usize = 0;
    for cluster in clusters_of(text, encoding) {
        let width = cluster_width(&cluster, encoding);
        if used
            .checked_add(width)
            .is_some_and(|total_units| total_units <= capacity)
        {
            current.push(cluster);
            used = used.saturating_add(width);
            continue;
        }
        if current.is_empty() {
            let mut piece: Vec<Cluster> = Vec::new();
            let mut piece_used: usize = 0;
            for scalar in split_cluster(&cluster, encoding) {
                let scalar_width = cluster_width(&scalar, encoding);
                if piece_used
                    .checked_add(scalar_width)
                    .is_some_and(|total_units| total_units <= capacity)
                {
                    piece.push(scalar);
                    piece_used = piece_used.saturating_add(scalar_width);
                } else {
                    segments.push(finish_segment(
                        &piece,
                        encoding,
                        effective,
                        reference,
                        segments.len(),
                        total,
                    ));
                    piece = vec![scalar];
                    piece_used = scalar_width;
                }
            }
            current = piece;
            used = piece_used;
            continue;
        }
        segments.push(finish_segment(
            &current,
            encoding,
            effective,
            reference,
            segments.len(),
            total,
        ));
        current = vec![cluster];
        used = width;
    }
    if !current.is_empty() {
        segments.push(finish_segment(
            &current,
            encoding,
            effective,
            reference,
            segments.len(),
            total,
        ));
    }
    Ok(segments)
}

/// Counts the segments the text needs: the UDH `total` field and the
/// `TooLong` check both need the count before any UDH is built.
#[must_use]
fn count_segments(text: &str, encoding: Encoding, capacity: usize) -> usize {
    let mut needed: usize = 0;
    let mut current: Vec<Cluster> = Vec::new();
    let mut used: usize = 0;
    for cluster in clusters_of(text, encoding) {
        let width = cluster_width(&cluster, encoding);
        if used
            .checked_add(width)
            .is_some_and(|total| total <= capacity)
        {
            current.push(cluster);
            used = used.saturating_add(width);
            continue;
        }
        if current.is_empty() {
            // The cluster alone exceeds the capacity: split it at scalar
            // boundaries (never inside a surrogate pair or an ESC pair).
            let mut piece_used: usize = 0;
            for scalar in split_cluster(&cluster, encoding) {
                let scalar_width = cluster_width(&scalar, encoding);
                if piece_used
                    .checked_add(scalar_width)
                    .is_some_and(|total| total <= capacity)
                {
                    piece_used = piece_used.saturating_add(scalar_width);
                } else {
                    needed = needed.saturating_add(1);
                    piece_used = scalar_width;
                }
            }
            current = vec![Cluster::Scalar('\u{0000}')];
            used = piece_used;
            continue;
        }
        needed = needed.saturating_add(1);
        current = vec![cluster];
        used = width;
    }
    if !current.is_empty() {
        needed = needed.saturating_add(1);
    }
    needed
}

/// One unsplittable unit of a segment: a grapheme cluster, or (after the
/// scalar fallback) a single surrogate pair or `ESC` pair.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Cluster {
    /// A grapheme cluster's text.
    Grapheme(String),
    /// One scalar that is part of a surrogate pair or an `ESC` pair.
    Scalar(char),
}

/// Returns the cluster units of `text` for `encoding`.
fn clusters_of(text: &str, encoding: Encoding) -> Vec<Cluster> {
    if encoding == Encoding::Ucs2 {
        return text
            .graphemes(true)
            .map(|grapheme| Cluster::Grapheme(grapheme.to_owned()))
            .collect();
    }
    let mut out: Vec<Cluster> = Vec::new();
    let mut pending_esc: Option<char> = None;
    for grapheme in text.graphemes(true) {
        let mut chars = grapheme.chars();
        let Some(first) = chars.next() else {
            continue;
        };
        if let Some(esc) = pending_esc.take() {
            out.push(Cluster::Grapheme(format!("{esc}{grapheme}")));
            continue;
        }
        if first == char::from(ESCAPE_SEPTET) {
            pending_esc = Some(first);
            continue;
        }
        out.push(Cluster::Grapheme(grapheme.to_owned()));
    }
    if let Some(esc) = pending_esc {
        out.push(Cluster::Grapheme(esc.to_string()));
    }
    out
}

/// Splits one cluster into its scalar-boundary pieces: a surrogate pair stays
/// together, an `ESC` pair stays together, every other scalar stands alone.
fn split_cluster(cluster: &Cluster, encoding: Encoding) -> Vec<Cluster> {
    let Cluster::Grapheme(text) = cluster else {
        return vec![cluster.clone()];
    };
    let mut out: Vec<Cluster> = Vec::new();
    let mut pending_esc: Option<char> = None;
    for ch in text.chars() {
        if let Some(esc) = pending_esc.take() {
            out.push(Cluster::Grapheme(format!("{esc}{ch}")));
            continue;
        }
        if encoding != Encoding::Ucs2 && ch == char::from(ESCAPE_SEPTET) {
            pending_esc = Some(ch);
            continue;
        }
        out.push(Cluster::Scalar(ch));
    }
    if let Some(esc) = pending_esc {
        out.push(Cluster::Grapheme(esc.to_string()));
    }
    out
}

/// Returns the width of one cluster in the segment's units (septets or
/// UTF-16 code units).
fn cluster_width(cluster: &Cluster, encoding: Encoding) -> usize {
    let Cluster::Grapheme(text) = cluster else {
        return width_of_scalar(cluster, encoding);
    };
    if encoding == Encoding::Ucs2 {
        return text.encode_utf16().count();
    }
    text.chars()
        .map(|ch| if is_extension_char(ch) { 2 } else { 1 })
        .sum()
}

/// Returns the width of a scalar piece in the segment's units.
fn width_of_scalar(cluster: &Cluster, encoding: Encoding) -> usize {
    let Cluster::Scalar(ch) = cluster else {
        return 1;
    };
    if encoding == Encoding::Ucs2 {
        return ch.len_utf16();
    }
    if is_extension_char(*ch) {
        return 2;
    }
    1
}

/// Encodes one segment's clusters and attaches the UDH when the mode
/// carries one.
fn finish_segment(
    clusters: &[Cluster],
    encoding: Encoding,
    concat: ConcatMode,
    reference: ConcatRef,
    index: usize,
    total: u8,
) -> Segment {
    let user_data = encode_clusters(clusters, encoding, fill_bits_for(concat));
    let udh = match concat {
        ConcatMode::Udh8 | ConcatMode::Udh16 => {
            let sequence = u8::try_from(index.saturating_add(1)).unwrap_or(1);
            Some(build(reference, total, sequence, &[]))
        }
        ConcatMode::None | ConcatMode::Sar | ConcatMode::Payload => None,
    };
    Segment { user_data, udh }
}

/// The number of fill bits that stand before the first septet of a packed
/// segment (TS 23.040 section 9.2.3.24).
///
/// The UDH8 header is 6 octets with UDHL, so the septets start 1 bit off
/// the octet boundary; every other mode leaves them on the boundary.
const fn fill_bits_for(concat: ConcatMode) -> u32 {
    match concat {
        ConcatMode::Udh8 => 1,
        ConcatMode::Udh16 | ConcatMode::None | ConcatMode::Sar | ConcatMode::Payload => 0,
    }
}

/// Encodes the clusters of one segment into user-data bytes. `fill_bits`
/// are the fill bits that stand before the first septet; unpacked and
/// UCS-2 ignore them.
fn encode_clusters(clusters: &[Cluster], encoding: Encoding, fill_bits: u32) -> Vec<u8> {
    match encoding {
        Encoding::Ucs2 => {
            let mut text = String::new();
            for cluster in clusters {
                match cluster {
                    Cluster::Grapheme(grapheme) => text.push_str(grapheme),
                    Cluster::Scalar(ch) => text.push(*ch),
                }
            }
            encode_utf16be(&text)
        }
        Encoding::Gsm7Unpacked => {
            let mut septets: Vec<u8> = Vec::new();
            for cluster in clusters {
                match cluster {
                    Cluster::Grapheme(grapheme) => push_septets(&mut septets, grapheme),
                    Cluster::Scalar(ch) => push_septets(&mut septets, &ch.to_string()),
                }
            }
            septets
        }
        Encoding::Gsm7Packed => {
            let mut septets: Vec<u8> = Vec::new();
            for cluster in clusters {
                match cluster {
                    Cluster::Grapheme(grapheme) => push_septets(&mut septets, grapheme),
                    Cluster::Scalar(ch) => push_septets(&mut septets, &ch.to_string()),
                }
            }
            pack(&septets, fill_bits)
        }
    }
}

/// Appends the septets of `text` to `out`, escaping extension characters.
fn push_septets(out: &mut Vec<u8>, text: &str) {
    for ch in text.chars() {
        if is_extension_char(ch) {
            out.push(ESCAPE_SEPTET);
            out.push(extension_septet_of(ch));
            continue;
        }
        if let Some(septet) = char_to_septet(ch) {
            out.push(septet);
        }
    }
}

/// Returns the extension septet of `ch` (an extension-only character).
fn extension_septet_of(ch: char) -> u8 {
    let encoded = encode_unpacked(&ch.to_string());
    encoded.get(1).copied().unwrap_or(0_u8)
}

/// Returns the per-segment capacity (septets or UTF-16 code units) for
/// `encoding` and `concat` (§R5.3).
#[must_use]
#[inline]
pub const fn capacity_for(encoding: Encoding, concat: ConcatMode) -> usize {
    match (encoding, concat) {
        (
            Encoding::Gsm7Unpacked | Encoding::Gsm7Packed,
            ConcatMode::None | ConcatMode::Sar | ConcatMode::Payload,
        ) => 160,
        (Encoding::Gsm7Unpacked | Encoding::Gsm7Packed, ConcatMode::Udh8) => 153,
        (Encoding::Gsm7Unpacked | Encoding::Gsm7Packed, ConcatMode::Udh16) => 152,
        (Encoding::Ucs2, ConcatMode::None | ConcatMode::Sar | ConcatMode::Payload) => 70,
        (Encoding::Ucs2, ConcatMode::Udh8) => 67,
        (Encoding::Ucs2, ConcatMode::Udh16) => 66,
    }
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
        Cluster, ConcatMode, Encoding, SegmentError, capacity_for, plan_segments, split_cluster,
    };
    use crate::{
        gsm7::{decode_unpacked, encode_unpacked, pack, septet_len, unpack},
        ucs2::decode_utf16be,
        udh::{ConcatRef, IEI_CONCAT_8BIT, Udh, encode},
    };

    /// Plans the segments of `text` or fails the test with the plan error.
    ///
    /// # Panics
    ///
    /// Fails when the plan errors.
    fn plan(
        text: &str,
        encoding: Encoding,
        concat: ConcatMode,
        reference: ConcatRef,
        max_segments: usize,
    ) -> Vec<crate::Segment> {
        plan_segments(text, encoding, concat, reference, max_segments).unwrap_or_else(|err| {
            assert!(!err.to_string().is_empty(), "the plan must succeed: {err}");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        })
    }

    /// Returns the UDH of `segment` or fails the test when it is absent.
    ///
    /// # Panics
    ///
    /// Fails when the segment carries no UDH.
    fn udh_of(segment: &crate::Segment) -> &Udh {
        segment.udh.as_ref().unwrap_or_else(|| {
            assert!(segment.udh.is_none(), "the segment must carry a UDH");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        })
    }

    /// Pins the 160/161 GSM boundary: 160 chars fit one segment (160 septets,
    /// no UDH), 161 split into 153 + 8 (the UDH8 capacity).
    ///
    /// # Panics
    ///
    /// Fails if the GSM boundary changes.
    #[test]
    fn gsm_160_161_boundary() {
        let text = "a".repeat(160);
        let segments = plan(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::None,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 1, "160 chars must be one segment");
        let (single, _) = segments.split_first().unwrap_or_else(|| {
            assert!(!segments.is_empty(), "one segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            septet_len(&decode_unpacked(&single.user_data)),
            Some(160),
            "the single segment must carry all 160 septets"
        );

        let text_161 = "a".repeat(161);
        let segments_161 = plan(
            &text_161,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments_161.len(), 2, "161 chars must split into two");
        let (first_pair, second_pair) = segments_161.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let first = septet_len(&decode_unpacked(&first_seg.user_data));
        let second = septet_len(&decode_unpacked(&second_seg.user_data));
        assert_eq!(first, Some(153), "the first segment must hold 153 septets");
        assert_eq!(second, Some(8), "the second segment must hold 8 septets");
    }

    /// Pins the 70/71 Cyrillic boundary: 70 chars fit one segment (70 code
    /// units, no UDH), 71 split into 67 + 4 (the UDH8 capacity).
    ///
    /// # Panics
    ///
    /// Fails if the UCS-2 boundary changes.
    #[test]
    fn ucs2_70_71_boundary() {
        let text = "\u{043F}".repeat(70);
        let segments = plan(
            &text,
            Encoding::Ucs2,
            ConcatMode::None,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 1, "70 chars must be one segment");
        let (single, _) = segments.split_first().unwrap_or_else(|| {
            assert!(!segments.is_empty(), "one segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            single.user_data.len(),
            140,
            "the single segment must carry 70 UTF-16 code units"
        );

        let text_71 = "\u{043F}".repeat(71);
        let segments_71 = plan(
            &text_71,
            Encoding::Ucs2,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments_71.len(), 2, "71 chars must split into two");
        let (first_pair, second_pair) = segments_71.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            first_seg.user_data.len(),
            134,
            "the first segment must hold 67 code units"
        );
        assert_eq!(
            second_seg.user_data.len(),
            8,
            "the second segment must hold 4 code units"
        );
    }

    /// Pins that a surrogate pair straddling the 67-unit boundary is moved
    /// whole to the next segment (Metis 25).
    ///
    /// # Panics
    ///
    /// Fails if a surrogate pair is split across segments.
    #[test]
    fn surrogate_pair_moves_to_next_segment() -> Result<(), Box<dyn Error>> {
        // 66 BMP chars, then an emoji occupying units 66-67 (0-based), then
        // three more chars: the text exceeds the 70-unit single-segment
        // capacity, so the UDH8 capacity applies and the emoji must not be
        // split.
        let mut text = "\u{043F}".repeat(66);
        text.push('\u{1F600}');
        text.push_str("\u{043F}\u{043F}\u{043F}");
        let segments = plan(
            &text,
            Encoding::Ucs2,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let joined: Vec<u8> = segments
            .iter()
            .flat_map(|segment| segment.user_data.iter().copied())
            .collect();
        let decoded = decode_utf16be(&joined)?;
        assert_eq!(decoded, text, "the join must reproduce the input");
        let (first_pair, second_pair) = segments.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert!(
            first_seg.user_data.len() <= 134,
            "the first segment must stay within 67 code units"
        );
        assert!(
            second_seg.user_data.len() <= 134,
            "the second segment must stay within 67 code units"
        );
        assert!(
            first_seg.user_data.len().div_ceil(2) <= 67,
            "the first segment must not exceed 67 code units"
        );
        Ok(())
    }

    /// Pins that the euro sign at septet 153 (an `ESC` pair straddling the
    /// boundary) moves whole to the next segment: the text exceeds the 160
    /// septet single-segment capacity, so the UDH8 capacity applies.
    ///
    /// # Panics
    ///
    /// Fails if an `ESC` pair is split across segments.
    #[test]
    fn euro_at_septet_153_moves_to_next_segment() {
        let mut text = "a".repeat(152);
        text.push('\u{20AC}');
        text.push('b');
        text.push_str("aaaaaa");
        let segments = plan(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let (first_pair, second_pair) = segments.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let first = decode_unpacked(&first_seg.user_data);
        assert_eq!(first.len(), 152, "the first segment must hold 152 septets");
        let second = decode_unpacked(&second_seg.user_data);
        assert_eq!(
            second, "\u{20AC}baaaaaa",
            "the euro sign and the trailing chars must move together"
        );
    }

    /// Pins that a ZWJ family emoji sequence repeated past one segment
    /// terminates through the scalar fallback.
    ///
    /// # Panics
    ///
    /// Fails if the fallback loops.
    #[test]
    fn zwj_family_repeated_terminates() -> Result<(), Box<dyn Error>> {
        // U+1F468 ZWJ U+1F469 ZWJ U+1F467: one grapheme cluster of 5
        // scalars (10 UTF-16 code units), far wider than the 67-unit
        // capacity when repeated.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let text = family.repeat(10);
        let segments = plan(
            &text,
            Encoding::Ucs2,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert!(!segments.is_empty(), "segments must be produced");
        for segment in &segments {
            assert!(
                segment.user_data.len() <= 134,
                "every segment must stay within 67 code units"
            );
        }
        let joined: Vec<u8> = segments
            .iter()
            .flat_map(|segment| segment.user_data.iter().copied())
            .collect();
        let decoded = decode_utf16be(&joined)?;
        assert_eq!(decoded, text, "the join must reproduce the input");
        Ok(())
    }

    /// Pins that `Debug` of a segment shows the length and not the octets of
    /// the text (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the octets appear in the `Debug` output.
    #[test]
    fn segment_debug_shows_no_text() {
        let segments = plan(
            "abc",
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(
            format!("{segments:?}"),
            "[Segment { user_data_len: 3, udh: None, .. }]"
        );
    }

    /// Pins that one cluster of joined emoji wider than a segment is split at
    /// scalar boundaries, with 2 code units for each emoji.
    ///
    /// # Panics
    ///
    /// Fails if a segment is over the capacity or the text changes.
    #[test]
    fn joined_emoji_wider_than_a_segment_keep_the_capacity() -> Result<(), Box<dyn Error>> {
        // 40 times emoji + joiner: one grapheme cluster of 120 code units.
        let text = "\u{1F468}\u{200D}".repeat(40);
        let segments = plan(
            &text,
            Encoding::Ucs2,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        let units: Vec<usize> = segments
            .iter()
            .map(|segment| segment.user_data.len() >> 1_u32)
            .collect();
        assert_eq!(units, vec![66, 54], "an emoji at units 67 and 68 moves on");
        let joined: Vec<u8> = segments
            .iter()
            .flat_map(|segment| segment.user_data.iter().copied())
            .collect();
        assert_eq!(
            decode_utf16be(&joined)?,
            text,
            "the join must reproduce the input"
        );
        Ok(())
    }

    /// Pins that a text of exactly `max_segments` segments still plans.
    ///
    /// The `TooLong` condition is `needed > limit`, not `needed >= limit`.
    /// 161 chars at the UDH8 capacity of 153 septets need 2 segments, so a
    /// max of 2 plans them and a max of 1 errors with the needed count.
    ///
    /// # Panics
    ///
    /// Fails if the `TooLong` condition turns into `>=`.
    #[test]
    fn exactly_max_segments_still_plans() -> Result<(), Box<dyn Error>> {
        let text = "a".repeat(161);
        let segments = plan(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            2,
        );
        assert_eq!(segments.len(), 2, "161 septets need exactly 2 segments");
        let Err(SegmentError::TooLong {
            segments_needed,
            max_segments: configured_max,
        }) = plan_segments(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            1,
        )
        else {
            return Err("2 segments over a max of 1 must be TooLong".into());
        };
        assert_eq!(segments_needed, 2, "the needed count must be reported");
        assert_eq!(configured_max, 1, "the configured max must be reported");
        Ok(())
    }

    /// Pins that an `ESC` pair straddling the UDH8 boundary moves whole to
    /// the next segment.
    ///
    /// `clusters_of` pairs the `ESC` septet with the following grapheme in
    /// a GSM encoding, so the pair (2 septets) does not fit the 153-septet
    /// segment and the first segment holds exactly the 152 `a` septets.
    ///
    /// # Panics
    ///
    /// Fails if the `ESC` pairing in `clusters_of` changes.
    #[test]
    fn esc_pair_straddling_the_udh8_boundary_moves_whole() -> Result<(), Box<dyn Error>> {
        let mut text = "a".repeat(152);
        text.push('\u{1B}');
        text.push('b');
        text.push_str("cccccccccc");
        let segments = plan(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let Some(first_seg) = segments.first() else {
            return Err("the plan must hold a first segment".into());
        };
        let Some(second_seg) = segments.get(1) else {
            return Err("the plan must hold a second segment".into());
        };
        let first = decode_unpacked(&first_seg.user_data);
        assert_eq!(
            first,
            "a".repeat(152),
            "the first segment must hold exactly the 152 a septets"
        );
        let second = decode_unpacked(&second_seg.user_data);
        assert_eq!(
            second, "bcccccccccc",
            "the ESC pair and the trailing chars must move together"
        );
        Ok(())
    }

    /// Pins that a cluster wider than the UDH8 capacity splits at scalar
    /// boundaries.
    ///
    /// A ZWJ family followed by 100 combining marks is one grapheme
    /// cluster of 105 code units (pictographic ZWJ pictographic, then
    /// Extend after Extend), and the split fills the first segment with
    /// exactly 67 units (the 5-unit family prefix plus 62 marks) and moves
    /// the 38 remaining marks whole to the next segment.
    ///
    /// # Panics
    ///
    /// Fails if `split_cluster` does not split the cluster at scalar
    /// boundaries.
    #[test]
    fn wide_cluster_splits_at_scalar_boundaries() -> Result<(), Box<dyn Error>> {
        let mut text = String::from("\u{1F468}\u{200D}\u{1F469}");
        text.push_str(&"\u{0301}".repeat(100));
        let segments = plan(
            &text,
            Encoding::Ucs2,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        let units: Vec<usize> = segments
            .iter()
            .map(|segment| segment.user_data.len() >> 1_u32)
            .collect();
        assert_eq!(
            units,
            vec![67, 38],
            "the family prefix plus 62 marks must fill the 67-unit segment"
        );
        let joined: Vec<u8> = segments
            .iter()
            .flat_map(|segment| segment.user_data.iter().copied())
            .collect();
        assert_eq!(
            decode_utf16be(&joined)?,
            text,
            "the join must reproduce the input"
        );
        Ok(())
    }

    /// Pins the `max_segments` overflow: `TooLong` with the needed count.
    /// 483 chars at the UDH8 capacity of 153 septets need 4 segments.
    ///
    /// # Panics
    ///
    /// Fails if the overflow stops erroring.
    #[test]
    fn max_segments_exceeded_errors() {
        let text = "a".repeat(483);
        let Err(SegmentError::TooLong {
            segments_needed,
            max_segments: configured_max,
        }) = plan_segments(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            2,
        )
        else {
            assert!(
                plan_segments(
                    &text,
                    Encoding::Gsm7Unpacked,
                    ConcatMode::Udh8,
                    ConcatRef::Eight(0x01),
                    2,
                )
                .is_err(),
                "4 segments over a max of 2 must be TooLong"
            );
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
        assert_eq!(segments_needed, 4, "the needed count must be reported");
        assert_eq!(configured_max, 2, "the configured max must be reported");
    }

    /// Pins the UDH bytes of the planned segments (IEI `0x00`).
    ///
    /// # Panics
    ///
    /// Fails if the UDH changes.
    #[test]
    fn udh_is_attached_per_segment() {
        let text = "a".repeat(161);
        let segments = plan(
            &text,
            Encoding::Gsm7Unpacked,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x2A),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let (first_pair, second_pair) = segments.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let first_udh = udh_of(first_seg);
        assert_eq!(
            encode(first_udh),
            vec![IEI_CONCAT_8BIT, 0x03, 0x2A, 0x02, 0x01],
            "the first segment UDH must carry ref 0x2A, total 2, seq 1"
        );
        let second_udh = udh_of(second_seg);
        assert_eq!(
            encode(second_udh),
            vec![IEI_CONCAT_8BIT, 0x03, 0x2A, 0x02, 0x02],
            "the second segment UDH must carry seq 2"
        );
    }

    /// Pins the capacities of §R5.3.
    ///
    /// # Panics
    ///
    /// Fails if a capacity changes.
    #[test]
    fn capacities_golden() {
        assert_eq!(capacity_for(Encoding::Gsm7Unpacked, ConcatMode::None), 160);
        assert_eq!(capacity_for(Encoding::Gsm7Packed, ConcatMode::None), 160);
        assert_eq!(capacity_for(Encoding::Gsm7Unpacked, ConcatMode::Udh8), 153);
        assert_eq!(capacity_for(Encoding::Gsm7Unpacked, ConcatMode::Udh16), 152);
        assert_eq!(capacity_for(Encoding::Ucs2, ConcatMode::None), 70);
        assert_eq!(capacity_for(Encoding::Ucs2, ConcatMode::Udh8), 67);
        assert_eq!(capacity_for(Encoding::Ucs2, ConcatMode::Udh16), 66);
        assert_eq!(capacity_for(Encoding::Ucs2, ConcatMode::Sar), 70);
        assert_eq!(capacity_for(Encoding::Ucs2, ConcatMode::Payload), 70);
    }

    /// Pins the packed encoding: the golden 161-char split packs to 134
    /// octets in the first segment (153 septets = 1071 bits, one fill bit).
    ///
    /// The second segment carries 8 octets: 8 septets = 56 bits plus 1 fill
    /// bit = 57 bits, which need 8 octets; 7 would hold only 56. The old
    /// expectation of 7 octets belonged to the mistake of appending the fill
    /// bits after the last septet.
    ///
    /// # Panics
    ///
    /// Fails if the packed encoding changes.
    #[test]
    fn packed_161_golden() {
        let text = "a".repeat(161);
        let segments = plan(
            &text,
            Encoding::Gsm7Packed,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let (first_pair, second_pair) = segments.split_at(1);
        let (first_seg, _) = first_pair.split_first().unwrap_or_else(|| {
            assert!(!first_pair.is_empty(), "first segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        let (second_seg, _) = second_pair.split_first().unwrap_or_else(|| {
            assert!(!second_pair.is_empty(), "second segment");
            #[expect(clippy::unreachable, reason = "the assert above always fails")]
            {
                unreachable!()
            }
        });
        assert_eq!(
            first_seg.user_data.len(),
            134,
            "153 septets pack to 134 octets"
        );
        assert_eq!(
            second_seg.user_data.len(),
            8,
            "8 septets + 1 fill bit = 57 bits pack to 8 octets"
        );
    }

    /// Pins the packed UDH8 split of 161 x 'a': the first segment carries
    /// 134 octets whose 153 septets unpack to 153 x 'a', the second 8
    /// octets whose 8 septets unpack to 8 x 'a'.
    ///
    /// # Panics
    ///
    /// Fails if the packed UDH8 split changes.
    #[test]
    fn packed_udh8_split_unpacks() -> Result<(), Box<dyn Error>> {
        let text = "a".repeat(161);
        let segments = plan(
            &text,
            Encoding::Gsm7Packed,
            ConcatMode::Udh8,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 2, "the text must split into two");
        let (first_pair, second_pair) = segments.split_at(1);
        let Some((first_seg, _)) = first_pair.split_first() else {
            assert!(!first_pair.is_empty(), "first segment");
            return Ok(());
        };
        let Some((second_seg, _)) = second_pair.split_first() else {
            assert!(!second_pair.is_empty(), "second segment");
            return Ok(());
        };
        assert_eq!(
            first_seg.user_data.len(),
            134,
            "the first segment must carry 134 octets"
        );
        let first_unpacked =
            unpack(&first_seg.user_data, 1_u32, 153).ok_or("the first segment must unpack")?;
        assert_eq!(
            first_unpacked,
            vec![b'a'; 153],
            "the first segment must unpack to 153 x 'a'"
        );
        assert_eq!(
            second_seg.user_data.len(),
            8,
            "the second segment must carry 8 octets"
        );
        let second_unpacked =
            unpack(&second_seg.user_data, 1_u32, 8).ok_or("the second segment must unpack")?;
        assert_eq!(
            second_unpacked,
            vec![b'a'; 8],
            "the second segment must unpack to 8 x 'a'"
        );
        Ok(())
    }

    /// Pins that 'Hello' as a single packed segment equals `pack(.., 0)`:
    /// without a UDH the septets start on the octet boundary.
    ///
    /// # Panics
    ///
    /// Fails if the no-UDH packed encoding changes.
    #[test]
    fn packed_hello_single_segment_no_fill() -> Result<(), Box<dyn Error>> {
        let segments = plan(
            "Hello",
            Encoding::Gsm7Packed,
            ConcatMode::None,
            ConcatRef::Eight(0x01),
            6,
        );
        assert_eq!(segments.len(), 1, "'Hello' must stay one segment");
        let (first_pair, _) = segments.split_at(1);
        let Some((first_seg, _)) = first_pair.split_first() else {
            assert!(!first_pair.is_empty(), "first segment");
            return Ok(());
        };
        let septets = septet_len("Hello").ok_or("'Hello' must be 5 septets")?;
        let expected = pack(&encode_unpacked("Hello"), 0_u32);
        assert_eq!(septets, 5, "'Hello' must be 5 septets");
        assert_eq!(
            first_seg.user_data, expected,
            "'Hello' packed without a UDH must equal pack(.., 0)"
        );
        Ok(())
    }

    /// Pins the non-encodable error for Cyrillic in a GSM encoding.
    ///
    /// # Panics
    ///
    /// Fails if Cyrillic stops erroring.
    #[test]
    fn gsm_cyrillic_errors() {
        let Err(SegmentError::NotEncodable {
            ch,
            code: _,
            encoding: _,
        }) = plan_segments(
            "a\u{043F}",
            Encoding::Gsm7Unpacked,
            ConcatMode::None,
            ConcatRef::Eight(0x01),
            6,
        )
        else {
            assert!(
                plan_segments(
                    "a\u{043F}",
                    Encoding::Gsm7Unpacked,
                    ConcatMode::None,
                    ConcatRef::Eight(0x01),
                    6,
                )
                .is_err(),
                "Cyrillic in GSM must be NotEncodable"
            );
            #[expect(clippy::unreachable, reason = "the let-else returns")]
            {
                unreachable!()
            }
        };
        assert_eq!(ch, '\u{043F}', "the offending char must be reported");
    }

    proptest! {
        /// Pins that the concatenation of the segment texts reproduces the
        /// input for ASCII-only text.
        #[test]
        fn ascii_concatenation_equals_input(
            text in "[a-zA-Z0-9 ]{0,400}",
            concat in prop_oneof![
                Just(ConcatMode::None),
                Just(ConcatMode::Udh8),
                Just(ConcatMode::Udh16),
            ],
        ) {
            let segments = plan_segments(
                &text,
                Encoding::Gsm7Unpacked,
                concat,
                ConcatRef::Eight(0x01),
                255,
            )
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let joined: String = segments
                .iter()
                .map(|segment| decode_unpacked(&segment.user_data))
                .collect();
            prop_assert_eq!(joined, text, "the join must reproduce the input");
        }

        /// Pins that every planned segment stays within its capacity.
        #[test]
        fn every_segment_within_capacity(
            text in "[a-zA-Z0-9 ]{0,400}",
            concat in prop_oneof![
                Just(ConcatMode::None),
                Just(ConcatMode::Udh8),
                Just(ConcatMode::Udh16),
            ],
        ) {
            let segments = plan_segments(
                &text,
                Encoding::Gsm7Unpacked,
                concat,
                ConcatRef::Eight(0x01),
                255,
            )
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            // A single segment carries the full 160 septets (no UDH);
            // otherwise the UDH capacity of the mode applies.
            let capacity = if segments.len() == 1 {
                160
            } else {
                capacity_for(Encoding::Gsm7Unpacked, concat)
            };
            for segment in &segments {
                let septets = decode_unpacked(&segment.user_data);
                prop_assert!(
                    septet_len(&septets) <= Some(capacity),
                    "segment of {} septets exceeds capacity {capacity}",
                    septets.len()
                );
            }
        }

        /// Pins that the segment count is minimal for ASCII-only text:
        /// `ceil(septets / capacity)`.
        #[test]
        fn segment_count_minimal_for_ascii(
            text in "[a-zA-Z0-9 ]{0,400}",
            concat in prop_oneof![
                Just(ConcatMode::None),
                Just(ConcatMode::Udh8),
                Just(ConcatMode::Udh16),
            ],
        ) {
            let segments = plan_segments(
                &text,
                Encoding::Gsm7Unpacked,
                concat,
                ConcatRef::Eight(0x01),
                255,
            )
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let septets = text.len();
            // A text that fits one segment (160 septets) is planned without
            // a UDH; otherwise the UDH capacity of the mode applies.
            let expected = if septets <= 160 {
                septets.min(1)
            } else {
                septets.div_ceil(capacity_for(Encoding::Gsm7Unpacked, concat))
            };
            prop_assert_eq!(
                segments.len(),
                expected,
                "segment count must be minimal for ASCII"
            );
        }
    }

    /// Pins that a wide cluster falls apart into scalars, and that only the
    /// GSM alphabet keeps an `ESC` with the character behind it.
    ///
    /// # Panics
    ///
    /// Fails when a cluster falls apart in another way.
    #[test]
    fn a_wide_cluster_keeps_only_escape_pairs_together() {
        let scalars = |text: &str| text.chars().map(Cluster::Scalar).collect::<Vec<_>>();
        let plain = Cluster::Grapheme("ab".to_owned());
        let escaped = Cluster::Grapheme("a\u{1b}eb".to_owned());
        for encoding in [Encoding::Gsm7Unpacked, Encoding::Ucs2] {
            assert_eq!(
                split_cluster(&plain, encoding),
                scalars("ab"),
                "{encoding:?}"
            );
        }
        assert_eq!(
            split_cluster(&escaped, Encoding::Gsm7Unpacked),
            vec![
                Cluster::Scalar('a'),
                Cluster::Grapheme("\u{1b}e".to_owned()),
                Cluster::Scalar('b'),
            ],
            "the escape pair stays together"
        );
        assert_eq!(
            split_cluster(&escaped, Encoding::Ucs2),
            scalars("a\u{1b}eb"),
            "UCS-2 has no escape pairs"
        );
    }
}
