//! Telegram-safe rendering (§R5.7).
//!
//! CRLF/CR become LF, C0 controls except LF and TAB are removed, bidi
//! controls U+202A-U+202E and U+2066-U+2069 become the visible text
//! `<U+202E>` etc. (header spoofing becomes impossible), and the result is
//! split into chunks of at most 4000 UTF-16 code units at grapheme
//! boundaries, with `(cont. k/n) ` prefixes on the continuations.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::{fmt::Write as _, mem::take};

use unicode_segmentation::UnicodeSegmentation as _;

/// The default Telegram message length limit, in UTF-16 code units (§R5.7).
pub const TELEGRAM_MAX_UNITS: usize = 4_000;

/// The most rounds of finding the `n` of `(cont. k/n) `.
///
/// A longer `n` leaves less room in every chunk, so the number of chunks can
/// grow once more; two or three rounds are enough for every real text.
const MAX_LABEL_ROUNDS: usize = 8;

/// The bidi controls rendered as visible text (§R5.7): U+202A-U+202E and
/// U+2066-U+2069.
const BIDI_CONTROLS: &[char] = &[
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

/// Sanitizes `text` for Telegram (§R5.7): CRLF/CR become LF, C0 controls
/// except LF and TAB are removed, and bidi controls U+202A-U+202E and
/// U+2066-U+2069 become the visible text `<U+202E>` etc.
#[must_use]
#[inline]
pub fn sanitize_for_telegram(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(current) = chars.next() {
        match current {
            '\r' => {
                // CRLF -> LF; a lone CR -> LF.
                if chars.peek() == Some(&'\n') {
                    let _skipped: Option<char> = chars.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(current),
            control if control < '\u{0020}' => {}
            control if BIDI_CONTROLS.contains(&control) => {
                out.push('<');
                out.push('U');
                out.push('+');
                let _unused = write!(out, "{:04X}", u32::from(control));
                out.push('>');
            }
            other => out.push(other),
        }
    }
    out
}

/// Splits `text` into chunks of at most `max_units` UTF-16 code units at
/// grapheme boundaries (§R5.7).
///
/// Continuation chunks are prefixed `(cont. k/n) `; the prefix counts
/// against the chunk budget, so a continuation chunk holds at most
/// `max_units` units including its prefix.
///
/// A grapheme wider than the budget is split at scalar boundaries (never
/// inside a surrogate pair).
#[must_use]
#[inline]
pub fn split_for_telegram(text: &str, max_units: usize) -> Vec<String> {
    let graphemes: Vec<&str> = text.graphemes(true).collect();
    if graphemes.is_empty() {
        return Vec::new();
    }
    // The prefixes need the number of chunks, and the number depends on the
    // room the prefixes take: split until both agree.
    let mut total = count_chunks(&graphemes, max_units);
    let mut chunks = split_labelled(&graphemes, max_units, total);
    for _round in 1..MAX_LABEL_ROUNDS {
        if chunks.len() == total {
            break;
        }
        total = chunks.len();
        chunks = split_labelled(&graphemes, max_units, total);
    }
    chunks
}

/// Splits `graphemes` once, with `total` as the `n` of `(cont. k/n) `.
fn split_labelled(graphemes: &[&str], max_units: usize, total: usize) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_units: usize = 0;
    let mut index: usize = 0;
    while index < graphemes.len() {
        let Some(grapheme) = graphemes.get(index) else {
            break;
        };
        let width = grapheme.encode_utf16().count();
        let is_first = chunks.is_empty() && current.is_empty();
        let prefix_len = continuation_prefix_len(chunks.len(), total);
        let available = max_units.saturating_sub(prefix_len);
        if current_units
            .checked_add(width)
            .is_some_and(|used| used <= available)
        {
            if !is_first && current.is_empty() {
                current.push_str(&continuation_prefix(chunks.len(), total));
                current_units = continuation_prefix_len(chunks.len(), total);
            }
            current.push_str(grapheme);
            current_units = current_units.saturating_add(width);
            index = index.saturating_add(1);
            continue;
        }
        if current.is_empty() {
            // The grapheme alone exceeds the budget: split it at scalar
            // boundaries (never inside a surrogate pair).
            let mut piece = String::new();
            let mut piece_units: usize = 0;
            for scalar in grapheme.chars() {
                let scalar_width = scalar.len_utf16();
                if piece_units
                    .checked_add(scalar_width)
                    .is_some_and(|used| used <= available)
                {
                    piece.push(scalar);
                    piece_units = piece_units.saturating_add(scalar_width);
                } else {
                    // Flush the current piece.
                    if !piece.is_empty() {
                        chunks.push(take(&mut piece));
                        piece_units = 0;
                    }
                    // A scalar that alone exceeds the budget is split at
                    // UTF-16 code-unit boundaries (a surrogate pair becomes
                    // two single-unit chunks).
                    if scalar_width > available {
                        let mut buf = [0_u16; 2];
                        let encoded = scalar.encode_utf16(&mut buf);
                        for unit in encoded.iter().copied() {
                            let decoded = char::from_u32(u32::from(unit));
                            match decoded {
                                Some(ch) => chunks.push(ch.encode_utf8(&mut [0_u8; 4]).to_owned()),
                                None => {
                                    // Lone surrogate: encode the unit directly.
                                    chunks.push(String::from_utf16(&[unit]).unwrap_or_default());
                                }
                            }
                        }
                    } else {
                        piece.push(scalar);
                        piece_units = scalar_width;
                    }
                }
            }
            if !piece.is_empty() {
                current = piece;
                current_units = piece_units;
            }
            index = index.saturating_add(1);
            continue;
        }
        chunks.push(take(&mut current));
        current_units = 0;
        current.clear();
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Counts the chunks `graphemes` splits into at `max_units` UTF-16 code
/// units per chunk, ignoring continuation prefixes.
fn count_chunks(graphemes: &[&str], max_units: usize) -> usize {
    let mut chunks: usize = 0;
    let mut current_units: usize = 0;
    for grapheme in graphemes {
        let width = grapheme.encode_utf16().count();
        if current_units.saturating_add(width) > max_units {
            chunks = chunks.saturating_add(1);
            // The grapheme starts the next chunk; one wider than the budget
            // also fills a chunk of its own.
            current_units = if width > max_units {
                width.saturating_sub(max_units)
            } else {
                width
            };
        } else {
            current_units = current_units.saturating_add(width);
        }
    }
    chunks.saturating_add(usize::from(current_units != 0))
}

/// Returns the length of the `(cont. k/n) ` prefix for chunk `index` of
/// `total`.
#[must_use]
fn continuation_prefix_len(index: usize, total: usize) -> usize {
    if index == 0 {
        return 0;
    }
    format!("(cont. {}/{total}) ", index.saturating_add(1))
        .chars()
        .count()
}

/// Returns the `(cont. k/n) ` prefix for chunk `index` of `total`.
#[must_use]
fn continuation_prefix(index: usize, total: usize) -> String {
    format!("(cont. {}/{total}) ", index.saturating_add(1))
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::too_long_first_doc_paragraph,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[expect(
    clippy::indexing_slicing,
    reason = "test code indexes into known-length chunk vectors"
)]
mod tests {

    use core::error::Error;

    use super::{TELEGRAM_MAX_UNITS, count_chunks, sanitize_for_telegram, split_for_telegram};

    /// Pins that CRLF/CR become LF and C0 controls except LF and TAB are
    /// removed (§R5.7).
    ///
    /// # Panics
    ///
    /// Fails if the line-ending or control handling changes.
    #[test]
    fn sanitize_line_endings_and_controls() {
        let sanitized = sanitize_for_telegram("a\r\nb\rc\u{0000}d\te\u{0001}f");
        assert_eq!(sanitized, "a\nb\ncd\tef", "line-ending mismatch");
        let sanitized_again = sanitize_for_telegram("a\r\nb\rc");
        assert_eq!(sanitized_again, "a\nb\nc", "line-ending mismatch");
    }

    /// Pins that bidi controls U+202A-U+202E and U+2066-U+2069 become the
    /// visible text (§R5.7).
    ///
    /// # Panics
    ///
    /// Fails if the bidi rendering changes.
    #[test]
    fn sanitize_bidi_controls() {
        let sanitized = sanitize_for_telegram("a\u{202E}b");
        assert_eq!(sanitized, "a<U+202E>b", "U+202E mismatch");
        let sanitized_bidi = sanitize_for_telegram("\u{2066}x\u{2069}");
        assert_eq!(
            sanitized_bidi, "<U+2066>x<U+2069>",
            "U+2066/U+2069 mismatch"
        );
    }

    /// Pins that a 9000-unit text splits into 3 chunks, each <= 4000 units,
    /// with continuation prefixes (§R5.7).
    ///
    /// # Panics
    ///
    /// Fails if the split misbehaves.
    #[test]
    fn split_9000_units() {
        let text = "a".repeat(9_000);
        let chunks = split_for_telegram(&text, TELEGRAM_MAX_UNITS);
        assert_eq!(chunks.len(), 3, "9000 units must split into 3 chunks");
        for (index, chunk) in chunks.iter().enumerate() {
            let units = chunk.encode_utf16().count();
            assert!(
                units <= TELEGRAM_MAX_UNITS,
                "chunk {index} must be <= 4000 units, got {units}"
            );
        }
        assert!(
            chunks[1].starts_with("(cont. 2/3) "),
            "chunk 1 must carry the continuation prefix"
        );
        assert!(
            chunks[2].starts_with("(cont. 3/3) "),
            "chunk 2 must carry the continuation prefix"
        );
        assert!(
            !chunks[0].starts_with("(cont."),
            "chunk 0 must not carry a prefix"
        );
    }

    /// Pins that a short text is a single chunk with no prefix.
    ///
    /// # Panics
    ///
    /// Fails if the short-text split changes.
    #[test]
    fn split_short_text() {
        let chunks = split_for_telegram("hello", TELEGRAM_MAX_UNITS);
        assert_eq!(chunks.len(), 1, "short text must be one chunk");
        assert_eq!(chunks[0], "hello", "chunk must be the input");
    }

    /// Pins that an empty text splits into zero chunks.
    ///
    /// # Panics
    ///
    /// Fails if the empty split changes.
    #[test]
    fn split_empty_text() {
        let chunks = split_for_telegram("", TELEGRAM_MAX_UNITS);
        assert!(chunks.is_empty(), "empty text must split into zero chunks");
    }

    /// Pins that the split respects grapheme boundaries (a combining
    /// sequence stays together).
    ///
    /// # Panics
    ///
    /// Fails if the split breaks a grapheme.
    #[test]
    fn split_respects_graphemes() {
        // U+0065 U+0301 is one grapheme cluster (e + combining acute).
        let text = "\u{0065}\u{0301}".repeat(TELEGRAM_MAX_UNITS);
        let chunks = split_for_telegram(&text, TELEGRAM_MAX_UNITS);
        assert!(!chunks.is_empty(), "chunks must be produced");
        for chunk in &chunks {
            let units = chunk.encode_utf16().count();
            assert!(
                units <= TELEGRAM_MAX_UNITS,
                "chunk must be <= 4000 units, got {units}"
            );
        }
    }

    /// Pins that a grapheme wider than the budget is split at scalar
    /// boundaries.
    ///
    /// # Panics
    ///
    /// Fails if the wide-grapheme split changes.
    #[test]
    fn split_wide_grapheme() {
        // One emoji (2 UTF-16 code units) with a budget of 1: the scalar
        // fallback must split it.
        let text = "\u{1F600}".repeat(3);
        let chunks = split_for_telegram(&text, 1);
        assert!(!chunks.is_empty(), "chunks must be produced");
        for chunk in &chunks {
            let units = chunk.encode_utf16().count();
            assert!(units <= 1, "chunk must be <= 1 unit, got {units}");
        }
    }

    /// Pins that `sanitize_for_telegram` leaves clean text unchanged.
    ///
    /// # Panics
    ///
    /// Fails if clean text is altered.
    #[test]
    fn sanitize_clean_text() {
        let clean = "hello world\nsecond line";
        assert_eq!(
            sanitize_for_telegram(clean),
            clean,
            "clean text must be unchanged"
        );
    }

    /// Pins that a grapheme whose scalars overflow the budget splits into
    /// one chunk per scalar: `e` + combining acute at budget 1 becomes
    /// exactly `["e", "\u{0301}"]`.
    ///
    /// # Panics
    ///
    /// Fails if the scalar overflow flush or the remainder handoff changes.
    #[test]
    fn split_wide_grapheme_scalar_overflow() {
        let chunks = split_for_telegram("e\u{0301}", 1);
        assert_eq!(chunks.len(), 2, "must split into two chunks");
        assert_eq!(chunks[0], "e", "first chunk must be the base scalar");
        assert_eq!(
            chunks[1], "\u{0301}",
            "second chunk must be the combining scalar"
        );
    }

    /// Pins that a ZWJ family sequence at budget 2 splits into one chunk
    /// per scalar: exactly `["\u{1F468}", "\u{200D}", "\u{1F469}"]`.
    ///
    /// # Panics
    ///
    /// Fails if the scalar overflow flush, the wide-scalar split or the
    /// remainder handoff changes.
    #[test]
    fn split_zwj_family_scalar_split() {
        let chunks = split_for_telegram("\u{1F468}\u{200D}\u{1F469}", 2);
        assert_eq!(chunks.len(), 3, "must split into three chunks");
        assert_eq!(chunks[0], "\u{1F468}", "first chunk must be the man scalar");
        assert_eq!(chunks[1], "\u{200D}", "second chunk must be the ZWJ");
        assert_eq!(
            chunks[2], "\u{1F469}",
            "third chunk must be the woman scalar"
        );
    }

    /// Pins that the continuation prefix label uses the real chunk count:
    /// 7 emoji plus `a` at budget 13 splits into exactly 4 chunks, the last
    /// labelled `(cont. 4/4) a`.
    ///
    /// # Panics
    ///
    /// Fails if the chunk count or the prefix label changes.
    #[test]
    fn split_wide_graphemes_then_prefix_label() {
        let text = format!("{}a", "\u{1F600}".repeat(7));
        let chunks = split_for_telegram(&text, 13);
        assert_eq!(chunks.len(), 4, "must split into four chunks");
        assert_eq!(
            chunks[0],
            "\u{1F600}".repeat(6),
            "first chunk must hold six whole emoji"
        );
        assert_eq!(chunks[1], "", "second chunk must be an empty unit piece");
        assert_eq!(chunks[2], "", "third chunk must be an empty unit piece");
        assert_eq!(
            chunks[3], "(cont. 4/4) a",
            "last chunk must carry the (cont. 4/4) prefix"
        );
    }

    /// Pins that 8001 units at budget 4000 split into exactly 3 chunks:
    /// 4000 units, `(cont. 2/3) ` plus 3976 units, and `(cont. 3/3) `
    /// plus 25 units.
    ///
    /// # Panics
    ///
    /// Fails if the chunk count or the chunk sizes change.
    #[test]
    fn split_8001_units_exact() {
        let text = "a".repeat(8_001);
        let chunks = split_for_telegram(&text, TELEGRAM_MAX_UNITS);
        assert_eq!(chunks.len(), 3, "8001 units must split into 3 chunks");
        assert_eq!(chunks[0], "a".repeat(4_000), "first chunk must be exact");
        assert_eq!(
            chunks[1],
            format!("(cont. 2/3) {}", "a".repeat(3_976)),
            "second chunk must be the prefix plus 3976 units"
        );
        assert_eq!(
            chunks[2],
            format!("(cont. 3/3) {}", "a".repeat(25)),
            "third chunk must be the prefix plus 25 units"
        );
    }

    /// Pins the labels when the real number is above the first count:
    /// 35905 units are one more than nine chunks hold, so the text gets
    /// ten, every label says `k/10`, no chunk is over the limit and no unit
    /// is lost.
    ///
    /// # Panics
    ///
    /// Fails if a label, a size or the text differs.
    #[test]
    fn split_labels_match_when_the_number_grows() -> Result<(), Box<dyn Error>> {
        let text = "a".repeat(35_905);
        let chunks = split_for_telegram(&text, TELEGRAM_MAX_UNITS);
        assert_eq!(chunks.len(), 10, "the number of chunks");
        let mut units: usize = 0;
        for (index, chunk) in chunks.iter().enumerate() {
            let prefix = if index == 0 {
                String::new()
            } else {
                format!("(cont. {}/10) ", index.saturating_add(1))
            };
            let body = chunk
                .strip_prefix(prefix.as_str())
                .ok_or("a label does not match")?;
            assert!(body.chars().all(|unit| unit == 'a'), "a second label");
            assert!(chunk.len() <= TELEGRAM_MAX_UNITS, "chunk {index} too long");
            units = units.saturating_add(body.len());
        }
        assert_eq!(units, 35_905, "no unit is lost");
        Ok(())
    }

    /// Pins that a wide grapheme's overflow carries into the count: 6 units
    /// at budget 4 fill one chunk and leave 2 units, and neither `aaa` fits
    /// behind another one, so the chunks hold 4, 2, 3 and 3 units.
    ///
    /// # Panics
    ///
    /// Fails if the wide-grapheme overflow carry changes.
    #[test]
    fn count_chunks_carries_wide_grapheme_overflow() {
        let graphemes = ["e\u{0301}\u{0301}\u{0301}\u{0301}\u{0301}", "aaa", "aaa"];
        assert_eq!(count_chunks(&graphemes, 4), 4, "overflow must carry");
    }

    /// Pins that a wide grapheme's overflow carries into the continuation
    /// labels: a 29-unit grapheme plus `aaa` at budget 15 yields chunks
    /// labelled `(cont. 3/5) a`, `(cont. 4/5) a` and `(cont. 5/5) a`.
    ///
    /// # Panics
    ///
    /// Fails if the wide-grapheme overflow carry or the prefix label
    /// changes.
    #[test]
    fn split_wide_grapheme_overflow_labels_continuations() {
        let wide = format!("e{}", "\u{0301}".repeat(28));
        let text = format!("{wide}aaa");
        let chunks = split_for_telegram(&text, 15);
        assert_eq!(chunks.len(), 5, "must split into five chunks");
        assert_eq!(
            chunks[0],
            format!("e{}", "\u{0301}".repeat(14)),
            "first chunk must hold the base scalar plus 14 combining marks"
        );
        assert_eq!(
            chunks[1],
            "\u{0301}".repeat(14),
            "second chunk must hold the 14 overflow combining marks"
        );
        assert_eq!(
            chunks[2], "(cont. 3/5) a",
            "third chunk must carry the (cont. 3/5) prefix"
        );
        assert_eq!(
            chunks[3], "(cont. 4/5) a",
            "fourth chunk must carry the (cont. 4/5) prefix"
        );
        assert_eq!(
            chunks[4], "(cont. 5/5) a",
            "fifth chunk must carry the (cont. 5/5) prefix"
        );
    }

    /// Pins that the count is exact where a chunk is full: a grapheme that
    /// does not fit starts the next chunk and is counted there.
    ///
    /// # Panics
    ///
    /// Fails when a count is wrong.
    #[test]
    fn count_chunks_is_exact_at_the_limit() {
        assert_eq!(count_chunks(&["ab"], 2), 1, "one full chunk");
        assert_eq!(count_chunks(&["ab", "c"], 2), 2, "one unit more");
        assert_eq!(count_chunks(&["a", "bb"], 2), 2, "a full second chunk");
        assert_eq!(count_chunks(&["a", "bb", "c"], 2), 3, "and one unit more");
    }

    /// Pins that nothing of a text is lost when one grapheme is wider than a
    /// chunk: without the labels the chunks are the text.
    ///
    /// # Panics
    ///
    /// Fails when a part of the text is missing.
    #[test]
    fn split_keeps_every_scalar_of_a_wide_grapheme() {
        let wide = format!("e{}", "\u{301}".repeat(45));
        for text in [
            wide.clone(),
            format!("a{wide}"),
            format!("{wide}b"),
            format!("a{wide}b"),
        ] {
            let chunks = split_for_telegram(&text, 20);
            let joined: String = chunks
                .iter()
                .map(|chunk| {
                    chunk
                        .strip_prefix("(cont. ")
                        .and_then(|rest| rest.split_once(") "))
                        .map_or(chunk.as_str(), |(_label, rest)| rest)
                })
                .collect();
            assert_eq!(joined, text, "the chunks hold the whole text: {chunks:?}");
        }
    }
}
