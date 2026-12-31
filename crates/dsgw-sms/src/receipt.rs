//! SMSC delivery-receipt parsing (§R4.12, SMPP v3.4 Appendix B).
//!
//! The receipt text is vendor-specific; the parser is tolerant: keys are
//! case-insensitive, unknown keys are ignored, missing keys are allowed.
//! The state is mapped from the `message_state` TLV when present, else from
//! the `stat:` text.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

/// The SMPP `message_state` TLV values (S5 section 4.8.4.37, Table 4-50).
///
/// The values are the raw octet of the TLV; any other value maps to
/// [`ReceiptState::ReportUnknown`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum MessageState {
    /// `0` SCHEDULED (intermediate).
    Scheduled,
    /// `1` ENROUTE (intermediate).
    Enroute,
    /// `2` DELIVERED (final).
    Delivered,
    /// `3` EXPIRED (final).
    Expired,
    /// `4` DELETED (final).
    Deleted,
    /// `5` UNDELIVERABLE (final).
    Undeliverable,
    /// `6` ACCEPTED (intermediate, F5).
    Accepted,
    /// `7` UNKNOWN (intermediate).
    Unknown,
    /// `8` REJECTED (final).
    Rejected,
    /// `9` SKIPPED (final).
    Skipped,
    /// Any other value.
    Other(u8),
}

impl MessageState {
    /// Maps a raw `message_state` octet onto a [`MessageState`].
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Scheduled,
            1 => Self::Enroute,
            2 => Self::Delivered,
            3 => Self::Expired,
            4 => Self::Deleted,
            5 => Self::Undeliverable,
            6 => Self::Accepted,
            7 => Self::Unknown,
            8 => Self::Rejected,
            9 => Self::Skipped,
            other => Self::Other(other),
        }
    }

    /// The raw `message_state` octet.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Scheduled => 0,
            Self::Enroute => 1,
            Self::Delivered => 2,
            Self::Expired => 3,
            Self::Deleted => 4,
            Self::Undeliverable => 5,
            Self::Accepted => 6,
            Self::Unknown => 7,
            Self::Rejected => 8,
            Self::Skipped => 9,
            Self::Other(raw) => raw,
        }
    }
}

/// The final or intermediate state of a delivered message (§R4.12).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ReceiptState {
    /// The message is accepted but not yet delivered (`ACCEPTD`, F5).
    Accepted,
    /// The message is en route inside the MC (`ENROUTE`).
    EnRoute,
    /// The message reached the destination (`DELIVRD`).
    Delivered,
    /// The message failed (`EXPIRED`, `DELETED`, `UNDELIV`, `REJECTD`,
    /// `SKIPPED`).
    Failed,
    /// The state is unknown or unrecognised (`UNKNOWN`, anything else).
    ReportUnknown,
}

/// A parsed SMSC delivery receipt (§R4.12, SMPP v3.4 Appendix B).
///
/// Every field is optional: the receipt format is vendor-specific, keys are
/// case-insensitive, unknown keys are ignored and missing keys are allowed.
#[derive(Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct Receipt {
    /// The `id:` value: the message id allocated by the SMSC.
    pub id: Option<String>,
    /// The `sub:` value: the number of submitted messages.
    pub sub: Option<String>,
    /// The `dlvrd:` value: the number of delivered messages.
    pub dlvrd: Option<String>,
    /// The `submit date:` value (`YYMMDDhhmm`, no timezone).
    pub submit_date: Option<String>,
    /// The `done date:` value (`YYMMDDhhmm`, no timezone).
    pub done_date: Option<String>,
    /// The `stat:` value: the final status text.
    pub stat: Option<String>,
    /// The `err:` value: the network or SMSC error code.
    pub err: Option<String>,
    /// The `text:` value: the first characters of the original message.
    pub text: Option<String>,
    /// The mapped state: the `message_state` TLV when present, else the
    /// `stat:` text.
    pub state: ReceiptState,
}

/// Manual: a receipt quotes the text of the SMS (§R11.3), so only the state is
/// shown.
impl Debug for Receipt {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receipt")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Receipt {
    /// Maps the `message_state` TLV onto a [`ReceiptState`] (§R4.12).
    #[must_use]
    #[inline]
    pub const fn state_from_message_state(state: MessageState) -> ReceiptState {
        match state {
            MessageState::Scheduled | MessageState::Enroute => ReceiptState::EnRoute,
            MessageState::Delivered => ReceiptState::Delivered,
            MessageState::Expired | MessageState::Deleted | MessageState::Undeliverable => {
                ReceiptState::Failed
            }
            MessageState::Accepted => ReceiptState::Accepted,
            MessageState::Unknown | MessageState::Other(_) => ReceiptState::ReportUnknown,
            MessageState::Rejected | MessageState::Skipped => ReceiptState::Failed,
        }
    }

    /// Maps a `stat:` text onto a [`ReceiptState`] (§R4.12).
    #[must_use]
    #[inline]
    pub fn state_from_stat(stat: &str) -> ReceiptState {
        match stat.to_ascii_uppercase().as_str() {
            "DELIVRD" => ReceiptState::Delivered,
            "ACCEPTD" => ReceiptState::Accepted,
            "ENROUTE" => ReceiptState::EnRoute,
            "EXPIRED" | "DELETED" | "UNDELIV" | "REJECTD" | "SKIPPED" => ReceiptState::Failed,
            _ => ReceiptState::ReportUnknown,
        }
    }
}

/// Parses an SMSC delivery-receipt text (§R4.12, SMPP v3.4 Appendix B).
///
/// Tokens are `id:`, `sub:`, `dlvrd:`, `submit date:`, `done date:`,
/// `stat:`, `err:`, `text:`. Keys are case-insensitive, unknown keys are
/// ignored, missing keys are allowed. The `text:` token runs to the end of
/// the input. The state is [`Receipt::state_from_stat`] of the `stat:` text
/// (the `message_state` TLV is applied by the caller when present).
#[must_use]
#[inline]
pub fn parse_receipt_text(input: &str) -> Receipt {
    let mut receipt = Receipt {
        id: None,
        sub: None,
        dlvrd: None,
        submit_date: None,
        done_date: None,
        stat: None,
        err: None,
        text: None,
        state: ReceiptState::ReportUnknown,
    };
    let mut open: Option<(&'static str, usize)> = None;
    let mut pos: usize = 0;
    while pos < input.len() {
        let Some(relative_colon) = input.get(pos..).unwrap_or_default().find(':') else {
            break;
        };
        let colon = pos.checked_add(relative_colon).unwrap_or(pos);
        let candidate = input.get(pos..colon).unwrap_or_default();
        let base = pos;
        let Some((key, value_start)) = known_key(candidate, base) else {
            // Unknown key: close the open token at the start of the
            // unknown key (the last whitespace-separated segment).
            if let Some((open_key, open_value_start)) = open {
                let value = input
                    .get(open_value_start..last_segment_start(candidate, base))
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                assign(&mut receipt, open_key, value);
                open = None;
            }
            pos = colon.saturating_add(1);
            continue;
        };
        if let Some((open_key, open_value_start)) = open {
            let value = input
                .get(open_value_start..colon.saturating_sub(key.len()))
                .unwrap_or_default()
                .trim()
                .to_owned();
            assign(&mut receipt, open_key, value);
        }
        open = Some((key, value_start));
        if key == "text" {
            // The text of the user runs to the end: a key inside it is text.
            break;
        }
        pos = value_start;
    }
    if let Some((open_key, open_value_start)) = open {
        let value = input
            .get(open_value_start..)
            .unwrap_or_default()
            .trim()
            .to_owned();
        assign(&mut receipt, open_key, value);
    }
    if let Some(stat) = receipt.stat.as_deref() {
        receipt.state = Receipt::state_from_stat(stat);
    }
    receipt
}

/// Maps one token key onto the receipt field it fills.
fn assign(receipt: &mut Receipt, key: &'static str, value: String) {
    match key {
        "id" => receipt.id = Some(value),
        "sub" => receipt.sub = Some(value),
        "dlvrd" => receipt.dlvrd = Some(value),
        "submit date" => receipt.submit_date = Some(value),
        "done date" => receipt.done_date = Some(value),
        "stat" => receipt.stat = Some(value),
        "err" => receipt.err = Some(value),
        "text" => receipt.text = Some(value),
        _ => {}
    }
}

/// Returns the absolute byte index where the last whitespace-separated
/// segment of `candidate` starts, given that `candidate` is the slice
/// `input[base..colon]`.
///
/// Used to close an open token at the start of an unknown key.
fn last_segment_start(candidate: &str, base: usize) -> usize {
    let trimmed = candidate.trim_end();
    let mut last_seg_start: Option<usize> = None;
    for (index, ch) in trimmed.char_indices() {
        if ch.is_whitespace() {
            last_seg_start = Some(index.checked_add(ch.len_utf8()).unwrap_or(index));
        }
    }
    let resolved = last_seg_start.unwrap_or(0_usize);
    base.checked_add(resolved).unwrap_or(base)
}

/// Recognises the key of the token whose colon sits at the end of
/// `candidate` (the text between the previous colon and this one).
///
/// The whole trimmed candidate is tried first (`submit date:`), then the
/// candidate is checked for a trailing known key after a word boundary
/// (`000 submit date:` → `submit date`), tolerant of unknown keys and
/// values in between. Returns the key and the byte index (relative to the
/// start of the input) where the token's value starts: the byte after the
/// colon.
fn known_key(candidate: &str, base: usize) -> Option<(&'static str, usize)> {
    let trimmed = candidate.trim();
    if let Some(key) = KNOWN_KEYS
        .iter()
        .find(|&&key| key.eq_ignore_ascii_case(trimmed))
    {
        return Some((key, value_start_index(candidate, base)));
    }
    let lower = trimmed.to_ascii_lowercase();
    for &key in KNOWN_KEYS {
        if !lower.ends_with(key) {
            continue;
        }
        let key_start = trimmed.len().saturating_sub(key.len());
        let boundary_ok = key_start == 0
            || trimmed
                .get(key_start.saturating_sub(1)..key_start)
                .is_some_and(|segment| segment.chars().next().is_some_and(char::is_whitespace));
        if boundary_ok {
            return Some((key, value_start_index(candidate, base)));
        }
    }
    None
}

/// The byte index where a token's value starts: the byte after the colon
/// that ends `candidate`, relative to the start of the input.
fn value_start_index(candidate: &str, base: usize) -> usize {
    base.checked_add(candidate.len())
        .and_then(|end| end.checked_add(1))
        .unwrap_or(base)
}

/// The receipt token keys (SMPP v3.4 Appendix B, Table B-1).
const KNOWN_KEYS: &[&str] = &[
    "id",
    "sub",
    "dlvrd",
    "submit date",
    "done date",
    "stat",
    "err",
    "text",
];

#[cfg(test)]
mod tests {

    use proptest::prelude::*;

    use super::{MessageState, Receipt, ReceiptState, parse_receipt_text};

    /// Pins the full Dinstar receipt: the id is the UUID and the state is
    /// `Accepted` (§R4.12, F5).
    ///
    /// # Panics
    ///
    /// Fails if the receipt misparses.
    #[test]
    fn parse_full_receipt() {
        let receipt = parse_receipt_text(
            "id:83dd046d-4125-499b-ae02-346c1f469917 sub:001 dlvrd:000 \
             submit date:1911130219 done date:1911130219 stat:ACCEPTD err:000 text:test",
        );
        assert_eq!(
            receipt.id.as_deref(),
            Some("83dd046d-4125-499b-ae02-346c1f469917"),
            "id mismatch"
        );
        assert_eq!(receipt.sub.as_deref(), Some("001"), "sub mismatch");
        assert_eq!(receipt.dlvrd.as_deref(), Some("000"), "dlvrd mismatch");
        assert_eq!(
            receipt.submit_date.as_deref(),
            Some("1911130219"),
            "submit date mismatch"
        );
        assert_eq!(
            receipt.done_date.as_deref(),
            Some("1911130219"),
            "done date mismatch"
        );
        assert_eq!(receipt.stat.as_deref(), Some("ACCEPTD"), "stat mismatch");
        assert_eq!(receipt.err.as_deref(), Some("000"), "err mismatch");
        assert_eq!(receipt.text.as_deref(), Some("test"), "text mismatch");
        assert_eq!(
            receipt.state,
            ReceiptState::Accepted,
            "ACCEPTD must map to Accepted"
        );
    }

    /// Pins the minimal receipt: `ID:ABC STAT:delivrd` maps to `Delivered`
    /// (§R4.12).
    ///
    /// # Panics
    ///
    /// Fails if the minimal receipt misparses.
    #[test]
    fn parse_minimal_receipt() {
        let receipt = parse_receipt_text("ID:ABC STAT:delivrd");
        assert_eq!(receipt.id.as_deref(), Some("ABC"), "id mismatch");
        assert_eq!(receipt.stat.as_deref(), Some("delivrd"), "stat mismatch");
        assert_eq!(
            receipt.state,
            ReceiptState::Delivered,
            "delivrd must map to Delivered"
        );
        assert!(receipt.sub.is_none(), "sub must be None");
        assert!(receipt.err.is_none(), "err must be None");
    }

    /// Pins the `message_state` TLV mapping (§R4.12, Table 4-50).
    ///
    /// # Panics
    ///
    /// Fails if the TLV mapping changes.
    #[test]
    fn message_state_mapping() {
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Delivered),
            ReceiptState::Delivered
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Accepted),
            ReceiptState::Accepted
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Enroute),
            ReceiptState::EnRoute
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Scheduled),
            ReceiptState::EnRoute
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Expired),
            ReceiptState::Failed
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Deleted),
            ReceiptState::Failed
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Undeliverable),
            ReceiptState::Failed
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Rejected),
            ReceiptState::Failed
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Skipped),
            ReceiptState::Failed
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Unknown),
            ReceiptState::ReportUnknown
        );
        assert_eq!(
            Receipt::state_from_message_state(MessageState::Other(42)),
            ReceiptState::ReportUnknown
        );
    }

    /// Pins the `stat:` text mapping (§R4.12).
    ///
    /// # Panics
    ///
    /// Fails if the stat mapping changes.
    #[test]
    fn stat_mapping() {
        assert_eq!(Receipt::state_from_stat("DELIVRD"), ReceiptState::Delivered);
        assert_eq!(Receipt::state_from_stat("ACCEPTD"), ReceiptState::Accepted);
        assert_eq!(Receipt::state_from_stat("ENROUTE"), ReceiptState::EnRoute);
        assert_eq!(Receipt::state_from_stat("EXPIRED"), ReceiptState::Failed);
        assert_eq!(Receipt::state_from_stat("DELETED"), ReceiptState::Failed);
        assert_eq!(Receipt::state_from_stat("UNDELIV"), ReceiptState::Failed);
        assert_eq!(Receipt::state_from_stat("REJECTD"), ReceiptState::Failed);
        assert_eq!(Receipt::state_from_stat("SKIPPED"), ReceiptState::Failed);
        assert_eq!(
            Receipt::state_from_stat("UNKNOWN"),
            ReceiptState::ReportUnknown
        );
        assert_eq!(
            Receipt::state_from_stat("WHATEVER"),
            ReceiptState::ReportUnknown
        );
    }

    /// Pins that keys are case-insensitive and unknown keys are ignored.
    ///
    /// # Panics
    ///
    /// Fails if the tolerance breaks.
    #[test]
    fn parse_tolerant_keys() {
        let receipt = parse_receipt_text("ID:xyz FOO:bar STAT:delivrd");
        assert_eq!(receipt.id.as_deref(), Some("xyz"), "id mismatch");
        assert_eq!(receipt.stat.as_deref(), Some("delivrd"), "stat mismatch");
        assert_eq!(
            receipt.state,
            ReceiptState::Delivered,
            "delivrd must map to Delivered"
        );
    }

    /// Pins that `MessageState::from_raw` and `raw` round-trip.
    ///
    /// # Panics
    ///
    /// Fails if the round-trip breaks.
    #[test]
    fn message_state_round_trip() {
        for raw in 0..=9_u8 {
            let state = MessageState::from_raw(raw);
            assert_eq!(state.raw(), raw, "round-trip mismatch for {raw}");
        }
        let other = MessageState::from_raw(42);
        assert_eq!(other, MessageState::Other(42), "Other must carry raw");
        assert_eq!(other.raw(), 42, "Other raw mismatch");
    }

    /// Pins that a receipt with no `stat:` maps to `ReportUnknown`.
    ///
    /// # Panics
    ///
    /// Fails if the default state changes.
    #[test]
    fn parse_missing_stat() {
        let receipt = parse_receipt_text("id:abc sub:001");
        assert_eq!(
            receipt.state,
            ReceiptState::ReportUnknown,
            "missing stat must be ReportUnknown"
        );
    }

    /// Pins that the `text:` token runs to the end of the input.
    ///
    /// # Panics
    ///
    /// Fails if the text token is truncated.
    #[test]
    fn parse_text_runs_to_end() {
        let receipt = parse_receipt_text("id:abc stat:delivrd text:hello world");
        assert_eq!(
            receipt.text.as_deref(),
            Some("hello world"),
            "text must run to the end"
        );
    }

    /// Pins that `Debug` of a [`Receipt`] shows the state only: every other
    /// field can hold a part of the message text (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if a field value appears in the `Debug` output.
    #[test]
    fn receipt_debug_shows_no_text() {
        let receipt = parse_receipt_text("id:abc stat:DELIVRD err:000 text:secret");
        assert_eq!(format!("{receipt:?}"), "Receipt { state: Delivered, .. }");
    }

    /// Pins that keys inside the `text:` value are text: the SMS of the user
    /// must not change the id, the state or the error of its own receipt.
    ///
    /// # Panics
    ///
    /// Fails if a key inside the text overwrites a field.
    #[test]
    fn parse_text_with_keys_changes_no_field() {
        let receipt =
            parse_receipt_text("id:abc stat:UNDELIV err:069 text:Id: 4711 stat:DELIVRD err:000");
        assert_eq!(receipt.id.as_deref(), Some("abc"), "id mismatch");
        assert_eq!(receipt.stat.as_deref(), Some("UNDELIV"), "stat mismatch");
        assert_eq!(receipt.state, ReceiptState::Failed, "state mismatch");
        assert_eq!(receipt.err.as_deref(), Some("069"), "err mismatch");
        assert_eq!(
            receipt.text.as_deref(),
            Some("Id: 4711 stat:DELIVRD err:000"),
            "the text must run to the end"
        );
    }

    /// Pins that a trailing known key needs a whitespace boundary: `Xstat:`
    /// is not the `stat:` key, so the receipt keeps `ReportUnknown` and the
    /// open `id:` token closes at the last segment.
    ///
    /// # Panics
    ///
    /// Fails if the boundary check changes.
    #[test]
    fn known_key_needs_whitespace_boundary() {
        let receipt = parse_receipt_text("id:abc Xstat:delivrd");
        assert_eq!(receipt.id.as_deref(), Some("abc"), "id mismatch");
        assert_eq!(receipt.stat.as_deref(), None, "Xstat must not be stat");
        assert_eq!(
            receipt.state,
            ReceiptState::ReportUnknown,
            "no stat must be ReportUnknown"
        );
    }

    /// Pins that an empty receipt parses to all-`None` fields.
    ///
    /// # Panics
    ///
    /// Fails if the empty parse changes.
    #[test]
    fn parse_empty() {
        let receipt = parse_receipt_text("");
        assert!(receipt.id.is_none(), "id must be None");
        assert!(receipt.stat.is_none(), "stat must be None");
        assert_eq!(
            receipt.state,
            ReceiptState::ReportUnknown,
            "empty must be ReportUnknown"
        );
    }

    /// Pins that spaces in front of a value do not cut its end when an
    /// unknown key follows: a shorter id would match no SMS.
    ///
    /// # Panics
    ///
    /// Fails if a value is cut.
    #[test]
    fn spaces_before_a_value_do_not_cut_it() {
        for text in ["id:ABC foo:1", "id: ABC foo:1", "id:   ABC foo:1"] {
            assert_eq!(
                parse_receipt_text(text).id.as_deref(),
                Some("ABC"),
                "{text}"
            );
        }
    }

    proptest! {
        /// Pins that every text is read without a panic, also one made of
        /// keys, colons, spaces and letters of several octets.
        #[test]
        fn any_text_is_read(
            text in ".{0,200}",
            parts in prop::collection::vec(
                prop::sample::select(vec![
                    "id", "sub", "submit date", "stat", "text", "foo", ":", " ", "\u{a0}",
                    "\u{436}", "DELIVRD", "1",
                ]),
                0..40,
            ),
        ) {
            for input in [text, parts.concat()] {
                let receipt = parse_receipt_text(&input);
                let expected = receipt
                    .stat
                    .as_deref()
                    .map_or(ReceiptState::ReportUnknown, Receipt::state_from_stat);
                prop_assert_eq!(receipt.state, expected);
            }
        }

        /// Pins that every value of a complete receipt is found, whatever
        /// stands in the text of the user and however many spaces there are.
        #[test]
        fn every_value_is_found(
            id in "[0-9a-zA-Z-]{1,36}",
            sub in "[0-9]{3}",
            date in "[0-9]{10}",
            stat in prop::sample::select(vec!["DELIVRD", "ACCEPTD", "UNDELIV"]),
            lead in " {0,4}",
            gap in " {1,3}",
            vendor in prop::sample::select(vec!["", "foo:1 ", "smsc:x y "]),
            text in "[a-z:]{1,20}",
        ) {
            let receipt = parse_receipt_text(&format!(
                "id:{lead}{id}{gap}{vendor}sub:{sub}{gap}dlvrd:{sub}{gap}submit date:{lead}{date} \
                 done date:{date}{gap}{vendor}stat:{lead}{stat}{gap}{vendor}err:{sub} text:{text}"
            ));
            prop_assert_eq!(receipt.id, Some(id));
            prop_assert_eq!(receipt.sub, Some(sub.clone()));
            prop_assert_eq!(receipt.dlvrd, Some(sub.clone()));
            prop_assert_eq!(receipt.submit_date, Some(date.clone()));
            prop_assert_eq!(receipt.done_date, Some(date));
            prop_assert_eq!(receipt.stat.as_deref(), Some(stat));
            prop_assert_eq!(receipt.err, Some(sub));
            prop_assert_eq!(receipt.text, Some(text));
        }
    }
}
