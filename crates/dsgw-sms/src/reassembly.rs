//! Pure reassembly of concatenated SMS parts (§R5.5).
//!
//! Parts are held as raw user-data bytes and decoded only after all parts
//! are joined, so a surrogate pair split across parts decodes correctly
//! (Metis 23). No clock lives here: the caller decides the timeout.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

use crate::address::MaskedNumber;

/// The reassembly key: `(line_id, source_addr, ref, total)` (§R5.5).
///
/// `line_id` and `source_addr` are opaque to this crate; the store keys the
/// `reassembly` table by them.
#[derive(Clone, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct PartsKey {
    /// The SIM line the parts arrived on.
    pub line_id: u32,
    /// The originating address (masked upstream; opaque here).
    pub source_addr: String,
    /// The concatenation reference (8- or 16-bit).
    pub reference: u32,
    /// The total number of parts.
    pub total: u8,
}

/// Manual: the source is a phone number (§R11.3) and is masked.
impl Debug for PartsKey {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartsKey")
            .field("line_id", &self.line_id)
            .field("source_addr", &MaskedNumber::new(&self.source_addr))
            .field("reference", &self.reference)
            .field("total", &self.total)
            .finish()
    }
}

/// The result of adding one part.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AddOutcome {
    /// Every part has arrived; the parts are returned in sequence order.
    Complete(Vec<Vec<u8>>),
    /// The part was stored; more are still missing.
    Pending,
    /// A part with this sequence number arrived earlier; the first is kept.
    Duplicate,
    /// `total` is `0`, `seq` is `0`, or `seq` exceeds `total`: the caller
    /// treats the message as a single non-concatenated one and logs WARN
    /// (masked).
    Invalid,
}

/// The state of a reassembly when the caller's timeout fires.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Partial {
    /// The parts that arrived, in sequence order.
    pub parts: Vec<Vec<u8>>,
    /// The sequence numbers that never arrived, ascending.
    pub missing: Vec<u8>,
    /// The declared total.
    pub total: u8,
}

/// A pure set of received parts of one concatenated message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartsSet {
    /// The reassembly key of the message.
    key: PartsKey,
    /// The received parts, indexed by `seq - 1`.
    received: Vec<Option<Vec<u8>>>,
}

impl PartsSet {
    /// Starts a set for `key` with `total` parts.
    #[must_use]
    #[inline]
    pub fn new(key: PartsKey) -> Self {
        let total = usize::from(key.total);
        Self {
            key,
            received: vec![None; total],
        }
    }

    /// The reassembly key.
    #[must_use]
    #[inline]
    pub const fn key(&self) -> &PartsKey {
        &self.key
    }

    /// The declared total.
    #[must_use]
    #[inline]
    pub const fn total(&self) -> u8 {
        self.key.total
    }

    /// Adds the part with 1-based sequence `seq` and raw user-data `bytes`.
    ///
    /// A duplicate sequence keeps the first arrival. `total == 0`, `seq == 0`
    /// or `seq > total` yields [`AddOutcome::Invalid`].
    #[must_use]
    #[inline]
    pub fn add(&mut self, seq: u8, bytes: Vec<u8>) -> AddOutcome {
        let total = self.key.total;
        if total == 0 || seq == 0 || seq > total {
            return AddOutcome::Invalid;
        }
        let index = usize::from(seq).saturating_sub(1);
        let Some(slot) = self.received.get_mut(index) else {
            return AddOutcome::Invalid;
        };
        if slot.is_some() {
            return AddOutcome::Duplicate;
        }
        *slot = Some(bytes);
        if self.received.iter().all(Option::is_some) {
            return AddOutcome::Complete(self.collect());
        }
        AddOutcome::Pending
    }

    /// Reports what arrived when the caller's timeout fires: the parts in
    /// sequence order, the missing sequence numbers and the total.
    #[must_use]
    #[inline]
    pub fn on_timeout(&self) -> Partial {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut missing: Vec<u8> = Vec::new();
        for (index, slot) in self.received.iter().enumerate() {
            match slot {
                Some(bytes) => parts.push(bytes.clone()),
                None => missing.push(u8::try_from(index.saturating_add(1)).unwrap_or(0)),
            }
        }
        Partial {
            parts,
            missing,
            total: self.key.total,
        }
    }

    /// Collects the received parts in sequence order.
    fn collect(&self) -> Vec<Vec<u8>> {
        self.received
            .iter()
            .filter_map(Option::as_ref)
            .cloned()
            .collect()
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

    use super::{AddOutcome, PartsKey, PartsSet};
    use crate::ucs2::decode_utf16be;

    /// Builds the reassembly key shared by the tests.
    #[must_use]
    fn test_key(total: u8) -> PartsKey {
        PartsKey {
            line_id: 1,
            source_addr: "+79001234566".to_owned(),
            reference: 0x2A,
            total,
        }
    }

    /// Pins the happy path: parts arrive out of order, the set completes in
    /// sequence order.
    ///
    /// # Panics
    ///
    /// Fails if the completion order changes.
    #[test]
    fn completes_in_sequence_order() {
        let mut set = PartsSet::new(test_key(3));
        assert_eq!(set.add(2, vec![0x02]), AddOutcome::Pending);
        assert_eq!(set.add(3, vec![0x03]), AddOutcome::Pending);
        assert_eq!(
            set.add(1, vec![0x01]),
            AddOutcome::Complete(vec![vec![0x01], vec![0x02], vec![0x03]]),
            "completion must return parts in sequence order"
        );
    }

    /// Pins that a duplicate sequence keeps the first arrival.
    ///
    /// # Panics
    ///
    /// Fails if duplicates overwrite.
    #[test]
    fn duplicate_keeps_first() {
        let mut set = PartsSet::new(test_key(2));
        assert_eq!(set.add(1, vec![0x01]), AddOutcome::Pending);
        assert_eq!(set.add(1, vec![0xFF]), AddOutcome::Duplicate);
        assert_eq!(
            set.add(2, vec![0x02]),
            AddOutcome::Complete(vec![vec![0x01], vec![0x02]])
        );
    }

    /// Pins the QA scenario: a part with `seq` 0 is `Invalid`, and the
    /// caller treats it as a single non-concatenated message.
    ///
    /// # Panics
    ///
    /// Fails if seq 0 stops being invalid.
    #[test]
    fn seq_zero_is_invalid() {
        let mut set = PartsSet::new(test_key(2));
        assert_eq!(set.add(0, vec![0x01]), AddOutcome::Invalid);
    }

    /// Pins the other invalid shapes: `total == 0`, `seq > total`.
    ///
    /// # Panics
    ///
    /// Fails if an invalid shape is accepted.
    #[test]
    fn other_invalid_shapes() {
        let mut zero_total = PartsSet::new(test_key(0));
        assert_eq!(zero_total.add(1, vec![0x01]), AddOutcome::Invalid);

        let mut over_total = PartsSet::new(test_key(2));
        assert_eq!(over_total.add(3, vec![0x01]), AddOutcome::Invalid);
    }

    /// Pins the timeout report: arrived parts in order, missing sequences
    /// ascending, total echoed.
    ///
    /// # Panics
    ///
    /// Fails if the timeout report changes.
    #[test]
    fn timeout_reports_missing() {
        let mut set = PartsSet::new(test_key(4));
        assert_eq!(set.add(1, vec![0x01]), AddOutcome::Pending);
        assert_eq!(set.add(4, vec![0x04]), AddOutcome::Pending);
        let partial = set.on_timeout();
        assert_eq!(partial.parts, vec![vec![0x01], vec![0x04]]);
        assert_eq!(partial.missing, vec![2, 3]);
        assert_eq!(partial.total, 4);
    }

    /// Pins that `total()` echoes the declared total exactly, not a constant.
    ///
    /// # Panics
    ///
    /// Fails if `total()` returns anything but the key's `total`.
    #[test]
    fn total_echoes_declared_total() {
        let three = PartsSet::new(test_key(3));
        assert_eq!(three.total(), 3, "total() must echo the declared total");
        let four = PartsSet::new(test_key(4));
        assert_eq!(four.total(), 4, "total() must echo the declared total");
    }

    /// Pins the Metis 23 scenario: a UTF-16 surrogate pair split across two
    /// parts decodes correctly after the join.
    ///
    /// # Panics
    ///
    /// Fails if the join stops decoding.
    #[test]
    fn surrogate_pair_split_across_parts_decodes() -> Result<(), Box<dyn Error>> {
        // U+1F600 encodes as D8 3D DE 00; split it across two parts.
        let mut set = PartsSet::new(test_key(2));
        assert_eq!(set.add(1, vec![0xD8, 0x3D]), AddOutcome::Pending);
        assert_eq!(
            set.add(2, vec![0xDE, 0x00]),
            AddOutcome::Complete(vec![vec![0xD8, 0x3D], vec![0xDE, 0x00]])
        );
        let joined: Vec<u8> = vec![0xD8, 0x3D, 0xDE, 0x00];
        let decoded = decode_utf16be(&joined)?;
        assert_eq!(decoded, "\u{1F600}", "the join must decode the emoji");
        Ok(())
    }

    proptest! {
        /// Pins that any arrival order of `total` parts completes with the
        /// parts in sequence order.
        #[test]
        fn any_order_completes(total in 1_u8..=20_u8) {
            let mut set = PartsSet::new(PartsKey {
                line_id: 1,
                source_addr: "+79001234566".to_owned(),
                reference: 0x2A,
                total,
            });
            let mut outcome = AddOutcome::Pending;
            for seq in 1_u8..=total {
                outcome = set.add(seq, vec![seq]);
            }
            let expected: Vec<Vec<u8>> = (1_u8..=total).map(|seq| vec![seq]).collect();
            prop_assert_eq!(outcome, AddOutcome::Complete(expected));
        }
    }

    /// Pins that `Debug` of a [`PartsKey`] masks the number (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the number appears in the `Debug` output.
    #[test]
    fn parts_key_debug_masks_the_number() {
        let key = PartsKey {
            line_id: 1,
            source_addr: "+79991234512".to_owned(),
            reference: 7,
            total: 2,
        };
        assert_eq!(
            format!("{key:?}"),
            "PartsKey { line_id: 1, source_addr: +7********12, reference: 7, total: 2 }"
        );
    }
}
