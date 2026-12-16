//! SMPP sequence numbers (§R4.7, S5 section 4.7.24).

/// A sequence number: `0x0000_0001..=0x7FFF_FFFF`, wrapping to 1 (§R4.7).
///
/// 0 is reserved for the `generic_nack` case of §R4.5 (a header that cannot
/// be parsed at all) and is not representable here.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct SequenceNumber(u32);

impl SequenceNumber {
    /// The smallest representable sequence number, `0x0000_0001`.
    pub const MIN: u32 = 0x0000_0001;

    /// The largest representable sequence number, `0x7FFF_FFFF`.
    pub const MAX: u32 = 0x7FFF_FFFF;

    /// Creates a sequence number from a raw value.
    ///
    /// # Errors
    ///
    /// Returns `None` when the value is outside
    /// `0x0000_0001..=0x7FFF_FFFF`.
    #[must_use]
    #[inline]
    pub const fn new(value: u32) -> Option<Self> {
        if value >= Self::MIN && value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The raw sequence number value.
    #[must_use]
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The next sequence number, wrapping to 1 at `0x7FFF_FFFF` (§R4.7).
    #[must_use]
    #[inline]
    pub const fn next(self) -> Self {
        if self.0 >= Self::MAX {
            Self(Self::MIN)
        } else {
            match self.0.checked_add(1) {
                Some(value) => Self(value),
                None => Self(Self::MIN),
            }
        }
    }
}
