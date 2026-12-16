//! PII types of the log output (plan §R11.3).
//!
//! Message texts never appear in any log: `SmsText` and `TelegramText`
//! (todo 14) have a manual `Debug` printing `"<redacted N chars>"`. Phone
//! numbers appear only masked: [`MaskedNumber`] prints `+`, the **first
//! digit** after `+`, one `*` per remaining digit except the last two, then
//! the last two digits (`+79991234512` -> `+7********12`; no country-code
//! table).

use core::fmt::{self, Debug, Formatter};

/// A phone number rendered for logs: masked, never the full number.
///
/// Wraps E.164 digits (the leading `+` is optional). The `Debug` impl is the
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
        let digits: &str = self.0.strip_prefix('+').unwrap_or(self.0);
        let char_count: usize = digits.chars().count();
        if char_count <= 2 {
            // Too short to mask anything but the last two digits.
            return write!(f, "+{digits}");
        }
        let first: &str = digits
            .get(
                ..digits
                    .char_indices()
                    .nth(1)
                    .map_or(digits.len(), |(index, _)| index),
            )
            .unwrap_or(digits);
        let last_two: &str = digits
            .get(char_count.saturating_sub(2_usize)..)
            .unwrap_or(digits);
        let stars: usize = char_count.saturating_sub(3_usize);
        write!(f, "+{first}")?;
        for _ in 0..stars {
            write!(f, "*")?;
        }
        write!(f, "{last_two}")
    }
}
