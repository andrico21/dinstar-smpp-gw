//! PII types of the log output (plan §R11.3).
//!
//! Message texts never appear in any log: `SmsText` and `TelegramText`
//! (todo 14) have a manual `Debug` printing `"<redacted N chars>"`. Phone
//! numbers appear only masked: [`MaskedNumber`] prints `+`, the **first
//! digit** after `+`, one `*` per remaining digit except the last two, then
//! the last two digits (`+79991234512` -> `+7********12`; no country-code
//! table). In hashed mode (`logging.pii = "hashed"`) the number is never
//! shown at all: `h:` plus the output of the installed [`NumberHasher`].

use core::{
    fmt::{self, Debug, Formatter},
    sync::atomic::{AtomicBool, Ordering},
};
use std::sync::OnceLock;

use crate::logging::PiiMode;

/// The hash function of hashed mode: digits of the number in, the hash out.
pub type NumberHasher = Box<dyn Fn(&str) -> String + Send + Sync>;

/// The installed hasher of hashed mode, set once by [`set_number_hasher`].
static HASHER: OnceLock<NumberHasher> = OnceLock::new();
/// `true` while hashed mode is selected by [`set_pii_mode`].
static HASHED: AtomicBool = AtomicBool::new(false);

/// Installs the number hasher of hashed mode. Returns `true` when this call
/// installed it, `false` when a hasher was already installed.
#[inline]
pub fn set_number_hasher(hasher: NumberHasher) -> bool {
    HASHER.set(hasher).is_ok()
}

/// Selects the PII mode for [`MaskedNumber`] rendering:
/// [`PiiMode::Masked`] shows the masked form, [`PiiMode::Hashed`] shows
/// `h:` plus the hash (masked while no hasher is installed).
#[inline]
pub fn set_pii_mode(mode: PiiMode) {
    match mode {
        PiiMode::Masked => HASHED.store(false, Ordering::Relaxed),
        PiiMode::Hashed => HASHED.store(true, Ordering::Relaxed),
    }
}

/// The rendering of one number: pure, no global state.
///
/// - `digits` is the text without ONE leading `+`;
/// - not all characters are ASCII digits, or `digits` is empty ->
///   `<not a number>`;
/// - `hasher` is `Some` -> `h:` plus the hash;
/// - 1 to 3 digits -> `+` and one `*` per digit, no digit is shown;
/// - otherwise `+`, the first digit, one `*` per digit in between, the last
///   two digits.
fn render(number: &str, hasher: Option<&NumberHasher>) -> String {
    let digits: &str = number.strip_prefix('+').unwrap_or(number);
    let all_digits: bool = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !all_digits {
        return String::from("<not a number>");
    }
    if let Some(hash_function) = hasher {
        return format!("h:{}", hash_function(digits));
    }
    let char_count: usize = digits.chars().count();
    if char_count <= 3 {
        // Too short to show any digit.
        return format!("+{}", "*".repeat(char_count));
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
    let mut rendered: String = String::with_capacity(digits.len().saturating_add(1));
    rendered.push('+');
    rendered.push_str(first);
    for _ in 0..stars {
        rendered.push('*');
    }
    rendered.push_str(last_two);
    rendered
}

/// A phone number rendered for logs: masked or hashed, never the full
/// number.
///
/// Wraps E.164 digits (the leading `+` is optional). The `Debug` impl is the
/// only rendering path, so a log field carrying a [`MaskedNumber`] can never
/// leak the full number.
///
/// In masked mode ([`PiiMode::Masked`], the default) it prints `+`, the
/// first digit, one `*` per digit in between, then the last two digits
/// (`+79991234512` -> `+7********12`); 1 to 3 digits print `+` and one `*`
/// per digit. In hashed mode ([`PiiMode::Hashed`]) it prints `h:` plus the
/// output of the installed [`NumberHasher`] (`h:0011aabb`); while no hasher
/// is installed it stays masked. A text that is not all ASCII digits (or is
/// empty after the optional `+`) prints `<not a number>`.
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
        let hasher: Option<&NumberHasher> = if HASHED.load(Ordering::Relaxed) {
            HASHER.get()
        } else {
            None
        };
        f.write_str(render(self.0, hasher).as_str())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::*;

    /// Pins the masked rendering: leading `+` optional, 1 to 3 digits show
    /// no digit, 4+ digits keep the first and the last two, and every
    /// non-digit input prints `<not a number>`.
    #[test]
    fn render_masks() {
        assert_eq!(render("+79991234512", None), "+7********12");
        assert_eq!(render("79991234512", None), "+7********12");
        assert_eq!(render("+12", None), "+**");
        assert_eq!(render("123", None), "+***");
        assert_eq!(render("1234", None), "+1*34");
        assert_eq!(render("", None), "<not a number>");
        assert_eq!(render("+", None), "<not a number>");
        assert_eq!(render("BANK", None), "<not a number>");
        assert_eq!(render("+7999a", None), "<not a number>");
        assert_eq!(
            render("+\u{667}\u{669}\u{669}\u{669}", None),
            "<not a number>"
        );
    }

    /// Pins the hashed rendering: `h:` plus the hash of the digits without
    /// the leading `+`, and non-digit input still prints `<not a number>`.
    #[test]
    fn render_hashes() {
        let hasher: NumberHasher = Box::new(|digits: &str| {
            assert_eq!(digits, "79991234512", "hasher must get the bare digits");
            String::from("0011aabb")
        });
        assert_eq!(render("+79991234512", Some(&hasher)), "h:0011aabb");
        assert_eq!(render("BANK", Some(&hasher)), "<not a number>");
    }
}
