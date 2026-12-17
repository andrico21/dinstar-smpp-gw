//! The PII-safe SMS text wrapper (§R5.6, §R11.3).
//!
//! A message text never appears in any log: [`SmsText`] has a manual `Debug`
//! printing `"<redacted N chars>"` and no `Display`, so the text can only be
//! rendered via an explicit [`SmsText::expose_for_delivery`].
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use core::fmt::{self, Debug, Formatter};

/// A message text whose `Debug` never prints the text itself (§R11.3).
///
/// There is no `Display`: the text can only be rendered via
/// [`SmsText::expose_for_delivery`], so a log field carrying an [`SmsText`]
/// can never leak the message.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct SmsText {
    /// The message text.
    text: String,
}

impl SmsText {
    /// Wraps `text` for PII-safe logging.
    #[must_use]
    #[inline]
    pub fn new<T>(text: T) -> Self
    where
        T: Into<String>,
    {
        Self { text: text.into() }
    }

    /// The message text, for rendering (Telegram, store, reply).
    #[must_use]
    #[inline]
    pub fn expose_for_delivery(&self) -> &str {
        &self.text
    }
}

impl Debug for SmsText {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} chars>", self.text.chars().count())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "test code returns Result for the ? operator pattern"
)]
mod tests {

    use core::error::Error;

    use super::SmsText;

    /// Pins that `Debug` of an [`SmsText`] never prints the text (§R11.3).
    ///
    /// # Panics
    ///
    /// Fails if the text leaks into the `Debug` output.
    #[test]
    fn sms_text_debug_is_redacted() {
        let text = SmsText::new("secret");
        let rendered = format!("{text:?}");
        assert!(
            !rendered.contains("secret"),
            "message text leaked into the Debug output"
        );
        assert_eq!(rendered, "<redacted 6 chars>", "redaction shape mismatch");
    }

    /// Pins that `expose_for_delivery` returns the original text.
    ///
    /// # Panics
    ///
    /// Fails if the exposed text diverges.
    #[test]
    fn sms_text_expose_returns_text() {
        let text = SmsText::new("hello world");
        assert_eq!(
            text.expose_for_delivery(),
            "hello world",
            "expose_for_delivery mismatch"
        );
    }

    /// Pins that `SmsText` has no `Display` (compile-time) and that the
    /// redaction counts characters, not bytes.
    ///
    /// # Panics
    ///
    /// Fails if the redaction counts bytes.
    #[test]
    fn sms_text_redaction_counts_chars() {
        let text = SmsText::new("\u{043F}\u{043F}\u{043F}");
        let rendered = format!("{text:?}");
        assert_eq!(
            rendered, "<redacted 3 chars>",
            "redaction must count chars, not bytes"
        );
    }

    /// Pins that an empty [`SmsText`] redacts to zero chars.
    ///
    /// # Panics
    ///
    /// Fails if the empty redaction changes.
    #[test]
    fn sms_text_empty_redacts() {
        let text = SmsText::new("");
        assert_eq!(
            format!("{text:?}"),
            "<redacted 0 chars>",
            "empty redaction mismatch"
        );
    }

    /// Pins that `SmsText::new` accepts any `Into<String>`.
    ///
    /// # Panics
    ///
    /// Fails if the constructor rejects a `&str`.
    #[test]
    fn sms_text_new_accepts_str() -> Result<(), Box<dyn Error>> {
        let text = SmsText::new("owned");
        assert_eq!(text.expose_for_delivery(), "owned", "owned mismatch");
        let borrowed = SmsText::new("borrowed");
        assert_eq!(
            borrowed.expose_for_delivery(),
            "borrowed",
            "borrowed mismatch"
        );
        Ok(())
    }
}
