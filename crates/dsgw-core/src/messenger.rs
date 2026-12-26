//! The messenger seam (plan §R19).
//!
//! `Messenger` is the delivery abstraction over Telegram: the delivery
//! worker (todo 28) calls [`Messenger::deliver`], the outbound pipeline
//! (todo 29) and the DLR processor (todo 30) call `react`/`reply`, and the
//! guard (todo 32) calls `notify_paused`. Implementations:
//! `TelegramMessenger` (todo 31) and `FakeMessenger` (tests). WhatsApp
//! (Cloud API), email (lettre) and a REST ingress would be further
//! implementations.

use core::pin::Pin;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dsgw_sms::SmsText;
use uuid::Uuid;

use crate::model::{DeliverError, DeliveryIds, Destination, InboundRender};

/// A Telegram reaction emoji (plan §R6.7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Reaction {
    /// No reaction.
    None,
    /// U+1F44D (Submitted).
    ThumbsUp,
    /// U+1F44C (Delivered).
    ThumbsUpDouble,
    /// U+1F44E (Failed/Rejected/Expired).
    ThumbsDown,
    /// U+1F914 (Unknown).
    Thinking,
}

/// An inline Retry button (plan §R6.7).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RetryButton {
    /// The button callback data.
    callback_data: String,
}

impl RetryButton {
    /// Builds a Retry button with `callback_data` (`"r:" + base64url(16-byte
    /// outbound id)`, 24 chars, under the 64-byte limit).
    #[must_use]
    #[inline]
    pub const fn new(callback_data: String) -> Self {
        Self { callback_data }
    }

    /// The `callback_data` of the button.
    #[must_use]
    #[inline]
    pub fn callback_data(&self) -> &str {
        &self.callback_data
    }

    /// Builds the Retry button of `outbound_id`.
    #[must_use]
    #[inline]
    pub fn for_outbound(outbound_id: Uuid) -> Self {
        let encoded = URL_SAFE_NO_PAD.encode(outbound_id.as_bytes());
        Self {
            callback_data: format!("r:{encoded}"),
        }
    }
}

/// A forum topic id (plan §R6.6).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub struct TopicId(i32);

impl TopicId {
    /// Builds a [`TopicId`] from `value`.
    #[must_use]
    #[inline]
    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    /// The raw topic id.
    #[must_use]
    #[inline]
    pub const fn get(self) -> i32 {
        self.0
    }
}

/// The messenger seam (plan §R19).
///
/// Object-safe by hand (no `async_trait`): the `async` methods return boxed
/// futures, so the pipelines hold an `Arc<dyn Messenger>`. The trait object
/// is `Send + Sync` (the pipelines await it across tasks).
pub trait Messenger: Send + Sync {
    /// Delivers a rendered inbound SMS to a destination.
    ///
    /// # Errors
    ///
    /// [`DeliverError::Retryable`] (backoff, then retry) or
    /// [`DeliverError::Permanent`].
    fn deliver(
        &self,
        destination: Destination,
        render: InboundRender,
    ) -> Pin<Box<dyn Future<Output = Result<DeliveryIds, DeliverError>> + Send + '_>>;

    /// Sets a status reaction on the user's message (plan §R6.7).
    fn react(&self, chat: i64, message_id: i32, reaction: Reaction);

    /// Replies to the user's message, optionally with a Retry button
    /// (plan §R6.7).
    fn reply(&self, chat: i64, message_id: i32, text: SmsText, retry: Option<RetryButton>);

    /// The reply is already saved in `tg_outbox`. The implementation only
    /// wakes its sender and never sends or saves the text a second time; the
    /// arguments are for fakes and tests.
    fn reply_queued(&self, chat: i64, message_id: i32, text: SmsText, retry: Option<RetryButton>);

    /// Ensures a forum topic exists for a conversation (plan §R6.6).
    ///
    /// # Errors
    ///
    /// [`DeliverError`] when the topic cannot be created.
    fn ensure_topic(
        &self,
        chat: i64,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<TopicId, DeliverError>> + Send + '_>>;

    /// Posts the paused notice to a destination's General topic
    /// (plan §R6.8).
    fn notify_paused(&self, destination: Destination);
}
