//! Telegram ingestion, commands, rendering, reactions and Retry (todo 31):
//! `TelegramMessenger` over `dsgw_telegram::BotClient`, `UpdateIngest`,
//! the `/sms` commands and the Retry callback (plan §R6.4-§R6.9).
//!
//! Module body filled by todo 31.

mod ingest;
mod messenger;

#[cfg(test)]
pub(crate) use ingest::Waits;
pub use ingest::{CallbackAnswer, IngestLinks, LineStatus, Processed, UpdateIngest};
pub use messenger::{OutboxSender, TelegramMessenger, deliver_error};
