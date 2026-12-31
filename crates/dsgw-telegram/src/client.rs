//! The typed Bot API client (plan todo 20).

use alloc::sync::Arc;
use core::{error::Error as _, fmt, time::Duration};
use std::io::{self, ErrorKind};

use dsgw_observe::{Metrics, TelegramMethod, TelegramResult};
use dsgw_tls::is_handshake_reset;
use reqwest::{Client, Proxy, StatusCode, redirect::Policy};
use rustls::{ClientConfig, crypto::aws_lc_rs};
use serde::de::{DeserializeOwned, Error as DeError};
use serde_json::{Map, Value};
use tokio::time::timeout as tokio_timeout;
use tracing::{debug, warn};

use crate::{
    api::{
        AnswerCallbackQuery, BanChatMember, CreateForumTopic, DeleteWebhook,
        EditMessageReplyMarkup, GetChat, GetChatMember, GetChatMemberCount, GetMe, GetUpdates,
        SendMessage, SetMessageReaction, SetMyCommands, UnbanChatMember,
    },
    clock::Clock,
    error::{ApiError, TelegramError},
    limiter::RateLimiter,
    pq::{CountingObserver, PqFallback},
    types::{ApiResponse, Chat, ChatMember, ForumTopic, Message, Update, User},
};

/// The default allowed update types (§R6.9).
const DEFAULT_ALLOWED_UPDATES: [&str; 5] = [
    "message",
    "edited_message",
    "callback_query",
    "chat_member",
    "my_chat_member",
];

/// The methods that read or change the membership of a chat and post
/// nothing into it: they do not count against the message limit of the
/// chat, so a stranger is removed without a wait.
const MEMBERSHIP_METHODS: [&str; 5] = [
    "getChat",
    "getChatMember",
    "getChatMemberCount",
    "banChatMember",
    "unbanChatMember",
];

/// The endpoint label of the Telegram API (§R9.6).
pub const TELEGRAM_ENDPOINT: &str = "telegram";

/// The default PQ fallback cooldown (§R12).
pub const DEFAULT_PQ_COOLDOWN: Duration = Duration::from_secs(3_600_u64);

/// The default per-request time limit: a connection that hangs must not
/// stop every delivery for ever (§R6.9).
const DEFAULT_REQUEST_LIMIT: Duration = Duration::from_secs(30_u64);

/// The typed Bot API client.
///
/// The `prefer` reqwest client is built (plan todo 20); the `off` one
/// (`use_preconfigured_tls`, §R9.1) is built only for `pq_mode = prefer`
/// and is used while the PQ fallback cooldown is active (§R9.6). With
/// `pq_mode = require` or `off` only the `prefer` client exists and no
/// fallback can happen. Every request goes through the rate limiter, and
/// a 429 waits `retry_after` (via the injected clock) and retries once
/// per call.
#[non_exhaustive]
pub struct BotClient {
    /// The bot token (never logged: the URL is stripped everywhere).
    token: String,
    /// The API base URL (validated §R12).
    base_url: String,
    /// The `prefer` client.
    prefer: Client,
    /// The `off` client (PQ fallback); `None` when `pq_mode` is not
    /// `prefer`: then the client never falls back (§R9.6).
    off: Option<Client>,
    /// The injected clock.
    clock: Arc<dyn Clock>,
    /// The rate limiter.
    limiter: RateLimiter,
    /// The PQ fallback state.
    pq: PqFallback,
    /// The counting observer (completion counter for §R9.6).
    observer: Arc<CountingObserver>,
    /// The metrics registry (optional).
    metrics: Option<Arc<Metrics>>,
    /// The per-request time limit (send + body read).
    request_limit: Duration,
}

impl fmt::Debug for BotClient {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotClient")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl BotClient {
    /// Builds the client.
    ///
    /// `tls_prefer` and `tls_off` are the preconfigured rustls client
    /// configs (§R9.1: the only place a `ClientConfig` is built).
    /// `tls_off` is given only for `pq_mode = prefer`; with `None` the
    /// client never falls back (§R9.6). `observer` must be the observer
    /// both configs were built with, otherwise no completion is seen. The
    /// optional `proxy_url` (from the secret proxy file, §R12) is applied
    /// to every built client via `Proxy::all`. `api_base_url` must be
    /// https unless the host is loopback (§R12).
    ///
    /// # Errors
    ///
    /// Returns [`TelegramError::Network`] when a reqwest client cannot be
    /// built, and [`TelegramError::Decode`] when the base URL is not a
    /// valid URL.
    #[expect(
        clippy::too_many_arguments,
        reason = "the client is built once from the §R12 telegram section"
    )]
    #[inline]
    pub fn new(
        token: String,
        api_base_url: String,
        proxy_url: Option<&str>,
        tls_prefer: &Arc<ClientConfig>,
        tls_off: Option<&Arc<ClientConfig>>,
        clock: &Arc<dyn Clock>,
        observer: &Arc<CountingObserver>,
        metrics: Option<&Arc<Metrics>>,
        pq_cooldown: Duration,
    ) -> Result<Self, TelegramError> {
        validate_api_base_url(&api_base_url)?;
        let prefer =
            build_client(proxy_url, tls_prefer).map_err(|source| TelegramError::Network {
                kind: ErrorKind::Other,
                source,
            })?;
        let off = tls_off
            .map(|tls| build_client(proxy_url, tls))
            .transpose()
            .map_err(|source| TelegramError::Network {
                kind: ErrorKind::Other,
                source,
            })?;
        Ok(Self {
            token,
            base_url: api_base_url,
            prefer,
            off,
            clock: Arc::clone(clock),
            limiter: RateLimiter::new(Arc::clone(clock)),
            pq: PqFallback::new(TELEGRAM_ENDPOINT, pq_cooldown),
            observer: Arc::clone(observer),
            metrics: metrics.map(Arc::clone),
            request_limit: DEFAULT_REQUEST_LIMIT,
        })
    }

    /// Sets the per-request time limit (the hang tests lower it).
    #[cfg(test)]
    #[inline]
    pub(crate) const fn set_request_limit(&mut self, limit: Duration) {
        self.request_limit = limit;
    }

    /// The `getMe` call (§R6.9 startup check).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // cancel-safe: it only asks Telegram; a cancelled call changes nothing.
    #[inline]
    pub async fn get_me(&self) -> Result<User, TelegramError> {
        self.call("getMe", &GetMe, self.request_limit).await
    }

    /// The `deleteWebhook` call (§R6.9: long polling requires no webhook).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn delete_webhook(&self, drop_pending_updates: bool) -> Result<(), TelegramError> {
        let request = DeleteWebhook {
            drop_pending_updates,
        };
        drop(
            self.call::<Value, _>("deleteWebhook", &request, self.request_limit)
                .await?,
        );
        Ok(())
    }

    /// The `getUpdates` long-poll call (§R6.9).
    ///
    /// `allowed_updates` defaults to the five types the bridge reads.
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request; a 409 becomes
    /// [`TelegramError::Conflict409`].
    // cancel-safe: an update stays at Telegram until a later call confirms it.
    #[inline]
    pub async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout: Option<u32>,
        allowed_updates: Option<Vec<String>>,
    ) -> Result<Vec<Update>, TelegramError> {
        let request = GetUpdates {
            offset,
            timeout,
            allowed_updates: Some(allowed_updates.unwrap_or_else(|| {
                DEFAULT_ALLOWED_UPDATES
                    .iter()
                    .map(|kind| (*kind).to_owned())
                    .collect()
            })),
            limit: Some(100_u32),
        };
        let limit = self
            .request_limit
            .saturating_add(timeout.map_or(Duration::ZERO, |seconds| {
                Duration::from_secs(u64::from(seconds))
            }));
        let values: Vec<Value> = self.call("getUpdates", &request, limit).await?;
        let mut updates = Vec::with_capacity(values.len());
        for value in values {
            let Some(update_id) = value.get("update_id").and_then(Value::as_i64) else {
                continue;
            };
            if let Ok(update) = serde_json::from_value::<Update>(value) {
                updates.push(update);
            } else {
                warn!(
                    update_id,
                    "telegram update did not decode; keeping its id only"
                );
                updates.push(Update {
                    update_id,
                    ..Update::default()
                });
            }
        }
        Ok(updates)
    }

    /// The `sendMessage` call (no `parse_mode`, §R6.6).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn send_message(&self, request: &SendMessage) -> Result<Message, TelegramError> {
        self.call("sendMessage", request, self.request_limit).await
    }

    /// The `setMessageReaction` call (§R6.7).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn set_message_reaction(
        &self,
        request: &SetMessageReaction,
    ) -> Result<bool, TelegramError> {
        self.call("setMessageReaction", request, self.request_limit)
            .await
    }

    /// The `answerCallbackQuery` call (§R6.7).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn answer_callback_query(
        &self,
        request: &AnswerCallbackQuery,
    ) -> Result<bool, TelegramError> {
        self.call("answerCallbackQuery", request, self.request_limit)
            .await
    }

    /// The `editMessageReplyMarkup` call (§R6.7).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn edit_message_reply_markup(
        &self,
        request: &EditMessageReplyMarkup,
    ) -> Result<Message, TelegramError> {
        self.call("editMessageReplyMarkup", request, self.request_limit)
            .await
    }

    /// The `createForumTopic` call (§R6.6).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn create_forum_topic(
        &self,
        request: &CreateForumTopic,
    ) -> Result<ForumTopic, TelegramError> {
        self.call("createForumTopic", request, self.request_limit)
            .await
    }

    /// The `getChat` call (§R6.8).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // cancel-safe: it only asks Telegram; a cancelled call changes nothing.
    #[inline]
    pub async fn get_chat(&self, request: &GetChat) -> Result<Chat, TelegramError> {
        self.call("getChat", request, self.request_limit).await
    }

    /// The `getChatMember` call (§R6.8).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // cancel-safe: it only asks Telegram; a cancelled call changes nothing.
    #[inline]
    pub async fn get_chat_member(
        &self,
        request: &GetChatMember,
    ) -> Result<ChatMember, TelegramError> {
        self.call("getChatMember", request, self.request_limit)
            .await
    }

    /// The `getChatMemberCount` call (§R6.8).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // cancel-safe: it only asks Telegram; a cancelled call changes nothing.
    #[inline]
    pub async fn get_chat_member_count(
        &self,
        request: &GetChatMemberCount,
    ) -> Result<u32, TelegramError> {
        self.call("getChatMemberCount", request, self.request_limit)
            .await
    }

    /// The `banChatMember` call (§R6.8 kick).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn ban_chat_member(&self, request: &BanChatMember) -> Result<bool, TelegramError> {
        self.call("banChatMember", request, self.request_limit)
            .await
    }

    /// The `unbanChatMember` call (§R6.8 unban after kick).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn unban_chat_member(
        &self,
        request: &UnbanChatMember,
    ) -> Result<bool, TelegramError> {
        self.call("unbanChatMember", request, self.request_limit)
            .await
    }

    /// The `setMyCommands` call (§R6.6).
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request.
    // NOT cancel-safe: Telegram may have carried out the request already.
    #[inline]
    pub async fn set_my_commands(&self, request: &SetMyCommands) -> Result<bool, TelegramError> {
        self.call("setMyCommands", request, self.request_limit)
            .await
    }

    /// One Bot API call: rate-limit wait, POST, 429 retry-once, decode.
    ///
    /// # Errors
    ///
    /// Propagates [`TelegramError`] from the request, the 429 retry and
    /// the decode.
    // NOT cancel-safe: Telegram may have carried out the request already.
    async fn call<T, R>(
        &self,
        method: &str,
        request: &R,
        limit: Duration,
    ) -> Result<T, TelegramError>
    where
        T: DeserializeOwned,
        R: serde::Serialize + Sync,
    {
        let url = format!("{}/bot{token}/{method}", self.base_url, token = self.token);
        let body = request_body(request)?;
        let chat_id = chat_id_of(request);
        let mut attempt = 0_u32;
        loop {
            self.wait_rate(method, chat_id).await;
            let completions = self.observer.count();
            let (status, bytes) = tokio_timeout(limit, async {
                let response = self.send_request(&url, &body).await?;
                let status = response.status();
                let bytes = response.bytes().await?;
                Ok::<_, reqwest::Error>((status, bytes))
            })
            .await
            .map_err(|_elapsed| {
                self.count_result(method, TelegramResult::Network);
                TelegramError::Timeout
            })?
            .map_err(|error| self.classify_network(error, method, completions))?;
            if status == StatusCode::TOO_MANY_REQUESTS && attempt < 1_u32 {
                attempt = attempt.saturating_add(1_u32);
                let retry_after = retry_after_from_bytes(&bytes);
                self.wait_retry_after(retry_after).await;
                continue;
            }
            return self.decode(method, status, &bytes);
        }
    }

    /// Waits for the rate limiter (per-chat and global buckets).
    // cancel-safe: the limiter counts the call only after the wait.
    async fn wait_rate(&self, method: &str, chat_id: Option<i64>) {
        if MEMBERSHIP_METHODS.contains(&method) {
            let deadline = self.limiter.wait_until_global();
            let now = self.clock.now();
            if deadline > now {
                self.clock.sleep_async(deadline).await;
            }
            self.limiter.record_global();
            return;
        }
        let is_group = chat_id.is_some_and(|id| id < 0_i64);
        let deadline = self.limiter.wait_until(chat_id.unwrap_or(0_i64), is_group);
        let now = self.clock.now();
        if deadline > now {
            self.clock.sleep_async(deadline).await;
        }
        self.limiter.record_send(chat_id.unwrap_or(0_i64), is_group);
    }

    /// Sends one POST (the `off` client while downgraded).
    ///
    /// # Errors
    ///
    /// Propagates the reqwest send errors.
    // NOT cancel-safe: Telegram may have carried out the request already.
    async fn send_request(&self, url: &str, body: &Value) -> reqwest::Result<reqwest::Response> {
        let client = match &self.off {
            Some(off) if self.pq.is_downgraded() => off,
            Some(_) | None => &self.prefer,
        };
        client
            .post(url)
            .header("connection", "close")
            .json(body)
            .send()
            .await
    }

    /// Classifies a network error and records the PQ-fallback outcome.
    ///
    /// `before` is the completion count at the start of the request.
    fn classify_network(&self, error: reqwest::Error, method: &str, before: u32) -> TelegramError {
        self.count_result(method, TelegramResult::Network);
        let reset = error.is_connect() && is_handshake_reset(&error);
        let downgraded = self.off.is_some() && self.pq.record(before, self.observer.count(), reset);
        if downgraded {
            warn!(
                endpoint = self.pq.endpoint(),
                "post-quantum key exchange downgraded for telegram: handshake reset"
            );
            if let Some(metrics) = &self.metrics {
                metrics.record_pq_fallback(self.pq.endpoint());
            }
        }
        debug!(method = %method, "telegram request failed");
        TelegramError::Network {
            kind: io_error_kind(&error),
            source: error.without_url(),
        }
    }

    /// Waits `retry_after` seconds via the clock.
    // cancel-safe: it only sleeps.
    async fn wait_retry_after(&self, retry_after: Option<u64>) {
        let seconds = retry_after.unwrap_or(1_u64);
        let now = self.clock.now();
        if let Some(deadline) = now.checked_add(Duration::from_secs(seconds)) {
            self.clock.sleep_async(deadline).await;
        }
    }

    /// Decodes one response body into `ApiResponse<T>`.
    ///
    /// # Errors
    ///
    /// Returns [`TelegramError::Decode`] for an undecodable body and
    /// [`TelegramError::Api`] for an `ok: false` envelope.
    fn decode<T>(&self, method: &str, status: StatusCode, bytes: &[u8]) -> Result<T, TelegramError>
    where
        T: DeserializeOwned,
    {
        let envelope: ApiResponse<T> = match serde_json::from_slice(bytes) {
            Ok(envelope) => envelope,
            Err(source) => {
                self.count_result(method, TelegramResult::Decode);
                return Err(TelegramError::Decode(source));
            }
        };
        let envelope_value: ApiResponse<Value> = match serde_json::from_slice(bytes) {
            Ok(envelope_value) => envelope_value,
            Err(source) => {
                self.count_result(method, TelegramResult::Decode);
                return Err(TelegramError::Decode(source));
            }
        };
        self.record_metric(method, status, &envelope_value);
        if envelope.ok {
            return envelope
                .result
                .ok_or_else(|| missing_result(method, status));
        }
        let code = envelope.error_code.unwrap_or(status.as_u16());
        let description = envelope
            .description
            .unwrap_or_else(|| String::from("telegram api error"));
        let retry_after = envelope
            .parameters
            .as_ref()
            .and_then(|params| params.retry_after);
        let migrate_to_chat_id = envelope
            .parameters
            .as_ref()
            .and_then(|params| params.migrate_to_chat_id);
        if status == StatusCode::CONFLICT {
            return Err(TelegramError::Conflict409);
        }
        Err(TelegramError::Api {
            code,
            description: description.clone(),
            retry_after,
            migrate_to_chat_id,
            kind: ApiError::classify(code, &description),
        })
    }

    /// Counts one request outcome into the metrics (§R11.4).
    fn count_result(&self, method: &str, result: TelegramResult) {
        if let Some(metrics) = &self.metrics {
            metrics.record_telegram_request(telegram_method(method), result);
        }
    }

    /// Records the request outcome metric (§R11.4).
    fn record_metric(&self, method: &str, status: StatusCode, envelope: &ApiResponse<Value>) {
        let result = if envelope.ok {
            TelegramResult::Ok
        } else if status == StatusCode::TOO_MANY_REQUESTS {
            TelegramResult::RateLimited
        } else if status == StatusCode::CONFLICT {
            TelegramResult::Conflict
        } else {
            TelegramResult::ApiError
        };
        self.count_result(method, result);
    }
}

/// Builds one reqwest client from a preconfigured rustls config.
///
/// # Errors
///
/// Propagates the reqwest builder errors (including `Proxy::all`).
fn build_client(proxy_url: Option<&str>, tls: &Arc<ClientConfig>) -> reqwest::Result<Client> {
    // reqwest 0.13 with `rustls-no-provider` needs a global default provider
    // for its internal connector; install the aws-lc-rs one once (idempotent).
    drop(aws_lc_rs::default_provider().install_default());
    // A redirect is never followed: the `Referer` header would carry the
    // address with the bot token to the other host.
    let mut builder = Client::builder()
        .tls_backend_preconfigured(Arc::clone(tls).as_ref().clone())
        .redirect(Policy::none());
    if let Some(proxy) = proxy_url {
        builder = builder.proxy(Proxy::all(proxy)?);
    }
    builder.build()
}

/// Opens a new connection to `origin` (`https://host:port`) as the
/// [`BotClient`] does and sends one `HEAD /` without a token (§R14).
///
/// Every HTTP answer is a success: the probe asks only for the connection.
///
/// # Errors
///
/// Returns [`TelegramError::Network`] when the client cannot be built or
/// no answer arrives within `limit`.
// cancel-safe: a cancelled call drops the unfinished connection.
#[inline]
pub async fn try_connection(
    origin: &str,
    proxy_url: Option<&str>,
    tls: &Arc<ClientConfig>,
    limit: Duration,
) -> Result<(), TelegramError> {
    let network = |error: reqwest::Error| TelegramError::Network {
        kind: io_error_kind(&error),
        source: error.without_url(),
    };
    let client = build_client(proxy_url, tls).map_err(network)?;
    let request = client.head(origin).timeout(limit);
    let _response = request.send().await.map_err(network)?;
    Ok(())
}

/// Validates the `api_base_url` (§R12: https unless loopback).
///
/// # Errors
///
/// Returns [`TelegramError::Decode`] when the URL is not https and the
/// host is not loopback.
fn validate_api_base_url(url: &str) -> Result<(), TelegramError> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
        // An IPv6 literal is bracketed (`[::1]:8080`); a bare `::1` has no port.
        let host = match authority.chars().next() {
            Some('[') => authority
                .strip_prefix('[')
                .unwrap_or_default()
                .split(']')
                .next()
                .unwrap_or_default(),
            Some(':') => authority,
            _ => authority.split(':').next().unwrap_or_default(),
        };
        // `localhost:x@other.example` is a request to `other.example`.
        if !authority.contains('@') && matches!(host, "127.0.0.1" | "::1" | "localhost") {
            return Ok(());
        }
    }
    Err(TelegramError::Decode(
        <serde_json::Error as DeError>::custom(
            "api_base_url must be https unless the host is loopback",
        ),
    ))
}

/// Extracts `retry_after` from a 429 body.
fn retry_after_from_bytes(bytes: &[u8]) -> Option<u64> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    value.get("parameters")?.get("retry_after")?.as_u64()
}

/// Builds the missing-result error.
fn missing_result(method: &str, status: StatusCode) -> TelegramError {
    TelegramError::Decode(<serde_json::Error as DeError>::custom(format_args!(
        "{method}: ok but no result (status {status})"
    )))
}

/// Maps a method name to the metric label.
fn telegram_method(method: &str) -> TelegramMethod {
    match method {
        "getMe" => TelegramMethod::GetMe,
        "deleteWebhook" => TelegramMethod::DeleteWebhook,
        "getUpdates" => TelegramMethod::GetUpdates,
        "sendMessage" => TelegramMethod::SendMessage,
        "setMessageReaction" => TelegramMethod::SetMessageReaction,
        "answerCallbackQuery" => TelegramMethod::AnswerCallbackQuery,
        "editMessageReplyMarkup" => TelegramMethod::EditMessageReplyMarkup,
        "createForumTopic" => TelegramMethod::CreateForumTopic,
        "getChat" => TelegramMethod::GetChat,
        "getChatMember" => TelegramMethod::GetChatMember,
        "getChatMemberCount" => TelegramMethod::GetChatMemberCount,
        "banChatMember" => TelegramMethod::BanChatMember,
        "unbanChatMember" => TelegramMethod::UnbanChatMember,
        "setMyCommands" => TelegramMethod::SetMyCommands,
        _ => TelegramMethod::Other,
    }
}

/// The chat id of a request body, when it carries one (the rate limiter
/// keys per chat).
fn chat_id_of(request: &impl serde::Serialize) -> Option<i64> {
    let value = serde_json::to_value(request).ok()?;
    value.get("chat_id")?.as_i64()
}

/// The JSON body of a request: an absent parameter is left out, because
/// the Bot API takes `null` as a value, and a request without parameters
/// is an empty object.
///
/// # Errors
///
/// Propagates the serialization error.
fn request_body<R>(request: &R) -> Result<Value, serde_json::Error>
where
    R: serde::Serialize,
{
    let value = serde_json::to_value(request)?;
    if value.is_null() {
        return Ok(Value::Object(Map::new()));
    }
    Ok(without_nulls(value))
}

/// `value` without the fields that are `null`, at every depth.
fn without_nulls(value: Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(_name, field)| !field.is_null())
                .map(|(name, field)| (name, without_nulls(field)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(without_nulls).collect()),
        plain @ (Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) => plain,
    }
}

/// The [`io::ErrorKind`] of a reqwest error, from its source chain.
fn io_error_kind(error: &reqwest::Error) -> ErrorKind {
    let mut source = error.source();
    while let Some(current) = source {
        if let Some(io_error) = current.downcast_ref::<io::Error>() {
            return io_error.kind();
        }
        source = current.source();
    }
    ErrorKind::Other
}
