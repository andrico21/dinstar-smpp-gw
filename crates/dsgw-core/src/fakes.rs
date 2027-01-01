//! The test fakes: `FakeTransport` and `FakeMessenger` (plan §R19).
//!
//! Compiled under `cfg(any(test, feature = "test-fakes"))` so the
//! `dsgw-fakes` bin (todo 38) and downstream harnesses can use them. Both
//! fakes record every call and are fully scriptable, including **deferred**
//! responses (a submit/deliver stays in flight until the test releases it)
//! and an in-flight set the test can inspect (todo 29 test (l)).

use core::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, mpsc, oneshot};
use uuid::Uuid;

use crate::{
    messenger::{Messenger, Reaction, RetryButton, TopicId},
    model::{
        DeliverError, DeliveryIds, Destination, InboundRender, OutboundSms, SubmitError,
        SubmitReceipt, TransportEvent, TransportState,
    },
    transport::DeviceTransport,
};

/// A recorded call of [`FakeTransport::submit`] (todo 29).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SubmitCall {
    /// The submitted SMS.
    pub sms: OutboundSms,
}

/// A recorded call of [`FakeMessenger`] (todos 28, 31).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MessengerCall {
    /// A `deliver` call.
    Deliver {
        /// The destination.
        destination: Destination,
        /// The rendered SMS.
        render: InboundRender,
    },
    /// A `react` call.
    React {
        /// The chat.
        chat: i64,
        /// The message id.
        message_id: i32,
        /// The reaction.
        reaction: Reaction,
    },
    /// A `reply` call.
    Reply {
        /// The chat.
        chat: i64,
        /// The message id.
        message_id: i32,
        /// The reply text.
        text: dsgw_sms::SmsText,
        /// The Retry button, when present.
        retry: Option<RetryButton>,
    },
    /// An `ensure_topic` call.
    EnsureTopic {
        /// The chat.
        chat: i64,
        /// The topic name.
        name: String,
    },
    /// A `notify_paused` call.
    NotifyPaused {
        /// The destination.
        destination: Destination,
    },
}

/// The scripted response of [`FakeTransport::submit`] (todo 29).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubmitScript {
    /// Accept with `message_id`.
    Ok(String),
    /// Reject with a raw status.
    Rejected(u32),
    /// Throttled.
    Throttled,
    /// Ambiguous with a detail.
    Ambiguous(String),
    /// Not bound.
    NotBound,
    /// Stay in flight until the test releases it (deferred).
    Deferred,
}

/// The scripted response of [`FakeMessenger::deliver`] (todos 28, 31).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DeliverScript {
    /// Deliver with `message_id`.
    Ok(i32),
    /// Deliver with every id of `message_ids`.
    OkMany(Vec<i32>),
    /// A retryable error.
    Retryable(String),
    /// A permanent error.
    Permanent(String),
    /// The forum topic does not exist any more.
    TopicGone,
    /// Stay in flight until the test releases it (deferred).
    Deferred,
}

/// Locks a mutex, recovering from a poisoned lock (the fakes are test
/// infrastructure; a poisoned lock must not cascade).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One deferred submit: the release sender and (until `submit` takes it) the
/// matching receiver.
type DeferredSubmit = (
    oneshot::Sender<Result<SubmitReceipt, SubmitError>>,
    Option<oneshot::Receiver<Result<SubmitReceipt, SubmitError>>>,
);

/// A fake device transport (todo 29 test (l)).
///
/// Records every submit, scripts the responses (including deferred ones)
/// and tracks the in-flight set.
#[derive(Debug)]
#[non_exhaustive]
pub struct FakeTransport {
    /// The current connection state.
    state: Mutex<TransportState>,
    /// The scripted submit responses (FIFO; the last repeats).
    scripts: Mutex<Vec<SubmitScript>>,
    /// Every recorded submit call.
    calls: Mutex<Vec<SubmitCall>>,
    /// The in-flight outbound ids.
    in_flight: Mutex<Vec<Uuid>>,
    /// The deferred submit channels (sender + receiver until `submit` takes it).
    deferred: Mutex<Vec<DeferredSubmit>>,
    /// Notified when a deferred receiver is taken by `submit`.
    deferred_notify: Notify,
    /// The sender of the injected transport events.
    events_tx: mpsc::Sender<TransportEvent>,
    /// The receiver of the injected transport events (taken once).
    events_rx: Mutex<Option<mpsc::Receiver<TransportEvent>>>,
}

impl FakeTransport {
    /// Builds a fake transport with no scripted responses.
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        let (events_tx, events_rx) = mpsc::channel(64);
        Self {
            state: Mutex::new(TransportState::Disconnected),
            scripts: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            in_flight: Mutex::new(Vec::new()),
            deferred: Mutex::new(Vec::new()),
            deferred_notify: Notify::new(),
            events_tx,
            events_rx: Mutex::new(Some(events_rx)),
        }
    }

    /// Scripts the next `submit` responses (FIFO; the last script repeats).
    ///
    /// A [`SubmitScript::Deferred`] entry registers its release channel in the
    /// deferred queue immediately, so a test can [`release_deferred`](Self::release_deferred)
    /// before the submit future is first polled.
    #[inline]
    pub fn script(&self, scripts: Vec<SubmitScript>) {
        let mut deferred = lock(&self.deferred);
        for script in &scripts {
            if matches!(script, SubmitScript::Deferred) {
                let (tx, rx) = oneshot::channel();
                deferred.push((tx, Some(rx)));
            }
        }
        drop(deferred);
        lock(&self.scripts).extend(scripts);
    }

    /// The recorded submit calls.
    #[must_use]
    #[inline]
    pub fn calls(&self) -> Vec<SubmitCall> {
        lock(&self.calls).clone()
    }

    /// The in-flight outbound ids (todo 29 test (l)).
    #[must_use]
    #[inline]
    pub fn in_flight(&self) -> Vec<Uuid> {
        lock(&self.in_flight).clone()
    }

    /// Releases every deferred submit with `result`.
    ///
    /// Waits until every deferred receiver has been taken by `submit` (so a
    /// caller may release before the submit future is first polled), then
    /// sends `result` to each deferred sender.
    // cancel-safe: it only waits, and changes the list after the wait.
    #[inline]
    pub async fn release_deferred(&self, result: &Result<SubmitReceipt, SubmitError>) {
        loop {
            let pending = {
                let deferred = lock(&self.deferred);
                deferred.iter().any(|(_tx, rx)| rx.is_some())
            };
            if !pending {
                break;
            }
            self.deferred_notify.notified().await;
        }
        let senders: Vec<oneshot::Sender<Result<SubmitReceipt, SubmitError>>> =
            lock(&self.deferred).drain(..).map(|(tx, _rx)| tx).collect();
        for sender in senders {
            drop(sender.send(result.clone()));
        }
    }

    /// Releases the first deferred submit with `result` (todo 29 test (l)).
    ///
    /// Waits until the first deferred receiver has been taken by `submit`
    /// (so a caller may release before the submit future is first polled),
    /// then sends `result` to that sender only.
    // cancel-safe: it only waits, and changes the list after the wait.
    #[inline]
    pub async fn release_deferred_one(&self, result: &Result<SubmitReceipt, SubmitError>) {
        loop {
            let pending = {
                let deferred = lock(&self.deferred);
                deferred.first().is_some_and(|(_tx, rx)| rx.is_some())
            };
            if !pending {
                break;
            }
            self.deferred_notify.notified().await;
        }
        let taken = {
            let mut deferred = lock(&self.deferred);
            if deferred.is_empty() {
                None
            } else {
                Some(deferred.remove(0).0)
            }
        };
        if let Some(sender) = taken {
            drop(sender.send(result.clone()));
        }
    }

    /// Injects a transport event.
    #[inline]
    pub fn inject_event(&self, event: TransportEvent) {
        drop(self.events_tx.try_send(event));
    }

    /// Sets the connection state.
    #[inline]
    pub fn set_state(&self, state: TransportState) {
        *lock(&self.state) = state;
    }

    /// Removes `id` from the in-flight set.
    fn remove_in_flight(&self, id: Uuid) {
        lock(&self.in_flight).retain(|in_flight| *in_flight != id);
    }
}

impl Default for FakeTransport {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceTransport for FakeTransport {
    #[inline]
    fn submit(
        &self,
        sms: OutboundSms,
    ) -> impl Future<Output = Result<SubmitReceipt, SubmitError>> + Send {
        let id = sms.outbound_id;
        let transport = self;
        lock(&self.in_flight).push(id);
        lock(&self.calls).push(SubmitCall { sms });
        let script = {
            let mut guard = lock(&self.scripts);
            if guard.len() > 1 {
                guard.remove(0)
            } else {
                guard
                    .first()
                    .cloned()
                    .unwrap_or(SubmitScript::Ok(String::new()))
            }
        };
        // The deferred channel was registered by `script`; take the matching
        // receiver here so the future can await it.
        let deferred_rx = if matches!(script, SubmitScript::Deferred) {
            let taken = {
                let mut deferred = lock(&self.deferred);
                deferred.iter_mut().find_map(|(_tx, rx)| rx.take())
            };
            self.deferred_notify.notify_waiters();
            taken
        } else {
            None
        };
        async move {
            match script {
                SubmitScript::Ok(message_id) => {
                    transport.remove_in_flight(id);
                    Ok(SubmitReceipt { message_id })
                }
                SubmitScript::Rejected(status) => {
                    transport.remove_in_flight(id);
                    Err(SubmitError::Rejected(status))
                }
                SubmitScript::Throttled => {
                    transport.remove_in_flight(id);
                    Err(SubmitError::Throttled)
                }
                SubmitScript::Ambiguous(detail) => {
                    transport.remove_in_flight(id);
                    Err(SubmitError::Ambiguous(detail))
                }
                SubmitScript::NotBound => {
                    transport.remove_in_flight(id);
                    Err(SubmitError::NotBound)
                }
                SubmitScript::Deferred => {
                    let receiver = deferred_rx.unwrap_or_else(|| {
                        #[expect(
                            clippy::unreachable,
                            reason = "the deferred receiver is set for Deferred"
                        )]
                        {
                            unreachable!("the deferred receiver is set for Deferred")
                        }
                    });
                    receiver.await.map_or_else(
                        |_recv_error| {
                            transport.remove_in_flight(id);
                            Err(SubmitError::Ambiguous("released".to_owned()))
                        },
                        |result| {
                            transport.remove_in_flight(id);
                            result
                        },
                    )
                }
            }
        }
    }

    #[inline]
    fn events(&self) -> mpsc::Receiver<TransportEvent> {
        lock(&self.events_rx).take().unwrap_or_else(|| {
            #[expect(clippy::unreachable, reason = "the event receiver is taken once")]
            {
                unreachable!("the event receiver is taken once")
            }
        })
    }

    #[inline]
    fn state(&self) -> TransportState {
        *lock(&self.state)
    }
}

/// A fake messenger (todos 28, 31).
///
/// Records every call and scripts the `deliver` responses (including
/// deferred ones).
#[derive(Debug)]
#[non_exhaustive]
pub struct FakeMessenger {
    /// Every recorded messenger call.
    calls: Mutex<Vec<MessengerCall>>,
    /// The scripted deliver responses (FIFO; the last repeats).
    scripts: Mutex<Vec<DeliverScript>>,
    /// The deferred deliver senders.
    deferred: Mutex<Vec<oneshot::Sender<Result<DeliveryIds, DeliverError>>>>,
    /// The next topic id handed out by `ensure_topic`.
    topics: Mutex<i32>,
    /// The scripted topic ids (FIFO; the last repeats).
    topic_scripts: Mutex<Vec<i32>>,
}

impl FakeMessenger {
    /// Builds a fake messenger with no scripted responses.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            scripts: Mutex::new(Vec::new()),
            deferred: Mutex::new(Vec::new()),
            topics: Mutex::new(500),
            topic_scripts: Mutex::new(Vec::new()),
        }
    }

    /// Scripts the topic ids handed out by `ensure_topic` (FIFO; the last
    /// script repeats).
    #[inline]
    pub fn script_topics(&self, scripts: Vec<i32>) {
        lock(&self.topic_scripts).extend(scripts);
    }

    /// Scripts the next `deliver` responses (FIFO; the last script repeats).
    #[inline]
    pub fn script(&self, scripts: Vec<DeliverScript>) {
        lock(&self.scripts).extend(scripts);
    }

    /// The recorded calls.
    #[must_use]
    #[inline]
    pub fn calls(&self) -> Vec<MessengerCall> {
        lock(&self.calls).clone()
    }

    /// Releases every deferred deliver with `result`.
    #[inline]
    pub fn release_deferred(&self, result: &Result<DeliveryIds, DeliverError>) {
        let senders: Vec<oneshot::Sender<Result<DeliveryIds, DeliverError>>> =
            lock(&self.deferred).drain(..).collect();
        for sender in senders {
            drop(sender.send(result.clone()));
        }
    }
}

impl Default for FakeMessenger {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Messenger for FakeMessenger {
    #[inline]
    fn deliver(
        &self,
        destination: Destination,
        render: InboundRender,
    ) -> Pin<Box<dyn Future<Output = Result<DeliveryIds, DeliverError>> + Send + '_>> {
        let messenger = self;
        lock(&self.calls).push(MessengerCall::Deliver {
            destination,
            render,
        });
        let script = {
            let mut guard = lock(&self.scripts);
            if guard.len() > 1 {
                guard.remove(0)
            } else {
                guard.first().cloned().unwrap_or(DeliverScript::Ok(0))
            }
        };
        Box::pin(async move {
            match script {
                DeliverScript::Ok(message_id) => Ok(DeliveryIds {
                    chat_id: 0,
                    message_ids: vec![message_id],
                }),
                DeliverScript::OkMany(message_ids) => Ok(DeliveryIds {
                    chat_id: 0,
                    message_ids,
                }),
                DeliverScript::Retryable(detail) => Err(DeliverError::Retryable(detail)),
                DeliverScript::Permanent(detail) => Err(DeliverError::Permanent(detail)),
                DeliverScript::TopicGone => Err(DeliverError::TopicGone),
                DeliverScript::Deferred => {
                    let (sender, receiver) = oneshot::channel();
                    lock(&messenger.deferred).push(sender);
                    receiver.await.unwrap_or_else(|_recv_error| {
                        Err(DeliverError::Retryable("released".to_owned()))
                    })
                }
            }
        })
    }

    #[inline]
    fn react(&self, chat: i64, message_id: i32, reaction: Reaction) {
        lock(&self.calls).push(MessengerCall::React {
            chat,
            message_id,
            reaction,
        });
    }

    #[inline]
    fn reply(
        &self,
        chat: i64,
        message_id: i32,
        text: dsgw_sms::SmsText,
        retry: Option<RetryButton>,
    ) {
        lock(&self.calls).push(MessengerCall::Reply {
            chat,
            message_id,
            text,
            retry,
        });
    }

    #[inline]
    fn reply_queued(
        &self,
        chat: i64,
        message_id: i32,
        text: dsgw_sms::SmsText,
        retry: Option<RetryButton>,
    ) {
        lock(&self.calls).push(MessengerCall::Reply {
            chat,
            message_id,
            text,
            retry,
        });
    }

    #[inline]
    fn ensure_topic(
        &self,
        chat: i64,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<TopicId, DeliverError>> + Send + '_>> {
        lock(&self.calls).push(MessengerCall::EnsureTopic { chat, name });
        let taken = {
            let mut scripts = lock(&self.topic_scripts);
            if scripts.len() > 1 {
                scripts.remove(0)
            } else {
                let scripted = scripts.first().copied();
                drop(scripts);
                scripted.unwrap_or_else(|| {
                    let mut topics = lock(&self.topics);
                    let taken = *topics;
                    *topics = taken.saturating_add(1);
                    taken
                })
            }
        };
        Box::pin(async move { Ok(TopicId::new(taken)) })
    }

    #[inline]
    fn notify_paused(&self, destination: Destination) {
        lock(&self.calls).push(MessengerCall::NotifyPaused { destination });
    }
}
