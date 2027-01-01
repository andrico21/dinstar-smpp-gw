//! The `run` subcommand: the daemon (plan §R10.1, todo 33).
//!
//! [`run_daemon`] opens the store, serves `/healthz`, `/readyz` and
//! `/metrics`, reacts to the stop and the reload signals and shuts the
//! store down cleanly.

use alloc::sync::Arc;
use core::{convert::Infallible, fmt, net::SocketAddr, time::Duration};
use std::{io, path::PathBuf};

use dsgw_core::{
    DeliveryWorker, DeviceTransport as _, DlrProcessor, DlrWake, Guard, GuardError,
    InboundPipeline, IngestLinks, LineStatus, Messenger, MeteredStore, OutboundPipeline,
    PausedDestinations, RetentionSweeper, Shared, SmppTransport, StorePort, TelegramMessenger,
    TimeSource, UpdateIngest, ValidConfig, history_rules, reassembly_timeout_ticker,
};
use dsgw_observe::{LogHandle, Metrics, SyslogSender, set_number_hasher, set_pii_mode};
use dsgw_store::{Command, KeyRing, Store, StoreError, StoreHandle};
use dsgw_telegram::{BotClient, ChatMemberUpdated, Clock, CountingObserver};
use dsgw_tls::{KxObserver, PqMode, TlsError, TlsPolicy, client_config};
use secrecy::ExposeSecret;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot, watch},
    task::spawn_blocking,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    device::{DeviceError, DeviceStatus, start_device},
    health::{HealthState, serve},
    reload::{pii_mode, reload},
    secrets::Secrets,
    signals::{Signal, Signals},
    supervise::{Stage, SuperviseError, Supervisor},
    syslog::{prepare_syslog, spawn_syslog},
};

/// The heartbeat interval of the run loop (5 s).
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5_u64);

/// The timeout of the store shutdown command (2 s).
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2_u64);

/// The dependencies [`run_daemon`] is started with.
#[non_exhaustive]
pub struct RunDeps {
    /// The monotonic clock of the run loop.
    pub clock: Arc<dyn Clock>,
    /// The log handle, for the SIGHUP filter reload.
    pub log: Option<LogHandle>,
    /// The syslog sender of the process; only the original holds the
    /// receiver, a clone has none.
    pub syslog: Option<SyslogSender>,
    /// The signal source.
    pub signals: Box<dyn Signals>,
    /// The config path, for the SIGHUP reload.
    pub config_path: Option<PathBuf>,
    /// The sender of the bound health address, for the tests.
    pub ready: Option<oneshot::Sender<SocketAddr>>,
}

impl fmt::Debug for RunDeps {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunDeps")
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl RunDeps {
    /// Builds [`RunDeps`] with every optional dependency unset.
    #[must_use]
    #[inline]
    pub fn new(clock: Arc<dyn Clock>, signals: Box<dyn Signals>) -> Self {
        Self {
            clock,
            log: None,
            syslog: None,
            signals,
            config_path: None,
            ready: None,
        }
    }
}

/// Why [`run_daemon`] stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// The store could not be opened.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The health listener could not be bound.
    #[error("health listener: {0}")]
    Health(#[source] io::Error),
    /// A supervised task failed.
    #[error(transparent)]
    Task(#[from] SuperviseError),
    /// The TLS client config could not be built.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The Telegram client could not be built.
    #[error("telegram client: {0}")]
    Telegram(String),
    /// The Telegram startup check failed.
    #[error("telegram start check: {0}")]
    Guard(#[from] GuardError),
    /// The device could not be started.
    #[error(transparent)]
    Device(#[from] DeviceError),
}

impl RunError {
    /// The process exit code of this error (§R10.4).
    #[must_use]
    #[inline]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Store(StoreError::Locked { path: _ }) => 5_u8,
            Self::Store(StoreError::KeyMismatch | StoreError::KeysFile { reason: _ }) => 3_u8,
            Self::Store(_)
            | Self::Health(_)
            | Self::Task(_)
            | Self::Tls(_)
            | Self::Telegram(_)
            | Self::Guard(_)
            | Self::Device(_) => 1_u8,
        }
    }
}

/// The state every supervised task of one run shares.
struct Core {
    /// The validated configuration.
    config: Arc<ValidConfig>,
    /// The shared configuration, swapped by the reload task.
    shared: Arc<Shared<ValidConfig>>,
    /// The secret material (the SMPP password, the bot token).
    secrets: Secrets,
    /// The monotonic clock.
    clock: Arc<dyn Clock>,
    /// The metrics registry.
    metrics: Arc<Metrics>,
    /// The health and readiness state.
    health: Arc<HealthState>,
    /// The store handle.
    handle: StoreHandle,
    /// The metered store port (plan §R11.4).
    store: Arc<dyn StorePort>,
    /// The paused-destinations registry (plan §R6.8).
    paused: PausedDestinations,
    /// The DLR wake-up (plan §R19).
    dlr_wake: DlrWake,
}

/// Builds the metrics registry: a clone of `syslog` when one is given, a
/// fresh sender otherwise. Only the original sender holds the receiver, so
/// the clone the registry gets never drains the channel.
fn metrics_for(syslog: Option<&SyslogSender>) -> Arc<Metrics> {
    let sender = syslog.map_or_else(SyslogSender::new, Clone::clone);
    Arc::new(Metrics::with_syslog(env!("CARGO_PKG_VERSION"), sender))
}

/// Installs the number hasher of hashed mode over `keyring` and selects the
/// configured PII mode.
fn install_pii(keyring: &Arc<KeyRing>, config: &ValidConfig) {
    let hasher_keyring = Arc::clone(keyring);
    let hasher_installed = set_number_hasher(Box::new(move |digits: &str| {
        hasher_keyring.log_hash(digits)
    }));
    if !hasher_installed {
        debug!("a number hasher is already installed");
    }
    set_pii_mode(pii_mode(config.logging.pii));
}

/// The signals task: `Stop` cancels the root, `Reload` re-reads the config,
/// an exhausted source waits for the token. It ends only with its token, so
/// an early end counts as a failure.
///
/// # Errors
///
/// Never: the task is infallible.
// cancel-safe: the reload itself does not wait; only the wait for a signal is
// dropped.
async fn signals_task(
    core: Arc<Core>,
    mut signals: Box<dyn Signals>,
    config_path: Option<PathBuf>,
    log: Option<LogHandle>,
    root: CancellationToken,
    token: CancellationToken,
) -> Result<(), Infallible> {
    loop {
        tokio::select! {
            biased;
            () = token.cancelled() => return Ok(()),
            signal = signals.next() => match signal {
                Some(Signal::Stop) => root.cancel(),
                Some(Signal::Reload) => {
                    if let Some(path) = config_path.as_deref() {
                        reload(path, &core.shared, log.as_ref());
                    }
                    let rules = history_rules(&core.shared.load());
                    core.handle.set_history_rules(rules);
                }
                None => {
                    token.cancelled().await;
                    return Ok(());
                }
            },
        }
    }
}

/// The heartbeat task: beats, then every [`HEARTBEAT_INTERVAL`] beats and
/// publishes the inbound backlog; it ends with its token.
///
/// # Errors
///
/// Never: the task is infallible.
// cancel-safe: the beat and the backlog gauge are written before the next
// wait; a cancelled call loses nothing.
async fn heartbeat(core: Arc<Core>, token: CancellationToken) -> Result<(), Infallible> {
    let health = Arc::clone(&core.health);
    let metrics = Arc::clone(&core.metrics);
    let handle = core.handle.clone();
    let clock = Arc::clone(&core.clock);
    health.beat();
    let mut next = clock.now();
    loop {
        tokio::select! {
            biased;
            () = token.cancelled() => return Ok(()),
            () = clock.sleep_async(next) => {}
        }
        health.beat();
        match handle.inbound_backlog().await {
            Ok(depth) => {
                let bounded = i64::try_from(depth).unwrap_or(i64::MAX);
                metrics.set_inbound_backlog(bounded);
            }
            Err(error) => warn!(error = %error, "the inbound backlog could not be read"),
        }
        next = clock.now().checked_add(HEARTBEAT_INTERVAL).unwrap_or(next);
    }
}

/// Builds the Bot API client with the PQ-prefer and the PQ-off TLS
/// configs (plan §R9, §R12).
///
/// # Errors
///
/// [`RunError::Tls`] when a TLS client config cannot be built and
/// [`RunError::Telegram`] when the client cannot be built.
fn bot_client(core: &Core, secrets: &Secrets) -> Result<Arc<BotClient>, RunError> {
    let telegram = &core.config.telegram;
    let shared_metrics: Arc<Metrics> = Arc::clone(&core.metrics);
    let counting = Arc::new(CountingObserver::new(shared_metrics));
    let shared_counting: Arc<CountingObserver> = Arc::clone(&counting);
    let observer: Arc<dyn KxObserver> = shared_counting;
    let policy = TlsPolicy::new().with_min_tls(telegram.min_tls);
    let prefer = client_config(
        &policy.clone().with_pq_mode(telegram.pq_mode),
        "telegram",
        Arc::clone(&observer),
    )?;
    let classic = client_config(
        &policy.with_pq_mode(PqMode::Off),
        "telegram",
        Arc::clone(&observer),
    )?;
    let token = secrets.telegram_bot_token.expose_secret().to_owned();
    let proxy = secrets
        .telegram_proxy_url
        .as_ref()
        .map(ExposeSecret::expose_secret);
    let cooldown = Duration::from_secs(telegram.pq_fallback_cooldown.as_secs());
    let bot = BotClient::new(
        token,
        telegram.api_base_url.clone(),
        proxy,
        &prefer,
        (telegram.pq_mode == PqMode::Prefer).then_some(&classic),
        &core.clock,
        &counting,
        Some(&core.metrics),
        cooldown,
    )
    .map_err(|error| RunError::Telegram(error.to_string()))?;
    Ok(Arc::new(bot))
}

/// The Telegram side of the daemon: the bot client, the messenger and the
/// membership-change sender, kept alive until the daemon stops (plan todo 33).
#[derive(Clone)]
struct Telegram {
    /// The Bot API client.
    bot: Arc<BotClient>,
    /// The Telegram messenger.
    messenger: Arc<TelegramMessenger>,
    /// The sender of the `chat_member` updates.
    chat_members: mpsc::UnboundedSender<ChatMemberUpdated>,
}

/// Spawns the delivery, receipt and reassembly workers (plan todo 33).
fn spawn_workers(core: &Core, messenger: &Arc<dyn Messenger>, supervisor: &mut Supervisor) {
    let delivery_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "delivery",
        Stage::Rest,
        DeliveryWorker::run(
            Arc::clone(&core.store),
            Arc::clone(&core.config),
            Arc::clone(messenger),
            core.paused.clone(),
            Arc::clone(&core.clock),
            delivery_token,
        ),
    );
    let receipts_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "receipts",
        Stage::Rest,
        DlrProcessor::run(
            core.dlr_wake.clone(),
            Arc::clone(&core.store),
            Arc::clone(messenger),
            Arc::clone(&core.config),
            Arc::clone(&core.metrics),
            Arc::clone(&core.clock),
            receipts_token,
        ),
    );
    let reassembly_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "reassembly",
        Stage::Rest,
        reassembly_timeout_ticker(
            Arc::clone(&core.store),
            TimeSource::new(Arc::clone(&core.clock)),
            Arc::clone(&core.config),
            reassembly_token,
        ),
    );
}

/// Starts the Telegram side: the outbox, the guard and the workers
/// (plan todo 33).
///
/// # Errors
///
/// [`RunError::Tls`], [`RunError::Telegram`] and [`RunError::Guard`] when
/// the client, the TLS config or the startup check fails.
// cancel-safe: the program is stopping then; the supervisor stops the tasks
// that run already.
async fn start_telegram(
    core: &Core,
    secrets: &Secrets,
    supervisor: &mut Supervisor,
) -> Result<Telegram, RunError> {
    let bot = bot_client(core, secrets)?;
    let (messenger, outbox) = TelegramMessenger::new(Arc::clone(&bot), Arc::clone(&core.store));
    let telegram_messenger: Arc<TelegramMessenger> = Arc::new(messenger);
    let cloned_messenger: Arc<TelegramMessenger> = Arc::clone(&telegram_messenger);
    let shared_messenger: Arc<dyn Messenger> = cloned_messenger;
    let outbox_token = supervisor.token(Stage::Rest);
    supervisor.spawn("outbox", Stage::Rest, async move {
        outbox.run(outbox_token).await;
        Ok::<(), Infallible>(())
    });
    let guard = Guard::start(
        Arc::clone(&bot),
        Arc::clone(&core.shared),
        core.paused.clone(),
        Arc::clone(&shared_messenger),
        Arc::clone(&core.metrics),
    )
    .await?;
    let (chat_members, changes) = mpsc::unbounded_channel();
    let guard_token = supervisor.token(Stage::Intake);
    supervisor.spawn("guard", Stage::Intake, guard.run(changes, guard_token));
    spawn_workers(core, &shared_messenger, supervisor);
    Ok(Telegram {
        bot,
        messenger: telegram_messenger,
        chat_members,
    })
}

/// Starts the gateway side: the device, the session status, the inbound and
/// outbound pipelines and the update poller (plan todo 33).
///
/// # Errors
///
/// [`RunError::Device`] when the device cannot be started.
fn start_gateway(
    core: &Core,
    telegram: &Telegram,
    supervisor: &mut Supervisor,
) -> Result<(), RunError> {
    let device = start_device(
        &core.config,
        &core.secrets.smpp_password,
        &core.metrics,
        supervisor.token(Stage::Session),
    )?;
    let transport: Arc<SmppTransport> = Arc::clone(&device.transport);
    let status = Arc::new(DeviceStatus::new(Arc::clone(&device.transport)));
    let session_handle = device.handle.clone();
    supervisor.spawn("session", Stage::Session, async move {
        session_handle.closed().await;
        Ok::<(), Infallible>(())
    });
    let status_token = supervisor.token(Stage::Rest);
    let status_health = Arc::clone(&core.health);
    let status_for_follow = Arc::clone(&status);
    supervisor.spawn("status", Stage::Rest, async move {
        status_for_follow.follow(&status_health, status_token).await;
        Ok::<(), Infallible>(())
    });
    spawn_inbound(core, telegram, &transport, supervisor);
    spawn_outbound(core, telegram, &device.transport, supervisor);
    spawn_poller(core, telegram, status, supervisor);
    Ok(())
}

/// The inbound pipeline task of the gateway (plan todo 33).
#[inline]
fn spawn_inbound(
    core: &Core,
    telegram: &Telegram,
    transport: &Arc<SmppTransport>,
    supervisor: &mut Supervisor,
) {
    let token = supervisor.token(Stage::Rest);
    let store = Arc::clone(&core.store);
    let config = Arc::clone(&core.config);
    let messenger = Arc::clone(&telegram.messenger);
    let paused = core.paused.clone();
    let dlr_wake = core.dlr_wake.clone();
    let clock = Arc::clone(&core.clock);
    supervisor.spawn(
        "inbound",
        Stage::Rest,
        InboundPipeline::run(
            transport.events(),
            store,
            config,
            messenger,
            paused,
            dlr_wake,
            clock,
            token,
        ),
    );
}

/// The outbound pipeline task of the gateway (plan todo 33).
#[inline]
fn spawn_outbound(
    core: &Core,
    telegram: &Telegram,
    transport: &Arc<SmppTransport>,
    supervisor: &mut Supervisor,
) {
    let token = supervisor.token(Stage::Outbound);
    let store = Arc::clone(&core.store);
    let outbound_transport = Arc::clone(transport);
    let messenger = Arc::clone(&telegram.messenger);
    let config = Arc::clone(&core.config);
    let dlr_wake = core.dlr_wake.clone();
    let clock = Arc::clone(&core.clock);
    supervisor.spawn(
        "outbound",
        Stage::Outbound,
        OutboundPipeline::run(
            store,
            outbound_transport,
            messenger,
            config,
            dlr_wake,
            clock,
            token,
        ),
    );
}

/// The update poller and the poll-watch task of the gateway (plan todo 33).
#[inline]
fn spawn_poller(
    core: &Core,
    telegram: &Telegram,
    status: Arc<DeviceStatus>,
    supervisor: &mut Supervisor,
) {
    let (polled_tx, polled_rx) = watch::channel(0_u64);
    let poller_token = supervisor.token(Stage::Intake);
    let poller_store = Arc::clone(&core.store);
    let poller_shared = Arc::clone(&core.shared);
    let poller_status: Arc<dyn LineStatus> = status;
    let poller_clock = Arc::clone(&core.clock);
    let poller_bot = Arc::clone(&telegram.bot);
    let poller_messenger = Arc::clone(&telegram.messenger);
    let poller_chat_members = telegram.chat_members.clone();
    supervisor.spawn("poller", Stage::Intake, async move {
        UpdateIngest::new(
            poller_store,
            poller_shared,
            poller_status,
            TimeSource::new(poller_clock),
        )
        .run(
            poller_bot,
            poller_messenger,
            IngestLinks::new(poller_chat_members, polled_tx),
            poller_token,
        )
        .await;
        Ok::<(), Infallible>(())
    });
    let poll_watch_token = supervisor.token(Stage::Rest);
    let poll_watch_health = Arc::clone(&core.health);
    supervisor.spawn("polled", Stage::Rest, async move {
        let mut watch_rx = polled_rx;
        loop {
            tokio::select! {
                biased;
                () = poll_watch_token.cancelled() => {
                    let _drained = watch_rx.changed().await;
                    break;
                }
                changed = watch_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    poll_watch_health.polled();
                }
            }
        }
        Ok::<(), Infallible>(())
    });
}

/// Runs the daemon: opens the store, serves the health endpoints, reacts to
/// the signals and shuts the store down cleanly (§R10.1, §R10.3).
///
/// # Errors
///
/// [`RunError::Store`] when the store cannot be opened,
/// [`RunError::Health`] when the health listener cannot be bound and
/// [`RunError::Task`] when a supervised task fails.
// NOT cancel-safe: it runs to its end; a stop goes through the cancel token.
#[inline]
pub async fn run_daemon(
    config: ValidConfig,
    secrets: Secrets,
    deps: RunDeps,
) -> Result<(), RunError> {
    let RunDeps {
        clock,
        log,
        syslog,
        signals,
        config_path,
        ready,
    } = deps;
    let metrics = metrics_for(syslog.as_ref());
    let syslog_task = prepare_syslog(&config, syslog.as_ref(), &metrics)?;
    let health = Arc::new(HealthState::new(Arc::clone(&metrics)));
    let listener = TcpListener::bind(&config.health.listen)
        .await
        .map_err(RunError::Health)?;
    let local_addr = listener.local_addr().map_err(RunError::Health)?;

    let keyring = Arc::new(KeyRing::parse(secrets.storage_keys.expose_secret())?);
    install_pii(&keyring, &config);
    let shared_config = Arc::new(config.clone());
    let shared = Arc::new(Shared::new((*shared_config).clone()));
    let store = Store::open(&shared_config.instance.data_dir, keyring)?;
    health.set_store_open(true);

    let metered: Arc<dyn StorePort> =
        Arc::new(MeteredStore::new(store.handle(), Arc::clone(&metrics)));
    store.handle().set_history_rules(history_rules(&config));
    let core = Arc::new(Core {
        config: Arc::clone(&shared_config),
        shared: Arc::clone(&shared),
        secrets,
        clock: Arc::clone(&clock),
        metrics: Arc::clone(&metrics),
        health: Arc::clone(&health),
        handle: store.handle(),
        store: metered,
        paused: PausedDestinations::new(),
        dlr_wake: DlrWake::new(),
    });

    let root = CancellationToken::new();
    let mut supervisor = Supervisor::new(root.clone());

    let health_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "health",
        Stage::Rest,
        serve(listener, Arc::clone(&health), health_token),
    );

    let signals_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "signals",
        Stage::Rest,
        signals_task(
            Arc::clone(&core),
            signals,
            config_path,
            log,
            root.clone(),
            signals_token,
        ),
    );

    let heartbeat_token = supervisor.token(Stage::Rest);
    supervisor.spawn(
        "heartbeat",
        Stage::Rest,
        heartbeat(Arc::clone(&core), heartbeat_token),
    );
    spawn_retention(&mut supervisor, &core);
    spawn_syslog(syslog_task, &mut supervisor);

    let started = tokio::select! {
        biased;
        () = root.cancelled() => None,
        result = start_telegram(&core, &core.secrets, &mut supervisor) => Some(result),
    };
    let (telegram, failure) = match started {
        None => (None, None),
        Some(Ok(side)) => (Some(side), None),
        Some(Err(error)) => (None, Some(error)),
    };
    let gateway_failure = telegram.as_ref().map_or_else(
        || None,
        |side| start_gateway(&core, side, &mut supervisor).err(),
    );
    if failure.is_some() || gateway_failure.is_some() {
        root.cancel();
    } else if let Some(sender) = ready {
        let _sent = sender.send(local_addr);
    } else {
        let _waited = root.cancelled();
    }
    let result = supervisor
        .run(Duration::from_secs(
            core.config.gateway.shutdown_grace.as_secs(),
        ))
        .await
        .map_err(RunError::Task);

    if let Some(side) = &telegram {
        let _connected = side.chat_members.strong_count();
    }
    drop(telegram);
    close_store(core.handle.clone(), store).await;
    failure.or(gateway_failure).map_or(result, Err)
}

/// Spawns the retention sweeper task (§R8.7).
fn spawn_retention(supervisor: &mut Supervisor, core: &Arc<Core>) {
    let retention_token = supervisor.token(Stage::Rest);
    let retention_store = Arc::clone(&core.store);
    let retention_shared = Arc::clone(&core.shared);
    let retention_time = TimeSource::new(Arc::clone(&core.clock));
    supervisor.spawn("retention", Stage::Rest, async move {
        RetentionSweeper::run(
            retention_store,
            retention_shared,
            retention_time,
            retention_token,
        )
        .await;
        Ok::<(), Infallible>(())
    });
}

/// Sends the store shutdown command and drops the store on a blocking
/// thread; an `Err` answer and a timeout are both logged (plan todo 33).
// NOT cancel-safe: the store may stay open until the program ends.
async fn close_store(handle: StoreHandle, store: Store) {
    let shutdown = timeout(SHUTDOWN_TIMEOUT, handle.send(Command::Shutdown)).await;
    match shutdown {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => warn!(error = %error, "the store shutdown command failed"),
        Err(_elapsed) => warn!("the store shutdown did not finish in time"),
    }
    let _joined = spawn_blocking(move || drop(store)).await;
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

    use alloc::sync::Arc;
    use core::{
        error::Error,
        future::{pending, ready},
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use std::{
        fs, io,
        path::PathBuf,
        sync::{Mutex, PoisonError},
        time::Instant,
    };

    use dsgw_core::{DlrWake, MeteredStore, PausedDestinations, PiiMode, Shared, ValidConfig};
    use dsgw_observe::{Metrics, set_number_hasher};
    use dsgw_store::{Command, CommandResult, DeliverOutcome, DeliverRequest, KeyRing, Store};
    use dsgw_telegram::Clock;
    use jiff::Timestamp;
    use secrecy::SecretString;
    use tempfile::TempDir;
    use tokio::time::{Instant as TokioInstant, sleep};
    use tokio_util::sync::CancellationToken;
    use tracing::dispatcher::with_default;
    use tracing_subscriber::{fmt as tracing_fmt, fmt::MakeWriter};

    use super::{Core, heartbeat, install_pii};
    use crate::{config_load::load_valid, health::HealthState, secrets::Secrets};

    /// The storage key line of these tests.
    const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

    /// The debug message [`install_pii`] logs when a number hasher was
    /// already installed.
    const ALREADY_INSTALLED: &str = "a number hasher is already installed";

    /// A `MakeWriter` that writes every event into one shared `Vec<u8>`.
    #[derive(Clone)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl SharedWriter {
        /// A fresh shared writer with an empty buffer.
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        /// The text written so far.
        fn text(&self) -> String {
            let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8_lossy(&guard).into_owned()
        }
    }

    impl io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            guard.extend_from_slice(buf);
            drop(guard);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for SharedWriter {
        type Writer = Self;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    /// Writes one secret file with mode 0o600 inside `dir`, returns its path.
    fn secret_path(dir: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, "secret\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
        }
        Ok(path)
    }

    /// The base `ValidConfig` for the `install_pii` tests: the example
    /// config loaded and validated through the same path `reload` uses,
    /// with the PII mode pinned to masked so the global mode is known.
    fn base_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        let document = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(&dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(&dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(&dir, "storage_keys")?.display().to_string(),
            );
        let path = dir.path().join("config.toml");
        fs::write(&path, &document)?;
        let mut config = load_valid(&path)?;
        config.logging.pii = PiiMode::Masked;
        Ok(config)
    }

    /// Pins that [`install_pii`] logs "a number hasher is already installed"
    /// on every call once a hasher is installed.
    ///
    /// The test installs a hasher first (via [`set_number_hasher`]), so both
    /// [`install_pii`] calls find one installed and log. Deleting the `!` of
    /// the guard inverts this: the mutated code logs on neither call.
    #[test]
    fn install_pii_logs_only_when_a_hasher_is_installed() -> Result<(), Box<dyn Error>> {
        let config = base_config()?;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        // Own the global hasher state: install a hasher so that every
        // `install_pii` call finds one already installed.
        assert!(set_number_hasher(Box::new(|_digits: &str| String::new())));
        let writer = SharedWriter::new();
        let subscriber = tracing_fmt()
            .with_writer(writer.clone())
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        with_default(&dispatch, || {
            install_pii(&keyring, &config);
        });
        let after_first = writer.text();
        assert_eq!(
            after_first.matches(ALREADY_INSTALLED).count(),
            1_usize,
            "the first call must log: {after_first}"
        );
        with_default(&dispatch, || {
            install_pii(&keyring, &config);
        });
        let after_second = writer.text();
        assert_eq!(
            after_second.matches(ALREADY_INSTALLED).count(),
            2_usize,
            "the second call must log exactly once more: {after_second}"
        );
        Ok(())
    }

    /// A clock whose first wait ends at once and whose later waits pend:
    /// the task reads the backlog once, then waits for ever, so the test
    /// sees the gauge without a busy loop and without a real tick.
    #[derive(Debug)]
    struct OnceClock {
        /// Whether the next wait still ends at once.
        ready: AtomicBool,
    }

    impl OnceClock {
        /// A clock whose first wait ends at once.
        fn new() -> Self {
            Self {
                ready: AtomicBool::new(true),
            }
        }
    }

    impl Clock for OnceClock {
        fn now(&self) -> Instant {
            Instant::now()
        }

        fn sleep(&self, _deadline: Instant) {}

        fn sleep_async(&self, _deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            if self.ready.swap(false, Ordering::Relaxed) {
                Box::pin(ready(()))
            } else {
                Box::pin(pending::<()>())
            }
        }
    }

    /// Pins that [`heartbeat`] writes state: it sets the
    /// `dsgw_inbound_backlog` gauge to the real backlog depth, so the task
    /// is not read-only, and it ends with its token.
    #[tokio::test(start_paused = true)]
    async fn heartbeat_writes_the_backlog_gauge() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let store = Store::open(dir.path(), Arc::clone(&keyring))?;
        let handle = store.handle();
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let health = Arc::new(HealthState::new(Arc::clone(&metrics)));
        let config = base_config()?;
        let secrets = Secrets::new(
            SecretString::from("pw".to_owned()),
            SecretString::from("token".to_owned()),
            SecretString::from(STORAGE_KEYS.to_owned()),
            None,
        );
        let core = Arc::new(Core {
            config: Arc::new(config.clone()),
            shared: Arc::new(Shared::new(config)),
            secrets,
            clock: Arc::new(OnceClock::new()),
            metrics: Arc::clone(&metrics),
            health: Arc::clone(&health),
            handle: handle.clone(),
            store: Arc::new(MeteredStore::new(handle.clone(), Arc::clone(&metrics))),
            paused: PausedDestinations::new(),
            dlr_wake: DlrWake::new(),
        });
        let delivery = DeliverRequest {
            line: "personal".to_owned(),
            source: "+79991234567".to_owned(),
            destination: "+79997654321".to_owned(),
            data_coding: 0_u8,
            esm_class: 8_u8,
            udh_ref: None,
            udh_total: None,
            udh_seq: None,
            user_data: b"hello".to_vec(),
            text: Some("hello".to_owned()),
            receipt: None,
            raw_pdu: None,
            quarantine_reason: None,
            backlog_max: 100_u64,
            dedup_ttl_secs: 60_u64,
            received_at: Timestamp::now(),
            segments_missing: None,
        };
        let stored = handle.send(Command::RecordDeliver { delivery }).await?;
        assert!(
            matches!(stored, CommandResult::Deliver(DeliverOutcome::Stored(_))),
            "the inbound row must be stored: {stored:?}"
        );
        let token = CancellationToken::new();
        let task = tokio::spawn(heartbeat(Arc::clone(&core), token.clone()));
        let deadline = TokioInstant::now() + Duration::from_secs(10_u64);
        loop {
            let text = metrics.encode_text().map_err(|error| error.to_string())?;
            if text.contains("dsgw_inbound_backlog 1") {
                break;
            }
            assert!(
                TokioInstant::now() < deadline,
                "the backlog gauge was never set: {text}"
            );
            sleep(Duration::from_millis(10_u64)).await;
        }
        token.cancel();
        let result = task.await.map_err(|error| error.to_string())?;
        assert!(
            matches!(result, Ok(())),
            "the task ends with its token: {result:?}"
        );
        Ok(())
    }
}
