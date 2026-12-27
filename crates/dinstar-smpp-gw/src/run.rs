//! The `run` subcommand: the daemon (plan §R10.1, todo 33).
//!
//! [`run_daemon`] opens the store, serves `/healthz`, `/readyz` and
//! `/metrics`, reacts to the stop and the reload signals and shuts the
//! store down cleanly. [`run_placeholder`] is the old placeholder that
//! [`crate::startup`] calls until a later step wires the real daemon in.

use alloc::sync::Arc;
use core::{convert::Infallible, fmt, net::SocketAddr, time::Duration};
use std::{
    io::{self, Write as _},
    path::PathBuf,
    process::ExitCode,
};

use dsgw_core::{
    DeliveryWorker, DlrProcessor, DlrWake, Guard, GuardError, Messenger, MeteredStore,
    PausedDestinations, Shared, StorePort, TelegramMessenger, TimeSource, ValidConfig,
    reassembly_timeout_ticker,
};
use dsgw_observe::{LogHandle, Metrics, SyslogSender, set_number_hasher, set_pii_mode};
use dsgw_store::{Command, KeyRing, Store, StoreError, StoreHandle};
use dsgw_telegram::{BotClient, ChatMemberUpdated, Clock};
use dsgw_tls::{KxObserver, PqMode, TlsError, TlsPolicy, client_config};
use secrecy::ExposeSecret;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::spawn_blocking,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    env::Env,
    health::{HealthState, serve},
    reload::{pii_mode, reload},
    secrets::Secrets,
    signals::{Signal, Signals},
    supervise::{Stage, SuperviseError, Supervisor},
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
            | Self::Guard(_) => 1_u8,
        }
    }
}

/// The state every supervised task of one run shares.
struct Core {
    /// The validated configuration.
    config: Arc<ValidConfig>,
    /// The shared configuration, swapped by the reload task.
    shared: Arc<Shared<ValidConfig>>,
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
    let observer: Arc<dyn KxObserver> = shared_metrics;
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
        &classic,
        &core.clock,
        &observer,
        Some(&core.metrics),
        cooldown,
    )
    .map_err(|error| RunError::Telegram(error.to_string()))?;
    Ok(Arc::new(bot))
}

/// The Telegram side of the daemon: the membership-change sender, kept
/// alive until the daemon stops (plan todo 33).
struct Telegram {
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
async fn start_telegram(
    core: &Core,
    secrets: &Secrets,
    supervisor: &mut Supervisor,
) -> Result<Telegram, RunError> {
    let bot = bot_client(core, secrets)?;
    let (messenger, outbox) = TelegramMessenger::new(Arc::clone(&bot), Arc::clone(&core.store));
    let shared_messenger: Arc<dyn Messenger> = Arc::new(messenger);
    let outbox_token = supervisor.token(Stage::Rest);
    supervisor.spawn("outbox", Stage::Rest, async move {
        outbox.run(outbox_token).await;
        Ok::<(), Infallible>(())
    });
    let guard = Guard::start(
        bot,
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
    Ok(Telegram { chat_members })
}

/// Runs the daemon: opens the store, serves the health endpoints, reacts to
/// the signals and shuts the store down cleanly (§R10.1, §R10.3).
///
/// # Errors
///
/// [`RunError::Store`] when the store cannot be opened,
/// [`RunError::Health`] when the health listener cannot be bound and
/// [`RunError::Task`] when a supervised task fails.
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
    let core = Arc::new(Core {
        config: Arc::clone(&shared_config),
        shared: Arc::clone(&shared),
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

    let started = tokio::select! {
        biased;
        () = root.cancelled() => None,
        result = start_telegram(&core, &secrets, &mut supervisor) => Some(result),
    };
    let (telegram, failure) = match started {
        None => (None, None),
        Some(Ok(side)) => (Some(side), None),
        Some(Err(error)) => (None, Some(error)),
    };
    if failure.is_some() {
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
    failure.map_or(result, Err)
}

/// Sends the store shutdown command and drops the store on a blocking
/// thread; an `Err` answer and a timeout are both logged (plan todo 33).
async fn close_store(handle: StoreHandle, store: Store) {
    let shutdown = timeout(SHUTDOWN_TIMEOUT, handle.send(Command::Shutdown)).await;
    match shutdown {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => warn!(error = %error, "the store shutdown command failed"),
        Err(_elapsed) => warn!("the store shutdown did not finish in time"),
    }
    let _joined = spawn_blocking(move || drop(store)).await;
}

/// Runs the `run` subcommand (placeholder until a later step wires the real
/// daemon into [`crate::startup`]).
pub(crate) fn run_placeholder(env: &dyn Env) -> ExitCode {
    let _write = env.stderr().write_all(b"daemon not built yet\n");
    ExitCode::from(1_u8)
}
