//! The device side of the daemon (todo 33): the session configuration,
//! the transport connector, the [`Device`] startup and the [`DeviceStatus`]
//! line states (plan §R19, decision 0001).
//!
//! One session serves every configured line: [`start_device`] spawns the
//! session against the first line, wraps it in an [`SmppTransport`] and
//! spawns the event mapper; [`DeviceStatus`] reports the transport state
//! (and the last bound time) for every line and feeds the session state
//! into [`HealthState::set_session`] for `/readyz`.

use alloc::sync::Arc;
use core::time::Duration;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use dsgw_core::{
    DeviceTransport, InterfaceVersion, LineId, LineStatus, SmppTransport, TransportState,
    ValidConfig,
};
use dsgw_observe::Metrics;
use dsgw_smpp::{
    Connector, HostConnector, Session, SessionConfig, SessionHandle, SessionState, SessionTimers,
};
use dsgw_tls::{KxObserver, TlsError, TlsPolicy, client_config};
use jiff::Timestamp;
use secrecy::{ExposeSecret as _, SecretString};
use tokio_util::sync::CancellationToken;

use crate::health::HealthState;

/// The SMPP interface version of the `auto` and `5.0` binds (§R4.1).
const VERSION_5_0: u8 = 0x50_u8;

/// The SMPP interface version of the `3.4` bind (§R4.1).
const VERSION_3_4: u8 = 0x34_u8;

/// The endpoint label of the SMPP TLS client config (§R9).
const SMPP_ENDPOINT: &str = "smpp";

/// The device side of the daemon (todo 33): the session handle and the
/// transport that carries every line.
#[derive(Debug)]
#[non_exhaustive]
pub struct Device {
    /// The session handle of the one session.
    pub handle: SessionHandle,
    /// The transport over the session.
    pub transport: Arc<SmppTransport>,
}

/// Why [`start_device`] could not start (todo 33).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceError {
    /// No `[sim.<name>]` block is configured: the session needs the id of
    /// the first line as its metrics label.
    #[error("no line is configured")]
    NoLine,

    /// The TLS client config could not be built.
    #[error("tls: {source}")]
    Tls {
        /// The underlying TLS failure.
        #[source]
        source: TlsError,
    },
}

impl From<TlsError> for DeviceError {
    #[inline]
    fn from(source: TlsError) -> Self {
        Self::Tls { source }
    }
}

/// Builds the [`SessionConfig`] of the one session from `config` (todo 33):
/// every `[gateway]` setting reaches the session; the `line` label is the id
/// of the first line.
#[must_use]
#[inline]
fn session_config(
    config: &ValidConfig,
    password: &SecretString,
    metrics: Arc<Metrics>,
) -> SessionConfig {
    let gateway = &config.gateway;
    let (interface_version, auto_version) = match gateway.interface_version {
        InterfaceVersion::V50 => (VERSION_5_0, false),
        InterfaceVersion::V34 => (VERSION_3_4, false),
        InterfaceVersion::Auto | _ => (VERSION_5_0, true),
    };
    let mut timers = SessionTimers::defaults();
    timers.bind_timeout = Duration::from_secs(gateway.bind_timeout.as_secs());
    timers.response_timeout = Duration::from_secs(gateway.response_timeout.as_secs());
    timers.enquire_link_interval = Duration::from_secs(gateway.enquire_link_interval.as_secs());
    timers.reconnect_min = Duration::from_secs(gateway.reconnect_min.as_secs());
    timers.reconnect_max = Duration::from_secs(gateway.reconnect_max.as_secs());
    timers.throttle_pause = Duration::from_secs(gateway.throttle_pause.as_secs());
    timers.shutdown_grace = Duration::from_secs(gateway.shutdown_grace.as_secs());
    let mut session = SessionConfig::new(
        Bytes::from(gateway.system_id.clone()),
        Bytes::from(password.expose_secret().to_owned()),
    );
    session.system_type = Bytes::from(gateway.system_type.clone());
    session.interface_version = interface_version;
    session.auto_version = auto_version;
    session.max_pdu_len = gateway.max_pdu_len;
    session.window = gateway.window;
    session.timers = timers;
    session.metrics = Some(metrics);
    session.line = first_line_id(config);
    session
}

/// Builds the [`Connector`] of the device (todo 33): a [`HostConnector`]
/// over `gateway.host`/`gateway.port`.
///
/// `tls` is `Some` only when `gateway.tls` carries `enabled = true`, built
/// by the single [`client_config`] with `observer`.
///
/// # Errors
///
/// [`TlsError`] when the TLS client config cannot be built.
#[inline]
pub(crate) fn connector(
    config: &ValidConfig,
    observer: Arc<dyn KxObserver>,
) -> Result<Arc<dyn Connector>, TlsError> {
    let gateway = &config.gateway;
    let tls = if gateway.tls.as_ref().is_some_and(|tls| tls.enabled) {
        Some(client_config(&TlsPolicy::new(), SMPP_ENDPOINT, observer)?)
    } else {
        None
    };
    let connector = HostConnector::new(gateway.host.clone(), gateway.port, tls);
    Ok(Arc::new(connector))
}

/// Starts the device (todo 33): spawns the session against the first line,
/// wraps it in an [`SmppTransport`] and spawns the event mapper.
///
/// # Errors
///
/// [`DeviceError::NoLine`] when no `[sim.<name>]` block is configured,
/// [`DeviceError::Tls`] when the TLS client config cannot be built.
#[inline]
pub fn start_device(
    config: &Arc<ValidConfig>,
    password: &SecretString,
    metrics: &Arc<Metrics>,
    cancel: CancellationToken,
) -> Result<Device, DeviceError> {
    let Some(first) = config.lines.first() else {
        return Err(DeviceError::NoLine);
    };
    let session_config = session_config(config, password, Arc::clone(metrics));
    let observer: Arc<Metrics> = Arc::clone(metrics);
    let connector = connector(config, observer)?;
    let handle = Session::spawn(session_config, &connector, cancel);
    let transport = Arc::new(SmppTransport::new(
        handle.clone(),
        first.id.clone(),
        Arc::clone(config),
    ));
    SmppTransport::spawn_event_mapper(&transport);
    Ok(Device { handle, transport })
}

/// The id of the first line, empty when no line is configured.
#[must_use]
fn first_line_id(config: &ValidConfig) -> String {
    config
        .lines
        .first()
        .map_or_else(String::new, |line| line.id.to_string())
}

/// The line states of the one session (todo 33): one session serves every
/// line, so every line has the state of the transport and the same last
/// bound time.
#[derive(Debug)]
pub struct DeviceStatus {
    /// The transport whose state every line reports.
    transport: Arc<SmppTransport>,
    /// The last time the session was bound.
    last_bound: Mutex<Option<Timestamp>>,
}

impl DeviceStatus {
    /// Builds the status over `transport`.
    #[must_use]
    #[inline]
    pub const fn new(transport: Arc<SmppTransport>) -> Self {
        Self {
            transport,
            last_bound: Mutex::new(None),
        }
    }

    /// Follows the session state until `cancel` fires or the watch closes:
    /// the current value first, then every change. Bound stamps
    /// `last_bound`; every state feeds [`HealthState::set_session`].
    // cancel-safe: `watch::Receiver::changed` is cancel-safe.
    #[inline]
    pub async fn follow(&self, health: &HealthState, cancel: CancellationToken) {
        let mut state = self.transport.session().state();
        loop {
            let current = *state.borrow_and_update();
            health.set_session(current.name());
            if let SessionState::Bound {
                tlvs_allowed: _,
                version: _,
            } = current
            {
                let mut guard = self
                    .last_bound
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *guard = Some(Timestamp::now());
            }
            tokio::select! {
                changed = state.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                () = cancel.cancelled() => break,
            }
        }
    }
}

impl LineStatus for DeviceStatus {
    /// The state of `line`: every line reports the transport state and the
    /// same last bound time (one session serves all lines).
    #[inline]
    fn line_status(&self, _line: &LineId) -> (TransportState, Option<Timestamp>) {
        let state = DeviceTransport::state(&*self.transport);
        let bound = *self
            .last_bound
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (state, bound)
    }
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
    use core::{error::Error, time::Duration};
    use std::{fs, path::PathBuf, time::Instant};

    use bytes::Bytes;
    use dsgw_core::{InterfaceVersion, LineId, LineStatus as _, TransportState, ValidConfig};
    use dsgw_observe::Metrics;
    use dsgw_smpp::SessionState;
    use dsgw_smpp_codec::{CommandId, KnownCommand, KnownStatus};
    use dsgw_testkit::{FakeSmsc, ScriptStep, sc_interface_version_tlv};
    use secrecy::SecretString;
    use tempfile::TempDir;
    use tokio::{
        net::TcpListener,
        time::{sleep, timeout},
    };
    use tokio_util::sync::CancellationToken;

    use super::{DeviceError, DeviceStatus, session_config};
    use crate::{config_load::load_valid, health::HealthState};

    /// The hang guard of every test (10 s).
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// Waits until `condition` holds, polling every 10 ms; panics with
    /// `what` when the 10 s hang guard runs out.
    async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let started = Instant::now();
        loop {
            if condition() {
                return;
            }
            assert!(
                started.elapsed() < TEST_TIMEOUT,
                "{what}: the condition never held within {TEST_TIMEOUT:?}"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Writes one secret file with `content` and mode `mode`, returns its path.
    fn secret_file(
        dir: &TempDir,
        name: &str,
        content: &str,
        mode: u32,
    ) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
        Ok(path)
    }

    /// The default secret path inside `dir` for `name` (mode 0o600).
    fn secret_path(dir: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = secret_file(dir, name, "secret\n", 0o600_u32)?;
        Ok(path)
    }

    /// The base config document: the canonical example config with the
    /// three `*_file` secret paths rewritten to `dir`.
    fn base_document(dir: &TempDir) -> Result<String, Box<dyn Error>> {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        Ok(text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(dir, "storage_keys")?.display().to_string(),
            ))
    }

    /// The base `ValidConfig` for the pure device tests: the example
    /// config loaded and validated through the same path [`reload`] uses.
    fn base_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let document = base_document(&dir)?;
        let path = dir.path().join("config.toml");
        fs::write(&path, &document)?;
        Ok(load_valid(&path)?)
    }

    /// Pins that every `[gateway]` setting reaches the `SessionConfig`.
    ///
    /// Covers system id, system type, interface version, max PDU, window,
    /// the seven timers, the password, the metrics registry, and that the
    /// `line` label is the id of the first line.
    #[test]
    fn session_config_takes_every_gateway_setting() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        config.gateway.system_id = "esme7".to_owned();
        config.gateway.system_type = "stype".to_owned();
        config.gateway.max_pdu_len = 4096_u32;
        config.gateway.window = 7_u32;
        config.gateway.bind_timeout = "11s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.response_timeout = "12s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.enquire_link_interval = "13s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.reconnect_min = "3s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.reconnect_max = "14s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.throttle_pause = "15s".parse::<dsgw_core::DurationStr>()?;
        config.gateway.shutdown_grace = "16s".parse::<dsgw_core::DurationStr>()?;
        let password = SecretString::new("secretpw".to_owned().into());
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let session = session_config(&config, &password, Arc::clone(&metrics));
        assert_eq!(session.system_id, Bytes::from_static(b"esme7"), "system_id");
        assert_eq!(
            session.system_type,
            Bytes::from_static(b"stype"),
            "system_type"
        );
        assert_eq!(session.interface_version, 0x50_u8, "interface_version");
        assert!(session.auto_version, "auto_version");
        assert_eq!(session.max_pdu_len, 4096_u32, "max_pdu_len");
        assert_eq!(session.window, 7_u32, "window");
        assert_eq!(
            session.password,
            Bytes::from_static(b"secretpw"),
            "password"
        );
        assert_eq!(
            session.timers.bind_timeout,
            Duration::from_secs(11_u64),
            "bind_timeout"
        );
        assert_eq!(
            session.timers.response_timeout,
            Duration::from_secs(12_u64),
            "response_timeout"
        );
        assert_eq!(
            session.timers.enquire_link_interval,
            Duration::from_secs(13_u64),
            "enquire_link_interval"
        );
        assert_eq!(
            session.timers.reconnect_min,
            Duration::from_secs(3_u64),
            "reconnect_min"
        );
        assert_eq!(
            session.timers.reconnect_max,
            Duration::from_secs(14_u64),
            "reconnect_max"
        );
        assert_eq!(
            session.timers.throttle_pause,
            Duration::from_secs(15_u64),
            "throttle_pause"
        );
        assert_eq!(
            session.timers.shutdown_grace,
            Duration::from_secs(16_u64),
            "shutdown_grace"
        );
        assert!(session.metrics.is_some(), "metrics");
        let first_line = config
            .lines
            .first()
            .ok_or("the example config has no line")?;
        assert_eq!(session.line, first_line.id.to_string(), "line");
        Ok(())
    }

    /// Pins the interface-version mapping of [`session_config`]: `Auto`
    /// binds 0x50 with auto negotiation, `5.0` binds 0x50 without,
    /// `3.4` binds 0x34 without.
    #[test]
    fn session_config_maps_the_interface_versions() -> Result<(), Box<dyn Error>> {
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let password = SecretString::new("pw".to_owned().into());
        let mut config = base_config()?;
        config.gateway.interface_version = InterfaceVersion::Auto;
        let auto = session_config(&config, &password, Arc::clone(&metrics));
        assert_eq!(auto.interface_version, 0x50_u8, "auto interface_version");
        assert!(auto.auto_version, "auto auto_version");
        config.gateway.interface_version = InterfaceVersion::V50;
        let v50 = session_config(&config, &password, Arc::clone(&metrics));
        assert_eq!(v50.interface_version, 0x50_u8, "5.0 interface_version");
        assert!(!v50.auto_version, "5.0 auto_version");
        config.gateway.interface_version = InterfaceVersion::V34;
        let v34 = session_config(&config, &password, Arc::clone(&metrics));
        assert_eq!(v34.interface_version, 0x34_u8, "3.4 interface_version");
        assert!(!v34.auto_version, "3.4 auto_version");
        Ok(())
    }

    /// Pins that [`super::start_device`] refuses a config without any
    /// `[sim.<name>]` block with [`DeviceError::NoLine`].
    #[tokio::test(start_paused = true)]
    async fn start_device_without_a_line_is_refused() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        config.lines.clear();
        let password = SecretString::new("pw".to_owned().into());
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let cancel = CancellationToken::new();
        let result = super::start_device(&Arc::new(config), &password, &metrics, cancel);
        assert!(
            matches!(result, Err(DeviceError::NoLine)),
            "no line is refused: {result:?}"
        );
        Ok(())
    }

    /// Pins the device over a real TCP loopback.
    ///
    /// The bind reaches the [`FakeSmsc`] with version `0x34`, the line
    /// state becomes [`TransportState::Bound`] with `tlvs_allowed` and a
    /// bound time, the `/readyz` label is the bound state name for every
    /// line, and the graceful stop sends the unbind.
    #[tokio::test(start_paused = true)]
    async fn device_binds_reports_and_unbinds() -> Result<(), Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut config = base_config()?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = addr.port();
        config.gateway.tls = None;
        config.gateway.interface_version = InterfaceVersion::V34;
        let first_line = config
            .lines
            .first()
            .ok_or("the example config has no line")?
            .id
            .clone();
        let other_line = "other".parse::<LineId>()?;
        let password = SecretString::new("pw".to_owned().into());
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let cancel = CancellationToken::new();
        let device = super::start_device(&Arc::new(config), &password, &metrics, cancel.clone())?;
        let (stream, _peer) = timeout(TEST_TIMEOUT, listener.accept()).await??;
        let fake = FakeSmsc::spawn(
            stream,
            vec![
                ScriptStep::ExpectBind {
                    version: 0x34_u8,
                    respond_status: KnownStatus::EsmeRok,
                    system_id: Bytes::from_static(b"mc"),
                    tlvs: vec![sc_interface_version_tlv()],
                },
                ScriptStep::ExpectUnbind,
            ],
        );
        let status = Arc::new(DeviceStatus::new(Arc::clone(&device.transport)));
        let health = Arc::new(HealthState::new(Arc::new(Metrics::new("0.1.0-test"))));
        let (_, unbound_time) = status.line_status(&first_line);
        assert!(unbound_time.is_none(), "no bound time before the bind");
        let follow_cancel = CancellationToken::new();
        let follow_status = Arc::clone(&status);
        let follow_health = Arc::clone(&health);
        let follow_token = follow_cancel.clone();
        let follow_task = tokio::spawn(async move {
            follow_status.follow(&follow_health, follow_token).await;
        });
        wait_until("the bound time", || {
            status.line_status(&first_line).1.is_some()
        })
        .await;
        let (bound_state, bound_time) = status.line_status(&first_line);
        assert!(bound_time.is_some(), "the bound time is set");
        assert_eq!(
            bound_state,
            TransportState::Bound { tlvs_allowed: true },
            "the bound state"
        );
        let bound_name = SessionState::Bound {
            tlvs_allowed: true,
            version: 0x34_u8,
        }
        .name();
        assert_eq!(health.session(), bound_name, "the /readyz session label");
        let other_report = status.line_status(&other_line);
        assert_eq!(
            other_report,
            (TransportState::Bound { tlvs_allowed: true }, bound_time),
            "every line reports the transport state"
        );
        cancel.cancel();
        timeout(TEST_TIMEOUT, device.handle.closed()).await?;
        let unbind_seen = timeout(
            TEST_TIMEOUT,
            fake.wait_for(
                |pdus| {
                    pdus.iter().any(|pdu| {
                        pdu.command.as_ref().is_some_and(|command| {
                            command.header.command_id == CommandId::Known(KnownCommand::Unbind)
                        })
                    })
                },
                TEST_TIMEOUT,
            ),
        )
        .await?;
        assert!(unbind_seen, "the fake recorded the unbind");
        follow_cancel.cancel();
        timeout(TEST_TIMEOUT, follow_task).await??;
        Ok(())
    }
}
