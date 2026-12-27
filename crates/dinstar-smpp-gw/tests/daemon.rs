//! Integration test: the daemon starts, serves the health endpoints, stops
//! on `Signal::Stop` and reports its exit codes (§R10.1, §R10.4).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::sync::Arc;
    use core::{error::Error, net::SocketAddr, str::FromStr as _, time::Duration};
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path, time::Instant};

    use dinstar_smpp_gw::{
        ChannelSignals, RunDeps, RunError, Secrets, Signal, Signals, run_daemon,
    };
    use dsgw_core::{
        ChatMode, Config, GuardError, LineId, SyslogTransport, TgUserId, ValidConfig, validate,
    };
    use dsgw_observe::{LogFormat, LoggingConfig, SyslogSender, init_logging};
    use dsgw_store::{KeyRing, Store};
    use dsgw_telegram::{Clock, SystemClock};
    use dsgw_testkit::{FakeBotApi, ScriptedResponse};
    use secrecy::SecretString;
    use serde_json::json;
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream, UdpSocket},
        sync::{mpsc, oneshot},
        task::JoinHandle,
        time::timeout,
    };

    /// The hang guard of every real-time test (10 s).
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// Installs the global logging registry once, so the test output shows
    /// the daemon log lines.
    fn init_tracing() {
        let mut logging = LoggingConfig::default();
        logging.format = LogFormat::Text;
        logging.filter = "debug".to_owned();
        let _handle = init_logging(&logging, None);
    }

    /// The storage keys of the test keyring.
    const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

    /// A started daemon: the signal sender, the bound health address, the
    /// run task and the fake Bot API.
    struct Daemon {
        /// The signal sender.
        signals: mpsc::UnboundedSender<Signal>,
        /// The bound health address.
        addr: SocketAddr,
        /// The run task.
        task: JoinHandle<Result<(), RunError>>,
        /// The fake Bot API the daemon talks to.
        api: FakeBotApi,
    }

    impl Daemon {
        /// Sends `Signal::Stop` and waits for the run task to finish.
        ///
        /// # Errors
        ///
        /// Propagates the timeout and the run error.
        async fn stop(self) -> Result<(), Box<dyn Error>> {
            let _sent = self.signals.send(Signal::Stop);
            let joined = timeout(TEST_TIMEOUT, self.task)
                .await
                .map_err(|_elapsed| "the daemon did not stop in time")?;
            self.api.shutdown();
            Ok(joined??)
        }
    }

    /// Builds a validated config from `deploy/config.example.toml`: the three
    /// secret paths become files in `dir` with mode 0o600, the data dir is a
    /// fresh folder of `dir` and the health port is ephemeral.
    ///
    /// # Errors
    ///
    /// Propagates the I/O, TOML and validation errors.
    fn config_in(dir: &TempDir) -> Result<ValidConfig, Box<dyn Error>> {
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let mut text = fs::read_to_string(example)?;
        for (marker, content) in [
            ("/run/secrets/dsgw_smpp_password", "pw"),
            ("/run/secrets/dsgw_telegram_bot_token", "42:test-token"),
            ("/run/secrets/dsgw_storage_keys", STORAGE_KEYS),
        ] {
            let name = Path::new(marker)
                .file_name()
                .ok_or("a secret path has no file name")?;
            let secret = dir.path().join(name);
            fs::write(&secret, content)?;
            fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
            text = text.replace(marker, &secret.to_string_lossy());
        }
        let config: Config = toml::from_str(&text)?;
        let violations = validate(&config);
        let mut valid = match violations {
            Ok(valid_config) => valid_config,
            Err(list) => {
                let first = list.first().ok_or("the config has no violation")?;
                return Err(first.to_string().into());
            }
        };
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        valid.instance.data_dir = data_dir;
        valid.health.listen = "127.0.0.1:0".to_owned();
        valid.gateway.host = "127.0.0.1".to_owned();
        valid.gateway.port = 1;
        valid.gateway.tls = None;
        Ok(valid)
    }

    /// The test secrets.
    fn secrets() -> Secrets {
        Secrets::new(
            SecretString::from("pw".to_owned()),
            SecretString::from("42:test-token".to_owned()),
            SecretString::from(STORAGE_KEYS.to_owned()),
            None,
        )
    }

    /// Builds the run dependencies: a real clock, channel signals and the
    /// ready channel.
    fn deps(signals: mpsc::UnboundedReceiver<Signal>) -> (RunDeps, oneshot::Receiver<SocketAddr>) {
        let (ready_tx, ready_rx) = oneshot::channel();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let signals_box: Box<dyn Signals> = Box::new(ChannelSignals::new(signals));
        let mut run_deps = RunDeps::new(clock, signals_box);
        run_deps.ready = Some(ready_tx);
        (run_deps, ready_rx)
    }

    /// A clock whose sleeps end at once.
    ///
    /// The Bot API rate limiter (3 s between the reads of one group chat)
    /// never paces the guard startup check, so a daemon that must fail
    /// reaches its failure within the hang guard.
    #[derive(Debug)]
    struct FastClock;

    impl Clock for FastClock {
        fn now(&self) -> Instant {
            Instant::now()
        }

        fn sleep(&self, _deadline: Instant) {}
    }

    /// Spawns the daemon over a fresh fake and waits until the health
    /// address is published.
    ///
    /// # Errors
    ///
    /// Propagates the fake spawn, the ready timeout and the receive error.
    async fn start(config: ValidConfig) -> Result<Daemon, Box<dyn Error>> {
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        start_with(config, api).await
    }

    /// Spawns the daemon over a prepared fake and waits until the health
    /// address is published.
    ///
    /// # Errors
    ///
    /// Propagates the ready timeout and the receive error.
    async fn start_with(config: ValidConfig, api: FakeBotApi) -> Result<Daemon, Box<dyn Error>> {
        start_with_syslog(config, api, None).await
    }

    /// Spawns the daemon over a prepared fake with an optional syslog
    /// sender and waits until the health address is published.
    ///
    /// # Errors
    ///
    /// Propagates the ready timeout and the receive error.
    async fn start_with_syslog(
        mut config: ValidConfig,
        api: FakeBotApi,
        syslog: Option<SyslogSender>,
    ) -> Result<Daemon, Box<dyn Error>> {
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (mut run_deps, ready_rx) = deps(signals_rx);
        run_deps.syslog = syslog;
        let task = tokio::spawn(run_daemon(config, secrets(), run_deps));
        let addr = timeout(TEST_TIMEOUT, ready_rx)
            .await
            .map_err(|_elapsed| "the daemon did not become ready in time")??;
        Ok(Daemon {
            signals: signals_tx,
            addr,
            task,
            api,
        })
    }

    /// Runs the daemon to the end over a prepared fake: the signal sender
    /// lives until the end, so a daemon that must fail fails on its own.
    ///
    /// The clock never sleeps, so the Bot API rate limiter does not pace
    /// the guard startup check.
    ///
    /// # Errors
    ///
    /// Propagates the timeout.
    async fn run_to_the_end(
        mut config: ValidConfig,
        api: &FakeBotApi,
    ) -> Result<Result<(), RunError>, Box<dyn Error>> {
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let clock: Arc<dyn Clock> = Arc::new(FastClock);
        let signals_box: Box<dyn Signals> = Box::new(ChannelSignals::new(signals_rx));
        let run_deps = RunDeps::new(clock, signals_box);
        let outcome = timeout(TEST_TIMEOUT, run_daemon(config, secrets(), run_deps))
            .await
            .map_err(|_elapsed| "the daemon did not end in time")?;
        drop(signals_tx);
        Ok(outcome)
    }

    /// Sends one raw HTTP/1.1 GET request to `addr` and reads the whole
    /// response to the end.
    ///
    /// # Errors
    ///
    /// Propagates the connect timeout and the I/O errors.
    async fn get(addr: SocketAddr, path: &str) -> Result<String, Box<dyn Error>> {
        let request = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        let connect = TcpStream::connect(addr);
        let connected = timeout(TEST_TIMEOUT, connect)
            .await
            .map_err(|_elapsed| "the connect did not finish in time")?;
        let mut stream = connected?;
        stream.write_all(request.as_bytes()).await?;
        let mut response = String::new();
        let _read = stream.read_to_string(&mut response).await?;
        Ok(response)
    }

    /// Pins that the running daemon answers `/healthz` with 200 and
    /// `/readyz` with 503, stops on `Signal::Stop` and leaves the data dir
    /// openable with the same keyring.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daemon_answers_healthz_and_stops() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let data_dir = config.instance.data_dir.clone();
        let daemon = start(config).await?;
        let healthz = get(daemon.addr, "/healthz").await?;
        assert!(
            healthz.starts_with("HTTP/1.1 200"),
            "healthz status: {healthz}"
        );
        let readyz = get(daemon.addr, "/readyz").await?;
        assert!(
            readyz.starts_with("HTTP/1.1 503"),
            "readyz status: {readyz}"
        );
        daemon.stop().await?;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let _store = Store::open(&data_dir, keyring)?;
        Ok(())
    }

    /// Pins that a data dir already held by another store makes the daemon
    /// fail with exit code 5.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_locked_data_dir_is_exit_code_5() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let data_dir = config.instance.data_dir.clone();
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let _held = Store::open(&data_dir, Arc::clone(&keyring))?;
        let (_signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (run_deps, _ready_rx) = deps(signals_rx);
        let outcome = timeout(TEST_TIMEOUT, run_daemon(config, secrets(), run_deps))
            .await
            .map_err(|_elapsed| "the daemon did not fail in time")?;
        let error = outcome.err().ok_or("the locked data dir did not fail")?;
        assert_eq!(error.exit_code(), 5_u8, "the locked store exit code");
        Ok(())
    }

    /// Pins that a health port already taken by another listener makes the
    /// daemon fail with `RunError::Health` and exit code 1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_taken_health_port_is_exit_code_1() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let taken = TcpListener::bind("127.0.0.1:0").await?;
        let taken_addr = taken.local_addr()?;
        config.health.listen = taken_addr.to_string();
        let (_signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (run_deps, _ready_rx) = deps(signals_rx);
        let outcome = timeout(TEST_TIMEOUT, run_daemon(config, secrets(), run_deps))
            .await
            .map_err(|_elapsed| "the daemon did not fail in time")?;
        let error = outcome.err().ok_or("the taken port did not fail")?;
        assert!(
            matches!(error, RunError::Health(_)),
            "the health error variant: {error}"
        );
        assert_eq!(error.exit_code(), 1_u8, "the taken port exit code");
        Ok(())
    }

    /// Pins that a forum destination whose bot is not an administrator
    /// ends the daemon with `RunError::Guard(NotAnAdministrator)` and
    /// exit code 1, and leaves the data dir openable afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_guard_failure_ends_the_daemon_with_code_1() -> Result<(), Box<dyn Error>> {
        init_tracing();
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let data_dir = config.instance.data_dir.clone();
        let destination = config.destinations.first_mut().ok_or("no destination")?;
        destination.chat_id = -1_001_234_567_890;
        destination.mode = ChatMode::Forum;
        destination.user = TgUserId::from_str("111111111")?;
        destination.line = LineId::from_str("personal")?;
        let api = FakeBotApi::spawn().await?;
        api.forum_fixture(-1_001_234_567_890, 42, 111_111_111);
        api.set_member(
            -1_001_234_567_890,
            42,
            json!({"status": "member", "user": {"id": 42_i64, "first_name": "bot", "is_bot": true}}),
        );
        let outcome = run_to_the_end(config, &api).await?;
        let error = outcome.err().ok_or("the guard failure did not fail")?;
        assert!(
            matches!(
                error,
                RunError::Guard(GuardError::NotAnAdministrator(-1_001_234_567_890))
            ),
            "the guard error: {error}"
        );
        assert_eq!(error.exit_code(), 1_u8, "the guard failure exit code");
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let _store = Store::open(&data_dir, keyring)?;
        api.shutdown();
        Ok(())
    }

    /// Pins that a stop while the daemon waits on a 429 `getMe` ends the
    /// run task with `Ok` within the hang guard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_while_telegram_is_waiting() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        api.script_response(
            "getMe",
            ScriptedResponse::RetryAfter {
                retry_after: 3600,
                description: "wait".to_owned(),
            },
        );
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (run_deps, _ready_rx) = deps(signals_rx);
        let task = tokio::spawn(run_daemon(config, secrets(), run_deps));
        let got_get_me = api
            .wait_for(
                |requests| requests.iter().any(|request| request.method == "getMe"),
                TEST_TIMEOUT,
            )
            .await;
        assert!(got_get_me, "getMe was never recorded");
        let _sent = signals_tx.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, task)
            .await
            .map_err(|_elapsed| "the daemon did not stop in time")?;
        joined??;
        api.shutdown();
        Ok(())
    }

    /// Pins that a syslog frame queued on the sender leaves the daemon as
    /// a UDP datagram, and that the queued lines still go out at the stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn syslog_lines_leave_the_daemon() -> Result<(), Box<dyn Error>> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let socket_addr = socket.local_addr()?;
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let section = config.logging.syslog.as_mut().ok_or("no syslog section")?;
        section.enabled = true;
        section.transport = SyslogTransport::Udp;
        section.address = socket_addr.to_string();
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        let sender = SyslogSender::new();
        let probe = sender.clone();
        let daemon = start_with_syslog(config, api, Some(sender)).await?;
        assert!(
            probe.try_send(b"probe-frame".to_vec()),
            "the probe frame was dropped"
        );
        let mut buffer = [0_u8; 2048];
        let (probe_count, _probe_from) = timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .map_err(|_elapsed| "the probe datagram did not arrive in time")??;
        let (probe_datagram, _probe_rest) = buffer.split_at(probe_count);
        assert_eq!(probe_datagram, b"probe-frame", "the probe datagram");
        assert!(
            probe.try_send(b"last-frame".to_vec()),
            "the last frame was dropped"
        );
        daemon.stop().await?;
        let (last_count, _last_from) = timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .map_err(|_elapsed| "the last datagram did not arrive in time")??;
        let (last_datagram, _last_rest) = buffer.split_at(last_count);
        assert_eq!(last_datagram, b"last-frame", "the last datagram");
        Ok(())
    }

    /// Pins that a bad proxy URL fails the daemon with `RunError::Telegram`
    /// and that neither the Display nor the Debug text shows the proxy
    /// secret or user.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bad_proxy_url_is_not_shown() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        config.telegram.api_base_url = api.base_url();
        let bad_secrets = Secrets::new(
            SecretString::from("pw".to_owned()),
            SecretString::from("42:test-token".to_owned()),
            SecretString::from(STORAGE_KEYS.to_owned()),
            Some(SecretString::from("http://user:pw-secret@[bad".to_owned())),
        );
        let (_signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (run_deps, _ready_rx) = deps(signals_rx);
        let outcome = timeout(TEST_TIMEOUT, run_daemon(config, bad_secrets, run_deps))
            .await
            .map_err(|_elapsed| "the daemon did not fail in time")?;
        let error = outcome.err().ok_or("the bad proxy did not fail")?;
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(
            !display.contains("pw-secret"),
            "the display shows the proxy secret: {display}"
        );
        assert!(
            !display.contains("user:"),
            "the display shows the proxy user: {display}"
        );
        assert!(
            !debug.contains("pw-secret"),
            "the debug shows the proxy secret: {debug}"
        );
        assert!(
            !debug.contains("user:"),
            "the debug shows the proxy user: {debug}"
        );
        assert!(
            matches!(error, RunError::Telegram(_)),
            "the error variant: {error}"
        );
        api.shutdown();
        Ok(())
    }
}
