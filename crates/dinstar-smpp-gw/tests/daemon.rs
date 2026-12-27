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
    use core::{error::Error, net::SocketAddr, time::Duration};
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    use dinstar_smpp_gw::{
        ChannelSignals, RunDeps, RunError, Secrets, Signal, Signals, run_daemon,
    };
    use dsgw_core::{Config, ValidConfig, validate};
    use dsgw_store::{KeyRing, Store};
    use dsgw_telegram::{Clock, SystemClock};
    use dsgw_testkit::FakeBotApi;
    use secrecy::SecretString;
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream},
        sync::{mpsc, oneshot},
        task::JoinHandle,
        time::timeout,
    };

    /// The hang guard of every real-time test (10 s).
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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

    /// Spawns the daemon and waits until the health address is published.
    ///
    /// # Errors
    ///
    /// Propagates the ready timeout and the receive error.
    async fn start(mut config: ValidConfig) -> Result<Daemon, Box<dyn Error>> {
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (run_deps, ready_rx) = deps(signals_rx);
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
}
