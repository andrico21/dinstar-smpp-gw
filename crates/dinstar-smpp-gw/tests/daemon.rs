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
    use std::{
        fs, io,
        net::TcpListener as StdTcpListener,
        os::unix::fs::PermissionsExt as _,
        path::Path,
        sync::{Mutex, PoisonError},
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    use bytes::Bytes;
    use dinstar_smpp_gw::{
        ChannelSignals, RunDeps, RunError, Secrets, Signal, Signals, run_daemon,
    };
    use dsgw_core::{
        ChatMode, Config, GuardError, InboundLineResolution, InterfaceVersion, LineId,
        RetentionConfig, SyslogTransport, TgUserId, ValidConfig, validate,
    };
    use dsgw_observe::{LogFormat, LoggingConfig, SyslogSender, build_logging, init_logging};
    use dsgw_smpp_codec::{
        Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand, KnownStatus,
        MessageFields, Pdu,
    };
    use dsgw_store::{HistoryDirection, KeyRing, Store};
    use dsgw_telegram::{Clock, SystemClock};
    use dsgw_testkit::{
        FakeBotApi, FakeSmsc, ScriptStep, ScriptedResponse, sc_interface_version_tlv,
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream, UdpSocket},
        sync::{mpsc, oneshot},
        task::JoinHandle,
        time::{sleep, timeout},
    };
    use tracing::dispatcher;
    use tracing_subscriber::fmt::MakeWriter;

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

    /// The SMPP password of the test secrets and of the secret file.
    const SMPP_PASSWORD: &str = "smpp-pw7";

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
            ("/run/secrets/dsgw_smpp_password", SMPP_PASSWORD),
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
        fs::write(dir.path().join("config.toml"), &text)?;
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
        let line = valid.lines.first_mut().ok_or("the fixture has no line")?;
        line.routing_prefix = String::new().parse()?;
        // The fake gateway names a phone number, not a port, and takes any number.
        valid.gateway.inbound_line_resolution = InboundLineResolution::OnlyLine;
        Ok(valid)
    }

    /// The test secrets.
    fn secrets() -> Secrets {
        Secrets::new(
            SecretString::from(SMPP_PASSWORD.to_owned()),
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
    /// Builds one inbound `deliver_sm` addressed to the line destination
    /// `b"79990000001"` carrying GSM-7 `text` (copied from tests/probe.rs).
    fn deliver_cmd(sequence: u32, text: &str) -> Command {
        let user_data: Vec<u8> = text.bytes().collect();
        let fields = MessageFields::new(
            Bytes::new(),
            1_u8,
            1_u8,
            Bytes::from_static(b"00000000000"),
            1_u8,
            1_u8,
            Bytes::from_static(b"79990000001"),
            0_u8,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            1_u8,
            0_u8,
            0_u8,
            0_u8,
            u8::try_from(user_data.len()).unwrap_or(u8::MAX),
            Bytes::copy_from_slice(&user_data),
        );
        Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::DeliverSm),
                CommandStatus::Known(KnownStatus::EsmeRok),
                sequence,
            ),
            Pdu::DeliverSm(DeliverSm::new(fields, Vec::new())),
        )
    }

    /// Starts the daemon against a bound loopback gateway over a prepared
    /// fake and returns the daemon together with the fake SMSC that serves
    /// `middle` between the bind and the unbind.
    ///
    /// The accept happens after the start: the daemon's connection waits in
    /// the backlog of the listener.
    ///
    /// # Errors
    ///
    /// Propagates the daemon start, the accept timeout and the I/O errors.
    async fn start_bound_with(
        mut config: ValidConfig,
        middle: Vec<ScriptStep>,
        api: FakeBotApi,
    ) -> Result<(Daemon, FakeSmsc), Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listener_addr = listener.local_addr()?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = listener_addr.port();
        config.gateway.tls = None;
        config.gateway.interface_version = InterfaceVersion::V34;
        let mut script = vec![ScriptStep::ExpectBind {
            version: 0x34_u8,
            respond_status: KnownStatus::EsmeRok,
            system_id: Bytes::from_static(b"mc"),
            tlvs: vec![sc_interface_version_tlv()],
        }];
        script.extend(middle);
        script.push(ScriptStep::ExpectUnbind);
        let daemon = start_with(config, api).await?;
        let (stream, _peer) = timeout(TEST_TIMEOUT, listener.accept())
            .await
            .map_err(|_elapsed| "the gateway connection did not arrive in time")??;
        let fake = FakeSmsc::spawn(stream, script);
        Ok((daemon, fake))
    }

    /// Starts the daemon against a bound loopback gateway over a fresh fake
    /// and returns the daemon together with the fake SMSC that serves
    /// `middle` between the bind and the unbind.
    ///
    /// # Errors
    ///
    /// Propagates the daemon start, the accept timeout and the I/O errors.
    async fn start_bound(
        config: ValidConfig,
        middle: Vec<ScriptStep>,
    ) -> Result<(Daemon, FakeSmsc), Box<dyn Error>> {
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        start_bound_with(config, middle, api).await
    }
    /// Pins that the daemon binds the gateway with `bind_transceiver`, that
    /// `/readyz` reports the bound session and that the daemon unbinds on
    /// stop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daemon_binds_and_unbinds() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let (daemon, fake) = start_bound(config, Vec::new()).await?;
        let readyz = wait_ready(daemon.addr).await?;
        assert!(
            readyz.contains("\"smpp\":\"bound\""),
            "the readyz body: {readyz}"
        );
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, fake.done()).await??;
        assert_eq!(
            count(&fake, KnownCommand::BindTransceiver),
            1,
            "the bind_transceiver count"
        );
        assert_eq!(count(&fake, KnownCommand::Unbind), 1, "the unbind count");
        Ok(())
    }

    /// Pins that an inbound `deliver_sm` reaches Telegram as exactly one
    /// `sendMessage` in the owner chat and that the gateway gets its
    /// `deliver_sm_resp`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_sms_reaches_telegram() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let middle = vec![
            ScriptStep::InjectDeliver(deliver_cmd(100_u32, "hello-daemon")),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
        ];
        let (daemon, fake) = start_bound(config, middle).await?;
        let got_send = daemon
            .api
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "sendMessage"
                            && request
                                .body
                                .get("text")
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.contains("hello-daemon"))
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(got_send, "the sendMessage was never recorded");
        let sends: Vec<_> = daemon
            .api
            .requests()
            .into_iter()
            .filter(|request| {
                request.method == "sendMessage"
                    && request
                        .body
                        .get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|text| text.contains("hello-daemon"))
            })
            .collect();
        assert_eq!(sends.len(), 1, "the sendMessage count");
        let sent = sends.first().ok_or("no sendMessage")?;
        let chat_id = sent
            .body
            .get("chat_id")
            .or_else(|| {
                let chat = sent.body.get("chat")?;
                chat.get("id")
            })
            .and_then(Value::as_i64);
        assert_eq!(chat_id, Some(111_111_111), "the sendMessage chat id");
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, fake.done()).await??;
        assert_eq!(
            count(&fake, KnownCommand::DeliverSm),
            1,
            "the deliver_sm count"
        );
        assert_eq!(count(&fake, KnownCommand::Unbind), 1, "the unbind count");
        Ok(())
    }

    /// Pins that the daemon keeps the history of the test line.
    ///
    /// One inbound SMS arrives and is delivered to Telegram; after the
    /// stop the store of the data dir holds exactly one history row of
    /// line "personal" whose source inbound row has an empty text.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_is_kept_by_the_daemon() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        let retention: RetentionConfig = toml::from_str(
            "metadata_ttl = \"7d\"\nunknown_body_ttl = \"7d\"\n\
             conversation_ttl = \"30d\"\nquarantine_ttl = \"7d\"\n\n\
             [[history]]\nline = \"personal\"\nnumbers = []\nkeep_days = 90\n",
        )?;
        config.retention = retention;
        let data_dir = config.instance.data_dir.clone();
        let middle = vec![
            ScriptStep::InjectDeliver(deliver_cmd(101_u32, "hello-history")),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
        ];
        let (daemon, fake) = start_bound(config, middle).await?;
        let got_send = daemon
            .api
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "sendMessage"
                            && request
                                .body
                                .get("text")
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.contains("hello-history"))
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(got_send, "the sendMessage was never recorded");
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, fake.done()).await??;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let store = Store::open(&data_dir, keyring)?;
        let handle = store.handle();
        let history = handle.history_rows().await?;
        assert_eq!(
            history.len(),
            1_usize,
            "exactly one history row: {history:?}"
        );
        let row = history.first().ok_or("the history row is missing")?;
        assert_eq!(row.line, "personal", "the history line: {row:?}");
        assert_eq!(
            row.direction,
            HistoryDirection::Inbound,
            "the history direction: {row:?}"
        );
        assert_eq!(row.text, "hello-history", "the history text: {row:?}");
        let inbound = handle.inbound_rows().await?;
        assert_eq!(
            inbound.len(),
            1_usize,
            "exactly one inbound row: {inbound:?}"
        );
        let inbound_row = inbound.first().ok_or("the inbound row is missing")?;
        assert_eq!(
            inbound_row.text, "",
            "the inbound text must be gone: {inbound_row:?}"
        );
        Ok(())
    }

    /// Pins that a `/sms` command sends exactly one `submit_sm` with the
    /// right destination address and short message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_command_sends_one_sms() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        config.gateway.outbound_gsm7 = true;
        let middle = vec![ScriptStep::RespondSubmit {
            status: KnownStatus::EsmeRok,
            message_id: Bytes::from_static(b"1"),
            tlvs: Vec::new(),
            delay: Duration::ZERO,
        }];
        let (daemon, fake) = start_bound(config, middle).await?;
        let _readyz = wait_ready(daemon.addr).await?;
        let date = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let update = json!({
            "update_id": 201_i32,
            "message": {
                "message_id": 52_i32,
                "date": date,
                "chat": { "id": 111_111_111_i32, "type": "private" },
                "from": { "id": 111_111_111_i32, "is_bot": false, "first_name": "owner" },
                "text": "/sms +79991234567 hello-out",
            },
        });
        daemon.api.push_update(update);
        let got_submit = fake
            .wait_for(
                |pdus| {
                    pdus.iter().any(|pdu| {
                        pdu.command.as_ref().is_some_and(|command| {
                            command.header.command_id == CommandId::Known(KnownCommand::SubmitSm)
                        })
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(got_submit, "the submit_sm was never recorded");
        assert_eq!(
            count(&fake, KnownCommand::SubmitSm),
            1,
            "the submit_sm count"
        );
        let submit = fake
            .received()
            .into_iter()
            .filter_map(|pdu| pdu.command)
            .find(|command| command.header.command_id == CommandId::Known(KnownCommand::SubmitSm))
            .ok_or("no submit_sm")?;
        let Pdu::SubmitSm(submit_body) = &submit.pdu else {
            return Err("the submit_sm body".into());
        };
        assert_eq!(
            submit_body.fields.destination_addr,
            Bytes::from_static(b"79991234567"),
            "the destination address"
        );
        assert_eq!(
            submit_body.fields.short_message,
            Bytes::from_static(b"hello-out"),
            "the short message"
        );
        let _confirmed = daemon
            .api
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "sendMessage" || request.method == "editMessageText"
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, fake.done()).await??;
        assert_eq!(count(&fake, KnownCommand::Unbind), 1, "the unbind count");
        Ok(())
    }

    /// Counts the received PDUs whose command id is `wanted`.
    fn count(fake: &FakeSmsc, wanted: KnownCommand) -> usize {
        fake.received()
            .iter()
            .filter(|pdu| {
                pdu.command
                    .as_ref()
                    .is_some_and(|command| command.header.command_id == CommandId::Known(wanted))
            })
            .count()
    }

    /// Polls `/readyz` every 10 ms until it answers 200 and returns the
    /// response.
    ///
    /// # Errors
    ///
    /// Propagates the connect and I/O errors.
    async fn wait_ready(addr: SocketAddr) -> Result<String, Box<dyn Error>> {
        let started = Instant::now();
        loop {
            let response = get(addr, "/readyz").await?;
            if response.starts_with("HTTP/1.1 200") {
                return Ok(response);
            }
            assert!(
                started.elapsed() < TEST_TIMEOUT,
                "readyz never returned 200, last: {response}"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Polls `/readyz` every 10 ms until the body contains `"smpp":"bound"`
    /// and returns the response.
    ///
    /// # Errors
    ///
    /// Propagates the connect and I/O errors.
    async fn wait_bound(addr: SocketAddr) -> Result<String, Box<dyn Error>> {
        let started = Instant::now();
        loop {
            let response = get(addr, "/readyz").await?;
            if response.contains("\"smpp\":\"bound\"") {
                return Ok(response);
            }
            assert!(
                started.elapsed() < TEST_TIMEOUT,
                "readyz never reported bound, last: {response}"
            );
            sleep(Duration::from_millis(10)).await;
        }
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

    /// Binds a nonblocking loopback listener and points the gateway
    /// config at it (host, port, no TLS).
    ///
    /// # Errors
    ///
    /// Propagates the bind and the local address errors.
    fn bind_gateway_listener(config: &mut ValidConfig) -> Result<StdTcpListener, Box<dyn Error>> {
        let listener = StdTcpListener::bind("127.0.0.1:0")?;
        let listener_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = listener_addr.port();
        config.gateway.tls = None;
        Ok(listener)
    }

    /// Pins that a failed guard ends the daemon with code 1.
    ///
    /// The gateway is never contacted before the start check, and the
    /// data dir stays openable afterwards.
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
        let gateway_listener = bind_gateway_listener(&mut config)?;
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
        let accept = gateway_listener.accept();
        let accept_error = accept
            .err()
            .ok_or("the gateway was contacted although the guard failed")?;
        assert_eq!(
            accept_error.kind(),
            io::ErrorKind::WouldBlock,
            "the gateway accept error: {accept_error}"
        );
        let sends: Vec<_> = api
            .requests()
            .into_iter()
            .filter(|request| request.method == "sendMessage")
            .collect();
        assert!(sends.is_empty(), "a sendMessage was recorded: {sends:?}");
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
            SecretString::from(SMPP_PASSWORD.to_owned()),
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

    /// Pins that `/readyz` stays 503 (with the bound session label) until
    /// the first good `getUpdates` poll, then reports 200 and that at least
    /// three `getUpdates` were recorded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readyz_waits_for_the_first_good_poll() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        api.script_sequence(
            "getUpdates",
            vec![
                ScriptedResponse::ServerError {
                    description: "down".to_owned(),
                },
                ScriptedResponse::ServerError {
                    description: "down".to_owned(),
                },
            ],
        );
        let (daemon, fake) = start_bound_with(config, Vec::new(), api).await?;
        let bound = wait_bound(daemon.addr).await?;
        assert!(
            bound.starts_with("HTTP/1.1 503"),
            "the bound readyz status: {bound}"
        );
        let readyz = wait_ready(daemon.addr).await?;
        assert!(
            readyz.starts_with("HTTP/1.1 200"),
            "the readyz status: {readyz}"
        );
        assert!(
            readyz.contains("\"smpp\":\"bound\""),
            "the readyz body: {readyz}"
        );
        let polls = daemon
            .api
            .requests()
            .into_iter()
            .filter(|request| request.method == "getUpdates")
            .count();
        assert!(polls >= 3_usize, "the getUpdates count: {polls}");
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, fake.done()).await??;
        Ok(())
    }

    /// Pins that `/metrics` answers 200 and carries `dsgw_build_info`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_are_served() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(&dir)?;
        let daemon = start(config).await?;
        let _readyz = wait_ready(daemon.addr).await?;
        let metrics = get(daemon.addr, "/metrics").await?;
        assert!(
            metrics.starts_with("HTTP/1.1 200"),
            "the metrics status: {metrics}"
        );
        assert!(
            metrics.contains("dsgw_build_info"),
            "the metrics body: {metrics}"
        );
        daemon.stop().await?;
        Ok(())
    }

    /// Pins that a lost gateway connection is bound again: the second
    /// connection binds, and the graceful stop unbinds exactly once on it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_gateway_connection_is_bound_again() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        config.gateway.reconnect_min = "1s".parse()?;
        config.gateway.reconnect_max = "1s".parse()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listener_addr = listener.local_addr()?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = listener_addr.port();
        config.gateway.tls = None;
        config.gateway.interface_version = InterfaceVersion::V34;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        let daemon = start_with(config, api).await?;
        let (first_stream, _first_peer) = timeout(TEST_TIMEOUT, listener.accept())
            .await
            .map_err(|_elapsed| "the first gateway connection did not arrive in time")??;
        let _first = FakeSmsc::spawn(
            first_stream,
            vec![
                ScriptStep::ExpectBind {
                    version: 0x34_u8,
                    respond_status: KnownStatus::EsmeRok,
                    system_id: Bytes::from_static(b"mc"),
                    tlvs: vec![sc_interface_version_tlv()],
                },
                ScriptStep::DropConnection,
            ],
        );
        let (second_stream, _second_peer) = timeout(TEST_TIMEOUT, listener.accept())
            .await
            .map_err(|_elapsed| "the second gateway connection did not arrive in time")??;
        let second = FakeSmsc::spawn(
            second_stream,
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
        let bound_again = second
            .wait_for(
                |pdus| {
                    pdus.iter().any(|pdu| {
                        pdu.command.as_ref().is_some_and(|command| {
                            command.header.command_id
                                == CommandId::Known(KnownCommand::BindTransceiver)
                        })
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(bound_again, "the second bind was never recorded");
        let _readyz = wait_ready(daemon.addr).await?;
        daemon.stop().await?;
        timeout(TEST_TIMEOUT, second.done()).await??;
        assert_eq!(count(&second, KnownCommand::Unbind), 1, "the unbind count");
        Ok(())
    }

    /// The notice the daemon sends when a submit stayed unanswered across
    /// a restart.
    const UNKNOWN_NOTICE: &str = "Outcome unknown: the gateway connection was lost";

    /// The texts of every `sendMessage` and `editMessageText` request of
    /// `fakes`.
    fn status_texts(fakes: &[&FakeBotApi]) -> Vec<String> {
        fakes
            .iter()
            .flat_map(|fake| fake.requests())
            .filter(|request| {
                request.method == "sendMessage" || request.method == "editMessageText"
            })
            .filter_map(|request| {
                request
                    .body
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Starts the daemon against a gateway whose submit answer is delayed
    /// 30 s, pushes the `/sms` update, waits until the `submit_sm` is
    /// recorded and stops the daemon while the answer is still pending.
    ///
    /// Returns the fake Bot API and the first fake SMSC.
    ///
    /// # Errors
    ///
    /// Propagates the start, the gateway connection and the join errors.
    async fn start_and_stop_during_submit(
        mut config: ValidConfig,
    ) -> Result<(FakeBotApi, FakeSmsc), Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listener_addr = listener.local_addr()?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = listener_addr.port();
        config.gateway.tls = None;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        let daemon = start_with(config, api).await?;
        let (first_stream, _first_peer) = timeout(TEST_TIMEOUT, listener.accept())
            .await
            .map_err(|_elapsed| "the first gateway connection did not arrive in time")??;
        let first = FakeSmsc::spawn(
            first_stream,
            vec![
                ScriptStep::ExpectBind {
                    version: 0x34_u8,
                    respond_status: KnownStatus::EsmeRok,
                    system_id: Bytes::from_static(b"mc"),
                    tlvs: vec![sc_interface_version_tlv()],
                },
                ScriptStep::RespondSubmit {
                    status: KnownStatus::EsmeRok,
                    message_id: Bytes::from_static(b"1"),
                    tlvs: Vec::new(),
                    delay: Duration::from_secs(30),
                },
            ],
        );
        let _readyz = wait_ready(daemon.addr).await?;
        let date = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let update = json!({
            "update_id": 201_i32,
            "message": {
                "message_id": 52_i32,
                "date": date,
                "chat": { "id": 111_111_111_i32, "type": "private" },
                "from": { "id": 111_111_111_i32, "is_bot": false, "first_name": "owner" },
                "text": "/sms +79991234567 hello-out",
            },
        });
        daemon.api.push_update(update);
        let got_submit = first
            .wait_for(
                |pdus| {
                    pdus.iter().any(|pdu| {
                        pdu.command.as_ref().is_some_and(|command| {
                            command.header.command_id == CommandId::Known(KnownCommand::SubmitSm)
                        })
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(got_submit, "the submit_sm was never recorded");
        let _sent = daemon.signals.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, daemon.task)
            .await
            .map_err(|_elapsed| "the daemon did not stop in time")?;
        joined??;
        Ok((daemon.api, first))
    }

    /// Restarts the daemon with the cloned config against a second
    /// gateway, waits for the "Outcome unknown" notice and stops the
    /// restarted daemon.
    ///
    /// Returns the restarted fake Bot API, the second fake SMSC and
    /// whether the "Outcome unknown" notice was recorded.
    ///
    /// # Errors
    ///
    /// Propagates the start, the gateway connection and the join errors.
    async fn restart_and_wait_for_the_notice(
        mut restart_config: ValidConfig,
    ) -> Result<(FakeBotApi, FakeSmsc, bool), Box<dyn Error>> {
        let restart_listener = TcpListener::bind("127.0.0.1:0").await?;
        let restart_addr = restart_listener.local_addr()?;
        restart_config.gateway.port = restart_addr.port();
        let restart_api = FakeBotApi::spawn().await?;
        restart_api.private_fixture(111_111_111);
        let restarted = start_with(restart_config, restart_api).await?;
        let (second_stream, _second_peer) = timeout(TEST_TIMEOUT, restart_listener.accept())
            .await
            .map_err(|_elapsed| "the second gateway connection did not arrive in time")??;
        let second = FakeSmsc::spawn(
            second_stream,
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
        let _readyz = wait_ready(restarted.addr).await?;
        let got_notice = restarted
            .api
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        (request.method == "sendMessage" || request.method == "editMessageText")
                            && request
                                .body
                                .get("text")
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.contains(UNKNOWN_NOTICE))
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        let _sent = restarted.signals.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, restarted.task)
            .await
            .map_err(|_elapsed| "the restarted daemon did not stop in time")?;
        joined??;
        Ok((restarted.api, second, got_notice))
    }

    /// Pins that a submit whose answer never came in time is Unknown after
    /// the restart: the daemon replies "Outcome unknown" to the owner and
    /// never submits the row again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_in_the_middle_of_a_submit_is_unknown_after_the_restart()
    -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = config_in(&dir)?;
        config.gateway.shutdown_grace = "1s".parse()?;
        config.gateway.interface_version = InterfaceVersion::V34;
        config.gateway.outbound_gsm7 = true;
        let restart_config = config.clone();
        let (first_api, first) = start_and_stop_during_submit(config).await?;
        let _first_requests = first_api.requests();
        first_api.shutdown();
        let (restarted_api, second, got_notice) =
            restart_and_wait_for_the_notice(restart_config).await?;
        timeout(TEST_TIMEOUT, second.done()).await??;
        let notices: Vec<String> = status_texts(&[&first_api, &restarted_api])
            .into_iter()
            .filter(|text| text.contains(UNKNOWN_NOTICE))
            .collect();
        assert_eq!(
            count(&first, KnownCommand::SubmitSm),
            1,
            "the first submit_sm count"
        );
        assert_eq!(
            count(&second, KnownCommand::SubmitSm),
            0,
            "the second submit_sm count"
        );
        assert!(
            got_notice,
            "the unknown notice was never recorded: {notices:?}"
        );
        assert_eq!(notices.len(), 1, "the unknown notice count: {notices:?}");
        Ok(())
    }

    /// A `MakeWriter` that writes every event into one shared `Vec<u8>`.
    #[derive(Clone, Debug, Default)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl SharedWriter {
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

    /// Polls the shared writer every 10 ms until its text contains
    /// `needle`; panics with the last text when the 10 s hang guard runs
    /// out.
    async fn wait_for_text(writer: &SharedWriter, needle: &str) {
        let started = Instant::now();
        loop {
            let text = writer.text();
            if text.contains(needle) {
                return;
            }
            assert!(
                started.elapsed() < TEST_TIMEOUT,
                "the text never contained {needle}, last: {text}"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Pins that SIGHUP reloads the running daemon: the reloaded filter
    /// lets the `debug!` events through, the WARN names the non-reloadable
    /// `gateway` section that changed, and no secret leaks into the log.
    #[tokio::test]
    async fn a_reload_changes_the_filter_and_names_the_gateway() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config_path = dir.path().join("config.toml");
        let writer = SharedWriter::default();
        let mut logging = LoggingConfig::default();
        logging.format = LogFormat::Text;
        logging.filter = "info".to_owned();
        let (dispatch, handle) = build_logging(&logging, None, writer.clone())?;
        let _guard = dispatcher::set_default(&dispatch);
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        let mut config = config_in(&dir)?;
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (mut run_deps, ready_rx) = deps(signals_rx);
        run_deps.log = Some(handle);
        run_deps.config_path = Some(config_path.clone());
        let task = tokio::spawn(run_daemon(config, secrets(), run_deps));
        let _addr = timeout(TEST_TIMEOUT, ready_rx)
            .await
            .map_err(|_elapsed| "the daemon did not become ready in time")??;
        tracing::debug!("probe-before");
        let before = fs::read_to_string(&config_path)?;
        let with_debug = before.replace("filter = \"info\"", "filter = \"debug\"");
        assert_ne!(before, with_debug, "the filter replacement changed nothing");
        let with_window = with_debug.replace("window = 1", "window = 2");
        assert_ne!(
            with_debug, with_window,
            "the window replacement changed nothing"
        );
        fs::write(&config_path, with_window)?;
        let _reload = signals_tx.send(Signal::Reload);
        wait_for_text(&writer, "restart required").await;
        tracing::debug!("probe-after");
        let text = writer.text();
        assert!(
            !text.contains("probe-before"),
            "probe-before leaked: {text}"
        );
        assert!(text.contains("probe-after"), "probe-after missing: {text}");
        let restart_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("restart required"))
            .collect();
        assert_eq!(
            restart_lines.len(),
            1,
            "the restart lines: {restart_lines:?}"
        );
        let restart_line = restart_lines.first().ok_or("no restart line")?;
        assert!(
            restart_line.contains("gateway"),
            "the restart line does not name the gateway: {restart_line}"
        );
        assert!(
            !text.contains("42:test-token"),
            "the bot token leaked: {text}"
        );
        assert!(!text.contains(SMPP_PASSWORD), "the password leaked: {text}");
        let _stop = signals_tx.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, task)
            .await
            .map_err(|_elapsed| "the daemon did not stop in time")?;
        joined??;
        api.shutdown();
        Ok(())
    }

    /// Pins that a SIGHUP with a broken file is one ERROR without the text
    /// of the file, and that the daemon goes on: the next good reload works.
    #[tokio::test]
    async fn a_broken_reload_logs_no_text_and_the_daemon_goes_on() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config_path = dir.path().join("config.toml");
        let writer = SharedWriter::default();
        let mut logging = LoggingConfig::default();
        logging.format = LogFormat::Text;
        logging.filter = "info".to_owned();
        let (dispatch, handle) = build_logging(&logging, None, writer.clone())?;
        let _guard = dispatcher::set_default(&dispatch);
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(111_111_111);
        let mut config = config_in(&dir)?;
        config.telegram.api_base_url = api.base_url();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (mut run_deps, ready_rx) = deps(signals_rx);
        run_deps.log = Some(handle);
        run_deps.config_path = Some(config_path.clone());
        let task = tokio::spawn(run_daemon(config, secrets(), run_deps));
        let _addr = timeout(TEST_TIMEOUT, ready_rx)
            .await
            .map_err(|_elapsed| "the daemon did not become ready in time")??;
        let good = fs::read_to_string(&config_path)?;
        let broken = format!("password = \"my-secret-pw\" +79991234567\n{good}");
        fs::write(&config_path, broken)?;
        let _broken = signals_tx.send(Signal::Reload);
        wait_for_text(&writer, "config reload failed").await;
        fs::write(&config_path, good)?;
        let _good = signals_tx.send(Signal::Reload);
        wait_for_text(&writer, "config reloaded").await;
        let text = writer.text();
        let failed: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("config reload failed"))
            .collect();
        assert_eq!(failed.len(), 1, "the failed reloads: {failed:?}");
        let line = failed.first().ok_or("no failed reload")?;
        assert!(line.contains("ERROR"), "not an ERROR: {line}");
        assert!(
            line.contains("is not valid TOML at line 1, column 27"),
            "the position is missing: {line}"
        );
        assert!(!text.contains("my-secret-pw"), "a secret leaked: {text}");
        assert!(!text.contains("9991234567"), "a number leaked: {text}");
        let _stop = signals_tx.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, task)
            .await
            .map_err(|_elapsed| "the daemon did not stop in time")?;
        joined??;
        api.shutdown();
        Ok(())
    }
}
