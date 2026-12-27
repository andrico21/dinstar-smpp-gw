//! The end-to-end harness: the fixture constants, the `World` fixture and
//! the `Daemon` handle every scenario shares.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::sync::Arc;
use core::{error::Error, time::Duration};
use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

use bytes::Bytes;
use dinstar_smpp_gw::{ChannelSignals, RunDeps, RunError, Secrets, Signal, Signals, run_daemon};
use dsgw_core::{Config, InterfaceVersion, ValidConfig, validate};
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand, KnownStatus, MessageFields,
    Pdu,
};
use dsgw_telegram::{Clock, SystemClock};
use dsgw_testkit::{FakeBotApi, RecordedRequest, SmscServer};
use secrecy::SecretString;
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

/// The hang guard of every real-time test (10 s).
pub(crate) const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The SMPP password of the test secrets and of the secret file.
const SMPP_PASSWORD: &str = "smpp-pw7";

/// The bot token of the test secrets and of the secret file.
const BOT_TOKEN: &str = "42:test-token";

/// The storage keys of the test keyring.
const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

/// The MSISDN of line A, the fixture line.
pub(crate) const LINE_A: &str = "+79990000001";

/// The number of Anna, the fixture correspondent.
pub(crate) const ANNA: &str = "+79991234512";

/// The owner Telegram user id.
pub(crate) const OWNER: i64 = 111_111_111;

/// The first inbound fixture text.
pub(crate) const IN_ONE: &str = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{438}\u{437} \u{41a}\u{430}\u{437}\u{430}\u{43d}\u{438}, \u{44d}\u{442}\u{43e} \u{43f}\u{435}\u{440}\u{432}\u{43e}\u{435} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435} \u{1f642}";

/// The second inbound fixture text.
pub(crate) const IN_TWO: &str = "Second inbound fixture sentence";

/// The test secrets.
fn secrets() -> Secrets {
    Secrets::new(
        SecretString::from(SMPP_PASSWORD.to_owned()),
        SecretString::from(BOT_TOKEN.to_owned()),
        SecretString::from(STORAGE_KEYS.to_owned()),
        None,
    )
}

/// A started daemon: the signal sender and the run task.
#[derive(Debug)]
pub(crate) struct Daemon {
    /// The signal sender.
    signals: mpsc::UnboundedSender<Signal>,
    /// The run task.
    task: JoinHandle<Result<(), RunError>>,
}

impl Daemon {
    /// Sends `Signal::Stop`, joins the run task within the hang guard and
    /// requires the daemon to return `Ok`.
    ///
    /// # Errors
    ///
    /// Propagates the join timeout and the run error.
    pub(crate) async fn stop(self) -> Result<(), Box<dyn Error>> {
        let _sent = self.signals.send(Signal::Stop);
        let joined = timeout(TEST_TIMEOUT, self.task)
            .await
            .map_err(|_elapsed| "the daemon did not stop in time")?;
        let outcome = joined?;
        outcome?;
        Ok(())
    }
}

/// The end-to-end world: the data dir, both fakes and the validated
/// config.
#[derive(Debug)]
pub(crate) struct World {
    /// The fresh data dir and the secret files.
    dir: TempDir,
    /// The self-answering fake SMSC.
    smsc: SmscServer,
    /// The fake Bot API.
    api: FakeBotApi,
    /// The validated config of the world.
    config: ValidConfig,
}

impl World {
    /// The fresh data dir and the secret files.
    #[must_use]
    pub(crate) const fn dir(&self) -> &TempDir {
        &self.dir
    }

    /// The self-answering fake SMSC.
    #[must_use]
    pub(crate) const fn smsc(&self) -> &SmscServer {
        &self.smsc
    }

    /// The fake Bot API.
    #[must_use]
    pub(crate) const fn api(&self) -> &FakeBotApi {
        &self.api
    }

    /// The validated config of the world.
    #[must_use]
    pub(crate) const fn config(&self) -> &ValidConfig {
        &self.config
    }

    /// Builds a fresh world: a new data dir, both fakes, one `personal`
    /// line (label `Personal SIM`, port 0, MSISDN `LINE_A`, owner
    /// `OWNER`), one user `OWNER` with the prefix `+7`, one direct
    /// destination, the private chat fixture of `OWNER`, health
    /// `127.0.0.1:0`, `interface_version` 3.4, short reconnect and
    /// response timeouts and `poll_timeout` as short as the config
    /// allows.
    ///
    /// `change` adjusts the `ValidConfig` after validation; the values
    /// the validation refuses are set on the `ValidConfig` afterwards.
    ///
    /// # Errors
    ///
    /// Propagates the fake spawns, the I/O and the validation errors.
    pub(crate) async fn new<F>(change: F) -> Result<Self, Box<dyn Error>>
    where
        F: FnOnce(&mut ValidConfig),
    {
        let dir = TempDir::new()?;
        let smsc = SmscServer::spawn().await?;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(OWNER);
        let smsc_addr = smsc.addr();
        let mut config = base_config(&dir)?;
        config.gateway.host = "127.0.0.1".to_owned();
        config.gateway.port = smsc_addr.port();
        config.gateway.tls = None;
        config.gateway.interface_version = InterfaceVersion::V34;
        config.gateway.reconnect_min = "1s".parse()?;
        config.gateway.reconnect_max = "1s".parse()?;
        config.gateway.response_timeout = "5s".parse()?;
        config.gateway.shutdown_grace = "1s".parse()?;
        config.telegram.poll_timeout = "0s".parse()?;
        config.telegram.api_base_url = api.base_url();
        change(&mut config);
        Ok(Self {
            dir,
            smsc,
            api,
            config,
        })
    }

    /// Spawns the daemon over the world and waits until the health address
    /// is published and the fake SMSC saw one more bind.
    ///
    /// # Errors
    ///
    /// Propagates the ready timeout and the receive error.
    ///
    /// # Panics
    ///
    /// When the SMSC bind never arrives.
    pub(crate) async fn start(&self) -> Result<Daemon, Box<dyn Error>> {
        let binds_before = self.smsc().bind_count();
        let (signals_tx, signals_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let signals_box: Box<dyn Signals> = Box::new(ChannelSignals::new(signals_rx));
        let mut run_deps = RunDeps::new(clock, signals_box);
        run_deps.ready = Some(ready_tx);
        let task = tokio::spawn(run_daemon(self.config().clone(), secrets(), run_deps));
        let _addr = timeout(TEST_TIMEOUT, ready_rx)
            .await
            .map_err(|_elapsed| "the daemon did not become ready in time")??;
        let bound = self
            .smsc()
            .wait_for(|server| server.bind_count() > binds_before, TEST_TIMEOUT)
            .await;
        assert!(bound, "the SMSC bind never arrived");
        Ok(Daemon {
            signals: signals_tx,
            task,
        })
    }

    /// Delivers one inbound `deliver_sm` (addresses without `+`, TON 1,
    /// NPI 1, `data_coding` 8, UCS-2) through the fake SMSC and requires
    /// the server to accept it.
    ///
    /// # Errors
    ///
    /// When the text needs more than 255 octets.
    ///
    /// # Panics
    ///
    /// When the SMSC server does not accept the `deliver_sm`.
    pub(crate) fn sms(&self, from: &str, to: &str, text: &str) -> Result<(), Box<dyn Error>> {
        let user_data = ucs2_bytes(text);
        let sm_length = u8::try_from(user_data.len())?;
        let fields = MessageFields::new(
            Bytes::new(),
            1_u8,
            1_u8,
            Bytes::from(from.to_owned()),
            1_u8,
            1_u8,
            Bytes::from(to.to_owned()),
            0_u8,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            0_u8,
            0_u8,
            8_u8,
            0_u8,
            sm_length,
            Bytes::from(user_data),
        );
        let command = Command::new(
            Header::new(
                0_u32,
                CommandId::Known(KnownCommand::DeliverSm),
                CommandStatus::Known(KnownStatus::EsmeRok),
                1_u32,
            ),
            Pdu::DeliverSm(DeliverSm::new(fields, Vec::new())),
        );
        let delivered = self.smsc().deliver(command);
        delivered
            .then_some(())
            .ok_or("the SMSC server did not accept the deliver_sm")?;
        Ok(())
    }

    /// The `text` of every `sendMessage` request for `chat`.
    pub(crate) fn sent_texts(&self, chat: i64) -> Vec<String> {
        self.api()
            .requests()
            .into_iter()
            .filter(|request| request.method == "sendMessage")
            .filter(|request| request_chat_id(request) == Some(chat))
            .filter_map(|request| {
                request
                    .body
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Waits until a `sendMessage` to `chat` carries `part` and returns
    /// that request.
    ///
    /// # Errors
    ///
    /// Returns an error when the recorded request vanished between the
    /// wait and the read.
    ///
    /// # Panics
    ///
    /// When the `sendMessage` never arrives within the hang guard.
    pub(crate) async fn wait_text(
        &self,
        chat: i64,
        part: &str,
    ) -> Result<RecordedRequest, Box<dyn Error>> {
        let got = self
            .api()
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "sendMessage"
                            && request_chat_id(request) == Some(chat)
                            && request
                                .body
                                .get("text")
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.contains(part))
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(got, "the sendMessage for chat {chat} never carried {part}");
        let found = self.api().requests().into_iter().find(|request| {
            request.method == "sendMessage"
                && request_chat_id(request) == Some(chat)
                && request
                    .body
                    .get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.contains(part))
        });
        found.ok_or_else(|| -> Box<dyn Error> { "the recorded request vanished".into() })
    }
}

/// The chat id of a recorded request (`chat` object or `chat_id` field).
fn request_chat_id(request: &RecordedRequest) -> Option<i64> {
    request
        .body
        .get("chat")
        .and_then(|chat| chat.get("id"))
        .or_else(|| request.body.get("chat_id"))
        .and_then(Value::as_i64)
}

/// Encodes `text` as UCS-2 (UTF-16 big-endian) octets.
fn ucs2_bytes(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Builds the validated config of the world.
///
/// The canonical example config with the three secret paths rewritten to
/// `dir`, the data dir a fresh folder of `dir` and the health port
/// ephemeral. The line, user and destination fixtures come from the
/// example config (owner `OWNER`, prefix `+7`, direct destination); the
/// line MSISDN is set to `LINE_A`.
///
/// # Errors
///
/// Propagates the I/O, TOML and validation errors.
fn base_config(dir: &TempDir) -> Result<ValidConfig, Box<dyn Error>> {
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/config.example.toml"
    );
    let mut text = fs::read_to_string(example)?;
    for (marker, content) in [
        ("/run/secrets/dsgw_smpp_password", SMPP_PASSWORD),
        ("/run/secrets/dsgw_telegram_bot_token", BOT_TOKEN),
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
    line.msisdn = Some(LINE_A.to_owned());
    valid.display_time_zone = "UTC".to_owned();
    Ok(valid)
}
