//! The end-to-end harness: the fixture constants, the `World` fixture and
//! the `Daemon` handle every scenario shares.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use alloc::sync::Arc;
use core::{error::Error, time::Duration};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use dinstar_smpp_gw::{ChannelSignals, RunDeps, RunError, Secrets, Signal, Signals, run_daemon};
use dsgw_core::{ChatMode, Config, InboundLineResolution, InterfaceVersion, ValidConfig, validate};
use dsgw_observe::{LogFormat, LoggingConfig, build_logging};
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand, KnownStatus, MessageFields,
    Pdu,
};
use dsgw_telegram::{Clock, SystemClock};
use dsgw_testkit::{FakeBotApi, RecordedRequest, SmscServer};
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use tracing::dispatcher;
use tracing_subscriber::fmt::MakeWriter;

/// The hang guard of every real-time test (10 s).
pub(crate) const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The SMPP password of the test secrets and of the secret file.
const SMPP_PASSWORD: &str = "smpp-pw7";

/// The bot token of the test secrets and of the secret file.
const BOT_TOKEN: &str = "42:test-token";

/// The storage keys of the test keyring.
pub(crate) const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

/// The MSISDN of line A, the fixture line.
pub(crate) const LINE_A: &str = "+79990000001";

/// The number of Anna, the fixture correspondent.
pub(crate) const ANNA: &str = "+79991234512";

/// The number of Boris, the second fixture correspondent.
pub(crate) const BORIS: &str = "+79997654321";

/// The number of Clara, the stranger to the forum of line B.
pub(crate) const CLARA: &str = "+79995550123";

/// The owner Telegram user id.
pub(crate) const OWNER: i64 = 111_111_111;

/// The MSISDN of line B.
pub(crate) const LINE_B: &str = "+79990000002";

/// The owner of line B.
pub(crate) const SECOND: i64 = 222_222_222;

/// The forum of line B.
pub(crate) const FORUM: i64 = -1_001_234_567_890;

/// A user who does not belong to the forum.
pub(crate) const STRANGER: i64 = 333_333_333;

/// The id of the bot (`getMe` of the fake).
const BOT_ID: i64 = 42;

/// The first inbound fixture text.
pub(crate) const IN_ONE: &str = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{438}\u{437} \u{41a}\u{430}\u{437}\u{430}\u{43d}\u{438}, \u{44d}\u{442}\u{43e} \u{43f}\u{435}\u{440}\u{432}\u{43e}\u{435} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435} \u{1f642}";

/// The second inbound fixture text.
pub(crate) const IN_TWO: &str = "Second inbound fixture sentence";

/// An inbound fixture text of 150 characters (three parts).
pub(crate) const IN_LONG: &str = "\u{414}\u{43b}\u{438}\u{43d}\u{43d}\u{43e}\u{435} \u{432}\u{445}\u{43e}\u{434}\u{44f}\u{449}\u{435}\u{435} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435} \u{438}\u{437} \u{442}\u{440}\u{451}\u{445} \u{447}\u{430}\u{441}\u{442}\u{435}\u{439}: \u{441}\u{43d}\u{430}\u{447}\u{430}\u{43b}\u{430} \u{43f}\u{43e}\u{435}\u{437}\u{434} \u{434}\u{43e} \u{41a}\u{430}\u{437}\u{430}\u{43d}\u{438}, \u{43f}\u{43e}\u{442}\u{43e}\u{43c} \u{430}\u{432}\u{442}\u{43e}\u{431}\u{443}\u{441} \u{43d}\u{43e}\u{43c}\u{435}\u{440} \u{441}\u{435}\u{43c}\u{44c}, \u{437}\u{430}\u{442}\u{435}\u{43c} \u{43f}\u{435}\u{448}\u{43a}\u{43e}\u{43c} \u{447}\u{435}\u{440}\u{435}\u{437} \u{43f}\u{430}\u{440}\u{43a} \u{434}\u{43e} \u{441}\u{438}\u{43d}\u{435}\u{433}\u{43e} \u{434}\u{43e}\u{43c}\u{430}, \u{43a}\u{43e}\u{434} \u{43e}\u{442} \u{434}\u{432}\u{435}\u{440}\u{438} \u{443}\u{437}\u{43d}";

/// Part `number` (1 to 3) of `IN_LONG` with the UDH 05 00 03 2A 03
/// `<number>`: 67, 67 and 16 UTF-16 units.
pub(crate) fn long_part(number: u8) -> Vec<u8> {
    let skip = usize::from(number.saturating_sub(1)).saturating_mul(67);
    let mut octets = vec![5_u8, 0_u8, 3_u8, 0x2A_u8, 3_u8, number];
    octets.extend(
        IN_LONG
            .encode_utf16()
            .skip(skip)
            .take(67)
            .flat_map(u16::to_be_bytes),
    );
    octets
}

/// The first outbound fixture text.
pub(crate) const OUT_ONE: &str = "\u{41e}\u{442}\u{432}\u{435}\u{442} \u{432}\u{43b}\u{430}\u{434}\u{435}\u{43b}\u{44c}\u{446}\u{430}: \u{43f}\u{440}\u{438}\u{435}\u{437}\u{436}\u{430}\u{439} \u{43a} \u{441}\u{435}\u{43c}\u{438} \u{432}\u{435}\u{447}\u{435}\u{440}\u{430}";

/// The second outbound fixture text.
pub(crate) const OUT_TWO: &str = "\u{412}\u{442}\u{43e}\u{440}\u{43e}\u{439} \u{43e}\u{442}\u{432}\u{435}\u{442}: \u{43a}\u{43b}\u{44e}\u{447}\u{438} \u{43b}\u{435}\u{436}\u{430}\u{442} \u{443} \u{441}\u{43e}\u{441}\u{435}\u{434}\u{430}";

/// A text that must never be sent.
pub(crate) const OUT_CROSS: &str = "\u{427}\u{443}\u{436}\u{430}\u{44f} \u{442}\u{435}\u{43c}\u{430}: \u{44d}\u{442}\u{43e} \u{441}\u{43e}\u{43e}\u{431}\u{449}\u{435}\u{43d}\u{438}\u{435} \u{43d}\u{435} \u{434}\u{43e}\u{43b}\u{436}\u{43d}\u{43e} \u{443}\u{439}\u{442}\u{438}";

/// The numbers the audit looks for: the name of the constant and its value.
const ALL_NUMBERS: [(&str, &str); 5] = [
    ("LINE_A", LINE_A),
    ("ANNA", ANNA),
    ("BORIS", BORIS),
    ("LINE_B", LINE_B),
    ("CLARA", CLARA),
];

/// An outbound fixture text of 100 characters (two parts).
pub(crate) const OUT_LONG: &str = "\u{414}\u{43b}\u{438}\u{43d}\u{43d}\u{44b}\u{439} \u{43e}\u{442}\u{432}\u{435}\u{442} \u{432}\u{43b}\u{430}\u{434}\u{435}\u{43b}\u{44c}\u{446}\u{430}: \u{432}\u{441}\u{442}\u{440}\u{435}\u{447}\u{430}\u{435}\u{43c}\u{441}\u{44f} \u{437}\u{430}\u{432}\u{442}\u{440}\u{430} \u{443} \u{433}\u{43b}\u{430}\u{432}\u{43d}\u{43e}\u{433}\u{43e} \u{432}\u{445}\u{43e}\u{434}\u{430}, \u{432}\u{43e}\u{437}\u{44c}\u{43c}\u{438} \u{434}\u{43e}\u{43a}\u{443}\u{43c}\u{435}\u{43d}\u{442}\u{44b} \u{438} \u{43d}\u{435} \u{437}\u{430}\u{431}\u{443}\u{434}\u{44c} \u{437}\u{430}\u{440}\u{44f}\u{434}\u{43a}\u{443} \u{43e}";

/// The texts the audit looks for: the name of the constant and its value.
const ALL_TEXTS: [(&str, &str); 7] = [
    ("IN_ONE", IN_ONE),
    ("IN_TWO", IN_TWO),
    ("IN_LONG", IN_LONG),
    ("OUT_ONE", OUT_ONE),
    ("OUT_TWO", OUT_TWO),
    ("OUT_LONG", OUT_LONG),
    ("OUT_CROSS", OUT_CROSS),
];

/// The secrets the audit looks for: the name of the constant and its value.
const ALL_SECRETS: [(&str, &str); 3] = [
    ("BOT_TOKEN", BOT_TOKEN),
    ("SMPP_PASSWORD", SMPP_PASSWORD),
    ("STORAGE_KEYS", STORAGE_KEYS),
];

/// The one log buffer of the whole test binary.
static LOGS: OnceLock<LogBuffer> = OnceLock::new();

/// A `MakeWriter` that writes every event into one shared `Vec<u8>`.
#[derive(Clone, Debug, Default)]
pub(crate) struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    /// The bytes written so far.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The bytes written from `start` on, the tail of [`bytes`](Self::bytes)
    /// that a world did not yet see.
    fn bytes_from(&self, start: usize) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .skip(start)
            .copied()
            .collect()
    }
}

impl Write for LogBuffer {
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

impl<'writer> MakeWriter<'writer> for LogBuffer {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

/// The log buffer. The first call installs it as the GLOBAL default
/// (JSON, filter `debug`), so the store thread is captured too. When that
/// fails the buffer stays empty and `World::audit` fails on it.
pub(crate) fn logs() -> &'static LogBuffer {
    LOGS.get_or_init(|| {
        let buffer = LogBuffer::default();
        let mut logging = LoggingConfig::default();
        logging.format = LogFormat::Json;
        logging.filter = "debug".to_owned();
        if let Ok((dispatch, _handle)) = build_logging(&logging, None, buffer.clone()) {
            let _installed = dispatcher::set_global_default(dispatch);
        }
        buffer
    })
}

/// The whole log buffer as text.
pub(crate) fn logs_text() -> String {
    String::from_utf8_lossy(&logs().bytes()).into_owned()
}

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
    /// The log buffer length when the world was built: the audit only
    /// reads the bytes written after this point, so the log of another
    /// world never leaks into this one.
    log_offset: usize,
    /// The self-answering fake SMSC.
    smsc: SmscServer,
    /// The fake Bot API.
    api: FakeBotApi,
    /// The validated config of the world.
    config: ValidConfig,
}

impl World {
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
    /// Propagates the fake spawns, the I/O, the validation and the
    /// `change` errors.
    pub(crate) async fn new<F>(change: F) -> Result<Self, Box<dyn Error>>
    where
        F: FnOnce(&mut ValidConfig) -> Result<(), Box<dyn Error>>,
    {
        let log_offset = logs().bytes().len();
        let dir = TempDir::new()?;
        let smsc = SmscServer::spawn().await?;
        let api = FakeBotApi::spawn().await?;
        api.private_fixture(OWNER);
        api.private_fixture(SECOND);
        api.forum_fixture(FORUM, BOT_ID, SECOND);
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
        change(&mut config)?;
        Ok(Self {
            dir,
            log_offset,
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
        self.deliver(from, to, 0_u8, 8_u8, ucs2_bytes(text))
    }

    /// Delivers one inbound `deliver_sm` (addresses without `+`, TON 1,
    /// NPI 1) through the fake SMSC and requires the server to accept it.
    ///
    /// # Errors
    ///
    /// When the user data needs more than 255 octets.
    ///
    /// # Panics
    ///
    /// When the SMSC server does not accept the `deliver_sm`.
    pub(crate) fn deliver(
        &self,
        from: &str,
        to: &str,
        esm_class: u8,
        data_coding: u8,
        user_data: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        let sm_length = u8::try_from(user_data.len())?;
        let fields = MessageFields::new(
            Bytes::new(),
            1_u8,
            1_u8,
            Bytes::from(from.trim_start_matches('+').to_owned()),
            1_u8,
            1_u8,
            Bytes::from(to.trim_start_matches('+').to_owned()),
            esm_class,
            0_u8,
            0_u8,
            Bytes::new(),
            Bytes::new(),
            0_u8,
            0_u8,
            data_coding,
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

    /// The destination and the text of every `submit_sm` without UDH, in
    /// arrival order.
    pub(crate) fn submits(&self) -> Vec<(String, String)> {
        self.smsc()
            .submits()
            .iter()
            .map(|submit| {
                (
                    String::from_utf8_lossy(&submit.fields.destination_addr).into_owned(),
                    ucs2_text(&submit.fields.short_message),
                )
            })
            .collect()
    }

    /// Waits until the SMSC saw `count` submits and returns them all.
    ///
    /// # Panics
    ///
    /// When the SMSC never saw `count` submits within the hang guard.
    pub(crate) async fn wait_submits(&self, count: usize) -> Vec<(String, String)> {
        let seen = self
            .smsc()
            .wait_for(|server| server.submits().len() >= count, TEST_TIMEOUT)
            .await;
        assert!(
            seen,
            "{count} submits expected, seen: {}",
            self.submits().len()
        );
        self.submits()
    }

    /// Waits until the SMSC saw `count` answers to its `deliver_sm`.
    ///
    /// # Panics
    ///
    /// When the SMSC never saw `count` `deliver_sm_resp` within the hang
    /// guard.
    pub(crate) async fn wait_deliver_resps(&self, count: usize) {
        let seen = self
            .smsc()
            .wait_for(
                |server| {
                    server
                        .received()
                        .iter()
                        .filter(|pdu| {
                            pdu.command
                                .as_ref()
                                .is_some_and(|command| matches!(command.pdu, Pdu::DeliverSmResp(_)))
                        })
                        .count()
                        >= count
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(
            seen,
            "{count} deliver_sm_resp expected, seen: {}",
            self.smsc()
                .received()
                .iter()
                .filter(|seen_pdu| {
                    seen_pdu.command.as_ref().is_some_and(|seen_command| {
                        matches!(seen_command.pdu, Pdu::DeliverSmResp(_))
                    })
                })
                .count()
        );
    }

    /// Closes the SMPP connection and waits until the daemon is back.
    ///
    /// # Panics
    ///
    /// When the SMSC bind never arrives within the hang guard.
    pub(crate) async fn reconnect(&self) {
        let before = self.smsc().bind_count();
        self.smsc().drop_connection();
        let back = self
            .smsc()
            .wait_for(|server| server.bind_count() > before, TEST_TIMEOUT)
            .await;
        assert!(back, "the daemon did not rebind after the drop");
    }

    /// Waits until the bot reacted with `emoji` to `message_id` in `chat`.
    ///
    /// # Panics
    ///
    /// When the reaction never arrived within the hang guard.
    pub(crate) async fn wait_reaction(&self, chat: i64, message_id: i64, emoji: &str) {
        let seen = self
            .api()
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "setMessageReaction"
                            && request_chat_id(request) == Some(chat)
                            && request.body.get("message_id").and_then(Value::as_i64)
                                == Some(message_id)
                            && request
                                .body
                                .pointer("/reaction/0/emoji")
                                .and_then(Value::as_str)
                                == Some(emoji)
                    })
                },
                TEST_TIMEOUT,
            )
            .await;
        assert!(
            seen,
            "no reaction {emoji} on message {message_id} in chat {chat}"
        );
    }

    /// The log audit: requires the log buffer and every file below the
    /// data dir to carry no fixture number, text or secret.
    ///
    /// # Errors
    ///
    /// Propagates the data dir walk and the file reads, and fails when
    /// the log buffer is empty, when `sent` and the log has no `sms_`
    /// event, or when a fixture value leaked into the log or the data
    /// dir.
    pub(crate) fn audit(&self, sent: bool) -> Result<(), Box<dyn Error>> {
        check_log(&logs().bytes_from(self.log_offset), sent)?;
        let files = walk_files(&self.dir.path().join("data"))?;
        if files.is_empty() {
            return Err("the data dir has no file".into());
        }
        for path in files {
            let file_hits = find(&fs::read(&path)?);
            if !file_hits.is_empty() {
                return Err(format!("{} leaked: {file_hits:?}", path.display()).into());
            }
        }
        Ok(())
    }
}

/// The text of a delivery receipt for `message_id` in the state `stat`.
pub(crate) fn receipt_text(message_id: &str, stat: &str) -> Vec<u8> {
    format!("id:{message_id} sub:001 dlvrd:001 submit date:2612270900 done date:2612270901 stat:{stat} err:000 text:").into_bytes()
}

/// The chat id of a recorded request (`chat` object or `chat_id` field).
pub(crate) fn request_chat_id(request: &RecordedRequest) -> Option<i64> {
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

/// Decodes UCS-2 (UTF-16 big-endian) octets.
fn ucs2_text(octets: &[u8]) -> String {
    let units: Vec<u16> = octets
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// The current UNIX time in seconds.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// A `/sms`-like message of `user` in the private chat, dated now.
pub(crate) fn command_update(update_id: i64, user: i64, text: &str) -> Value {
    let date = unix_now();
    json!({
        "update_id": update_id,
        "message": {
            "message_id": 5_000_i64.saturating_add(update_id),
            "date": date,
            "chat": { "id": user, "type": "private" },
            "from": { "id": user, "is_bot": false, "first_name": "user" },
            "text": text,
        },
    })
}

/// A reply of `user` in the private chat to the message `reply_to`.
pub(crate) fn reply_update(update_id: i64, user: i64, reply_to: i64, text: &str) -> Value {
    let mut update = command_update(update_id, user, text);
    if let Some(message) = update
        .pointer_mut("/message")
        .and_then(Value::as_object_mut)
    {
        let _previous = message.insert(
            "reply_to_message".to_owned(),
            json!({
                "message_id": reply_to,
                "date": 0_i64,
                "chat": { "id": user, "type": "private" },
            }),
        );
    }
    update
}

/// A message of `user` in the topic `thread` of FORUM. As the real Telegram
/// does, it carries a `reply_to_message`: `reply_to`.
pub(crate) fn topic_update(
    update_id: i64,
    user: i64,
    thread: i64,
    reply_to: i64,
    text: &str,
) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": 5_000_i64.saturating_add(update_id),
            "date": unix_now(),
            "chat": { "id": FORUM, "type": "supergroup", "is_forum": true },
            "from": { "id": user, "is_bot": false, "first_name": "user" },
            "message_thread_id": thread,
            "is_topic_message": true,
            "text": text,
            "reply_to_message": {
                "message_id": reply_to,
                "date": 0,
                "chat": { "id": FORUM, "type": "supergroup", "is_forum": true },
            },
        },
    })
}

/// A press of the button with `data` below the message `message_id`.
pub(crate) fn callback_update(update_id: i64, user: i64, message_id: i64, data: &str) -> Value {
    json!({
        "update_id": update_id,
        "callback_query": {
            "id": format!("cq-{update_id}"),
            "from": { "id": user, "is_bot": false, "first_name": "user" },
            "message": {
                "message_id": message_id,
                "date": 0,
                "chat": { "id": user, "type": "private" },
            },
            "data": data,
        },
    })
}

/// The membership of STRANGER in FORUM changes from `old` to `new`
/// ("member" or "left").
pub(crate) fn member_update(update_id: i64, old: &str, new: &str) -> Value {
    json!({
        "update_id": update_id,
        "chat_member": {
            "chat": { "id": FORUM, "type": "supergroup", "title": "Forum", "is_forum": true },
            "from": { "id": STRANGER, "first_name": "stranger" },
            "date": 0,
            "new_chat_member": { "status": new, "user": { "id": STRANGER, "first_name": "stranger" } },
            "old_chat_member": { "status": old, "user": { "id": STRANGER, "first_name": "stranger" } },
        },
    })
}

/// The log part of the audit: `log_bytes` is not empty, has an `sms_`
/// event when `sent`, and carries no fixture value.
///
/// # Errors
///
/// Names what is missing or what leaked.
pub(crate) fn check_log(log_bytes: &[u8], sent: bool) -> Result<(), Box<dyn Error>> {
    if log_bytes.is_empty() {
        return Err("the log buffer is empty".into());
    }
    if sent && !contains(log_bytes, b"sms_") {
        return Err("the log has no sms_ event".into());
    }
    let log_hits = find(log_bytes);
    if !log_hits.is_empty() {
        return Err(format!("the log leaked: {log_hits:?}").into());
    }
    Ok(())
}

/// The NAMES of all fixtures that `haystack` contains, never their content:
/// numbers as `+7..`, `7..` and `8..`, texts as UTF-8 and UTF-16BE, secrets.
pub(crate) fn find(haystack: &[u8]) -> Vec<&'static str> {
    let mut hits: Vec<&'static str> = Vec::new();
    for (name, number) in ALL_NUMBERS {
        // The digits without `+7` are part of all three forms.
        let digits = number.trim_start_matches("+7");
        let national = format!("8{digits}");
        let international = format!("7{digits}");
        if contains(haystack, national.as_bytes()) || contains(haystack, international.as_bytes()) {
            hits.push(name);
        }
    }
    for (name, text) in ALL_TEXTS {
        if contains(haystack, text.as_bytes()) || contains(haystack, &ucs2_bytes(text)) {
            hits.push(name);
        }
    }
    for (name, secret) in ALL_SECRETS {
        if contains(haystack, secret.as_bytes()) {
            hits.push(name);
        }
    }
    hits
}

/// Whether `haystack` contains `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every file below `root`; an empty list when `root` is not a directory.
///
/// # Errors
///
/// Propagates the directory read errors.
fn walk_files(root: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files: Vec<PathBuf> = Vec::new();
    if !root.is_dir() {
        return Ok(files);
    }
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder)? {
            let found = entry?;
            if found.file_type()?.is_dir() {
                folders.push(found.path());
            } else {
                files.push(found.path());
            }
        }
    }
    Ok(files)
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
    line.routing_prefix = String::new().parse()?;
    // The fake gateway names a phone number, not a port, and takes any number.
    valid.gateway.inbound_line_resolution = InboundLineResolution::OnlyLine;
    valid.display_time_zone = "UTC".to_owned();
    Ok(valid)
}

/// Two SIMs as decision 0001 sets them up: the port names the line of an
/// inbound SMS, the routing prefix chooses the SIM of an outbound one.
///
/// # Errors
/// When the example config has no line, user or destination to copy.
pub(crate) fn two_ports(config: &mut ValidConfig) -> Result<(), Box<dyn Error>> {
    add_work_line(config)?;
    config.gateway.inbound_line_resolution = InboundLineResolution::Port;
    for line in &mut config.lines {
        line.msisdn = None;
        // "000" and the port in two digits, the rule of
        // docs/device-runbook.md G3: without the padding a port of 10
        // would spell "000010", whose start "00001" is the prefix of
        // port 1, and validate() would refuse the config. The raw
        // `get()` is used because `PortIndex`'s `Display` ignores the
        // `{:02}` width.
        line.routing_prefix = format!("000{:02}", line.port.get()).parse()?;
    }
    Ok(())
}

/// Adds line B ("work", port 1, owner SECOND, forum FORUM) to a config.
///
/// # Errors
/// When the example config has no line, user or destination to copy.
pub(crate) fn add_work_line(config: &mut ValidConfig) -> Result<(), Box<dyn Error>> {
    config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    let mut line = config.lines.first().ok_or("no line")?.clone();
    line.id = "work".parse()?;
    line.port = "1".parse()?;
    line.label = "Work SIM".to_owned();
    line.msisdn = Some(LINE_B.to_owned());
    line.owner = "222222222".parse()?;
    config.lines.push(line);
    let mut user = config.users.first().ok_or("no user")?.clone();
    user.id = SECOND.to_string().parse()?;
    user.name = "second".to_owned();
    user.lines = vec!["work".parse()?];
    config.users.push(user);
    let mut destination = config.destinations.first().ok_or("no destination")?.clone();
    destination.user = SECOND.to_string().parse()?;
    destination.line = "work".parse()?;
    destination.chat_id = FORUM;
    destination.mode = ChatMode::Forum;
    config.destinations.push(destination);
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use tempfile::TempDir;

    use super::{base_config, two_ports};

    /// Pins that `two_ports` spells the routing prefix of every port as
    /// the documented rule: `000` and the port in two digits.
    ///
    /// The old spelling `format!("0000{}", port)` agrees only for ports
    /// 0 to 9; for port 10 it yields "000010", whose start "00001" is
    /// the prefix of port 1, so the prefixes become ambiguous and
    /// `validate` refuses the config.
    #[test]
    fn two_ports_spells_the_documented_rule_for_every_port() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let mut config = base_config(&dir)?;
        for port in 0_u32..=31 {
            let line = config.lines.first_mut().ok_or("the fixture has no line")?;
            line.port = port.to_string().parse()?;
            two_ports(&mut config)?;
            let built = config.lines.first().ok_or("the fixture has no line")?;
            assert_eq!(
                built.routing_prefix.as_str(),
                format!("000{port:02}"),
                "the prefix of port {port}"
            );
        }
        Ok(())
    }
}
