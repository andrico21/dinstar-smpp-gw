//! The scenario of the container smoke test (plan todo 38).
//!
//! [`run_smoke`] starts the three fakes and walks the scenario against a
//! real daemon that somebody else starts: `scripts/container-smoke.sh`. Both
//! sides talk through files in one directory, because no code of this
//! workspace starts a process:
//!
//! - `ports.json`: the ports of the fakes; the script writes the config
//!   and starts the daemon;
//! - `want-debug`: the script sets `filter = "debug"` and sends SIGHUP;
//! - `want-stop`: the script checks the health endpoint and stops the daemon.

use core::time::Duration;
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use dsgw_smpp_codec::{
    Command, CommandId, CommandStatus, DeliverSm, Header, KnownCommand, KnownStatus, MessageFields,
    Pdu,
};
use serde_json::{Value, json};

use crate::{
    error::SmokeError, fakebotapi::FakeBotApi, smscserver::SmscServer, syslogserver::SyslogServer,
};

/// The owner of the only line in `deploy/config.example.toml`.
const OWNER: i64 = 111_111_111;

/// The correspondent, a number of the fixture range.
const PEER: &str = "79991234512";

/// The port of the only line in `deploy/config.example.toml`: the real gateway
/// names the SIM of an inbound SMS and of a receipt this way (decision 0001).
const PORT: &str = "0";

/// What the daemon must send for [`PEER`]: the `routing_prefix` of that line
/// and the number, so the rule of the gateway picks the right SIM.
const ROUTED_PEER: &str = "0000079991234512";

/// The text of the inbound SMS.
const TEXT_IN: &str = "Smoke inbound sentence";

/// The text of the SMS after the reconnect.
const TEXT_AGAIN: &str = "Smoke second sentence";

/// The text of the reply, and so of the outbound SMS.
const TEXT_OUT: &str = "Smoke outbound sentence";

/// The first message id of the fake Bot API: the inbound SMS.
const FIRST_MESSAGE_ID: i64 = 1000;

/// The message id of the reply in the owner's chat.
const REPLY_ID: i64 = 5001;

/// The `esm_class` of a delivery receipt.
const ESM_RECEIPT: u8 = 0x04;

/// The start of a syslog line of the facility daemon, severity debug.
const PRI_DEBUG: &str = "<31>1 ";

/// The start of a syslog line of the facility daemon, severity info.
const PRI_INFO: &str = "<30>1 ";

/// Where the syslog collector listens.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum SmokeSyslog<'pem> {
    /// Plain TCP.
    Tcp,
    /// TLS with this certificate and private key, both PEM.
    Tls {
        /// The certificate.
        cert: &'pem str,
        /// The private key.
        key: &'pem str,
    },
}

/// The fakes of one run.
pub(crate) struct Fakes {
    /// The fake SMSC.
    smsc: SmscServer,
    /// The fake Bot API.
    api: FakeBotApi,
    /// The syslog collector.
    syslog: SyslogServer,
    /// How long every single wait may take.
    limit: Duration,
}

/// Starts the fakes, writes `ports.json` into `dir` and walks the scenario:
/// inbound SMS, reply, receipt, reconnect, SIGHUP, syslog, stop. Every
/// single wait may take `limit`.
///
/// # Errors
///
/// Returns [`SmokeError::Step`] with the first step that did not happen, and
/// the errors of the fakes and of the files.
#[inline]
pub async fn run_smoke(
    dir: &Path,
    syslog: SmokeSyslog<'_>,
    limit: Duration,
) -> Result<(), SmokeError> {
    let collector = match syslog {
        SmokeSyslog::Tcp => SyslogServer::spawn_tcp().await?,
        SmokeSyslog::Tls { cert, key } => SyslogServer::spawn_tls(cert, key).await?,
    };
    let fakes = Fakes {
        smsc: SmscServer::spawn().await?,
        api: FakeBotApi::spawn().await?,
        syslog: collector,
        limit,
    };
    fakes.api.private_fixture(OWNER);
    let ports = json!({
        "smpp": fakes.smsc.addr().port(),
        "bot_api": fakes.api.addr().port(),
        "syslog": fakes.syslog.addr().port(),
    });
    signal(dir, "ports.json", &ports.to_string())?;

    fakes.wait_binds(1, "the first bind").await?;
    fakes
        .inbound(TEXT_IN, "the inbound SMS in Telegram")
        .await?;
    fakes.outbound().await?;
    fakes.receipt().await?;
    fakes.smsc.drop_connection();
    fakes.wait_binds(2, "the bind after the drop").await?;
    fakes
        .inbound(TEXT_AGAIN, "the inbound SMS after the reconnect")
        .await?;
    run_after_want_debug(&fakes, dir).await
}

/// The steps of [`run_smoke`] after the second inbound SMS, as one function,
/// so a test can walk them again with its own fakes.
///
/// # Errors
///
/// Returns the first step that did not happen.
pub(crate) async fn run_after_want_debug(fakes: &Fakes, dir: &Path) -> Result<(), SmokeError> {
    signal(dir, "want-debug", "")?;
    fakes.debug_line().await?;
    fakes.check_syslog()?;
    signal(dir, "want-stop", "")?;
    fakes.unbind().await
}

impl Fakes {
    /// The fakes of one run, for the tests of this module.
    pub(crate) const fn new(
        smsc: SmscServer,
        api: FakeBotApi,
        syslog: SyslogServer,
        limit: Duration,
    ) -> Self {
        Self {
            smsc,
            api,
            syslog,
            limit,
        }
    }

    /// The fake SMSC of this run.
    #[must_use]
    pub(crate) const fn smsc(&self) -> &SmscServer {
        &self.smsc
    }

    /// The fake Bot API of this run.
    #[must_use]
    pub(crate) const fn api(&self) -> &FakeBotApi {
        &self.api
    }

    /// The syslog collector of this run.
    #[must_use]
    pub(crate) const fn syslog(&self) -> &SyslogServer {
        &self.syslog
    }

    /// Waits until `predicate` holds over the SMSC.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    async fn smsc_shows<F>(&self, step: &'static str, predicate: F) -> Result<(), SmokeError>
    where
        F: Fn(&SmscServer) -> bool,
    {
        let seen = self.smsc.wait_for(predicate, self.limit).await;
        seen.then_some(()).ok_or(SmokeError::Step(step))
    }

    /// Waits until the Bot API got a `method` request for the owner whose
    /// value at `pointer` contains `part`.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) async fn api_shows(
        &self,
        step: &'static str,
        method: &str,
        pointer: &str,
        part: &str,
    ) -> Result<(), SmokeError> {
        let seen = self
            .api
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == method
                            && request.body.get("chat_id").and_then(Value::as_i64) == Some(OWNER)
                            && request
                                .body
                                .pointer(pointer)
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.contains(part))
                    })
                },
                self.limit,
            )
            .await;
        seen.then_some(()).ok_or(SmokeError::Step(step))
    }

    /// Waits for the bind number `count`.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    async fn wait_binds(&self, count: usize, step: &'static str) -> Result<(), SmokeError> {
        self.smsc_shows(step, |server| server.bind_count() >= count)
            .await
    }

    /// Delivers one `deliver_sm` from the correspondent.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    fn deliver(&self, esm_class: u8, text: &str) -> Result<(), SmokeError> {
        let sent = self.smsc.deliver(deliver_sm(esm_class, text)?);
        sent.then_some(())
            .ok_or(SmokeError::Step("a bound connection for deliver_sm"))
    }

    /// An inbound SMS reaches the owner in Telegram.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) async fn inbound(&self, text: &str, step: &'static str) -> Result<(), SmokeError> {
        self.deliver(0_u8, text)?;
        self.api_shows(step, "sendMessage", "/text", text).await
    }

    /// The owner's reply reaches the SMSC, and the bot reacts to it.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    async fn outbound(&self) -> Result<(), SmokeError> {
        self.api.push_sticky_update(reply());
        self.smsc_shows("the submit_sm of the reply", |server| {
            server
                .submits()
                .iter()
                .any(|submit| submit.fields.destination_addr == ROUTED_PEER.as_bytes())
        })
        .await?;
        self.reaction("the reaction for accepted", "\u{1f44d}")
            .await
    }

    /// The receipt changes the reaction.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) async fn receipt(&self) -> Result<(), SmokeError> {
        self.deliver(ESM_RECEIPT, &receipt_text("e2e-1", "DELIVRD"))?;
        self.reaction("the reaction for delivered", "\u{1f44c}")
            .await
    }

    /// Waits for the reaction `emoji`.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    async fn reaction(&self, step: &'static str, emoji: &str) -> Result<(), SmokeError> {
        self.api_shows(step, "setMessageReaction", "/reaction/0/emoji", emoji)
            .await
    }

    /// After the reload the same receipt once more, which changes nothing,
    /// gives a line of the severity debug.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    async fn debug_line(&self) -> Result<(), SmokeError> {
        self.line("the reload in the syslog", "config reloaded", "")
            .await?;
        self.deliver(ESM_RECEIPT, &receipt_text("e2e-1", "DELIVRD"))?;
        self.line(
            "a debug line after the reload",
            PRI_DEBUG,
            "dlr: receipt applied without a final state",
        )
        .await
    }

    /// Waits for a syslog line with both parts.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) async fn line(
        &self,
        step: &'static str,
        one: &str,
        two: &str,
    ) -> Result<(), SmokeError> {
        let seen = self
            .syslog
            .wait_for(
                |frame| {
                    let text = String::from_utf8_lossy(frame);
                    text.contains(one) && text.contains(two)
                },
                self.limit,
            )
            .await;
        seen.then_some(()).ok_or(SmokeError::Step(step))
    }

    /// The syslog stream is clean: every frame is a line of the daemon, and
    /// none carries a text or a full number of the scenario.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) fn check_syslog(&self) -> Result<(), SmokeError> {
        if self.syslog.broken_count() != 0 {
            return Err(SmokeError::Step("a syslog stream without broken frames"));
        }
        for frame in self.syslog.frames() {
            let text = String::from_utf8_lossy(&frame);
            if !text.starts_with('<') || !text.contains(" dinstar-smpp-gw ") {
                return Err(SmokeError::Step("RFC 5424 lines of the daemon only"));
            }
            for private in [TEXT_IN, TEXT_AGAIN, TEXT_OUT, PEER] {
                if text.contains(private) {
                    return Err(SmokeError::Step("a syslog without texts and numbers"));
                }
            }
        }
        let info = self
            .syslog
            .frames()
            .iter()
            .any(|frame| frame.starts_with(PRI_INFO.as_bytes()));
        info.then_some(())
            .ok_or(SmokeError::Step("an info line in the syslog"))
    }

    /// The stopped daemon says goodbye to the SMSC.
    ///
    /// # Errors
    ///
    /// Returns [`SmokeError::Step`] when it does not happen.
    pub(crate) async fn unbind(&self) -> Result<(), SmokeError> {
        self.smsc_shows("the unbind of the stopped daemon", |server| {
            server.received().iter().any(|pdu| {
                pdu.command
                    .as_ref()
                    .is_some_and(|command| matches!(command.pdu, Pdu::Unbind))
            })
        })
        .await
    }
}

/// Writes `name` into `dir` in one step, so the script never reads half a
/// file.
///
/// # Errors
///
/// Returns [`SmokeError::Io`] when the file cannot be written.
fn signal(dir: &Path, name: &str, content: &str) -> Result<(), SmokeError> {
    let part = dir.join(format!("{name}.part"));
    fs::write(&part, content)?;
    fs::rename(&part, dir.join(name))?;
    Ok(())
}

/// A `deliver_sm` from the correspondent to the port, default alphabet for a
/// receipt and UCS-2 for a text.
///
/// # Errors
///
/// Returns [`SmokeError::Step`] when the text is too long for one SMS.
fn deliver_sm(esm_class: u8, text: &str) -> Result<Command, SmokeError> {
    let (data_coding, octets) = if esm_class == ESM_RECEIPT {
        (1_u8, text.as_bytes().to_vec())
    } else {
        let units = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        (8_u8, units)
    };
    let length =
        u8::try_from(octets.len()).map_err(|_too_long| SmokeError::Step("a text that fits"))?;
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(PEER.as_bytes()),
        2_u8,
        1_u8,
        Bytes::from_static(PORT.as_bytes()),
        esm_class,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        0_u8,
        0_u8,
        data_coding,
        0_u8,
        length,
        Bytes::from(octets),
    );
    Ok(Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::DeliverSm(DeliverSm::new(fields, Vec::new())),
    ))
}

/// The text of a delivery receipt.
fn receipt_text(message_id: &str, stat: &str) -> String {
    format!(
        "id:{message_id} sub:001 dlvrd:001 submit date:2612270900 done date:2612270901 stat:{stat} err:000 text:"
    )
}

/// The owner's reply to the message with the inbound SMS, dated now.
fn reply() -> Value {
    let date = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let chat = json!({ "id": OWNER, "type": "private" });
    json!({
        "update_id": 1,
        "message": {
            "message_id": REPLY_ID,
            "date": date,
            "chat": chat,
            "from": { "id": OWNER, "is_bot": false, "first_name": "owner" },
            "text": TEXT_OUT,
            "reply_to_message": { "message_id": FIRST_MESSAGE_ID, "date": 0, "chat": chat },
        },
    })
}
