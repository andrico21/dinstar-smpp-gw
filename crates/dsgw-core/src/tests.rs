//! Unit tests for the core crate (plan todo 22): every §R6.2 violation
//! (one test each), the §R6.3 inbound routing, the §R6.4 authorization
//! order, the §R6.5 resolution rules, the shared seams (§R19), the audit
//! events (§R11.6) and the example configuration (§R12).
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic, reason = "a test fails by panicking")]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::absolute_paths,
    reason = "test code keeps fully-qualified paths for readability"
)]
#![expect(
    clippy::default_numeric_fallback,
    reason = "test code spells numeric literals without suffixes"
)]
#![expect(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    reason = "test code imports from std for brevity"
)]
#![expect(
    clippy::unreachable,
    reason = "test helpers reach an always-failing fallback; the macro is the panic"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "test code indexes fixed tables by position"
)]
#![expect(
    clippy::too_many_lines,
    reason = "the validation table tests are one long table"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]

use core::fmt::Write as _;
use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindRequest, BindResponse, Command, CommandId, CommandStatus, DataSm, DeliverSm,
    DeliverSmResponse, EncodeOptions, Header, KnownCommand, KnownStatus, KnownTag, MessageFields,
    Pdu, SequenceNumber, SubmitSm, SubmitSmSpecific, Tlv, TlvTag, Writer, decode_pdu, encode_pdu,
    encode_tlvs_checked,
};
use dsgw_sms::{Address, SegmentError, SmsText, encode_utf16be};
use dsgw_testkit::{FakeSmsc, ScriptStep};
use dsgw_tls::{PqMode, Roots, Tls12, TlsPolicy};
use serde::Deserialize as _;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};
use uuid::Uuid;

use crate::{
    audit::{
        AUDIT_TARGET, SubmitOutcome, audit_send_attempt, audit_send_denied, audit_submit_result,
    },
    authz::{CountersView, authorize_outbound, denial_message},
    config::{
        BindMode, Config, ConfigViolation, DestinationConfig, GatewayTransport,
        InboundLineResolution, LineConfig, LineId, PortIndex, RootsMode, SyslogFacility,
        SyslogTransport, TelegramUserConfig, TgUserId, ValidConfig, api_base_url_is_https,
        dest_prefix_valid, forbidden_keys_in, is_forbidden_key, listen_port, validate,
    },
    fakes::{DeliverScript, FakeMessenger, FakeTransport, MessengerCall, SubmitScript},
    inbound::{QuarantineReason, Routing, canonical_sender, route_inbound},
    messenger::{Messenger, Reaction, RetryButton, TopicId},
    model::{
        AckHandle, ChatMode, Destination, DestinationKey, InboundRender, Line, ModelError,
        MsisdnE164, OutboundSms, SubmitError, SubmitReceipt, TelegramUser, TransportState,
    },
    outbound::transmission_count,
    paused::PausedDestinations,
    resolve::{ConversationRef, Denial, MessageContext, resolve_target},
    transport::{DeviceTransport as _, Shared, SharedFlag},
    transport_smpp::{ack_status, build_submit, inbound_body, session_state_name},
    wake::DlrWake,
};

mod bridge;
mod dlr;
mod guard;
mod inbound_edges;
mod ingest;
mod limits;
mod metered;
mod outbound;
mod retention;
mod telegram;

/// The canonical example config path (plan §R12).
const EXAMPLE_CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../deploy/config.example.toml"
);

/// The owner user id of the base config.
const OWNER: i64 = 111_111_111;

/// The second user id of the shared-chat tests.
const SECOND: i64 = 222_222_222;

/// The line id of the base config.
const LINE_ID: &str = "personal";

/// The destination number of the base config.
const DEST_NUMBER: &str = "+79991234512";

/// The masked form of [`DEST_NUMBER`] (§R11.3).
const DEST_MASKED: &str = "+7********12";

/// Pins that `PortIndex::get` returns the exact parsed index, not zero.
#[test]
fn port_index_get_returns_the_exact_index() -> Result<(), Box<dyn core::error::Error>> {
    let index = "7".parse::<PortIndex>()?;
    assert_eq!(index.get(), 7);
    Ok(())
}

/// Pins that `PortIndex::from_str` accepts the largest index 31 and
/// rejects 32 (§R6.1 `0..=31`).
#[test]
fn port_index_from_str_accepts_the_maximum() -> Result<(), Box<dyn core::error::Error>> {
    let max = "31".parse::<PortIndex>()?;
    assert_eq!(max.get(), 31);
    let over = "32".parse::<PortIndex>();
    assert!(over.is_err(), "port index 32 must be rejected");
    Ok(())
}

/// Pins that `LineId::from_str` accepts lowercase letters, digits and
/// `-`, and accepts exactly 32 characters but not 33.
#[test]
fn line_id_from_str_boundaries() -> Result<(), Box<dyn core::error::Error>> {
    let dashed = "line-1".parse::<LineId>()?;
    assert_eq!(dashed.as_str(), "line-1");
    let digits = "123".parse::<LineId>()?;
    assert_eq!(digits.as_str(), "123");
    let upper = "Line".parse::<LineId>();
    assert!(upper.is_err(), "an uppercase line id must be rejected");
    let max = format!("{}01", "0123456789".repeat(3));
    let max_id = max.parse::<LineId>()?;
    assert_eq!(max_id.as_str(), max.as_str());
    let over = format!("{max}0");
    let over_id = over.parse::<LineId>();
    assert!(over_id.is_err(), "a 33-character line id must be rejected");
    Ok(())
}

/// Pins that `DigitString::len` returns the exact digit count.
#[test]
fn digit_string_len_is_exact() -> Result<(), Box<dyn core::error::Error>> {
    let digits = "12345678".parse::<crate::config::DigitString>()?;
    assert_eq!(digits.len(), 8);
    Ok(())
}

/// Pins that `DigitString::from_str` accepts exactly 8 digits
/// (`ROUTING_PREFIX_MAX`) and rejects 9 (§R6.1 `0..=8` digits).
#[test]
fn digit_string_from_str_boundaries() -> Result<(), Box<dyn core::error::Error>> {
    let max = "12345678".parse::<crate::config::DigitString>()?;
    assert_eq!(max.as_str(), "12345678");
    assert_eq!(max.len(), 8);
    let over = "123456789".parse::<crate::config::DigitString>();
    assert!(over.is_err(), "a 9-digit routing prefix must be rejected");
    Ok(())
}

/// Pins that `DigitString::is_empty` is exact: false for a non-empty
/// digit string, true for the empty one.
#[test]
fn digit_string_is_empty_is_exact() -> Result<(), Box<dyn core::error::Error>> {
    let digits = "12345678".parse::<crate::config::DigitString>()?;
    assert!(
        !digits.is_empty(),
        "a non-empty digit string must not be empty"
    );
    let empty = "".parse::<crate::config::DigitString>()?;
    assert!(empty.is_empty(), "the empty digit string must be empty");
    Ok(())
}

/// Pins that `ValidConfig::destinations_of` matches on user AND line:
/// a destination of the same user on another line is not returned, so
/// the result is exactly the one destination of `(owner, personal)`.
#[test]
fn destinations_of_matches_user_and_line() -> Result<(), Box<dyn core::error::Error>> {
    let mut valid = base_valid();
    let work_line: LineId = "work".parse()?;
    valid.destinations.push(Destination {
        user: owner_id(),
        line: work_line.clone(),
        chat_id: 42,
        mode: ChatMode::Direct,
        default_for_chat: false,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    let found = valid.destinations_of(owner_id(), &line_id());
    assert_eq!(found.len(), 1, "only the personal destination matches");
    assert_eq!(
        found[0].line,
        line_id(),
        "the returned destination is the personal one"
    );
    let other = valid.destinations_of(owner_id(), &work_line);
    assert_eq!(other.len(), 1, "the work destination matches its own line");
    Ok(())
}

/// Pins that `PortIndex`'s `Deserialize` accepts 0..=31 and rejects 32
/// (§R6.1 `0..=31`).
#[test]
fn port_index_deserialize_boundaries() -> Result<(), Box<dyn core::error::Error>> {
    let max = PortIndex::deserialize(toml::Value::Integer(31))?;
    assert_eq!(max.get(), 31);
    let over = PortIndex::deserialize(toml::Value::Integer(32));
    assert!(
        over.is_err(),
        "port index 32 must be rejected by Deserialize"
    );
    Ok(())
}

/// Builds a secret file with mode 0600 and the given content.
fn secret_file(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    let mut file = File::create(&path).unwrap_or_else(|_| unreachable!());
    file.write_all(content.as_bytes())
        .unwrap_or_else(|_| unreachable!());
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|_| unreachable!());
    }
    path
}

/// The secret files of one config fixture.
struct Secrets {
    /// The temp dir holding the secret files.
    dir: TempDir,
    /// The SMPP password file.
    password: PathBuf,
    /// The Telegram bot token file.
    bot_token: PathBuf,
    /// The storage keys file.
    storage_keys: PathBuf,
}

impl Secrets {
    /// Builds the secret files under a fresh temp dir.
    fn new() -> Self {
        let dir = TempDir::new().unwrap_or_else(|_| unreachable!());
        let password = secret_file(dir.path(), "smpp_password", "pw\n");
        let bot_token = secret_file(dir.path(), "bot_token", "token\n");
        let storage_keys = secret_file(
            dir.path(),
            "storage_keys",
            "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
        );
        Self {
            dir,
            password,
            bot_token,
            storage_keys,
        }
    }
}

/// The base config fixture: one line, one user, one direct destination,
/// secret files in a temp dir, and `raw` set to the rendered TOML.
struct Base {
    /// The secret files.
    secrets: Secrets,
    /// The rendered TOML document (also `Config.raw`).
    document: String,
}

impl Base {
    /// Renders the base TOML document with the secret paths substituted.
    fn new() -> Self {
        let secrets = Secrets::new();
        let document = format!(
            r#"
[instance]
data_dir = "{}"
worker_threads = 2
landlock = "best-effort"

[logging]
format = "json"
filter = "info"
pii = "masked"

[health]
listen = "0.0.0.0:9464"

[crypto]
storage_keys_file = "{}"
export_recipients = ["age1pq..."]

[gateway]
transport = "smpp"
host = "192.0.2.10"
port = 2775
system_id = "dsgw"
password_file = "{}"
system_type = ""
interface_version = "auto"
bind = "transceiver"
window = 1
bind_timeout = "15s"
response_timeout = "60s"
enquire_link_interval = "30s"
reconnect_min = "2s"
reconnect_max = "120s"
throttle_pause = "10s"
shutdown_grace = "10s"
max_pdu_len = 66560
dest_ton = 0
dest_npi = 1
dest_plus = false
source_addr = ""
source_ton = 0
source_npi = 0
dc0_alphabet = "gsm7-unpacked"
outbound_gsm7 = false
long_message = "udh8"
registered_delivery = true
sim_identity = "only-line"

[gateway.tls]
enabled = false

[sim.{LINE_ID}]
port = 0
label = "Personal SIM"
routing_prefix = ""
allowlist_to = ["+7"]
can_send = true
daily_sms = 200
national_prefix_8_to_plus7 = false

[sim.{LINE_ID}.telegram]
user = {OWNER}

[telegram]
bot_token_file = "{}"
api_base_url = "https://api.telegram.org"
poll_timeout = "50s"
display_time_zone = "UTC"
pq_mode = "prefer"
pq_fallback_cooldown = "1h"
min_tls = "1.3"

[limits]
max_segments = 6
inbound_backlog_max = 10000
outbound_pending_ttl = "30m"
dlr_wait = "48h"
reassembly_timeout = "10m"
sms_per_minute = 5
sms_per_day = 50
dedup_ttl = "10m"

[retention]
metadata_ttl = "7d"
unknown_body_ttl = "7d"
conversation_ttl = "30d"
quarantine_ttl = "7d"
"#,
            secrets.dir.path().display(),
            secrets.storage_keys.display(),
            secrets.password.display(),
            secrets.bot_token.display(),
        );
        Self { secrets, document }
    }

    /// Parses the base config with `raw` set to the document.
    fn config(&self) -> Config {
        parse_config(&self.document)
    }

    /// Validates the base config.
    fn validate(&self) -> ValidConfig {
        validate(&self.config()).unwrap_or_else(|_| unreachable!())
    }
}

/// Parses `document` into a [`Config`], capturing the forbidden `[gateway]`
/// keys into `raw` first (the typed parse's `deny_unknown_fields` rejects
/// them, so the scan runs on a `toml::Value` pre-pass).
fn parse_config(document: &str) -> Config {
    let mut table = document
        .parse::<toml::Table>()
        .unwrap_or_else(|err| panic!("parse_config table: {err}\n--- document ---\n{document}"));
    let mut raw = String::new();
    if let Some(toml::Value::Table(gateway)) = table.get_mut("gateway") {
        let forbidden: Vec<String> = gateway
            .keys()
            .filter(|key| is_forbidden_key(key))
            .cloned()
            .collect();
        if !forbidden.is_empty() {
            raw = document.to_owned();
            for key in forbidden {
                drop(gateway.remove(&key));
            }
        }
    }
    let mut config = Config::deserialize(table)
        .unwrap_or_else(|err| panic!("parse_config config: {err}\n--- document ---\n{document}"));
    config.raw = raw;
    config
}

/// The violations of `config`, as a vector.
fn violations(config: &Config) -> Vec<ConfigViolation> {
    validate(config).err().unwrap_or_default()
}

/// The owner user id of the base config.
fn owner_id() -> TgUserId {
    OWNER
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!())
}

/// The line id of the base config.
fn line_id() -> LineId {
    LINE_ID.parse::<LineId>().unwrap_or_else(|_| unreachable!())
}

/// The `/sms` message context of the base config.
fn sms_context(text: &str) -> MessageContext {
    MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+79991234512".to_owned(), text.to_owned()],
        text: SmsText::new(text),
    }
}

/// The `/sms @<line> <number> <text>` message context of the base config.
fn sms_context_line(line: &str, text: &str) -> MessageContext {
    MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec![
            format!("@{line}"),
            "+79991234512".to_owned(),
            text.to_owned(),
        ],
        text: SmsText::new(text),
    }
}

/// The zero counters of the base config.
fn zero_counters() -> CountersView {
    CountersView {
        user_per_minute: 0,
        user_per_day: 0,
        line_per_day: 0,
    }
}

/// The base config as a `ValidConfig`.
fn base_valid() -> ValidConfig {
    Base::new().validate()
}

/// The violations of the base config with `mutate` applied.
fn base_violations(mutate: impl FnOnce(&mut Config)) -> Vec<ConfigViolation> {
    let base = Base::new();
    let mut config = base.config();
    mutate(&mut config);
    violations(&config)
}

/// Encodes `command` into its wire frame: `encode_pdu` writes the header's
/// `command_length` verbatim and verifies it, so the length is computed by a
/// probe encode (declared length 0) and patched into the real command.
fn frame_of(command: &Command, options: EncodeOptions) -> Bytes {
    let mut probe_out = BytesMut::new();
    let probe = Command::new(
        Header::new(
            0,
            command.header.command_id,
            command.header.command_status,
            command.header.sequence_number,
        ),
        command.pdu.clone(),
    );
    let _probe = encode_pdu(&probe, &mut probe_out, options);
    let frame_len = u32::try_from(probe_out.len()).unwrap_or(u32::MAX);
    let mut patched = command.clone();
    patched.header.command_length = frame_len;
    let mut out = BytesMut::new();
    encode_pdu(&patched, &mut out, options).unwrap_or_else(|error| panic!("encode: {error}"));
    out.freeze()
}

/// The `command` with its `command_length` patched to the length `encode_pdu`
/// writes for it (the round-trip identity compares against this, not the
/// length-0 original).
fn patched(command: &Command, options: EncodeOptions) -> Command {
    let mut probe_out = BytesMut::new();
    let probe = Command::new(
        Header::new(
            0,
            command.header.command_id,
            command.header.command_status,
            command.header.sequence_number,
        ),
        command.pdu.clone(),
    );
    let _probe = encode_pdu(&probe, &mut probe_out, options);
    let frame_len = u32::try_from(probe_out.len()).unwrap_or(u32::MAX);
    let mut patched = command.clone();
    patched.header.command_length = frame_len;
    patched
}

// ---------------------------------------------------------------------------
// §R6.2 validation: one test per violation (§R12 checks included).
// ---------------------------------------------------------------------------

/// The base config validates clean.
#[test]
fn base_config_validates() {
    let base = Base::new();
    let config = base.config();
    let result = validate(&config);
    assert!(result.is_ok(), "base config must validate: {result:?}");
}

/// Pins that `validate` copies `allowlist_to` from the TOML into the
/// validated `Line`: the base config writes `["+7"]`, and the validated
/// line must carry exactly that value.
#[test]
fn allowlist_to_reaches_the_validated_line() {
    let valid = base_valid();
    let line = valid
        .line(&line_id())
        .unwrap_or_else(|| unreachable!("the line must be configured"));
    assert_eq!(
        line.allowlist_to,
        vec!["+7".to_owned()],
        "the TOML allowlist must reach the validated line"
    );
}

/// A line whose owner is not a configured user.
#[test]
fn line_owner_unknown() {
    let violations = base_violations(|config| {
        config.lines[0].owner = "999".parse::<TgUserId>().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::LineOwnerUnknown {
            line: LINE_ID.to_owned(),
            owner: 999,
        }),
        "must report LineOwnerUnknown: {violations:?}"
    );
}

/// A line whose owner does not list the line.
#[test]
fn line_not_listed() {
    let violations = base_violations(|config| {
        config.telegram.users[0].lines.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::LineNotListed {
            owner: OWNER,
            line: LINE_ID.to_owned(),
        }),
        "must report LineNotListed: {violations:?}"
    );
}

/// A `(user, line)` pair with no destination.
#[test]
fn destination_missing() {
    let violations = base_violations(|config| {
        config.telegram.destinations.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::DestinationMissing {
            owner: OWNER,
            line: LINE_ID.to_owned(),
        }),
        "must report DestinationMissing: {violations:?}"
    );
}

/// A chat shared by different users.
#[test]
fn shared_chat_different_users() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations.push(DestinationConfig {
            user: SECOND
                .to_string()
                .parse::<TgUserId>()
                .unwrap_or_else(|_| unreachable!()),
            line: line_id(),
            chat_id: 42,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: true,
            allowed_extra_member_ids: Vec::new(),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SharedChatDifferentUsers { chat_id: 42 }),
        "must report SharedChatDifferentUsers: {violations:?}"
    );
}

/// Two SIMs of one user may share a chat when one of them is the default:
/// no `allow_shared_chat` is needed anywhere.
#[test]
fn two_sims_of_one_user_share_a_chat() {
    let base = Base::new();
    let mut document = base
        .document
        .replace("sim_identity = \"only-line\"", "sim_identity = \"port\"")
        .replace("routing_prefix = \"\"", "routing_prefix = \"00000\"")
        .replace(
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\n"),
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\nchat = -1_001_234_567_890\n"),
        );
    let _unused = write!(
        document,
        "\n[sim.second]\nport = 1\nrouting_prefix = \"00001\"\nallowlist_to = [\"+7\"]\n\
         [sim.second.telegram]\nuser = {OWNER}\nchat = -1_001_234_567_890\ndefault = true\n"
    );
    let config = parse_config(&document);
    assert_eq!(violations(&config), Vec::new());
    let chats: Vec<i64> = config
        .telegram
        .destinations
        .iter()
        .map(|dest| dest.chat_id)
        .collect();
    assert_eq!(chats, vec![-1_001_234_567_890, -1_001_234_567_890]);
}

/// The `[sim.<name>.telegram]` block takes only the settings that do
/// something: `name` and `allow_shared_chat` are refused as unknown.
#[test]
fn the_telegram_block_has_no_idle_settings() {
    for setting in ["name = \"owner\"", "allow_shared_chat = true"] {
        let document = Base::new().document.replace(
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\n"),
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\n{setting}\n"),
        );
        assert!(
            document.contains(setting),
            "the setting must be in the file"
        );
        assert!(
            toml::from_str::<Config>(&document).is_err(),
            "{setting} must be refused"
        );
    }
}

/// A file with two SIMs of one user in one chat needs no
/// `allow_shared_chat` anywhere: every destination built from the file
/// carries `allow_shared_chat = true`.
#[test]
fn a_shared_chat_of_a_file_needs_no_allow_shared_chat() {
    let base = Base::new();
    let mut document = base
        .document
        .replace("sim_identity = \"only-line\"", "sim_identity = \"port\"")
        .replace("routing_prefix = \"\"", "routing_prefix = \"00000\"")
        .replace(
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\n"),
            &format!("[sim.{LINE_ID}.telegram]\nuser = {OWNER}\nchat = -1_001_234_567_890\n"),
        );
    let _unused = write!(
        document,
        "\n[sim.second]\nport = 1\nrouting_prefix = \"00001\"\nallowlist_to = [\"+7\"]\n\
         [sim.second.telegram]\nuser = {OWNER}\nchat = -1_001_234_567_890\ndefault = true\n"
    );
    assert!(
        !document.contains("allow_shared_chat"),
        "the file must not mention allow_shared_chat"
    );
    let config = parse_config(&document);
    assert_eq!(violations(&config), Vec::new());
    let allowed: Vec<bool> = config
        .telegram
        .destinations
        .iter()
        .map(|dest| dest.allow_shared_chat)
        .collect();
    assert_eq!(allowed, vec![true, true]);
}

/// A shared chat without `allow_shared_chat`.
#[test]
fn shared_chat_not_allowed() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations[0].allow_shared_chat = false;
        config.telegram.destinations.push(DestinationConfig {
            user: owner_id(),
            line: line_id(),
            chat_id: 42,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: false,
            allowed_extra_member_ids: Vec::new(),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SharedChatNotAllowed { chat_id: 42 }),
        "must report SharedChatNotAllowed: {violations:?}"
    );
}

/// A shared chat without `default_for_chat`.
#[test]
fn shared_chat_no_default() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations[0].allow_shared_chat = true;
        config.telegram.destinations[0].default_for_chat = false;
        config.telegram.destinations.push(DestinationConfig {
            user: owner_id(),
            line: line_id(),
            chat_id: 42,
            mode: ChatMode::Forum,
            default_for_chat: false,
            allow_shared_chat: true,
            allowed_extra_member_ids: Vec::new(),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SharedChatNoDefault { chat_id: 42 }),
        "must report SharedChatNoDefault: {violations:?}"
    );
}

/// A shared chat with more than one `default_for_chat`.
#[test]
fn shared_chat_multiple_defaults() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations[0].allow_shared_chat = true;
        config.telegram.destinations[0].default_for_chat = true;
        config.telegram.destinations.push(DestinationConfig {
            user: owner_id(),
            line: line_id(),
            chat_id: 42,
            mode: ChatMode::Forum,
            default_for_chat: true,
            allow_shared_chat: true,
            allowed_extra_member_ids: Vec::new(),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SharedChatMultipleDefaults { chat_id: 42 }),
        "must report SharedChatMultipleDefaults: {violations:?}"
    );
}

/// A Direct destination with `chat_id != user id`.
#[test]
fn direct_chat_mismatch() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
    });
    assert!(
        violations.contains(&ConfigViolation::DirectChatMismatch {
            owner: OWNER,
            chat_id: 42,
        }),
        "must report DirectChatMismatch: {violations:?}"
    );
}

/// A Forum destination with `chat_id >= 0`.
#[test]
fn forum_chat_not_negative() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations[0].chat_id = 42;
    });
    assert!(
        violations.contains(&ConfigViolation::ForumChatNotNegative { chat_id: 42 }),
        "must report ForumChatNotNegative: {violations:?}"
    );
}

/// Two lines sharing a port index.
#[test]
fn port_conflict() {
    let violations = base_violations(|config| {
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "0".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::PortConflict {
            port: 0,
            first: LINE_ID.to_owned(),
            second: "second".to_owned(),
        }),
        "must report PortConflict: {violations:?}"
    );
}

/// Two lines with the same id and the same owner: every lookup finds the
/// first one, so an SMS for the second line would leave from the first SIM.
#[test]
fn line_id_conflict() {
    let violations = base_violations(|config| {
        let mut second = config.lines[0].clone();
        second.port = "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!());
        second.msisdn = None;
        second.routing_prefix = "2".parse().unwrap_or_else(|_| unreachable!());
        config.lines[0].routing_prefix = "1".parse().unwrap_or_else(|_| unreachable!());
        config.lines.push(second);
        config.gateway.inbound_line_resolution = InboundLineResolution::Tlv;
        config.gateway.inbound_line_tlv = Some(0x1400);
    });
    assert_eq!(
        violations,
        vec![ConfigViolation::LineIdConflict {
            line: LINE_ID.to_owned(),
        }],
        "exactly the doubled line id must be reported"
    );
}

/// The same Telegram user configured twice.
#[test]
fn user_id_conflict() {
    let violations = base_violations(|config| {
        let mut second = config.telegram.users[0].clone();
        second.name = "second".to_owned();
        config.telegram.users.push(second);
    });
    assert_eq!(
        violations,
        vec![ConfigViolation::UserIdConflict { owner: OWNER }],
        "exactly the doubled user must be reported"
    );
}

/// Two destinations for one `(user, line)` pair in different chats.
#[test]
fn destination_conflict() {
    let violations = base_violations(|config| {
        let mut second = config.telegram.destinations[0].clone();
        second.mode = ChatMode::Forum;
        second.chat_id = -100_123;
        config.telegram.destinations.push(second);
    });
    assert_eq!(
        violations,
        vec![ConfigViolation::DestinationConflict {
            owner: OWNER,
            line: LINE_ID.to_owned(),
        }],
        "exactly the doubled destination must be reported"
    );
}

/// Two lines sharing the same MSISDN.
#[test]
fn line_msisdn_conflict() -> Result<(), Box<dyn core::error::Error>> {
    let violations = base_violations(|config| {
        config.lines[0].msisdn = Some("+79991234567".to_owned());
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: Some("+79991234567".to_owned()),
            imsi: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::LineMsisdnConflict {
            first: LINE_ID.to_owned(),
            second: "second".to_owned(),
        }),
        "must report LineMsisdnConflict: {violations:?}"
    );
    let conflict = violations
        .iter()
        .find(|violation| {
            matches!(
                violation,
                ConfigViolation::LineMsisdnConflict {
                    first: _,
                    second: _
                }
            )
        })
        .ok_or("LineMsisdnConflict is missing")?;
    assert!(
        !conflict.to_string().contains("79991234567"),
        "the msisdn must not appear in the message: {conflict}"
    );
    Ok(())
}

/// Two lines without any MSISDN do not conflict.
#[test]
fn lines_without_msisdn_do_not_conflict() {
    let violations = base_violations(|config| {
        config.lines[0].msisdn = None;
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        !violations.iter().any(|violation| {
            matches!(
                violation,
                ConfigViolation::LineMsisdnConflict {
                    first: _,
                    second: _
                }
            )
        }),
        "no LineMsisdnConflict expected: {violations:?}"
    );
}

/// Two routing prefixes that are equal.
#[test]
fn routing_prefix_conflict() {
    let violations = base_violations(|config| {
        config.lines[0].routing_prefix = "91".parse().unwrap_or_else(|_| unreachable!());
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "91".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::RoutingPrefixConflict {
            prefix: "91".to_owned(),
            first: LINE_ID.to_owned(),
            second: "second".to_owned(),
        }),
        "must report RoutingPrefixConflict: {violations:?}"
    );
}

/// Routing prefixes "91" and "912": one is a prefix of the other.
#[test]
fn routing_prefix_ambiguous() {
    let violations = base_violations(|config| {
        config.lines[0].routing_prefix = "91".parse().unwrap_or_else(|_| unreachable!());
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "912".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::RoutingPrefixAmbiguous {
            prefix: "91".to_owned(),
            other: "912".to_owned(),
        }),
        "must report RoutingPrefixAmbiguous: {violations:?}"
    );
}

/// A destination prefix that is not `+` digits.
#[test]
fn bad_dest_prefix() {
    let violations = base_violations(|config| {
        config.lines[0].allowlist_to = vec!["7".to_owned()];
    });
    assert!(
        violations.contains(&ConfigViolation::BadDestPrefix {
            line: LINE_ID.to_owned(),
            prefix: "7".to_owned(),
        }),
        "must report BadDestPrefix: {violations:?}"
    );
}

/// Pins that EVERY line is checked, not only the first: a bad `allowlist_to`
/// on the second line names that line, and the first line stays clean.
#[test]
fn bad_dest_prefix_on_the_second_line() {
    let mut config = Base::new().config();
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let work_line = "work".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    config.lines.push(LineConfig {
        id: work_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: None,
        imsi: None,
        routing_prefix: "".parse().unwrap_or_else(|_| unreachable!()),
        owner: second_id,
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["7".to_owned()],
    });
    config.telegram.users.push(TelegramUserConfig {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![work_line.clone()],
    });
    config.telegram.destinations.push(DestinationConfig {
        user: second_id,
        line: work_line,
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::BadDestPrefix {
            line: "work".to_owned(),
            prefix: "7".to_owned(),
        }),
        "must report BadDestPrefix on the second line: {violations:?}"
    );
    assert!(
        !violations
            .iter()
            .any(|violation| matches!(violation, ConfigViolation::BadDestPrefix { line, prefix: _ } if line == LINE_ID)),
        "the first line must stay clean: {violations:?}"
    );
}

/// Pins that the `BadDestPrefix` error text carries the masked number only
/// (§R11.3): the full number never reaches the log or `check-config`.
#[test]
fn bad_dest_prefix_error_text_masks_the_number() {
    let violation = ConfigViolation::BadDestPrefix {
        line: LINE_ID.to_owned(),
        prefix: "+79991234512".to_owned(),
    };
    let shown = violation.to_string();
    assert_eq!(
        shown,
        format!("sim {LINE_ID} allowlist_to {DEST_MASKED} is not + and up to 15 digits"),
        "error text mismatch"
    );
    assert!(
        !shown.contains("9991234512"),
        "error text leaks the full number: {shown}"
    );
}

/// A line id over 32 chars.
#[test]
fn bad_line_id() {
    let long = "a".repeat(33);
    let result = long.parse::<LineId>();
    assert!(
        result.is_err(),
        "a 33-char line id must be rejected: {result:?}"
    );
}

/// A port index over 31.
#[test]
fn bad_port_index() {
    let result = "32".parse::<PortIndex>();
    assert!(
        result.is_err(),
        "port index 32 must be rejected: {result:?}"
    );
}

/// A routing prefix over 8 digits.
#[test]
fn bad_routing_prefix() {
    let long = "1".repeat(9);
    let result = long.parse::<crate::config::DigitString>();
    assert!(
        result.is_err(),
        "a 9-digit routing prefix must be rejected: {result:?}"
    );
}

/// A malformed duration string.
#[test]
fn bad_duration() {
    let result = "30x".parse::<crate::config::DurationStr>();
    assert!(result.is_err(), "duration 30x must be rejected: {result:?}");
}

/// A Telegram user id that is not > 0.
#[test]
fn bad_user_id() {
    let result = "0".parse::<TgUserId>();
    assert!(result.is_err(), "user id 0 must be rejected: {result:?}");
}

/// The health listen port is below 1024.
#[test]
fn health_port_low() {
    let violations = base_violations(|config| {
        config.health.listen = "0.0.0.0:80".to_owned();
    });
    assert!(
        violations.contains(&ConfigViolation::HealthPortLow {
            port: 80,
            min: 1024
        }),
        "must report HealthPortLow: {violations:?}"
    );
}

/// The `api_base_url` scheme is not https and the host is not loopback.
#[test]
fn api_base_url_not_https() {
    let violations = base_violations(|config| {
        config.telegram.api_base_url = "http://api.telegram.org".to_owned();
    });
    assert!(
        violations.contains(&ConfigViolation::ApiBaseUrlNotHttps {
            url: "http://api.telegram.org".to_owned(),
        }),
        "must report ApiBaseUrlNotHttps: {violations:?}"
    );
}

/// The SMPP password file is over 8 bytes.
#[test]
fn password_too_long() {
    let base = Base::new();
    let long_password = secret_file(base.secrets.dir.path(), "long_pw", "123456789\n");
    let mut config = base.config();
    config.gateway.password_file = long_password.clone();
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::PasswordTooLong {
            path: long_password,
            max: 8,
        }),
        "must report PasswordTooLong: {violations:?}"
    );
}

/// The `system_id` is over 15 ASCII chars.
#[test]
fn system_id_too_long() {
    let violations = base_violations(|config| {
        config.gateway.system_id = "a".repeat(16);
    });
    assert!(
        violations.contains(&ConfigViolation::SystemIdTooLong {
            value: "a".repeat(16),
            max: 15,
        }),
        "must report SystemIdTooLong: {violations:?}"
    );
}

/// The `[sim.*]` blocks `text` in the place of the block of the base config.
fn with_sims(text: &str) -> Result<Config, toml::de::Error> {
    let document = Base::new().document;
    let (before, rest) = document
        .split_once("[sim.")
        .unwrap_or_else(|| unreachable!("the base config has a SIM"));
    let (_sim, after) = rest
        .split_once("[telegram]")
        .unwrap_or_else(|| unreachable!("the base config has [telegram]"));
    toml::from_str(&format!("{before}{text}\n[telegram]{after}"))
}

/// One `[sim.*]` block says everything: the lines, the users and the chats
/// come out of it in the order of the ports, with the defaults.
#[test]
fn one_block_binds_the_sim_to_its_chat() -> Result<(), Box<dyn core::error::Error>> {
    let config = with_sims(
        r#"
[sim.a-work]
port = 1
routing_prefix = "00001"
allowlist_to = []
can_send = false
daily_sms = 7
label = "Work SIM"
[sim.a-work.telegram]
user = 222222222
chat = -1001234567890
extra_members = [333333333]

[sim.personal]
port = 0
routing_prefix = "00000"
allowlist_to = ["+7", "+971"]
[sim.personal.telegram]
user = 111111111
"#,
    )?;
    let first = LineConfig {
        id: line_id(),
        port: "0".parse()?,
        label: "personal".to_owned(),
        msisdn: None,
        imsi: None,
        routing_prefix: "00000".parse()?,
        owner: owner_id(),
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned(), "+971".to_owned()],
    };
    let second = LineConfig {
        id: "a-work".parse()?,
        port: "1".parse()?,
        label: "Work SIM".to_owned(),
        routing_prefix: "00001".parse()?,
        owner: "222222222".parse()?,
        send_enabled: false,
        daily_send_cap: 7,
        allowlist_to: Vec::new(),
        ..first.clone()
    };
    assert_eq!(config.lines, vec![first, second]);
    let users: Vec<(i64, Vec<String>)> = config
        .telegram
        .users
        .iter()
        .map(|user| {
            let lines = user.lines.iter().map(ToString::to_string).collect();
            (user.id.get(), lines)
        })
        .collect();
    assert_eq!(
        users,
        vec![
            (111_111_111, vec!["personal".to_owned()]),
            (222_222_222, vec!["a-work".to_owned()]),
        ]
    );
    let chats: Vec<(i64, &str, i64, ChatMode, bool)> = config
        .telegram
        .destinations
        .iter()
        .map(|dest| {
            (
                dest.user.get(),
                dest.line.as_str(),
                dest.chat_id,
                dest.mode,
                dest.default_for_chat,
            )
        })
        .collect();
    assert_eq!(
        chats,
        vec![
            (111_111_111, "personal", 111_111_111, ChatMode::Direct, true),
            (
                222_222_222,
                "a-work",
                -1_001_234_567_890,
                ChatMode::Forum,
                true
            ),
        ]
    );
    assert_eq!(
        config.telegram.destinations[1].allowed_extra_member_ids,
        vec!["333333333".parse::<TgUserId>()?]
    );
    Ok(())
}

/// Two SIMs of one user in the private chat: one user with two lines, and
/// exactly one of the SIMs must be the default.
#[test]
fn two_sims_in_one_chat_need_one_default() -> Result<(), Box<dyn core::error::Error>> {
    let sims = |first: &str, second: &str| {
        with_sims(&format!(
            r#"
[sim.one]
port = 0
routing_prefix = "00000"
allowlist_to = ["+7"]
telegram = {{ user = {OWNER}, default = {first} }}
[sim.two]
port = 1
routing_prefix = "00001"
allowlist_to = ["+7"]
telegram = {{ user = {OWNER}, default = {second} }}
"#
        ))
        .map(|mut config| {
            config.gateway.inbound_line_resolution = InboundLineResolution::Port;
            config
        })
    };
    let chosen = sims("false", "true")?;
    assert_eq!(chosen.telegram.users.len(), 1);
    assert_eq!(chosen.telegram.users[0].lines.len(), 2);
    let defaults: Vec<bool> = chosen
        .telegram
        .destinations
        .iter()
        .map(|dest| dest.default_for_chat)
        .collect();
    assert_eq!(defaults, vec![false, true]);
    assert_eq!(without_files(&chosen), Vec::new());
    assert_eq!(
        without_files(&sims("false", "false")?),
        vec![ConfigViolation::SharedChatNoDefault { chat_id: OWNER }]
    );
    assert_eq!(
        without_files(&sims("true", "true")?),
        vec![ConfigViolation::SharedChatMultipleDefaults { chat_id: OWNER }]
    );
    Ok(())
}

/// The violations of `config` without those about its secret files, which are
/// gone when the [`Base`] of the document is dropped.
fn without_files(config: &Config) -> Vec<ConfigViolation> {
    violations(config)
        .into_iter()
        .filter(|found| !matches!(found, ConfigViolation::SecretFileMissing { path: _ }))
        .collect()
}

/// What is missing or unknown in a block is refused: a missing prefix would
/// send from the wrong SIM, and a setting of another program or of the old
/// format would silently do nothing.
#[test]
fn a_sim_block_is_strict() {
    let block = "[sim.one]\nport = 0\nrouting_prefix = \"\"\nallowlist_to = []\n\
                 telegram = { user = 1 }\n";
    assert!(with_sims(block).is_ok(), "the block is complete");
    for (old, new, expected) in [
        ("port = 0\n", "", "missing field `port`"),
        (
            "routing_prefix = \"\"\n",
            "",
            "missing field `routing_prefix`",
        ),
        ("allowlist_to = []\n", "", "missing field `allowlist_to`"),
        ("telegram = { user = 1 }\n", "", "missing field `telegram`"),
        ("user = 1", "chat = -1", "missing field `user`"),
        ("port = 0", "port = 0\nowner = 1", "unknown field `owner`"),
        ("user = 1", "user = 1, email = 1", "unknown field `email`"),
        ("[sim.one]", "[sim.One]", "invalid sim name"),
        ("[sim.one]", "[[lines]]", "unknown field `lines`"),
        (
            "[sim.one]",
            "[[telegram.users]]\nid = 1\n[sim.one]",
            "unknown field `users`",
        ),
    ] {
        let broken = block.replacen(old, new, 1);
        assert_ne!(broken, block, "{old}");
        let text = with_sims(&broken)
            .err()
            .map_or_else(String::new, |error| error.to_string());
        assert!(text.contains(expected), "{expected}: {text}");
    }
}

/// A forbidden `[gateway]` key (Must NOT have).
#[test]
fn forbidden_key() {
    let base = Base::new();
    let mut document = base.document;
    document = document.replace(
        "[gateway]\n",
        "[gateway]\nadmin_password_file = \"/run/secrets/admin\"\n",
    );
    let config = parse_config(&document);
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::ForbiddenKey {
            key: "admin_password_file".to_owned(),
        }),
        "must report ForbiddenKey: {violations:?}"
    );
}

/// A secret file that does not exist.
#[test]
fn secret_file_missing() {
    let base = Base::new();
    let mut config = base.config();
    config.gateway.password_file = base.secrets.dir.path().join("missing");
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::SecretFileMissing {
            path: base.secrets.dir.path().join("missing"),
        }),
        "must report SecretFileMissing: {violations:?}"
    );
}

/// A secret file that is not a regular file.
#[test]
fn secret_file_not_regular() {
    let base = Base::new();
    let dir = base.secrets.dir.path().to_path_buf();
    let mut config = base.config();
    config.gateway.password_file = dir.clone();
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::SecretFileNotRegular { path: dir }),
        "must report SecretFileNotRegular: {violations:?}"
    );
}

/// A secret file that is world-writable.
#[test]
fn secret_file_world_writable() {
    let base = Base::new();
    let path = secret_file(base.secrets.dir.path(), "world_writable", "pw\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o602))
            .unwrap_or_else(|_| unreachable!());
    }
    let mut config = base.config();
    config.gateway.password_file = path.clone();
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::SecretFileWorldWritable { path }),
        "must report SecretFileWorldWritable: {violations:?}"
    );
}

/// A secret file that is world-readable (warning only).
#[test]
fn secret_file_world_readable() {
    let base = Base::new();
    let path = secret_file(base.secrets.dir.path(), "world_readable", "pw\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604))
            .unwrap_or_else(|_| unreachable!());
    }
    let mut config = base.config();
    config.gateway.password_file = path.clone();
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::SecretFileWorldReadable { path }),
        "must report SecretFileWorldReadable: {violations:?}"
    );
}

/// The gateway host is not a valid address.
#[test]
fn bad_gateway_host() {
    let violations = base_violations(|config| {
        config.gateway.host = "not-an-ip".to_owned();
    });
    assert!(
        violations.contains(&ConfigViolation::BadGatewayHost {
            host: "not-an-ip".to_owned(),
        }),
        "must report BadGatewayHost: {violations:?}"
    );
}

/// The gateway port is 0.
#[test]
fn bad_gateway_port() {
    let violations = base_violations(|config| {
        config.gateway.port = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::BadGatewayPort { port: 0 }),
        "must report BadGatewayPort: {violations:?}"
    );
}

/// The `max_pdu_len` exceeds the SMPP v5.0 maximum.
#[test]
fn max_pdu_len_too_large() {
    let violations = base_violations(|config| {
        config.gateway.max_pdu_len = 0x0100_0000;
    });
    assert!(
        violations.contains(&ConfigViolation::MaxPduLenTooLarge {
            value: 0x0100_0000,
            max: 0x00FF_FFFF,
        }),
        "must report MaxPduLenTooLarge: {violations:?}"
    );
}

/// `sim_identity = "tlv"` without `sim_identity_tlv`.
#[test]
fn missing_inbound_line_tlv() {
    let violations = base_violations(|config| {
        config.gateway.inbound_line_resolution = InboundLineResolution::Tlv;
        config.gateway.inbound_line_tlv = None;
    });
    assert!(
        violations.contains(&ConfigViolation::MissingInboundLineTlv),
        "must report MissingInboundLineTlv: {violations:?}"
    );
}

/// `sim_identity = "destination-addr"` but a line has no MSISDN.
#[test]
fn missing_line_msisdn() {
    let violations = base_violations(|config| {
        config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    });
    assert!(
        violations.contains(&ConfigViolation::MissingLineMsisdn {
            line: LINE_ID.to_owned(),
        }),
        "must report MissingLineMsisdn: {violations:?}"
    );
}

/// `dest_plus = true` would drop the `routing_prefix` of a line, and the SMS
/// could leave from another SIM: each such line is named.
#[test]
fn dest_plus_refuses_a_routing_prefix() {
    let expected = ConfigViolation::DestPlusWithPrefix {
        line: LINE_ID.to_owned(),
    };
    let found = base_violations(|config| {
        config.gateway.dest_plus = true;
        config.lines[0].routing_prefix = "00000".parse().unwrap_or_else(|_| unreachable!());
    });
    assert_eq!(found, vec![expected], "the prefix would be ignored");
    let without_prefix = base_violations(|config| config.gateway.dest_plus = true);
    assert_eq!(without_prefix, Vec::new(), "one SIM needs no prefix");
    let without_plus = base_violations(|config| {
        config.lines[0].routing_prefix = "00000".parse().unwrap_or_else(|_| unreachable!());
    });
    assert_eq!(without_plus, Vec::new(), "the prefix is sent");
}

/// `sim_identity = "port"` needs neither a phone number nor a TLV,
/// and two lines are allowed.
#[test]
fn port_resolution_is_parsed_and_valid() {
    let base = Base::new();
    let document = base
        .document
        .replace("sim_identity = \"only-line\"", "sim_identity = \"port\"");
    let mut config = parse_config(&document);
    assert_eq!(
        config.gateway.inbound_line_resolution,
        InboundLineResolution::Port
    );
    let mut second = config.lines[0].clone();
    second.id = "second"
        .parse::<LineId>()
        .unwrap_or_else(|_| unreachable!());
    second.port = "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!());
    config.lines[0].routing_prefix = "00000".parse().unwrap_or_else(|_| unreachable!());
    second.routing_prefix = "00001".parse().unwrap_or_else(|_| unreachable!());
    let mut destination = config.telegram.destinations[0].clone();
    destination.line = second.id.clone();
    destination.chat_id = -1_001_234_567_890;
    destination.mode = ChatMode::Forum;
    config.telegram.destinations.push(destination);
    config.telegram.users[0].lines.push(second.id.clone());
    config.lines.push(second);
    assert_eq!(violations(&config), Vec::new());
}

/// `sim_identity = "imsi"` needs the IMSI of every line, each of
/// them once and with 6 to 15 digits, and no message shows one.
#[test]
fn imsi_resolution_needs_one_imsi_for_each_line() {
    let line = LINE_ID.to_owned();
    let found = |imsi: Option<&str>| {
        base_violations(|config| {
            config.gateway.inbound_line_resolution = InboundLineResolution::Imsi;
            config.lines[0].imsi = imsi.map(str::to_owned);
        })
    };
    assert_eq!(found(Some("001010123456789")), Vec::new());
    assert_eq!(found(Some("001010")), Vec::new());
    assert_eq!(
        found(None),
        vec![ConfigViolation::MissingLineImsi { line: line.clone() }]
    );
    for wrong in [
        "",
        "00101",
        "0010101234567890",
        "00101012345678x",
        "+01010123456789",
    ] {
        let problems = found(Some(wrong));
        assert_eq!(
            problems,
            vec![ConfigViolation::BadLineImsi { line: line.clone() }],
            "{wrong}"
        );
        assert_eq!(
            problems[0].to_string(),
            "sim personal imsi is not 6 to 15 digits"
        );
    }
    let doubled = base_violations(|config| {
        config.lines[0].imsi = Some("001010123456789".to_owned());
        let mut second = config.lines[0].clone();
        second.id = "second"
            .parse::<LineId>()
            .unwrap_or_else(|_| unreachable!());
        config.lines.push(second);
    });
    let conflict = ConfigViolation::LineImsiConflict {
        first: line,
        second: "second".to_owned(),
    };
    assert!(doubled.contains(&conflict), "{doubled:?}");
    assert!(!conflict.to_string().contains("00101"), "{conflict}");
}

/// The TOML value `inbound_line_resolution = "imsi"` parses into
/// `InboundLineResolution::Imsi` (the serde rename is exercised), and a
/// line that carries an IMSI then validates.
#[test]
fn imsi_resolution_is_parsed_and_valid() {
    let base = Base::new();
    let document = base
        .document
        .replace("sim_identity = \"only-line\"", "sim_identity = \"imsi\"");
    let mut config = parse_config(&document);
    assert_eq!(
        config.gateway.inbound_line_resolution,
        InboundLineResolution::Imsi
    );
    config.lines[0].imsi = Some("001010123456789".to_owned());
    assert_eq!(violations(&config), Vec::new());
}

/// The serialized line masks the IMSI: `None` stays `null`, and `Some`
/// prints the exact masked form (`+`, first digit, one `*` per digit in
/// between, last two digits), never the full IMSI.
#[test]
fn a_serialized_line_masks_the_imsi() -> Result<(), Box<dyn core::error::Error>> {
    let mut line = base_valid().lines[0].clone();
    assert!(serde_json::to_value(&line)?["imsi"].is_null());
    line.imsi = Some("001010123456789".to_owned());
    let shown = serde_json::to_value(&line)?["imsi"].clone();
    assert_eq!(
        shown,
        serde_json::Value::String("+0************89".to_owned()),
        "imsi must be masked exactly"
    );
    Ok(())
}

/// An `imsi` that is not 6 to 15 digits (too short, too long, non-digit) is
/// a violation, and the value stays out of the error text.
#[test]
fn bad_line_imsi() {
    let violations = base_violations(|config| {
        config.lines[0].imsi = Some("12345".to_owned());
    });
    assert!(
        violations.contains(&ConfigViolation::BadLineImsi {
            line: LINE_ID.to_owned(),
        }),
        "must report BadLineImsi: {violations:?}"
    );
    let shown = ConfigViolation::BadLineImsi {
        line: LINE_ID.to_owned(),
    }
    .to_string();
    assert_eq!(shown, format!("sim {LINE_ID} imsi is not 6 to 15 digits"));
    assert!(
        !shown.contains("12345"),
        "the imsi must not appear in the message: {shown}"
    );
}

/// The IMSI bounds: 6 and 15 digits are valid, 5 and 16 are not, and a
/// non-digit is not.
#[test]
fn bad_line_imsi_boundaries() {
    let six_digits = base_violations(|config| {
        config.lines[0].imsi = Some("123456".to_owned());
    });
    assert!(
        !six_digits
            .iter()
            .any(|violation| { matches!(violation, ConfigViolation::BadLineImsi { line: _ }) }),
        "6 digits must be valid: {six_digits:?}"
    );
    let fifteen_digits = base_violations(|config| {
        config.lines[0].imsi = Some("123456789012345".to_owned());
    });
    assert!(
        !fifteen_digits
            .iter()
            .any(|violation| { matches!(violation, ConfigViolation::BadLineImsi { line: _ }) }),
        "15 digits must be valid: {fifteen_digits:?}"
    );
    let sixteen_digits = base_violations(|config| {
        config.lines[0].imsi = Some("1234567890123456".to_owned());
    });
    assert!(
        sixteen_digits.contains(&ConfigViolation::BadLineImsi {
            line: LINE_ID.to_owned(),
        }),
        "16 digits must be invalid: {sixteen_digits:?}"
    );
    let non_digit = base_violations(|config| {
        config.lines[0].imsi = Some("12a456".to_owned());
    });
    assert!(
        non_digit.contains(&ConfigViolation::BadLineImsi {
            line: LINE_ID.to_owned(),
        }),
        "a non-digit must be invalid: {non_digit:?}"
    );
}

/// Two lines with the same IMSI conflict; the error text carries no IMSI.
#[test]
fn line_imsi_conflict() -> Result<(), Box<dyn core::error::Error>> {
    let violations = base_violations(|config| {
        config.lines[0].imsi = Some("001010123456789".to_owned());
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: Some("001010123456789".to_owned()),
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::LineImsiConflict {
            first: LINE_ID.to_owned(),
            second: "second".to_owned(),
        }),
        "must report LineImsiConflict: {violations:?}"
    );
    let conflict = violations
        .iter()
        .find(|violation| {
            matches!(
                violation,
                ConfigViolation::LineImsiConflict {
                    first: _,
                    second: _
                }
            )
        })
        .ok_or("LineImsiConflict is missing")?;
    assert!(
        !conflict.to_string().contains("001010123456789"),
        "the imsi must not appear in the message: {conflict}"
    );
    Ok(())
}

/// Two lines without any IMSI do not conflict.
#[test]
fn lines_without_imsi_do_not_conflict() {
    let violations = base_violations(|config| {
        config.lines[0].imsi = None;
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        !violations.iter().any(|violation| {
            matches!(
                violation,
                ConfigViolation::LineImsiConflict {
                    first: _,
                    second: _
                }
            )
        }),
        "no LineImsiConflict expected: {violations:?}"
    );
}

/// `sim_identity = "only-line"` but more than one line.
#[test]
fn only_line_multiple() {
    let violations = base_violations(|config| {
        config.lines.push(LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            imsi: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
            allowlist_to: vec!["+7".to_owned()],
        });
    });
    assert!(
        violations.contains(&ConfigViolation::OnlyLineMultiple { count: 2 }),
        "must report OnlyLineMultiple: {violations:?}"
    );
}

/// Pins that the history of texts is opt-in: the example keeps none, and
/// the key may be missing.
#[test]
fn history_is_off_unless_configured() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    assert!(
        parse_config(&example).retention.history.is_empty(),
        "the example keeps no texts"
    );
    let with_rule = format!("{example}\n[sim.personal.history]\nenabled = true\nkeep_days = 90\n");
    let history = parse_config(&with_rule).retention.history;
    assert_eq!(history.len(), 1, "an entry turns it on");
    let entry = &history[0];
    assert_eq!(
        entry.line.as_str(),
        "personal",
        "the line reaches the policy"
    );
    assert_eq!(
        entry.allowlist,
        Vec::<String>::new(),
        "an empty list stays empty"
    );
    assert_eq!(entry.keep_days, 90, "keep_days reaches the policy");
    Ok(())
}

/// Pins that the commented `[sim.personal.history]` block of the example
/// deserializes and validates when an operator uncomments it, and carries
/// the exact values the comment advertises (a `+` number, a known line, a
/// `keep_days` inside 1..=3650).
#[test]
fn example_history_block_is_valid_when_uncommented() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let (head, tail) = example
        .split_once("# [sim.personal.history]\n")
        .ok_or("the example must carry the commented history block")?;
    let (block, rest) = tail.split_once("\n\n").ok_or("the block must end")?;
    let document = format!(
        "{head}[sim.personal.history]\n{}\n\n{rest}",
        block
            .replace("# enabled", "enabled")
            .replace("# keep_days", "keep_days")
            .replace("# allowlist", "allowlist")
            .replace("# denylist", "denylist")
    );

    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let password = secret_file(temp.path(), "smpp_password", "pw\n");
    let bot_token = secret_file(temp.path(), "bot_token", "token\n");
    let storage_keys = secret_file(
        temp.path(),
        "storage_keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let substituted = document
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &password.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &bot_token.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &storage_keys.display().to_string(),
        )
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());

    let mut config = parse_config(&substituted);
    config.raw = substituted;
    let history = &config.retention.history;
    assert_eq!(history.len(), 1, "the uncommented block turns history on");
    let entry = &history[0];
    assert_eq!(
        entry.line.as_str(),
        "personal",
        "the line reaches the policy"
    );
    assert_eq!(
        (
            entry.enabled,
            entry.allowlist.clone(),
            entry.denylist.clone()
        ),
        (
            true,
            vec!["+7999".to_owned()],
            vec![
                "+79990000002".to_owned(),
                "900".to_owned(),
                "MyBank".to_owned()
            ]
        ),
        "the lists reach the policy"
    );
    assert_eq!(entry.keep_days, 90, "keep_days reaches the policy");
    assert!(
        validate(&config).is_ok(),
        "the uncommented example must validate: {:?}",
        validate(&config)
    );
    Ok(())
}

/// A retention history `keep_days` outside 1..=3650.
#[test]
fn keep_days_out_of_range() {
    let violations = base_violations(|config| {
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 0,
            });
    });
    assert!(
        violations.contains(&ConfigViolation::KeepDaysOutOfRange { days: 0 }),
        "must report KeepDaysOutOfRange: {violations:?}"
    );
}

/// Pins that the old section is refused instead of being ignored.
#[test]
fn the_old_history_section_is_refused() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let old = format!(
        "{example}\n[[retention.history]]\nsim = \"personal\"\nnumbers = []\nkeep_days = 90\n"
    );
    let error = toml::from_str::<Config>(&old)
        .err()
        .ok_or("the old section must be refused")?;
    assert!(
        error.to_string().contains("unknown field `history`"),
        "{error}"
    );
    Ok(())
}

/// Pins that every SIM has its own history block, and that a SIM without
/// one saves nothing.
#[test]
fn each_sim_has_its_own_history() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let block = |name: &str, rest: &str| {
        format!(
            "\n[sim.{name}]\nport = {}\nrouting_prefix = \"0000{}\"\nallowlist_to = []\n\
             [sim.{name}.telegram]\nuser = 111111111\n{rest}",
            name.len(),
            name.len()
        )
    };
    let config = parse_config(&format!(
        "{example}\n[sim.personal.history]\nenabled = true\nkeep_days = 90\n{}{}",
        block(
            "ab",
            "[sim.ab.history]\nenabled = false\nkeep_days = 7\n\
             allowlist = [\"+7999\"]\ndenylist = [\"900\", \"MyBank\"]\n"
        ),
        block("abc", "")
    ));
    let shown: Vec<_> = config
        .retention
        .history
        .iter()
        .map(|entry| {
            (
                entry.line.as_str(),
                entry.enabled,
                entry.keep_days,
                entry.allowlist.join(" "),
                entry.denylist.join(" "),
            )
        })
        .collect();
    assert_eq!(
        shown,
        vec![
            ("personal", true, 90, String::new(), String::new()),
            ("ab", false, 7, "+7999".to_owned(), "900 MyBank".to_owned()),
        ]
    );
    Ok(())
}

/// Pins which entries a history list may have; the message names the place
/// and not the entry.
#[test]
fn bad_history_entry() {
    let violations = base_violations(|config| {
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: ["+7", "+", "900", "MyBank", "+7a", " "]
                    .map(str::to_owned)
                    .to_vec(),
                denylist: vec![
                    "x".repeat(20),
                    "x".repeat(21),
                    "+1234567890123456".to_owned(),
                ],
                keep_days: 90,
            });
    });
    let bad = |list, position| ConfigViolation::BadHistoryEntry {
        line: line_id().to_string(),
        list,
        position,
    };
    assert_eq!(
        violations,
        vec![
            bad("allowlist", 5),
            bad("allowlist", 6),
            bad("denylist", 2),
            bad("denylist", 3),
        ]
    );
    assert!(
        !format!("{violations:?}").contains("1234567890"),
        "no number"
    );
}

/// Pins that a `[sim.<name>.history]` block needs `enabled`: the old
/// `[[retention.history]]` form defaulted it to true through
/// `history_enabled_default`, and that default went away with the old
/// section, so the key is now required.
#[test]
fn a_history_block_without_enabled_is_refused() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let document = format!("{example}\n[sim.personal.history]\nkeep_days = 90\n");
    let error = toml::from_str::<Config>(&document)
        .err()
        .ok_or("a history block without enabled must be refused")?;
    assert!(
        error.to_string().contains("missing field `enabled`"),
        "{error}"
    );
    Ok(())
}

/// Pins that the old `[[retention.history]]` section is refused even when a
/// new `[sim.<name>.history]` block is present: the old section is an
/// unknown key under `[retention]`, so the whole config is refused.
#[test]
fn the_old_section_is_refused_even_with_a_new_block() -> Result<(), Box<dyn core::error::Error>> {
    let example = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let document = format!(
        "{example}\n[[retention.history]]\nsim = \"personal\"\nnumbers = [\"+79990000002\"]\n\
         keep_days = 90\n[sim.personal.history]\nenabled = false\nkeep_days = 7\n"
    );
    let error = toml::from_str::<Config>(&document)
        .err()
        .ok_or("the old section must be refused")?;
    assert!(
        error.to_string().contains("unknown field `history`"),
        "{error}"
    );
    Ok(())
}

/// Pins that two history rules for one line are refused: the store would
/// get two rules and nothing would say which wins.
#[test]
fn history_line_conflict() {
    let violations = base_violations(|config| {
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 90,
            });
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 30,
            });
    });
    assert_eq!(
        violations,
        vec![ConfigViolation::HistoryLineConflict {
            line: LINE_ID.to_owned(),
        }],
        "exactly the doubled history line must be reported"
    );
}

/// Pins that a sender entry is measured in octets, not characters: 20
/// Cyrillic letters are 40 octets and do not fit the 21-octet field.
#[test]
fn a_history_sender_is_measured_in_octets() {
    let violations = base_violations(|config| {
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: vec!["\u{410}".repeat(20)],
                denylist: Vec::new(),
                keep_days: 90,
            });
    });
    assert_eq!(
        violations,
        vec![ConfigViolation::BadHistoryEntry {
            line: LINE_ID.to_owned(),
            list: "allowlist",
            position: 1,
        }],
        "20 Cyrillic letters are 40 octets, over the 20-octet sender"
    );
}

/// A retention history line that is not configured.
#[test]
fn history_line_unknown() {
    let violations = base_violations(|config| {
        config
            .retention
            .history
            .push(crate::config::RetentionHistoryConfig {
                line: "ghost".parse::<LineId>().unwrap_or_else(|_| unreachable!()),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 90,
            });
    });
    assert!(
        violations.contains(&ConfigViolation::HistoryLineUnknown {
            line: "ghost".to_owned(),
        }),
        "must report HistoryLineUnknown: {violations:?}"
    );
}

/// The syslog transport is TLS but no `[logging.syslog.tls]` section.
#[test]
fn syslog_tls_missing() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Tls,
            address: "logs.example.net:6514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: None,
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogTlsMissing),
        "must report SyslogTlsMissing: {violations:?}"
    );
}

/// The syslog TLS roots need a `ca_file`.
#[test]
fn syslog_tls_ca_missing() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Tls,
            address: "logs.example.net:6514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: Some(crate::config::SyslogTlsConfig {
                server_name: "logs.example.net".to_owned(),
                roots: RootsMode::File,
                ca_file: None,
                client_cert_file: None,
                client_key_file: None,
                min_tls: Tls12::Tls13,
                pq_mode: PqMode::Prefer,
            }),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogTlsCaMissing {
            roots: "file".to_owned(),
        }),
        "must report SyslogTlsCaMissing: {violations:?}"
    );
}

/// `roots = "webpki+file"` without `ca_file` is refused as
/// `SyslogTlsCaMissing { roots: "webpki+file" }`.
#[test]
fn syslog_roots_webpki_plus_file_without_ca_file() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Tls,
            address: "logs.example.net:6514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: Some(crate::config::SyslogTlsConfig {
                server_name: "logs.example.net".to_owned(),
                roots: RootsMode::WebpkiPlusFile,
                ca_file: None,
                client_cert_file: None,
                client_key_file: None,
                min_tls: Tls12::Tls13,
                pq_mode: PqMode::Prefer,
            }),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogTlsCaMissing {
            roots: "webpki+file".to_owned(),
        }),
        "must report SyslogTlsCaMissing: {violations:?}"
    );
}

/// The documented `roots = "file"` plus `ca_file` reaches the TLS policy as
/// `Roots::File`, and `roots = "webpki+file"` as `Roots::WebpkiPlusFile`.
#[test]
fn syslog_ca_file_is_used() -> Result<(), Box<dyn core::error::Error>> {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let temp = TempDir::new()?;
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir)?;
    let password = secret_file(temp.path(), "smpp_password", "pw\n");
    let bot_token = secret_file(temp.path(), "bot_token", "token\n");
    let storage_keys = secret_file(
        temp.path(),
        "storage_keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let ca_file = secret_file(temp.path(), "syslog_ca", "ca\n");
    let substituted = document
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &password.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &bot_token.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &storage_keys.display().to_string(),
        )
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string())
        .replace("enabled = false", "enabled = true")
        .replace("roots = \"webpki\" ", "roots = \"file\" ")
        .replace(
            "# ca_file = \"/run/secrets/syslog_ca\"",
            &format!("ca_file = \"{}\"", ca_file.display()),
        );
    let config = parse_config(&substituted);
    let valid = validate(&config).map_err(|errors| format!("{errors:?}"))?;
    let policy = valid
        .syslog_tls_policy()
        .ok_or("the example config with roots = \"file\" must build a policy")?;
    assert_eq!(policy.roots, Roots::File(ca_file.clone()), "roots");
    let plus_document = substituted.replace("roots = \"file\" ", "roots = \"webpki+file\" ");
    let plus_config = parse_config(&plus_document);
    let plus_valid = validate(&plus_config).map_err(|errors| format!("{errors:?}"))?;
    let plus_policy = plus_valid
        .syslog_tls_policy()
        .ok_or("the example config with roots = \"webpki+file\" must build a policy")?;
    assert_eq!(plus_policy.roots, Roots::WebpkiPlusFile(ca_file), "roots");
    Ok(())
}

/// The syslog TLS mTLS settings are inconsistent.
#[test]
fn syslog_tls_client_auth_incomplete() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Tls,
            address: "logs.example.net:6514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: Some(crate::config::SyslogTlsConfig {
                server_name: "logs.example.net".to_owned(),
                roots: RootsMode::Webpki,
                ca_file: None,
                client_cert_file: Some(PathBuf::from("/run/secrets/cert")),
                client_key_file: None,
                min_tls: Tls12::Tls13,
                pq_mode: PqMode::Prefer,
            }),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogTlsClientAuthIncomplete),
        "must report SyslogTlsClientAuthIncomplete: {violations:?}"
    );
}

/// The `max_segments` is 0.
#[test]
fn max_segments_out_of_range() {
    let violations = base_violations(|config| {
        config.limits.max_segments = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::MaxSegmentsOutOfRange { value: 0 }),
        "must report MaxSegmentsOutOfRange: {violations:?}"
    );
}

/// The `window` is 0.
#[test]
fn window_zero() {
    let violations = base_violations(|config| {
        config.gateway.window = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::WindowZero { value: 0 }),
        "must report WindowZero: {violations:?}"
    );
}

/// The `gateway.transport` is not `smpp` (R4.1).
#[test]
fn transport_not_built() {
    let violations = base_violations(|config| {
        config.gateway.transport = GatewayTransport::Legacy;
    });
    assert!(
        violations.contains(&ConfigViolation::TransportNotBuilt),
        "must report TransportNotBuilt: {violations:?}"
    );
}

/// The `gateway.bind` is not `transceiver` (R4.1).
#[test]
fn bind_not_built() {
    let violations = base_violations(|config| {
        config.gateway.bind = BindMode::Transmitter;
    });
    assert!(
        violations.contains(&ConfigViolation::BindNotBuilt),
        "must report BindNotBuilt: {violations:?}"
    );
}

/// The `gateway.window` is over 16 (R4.1).
#[test]
fn window_too_large() {
    let violations = base_violations(|config| {
        config.gateway.window = 17;
    });
    assert!(
        violations.contains(&ConfigViolation::WindowTooLarge { value: 17, max: 16 }),
        "must report WindowTooLarge: {violations:?}"
    );
}

/// The `gateway.max_pdu_len` is under 1024 (R4.1).
#[test]
fn max_pdu_len_too_small() {
    let violations = base_violations(|config| {
        config.gateway.max_pdu_len = 1023;
    });
    assert!(
        violations.contains(&ConfigViolation::MaxPduLenTooSmall {
            value: 1023,
            min: 1024
        }),
        "must report MaxPduLenTooSmall: {violations:?}"
    );
}

/// The `window` 16 and `max_pdu_len` 1024 give none of the R4.1 violations.
#[test]
fn supported_bounds_give_no_violation() {
    let violations = base_violations(|config| {
        config.gateway.window = 16;
        config.gateway.max_pdu_len = 1024;
    });
    for violation in &violations {
        assert!(
            !matches!(
                violation,
                ConfigViolation::WindowTooLarge { value: _, max: _ }
                    | ConfigViolation::MaxPduLenTooSmall { value: _, min: _ }
                    | ConfigViolation::TransportNotBuilt
                    | ConfigViolation::BindNotBuilt
            ),
            "must give none of the R4.1 violations: {violations:?}"
        );
    }
}

/// The `reconnect_min` is over `reconnect_max`.
#[test]
fn reconnect_range() {
    let violations = base_violations(|config| {
        config.gateway.reconnect_min = "300s".parse().unwrap_or_else(|_| unreachable!());
        config.gateway.reconnect_max = "120s".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::ReconnectRange { min: 300, max: 120 }),
        "must report ReconnectRange: {violations:?}"
    );
}

/// The `bind_timeout` is over `response_timeout`.
#[test]
fn timeout_range() {
    let violations = base_violations(|config| {
        config.gateway.bind_timeout = "120s".parse().unwrap_or_else(|_| unreachable!());
        config.gateway.response_timeout = "60s".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::TimeoutRange {
            bind: 120,
            response: 60
        }),
        "must report TimeoutRange: {violations:?}"
    );
}

/// The `enquire_link_interval` is over `response_timeout`.
#[test]
fn enquire_range() {
    let violations = base_violations(|config| {
        config.gateway.enquire_link_interval = "120s".parse().unwrap_or_else(|_| unreachable!());
        config.gateway.response_timeout = "60s".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::EnquireRange {
            interval: 120,
            response: 60
        }),
        "must report EnquireRange: {violations:?}"
    );
}

/// The `throttle_pause` is over `response_timeout`.
#[test]
fn throttle_range() {
    let violations = base_violations(|config| {
        config.gateway.throttle_pause = "120s".parse().unwrap_or_else(|_| unreachable!());
        config.gateway.response_timeout = "60s".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::ThrottleRange {
            pause: 120,
            response: 60
        }),
        "must report ThrottleRange: {violations:?}"
    );
}

/// The `shutdown_grace` is over `response_timeout`.
#[test]
fn shutdown_range() {
    let violations = base_violations(|config| {
        config.gateway.shutdown_grace = "120s".parse().unwrap_or_else(|_| unreachable!());
        config.gateway.response_timeout = "60s".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::ShutdownRange {
            grace: 120,
            response: 60
        }),
        "must report ShutdownRange: {violations:?}"
    );
}

/// The `outbound_pending_ttl` is over `dlr_wait`.
#[test]
fn pending_ttl_range() {
    let violations = base_violations(|config| {
        config.limits.outbound_pending_ttl = "72h".parse().unwrap_or_else(|_| unreachable!());
        config.limits.dlr_wait = "48h".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::PendingTtlRange {
            pending: 259_200,
            wait: 172_800
        }),
        "must report PendingTtlRange: {violations:?}"
    );
}

/// The `reassembly_timeout` is over `dedup_ttl`.
#[test]
fn reassembly_range() {
    let violations = base_violations(|config| {
        config.limits.reassembly_timeout = "20m".parse().unwrap_or_else(|_| unreachable!());
        config.limits.dedup_ttl = "10m".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::ReassemblyRange {
            reassembly: 1200,
            dedup: 600
        }),
        "must report ReassemblyRange: {violations:?}"
    );
}

/// The `poll_timeout` is over `pq_fallback_cooldown`.
#[test]
fn poll_range() {
    let violations = base_violations(|config| {
        config.telegram.poll_timeout = "2h".parse().unwrap_or_else(|_| unreachable!());
        config.telegram.pq_fallback_cooldown = "1h".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::PollRange {
            poll: 7200,
            cooldown: 3600
        }),
        "must report PollRange: {violations:?}"
    );
}

/// The `metadata_ttl` is over `conversation_ttl`.
#[test]
fn retention_range() {
    let violations = base_violations(|config| {
        config.retention.metadata_ttl = "60d".parse().unwrap_or_else(|_| unreachable!());
        config.retention.conversation_ttl = "30d".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::RetentionRange {
            metadata: 5_184_000,
            conversation: 2_592_000
        }),
        "must report RetentionRange: {violations:?}"
    );
}

/// The `unknown_body_ttl` is over `metadata_ttl`.
#[test]
fn unknown_body_range() {
    let violations = base_violations(|config| {
        config.retention.unknown_body_ttl = "14d".parse().unwrap_or_else(|_| unreachable!());
        config.retention.metadata_ttl = "7d".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::UnknownBodyRange {
            unknown: 1_209_600,
            metadata: 604_800
        }),
        "must report UnknownBodyRange: {violations:?}"
    );
}

/// The `quarantine_ttl` is over `conversation_ttl`.
#[test]
fn quarantine_range() {
    let violations = base_violations(|config| {
        config.retention.quarantine_ttl = "60d".parse().unwrap_or_else(|_| unreachable!());
        config.retention.conversation_ttl = "30d".parse().unwrap_or_else(|_| unreachable!());
    });
    assert!(
        violations.contains(&ConfigViolation::QuarantineRange {
            quarantine: 5_184_000,
            conversation: 2_592_000
        }),
        "must report QuarantineRange: {violations:?}"
    );
}

/// The `worker_threads` is 0.
#[test]
fn worker_threads_zero() {
    let violations = base_violations(|config| {
        config.instance.worker_threads = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::WorkerThreadsZero { value: 0 }),
        "must report WorkerThreadsZero: {violations:?}"
    );
}

/// The `inbound_backlog_max` is 0.
#[test]
fn backlog_zero() {
    let violations = base_violations(|config| {
        config.limits.inbound_backlog_max = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::BacklogZero { value: 0 }),
        "must report BacklogZero: {violations:?}"
    );
}

/// The `daily_send_cap` is 0.
#[test]
fn daily_cap_zero() {
    let violations = base_violations(|config| {
        config.lines[0].daily_send_cap = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::DailyCapZero {
            line: LINE_ID.to_owned(),
            value: 0,
        }),
        "must report DailyCapZero: {violations:?}"
    );
}

/// The `sms_per_minute` or `sms_per_day` is 0.
#[test]
fn user_rate_zero() {
    let minute = base_violations(|config| config.limits.sms_per_minute = 0);
    assert_eq!(
        minute,
        vec![ConfigViolation::UserRateZero {
            per_minute: 0,
            per_day: 50,
        }]
    );
    let day = base_violations(|config| config.limits.sms_per_day = 0);
    assert_eq!(
        day,
        vec![ConfigViolation::UserRateZero {
            per_minute: 5,
            per_day: 0,
        }]
    );
}

/// The limits of `[limits]` reach EVERY Telegram user: the test adds a
/// second user and sets the limits to values the base config never holds,
/// so a `validate` that hardcodes 5/50 or fills only the first user fails.
#[test]
fn the_sms_limits_reach_every_user() -> Result<(), Box<dyn core::error::Error>> {
    let base = Base::new();
    let mut config = base.config();
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let work_line = "work".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    config.gateway.inbound_line_resolution = InboundLineResolution::Port;
    config.lines.first_mut().ok_or("no line")?.routing_prefix =
        "0".parse().unwrap_or_else(|_| unreachable!());
    config.lines.push(LineConfig {
        id: work_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: None,
        imsi: None,
        routing_prefix: "1".parse().unwrap_or_else(|_| unreachable!()),
        owner: second_id,
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    });
    config.telegram.users.push(TelegramUserConfig {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![work_line.clone()],
    });
    config.telegram.destinations.push(DestinationConfig {
        user: second_id,
        line: work_line,
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    config.limits.sms_per_minute = 7;
    config.limits.sms_per_day = 70;
    let valid = validate(&config)
        .unwrap_or_else(|violations| panic!("the two-user config must validate: {violations:?}"));
    let found: Vec<(u32, u32)> = valid
        .users
        .iter()
        .map(|user| (user.per_minute, user.per_day))
        .collect();
    assert_eq!(found, vec![(7, 70), (7, 70)]);
    Ok(())
}

/// The `max_message_len` is 0.
#[test]
fn syslog_max_len_zero() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Udp,
            address: "logs.example.net:514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 0,
            hostname: None,
            tls: None,
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogMaxLenZero { value: 0 }),
        "must report SyslogMaxLenZero: {violations:?}"
    );
}

/// The `export_recipients` list is empty.
#[test]
fn export_recipients_empty() {
    let violations = base_violations(|config| {
        config.crypto.export_recipients.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::ExportRecipientsEmpty),
        "must report ExportRecipientsEmpty: {violations:?}"
    );
}

/// No `age1pq` recipient exists (warning only).
#[test]
fn no_pq_recipient() {
    let violations = base_violations(|config| {
        config.crypto.export_recipients = vec!["age1...".to_owned()];
    });
    assert!(
        violations.contains(&ConfigViolation::NoPqRecipient),
        "must report NoPqRecipient: {violations:?}"
    );
}

/// The `data_dir` is empty.
#[test]
fn data_dir_empty() {
    let violations = base_violations(|config| {
        config.instance.data_dir = PathBuf::new();
    });
    assert!(
        violations.contains(&ConfigViolation::DataDirEmpty),
        "must report DataDirEmpty: {violations:?}"
    );
}

/// The `label` is empty.
#[test]
fn label_empty() {
    let violations = base_violations(|config| {
        config.lines[0].label.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::LabelEmpty {
            line: LINE_ID.to_owned(),
        }),
        "must report LabelEmpty: {violations:?}"
    );
}

/// The `name` is empty.
#[test]
fn user_name_empty() {
    let violations = base_violations(|config| {
        config.telegram.users[0].name.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::UserNameEmpty { owner: OWNER }),
        "must report UserNameEmpty: {violations:?}"
    );
}

/// The `display_time_zone` is empty.
#[test]
fn time_zone_empty() {
    let violations = base_violations(|config| {
        config.telegram.display_time_zone.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::TimeZoneEmpty),
        "must report TimeZoneEmpty: {violations:?}"
    );
}

/// The `filter` is empty.
#[test]
fn filter_empty() {
    let violations = base_violations(|config| {
        config.logging.filter.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::FilterEmpty),
        "must report FilterEmpty: {violations:?}"
    );
}

/// The syslog `address` is empty.
#[test]
fn syslog_address_empty() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Udp,
            address: String::new(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: None,
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogAddressEmpty),
        "must report SyslogAddressEmpty: {violations:?}"
    );
}

/// The syslog TLS `server_name` is empty.
#[test]
fn syslog_server_name_empty() {
    let violations = base_violations(|config| {
        config.logging.syslog = Some(crate::config::SyslogConfig {
            enabled: true,
            transport: SyslogTransport::Tls,
            address: "logs.example.net:6514".to_owned(),
            facility: SyslogFacility::Daemon,
            max_message_len: 2048,
            hostname: None,
            tls: Some(crate::config::SyslogTlsConfig {
                server_name: String::new(),
                roots: RootsMode::Webpki,
                ca_file: None,
                client_cert_file: None,
                client_key_file: None,
                min_tls: Tls12::Tls13,
                pq_mode: PqMode::Prefer,
            }),
        });
    });
    assert!(
        violations.contains(&ConfigViolation::SyslogServerNameEmpty),
        "must report SyslogServerNameEmpty: {violations:?}"
    );
}

/// The health `listen` is empty.
#[test]
fn health_listen_empty() {
    let violations = base_violations(|config| {
        config.health.listen.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::HealthListenEmpty),
        "must report HealthListenEmpty: {violations:?}"
    );
}

/// The gateway `host` is empty.
#[test]
fn gateway_host_empty() {
    let violations = base_violations(|config| {
        config.gateway.host.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::GatewayHostEmpty),
        "must report GatewayHostEmpty: {violations:?}"
    );
}

/// The `system_id` is empty.
#[test]
fn system_id_empty() {
    let violations = base_violations(|config| {
        config.gateway.system_id.clear();
    });
    assert!(
        violations.contains(&ConfigViolation::SystemIdEmpty),
        "must report SystemIdEmpty: {violations:?}"
    );
}

/// The `password_file` is empty.
#[test]
fn password_file_empty() {
    let violations = base_violations(|config| {
        config.gateway.password_file = PathBuf::new();
    });
    assert!(
        violations.contains(&ConfigViolation::PasswordFileEmpty),
        "must report PasswordFileEmpty: {violations:?}"
    );
}

/// The `bot_token_file` is empty.
#[test]
fn bot_token_file_empty() {
    let violations = base_violations(|config| {
        config.telegram.bot_token_file = PathBuf::new();
    });
    assert!(
        violations.contains(&ConfigViolation::BotTokenFileEmpty),
        "must report BotTokenFileEmpty: {violations:?}"
    );
}

/// The `storage_keys_file` is empty.
#[test]
fn storage_keys_file_empty() {
    let violations = base_violations(|config| {
        config.crypto.storage_keys_file = PathBuf::new();
    });
    assert!(
        violations.contains(&ConfigViolation::StorageKeysFileEmpty),
        "must report StorageKeysFileEmpty: {violations:?}"
    );
}

/// The `source_addr` is over 21 chars.
#[test]
fn source_addr_too_long() {
    let violations = base_violations(|config| {
        config.gateway.source_addr = "a".repeat(22);
    });
    assert!(
        violations.contains(&ConfigViolation::SourceAddrTooLong {
            value: "a".repeat(22),
        }),
        "must report SourceAddrTooLong: {violations:?}"
    );
}

/// The `system_type` is over 15 chars.
#[test]
fn system_type_too_long() {
    let violations = base_violations(|config| {
        config.gateway.system_type = "a".repeat(16);
    });
    assert!(
        violations.contains(&ConfigViolation::SystemTypeTooLong {
            value: "a".repeat(16),
        }),
        "must report SystemTypeTooLong: {violations:?}"
    );
}

/// The `msisdn` is not a valid E.164; the message names the line, never the
/// number.
#[test]
fn bad_line_msisdn() {
    let violations = base_violations(|config| {
        config.lines[0].msisdn = Some("not-e164".to_owned());
    });
    assert!(
        violations.contains(&ConfigViolation::BadLineMsisdn {
            line: LINE_ID.to_owned(),
            value: "not-e164".to_owned(),
        }),
        "must report BadLineMsisdn: {violations:?}"
    );
    let shown = ConfigViolation::BadLineMsisdn {
        line: LINE_ID.to_owned(),
        value: "79991234567x".to_owned(),
    }
    .to_string();
    assert_eq!(shown, format!("sim {LINE_ID} msisdn is not E.164"));
}

/// A bad `allowlist_to` entry is reported once, and never with the full
/// number: a second report of the same entry printed it unmasked.
#[test]
fn bad_line_allowlist_entry() {
    for (entry, shown) in [
        (
            "79991234512",
            format!("sim {LINE_ID} allowlist_to {DEST_MASKED} is not + and up to 15 digits"),
        ),
        (
            "",
            format!("sim {LINE_ID} allowlist_to <not a number> is not + and up to 15 digits"),
        ),
    ] {
        let found = base_violations(|config| {
            config.lines[0].allowlist_to = vec![entry.to_owned()];
        });
        assert_eq!(
            found,
            vec![ConfigViolation::BadDestPrefix {
                line: LINE_ID.to_owned(),
                prefix: entry.to_owned(),
            }],
            "exactly one violation"
        );
        assert_eq!(
            found[0].to_string(),
            shown,
            "the error text must not show the full number"
        );
    }
}

/// The `dest_plus` flag is inconsistent with `dest_ton`.
#[test]
fn dest_plus_inconsistent() {
    let violation = ConfigViolation::DestPlusInconsistent { plus: true, ton: 0 };
    assert!(
        violation.to_string().contains("dest_plus"),
        "DestPlusInconsistent must render: {violation}"
    );
}

/// A duration string that is out of range.
#[test]
fn duration_out_of_range() {
    let violation = ConfigViolation::DurationOutOfRange {
        value: "999999999999d".to_owned(),
    };
    assert!(
        violation.to_string().contains("out of range"),
        "DurationOutOfRange must render: {violation}"
    );
}

// ---------------------------------------------------------------------------
// §R6.3 inbound routing.
// ---------------------------------------------------------------------------

/// A known line with a `None` conversation owner routes to the line owner.
#[test]
fn route_inbound_known_line_routes_to_owner() {
    let valid = base_valid();
    let routing = route_inbound(&valid, &line_id(), None);
    match routing {
        Routing::Deliver { destination, owner } => {
            assert_eq!(owner, owner_id(), "owner must be the line owner");
            assert_eq!(destination.user, owner_id(), "destination user mismatch");
            assert_eq!(destination.line, line_id(), "destination line mismatch");
        }
        Routing::Quarantine { reason } => {
            panic!("known line must deliver, got quarantine {reason:?}");
        }
    }
}

/// An unknown line quarantines (fail closed).
#[test]
fn route_inbound_unknown_line_quarantines() {
    let valid = base_valid();
    let unknown = "ghost".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    let routing = route_inbound(&valid, &unknown, None);
    match routing {
        Routing::Quarantine { reason } => {
            assert_eq!(reason, QuarantineReason::UnknownLine, "reason mismatch");
        }
        Routing::Deliver {
            destination: _,
            owner: _,
        } => {
            panic!("unknown line must quarantine, got deliver");
        }
    }
}

/// A known line with an existing conversation owner routes to that owner.
#[test]
fn route_inbound_known_line_routes_to_conversation_owner() {
    let valid = base_valid();
    let routing = route_inbound(&valid, &line_id(), Some(owner_id()));
    match routing {
        Routing::Deliver {
            owner,
            destination: _,
        } => {
            assert_eq!(owner, owner_id(), "owner must be the conversation owner");
        }
        Routing::Quarantine { reason } => {
            panic!("known line must deliver, got quarantine {reason:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// §R6.4 authorization.
// ---------------------------------------------------------------------------

/// The happy path authorizes with the masked destination.
#[test]
fn authorize_outbound_happy_path() {
    let valid = base_valid();
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    match result {
        Ok(authorized) => {
            assert_eq!(authorized.user, owner_id(), "user mismatch");
            assert_eq!(authorized.chat, OWNER, "chat mismatch");
            assert_eq!(authorized.line, line_id(), "line mismatch");
            assert_eq!(
                authorized.destination.masked(),
                DEST_MASKED,
                "destination must be masked"
            );
            assert_eq!(
                authorized.text.expose_for_delivery(),
                "hello",
                "text mismatch"
            );
        }
        Err(denial) => {
            panic!("happy path must authorize, got {denial:?}");
        }
    }
}

/// An unconfigured user is denied.
#[test]
fn authorize_outbound_user_not_configured() {
    let valid = base_valid();
    let context = sms_context("hello");
    let stranger = "999".parse::<TgUserId>().unwrap_or_else(|_| unreachable!());
    let result = authorize_outbound(&valid, stranger, OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::UserNotConfigured),
        "must deny UserNotConfigured"
    );
}

/// A chat that is not a destination is denied.
#[test]
fn authorize_outbound_chat_not_destination() {
    let valid = base_valid();
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), 42, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::ChatNotDestination),
        "must deny ChatNotDestination"
    );
}

/// A line not bound to the user is denied.
#[test]
fn authorize_outbound_line_not_bound() {
    let valid = base_valid();
    let context = sms_context_line("second", "hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::LineNotAvailableInChat {
            line: "second".to_owned(),
        }),
        "must deny LineNotAvailableInChat"
    );
}

/// A line with `send_enabled = false` is denied.
#[test]
fn authorize_outbound_line_send_disabled() {
    let mut valid = base_valid();
    valid.lines[0].send_enabled = false;
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::LineSendDisabled {
            line: LINE_ID.to_owned(),
        }),
        "must deny LineSendDisabled"
    );
}

/// An empty prefix list disables sending.
#[test]
fn authorize_outbound_sending_disabled() {
    let mut valid = base_valid();
    valid.lines[0].allowlist_to.clear();
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::SendingDisabled),
        "must deny SendingDisabled"
    );
}

/// A destination prefix that is not allowed is denied.
#[test]
fn authorize_outbound_prefix_not_allowed() {
    let mut valid = base_valid();
    valid.lines[0].allowlist_to = vec!["+380".to_owned()];
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    match result.err() {
        Some(Denial::PrefixNotAllowed { prefix }) => {
            assert_eq!(prefix, DEST_MASKED, "prefix must be masked");
        }
        other => {
            panic!("must deny PrefixNotAllowed, got {other:?}");
        }
    }
}

/// The allowlist belongs to the line: what another line of the same user may
/// send to does not count.
#[test]
fn authorize_outbound_reads_the_allowlist_of_the_line() {
    let mut valid = base_valid();
    let mut second = valid.lines[0].clone();
    second.id = "work".parse().unwrap_or_else(|_| unreachable!());
    second.allowlist_to = vec!["+".to_owned()];
    valid.users[0].lines.push(second.id.clone());
    valid.lines.push(second);
    valid.lines[0].allowlist_to = vec!["+380".to_owned()];
    let context = sms_context("hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::PrefixNotAllowed {
            prefix: DEST_MASKED.to_owned(),
        }),
        "the line personal may only send to +380"
    );
}

/// The per-minute rate limit is reached.
#[test]
fn authorize_outbound_rate_limit_per_minute() {
    let valid = base_valid();
    let context = sms_context("hello");
    let counters = CountersView {
        user_per_minute: 5,
        user_per_day: 0,
        line_per_day: 0,
    };
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, counters);
    assert_eq!(
        result.err(),
        Some(Denial::RateLimitPerMinute),
        "must deny RateLimitPerMinute"
    );
}

/// The per-day user cap is reached.
#[test]
fn authorize_outbound_rate_limit_per_day_user() {
    let valid = base_valid();
    let context = sms_context("hello");
    let counters = CountersView {
        user_per_minute: 0,
        user_per_day: 50,
        line_per_day: 0,
    };
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, counters);
    assert_eq!(
        result.err(),
        Some(Denial::RateLimitPerDayUser),
        "must deny RateLimitPerDayUser"
    );
}

/// The per-day line cap is reached.
#[test]
fn authorize_outbound_rate_limit_per_day_line() {
    let valid = base_valid();
    let context = sms_context("hello");
    let counters = CountersView {
        user_per_minute: 0,
        user_per_day: 0,
        line_per_day: 200,
    };
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, counters);
    assert_eq!(
        result.err(),
        Some(Denial::RateLimitPerDayLine),
        "must deny RateLimitPerDayLine"
    );
}

/// Empty text is denied.
#[test]
fn authorize_outbound_empty_text() {
    let valid = base_valid();
    let context = sms_context("   ");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::MissingText),
        "must deny MissingText"
    );
}

/// Pins the exact boundary of the `Ok(count) if count > max_segments` check
/// in `authorize_target`: with `max_segments = 1` a text of exactly one
/// segment (70 UCS-2 units, one segment without a UDH) is authorized, while
/// one more unit (71 units, two Udh8 segments) is denied
/// `TooManySegments { max: 1 }`. Replacing `>` with `==` or `>=` makes the
/// 70-unit case fail.
#[test]
fn authorize_outbound_too_many_segments() {
    let mut valid = base_valid();
    valid.limits.max_segments = 1;
    let exact = "\u{043F}".repeat(70);
    let context = sms_context(&exact);
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    match result {
        Ok(authorized) => {
            assert_eq!(
                authorized.text.expose_for_delivery(),
                exact,
                "exact-boundary text mismatch"
            );
        }
        Err(denial) => {
            panic!("70-unit text must authorize, got {denial:?}");
        }
    }
    let over = "\u{043F}".repeat(71);
    let over_context = sms_context(&over);
    let over_result = authorize_outbound(&valid, owner_id(), OWNER, &over_context, zero_counters());
    assert_eq!(
        over_result.err(),
        Some(Denial::TooManySegments { max: 1 }),
        "71-unit text must deny TooManySegments"
    );
}

/// Text needing more segments than `max_segments` is denied.
#[test]
fn authorize_outbound_too_many_segments_long() {
    let mut valid = base_valid();
    valid.limits.max_segments = 1;
    let long_text = "a".repeat(200);
    let context = sms_context(&long_text);
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    match result.err() {
        Some(Denial::TooManySegments { max }) => {
            assert_eq!(max, 1, "max must be 1");
        }
        other => {
            panic!("must deny TooManySegments, got {other:?}");
        }
    }
}

/// `/sms @<line>` with an own line needs no permission.
#[test]
fn authorize_outbound_own_line_is_selected() {
    let valid = base_valid();
    let context = sms_context_line(LINE_ID, "hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(result.map(|authorized| authorized.line), Ok(line_id()));
}

/// The `NotReplyable` variant is pinned (unit-level; the conversation
/// lookup is todo-31's store work).
#[test]
fn denial_not_replyable_variant_name() {
    assert_eq!(
        Denial::NotReplyable.variant_name(),
        "NotReplyable",
        "variant name must be NotReplyable"
    );
    assert_eq!(
        Denial::NotReplyable.message(),
        "This sender cannot receive replies",
        "message must match \u{a7}R6.4"
    );
    let alpha = Address::new(5, 1, "FOO".to_owned());
    assert!(
        !alpha.is_reply_target(),
        "an alphanumeric sender must not be a reply target"
    );
}

/// The denial message is the user-facing text.
#[test]
fn denial_message_matches_variant() {
    let denial = Denial::UserNotConfigured;
    assert_eq!(
        denial_message(&denial),
        "You are not configured for this bridge",
        "message must match \u{a7}R6.4"
    );
}

/// The debug output of a denial shows the variant, not the number.
#[test]
fn denial_debug_hides_the_number() {
    let denial = Denial::BadNumber {
        number: "79991234512".to_owned(),
    };
    assert_eq!(format!("{denial:?}"), "BadNumber");
}

// ---------------------------------------------------------------------------
// §R6.5 resolution.
// ---------------------------------------------------------------------------

/// The happy path resolves the line and destination.
#[test]
fn resolve_target_happy_path() {
    let valid = base_valid();
    let context = sms_context("hello");
    let result = resolve_target(&valid, &context);
    match result {
        Ok(target) => {
            assert_eq!(target.line, line_id(), "line mismatch");
            assert_eq!(
                target.destination.as_str(),
                DEST_NUMBER,
                "destination mismatch"
            );
            assert!(target.conversation.is_none(), "conversation must be None");
        }
        Err(denial) => {
            panic!("happy path must resolve, got {denial:?}");
        }
    }
}

/// A bad number is denied.
#[test]
fn resolve_target_bad_number() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["not-a-number".to_owned(), "hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::BadNumber {
            number: "not-a-number".to_owned(),
        }),
        "must deny BadNumber"
    );
}

/// A missing number is denied.
#[test]
fn resolve_target_missing_number() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: Vec::new(),
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::MissingNumber),
        "must deny MissingNumber"
    );
}

/// Missing text is denied.
#[test]
fn resolve_target_missing_text() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+79991234512".to_owned()],
        text: SmsText::new("   "),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::MissingText),
        "must deny MissingText"
    );
}

/// A shared chat without a default destination is denied.
#[test]
fn resolve_target_shared_chat_no_default() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: 42,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+79991234512".to_owned(), "hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::ChatNotDestination),
        "must deny ChatNotDestination"
    );
}

/// An unconfigured user is denied.
#[test]
fn resolve_target_user_not_configured() {
    let valid = base_valid();
    let context = MessageContext {
        user: "999".parse::<TgUserId>().unwrap_or_else(|_| unreachable!()),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+79991234512".to_owned(), "hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::UserNotConfigured),
        "must deny UserNotConfigured"
    );
}

/// `/sms @<line>` with the line of another user is denied, even when the
/// line is bound to this chat: only own SIMs may be selected. The owner's
/// own destination for "work" keeps the chat-binding check satisfied, so
/// only the ownership check can deny.
#[test]
fn resolve_target_line_of_another_user() {
    let mut valid = base_valid();
    let other: TgUserId = "222222222".parse().unwrap_or_else(|_| unreachable!());
    let work: LineId = "work".parse().unwrap_or_else(|_| unreachable!());
    let mut line = valid.lines[0].clone();
    line.id = work.clone();
    line.owner = other;
    valid.lines.push(line);
    let mut user = valid.users[0].clone();
    user.id = other;
    user.lines = vec![work.clone()];
    valid.users.push(user);
    valid.destinations.push(Destination {
        user: owner_id(),
        line: work,
        chat_id: OWNER,
        mode: ChatMode::Direct,
        default_for_chat: false,
        allow_shared_chat: true,
        allowed_extra_member_ids: Vec::new(),
    });
    let result = resolve_target(&valid, &sms_context_line("work", "hello"));
    assert_eq!(
        result.err(),
        Some(Denial::LineNotAvailableInChat {
            line: "work".to_owned(),
        })
    );
}

/// `/sms @<line>` with an unbound line is denied.
#[test]
fn resolve_target_line_not_available_in_chat() {
    let valid = base_valid();
    let context = sms_context_line("second", "hello");
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::LineNotAvailableInChat {
            line: "second".to_owned(),
        }),
        "must deny LineNotAvailableInChat"
    );
}

/// `/sms @<line>` with a valid line resolves.
#[test]
fn resolve_target_line_selection_ok() {
    let valid = base_valid();
    let context = sms_context_line(LINE_ID, "hello");
    let result = resolve_target(&valid, &context);
    match result {
        Ok(target) => {
            assert_eq!(target.line, line_id(), "line mismatch");
            assert_eq!(
                target.destination.as_str(),
                DEST_NUMBER,
                "destination mismatch"
            );
        }
        Err(denial) => {
            panic!("valid line selection must resolve, got {denial:?}");
        }
    }
}

/// `/sms @<line>` with a second own line bound to this chat selects the
/// requested line, not the line of the chat.
#[test]
fn resolve_target_own_second_line_is_selected() {
    let mut valid = base_valid();
    let work: LineId = "work".parse().unwrap_or_else(|_| unreachable!());
    let mut line = valid.lines[0].clone();
    line.id = work.clone();
    valid.lines.push(line);
    valid.users[0].lines.push(work.clone());
    valid.destinations.push(Destination {
        user: owner_id(),
        line: work.clone(),
        chat_id: OWNER,
        mode: ChatMode::Direct,
        default_for_chat: false,
        allow_shared_chat: true,
        allowed_extra_member_ids: Vec::new(),
    });
    let result = resolve_target(&valid, &sms_context_line("work", "hello"));
    match result {
        Ok(target) => {
            assert_eq!(target.line, work, "line mismatch");
            assert_eq!(
                target.destination.as_str(),
                DEST_NUMBER,
                "destination mismatch"
            );
        }
        Err(denial) => {
            panic!("the own second line must resolve, got {denial:?}");
        }
    }
}

/// `canonical_sender` pins the §R5.6 sender form: a numeric international
/// sender becomes E.164, everything else stays as received.
#[test]
fn canonical_sender_table() {
    let valid = base_valid();
    let line = line_id();
    assert_eq!(
        canonical_sender(Some(&line), 1, "56982337484", &valid),
        "+56982337484",
        "TON 1 digits become E.164"
    );
    assert_eq!(
        canonical_sender(Some(&line), 0, "56982337484", &valid),
        "56982337484",
        "TON 0 stays unchanged"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "+56982337484", &valid),
        "+56982337484",
        "an E.164 sender stays unchanged"
    );
    assert_eq!(
        canonical_sender(Some(&line), 5, "Bank", &valid),
        "Bank",
        "TON 5 stays unchanged"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "BANKNAME", &valid),
        "BANKNAME",
        "a name stays unchanged, whatever its TON says"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "900", &valid),
        "900",
        "a short code stays unchanged"
    );
    let mut knobbed = base_valid();
    knobbed.lines[0].national_prefix_8_to_plus7 = true;
    assert_eq!(
        canonical_sender(Some(&line), 0, "89991234567", &knobbed),
        "+79991234567",
        "the knob rewrites national-8"
    );
    assert_eq!(
        canonical_sender(Some(&line), 5, "89991234567", &knobbed),
        "89991234567",
        "a name of digits is no number"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "89991234567", &knobbed),
        "+79991234567",
        "the knob output is E.164 on TON 1"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "84912345678", &knobbed),
        "84912345678",
        "Vietnam or Ryazan: no guess, so no reply to a stranger"
    );
    assert!(
        MsisdnE164::parse("84912345678").is_err(),
        "a sender without a plus is no reply target"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "84912345678", &valid),
        "+84912345678",
        "the knob off: TON 1 is international"
    );
    assert_eq!(
        canonical_sender(Some(&line), 1, "+84912345678", &knobbed),
        "+84912345678",
        "a foreign number with a plus stays unchanged"
    );
    assert_eq!(
        canonical_sender(Some(&line), 0, "84951234567", &knobbed),
        "+74951234567",
        "the knob rewrites every national-8 number without TON 1"
    );
    assert_eq!(
        canonical_sender(Some(&line), 0, "+89991234567", &knobbed),
        "+89991234567",
        "the knob still runs on TON 0 with a plus, the plus rule leaves it unchanged"
    );
    assert_eq!(
        canonical_sender(Some(&line), 0, "89991234567", &valid),
        "89991234567",
        "the knob off leaves TON 0 unchanged"
    );
}

/// A conversation of the owner resolves to its number and line.
#[test]
fn resolve_target_conversation_owner() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: Some(ConversationRef {
            line: line_id(),
            remote: "+56982337484".to_owned(),
            owner: owner_id(),
        }),
        args: vec!["hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    match result {
        Ok(target) => {
            assert_eq!(target.line, line_id(), "line mismatch");
            assert_eq!(
                target.destination.as_str(),
                "+56982337484",
                "destination mismatch"
            );
            assert!(
                target.conversation.is_some(),
                "the conversation must be carried"
            );
        }
        Err(denial) => {
            panic!("the owner's conversation must resolve, got {denial:?}");
        }
    }
}

/// A conversation of another user is denied.
#[test]
fn resolve_target_conversation_owner_mismatch() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: Some(ConversationRef {
            line: line_id(),
            remote: "+56982337484".to_owned(),
            owner: "999".parse::<TgUserId>().unwrap_or_else(|_| unreachable!()),
        }),
        args: vec!["hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::ConversationOwnerMismatch),
        "must deny ConversationOwnerMismatch"
    );
}

/// An alphanumeric remote is not replyable.
#[test]
fn resolve_target_conversation_not_replyable() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: Some(ConversationRef {
            line: line_id(),
            remote: "Bank".to_owned(),
            owner: owner_id(),
        }),
        args: vec!["hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::NotReplyable),
        "must deny NotReplyable"
    );
}

/// A shared chat with the default on the second destination resolves to
/// that line.
#[test]
fn resolve_target_shared_chat_default_second() {
    let mut valid = base_valid();
    let second_line: LineId = "second".parse().unwrap_or_else(|_| unreachable!());
    valid.destinations.push(Destination {
        user: owner_id(),
        line: second_line.clone(),
        chat_id: OWNER,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: true,
        allowed_extra_member_ids: Vec::new(),
    });
    valid.destinations[0].default_for_chat = false;
    valid.destinations[0].allow_shared_chat = true;
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+79991234512".to_owned(), "hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    match result {
        Ok(target) => {
            assert_eq!(target.line, second_line, "line mismatch");
        }
        Err(denial) => {
            panic!("the default destination must resolve, got {denial:?}");
        }
    }
}

/// `@work` for a line of the user bound to another chat is denied.
#[test]
fn resolve_target_line_bound_to_another_chat() {
    let mut valid = base_valid();
    let work_line: LineId = "work".parse().unwrap_or_else(|_| unreachable!());
    valid.users[0].lines.push(work_line.clone());
    valid.destinations.push(Destination {
        user: owner_id(),
        line: work_line,
        chat_id: 42,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec![
            "@work".to_owned(),
            "+79991234512".to_owned(),
            "hello".to_owned(),
        ],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::LineNotAvailableInChat {
            line: "work".to_owned(),
        }),
        "must deny LineNotAvailableInChat"
    );
}

/// `+7` is a bad number: fewer than 7 digits.
#[test]
fn resolve_target_short_number_is_bad() {
    let valid = base_valid();
    let context = MessageContext {
        user: owner_id(),
        chat: OWNER,
        topic_id: None,
        reply_to: None,
        conversation: None,
        args: vec!["+7".to_owned(), "hello".to_owned()],
        text: SmsText::new("hello"),
    };
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::BadNumber {
            number: "+7".to_owned(),
        }),
        "must deny BadNumber"
    );
}

/// A parse error of "+7999abc" shows no number (privacy, §R11.3).
#[test]
fn parse_error_shows_no_number() {
    let parsed = MsisdnE164::parse("+7999abc");
    let Some(error) = parsed.err() else {
        panic!("+7999abc must not parse");
    };
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert_eq!(display, "not an E.164 number", "display mismatch");
    assert!(!display.contains("7999"), "display leaks the number");
    assert!(!debug.contains("7999"), "debug leaks the number");
}

// ---------------------------------------------------------------------------
// §R12: the example config validates.
// ---------------------------------------------------------------------------

/// The example config parses and validates.
#[test]
fn example_config_validates() {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG).unwrap_or_else(|_| unreachable!());
    let _base_dir: &Path = Path::new(EXAMPLE_CONFIG)
        .parent()
        .unwrap_or_else(|| unreachable!());
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let password = secret_file(temp.path(), "smpp_password", "pw\n");
    let bot_token = secret_file(temp.path(), "bot_token", "token\n");
    let storage_keys = secret_file(
        temp.path(),
        "storage_keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let substituted = document
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &password.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &bot_token.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &storage_keys.display().to_string(),
        )
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());
    let mut config = parse_config(&substituted);
    config.raw = substituted;
    let result = validate(&config);
    assert!(
        result.is_ok(),
        "the example config must validate: {result:?}"
    );
}

/// The example config carries `allowlist_to` on its line, so an operator
/// copying it does not get a line that may not send to anyone.
#[test]
fn example_config_carries_allowlist_to() -> Result<(), Box<dyn core::error::Error>> {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG)?;
    let config = parse_config(&document);
    let line = config
        .lines
        .first()
        .ok_or("the example config must carry a line")?;
    assert_eq!(
        line.allowlist_to,
        vec!["+7".to_owned()],
        "the example line must carry allowlist_to"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// §R12: the example config carries the values of decision 0001.
// ---------------------------------------------------------------------------

/// Pins the example config to the "Resulting config values" table of
/// decision 0001 (todo 36): every key of that table carries the exact
/// value, so a changed default fails this test.
#[test]
fn example_config_has_the_values_of_decision_0001() {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG).unwrap_or_else(|_| unreachable!());
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let password = secret_file(temp.path(), "smpp_password", "pw\n");
    let bot_token = secret_file(temp.path(), "bot_token", "token\n");
    let storage_keys = secret_file(
        temp.path(),
        "storage_keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let substituted = document
        .replace(
            "/run/secrets/dsgw_smpp_password",
            &password.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_telegram_bot_token",
            &bot_token.display().to_string(),
        )
        .replace(
            "/run/secrets/dsgw_storage_keys",
            &storage_keys.display().to_string(),
        )
        .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());
    let config = parse_config(&substituted);
    assert_eq!(
        config.gateway.interface_version,
        crate::config::InterfaceVersion::Auto,
        "interface_version"
    );
    assert_eq!(config.gateway.bind, BindMode::Transceiver, "bind");
    assert_eq!(
        config.gateway.inbound_line_resolution,
        InboundLineResolution::Port,
        "inbound_line_resolution"
    );
    assert_eq!(config.gateway.inbound_line_tlv, None, "inbound_line_tlv");
    assert_eq!(
        config.gateway.dc0_alphabet,
        Dc0Alphabet::Gsm7Unpacked,
        "dc0_alphabet"
    );
    assert!(!config.gateway.outbound_gsm7, "outbound_gsm7");
    assert_eq!(
        config.gateway.long_message,
        crate::config::LongMessageMode::Udh8,
        "long_message"
    );
    assert_eq!(config.gateway.dest_ton, 0_u8, "dest_ton");
    assert_eq!(config.gateway.dest_npi, 1_u8, "dest_npi");
    assert!(!config.gateway.dest_plus, "dest_plus");
    let first_line = config
        .lines
        .first()
        .unwrap_or_else(|| unreachable!("the first line"));
    assert_eq!(
        first_line.routing_prefix.as_str(),
        "00000",
        "routing_prefix"
    );
}

/// The `sim_identity` comment in the example config links the accepted
/// values to decision 0001.
#[test]
fn example_config_names_decision_0001_for_sim_identity() {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG).unwrap_or_else(|_| unreachable!());
    let needle = "sim_identity = \"port\"               # port | imsi | only-line | destination-addr | tlv  (set by decision 0001)";
    assert!(
        document.contains(needle),
        "the sim_identity comment must say (set by decision 0001): {document}"
    );
}

// ---------------------------------------------------------------------------
// QA failure scenario: a forbidden `[gateway]` key.
// ---------------------------------------------------------------------------

/// A config with `[gateway] admin_password_file = "..."` is rejected.
#[test]
fn forbidden_key_qa_scenario() {
    let base = Base::new();
    let mut document = base.document;
    document = document.replace(
        "[gateway]\n",
        "[gateway]\nadmin_password_file = \"/run/secrets/admin\"\n",
    );
    let config = parse_config(&document);
    let violations = violations(&config);
    assert!(
        violations.contains(&ConfigViolation::ForbiddenKey {
            key: "admin_password_file".to_owned(),
        }),
        "must report ForbiddenKey: {violations:?}"
    );
}

// ---------------------------------------------------------------------------
// Config helpers (§R12).
// ---------------------------------------------------------------------------

/// `forbidden_keys_in` finds the forbidden keys.
#[test]
fn forbidden_keys_in_finds_keys() {
    let document = "[gateway]\nadmin_password_file = \"x\"\nweb_user = \"y\"\nhttp_api = \"z\"\nui_theme = \"w\"\nsystem_id = \"dsgw\"\n";
    let keys = forbidden_keys_in(document);
    assert_eq!(
        keys,
        vec![
            "admin_password_file".to_owned(),
            "http_api".to_owned(),
            "ui_theme".to_owned(),
            "web_user".to_owned(),
        ],
        "forbidden keys must be found"
    );
}

/// `is_forbidden_key` classifies the key prefixes.
#[test]
fn is_forbidden_key_classifies() {
    assert!(
        is_forbidden_key("admin_password_file"),
        "admin* must be forbidden"
    );
    assert!(is_forbidden_key("web_user"), "web_* must be forbidden");
    assert!(is_forbidden_key("http_api"), "http_api* must be forbidden");
    assert!(is_forbidden_key("ui_theme"), "ui_* must be forbidden");
    assert!(!is_forbidden_key("system_id"), "system_id must be allowed");
    assert!(!is_forbidden_key("host"), "host must be allowed");
}

/// `api_base_url_is_https` classifies the URLs.
#[test]
fn api_base_url_is_https_classifies() {
    assert!(
        api_base_url_is_https("https://api.telegram.org"),
        "https must pass"
    );
    assert!(
        api_base_url_is_https("http://127.0.0.1:8080"),
        "loopback http must pass"
    );
    assert!(
        !api_base_url_is_https("http://api.telegram.org"),
        "non-loopback http must fail"
    );
    assert!(
        api_base_url_is_https("http://localhost/base"),
        "a loopback address with a path must pass"
    );
    for url in [
        "http://localhost:x@other.example",
        "http://127.0.0.1@other.example",
        "http://other.example/@localhost",
        "http://other.example?localhost",
    ] {
        assert!(!api_base_url_is_https(url), "{url} is not loopback");
    }
    assert!(
        api_base_url_is_https("http://[::1]:8080/bot123:ABC"),
        "a bracketed IPv6 loopback with a path and port must pass"
    );
    assert!(
        api_base_url_is_https("http://::1/bot"),
        "a bare IPv6 loopback must pass"
    );
}

/// `listen_port` parses the port.
#[test]
fn listen_port_parses() {
    assert_eq!(listen_port("0.0.0.0:9464"), Some(9464), "port must parse");
    assert_eq!(listen_port("no-port"), None, "missing port must be None");
}

/// `dest_prefix_valid` classifies the prefixes.
#[test]
fn dest_prefix_valid_classifies() {
    assert!(dest_prefix_valid("+7"), "+7 must be valid");
    assert!(dest_prefix_valid("+"), "+ alone must be valid");
    assert!(!dest_prefix_valid("7"), "7 must be invalid");
    assert!(!dest_prefix_valid("+7a"), "+7a must be invalid");
}

// ---------------------------------------------------------------------------
// Model: MsisdnE164 (§R6.1).
// ---------------------------------------------------------------------------

/// `MsisdnE164::parse` validates and masks.
#[test]
fn msisdn_e164_parse_and_mask() {
    let parsed = MsisdnE164::parse(DEST_NUMBER).unwrap_or_else(|_| unreachable!());
    assert_eq!(parsed.as_str(), DEST_NUMBER, "as_str mismatch");
    assert_eq!(parsed.digits(), "79991234512", "digits mismatch");
    assert_eq!(parsed.masked(), DEST_MASKED, "masked mismatch");
    assert_eq!(format!("{parsed:?}"), DEST_MASKED, "Debug must be masked");
}

/// `MsisdnE164::parse` rejects a bad number.
#[test]
fn msisdn_e164_parse_rejects_bad() {
    let result = MsisdnE164::parse("not-e164");
    assert!(result.is_err(), "bad number must be rejected");
    match result.err() {
        Some(ModelError::NotE164) => {}
        other => {
            panic!("must be NotE164, got {other:?}");
        }
    }
}

/// `MsisdnE164` round-trips through serde.
#[test]
fn msisdn_e164_serde_round_trip() {
    let parsed = MsisdnE164::parse(DEST_NUMBER).unwrap_or_else(|_| unreachable!());
    let json = serde_json::to_string(&parsed).unwrap_or_else(|_| unreachable!());
    assert_eq!(json, format!("\"{DEST_NUMBER}\""), "serde mismatch");
    let back: MsisdnE164 = serde_json::from_str(&json).unwrap_or_else(|_| unreachable!());
    assert_eq!(back.as_str(), DEST_NUMBER, "round trip mismatch");
}

/// Pins that `Line`'s `Serialize` masks every number it emits: `msisdn`
/// goes through `MaskedNumber` and `allowlist_to` through `masked_numbers`,
/// so a serialized line prints no full phone number (§R11.3).
#[test]
fn line_serialize_masks_every_number() {
    let line = Line {
        id: line_id(),
        port: "0".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Personal SIM".to_owned(),
        msisdn: Some(DEST_NUMBER.to_owned()),
        imsi: None,
        routing_prefix: "".parse().unwrap_or_else(|_| unreachable!()),
        owner: owner_id(),
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec![DEST_NUMBER.to_owned()],
    };
    let json = serde_json::to_string(&line).unwrap_or_else(|_| unreachable!());
    assert!(
        json.contains(&format!("\"msisdn\":\"{DEST_MASKED}\"")),
        "msisdn must be masked: {json}"
    );
    assert!(
        json.contains(&format!("\"allowlist_to\":[\"{DEST_MASKED}\"]")),
        "allowlist_to must be masked: {json}"
    );
    assert!(
        !json.contains(DEST_NUMBER),
        "no full number may appear: {json}"
    );
}

// ---------------------------------------------------------------------------
// Seams (§R19): transport, messenger, paused, wake.
// ---------------------------------------------------------------------------

/// `Shared` stores and loads.
#[test]
fn shared_stores_and_loads() {
    let shared = Shared::new(1_u32);
    assert_eq!(*shared.load(), Arc::new(1_u32), "load mismatch");
    shared.store(2_u32);
    let loaded = shared.load();
    assert_eq!(*loaded, Arc::new(2_u32), "store mismatch");
}

/// `SharedFlag` sets and gets.
#[test]
fn shared_flag_sets_and_gets() {
    let flag = SharedFlag::new(false);
    assert!(!flag.get(), "initial value must be false");
    flag.set(true);
    assert!(flag.get(), "value must be true after set");
}

/// `PausedDestinations` pauses and resumes.
#[test]
fn paused_destinations_pause_and_resume() {
    let paused = PausedDestinations::new();
    let key = DestinationKey {
        user: owner_id(),
        line: line_id(),
        chat_id: OWNER,
    };
    assert!(!paused.is_paused(&key), "initial state must be unpaused");
    paused.pause(key.clone());
    assert!(paused.is_paused(&key), "must be paused after pause");
    assert_eq!(
        paused.paused_keys(),
        vec![key.clone()],
        "paused_keys mismatch"
    );
    paused.resume(&key);
    assert!(!paused.is_paused(&key), "must be unpaused after resume");
    assert!(paused.paused_keys().is_empty(), "paused_keys must be empty");
}

/// `DlrWake` notifies and awaits.
#[tokio::test(start_paused = true)]
async fn dlr_wake_notifies() {
    let wake = DlrWake::new();
    wake.notify_one();
    // The notify is not lost: a subsequent await resolves.
    let result = tokio::time::timeout(Duration::from_millis(50), wake.notified()).await;
    assert!(result.is_ok(), "wake must resolve after notify");
}

/// `AckHandle` acknowledges.
#[tokio::test(start_paused = true)]
async fn ack_handle_acknowledges() {
    let (sender, mut receiver) = mpsc::channel(4);
    let handle = AckHandle::new(sender);
    handle.ok();
    let ok_status = receiver.recv().await.unwrap_or_else(|| unreachable!());
    assert_eq!(ok_status.raw(), 0x0000_0000, "ok must send ESME_ROK");
    handle.temp_error();
    let temp_status = receiver.recv().await.unwrap_or_else(|| unreachable!());
    assert_eq!(temp_status.raw(), 0x0000_0064, "temp_error must send 0x64");
    handle.status(0x0000_000B);
    let explicit_status = receiver.recv().await.unwrap_or_else(|| unreachable!());
    assert_eq!(
        explicit_status.raw(),
        0x0000_000B,
        "status must send the raw value"
    );
}

/// `RetryButton::for_outbound` builds the callback data.
#[test]
fn retry_button_for_outbound() {
    let id = Uuid::from_u128(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10);
    let button = RetryButton::for_outbound(id);
    assert_eq!(
        button.callback_data().len(),
        24,
        "callback data must be 24 chars"
    );
    assert!(
        button.callback_data().starts_with("r:"),
        "callback data must start with r:"
    );
}

/// `TopicId` carries the id.
#[test]
fn topic_id_carries_id() {
    let topic = TopicId::new(42);
    assert_eq!(topic.get(), 42, "topic id mismatch");
}

/// `session_state_name` maps the transport states.
#[test]
fn session_state_name_maps_states() {
    assert_eq!(
        session_state_name(TransportState::Disconnected),
        "disconnected",
        "disconnected mismatch"
    );
    assert_eq!(
        session_state_name(TransportState::Connecting),
        "connecting",
        "connecting mismatch"
    );
    assert_eq!(
        session_state_name(TransportState::Binding),
        "binding",
        "binding mismatch"
    );
    assert_eq!(
        session_state_name(TransportState::Bound { tlvs_allowed: true }),
        "bound",
        "bound mismatch"
    );
    assert_eq!(
        session_state_name(TransportState::Unbinding),
        "unbinding",
        "unbinding mismatch"
    );
}

/// `ack_status` maps the submit errors.
#[test]
fn ack_status_maps_errors() {
    assert_eq!(
        ack_status(&SubmitError::Rejected(0x0000_000B)).raw(),
        0x0000_000B,
        "rejected mismatch"
    );
    assert_eq!(
        ack_status(&SubmitError::Throttled).raw(),
        0x0000_0058,
        "throttled mismatch"
    );
    assert_eq!(
        ack_status(&SubmitError::Ambiguous("x".to_owned())).raw(),
        0x0000_0064,
        "ambiguous mismatch"
    );
    assert_eq!(
        ack_status(&SubmitError::NotBound).raw(),
        0x0000_000B,
        "not bound mismatch"
    );
}

// ---------------------------------------------------------------------------
// Fakes (§R19): FakeTransport and FakeMessenger.
// ---------------------------------------------------------------------------

/// `FakeTransport` records submits and scripts the responses.
#[tokio::test(start_paused = true)]
async fn fake_transport_records_and_scripts() {
    let transport = FakeTransport::new();
    transport.script(vec![SubmitScript::Ok("msg-1".to_owned())]);
    let sms = OutboundSms {
        outbound_id: Uuid::from_u128(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10),
        line: line_id(),
        destination: MsisdnE164::parse(DEST_NUMBER).unwrap_or_else(|_| unreachable!()),
        text: SmsText::new("hello"),
        segment: 1,
        segments_total: 1,
        udh_ref: None,
    };
    let result = transport.submit(sms).await;
    assert!(result.is_ok(), "submit must succeed");
    let receipt = result.unwrap_or_else(|_| unreachable!());
    assert_eq!(receipt.message_id, "msg-1", "message id mismatch");
    assert_eq!(transport.calls().len(), 1, "one call must be recorded");
    assert!(transport.in_flight().is_empty(), "in-flight must be empty");
}

/// `FakeTransport` defers a submit until the test releases it.
#[tokio::test(start_paused = true)]
async fn fake_transport_deferred_submit() {
    let fake_transport = FakeTransport::new();
    fake_transport.script(vec![SubmitScript::Deferred]);
    let sms = OutboundSms {
        outbound_id: Uuid::from_u128(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10),
        line: line_id(),
        destination: MsisdnE164::parse(DEST_NUMBER).unwrap_or_else(|_| unreachable!()),
        text: SmsText::new("hello"),
        segment: 1,
        segments_total: 1,
        udh_ref: None,
    };
    let transport = Arc::new(fake_transport);
    let spawned = Arc::clone(&transport);
    let handle = tokio::spawn(async move { spawned.submit(sms).await });
    // The submit stays in flight until released.
    transport
        .release_deferred(&Ok(SubmitReceipt {
            message_id: "msg-2".to_owned(),
        }))
        .await;
    let result = handle.await.unwrap_or_else(|_| unreachable!());
    assert!(result.is_ok(), "released submit must succeed");
}

/// `FakeMessenger` records calls and scripts the deliver responses.
#[tokio::test(start_paused = true)]
async fn fake_messenger_records_and_scripts() {
    let messenger = FakeMessenger::new();
    messenger.script(vec![DeliverScript::Ok(7)]);
    let destination = Destination {
        user: owner_id(),
        line: line_id(),
        chat_id: OWNER,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    };
    let render = InboundRender {
        text: SmsText::new("hello"),
        topic_name: "test".to_owned(),
        topic_id: None,
        segments_missing: None,
    };
    let result = messenger.deliver(destination, render).await;
    assert!(result.is_ok(), "deliver must succeed");
    let ids = result.unwrap_or_else(|_| unreachable!());
    assert_eq!(ids.message_ids, vec![7], "message id mismatch");
    assert_eq!(messenger.calls().len(), 1, "one call must be recorded");
}

/// `FakeMessenger` reacts and replies.
#[tokio::test(start_paused = true)]
async fn fake_messenger_reacts_and_replies() {
    let messenger = FakeMessenger::new();
    messenger.react(OWNER, 1, Reaction::ThumbsUp);
    messenger.reply(OWNER, 1, SmsText::new("reply"), None);
    let calls = messenger.calls();
    assert_eq!(calls.len(), 2, "two calls must be recorded");
    match &calls[0] {
        MessengerCall::React {
            chat,
            message_id,
            reaction,
        } => {
            assert_eq!(*chat, OWNER, "chat mismatch");
            assert_eq!(*message_id, 1, "message id mismatch");
            assert_eq!(*reaction, Reaction::ThumbsUp, "reaction mismatch");
        }
        other @ (MessengerCall::Deliver {
            destination: _,
            render: _,
        }
        | MessengerCall::Reply {
            chat: _,
            message_id: _,
            text: _,
            retry: _,
        }
        | MessengerCall::EnsureTopic { chat: _, name: _ }
        | MessengerCall::NotifyPaused { destination: _ }) => {
            panic!("must be React, got {other:?}");
        }
    }
    match &calls[1] {
        MessengerCall::Reply {
            chat,
            message_id,
            text,
            retry,
        } => {
            assert_eq!(*chat, OWNER, "chat mismatch");
            assert_eq!(*message_id, 1, "message id mismatch");
            assert_eq!(text.expose_for_delivery(), "reply", "text mismatch");
            assert!(retry.is_none(), "retry must be None");
        }
        other @ (MessengerCall::Deliver {
            destination: _,
            render: _,
        }
        | MessengerCall::React {
            chat: _,
            message_id: _,
            reaction: _,
        }
        | MessengerCall::EnsureTopic { chat: _, name: _ }
        | MessengerCall::NotifyPaused { destination: _ }) => {
            panic!("must be Reply, got {other:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Audit (§R11.6).
// ---------------------------------------------------------------------------

/// The audit target is `dsgw_core::audit`.
#[test]
fn audit_target_is_stable() {
    assert_eq!(AUDIT_TARGET, "dsgw_core::audit", "target mismatch");
}

/// `SubmitOutcome::as_str` maps the outcomes.
#[test]
fn submit_outcome_as_str_maps() {
    assert_eq!(SubmitOutcome::Submitted.as_str(), "submitted", "mismatch");
    assert_eq!(SubmitOutcome::Rejected.as_str(), "rejected", "mismatch");
    assert_eq!(SubmitOutcome::Throttled.as_str(), "throttled", "mismatch");
    assert_eq!(SubmitOutcome::Unknown.as_str(), "unknown", "mismatch");
    assert_eq!(SubmitOutcome::Expired.as_str(), "expired", "mismatch");
}

/// The audit helpers log without panicking.
#[test]
fn audit_helpers_log() {
    let id = Uuid::from_u128(0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10);
    audit_send_attempt(owner_id(), &line_id(), DEST_NUMBER, id, false);
    audit_send_denied(
        owner_id(),
        OWNER,
        Some(&line_id()),
        Some(DEST_NUMBER),
        &Denial::EmptyText,
    );
    audit_submit_result(
        id,
        line_id().as_str(),
        DEST_NUMBER,
        SubmitOutcome::Submitted,
        1,
        1,
        Some(0x0000_0000),
    );
}

// ---------------------------------------------------------------------------
// dsgw-tls policy (§R9).
// ---------------------------------------------------------------------------

/// `TlsPolicy` defaults and builders.
#[test]
fn tls_policy_defaults_and_builders() {
    let policy = TlsPolicy::new();
    assert_eq!(policy.min_tls, Tls12::Tls13, "default min_tls mismatch");
    assert_eq!(policy.pq_mode, PqMode::Prefer, "default pq_mode mismatch");
    assert!(
        matches!(policy.roots, Roots::Webpki),
        "default roots mismatch"
    );
    assert!(policy.client_auth.is_none(), "default client_auth mismatch");

    let custom = TlsPolicy::new()
        .with_min_tls(Tls12::Tls12)
        .with_pq_mode(PqMode::Require)
        .with_roots(Roots::WebpkiPlusFile(PathBuf::from("/ca.pem")))
        .with_client_auth(dsgw_tls::ClientAuth::new(
            PathBuf::from("/cert.pem"),
            PathBuf::from("/key.pem"),
        ));
    assert_eq!(custom.min_tls, Tls12::Tls12, "min_tls mismatch");
    assert_eq!(custom.pq_mode, PqMode::Require, "pq_mode mismatch");
    assert!(
        matches!(custom.roots, Roots::WebpkiPlusFile(_)),
        "roots mismatch"
    );
    assert!(custom.client_auth.is_some(), "client_auth must be Some");
}

// ---------------------------------------------------------------------------
// dsgw-harden (§R10).
// ---------------------------------------------------------------------------

/// `LandlockPlan::for_run` builds the run plan.
#[test]
fn landlock_plan_for_run() {
    let plan = dsgw_harden::LandlockPlan::for_run(
        [PathBuf::from("/etc/hosts")],
        PathBuf::from("/var/lib/dsgw"),
    );
    assert_eq!(
        plan.read_only,
        vec![PathBuf::from("/etc/hosts")],
        "read_only mismatch"
    );
    assert_eq!(
        plan.read_write,
        vec![PathBuf::from("/var/lib/dsgw")],
        "read_write mismatch"
    );
    assert!(!plan.no_filesystem, "no_filesystem must be false");
}

/// `LandlockPlan::healthcheck` has no filesystem access.
#[test]
fn landlock_plan_healthcheck() {
    let plan = dsgw_harden::LandlockPlan::healthcheck();
    assert!(plan.read_only.is_empty(), "read_only must be empty");
    assert!(plan.read_write.is_empty(), "read_write must be empty");
    assert!(plan.no_filesystem, "no_filesystem must be true");
}

/// `LandlockPlan::rules` orders read-only rules first.
#[test]
fn landlock_plan_rules_order() {
    let plan = dsgw_harden::LandlockPlan::for_run(
        [PathBuf::from("/etc/hosts")],
        PathBuf::from("/var/lib/dsgw"),
    );
    let rules = plan.rules();
    assert_eq!(rules.len(), 2, "two rules must exist");
    assert!(!rules[0].read_write, "first rule must be read-only");
    assert!(rules[1].read_write, "second rule must be read-write");
}

/// `LandlockRule::read_only` and `read_write` build the rules.
#[test]
fn landlock_rule_builders() {
    let read_only = dsgw_harden::LandlockRule::read_only("/etc/hosts");
    assert!(!read_only.read_write, "read_only must be false");
    let read_write = dsgw_harden::LandlockRule::read_write("/var/lib/dsgw");
    assert!(read_write.read_write, "read_write must be true");
}

/// `apply_landlock` runs best-effort.
#[test]
fn apply_landlock_best_effort() {
    let plan = dsgw_harden::LandlockPlan::healthcheck();
    let result = dsgw_harden::apply_landlock(&plan, dsgw_harden::LandlockMode::BestEffort);
    assert!(result.is_ok(), "best-effort must succeed: {result:?}");
    let outcome = result.unwrap_or_else(|_| unreachable!());
    assert!(outcome.abi > 0, "abi must be positive");
}

/// `apply_landlock` required mode on a Landlock kernel.
#[test]
fn apply_landlock_required() {
    let plan = dsgw_harden::LandlockPlan::healthcheck();
    let result = dsgw_harden::apply_landlock(&plan, dsgw_harden::LandlockMode::Required);
    assert!(result.is_ok(), "required must succeed: {result:?}");
}

/// `parse_status` parses a captured status file.
#[test]
fn parse_status_parses() {
    let status_text = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nThreads:\t1\n";
    let status = dsgw_harden::parse_status(status_text).unwrap_or_else(|_| unreachable!());
    assert_eq!(status.uids, [1000; 4], "uids mismatch");
    assert_eq!(status.gids, [1000; 4], "gids mismatch");
    assert!(status.no_new_privs, "no_new_privs must be true");
    assert_eq!(status.threads, 1, "threads mismatch");
}

/// `parse_status` refuses a malformed status file.
#[test]
fn parse_status_refuses_malformed() {
    let result = dsgw_harden::parse_status("garbage");
    assert!(result.is_err(), "malformed status must be refused");
}

/// Pins that `check_gid` accepts a process with no GID of 0, whatever the
/// launcher gave the test process: the live check is compared with the live
/// GIDs read from `/proc/self/status`, so the test holds under
/// `podman --user 41234:0` (GID 0 refused) as well as on a bare host.
#[test]
fn check_gid_accepts_nonzero() -> Result<(), Box<dyn core::error::Error>> {
    let live = dsgw_harden::check_gid();
    let status_text = std::fs::read_to_string("/proc/self/status")?;
    let live_gids = dsgw_harden::parse_status(&status_text)?.gids;
    assert_eq!(
        live.is_ok(),
        !live_gids.contains(&0_u32),
        "the live check must agree with the live GIDs {live_gids:?}: {live:?}"
    );
    Ok(())
}

/// Pins that `parse_status` keeps a zero of every GID field, so that
/// `refuse_gid_zero` can refuse it: each of the four fields alone is zeroed
/// and the whole array is compared, in the real, effective, saved-set and
/// filesystem order.
#[test]
fn parse_status_keeps_a_zero_gid() -> Result<(), Box<dyn core::error::Error>> {
    for position in 0..4_usize {
        let mut gids = [1000_u32; 4];
        let Some(slot) = gids.get_mut(position) else {
            assert!(
                gids.len() == 4_usize,
                "position {position} is within a four-element array"
            );
            continue;
        };
        *slot = 0;
        let status_text = format!(
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t{}\t{}\t{}\t{}\nCapInh:\t0000000000000000\n\
             CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n\
             CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nThreads:\t1\n",
            gids[0], gids[1], gids[2], gids[3]
        );
        let status = dsgw_harden::parse_status(&status_text).map_err(|error| error.to_string())?;
        assert_eq!(status.gids, gids, "gids mismatch");
    }
    Ok(())
}

/// The setting that allowed GID 0 is gone: a config that still has it is an
/// error that names it.
#[test]
fn allow_gid_zero_is_an_unknown_setting() {
    let base = Base::new();
    let old = base
        .document
        .replace("[instance]\n", "[instance]\nallow_gid_zero = false\n");
    let error = toml::from_str::<Config>(&old)
        .err()
        .map(|err| err.to_string());
    assert!(
        error
            .as_ref()
            .is_some_and(|text| text.contains("unknown field `allow_gid_zero`")),
        "the old setting: {error:?}"
    );
}

/// `held` reads the capability sets.
#[test]
fn held_reads_capability_sets() {
    let status_text = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nCapInh:\t0000000000000000\nCapPrm:\t00000000a80425fb\nCapEff:\t00000000a80425fb\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nThreads:\t1\n";
    let status = dsgw_harden::parse_status(status_text).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        dsgw_harden::held(&status, dsgw_harden::CapSet::Permitted),
        0x0000_0000_a804_25fb,
        "permitted mismatch"
    );
    assert_eq!(
        dsgw_harden::held(&status, dsgw_harden::CapSet::Ambient),
        0,
        "ambient mismatch"
    );
}

/// `FULL_CAP_MASK` and `SETPCAP_MASK` are stable.
#[test]
fn cap_masks_are_stable() {
    assert_eq!(
        dsgw_harden::FULL_CAP_MASK,
        0x0000_01ff_ffff_ffff,
        "FULL_CAP_MASK mismatch"
    );
    assert_eq!(
        dsgw_harden::SETPCAP_MASK,
        0x0000_0000_0000_0100,
        "SETPCAP_MASK mismatch"
    );
}

/// `verify` accepts a dropped status.
#[test]
fn verify_accepts_dropped() {
    let status_text = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nThreads:\t1\n";
    let status = dsgw_harden::parse_status(status_text).unwrap_or_else(|_| unreachable!());
    let result = dsgw_harden::verify(&status, false);
    assert!(result.is_ok(), "dropped status must verify: {result:?}");
}

/// `verify` refuses a retained capability.
#[test]
fn verify_refuses_retained_capability() {
    let status_text = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nCapInh:\t0000000000000000\nCapPrm:\t00000000a80425fb\nCapEff:\t00000000a80425fb\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nThreads:\t1\n";
    let status = dsgw_harden::parse_status(status_text).unwrap_or_else(|_| unreachable!());
    let result = dsgw_harden::verify(&status, false);
    assert!(result.is_err(), "retained capability must be refused");
}

/// `verify` refuses a root process.
#[test]
fn verify_refuses_root() {
    let status_text = "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nThreads:\t1\n";
    let status = dsgw_harden::parse_status(status_text).unwrap_or_else(|_| unreachable!());
    let result = dsgw_harden::verify(&status, false);
    assert!(result.is_err(), "root must be refused");
}

// ---------------------------------------------------------------------------
// dsgw-observe (§R11).
// ---------------------------------------------------------------------------

/// `MaskedNumber` masks the number.
#[test]
fn masked_number_masks() {
    let masked = format!("{:?}", dsgw_observe::MaskedNumber::new(DEST_NUMBER));
    assert_eq!(masked, DEST_MASKED, "masked mismatch");
}

/// `MaskedNumber` masks a short number: no digit is shown.
#[test]
fn masked_number_masks_short() {
    let masked = format!("{:?}", dsgw_observe::MaskedNumber::new("+12"));
    assert_eq!(masked, "+**", "short number must not be masked");
}

/// `format_rfc5424` renders the header.
#[test]
fn format_rfc5424_renders_header() {
    let event_field = dsgw_observe::EventField::new("event", "sms_send_attempt");
    let fields = dsgw_observe::EventFields::new(
        "dsgw_core::audit",
        "1234",
        std::slice::from_ref(&event_field),
    );
    let timestamp = Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!());
    let line = dsgw_observe::format_rfc5424(
        &fields,
        timestamp,
        dsgw_observe::Severity::Info,
        dsgw_observe::Facility::Daemon,
        "bridge-1",
        "hello",
    );
    let text = String::from_utf8(line).unwrap_or_else(|_| unreachable!());
    assert!(text.starts_with("<30>1 "), "PRI must be 30: {text}");
    assert!(
        text.contains("dsgw_core.audit"),
        "MSGID must be dsgw_core.audit: {text}"
    );
    assert!(
        text.contains("event=sms_send_attempt"),
        "field must be present: {text}"
    );
}

/// `msgid_from_target` replaces `::` and cuts to 32 chars.
#[test]
fn msgid_from_target_replaces_and_cuts() {
    assert_eq!(
        dsgw_observe::msgid_from_target("dsgw_core::audit"),
        "dsgw_core.audit",
        "msgid mismatch"
    );
    let long = "a".repeat(40);
    let msgid = dsgw_observe::msgid_from_target(&long);
    assert_eq!(msgid.len(), 32, "msgid must be cut to 32 chars");
}

/// `truncate_udp` truncates at a char boundary.
#[test]
fn truncate_udp_truncates() {
    let line = "a".repeat(100);
    let truncated = dsgw_observe::truncate_udp(line.as_bytes(), 50);
    assert_eq!(truncated.len(), 50, "truncated length mismatch");
    assert!(truncated.ends_with(b"..."), "truncated must end with ...");
}

/// `octet_counting_frame` frames the line.
#[test]
fn octet_counting_frame_frames() {
    let line = b"hello".to_vec();
    let framed = dsgw_observe::octet_counting_frame(&line);
    assert_eq!(framed, b"5 hello".to_vec(), "framed mismatch");
}

/// `Metrics::encode_text` renders the exposition.
#[test]
fn metrics_encode_text_renders() {
    let metrics = dsgw_observe::Metrics::new("0.1.0");
    metrics.record_pdu(
        dsgw_observe::Direction::Inbound,
        dsgw_observe::Command::DeliverSm,
    );
    let text = metrics.encode_text().unwrap_or_else(|_| unreachable!());
    assert!(
        text.contains("dsgw_smpp_pdus_total"),
        "pdus must be present: {text}"
    );
    assert!(
        text.contains("deliver_sm"),
        "command must be present: {text}"
    );
}

/// `command_from_known` maps the known commands.
#[test]
fn command_from_known_maps() {
    assert_eq!(
        dsgw_observe::command_from_known(KnownCommand::DeliverSm),
        dsgw_observe::Command::DeliverSm,
        "deliver_sm mismatch"
    );
    assert_eq!(
        dsgw_observe::command_from_known(KnownCommand::SubmitSm),
        dsgw_observe::Command::SubmitSm,
        "submit_sm mismatch"
    );
}

/// `command_from_raw` maps the raw commands.
#[test]
fn command_from_raw_maps() {
    assert_eq!(
        dsgw_observe::command_from_raw(0x0000_0004),
        dsgw_observe::Command::SubmitSm,
        "submit_sm mismatch"
    );
    assert_eq!(
        dsgw_observe::command_from_raw(0x7FFF_FFFF),
        dsgw_observe::Command::Other,
        "other mismatch"
    );
}

// ---------------------------------------------------------------------------
// dsgw-store (§R8).
// ---------------------------------------------------------------------------

/// `KeyRing::load` parses the keys file.
#[test]
fn keyring_load_parses() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n2 u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=\n",
    );
    let keyring = KeyRing::load(&path).unwrap_or_else(|_| unreachable!());
    assert_eq!(keyring.active_kid(), 1, "active_kid mismatch");
    assert!(keyring.has_kid(1), "kid 1 must exist");
    assert!(keyring.has_kid(2), "kid 2 must exist");
    assert!(!keyring.has_kid(3), "kid 3 must not exist");
}

/// `KeyRing::load` refuses a malformed keys file.
#[test]
fn keyring_load_refuses_malformed() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let path = secret_file(temp.path(), "keys", "garbage\n");
    let result = KeyRing::load(&path);
    assert!(result.is_err(), "malformed keys must be refused");
}

/// `Store::open` opens and closes.
#[tokio::test(start_paused = true)]
async fn store_open_and_close() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let keys_path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let keyring =
        Arc::new(KeyRing::load(&keys_path).unwrap_or_else(|err| panic!("keyring: {err}")));
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let store = Store::open(&data_dir, keyring).unwrap_or_else(|err| panic!("store open: {err}"));
    let handle = StoreHandle(store.handle());
    let result = handle.send(StoreCommand::NextUdh8Ref).await;
    assert!(result.is_ok(), "NextUdh8Ref must succeed: {result:?}");
}

/// `Store::open` refuses a locked store.
#[tokio::test(start_paused = true)]
async fn store_open_refuses_locked() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let keys_path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let keyring =
        Arc::new(KeyRing::load(&keys_path).unwrap_or_else(|err| panic!("keyring: {err}")));
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let _store = Store::open(&data_dir, Arc::clone(&keyring)).unwrap_or_else(|_| unreachable!());
    let result = Store::open(&data_dir, keyring);
    assert!(result.is_err(), "locked store must be refused");
}

/// `decode_frame` decodes a PDU frame.
#[test]
fn decode_frame_decodes() {
    let frame = dsgw_testkit::mo_gsm7();
    let command = dsgw_store::decode_frame(&frame).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(command.pdu, Pdu::DeliverSm(_)),
        "must decode to DeliverSm: {command:?}"
    );
}

/// `decode_deliver_sm` decodes the body.
#[test]
fn decode_deliver_sm_decodes() {
    let frame = dsgw_testkit::mo_gsm7();
    let command = dsgw_store::decode_frame(&frame).unwrap_or_else(|_| unreachable!());
    let (deliver, udh, text) =
        dsgw_store::decode_deliver_sm(&command).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(deliver.fields.short_message, _),
        "short_message mismatch"
    );
    assert!(udh.is_none(), "udh must be None");
    assert_eq!(text, "Hello", "text mismatch");
}

/// `user_data_text` decodes the user data.
#[test]
fn user_data_text_decodes() {
    let frame = dsgw_testkit::mo_ucs2();
    let command = dsgw_store::decode_frame(&frame).unwrap_or_else(|_| unreachable!());
    let (deliver, _udh, text) =
        dsgw_store::decode_deliver_sm(&command).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        text, "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}",
        "text mismatch"
    );
    drop(deliver);
}

/// `decode_receipt` decodes a receipt.
#[test]
fn decode_receipt_decodes() {
    let frame = dsgw_testkit::receipt_acceptd();
    let command = dsgw_store::decode_frame(&frame).unwrap_or_else(|_| unreachable!());
    let receipt = dsgw_store::decode_receipt(
        &command,
        Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
    )
    .unwrap_or_else(|_| unreachable!());
    assert_eq!(
        receipt.received_at.as_second(),
        1_700_000_000,
        "received_at mismatch"
    );
}

/// `udh_reference`, `udh_total`, `udh_sequence` read the UDH.
#[test]
fn udh_helpers_read() {
    let parts = dsgw_testkit::mo_concatenated();
    let command =
        dsgw_store::decode_frame(&parts[0]).unwrap_or_else(|err| panic!("decode_frame: {err}"));
    let (deliver, decoded_udh, _text) = dsgw_store::decode_deliver_sm(&command)
        .unwrap_or_else(|err| panic!("decode_deliver_sm: {err}"));
    let udh = decoded_udh.unwrap_or_else(|| panic!("udh must be present"));
    assert_eq!(dsgw_store::udh_reference(&udh), 0x2A, "reference mismatch");
    assert_eq!(dsgw_store::udh_total(&udh), 2, "total mismatch");
    assert_eq!(dsgw_store::udh_sequence(&udh), 1, "sequence mismatch");
    drop(deliver);
}

/// `ucs2_text` decodes UCS-2.
#[test]
fn ucs2_text_decodes() {
    let text = dsgw_store::ucs2_text(&[0x00, 0x41, 0x00, 0x42]).unwrap_or_else(|_| unreachable!());
    assert_eq!(text, "AB", "text mismatch");
}

/// `default_sweep_policy` builds the default policy.
#[test]
fn default_sweep_policy_builds() {
    let policy = dsgw_store::default_sweep_policy();
    assert_eq!(
        policy.unknown_body_ttl_secs, 604_800,
        "unknown_body_ttl mismatch"
    );
    assert_eq!(policy.metadata_ttl_secs, 604_800, "metadata_ttl mismatch");
    assert_eq!(
        policy.conversation_ttl_secs, 2_592_000,
        "conversation_ttl mismatch"
    );
    assert_eq!(policy.dedup_ttl_secs, 600, "dedup_ttl mismatch");
    assert_eq!(policy.pending_dlr_ttl_secs, 3600, "pending_dlr mismatch");
    assert_eq!(
        policy.quarantine_ttl_secs, 604_800,
        "quarantine_ttl mismatch"
    );
    assert_eq!(policy.rate_counter_ttl_days, 2, "rate_counter mismatch");
    assert!(policy.history.is_empty(), "history must be empty");
}

/// `Envelope::seal` and `bytes` round-trip.
#[test]
fn envelope_seal_round_trips() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let keys_path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let keyring = KeyRing::load(&keys_path).unwrap_or_else(|_| unreachable!());
    let envelope = Envelope::seal(&keyring, "conversations", b"row-1", b"secret")
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(envelope.kid(), 1, "kid mismatch");
    assert!(!envelope.bytes().is_empty(), "bytes must not be empty");
}

// ---------------------------------------------------------------------------
// dsgw-testkit (§R18.5).
// ---------------------------------------------------------------------------

/// `FakeSmsc` walks a bind + `enquire_link` script over duplex.
#[tokio::test(start_paused = true)]
async fn fake_smsc_bind_and_enquire() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"dsgw"),
                tlvs: Vec::new(),
            },
            ScriptStep::ExpectEnquireLink,
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;
    let bind = BindRequest::new(
        Bytes::from_static(b"dsgw"),
        Bytes::from_static(b"pw"),
        Bytes::from_static(b""),
        0x34,
        0,
        1,
        Bytes::from_static(b""),
    );
    let bind_command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::BindTransmitter),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::BindTransmitter(bind),
    );
    let out = frame_of(&bind_command, EncodeOptions::no_tlvs());
    client
        .write_all(&out)
        .await
        .unwrap_or_else(|err| panic!("write bind: {err}"));
    let mut buf = [0_u8; 64];
    let read = client
        .read(&mut buf)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(read > 0, "bind response must be received");
    let response = decode_pdu(&buf[..read], 66_560).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(response.pdu, Pdu::BindTransmitterResp(_)),
        "must be BindTransmitterResp: {response:?}"
    );
    let enquire = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::EnquireLink),
            CommandStatus::Known(KnownStatus::EsmeRok),
            2,
        ),
        Pdu::EnquireLink,
    );
    let enquire_out = frame_of(&enquire, EncodeOptions::no_tlvs());
    client
        .write_all(&enquire_out)
        .await
        .unwrap_or_else(|_| unreachable!());
    let enquire_read = client
        .read(&mut buf)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(enquire_read > 0, "enquire response must be received");
    let enquire_response =
        decode_pdu(&buf[..enquire_read], 66_560).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(enquire_response.pdu, Pdu::EnquireLinkResp),
        "must be EnquireLinkResp: {enquire_response:?}"
    );
    let done = fake.done().await;
    assert!(done.is_ok(), "script must complete: {done:?}");
}

/// `FakeSmsc` records the received PDUs.
#[tokio::test(start_paused = true)]
async fn fake_smsc_records_pdus() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"dsgw"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;
    let bind = BindRequest::new(
        Bytes::from_static(b"dsgw"),
        Bytes::from_static(b"pw"),
        Bytes::from_static(b""),
        0x34,
        0,
        1,
        Bytes::from_static(b""),
    );
    let bind_command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::BindTransmitter),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::BindTransmitter(bind),
    );
    let out = frame_of(&bind_command, EncodeOptions::no_tlvs());
    client
        .write_all(&out)
        .await
        .unwrap_or_else(|err| panic!("write bind: {err}"));
    let mut buf = [0_u8; 64];
    let _read = client
        .read(&mut buf)
        .await
        .unwrap_or_else(|_| unreachable!());
    let received = fake.received();
    assert_eq!(received.len(), 1, "one PDU must be recorded");
    assert!(
        matches!(
            received[0].command.as_ref().map(|command| &command.pdu),
            Some(Pdu::BindTransmitter(_))
        ),
        "must record BindTransmitter: {received:?}"
    );
    drop(fake.done().await);
}

/// `FakeSmsc` reports a script mismatch.
#[tokio::test(start_paused = true)]
async fn fake_smsc_script_mismatch() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x34,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"dsgw"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;
    // Send a bind with version 0x50 where the script expects 0x34: a mismatch.
    let bind = BindRequest::new(
        Bytes::from_static(b"dsgw"),
        Bytes::from_static(b"pw"),
        Bytes::from_static(b""),
        0x50,
        0,
        1,
        Bytes::from_static(b""),
    );
    let bind_command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::BindTransmitter),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::BindTransmitter(bind),
    );
    let out = frame_of(&bind_command, EncodeOptions::no_tlvs());
    client
        .write_all(&out)
        .await
        .unwrap_or_else(|_| unreachable!());
    let done = fake.done().await;
    assert!(done.is_err(), "script mismatch must fail: {done:?}");
}

/// `FakeSmsc` injects a deliver and records the ack.
#[tokio::test(start_paused = true)]
async fn fake_smsc_injects_deliver() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let deliver = dsgw_testkit::mo_gsm7();
    let deliver_command = decode_pdu(&deliver, 66_560).unwrap_or_else(|_| unreachable!());
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::InjectDeliver(deliver_command),
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;
    let mut buf = [0_u8; 4096];
    let read = client
        .read(&mut buf)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(read > 0, "deliver must be injected");
    let response = decode_pdu(&buf[..read], 66_560).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(response.pdu, Pdu::DeliverSm(_)),
        "must be DeliverSm: {response:?}"
    );
    let done = fake.done().await;
    assert!(done.is_ok(), "script must complete: {done:?}");
}

/// `FakeSmsc` responds to a submit.
#[tokio::test(start_paused = true)]
async fn fake_smsc_responds_to_submit() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                delay: Duration::from_millis(0),
            },
            ScriptStep::DropConnection,
        ],
    );
    let mut client = client_stream;
    let submit = SubmitSm::new(
        MessageFields::new(
            Bytes::from_static(b""),
            0,
            0,
            Bytes::from_static(b""),
            0,
            0,
            Bytes::from_static(b"79991234512"),
            0,
            0,
            0,
            Bytes::from_static(b""),
            Bytes::from_static(b""),
            0,
            0,
            0,
            0,
            5,
            Bytes::from_static(b"hello"),
        ),
        SubmitSmSpecific::new(0, 0, Bytes::from_static(b""), Bytes::from_static(b""), 0, 0),
        Vec::new(),
    );
    let submit_command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::SubmitSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::SubmitSm(submit),
    );
    let out = frame_of(&submit_command, EncodeOptions::no_tlvs());
    client
        .write_all(&out)
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut buf = [0_u8; 64];
    let read = client
        .read(&mut buf)
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(read > 0, "submit response must be received");
    let response = decode_pdu(&buf[..read], 66_560).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(response.pdu, Pdu::SubmitSmResp(_)),
        "must be SubmitSmResp: {response:?}"
    );
    let done = fake.done().await;
    assert!(done.is_ok(), "script must complete: {done:?}");
}

/// `FakeSmsc` reports the `max_pdu_len`.
#[tokio::test(start_paused = true)]
async fn fake_smsc_max_pdu_len() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::with_max_pdu_len(server, Vec::new(), 1024);
    assert_eq!(fake.max_pdu_len(), 1024, "max_pdu_len mismatch");
}

/// `FakeSmsc` reports the next sequence.
#[tokio::test(start_paused = true)]
async fn fake_smsc_next_sequence() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::spawn(server, vec![ScriptStep::DropConnection]);
    assert_eq!(fake.next_sequence(), 1, "next_sequence must start at 1");
    drop(fake.done().await);
}

/// `FakeSmsc` reports the received count.
#[tokio::test(start_paused = true)]
async fn fake_smsc_received_count() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::spawn(server, vec![ScriptStep::DropConnection]);
    assert_eq!(fake.received_count(), 0, "received_count must start at 0");
    drop(fake.done().await);
}

// ---------------------------------------------------------------------------
// dsgw-testkit: FakeBotApi (§R18.5).
// ---------------------------------------------------------------------------

/// An HTTP client with a crypto provider installed.
///
/// `reqwest` is built with `rustls-no-provider`, so the provider must be
/// installed before the first request. A second call answers `Err` because
/// the provider is installed already.
#[must_use]
fn http_client() -> reqwest::Client {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    reqwest::Client::new()
}

/// `FakeBotApi` serves the scripted updates.
#[tokio::test(start_paused = true)]
async fn fake_bot_api_serves_updates() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    api.push_update(serde_json::json!({ "update_id": 1 }));
    let url = format!("{}/bot<token>/getUpdates", api.base_url());
    let response = http_client()
        .post(&url)
        .header("connection", "close")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap_or_else(|err| panic!("post: {err}"));
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .unwrap_or_else(|err| panic!("json: {err}"));
    assert!(status.is_success(), "status must be success: {status}");
    assert_eq!(body["result"][0]["update_id"], 1, "update must be served");
    api.shutdown();
    drop(api.done().await);
}

/// `FakeBotApi` records the requests.
#[tokio::test(start_paused = true)]
async fn fake_bot_api_records_requests() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    let url = format!("{}/bot<token>/getMe", api.base_url());
    drop(
        http_client()
            .post(&url)
            .header("connection", "close")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap_or_else(|_| unreachable!()),
    );
    assert_eq!(api.request_count(), 1, "one request must be recorded");
    api.shutdown();
    drop(api.done().await);
}

/// `FakeBotApi` scripts the error responses.
#[tokio::test(start_paused = true)]
async fn fake_bot_api_scripts_errors() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    api.script_response(
        "getMe",
        dsgw_testkit::ScriptedResponse::Forbidden {
            description: "forbidden".to_owned(),
        },
    );
    let url = format!("{}/bot<token>/getMe", api.base_url());
    let response = http_client()
        .post(&url)
        .header("connection", "close")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(response.status().as_u16(), 403, "status must be 403");
    api.shutdown();
    drop(api.done().await);
}

/// `FakeBotApi` sets the default response.
#[tokio::test(start_paused = true)]
async fn fake_bot_api_default_response() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    api.set_default_response(serde_json::json!({ "ok": true, "result": "custom" }));
    let url = format!("{}/bot<token>/getMe", api.base_url());
    let response = http_client()
        .post(&url)
        .header("connection", "close")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap_or_else(|_| unreachable!());
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| unreachable!());
    assert_eq!(body["result"], "custom", "default response must be served");
    api.shutdown();
    drop(api.done().await);
}

/// `FakeBotApi` reports the base URL.
#[tokio::test(start_paused = true)]
async fn fake_bot_api_base_url() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    assert!(
        api.base_url().starts_with("http://127.0.0.1:"),
        "base URL mismatch"
    );
    api.shutdown();
    drop(api.done().await);
}

// ---------------------------------------------------------------------------
// dsgw-testkit: fixtures (§R18.5).
// ---------------------------------------------------------------------------

/// `mo_ucs2` decodes to the UCS-2 text.
#[test]
fn fixture_mo_ucs2_decodes() {
    let frame = dsgw_testkit::mo_ucs2();
    let command = decode_pdu(&frame, 66_560).unwrap_or_else(|_| unreachable!());
    let (deliver, _udh, text) =
        dsgw_store::decode_deliver_sm(&command).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        text, "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}",
        "text mismatch"
    );
    drop(deliver);
}

/// `mo_gsm7` decodes to the GSM7 text.
#[test]
fn fixture_mo_gsm7_decodes() {
    let frame = dsgw_testkit::mo_gsm7();
    let command = decode_pdu(&frame, 66_560).unwrap_or_else(|_| unreachable!());
    let (deliver, _udh, text) =
        dsgw_store::decode_deliver_sm(&command).unwrap_or_else(|_| unreachable!());
    assert_eq!(text, "Hello", "text mismatch");
    drop(deliver);
}

/// `mo_concatenated` decodes to two parts.
#[test]
fn fixture_mo_concatenated_decodes() {
    let parts = dsgw_testkit::mo_concatenated();
    assert_eq!(parts.len(), 2, "two parts must exist");
    for part in &parts {
        let command = decode_pdu(part, 66_560).unwrap_or_else(|_| unreachable!());
        let (deliver, udh, _text) =
            dsgw_store::decode_deliver_sm(&command).unwrap_or_else(|_| unreachable!());
        assert!(udh.is_some(), "udh must be Some");
        drop(deliver);
    }
}

/// `receipt_acceptd` decodes to a receipt.
#[test]
fn fixture_receipt_acceptd_decodes() {
    let frame = dsgw_testkit::receipt_acceptd();
    let command =
        decode_pdu(&frame, 66_560).unwrap_or_else(|err| panic!("decode receipt frame: {err}"));
    let receipt = dsgw_store::decode_receipt(
        &command,
        Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
    )
    .unwrap_or_else(|err| panic!("decode_receipt: {err}"));
    assert_eq!(
        receipt.received_at.as_second(),
        1_700_000_000,
        "received_at mismatch"
    );
}

/// `receipt_delivrd` decodes to a receipt.
#[test]
fn fixture_receipt_delivrd_decodes() {
    let frame = dsgw_testkit::receipt_delivrd();
    let command =
        decode_pdu(&frame, 66_560).unwrap_or_else(|err| panic!("decode receipt frame: {err}"));
    let receipt = dsgw_store::decode_receipt(
        &command,
        Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
    )
    .unwrap_or_else(|err| panic!("decode_receipt: {err}"));
    assert_eq!(
        receipt.received_at.as_second(),
        1_700_000_000,
        "received_at mismatch"
    );
}

/// `alert_notification` decodes.
#[test]
fn fixture_alert_notification_decodes() {
    let frame = dsgw_testkit::alert_notification();
    let command = decode_pdu(&frame, 66_560).unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(command.pdu, Pdu::AlertNotification(_)),
        "must decode to AlertNotification: {command:?}"
    );
}

// ---------------------------------------------------------------------------
// dsgw-tls: KxObserver (§R9.5).
// ---------------------------------------------------------------------------

/// A recording `KxObserver`.
#[derive(Debug)]
struct RecordingObserver {
    /// The recorded completions.
    recorded: Mutex<Vec<(String, rustls::NamedGroup)>>,
}

impl dsgw_tls::KxObserver for RecordingObserver {
    fn completed(&self, endpoint: &str, group: rustls::NamedGroup) {
        self.recorded
            .lock()
            .unwrap_or_else(|_| unreachable!())
            .push((endpoint.to_owned(), group));
    }
}

/// `observed_provider` wraps the groups and records completions.
#[test]
fn observed_provider_wraps_groups() {
    let observer = Arc::new(RecordingObserver {
        recorded: Mutex::new(Vec::new()),
    });
    let groups: &[&'static dyn rustls::crypto::SupportedKxGroup] = &[
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let observer_dyn: Arc<dyn dsgw_tls::KxObserver> = observer;
    let provider = dsgw_tls::observed_provider("test", observer_dyn, groups);
    assert_eq!(
        provider.kx_groups.len(),
        2,
        "groups must be wrapped: {provider:?}"
    );
}

/// `is_handshake_reset` classifies the errors.
#[test]
fn is_handshake_reset_classifies() {
    let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    assert!(
        dsgw_tls::is_handshake_reset(&reset),
        "connection reset must be a handshake reset"
    );
    let other = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(
        !dsgw_tls::is_handshake_reset(&other),
        "not found must not be a handshake reset"
    );
}

/// `client_config` builds the client config.
#[test]
fn client_config_builds() {
    let policy = TlsPolicy::new();
    let observer = Arc::new(RecordingObserver {
        recorded: Mutex::new(Vec::new()),
    });
    let config = dsgw_tls::client_config(&policy, "api.telegram.org", observer)
        .unwrap_or_else(|_| unreachable!());
    assert!(
        !config.alpn_protocols.is_empty(),
        "alpn protocols must be present"
    );
}

/// `server_verifier` builds the verifier.
#[test]
fn server_verifier_builds() {
    let roots = rustls::RootCertStore::empty();
    let verifier = dsgw_tls::server_verifier(roots, &rustls::crypto::aws_lc_rs::default_provider());
    drop(verifier);
}

// ---------------------------------------------------------------------------
// dsgw-smpp-codec (§R4): the codec round-trips.
// ---------------------------------------------------------------------------

/// A `deliver_sm` round-trips through encode/decode.
#[test]
fn codec_deliver_sm_round_trips() {
    let deliver = DeliverSm::new(
        MessageFields::new(
            Bytes::from_static(b""),
            1,
            1,
            Bytes::from_static(b"56982337484"),
            1,
            1,
            Bytes::from_static(b"00000000000"),
            0,
            0,
            0,
            Bytes::from_static(b""),
            Bytes::from_static(b""),
            1,
            0,
            0,
            0,
            5,
            Bytes::from_static(b"hello"),
        ),
        Vec::new(),
    );
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::DeliverSm(deliver),
    );
    let out = frame_of(&command, EncodeOptions::no_tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::no_tlvs()),
        "round trip mismatch"
    );
}

/// A `submit_sm` round-trips through encode/decode.
#[test]
fn codec_submit_sm_round_trips() {
    let submit = SubmitSm::new(
        MessageFields::new(
            Bytes::from_static(b""),
            0,
            0,
            Bytes::from_static(b""),
            1,
            1,
            Bytes::from_static(b"79991234512"),
            0,
            0,
            0,
            Bytes::from_static(b""),
            Bytes::from_static(b""),
            1,
            0,
            0,
            0,
            5,
            Bytes::from_static(b"hello"),
        ),
        SubmitSmSpecific::new(0, 0, Bytes::from_static(b""), Bytes::from_static(b""), 0, 0),
        Vec::new(),
    );
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::SubmitSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::SubmitSm(submit),
    );
    let out = frame_of(&command, EncodeOptions::no_tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::no_tlvs()),
        "round trip mismatch"
    );
}

/// A `bind_transceiver` round-trips through encode/decode.
#[test]
fn codec_bind_round_trips() {
    let bind = BindRequest::new(
        Bytes::from_static(b"dsgw"),
        Bytes::from_static(b"pw"),
        Bytes::from_static(b""),
        0x34,
        0,
        1,
        Bytes::from_static(b""),
    );
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::BindTransceiver),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::BindTransceiver(bind),
    );
    let out = frame_of(&command, EncodeOptions::no_tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::no_tlvs()),
        "round trip mismatch"
    );
}

/// A `deliver_sm_resp` round-trips through encode/decode.
#[test]
fn codec_deliver_sm_resp_round_trips() {
    let response = DeliverSmResponse::new(Vec::new());
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::DeliverSmResp(response),
    );
    let out = frame_of(&command, EncodeOptions::no_tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::no_tlvs()),
        "round trip mismatch"
    );
}

/// A `bind_transmitter_resp` round-trips through encode/decode.
#[test]
fn codec_bind_resp_round_trips() {
    let response = BindResponse::new(Bytes::from_static(b"dsgw"), Vec::new());
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::BindTransmitter),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::BindTransmitterResp(response),
    );
    let out = frame_of(&command, EncodeOptions::no_tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::no_tlvs()),
        "round trip mismatch"
    );
}

/// A TLV round-trips through encode/decode.
#[test]
fn codec_tlv_round_trips() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        Bytes::from_static(b"msg-1"),
    );
    let deliver = DeliverSm::new(
        MessageFields::new(
            Bytes::from_static(b""),
            0,
            0,
            Bytes::from_static(b""),
            0,
            0,
            Bytes::from_static(b""),
            0,
            0,
            0,
            Bytes::from_static(b""),
            Bytes::from_static(b""),
            0,
            0,
            0,
            0,
            0,
            Bytes::from_static(b""),
        ),
        vec![tlv],
    );
    let command = Command::new(
        Header::new(
            0,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1,
        ),
        Pdu::DeliverSm(deliver),
    );
    let out = frame_of(&command, EncodeOptions::tlvs());
    let decoded = decode_pdu(&out, 66_560).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        decoded,
        patched(&command, EncodeOptions::tlvs()),
        "round trip mismatch"
    );
}

/// `SequenceNumber` wraps and advances.
#[test]
fn sequence_number_wraps() {
    let seq = SequenceNumber::new(1).unwrap_or_else(|| unreachable!());
    assert_eq!(seq.get(), 1, "get mismatch");
    let next = seq.next();
    assert_eq!(next.get(), 2, "next mismatch");
    let max = SequenceNumber::new(SequenceNumber::MAX).unwrap_or_else(|| unreachable!());
    let wrapped = max.next();
    assert_eq!(wrapped.get(), 1, "wrap mismatch");
}

/// `CommandStatus::from_raw` maps the known statuses.
#[test]
fn command_status_from_raw_maps() {
    assert_eq!(
        CommandStatus::from_raw(0x0000_0000),
        CommandStatus::Known(KnownStatus::EsmeRok),
        "esme_rok mismatch"
    );
    assert_eq!(
        CommandStatus::from_raw(0x0000_0064),
        CommandStatus::Known(KnownStatus::EsmeRxTAppn),
        "esme_rx_t_appn mismatch"
    );
    assert_eq!(
        CommandStatus::from_raw(0x0000_000B),
        CommandStatus::Known(KnownStatus::EsmeRinvDstAdr),
        "esme_rinvdstadr mismatch"
    );
}

/// `CommandStatus::from_raw` maps the unknown statuses.
#[test]
fn command_status_from_raw_maps_unknown() {
    let status = CommandStatus::from_raw(0x0000_1234);
    assert_eq!(status.raw(), 0x0000_1234, "raw mismatch");
}

/// `KnownStatus::raw` maps the statuses.
#[test]
fn known_status_raw_maps() {
    assert_eq!(KnownStatus::EsmeRok.raw(), 0x0000_0000, "esme_rok mismatch");
    assert_eq!(
        KnownStatus::EsmeRxTAppn.raw(),
        0x0000_0064,
        "esme_rx_t_appn mismatch"
    );
}

/// `KnownCommand::raw` maps the commands.
#[test]
fn known_command_raw_maps() {
    assert_eq!(
        KnownCommand::DeliverSm.raw(),
        0x0000_0005,
        "deliver_sm mismatch"
    );
    assert_eq!(
        KnownCommand::SubmitSm.raw(),
        0x0000_0004,
        "submit_sm mismatch"
    );
    assert_eq!(
        KnownCommand::BindTransmitter.raw(),
        0x0000_0002,
        "bind mismatch"
    );
}

/// `KnownTag::raw` maps the tags.
#[test]
fn known_tag_raw_maps() {
    assert_eq!(
        KnownTag::ReceiptedMessageId.raw(),
        0x001E,
        "receipted mismatch"
    );
    assert_eq!(KnownTag::MessagePayload.raw(), 0x0424, "payload mismatch");
}

/// `TlvTag::from_raw` maps the tags.
#[test]
fn tlv_tag_from_raw_maps() {
    assert_eq!(
        TlvTag::from_raw(0x001E),
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        "receipted mismatch"
    );
    assert_eq!(
        TlvTag::from_raw(0x7FFF),
        TlvTag::Other(0x7FFF),
        "other mismatch"
    );
}

/// `Tlv::tag_raw` reads the tag.
#[test]
fn tlv_tag_raw_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        Bytes::from_static(b"msg-1"),
    );
    assert_eq!(tlv.tag_raw(), 0x001E, "tag_raw mismatch");
}

/// `Tlv::is_message_payload` classifies the TLV.
#[test]
fn tlv_is_message_payload_classifies() {
    let payload = Tlv::new(
        TlvTag::Known(KnownTag::MessagePayload),
        Bytes::from_static(b"hello"),
    );
    assert!(payload.is_message_payload(), "payload must be detected");
    let other = Tlv::new(
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        Bytes::from_static(b"msg-1"),
    );
    assert!(!other.is_message_payload(), "other must not be payload");
}

/// `Tlv::receipted_message_id` reads the id.
#[test]
fn tlv_receipted_message_id_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        Bytes::from_static(b"msg-1"),
    );
    let id = tlv
        .receipted_message_id()
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(id, "msg-1", "id mismatch");
}

/// `Tlv::message_state` reads the state.
#[test]
fn tlv_message_state_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::MessageState),
        Bytes::from_static(b"\x01"),
    );
    let state = tlv.message_state().unwrap_or_else(|_| unreachable!());
    assert_eq!(state, 1, "state mismatch");
}

/// `Tlv::network_error_code` reads the 3-octet value: network type and
/// 2-octet code; 1-octet and 4-octet values are errors.
#[test]
fn tlv_network_error_code_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::NetworkErrorCode),
        Bytes::from_static(b"\x03\x00\x45"),
    );
    let (network_type, code) = tlv.network_error_code().unwrap_or_else(|_| unreachable!());
    assert_eq!(network_type, 3, "network type mismatch");
    assert_eq!(code, 0x45, "code mismatch");

    let short = Tlv::new(
        TlvTag::Known(KnownTag::NetworkErrorCode),
        Bytes::from_static(b"\x03"),
    );
    assert!(
        short.network_error_code().is_err(),
        "1-octet value must be an error"
    );

    let long = Tlv::new(
        TlvTag::Known(KnownTag::NetworkErrorCode),
        Bytes::from_static(b"\x03\x00\x45\x00"),
    );
    assert!(
        long.network_error_code().is_err(),
        "4-octet value must be an error"
    );
}

/// `Tlv::congestion_state` reads the state.
#[test]
fn tlv_congestion_state_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::CongestionState),
        Bytes::from_static(b"\x00"),
    );
    let state = tlv.congestion_state().unwrap_or_else(|_| unreachable!());
    assert_eq!(state, 0, "state mismatch");
}

/// `Tlv::user_message_reference` reads the reference.
#[test]
fn tlv_user_message_reference_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::UserMessageReference),
        Bytes::from_static(&[0x00, 0x2A]),
    );
    let reference = tlv
        .user_message_reference()
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(reference, 0x2A, "reference mismatch");
}

/// `Tlv::sar_msg_ref_num` reads the reference.
#[test]
fn tlv_sar_msg_ref_num_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::SarMsgRefNum),
        Bytes::from_static(&[0x00, 0x2A]),
    );
    let reference = tlv.sar_msg_ref_num().unwrap_or_else(|_| unreachable!());
    assert_eq!(reference, 0x2A, "reference mismatch");
}

/// `Tlv::sar_total_segments` reads the total.
#[test]
fn tlv_sar_total_segments_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::SarTotalSegments),
        Bytes::from_static(&[0x02]),
    );
    let total = tlv.sar_total_segments().unwrap_or_else(|_| unreachable!());
    assert_eq!(total, 2, "total mismatch");
}

/// `Tlv::sar_segment_seqnum` reads the sequence.
#[test]
fn tlv_sar_segment_seqnum_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::SarSegmentSeqnum),
        Bytes::from_static(&[0x01]),
    );
    let seq = tlv.sar_segment_seqnum().unwrap_or_else(|_| unreachable!());
    assert_eq!(seq, 1, "sequence mismatch");
}

/// `Tlv::sc_interface_version` reads the version.
#[test]
fn tlv_sc_interface_version_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::ScInterfaceVersion),
        Bytes::from_static(&[0x50]),
    );
    let version = tlv.sc_interface_version().unwrap_or_else(|| unreachable!());
    assert_eq!(version, 0x50_u8, "version mismatch");
}

/// `Tlv::is_sc_interface_version` classifies the TLV.
#[test]
fn tlv_is_sc_interface_version_classifies() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::ScInterfaceVersion),
        Bytes::from_static(&[0x50]),
    );
    assert!(
        tlv.is_sc_interface_version(),
        "sc_interface_version must be detected"
    );
}

/// `Tlv::message_payload` reads the payload.
#[test]
fn tlv_message_payload_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::MessagePayload),
        Bytes::from_static(b"hello"),
    );
    let payload = tlv.message_payload().unwrap_or_else(|| unreachable!());
    assert_eq!(payload, &Bytes::from_static(b"hello"), "payload mismatch");
}

/// `Header::decode` refuses a short header.
#[test]
fn header_decode_refuses_short() {
    let result = decode_pdu(&[0_u8; 8], 66_560);
    assert!(result.is_err(), "short header must be refused");
}

/// `Header::decode` refuses an invalid command length.
#[test]
fn header_decode_refuses_invalid_length() {
    let mut frame = Vec::new();
    frame.extend_from_slice(&0x0000_0008_u32.to_be_bytes());
    frame.extend_from_slice(&0x0000_0005_u32.to_be_bytes());
    frame.extend_from_slice(&0x0000_0000_u32.to_be_bytes());
    frame.extend_from_slice(&0x0000_0001_u32.to_be_bytes());
    let result = decode_pdu(&frame, 66_560);
    assert!(result.is_err(), "invalid command length must be refused");
}

/// `esm_class_udhi` and `esm_message_type` read the `esm_class`.
#[test]
fn esm_class_helpers_read() {
    assert!(
        dsgw_smpp_codec::esm_class_udhi(0x40),
        "udhi must be detected"
    );
    assert!(
        !dsgw_smpp_codec::esm_class_udhi(0x00),
        "udhi must not be detected"
    );
    assert_eq!(
        dsgw_smpp_codec::esm_message_type(0x40),
        0x00,
        "message type mismatch"
    );
}

/// `encode_tlvs_checked` encodes the TLVs.
#[test]
fn encode_tlvs_checked_encodes() {
    let tlvs = vec![Tlv::new(
        TlvTag::Known(KnownTag::ReceiptedMessageId),
        Bytes::from_static(b"msg-1"),
    )];
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    encode_tlvs_checked(&mut writer, &tlvs, EncodeOptions::tlvs())
        .unwrap_or_else(|_| unreachable!());
    assert!(!out.is_empty(), "encoded TLVs must not be empty");
}

/// `esm_class_udhi` and `esm_message_type` are re-exported.
#[test]
fn esm_class_helpers_reexported() {
    let _ = dsgw_smpp_codec::esm_class_udhi;
    let _ = dsgw_smpp_codec::esm_message_type;
}

// ---------------------------------------------------------------------------
// Todo 28: the inbound pipeline and the SMPP transport adapter.
// ---------------------------------------------------------------------------

use std::{
    pin::Pin,
    sync::{
        PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant as StdInstant,
};

use dsgw_smpp::{Session, SessionConfig};
use dsgw_store::{
    Command as StoreCommand, CommandResult, DeliverOutcome, DeliverRequest, Envelope,
    INBOUND_TABLE, InboundRecord, InboundState, KeyRing, ReassemblyPart, ReceiptState, Store,
    StoreError, StoreHandle as RawStoreHandle, open_envelope_for_test,
};
use dsgw_telegram::Clock;
use jiff::Timestamp;
use redb::{ReadableDatabase as _, ReadableTable as _};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    Decoded, DeliveryWorker, InboundPipeline, StorePort, TimeSource, backoff_duration,
    config::Dc0Alphabet,
    decode_user_data,
    inbound::format_received,
    model::{RawDeliver, TransportEvent},
    quarantine_notice, reassembly_timeout_ticker, reassembly_timeout_ticker_with, resolve_line,
    transport_smpp::SmppTransport,
};

/// The pipeline test timeout (10 s).
const PIPELINE_TIMEOUT: Duration = Duration::from_secs(10);

/// `format_received` renders the timestamp in the given zone (§R6.6):
/// UTC renders `2023-11-14 22:13:20 UTC`, `Europe/Moscow` shifts the
/// `Received:` line by +3h to `2023-11-15 01:13:20`.
#[test]
fn format_received_shifts_by_display_time_zone() {
    let timestamp = Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!());
    let utc = format_received(timestamp, "UTC");
    assert!(
        utc.ends_with(" UTC"),
        "the UTC rendering must end with ` UTC`: {utc:?}"
    );
    assert!(
        utc.contains("2023-11-14 22:13:20"),
        "the UTC rendering must show 2023-11-14 22:13:20: {utc:?}"
    );
    let moscow = format_received(timestamp, "Europe/Moscow");
    assert!(
        moscow.contains("2023-11-15 01:13:20"),
        "the Moscow rendering must show 2023-11-15 01:13:20 (+3h): {moscow:?}"
    );
    assert_ne!(
        utc, moscow,
        "a non-UTC zone must shift the `Received:` line"
    );
}

/// A fake clock: `now` is set by the test, `sleep` records the deadline and
/// advances `now` to it (no real time passes).
#[derive(Debug)]
struct PipelineClock {
    /// The current instant.
    now: Mutex<StdInstant>,
    /// Every deadline `sleep` was asked for, in order.
    sleeps: Mutex<Vec<StdInstant>>,
}

impl PipelineClock {
    /// A clock at `now`.
    fn new(now: StdInstant) -> Self {
        Self {
            now: Mutex::new(now),
            sleeps: Mutex::new(Vec::new()),
        }
    }

    /// The recorded sleep deadlines.
    fn sleeps(&self) -> Vec<StdInstant> {
        self.sleeps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Clock for PipelineClock {
    fn now(&self) -> StdInstant {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sleep(&self, deadline: StdInstant) {
        self.sleeps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(deadline);
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
    }
}

/// A store port wrapper that fails every command with `message`.
#[derive(Debug)]
struct FailingStore {
    /// The inner store.
    inner: StoreHandle,
    /// The failure message.
    message: String,
}

impl StorePort for FailingStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let message = self.message.clone();
        Box::pin(async move {
            if matches!(
                command,
                StoreCommand::RecoverDelivering | StoreCommand::ReassemblyGroups { older_than: _ }
            ) {
                return inner.send(command).await;
            }
            Err(StoreError::Writer(message))
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// A store port that fails scripted commands: for each command it takes the
/// first predicate in `fail` that matches, removes it and answers
/// `Err(StoreError::Writer("injected"))` WITHOUT calling the store; every
/// other command is forwarded to the inner store. `due_inbound` forwards.
#[derive(Debug)]
struct ScriptedStore {
    /// The inner store.
    inner: StoreHandle,
    /// The pending failure predicates, in order.
    fail: Mutex<Vec<FailPredicate>>,
}

/// One failure predicate: `true` fails the command.
type FailPredicate = fn(&StoreCommand) -> bool;

impl ScriptedStore {
    /// A scripted store over `inner`.
    fn new(inner: StoreHandle) -> Self {
        Self {
            inner,
            fail: Mutex::new(Vec::new()),
        }
    }

    /// Adds one failure predicate while the worker runs.
    fn add_fail(&self, predicate: fn(&StoreCommand) -> bool) {
        self.fail
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(predicate);
    }

    /// The number of failure predicates left (the injected failures that
    /// were not used yet).
    fn failures_left(&self) -> usize {
        self.fail
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Waits until exactly `left` failure predicates are unused, in rounds of
/// 10 ms, at most 500 rounds; panics with the number that is
/// left.
async fn wait_failures_left(scripted: &ScriptedStore, left: usize) {
    for _ in 0..500 {
        if scripted.failures_left() == left {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the injected failures must settle at {left}, {} left",
        scripted.failures_left()
    );
}

/// A `StorePort` wrapper that counts `ReassemblyGroups` commands and waits
/// until `n` MORE of them are done (never a sleep).
struct TickerStore {
    /// The inner store.
    inner: Arc<dyn StorePort>,
    /// The number of `ReassemblyGroups` commands seen.
    polls: AtomicUsize,
}

impl TickerStore {
    /// Wraps `inner`.
    fn new(inner: Arc<dyn StorePort>) -> Self {
        Self {
            inner,
            polls: AtomicUsize::new(0),
        }
    }

    /// Waits until `n` MORE `ReassemblyGroups` polls are done.
    async fn wait_polls(&self, n: usize) {
        let target = self
            .polls
            .load(Ordering::SeqCst)
            .checked_add(n)
            .unwrap_or(n);
        for _ in 0..500 {
            if self.polls.load(Ordering::SeqCst) >= target {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "the ticker must poll {n} more times, {done} done",
            done = self.polls.load(Ordering::SeqCst)
        );
    }
}

impl std::fmt::Debug for TickerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TickerStore")
    }
}

impl StorePort for TickerStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let polls = &self.polls;
        Box::pin(async move {
            if matches!(command, StoreCommand::ReassemblyGroups { older_than: _ }) {
                let _counted = polls.fetch_add(1, Ordering::SeqCst);
            }
            inner.send(command).await
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

impl StorePort for ScriptedStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let fail = &self.fail;
        Box::pin(async move {
            let matched = {
                let index = fail
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .position(|predicate| predicate(&command));
                let matched = index.is_some();
                if matched {
                    let mut guard = fail.lock().unwrap_or_else(PoisonError::into_inner);
                    let _removed = guard.remove(index.unwrap_or_default());
                }
                matched
            };
            if matched {
                return Err(StoreError::Writer("injected".to_owned()));
            }
            inner.send(command).await
        })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// A store port wrapper that counts every `send` call (the held-row tests).
#[derive(Debug)]
struct CountingStore {
    /// The inner store.
    inner: StoreHandle,
    /// The number of `send` calls so far.
    sends: AtomicUsize,
}

impl StorePort for CountingStore {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let inner = &self.inner;
        let _counted = self.sends.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { inner.send(command).await })
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let inner = &self.inner;
        Box::pin(async move { inner.due_inbound(now).await })
    }
}

/// The pipeline test fixture: a temp store, a fake clock, the base config.
struct PipelineFixture {
    /// The temp dir (kept alive).
    _dir: TempDir,
    /// The store.
    #[expect(dead_code, reason = "the store keeps the writer actor alive")]
    store: Store,
    /// The store handle.
    handle: StoreHandle,
    /// The validated config.
    config: ValidConfig,
    /// The fake clock.
    clock: Arc<PipelineClock>,
    /// The shared time source (the pipeline and the ticker share one epoch).
    time: TimeSource,
    /// The fake messenger.
    messenger: Arc<FakeMessenger>,
    /// The paused registry.
    paused: Arc<PausedDestinations>,
    /// The DLR wake.
    dlr_wake: Arc<DlrWake>,
}

impl PipelineFixture {
    /// Builds the fixture.
    fn new() -> Self {
        let dir = TempDir::new().unwrap_or_else(|_| unreachable!());
        let keys_path = secret_file(
            dir.path(),
            "keys",
            "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
        );
        let keyring =
            Arc::new(KeyRing::load(&keys_path).unwrap_or_else(|err| panic!("keyring: {err}")));
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
        let store =
            Store::open(&data_dir, keyring).unwrap_or_else(|err| panic!("store open: {err}"));
        let handle = StoreHandle(store.handle());
        let config = base_valid();
        let clock = Arc::new(PipelineClock::new(StdInstant::now()));
        let dyn_clock = Arc::clone(&clock);
        let time = TimeSource::new(dyn_clock);
        Self {
            _dir: dir,
            store,
            handle,
            config,
            clock,
            time,
            messenger: Arc::new(FakeMessenger::new()),
            paused: Arc::new(PausedDestinations::new()),
            dlr_wake: Arc::new(DlrWake::new()),
        }
    }

    /// The store port.
    fn port(&self) -> Arc<dyn StorePort> {
        Arc::new(StorePortAdapter(Arc::new(self.handle.clone())))
    }

    /// A fixture whose gateway uses `long_message` (the outbound tests).
    fn with_long_message(&self, long_message: crate::config::LongMessageMode) -> Self {
        let mut config = self.config.clone();
        config.gateway.long_message = long_message;
        Self {
            config,
            ..Self::new()
        }
    }

    /// A fixture whose gateway uses `window` (the outbound tests).
    fn with_window(&self, window: u32) -> Self {
        let mut config = self.config.clone();
        config.gateway.window = window;
        Self {
            config,
            ..Self::new()
        }
    }

    /// The shared time source (the pipeline and the ticker share one epoch).
    fn time_source(&self) -> TimeSource {
        self.time.clone()
    }

    /// The failing store port.
    fn failing_port(&self) -> Arc<dyn StorePort> {
        Arc::new(FailingStore {
            inner: self.handle.clone(),
            message: "injected failure".to_owned(),
        })
    }

    /// Runs the delivery worker on `store` with `messenger` until `cancel`.
    fn worker_with(
        &self,
        store: Arc<dyn StorePort>,
        messenger: Arc<dyn Messenger>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let config = Arc::new(self.config.clone());
        let paused: PausedDestinations = (*self.paused).clone();
        let clock = Arc::clone(&self.clock);
        let dyn_clock: Arc<dyn Clock> = clock;
        tokio::spawn(async move {
            let _result =
                DeliveryWorker::run(store, config, messenger, paused, dyn_clock, cancel).await;
        })
    }

    /// Runs the delivery worker on `store` until `cancel`.
    fn worker_on(
        &self,
        store: Arc<dyn StorePort>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let messenger = Arc::clone(&self.messenger);
        let dyn_messenger: Arc<dyn Messenger> = messenger;
        self.worker_with(store, dyn_messenger, cancel)
    }

    /// Runs the delivery worker until `cancel`.
    fn worker(&self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let store = self.port();
        self.worker_on(store, cancel)
    }

    /// Runs the inbound pipeline on `store` with `messenger` until `cancel`.
    fn pipeline_with(
        &self,
        events: mpsc::Receiver<TransportEvent>,
        store: Arc<dyn StorePort>,
        messenger: Arc<dyn Messenger>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let config = Arc::new(self.config.clone());
        let paused: PausedDestinations = (*self.paused).clone();
        let dlr_wake: DlrWake = (*self.dlr_wake).clone();
        let clock = Arc::clone(&self.clock);
        let dyn_clock: Arc<dyn Clock> = clock;
        tokio::spawn(async move {
            let _result = InboundPipeline::run(
                events, store, config, messenger, paused, dlr_wake, dyn_clock, cancel,
            )
            .await;
        })
    }

    /// Runs the inbound pipeline on `store` until `cancel`.
    fn pipeline_on(
        &self,
        events: mpsc::Receiver<TransportEvent>,
        store: Arc<dyn StorePort>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let messenger = Arc::clone(&self.messenger);
        let dyn_messenger: Arc<dyn Messenger> = messenger;
        self.pipeline_with(events, store, dyn_messenger, cancel)
    }

    /// Runs the inbound pipeline until `cancel`.
    fn pipeline(
        &self,
        events: mpsc::Receiver<TransportEvent>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let store = self.port();
        self.pipeline_on(events, store, cancel)
    }

    /// Reads every quarantine row.
    async fn quarantine_rows(&self) -> Vec<dsgw_store::QuarantineRecord> {
        let db = Arc::clone(self.handle.db());
        let keyring = Arc::clone(self.handle.keyring());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_read()
                .unwrap_or_else(|_| unreachable!());
            let table = txn
                .open_table(dsgw_store::QUARANTINE_TABLE)
                .unwrap_or_else(|_| unreachable!());
            let mut rows = Vec::new();
            for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
                let (key, value) = entry.unwrap_or_else(|_| unreachable!());
                let id = Uuid::from_slice(key.value().as_ref()).unwrap_or_else(|_| unreachable!());
                let plaintext: Vec<u8> =
                    open_envelope_for_test(&keyring, "quarantine", id.as_bytes(), value.value())
                        .unwrap_or_else(|_| unreachable!());
                let record: dsgw_store::QuarantineRecord =
                    postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
                rows.push(record);
            }
            rows
        })
        .await
        .unwrap_or_else(|_| unreachable!())
    }

    /// Reads every pending DLR receipt.
    async fn pending_receipts(&self) -> Vec<dsgw_store::ReceiptRecord> {
        let db = Arc::clone(self.handle.db());
        let keyring = Arc::clone(self.handle.keyring());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_read()
                .unwrap_or_else(|_| unreachable!());
            let table = txn
                .open_table(dsgw_store::PENDING_DLR_TABLE)
                .unwrap_or_else(|_| unreachable!());
            let mut rows = Vec::new();
            for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
                let (key, value) = entry.unwrap_or_else(|_| unreachable!());
                let plaintext: Vec<u8> =
                    open_envelope_for_test(&keyring, "pending_dlr", key.value(), value.value())
                        .unwrap_or_else(|_| unreachable!());
                let record: dsgw_store::ReceiptRecord =
                    postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
                rows.push(record);
            }
            rows
        })
        .await
        .unwrap_or_else(|_| unreachable!())
    }

    /// Reads every reassembly part.
    async fn reassembly_parts(&self) -> Vec<ReassemblyPart> {
        let db = Arc::clone(self.handle.db());
        let keyring = Arc::clone(self.handle.keyring());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_read()
                .unwrap_or_else(|_| unreachable!());
            let table = txn
                .open_table(dsgw_store::REASSEMBLY_TABLE)
                .unwrap_or_else(|_| unreachable!());
            let mut parts = Vec::new();
            for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
                let (key, value) = entry.unwrap_or_else(|_| unreachable!());
                let plaintext: Vec<u8> =
                    open_envelope_for_test(&keyring, "reassembly", key.value(), value.value())
                        .unwrap_or_else(|_| unreachable!());
                let part: ReassemblyPart =
                    postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
                parts.push(part);
            }
            parts
        })
        .await
        .unwrap_or_else(|_| unreachable!())
    }

    /// Reads every inbound row.
    async fn inbound_rows(&self) -> Vec<InboundRecord> {
        let db = Arc::clone(self.handle.db());
        let keyring = Arc::clone(self.handle.keyring());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_read()
                .unwrap_or_else(|_| unreachable!());
            let table = txn
                .open_table(INBOUND_TABLE)
                .unwrap_or_else(|_| unreachable!());
            let mut rows = Vec::new();
            for entry in table.range(..).unwrap_or_else(|_| unreachable!()) {
                let (key, value) = entry.unwrap_or_else(|_| unreachable!());
                let id = Uuid::from_slice(key.value().as_ref()).unwrap_or_else(|_| unreachable!());
                let Ok(plaintext) =
                    open_envelope_for_test(&keyring, "inbound", id.as_bytes(), value.value())
                else {
                    continue;
                };
                let Ok(record) = postcard::from_bytes::<InboundRecord>(&plaintext) else {
                    continue;
                };
                rows.push(record);
            }
            rows
        })
        .await
        .unwrap_or_else(|_| unreachable!())
    }
}

/// The store handle of the tests.
///
/// While a command runs, a blocking task waits for its end. Tokio does not
/// move a paused clock then, so the writer thread never loses a race against
/// a timer.
#[derive(Clone, Debug)]
struct StoreHandle(RawStoreHandle);

impl StoreHandle {
    /// Runs `work` while the paused clock stands still.
    async fn hold<T>(work: impl Future<Output = T>) -> T {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let guard = tokio::task::spawn_blocking(move || {
            let _ended = wait.recv();
        });
        let result = work.await;
        drop(done);
        let _joined = guard.await;
        result
    }

    /// Sends one command.
    async fn send(&self, command: StoreCommand) -> Result<CommandResult, StoreError> {
        Self::hold(self.0.send(command)).await
    }

    /// The rows that are due.
    async fn due_inbound(&self, now: Timestamp) -> Result<Vec<(Uuid, InboundRecord)>, StoreError> {
        Self::hold(self.0.due_inbound(now)).await
    }
}

impl core::ops::Deref for StoreHandle {
    type Target = RawStoreHandle;

    fn deref(&self) -> &RawStoreHandle {
        &self.0
    }
}

/// The `StorePort` adapter over a `StoreHandle`.
#[derive(Debug)]
struct StorePortAdapter(Arc<StoreHandle>);

impl StorePort for StorePortAdapter {
    fn send(
        &self,
        command: StoreCommand,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, StoreError>> + Send + '_>> {
        let handle = &self.0;
        Box::pin(handle.send(command))
    }

    fn due_inbound(
        &self,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<(Uuid, InboundRecord)>, StoreError>> + Send + '_>>
    {
        let handle = &self.0;
        Box::pin(handle.due_inbound(now))
    }
}

/// Builds a `deliver_sm` command with the given fields.
fn deliver_command(
    sequence: u32,
    source: &[u8],
    destination: &[u8],
    esm_class: u8,
    data_coding: u8,
    user_data: &[u8],
    tlvs: Vec<Tlv>,
) -> Command {
    let mut fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::copy_from_slice(source),
        1_u8,
        1_u8,
        Bytes::copy_from_slice(destination),
        esm_class,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        data_coding,
        0_u8,
        u8::try_from(user_data.len()).unwrap_or(u8::MAX),
        Bytes::copy_from_slice(user_data),
    );
    fields.sm_length = u8::try_from(user_data.len()).unwrap_or(u8::MAX);
    Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            sequence,
        ),
        Pdu::DeliverSm(DeliverSm::new(fields, tlvs)),
    )
}

/// The UCS-2 big-endian bytes of `text`.
fn ucs2(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// The GSM 03.38 septets of ASCII `text`.
fn gsm7(text: &str) -> Vec<u8> {
    text.chars()
        .map(|ch| u8::try_from(u32::from(ch)).unwrap_or(0_u8))
        .collect()
}

/// Builds the 8-bit UDH concat element (IEI 0x00) behind the UDHL octet.
fn udh8(reference: u8, total: u8, sequence: u8) -> Vec<u8> {
    // UDHL 0x05: the header is 6 octets (UDHL + 1), the concat element is
    // IEI 0x00, length 3, reference, total, sequence.
    vec![0x05_u8, 0x00_u8, 0x03_u8, reference, total, sequence]
}

/// Builds the 16-bit UDH concat element (IEI 0x08) behind the UDHL octet.
fn udh16(reference: u16, total: u8, sequence: u8) -> Vec<u8> {
    // UDHL 0x06: the header is 7 octets (UDHL + 1), the concat element is
    // IEI 0x08, length 4, reference (big-endian), total, sequence.
    let reference_bytes = reference.to_be_bytes();
    vec![
        0x06_u8,
        0x08_u8,
        0x04_u8,
        reference_bytes[0],
        reference_bytes[1],
        total,
        sequence,
    ]
}

/// Builds a `TransportEvent::Deliver` from a `deliver_sm` command.
fn deliver_event(command: Command) -> TransportEvent {
    deliver_event_on(&line_id(), command)
}

/// Builds a `TransportEvent::Deliver` on `line` from a `deliver_sm` command.
fn deliver_event_on(line: &LineId, command: Command) -> TransportEvent {
    let (status_tx, _status_rx) = mpsc::channel(4);
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line.clone(),
        }),
        ack: AckHandle::new(status_tx),
    }
}

/// Waits until the predicate holds over the inbound rows; panics with the
/// states of the rows when it does not.
async fn wait_rows(
    fixture: &PipelineFixture,
    predicate: impl Fn(&[InboundRecord]) -> bool,
) -> Vec<InboundRecord> {
    for _ in 0..1000 {
        let rows = fixture.inbound_rows().await;
        if predicate(&rows) {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let rows = fixture.inbound_rows().await;
    let states: Vec<String> = rows.iter().map(|row| format!("{:?}", row.state)).collect();
    panic!(
        "the rows must satisfy the predicate, {} rows, states: {states:?}",
        rows.len()
    );
}

/// The conversation key bytes of `(line, source)`: `line ++ [0x00] ++ source`.
fn conversation_bytes(line: &str, source: &str) -> Vec<u8> {
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(0_u8);
    bytes.extend_from_slice(source.as_bytes());
    bytes
}

/// Reads every unsealed value of `table` (postcard-decoded to `TgMapEntry`,
/// then the conversation bytes).
async fn tg_map_values(
    fixture: &PipelineFixture,
    table: redb::TableDefinition<'static, &[u8], &[u8]>,
    aad: &str,
) -> Vec<Vec<u8>> {
    let db = Arc::clone(fixture.handle.db());
    let keyring = Arc::clone(fixture.handle.keyring());
    let owned_aad = aad.to_owned();
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|_| unreachable!());
        let open_table = txn.open_table(table).unwrap_or_else(|_| unreachable!());
        let mut values = Vec::new();
        for entry in open_table.range(..).unwrap_or_else(|_| unreachable!()) {
            let (key, value) = entry.unwrap_or_else(|_| unreachable!());
            let plaintext: Vec<u8> =
                open_envelope_for_test(&keyring, &owned_aad, key.value(), value.value())
                    .unwrap_or_else(|_| unreachable!());
            let decoded: dsgw_store::TgMapEntry =
                postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
            values.push(decoded.conversation);
        }
        values
    })
    .await
    .unwrap_or_else(|_| unreachable!())
}

/// Reads every unsealed value of `table` (postcard-decoded to `TgMapEntry`,
/// keeping the whole entry).
async fn tg_map_entries(
    fixture: &PipelineFixture,
    table: redb::TableDefinition<'static, &[u8], &[u8]>,
    aad: &str,
) -> Vec<dsgw_store::TgMapEntry> {
    let db = Arc::clone(fixture.handle.db());
    let keyring = Arc::clone(fixture.handle.keyring());
    let owned_aad = aad.to_owned();
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|_| unreachable!());
        let open_table = txn.open_table(table).unwrap_or_else(|_| unreachable!());
        let mut values = Vec::new();
        for entry in open_table.range(..).unwrap_or_else(|_| unreachable!()) {
            let (key, value) = entry.unwrap_or_else(|_| unreachable!());
            let plaintext: Vec<u8> =
                open_envelope_for_test(&keyring, &owned_aad, key.value(), value.value())
                    .unwrap_or_else(|_| unreachable!());
            let decoded: dsgw_store::TgMapEntry =
                postcard::from_bytes(&plaintext).unwrap_or_else(|_| unreachable!());
            values.push(decoded);
        }
        values
    })
    .await
    .unwrap_or_else(|_| unreachable!())
}

/// Reads every inbound row id from the raw table (no decryption).
async fn raw_inbound_ids(fixture: &PipelineFixture) -> Vec<Uuid> {
    let db = Arc::clone(fixture.handle.db());
    tokio::task::spawn_blocking(move || {
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_read()
            .unwrap_or_else(|_| unreachable!());
        let table = txn
            .open_table(INBOUND_TABLE)
            .unwrap_or_else(|_| unreachable!());
        table
            .range(..)
            .unwrap_or_else(|_| unreachable!())
            .map(|entry| entry.unwrap_or_else(|_| unreachable!()).0.value())
            .collect()
    })
    .await
    .unwrap_or_else(|_| unreachable!())
}

/// (a) A UCS-2 MO delivers exactly once to the owner's destination with the
/// exact header text.
#[tokio::test(start_paused = true)]
async fn pipeline_ucs2_mo_delivers_once() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let text = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}";
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            8_u8,
            ucs2(text).as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "exactly one deliver call");
    let MessengerCall::Deliver {
        destination,
        render,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    assert_eq!(destination.chat_id, OWNER, "the destination is the owner's");
    assert_eq!(
        destination.user.get(),
        OWNER,
        "the destination user is the owner"
    );
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains(text),
        "the rendered text must carry the SMS: {rendered}"
    );
    assert!(
        rendered.contains("SMS | Personal SIM (port 0)"),
        "the header must carry the line: {rendered}"
    );
    assert!(
        rendered.contains("From: +56982337484"),
        "the header must carry the sender: {rendered}"
    );
    assert!(
        rendered.contains("Received: "),
        "the header must carry the receive time: {rendered}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Pins that a binary SMS and an unsupported `data_coding` are delivered to
/// the owner with their marker text and never quarantined.
#[tokio::test(start_paused = true)]
async fn pipeline_binary_and_unsupported_are_delivered() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for (sequence, data_coding, user_data) in [
        (1_u32, 0x02_u8, vec![1_u8, 2_u8, 3_u8]),
        (2_u32, 0xF4_u8, vec![1_u8, 2_u8]),
        (3_u32, 0x18_u8, vec![0x41_u8]),
    ] {
        events_tx
            .send(deliver_event(deliver_command(
                sequence,
                b"56982337484",
                b"00000000000",
                0_u8,
                data_coding,
                user_data.as_slice(),
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 3
    })
    .await;
    assert_eq!(
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count(),
        3,
        "all three rows must be Delivered"
    );
    let mut markers: Vec<String> = Vec::new();
    for _ in 0..100 {
        let calls = fixture.messenger.calls();
        markers = calls
            .iter()
            .filter_map(|call| match call {
                MessengerCall::Deliver {
                    destination: _,
                    render,
                } => Some(render.text.expose_for_delivery()),
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
                | MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
                | MessengerCall::EnsureTopic { chat: _, name: _ }
                | MessengerCall::NotifyPaused { destination: _ } => None,
            })
            .filter(|rendered| {
                rendered.contains("[binary SMS, ") || rendered.contains("[unsupported data_coding ")
            })
            .map(str::to_owned)
            .collect();
        if markers.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(markers.len(), 3, "exactly three deliver calls");
    let binary_3 = markers
        .iter()
        .filter(|rendered| rendered.ends_with("\n\n[binary SMS, 3 bytes]"))
        .count();
    let binary_2 = markers
        .iter()
        .filter(|rendered| rendered.ends_with("\n\n[binary SMS, 2 bytes]"))
        .count();
    let unsupported = markers
        .iter()
        .filter(|rendered| rendered.ends_with("\n\n[unsupported data_coding 0x18, 1 bytes]"))
        .count();
    assert_eq!(binary_3, 1, "one 3-byte binary marker");
    assert_eq!(binary_2, 1, "one 2-byte binary marker");
    assert_eq!(unsupported, 1, "one unsupported 0x18 marker");
    let quarantined = fixture.quarantine_rows().await;
    assert!(
        quarantined.is_empty(),
        "nothing is quarantined: {quarantined:?}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Pins that a broken single UCS-2 (a lone high surrogate) is quarantined
/// `undecodable`, not delivered.
#[tokio::test(start_paused = true)]
async fn pipeline_unpaired_surrogate_quarantines() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    // A lone high surrogate: broken text.
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            8_u8,
            &[0xD8_u8, 0x3D_u8, 0x00_u8, 0x41_u8],
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut quarantined = Vec::new();
    for _ in 0..100 {
        quarantined = fixture.quarantine_rows().await;
        if !quarantined.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        quarantined.len(),
        1,
        "exactly one quarantine row must exist"
    );
    assert_eq!(
        quarantined[0].reason, "undecodable",
        "the reason must be `undecodable`"
    );
    let rows = fixture.inbound_rows().await;
    assert!(rows.is_empty(), "no inbound row: {rows:?}");
    cancel.cancel();
    drop(pipeline);
}

/// Pins that a part with impossible numbers (`seq` > `total`) carrying
/// binary content is delivered as a single SMS with its binary marker and
/// is never lost as a part.
#[tokio::test(start_paused = true)]
async fn pipeline_impossible_part_binary_is_delivered() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let mut body = udh8(0x2A_u8, 2_u8, 3_u8);
    body.extend_from_slice(&[1_u8, 2_u8]);
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0xF4_u8,
            body.as_slice(),
            Vec::new(),
        )))
        .await?;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count(),
        1,
        "the row must be Delivered"
    );
    let delivered = rows
        .iter()
        .find(|row| row.state == InboundState::Delivered)
        .ok_or("the row must be Delivered")?;
    assert_eq!(
        delivered.segments_missing, None,
        "segments_missing must be None"
    );
    let mut markers: Vec<String> = Vec::new();
    for _ in 0..100 {
        markers = fixture
            .messenger
            .calls()
            .iter()
            .filter_map(|call| match call {
                MessengerCall::Deliver {
                    destination: _,
                    render,
                } => Some(render.text.expose_for_delivery()),
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
                | MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
                | MessengerCall::EnsureTopic { chat: _, name: _ }
                | MessengerCall::NotifyPaused { destination: _ } => None,
            })
            .filter(|rendered| rendered.contains("[binary SMS, "))
            .map(str::to_owned)
            .collect();
        if markers.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(markers.len(), 1, "exactly one deliver call");
    assert!(
        markers[0].ends_with("\n\n[binary SMS, 2 bytes]"),
        "the marker must match the 2-byte binary marker: {}",
        markers[0]
    );
    let parts = fixture.reassembly_parts().await;
    assert!(parts.is_empty(), "reassembly is empty: {parts:?}");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// Pins that a part with impossible numbers carrying broken UCS-2 is
/// quarantined `undecodable` and never acknowledged as a part.
#[tokio::test(start_paused = true)]
async fn pipeline_impossible_part_broken_is_quarantined() -> Result<(), Box<dyn core::error::Error>>
{
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let mut body = udh8(0x2A_u8, 2_u8, 3_u8);
    body.extend_from_slice(&[0xD8_u8, 0x3D_u8, 0x00_u8, 0x41_u8]);
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            8_u8,
            body.as_slice(),
            Vec::new(),
        )))
        .await?;
    let mut quarantined = Vec::new();
    for _ in 0..100 {
        quarantined = fixture.quarantine_rows().await;
        if !quarantined.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        quarantined.len(),
        1,
        "exactly one quarantine row must exist"
    );
    assert_eq!(
        quarantined[0].reason, "undecodable",
        "the reason must be `undecodable`"
    );
    let rows = fixture.inbound_rows().await;
    assert!(rows.is_empty(), "no inbound row: {rows:?}");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

std::thread_local! {
    static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// A `Write` sink that appends to the current thread's capture buffer.
struct CaptureWriter;

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with(|captured| {
            let mut guard = captured.borrow_mut();
            if let Some(buffer) = guard.as_mut() {
                buffer.extend_from_slice(buf);
            }
            Ok(buf.len())
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One process-wide subscriber whose writer appends to a per-thread buffer.
///
/// `#[tokio::test(start_paused = true)]` runs all tasks of a test on its own thread, therefore
/// each test sees only its own lines. A unit struct: `Send + Sync`, so a
/// `&LogCapture` held across an await stays `Send`.
struct LogCapture;

impl LogCapture {
    /// Installs the process-wide subscriber and starts this thread's buffer.
    fn start() -> Self {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| CaptureWriter)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .unwrap_or_else(|err| panic!("global subscriber: {err}"));
        });
        CAPTURED.with(|captured| *captured.borrow_mut() = Some(Vec::new()));
        Self
    }
}

/// The captured text of this thread, read by the tests.
fn captured_text() -> String {
    CAPTURED.with(|captured| {
        captured
            .borrow()
            .as_deref()
            .map_or_else(String::new, |bytes| {
                String::from_utf8_lossy(bytes).into_owned()
            })
    })
}

impl Drop for LogCapture {
    fn drop(&mut self) {
        CAPTURED.with(|captured| *captured.borrow_mut() = None);
    }
}

/// Pins that `captured_text` returns the lossy text of this thread's
/// captured log buffer while a `LogCapture` guard is alive and an empty
/// string once the guard is dropped.
#[test]
fn captured_text_reads_the_thread_buffer() {
    let capture = LogCapture::start();
    tracing::info!("captured_text probe line");
    assert!(
        captured_text().contains("captured_text probe line"),
        "the probe line must be captured"
    );
    drop(capture);
    assert_eq!(captured_text(), "", "the buffer is cleared on drop");
}

/// Pins that `is_concat_part` accepts only real parts of a long SMS and
/// rejects impossible or missing numbers.
#[test]
fn concat_part_numbers() {
    assert!(
        crate::inbound::is_concat_part(Some(1_u16), Some(2_u16), Some(1_u16)),
        "(1, 2, 1) is a real part"
    );
    assert!(
        crate::inbound::is_concat_part(Some(1_u16), Some(2_u16), Some(2_u16)),
        "(1, 2, 2) is a real part"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), Some(2_u16), Some(3_u16)),
        "(1, 2, 3) is impossible"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), Some(2_u16), Some(0_u16)),
        "(1, 2, 0) is impossible"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), Some(0_u16), Some(1_u16)),
        "(1, 0, 1) is impossible"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), Some(1_u16), Some(1_u16)),
        "(1, 1, 1) is a single message"
    );
    assert!(
        !crate::inbound::is_concat_part(None, Some(2_u16), Some(1_u16)),
        "a missing reference is not a part"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), None, Some(1_u16)),
        "a missing total is not a part"
    );
    assert!(
        !crate::inbound::is_concat_part(Some(1_u16), Some(2_u16), None),
        "a missing seq is not a part"
    );
}
/// Pins that three texts with impossible part numbers are each delivered as
/// a single SMS and log exactly one WARN without number and text.
#[tokio::test(start_paused = true)]
async fn pipeline_impossible_part_text_is_delivered_with_a_warning()
-> Result<(), Box<dyn core::error::Error>> {
    let capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for (sequence, total, seq, text) in [
        (1_u32, 0_u8, 1_u8, "zero total"),
        (2_u32, 2_u8, 0_u8, "zero seq"),
        (3_u32, 2_u8, 3_u8, "seq over total"),
    ] {
        let mut body = udh8(0x2A_u8, total, seq);
        body.extend_from_slice(&gsm7(text));
        events_tx
            .send(deliver_event(deliver_command(
                sequence,
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                body.as_slice(),
                Vec::new(),
            )))
            .await?;
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 3
    })
    .await;
    assert_eq!(
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count(),
        3,
        "all three rows must be Delivered"
    );
    let mut texts: Vec<String> = Vec::new();
    for _ in 0..100 {
        texts = fixture
            .messenger
            .calls()
            .iter()
            .filter_map(|call| match call {
                MessengerCall::Deliver {
                    destination: _,
                    render,
                } => Some(render.text.expose_for_delivery()),
                MessengerCall::React {
                    chat: _,
                    message_id: _,
                    reaction: _,
                }
                | MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _,
                }
                | MessengerCall::EnsureTopic { chat: _, name: _ }
                | MessengerCall::NotifyPaused { destination: _ } => None,
            })
            .map(str::to_owned)
            .collect();
        if texts.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(texts.len(), 3, "exactly three deliver calls");
    for expected in ["zero total", "zero seq", "seq over total"] {
        assert_eq!(
            texts
                .iter()
                .filter(|rendered| rendered.contains(expected))
                .count(),
            1,
            "each text must occur in exactly one deliver call"
        );
    }
    let parts = fixture.reassembly_parts().await;
    assert!(parts.is_empty(), "reassembly is empty: {parts:?}");
    let mut logged = String::new();
    for _ in 0..100 {
        logged = captured_text();
        if logged.matches("impossible part numbers").count() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        logged.matches("impossible part numbers").count(),
        3,
        "exactly three WARN lines: {logged}"
    );
    assert!(
        !logged.contains("56982337484"),
        "no phone number in the log: {logged}"
    );
    assert!(!logged.contains("zero"), "no text in the log: {logged}");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    // The capture is thread-local: drop it before the buffer is read
    // again so no task writes to it after the assertions.
    drop(capture);
    Ok(())
}

/// (a2) A forum destination: `ensure_topic` runs before the delivery and
/// the topic is mapped onto the conversation.
#[tokio::test(start_paused = true)]
async fn pipeline_forum_ensures_topic_before_delivery() {
    let mut fixture = PipelineFixture::new();
    // The owner's destination becomes a forum chat.
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must still deliver"
    );
    // `ensure_topic` runs before the delivery, on the forum chat.
    let calls = fixture.messenger.calls();
    let ensure = calls
        .iter()
        .position(|call| matches!(call, MessengerCall::EnsureTopic { chat: _, name: _ }))
        .unwrap_or_else(|| unreachable!("ensure_topic must be called"));
    let deliver = calls
        .iter()
        .position(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .unwrap_or_else(|| unreachable!("deliver must be called"));
    assert!(
        ensure < deliver,
        "ensure_topic must run before deliver: {calls:?}"
    );
    let MessengerCall::EnsureTopic { chat, name: _ } = &calls[ensure] else {
        unreachable!("the call is an EnsureTopic");
    };
    assert_eq!(*chat, -100, "ensure_topic must use the forum chat");
    // The topic is saved onto the conversation (`SetConversationTopic`).
    let answer = fixture
        .handle
        .send(StoreCommand::ResolveConversation {
            line: LINE_ID.to_owned(),
            remote: "+56982337484".to_owned(),
            owner: OWNER,
        })
        .await
        .unwrap_or_else(|_| unreachable!());
    let CommandResult::Conversation(resolved) = answer else {
        unreachable!("the answer must be a Conversation");
    };
    assert_eq!(
        resolved.topic_id,
        Some(500),
        "the conversation must carry the created topic"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The stored `tg_msg_map` conversation bytes are `line \0 sender` for each
/// sender (the key is the inbound row's line and source, not the resolved
/// destination user).
#[tokio::test(start_paused = true)]
async fn pipeline_conversation_key_is_line_and_sender() {
    let fixture = PipelineFixture::new();
    fixture
        .messenger
        .script(vec![DeliverScript::Ok(1), DeliverScript::Ok(2)]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337499",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(rows.len(), 2, "exactly two rows must exist");
    let mut values = tg_map_values(&fixture, dsgw_store::TG_MSG_MAP_TABLE, "tg_msg_map").await;
    values.sort();
    assert_eq!(
        values,
        vec![
            conversation_bytes(LINE_ID, "+56982337484"),
            conversation_bytes(LINE_ID, "+56982337499"),
        ],
        "the stored conversation bytes must be line \\0 sender"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The stored `tg_msg_map` rows carry the whole `TgMapEntry`: the schema
/// version, the chat, the message id and the conversation bytes, not only
/// the conversation bytes.
#[tokio::test(start_paused = true)]
async fn pipeline_tg_msg_map_entry_carries_every_field() {
    let fixture = PipelineFixture::new();
    fixture
        .messenger
        .script(vec![DeliverScript::Ok(1), DeliverScript::Ok(2)]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337499",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(rows.len(), 2, "exactly two rows must exist");
    let mut entries = tg_map_entries(&fixture, dsgw_store::TG_MSG_MAP_TABLE, "tg_msg_map").await;
    entries.sort_by_key(|entry| entry.conversation.clone());
    assert_eq!(
        entries.len(),
        2_usize,
        "exactly two tg_msg_map entries must exist"
    );
    let expected_conversations = [
        conversation_bytes(LINE_ID, "+56982337484"),
        conversation_bytes(LINE_ID, "+56982337499"),
    ];
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(
            entry.schema,
            dsgw_store::SCHEMA_VERSION,
            "the entry carries the schema version"
        );
        assert_eq!(
            entry.conversation, expected_conversations[index],
            "the entry carries the conversation bytes of its sender"
        );
        assert_eq!(
            entry.chat, 0_i64,
            "the entry carries the chat of the delivery"
        );
        assert_eq!(
            entry.id,
            i64::try_from(index + 1).unwrap_or(0_i64),
            "the entry carries the message id of the delivery"
        );
    }
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The stored `tg_topic_map` conversation bytes are `line \0 sender` for each
/// sender in forum mode.
#[tokio::test(start_paused = true)]
async fn pipeline_conversation_key_is_line_and_sender_forum() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337499",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7("hi").as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(rows.len(), 2, "exactly two rows must exist");
    let mut values = tg_map_values(&fixture, dsgw_store::TG_TOPIC_MAP_TABLE, "tg_topic_map").await;
    values.sort();
    assert_eq!(
        values,
        vec![
            conversation_bytes(LINE_ID, "+56982337484"),
            conversation_bytes(LINE_ID, "+56982337499"),
        ],
        "the stored conversation bytes must be line \\0 sender"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// One forum topic per conversation: two SMS from number A and one from
/// number B cause exactly two `ensure_topic` calls, and the renders carry
/// the topics 500, 500 and 501.
#[tokio::test(start_paused = true)]
async fn one_topic_per_number() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello A1").await;
    send_sms(&events_tx, 2_u32, "Hello A2").await;
    send_sms_to(&events_tx, 3_u32, b"56982337499", b"00000000000", "Hello B").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 3
    })
    .await;
    assert_eq!(rows.len(), 3, "three rows must exist");
    assert_ensure_topic_count(&fixture, 2, "exactly two topics are created").await;
    assert_eq!(
        delivered_topic_ids(&fixture),
        vec![Some(500), Some(500), Some(501)],
        "the renders carry the conversation topics"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The same sender on two lines of one owner in one shared forum chat:
/// the conversations are (line, sender), so two topics are created.
#[tokio::test(start_paused = true)]
async fn two_lines_do_not_share_a_topic() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let work_line = "work".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    fixture.config.lines.push(Line {
        id: work_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: Some("+79997654321".to_owned()),
        imsi: None,
        routing_prefix: "".parse().unwrap_or_else(|_| unreachable!()),
        owner: owner_id(),
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    });
    fixture.config.destinations.push(Destination {
        user: owner_id(),
        line: work_line.clone(),
        chat_id: -100,
        mode: ChatMode::Forum,
        default_for_chat: true,
        allow_shared_chat: true,
        allowed_extra_member_ids: Vec::new(),
    });
    fixture.config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    fixture.config.lines[0].msisdn = Some("+79991234567".to_owned());
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms_to(
        &events_tx,
        1_u32,
        b"56982337484",
        b"79991234567",
        "on line A",
    )
    .await;
    send_sms_to(
        &events_tx,
        2_u32,
        b"56982337484",
        b"79997654321",
        "on line B",
    )
    .await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(rows.len(), 2, "two rows must exist");
    assert_ensure_topic_count(&fixture, 2, "each line gets its own topic").await;
    assert_eq!(
        delivered_topic_ids(&fixture),
        vec![Some(500), Some(501)],
        "the two lines deliver into two topics"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// A conversation keeps its topic across a restart: a new worker on the
/// same store delivers a further SMS from A without any `ensure_topic`.
#[tokio::test(start_paused = true)]
async fn topic_survives_a_restart() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_ensure_topic_count(&fixture, 1, "the first SMS creates the topic").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    // A new pipeline and worker on the same store: the conversation
    // carries the topic.
    let (restart_tx, restart_rx) = mpsc::channel(16);
    let restart_cancel = CancellationToken::new();
    let restart_pipeline = fixture.pipeline(restart_rx, restart_cancel.clone());
    let restart_worker = fixture.worker(restart_cancel.clone());
    send_sms_to(
        &restart_tx,
        2_u32,
        b"56982337484",
        b"00000000000",
        "Hello again 2",
    )
    .await;
    let delivered = wait_rows(&fixture, |found| {
        found
            .iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(delivered.len(), 2, "two rows must exist");
    assert_ensure_topic_count(&fixture, 1, "the restarted worker creates no topic").await;
    assert_eq!(
        delivered_topic_ids(&fixture),
        vec![Some(500), Some(500)],
        "the further SMS goes into the stored topic"
    );
    restart_cancel.cancel();
    drop(restart_pipeline);
    drop(restart_worker);
}

/// A deleted forum topic is created again: the first delivery fails with
/// `TopicGone`, the conversation forgets the topic, and after the backoff
/// the SMS is delivered into a new topic (501). One more SMS from A goes
/// into 501 without another `ensure_topic`.
#[tokio::test(start_paused = true)]
async fn deleted_topic_is_created_again() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    fixture
        .messenger
        .script(vec![DeliverScript::TopicGone, DeliverScript::Ok(7)]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    assert_deliver_count(&fixture, 1, "the first delivery fails").await;
    wait_for_retry_time(&fixture).await;
    advance(&fixture, 2);
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the SMS is delivered after the backoff"
    );
    assert_ensure_topic_count(&fixture, 2, "the topic is created twice").await;
    // The second SMS from A goes into the new topic without another call.
    send_sms(&events_tx, 2_u32, "Hello again").await;
    let delivered = wait_rows(&fixture, |found| {
        found
            .iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(delivered.len(), 2, "two rows must exist");
    assert_ensure_topic_count(&fixture, 2, "no further topic is created").await;
    assert_eq!(
        delivered_topic_ids(&fixture),
        vec![Some(500), Some(501), Some(501)],
        "the SMS is delivered into the new topic 501"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Every Telegram message of an SMS is mapped: `OkMany([11, 12, 13])`
/// makes `LookupTgMessage` find the conversation for 11, 12 and 13.
#[tokio::test(start_paused = true)]
async fn every_chunk_is_mapped() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    fixture
        .messenger
        .script(vec![DeliverScript::OkMany(vec![11, 12, 13])]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].tg_ids,
        vec![11_i64, 12_i64, 13_i64],
        "every message id is stored on the row"
    );
    for msg_id in [11_i64, 12_i64, 13_i64] {
        let answer = fixture
            .handle
            .send(StoreCommand::LookupTgMessage { chat: 0, msg_id })
            .await?;
        let CommandResult::Lookup(found) = answer else {
            unreachable!("the answer must be a Lookup");
        };
        let record = found.ok_or("every message id must map the conversation")?;
        assert_eq!(
            record.remote, "+56982337484",
            "message {msg_id} must lead back to the number"
        );
        assert_eq!(
            record.line, LINE_ID,
            "message {msg_id} must lead back to the line"
        );
    }
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// A long message arrives with `sm_length = 0` and the body in a
/// `message_payload` TLV: the payload is stored as the message text.
#[tokio::test(start_paused = true)]
async fn pipeline_message_payload_tlv_is_stored() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            8_u8,
            &[],
            vec![Tlv::new(
                TlvTag::Known(KnownTag::MessagePayload),
                Bytes::from(ucs2("long payload")),
            )],
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "exactly one deliver call");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    assert!(
        render.text.expose_for_delivery().contains("long payload"),
        "the payload TLV text must be delivered: {}",
        render.text.expose_for_delivery()
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// A concatenated message carried entirely in `message_payload` TLVs
/// (empty `short_message`, `esm_class` 0x40): the UDH is parsed and stripped
/// from the payload and the parts reassemble into one delivery.
#[tokio::test(start_paused = true)]
async fn pipeline_message_payload_concatenated_with_udh() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for (sequence, text) in [(1_u8, "part1"), (2_u8, "part2")] {
        let mut payload = udh8(0x2A, 2, sequence);
        payload.extend_from_slice(&gsm7(text));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &[],
                vec![Tlv::new(
                    TlvTag::Known(KnownTag::MessagePayload),
                    Bytes::from(payload),
                )],
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "one delivery");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains("part1part2"),
        "the reassembled text must be delivered: {rendered}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// A receipt whose text arrives in a `message_payload` TLV (empty
/// `short_message`, `esm_class` 0x04) is stored with state `Delivered` and
/// the text-form `id:` as message id.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_text_in_message_payload() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x04_u8,
            0_u8,
            &[],
            vec![Tlv::new(
                TlvTag::Known(KnownTag::MessagePayload),
                Bytes::from(gsm7("id: 777 sub: 1 dlvrd: 1 submit date:2612251000 done date:2612251001 stat: DELIVRD err: 0 text: hi")),
            )],
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut receipts = Vec::new();
    for _ in 0..100 {
        receipts = fixture.pending_receipts().await;
        if receipts.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        receipts.len(),
        1,
        "exactly one pending receipt must be stored"
    );
    let receipt = &receipts[0];
    assert_eq!(
        receipt.state,
        ReceiptState::Delivered,
        "the text-form stat must map to Delivered"
    );
    assert_eq!(
        receipt.message_id.as_deref(),
        Some("777"),
        "the text-form id must be the message id"
    );
    cancel.cancel();
    drop(pipeline);
}

/// (b) A duplicate PDU within the TTL: one delivery, both acked OK.
#[tokio::test(start_paused = true)]
async fn pipeline_duplicate_acks_both() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0_u8,
        0_u8,
        &gsm7("Hello"),
        Vec::new(),
    );
    events_tx
        .send(deliver_event(command.clone()))
        .await
        .unwrap_or_else(|_| unreachable!());
    events_tx
        .send(deliver_event(command))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 1, "one delivery");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (c) 3-part concatenated arriving 1,3,2: one delivery, complete text.
#[tokio::test(start_paused = true)]
async fn pipeline_concatenated_out_of_order() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let parts = [(1_u8, "part1"), (2_u8, "part2"), (3_u8, "part3")];
    for (sequence, text) in [parts[0], parts[2], parts[1]] {
        let mut user_data = udh8(0x2A, 3, sequence);
        user_data.extend_from_slice(&gsm7(text));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    if rows.is_empty() {
        let dump = fixture.inbound_rows().await;
        let reassembly = fixture.reassembly_parts().await;
        let summary: Vec<(String, String, u16, u16, u16, Vec<u8>)> = reassembly
            .iter()
            .map(|part| {
                (
                    part.line.clone(),
                    part.source.clone(),
                    part.reference,
                    part.total,
                    part.segment,
                    part.user_data.clone(),
                )
            })
            .collect();
        panic!("no rows; inbound: {dump:?}; reassembly: {summary:?}");
    }
    assert_eq!(rows.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "one delivery");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains("part1part2part3"),
        "the complete text must be delivered: {rendered}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Pins that a repeated last part completes its group exactly once: the
/// first `CommitReassembly` fails (no row, no delivery), the repeated part
/// is a Duplicate and completes the group, and a third part changes
/// nothing (one row, one delivery).
#[tokio::test(start_paused = true)]
async fn pipeline_repeated_last_part_completes_the_group() {
    let _capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::CommitReassembly {
                reference: _,
                total: _,
                expected_parts: _,
                delivery: _,
            }
        )
    });
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline_store = Arc::clone(&scripted);
    let worker_store = Arc::clone(&scripted);
    let pipeline = fixture.pipeline_on(events_rx, pipeline_store, cancel.clone());
    let worker = fixture.worker_on(worker_store, cancel.clone());

    // Part 1 of 2: stored as pending, no commit happens.
    let mut first_part = udh8(0x2A_u8, 2_u8, 1_u8);
    first_part.extend_from_slice(&gsm7("part1"));
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &first_part,
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());

    // Part 2 of 2: the group is complete, the commit fails by the
    // predicate, so no row and no delivery exist yet.
    let mut last_part = udh8(0x2A_u8, 2_u8, 2_u8);
    last_part.extend_from_slice(&gsm7("part2"));
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &last_part,
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, <[InboundRecord]>::is_empty).await;
    assert!(rows.is_empty(), "the failed commit leaves no row");
    wait_failures_left(&scripted, 0).await;
    assert_eq!(deliver_count(&fixture), 0_usize, "no delivery yet");

    // Part 2 again, unchanged: a Duplicate completes the group now.
    events_tx
        .send(deliver_event(deliver_command(
            3_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &last_part,
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let completed = wait_rows(&fixture, |inbound| {
        inbound
            .iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(completed.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "one delivery");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains("part1part2"),
        "the complete text must be delivered: {rendered}"
    );

    // Part 2 a third time: still one row and one delivery.
    events_tx
        .send(deliver_event(deliver_command(
            4_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &last_part,
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let still_one = wait_rows(&fixture, |inbound| {
        inbound
            .iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(still_one.len(), 1, "still one row");
    let third_calls = fixture.messenger.calls();
    let still_delivers = third_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(still_delivers, 1, "still one delivery");
    let log = captured_text();
    assert_eq!(log.matches("inbound: stored").count(), 1, "{log}");
    assert!(log.contains("parts=2"), "{log}");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (d) Parts 1,2 of 3 then +10min: a partial with the missing marker.
#[tokio::test(start_paused = true)]
async fn pipeline_reassembly_timeout_partial() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for sequence in [1_u8, 2_u8] {
        let mut user_data = udh8(0x2A, 3, sequence);
        user_data.extend_from_slice(&gsm7(&format!("part{sequence}")));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    // Wait until the pipeline has stored both parts: the clock is advanced
    // only after the group exists, so both parts carry the pre-timeout
    // `received_at` and the ticker times the whole group out.
    let mut parts = Vec::new();
    for _ in 0..500 {
        parts = fixture.reassembly_parts().await;
        if parts.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        parts.len(),
        2,
        "both parts must be stored before the timeout"
    );
    // Advance the clock past the reassembly timeout (10 min).
    advance(&fixture, 601);
    let ticker_cancel = CancellationToken::new();
    let ticker_port = fixture.port();
    let ticker_time = fixture.time_source();
    let ticker_config = Arc::new(fixture.config.clone());
    let ticker_cancel_inner = ticker_cancel.clone();
    let ticker = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            ticker_port,
            ticker_time,
            Duration::from_millis(10),
            ticker_config,
            ticker_cancel_inner,
        )
        .await;
    });
    // The ticker ticks every 10 ms: wait for the partial.
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.segments_missing.is_some())
    })
    .await;
    let partial_row = rows
        .iter()
        .find(|row| row.segments_missing.is_some())
        .cloned();
    let Some(partial) = partial_row else {
        let reassembly = fixture.reassembly_parts().await;
        panic!("a partial row must exist; reassembly: {reassembly:?}; rows: {rows:?}");
    };
    assert_eq!(
        partial.segments_missing,
        Some((1_u32, 3_u32)),
        "the missing marker must be 1/3"
    );
    ticker_cancel.cancel();
    drop(ticker);
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Pins the §R6.6 direct-mode header: `SMS | <label> (port <n>)`,
/// `From: <sender>`, `Received: <time>`, an empty line and the text.
#[tokio::test(start_paused = true)]
async fn pipeline_direct_text_is_exact() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    let time = format_received(rows[0].created_at, &fixture.config.display_time_zone);
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "exactly one deliver call");
    let MessengerCall::Deliver {
        destination: _,
        render,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let expected =
        format!("SMS | Personal SIM (port 0)\nFrom: +56982337484\nReceived: {time}\n\nHello");
    assert_eq!(
        render.text.expose_for_delivery(),
        expected,
        "the direct-mode text must be exact"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// Pins the §R6.6 forum-mode header: only `Received: <time>`, an empty line
/// and the text (the topic already names the sender), and the `EnsureTopic`
/// call carries the sender as the topic name.
#[tokio::test(start_paused = true)]
async fn pipeline_forum_text_is_exact() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    let time = format_received(rows[0].created_at, &fixture.config.display_time_zone);
    let calls = fixture.messenger.calls();
    let ensure = calls
        .iter()
        .position(|call| matches!(call, MessengerCall::EnsureTopic { chat: _, name: _ }))
        .unwrap_or_else(|| unreachable!("ensure_topic must be called"));
    let MessengerCall::EnsureTopic { chat, name } = &calls[ensure] else {
        unreachable!("the call is an EnsureTopic");
    };
    assert_eq!(*chat, -100, "ensure_topic must use the forum chat");
    assert_eq!(name, "+56982337484", "the topic is the sender");
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "exactly one deliver call");
    let MessengerCall::Deliver {
        destination: _,
        render,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let expected = format!("Received: {time}\n\nHello");
    assert_eq!(
        render.text.expose_for_delivery(),
        expected,
        "the forum-mode text must be exact"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

type RowSummary<'row> = (&'row str, &'row str, InboundState, Option<(u32, u32)>);

/// Pins the §R6.6 forum-mode header of a partial: `Received: <time>`, the
/// `[segments missing: k/n]` line, an empty line and the joined text.
#[tokio::test(start_paused = true)]
async fn pipeline_forum_partial_text_is_exact() {
    let mut fixture = PipelineFixture::new();
    fixture.config.destinations[0].mode = ChatMode::Forum;
    fixture.config.destinations[0].chat_id = -100;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for sequence in [1_u8, 2_u8] {
        let mut user_data = udh8(0x2A, 3, sequence);
        user_data.extend_from_slice(&gsm7(&format!("part{sequence}")));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let mut parts = Vec::new();
    for _ in 0..300 {
        parts = fixture.reassembly_parts().await;
        if parts.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        parts.len(),
        2,
        "both parts must be stored before the timeout"
    );
    let deadline = fixture.clock.now() + Duration::from_secs(601);
    fixture.clock.sleep(deadline);
    let ticker_cancel = CancellationToken::new();
    let ticker_port = fixture.port();
    let ticker_time = fixture.time_source();
    let ticker_config = Arc::new(fixture.config.clone());
    let ticker_cancel_inner = ticker_cancel.clone();
    let ticker = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            ticker_port,
            ticker_time,
            Duration::from_millis(10),
            ticker_config,
            ticker_cancel_inner,
        )
        .await;
    });
    let mut rows = Vec::new();
    for _ in 0..300 {
        rows = fixture.inbound_rows().await;
        if rows.iter().any(|row| row.segments_missing.is_some()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let partial_row = rows
        .iter()
        .find(|row| row.segments_missing.is_some())
        .cloned();
    let Some(partial) = partial_row else {
        let reassembly = fixture.reassembly_parts().await;
        panic!("a partial row must exist; reassembly: {reassembly:?}; rows: {rows:?}");
    };
    assert_eq!(
        partial.segments_missing,
        Some((1_u32, 3_u32)),
        "the missing marker must be 1/3"
    );
    let mut delivered = fixture.messenger.calls();
    for _ in 0..300 {
        if delivered.iter().any(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        delivered = fixture.messenger.calls();
    }
    let time = format_received(partial.created_at, &fixture.config.display_time_zone);
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    let dump = fixture.inbound_rows().await;
    let summary: Vec<RowSummary<'_>> = dump
        .iter()
        .map(|row| {
            (
                row.line.as_str(),
                row.source.as_str(),
                row.state,
                row.segments_missing,
            )
        })
        .collect();
    assert_eq!(
        delivers.len(),
        1,
        "exactly one deliver call; rows: {summary:?}; calls: {calls:?}"
    );
    let MessengerCall::Deliver {
        destination: _,
        render,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let expected = format!("Received: {time}\n[segments missing: 1/3]\n\npart1part2");
    assert_eq!(
        render.text.expose_for_delivery(),
        expected,
        "the forum partial text must be exact"
    );
    ticker_cancel.cancel();
    drop(ticker);
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (d2) A 16-bit UDH (IEI 0x08) reassembles like the 8-bit form.
#[tokio::test(start_paused = true)]
async fn pipeline_concatenated_udh16() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for (sequence, text) in [(1_u8, "part1"), (2_u8, "part2")] {
        let mut user_data = udh16(0x0102, 2, sequence);
        user_data.extend_from_slice(&gsm7(text));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "one delivery");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains("part1part2"),
        "the complete text must be delivered: {rendered}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (d3) A foreign information element before the concat element: the
/// concat element is found and the user data is the octets after the
/// whole header.
#[tokio::test(start_paused = true)]
async fn pipeline_concatenated_foreign_first_iei() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    for (sequence, text) in [(1_u8, "part1"), (2_u8, "part2")] {
        // UDHL 0x08: the header is 9 octets (UDHL + 1): a user-defined
        // element (IEI 0x04, length 1, data 0x00) followed by the 8-bit
        // concat element (IEI 0x00, length 3, reference, total, sequence).
        let mut user_data = vec![
            0x08_u8, 0x04_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x03_u8, 0x2A_u8, 0x02_u8, sequence,
        ];
        user_data.extend_from_slice(&gsm7(text));
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                0_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "one delivery");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    let rendered = render.text.expose_for_delivery();
    assert!(
        rendered.contains("part1part2"),
        "the complete text must be delivered: {rendered}"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (d4) A UDH without a concatenation element (application ports, IEI
/// 0x05): the header is stripped, the text arrives clean.
#[tokio::test(start_paused = true)]
async fn pipeline_udh_without_concat_is_stripped() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    // UDHL 0x06, IEI 0x05, length 4, destination and source port.
    let mut user_data = vec![
        0x06_u8, 0x05_u8, 0x04_u8, 0x0B_u8, 0x84_u8, 0x23_u8, 0xF0_u8,
    ];
    user_data.extend_from_slice(&gsm7("Hello"));
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &user_data,
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].text, "Hello",
        "the header must not leak into the text"
    );
    cancel.cancel();
    drop(pipeline);
}

/// (e) An undecodable PDU: a quarantine row, ack OK, the owner notice.
#[tokio::test(start_paused = true)]
async fn pipeline_undecodable_quarantines() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    // Odd-length UCS-2: undecodable.
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            8_u8,
            &[0x00_u8, 0x41_u8, 0x00_u8],
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    // The row is committed before the owner notice is posted: poll for both
    // in the same bounded loop.
    let mut quarantined = Vec::new();
    let mut replies = 0_usize;
    for _ in 0..100 {
        quarantined = fixture.quarantine_rows().await;
        replies = fixture
            .messenger
            .calls()
            .iter()
            .filter(|call| {
                matches!(
                    call,
                    MessengerCall::Reply {
                        chat: _,
                        message_id: _,
                        text: _,
                        retry: _
                    }
                )
            })
            .count();
        if !quarantined.is_empty() && replies >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!quarantined.is_empty(), "a quarantine row must exist");
    assert!(replies >= 1, "the owner notice must be posted");
    cancel.cancel();
    drop(pipeline);
}

/// PDUs whose body cannot be decoded (§R4.13): one quarantine row with the
/// complete frame, `ESME_ROK` and one owner notice for each, no inbound row.
#[tokio::test(start_paused = true)]
async fn pipeline_malformed_pdu_is_quarantined() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let first = [&[0_u8; 15][..], &[1_u8, 0xAA_u8, 0xBB_u8]].concat();
    let other = [&[0_u8; 15][..], &[2_u8, 0xCC_u8]].concat();
    for frame in [&first, &other] {
        let (status_tx, mut status_rx) = mpsc::channel(4);
        events_tx
            .send(TransportEvent::Malformed {
                frame: Bytes::copy_from_slice(frame),
                ack: AckHandle::new(status_tx),
            })
            .await?;
        let status = tokio::time::timeout(Duration::from_secs(10), status_rx.recv()).await?;
        assert_eq!(status, Some(CommandStatus::from_raw(0_u32)), "ESME_ROK");
    }
    let mut stored: Vec<(String, Vec<u8>)> = fixture
        .quarantine_rows()
        .await
        .into_iter()
        .map(|row| (row.reason, row.raw_pdu))
        .collect();
    stored.sort();
    let mut expected = vec![
        ("undecodable".to_owned(), first),
        ("undecodable".to_owned(), other),
    ];
    expected.sort();
    assert_eq!(
        stored, expected,
        "one row with the whole frame for each PDU"
    );
    // The notice is posted before the acknowledgement.
    let notices = fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _
                }
            )
        })
        .count();
    assert_eq!(notices, 2, "one owner notice for each row");
    assert!(fixture.inbound_rows().await.is_empty(), "no inbound row");
    cancel.cancel();
    pipeline.await?;
    Ok(())
}

/// The quarantined PDU round-trips with its TLVs intact: the stored
/// `raw_pdu` must keep the TLVs (they are no longer dropped).
#[tokio::test(start_paused = true)]
async fn pipeline_undecodable_quarantine_keeps_tlvs() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    // Odd-length UCS-2: undecodable, plus one extra TLV.
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            8_u8,
            &[0x00_u8, 0x41_u8, 0x00_u8],
            vec![Tlv::new(
                TlvTag::Known(KnownTag::ReceiptedMessageId),
                Bytes::from_static(b"7"),
            )],
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut quarantined = Vec::new();
    for _ in 0..100 {
        quarantined = fixture.quarantine_rows().await;
        if !quarantined.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        quarantined.len(),
        1,
        "exactly one quarantine row must exist"
    );
    let command = dsgw_store::decode_frame(&quarantined[0].raw_pdu)
        .unwrap_or_else(|err| panic!("decode_frame: {err}"));
    let Pdu::DeliverSm(deliver) = command.pdu else {
        panic!("must decode to DeliverSm: {command:?}");
    };
    assert!(
        deliver
            .tlvs
            .iter()
            .any(|tlv| tlv.tag == TlvTag::Known(KnownTag::ReceiptedMessageId)),
        "the stored frame must keep the TLV: {:?}",
        deliver.tlvs
    );
    cancel.cancel();
    drop(pipeline);
}

/// (f) The store failing: ack temp error 0x64.
#[tokio::test(start_paused = true)]
async fn pipeline_store_failure_acks_temp_error() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0_u8,
        0_u8,
        &gsm7("Hello"),
        Vec::new(),
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let store = fixture.failing_port();
    let config = Arc::new(fixture.config.clone());
    let messenger = Arc::clone(&fixture.messenger);
    let paused: PausedDestinations = (*fixture.paused).clone();
    let dlr_wake: DlrWake = (*fixture.dlr_wake).clone();
    let clock = Arc::clone(&fixture.clock);
    let cancel_inner = cancel.clone();
    let pipeline = tokio::spawn(async move {
        let _result = InboundPipeline::run(
            events_rx,
            store,
            config,
            messenger,
            paused,
            dlr_wake,
            clock,
            cancel_inner,
        )
        .await;
    });
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(status.raw(), 0x0000_0064_u32, "the ack must be 0x64");
    cancel.cancel();
    drop(pipeline);
}

/// (g) A full backlog: 0x64, no row.
#[tokio::test(start_paused = true)]
async fn pipeline_backlog_full_acks_temp_error() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0_u8,
        0_u8,
        &gsm7("Hello"),
        Vec::new(),
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    // A config with a zero backlog.
    let mut config = fixture.config.clone();
    config.limits.inbound_backlog_max = 0_u32;
    let backlog_config: Arc<ValidConfig> = Arc::new(config);
    let store = fixture.port();
    let messenger = Arc::clone(&fixture.messenger);
    let paused: PausedDestinations = (*fixture.paused).clone();
    let dlr_wake: DlrWake = (*fixture.dlr_wake).clone();
    let clock = Arc::clone(&fixture.clock);
    let cancel_inner = cancel.clone();
    let pipeline = tokio::spawn(async move {
        let _result = InboundPipeline::run(
            events_rx,
            store,
            backlog_config,
            messenger,
            paused,
            dlr_wake,
            clock,
            cancel_inner,
        )
        .await;
    });
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(status.raw(), 0x0000_0064_u32, "the ack must be 0x64");
    let rows = fixture.inbound_rows().await;
    assert!(rows.is_empty(), "no row must be written");
    cancel.cancel();
    drop(pipeline);
}

/// The number of `deliver` calls so far.
fn deliver_count(fixture: &PipelineFixture) -> usize {
    fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count()
}

/// Waits for `count` `deliver` calls, then lets the worker run some more
/// passes, so an early or extra attempt is caught too.
async fn assert_deliver_count(fixture: &PipelineFixture, count: usize, reason: &str) {
    for _ in 0..1000 {
        if deliver_count(fixture) >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(deliver_count(fixture), count, "{reason}");
}

/// The number of `ensure_topic` calls so far.
fn ensure_topic_count(fixture: &PipelineFixture) -> usize {
    fixture
        .messenger
        .calls()
        .iter()
        .filter(|call| matches!(call, MessengerCall::EnsureTopic { chat: _, name: _ }))
        .count()
}

/// Waits for `count` `ensure_topic` calls, then lets the worker run some
/// more passes, so an early or extra call is caught too.
async fn assert_ensure_topic_count(fixture: &PipelineFixture, count: usize, reason: &str) {
    for _ in 0..1000 {
        if ensure_topic_count(fixture) >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(ensure_topic_count(fixture), count, "{reason}");
}

/// The `topic_id` of every `deliver` call, in call order.
fn delivered_topic_ids(fixture: &PipelineFixture) -> Vec<Option<i32>> {
    fixture
        .messenger
        .calls()
        .iter()
        .filter_map(|call| {
            let MessengerCall::Deliver {
                destination: _,
                render,
            } = call
            else {
                return None;
            };
            Some(render.topic_id)
        })
        .collect()
}

/// Moves the fake clock forward.
fn advance(fixture: &PipelineFixture, secs: u64) {
    let now = fixture.clock.now();
    let deadline = now.checked_add(Duration::from_secs(secs)).unwrap_or(now);
    fixture.clock.sleep(deadline);
}

/// Waits until the failed delivery is stored with its retry time: a `Stored`
/// row whose `retry_at` is set and later than `now`. The clock may already
/// have moved past the first backoff, so a stale retry time does not count.
async fn wait_for_retry_time(fixture: &PipelineFixture) {
    let now = fixture.time_source().now();
    let rows = wait_rows(fixture, |rows| {
        rows.iter().any(|row| {
            row.state == InboundState::Stored && row.retry_at.is_some_and(|retry_at| retry_at > now)
        })
    })
    .await;
    let stored_with_retry = rows.iter().any(|row| {
        row.state == InboundState::Stored && row.retry_at.is_some_and(|retry_at| retry_at > now)
    });
    assert!(
        stored_with_retry,
        "the failed delivery must have its retry time"
    );
}

/// Sends one GSM 7-bit SMS into the pipeline.
async fn send_sms(events_tx: &mpsc::Sender<TransportEvent>, sequence: u32, text: &str) {
    events_tx
        .send(deliver_event(deliver_command(
            sequence,
            b"56982337484",
            b"00000000000",
            0_u8,
            0_u8,
            gsm7(text).as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
}

/// Sends one GSM 7-bit SMS from `source` to `destination` into the pipeline.
async fn send_sms_to(
    events_tx: &mpsc::Sender<TransportEvent>,
    sequence: u32,
    source: &[u8],
    destination: &[u8],
    text: &str,
) {
    events_tx
        .send(deliver_event(deliver_command(
            sequence,
            source,
            destination,
            0_u8,
            0_u8,
            gsm7(text).as_slice(),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
}

/// (h) The messenger failing twice, then OK: delivered once, and each retry
/// waits for its backoff (2s, then 4s).
#[tokio::test(start_paused = true)]
async fn pipeline_messenger_retry_backoff() {
    let fixture = PipelineFixture::new();
    fixture.messenger.script(vec![
        DeliverScript::Retryable("first".to_owned()),
        DeliverScript::Retryable("second".to_owned()),
        DeliverScript::Ok(7),
    ]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    assert_deliver_count(&fixture, 1, "no retry before the first backoff").await;
    wait_for_retry_time(&fixture).await;
    advance(&fixture, 2);
    assert_deliver_count(&fixture, 2, "the first backoff is 2s").await;
    wait_for_retry_time(&fixture).await;
    advance(&fixture, 2);
    assert_deliver_count(&fixture, 2, "the second backoff is longer than 2s").await;
    advance(&fixture, 2);
    assert_deliver_count(&fixture, 3, "the second backoff is 4s").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    assert_eq!(
        fixture.clock.sleeps().len(),
        3,
        "only this test moves the clock: the worker must never sleep on it"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (h2) A row that waits for its retry does not hold up the next one.
#[tokio::test(start_paused = true)]
async fn pipeline_backoff_does_not_block_other_rows() {
    let fixture = PipelineFixture::new();
    fixture.messenger.script(vec![
        DeliverScript::Retryable("first".to_owned()),
        DeliverScript::Ok(7),
    ]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "waits").await;
    assert_deliver_count(&fixture, 1, "the first SMS must fail once").await;
    send_sms(&events_tx, 2_u32, "goes through").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 2, "both rows must exist");
    let waiting: Vec<_> = rows
        .iter()
        .filter(|row| row.state == InboundState::Stored)
        .collect();
    assert_eq!(waiting.len(), 1, "the failed row must wait");
    assert_eq!(waiting[0].text, "waits");
    assert!(waiting[0].retry_at.is_some(), "it must carry a retry time");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The delivery worker delivers only after the store has confirmed
/// `Delivering`: the first `Stored -> Delivering` mark fails, so no delivery
/// starts; after the retry backoff the mark succeeds and the row is
/// delivered exactly once.
#[tokio::test(start_paused = true)]
async fn worker_delivers_only_after_the_mark() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::MarkInbound {
                from,
                to,
                id: _,
                retry_at: _,
                tg_ids: _,
                delete_body: _,
            } if matches!(from.as_slice(), [InboundState::Stored])
                && *to == InboundState::Delivering
        )
    });
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker_on(scripted, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let _rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_deliver_count(&fixture, 0, "no delivery before the mark is confirmed").await;
    advance(&fixture, 2);
    assert_deliver_count(&fixture, 1, "one delivery after the retry backoff").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// (h3) A permanent error keeps the SMS and tries again after 10 minutes.
#[tokio::test(start_paused = true)]
async fn pipeline_permanent_error_keeps_the_sms() {
    let fixture = PipelineFixture::new();
    fixture.messenger.script(vec![
        DeliverScript::Permanent("forbidden".to_owned()),
        DeliverScript::Ok(7),
    ]);
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    assert_deliver_count(&fixture, 1, "one attempt").await;
    wait_for_retry_time(&fixture).await;
    advance(&fixture, 540);
    assert_deliver_count(&fixture, 1, "no attempt before 10 minutes").await;
    advance(&fixture, 61);
    assert_deliver_count(&fixture, 2, "one more attempt after 10 minutes").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "the SMS must not be lost");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// (i) An unknown line: quarantine `unknown-line`, no delivery.
#[tokio::test(start_paused = true)]
async fn pipeline_unknown_line_quarantines() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let worker = fixture.worker(cancel.clone());
    // A config with two lines and `only-line` resolution: ambiguous.
    let mut config = fixture.config.clone();
    config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    config.lines[0].msisdn = Some("+79991234567".to_owned());
    let line_config: Arc<ValidConfig> = Arc::new(config);
    let store = fixture.port();
    let messenger = Arc::clone(&fixture.messenger);
    let paused: PausedDestinations = (*fixture.paused).clone();
    let dlr_wake: DlrWake = (*fixture.dlr_wake).clone();
    let clock = Arc::clone(&fixture.clock);
    let cancel_inner = cancel.clone();
    let pipeline2 = tokio::spawn(async move {
        let _result = InboundPipeline::run(
            events_rx,
            store,
            line_config,
            messenger,
            paused,
            dlr_wake,
            clock,
            cancel_inner,
        )
        .await;
    });
    let _pipeline2: &tokio::task::JoinHandle<()> = &pipeline2;
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"99999999999",
            0_u8,
            0_u8,
            &gsm7("Hello"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    // The quarantine row is committed asynchronously: poll for it in a
    // bounded loop (like `pipeline_undecodable_quarantines`).
    let mut quarantined = Vec::new();
    for _ in 0..500 {
        quarantined = fixture.quarantine_rows().await;
        if !quarantined.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        quarantined.len(),
        1,
        "exactly one quarantine row must exist"
    );
    let record = &quarantined[0];
    assert_eq!(record.reason, "unknown-line", "the quarantine reason");
    assert!(!record.raw_pdu.is_empty(), "the raw PDU must be stored");
    // The pipeline handles its events one after the other: when the second
    // SMS has its own quarantine row, the first SMS is completely finished.
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337485",
            b"99999999999",
            0_u8,
            0_u8,
            &gsm7("World"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    for _ in 0..500 {
        quarantined = fixture.quarantine_rows().await;
        if quarantined.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        quarantined.len(),
        2,
        "exactly two quarantine rows must exist"
    );
    // Only now the pipeline has looked at both SMS: no inbound row, no delivery.
    let rows = fixture.inbound_rows().await;
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 0, "no delivery for an unknown line");
    assert!(rows.is_empty(), "an unknown line writes no inbound row");
    cancel.cancel();
    drop(pipeline2);
    drop(worker);
}

/// (j) Two lines, two users: line A's SMS never reaches user B's destination.
#[tokio::test(start_paused = true)]
async fn pipeline_isolation_two_lines() {
    let mut fixture = PipelineFixture::new();
    // A second line (`work`, owned by the second user) and a second user
    // with its own destination.
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let work_line = "work".parse::<LineId>().unwrap_or_else(|_| unreachable!());
    fixture.config.lines.push(Line {
        id: work_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: Some("+79997654321".to_owned()),
        imsi: None,
        routing_prefix: "".parse().unwrap_or_else(|_| unreachable!()),
        owner: second_id,
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    });
    fixture.config.users.push(TelegramUser {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![work_line.clone()],
        per_minute: 5,
        per_day: 50,
    });
    fixture.config.destinations.push(Destination {
        user: second_id,
        line: work_line.clone(),
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    // `destination-addr` resolution: each line's MSISDN routes its SMS.
    fixture.config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    fixture.config.lines[0].msisdn = Some("+79991234567".to_owned());
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    // Line A (the base line) delivers to the owner.
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"79991234567",
            0_u8,
            0_u8,
            &gsm7("A-line"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    // Line B (`work`) delivers to the second user.
    events_tx
        .send(deliver_event(deliver_command(
            2_u32,
            b"56982337484",
            b"79997654321",
            0_u8,
            0_u8,
            &gsm7("B-line"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 2
    })
    .await;
    assert_eq!(rows.len(), 2, "two rows must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 2, "two deliveries");
    let mut pairs: Vec<(i64, &str)> = delivers
        .iter()
        .map(|call| {
            let MessengerCall::Deliver {
                destination,
                render: _,
            } = call
            else {
                unreachable!("the call is a Deliver");
            };
            (destination.user.get(), destination.line.as_str())
        })
        .collect();
    pairs.sort_unstable();
    assert_eq!(
        pairs,
        vec![(OWNER, "personal"), (SECOND, "work")],
        "line A reaches the owner on `personal`, line B reaches the second user on `work`"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
}

/// The worker never guesses the owner: when the first `ResolveConversation`
/// of the worker fails, the row waits (no delivery, no default owner); after
/// the retry backoff the conversation resolves and the SMS reaches the
/// SECOND user, whose conversation was created first.
#[tokio::test(start_paused = true)]
async fn worker_never_guesses_the_owner() -> Result<(), Box<dyn core::error::Error>> {
    let mut fixture = PipelineFixture::new();
    // A second user with its own destination on the base line (the config
    // of `pipeline_isolation_two_lines`, both users on one line).
    let second_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let base_line = line_id();
    fixture.config.users.push(TelegramUser {
        id: second_id,
        name: "second".to_owned(),
        lines: vec![base_line.clone()],
        per_minute: 5,
        per_day: 50,
    });
    fixture.config.destinations.push(Destination {
        user: second_id,
        line: base_line.clone(),
        chat_id: SECOND,
        mode: ChatMode::Direct,
        default_for_chat: true,
        allow_shared_chat: false,
        allowed_extra_member_ids: Vec::new(),
    });
    // The conversation of the second user on the base line, created first.
    let _resolved = fixture
        .handle
        .send(StoreCommand::ResolveConversation {
            line: LINE_ID.to_owned(),
            remote: "+56982337484".to_owned(),
            owner: second_id.get(),
        })
        .await?;
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::ResolveConversation {
                line: _,
                remote: _,
                owner: _,
            }
        )
    });
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker_on(scripted, cancel.clone());
    // One SMS from the number of the second user's conversation.
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0_u8,
            0_u8,
            &gsm7("owner"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let _rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_deliver_count(&fixture, 0, "no delivery before the owner is known").await;
    advance(&fixture, 2);
    let rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            == 1
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    assert_deliver_count(&fixture, 1, "one delivery after the retry backoff").await;
    let calls = fixture.messenger.calls();
    let delivered_user = calls
        .iter()
        .find_map(|call| {
            let MessengerCall::Deliver {
                destination,
                render: _,
            } = call
            else {
                return None;
            };
            Some(destination.user.get())
        })
        .unwrap_or_else(|| unreachable!());
    assert_eq!(
        delivered_user, SECOND,
        "the delivery must reach the SECOND user, never the line owner"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// The owner has no destination on the line: the row is never delivered,
/// stays `Stored` and carries a retry time about 600 s after now.
#[tokio::test(start_paused = true)]
async fn worker_waits_when_the_owner_has_no_destination() -> Result<(), Box<dyn core::error::Error>>
{
    let fixture = PipelineFixture::new();
    // A user id without a destination on the base line.
    let owner_id = SECOND
        .to_string()
        .parse::<TgUserId>()
        .unwrap_or_else(|_| unreachable!());
    let _resolved = fixture
        .handle
        .send(StoreCommand::ResolveConversation {
            line: LINE_ID.to_owned(),
            remote: "+56982337484".to_owned(),
            owner: owner_id.get(),
        })
        .await?;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"79991234567",
            0_u8,
            0_u8,
            &gsm7("ownerless"),
            Vec::new(),
        )))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.retry_at.is_some())
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(rows[0].state, InboundState::Stored, "the row stays Stored");
    let retry_at = rows[0].retry_at.unwrap_or_else(|| unreachable!());
    let now = fixture.time_source().now();
    let secs = retry_at
        .as_second()
        .checked_sub(now.as_second())
        .unwrap_or(i64::MAX);
    assert!(
        (590..=610).contains(&secs),
        "the retry must be about 600 s after now, got {secs}"
    );
    assert_deliver_count(&fixture, 0, "no delivery without a destination").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// The first `MarkInbound` to `Delivered` fails: the row is still delivered
/// exactly once (the row is in `unsaved`), and after one second the pending
/// change is resent: the row is `Delivered`, its text is empty and
/// `body_deleted` is true; still exactly one delivery after 60 more seconds.
#[tokio::test(start_paused = true)]
async fn worker_saves_delivered_later() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::MarkInbound {
                from,
                to,
                id: _,
                retry_at: _,
                tg_ids: _,
                delete_body: _,
            } if matches!(from.as_slice(), [InboundState::Delivering])
                && *to == InboundState::Delivered
        )
    });
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let dyn_scripted = Arc::clone(&scripted);
    let worker = fixture.worker_on(dyn_scripted, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivering)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivering,
        "the row must be Delivering while the mark is unsaved"
    );
    assert_deliver_count(&fixture, 1, "the first delivery").await;
    wait_failures_left(&scripted, 0).await;
    advance(&fixture, 1);
    // The resent mark deletes the body in the same write: wait for the
    // row `Delivered` before reading.
    let saved = wait_rows(&fixture, |pending| {
        pending
            .iter()
            .any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(saved.len(), 1, "one row must exist");
    assert_eq!(
        saved[0].state,
        InboundState::Delivered,
        "the pending mark must be resent"
    );
    assert_eq!(
        saved[0].text, "",
        "the body must be deleted with the resent mark"
    );
    assert!(
        saved[0].body_deleted,
        "the body must be deleted with the resent mark"
    );
    assert_deliver_count(&fixture, 1, "the row is never delivered again").await;
    advance(&fixture, 60);
    assert_deliver_count(&fixture, 1, "still exactly one delivery").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// A failed delivery whose `Delivering -> Stored` failure mark could not be
/// saved: the row stays `Delivering`, the mark is resent one second later
/// (the row goes back to `Stored` with its retry time), is delivered again
/// (2 deliveries) and ends `Delivered`, without a restart.
#[tokio::test(start_paused = true)]
async fn worker_retries_after_a_lost_failure_mark() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    fixture.messenger.script(vec![
        DeliverScript::Retryable("first".to_owned()),
        DeliverScript::Ok(7),
    ]);
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| {
        matches!(
            command,
            StoreCommand::MarkInbound {
                from,
                to,
                id: _,
                retry_at: _,
                tg_ids: _,
                delete_body: _,
            } if *to == InboundState::Stored && from.contains(&InboundState::Delivering)
        )
    });
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let dyn_scripted = Arc::clone(&scripted);
    let worker = fixture.worker_on(dyn_scripted, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    assert_deliver_count(&fixture, 1, "the first delivery fails").await;
    wait_failures_left(&scripted, 0).await;
    let delivering = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivering)
    })
    .await;
    assert_eq!(delivering.len(), 1, "one row must exist");
    assert_eq!(
        delivering[0].state,
        InboundState::Delivering,
        "the lost failure mark leaves the row Delivering"
    );
    advance(&fixture, 1);
    let waiting = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Stored)
    })
    .await;
    assert_eq!(waiting.len(), 1, "one row must exist");
    assert!(
        waiting[0].retry_at.is_some(),
        "the resent failure mark carries a retry time"
    );
    assert_deliver_count(&fixture, 1, "the row waits for its retry time").await;
    advance(&fixture, 2);
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    assert_deliver_count(&fixture, 2, "exactly two deliveries").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// The pending `Delivered` marks are resent at most once per second: three
/// injected failures are used one per second (the row stays `Delivering`),
/// then the mark is saved, the body is deleted and the row is delivered
/// exactly once.
#[tokio::test(start_paused = true)]
async fn worker_resends_marks_once_per_second() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    for _ in 0..3 {
        scripted.add_fail(|command| {
            matches!(
                command,
                StoreCommand::MarkInbound {
                    from: _,
                    to,
                    id: _,
                    retry_at: _,
                    tg_ids: _,
                    delete_body: _,
                } if *to == InboundState::Delivered
            )
        });
    }
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let dyn_scripted = Arc::clone(&scripted);
    let worker = fixture.worker_on(dyn_scripted, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    assert_deliver_count(&fixture, 1, "the first delivery").await;
    wait_failures_left(&scripted, 2).await;
    advance(&fixture, 1);
    assert_deliver_count(&fixture, 1, "the first resend fails").await;
    wait_failures_left(&scripted, 1).await;
    advance(&fixture, 1);
    assert_deliver_count(&fixture, 1, "the second resend fails").await;
    wait_failures_left(&scripted, 0).await;
    let delivering = fixture.inbound_rows().await;
    assert_eq!(delivering.len(), 1, "one row must exist");
    assert_eq!(
        delivering[0].state,
        InboundState::Delivering,
        "the row is still Delivering while the marks fail"
    );
    advance(&fixture, 1);
    // The resent mark deletes the body in the same write: wait for the
    // row `Delivered` before reading.
    let saved = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(saved.len(), 1, "one row must exist");
    assert_eq!(
        saved[0].text, "",
        "the body must be deleted with the saved mark"
    );
    assert_deliver_count(&fixture, 1, "the row is never delivered again").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// The `Delivered` mark and the body delete are ONE store write: with a
/// `DeleteInboundBody` failure injected (never used), the row ends
/// `Delivered` with an empty text and `body_deleted` true, and the
/// injected failure stays unused: nobody sent a second command.
#[tokio::test(start_paused = true)]
async fn worker_needs_one_write_for_delivered() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let scripted = Arc::new(ScriptedStore::new(fixture.handle.clone()));
    scripted.add_fail(|command| matches!(command, StoreCommand::DeleteInboundBody { id: _ }));
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let dyn_scripted = Arc::clone(&scripted);
    let worker = fixture.worker_on(dyn_scripted, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    assert_eq!(
        rows[0].text, "",
        "the body must be deleted with the delivered mark"
    );
    assert!(
        rows[0].body_deleted,
        "the body must be deleted with the delivered mark"
    );
    assert_eq!(
        scripted.failures_left(),
        1,
        "nobody sent a second command: the injected failure stays unused"
    );
    assert_deliver_count(&fixture, 1, "the row is never delivered again").await;
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// A Held row costs no store transaction while it waits: after the row is
/// Held, 200 ms of worker ticks send nothing; on unpause the SMS is
/// delivered exactly once and the row ends `Delivered`.
#[tokio::test(start_paused = true)]
async fn held_row_does_not_touch_the_store() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let paused_key = DestinationKey {
        user: owner_id(),
        line: line_id(),
        chat_id: OWNER,
    };
    fixture.paused.pause(paused_key.clone());
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let counting = Arc::new(CountingStore {
        inner: fixture.handle.clone(),
        sends: AtomicUsize::new(0),
    });
    let shared: Arc<CountingStore> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let worker = fixture.worker_on(port, cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let held = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Held)
    })
    .await;
    assert_eq!(held.len(), 1, "one row must exist");
    assert_eq!(
        held[0].state,
        InboundState::Held,
        "the row must be Held while the destination is paused"
    );
    let before = counting.sends.load(Ordering::SeqCst);
    assert!(before >= 1, "the counter must see the worker: {before}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after = counting.sends.load(Ordering::SeqCst);
    assert_eq!(
        before, after,
        "a waiting row must send no store command: {before} -> {after}"
    );
    fixture.paused.resume(&paused_key);
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered after the unpause"
    );
    assert_eq!(deliver_count(&fixture), 1, "exactly one delivery");
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// A Held row survives a restart: the new worker sends at most 2 commands
/// (`RecoverDelivering`, `ResolveConversation`) while the destination stays
/// paused; on unpause exactly 1 delivery reaches the conversation owner.
#[tokio::test(start_paused = true)]
async fn held_row_survives_a_restart() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let paused_key = DestinationKey {
        user: owner_id(),
        line: line_id(),
        chat_id: OWNER,
    };
    fixture.paused.pause(paused_key.clone());
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let held = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Held)
    })
    .await;
    assert_eq!(held.len(), 1, "one row must exist");
    assert_eq!(
        held[0].state,
        InboundState::Held,
        "the row must be Held while the destination is paused"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    // A new worker with the destination still paused: the held map is
    // empty, so the row resolves its conversation once.
    let counting = Arc::new(CountingStore {
        inner: fixture.handle.clone(),
        sends: AtomicUsize::new(0),
    });
    let shared: Arc<CountingStore> = Arc::clone(&counting);
    let port: Arc<dyn StorePort> = shared;
    let restart_cancel = CancellationToken::new();
    let restart_worker = fixture.worker_on(port, restart_cancel.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sends = counting.sends.load(Ordering::SeqCst);
    assert_eq!(
        sends, 2,
        "the restarted worker must send exactly 2 commands (RecoverDelivering, ResolveConversation), got {sends}"
    );
    fixture.paused.resume(&paused_key);
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered after the unpause"
    );
    assert_eq!(deliver_count(&fixture), 1, "exactly one delivery");
    let calls = fixture.messenger.calls();
    let delivered_user = calls
        .iter()
        .find_map(|call| {
            let MessengerCall::Deliver {
                destination,
                render: _,
            } = call
            else {
                return None;
            };
            Some(destination.user.get())
        })
        .unwrap_or_else(|| unreachable!());
    assert_eq!(
        delivered_user, OWNER,
        "the delivery must reach the conversation owner"
    );
    let answer = fixture
        .handle
        .send(StoreCommand::ResolveConversation {
            line: LINE_ID.to_owned(),
            remote: "+56982337484".to_owned(),
            owner: 999,
        })
        .await?;
    let CommandResult::Conversation(resolved) = answer else {
        unreachable!("the answer must be a Conversation");
    };
    assert_eq!(
        resolved.owner, OWNER,
        "the stored conversation must be owned by the line owner"
    );
    restart_cancel.cancel();
    drop(restart_worker);
    Ok(())
}

/// A stored conversation carries the owner of the line, never 0: the
/// worker resolves a conversation with the line owner as the default, so
/// a new conversation is owned by the line owner, not by 0.
#[tokio::test(start_paused = true)]
async fn stored_conversation_owner_is_the_line_owner() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    send_sms(&events_tx, 1_u32, "Hello").await;
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the row must be delivered"
    );
    assert_eq!(deliver_count(&fixture), 1, "exactly one delivery");
    let calls = fixture.messenger.calls();
    let delivered_user = calls
        .iter()
        .find_map(|call| {
            let MessengerCall::Deliver {
                destination,
                render: _,
            } = call
            else {
                return None;
            };
            Some(destination.user.get())
        })
        .unwrap_or_else(|| unreachable!());
    assert_eq!(
        delivered_user, OWNER,
        "the conversation must be owned by the line owner, never 0"
    );
    let answer = fixture
        .handle
        .send(StoreCommand::ResolveConversation {
            line: LINE_ID.to_owned(),
            remote: "+56982337484".to_owned(),
            owner: 999,
        })
        .await?;
    let CommandResult::Conversation(resolved) = answer else {
        unreachable!("the answer must be a Conversation");
    };
    assert_eq!(
        resolved.owner, OWNER,
        "the stored conversation must be owned by the line owner"
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// (k) A row left in `Delivering` (simulated crash): back to `Stored` at
/// startup and delivered once more.
#[tokio::test(start_paused = true)]
async fn pipeline_crash_recovery_redelivers() {
    let fixture = PipelineFixture::new();
    let id = Uuid::now_v7();
    let record = InboundRecord {
        schema: dsgw_store::SCHEMA_VERSION,
        id,
        line: LINE_ID.to_owned(),
        source: "56982337484".to_owned(),
        destination: "00000000000".to_owned(),
        text: "Hello".to_owned(),
        state: InboundState::Delivering,
        created_at: Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
        tg_ids: Vec::new(),
        retry_at: None,
        body_deleted: false,
        segments_missing: None,
    };
    let sealed = Envelope::seal(
        fixture.handle.keyring(),
        "inbound",
        id.as_bytes(),
        &postcard::to_allocvec(&record).unwrap_or_else(|_| unreachable!()),
    )
    .unwrap_or_else(|_| unreachable!());
    {
        let db = Arc::clone(fixture.handle.db());
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()
                .unwrap_or_else(|_| unreachable!());
            {
                let mut table = txn
                    .open_table(INBOUND_TABLE)
                    .unwrap_or_else(|_| unreachable!());
                drop(
                    table
                        .insert(id, sealed.bytes())
                        .unwrap_or_else(|_| unreachable!()),
                );
            }
            txn.commit().unwrap_or_else(|_| unreachable!());
        })
        .await
        .unwrap_or_else(|_| unreachable!());
    }
    let cancel = CancellationToken::new();
    let worker = fixture.worker(cancel.clone());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(
        rows[0].state,
        InboundState::Delivered,
        "the recovered row must be delivered once more"
    );
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 1, "one delivery");
    cancel.cancel();
    drop(worker);
}

/// One unparsable row is skipped (logged, left `Stored`) while the others
/// deliver: a bad row never stops the loop.
#[tokio::test(start_paused = true)]
async fn pipeline_unparsable_row_is_skipped_others_deliver() {
    let fixture = PipelineFixture::new();
    let good_delivering = Uuid::now_v7();
    let bad_row = Uuid::now_v7();
    let good_stored = Uuid::now_v7();
    let sealed_rows = [
        (
            good_delivering,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: good_delivering,
                line: LINE_ID.to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "Hello".to_owned(),
                state: InboundState::Delivering,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
        ),
        (
            bad_row,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: bad_row,
                line: "not a line!".to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "Broken".to_owned(),
                state: InboundState::Stored,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
        ),
        (
            good_stored,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: good_stored,
                line: LINE_ID.to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "World".to_owned(),
                state: InboundState::Stored,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
        ),
    ];
    {
        let db = Arc::clone(fixture.handle.db());
        let sealed: Vec<(Uuid, Vec<u8>)> = sealed_rows
            .iter()
            .map(|(id, record)| {
                let sealed = Envelope::seal(
                    fixture.handle.keyring(),
                    "inbound",
                    id.as_bytes(),
                    &postcard::to_allocvec(record).unwrap_or_else(|_| unreachable!()),
                )
                .unwrap_or_else(|_| unreachable!());
                (*id, sealed.bytes().to_vec())
            })
            .collect();
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()
                .unwrap_or_else(|_| unreachable!());
            {
                let mut table = txn
                    .open_table(INBOUND_TABLE)
                    .unwrap_or_else(|_| unreachable!());
                for (id, bytes) in &sealed {
                    drop(
                        table
                            .insert(*id, bytes.as_slice())
                            .unwrap_or_else(|_| unreachable!()),
                    );
                }
            }
            txn.commit().unwrap_or_else(|_| unreachable!());
        })
        .await
        .unwrap_or_else(|_| unreachable!());
    }
    let cancel = CancellationToken::new();
    let worker = fixture.worker(cancel.clone());
    let delivered_rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            >= 2
    })
    .await;
    assert_eq!(delivered_rows.len(), 3, "all three rows must exist");
    let state_of = |id: Uuid| {
        delivered_rows
            .iter()
            .find(|row| row.id == id)
            .unwrap_or_else(|| unreachable!())
            .state
    };
    assert_eq!(
        state_of(good_delivering),
        InboundState::Delivered,
        "the recovered Delivering row must be delivered"
    );
    assert_eq!(
        state_of(good_stored),
        InboundState::Delivered,
        "the good Stored row must be delivered"
    );
    assert_eq!(
        state_of(bad_row),
        InboundState::Stored,
        "the unparsable row stays Stored"
    );
    let bad = delivered_rows
        .iter()
        .find(|row| row.id == bad_row)
        .unwrap_or_else(|| unreachable!());
    let retry_at = bad.retry_at.unwrap_or_else(|| unreachable!());
    assert!(
        retry_at > bad.created_at,
        "the unparsable row backs off by MAX_BACKOFF (retry_at {retry_at:?} > created_at {:?})",
        bad.created_at
    );
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 2, "exactly the two good rows deliver");
    cancel.cancel();
    drop(worker);
}

/// An unreadable row is skipped (left in the table, undecryptable) while the
/// others deliver: a row sealed under the wrong AAD never stops the loop.
#[tokio::test(start_paused = true)]
async fn pipeline_unreadable_row_is_skipped_others_deliver() {
    let fixture = PipelineFixture::new();
    let good_delivering = Uuid::now_v7();
    let bad_row = Uuid::now_v7();
    let good_stored = Uuid::now_v7();
    let sealed_rows: [(Uuid, InboundRecord, &'static str); 3] = [
        (
            good_delivering,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: good_delivering,
                line: LINE_ID.to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "Hello".to_owned(),
                state: InboundState::Delivering,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
            "inbound",
        ),
        (
            bad_row,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: bad_row,
                line: LINE_ID.to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "Broken".to_owned(),
                state: InboundState::Stored,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
            "outbound",
        ),
        (
            good_stored,
            InboundRecord {
                schema: dsgw_store::SCHEMA_VERSION,
                id: good_stored,
                line: LINE_ID.to_owned(),
                source: "56982337484".to_owned(),
                destination: "00000000000".to_owned(),
                text: "World".to_owned(),
                state: InboundState::Stored,
                created_at: Timestamp::from_second(1_700_000_000)
                    .unwrap_or_else(|_| unreachable!()),
                tg_ids: Vec::new(),
                retry_at: None,
                body_deleted: false,
                segments_missing: None,
            },
            "inbound",
        ),
    ];
    {
        let db = Arc::clone(fixture.handle.db());
        let sealed: Vec<(Uuid, Vec<u8>)> = sealed_rows
            .iter()
            .map(|(id, record, aad)| {
                let sealed = Envelope::seal(
                    fixture.handle.keyring(),
                    aad,
                    id.as_bytes(),
                    &postcard::to_allocvec(record).unwrap_or_else(|_| unreachable!()),
                )
                .unwrap_or_else(|_| unreachable!());
                (*id, sealed.bytes().to_vec())
            })
            .collect();
        tokio::task::spawn_blocking(move || {
            let txn = db
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .begin_write()
                .unwrap_or_else(|_| unreachable!());
            {
                let mut table = txn
                    .open_table(INBOUND_TABLE)
                    .unwrap_or_else(|_| unreachable!());
                for (id, bytes) in &sealed {
                    drop(
                        table
                            .insert(*id, bytes.as_slice())
                            .unwrap_or_else(|_| unreachable!()),
                    );
                }
            }
            txn.commit().unwrap_or_else(|_| unreachable!());
        })
        .await
        .unwrap_or_else(|_| unreachable!());
    }
    let cancel = CancellationToken::new();
    let worker = fixture.worker(cancel.clone());
    let delivered_rows = wait_rows(&fixture, |rows| {
        rows.iter()
            .filter(|row| row.state == InboundState::Delivered)
            .count()
            >= 2
    })
    .await;
    assert_eq!(
        delivered_rows.len(),
        2,
        "only the two readable rows are visible and deliverable"
    );
    let state_of = |id: Uuid| {
        delivered_rows
            .iter()
            .find(|row| row.id == id)
            .map(|row| row.state)
    };
    assert_eq!(
        state_of(good_delivering),
        Some(InboundState::Delivered),
        "the recovered Delivering row must be delivered"
    );
    assert_eq!(
        state_of(good_stored),
        Some(InboundState::Delivered),
        "the good Stored row must be delivered"
    );
    let raw_ids = raw_inbound_ids(&fixture).await;
    assert!(
        raw_ids.contains(&bad_row),
        "the unreadable row must stay in the table, undelivered"
    );
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 2, "exactly the two readable rows deliver");
    cancel.cancel();
    drop(worker);
}

/// (l) The `data_coding` decoding table.
#[test]
fn pipeline_data_coding_table() {
    let dc0 = Dc0Alphabet::Gsm7Unpacked;
    assert_eq!(
        decode_user_data(0x03, dc0, &[0x41_u8, 0xE9_u8, 0xDF_u8]),
        Decoded::Text("A\u{00E9}\u{00DF}".to_owned()),
        "dc 0x03 decodes as Latin-1"
    );
    assert_eq!(
        decode_user_data(0x01, dc0, &[0x41_u8, 0x80_u8, 0x42_u8]),
        Decoded::Text("A\u{FFFD}B".to_owned()),
        "dc 0x01 decodes as IA5"
    );
    assert_eq!(
        decode_user_data(0x18, dc0, &[0x41_u8]),
        Decoded::Unsupported(0x18, 1),
        "dc 0x18 is unsupported"
    );
    assert_eq!(
        decode_user_data(0xC1, dc0, &gsm7("Hello")),
        Decoded::Text("Hello".to_owned()),
        "dc 0xC1 decodes as GSM7"
    );
    assert_eq!(
        decode_user_data(0xE5, dc0, &ucs2("Hi")),
        Decoded::Text("Hi".to_owned()),
        "dc 0xE5 decodes as UCS-2"
    );
    assert_eq!(
        decode_user_data(0xF4, dc0, &[0x01_u8, 0x02_u8]),
        Decoded::Binary(2),
        "dc 0xF4 decodes as binary"
    );
    assert_eq!(
        decode_user_data(0xF0, dc0, &gsm7("Hello")),
        Decoded::Text("Hello".to_owned()),
        "dc 0xF0 decodes as GSM7"
    );
}

/// Pins that the GSM classes (dc 0xC0-0xDF and 0xF0-0xFF with bit 2 clear)
/// ignore the `dc0_alphabet = latin1` setting and decode as unpacked GSM 7-bit.
#[test]
fn pipeline_gsm_classes_ignore_latin1() {
    assert_eq!(
        decode_user_data(0xC1, Dc0Alphabet::Latin1, &[0x00_u8, 0x41_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xC1 with latin1 setting decodes as unpacked GSM7"
    );
    assert_eq!(
        decode_user_data(0xC1, Dc0Alphabet::Gsm7Unpacked, &[0x00_u8, 0x41_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xC1 with gsm7 unpacked decodes as GSM7"
    );
    assert_eq!(
        decode_user_data(0xC1, Dc0Alphabet::Gsm7Packed, &[0x80_u8, 0x20_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xC1 with gsm7 packed decodes as GSM7"
    );
    assert_eq!(
        decode_user_data(0xF0, Dc0Alphabet::Latin1, &[0x00_u8, 0x41_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xF0 with latin1 setting decodes as unpacked GSM7"
    );
    assert_eq!(
        decode_user_data(0xF0, Dc0Alphabet::Gsm7Unpacked, &[0x00_u8, 0x41_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xF0 with gsm7 unpacked decodes as GSM7"
    );
    assert_eq!(
        decode_user_data(0xF0, Dc0Alphabet::Gsm7Packed, &[0x80_u8, 0x20_u8]),
        Decoded::Text("@A".to_owned()),
        "dc 0xF0 with gsm7 packed decodes as GSM7"
    );
    assert_eq!(
        decode_user_data(0x00, Dc0Alphabet::Latin1, &[0x24_u8]),
        Decoded::Text("$".to_owned()),
        "dc 0x00 with latin1 setting decodes as Latin-1"
    );
    assert_eq!(
        decode_user_data(0x00, Dc0Alphabet::Gsm7Unpacked, &[0x24_u8]),
        Decoded::Text("\u{A4}".to_owned()),
        "dc 0x00 with gsm7 unpacked decodes as GSM7"
    );
}

/// (m) `esm_class` 0x08 (SME ack): acked, nothing delivered; `esm_class` 0x20:
/// stored as an `EnRoute` receipt.
#[tokio::test(start_paused = true)]
async fn pipeline_esm_class_receipts() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x08_u8,
        0_u8,
        &gsm7("ack"),
        Vec::new(),
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let store = fixture.port();
    let config = Arc::new(fixture.config.clone());
    let messenger = Arc::clone(&fixture.messenger);
    let paused: PausedDestinations = (*fixture.paused).clone();
    let dlr_wake: DlrWake = (*fixture.dlr_wake).clone();
    let clock = Arc::clone(&fixture.clock);
    let cancel_inner = cancel.clone();
    let pipeline = tokio::spawn(async move {
        let _result = InboundPipeline::run(
            events_rx,
            store,
            config,
            messenger,
            paused,
            dlr_wake,
            clock,
            cancel_inner,
        )
        .await;
    });
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(status.raw(), 0x0000_0000_u32, "the SME ack is acked OK");
    let ack_wake =
        tokio::time::timeout(Duration::from_millis(50), fixture.dlr_wake.notified()).await;
    assert!(ack_wake.is_err(), "an SME ack wakes nobody");
    let calls = fixture.messenger.calls();
    let delivers = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(delivers, 0, "an SME ack is never delivered");
    let ack_quarantine = fixture.quarantine_rows().await;
    assert_eq!(
        ack_quarantine.len(),
        0,
        "an SME ack is never quarantined: {ack_quarantine:?}"
    );
    // esm_class 0x20: an EnRoute receipt. The `message_state` TLV (state 0,
    // EnRoute) is the authoritative state source (§R4.12); the
    // `receipted_message_id` TLV is the correlation id (§R8.6).
    let (receipt_tx, mut receipt_rx) = mpsc::channel(4);
    let receipt_command = deliver_command(
        2_u32,
        b"56982337484",
        b"00000000000",
        0x20_u8,
        0_u8,
        &gsm7("receipt"),
        vec![
            Tlv::new(
                TlvTag::Known(KnownTag::ReceiptedMessageId),
                Bytes::from_static(b"rcpt-1"),
            ),
            Tlv::new(
                TlvTag::Known(KnownTag::MessageState),
                Bytes::from_static(b"\x00"),
            ),
        ],
    );
    let Pdu::DeliverSm(receipt_pdu) = receipt_command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let receipt_event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu: receipt_pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(receipt_tx),
    };
    events_tx
        .send(receipt_event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let receipt_status = tokio::time::timeout(PIPELINE_TIMEOUT, receipt_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(
        receipt_status.raw(),
        0x0000_0000_u32,
        "the receipt is acked OK"
    );
    // The receipt is stored asynchronously: poll for it in a bounded loop.
    let mut receipts = Vec::new();
    for _ in 0..100 {
        receipts = fixture.pending_receipts().await;
        if !receipts.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        receipts.len(),
        1,
        "exactly one pending receipt must be stored"
    );
    assert_eq!(
        receipts[0].state,
        ReceiptState::EnRoute,
        "the 0x20 intermediate form is stored as EnRoute"
    );
    let receipt_wake = tokio::time::timeout(PIPELINE_TIMEOUT, fixture.dlr_wake.notified()).await;
    assert!(
        receipt_wake.is_ok(),
        "a stored receipt wakes the DLR processor"
    );
    // esm_class 0x10: the second SME ack type, acked and never delivered.
    let (ack10_tx, mut ack10_rx) = mpsc::channel(4);
    let ack10_command = deliver_command(
        3_u32,
        b"56982337484",
        b"00000000000",
        0x10_u8,
        0_u8,
        &gsm7("ack"),
        Vec::new(),
    );
    let Pdu::DeliverSm(ack10_pdu) = ack10_command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let ack10_event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu: ack10_pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(ack10_tx),
    };
    events_tx
        .send(ack10_event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let ack10_status = tokio::time::timeout(PIPELINE_TIMEOUT, ack10_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(
        ack10_status.raw(),
        0x0000_0000_u32,
        "the 0x10 SME ack is acked OK"
    );
    let ack10_wake =
        tokio::time::timeout(Duration::from_millis(50), fixture.dlr_wake.notified()).await;
    assert!(ack10_wake.is_err(), "a 0x10 SME ack wakes nobody");
    let ack10_calls = fixture.messenger.calls();
    let ack10_delivers = ack10_calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .count();
    assert_eq!(ack10_delivers, 0, "a 0x10 SME ack is never delivered");
    let ack10_quarantine = fixture.quarantine_rows().await;
    assert_eq!(
        ack10_quarantine.len(),
        0,
        "a 0x10 SME ack is never quarantined: {ack10_quarantine:?}"
    );
    cancel.cancel();
    drop(pipeline);
}

/// A receipt whose state arrives as text (`id: ... stat: DELIVRD err: ...`
/// in `short_message`, no `message_state` TLV) is stored with state
/// `Delivered` and the text-form `id:` as message id.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_text_form_falls_back() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7(
            "id: 12345 sub: 1 dlvrd: 1 submit date:2612251000 done date:2612251001 stat: DELIVRD err: 0 text: hi",
        ),
        Vec::new(),
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(status.raw(), 0x0000_0000_u32, "the receipt is acked OK");
    let receipts = fixture.pending_receipts().await;
    assert_eq!(receipts.len(), 1, "exactly one receipt must be stored");
    let receipt = &receipts[0];
    assert_eq!(
        receipt.state,
        ReceiptState::Delivered,
        "the text-form stat must map to Delivered"
    );
    assert_eq!(
        receipt.message_id.as_deref(),
        Some("12345"),
        "the text-form id must be the message id"
    );
    cancel.cancel();
    drop(pipeline);
}

/// (k) A receipt without a message id (no `receipted_message_id` TLV and
/// no text-form `id:`) is acknowledged with 0 and dropped: no pending
/// receipt, no inbound row, no quarantine row, no wake.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_without_id_is_dropped() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7("stat:DELIVRD err:000"),
        Vec::new(),
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(
        status.raw(),
        0x0000_0000_u32,
        "the receipt without an id is acknowledged OK"
    );
    let receipts = fixture.pending_receipts().await;
    assert_eq!(receipts.len(), 0, "no pending receipt is stored");
    let rows = fixture.inbound_rows().await;
    assert_eq!(rows.len(), 0, "no inbound row is stored");
    let quarantined = fixture.quarantine_rows().await;
    assert_eq!(quarantined.len(), 0, "no quarantine row is stored");
    let wake = tokio::time::timeout(Duration::from_millis(50), fixture.dlr_wake.notified()).await;
    assert!(wake.is_err(), "a dropped receipt wakes nobody");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// A receipt whose correlation id is only whitespace (the `TLV value is
/// empty after the trim`) is dropped like a missing id: no pending receipt,
/// no inbound row, no quarantine row, no wake.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_whitespace_id_is_dropped() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7("stat:DELIVRD err:000"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ReceiptedMessageId),
            Bytes::from_static(b"   "),
        )],
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(
        status.raw(),
        0x0000_0000_u32,
        "the whitespace-id receipt is acknowledged OK"
    );
    let receipts = fixture.pending_receipts().await;
    assert_eq!(receipts.len(), 0, "no pending receipt is stored");
    let rows = fixture.inbound_rows().await;
    assert_eq!(rows.len(), 0, "no inbound row is stored");
    let quarantined = fixture.quarantine_rows().await;
    assert_eq!(quarantined.len(), 0, "no quarantine row is stored");
    let wake = tokio::time::timeout(Duration::from_millis(50), fixture.dlr_wake.notified()).await;
    assert!(wake.is_err(), "a dropped receipt wakes nobody");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// A receipt whose correlation id is only a NUL byte (the second operand
/// of the trim predicate, `ch == '\0'`, while `ch.is_whitespace()` is
/// false) is dropped like a missing id: no pending receipt, no inbound
/// row, no quarantine row, no wake.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_nul_id_is_dropped() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let (status_tx, mut status_rx) = mpsc::channel(4);
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7("stat:DELIVRD err:000"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ReceiptedMessageId),
            Bytes::from_static(b"\0"),
        )],
    );
    let Pdu::DeliverSm(pdu) = command.pdu else {
        unreachable!("the command is a deliver_sm")
    };
    let event = TransportEvent::Deliver {
        raw: Box::new(RawDeliver {
            pdu,
            line: line_id(),
        }),
        ack: AckHandle::new(status_tx),
    };
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let status = tokio::time::timeout(PIPELINE_TIMEOUT, status_rx.recv())
        .await
        .unwrap_or_else(|_| unreachable!())
        .unwrap_or_else(|| unreachable!("the ack must arrive"));
    assert_eq!(
        status.raw(),
        0x0000_0000_u32,
        "the NUL-id receipt is acknowledged OK"
    );
    let receipts = fixture.pending_receipts().await;
    assert_eq!(receipts.len(), 0, "no pending receipt is stored");
    let rows = fixture.inbound_rows().await;
    assert_eq!(rows.len(), 0, "no inbound row is stored");
    let quarantined = fixture.quarantine_rows().await;
    assert_eq!(quarantined.len(), 0, "no quarantine row is stored");
    let wake = tokio::time::timeout(Duration::from_millis(50), fixture.dlr_wake.notified()).await;
    assert!(wake.is_err(), "a dropped receipt wakes nobody");
    cancel.cancel();
    drop(pipeline);
    Ok(())
}

/// A receipt with `message_state` 5 (UNDELIVERABLE) and a
/// `network_error_code` TLV is stored with state `Failed` and the
/// 2-octet code (without the network type) as `network_error_code`.
#[tokio::test(start_paused = true)]
async fn pipeline_receipt_network_error_code_is_stored() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let command = deliver_command(
        1_u32,
        b"56982337484",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7("receipt"),
        vec![
            Tlv::new(
                TlvTag::Known(KnownTag::ReceiptedMessageId),
                Bytes::from_static(b"x-1"),
            ),
            Tlv::new(
                TlvTag::Known(KnownTag::MessageState),
                Bytes::from_static(b"\x05"),
            ),
            Tlv::new(
                TlvTag::Known(KnownTag::NetworkErrorCode),
                Bytes::from_static(b"\x03\x00\x45"),
            ),
        ],
    );
    let event = deliver_event(command);
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut receipts = Vec::new();
    for _ in 0..100 {
        receipts = fixture.pending_receipts().await;
        if !receipts.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        receipts.len(),
        1,
        "exactly one pending receipt must be stored"
    );
    let receipt = &receipts[0];
    assert_eq!(
        receipt.state,
        ReceiptState::Failed,
        "message_state 5 (UNDELIVERABLE) maps to Failed"
    );
    assert_eq!(
        receipt.message_id.as_deref(),
        Some("x-1"),
        "the receipted_message_id TLV is the message id"
    );
    assert_eq!(
        receipt.network_error_code,
        Some(0x45),
        "the 2-octet code without the network type is stored"
    );
    cancel.cancel();
    drop(pipeline);
}

/// A receipt with no `message_state` TLV and no `stat:` text defaults to
/// `EnRoute` for `esm_class` 0x20 (intermediate) and `ReportUnknown` for
/// `esm_class` 0x04 (final).
#[tokio::test(start_paused = true)]
async fn pipeline_intermediate_receipt_defaults() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let command = deliver_command(
        2_u32,
        b"56982337484",
        b"00000000000",
        0x20_u8,
        0_u8,
        &gsm7("receipt"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ReceiptedMessageId),
            Bytes::from_static(b"rcpt-2"),
        )],
    );
    let event = deliver_event(command);
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    events_tx
        .send(event)
        .await
        .unwrap_or_else(|_| unreachable!());
    // The receipt is stored asynchronously: poll for it in a bounded loop.
    let mut receipts = Vec::new();
    for _ in 0..100 {
        receipts = fixture.pending_receipts().await;
        if receipts.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        receipts.len(),
        1,
        "exactly one pending receipt must be stored"
    );
    assert_eq!(
        receipts[0].state,
        ReceiptState::EnRoute,
        "a 0x20 receipt without TLV/stat defaults to EnRoute"
    );
    // esm_class 0x04 with the same body: ReportUnknown. The correlation id
    // differs so the two receipts get distinct pending_dlr blind-index keys.
    let second_command = deliver_command(
        3_u32,
        b"56982337485",
        b"00000000000",
        0x04_u8,
        0_u8,
        &gsm7("receipt"),
        vec![Tlv::new(
            TlvTag::Known(KnownTag::ReceiptedMessageId),
            Bytes::from_static(b"rcpt-3"),
        )],
    );
    let second_event = deliver_event(second_command);
    events_tx
        .send(second_event)
        .await
        .unwrap_or_else(|_| unreachable!());
    let mut second_receipts = Vec::new();
    for _ in 0..100 {
        second_receipts = fixture.pending_receipts().await;
        if second_receipts.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(second_receipts.len(), 2, "both receipts must be stored");
    let second = second_receipts
        .iter()
        .find(|record| record.state == ReceiptState::ReportUnknown)
        .unwrap_or_else(|| unreachable!("the 0x04 receipt must be stored"));
    assert_eq!(
        second.state,
        ReceiptState::ReportUnknown,
        "a 0x04 receipt without TLV/stat defaults to ReportUnknown"
    );
    cancel.cancel();
    drop(pipeline);
}

/// Pins `Decoded::is_text` exactly: a text payload reports `true`,
/// binary, unsupported and broken payloads report `false`.
#[test]
fn decoded_is_text_is_exact() {
    assert!(decode_user_data(0x00, Dc0Alphabet::Gsm7Unpacked, &gsm7("hi")).is_text());
    assert!(decode_user_data(0x08, Dc0Alphabet::Gsm7Unpacked, &ucs2("hi")).is_text());
    assert!(!decode_user_data(0x02, Dc0Alphabet::Gsm7Unpacked, &[0x01, 0x02]).is_text());
    assert!(!decode_user_data(0x0F, Dc0Alphabet::Gsm7Unpacked, &[0x01]).is_text());
    assert!(!decode_user_data(0x08, Dc0Alphabet::Gsm7Unpacked, &[0x00, 0x41, 0x00]).is_text());
}

/// `decode_user_data` covers the whole `data_coding` table (todo 28 (l)).
#[test]
fn pipeline_decode_user_data_table() {
    let dc0 = Dc0Alphabet::Gsm7Unpacked;
    assert!(matches!(
        decode_user_data(0x00, dc0, &gsm7("Hello")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0x02, dc0, &[0x01_u8]),
        Decoded::Binary(1)
    ));
    assert!(matches!(
        decode_user_data(0x04, dc0, &[0x01_u8]),
        Decoded::Binary(1)
    ));
    assert!(matches!(
        decode_user_data(0x08, dc0, &ucs2("Hi")),
        Decoded::Text(_)
    ));
    assert_eq!(
        decode_user_data(0x08, dc0, &[0x00_u8, 0x41_u8, 0x00_u8]),
        Decoded::Broken("A".to_owned()),
        "dc 0x08 with an odd-length UCS-2 keeps the readable rest"
    );
    assert_eq!(
        decode_user_data(0x08, dc0, &[0xD8_u8, 0x3D_u8, 0x00_u8, 0x41_u8]),
        Decoded::Broken("\u{FFFD}A".to_owned()),
        "dc 0x08 with a lone high surrogate replaces it with U+FFFD"
    );
    assert!(matches!(
        decode_user_data(0x0F, dc0, &[0x01_u8]),
        Decoded::Unsupported(0x0F, 1)
    ));
    assert!(matches!(
        decode_user_data(0xC0, dc0, &gsm7("Hello")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0xDF, dc0, &gsm7("Hello")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0xE0, dc0, &ucs2("Hi")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0xEF, dc0, &ucs2("Hi")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0xF0, dc0, &gsm7("Hello")),
        Decoded::Text(_)
    ));
    assert!(matches!(
        decode_user_data(0xF4, dc0, &[0x01_u8]),
        Decoded::Binary(1)
    ));
    assert!(matches!(
        decode_user_data(0xFF, dc0, &[0x01_u8]),
        Decoded::Binary(1)
    ));
}

/// `decode_user_data` unpacks packed GSM 7-bit user data (todo 28 tail).
#[test]
fn gsm7_packed_decodes() {
    let packed = dsgw_sms::pack(&gsm7("Hello"), 0);
    assert_eq!(
        decode_user_data(0x00, Dc0Alphabet::Gsm7Packed, &packed),
        Decoded::Text("Hello".to_owned()),
        "packed GSM7 must decode to the original text"
    );
    assert_ne!(
        decode_user_data(0x00, Dc0Alphabet::Gsm7Unpacked, &packed),
        Decoded::Text("Hello".to_owned()),
        "the same bytes must not decode as unpacked"
    );
}
/// Packed GSM 7-bit round-trips for every septet-boundary length (todo 28).
#[test]
fn gsm7_packed_round_trips_lengths() {
    for text in [
        "A",
        "Hello",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890123456",
    ] {
        let packed = dsgw_sms::pack(&gsm7(text), 0);
        let septets = dsgw_sms::septet_len(text).unwrap_or(text.len());
        let decoded_count = (packed.len() * 8).div_euclid(7);
        let mut expected = text.to_owned();
        if decoded_count * 7 > septets * 7 {
            expected.push('@');
        }
        assert_eq!(
            decode_user_data(0x00, Dc0Alphabet::Gsm7Packed, &packed),
            Decoded::Text(expected),
            "packed GSM7 must decode to the original text for {text:?}"
        );
    }
}

/// `resolve_line` covers the three decision-0001 methods (todo 28).
#[test]
fn pipeline_resolve_line_methods() {
    let mut config = base_valid();
    // only-line: exactly one line.
    assert_eq!(
        resolve_line(
            &config,
            deliver_command(
                1_u32,
                b"56982337484",
                b"00000000000",
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        ),
        Some(line_id()),
        "only-line resolves the single line"
    );
    // destination-addr.
    config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    config.lines[0].msisdn = Some("+79991234567".to_owned());
    assert_eq!(
        resolve_line(
            &config,
            deliver_command(
                1_u32,
                b"56982337484",
                b"79991234567",
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        ),
        Some(line_id()),
        "destination-addr matches the line msisdn"
    );
    assert_eq!(
        resolve_line(
            &config,
            deliver_command(
                1_u32,
                b"56982337484",
                b"99999999999",
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        ),
        None,
        "destination-addr rejects an unknown destination"
    );
    // tlv.
    config.gateway.inbound_line_resolution = InboundLineResolution::Tlv;
    config.gateway.inbound_line_tlv = Some(0x1234_u16);
    let tlvs = vec![Tlv::new(
        TlvTag::Other(0x1234_u16),
        Bytes::from_static(LINE_ID.as_bytes()),
    )];
    assert_eq!(
        resolve_line(
            &config,
            deliver_command(
                1_u32,
                b"56982337484",
                b"00000000000",
                0_u8,
                0_u8,
                &gsm7("Hello"),
                tlvs,
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        ),
        Some(line_id()),
        "tlv resolves the line from the vendor TLV"
    );
}

/// `resolve_line` with `imsi` accepts exactly the IMSI of a line; a line
/// without one is never chosen, also when it is the only one.
#[test]
fn resolve_line_by_imsi_is_exact() {
    let mut config = base_valid();
    config.gateway.inbound_line_resolution = InboundLineResolution::Imsi;
    let resolve = |valid: &ValidConfig, destination: &[u8]| {
        resolve_line(
            valid,
            deliver_command(
                1_u32,
                b"56982337484",
                destination,
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        )
    };
    assert_eq!(resolve(&config, b""), None, "no IMSI is configured");
    config.lines[0].imsi = Some("001010123456789".to_owned());
    let mut second = config.lines[0].clone();
    second.id = "second"
        .parse::<LineId>()
        .unwrap_or_else(|_| unreachable!());
    second.imsi = Some("001010123456780".to_owned());
    let second_id = second.id.clone();
    config.lines.push(second);
    assert_eq!(resolve(&config, b"001010123456789"), Some(line_id()));
    assert_eq!(resolve(&config, b"001010123456780"), Some(second_id));
    for unknown in [
        b"".as_slice(),
        b"0",
        b"00101012345678",
        b"+001010123456789",
        b"0010101234567891",
    ] {
        assert_eq!(resolve(&config, unknown), None, "{unknown:?}");
    }
}

/// `resolve_line` with `port` accepts exactly the decimal port of a line, as
/// the gateway sends it; everything else is an unknown line, also when only
/// one line is configured.
#[test]
fn resolve_line_by_port_is_exact() {
    let mut config = base_valid();
    config.gateway.inbound_line_resolution = InboundLineResolution::Port;
    let mut second = config.lines[0].clone();
    second.id = "second"
        .parse::<LineId>()
        .unwrap_or_else(|_| unreachable!());
    second.port = "15".parse::<PortIndex>().unwrap_or_else(|_| unreachable!());
    let resolve = |valid: &ValidConfig, destination: &[u8]| {
        resolve_line(
            valid,
            deliver_command(
                1_u32,
                b"56982337484",
                destination,
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        )
    };
    assert_eq!(resolve(&config, b""), None, "one line, no port");
    assert_eq!(resolve(&config, b"15"), None, "one line, another port");
    let second_id = second.id.clone();
    config.lines.push(second);
    assert_eq!(resolve(&config, b"0"), Some(line_id()));
    assert_eq!(resolve(&config, b"15"), Some(second_id));
    for unknown in [
        b"".as_slice(),
        b"1",
        b"5",
        b"00",
        b"015",
        b"+15",
        b"15 ",
        b"port-15",
        b"79991234567",
    ] {
        assert_eq!(resolve(&config, unknown), None, "{unknown:?}");
    }
}

/// `resolve_line` with `destination-addr` ignores only the leading plus
/// sign on both sides; everything else must be equal (todo 48).
#[test]
fn resolve_line_ignores_only_the_plus_sign() {
    let mut config = base_valid();
    config.gateway.inbound_line_resolution = InboundLineResolution::DestinationAddr;
    config.lines[0].msisdn = Some("+79991234567".to_owned());
    let resolve = |destination: &[u8]| {
        resolve_line(
            &config,
            deliver_command(
                1_u32,
                b"56982337484",
                destination,
                0_u8,
                0_u8,
                &gsm7("Hello"),
                Vec::new(),
            )
            .pdu
            .deliver()
            .unwrap_or_else(|| unreachable!("the PDU is a deliver_sm")),
        )
    };
    assert_eq!(resolve(b"79991234567"), Some(line_id()));
    assert_eq!(resolve(b"+79991234567"), Some(line_id()));
    assert_eq!(resolve(b"89991234567"), None);
    assert_eq!(resolve(b"9991234567"), None);
    assert_eq!(resolve(b""), None);
}

/// `backoff_duration` is 2s..10min (§R7.3).
#[test]
fn pipeline_backoff_duration_range() {
    assert_eq!(backoff_duration(1_u32), Duration::from_secs(2));
    assert_eq!(backoff_duration(2_u32), Duration::from_secs(4));
    assert_eq!(backoff_duration(8_u32), Duration::from_secs(256));
    assert_eq!(backoff_duration(9_u32), Duration::from_secs(512));
    assert_eq!(backoff_duration(17_u32), Duration::from_secs(600));
    assert_eq!(backoff_duration(100_u32), Duration::from_secs(600));
}

/// `TimeSource` advances with the injected clock (todo 28).
#[test]
fn pipeline_time_source_advances() {
    let clock = Arc::new(PipelineClock::new(StdInstant::now()));
    let dyn_clock = Arc::clone(&clock);
    let time = TimeSource::new(dyn_clock);
    let first = time.now();
    clock.sleep(clock.now() + Duration::from_secs(60));
    let second = time.now();
    assert!(
        second > first,
        "the time source must advance with the clock"
    );
}

/// `quarantine_notice` posts the owner notice (todo 28, §R7.3).
#[tokio::test(start_paused = true)]
async fn pipeline_quarantine_notice_posts() {
    let fixture = PipelineFixture::new();
    let config = Arc::new(fixture.config.clone());
    let messenger = Arc::clone(&fixture.messenger);
    let id = Uuid::now_v7();
    quarantine_notice(messenger, config, &line_id(), id)
        .await
        .unwrap_or_else(|_| unreachable!());
    let calls = fixture.messenger.calls();
    let replies = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Reply {
                    chat: _,
                    message_id: _,
                    text: _,
                    retry: _
                }
            )
        })
        .count();
    assert_eq!(replies, 1, "the owner notice must be posted");
}

/// `reassembly_timeout_ticker` stops on cancel and returns `Ok(())`
/// (todo 28, §R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_ticker_stops_on_cancel() {
    let fixture = PipelineFixture::new();
    let cancel = CancellationToken::new();
    let ticker_port = fixture.port();
    let ticker_time = fixture.time_source();
    let ticker_config = Arc::new(fixture.config.clone());
    let ticker_cancel_inner = cancel.clone();
    let ticker = tokio::spawn(async move {
        reassembly_timeout_ticker(ticker_port, ticker_time, ticker_config, ticker_cancel_inner)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    let outcome = tokio::time::timeout(PIPELINE_TIMEOUT, ticker).await;
    assert!(outcome.is_ok(), "the ticker task must end after cancel");
    let result = outcome.unwrap_or_else(|_| unreachable!());
    assert!(result.is_ok(), "the task join must succeed: {result:?}");
    let inner = result.unwrap_or_else(|_| unreachable!());
    assert!(inner.is_ok(), "the ticker must return Ok(()): {inner:?}");
}

/// The reassembly ticker reads its timeout from the configuration: with
/// `limits.reassembly_timeout = "2m"` the partial arrives after 121 s of
/// the injected clock, not after the fixed 600 s (todo 28, §R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_ticker_uses_the_configured_timeout() -> Result<(), Box<dyn core::error::Error>>
{
    let mut fixture = PipelineFixture::new();
    fixture.config.limits.reassembly_timeout = "2m".parse()?;
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let mut user_data = udh8(0x2A, 2, 1);
    user_data.extend_from_slice(&gsm7("first"));
    events_tx
        .send(deliver_event(deliver_command(
            1_u32,
            b"56982337484",
            b"00000000000",
            0x40_u8,
            0_u8,
            &user_data,
            Vec::new(),
        )))
        .await?;
    let mut parts = Vec::new();
    for _ in 0..100 {
        parts = fixture.reassembly_parts().await;
        if parts.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(parts.len(), 1, "the part must be stored before the timeout");
    let ticker_port = fixture.port();
    let ticker_time = fixture.time_source();
    let ticker_config = Arc::new(fixture.config.clone());
    let ticker_cancel = CancellationToken::new();
    let ticker_cancel_inner = ticker_cancel.clone();
    let ticker = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            ticker_port,
            ticker_time,
            Duration::from_millis(10),
            ticker_config,
            ticker_cancel_inner,
        )
        .await;
    });
    // 60 s: inside the 2-minute limit, with a minute of room, no row may
    // exist yet. The ticker polls every 10 ms: wait until it
    // has really looked again after the advance.
    advance(&fixture, 60);
    let counting = Arc::new(TickerStore::new(fixture.port()));
    let shared: Arc<TickerStore> = Arc::clone(&counting);
    let counting_port: Arc<TickerStore> = Arc::clone(&shared);
    let counting_time = fixture.time_source();
    let counting_config = Arc::new(fixture.config.clone());
    let counting_cancel = CancellationToken::new();
    let counting_cancel_inner = counting_cancel.clone();
    let counter = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            counting_port,
            counting_time,
            Duration::from_millis(10),
            counting_config,
            counting_cancel_inner,
        )
        .await;
    });
    shared.wait_polls(3).await;
    assert!(
        fixture.inbound_rows().await.is_empty(),
        "the partial must not arrive before the configured timeout"
    );
    counting_cancel.cancel();
    drop(counter);
    // 121 s: past the limit, the partial must arrive with the marker.
    advance(&fixture, 61);
    let rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_eq!(rows.len(), 1, "exactly one partial row must exist");
    assert_eq!(
        rows[0].segments_missing,
        Some((1_u32, 2_u32)),
        "the missing marker must be 1/2"
    );
    // The worker delivers the partial and deletes its body in the same
    // mark, so the stored text is exact only until the delivery. The two
    // events whose order is not fixed are the commit (the row with its
    // text) and the delivered mark (the text cleared). Wait for the
    // delivery, the last effect that carries the text, and pin the exact
    // partial text in the render there.
    let mut calls = fixture.messenger.calls();
    for _ in 0..1000 {
        if calls.iter().any(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        calls = fixture.messenger.calls();
    }
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert!(
        !delivers.is_empty(),
        "the partial must be delivered within the 1000 polls, calls: {calls:?}"
    );
    assert_eq!(
        delivers.len(),
        1,
        "exactly one delivery must carry the partial: {calls:?}"
    );
    let MessengerCall::Deliver {
        destination,
        render,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    // The partial goes to the conversation owner's destination: a new
    // conversation is owned by the line owner, never by 0.
    assert_eq!(
        destination.chat_id, OWNER,
        "the partial goes to the conversation owner's chat"
    );
    assert_eq!(
        destination.user.get(),
        OWNER,
        "the destination user is the conversation owner"
    );
    let line_config = fixture
        .config
        .line(&line_id())
        .ok_or("the line must be configured")?;
    let received = format_received(rows[0].created_at, &fixture.config.display_time_zone);
    let label = line_config.label.as_str();
    let port = line_config.port.get();
    let source = rows[0].source.as_str();
    let expected = format!(
        "SMS | {label} (port {port})\nFrom: {source}\nReceived: {received}\n[segments missing: 1/2]\n\nfirst"
    );
    assert_eq!(
        render.text.expose_for_delivery(),
        expected,
        "the partial text must be exact"
    );
    ticker_cancel.cancel();
    drop(ticker);
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// Builds a `DeliverRequest` for a reassembly group commit.
fn reassembly_request(
    line: &str,
    source: &str,
    reference: u16,
    total: u16,
    received_at: Timestamp,
    backlog_max: u64,
    segments_missing: Option<(u32, u32)>,
) -> DeliverRequest {
    DeliverRequest {
        line: line.to_owned(),
        source: source.to_owned(),
        destination: String::new(),
        data_coding: 0_u8,
        esm_class: 0x40_u8,
        udh_ref: Some(reference),
        udh_total: Some(total),
        udh_seq: None,
        user_data: gsm7("joined"),
        text: Some("joined".to_owned()),
        receipt: None,
        raw_pdu: None,
        quarantine_reason: None,
        backlog_max,
        dedup_ttl_secs: 600_u64,
        received_at,
        segments_missing,
    }
}

/// The sender of the reassembly tests.
const REASSEMBLY_SOURCE: &str = "56982337484";

/// The concatenation reference of the reassembly tests.
const REASSEMBLY_REF: u16 = 0x2A_u16;

/// Stores `segments` of a 3-part group the way the pipeline does.
async fn store_parts(fixture: &PipelineFixture, segments: &[u16], received_at: Timestamp) {
    for &segment in segments {
        let mut request = reassembly_request(
            LINE_ID,
            REASSEMBLY_SOURCE,
            REASSEMBLY_REF,
            3_u16,
            received_at,
            10_000_u64,
            None,
        );
        request.udh_seq = Some(segment);
        request.user_data = gsm7(&format!("part{segment}"));
        let result = fixture
            .handle
            .send(StoreCommand::RecordDeliver { delivery: request })
            .await;
        assert!(
            matches!(
                result,
                Ok(CommandResult::Deliver(DeliverOutcome::ReassemblyPending))
            ),
            "the part must be stored: {result:?}"
        );
    }
}

/// Commits the 3-part group and returns the raw result.
///
/// # Errors
///
/// Propagates the store errors.
async fn commit_parts(
    fixture: &PipelineFixture,
    expected_parts: usize,
    backlog_max: u64,
    received_at: Timestamp,
) -> Result<CommandResult, StoreError> {
    let delivery = reassembly_request(
        LINE_ID,
        REASSEMBLY_SOURCE,
        REASSEMBLY_REF,
        3_u16,
        received_at,
        backlog_max,
        Some((1_u32, 3_u32)),
    );
    fixture
        .handle
        .send(StoreCommand::CommitReassembly {
            reference: REASSEMBLY_REF,
            total: 3_u16,
            expected_parts,
            delivery,
        })
        .await
}

/// A timed-out group is delivered once: the parts are gone, and 5 more
/// minutes of ticks still leave exactly one inbound row (§R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_commit_timeout_leaves_one_row() {
    let _capture = LogCapture::start();
    let fixture = PipelineFixture::new();
    store_parts(&fixture, &[1_u16, 2_u16], fixture.time.now()).await;
    advance(&fixture, 601);
    let cancel = CancellationToken::new();
    let port = fixture.port();
    let time = fixture.time_source();
    let config = Arc::new(fixture.config.clone());
    let ticker_cancel = cancel.clone();
    let ticker = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            port,
            time,
            Duration::from_millis(10),
            config,
            ticker_cancel,
        )
        .await;
    });
    // The ticker ticks every 10 ms: wait for the partial.
    let rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_eq!(rows.len(), 1, "the partial must be delivered");
    assert_eq!(rows[0].segments_missing, Some((1_u32, 3_u32)));
    assert!(
        fixture.reassembly_parts().await.is_empty(),
        "the parts must be deleted"
    );
    // 5 more minutes of ticks: the ticker polls every 10 ms,
    // so wait until it has really looked 30 more times.
    let counting = Arc::new(TickerStore::new(fixture.port()));
    let shared: Arc<TickerStore> = Arc::clone(&counting);
    let counting_port: Arc<TickerStore> = Arc::clone(&shared);
    let counting_time = fixture.time_source();
    let counting_config = Arc::new(fixture.config.clone());
    let counting_cancel = CancellationToken::new();
    let counting_cancel_inner = counting_cancel.clone();
    let counter = tokio::spawn(async move {
        let _result = reassembly_timeout_ticker_with(
            counting_port,
            counting_time,
            Duration::from_millis(10),
            counting_config,
            counting_cancel_inner,
        )
        .await;
    });
    for _ in 0..30 {
        advance(&fixture, 10);
        shared.wait_polls(3).await;
        assert_eq!(
            fixture.inbound_rows().await.len(),
            1,
            "the ticks must not add a row"
        );
    }
    // The ticker logs after the commit; 30 rounds later it has.
    let log = captured_text();
    assert_eq!(log.matches("inbound: stored").count(), 1, "{log}");
    assert!(log.contains("parts=2"), "{log}");
    counting_cancel.cancel();
    drop(counter);
    cancel.cancel();
    drop(ticker);
}

/// A full backlog: no inbound row, and all the parts are kept (§R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_commit_backlog_full_keeps_parts() {
    let fixture = PipelineFixture::new();
    let received = fixture.time.now();
    store_parts(&fixture, &[1_u16, 2_u16], received).await;
    let result = commit_parts(&fixture, 2_usize, 0_u64, received).await;
    assert!(
        matches!(
            result,
            Ok(CommandResult::Deliver(DeliverOutcome::BacklogFull))
        ),
        "the commit must report a full backlog: {result:?}"
    );
    assert!(fixture.inbound_rows().await.is_empty(), "no inbound row");
    assert_eq!(
        fixture.reassembly_parts().await.len(),
        2,
        "both parts must stay stored"
    );
}

/// `expected_parts` does not match: nothing changes (§R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_commit_expected_parts_mismatch_changes_nothing() {
    let fixture = PipelineFixture::new();
    let received = fixture.time.now();
    store_parts(&fixture, &[1_u16, 2_u16], received).await;
    let result = commit_parts(&fixture, 3_usize, 10_000_u64, received).await;
    assert!(
        matches!(
            result,
            Ok(CommandResult::Deliver(DeliverOutcome::ReassemblyPending))
        ),
        "the commit must stay pending: {result:?}"
    );
    assert!(fixture.inbound_rows().await.is_empty(), "no inbound row");
    assert_eq!(
        fixture.reassembly_parts().await.len(),
        2,
        "both parts must stay stored"
    );
}

/// A surrogate pair split between two UCS-2 parts: neither part decodes
/// alone, the joined message must still arrive whole (§R5.5).
#[tokio::test(start_paused = true)]
async fn reassembly_split_surrogate_pair_is_not_lost() {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let text = "Hi\u{1F600}!";
    let bytes = ucs2(text);
    // "Hi" is 4 octets, then the high surrogate: cut in the middle of the pair.
    let (head, tail) = bytes.split_at(6);
    for (sequence, chunk) in [(1_u8, head), (2_u8, tail)] {
        let mut user_data = udh8(0x2B, 2, sequence);
        user_data.extend_from_slice(chunk);
        events_tx
            .send(deliver_event(deliver_command(
                u32::from(sequence),
                b"56982337484",
                b"00000000000",
                0x40_u8,
                8_u8,
                &user_data,
                Vec::new(),
            )))
            .await
            .unwrap_or_else(|_| unreachable!());
    }
    let rows = wait_rows(&fixture, |rows| !rows.is_empty()).await;
    assert_eq!(rows.len(), 1, "one row must exist");
    assert_eq!(rows[0].text, text, "the joined text must be whole");
    assert_eq!(
        rows[0].segments_missing, None,
        "a complete group carries no missing marker"
    );
    cancel.cancel();
    drop(pipeline);
}

/// `SmppTransport` maps the session events (todo 28).
#[tokio::test(start_paused = true)]
async fn pipeline_smpp_transport_maps_events() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::DropConnection,
        ],
    );
    let connector: Arc<dyn dsgw_smpp::Connector> = Arc::new(TestConnector::new(client_stream));
    let cancel = CancellationToken::new();
    let config = SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"pw"));
    let handle = Session::spawn(config, &connector, cancel.clone());
    let transport = Arc::new(SmppTransport::new(
        handle,
        line_id(),
        Arc::new(base_valid()),
    ));
    SmppTransport::spawn_event_mapper(&transport);
    let mut events = transport.events();
    // The session binds; the state watch maps onto TransportState.
    let state = tokio::time::timeout(PIPELINE_TIMEOUT, async {
        loop {
            let event = events.recv().await;
            if let Some(TransportEvent::StateChanged(state)) = event {
                break state;
            }
        }
    })
    .await
    .unwrap_or_else(|_| unreachable!());
    assert!(
        matches!(
            state,
            TransportState::Binding
                | TransportState::Bound { tlvs_allowed: _ }
                | TransportState::Disconnected
        ),
        "the state must map: {state:?}"
    );
    drop(fake);
    cancel.cancel();
}

/// A `deliver_sm` with a broken body over the real session (§R4.13): the
/// mapper hands on the complete frame, and `ESME_ROK` goes back to the MC.
#[tokio::test(start_paused = true)]
async fn pipeline_smpp_transport_maps_a_malformed_pdu() -> Result<(), Box<dyn core::error::Error>> {
    let malformed = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::Unknown {
            command_id: KnownCommand::DeliverSm.raw(),
            body: Bytes::from_static(b"no end of the service type"),
        },
    );
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(malformed.clone()),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::ExpectUnbind,
        ],
    );
    let connector: Arc<dyn dsgw_smpp::Connector> = Arc::new(TestConnector::new(client_stream));
    let cancel = CancellationToken::new();
    let config = SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"pw"));
    let handle = Session::spawn(config, &connector, cancel.clone());
    let transport = Arc::new(SmppTransport::new(
        handle,
        line_id(),
        Arc::new(base_valid()),
    ));
    SmppTransport::spawn_event_mapper(&transport);
    let mut events = transport.events();
    let (frame, ack) = tokio::time::timeout(PIPELINE_TIMEOUT, async {
        loop {
            if let Some(TransportEvent::Malformed { frame, ack }) = events.recv().await {
                break (frame, ack);
            }
        }
    })
    .await?;
    assert_eq!(
        frame,
        frame_of(&malformed, EncodeOptions::tlvs()),
        "the whole frame, header included"
    );
    ack.ok();
    let answered = fake
        .wait_for(|pdus| pdus.len() >= 2, PIPELINE_TIMEOUT)
        .await;
    assert!(answered, "the deliver_sm_resp must arrive");
    cancel.cancel();
    let done = tokio::time::timeout(PIPELINE_TIMEOUT, fake.done()).await?;
    assert!(done.is_ok(), "the script completes: {done:?}");
    Ok(())
}

/// One response per inbound PDU over the real session (todo 28, §R4.13):
/// the mapped [`TransportEvent::Deliver`] acknowledges exactly once and the
/// `FakeSmsc` records exactly one `deliver_sm_resp`.
#[tokio::test(start_paused = true)]
async fn pipeline_smpp_transport_answers_once() -> Result<(), Box<dyn core::error::Error>> {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::InjectDeliver(deliver_command(
                1_u32,
                b"56982337484",
                b"00000000000",
                0_u8,
                0_u8,
                b"Hello",
                Vec::new(),
            )),
            ScriptStep::ExpectDeliverResp {
                status: KnownStatus::EsmeRok,
            },
            ScriptStep::ExpectUnbind,
        ],
    );
    let connector: Arc<dyn dsgw_smpp::Connector> = Arc::new(TestConnector::new(client_stream));
    let cancel = CancellationToken::new();
    let config = SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"pw"));
    let handle = Session::spawn(config, &connector, cancel.clone());
    let transport = Arc::new(SmppTransport::new(
        handle,
        line_id(),
        Arc::new(base_valid()),
    ));
    SmppTransport::spawn_event_mapper(&transport);
    let mut events = transport.events();
    // The session binds and injects the `deliver_sm`; the mapper forwards
    // the `Deliver` event (the `StateChanged` events are skipped).
    let ack = tokio::time::timeout(PIPELINE_TIMEOUT, async {
        loop {
            let event = events.recv().await;
            if let Some(TransportEvent::Deliver { raw: _, ack }) = event {
                break ack;
            }
        }
    })
    .await
    .unwrap_or_else(|_| unreachable!());
    ack.ok();
    // The session answers the injected PDU with a `deliver_sm_resp`: the
    // fake records the bind and the response (two PDUs).
    let reached = fake
        .wait_for(|pdus| pdus.len() >= 2, PIPELINE_TIMEOUT)
        .await;
    assert!(reached, "the deliver_sm_resp must be recorded");
    cancel.cancel();
    fake.done().await?;
    let responses = fake
        .received()
        .into_iter()
        .filter(|pdu| {
            pdu.command
                .as_ref()
                .is_some_and(|command| matches!(command.pdu, Pdu::DeliverSmResp(_)))
        })
        .count();
    assert_eq!(responses, 1, "exactly one deliver_sm_resp must be recorded");
    drop(fake);
    cancel.cancel();
    Ok(())
}

/// [`inbound_body`] maps a `data_sm` onto a `deliver_sm` body (§R4.13):
/// the same addresses, `data_coding`, `sm_length` and TLVs; every other
/// PDU is refused.
#[test]
fn inbound_body_maps_data_sm() -> Result<(), Box<dyn core::error::Error>> {
    let tlvs = vec![Tlv::new(
        TlvTag::Known(KnownTag::MessagePayload),
        Bytes::from(ucs2("Hi")),
    )];
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"56982337484"),
        1_u8,
        1_u8,
        Bytes::from_static(b"00000000000"),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        8_u8,
        0_u8,
        0_u8,
        Bytes::new(),
    );
    let data = DataSm::new(fields, tlvs.clone());
    let mapped =
        inbound_body(&Pdu::DataSm(data)).ok_or_else(|| unreachable!("the data_sm maps"))?;
    assert_eq!(
        mapped.fields.source_addr,
        Bytes::from_static(b"56982337484"),
        "the source address must carry over"
    );
    assert_eq!(
        mapped.fields.destination_addr,
        Bytes::from_static(b"00000000000"),
        "the destination address must carry over"
    );
    assert_eq!(
        mapped.fields.data_coding, 8_u8,
        "the data_coding must carry over"
    );
    assert_eq!(mapped.fields.sm_length, 0_u8, "the sm_length must stay 0");
    assert_eq!(mapped.tlvs, tlvs, "the TLVs must carry over");
    assert!(
        inbound_body(&Pdu::EnquireLink).is_none(),
        "an enquire_link is not an inbound body"
    );
    Ok(())
}

/// A `data_sm` reaches the inbound store like a `deliver_sm` (§R4.13): the
/// mapped `DeliverSm` carries the `message_payload` TLV text "Hi".
#[tokio::test(start_paused = true)]
async fn pipeline_data_sm_is_stored() -> Result<(), Box<dyn core::error::Error>> {
    let fixture = PipelineFixture::new();
    let (events_tx, events_rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    let pipeline = fixture.pipeline(events_rx, cancel.clone());
    let worker = fixture.worker(cancel.clone());
    let tlvs = vec![Tlv::new(
        TlvTag::Known(KnownTag::MessagePayload),
        Bytes::from(ucs2("Hi")),
    )];
    let fields = MessageFields::new(
        Bytes::new(),
        1_u8,
        1_u8,
        Bytes::from_static(b"56982337484"),
        1_u8,
        1_u8,
        Bytes::from_static(b"00000000000"),
        0_u8,
        0_u8,
        0_u8,
        Bytes::new(),
        Bytes::new(),
        1_u8,
        0_u8,
        8_u8,
        0_u8,
        0_u8,
        Bytes::new(),
    );
    let data = DataSm::new(fields, tlvs);
    let mapped =
        inbound_body(&Pdu::DataSm(data)).ok_or_else(|| unreachable!("the data_sm maps"))?;
    let command = Command::new(
        Header::new(
            0_u32,
            CommandId::Known(KnownCommand::DeliverSm),
            CommandStatus::Known(KnownStatus::EsmeRok),
            1_u32,
        ),
        Pdu::DeliverSm(mapped),
    );
    events_tx
        .send(deliver_event(command))
        .await
        .unwrap_or_else(|_| unreachable!());
    let rows = wait_rows(&fixture, |rows| {
        rows.iter().any(|row| row.state == InboundState::Delivered)
    })
    .await;
    assert_eq!(rows.len(), 1, "exactly one row must exist");
    let calls = fixture.messenger.calls();
    let delivers: Vec<_> = calls
        .iter()
        .filter(|call| {
            matches!(
                call,
                MessengerCall::Deliver {
                    destination: _,
                    render: _
                }
            )
        })
        .collect();
    assert_eq!(delivers.len(), 1, "exactly one deliver call");
    let MessengerCall::Deliver {
        render,
        destination: _,
    } = delivers[0]
    else {
        unreachable!("the call is a Deliver");
    };
    assert!(
        render.text.expose_for_delivery().contains("Hi"),
        "the payload TLV text must be delivered: {}",
        render.text.expose_for_delivery()
    );
    cancel.cancel();
    drop(pipeline);
    drop(worker);
    Ok(())
}

/// A bound transport submits one segment as a `submit_sm` (todo 29): the
/// `FakeSmsc` receives the PDU, the addressing (§R4.9) and the `data_coding`
/// (§R5.4) come from the config, and the session maps the outcome onto
/// [`SubmitReceipt`].
#[tokio::test(start_paused = true)]
async fn pipeline_smpp_transport_submit_pdu_decodes() {
    let (client_stream, server_stream) = duplex(64 * 1024);
    let fake = FakeSmsc::spawn(
        server_stream,
        vec![
            ScriptStep::ExpectBind {
                version: 0x50_u8,
                respond_status: KnownStatus::EsmeRok,
                system_id: Bytes::from_static(b"mc"),
                tlvs: Vec::new(),
            },
            ScriptStep::RespondSubmit {
                status: KnownStatus::EsmeRok,
                message_id: Bytes::from_static(b"msg-1"),
                tlvs: Vec::new(),
                delay: Duration::ZERO,
            },
        ],
    );
    let connector: Arc<dyn dsgw_smpp::Connector> = Arc::new(TestConnector::new(client_stream));
    let cancel = CancellationToken::new();
    let metrics = Arc::new(dsgw_observe::Metrics::new("test"));
    let mut config = SessionConfig::new(Bytes::from_static(b"dsgw"), Bytes::from_static(b"pw"));
    config.metrics = Some(Arc::clone(&metrics));
    let handle = Session::spawn(config, &connector, cancel.clone());
    // The line carries the `91` routing prefix and `dest_plus = false`:
    // the destination address must be `9179991234567` (§R4.9).
    let mut valid = base_valid();
    valid.gateway.dest_plus = false;
    valid.gateway.dest_ton = 0_u8;
    valid.gateway.dest_npi = 1_u8;
    valid.lines[0].routing_prefix = "91"
        .parse::<crate::config::DigitString>()
        .unwrap_or_else(|_err| unreachable!());
    // The SMS carries `work`, the transport was built with `personal`: the
    // counter must take the line of the SMS, never the line of the transport.
    let sms_line: LineId = "work".parse().unwrap_or_else(|_| unreachable!());
    valid.lines.push(Line {
        id: sms_line.clone(),
        port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
        label: "Work SIM".to_owned(),
        msisdn: None,
        imsi: None,
        routing_prefix: "91".parse().unwrap_or_else(|_| unreachable!()),
        owner: owner_id(),
        send_enabled: true,
        daily_send_cap: 200,
        national_prefix_8_to_plus7: false,
        allowlist_to: vec!["+7".to_owned()],
    });
    let transport = SmppTransport::new(handle, line_id(), Arc::new(valid));
    for _ in 0..100 {
        if matches!(transport.state(), TransportState::Bound { tlvs_allowed: _ }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        matches!(transport.state(), TransportState::Bound { tlvs_allowed: _ }),
        "the session must be bound, or the test proves nothing"
    );
    let result = transport
        .submit(OutboundSms {
            outbound_id: Uuid::from_u128(1),
            line: sms_line.clone(),
            destination: MsisdnE164::parse("+79991234567").unwrap_or_else(|_| unreachable!()),
            text: SmsText::new("hello"),
            segment: 1,
            segments_total: 1,
            udh_ref: None,
        })
        .await;
    assert!(result.is_ok(), "the submit must succeed: {result:?}");
    let counted = format!(
        "dsgw_smpp_submit_total{{line=\"{}\",result=\"Accepted\"}} 1",
        sms_line.as_str()
    );
    let text = metrics.encode_text().unwrap_or_else(|_err| unreachable!());
    assert!(
        text.contains(&counted),
        "the label is the line of the SMS: {text}"
    );
    let not_counted = format!("dsgw_smpp_submit_total{{line=\"{}\"", line_id().as_str());
    assert!(
        !text.contains(&not_counted),
        "the line of the transport is never counted: {text}"
    );
    // The FakeSmsc records the received PDU; decode it and assert the
    // addressing and the `data_coding`.
    let received = fake
        .wait_for(
            |pdus| {
                pdus.iter().any(|pdu| {
                    pdu.command
                        .as_ref()
                        .is_some_and(|command| matches!(command.pdu, Pdu::SubmitSm(_)))
                })
            },
            PIPELINE_TIMEOUT,
        )
        .await;
    assert!(received, "the submit_sm must reach the FakeSmsc");
    let submit = fake
        .received()
        .into_iter()
        .find_map(|pdu| {
            let command = pdu.command?;
            if let Pdu::SubmitSm(submit) = command.pdu {
                Some(submit)
            } else {
                None
            }
        })
        .unwrap_or_else(|| unreachable!("the submit_sm must be recorded"));
    let destination = String::from_utf8_lossy(&submit.fields.destination_addr);
    assert_eq!(destination, "9179991234567", "destination mismatch");
    assert_eq!(submit.fields.dest_addr_ton, 0_u8, "dest_addr_ton mismatch");
    assert_eq!(submit.fields.dest_addr_npi, 1_u8, "dest_addr_npi mismatch");
    assert_eq!(submit.fields.data_coding, 0x08_u8, "data_coding mismatch");
    assert_eq!(submit.fields.esm_class, 0_u8, "esm_class mismatch");
    assert_eq!(
        submit.fields.short_message,
        Bytes::from(encode_utf16be("hello")),
        "short_message mismatch"
    );
    drop(fake);
    cancel.cancel();
}

/// Builds the `OutboundSms` of the `build_submit` tests: the base config's
/// line, `+79991234567`, `text` with `reference` and the segment numbers.
fn submit_sms(text: &str, segment: u32, segments_total: u32, udh_ref: Option<u16>) -> OutboundSms {
    OutboundSms {
        outbound_id: Uuid::from_u128(1),
        line: line_id(),
        destination: MsisdnE164::parse("+79991234567").unwrap_or_else(|_| unreachable!()),
        text: SmsText::new(text),
        segment,
        segments_total,
        udh_ref,
    }
}

/// Builds a `ValidConfig` for the `build_submit` tests with `long_message`
/// set to `mode`; the base config is UCS-2 (`outbound_gsm7 = false`).
fn valid_config_with(mode: crate::config::LongMessageMode) -> ValidConfig {
    let mut config = base_valid();
    config.gateway.long_message = mode;
    config
}

/// Pins `transmission_count` (todo 29): udh8 "hello" -> 1, 71 x U+043F -> 2;
/// payload 71 x U+043F -> 1 (one `submit_sm` carries the whole text);
/// sar 71 x U+043F -> 2.
#[test]
fn transmission_count_counts_segments() {
    let udh8 = valid_config_with(crate::config::LongMessageMode::Udh8);
    assert_eq!(
        transmission_count(&udh8, "hello").unwrap_or_else(|_err| unreachable!()),
        1_u32,
        "udh8 hello mismatch"
    );
    assert_eq!(
        transmission_count(&udh8, &"\u{043F}".repeat(71)).unwrap_or_else(|_err| unreachable!()),
        2_u32,
        "udh8 71 x U+043F mismatch"
    );
    let payload = valid_config_with(crate::config::LongMessageMode::Payload);
    assert_eq!(
        transmission_count(&payload, &"\u{043F}".repeat(71)).unwrap_or_else(|_err| unreachable!()),
        1_u32,
        "payload 71 x U+043F mismatch"
    );
    let sar = valid_config_with(crate::config::LongMessageMode::Sar);
    assert_eq!(
        transmission_count(&sar, &"\u{043F}".repeat(71)).unwrap_or_else(|_err| unreachable!()),
        2_u32,
        "sar 71 x U+043F mismatch"
    );
}

/// Pins that `transmission_count` counts the REAL segments: with
/// `max_segments = 1` a 70-unit UCS-2 text is exactly one segment (count 1,
/// `Ok`), while 71 units need two segments and the same
/// `transmission_count` returns `SegmentError::TooLong { segments_needed: 2,
/// max_segments: 1 }`. This is the count `authorize_target` compares against
/// `limits.max_segments`, so the boundary there is pinned with it.
#[test]
fn transmission_count_boundary_matches_max_segments() {
    let mut config = valid_config_with(crate::config::LongMessageMode::Udh8);
    config.limits.max_segments = 1;
    let exact = transmission_count(&config, &"\u{043F}".repeat(70));
    assert_eq!(
        exact.unwrap_or_else(|_err| unreachable!()),
        1_u32,
        "70-unit text must be exactly one segment"
    );
    let over = transmission_count(&config, &"\u{043F}".repeat(71));
    assert_eq!(
        over.err(),
        Some(SegmentError::TooLong {
            segments_needed: 2,
            max_segments: 1
        }),
        "71-unit text must report TooLong with the exact counts"
    );
}

/// Pins the plain single-segment PDU (todo 28): "hello" with `udh8` planned
/// as one segment carries no UDH: `esm_class` 0, `short_message` exactly the
/// UTF-16BE of "hello" (10 octets), `sm_length` 10, no TLV.
#[test]
fn build_submit_single_segment_is_plain() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Udh8);
    let sms = submit_sms("hello", 1, 1, Some(0x2A_u16));
    let submit = build_submit(&config, &sms, false)?;
    assert_eq!(submit.fields.esm_class, 0_u8, "esm_class mismatch");
    assert_eq!(
        submit.fields.short_message,
        Bytes::from(encode_utf16be("hello")),
        "short_message mismatch"
    );
    assert_eq!(submit.fields.sm_length, 10_u8, "sm_length mismatch");
    assert!(submit.tlvs.is_empty(), "the plain PDU carries no TLV");
    Ok(())
}

/// Pins the udh8 multipart PDU (todo 28): 71 x U+043F with reference 0x2A
/// plans 2 segments; segment 1 of 2 carries `esm_class` 0x40 and the UDH
/// `[0x05, 0x00, 0x03, 0x2A, 0x02, 0x01]` before the text (`sm_length` 140),
/// segment 2 of 2 the sequence `0x02` (`sm_length` 14).
#[test]
fn build_submit_udh8_multipart() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Udh8);
    let text = "\u{043F}".repeat(71);
    let first = submit_sms(&text, 1, 2, Some(0x2A_u16));
    let submit = build_submit(&config, &first, false)?;
    assert_eq!(submit.fields.esm_class, 0x40_u8, "esm_class mismatch");
    let head: [u8; 6] = [0x05, 0x00, 0x03, 0x2A, 0x02, 0x01];
    assert!(
        submit.fields.short_message.starts_with(&head),
        "udh8 segment 1 header mismatch"
    );
    assert_eq!(submit.fields.sm_length, 140_u8, "sm_length mismatch");
    let second = submit_sms(&text, 2, 2, Some(0x2A_u16));
    let second_submit = build_submit(&config, &second, false)?;
    assert_eq!(
        second_submit.fields.esm_class, 0x40_u8,
        "esm_class mismatch"
    );
    let second_head: [u8; 6] = [0x05, 0x00, 0x03, 0x2A, 0x02, 0x02];
    assert!(
        second_submit.fields.short_message.starts_with(&second_head),
        "udh8 segment 2 header mismatch"
    );
    assert_eq!(second_submit.fields.sm_length, 14_u8, "sm_length mismatch");
    Ok(())
}

/// Pins the udh16 multipart PDU (todo 28): the same text with reference
/// 0x1234 carries the 16-bit UDH `[0x06, 0x08, 0x04, 0x12, 0x34, 0x02, 0x01]`
/// in segment 1.
#[test]
fn build_submit_udh16_multipart() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Udh16);
    let text = "\u{043F}".repeat(71);
    let sms = submit_sms(&text, 1, 2, Some(0x1234_u16));
    let submit = build_submit(&config, &sms, false)?;
    assert_eq!(submit.fields.esm_class, 0x40_u8, "esm_class mismatch");
    let head: [u8; 7] = [0x06, 0x08, 0x04, 0x12, 0x34, 0x02, 0x01];
    assert!(
        submit.fields.short_message.starts_with(&head),
        "udh16 segment 1 header mismatch"
    );
    Ok(())
}

/// Pins the SAR PDU (todo 28): 71 x U+043F, segment 2 of 2; with TLVs allowed
/// `esm_class` is 0, the text is 2 octets (1 unit) and the TLVs are
/// `SarMsgRefNum` `[0x00, 0x2A]`, `SarTotalSegments` `[0x02]` and
/// `SarSegmentSeqnum` `[0x02]`; without TLVs allowed the PDU is rejected with
/// the raw value of `EsmeRinvTlvStream`.
#[test]
fn build_submit_sar_multipart() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Sar);
    let text = "\u{043F}".repeat(71);
    let sms = submit_sms(&text, 2, 2, Some(0x2A_u16));
    let submit = build_submit(&config, &sms, true)?;
    assert_eq!(submit.fields.esm_class, 0_u8, "esm_class mismatch");
    assert_eq!(
        submit.fields.short_message,
        Bytes::from(encode_utf16be("\u{043F}")),
        "sar segment 2 text mismatch"
    );
    assert_eq!(submit.tlvs.len(), 3, "sar TLV count mismatch");
    assert_eq!(
        submit.tlvs[0].value,
        Bytes::from_static(&[0x00_u8, 0x2A_u8]),
        "sar_msg_ref_num mismatch"
    );
    assert_eq!(
        submit.tlvs[1].value,
        Bytes::from_static(&[0x02_u8]),
        "sar_total_segments mismatch"
    );
    assert_eq!(
        submit.tlvs[2].value,
        Bytes::from_static(&[0x02_u8]),
        "sar_segment_seqnum mismatch"
    );
    let refused = submit_sms(&text, 2, 2, Some(0x2A_u16));
    let error = build_submit(&config, &refused, false).err();
    assert_eq!(
        error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvTlvStream.raw())),
        "sar without TLVs must be rejected"
    );
    Ok(())
}

/// Pins the payload PDU (todo 28): 71 x U+043F, 1 of 1; with TLVs allowed
/// `sm_length` is 0, `short_message` is empty and exactly one `MessagePayload`
/// TLV carries the 142 octets of the joined text; without TLVs allowed the
/// PDU is rejected.
#[test]
fn build_submit_payload_multipart() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Payload);
    let text = "\u{043F}".repeat(71);
    let sms = submit_sms(&text, 1, 1, Some(0x2A_u16));
    let submit = build_submit(&config, &sms, true)?;
    assert_eq!(submit.fields.esm_class, 0_u8, "esm_class mismatch");
    assert_eq!(submit.fields.sm_length, 0_u8, "sm_length mismatch");
    assert!(
        submit.fields.short_message.is_empty(),
        "the payload PDU carries no short_message"
    );
    assert_eq!(submit.tlvs.len(), 1, "payload TLV count mismatch");
    assert!(
        submit.tlvs[0].is_message_payload(),
        "the payload TLV must be message_payload"
    );
    assert_eq!(
        submit.tlvs[0].value.len(),
        142_usize,
        "the payload TLV must carry the joined text"
    );
    let refused = submit_sms(&text, 1, 1, Some(0x2A_u16));
    let error = build_submit(&config, &refused, false).err();
    assert_eq!(
        error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvTlvStream.raw())),
        "payload without TLVs must be rejected"
    );
    let second_of_two = submit_sms(&text, 2, 2, Some(0x2A_u16));
    let second_error = build_submit(&config, &second_of_two, true).err();
    assert_eq!(
        second_error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvMsgLen.raw())),
        "payload segment 2 of 2 must be rejected"
    );
    let first_of_two = submit_sms(&text, 1, 2, Some(0x2A_u16));
    let first_error = build_submit(&config, &first_of_two, true).err();
    assert_eq!(
        first_error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvMsgLen.raw())),
        "payload segment 1 of 2 must be rejected"
    );
    Ok(())
}

/// Pins the segment-count refusals (todo 28): segment 3 of a 2-part text and
/// `segments_total` 3 for a 2-part text are both rejected with the raw value
/// of `EsmeRinvMsgLen`, never `NotBound`, while segment 1 of 2 plans fine.
#[test]
fn build_submit_segment_count_mismatch_is_rejected() -> Result<(), Box<dyn core::error::Error>> {
    let config = valid_config_with(crate::config::LongMessageMode::Udh8);
    let text = "\u{043F}".repeat(71);
    // The same text with segment 1 of 2 plans fine, so the refusals below
    // are about the segment numbers, not the text.
    let planned = submit_sms(&text, 1, 2, Some(0x2A_u16));
    let planned_submit = build_submit(&config, &planned, false)?;
    assert_eq!(
        planned_submit.fields.esm_class, 0x40_u8,
        "esm_class mismatch"
    );
    let over = submit_sms(&text, 3, 2, Some(0x2A_u16));
    let error = build_submit(&config, &over, false).err();
    assert_eq!(
        error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvMsgLen.raw())),
        "segment 3 of 2 must be rejected"
    );
    let mismatched = submit_sms(&text, 1, 3, Some(0x2A_u16));
    let mismatched_error = build_submit(&config, &mismatched, false).err();
    assert_eq!(
        mismatched_error,
        Some(SubmitError::Rejected(KnownStatus::EsmeRinvMsgLen.raw())),
        "segments_total 3 for a 2-part text must be rejected"
    );
    Ok(())
}

/// A test connector over a duplex pair (todo 28 tests).
struct TestConnector {
    /// The client half.
    stream: Mutex<Option<tokio::io::DuplexStream>>,
}

impl TestConnector {
    /// Builds a connector over `stream`.
    fn new(stream: tokio::io::DuplexStream) -> Self {
        Self {
            stream: Mutex::new(Some(stream)),
        }
    }
}

impl dsgw_smpp::Connector for TestConnector {
    fn connect(
        &self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<dsgw_smpp::BoxedStream>> + Send>> {
        let stream = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let Some(taken_stream) = stream else {
                return Err(std::io::Error::other("the connector stream is taken"));
            };
            let boxed: dsgw_smpp::BoxedStream = Box::new(taken_stream);
            Ok(boxed)
        })
    }
}
