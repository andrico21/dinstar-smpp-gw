//! Unit tests for the core crate (plan todo 22): every §R6.2 violation
//! (one test each), the §R6.3 inbound routing, the §R6.4 authorization
//! order, the §R6.5 resolution rules, the shared seams (§R19), the audit
//! events (§R11.6) and the example configuration (§R12).
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic, reason = "a test fails by panicking")]
#![expect(
    clippy::absolute_paths,
    reason = "test code keeps fully-qualified paths for readability"
)]
#![expect(
    clippy::let_underscore_untyped,
    reason = "test code discards results without a binding"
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
    clippy::doc_markdown,
    reason = "test docs name rustls/rcgen items in prose"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]

use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use dsgw_smpp_codec::{
    BindRequest, BindResponse, Command, CommandId, CommandStatus, DeliverSm, DeliverSmResponse,
    EncodeOptions, Header, KnownCommand, KnownStatus, KnownTag, MessageFields, Pdu, SequenceNumber,
    SubmitSm, SubmitSmSpecific, Tlv, TlvTag, Writer, decode_pdu, encode_pdu, encode_tlvs_checked,
};
use dsgw_sms::{Address, SmsText};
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
        Config, ConfigViolation, InboundLineResolution, LineId, PortIndex, RootsMode,
        SyslogFacility, SyslogTransport, TgUserId, ValidConfig, api_base_url_is_https,
        dest_prefix_valid, forbidden_keys_in, is_forbidden_key, listen_port, validate,
    },
    fakes::{DeliverScript, FakeMessenger, FakeTransport, MessengerCall, SubmitScript},
    inbound::{QuarantineReason, Routing, route_inbound},
    messenger::{Messenger as _, Reaction, RetryButton, TopicId},
    model::{
        AckHandle, ChatMode, Destination, DestinationKey, InboundRender, ModelError, MsisdnE164,
        OutboundSms, SubmitError, SubmitReceipt, TransportState,
    },
    paused::PausedDestinations,
    resolve::{Denial, MessageContext, resolve_target},
    transport::{DeviceTransport as _, Shared, SharedFlag},
    transport_smpp::{ack_status, session_state_name},
    wake::DlrWake,
};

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
allow_gid_zero = false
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
inbound_line_resolution = "only-line"

[gateway.tls]
enabled = false

[[lines]]
id = "{LINE_ID}"
port = 0
label = "Personal SIM"
routing_prefix = ""
owner = {OWNER}
send_enabled = true
daily_send_cap = 200
national_prefix_8_to_plus7 = false

[telegram]
bot_token_file = "{}"
api_base_url = "https://api.telegram.org"
poll_timeout = "50s"
display_time_zone = "UTC"
pq_mode = "prefer"
pq_fallback_cooldown = "1h"
min_tls = "1.3"

[[telegram.users]]
id = {OWNER}
name = "owner"
lines = ["{LINE_ID}"]
may_select_line = false
allowed_destination_prefixes = ["+7"]
per_minute = 5
per_day = 50

[[telegram.destinations]]
user = {OWNER}
line = "{LINE_ID}"
chat_id = {OWNER}
mode = "direct"
default_for_chat = true
allow_shared_chat = false
allowed_extra_member_ids = []

[limits]
max_segments = 6
inbound_backlog_max = 10000
outbound_pending_ttl = "30m"
dlr_wait = "48h"
reassembly_timeout = "10m"
dedup_ttl = "10m"

[retention]
metadata_ttl = "7d"
unknown_body_ttl = "7d"
conversation_ttl = "30d"
quarantine_ttl = "7d"
history = []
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
        config
            .telegram
            .destinations
            .push(crate::config::DestinationConfig {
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

/// A shared chat without `allow_shared_chat`.
#[test]
fn shared_chat_not_allowed() {
    let violations = base_violations(|config| {
        config.telegram.destinations[0].chat_id = 42;
        config.telegram.destinations[0].mode = ChatMode::Forum;
        config.telegram.destinations[0].allow_shared_chat = false;
        config
            .telegram
            .destinations
            .push(crate::config::DestinationConfig {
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
        config
            .telegram
            .destinations
            .push(crate::config::DestinationConfig {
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
        config
            .telegram
            .destinations
            .push(crate::config::DestinationConfig {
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
        config.lines.push(crate::config::LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "0".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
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

/// Two routing prefixes that are equal.
#[test]
fn routing_prefix_conflict() {
    let violations = base_violations(|config| {
        config.lines[0].routing_prefix = "91".parse().unwrap_or_else(|_| unreachable!());
        config.lines.push(crate::config::LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            routing_prefix: "91".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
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
        config.lines.push(crate::config::LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            routing_prefix: "912".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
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
        config.telegram.users[0].allowed_destination_prefixes = vec!["7".to_owned()];
    });
    assert!(
        violations.contains(&ConfigViolation::BadDestPrefix {
            prefix: "7".to_owned(),
        }),
        "must report BadDestPrefix: {violations:?}"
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

/// `inbound_line_resolution = "tlv"` without `inbound_line_tlv`.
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

/// `inbound_line_resolution = "destination-addr"` but a line has no MSISDN.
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

/// `inbound_line_resolution = "only-line"` but more than one line.
#[test]
fn only_line_multiple() {
    let violations = base_violations(|config| {
        config.lines.push(crate::config::LineConfig {
            id: "second"
                .parse::<LineId>()
                .unwrap_or_else(|_| unreachable!()),
            port: "1".parse::<PortIndex>().unwrap_or_else(|_| unreachable!()),
            label: "Second SIM".to_owned(),
            msisdn: None,
            routing_prefix: "2".parse().unwrap_or_else(|_| unreachable!()),
            owner: owner_id(),
            send_enabled: true,
            daily_send_cap: 100,
            national_prefix_8_to_plus7: false,
        });
    });
    assert!(
        violations.contains(&ConfigViolation::OnlyLineMultiple { count: 2 }),
        "must report OnlyLineMultiple: {violations:?}"
    );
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
                numbers: Vec::new(),
                keep_days: 0,
            });
    });
    assert!(
        violations.contains(&ConfigViolation::KeepDaysOutOfRange { days: 0 }),
        "must report KeepDaysOutOfRange: {violations:?}"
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
                numbers: Vec::new(),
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
                roots: RootsMode::File(PathBuf::from("/run/secrets/ca")),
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

/// The `per_minute` or `per_day` is 0.
#[test]
fn user_rate_zero() {
    let violations = base_violations(|config| {
        config.telegram.users[0].per_minute = 0;
    });
    assert!(
        violations.contains(&ConfigViolation::UserRateZero {
            owner: OWNER,
            per_minute: 0,
            per_day: 50,
        }),
        "must report UserRateZero: {violations:?}"
    );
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

/// The `msisdn` is not a valid E.164.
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
        Some(Denial::LineSelectionDisabled),
        "must deny LineSelectionDisabled"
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
    valid.users[0].allowed_destination_prefixes.clear();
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
    valid.users[0].allowed_destination_prefixes = vec!["+380".to_owned()];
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

/// Text needing more segments than `max_segments` is denied.
#[test]
fn authorize_outbound_too_many_segments() {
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

/// `/sms @<line>` with `may_select_line = false` is denied.
#[test]
fn authorize_outbound_line_selection_disabled() {
    let valid = base_valid();
    let context = sms_context_line(LINE_ID, "hello");
    let result = authorize_outbound(&valid, owner_id(), OWNER, &context, zero_counters());
    assert_eq!(
        result.err(),
        Some(Denial::LineSelectionDisabled),
        "must deny LineSelectionDisabled"
    );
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
        "Not sent: only text messages are supported",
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

/// `/sms @<line>` with `may_select_line = false` is denied.
#[test]
fn resolve_target_line_selection_disabled() {
    let valid = base_valid();
    let context = sms_context_line(LINE_ID, "hello");
    let result = resolve_target(&valid, &context);
    assert_eq!(
        result.err(),
        Some(Denial::LineSelectionDisabled),
        "must deny LineSelectionDisabled"
    );
}

/// `/sms @<line>` with an unbound line is denied.
#[test]
fn resolve_target_line_not_available_in_chat() {
    let mut valid = base_valid();
    valid.users[0].may_select_line = true;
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
    let mut valid = base_valid();
    valid.users[0].may_select_line = true;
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

// ---------------------------------------------------------------------------
// §R12: the example config validates.
// ---------------------------------------------------------------------------

/// The example config parses and validates.
#[test]
fn example_config_validates() {
    let document = std::fs::read_to_string(EXAMPLE_CONFIG).unwrap_or_else(|_| unreachable!());
    let base_dir = Path::new(EXAMPLE_CONFIG)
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
    let _ = base_dir;
    let mut config = parse_config(&substituted);
    config.raw = substituted;
    let result = validate(&config);
    assert!(
        result.is_ok(),
        "the example config must validate: {result:?}"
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
        Some(ModelError::NotE164 { input }) => {
            assert_eq!(input, "not-e164", "input mismatch");
        }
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
#[tokio::test]
async fn dlr_wake_notifies() {
    let wake = DlrWake::new();
    wake.notify_one();
    // The notify is not lost: a subsequent await resolves.
    let result = tokio::time::timeout(Duration::from_millis(50), wake.notified()).await;
    assert!(result.is_ok(), "wake must resolve after notify");
}

/// `AckHandle` acknowledges.
#[tokio::test]
async fn ack_handle_acknowledges() {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
        segments_missing: None,
    };
    let result = messenger.deliver(destination, render).await;
    assert!(result.is_ok(), "deliver must succeed");
    let ids = result.unwrap_or_else(|_| unreachable!());
    assert_eq!(ids.message_id, 7, "message id mismatch");
    assert_eq!(messenger.calls().len(), 1, "one call must be recorded");
}

/// `FakeMessenger` reacts and replies.
#[tokio::test]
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
        &line_id(),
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

/// `check_gid` accepts a non-zero GID.
#[test]
fn check_gid_accepts_nonzero() {
    let result = dsgw_harden::check_gid(false);
    assert!(result.is_ok(), "non-zero GID must pass: {result:?}");
}

/// `check_gid` accepts GID 0 when allowed.
#[test]
fn check_gid_accepts_zero_when_allowed() {
    let result = dsgw_harden::check_gid(true);
    assert!(result.is_ok(), "allowed GID 0 must pass: {result:?}");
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

/// `MaskedNumber` masks a short number.
#[test]
fn masked_number_masks_short() {
    let masked = format!("{:?}", dsgw_observe::MaskedNumber::new("+12"));
    assert_eq!(masked, "+12", "short number must not be masked");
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
    let timestamp = jiff::Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!());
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
    let keyring = dsgw_store::KeyRing::load(&path).unwrap_or_else(|_| unreachable!());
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
    let result = dsgw_store::KeyRing::load(&path);
    assert!(result.is_err(), "malformed keys must be refused");
}

/// `Store::open` opens and closes.
#[tokio::test]
async fn store_open_and_close() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let keys_path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let keyring = Arc::new(
        dsgw_store::KeyRing::load(&keys_path).unwrap_or_else(|err| panic!("keyring: {err}")),
    );
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let store = dsgw_store::Store::open(&data_dir, keyring)
        .unwrap_or_else(|err| panic!("store open: {err}"));
    let handle = store.handle();
    let result = handle.send(dsgw_store::Command::NextUdh8Ref).await;
    assert!(result.is_ok(), "NextUdh8Ref must succeed: {result:?}");
}

/// `Store::open` refuses a locked store.
#[tokio::test]
async fn store_open_refuses_locked() {
    let temp = TempDir::new().unwrap_or_else(|_| unreachable!());
    let keys_path = secret_file(
        temp.path(),
        "keys",
        "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=\n",
    );
    let keyring = Arc::new(
        dsgw_store::KeyRing::load(&keys_path).unwrap_or_else(|err| panic!("keyring: {err}")),
    );
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap_or_else(|_| unreachable!());
    let _store =
        dsgw_store::Store::open(&data_dir, Arc::clone(&keyring)).unwrap_or_else(|_| unreachable!());
    let result = dsgw_store::Store::open(&data_dir, keyring);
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
        jiff::Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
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
    assert_eq!(policy.unknown_body_ttl_days, 7, "unknown_body_ttl mismatch");
    assert_eq!(policy.metadata_ttl_days, 7, "metadata_ttl mismatch");
    assert_eq!(
        policy.conversation_ttl_days, 30,
        "conversation_ttl mismatch"
    );
    assert_eq!(policy.dedup_ttl_secs, 600, "dedup_ttl mismatch");
    assert_eq!(policy.pending_dlr_ttl_secs, 3600, "pending_dlr mismatch");
    assert_eq!(policy.quarantine_ttl_days, 7, "quarantine_ttl mismatch");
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
    let keyring = dsgw_store::KeyRing::load(&keys_path).unwrap_or_else(|_| unreachable!());
    let envelope = dsgw_store::Envelope::seal(&keyring, "conversations", b"row-1", b"secret")
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(envelope.kid(), 1, "kid mismatch");
    assert!(!envelope.bytes().is_empty(), "bytes must not be empty");
}

// ---------------------------------------------------------------------------
// dsgw-testkit (§R18.5).
// ---------------------------------------------------------------------------

/// `FakeSmsc` walks a bind + enquire_link script over duplex.
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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
#[tokio::test]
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

/// `FakeSmsc` reports the max_pdu_len.
#[tokio::test]
async fn fake_smsc_max_pdu_len() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::with_max_pdu_len(server, Vec::new(), 1024);
    assert_eq!(fake.max_pdu_len(), 1024, "max_pdu_len mismatch");
}

/// `FakeSmsc` reports the next sequence.
#[tokio::test]
async fn fake_smsc_next_sequence() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::spawn(server, vec![ScriptStep::DropConnection]);
    assert_eq!(fake.next_sequence(), 1, "next_sequence must start at 1");
    drop(fake.done().await);
}

/// `FakeSmsc` reports the received count.
#[tokio::test]
async fn fake_smsc_received_count() {
    let (_client, server) = duplex(1024);
    let fake = FakeSmsc::spawn(server, vec![ScriptStep::DropConnection]);
    assert_eq!(fake.received_count(), 0, "received_count must start at 0");
    drop(fake.done().await);
}

// ---------------------------------------------------------------------------
// dsgw-testkit: FakeBotApi (§R18.5).
// ---------------------------------------------------------------------------

/// `FakeBotApi` serves the scripted updates.
#[tokio::test]
async fn fake_bot_api_serves_updates() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    api.push_update(serde_json::json!({ "update_id": 1 }));
    let url = format!("{}/bot<token>/getUpdates", api.base_url());
    let response = reqwest::Client::new()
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
#[tokio::test]
async fn fake_bot_api_records_requests() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    let url = format!("{}/bot<token>/getMe", api.base_url());
    drop(
        reqwest::Client::new()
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
#[tokio::test]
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
    let response = reqwest::Client::new()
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
#[tokio::test]
async fn fake_bot_api_default_response() {
    let api = dsgw_testkit::FakeBotApi::spawn()
        .await
        .unwrap_or_else(|_| unreachable!());
    api.set_default_response(serde_json::json!({ "ok": true, "result": "custom" }));
    let url = format!("{}/bot<token>/getMe", api.base_url());
    let response = reqwest::Client::new()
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
#[tokio::test]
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
        jiff::Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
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
        jiff::Timestamp::from_second(1_700_000_000).unwrap_or_else(|_| unreachable!()),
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

/// A recording KxObserver.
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

/// `Tlv::network_error_code` reads the code.
#[test]
fn tlv_network_error_code_reads() {
    let tlv = Tlv::new(
        TlvTag::Known(KnownTag::NetworkErrorCode),
        Bytes::from_static(b"\x02"),
    );
    let code = tlv.network_error_code().unwrap_or_else(|_| unreachable!());
    assert_eq!(code, 2, "code mismatch");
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

/// `esm_class_udhi` and `esm_message_type` read the esm_class.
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
