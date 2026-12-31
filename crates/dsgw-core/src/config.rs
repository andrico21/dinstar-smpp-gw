//! Configuration model and validation (plan §R6.2, §R12).
//!
//! The TOML schema (`deploy/config.example.toml` is the canonical example):
//! every struct the file is read through carries
//! `#[serde(deny_unknown_fields)]`, and [`validate`] implements §R6.2 plus
//! the §R12 checks (forbidden keys included). Pure: no I/O, no env vars.
//!
//! # Forbidden keys (Must NOT have)
//!
//! `check-config` rejects any config key under `[gateway]` named `web_*`,
//! `http_api*`, `admin*` or `ui_*`: the Dinstar web-UI credentials never
//! enter the configuration (owner constraint, brief section 3).

use alloc::collections::BTreeMap;
use core::{fmt, net::IpAddr, str::FromStr};
use std::{
    fs,
    path::{Path, PathBuf},
};

use dsgw_observe::MaskedNumber;
use dsgw_tls::{ClientAuth, PqMode, Roots, Tls12, TlsPolicy};
use jiff::tz::TimeZone;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as DeError};

use crate::model::{ChatMode, Destination, Line, TelegramUser};

/// The largest line id length (`[a-z0-9-]{1,32}`, §R6.1).
const LINE_ID_MAX: usize = 32_usize;

/// The largest port index (0..=31, §R6.1).
const PORT_MAX: u32 = 31_u32;

/// The largest routing-prefix digit count (0..=8 digits, §R6.1).
const ROUTING_PREFIX_MAX: usize = 8_usize;

/// The longest sender address (S5 section 4.2: 21 octets with the NUL).
const SENDER_MAX: usize = 20;

/// The largest destination-prefix digit count (`+` followed by 0..=15
/// digits, §R6.2).
const DEST_PREFIX_MAX: usize = 15_usize;

/// The largest `system_id` length (15 ASCII chars, §R12).
const SYSTEM_ID_MAX: usize = 15_usize;

/// The largest SMPP password length (8 bytes, §R12).
const PASSWORD_MAX: usize = 8_usize;

/// The smallest health listen port (>= 1024, §R12).
const HEALTH_PORT_MIN: u16 = 1024_u16;

/// The largest `max_pdu_len` (SMPP v5.0: 16 MiB - 1).
const MAX_PDU_LEN_LIMIT: u32 = 0x00FF_FFFF_u32;

/// The largest `gateway.window` (§R4.1).
const WINDOW_MAX: u32 = 16_u32;

/// The smallest `gateway.max_pdu_len` (§R4.1).
const MAX_PDU_LEN_MIN: u32 = 1024_u32;

/// The loopback hosts allowed an `http` `api_base_url` (§R12).
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "::1", "localhost"];

/// The `https` scheme (§R12).
const HTTPS_SCHEME: &str = "https";

/// The `http` scheme (§R12).
const HTTP_SCHEME: &str = "http";

/// The port index of a SIM line (0..=31, §R6.1).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
pub struct PortIndex(u32);

impl PortIndex {
    /// The raw port index.
    #[must_use]
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for PortIndex {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for PortIndex {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let value = u32::from_str(input).map_err(|_parse_error| ConfigViolation::BadPortIndex {
            value: input.to_owned(),
        })?;
        if value > PORT_MAX {
            return Err(ConfigViolation::BadPortIndex {
                value: input.to_owned(),
            });
        }
        Ok(Self(value))
    }
}

impl<'de> Deserialize<'de> for PortIndex {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = u32::deserialize(deserializer)?;
        if value > PORT_MAX {
            return Err(DeError::custom(format!(
                "port index {value} exceeds {PORT_MAX}"
            )));
        }
        Ok(Self(value))
    }
}

/// A SIM line id (`[a-z0-9-]{1,32}`, §R6.1).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
pub struct LineId(String);

impl LineId {
    /// The raw line id.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LineId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for LineId {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.is_empty() || input.len() > LINE_ID_MAX {
            return Err(ConfigViolation::BadLineId {
                value: input.to_owned(),
            });
        }
        let valid = input
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
        if !valid {
            return Err(ConfigViolation::BadLineId {
                value: input.to_owned(),
            });
        }
        Ok(Self(input.to_owned()))
    }
}

impl<'de> Deserialize<'de> for LineId {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse::<Self>().map_err(DeError::custom)
    }
}

/// A Telegram user id (`i64 > 0`, §R6.1).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
pub struct TgUserId(i64);

impl TgUserId {
    /// The raw user id.
    #[must_use]
    #[inline]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl fmt::Display for TgUserId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for TgUserId {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let value = i64::from_str(input).map_err(|_parse_error| ConfigViolation::BadUserId {
            value: input.to_owned(),
        })?;
        if value <= 0_i64 {
            return Err(ConfigViolation::BadUserId {
                value: input.to_owned(),
            });
        }
        Ok(Self(value))
    }
}

impl<'de> Deserialize<'de> for TgUserId {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = i64::deserialize(deserializer)?;
        if value <= 0_i64 {
            return Err(DeError::custom(format!(
                "telegram user id {value} must be > 0"
            )));
        }
        Ok(Self(value))
    }
}

/// A digit string (0..=8 digits, §R6.1).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[non_exhaustive]
pub struct DigitString(String);

impl DigitString {
    /// The raw digit string.
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The digit count.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.0.chars().count()
    }

    /// Whether the digit string is empty.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for DigitString {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DigitString {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let digit_count = input.chars().count();
        if digit_count > ROUTING_PREFIX_MAX || !input.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(ConfigViolation::BadRoutingPrefix {
                value: input.to_owned(),
            });
        }
        Ok(Self(input.to_owned()))
    }
}

impl<'de> Deserialize<'de> for DigitString {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse::<Self>().map_err(DeError::custom)
    }
}

/// A humantime-like duration string (`"30s"`, `"10m"`, `"48h"`, `"7d"`,
/// §R12).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub struct DurationStr(u64);

impl DurationStr {
    /// The duration in seconds.
    #[must_use]
    #[inline]
    pub const fn as_secs(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DurationStr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0)
    }
}

impl FromStr for DurationStr {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (digits, unit) =
            input.split_at(input.find(|ch: char| !ch.is_ascii_digit()).ok_or_else(|| {
                ConfigViolation::BadDuration {
                    value: input.to_owned(),
                }
            })?);
        if digits.is_empty() {
            return Err(ConfigViolation::BadDuration {
                value: input.to_owned(),
            });
        }
        let seconds =
            u64::from_str(digits).map_err(|_parse_error| ConfigViolation::BadDuration {
                value: input.to_owned(),
            })?;
        let multiplier = match unit {
            "s" => 1_u64,
            "m" => 60_u64,
            "h" => 3600_u64,
            "d" => 86_400_u64,
            _ => {
                return Err(ConfigViolation::BadDuration {
                    value: input.to_owned(),
                });
            }
        };
        let total =
            seconds
                .checked_mul(multiplier)
                .ok_or_else(|| ConfigViolation::BadDuration {
                    value: input.to_owned(),
                })?;
        Ok(Self(total))
    }
}

impl Serialize for DurationStr {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DurationStr {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse::<Self>().map_err(DeError::custom)
    }
}

/// The time zone in which the daily caps start again
/// (`limits.daily_cap_time_zone`, §R12), an IANA name. The names and rules
/// are part of the program: the container image has no time zone files.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CapTimeZone(TimeZone);

impl CapTimeZone {
    /// The time zone.
    #[must_use]
    #[inline]
    pub const fn zone(&self) -> &TimeZone {
        &self.0
    }
}

impl Default for CapTimeZone {
    #[inline]
    fn default() -> Self {
        Self(TimeZone::UTC)
    }
}

impl fmt::Display for CapTimeZone {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.iana_name().unwrap_or("UTC"))
    }
}

impl FromStr for CapTimeZone {
    type Err = ConfigViolation;

    #[inline]
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        TimeZone::get(input)
            .ok()
            .filter(|zone| !zone.is_unknown())
            .map(Self)
            .ok_or_else(|| ConfigViolation::BadCapTimeZone {
                value: input.to_owned(),
            })
    }
}

impl Serialize for CapTimeZone {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CapTimeZone {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse::<Self>().map_err(DeError::custom)
    }
}

/// The Landlock mode (`instance.landlock`, §R10.2).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum LandlockMode {
    /// Landlock off.
    Off,
    /// Best-effort (the default): log the ABI and status at INFO.
    BestEffort,
    /// Required: a failed ruleset is fatal.
    Required,
}

/// The stdout log format (`logging.format`, §R11.1).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// tracing-subscriber JSON.
    Json,
    /// Compact text, no ANSI.
    Text,
}

/// The PII mode (`logging.pii`, §R11.3).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum PiiMode {
    /// Masked numbers (the default).
    Masked,
    /// Hashed numbers.
    Hashed,
}

/// The syslog transport (`logging.syslog.transport`, §R11.2).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum SyslogTransport {
    /// UDP (RFC 5426).
    Udp,
    /// TCP (RFC 6587).
    Tcp,
    /// TLS (RFC 5425).
    Tls,
}

/// The syslog facility (`logging.syslog.facility`, §R11.2).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    /// Kernel messages.
    Kernel,
    /// User-level messages.
    User,
    /// Mail system.
    Mail,
    /// System daemons.
    Daemon,
    /// Security/authorization messages.
    Auth,
    /// Messages generated internally by syslogd.
    Syslogd,
    /// Line printer subsystem.
    Lpr,
    /// Network news subsystem.
    Uucp,
    /// UUCP subsystem.
    UucpSub,
    /// Clock daemon.
    Clock,
    /// Security/authorization messages.
    #[serde(rename = "authpriv")]
    AuthPriv,
    /// FTP daemon.
    Ftp,
    /// NTP subsystem.
    Ntp,
    /// Log audit.
    Audit,
    /// Log alert.
    Console,
}

/// The gateway transport (`gateway.transport`, §R19).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum GatewayTransport {
    /// SMPP (the default).
    Smpp,
    /// The legacy Dinstar TCP API (only after todo 43).
    Legacy,
}

/// The SMPP interface version (`gateway.interface_version`, §R12).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum InterfaceVersion {
    /// Auto-negotiate (bind 5.0, fall back to 3.4).
    Auto,
    /// SMPP v3.4.
    #[serde(rename = "3.4")]
    V34,
    /// SMPP v5.0.
    #[serde(rename = "5.0")]
    V50,
}

/// The SMPP bind mode (`gateway.bind`, §R12).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum BindMode {
    /// `bind_transceiver`.
    Transceiver,
    /// `bind_transmitter`.
    Transmitter,
    /// `bind_receiver`.
    Receiver,
}

/// The DC0 alphabet (`gateway.dc0_alphabet`, §R12).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum Dc0Alphabet {
    /// GSM 7-bit unpacked (the default).
    Gsm7Unpacked,
    /// GSM 7-bit packed.
    Gsm7Packed,
    /// Latin-1.
    Latin1,
}

/// The long-message mode (`gateway.long_message`, §R12).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum LongMessageMode {
    /// 8-bit UDH concatenation.
    #[serde(rename = "udh8")]
    Udh8,
    /// 16-bit UDH concatenation.
    #[serde(rename = "udh16")]
    Udh16,
    /// SAR.
    Sar,
    /// Payload TLV.
    Payload,
}

/// The inbound line resolution method (`gateway.sim_identity`,
/// decision 0001).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum InboundLineResolution {
    /// Exactly one line is configured.
    OnlyLine,
    /// `destination_addr` == `line.msisdn`.
    DestinationAddr,
    /// `destination_addr` == `line.port`, in decimal digits.
    Port,
    /// `destination_addr` == `line.imsi`, the number of the SIM card.
    Imsi,
    /// A vendor TLV (`gateway.sim_identity_tlv`).
    Tlv,
}

/// The root-of-trust source (`logging.syslog.tls.roots`, §R9.4).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum RootsMode {
    /// The bundled `webpki-roots` anchors.
    Webpki,
    /// A PEM file that replaces the bundled anchors.
    File,
    /// The bundled anchors plus a PEM file.
    #[serde(rename = "webpki+file")]
    WebpkiPlusFile,
}

/// The `[instance]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct InstanceConfig {
    /// The instance data directory.
    pub data_dir: PathBuf,
    /// The tokio worker threads (default 2).
    pub worker_threads: u32,
    /// The Landlock mode.
    pub landlock: LandlockMode,
}

/// The `[logging.syslog.tls]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SyslogTlsConfig {
    /// The SNI server name.
    pub server_name: String,
    /// The root-of-trust source.
    pub roots: RootsMode,
    /// The CA PEM file (`roots = "file"` / `"webpki+file"`).
    pub ca_file: Option<PathBuf>,
    /// The client certificate PEM file (mTLS).
    pub client_cert_file: Option<PathBuf>,
    /// The client key PEM file (mTLS).
    pub client_key_file: Option<PathBuf>,
    /// The minimum TLS version.
    pub min_tls: Tls12,
    /// The PQ mode.
    pub pq_mode: PqMode,
}

/// The `[logging.syslog]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SyslogConfig {
    /// Whether the syslog sink is enabled.
    pub enabled: bool,
    /// The transport.
    pub transport: SyslogTransport,
    /// The peer address (`host:port`).
    pub address: String,
    /// The facility.
    pub facility: SyslogFacility,
    /// The UDP datagram size limit.
    pub max_message_len: usize,
    /// The reported hostname (default: `/etc/hostname`, else `-`).
    pub hostname: Option<String>,
    /// The TLS settings (used when `transport = "tls"`).
    pub tls: Option<SyslogTlsConfig>,
}

/// The `[logging]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LoggingConfig {
    /// The stdout format.
    pub format: LogFormat,
    /// The `EnvFilter` filter string.
    pub filter: String,
    /// The PII mode.
    pub pii: PiiMode,
    /// The syslog sink settings.
    pub syslog: Option<SyslogConfig>,
}

/// The `[health]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct HealthConfig {
    /// The listen address (`host:port`, port >= 1024).
    pub listen: String,
}

/// The `[crypto]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CryptoConfig {
    /// The storage keys file.
    pub storage_keys_file: PathBuf,
    /// The age export recipients (`age1pq...` preferred).
    pub export_recipients: Vec<String>,
}

/// The `[gateway.tls]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GatewayTlsConfig {
    /// Whether TLS is enabled (off for Dinstar).
    pub enabled: bool,
}

/// The `[gateway]` section (§R12).
///
/// The forbidden web-UI keys (`web_*`, `http_api*`, `admin*`, `ui_*`) are
/// rejected by [`validate`] with [`ConfigViolation::ForbiddenKey`]: the
/// struct itself carries `deny_unknown_fields` for the unknown keys.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GatewayConfig {
    /// The gateway transport.
    pub transport: GatewayTransport,
    /// The gateway host.
    pub host: String,
    /// The gateway port.
    pub port: u16,
    /// The SMPP system id (<= 15 ASCII chars).
    pub system_id: String,
    /// The SMPP password file (<= 8 bytes, ASCII).
    pub password_file: PathBuf,
    /// The SMPP system type.
    pub system_type: String,
    /// The SMPP interface version.
    pub interface_version: InterfaceVersion,
    /// The SMPP bind mode.
    pub bind: BindMode,
    /// The SMPP window size.
    pub window: u32,
    /// The bind timeout.
    pub bind_timeout: DurationStr,
    /// The response timeout.
    pub response_timeout: DurationStr,
    /// The `enquire_link` interval.
    pub enquire_link_interval: DurationStr,
    /// The reconnect backoff minimum.
    pub reconnect_min: DurationStr,
    /// The reconnect backoff maximum.
    pub reconnect_max: DurationStr,
    /// The throttle pause.
    pub throttle_pause: DurationStr,
    /// The shutdown grace.
    pub shutdown_grace: DurationStr,
    /// The maximum PDU length.
    pub max_pdu_len: u32,
    /// The destination TON.
    pub dest_ton: u8,
    /// The destination NPI.
    pub dest_npi: u8,
    /// Whether the destination carries a leading `+`.
    pub dest_plus: bool,
    /// The source address.
    pub source_addr: String,
    /// The source TON.
    pub source_ton: u8,
    /// The source NPI.
    pub source_npi: u8,
    /// The DC0 alphabet.
    pub dc0_alphabet: Dc0Alphabet,
    /// Whether outbound messages are GSM 7-bit.
    pub outbound_gsm7: bool,
    /// The long-message mode.
    pub long_message: LongMessageMode,
    /// Whether delivery receipts are requested.
    pub registered_delivery: bool,
    /// The inbound line resolution method.
    #[serde(rename = "sim_identity")]
    pub inbound_line_resolution: InboundLineResolution,
    /// The inbound line TLV tag (when `sim_identity = "tlv"`).
    #[serde(rename = "sim_identity_tlv")]
    pub inbound_line_tlv: Option<u16>,
    /// The TLS settings.
    pub tls: Option<GatewayTlsConfig>,
}

/// Leaves out `source_addr`: private data never reaches a log.
impl fmt::Debug for GatewayConfig {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("transport", &self.transport)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("system_id", &self.system_id)
            .field("password_file", &self.password_file)
            .field("system_type", &self.system_type)
            .field("interface_version", &self.interface_version)
            .field("bind", &self.bind)
            .field("window", &self.window)
            .field("bind_timeout", &self.bind_timeout)
            .field("response_timeout", &self.response_timeout)
            .field("enquire_link_interval", &self.enquire_link_interval)
            .field("reconnect_min", &self.reconnect_min)
            .field("reconnect_max", &self.reconnect_max)
            .field("throttle_pause", &self.throttle_pause)
            .field("shutdown_grace", &self.shutdown_grace)
            .field("max_pdu_len", &self.max_pdu_len)
            .field("dest_ton", &self.dest_ton)
            .field("dest_npi", &self.dest_npi)
            .field("dest_plus", &self.dest_plus)
            .field("source_ton", &self.source_ton)
            .field("source_npi", &self.source_npi)
            .field("dc0_alphabet", &self.dc0_alphabet)
            .field("outbound_gsm7", &self.outbound_gsm7)
            .field("long_message", &self.long_message)
            .field("registered_delivery", &self.registered_delivery)
            .field("inbound_line_resolution", &self.inbound_line_resolution)
            .field("inbound_line_tlv", &self.inbound_line_tlv)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

/// One SIM, from its `[sim.<name>]` block (§R12).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct LineConfig {
    /// The line identifier.
    pub id: LineId,
    /// The ESME port index.
    pub port: PortIndex,
    /// The human-readable label.
    pub label: String,
    /// The line MSISDN.
    pub msisdn: Option<String>,
    /// The IMSI of the SIM card.
    pub imsi: Option<String>,
    /// The routing prefix.
    pub routing_prefix: DigitString,
    /// The owning Telegram user.
    pub owner: TgUserId,
    /// Whether the line may send.
    pub send_enabled: bool,
    /// The per-day send cap.
    pub daily_send_cap: u32,
    /// The national-8 to `+7` knob.
    pub national_prefix_8_to_plus7: bool,
    /// The starts of the numbers this line may send to.
    pub allowlist_to: Vec<String>,
}

/// Leaves out `msisdn`, `imsi` and `allowlist_to`: private data never reaches a log.
impl fmt::Debug for LineConfig {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LineConfig")
            .field("id", &self.id)
            .field("port", &self.port)
            .field("label", &self.label)
            .field("routing_prefix", &self.routing_prefix)
            .field("owner", &self.owner)
            .field("send_enabled", &self.send_enabled)
            .field("daily_send_cap", &self.daily_send_cap)
            .field(
                "national_prefix_8_to_plus7",
                &self.national_prefix_8_to_plus7,
            )
            .finish_non_exhaustive()
    }
}

/// One Telegram user, collected from the `[sim.<name>.telegram]` blocks
/// (§R12).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct TelegramUserConfig {
    /// The Telegram user id.
    pub id: TgUserId,
    /// The display name.
    pub name: String,
    /// The lines bound to this user.
    pub lines: Vec<LineId>,
}

/// Leaves out `name`: private data never reaches a log.
impl fmt::Debug for TelegramUserConfig {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramUserConfig")
            .field("id", &self.id)
            .field("lines", &self.lines)
            .finish_non_exhaustive()
    }
}

/// The chat of one SIM, from its `[sim.<name>.telegram]` block (§R12).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DestinationConfig {
    /// The owning Telegram user.
    pub user: TgUserId,
    /// The SIM line.
    pub line: LineId,
    /// The Telegram chat id.
    pub chat_id: i64,
    /// The chat mode.
    pub mode: ChatMode,
    /// Whether this destination is the default for a shared chat.
    pub default_for_chat: bool,
    /// Whether the chat may be shared.
    pub allow_shared_chat: bool,
    /// Extra chat members allowed by the membership guard.
    pub allowed_extra_member_ids: Vec<TgUserId>,
}

/// The `[telegram]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TelegramConfig {
    /// The bot token file.
    pub bot_token_file: PathBuf,
    /// The Bot API base URL (https required unless loopback).
    pub api_base_url: String,
    /// The proxy URL file.
    pub proxy_url_file: Option<PathBuf>,
    /// The long-poll timeout.
    pub poll_timeout: DurationStr,
    /// The display time zone.
    pub display_time_zone: String,
    /// The PQ mode.
    pub pq_mode: PqMode,
    /// The PQ fallback cooldown.
    pub pq_fallback_cooldown: DurationStr,
    /// The minimum TLS version.
    pub min_tls: Tls12,
    /// The users of all `[sim.<name>.telegram]` blocks.
    #[serde(skip_deserializing)]
    pub users: Vec<TelegramUserConfig>,
    /// The chats of all `[sim.<name>.telegram]` blocks.
    #[serde(skip_deserializing)]
    pub destinations: Vec<DestinationConfig>,
}

/// Serializes a list of phone numbers as a list of masked numbers, as the
/// logs show them (§R11.3).
///
/// # Errors
///
/// Propagates the errors of the serializer.
pub(crate) fn masked_numbers<S>(numbers: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.collect_seq(
        numbers
            .iter()
            .map(|number| format!("{:?}", MaskedNumber::new(number))),
    )
}

/// The `[[retention.history]]` entry (§R8.7).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RetentionHistoryConfig {
    /// The line the policy applies to.
    #[serde(rename = "sim")]
    pub line: LineId,
    /// Whether new texts are saved.
    #[serde(default = "history_enabled_default")]
    pub enabled: bool,
    /// The correspondents to save (empty = all).
    #[serde(default, alias = "numbers", serialize_with = "masked_numbers")]
    pub allowlist: Vec<String>,
    /// The correspondents never to save.
    #[serde(default, serialize_with = "masked_numbers")]
    pub denylist: Vec<String>,
    /// The keep duration in days (1..=3650).
    pub keep_days: u32,
}

/// The default of `enabled` in the old form of the section.
const fn history_enabled_default() -> bool {
    true
}

/// Leaves out `allowlist` and `denylist`: private data never reaches a log.
impl fmt::Debug for RetentionHistoryConfig {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetentionHistoryConfig")
            .field("line", &self.line)
            .field("enabled", &self.enabled)
            .field("keep_days", &self.keep_days)
            .finish_non_exhaustive()
    }
}

/// The `[retention]` section (§R8.7).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RetentionConfig {
    /// The row-metadata TTL.
    pub metadata_ttl: DurationStr,
    /// The Unknown-body TTL.
    pub unknown_body_ttl: DurationStr,
    /// The conversation TTL.
    pub conversation_ttl: DurationStr,
    /// The quarantine TTL.
    pub quarantine_ttl: DurationStr,
    /// The opt-in history policies; without an entry no text is kept.
    #[serde(default)]
    pub history: Vec<RetentionHistoryConfig>,
}

/// The `[limits]` section (§R12).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LimitsConfig {
    /// The maximum segment count.
    pub max_segments: u32,
    /// The inbound backlog maximum.
    pub inbound_backlog_max: u32,
    /// The outbound pending TTL.
    pub outbound_pending_ttl: DurationStr,
    /// The DLR wait.
    pub dlr_wait: DurationStr,
    /// The reassembly timeout.
    pub reassembly_timeout: DurationStr,
    /// The dedup TTL.
    pub dedup_ttl: DurationStr,
    /// The SMS each Telegram user may send in one minute.
    pub sms_per_minute: u32,
    /// The SMS each Telegram user may send in one day, from all SIMs.
    pub sms_per_day: u32,
    /// The time zone in which the daily caps start again.
    #[serde(default)]
    pub daily_cap_time_zone: CapTimeZone,
}

/// The `[sim.<name>.telegram]` block: who gets the SMS of this SIM.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimTelegramFile {
    /// The Telegram user who owns the SIM.
    user: TgUserId,
    /// The group with topics; without it the private chat with the bot.
    chat: Option<i64>,
    /// Whether `/sms` without a SIM name uses this SIM, when several SIMs
    /// share one chat.
    #[serde(default)]
    default: bool,
    /// Who else may be a member of the group.
    #[serde(default)]
    extra_members: Vec<TgUserId>,
}

impl SimTelegramFile {
    /// The chat of the SIM: the group, or the private chat with the user.
    fn chat_id(&self) -> i64 {
        self.chat.unwrap_or_else(|| self.user.get())
    }
}

/// The `[sim.<name>.history]` block: whether the texts of this SIM stay.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimHistoryFile {
    /// Whether new texts are saved.
    enabled: bool,
    /// How many days a saved text stays.
    keep_days: u32,
    /// The correspondents to save; without it everybody.
    #[serde(default)]
    allowlist: Vec<String>,
    /// The correspondents never to save.
    #[serde(default)]
    denylist: Vec<String>,
}

/// The `[sim.<name>]` block: everything about one SIM in one place.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimFile {
    /// The port of the SIM in the gateway.
    port: PortIndex,
    /// The prefix of the SMS Routing rule of this port. It has no default:
    /// it depends on the rules in the gateway.
    routing_prefix: DigitString,
    /// The starts of the numbers this SIM may send to.
    allowlist_to: Vec<String>,
    /// The name in Telegram; without it the name of the block.
    label: Option<String>,
    /// The phone number of the SIM.
    msisdn: Option<String>,
    /// The IMSI of the SIM.
    imsi: Option<String>,
    /// Whether the SIM may send.
    #[serde(default = "can_send_default")]
    can_send: bool,
    /// The SMS this SIM may send in one day.
    #[serde(default = "daily_sms_default")]
    daily_sms: u32,
    /// The national-8 to `+7` knob.
    #[serde(default)]
    national_prefix_8_to_plus7: bool,
    /// Who gets the SMS.
    telegram: SimTelegramFile,
    /// The saved texts; without the block none.
    history: Option<SimHistoryFile>,
}

/// The default of `can_send`.
const fn can_send_default() -> bool {
    true
}

/// The default of `daily_sms`.
const fn daily_sms_default() -> u32 {
    200_u32
}

/// The configuration as it is written in the file: one block for each SIM.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    /// The `[instance]` section.
    instance: InstanceConfig,
    /// The `[logging]` section.
    logging: LoggingConfig,
    /// The `[health]` section.
    health: HealthConfig,
    /// The `[crypto]` section.
    crypto: CryptoConfig,
    /// The `[gateway]` section.
    gateway: GatewayConfig,
    /// The `[sim.<name>]` blocks.
    sim: BTreeMap<LineId, SimFile>,
    /// The `[telegram]` section.
    telegram: TelegramConfig,
    /// The `[limits]` section.
    limits: LimitsConfig,
    /// The `[retention]` section.
    retention: RetentionConfig,
}

impl From<FileConfig> for Config {
    /// Splits the SIM blocks into lines, users and chats, in the order of the
    /// ports. A user of several SIMs becomes one user with several lines, and
    /// the only SIM of a chat is its default.
    #[inline]
    fn from(file: FileConfig) -> Self {
        let mut sims: Vec<(LineId, SimFile)> = file.sim.into_iter().collect();
        sims.sort_by_key(|(_name, sim)| sim.port.get());
        let chats: Vec<i64> = sims
            .iter()
            .map(|(_name, sim)| sim.telegram.chat_id())
            .collect();
        let mut telegram = file.telegram;
        let mut retention = file.retention;
        let mut lines = Vec::new();
        for (id, sim) in sims {
            let chat_id = sim.telegram.chat_id();
            let owner = sim.telegram.user;
            let shared = chats.iter().filter(|chat| **chat == chat_id).count() > 1_usize;
            telegram.destinations.push(DestinationConfig {
                user: owner,
                line: id.clone(),
                chat_id,
                mode: if sim.telegram.chat.is_some() {
                    ChatMode::Forum
                } else {
                    ChatMode::Direct
                },
                default_for_chat: sim.telegram.default || !shared,
                allow_shared_chat: true,
                allowed_extra_member_ids: sim.telegram.extra_members,
            });
            if let Some(user) = telegram.users.iter_mut().find(|user| user.id == owner) {
                user.lines.push(id.clone());
            } else {
                telegram.users.push(TelegramUserConfig {
                    id: owner,
                    name: id.to_string(),
                    lines: vec![id.clone()],
                });
            }
            if let Some(history) = sim.history {
                retention.history.push(RetentionHistoryConfig {
                    line: id.clone(),
                    enabled: history.enabled,
                    allowlist: history.allowlist,
                    denylist: history.denylist,
                    keep_days: history.keep_days,
                });
            }
            lines.push(LineConfig {
                port: sim.port,
                label: sim.label.unwrap_or_else(|| id.to_string()),
                msisdn: sim.msisdn,
                imsi: sim.imsi,
                routing_prefix: sim.routing_prefix,
                owner,
                send_enabled: sim.can_send,
                daily_send_cap: sim.daily_sms,
                national_prefix_8_to_plus7: sim.national_prefix_8_to_plus7,
                allowlist_to: sim.allowlist_to,
                id,
            });
        }
        Self {
            raw: String::new(),
            instance: file.instance,
            logging: file.logging,
            health: file.health,
            crypto: file.crypto,
            gateway: file.gateway,
            lines,
            telegram,
            limits: file.limits,
            retention,
        }
    }
}

/// The full configuration (§R12), read through `FileConfig`.
#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(from = "FileConfig")]
#[non_exhaustive]
pub struct Config {
    /// The raw TOML document the config was parsed from (set by the
    /// loader, todo 24; empty when built programmatically). Used for the
    /// forbidden-key scan (Must NOT have), which `deny_unknown_fields`
    /// cannot express.
    pub raw: String,
    /// The `[instance]` section.
    pub instance: InstanceConfig,
    /// The `[logging]` section.
    pub logging: LoggingConfig,
    /// The `[health]` section.
    pub health: HealthConfig,
    /// The `[crypto]` section.
    pub crypto: CryptoConfig,
    /// The `[gateway]` section.
    pub gateway: GatewayConfig,
    /// The `[sim.<name>]` entries.
    pub lines: Vec<LineConfig>,
    /// The `[telegram]` section.
    pub telegram: TelegramConfig,
    /// The `[limits]` section.
    pub limits: LimitsConfig,
    /// The `[retention]` section.
    pub retention: RetentionConfig,
}

/// Leaves out `raw`: private data never reaches a log.
impl fmt::Debug for Config {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("instance", &self.instance)
            .field("logging", &self.logging)
            .field("health", &self.health)
            .field("crypto", &self.crypto)
            .field("gateway", &self.gateway)
            .field("lines", &self.lines)
            .field("telegram", &self.telegram)
            .field("limits", &self.limits)
            .field("retention", &self.retention)
            .finish_non_exhaustive()
    }
}

/// One configuration violation (§R6.2, §R12).
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigViolation {
    /// A forbidden web-UI key under `[gateway]`.
    #[error("forbidden key {key:?} under [gateway]")]
    ForbiddenKey {
        /// The offending key.
        key: String,
    },
    /// A line id is not `[a-z0-9-]{1,32}`.
    #[error("invalid sim name {value:?}")]
    BadLineId {
        /// The offending value.
        value: String,
    },
    /// A port index exceeds 31.
    #[error("invalid port index {value:?}")]
    BadPortIndex {
        /// The offending value.
        value: String,
    },
    /// A routing prefix is not 0..=8 digits.
    #[error("invalid routing prefix {value:?}")]
    BadRoutingPrefix {
        /// The offending value.
        value: String,
    },
    /// A duration string is malformed.
    #[error("invalid duration {value:?}")]
    BadDuration {
        /// The offending value.
        value: String,
    },
    /// The `daily_cap_time_zone` is no IANA name.
    #[error("limits daily_cap_time_zone {value:?} is not a known time zone")]
    BadCapTimeZone {
        /// The offending value.
        value: String,
    },
    /// A Telegram user id is not > 0.
    #[error("invalid telegram user id {value:?}")]
    BadUserId {
        /// The offending value.
        value: String,
    },
    /// A line has no owner, or its owner is not a configured user.
    #[error("sim {line} owner {owner} is not a configured user")]
    LineOwnerUnknown {
        /// The line id.
        line: String,
        /// The owner id.
        owner: i64,
    },
    /// A line's owner does not list the line.
    #[error("user {owner} does not own sim {line}")]
    LineNotListed {
        /// The owner id.
        owner: i64,
        /// The line id.
        line: String,
    },
    /// A `(user, line)` pair has no destination.
    #[error("user {owner} has no destination for sim {line}")]
    DestinationMissing {
        /// The owner id.
        owner: i64,
        /// The line id.
        line: String,
    },
    /// A chat is shared by different users.
    #[error("chat {chat_id} is used by sims of different users")]
    SharedChatDifferentUsers {
        /// The chat id.
        chat_id: i64,
    },
    /// A shared chat lacks `allow_shared_chat` on one of its destinations.
    #[error("chat {chat_id} is shared without allow_shared_chat")]
    SharedChatNotAllowed {
        /// The chat id.
        chat_id: i64,
    },
    /// A shared chat has no `default_for_chat` destination.
    #[error("chat {chat_id} has several sims, one of them needs default = true")]
    SharedChatNoDefault {
        /// The chat id.
        chat_id: i64,
    },
    /// A shared chat has more than one `default_for_chat` destination.
    #[error("chat {chat_id} has more than one sim with default = true")]
    SharedChatMultipleDefaults {
        /// The chat id.
        chat_id: i64,
    },
    /// A Direct destination has `chat_id != user id`.
    #[error("direct destination of user {owner} has chat {chat_id} != user id")]
    DirectChatMismatch {
        /// The owner id.
        owner: i64,
        /// The chat id.
        chat_id: i64,
    },
    /// A Forum destination has `chat_id >= 0`.
    #[error(
        "chat {chat_id} is not the id of a group, which is negative; without chat the private chat is used"
    )]
    ForumChatNotNegative {
        /// The chat id.
        chat_id: i64,
    },
    /// Two lines with the same id (every lookup finds only the first one).
    #[error("sim name {line} is used more than once")]
    LineIdConflict {
        /// The line id.
        line: String,
    },
    /// Two users with the same Telegram user id.
    #[error("user {owner} is configured more than once")]
    UserIdConflict {
        /// The user id.
        owner: i64,
    },
    /// More than one destination for one `(user, line)` pair (§R6.2).
    #[error("user {owner} has more than one destination for sim {line}")]
    DestinationConflict {
        /// The owner id.
        owner: i64,
        /// The line id.
        line: String,
    },
    /// Two lines share a port index.
    #[error("port {port} is used by sims {first} and {second}")]
    PortConflict {
        /// The port index.
        port: u32,
        /// The first line id.
        first: String,
        /// The second line id.
        second: String,
    },
    /// Two lines have the same MSISDN.
    #[error("sims {first} and {second} have the same msisdn")]
    LineMsisdnConflict {
        /// The first line id.
        first: String,
        /// The second line id.
        second: String,
    },
    /// Two lines have the same IMSI.
    #[error("sims {first} and {second} have the same imsi")]
    LineImsiConflict {
        /// The first line id.
        first: String,
        /// The second line id.
        second: String,
    },
    /// Two routing prefixes are equal.
    #[error("routing prefix {prefix:?} is used by sims {first} and {second}")]
    RoutingPrefixConflict {
        /// The prefix.
        prefix: String,
        /// The first line id.
        first: String,
        /// The second line id.
        second: String,
    },
    /// One routing prefix is a prefix of another (ambiguous gateway rule).
    #[error("routing prefix {prefix:?} is a prefix of {other:?}")]
    RoutingPrefixAmbiguous {
        /// The shorter prefix.
        prefix: String,
        /// The longer prefix.
        other: String,
    },
    /// A destination prefix is not `+` followed by 0..=15 digits.
    #[error(
        "sim {line} allowlist_to {:?} is not + and up to 15 digits",
        MaskedNumber::new(prefix)
    )]
    BadDestPrefix {
        /// The line id.
        line: String,
        /// The offending prefix.
        prefix: String,
    },
    /// The health listen port is below 1024.
    #[error("health listen port {port} < {min}")]
    HealthPortLow {
        /// The port.
        port: u16,
        /// The minimum.
        min: u16,
    },
    /// The `api_base_url` scheme is not https (and the host is not loopback).
    #[error("api_base_url {url:?} must be https unless the host is loopback")]
    ApiBaseUrlNotHttps {
        /// The offending URL.
        url: String,
    },
    /// The SMPP password file is over 8 bytes or non-ASCII.
    #[error("SMPP password file {path:?} is over {max} bytes or non-ASCII")]
    PasswordTooLong {
        /// The file path.
        path: PathBuf,
        /// The maximum.
        max: usize,
    },
    /// The `system_id` is over 15 ASCII chars.
    #[error("system_id {value:?} exceeds {max} ASCII chars")]
    SystemIdTooLong {
        /// The offending value.
        value: String,
        /// The maximum.
        max: usize,
    },
    /// A duration is out of range.
    #[error("duration {value:?} is out of range")]
    DurationOutOfRange {
        /// The offending value.
        value: String,
    },
    /// A `*_file` key is missing.
    #[error("secret file {path:?} is missing")]
    SecretFileMissing {
        /// The file path.
        path: PathBuf,
    },
    /// A `*_file` key is not a regular file.
    #[error("secret file {path:?} is not a regular file")]
    SecretFileNotRegular {
        /// The file path.
        path: PathBuf,
    },
    /// A `*_file` key is world-writable.
    #[error("secret file {path:?} is world-writable")]
    SecretFileWorldWritable {
        /// The file path.
        path: PathBuf,
    },
    /// A `*_file` key is world-readable (warning only).
    #[error("secret file {path:?} is world-readable")]
    SecretFileWorldReadable {
        /// The file path.
        path: PathBuf,
    },
    /// The gateway host is not a valid address.
    #[error("gateway host {host:?} is not a valid address")]
    BadGatewayHost {
        /// The offending host.
        host: String,
    },
    /// The gateway port is 0.
    #[error("gateway port {port} is 0")]
    BadGatewayPort {
        /// The port.
        port: u16,
    },
    /// The `max_pdu_len` exceeds the SMPP v5.0 maximum.
    #[error("max_pdu_len {value} exceeds {max}")]
    MaxPduLenTooLarge {
        /// The value.
        value: u32,
        /// The maximum.
        max: u32,
    },
    /// The `sim_identity = "tlv"` but no `sim_identity_tlv`.
    #[error("sim_identity = \"tlv\" requires sim_identity_tlv")]
    MissingInboundLineTlv,
    /// The `sim_identity = "destination-addr"` but a line has no
    /// MSISDN.
    #[error("sim_identity = \"destination-addr\" requires sim {line} msisdn")]
    MissingLineMsisdn {
        /// The line id.
        line: String,
    },
    /// The `sim_identity = "imsi"` but a line has no IMSI.
    #[error("sim_identity = \"imsi\" requires sim {line} imsi")]
    MissingLineImsi {
        /// The line id.
        line: String,
    },
    /// The `sim_identity = "only-line"` but more than one line.
    #[error("sim_identity = \"only-line\" requires exactly one sim, got {count}")]
    OnlyLineMultiple {
        /// The line count.
        count: usize,
    },
    /// A retention history `keep_days` is outside 1..=3650.
    #[error("retention history keep_days {days} is outside 1..=3650")]
    KeepDaysOutOfRange {
        /// The value.
        days: u32,
    },
    /// A retention history line is not configured.
    #[error("retention history sim {line:?} is not configured")]
    HistoryLineUnknown {
        /// The line id.
        line: String,
    },
    /// An entry of a history list is empty, too long or no valid number.
    #[error(
        "sim {line} history {list}: entry {position} is neither + and up to 15 digits \
         nor a sender of 1 to 20 characters"
    )]
    BadHistoryEntry {
        /// The line id.
        line: String,
        /// The name of the list.
        list: &'static str,
        /// The place in the list, from 1.
        position: usize,
    },
    /// Two history rules for one line (the store gets both and nothing says
    /// which wins).
    #[error("sim {line} has more than one history rule")]
    HistoryLineConflict {
        /// The line id.
        line: String,
    },
    /// The syslog transport is TLS but no `[logging.syslog.tls]` section.
    #[error("syslog transport tls requires a [logging.syslog.tls] section")]
    SyslogTlsMissing,
    /// The syslog TLS roots need a `ca_file`.
    #[error("syslog tls roots {roots:?} requires ca_file")]
    SyslogTlsCaMissing {
        /// The roots mode.
        roots: String,
    },
    /// The syslog TLS mTLS settings are inconsistent.
    #[error("syslog tls mTLS needs both client_cert_file and client_key_file")]
    SyslogTlsClientAuthIncomplete,
    /// The `max_segments` is 0 or over 255.
    #[error("max_segments {value} is outside 1..=255")]
    MaxSegmentsOutOfRange {
        /// The value.
        value: u32,
    },
    /// The `window` is 0.
    #[error("gateway window {value} is 0")]
    WindowZero {
        /// The value.
        value: u32,
    },
    /// The `gateway.transport` is not built (§R4.1).
    #[error("gateway transport \"legacy\" is not built")]
    TransportNotBuilt,
    /// The `gateway.bind` is not built (§R4.1).
    #[error("gateway bind other than \"transceiver\" is not built")]
    BindNotBuilt,
    /// The `gateway.window` is over the maximum (§R4.1).
    #[error("gateway window {value} is over {max}")]
    WindowTooLarge {
        /// The value.
        value: u32,
        /// The maximum.
        max: u32,
    },
    /// The `gateway.max_pdu_len` is under the minimum (§R4.1).
    #[error("max_pdu_len {value} is under {min}")]
    MaxPduLenTooSmall {
        /// The value.
        value: u32,
        /// The minimum.
        min: u32,
    },
    /// The `reconnect_min` is over `reconnect_max`.
    #[error("reconnect_min {min} is over reconnect_max {max}")]
    ReconnectRange {
        /// The minimum.
        min: u64,
        /// The maximum.
        max: u64,
    },
    /// The `bind_timeout` is over `response_timeout`.
    #[error("bind_timeout {bind} is over response_timeout {response}")]
    TimeoutRange {
        /// The bind timeout.
        bind: u64,
        /// The response timeout.
        response: u64,
    },
    /// The `enquire_link_interval` is over `response_timeout`.
    #[error("enquire_link_interval {interval} is over response_timeout {response}")]
    EnquireRange {
        /// The interval.
        interval: u64,
        /// The response timeout.
        response: u64,
    },
    /// The `throttle_pause` is over `response_timeout`.
    #[error("throttle_pause {pause} is over response_timeout {response}")]
    ThrottleRange {
        /// The pause.
        pause: u64,
        /// The response timeout.
        response: u64,
    },
    /// The `shutdown_grace` is over `response_timeout`.
    #[error("shutdown_grace {grace} is over response_timeout {response}")]
    ShutdownRange {
        /// The grace.
        grace: u64,
        /// The response timeout.
        response: u64,
    },
    /// The `outbound_pending_ttl` is over `dlr_wait`.
    #[error("outbound_pending_ttl {pending} is over dlr_wait {wait}")]
    PendingTtlRange {
        /// The pending TTL.
        pending: u64,
        /// The DLR wait.
        wait: u64,
    },
    /// The `reassembly_timeout` is over `dedup_ttl`.
    #[error("reassembly_timeout {reassembly} is over dedup_ttl {dedup}")]
    ReassemblyRange {
        /// The reassembly timeout.
        reassembly: u64,
        /// The dedup TTL.
        dedup: u64,
    },
    /// The `poll_timeout` is over `pq_fallback_cooldown`.
    #[error("poll_timeout {poll} is over pq_fallback_cooldown {cooldown}")]
    PollRange {
        /// The poll timeout.
        poll: u64,
        /// The cooldown.
        cooldown: u64,
    },
    /// The `metadata_ttl` is over `conversation_ttl`.
    #[error("metadata_ttl {metadata} is over conversation_ttl {conversation}")]
    RetentionRange {
        /// The metadata TTL.
        metadata: u64,
        /// The conversation TTL.
        conversation: u64,
    },
    /// The `unknown_body_ttl` is over `metadata_ttl`.
    #[error("unknown_body_ttl {unknown} is over metadata_ttl {metadata}")]
    UnknownBodyRange {
        /// The unknown-body TTL.
        unknown: u64,
        /// The metadata TTL.
        metadata: u64,
    },
    /// The `quarantine_ttl` is over `conversation_ttl`.
    #[error("quarantine_ttl {quarantine} is over conversation_ttl {conversation}")]
    QuarantineRange {
        /// The quarantine TTL.
        quarantine: u64,
        /// The conversation TTL.
        conversation: u64,
    },
    /// The `worker_threads` is 0.
    #[error("worker_threads {value} is 0")]
    WorkerThreadsZero {
        /// The value.
        value: u32,
    },
    /// The `inbound_backlog_max` is 0.
    #[error("inbound_backlog_max {value} is 0")]
    BacklogZero {
        /// The value.
        value: u32,
    },
    /// The `daily_send_cap` is 0.
    #[error("sim {line} daily_sms {value} is 0")]
    DailyCapZero {
        /// The line id.
        line: String,
        /// The value.
        value: u32,
    },
    /// The `sms_per_minute` or `sms_per_day` is 0.
    #[error("limits sms_per_minute {per_minute} or sms_per_day {per_day} is 0")]
    UserRateZero {
        /// The per-minute limit.
        per_minute: u32,
        /// The per-day cap.
        per_day: u32,
    },
    /// The `max_message_len` is 0.
    #[error("syslog max_message_len {value} is 0")]
    SyslogMaxLenZero {
        /// The value.
        value: usize,
    },
    /// The `export_recipients` list is empty.
    #[error("crypto export_recipients is empty")]
    ExportRecipientsEmpty,
    /// No `age1pq` recipient exists (warning only).
    #[error("no age1pq export recipient")]
    NoPqRecipient,
    /// The `data_dir` is empty.
    #[error("instance data_dir is empty")]
    DataDirEmpty,
    /// The `label` is empty.
    #[error("sim {line} label is empty")]
    LabelEmpty {
        /// The line id.
        line: String,
    },
    /// The `name` is empty.
    #[error("user {owner} name is empty")]
    UserNameEmpty {
        /// The owner id.
        owner: i64,
    },
    /// The `display_time_zone` is empty.
    #[error("telegram display_time_zone is empty")]
    TimeZoneEmpty,
    /// The `filter` is empty.
    #[error("logging filter is empty")]
    FilterEmpty,
    /// The `address` is empty.
    #[error("syslog address is empty")]
    SyslogAddressEmpty,
    /// The `server_name` is empty.
    #[error("syslog tls server_name is empty")]
    SyslogServerNameEmpty,
    /// The `listen` is empty.
    #[error("health listen is empty")]
    HealthListenEmpty,
    /// The `host` is empty.
    #[error("gateway host is empty")]
    GatewayHostEmpty,
    /// The `system_id` is empty.
    #[error("gateway system_id is empty")]
    SystemIdEmpty,
    /// The `password_file` is empty.
    #[error("gateway password_file is empty")]
    PasswordFileEmpty,
    /// The `bot_token_file` is empty.
    #[error("telegram bot_token_file is empty")]
    BotTokenFileEmpty,
    /// The `storage_keys_file` is empty.
    #[error("crypto storage_keys_file is empty")]
    StorageKeysFileEmpty,
    /// The `source_addr` is over 21 chars.
    #[error("gateway source_addr {value:?} exceeds 21 chars")]
    SourceAddrTooLong {
        /// The offending value.
        value: String,
    },
    /// The `system_type` is over 15 chars.
    #[error("gateway system_type {value:?} exceeds 15 chars")]
    SystemTypeTooLong {
        /// The offending value.
        value: String,
    },
    /// The `msisdn` is not a valid E.164.
    #[error("sim {line} msisdn is not E.164")]
    BadLineMsisdn {
        /// The line id.
        line: String,
        /// The offending value.
        value: String,
    },
    /// The `imsi` is not 6 to 15 digits. The value is private and stays out.
    #[error("sim {line} imsi is not 6 to 15 digits")]
    BadLineImsi {
        /// The line id.
        line: String,
    },
    /// The `dest_plus` form has no room for the `routing_prefix` that chooses
    /// the SIM.
    #[error("sim {line} has a routing_prefix, which gateway dest_plus = true would ignore")]
    DestPlusWithPrefix {
        /// The line id.
        line: String,
    },
    /// The `destination_addr` prefix does not match `dest_ton`/`dest_npi`.
    #[error("gateway dest_plus {plus} with dest_ton {ton} is inconsistent")]
    DestPlusInconsistent {
        /// The `dest_plus` flag.
        plus: bool,
        /// The TON.
        ton: u8,
    },
}

/// The validated configuration (§R6.2, §R12).
///
/// Serialized, it is the effective config for a report: phone numbers are
/// masked, secrets are only named by their files, and what appears twice
/// here is written once.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ValidConfig {
    /// The instance settings.
    pub instance: InstanceConfig,
    /// The logging settings.
    pub logging: LoggingConfig,
    /// The health settings.
    pub health: HealthConfig,
    /// The crypto settings.
    pub crypto: CryptoConfig,
    /// The gateway settings.
    pub gateway: GatewayConfig,
    /// The telegram settings.
    pub telegram: TelegramConfig,
    /// The configured lines.
    pub lines: Vec<Line>,
    /// The configured users.
    #[serde(skip)]
    pub users: Vec<TelegramUser>,
    /// The configured destinations.
    #[serde(skip)]
    pub destinations: Vec<Destination>,
    /// The limits.
    pub limits: LimitsConfig,
    /// The retention settings.
    pub retention: RetentionConfig,
    /// The display time zone, copied from `telegram.display_time_zone`
    /// (§R6.6).
    #[serde(skip)]
    pub display_time_zone: String,
}

impl ValidConfig {
    /// The line with `id`.
    #[must_use]
    #[inline]
    pub fn line(&self, id: &LineId) -> Option<&Line> {
        self.lines.iter().find(|line| line.id == *id)
    }

    /// The user with `id`.
    #[must_use]
    #[inline]
    pub fn user(&self, id: TgUserId) -> Option<&TelegramUser> {
        self.users.iter().find(|user| user.id == id)
    }

    /// The destinations of `user` on `line`.
    #[must_use]
    #[inline]
    pub fn destinations_of(&self, user: TgUserId, line: &LineId) -> Vec<&Destination> {
        self.destinations
            .iter()
            .filter(|dest| dest.user == user && dest.line == *line)
            .collect()
    }

    /// The destination of `user` on `line` (exactly one per §R6.2).
    #[must_use]
    #[inline]
    pub fn destination(&self, user: TgUserId, line: &LineId) -> Option<&Destination> {
        self.destinations
            .iter()
            .find(|dest| dest.user == user && dest.line == *line)
    }

    /// The destinations sharing `chat_id`.
    #[must_use]
    #[inline]
    pub fn destinations_for_chat(&self, chat_id: i64) -> Vec<&Destination> {
        self.destinations
            .iter()
            .filter(|dest| dest.chat_id == chat_id)
            .collect()
    }

    /// The default destination for a shared chat.
    #[must_use]
    #[inline]
    pub fn default_for_chat(&self, chat_id: i64) -> Option<&Destination> {
        self.destinations
            .iter()
            .find(|dest| dest.chat_id == chat_id && dest.default_for_chat)
    }

    /// The TLS policy of the syslog endpoint.
    #[must_use]
    #[inline]
    pub fn syslog_tls_policy(&self) -> Option<TlsPolicy> {
        let syslog = self.logging.syslog.as_ref()?;
        let tls = syslog.tls.as_ref()?;
        let roots = match (&tls.roots, tls.ca_file.as_ref()) {
            (RootsMode::Webpki, _) => Roots::Webpki,
            (RootsMode::File, Some(path)) => Roots::File(path.clone()),
            (RootsMode::WebpkiPlusFile, Some(path)) => Roots::WebpkiPlusFile(path.clone()),
            (RootsMode::File | RootsMode::WebpkiPlusFile, None) => return None,
        };
        let mut policy = TlsPolicy::new()
            .with_min_tls(tls.min_tls)
            .with_pq_mode(tls.pq_mode);
        policy = policy.with_roots(roots);
        if let (Some(cert), Some(key)) = (&tls.client_cert_file, &tls.client_key_file) {
            policy = policy.with_client_auth(ClientAuth::new(cert.clone(), key.clone()));
        }
        Some(policy)
    }
}

/// Validates `config` (§R6.2 + §R12, every violation listed).
///
/// # Errors
///
/// Returns every [`ConfigViolation`] found; an empty list means the
/// configuration is valid.
#[inline]
pub fn validate(config: &Config) -> Result<ValidConfig, Vec<ConfigViolation>> {
    let mut violations: Vec<ConfigViolation> = Vec::new();
    validate_instance(config, &mut violations);
    validate_logging(config, &mut violations);
    validate_health(config, &mut violations);
    validate_crypto(config, &mut violations);
    validate_gateway(config, &mut violations);
    validate_lines(config, &mut violations);
    validate_telegram(config, &mut violations);
    validate_unique_keys(config, &mut violations);
    validate_limits(config, &mut violations);
    validate_retention(config, &mut violations);
    validate_cross_section(config, &mut violations);
    if violations.is_empty() {
        Ok(ValidConfig {
            instance: config.instance.clone(),
            logging: config.logging.clone(),
            health: config.health.clone(),
            crypto: config.crypto.clone(),
            gateway: config.gateway.clone(),
            telegram: config.telegram.clone(),
            lines: config
                .lines
                .iter()
                .map(|line| Line {
                    id: line.id.clone(),
                    port: line.port,
                    label: line.label.clone(),
                    msisdn: line.msisdn.clone(),
                    imsi: line.imsi.clone(),
                    routing_prefix: line.routing_prefix.clone(),
                    owner: line.owner,
                    send_enabled: line.send_enabled,
                    daily_send_cap: line.daily_send_cap,
                    national_prefix_8_to_plus7: line.national_prefix_8_to_plus7,
                    allowlist_to: line.allowlist_to.clone(),
                })
                .collect(),
            users: config
                .telegram
                .users
                .iter()
                .map(|user| TelegramUser {
                    id: user.id,
                    name: user.name.clone(),
                    lines: user.lines.clone(),
                    per_minute: config.limits.sms_per_minute,
                    per_day: config.limits.sms_per_day,
                })
                .collect(),
            destinations: config
                .telegram
                .destinations
                .iter()
                .map(|dest| Destination {
                    user: dest.user,
                    line: dest.line.clone(),
                    chat_id: dest.chat_id,
                    mode: dest.mode,
                    default_for_chat: dest.default_for_chat,
                    allow_shared_chat: dest.allow_shared_chat,
                    allowed_extra_member_ids: dest.allowed_extra_member_ids.clone(),
                })
                .collect(),
            limits: config.limits.clone(),
            retention: config.retention.clone(),
            display_time_zone: config.telegram.display_time_zone.clone(),
        })
    } else {
        Err(violations)
    }
}

/// Validates the `[instance]` section.
fn validate_instance(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.instance.data_dir.as_os_str().is_empty() {
        violations.push(ConfigViolation::DataDirEmpty);
    }
    if config.instance.worker_threads == 0_u32 {
        violations.push(ConfigViolation::WorkerThreadsZero {
            value: config.instance.worker_threads,
        });
    }
}

/// Validates the `[logging]` section.
fn validate_logging(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.logging.filter.is_empty() {
        violations.push(ConfigViolation::FilterEmpty);
    }
    let Some(syslog) = config.logging.syslog.as_ref() else {
        return;
    };
    if syslog.max_message_len == 0_usize {
        violations.push(ConfigViolation::SyslogMaxLenZero {
            value: syslog.max_message_len,
        });
    }
    if syslog.address.is_empty() {
        violations.push(ConfigViolation::SyslogAddressEmpty);
    }
    if syslog.transport == SyslogTransport::Tls {
        let Some(tls) = syslog.tls.as_ref() else {
            violations.push(ConfigViolation::SyslogTlsMissing);
            return;
        };
        if tls.server_name.is_empty() {
            violations.push(ConfigViolation::SyslogServerNameEmpty);
        }
        let needs_ca = matches!(tls.roots, RootsMode::File | RootsMode::WebpkiPlusFile);
        if needs_ca && tls.ca_file.is_none() {
            let roots = match &tls.roots {
                RootsMode::Webpki => "webpki".to_owned(),
                RootsMode::File => "file".to_owned(),
                RootsMode::WebpkiPlusFile => "webpki+file".to_owned(),
            };
            violations.push(ConfigViolation::SyslogTlsCaMissing { roots });
        }
        match (&tls.client_cert_file, &tls.client_key_file) {
            (Some(_), Some(_)) | (None, None) => {}
            _ => violations.push(ConfigViolation::SyslogTlsClientAuthIncomplete),
        }
    }
}

/// Validates the `[health]` section.
fn validate_health(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.health.listen.is_empty() {
        violations.push(ConfigViolation::HealthListenEmpty);
        return;
    }
    let Some(port) = listen_port(&config.health.listen) else {
        return;
    };
    if port < HEALTH_PORT_MIN {
        violations.push(ConfigViolation::HealthPortLow {
            port,
            min: HEALTH_PORT_MIN,
        });
    }
}

/// Validates the `[crypto]` section.
fn validate_crypto(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.crypto.storage_keys_file.as_os_str().is_empty() {
        violations.push(ConfigViolation::StorageKeysFileEmpty);
    }
    if config.crypto.export_recipients.is_empty() {
        violations.push(ConfigViolation::ExportRecipientsEmpty);
        return;
    }
    if !config
        .crypto
        .export_recipients
        .iter()
        .any(|recipient| recipient.starts_with("age1pq"))
    {
        violations.push(ConfigViolation::NoPqRecipient);
    }
}

/// Validates the `[gateway]` host (§R12): empty, then a parseable IP.
fn validate_gateway_host(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.gateway.host.is_empty() {
        violations.push(ConfigViolation::GatewayHostEmpty);
        return;
    }
    if config.gateway.host.parse::<IpAddr>().is_err() {
        violations.push(ConfigViolation::BadGatewayHost {
            host: config.gateway.host.clone(),
        });
    }
}

/// Validates the `[gateway]` system id (§R12): empty, then within the max.
fn validate_gateway_system_id(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.gateway.system_id.is_empty() {
        violations.push(ConfigViolation::SystemIdEmpty);
        return;
    }
    if config.gateway.system_id.len() > SYSTEM_ID_MAX {
        violations.push(ConfigViolation::SystemIdTooLong {
            value: config.gateway.system_id.clone(),
            max: SYSTEM_ID_MAX,
        });
    }
}

/// Rejects the settings that pass validation but are not built (§R4.1).
fn validate_gateway_supported(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.gateway.transport != GatewayTransport::Smpp {
        violations.push(ConfigViolation::TransportNotBuilt);
    }
    if config.gateway.bind != BindMode::Transceiver {
        violations.push(ConfigViolation::BindNotBuilt);
    }
    if config.gateway.window > WINDOW_MAX {
        violations.push(ConfigViolation::WindowTooLarge {
            value: config.gateway.window,
            max: WINDOW_MAX,
        });
    }
    if config.gateway.max_pdu_len < MAX_PDU_LEN_MIN {
        violations.push(ConfigViolation::MaxPduLenTooSmall {
            value: config.gateway.max_pdu_len,
            min: MAX_PDU_LEN_MIN,
        });
    }
}

/// Validates that every line has what `sim_identity` compares.
fn validate_line_resolution(config: &Config, violations: &mut Vec<ConfigViolation>) {
    match config.gateway.inbound_line_resolution {
        InboundLineResolution::OnlyLine => {
            if config.lines.len() != 1 {
                violations.push(ConfigViolation::OnlyLineMultiple {
                    count: config.lines.len(),
                });
            }
        }
        InboundLineResolution::DestinationAddr => {
            for line in &config.lines {
                if line.msisdn.is_none() {
                    violations.push(ConfigViolation::MissingLineMsisdn {
                        line: line.id.to_string(),
                    });
                }
            }
        }
        InboundLineResolution::Imsi => {
            for line in &config.lines {
                if line.imsi.is_none() {
                    violations.push(ConfigViolation::MissingLineImsi {
                        line: line.id.to_string(),
                    });
                }
            }
        }
        InboundLineResolution::Port => {}
        InboundLineResolution::Tlv => {
            if config.gateway.inbound_line_tlv.is_none() {
                violations.push(ConfigViolation::MissingInboundLineTlv);
            }
        }
    }
}

/// Validates the `[gateway]` section, including the forbidden keys.
fn validate_gateway(config: &Config, violations: &mut Vec<ConfigViolation>) {
    validate_gateway_supported(config, violations);
    validate_gateway_host(config, violations);
    if config.gateway.port == 0_u16 {
        violations.push(ConfigViolation::BadGatewayPort {
            port: config.gateway.port,
        });
    }
    validate_gateway_system_id(config, violations);
    if config.gateway.system_type.len() > SYSTEM_ID_MAX {
        violations.push(ConfigViolation::SystemTypeTooLong {
            value: config.gateway.system_type.clone(),
        });
    }
    if config.gateway.password_file.as_os_str().is_empty() {
        violations.push(ConfigViolation::PasswordFileEmpty);
    }
    if config.gateway.source_addr.len() > 21_usize {
        violations.push(ConfigViolation::SourceAddrTooLong {
            value: config.gateway.source_addr.clone(),
        });
    }
    if config.gateway.max_pdu_len > MAX_PDU_LEN_LIMIT {
        violations.push(ConfigViolation::MaxPduLenTooLarge {
            value: config.gateway.max_pdu_len,
            max: MAX_PDU_LEN_LIMIT,
        });
    }
    if config.gateway.window == 0_u32 {
        violations.push(ConfigViolation::WindowZero {
            value: config.gateway.window,
        });
    }
    if config.gateway.reconnect_min.as_secs() > config.gateway.reconnect_max.as_secs() {
        violations.push(ConfigViolation::ReconnectRange {
            min: config.gateway.reconnect_min.as_secs(),
            max: config.gateway.reconnect_max.as_secs(),
        });
    }
    if config.gateway.bind_timeout.as_secs() > config.gateway.response_timeout.as_secs() {
        violations.push(ConfigViolation::TimeoutRange {
            bind: config.gateway.bind_timeout.as_secs(),
            response: config.gateway.response_timeout.as_secs(),
        });
    }
    if config.gateway.enquire_link_interval.as_secs() > config.gateway.response_timeout.as_secs() {
        violations.push(ConfigViolation::EnquireRange {
            interval: config.gateway.enquire_link_interval.as_secs(),
            response: config.gateway.response_timeout.as_secs(),
        });
    }
    if config.gateway.throttle_pause.as_secs() > config.gateway.response_timeout.as_secs() {
        violations.push(ConfigViolation::ThrottleRange {
            pause: config.gateway.throttle_pause.as_secs(),
            response: config.gateway.response_timeout.as_secs(),
        });
    }
    if config.gateway.shutdown_grace.as_secs() > config.gateway.response_timeout.as_secs() {
        violations.push(ConfigViolation::ShutdownRange {
            grace: config.gateway.shutdown_grace.as_secs(),
            response: config.gateway.response_timeout.as_secs(),
        });
    }
    validate_line_resolution(config, violations);
    if config.gateway.dest_plus {
        for line in &config.lines {
            if !line.routing_prefix.as_str().is_empty() {
                violations.push(ConfigViolation::DestPlusWithPrefix {
                    line: line.id.to_string(),
                });
            }
        }
    }
}

/// Whether `imsi` is 6 to 15 digits (ITU-T E.212 allows at most 15).
fn imsi_valid(imsi: &str) -> bool {
    (6_usize..=15_usize).contains(&imsi.len()) && imsi.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates the `[sim.<name>]` blocks (§R6.2).
fn validate_lines(config: &Config, violations: &mut Vec<ConfigViolation>) {
    for (first_index, first) in config.lines.iter().enumerate() {
        if first.label.is_empty() {
            violations.push(ConfigViolation::LabelEmpty {
                line: first.id.to_string(),
            });
        }
        if let Some(msisdn) = first.msisdn.as_deref()
            && dsgw_sms::MsisdnE164::parse(msisdn).is_err()
        {
            violations.push(ConfigViolation::BadLineMsisdn {
                line: first.id.to_string(),
                value: msisdn.to_owned(),
            });
        }
        if first.imsi.as_deref().is_some_and(|imsi| !imsi_valid(imsi)) {
            violations.push(ConfigViolation::BadLineImsi {
                line: first.id.to_string(),
            });
        }
        for prefix in &first.allowlist_to {
            if !dest_prefix_valid(prefix) {
                violations.push(ConfigViolation::BadDestPrefix {
                    line: first.id.to_string(),
                    prefix: prefix.clone(),
                });
            }
        }
        if first.daily_send_cap == 0_u32 {
            violations.push(ConfigViolation::DailyCapZero {
                line: first.id.to_string(),
                value: first.daily_send_cap,
            });
        }
        for second in config
            .lines
            .iter()
            .skip(first_index.checked_add(1).unwrap_or(0_usize))
        {
            if first.port == second.port {
                violations.push(ConfigViolation::PortConflict {
                    port: first.port.get(),
                    first: first.id.to_string(),
                    second: second.id.to_string(),
                });
            }
            if first.msisdn.is_some() && first.msisdn == second.msisdn {
                violations.push(ConfigViolation::LineMsisdnConflict {
                    first: first.id.to_string(),
                    second: second.id.to_string(),
                });
            }
            if first.imsi.is_some() && first.imsi == second.imsi {
                violations.push(ConfigViolation::LineImsiConflict {
                    first: first.id.to_string(),
                    second: second.id.to_string(),
                });
            }
            if first.routing_prefix == second.routing_prefix {
                violations.push(ConfigViolation::RoutingPrefixConflict {
                    prefix: first.routing_prefix.to_string(),
                    first: first.id.to_string(),
                    second: second.id.to_string(),
                });
            } else if second
                .routing_prefix
                .as_str()
                .starts_with(first.routing_prefix.as_str())
            {
                violations.push(ConfigViolation::RoutingPrefixAmbiguous {
                    prefix: first.routing_prefix.to_string(),
                    other: second.routing_prefix.to_string(),
                });
            } else if first
                .routing_prefix
                .as_str()
                .starts_with(second.routing_prefix.as_str())
            {
                violations.push(ConfigViolation::RoutingPrefixAmbiguous {
                    prefix: second.routing_prefix.to_string(),
                    other: first.routing_prefix.to_string(),
                });
            } else {
                // Disjoint prefixes: no violation.
            }
        }
    }
}

/// Validates the `[telegram]` section (§R6.2).
fn validate_telegram(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.telegram.bot_token_file.as_os_str().is_empty() {
        violations.push(ConfigViolation::BotTokenFileEmpty);
    }
    if config.telegram.display_time_zone.is_empty() {
        violations.push(ConfigViolation::TimeZoneEmpty);
    }
    if !api_base_url_is_https(&config.telegram.api_base_url) {
        violations.push(ConfigViolation::ApiBaseUrlNotHttps {
            url: config.telegram.api_base_url.clone(),
        });
    }
    if config.telegram.poll_timeout.as_secs() > config.telegram.pq_fallback_cooldown.as_secs() {
        violations.push(ConfigViolation::PollRange {
            poll: config.telegram.poll_timeout.as_secs(),
            cooldown: config.telegram.pq_fallback_cooldown.as_secs(),
        });
    }
    for user in &config.telegram.users {
        if user.name.is_empty() {
            violations.push(ConfigViolation::UserNameEmpty {
                owner: user.id.get(),
            });
        }
        for line_id in &user.lines {
            let Some(line) = config.lines.iter().find(|line| line.id == *line_id) else {
                violations.push(ConfigViolation::LineOwnerUnknown {
                    line: line_id.to_string(),
                    owner: user.id.get(),
                });
                continue;
            };
            if line.owner != user.id {
                violations.push(ConfigViolation::LineNotListed {
                    owner: user.id.get(),
                    line: line_id.to_string(),
                });
            }
        }
    }
    for line in &config.lines {
        let Some(user) = config
            .telegram
            .users
            .iter()
            .find(|user| user.id == line.owner)
        else {
            violations.push(ConfigViolation::LineOwnerUnknown {
                line: line.id.to_string(),
                owner: line.owner.get(),
            });
            continue;
        };
        if !user.lines.contains(&line.id) {
            violations.push(ConfigViolation::LineNotListed {
                owner: user.id.get(),
                line: line.id.to_string(),
            });
        }
        if config
            .telegram
            .destinations
            .iter()
            .all(|dest| dest.user != line.owner || dest.line != line.id)
        {
            violations.push(ConfigViolation::DestinationMissing {
                owner: line.owner.get(),
                line: line.id.to_string(),
            });
        }
    }
    validate_destinations(config, violations);
}

/// Validates that line ids, user ids and `(user, line)` destinations are
/// unique (§R6.2): every lookup returns the first match, so a second entry
/// would send from the wrong line or be ignored.
fn validate_unique_keys(config: &Config, violations: &mut Vec<ConfigViolation>) {
    for (index, line) in config.lines.iter().enumerate() {
        if config
            .lines
            .iter()
            .take(index)
            .any(|earlier| earlier.id == line.id)
        {
            violations.push(ConfigViolation::LineIdConflict {
                line: line.id.to_string(),
            });
        }
    }
    let users = &config.telegram.users;
    for (index, user) in users.iter().enumerate() {
        if users
            .iter()
            .take(index)
            .any(|earlier| earlier.id == user.id)
        {
            violations.push(ConfigViolation::UserIdConflict {
                owner: user.id.get(),
            });
        }
    }
    let destinations = &config.telegram.destinations;
    for (index, dest) in destinations.iter().enumerate() {
        if destinations
            .iter()
            .take(index)
            .any(|earlier| earlier.user == dest.user && earlier.line == dest.line)
        {
            violations.push(ConfigViolation::DestinationConflict {
                owner: dest.user.get(),
                line: dest.line.to_string(),
            });
        }
    }
}

/// Validates the chats of the `[sim.<name>.telegram]` blocks (§R6.2).
fn validate_destinations(config: &Config, violations: &mut Vec<ConfigViolation>) {
    for dest in &config.telegram.destinations {
        match dest.mode {
            ChatMode::Direct if dest.chat_id != dest.user.get() => {
                violations.push(ConfigViolation::DirectChatMismatch {
                    owner: dest.user.get(),
                    chat_id: dest.chat_id,
                });
            }
            ChatMode::Forum if dest.chat_id >= 0_i64 => {
                violations.push(ConfigViolation::ForumChatNotNegative {
                    chat_id: dest.chat_id,
                });
            }
            ChatMode::Direct | ChatMode::Forum => {}
        }
    }
    let mut chat_ids: Vec<i64> = Vec::new();
    for dest in &config.telegram.destinations {
        if !chat_ids.contains(&dest.chat_id) {
            chat_ids.push(dest.chat_id);
            continue;
        }
        let sharing: Vec<&DestinationConfig> = config
            .telegram
            .destinations
            .iter()
            .filter(|other| other.chat_id == dest.chat_id)
            .collect();
        let users_distinct = sharing
            .iter()
            .any(|other| other.user != sharing.first().map_or(dest.user, |first| first.user));
        if users_distinct {
            violations.push(ConfigViolation::SharedChatDifferentUsers {
                chat_id: dest.chat_id,
            });
            continue;
        }
        if sharing.iter().all(|other| other.allow_shared_chat) {
            let defaults = sharing
                .iter()
                .filter(|other| other.default_for_chat)
                .count();
            match defaults {
                0 => violations.push(ConfigViolation::SharedChatNoDefault {
                    chat_id: dest.chat_id,
                }),
                1 => {}
                _ => violations.push(ConfigViolation::SharedChatMultipleDefaults {
                    chat_id: dest.chat_id,
                }),
            }
        } else {
            violations.push(ConfigViolation::SharedChatNotAllowed {
                chat_id: dest.chat_id,
            });
        }
    }
}

/// Validates the `[limits]` section.
fn validate_limits(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.limits.max_segments == 0_u32 || config.limits.max_segments > 255_u32 {
        violations.push(ConfigViolation::MaxSegmentsOutOfRange {
            value: config.limits.max_segments,
        });
    }
    if config.limits.inbound_backlog_max == 0_u32 {
        violations.push(ConfigViolation::BacklogZero {
            value: config.limits.inbound_backlog_max,
        });
    }
    if config.limits.sms_per_minute == 0_u32 || config.limits.sms_per_day == 0_u32 {
        violations.push(ConfigViolation::UserRateZero {
            per_minute: config.limits.sms_per_minute,
            per_day: config.limits.sms_per_day,
        });
    }
    if config.limits.outbound_pending_ttl.as_secs() > config.limits.dlr_wait.as_secs() {
        violations.push(ConfigViolation::PendingTtlRange {
            pending: config.limits.outbound_pending_ttl.as_secs(),
            wait: config.limits.dlr_wait.as_secs(),
        });
    }
    if config.limits.reassembly_timeout.as_secs() > config.limits.dedup_ttl.as_secs() {
        violations.push(ConfigViolation::ReassemblyRange {
            reassembly: config.limits.reassembly_timeout.as_secs(),
            dedup: config.limits.dedup_ttl.as_secs(),
        });
    }
}

/// Validates the `[retention]` section.
fn validate_retention(config: &Config, violations: &mut Vec<ConfigViolation>) {
    if config.retention.metadata_ttl.as_secs() > config.retention.conversation_ttl.as_secs() {
        violations.push(ConfigViolation::RetentionRange {
            metadata: config.retention.metadata_ttl.as_secs(),
            conversation: config.retention.conversation_ttl.as_secs(),
        });
    }
    if config.retention.unknown_body_ttl.as_secs() > config.retention.metadata_ttl.as_secs() {
        violations.push(ConfigViolation::UnknownBodyRange {
            unknown: config.retention.unknown_body_ttl.as_secs(),
            metadata: config.retention.metadata_ttl.as_secs(),
        });
    }
    if config.retention.quarantine_ttl.as_secs() > config.retention.conversation_ttl.as_secs() {
        violations.push(ConfigViolation::QuarantineRange {
            quarantine: config.retention.quarantine_ttl.as_secs(),
            conversation: config.retention.conversation_ttl.as_secs(),
        });
    }
    for history in &config.retention.history {
        if history.keep_days == 0_u32 || history.keep_days > 3650_u32 {
            violations.push(ConfigViolation::KeepDaysOutOfRange {
                days: history.keep_days,
            });
        }
        if !config.lines.iter().any(|line| line.id == history.line) {
            violations.push(ConfigViolation::HistoryLineUnknown {
                line: history.line.to_string(),
            });
        }
        for (list, entries) in [
            ("allowlist", &history.allowlist),
            ("denylist", &history.denylist),
        ] {
            for (index, entry) in entries.iter().enumerate() {
                if !history_entry_valid(entry) {
                    violations.push(ConfigViolation::BadHistoryEntry {
                        line: history.line.to_string(),
                        list,
                        position: index.saturating_add(1),
                    });
                }
            }
        }
    }
    let rules = &config.retention.history;
    for (index, rule) in rules.iter().enumerate() {
        if rules
            .iter()
            .take(index)
            .any(|earlier| earlier.line == rule.line)
        {
            violations.push(ConfigViolation::HistoryLineConflict {
                line: rule.line.to_string(),
            });
        }
    }
}

/// Whether an entry of a history list is the start of a number (`+` and up
/// to 15 digits) or a whole sender of 1 to 20 characters.
fn history_entry_valid(entry: &str) -> bool {
    if entry.starts_with('+') {
        return dest_prefix_valid(entry);
    }
    !entry.trim().is_empty() && entry.len() <= SENDER_MAX
}

/// Validates the cross-section rules (§R12: secret files, password,
/// forbidden keys).
fn validate_cross_section(config: &Config, violations: &mut Vec<ConfigViolation>) {
    let secret_files = [
        config.crypto.storage_keys_file.clone(),
        config.gateway.password_file.clone(),
        config.telegram.bot_token_file.clone(),
    ];
    for path in secret_files {
        validate_secret_file(&path, violations);
    }
    if let Some(proxy) = config.telegram.proxy_url_file.as_deref() {
        validate_secret_file(proxy, violations);
    }
    validate_password_file(&config.gateway.password_file, violations);
    for key in forbidden_keys_in(&config.raw) {
        violations.push(ConfigViolation::ForbiddenKey { key });
    }
}

/// Validates one `*_file` secret path (§R12).
fn validate_secret_file(path: &Path, violations: &mut Vec<ConfigViolation>) {
    if path.as_os_str().is_empty() {
        return;
    }
    let Ok(metadata) = fs::metadata(path) else {
        violations.push(ConfigViolation::SecretFileMissing {
            path: path.to_path_buf(),
        });
        return;
    };
    if !metadata.is_file() {
        violations.push(ConfigViolation::SecretFileNotRegular {
            path: path.to_path_buf(),
        });
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode();
        if mode & 0o002_u32 != 0_u32 {
            violations.push(ConfigViolation::SecretFileWorldWritable {
                path: path.to_path_buf(),
            });
        }
        if mode & 0o004_u32 != 0_u32 {
            violations.push(ConfigViolation::SecretFileWorldReadable {
                path: path.to_path_buf(),
            });
        }
    }
}

/// Validates the SMPP password file (§R12: <= 8 bytes, ASCII).
fn validate_password_file(path: &Path, violations: &mut Vec<ConfigViolation>) {
    if path.as_os_str().is_empty() {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let trimmed = content.trim_end_matches(['\n', '\r']);
    if trimmed.len() > PASSWORD_MAX || !trimmed.is_ascii() {
        violations.push(ConfigViolation::PasswordTooLong {
            path: path.to_path_buf(),
            max: PASSWORD_MAX,
        });
    }
}

/// Scans a raw TOML document for forbidden `[gateway]` keys (Must NOT
/// have): `web_*`, `http_api*`, `admin*`, `ui_*`.
#[must_use]
#[inline]
pub fn forbidden_keys_in(document: &str) -> Vec<String> {
    let Ok(parsed) = document.parse::<toml::Table>() else {
        return Vec::new();
    };
    let Some(toml::Value::Table(gateway)) = parsed.get("gateway") else {
        return Vec::new();
    };
    gateway
        .keys()
        .filter(|key| is_forbidden_key(key))
        .cloned()
        .collect()
}

/// Whether a `[gateway]` key is forbidden (Must NOT have).
#[must_use]
#[inline]
pub fn is_forbidden_key(key: &str) -> bool {
    key.starts_with("web_")
        || key.starts_with("http_api")
        || key.starts_with("admin")
        || key.starts_with("ui_")
}

/// Whether an `api_base_url` is https, or loopback (§R12).
#[must_use]
#[inline]
pub fn api_base_url_is_https(url: &str) -> bool {
    if url.starts_with(HTTPS_SCHEME) {
        return true;
    }
    let Some(rest) = url.strip_prefix(HTTP_SCHEME) else {
        return false;
    };
    let Some(address) = rest.strip_prefix("://") else {
        return false;
    };
    let authority = address
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    // An IPv6 literal is bracketed (`[::1]:8080`); a bare `::1` has no port.
    let host = match authority.chars().next() {
        Some('[') => authority
            .strip_prefix('[')
            .unwrap_or_default()
            .split(']')
            .next()
            .unwrap_or_default(),
        Some(':') => authority,
        _ => authority.split(':').next().unwrap_or_default(),
    };
    // `localhost:x@other.example` is a request to `other.example`.
    !authority.contains('@') && LOOPBACK_HOSTS.contains(&host)
}

/// Parses the port of a `host:port` listen address.
#[must_use]
#[inline]
pub fn listen_port(listen: &str) -> Option<u16> {
    let (_, port) = listen.rsplit_once(':')?;
    port.parse::<u16>().ok()
}

/// Whether a destination prefix is `+` followed by 0..=15 digits (§R6.2).
#[must_use]
#[inline]
pub fn dest_prefix_valid(prefix: &str) -> bool {
    let Some(body) = prefix.strip_prefix('+') else {
        return false;
    };
    let digit_count = body.chars().count();
    digit_count <= DEST_PREFIX_MAX && body.chars().all(|ch| ch.is_ascii_digit())
}
