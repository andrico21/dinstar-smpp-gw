//! The limits of the settings at their exact values, and the choice of the
//! line in a chat.

use super::{
    Base, LINE_ID, OWNER, base_valid, base_violations, line_id, owner_id, parse_config,
    secret_file, sms_context, violations,
};
use crate::{
    config::{CapTimeZone, ConfigViolation, DurationStr, LineId, RetentionHistoryConfig, validate},
    resolve::{Denial, resolve_target},
};

/// A duration of the settings.
fn duration(text: &str) -> DurationStr {
    text.parse().unwrap_or_else(|_err| unreachable!())
}

/// Every setting may be as large as its limit: all of them at once.
#[test]
fn values_on_the_limit_are_accepted() {
    let base = Base::new();
    let mut config = base.config();
    config.health.listen = "127.0.0.1:1024".to_owned();
    config.gateway.system_id = "a".repeat(15);
    config.gateway.system_type = "a".repeat(15);
    config.gateway.source_addr = "1".repeat(21);
    config.gateway.password_file = secret_file(base.secrets.dir.path(), "eight", "12345678\n");
    config.gateway.max_pdu_len = 0x00FF_FFFF;
    config.gateway.window = 16;
    config.gateway.reconnect_min = duration("120s");
    config.gateway.bind_timeout = duration("60s");
    config.gateway.enquire_link_interval = duration("60s");
    config.gateway.throttle_pause = duration("60s");
    config.gateway.shutdown_grace = duration("60s");
    config.telegram.pq_fallback_cooldown = duration("50s");
    config.limits.max_segments = 255;
    config.limits.outbound_pending_ttl = duration("48h");
    config.limits.reassembly_timeout = duration("10m");
    config.retention.metadata_ttl = duration("30d");
    config.retention.unknown_body_ttl = duration("30d");
    config.retention.quarantine_ttl = duration("30d");
    config.retention.history = vec![RetentionHistoryConfig {
        line: line_id(),
        enabled: true,
        allowlist: Vec::new(),
        denylist: Vec::new(),
        keep_days: 3650,
    }];
    assert_eq!(violations(&config), Vec::new(), "every value is allowed");
}

/// One more than the limit is refused, for the two settings whose other
/// tests only try zero.
#[test]
fn values_over_the_limit_are_refused() {
    assert_eq!(
        base_violations(|config| config.limits.max_segments = 256),
        vec![ConfigViolation::MaxSegmentsOutOfRange { value: 256 }],
        "256 segments"
    );
    assert_eq!(
        base_violations(|config| {
            config.retention.history = vec![RetentionHistoryConfig {
                line: line_id(),
                enabled: true,
                allowlist: Vec::new(),
                denylist: Vec::new(),
                keep_days: 3651,
            }];
        }),
        vec![ConfigViolation::KeepDaysOutOfRange { days: 3651 }],
        "3651 days"
    );
}

/// A destination of another line of the same user does not count for a
/// line.
#[test]
fn every_line_needs_its_own_destination() {
    let found = base_violations(|config| {
        let mut second = config.lines[0].clone();
        second.id = "second".parse().unwrap_or_else(|_err| unreachable!());
        config.telegram.users[0].lines.push(second.id.clone());
        config.lines.push(second);
    });
    assert!(
        found.contains(&ConfigViolation::DestinationMissing {
            owner: OWNER,
            line: "second".to_owned(),
        }),
        "the second line has no destination: {found:?}"
    );
    assert!(
        !found.contains(&ConfigViolation::DestinationMissing {
            owner: OWNER,
            line: LINE_ID.to_owned(),
        }),
        "the first line has one: {found:?}"
    );
}

/// One user with two lines in one chat: exactly one destination is the
/// default, and that one is found.
#[test]
fn a_shared_chat_with_one_default_is_accepted() {
    let base = Base::new();
    let mut config = base.config();
    let second_line: LineId = "second".parse().unwrap_or_else(|_err| unreachable!());
    let mut line = config.lines[0].clone();
    line.id = second_line.clone();
    line.routing_prefix = "2".parse().unwrap_or_else(|_err| unreachable!());
    line.port = "1".parse().unwrap_or_else(|_err| unreachable!());
    config.lines[0].routing_prefix = "1".parse().unwrap_or_else(|_err| unreachable!());
    config.lines.push(line);
    config.telegram.users[0].lines.push(second_line.clone());
    config.telegram.destinations[0].allow_shared_chat = true;
    config.telegram.destinations[0].default_for_chat = false;
    let mut second = config.telegram.destinations[0].clone();
    second.line = second_line.clone();
    second.default_for_chat = true;
    config.telegram.destinations.push(second);
    config.gateway.inbound_line_resolution = crate::config::InboundLineResolution::Tlv;
    config.gateway.inbound_line_tlv = Some(0x1400);
    assert_eq!(violations(&config), Vec::new(), "one default is enough");
    let valid = validate(&config)
        .unwrap_or_else(|errors| panic!("the shared-chat config must validate: {errors:?}"));
    assert_eq!(
        valid.default_for_chat(OWNER).map(|found| &found.line),
        Some(&second_line),
        "the default of the chat"
    );
    assert_eq!(valid.default_for_chat(42), None, "an unknown chat");
}

/// The only destination of a chat needs no default.
#[test]
fn a_single_destination_needs_no_default() {
    let mut valid = base_valid();
    valid.destinations[0].default_for_chat = false;
    let target = resolve_target(&valid, &sms_context("hello"));
    assert_eq!(
        target.map(|found| found.line),
        Ok(line_id()),
        "the only line of the chat"
    );
}

/// Seven digits are the shortest number: seven are accepted, six are not.
#[test]
fn a_number_of_seven_digits_is_accepted() {
    let mut context = sms_context("hello");
    context.user = owner_id();
    context.args = vec!["+7999123".to_owned(), "hello".to_owned()];
    let target = resolve_target(&base_valid(), &context);
    assert_eq!(
        target.map(|found| found.destination.as_str().to_owned()),
        Ok("+7999123".to_owned()),
        "seven digits"
    );
    context.args = vec!["+799912".to_owned(), "hello".to_owned()];
    let short = resolve_target(&base_valid(), &context);
    assert_eq!(
        short.err(),
        Some(Denial::BadNumber {
            number: "+799912".to_owned(),
        }),
        "six digits"
    );
}

/// The time zone of the daily caps is an IANA name in any case; every other
/// name is an error that shows it.
#[test]
fn the_cap_time_zone_is_an_iana_name() {
    for (name, shown) in [
        ("Europe/Moscow", "Europe/Moscow"),
        ("europe/moscow", "Europe/Moscow"),
        ("UTC", "UTC"),
    ] {
        let zone = name.parse::<CapTimeZone>().map(|zone| zone.to_string());
        assert_eq!(zone, Ok(shown.to_owned()), "{name}");
    }
    for name in [
        "",
        "Moscow",
        "Europe/Moskau",
        "+03:00",
        "MSK-3",
        "Etc/Unknown",
    ] {
        assert_eq!(
            name.parse::<CapTimeZone>(),
            Err(ConfigViolation::BadCapTimeZone {
                value: name.to_owned()
            }),
            "{name}"
        );
    }
}

/// Without the setting the caps start again at midnight UTC.
#[test]
fn the_cap_time_zone_is_utc_by_default() {
    let base = Base::new();
    let without = base
        .document
        .replace("dedup_ttl = \"10m\"\n", "dedup_ttl = \"10m\"");
    assert_ne!(without, base.document, "the [limits] key is present");
    let config = parse_config(&without);
    assert_eq!(config.limits.daily_cap_time_zone, CapTimeZone::default());
    assert_eq!(config.limits.daily_cap_time_zone.to_string(), "UTC");
}
