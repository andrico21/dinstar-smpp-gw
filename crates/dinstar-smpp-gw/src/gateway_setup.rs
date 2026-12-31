//! What `check-config` tells the operator about the SIMs: the settings that
//! belong on the pages of the gateway, and who gets the SMS of which SIM.
//!
//! The program never asks the gateway (its web page is not an interface of
//! this program), so both lists only repeat what the config expects.

use dsgw_core::{ChatMode, InboundLineResolution, Line, ValidConfig};

/// The text of `WHO GETS WHAT` when `can_send = false`.
const SEND_DISABLED: &str = "nobody (can_send = false)";
/// The text of `WHO GETS WHAT` when `allowlist_to` is empty.
const ALLOWLIST_EMPTY: &str = "nobody (allowlist_to = [])";
/// The text of `WHO GETS WHAT` when `sim_identity = "only-line"`.
const ONLY_LINE: &str = "any, there is only one SIM";

/// The two lists, as lines of text. Every SIM is named, however many.
#[must_use]
pub(crate) fn gateway_setup(valid: &ValidConfig) -> Vec<String> {
    let mut text = vec![
        String::new(),
        "GATEWAY SETUP: enter this on the pages of the gateway. The program cannot check it."
            .to_owned(),
        format!("  Destination Address in Deliver_sm: {}", identity(valid)),
        "  SMS Routing, one rule for each SIM:".to_owned(),
    ];
    let head = [
        "Source",
        "Destination Number",
        "Destination Port",
        "Digits to be Deleted",
        "Prefix to Add",
    ];
    let mut rules = vec![head.map(str::to_owned).to_vec()];
    rules.extend(valid.lines.iter().map(|line| rule(valid, line)));
    text.extend(table(&rules));
    text.push(String::new());
    text.push("WHO GETS WHAT".to_owned());
    let mut sims = vec![
        ["SIM", "Port", "Telegram user", "Chat", "May send to"]
            .map(str::to_owned)
            .to_vec(),
    ];
    sims.extend(valid.lines.iter().map(|line| binding(valid, line)));
    text.extend(table(&sims));
    let mut users = vec![["Telegram user", "Sims"].map(str::to_owned).to_vec()];
    users.extend(valid.users.iter().map(|user| {
        let lines: Vec<String> = user.lines.iter().map(ToString::to_string).collect();
        vec![user.id.to_string(), lines.join(", ")]
    }));
    text.extend(table(&users));
    text
}

/// What to choose for `Destination Address in Deliver_sm`.
const fn identity(valid: &ValidConfig) -> &'static str {
    match valid.gateway.inbound_line_resolution {
        InboundLineResolution::Port => "Port",
        InboundLineResolution::Imsi => "IMSI",
        InboundLineResolution::OnlyLine => ONLY_LINE,
        InboundLineResolution::DestinationAddr | InboundLineResolution::Tlv | _ => {
            "unknown for this sim_identity, compare a report of the probe"
        }
    }
}

/// The SMS Routing rule of one SIM. The number goes to the SIM as `+` and
/// digits, so the rule takes the prefix away and adds the plus sign.
fn rule(valid: &ValidConfig, line: &Line) -> Vec<String> {
    let prefix = line.routing_prefix.as_str();
    vec![
        "SMPP".to_owned(),
        if prefix.is_empty() {
            "any".to_owned()
        } else {
            prefix.to_owned()
        },
        format!("port-{}", line.port),
        prefix.len().to_string(),
        if valid.gateway.dest_plus {
            "nothing".to_owned()
        } else {
            "+".to_owned()
        },
    ]
}

/// The row of one SIM: its port, its user, its chat and its recipients.
fn binding(valid: &ValidConfig, line: &Line) -> Vec<String> {
    let chat = valid
        .destination(line.owner, &line.id)
        .map_or_else(String::new, |dest| match dest.mode {
            ChatMode::Direct => "private chat".to_owned(),
            ChatMode::Forum | _ => format!("group {}", dest.chat_id),
        });
    let allowed = if !line.send_enabled {
        SEND_DISABLED.to_owned()
    } else if line.allowlist_to.is_empty() {
        ALLOWLIST_EMPTY.to_owned()
    } else {
        line.allowlist_to.join(", ")
    };
    vec![
        line.id.to_string(),
        line.port.to_string(),
        line.owner.to_string(),
        chat,
        allowed,
    ]
}

/// Lays `rows` out in columns, each as wide as its longest cell.
fn table(rows: &[Vec<String>]) -> Vec<String> {
    let widths: Vec<usize> = (0_usize..rows.first().map_or(0_usize, Vec::len))
        .map(|column| {
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(String::len)
                .max()
                .unwrap_or_default()
        })
        .collect();
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, width)| format!("{cell:<width$}"))
                .collect();
            format!("    {}", cells.join("  ")).trim_end().to_owned()
        })
        .collect()
}
