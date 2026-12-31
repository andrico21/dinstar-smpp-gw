//! The longest text of every field (SMPP v5.0 sections 4.1 to 4.7): one octet
//! less and the full field are sent and read, one more is refused by both
//! sides.

use core::error::Error;

use bytes::{Bytes, BytesMut};

use super::{raw_command_id_of, sample_pdu_for, sample_response_pdu_for, session_command};
use crate::{
    command::KnownCommand,
    error::{DecodeError, EncodeError},
    pdu::{DestAddress, DestFlag, EncodeOptions, Pdu, UnsuccessSme, decode_pdu, encode_pdu},
    status::{CommandStatus, KnownStatus},
};

/// The octet that fills a field. No sample contains it.
const FILL: u8 = b'~';

/// The commands of the samples whose frames must hold no [`FILL`] before
/// the field under test: the bind family, whose password and `system_id`
/// precede every other text field.
const SAMPLE_COMMANDS_WITHOUT_FILL: [KnownCommand; 4] = [
    KnownCommand::BindReceiver,
    KnownCommand::BindTransmitter,
    KnownCommand::BindTransceiver,
    KnownCommand::Outbind,
];

/// One field of one PDU and its limit.
struct Limit {
    /// The PDU with short values.
    pdu: Pdu,
    /// The name of the field in the errors.
    field: &'static str,
    /// The size of the field with its NUL.
    max: usize,
    /// Puts a value into the field.
    set: fn(&mut Pdu, Bytes),
}

/// A [`Limit`] for a field that is reached by its name. The first name is the
/// command of the sample, the one behind `=>` its response.
macro_rules! limit {
    ($command:ident => $variant:ident, $field:ident, $max:literal) => {
        limit!(@row sample_response_pdu_for, $command, $variant, $field, $max, $field)
    };
    ($command:ident, $field:ident, $max:literal) => {
        limit!(@row sample_pdu_for, $command, $command, $field, $max, $field)
    };
    ($command:ident, fields.$field:ident, $max:literal) => {
        limit!(@row sample_pdu_for, $command, $command, $field, $max, fields.$field)
    };
    ($command:ident, fields+specific.$field:ident, $max:literal) => {
        limit!(
            @row sample_pdu_for, $command, $command, $field, $max,
            fields.$field, specific.$field
        )
    };
    (
        @row $sample:ident, $command:ident, $variant:ident, $name:ident, $max:literal,
        $($($path:ident).+),+
    ) => {
        Limit {
            pdu: $sample(KnownCommand::$command),
            field: stringify!($name),
            max: $max,
            set: |pdu, value| {
                if let Pdu::$variant(body) = pdu {
                    $(body.$($path).+ = value.clone();)+
                }
            },
        }
    };
}

/// Every text field that is reached by its name, with the size from the
/// standard. The passwords have a test of their own.
fn named_limits() -> Vec<Limit> {
    vec![
        limit!(BindReceiver, system_id, 16),
        limit!(BindReceiver, system_type, 13),
        limit!(BindReceiver, address_range, 41),
        limit!(BindReceiver => BindReceiverResp, system_id, 16),
        limit!(BindTransmitter, system_id, 16),
        limit!(BindTransmitter, system_type, 13),
        limit!(BindTransmitter, address_range, 41),
        limit!(BindTransmitter => BindTransmitterResp, system_id, 16),
        limit!(BindTransceiver, system_id, 16),
        limit!(BindTransceiver, system_type, 13),
        limit!(BindTransceiver, address_range, 41),
        limit!(BindTransceiver => BindTransceiverResp, system_id, 16),
        limit!(Outbind, system_id, 16),
        limit!(AlertNotification, source_addr, 65),
        limit!(AlertNotification, esme_addr, 65),
        limit!(SubmitSm, fields.service_type, 6),
        limit!(SubmitSm, fields.source_addr, 21),
        limit!(SubmitSm, fields.destination_addr, 21),
        limit!(SubmitSm, fields + specific.schedule_delivery_time, 17),
        limit!(SubmitSm, fields + specific.validity_period, 17),
        limit!(DeliverSm, fields.service_type, 6),
        limit!(DeliverSm, fields.source_addr, 21),
        limit!(DeliverSm, fields.destination_addr, 21),
        limit!(DeliverSm, fields.schedule_delivery_time, 17),
        limit!(DeliverSm, fields.validity_period, 17),
        limit!(DataSm, fields.service_type, 6),
        limit!(DataSm, fields.source_addr, 65),
        limit!(DataSm, fields.destination_addr, 65),
        limit!(SubmitMulti, service_type, 6),
        limit!(SubmitMulti, source_addr, 21),
        limit!(SubmitMulti, schedule_delivery_time, 17),
        limit!(SubmitMulti, validity_period, 17),
        limit!(SubmitSm => SubmitSmResp, message_id, 65),
        limit!(DataSm => DataSmResp, message_id, 65),
        limit!(SubmitMulti => SubmitMultiResp, message_id, 65),
        limit!(BroadcastSm => BroadcastSmResp, message_id, 65),
        limit!(QueryBroadcastSm => QueryBroadcastSmResp, message_id, 65),
        limit!(QuerySm, message_id, 65),
        limit!(QuerySm, source_addr, 21),
        limit!(QuerySm => QuerySmResp, message_id, 65),
        limit!(QuerySm => QuerySmResp, final_date, 17),
        limit!(CancelSm, service_type, 6),
        limit!(CancelSm, message_id, 65),
        limit!(CancelSm, source_addr, 21),
        limit!(CancelSm, destination_addr, 21),
        limit!(ReplaceSm, message_id, 65),
        limit!(ReplaceSm, source_addr, 21),
        limit!(ReplaceSm, schedule_delivery_time, 17),
        limit!(ReplaceSm, validity_period, 17),
        limit!(BroadcastSm, service_type, 6),
        limit!(BroadcastSm, source_addr, 21),
        limit!(BroadcastSm, message_id, 65),
        limit!(BroadcastSm, schedule_delivery_time, 17),
        limit!(BroadcastSm, validity_period, 17),
        limit!(QueryBroadcastSm, message_id, 65),
        limit!(QueryBroadcastSm, source_addr, 21),
        limit!(CancelBroadcastSm, service_type, 6),
        limit!(CancelBroadcastSm, message_id, 65),
        limit!(CancelBroadcastSm, source_addr, 21),
    ]
}

/// The text fields inside the lists of `submit_multi` and its response.
fn listed_limits() -> Vec<Limit> {
    vec![
        Limit {
            pdu: sample_pdu_for(KnownCommand::SubmitMulti),
            field: "destination_addr",
            max: 21,
            set: |pdu, value| set_destination(pdu, DestFlag::SmAddress, value),
        },
        Limit {
            pdu: sample_pdu_for(KnownCommand::SubmitMulti),
            field: "dl_name",
            max: 21,
            set: |pdu, value| set_destination(pdu, DestFlag::DistributionList, value),
        },
        Limit {
            pdu: sample_response_pdu_for(KnownCommand::SubmitMulti),
            field: "destination_addr",
            max: 21,
            set: |pdu, value| {
                if let Pdu::SubmitMultiResp(body) = pdu {
                    body.no_unsuccess = 1;
                    body.unsuccess = vec![UnsuccessSme {
                        dest_addr_ton: 1,
                        dest_addr_npi: 1,
                        destination_addr: value,
                        error_status_code: CommandStatus::Known(KnownStatus::EsmeRinvDstAdr),
                    }];
                }
            },
        },
    ]
}

/// Makes `value` the only destination of a `submit_multi`.
fn set_destination(pdu: &mut Pdu, dest_flag: DestFlag, value: Bytes) {
    let number = u8::from(dest_flag == DestFlag::SmAddress);
    if let Pdu::SubmitMulti(body) = pdu {
        body.destinations = vec![DestAddress {
            dest_flag,
            dest_addr_ton: number,
            dest_addr_npi: number,
            address: value,
        }];
    }
}

/// The frame of `pdu`.
fn encode(pdu: &Pdu) -> Result<BytesMut, EncodeError> {
    let mut out = BytesMut::new();
    let command = session_command(raw_command_id_of(pdu), pdu.clone());
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    Ok(out)
}

/// Pins that no sample frame holds a [`FILL`] before its text fields: the
/// guard of `one_more`, which inserts the extra octet at the first [`FILL`]
/// of the frame.
#[test]
fn sample_frames_hold_no_fill_octet() {
    for command in SAMPLE_COMMANDS_WITHOUT_FILL {
        let frame = encode(&sample_pdu_for(command)).unwrap_or_default();
        assert!(!frame.contains(&FILL), "{command:?} holds {FILL:#04x}");
    }
}

/// The same frame with one more [`FILL`] at the start of the full field.
fn one_more(frame: &[u8]) -> Vec<u8> {
    let length = u32::try_from(frame.len())
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    let start = frame
        .iter()
        .position(|octet| *octet == FILL)
        .unwrap_or(frame.len());
    let (head, tail) = frame.split_at(start);
    let mut longer = length.to_be_bytes().to_vec();
    longer.extend_from_slice(head.get(4..).unwrap_or_default());
    longer.push(FILL);
    longer.extend_from_slice(tail);
    longer
}

/// The limits hold when a PDU is written and when it is read.
#[test]
fn every_text_field_has_its_limit() -> Result<(), Box<dyn Error>> {
    for Limit {
        pdu: sample,
        field,
        max,
        set,
    } in named_limits().into_iter().chain(listed_limits())
    {
        let id = raw_command_id_of(&sample);
        let filled = |length: usize| {
            let mut pdu = sample.clone();
            set(&mut pdu, Bytes::from(vec![FILL; length]));
            pdu
        };
        let full = max.saturating_sub(1);
        for length in [full.saturating_sub(1), full] {
            let pdu = filled(length);
            let frame = encode(&pdu)?;
            assert!(
                frame
                    .windows(length)
                    .any(|part| part.iter().all(|octet| *octet == FILL)),
                "{field} of {id:#010x} is in the frame"
            );
            let runs = frame
                .windows(length)
                .filter(|part| part.iter().all(|octet| *octet == FILL))
                .count();
            assert_eq!(
                runs, 1,
                "{field} of {id:#010x} has {runs} runs of {length} {FILL:#04x}"
            );
            assert_eq!(
                decode_pdu(&frame, 66_560)?.pdu,
                pdu,
                "{length} octets of {field} of {id:#010x}"
            );
        }
        assert_eq!(
            encode(&filled(max)),
            Err(EncodeError::FieldTooLong {
                field,
                have: max,
                max,
            }),
            "{field} of {id:#010x} is refused before it is sent"
        );
        assert_eq!(
            decode_pdu(&one_more(&encode(&filled(full))?), 66_560).err(),
            Some(DecodeError::COctetOverflow { field, max }),
            "{field} of {id:#010x} is refused when it comes in"
        );
    }
    Ok(())
}

/// The password has eight octets at most, in every PDU that has one: the
/// field maximum is 9 octets including the NUL, and both errors name that
/// maximum (S5 section 4.7.18, §R4.6).
#[test]
fn every_password_has_its_limit() -> Result<(), Box<dyn Error>> {
    for command in [
        KnownCommand::BindReceiver,
        KnownCommand::BindTransmitter,
        KnownCommand::BindTransceiver,
        KnownCommand::Outbind,
    ] {
        let filled = |length: usize| {
            let password = Bytes::from(vec![FILL; length]);
            let mut pdu = sample_pdu_for(command);
            if let Pdu::BindReceiver(body)
            | Pdu::BindTransmitter(body)
            | Pdu::BindTransceiver(body) = &mut pdu
            {
                body.password = password.clone();
            }
            if let Pdu::Outbind(body) = &mut pdu {
                body.password = password;
            }
            pdu
        };
        for length in [7, 8] {
            let pdu = filled(length);
            assert_eq!(decode_pdu(&encode(&pdu)?, 66_560)?.pdu, pdu, "{command:?}");
        }
        assert_eq!(
            encode(&filled(9)),
            Err(EncodeError::FieldTooLong {
                field: "password",
                have: 9,
                max: 9,
            }),
            "{command:?}"
        );
        assert_eq!(
            decode_pdu(&one_more(&encode(&filled(8))?), 66_560).err(),
            Some(DecodeError::COctetOverflow {
                field: "password",
                max: 9,
            }),
            "{command:?}"
        );
    }
    Ok(())
}
