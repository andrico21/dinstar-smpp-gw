//! The public facade of the codec crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    command::{CommandId, KnownCommand, command_id_raw},
    error::{DecodeError, EncodeError},
    header::{HEADER_LEN, Header},
    pdu::{
        AlertNotification, BindRequest, BindResponse, BroadcastSm, BroadcastSmResponse,
        CancelBroadcastSm, CancelBroadcastSmResponse, CancelSm, CancelSmResponse, Command, DataSm,
        DeliverSm, DeliverSmResponse, DestAddress, DestFlag, EncodeOptions, MessageFields,
        MessageResponse, Outbind, Pdu, QueryBroadcastSm, QueryBroadcastSmResponse, QuerySm,
        QuerySmResponse, ReplaceSm, ReplaceSmResponse, SubmitMulti, SubmitMultiResponse, SubmitSm,
        SubmitSmSpecific, UnsuccessSme, decode_pdu, encode_pdu, encode_pdu_with_length,
        encode_tlvs_checked, esm_class_udhi, esm_message_type,
    },
    primitives::{Reader, Writer},
    sequence::SequenceNumber,
    status::{CommandStatus, KnownStatus, command_status_raw},
    tlv::{KnownTag, Tlv, TlvTag, decode_tlvs, encode_tlv, encode_tlvs, tlv_to_bytes},
};
