//! The public facade of the store crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    backup::{BackupError, BackupReader, check_recipients, export_to, import_from},
    envelope::{Envelope, open_bytes as open_envelope_for_test},
    error::StoreError,
    export::{DumpReport, RestoreReport},
    history::{HistoryFilter, HistoryFound},
    keyring::{DOMAIN_TGMSG, DOMAIN_TGTOPIC, KeyRing},
    pdu_decode::{
        MAX_PDU_LEN, decode_deliver_sm, decode_frame, decode_receipt, ucs2_text, udh_reference,
        udh_sequence, udh_total, user_data_text,
    },
    records::{
        ConversationRecord, DedupEntry, HistoryDirection, HistoryRecord, InboundRecord,
        InboundState, MsgIdEntry, OutboundRecord, OutboundState, QuarantineRecord, RateCounter,
        ReassemblyPart, ReceiptRecord, ReceiptState, SCHEMA_VERSION, StatusReply, TgMapEntry,
        TgOutboxRecord,
    },
    store::{
        ApplyOutcome, Command, CommandResult, DeliverOutcome, DeliverRequest, HistoryPolicy,
        IngestAction, IngestOutcome, NewOutboundRequest, PendingReceipt, RateCheckOutcome,
        RateScope, ReassemblyGroup, RetryCasRequest, Store, StoreHandle, SweepPolicy, SweepReport,
        TransitionOutcome, WriterCommand, instance_locked,
    },
    sweep::default_sweep_policy,
    tables::{
        CONVERSATIONS_TABLE, INBOUND_OPEN_TABLE, INBOUND_TABLE, LOCK_FILE, META_TABLE,
        OUTBOUND_BY_TG_TABLE, OUTBOUND_TABLE, PENDING_DLR_TABLE, QUARANTINE_TABLE,
        RATE_COUNTERS_TABLE, REASSEMBLY_TABLE, SMPP_MSGID_TABLE, TG_MSG_MAP_TABLE, TG_OUTBOX_TABLE,
        TG_TOPIC_MAP_TABLE,
    },
    writer::StoreWriter,
};
