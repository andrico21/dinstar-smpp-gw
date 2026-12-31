//! The tables of the standard, value by value (SMPP v5.0 tables 4-45 and
//! 4-46), and the typed readers of the TLVs.

use bytes::{Bytes, BytesMut};

use crate::{
    command::CommandId,
    error::DecodeError,
    primitives::Writer,
    status::{CommandStatus, KnownStatus},
    tlv::{KnownTag, Tlv, TlvTag},
};

/// Every status code that the standard names.
const STATUS_CODES: [(u32, KnownStatus); 67] = [
    (0x0000_0000, KnownStatus::EsmeRok),
    (0x0000_0001, KnownStatus::EsmeRinvMsgLen),
    (0x0000_0002, KnownStatus::EsmeRinvCmdLen),
    (0x0000_0003, KnownStatus::EsmeRinvCmdId),
    (0x0000_0004, KnownStatus::EsmeRinvBndSts),
    (0x0000_0005, KnownStatus::EsmeRalyBnd),
    (0x0000_0006, KnownStatus::EsmeRinvPrtFlg),
    (0x0000_0007, KnownStatus::EsmeRinvRegDlvFlg),
    (0x0000_0008, KnownStatus::EsmeRsysErr),
    (0x0000_000A, KnownStatus::EsmeRinvSrcAdr),
    (0x0000_000B, KnownStatus::EsmeRinvDstAdr),
    (0x0000_000C, KnownStatus::EsmeRinvMsgId),
    (0x0000_000D, KnownStatus::EsmeRbindFail),
    (0x0000_000E, KnownStatus::EsmeRinvPaswd),
    (0x0000_000F, KnownStatus::EsmeRinvSysId),
    (0x0000_0011, KnownStatus::EsmeRcancelFail),
    (0x0000_0013, KnownStatus::EsmeRreplaceFail),
    (0x0000_0014, KnownStatus::EsmeRmsgQful),
    (0x0000_0015, KnownStatus::EsmeRinvSertyP),
    (0x0000_0033, KnownStatus::EsmeRinvNumDests),
    (0x0000_0034, KnownStatus::EsmeRinvDlName),
    (0x0000_0040, KnownStatus::EsmeRinvDestFlag),
    (0x0000_0042, KnownStatus::EsmeRinvSubRep),
    (0x0000_0043, KnownStatus::EsmeRinvEsmClass),
    (0x0000_0044, KnownStatus::EsmeRcntSubDl),
    (0x0000_0045, KnownStatus::EsmeRsubmitFail),
    (0x0000_0048, KnownStatus::EsmeRinvSrcTon),
    (0x0000_0049, KnownStatus::EsmeRinvSrcNpi),
    (0x0000_0050, KnownStatus::EsmeRinvDstTon),
    (0x0000_0051, KnownStatus::EsmeRinvDstNpi),
    (0x0000_0053, KnownStatus::EsmeRinvSysTyp),
    (0x0000_0054, KnownStatus::EsmeRinvRepFlag),
    (0x0000_0055, KnownStatus::EsmeRinvNumMsgs),
    (0x0000_0058, KnownStatus::EsmeRthrottled),
    (0x0000_0061, KnownStatus::EsmeRinvSched),
    (0x0000_0062, KnownStatus::EsmeRinvExpiry),
    (0x0000_0063, KnownStatus::EsmeRinvDftMsgId),
    (0x0000_0064, KnownStatus::EsmeRxTAppn),
    (0x0000_0065, KnownStatus::EsmeRxPAppn),
    (0x0000_0066, KnownStatus::EsmeRxRAppn),
    (0x0000_0067, KnownStatus::EsmeRqueryFail),
    (0x0000_00C0, KnownStatus::EsmeRinvTlvStream),
    (0x0000_00C1, KnownStatus::EsmeRtlvNotAllwd),
    (0x0000_00C2, KnownStatus::EsmeRinvTlvLen),
    (0x0000_00C3, KnownStatus::EsmeRmissingTlv),
    (0x0000_00C4, KnownStatus::EsmeRinvTlvVal),
    (0x0000_00FE, KnownStatus::EsmeRdeliveryFailure),
    (0x0000_00FF, KnownStatus::EsmeRunKnownErr),
    (0x0000_0100, KnownStatus::EsmeRsertyPunauth),
    (0x0000_0101, KnownStatus::EsmeRprohibited),
    (0x0000_0102, KnownStatus::EsmeRsertyPunavail),
    (0x0000_0103, KnownStatus::EsmeRsertyPdenied),
    (0x0000_0104, KnownStatus::EsmeRinvDcs),
    (0x0000_0105, KnownStatus::EsmeRinvSrcAddrSubunit),
    (0x0000_0106, KnownStatus::EsmeRinvDstAddrSubunit),
    (0x0000_0107, KnownStatus::EsmeRinvBcastFreqInt),
    (0x0000_0108, KnownStatus::EsmeRinvBcastAliasName),
    (0x0000_0109, KnownStatus::EsmeRinvBcastAreaFmt),
    (0x0000_010A, KnownStatus::EsmeRinvNumBcastAreas),
    (0x0000_010B, KnownStatus::EsmeRinvBcastCntType),
    (0x0000_010C, KnownStatus::EsmeRinvBcastMsgClass),
    (0x0000_010D, KnownStatus::EsmeRbcastFail),
    (0x0000_010E, KnownStatus::EsmeRbcastQueryFail),
    (0x0000_010F, KnownStatus::EsmeRbcastCancelFail),
    (0x0000_0110, KnownStatus::EsmeRinvBcastRep),
    (0x0000_0111, KnownStatus::EsmeRinvBcastSrvGrp),
    (0x0000_0112, KnownStatus::EsmeRinvBcastChanInd),
];

/// Every TLV tag that the standard names.
pub(super) const TAGS: [(u16, KnownTag); 64] = [
    (0x001D, KnownTag::AdditionalStatusInfoText),
    (0x130C, KnownTag::AlertOnMessageDelivery),
    (0x060B, KnownTag::BillingIdentification),
    (0x0606, KnownTag::BroadcastAreaIdentifier),
    (0x0608, KnownTag::BroadcastAreaSuccess),
    (0x0602, KnownTag::BroadcastContentTypeInfo),
    (0x0600, KnownTag::BroadcastChannelIndicator),
    (0x0601, KnownTag::BroadcastContentType),
    (0x0609, KnownTag::BroadcastEndTime),
    (0x0607, KnownTag::BroadcastErrorStatus),
    (0x0605, KnownTag::BroadcastFrequencyInterval),
    (0x0603, KnownTag::BroadcastMessageClass),
    (0x0604, KnownTag::BroadcastRepNum),
    (0x060A, KnownTag::BroadcastServiceGroup),
    (0x0381, KnownTag::CallbackNum),
    (0x0303, KnownTag::CallbackNumAtag),
    (0x0302, KnownTag::CallbackNumPresInd),
    (0x0428, KnownTag::CongestionState),
    (0x0425, KnownTag::DeliveryFailureReason),
    (0x0613, KnownTag::DestAddrNpCountry),
    (0x0612, KnownTag::DestAddrNpInformation),
    (0x0611, KnownTag::DestAddrNpResolution),
    (0x0005, KnownTag::DestAddrSubunit),
    (0x0007, KnownTag::DestBearerType),
    (0x060E, KnownTag::DestNetworkId),
    (0x0006, KnownTag::DestNetworkType),
    (0x0610, KnownTag::DestNodeId),
    (0x0203, KnownTag::DestSubaddress),
    (0x020B, KnownTag::DestPort),
    (0x0008, KnownTag::DestTelematicsId),
    (0x1201, KnownTag::DisplayTime),
    (0x0420, KnownTag::DpfResult),
    (0x1380, KnownTag::ItsReplyType),
    (0x1383, KnownTag::ItsSessionInfo),
    (0x020D, KnownTag::LanguageIndicator),
    (0x0424, KnownTag::MessagePayload),
    (0x0427, KnownTag::MessageState),
    (0x0426, KnownTag::MoreMessagesToSend),
    (0x0422, KnownTag::MsAvailabilityStatus),
    (0x0030, KnownTag::MsMsgWaitFacilities),
    (0x1204, KnownTag::MsValidity),
    (0x0423, KnownTag::NetworkErrorCode),
    (0x0304, KnownTag::NumberOfMessages),
    (0x0019, KnownTag::PayloadType),
    (0x0201, KnownTag::PrivacyIndicator),
    (0x0017, KnownTag::QosTimeToLive),
    (0x001E, KnownTag::ReceiptedMessageId),
    (0x020C, KnownTag::SarMsgRefNum),
    (0x020F, KnownTag::SarSegmentSeqnum),
    (0x020E, KnownTag::SarTotalSegments),
    (0x0210, KnownTag::ScInterfaceVersion),
    (0x0421, KnownTag::SetDpf),
    (0x1203, KnownTag::SmsSignal),
    (0x000D, KnownTag::SourceAddrSubunit),
    (0x000F, KnownTag::SourceBearerType),
    (0x060D, KnownTag::SourceNetworkId),
    (0x000E, KnownTag::SourceNetworkType),
    (0x060F, KnownTag::SourceNodeId),
    (0x020A, KnownTag::SourcePort),
    (0x0202, KnownTag::SourceSubaddress),
    (0x0010, KnownTag::SourceTelematicsId),
    (0x0204, KnownTag::UserMessageReference),
    (0x0205, KnownTag::UserResponseCode),
    (0x0501, KnownTag::UssdServiceOp),
];

/// Every status code of the standard is known by its name, and no other
/// value below 0x500 is.
#[test]
fn every_status_code_is_known() {
    for (raw, status) in STATUS_CODES {
        assert_eq!(
            CommandStatus::from_raw(raw),
            CommandStatus::Known(status),
            "status {raw:#010x}"
        );
        assert_eq!(status.raw(), raw, "the value of {status:?}");
    }
    let known = (0..0x500_u32)
        .filter(|raw| matches!(CommandStatus::from_raw(*raw), CommandStatus::Known(_)))
        .count();
    assert_eq!(known, STATUS_CODES.len(), "no other value is known");
}

/// Every TLV tag of the standard is known by its name, and no other value
/// is.
#[test]
fn every_tag_is_known() {
    for (raw, tag) in TAGS {
        assert_eq!(
            TlvTag::from_raw(raw),
            TlvTag::Known(tag),
            "the tag {raw:#06x}"
        );
        assert_eq!(
            Tlv::new(TlvTag::Known(tag), Bytes::new()).tag_raw(),
            raw,
            "the value of {tag:?}"
        );
    }
    let known = (0..=u16::MAX)
        .filter(|raw| matches!(TlvTag::from_raw(*raw), TlvTag::Known(_)))
        .count();
    assert_eq!(known, TAGS.len(), "no other value is known");
}

/// Bit 31 decides whether an unknown command is a response.
#[test]
fn an_unknown_request_is_no_response() {
    assert!(!CommandId::Other(0x0000_1234).is_response(), "a request");
    assert!(CommandId::Other(0x8000_1234).is_response(), "a response");
}

/// A field of fixed size may be full, but not longer.
#[test]
fn octets_fill_the_field_exactly() {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    assert_eq!(writer.octets(b"abc", 3, "field"), Ok(()), "a full field");
    assert!(writer.octets(b"abcd", 3, "field").is_err(), "one too many");
    assert_eq!(out.as_ref(), b"abc", "only the full field is written");
}

/// A typed reader of a TLV.
type Read<T> = fn(&Tlv) -> Result<T, DecodeError>;

/// A TLV with this tag and value.
fn tlv(tag: KnownTag, value: &'static [u8]) -> Tlv {
    Tlv::new(TlvTag::Known(tag), Bytes::from_static(value))
}

/// The readers of one octet: the right tag with one octet, nothing else.
#[test]
fn one_octet_values_are_read() {
    let cases: [(KnownTag, Read<u8>); 4] = [
        (KnownTag::SarTotalSegments, Tlv::sar_total_segments),
        (KnownTag::SarSegmentSeqnum, Tlv::sar_segment_seqnum),
        (KnownTag::CongestionState, Tlv::congestion_state),
        (KnownTag::MessageState, Tlv::message_state),
    ];
    for (tag, read) in cases {
        assert_eq!(read(&tlv(tag, &[7])), Ok(7_u8), "{tag:?}");
        assert!(read(&tlv(tag, &[7, 8])).is_err(), "{tag:?}, two octets");
        assert!(read(&tlv(tag, &[])).is_err(), "{tag:?}, empty");
        assert!(
            read(&tlv(KnownTag::PayloadType, &[7])).is_err(),
            "{tag:?}, another tag"
        );
    }
    assert_eq!(
        tlv(KnownTag::ScInterfaceVersion, &[0x34]).sc_interface_version(),
        Some(0x34),
        "the version"
    );
    assert_eq!(
        tlv(KnownTag::ScInterfaceVersion, &[0x34, 0]).sc_interface_version(),
        None,
        "two octets"
    );
    assert_eq!(
        tlv(KnownTag::PayloadType, &[0x34]).sc_interface_version(),
        None,
        "another tag"
    );
}

/// The readers of two and three octets, in network byte order.
#[test]
fn longer_values_are_read() {
    let cases: [(KnownTag, Read<u16>); 2] = [
        (KnownTag::SarMsgRefNum, Tlv::sar_msg_ref_num),
        (KnownTag::UserMessageReference, Tlv::user_message_reference),
    ];
    for (tag, read) in cases {
        assert_eq!(read(&tlv(tag, &[1, 2])), Ok(0x0102_u16), "{tag:?}");
        assert!(read(&tlv(tag, &[1])).is_err(), "{tag:?}, one octet");
        assert!(
            read(&tlv(KnownTag::SourcePort, &[1, 2])).is_err(),
            "{tag:?}, another tag"
        );
    }
    assert_eq!(
        tlv(KnownTag::NetworkErrorCode, &[3, 1, 2]).network_error_code(),
        Ok((3_u8, 0x0102_u16)),
        "the network type and the code"
    );
    assert!(
        tlv(KnownTag::NetworkErrorCode, &[3, 1, 2, 4])
            .network_error_code()
            .is_err(),
        "four octets"
    );
    assert!(
        tlv(KnownTag::BillingIdentification, &[3, 1, 2])
            .network_error_code()
            .is_err(),
        "another tag"
    );
}
