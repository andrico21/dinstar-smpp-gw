//! One sample of every TLV of the standard, octet by octet (SMPP v5.0 section
//! 4.8.4): tag, length and value as they are on the wire.

use bytes::{Bytes, BytesMut};

use super::tables::TAGS;
use crate::{
    primitives::{Reader, Writer},
    tlv::{KnownTag, Tlv, TlvTag, decode_tlvs, encode_tlvs},
};

/// The samples. Every value has a size that the standard allows.
const SAMPLES: [(KnownTag, &[u8]); 64] = [
    (
        KnownTag::AdditionalStatusInfoText,
        b"\x00\x1D\x00\x05\x62\x75\x73\x79\x00",
    ),
    (KnownTag::AlertOnMessageDelivery, b"\x13\x0C\x00\x01\x01"),
    (
        KnownTag::BillingIdentification,
        b"\x06\x0B\x00\x03\x01\x41\x42",
    ),
    (
        KnownTag::BroadcastAreaIdentifier,
        b"\x06\x06\x00\x03\x00\x01\x02",
    ),
    (KnownTag::BroadcastAreaSuccess, b"\x06\x08\x00\x01\x64"),
    (
        KnownTag::BroadcastContentTypeInfo,
        b"\x06\x02\x00\x02\x00\x01",
    ),
    (KnownTag::BroadcastChannelIndicator, b"\x06\x00\x00\x01\x01"),
    (
        KnownTag::BroadcastContentType,
        b"\x06\x01\x00\x03\x00\x00\x10",
    ),
    (
        KnownTag::BroadcastEndTime,
        b"\x06\x09\x00\x10\x32\x36\x31\x32\x33\x31\x31\x32\x30\x30\x30\x30\x30\x30\x30\x2B",
    ),
    (
        KnownTag::BroadcastErrorStatus,
        b"\x06\x07\x00\x04\x00\x00\x00\x08",
    ),
    (
        KnownTag::BroadcastFrequencyInterval,
        b"\x06\x05\x00\x03\x09\x00\x1F",
    ),
    (KnownTag::BroadcastMessageClass, b"\x06\x03\x00\x01\x02"),
    (KnownTag::BroadcastRepNum, b"\x06\x04\x00\x02\x00\x03"),
    (KnownTag::BroadcastServiceGroup, b"\x06\x0A\x00\x02\x0A\x0B"),
    (
        KnownTag::CallbackNum,
        b"\x03\x81\x00\x07\x01\x01\x01\x31\x32\x33\x34",
    ),
    (
        KnownTag::CallbackNumAtag,
        b"\x03\x03\x00\x04\x00\x42\x6F\x62",
    ),
    (KnownTag::CallbackNumPresInd, b"\x03\x02\x00\x01\x05"),
    (KnownTag::CongestionState, b"\x04\x28\x00\x01\x50"),
    (KnownTag::DeliveryFailureReason, b"\x04\x25\x00\x01\x02"),
    (KnownTag::DestAddrNpCountry, b"\x06\x13\x00\x02\x00\x07"),
    (
        KnownTag::DestAddrNpInformation,
        b"\x06\x12\x00\x0A\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39",
    ),
    (KnownTag::DestAddrNpResolution, b"\x06\x11\x00\x01\x01"),
    (KnownTag::DestAddrSubunit, b"\x00\x05\x00\x01\x01"),
    (KnownTag::DestBearerType, b"\x00\x07\x00\x01\x02"),
    (
        KnownTag::DestNetworkId,
        b"\x06\x0E\x00\x05\x32\x35\x30\x30\x31",
    ),
    (KnownTag::DestNetworkType, b"\x00\x06\x00\x01\x01"),
    (
        KnownTag::DestNodeId,
        b"\x06\x10\x00\x06\x30\x30\x30\x30\x30\x37",
    ),
    (
        KnownTag::DestSubaddress,
        b"\x02\x03\x00\x04\xA0\x31\x32\x33",
    ),
    (KnownTag::DestPort, b"\x02\x0B\x00\x02\x15\xB3"),
    (KnownTag::DestTelematicsId, b"\x00\x08\x00\x02\x00\x24"),
    (KnownTag::DisplayTime, b"\x12\x01\x00\x01\x01"),
    (KnownTag::DpfResult, b"\x04\x20\x00\x01\x01"),
    (KnownTag::ItsReplyType, b"\x13\x80\x00\x01\x04"),
    (KnownTag::ItsSessionInfo, b"\x13\x83\x00\x02\x01\x02"),
    (KnownTag::LanguageIndicator, b"\x02\x0D\x00\x01\x0A"),
    (
        KnownTag::MessagePayload,
        b"\x04\x24\x00\x04\x04\x1F\x04\x40",
    ),
    (KnownTag::MessageState, b"\x04\x27\x00\x01\x02"),
    (KnownTag::MoreMessagesToSend, b"\x04\x26\x00\x01\x01"),
    (KnownTag::MsAvailabilityStatus, b"\x04\x22\x00\x01\x01"),
    (KnownTag::MsMsgWaitFacilities, b"\x00\x30\x00\x01\x81"),
    (KnownTag::MsValidity, b"\x12\x04\x00\x01\x01"),
    (KnownTag::NetworkErrorCode, b"\x04\x23\x00\x03\x03\x00\x22"),
    (KnownTag::NumberOfMessages, b"\x03\x04\x00\x01\x63"),
    (KnownTag::PayloadType, b"\x00\x19\x00\x01\x01"),
    (KnownTag::PrivacyIndicator, b"\x02\x01\x00\x01\x03"),
    (KnownTag::QosTimeToLive, b"\x00\x17\x00\x04\x00\x01\x51\x80"),
    (
        KnownTag::ReceiptedMessageId,
        b"\x00\x1E\x00\x06\x41\x42\x43\x31\x32\x00",
    ),
    (KnownTag::SarMsgRefNum, b"\x02\x0C\x00\x02\x12\x34"),
    (KnownTag::SarSegmentSeqnum, b"\x02\x0F\x00\x01\x02"),
    (KnownTag::SarTotalSegments, b"\x02\x0E\x00\x01\x03"),
    (KnownTag::ScInterfaceVersion, b"\x02\x10\x00\x01\x50"),
    (KnownTag::SetDpf, b"\x04\x21\x00\x01\x01"),
    (KnownTag::SmsSignal, b"\x12\x03\x00\x02\x00\x04"),
    (KnownTag::SourceAddrSubunit, b"\x00\x0D\x00\x01\x03"),
    (KnownTag::SourceBearerType, b"\x00\x0F\x00\x01\x04"),
    (
        KnownTag::SourceNetworkId,
        b"\x06\x0D\x00\x05\x32\x35\x30\x30\x32",
    ),
    (KnownTag::SourceNetworkType, b"\x00\x0E\x00\x01\x05"),
    (
        KnownTag::SourceNodeId,
        b"\x06\x0F\x00\x06\x30\x30\x30\x30\x30\x38",
    ),
    (KnownTag::SourcePort, b"\x02\x0A\x00\x02\x0B\x84"),
    (
        KnownTag::SourceSubaddress,
        b"\x02\x02\x00\x04\xA0\x34\x35\x36",
    ),
    (KnownTag::SourceTelematicsId, b"\x00\x10\x00\x01\x05"),
    (KnownTag::UserMessageReference, b"\x02\x04\x00\x02\xBE\xEF"),
    (KnownTag::UserResponseCode, b"\x02\x05\x00\x01\x07"),
    (KnownTag::UssdServiceOp, b"\x05\x01\x00\x01\x02"),
];

/// Every tag of the standard has one sample, and each one is read and
/// written back unchanged.
#[test]
fn every_tlv_has_a_sample() {
    for (raw, tag) in TAGS {
        let found: Vec<&[u8]> = SAMPLES
            .iter()
            .filter(|sample| sample.0 == tag)
            .map(|sample| sample.1)
            .collect();
        assert_eq!(found.len(), 1, "{tag:?} needs one sample");
        let wire = found.first().copied().unwrap_or_default();
        assert_eq!(wire.get(..2), Some(raw.to_be_bytes().as_slice()), "{tag:?}");
        let value = Bytes::copy_from_slice(wire.get(4..).unwrap_or_default());
        let expected = vec![Tlv::new(TlvTag::Known(tag), value)];
        assert_eq!(
            decode_tlvs(&mut Reader::new(wire)),
            Ok(expected.clone()),
            "{tag:?} is read"
        );
        let mut out = BytesMut::new();
        assert_eq!(
            encode_tlvs(&mut Writer::new(&mut out), &expected),
            Ok(()),
            "{tag:?} is written"
        );
        assert_eq!(out.as_ref(), wire, "the octets of {tag:?}");
    }
}

/// The samples one after the other are one stream, in the same order.
#[test]
fn all_samples_are_one_stream() {
    let wire: Vec<u8> = SAMPLES
        .iter()
        .flat_map(|sample| sample.1)
        .copied()
        .collect();
    let tags = decode_tlvs(&mut Reader::new(&wire))
        .map(|tlvs| tlvs.iter().map(|tlv| tlv.tag).collect::<Vec<TlvTag>>());
    let expected = SAMPLES
        .iter()
        .map(|sample| TlvTag::Known(sample.0))
        .collect();
    assert_eq!(tags, Ok(expected));
}
