//! SMPP TLV parameters (§R4.4, S5 section 4.8).

use core::{fmt, str};

use bytes::{Bytes, BytesMut};

use crate::{
    error::{DecodeError, EncodeError},
    primitives::{Reader, Writer},
};

/// The TLV tags defined by SMPP v5.0, transcribed from S5 section 4.8.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KnownTag {
    /// `additional_status_info_text`, `0x001D`.
    AdditionalStatusInfoText,
    /// `alert_on_message_delivery`, `0x130C`.
    AlertOnMessageDelivery,
    /// `billing_identification`, `0x060B`.
    BillingIdentification,
    /// `broadcast_area_identifier` / `failed_broadcast_area_identifier`, `0x0606`.
    BroadcastAreaIdentifier,
    /// `broadcast_area_success`, `0x0608`.
    BroadcastAreaSuccess,
    /// `broadcast_content_type_info`, `0x0602`.
    BroadcastContentTypeInfo,
    /// `broadcast_channel_indicator`, `0x0600`.
    BroadcastChannelIndicator,
    /// `broadcast_content_type`, `0x0601`.
    BroadcastContentType,
    /// `broadcast_end_time`, `0x0609`.
    BroadcastEndTime,
    /// `broadcast_error_status`, `0x0607`.
    BroadcastErrorStatus,
    /// `broadcast_frequency_interval`, `0x0605`.
    BroadcastFrequencyInterval,
    /// `broadcast_message_class`, `0x0603`.
    BroadcastMessageClass,
    /// `broadcast_rep_num`, `0x0604`.
    BroadcastRepNum,
    /// `broadcast_service_group`, `0x060A`.
    BroadcastServiceGroup,
    /// `callback_num`, `0x0381`.
    CallbackNum,
    /// `callback_num_atag`, `0x0303`.
    CallbackNumAtag,
    /// `callback_num_pres_ind`, `0x0302`.
    CallbackNumPresInd,
    /// `congestion_state`, `0x0428`.
    CongestionState,
    /// `delivery_failure_reason`, `0x0425`.
    DeliveryFailureReason,
    /// `dest_addr_np_country`, `0x0613`.
    DestAddrNpCountry,
    /// `dest_addr_np_information`, `0x0612`.
    DestAddrNpInformation,
    /// `dest_addr_np_resolution`, `0x0611`.
    DestAddrNpResolution,
    /// `dest_addr_subunit`, `0x0005`.
    DestAddrSubunit,
    /// `dest_bearer_type`, `0x0007`.
    DestBearerType,
    /// `dest_network_id`, `0x060E`.
    DestNetworkId,
    /// `dest_network_type`, `0x0006`.
    DestNetworkType,
    /// `dest_node_id`, `0x0610`.
    DestNodeId,
    /// `dest_subaddress`, `0x0203`.
    DestSubaddress,
    /// `dest_port`, `0x020B`.
    DestPort,
    /// `dest_telematics_id`, `0x0008`.
    DestTelematicsId,
    /// `display_time`, `0x1201`.
    DisplayTime,
    /// `dpf_result`, `0x0420`.
    DpfResult,
    /// `its_reply_type`, `0x1380`.
    ItsReplyType,
    /// `its_session_info`, `0x1383`.
    ItsSessionInfo,
    /// `language_indicator`, `0x020D`.
    LanguageIndicator,
    /// `message_payload`, `0x0424`.
    MessagePayload,
    /// `message_state`, `0x0427`.
    MessageState,
    /// `more_messages_to_send`, `0x0426`.
    MoreMessagesToSend,
    /// `ms_availability_status`, `0x0422`.
    MsAvailabilityStatus,
    /// `ms_msg_wait_facilities`, `0x0030`.
    MsMsgWaitFacilities,
    /// `ms_validity`, `0x1204`.
    MsValidity,
    /// `network_error_code`, `0x0423`.
    NetworkErrorCode,
    /// `number_of_messages`, `0x0304`.
    NumberOfMessages,
    /// `payload_type`, `0x0019`.
    PayloadType,
    /// `privacy_indicator`, `0x0201`.
    PrivacyIndicator,
    /// `qos_time_to_live`, `0x0017`.
    QosTimeToLive,
    /// `receipted_message_id`, `0x001E`.
    ReceiptedMessageId,
    /// `sar_msg_ref_num`, `0x020C`.
    SarMsgRefNum,
    /// `sar_segment_seqnum`, `0x020F`.
    SarSegmentSeqnum,
    /// `sar_total_segments`, `0x020E`.
    SarTotalSegments,
    /// `sc_interface_version`, `0x0210`.
    ScInterfaceVersion,
    /// `set_dpf`, `0x0421`.
    SetDpf,
    /// `sms_signal`, `0x1203`.
    SmsSignal,
    /// `source_addr_subunit`, `0x000D`.
    SourceAddrSubunit,
    /// `source_bearer_type`, `0x000F`.
    SourceBearerType,
    /// `source_network_id`, `0x060D`.
    SourceNetworkId,
    /// `source_network_type`, `0x000E`.
    SourceNetworkType,
    /// `source_node_id`, `0x060F`.
    SourceNodeId,
    /// `source_port`, `0x020A`.
    SourcePort,
    /// `source_subaddress`, `0x0202`.
    SourceSubaddress,
    /// `source_telematics_id`, `0x0010`.
    SourceTelematicsId,
    /// `user_message_reference`, `0x0204`.
    UserMessageReference,
    /// `user_response_code`, `0x0205`.
    UserResponseCode,
    /// `ussd_service_op`, `0x0501`.
    UssdServiceOp,
}

impl KnownTag {
    /// The raw tag value of this TLV tag (S5 section 4.8.4).
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u16 {
        match self {
            Self::AdditionalStatusInfoText => 0x001D,
            Self::AlertOnMessageDelivery => 0x130C,
            Self::BillingIdentification => 0x060B,
            Self::BroadcastAreaIdentifier => 0x0606,
            Self::BroadcastAreaSuccess => 0x0608,
            Self::BroadcastContentTypeInfo => 0x0602,
            Self::BroadcastChannelIndicator => 0x0600,
            Self::BroadcastContentType => 0x0601,
            Self::BroadcastEndTime => 0x0609,
            Self::BroadcastErrorStatus => 0x0607,
            Self::BroadcastFrequencyInterval => 0x0605,
            Self::BroadcastMessageClass => 0x0603,
            Self::BroadcastRepNum => 0x0604,
            Self::BroadcastServiceGroup => 0x060A,
            Self::CallbackNum => 0x0381,
            Self::CallbackNumAtag => 0x0303,
            Self::CallbackNumPresInd => 0x0302,
            Self::CongestionState => 0x0428,
            Self::DeliveryFailureReason => 0x0425,
            Self::DestAddrNpCountry => 0x0613,
            Self::DestAddrNpInformation => 0x0612,
            Self::DestAddrNpResolution => 0x0611,
            Self::DestAddrSubunit => 0x0005,
            Self::DestBearerType => 0x0007,
            Self::DestNetworkId => 0x060E,
            Self::DestNetworkType => 0x0006,
            Self::DestNodeId => 0x0610,
            Self::DestSubaddress => 0x0203,
            Self::DestPort => 0x020B,
            Self::DestTelematicsId => 0x0008,
            Self::DisplayTime => 0x1201,
            Self::DpfResult => 0x0420,
            Self::ItsReplyType => 0x1380,
            Self::ItsSessionInfo => 0x1383,
            Self::LanguageIndicator => 0x020D,
            Self::MessagePayload => 0x0424,
            Self::MessageState => 0x0427,
            Self::MoreMessagesToSend => 0x0426,
            Self::MsAvailabilityStatus => 0x0422,
            Self::MsMsgWaitFacilities => 0x0030,
            Self::MsValidity => 0x1204,
            Self::NetworkErrorCode => 0x0423,
            Self::NumberOfMessages => 0x0304,
            Self::PayloadType => 0x0019,
            Self::PrivacyIndicator => 0x0201,
            Self::QosTimeToLive => 0x0017,
            Self::ReceiptedMessageId => 0x001E,
            Self::SarMsgRefNum => 0x020C,
            Self::SarSegmentSeqnum => 0x020F,
            Self::SarTotalSegments => 0x020E,
            Self::ScInterfaceVersion => 0x0210,
            Self::SetDpf => 0x0421,
            Self::SmsSignal => 0x1203,
            Self::SourceAddrSubunit => 0x000D,
            Self::SourceBearerType => 0x000F,
            Self::SourceNetworkId => 0x060D,
            Self::SourceNetworkType => 0x000E,
            Self::SourceNodeId => 0x060F,
            Self::SourcePort => 0x020A,
            Self::SourceSubaddress => 0x0202,
            Self::SourceTelematicsId => 0x0010,
            Self::UserMessageReference => 0x0204,
            Self::UserResponseCode => 0x0205,
            Self::UssdServiceOp => 0x0501,
        }
    }

    /// Maps a raw tag onto a known TLV tag.
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            0x001D => Some(Self::AdditionalStatusInfoText),
            0x130C => Some(Self::AlertOnMessageDelivery),
            0x060B => Some(Self::BillingIdentification),
            0x0606 => Some(Self::BroadcastAreaIdentifier),
            0x0608 => Some(Self::BroadcastAreaSuccess),
            0x0602 => Some(Self::BroadcastContentTypeInfo),
            0x0600 => Some(Self::BroadcastChannelIndicator),
            0x0601 => Some(Self::BroadcastContentType),
            0x0609 => Some(Self::BroadcastEndTime),
            0x0607 => Some(Self::BroadcastErrorStatus),
            0x0605 => Some(Self::BroadcastFrequencyInterval),
            0x0603 => Some(Self::BroadcastMessageClass),
            0x0604 => Some(Self::BroadcastRepNum),
            0x060A => Some(Self::BroadcastServiceGroup),
            0x0381 => Some(Self::CallbackNum),
            0x0303 => Some(Self::CallbackNumAtag),
            0x0302 => Some(Self::CallbackNumPresInd),
            0x0428 => Some(Self::CongestionState),
            0x0425 => Some(Self::DeliveryFailureReason),
            0x0613 => Some(Self::DestAddrNpCountry),
            0x0612 => Some(Self::DestAddrNpInformation),
            0x0611 => Some(Self::DestAddrNpResolution),
            0x0005 => Some(Self::DestAddrSubunit),
            0x0007 => Some(Self::DestBearerType),
            0x060E => Some(Self::DestNetworkId),
            0x0006 => Some(Self::DestNetworkType),
            0x0610 => Some(Self::DestNodeId),
            0x0203 => Some(Self::DestSubaddress),
            0x020B => Some(Self::DestPort),
            0x0008 => Some(Self::DestTelematicsId),
            0x1201 => Some(Self::DisplayTime),
            0x0420 => Some(Self::DpfResult),
            0x1380 => Some(Self::ItsReplyType),
            0x1383 => Some(Self::ItsSessionInfo),
            0x020D => Some(Self::LanguageIndicator),
            0x0424 => Some(Self::MessagePayload),
            0x0427 => Some(Self::MessageState),
            0x0426 => Some(Self::MoreMessagesToSend),
            0x0422 => Some(Self::MsAvailabilityStatus),
            0x0030 => Some(Self::MsMsgWaitFacilities),
            0x1204 => Some(Self::MsValidity),
            0x0423 => Some(Self::NetworkErrorCode),
            0x0304 => Some(Self::NumberOfMessages),
            0x0019 => Some(Self::PayloadType),
            0x0201 => Some(Self::PrivacyIndicator),
            0x0017 => Some(Self::QosTimeToLive),
            0x001E => Some(Self::ReceiptedMessageId),
            0x020C => Some(Self::SarMsgRefNum),
            0x020F => Some(Self::SarSegmentSeqnum),
            0x020E => Some(Self::SarTotalSegments),
            0x0210 => Some(Self::ScInterfaceVersion),
            0x0421 => Some(Self::SetDpf),
            0x1203 => Some(Self::SmsSignal),
            0x000D => Some(Self::SourceAddrSubunit),
            0x000F => Some(Self::SourceBearerType),
            0x060D => Some(Self::SourceNetworkId),
            0x000E => Some(Self::SourceNetworkType),
            0x060F => Some(Self::SourceNodeId),
            0x020A => Some(Self::SourcePort),
            0x0202 => Some(Self::SourceSubaddress),
            0x0010 => Some(Self::SourceTelematicsId),
            0x0204 => Some(Self::UserMessageReference),
            0x0205 => Some(Self::UserResponseCode),
            0x0501 => Some(Self::UssdServiceOp),
            _ => None,
        }
    }
}

/// A TLV tag from the wire: known tags stay typed, unknown tags keep their
/// raw value (§R4.4, decode -> encode identity).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum TlvTag {
    /// A tag defined by SMPP v5.0.
    Known(KnownTag),
    /// A vendor or future tag, preserved verbatim.
    Other(u16),
}

impl TlvTag {
    /// Maps a raw tag onto a [`TlvTag`].
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u16) -> Self {
        match KnownTag::from_raw(raw) {
            Some(tag) => Self::Known(tag),
            None => Self::Other(raw),
        }
    }

    /// The raw tag value.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u16 {
        match self {
            Self::Known(tag) => tag.raw(),
            Self::Other(raw) => raw,
        }
    }
}

/// One TLV parameter: the tag and the raw value bytes, in wire order (§R4.4).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Tlv {
    /// The TLV tag.
    pub tag: TlvTag,
    /// The TLV value, verbatim.
    pub value: Bytes,
}

/// Leaves out `value`: private data never reaches a log.
impl fmt::Debug for Tlv {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tlv")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

impl Tlv {
    /// Builds a [`Tlv`] from its parts.
    #[must_use]
    #[inline]
    pub const fn new(tag: TlvTag, value: Bytes) -> Self {
        Self { tag, value }
    }

    /// The raw tag value.
    #[must_use]
    #[inline]
    pub const fn tag_raw(&self) -> u16 {
        self.tag.raw()
    }

    /// Whether this TLV carries the `message_payload` value (§R4.4).
    #[must_use]
    #[inline]
    pub fn is_message_payload(&self) -> bool {
        self.tag == TlvTag::Known(KnownTag::MessagePayload)
    }

    /// Whether this TLV carries the `sc_interface_version` value (§R4.1).
    #[must_use]
    #[inline]
    pub fn is_sc_interface_version(&self) -> bool {
        self.tag == TlvTag::Known(KnownTag::ScInterfaceVersion)
    }

    /// The `sc_interface_version` value as a `u8`, when this TLV is that tag
    /// and its value is exactly one octet (§R4.1).
    #[must_use]
    #[inline]
    pub fn sc_interface_version(&self) -> Option<u8> {
        if !self.is_sc_interface_version() || self.value.len() != 1 {
            return None;
        }
        let (byte, _rest) = self.value.split_first_chunk::<1>()?;
        Some(byte[0])
    }

    /// The `message_payload` value (§R4.4).
    #[must_use]
    #[inline]
    pub fn message_payload(&self) -> Option<&Bytes> {
        self.is_message_payload().then_some(&self.value)
    }

    /// The `sar_msg_ref_num` value as a `u16` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `sar_msg_ref_num` or its value is not exactly 2 octets.
    #[inline]
    pub fn sar_msg_ref_num(&self) -> Result<u16, DecodeError> {
        typed_u16(self, KnownTag::SarMsgRefNum)
    }

    /// The `sar_total_segments` value as a `u8` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `sar_total_segments` or its value is not exactly 1 octet.
    #[inline]
    pub fn sar_total_segments(&self) -> Result<u8, DecodeError> {
        typed_u8(self, KnownTag::SarTotalSegments)
    }

    /// The `sar_segment_seqnum` value as a `u8` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `sar_segment_seqnum` or its value is not exactly 1 octet.
    #[inline]
    pub fn sar_segment_seqnum(&self) -> Result<u8, DecodeError> {
        typed_u8(self, KnownTag::SarSegmentSeqnum)
    }

    /// The `receipted_message_id` value as UTF-8 (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `receipted_message_id`, and [`DecodeError::InvalidTlvValue`] when the
    /// value is not UTF-8.
    #[inline]
    pub fn receipted_message_id(&self) -> Result<&str, DecodeError> {
        if self.tag != TlvTag::Known(KnownTag::ReceiptedMessageId) {
            return Err(DecodeError::ShortTlvValue {
                tag: self.tag.raw(),
                need: 1,
                have: self.value.len(),
            });
        }
        let text: &str = match str::from_utf8(&self.value) {
            Ok(text) => text,
            Err(_) => {
                return Err(DecodeError::InvalidTlvValue {
                    tag: self.tag.raw(),
                    detail: "value is not valid UTF-8",
                });
            }
        };
        Ok(text)
    }

    /// The `message_state` value as a `u8` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `message_state` or its value is not exactly 1 octet.
    #[inline]
    pub fn message_state(&self) -> Result<u8, DecodeError> {
        typed_u8(self, KnownTag::MessageState)
    }

    /// The `network_error_code` value: the network type and the 2-octet
    /// error code (§R4.4, SMPP v5.0 §4.8.4.42).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `network_error_code` or its value is not exactly 3 octets.
    #[inline]
    pub fn network_error_code(&self) -> Result<(u8, u16), DecodeError> {
        if self.tag != TlvTag::Known(KnownTag::NetworkErrorCode) || self.value.len() != 3 {
            return Err(DecodeError::ShortTlvValue {
                tag: self.tag.raw(),
                need: 3,
                have: self.value.len(),
            });
        }
        let have: usize = self.value.len();
        let error = DecodeError::ShortTlvValue {
            tag: self.tag.raw(),
            need: 3,
            have,
        };
        let (head, _rest) = self.value.split_first_chunk::<3>().ok_or(error)?;
        let network_type = head[0];
        let code = u16::from_be_bytes([head[1], head[2]]);
        Ok((network_type, code))
    }

    /// The `congestion_state` value as a `u8` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `congestion_state` or its value is not exactly 1 octet.
    #[inline]
    pub fn congestion_state(&self) -> Result<u8, DecodeError> {
        typed_u8(self, KnownTag::CongestionState)
    }

    /// The `user_message_reference` value as a `u16` (§R4.4).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortTlvValue`] when the TLV is not
    /// `user_message_reference` or its value is not exactly 2 octets.
    #[inline]
    pub fn user_message_reference(&self) -> Result<u16, DecodeError> {
        typed_u16(self, KnownTag::UserMessageReference)
    }
}

/// Reads a 1-octet typed TLV value.
///
/// # Errors
///
/// Returns [`DecodeError::ShortTlvValue`] on a tag or width mismatch.
#[inline]
fn typed_u8(tlv: &Tlv, tag: KnownTag) -> Result<u8, DecodeError> {
    if tlv.tag != TlvTag::Known(tag) || tlv.value.len() != 1 {
        return Err(DecodeError::ShortTlvValue {
            tag: tlv.tag.raw(),
            need: 1,
            have: tlv.value.len(),
        });
    }
    let have: usize = tlv.value.len();
    let error = DecodeError::ShortTlvValue {
        tag: tlv.tag.raw(),
        need: 1,
        have,
    };
    let (byte, _rest) = tlv.value.split_first_chunk::<1>().ok_or(error)?;
    Ok(byte[0])
}

/// Reads a 2-octet typed TLV value.
///
/// # Errors
///
/// Returns [`DecodeError::ShortTlvValue`] on a tag or width mismatch.
#[inline]
fn typed_u16(tlv: &Tlv, tag: KnownTag) -> Result<u16, DecodeError> {
    if tlv.tag != TlvTag::Known(tag) || tlv.value.len() != 2 {
        return Err(DecodeError::ShortTlvValue {
            tag: tlv.tag.raw(),
            need: 2,
            have: tlv.value.len(),
        });
    }
    let have: usize = tlv.value.len();
    let error = DecodeError::ShortTlvValue {
        tag: tlv.tag.raw(),
        need: 2,
        have,
    };
    let (head, _rest) = tlv.value.split_first_chunk::<2>().ok_or(error)?;
    Ok(u16::from_be_bytes(*head))
}

/// Decodes the TLV stream that follows the standard fields of a PDU body
/// (§R4.4). A TLV length exceeding the remaining body is
/// [`DecodeError::InvalidTlvLength`].
///
/// # Errors
///
/// Propagates [`DecodeError::InvalidTlvLength`] and [`DecodeError::ShortHeader`]
/// from the cursor reads.
#[inline]
pub fn decode_tlvs(reader: &mut Reader<'_>) -> Result<Vec<Tlv>, DecodeError> {
    let mut tlvs = Vec::new();
    while !reader.is_empty() {
        let offset: usize = reader.remaining().len();
        let tag = TlvTag::from_raw(reader.u16()?);
        let length = reader.u16()?;
        let have = reader.remaining().len();
        if usize::from(length) > have {
            return Err(DecodeError::InvalidTlvLength {
                length: u32::from(length),
                offset,
                have,
                detail: "length exceeds the remaining body",
            });
        }
        let value = reader.bytes(usize::from(length))?;
        tlvs.push(Tlv { tag, value });
    }
    Ok(tlvs)
}

/// Reads what a refused request (`command_status != 0`) is answered with.
///
/// Usually there is no body, but some peers always send one, for example a
/// single NUL for the empty `message_id`. The receiver ignores such a body
/// (S5 section 3.2.1.3): it must never hide the status. Only a body that
/// consists of TLVs is read.
#[must_use]
#[inline]
pub(crate) fn decode_refused_body(reader: &mut Reader<'_>) -> Vec<Tlv> {
    decode_tlvs(reader).unwrap_or_default()
}

/// Appends one TLV (tag, length, value) to `writer`.
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLong`] when the value cannot be represented
/// as a 2-octet TLV length (S5 section 4.8.1).
#[inline]
pub fn encode_tlv(writer: &mut Writer<'_>, tlv: &Tlv) -> Result<(), EncodeError> {
    let length: u16 = match u16::try_from(tlv.value.len()) {
        Ok(length) => length,
        Err(_) => {
            return Err(EncodeError::TlvValueTooLarge(
                tlv.value.len().try_into().unwrap_or(u32::MAX),
            ));
        }
    };
    writer.u16(tlv.tag.raw());
    writer.u16(length);
    writer.raw(&tlv.value);
    Ok(())
}

/// Appends a TLV stream to `writer`, in order (§R4.4).
///
/// # Errors
///
/// Propagates [`encode_tlv`] errors.
#[inline]
pub fn encode_tlvs(writer: &mut Writer<'_>, tlvs: &[Tlv]) -> Result<(), EncodeError> {
    for tlv in tlvs {
        encode_tlv(writer, tlv)?;
    }
    Ok(())
}

/// Builds a [`BytesMut`] fragment of one TLV (used by tests and callers that
/// assemble TLVs outside a frame).
#[must_use]
#[inline]
pub fn tlv_to_bytes(tlv: &Tlv) -> BytesMut {
    let mut out = BytesMut::new();
    let mut writer = Writer::new(&mut out);
    let result: Result<(), EncodeError> = encode_tlv(&mut writer, tlv);
    debug_assert!(result.is_ok(), "a TLV built by tlv_to_bytes always fits");
    out
}
