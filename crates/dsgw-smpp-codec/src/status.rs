//! SMPP `command_status` values (§R4.3, S5 section 4.7.6 Table 4-45).

/// The `command_status` values defined by SMPP v5.0, transcribed from
/// S5 section 4.7.6 (Table 4-45).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KnownStatus {
    /// `ESME_ROK`, `0x0000_0000`: no error.
    EsmeRok,
    /// `ESME_RINVMSGLEN`, `0x0000_0001`: message length is invalid.
    EsmeRinvMsgLen,
    /// `ESME_RINVCMDLEN`, `0x0000_0002`: command length is invalid.
    EsmeRinvCmdLen,
    /// `ESME_RINVCMDID`, `0x0000_0003`: invalid command id.
    EsmeRinvCmdId,
    /// `ESME_RINVBNDSTS`, `0x0000_0004`: incorrect BIND status for command.
    EsmeRinvBndSts,
    /// `ESME_RALYBND`, `0x0000_0005`: ESME already in bound state.
    EsmeRalyBnd,
    /// `ESME_RINVPRTFLG`, `0x0000_0006`: invalid priority flag.
    EsmeRinvPrtFlg,
    /// `ESME_RINVREGDLVFLG`, `0x0000_0007`: invalid registered delivery flag.
    EsmeRinvRegDlvFlg,
    /// `ESME_RSYSERR`, `0x0000_0008`: system error.
    EsmeRsysErr,
    /// `ESME_RINVSRCADR`, `0x0000_000A`: invalid source address.
    EsmeRinvSrcAdr,
    /// `ESME_RINVDSTADR`, `0x0000_000B`: invalid destination address.
    EsmeRinvDstAdr,
    /// `ESME_RINVMSGID`, `0x0000_000C`: message id is invalid.
    EsmeRinvMsgId,
    /// `ESME_RBINDFAIL`, `0x0000_000D`: bind failed.
    EsmeRbindFail,
    /// `ESME_RINVPASWD`, `0x0000_000E`: invalid password.
    EsmeRinvPaswd,
    /// `ESME_RINVSYSID`, `0x0000_000F`: invalid system id.
    EsmeRinvSysId,
    /// `ESME_RCANCELFAIL`, `0x0000_0011`: cancel SM failed.
    EsmeRcancelFail,
    /// `ESME_RREPLACEFAIL`, `0x0000_0013`: replace SM failed.
    EsmeRreplaceFail,
    /// `ESME_RMSGQFUL`, `0x0000_0014`: message queue full.
    EsmeRmsgQful,
    /// `ESME_RINVSERTYP`, `0x0000_0015`: invalid service type.
    EsmeRinvSertyP,
    /// `ESME_RINVNUMDESTS`, `0x0000_0033`: invalid number of destinations.
    EsmeRinvNumDests,
    /// `ESME_RINVDLNAME`, `0x0000_0034`: invalid distribution list name.
    EsmeRinvDlName,
    /// `ESME_RINVDESTFLAG`, `0x0000_0040`: destination flag is invalid.
    EsmeRinvDestFlag,
    /// `ESME_RINVSUBREP`, `0x0000_0042`: submit with replace unsupported.
    EsmeRinvSubRep,
    /// `ESME_RINVESMCLASS`, `0x0000_0043`: invalid `esm_class` field data.
    EsmeRinvEsmClass,
    /// `ESME_RCNTSUBDL`, `0x0000_0044`: cannot submit to distribution list.
    EsmeRcntSubDl,
    /// `ESME_RSUBMITFAIL`, `0x0000_0045`: submission operation failed.
    EsmeRsubmitFail,
    /// `ESME_RINVSRCTON`, `0x0000_0048`: invalid source address TON.
    EsmeRinvSrcTon,
    /// `ESME_RINVSRCNPI`, `0x0000_0049`: invalid source address NPI.
    EsmeRinvSrcNpi,
    /// `ESME_RINVDSTTON`, `0x0000_0050`: invalid destination address TON.
    EsmeRinvDstTon,
    /// `ESME_RINVDSTNPI`, `0x0000_0051`: invalid destination address NPI.
    EsmeRinvDstNpi,
    /// `ESME_RINVSYSTYP`, `0x0000_0053`: invalid `system_type` field.
    EsmeRinvSysTyp,
    /// `ESME_RINVREPFLAG`, `0x0000_0054`: invalid replace-if-present flag.
    EsmeRinvRepFlag,
    /// `ESME_RINVNUMMSGS`, `0x0000_0055`: invalid number of messages.
    EsmeRinvNumMsgs,
    /// `ESME_RTHROTTLED`, `0x0000_0058`: throttling error.
    EsmeRthrottled,
    /// `ESME_RINVSCHED`, `0x0000_0061`: invalid scheduled delivery time.
    EsmeRinvSched,
    /// `ESME_RINVEXPIRY`, `0x0000_0062`: invalid message validity period.
    EsmeRinvExpiry,
    /// `ESME_RINVDFTMSGID`, `0x0000_0063`: predefined message id is invalid.
    EsmeRinvDftMsgId,
    /// `ESME_RX_T_APPN`, `0x0000_0064`: receiver temporary app error.
    EsmeRxTAppn,
    /// `ESME_RX_P_APPN`, `0x0000_0065`: receiver permanent app error.
    EsmeRxPAppn,
    /// `ESME_RX_R_APPN`, `0x0000_0066`: receiver reject message error.
    EsmeRxRAppn,
    /// `ESME_RQUERYFAIL`, `0x0000_0067`: query SM request failed.
    EsmeRqueryFail,
    /// `ESME_RINVTLVSTREAM`, `0x0000_00C0`: error in the optional part.
    EsmeRinvTlvStream,
    /// `ESME_RTLVNOTALLWD`, `0x0000_00C1`: TLV not allowed.
    EsmeRtlvNotAllwd,
    /// `ESME_RINVTLVLEN`, `0x0000_00C2`: invalid parameter length.
    EsmeRinvTlvLen,
    /// `ESME_RMISSINGTLV`, `0x0000_00C3`: expected TLV missing.
    EsmeRmissingTlv,
    /// `ESME_RINVTLVVAL`, `0x0000_00C4`: invalid TLV value.
    EsmeRinvTlvVal,
    /// `ESME_RDELIVERYFAILURE`, `0x0000_00FE`: transaction delivery failure.
    EsmeRdeliveryFailure,
    /// `ESME_RUNKNOWNERR`, `0x0000_00FF`: unknown error.
    EsmeRunKnownErr,
    /// `ESME_RSERTYPUNAUTH`, `0x0000_0100`: not authorised for service type.
    EsmeRsertyPunauth,
    /// `ESME_RPROHIBITED`, `0x0000_0101`: operation prohibited.
    EsmeRprohibited,
    /// `ESME_RSERTYPUNAVAIL`, `0x0000_0102`: service type unavailable.
    EsmeRsertyPunavail,
    /// `ESME_RSERTYPDENIED`, `0x0000_0103`: service type denied.
    EsmeRsertyPdenied,
    /// `ESME_RINVDCS`, `0x0000_0104`: invalid data coding scheme.
    EsmeRinvDcs,
    /// `ESME_RINVSRCADDRSUBUNIT`, `0x0000_0105`: source address sub unit invalid.
    EsmeRinvSrcAddrSubunit,
    /// `ESME_RINVDSTADDRSUBUNIT`, `0x0000_0106`: destination address sub unit invalid.
    EsmeRinvDstAddrSubunit,
    /// `ESME_RINVBCASTFREQINT`, `0x0000_0107`: broadcast frequency interval invalid.
    EsmeRinvBcastFreqInt,
    /// `ESME_RINVBCASTALIAS_NAME`, `0x0000_0108`: broadcast alias name invalid.
    EsmeRinvBcastAliasName,
    /// `ESME_RINVBCASTAREAFMT`, `0x0000_0109`: broadcast area format invalid.
    EsmeRinvBcastAreaFmt,
    /// `ESME_RINVNUMBCAST_AREAS`, `0x0000_010A`: number of broadcast areas invalid.
    EsmeRinvNumBcastAreas,
    /// `ESME_RINVBCASTCNTTYPE`, `0x0000_010B`: broadcast content type invalid.
    EsmeRinvBcastCntType,
    /// `ESME_RINVBCASTMSGCLASS`, `0x0000_010C`: broadcast message class invalid.
    EsmeRinvBcastMsgClass,
    /// `ESME_RBCASTFAIL`, `0x0000_010D`: `broadcast_sm` operation failed.
    EsmeRbcastFail,
    /// `ESME_RBCASTQUERYFAIL`, `0x0000_010E`: `query_broadcast_sm` failed.
    EsmeRbcastQueryFail,
    /// `ESME_RBCASTCANCELFAIL`, `0x0000_010F`: `cancel_broadcast_sm` failed.
    EsmeRbcastCancelFail,
    /// `ESME_RINVBCAST_REP`, `0x0000_0110`: repeated broadcasts count invalid.
    EsmeRinvBcastRep,
    /// `ESME_RINVBCASTSRVGRP`, `0x0000_0111`: broadcast service group invalid.
    EsmeRinvBcastSrvGrp,
    /// `ESME_RINVBCASTCHANIND`, `0x0000_0112`: broadcast channel indicator invalid.
    EsmeRinvBcastChanInd,
}

impl KnownStatus {
    /// The raw `command_status` value of this status.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u32 {
        match self {
            Self::EsmeRok => 0x0000_0000,
            Self::EsmeRinvMsgLen => 0x0000_0001,
            Self::EsmeRinvCmdLen => 0x0000_0002,
            Self::EsmeRinvCmdId => 0x0000_0003,
            Self::EsmeRinvBndSts => 0x0000_0004,
            Self::EsmeRalyBnd => 0x0000_0005,
            Self::EsmeRinvPrtFlg => 0x0000_0006,
            Self::EsmeRinvRegDlvFlg => 0x0000_0007,
            Self::EsmeRsysErr => 0x0000_0008,
            Self::EsmeRinvSrcAdr => 0x0000_000A,
            Self::EsmeRinvDstAdr => 0x0000_000B,
            Self::EsmeRinvMsgId => 0x0000_000C,
            Self::EsmeRbindFail => 0x0000_000D,
            Self::EsmeRinvPaswd => 0x0000_000E,
            Self::EsmeRinvSysId => 0x0000_000F,
            Self::EsmeRcancelFail => 0x0000_0011,
            Self::EsmeRreplaceFail => 0x0000_0013,
            Self::EsmeRmsgQful => 0x0000_0014,
            Self::EsmeRinvSertyP => 0x0000_0015,
            Self::EsmeRinvNumDests => 0x0000_0033,
            Self::EsmeRinvDlName => 0x0000_0034,
            Self::EsmeRinvDestFlag => 0x0000_0040,
            Self::EsmeRinvSubRep => 0x0000_0042,
            Self::EsmeRinvEsmClass => 0x0000_0043,
            Self::EsmeRcntSubDl => 0x0000_0044,
            Self::EsmeRsubmitFail => 0x0000_0045,
            Self::EsmeRinvSrcTon => 0x0000_0048,
            Self::EsmeRinvSrcNpi => 0x0000_0049,
            Self::EsmeRinvDstTon => 0x0000_0050,
            Self::EsmeRinvDstNpi => 0x0000_0051,
            Self::EsmeRinvSysTyp => 0x0000_0053,
            Self::EsmeRinvRepFlag => 0x0000_0054,
            Self::EsmeRinvNumMsgs => 0x0000_0055,
            Self::EsmeRthrottled => 0x0000_0058,
            Self::EsmeRinvSched => 0x0000_0061,
            Self::EsmeRinvExpiry => 0x0000_0062,
            Self::EsmeRinvDftMsgId => 0x0000_0063,
            Self::EsmeRxTAppn => 0x0000_0064,
            Self::EsmeRxPAppn => 0x0000_0065,
            Self::EsmeRxRAppn => 0x0000_0066,
            Self::EsmeRqueryFail => 0x0000_0067,
            Self::EsmeRinvTlvStream => 0x0000_00C0,
            Self::EsmeRtlvNotAllwd => 0x0000_00C1,
            Self::EsmeRinvTlvLen => 0x0000_00C2,
            Self::EsmeRmissingTlv => 0x0000_00C3,
            Self::EsmeRinvTlvVal => 0x0000_00C4,
            Self::EsmeRdeliveryFailure => 0x0000_00FE,
            Self::EsmeRunKnownErr => 0x0000_00FF,
            Self::EsmeRsertyPunauth => 0x0000_0100,
            Self::EsmeRprohibited => 0x0000_0101,
            Self::EsmeRsertyPunavail => 0x0000_0102,
            Self::EsmeRsertyPdenied => 0x0000_0103,
            Self::EsmeRinvDcs => 0x0000_0104,
            Self::EsmeRinvSrcAddrSubunit => 0x0000_0105,
            Self::EsmeRinvDstAddrSubunit => 0x0000_0106,
            Self::EsmeRinvBcastFreqInt => 0x0000_0107,
            Self::EsmeRinvBcastAliasName => 0x0000_0108,
            Self::EsmeRinvBcastAreaFmt => 0x0000_0109,
            Self::EsmeRinvNumBcastAreas => 0x0000_010A,
            Self::EsmeRinvBcastCntType => 0x0000_010B,
            Self::EsmeRinvBcastMsgClass => 0x0000_010C,
            Self::EsmeRbcastFail => 0x0000_010D,
            Self::EsmeRbcastQueryFail => 0x0000_010E,
            Self::EsmeRbcastCancelFail => 0x0000_010F,
            Self::EsmeRinvBcastRep => 0x0000_0110,
            Self::EsmeRinvBcastSrvGrp => 0x0000_0111,
            Self::EsmeRinvBcastChanInd => 0x0000_0112,
        }
    }

    /// Maps a raw `command_status` onto a known status.
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0x0000_0000 => Some(Self::EsmeRok),
            0x0000_0001 => Some(Self::EsmeRinvMsgLen),
            0x0000_0002 => Some(Self::EsmeRinvCmdLen),
            0x0000_0003 => Some(Self::EsmeRinvCmdId),
            0x0000_0004 => Some(Self::EsmeRinvBndSts),
            0x0000_0005 => Some(Self::EsmeRalyBnd),
            0x0000_0006 => Some(Self::EsmeRinvPrtFlg),
            0x0000_0007 => Some(Self::EsmeRinvRegDlvFlg),
            0x0000_0008 => Some(Self::EsmeRsysErr),
            0x0000_000A => Some(Self::EsmeRinvSrcAdr),
            0x0000_000B => Some(Self::EsmeRinvDstAdr),
            0x0000_000C => Some(Self::EsmeRinvMsgId),
            0x0000_000D => Some(Self::EsmeRbindFail),
            0x0000_000E => Some(Self::EsmeRinvPaswd),
            0x0000_000F => Some(Self::EsmeRinvSysId),
            0x0000_0011 => Some(Self::EsmeRcancelFail),
            0x0000_0013 => Some(Self::EsmeRreplaceFail),
            0x0000_0014 => Some(Self::EsmeRmsgQful),
            0x0000_0015 => Some(Self::EsmeRinvSertyP),
            0x0000_0033 => Some(Self::EsmeRinvNumDests),
            0x0000_0034 => Some(Self::EsmeRinvDlName),
            0x0000_0040 => Some(Self::EsmeRinvDestFlag),
            0x0000_0042 => Some(Self::EsmeRinvSubRep),
            0x0000_0043 => Some(Self::EsmeRinvEsmClass),
            0x0000_0044 => Some(Self::EsmeRcntSubDl),
            0x0000_0045 => Some(Self::EsmeRsubmitFail),
            0x0000_0048 => Some(Self::EsmeRinvSrcTon),
            0x0000_0049 => Some(Self::EsmeRinvSrcNpi),
            0x0000_0050 => Some(Self::EsmeRinvDstTon),
            0x0000_0051 => Some(Self::EsmeRinvDstNpi),
            0x0000_0053 => Some(Self::EsmeRinvSysTyp),
            0x0000_0054 => Some(Self::EsmeRinvRepFlag),
            0x0000_0055 => Some(Self::EsmeRinvNumMsgs),
            0x0000_0058 => Some(Self::EsmeRthrottled),
            0x0000_0061 => Some(Self::EsmeRinvSched),
            0x0000_0062 => Some(Self::EsmeRinvExpiry),
            0x0000_0063 => Some(Self::EsmeRinvDftMsgId),
            0x0000_0064 => Some(Self::EsmeRxTAppn),
            0x0000_0065 => Some(Self::EsmeRxPAppn),
            0x0000_0066 => Some(Self::EsmeRxRAppn),
            0x0000_0067 => Some(Self::EsmeRqueryFail),
            0x0000_00C0 => Some(Self::EsmeRinvTlvStream),
            0x0000_00C1 => Some(Self::EsmeRtlvNotAllwd),
            0x0000_00C2 => Some(Self::EsmeRinvTlvLen),
            0x0000_00C3 => Some(Self::EsmeRmissingTlv),
            0x0000_00C4 => Some(Self::EsmeRinvTlvVal),
            0x0000_00FE => Some(Self::EsmeRdeliveryFailure),
            0x0000_00FF => Some(Self::EsmeRunKnownErr),
            0x0000_0100 => Some(Self::EsmeRsertyPunauth),
            0x0000_0101 => Some(Self::EsmeRprohibited),
            0x0000_0102 => Some(Self::EsmeRsertyPunavail),
            0x0000_0103 => Some(Self::EsmeRsertyPdenied),
            0x0000_0104 => Some(Self::EsmeRinvDcs),
            0x0000_0105 => Some(Self::EsmeRinvSrcAddrSubunit),
            0x0000_0106 => Some(Self::EsmeRinvDstAddrSubunit),
            0x0000_0107 => Some(Self::EsmeRinvBcastFreqInt),
            0x0000_0108 => Some(Self::EsmeRinvBcastAliasName),
            0x0000_0109 => Some(Self::EsmeRinvBcastAreaFmt),
            0x0000_010A => Some(Self::EsmeRinvNumBcastAreas),
            0x0000_010B => Some(Self::EsmeRinvBcastCntType),
            0x0000_010C => Some(Self::EsmeRinvBcastMsgClass),
            0x0000_010D => Some(Self::EsmeRbcastFail),
            0x0000_010E => Some(Self::EsmeRbcastQueryFail),
            0x0000_010F => Some(Self::EsmeRbcastCancelFail),
            0x0000_0110 => Some(Self::EsmeRinvBcastRep),
            0x0000_0111 => Some(Self::EsmeRinvBcastSrvGrp),
            0x0000_0112 => Some(Self::EsmeRinvBcastChanInd),
            _ => None,
        }
    }
}

/// A `command_status` from the wire: known statuses stay typed, everything
/// else (including the vendor range `0x0000_0400..=0x0000_04FF`) keeps its
/// raw value (§R4.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
#[expect(
    variant_size_differences,
    reason = "the Other(u32) variant preserves any vendor command value verbatim; the size gap is inherent to the superset design"
)]
pub enum CommandStatus {
    /// A `command_status` defined by SMPP v5.0.
    Known(KnownStatus),
    /// A vendor or future status, preserved verbatim.
    Other(u32),
}

/// The raw value of a [`CommandStatus`].
#[must_use]
#[inline]
pub const fn command_status_raw(status: CommandStatus) -> u32 {
    status.raw()
}

impl CommandStatus {
    /// Maps a raw `command_status` onto a [`CommandStatus`].
    #[must_use]
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        match KnownStatus::from_raw(raw) {
            Some(status) => Self::Known(status),
            None => Self::Other(raw),
        }
    }

    /// The raw `command_status` value.
    #[must_use]
    #[inline]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Known(status) => status.raw(),
            Self::Other(raw) => raw,
        }
    }
}
