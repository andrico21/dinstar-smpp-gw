//! Random values for the PDUs that the daemon itself never sends: what is
//! written is read back unchanged.

use bytes::{Bytes, BytesMut};
use proptest::{prelude::*, test_runner::TestCaseResult};

use super::{arb_c_octet, arb_tlvs, broadcast_mandatory_tlvs, raw_command_id_of, session_command};
use crate::pdu::{
    BroadcastSm, BroadcastSmResponse, CancelBroadcastSm, CancelSm, EncodeOptions, Pdu,
    QueryBroadcastSm, QueryBroadcastSmResponse, QuerySm, QuerySmResponse, ReplaceSm, decode_pdu,
    encode_pdu,
};

/// Writes `pdu`, reads it and compares both.
fn assert_same(pdu: &Pdu) -> TestCaseResult {
    let command = session_command(raw_command_id_of(pdu), pdu.clone());
    let mut out = BytesMut::new();
    encode_pdu(&command, &mut out, EncodeOptions::tlvs())?;
    prop_assert_eq!(&decode_pdu(&out, 66_560)?.pdu, pdu);
    Ok(())
}

proptest! {
    /// `query_sm`.
    #[test]
    fn any_query_sm(
        message_id in arb_c_octet(65),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
    ) {
        assert_same(&Pdu::QuerySm(QuerySm {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
        }))?;
    }

    /// `query_sm_resp`.
    #[test]
    fn any_query_sm_resp(
        message_id in arb_c_octet(65),
        final_date in arb_c_octet(17),
        message_state in any::<u8>(),
        error_code in any::<u8>(),
    ) {
        assert_same(&Pdu::QuerySmResp(QuerySmResponse {
            message_id,
            final_date,
            message_state,
            error_code,
        }))?;
    }

    /// `cancel_sm`.
    #[test]
    fn any_cancel_sm(
        service_type in arb_c_octet(6),
        message_id in arb_c_octet(65),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
        dest_addr_ton in any::<u8>(),
        dest_addr_npi in any::<u8>(),
        destination_addr in arb_c_octet(21),
    ) {
        assert_same(&Pdu::CancelSm(CancelSm {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
        }))?;
    }

    /// `replace_sm`, with a text of any octets.
    #[test]
    fn any_replace_sm(
        message_id in arb_c_octet(65),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
        schedule_delivery_time in arb_c_octet(17),
        validity_period in arb_c_octet(17),
        registered_delivery in any::<u8>(),
        sm_default_msg_id in any::<u8>(),
        text in prop::collection::vec(any::<u8>(), 0..=255),
        tlvs in arb_tlvs(),
    ) {
        assert_same(&Pdu::ReplaceSm(ReplaceSm {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            sm_default_msg_id,
            sm_length: u8::try_from(text.len())?,
            short_message: Bytes::from(text),
            tlvs,
        }))?;
    }

    /// `broadcast_sm`: the mandatory TLVs and any others behind them.
    #[test]
    fn any_broadcast_sm(
        service_type in arb_c_octet(6),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
        message_id in arb_c_octet(65),
        priority_flag in any::<u8>(),
        schedule_delivery_time in arb_c_octet(17),
        validity_period in arb_c_octet(17),
        replace_if_present_flag in any::<u8>(),
        data_coding in any::<u8>(),
        sm_default_msg_id in any::<u8>(),
        more in arb_tlvs(),
    ) {
        let mut tlvs = broadcast_mandatory_tlvs();
        tlvs.extend(more);
        assert_same(&Pdu::BroadcastSm(BroadcastSm {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            message_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            tlvs,
        }))?;
    }

    /// `broadcast_sm_resp`.
    #[test]
    fn any_broadcast_sm_resp(
        message_id in arb_c_octet(65),
        tlvs in arb_tlvs(),
    ) {
        assert_same(&Pdu::BroadcastSmResp(BroadcastSmResponse {
            message_id,
            tlvs,
        }))?;
    }

    /// `query_broadcast_sm`.
    #[test]
    fn any_query_broadcast_sm(
        message_id in arb_c_octet(65),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
        tlvs in arb_tlvs(),
    ) {
        assert_same(&Pdu::QueryBroadcastSm(QueryBroadcastSm {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        }))?;
    }

    /// `query_broadcast_sm_resp`.
    #[test]
    fn any_query_broadcast_sm_resp(
        message_id in arb_c_octet(65),
        tlvs in arb_tlvs(),
    ) {
        assert_same(&Pdu::QueryBroadcastSmResp(QueryBroadcastSmResponse {
            message_id,
            tlvs,
        }))?;
    }

    /// `cancel_broadcast_sm`.
    #[test]
    fn any_cancel_broadcast_sm(
        service_type in arb_c_octet(6),
        message_id in arb_c_octet(65),
        source_addr_ton in any::<u8>(),
        source_addr_npi in any::<u8>(),
        source_addr in arb_c_octet(21),
        tlvs in arb_tlvs(),
    ) {
        assert_same(&Pdu::CancelBroadcastSm(CancelBroadcastSm {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs,
        }))?;
    }
}
