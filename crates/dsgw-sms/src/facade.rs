//! The public facade of the SMS text-model crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    address::{Address, AddressError, MaskedNumber, MsisdnE164, normalize_national_8},
    gsm7::{
        BASIC_TABLE, ESCAPE_SEPTET, char_to_septet, decode_unpacked, encodable, encode_unpacked,
        extension_septet_to_char, is_char_encodable, is_extension_char, pack, septet_len, unpack,
    },
    reassembly::{AddOutcome, Partial, PartsKey, PartsSet},
    receipt::{MessageState, Receipt, ReceiptState, parse_receipt_text},
    render::{TELEGRAM_MAX_UNITS, sanitize_for_telegram, split_for_telegram},
    segment::{
        ConcatMode, DEFAULT_MAX_SEGMENTS, Encoding, Segment, SegmentError, capacity_for,
        plan_segments,
    },
    text::SmsText,
    ucs2::{
        Ucs2Error, decode_ia5, decode_latin1, decode_lossy_for_display, decode_utf16be,
        encode_utf16be,
    },
    udh::{
        ConcatElement, ConcatRef, IEI_CONCAT_8BIT, IEI_CONCAT_16BIT, Udh, UdhError, build, encode,
        encode_with_length, parse,
    },
};
