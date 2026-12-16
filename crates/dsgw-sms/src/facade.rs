//! The public facade of the SMS text-model crate.
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    gsm7::{
        BASIC_TABLE, ESCAPE_SEPTET, char_to_septet, decode_unpacked, encodable, encode_unpacked,
        extension_septet_to_char, is_char_encodable, is_extension_char, pack, septet_len, unpack,
    },
    reassembly::{AddOutcome, Partial, PartsKey, PartsSet},
    segment::{
        ConcatMode, DEFAULT_MAX_SEGMENTS, Encoding, Segment, SegmentError, capacity_for,
        plan_segments,
    },
    ucs2::{
        Ucs2Error, decode_ia5, decode_latin1, decode_lossy_for_display, decode_utf16be,
        encode_utf16be,
    },
    udh::{
        ConcatElement, ConcatRef, IEI_CONCAT_8BIT, IEI_CONCAT_16BIT, Udh, UdhError, build, encode,
        parse,
    },
};
