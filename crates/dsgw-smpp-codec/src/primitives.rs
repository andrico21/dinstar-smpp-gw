//! SMPP wire primitives: the reader cursor, C-Octet strings and fixed-length
//! octet strings (§R4.6).

use bytes::{BufMut as _, Bytes, BytesMut};

use crate::error::{DecodeError, EncodeError};

/// A forward cursor over the bytes of a PDU frame.
///
/// All reads are big-endian and bounds-checked through
/// `split_first_chunk`/`split_at_checked`; nothing is ever indexed.
#[derive(Clone, Debug)]
pub struct Reader<'buf> {
    /// The unconsumed bytes of the frame.
    buf: &'buf [u8],
}

impl<'buf> Reader<'buf> {
    /// Creates a reader over `buf`.
    #[must_use]
    #[inline]
    pub const fn new(buf: &'buf [u8]) -> Self {
        Self { buf }
    }

    /// The bytes not yet consumed.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> &'buf [u8] {
        self.buf
    }

    /// Whether the cursor is at the end of the buffer.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Reads one big-endian `u32` (S5 sections 4.7.4-4.7.6, 4.7.24).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortHeader`] when fewer than 4 octets remain.
    #[inline]
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        let have: u32 = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        let (head, rest) = self
            .buf
            .split_first_chunk::<4>()
            .ok_or(DecodeError::ShortHeader { need: 4, have })?;
        self.buf = rest;
        Ok(u32::from_be_bytes(*head))
    }

    /// Reads one big-endian `u16` (S5 sections 4.7.2-4.7.3, TLV headers).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortHeader`] when fewer than 2 octets remain.
    #[inline]
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        let have: u32 = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        let (head, rest) = self
            .buf
            .split_first_chunk::<2>()
            .ok_or(DecodeError::ShortHeader { need: 2, have })?;
        self.buf = rest;
        Ok(u16::from_be_bytes(*head))
    }

    /// Reads one `u8` (S5 sections 4.7.1, 4.7.8-4.7.10).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortHeader`] when no octet remains.
    #[inline]
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        let (head, rest) = self
            .buf
            .split_first_chunk::<1>()
            .ok_or(DecodeError::ShortHeader { need: 1, have: 0 })?;
        self.buf = rest;
        Ok(head[0])
    }

    /// Reads `n` octets as a zero-copy [`Bytes`] view.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortOctets`] when fewer than `n` octets remain.
    #[inline]
    pub fn bytes(&mut self, n: usize) -> Result<Bytes, DecodeError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError::ShortOctets {
                field: "octets",
                need: n,
                have: self.buf.len(),
            })?;
        self.buf = rest;
        Ok(Bytes::copy_from_slice(head))
    }

    /// Reads a C-Octet string: at most `max` octets **including** the NUL
    /// terminator (§R4.6). The returned [`Bytes`] excludes the NUL.
    ///
    /// The search window is the first `max` octets of the buffer, or the
    /// whole buffer when it is shorter: a field that ends the PDU body is
    /// not an error.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::COctetOverflow`] when no NUL appears within
    /// the search window.
    #[inline]
    pub fn c_octet_string(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<Bytes, DecodeError> {
        let window: &[u8] = self.buf.get(..max).unwrap_or(self.buf);
        let nul = window
            .iter()
            .position(|byte| *byte == 0_u8)
            .ok_or(DecodeError::COctetOverflow { field, max })?;
        let (value, after_value) = window.split_at(nul);
        let (_nul_byte, _after_nul_window) = after_value
            .split_first_chunk::<1>()
            .ok_or(DecodeError::COctetOverflow { field, max })?;
        // Advance the real buffer past the value and its NUL: the window may
        // be shorter than the buffer, so the window remainder is not the
        // buffer remainder.
        let (_consumed, rest) = self
            .buf
            .split_at_checked(value.len().saturating_add(1))
            .ok_or(DecodeError::COctetOverflow { field, max })?;
        self.buf = rest;
        Ok(Bytes::copy_from_slice(value))
    }

    /// Reads a fixed-length octet string of exactly `n` octets (S5 section
    /// 3.2.1.5, Octet-String).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::ShortOctets`] when fewer than `n` octets remain.
    #[inline]
    pub fn octets(&mut self, n: usize, field: &'static str) -> Result<Bytes, DecodeError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError::ShortOctets {
                field,
                need: n,
                have: self.buf.len(),
            })?;
        self.buf = rest;
        Ok(Bytes::copy_from_slice(head))
    }
}

/// A backward cursor appending SMPP wire primitives to a [`BytesMut`].
///
/// The mirror of [`Reader`]: C-Octet strings are written value-plus-NUL and
/// fixed-length octet strings are zero-padded; neither ever truncates.
#[derive(Debug)]
pub struct Writer<'buf> {
    /// The buffer every primitive is appended to.
    out: &'buf mut BytesMut,
}

impl<'buf> Writer<'buf> {
    /// Creates a writer appending to `out`.
    #[must_use]
    #[inline]
    pub const fn new(out: &'buf mut BytesMut) -> Self {
        Self { out }
    }

    /// Appends one big-endian `u32`.
    #[inline]
    pub fn u32(&mut self, value: u32) {
        self.out.put_u32(value);
    }

    /// Appends one big-endian `u16`.
    #[inline]
    pub fn u16(&mut self, value: u16) {
        self.out.put_u16(value);
    }

    /// Appends one `u8`.
    #[inline]
    pub fn u8(&mut self, value: u8) {
        self.out.put_u8(value);
    }

    /// Appends a C-Octet string: the value bytes plus the NUL terminator.
    /// The caller must have checked the total against the field maximum
    /// (§R4.6).
    #[inline]
    pub fn c_octet_string(&mut self, value: &[u8]) {
        self.out.put_slice(value);
        self.out.put_u8(0_u8);
    }

    /// Appends a fixed-length octet string, zero-padded to `n` octets.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::FieldTooLong`] when `value` is longer than `n`;
    /// nothing is written in that case.
    #[inline]
    pub fn octets(
        &mut self,
        value: &[u8],
        n: usize,
        field: &'static str,
    ) -> Result<(), EncodeError> {
        if value.len() > n {
            return Err(EncodeError::FieldTooLong {
                field,
                have: value.len(),
                max: n,
            });
        }
        self.out.put_slice(value);
        let padding: usize = n.saturating_sub(value.len());
        self.out.put_bytes(0_u8, padding);
        Ok(())
    }

    /// Appends raw octets (TLV values and the like).
    #[inline]
    pub fn raw(&mut self, value: &[u8]) {
        self.out.put_slice(value);
    }
}
