// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small helpers shared by the parsers: bounds-checked little-endian readers
//! and UTF-16 decoding, plus the crate error type.

use core::fmt;

/// Error type for all parsers in this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChilyError {
    /// Input buffer ended before the requested field.
    Truncated,
    /// Structurally inconsistent data.
    InvalidData,
    /// A magic number or signature did not match.
    BadMagic,
    /// A structure contains an out-of-range offset, index or size.
    BadOffset,
    /// A checksum (hive, PE checksum, XOR hash) failed.
    BadChecksum,
    /// The data is structurally valid but not supported by this implementation.
    Unsupported,
    /// A registry cell is free, invalid, or of the wrong type for the operation.
    BadCell,
    /// Key or value not found.
    NotFound,
    /// String is not valid UTF-16 for the requested operation.
    BadString,
    /// PE image has an inconsistent header/section layout.
    BadPeImage,
    /// Caller-provided output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for ChilyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ChilyError::Truncated => "input truncated",
            ChilyError::InvalidData => "invalid data",
            ChilyError::BadMagic => "bad magic",
            ChilyError::BadOffset => "bad offset",
            ChilyError::BadChecksum => "bad checksum",
            ChilyError::Unsupported => "unsupported",
            ChilyError::BadCell => "bad registry cell",
            ChilyError::NotFound => "not found",
            ChilyError::BadString => "bad string",
            ChilyError::BadPeImage => "bad PE image",
            ChilyError::BufferTooSmall => "buffer too small",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ChilyError {}

/// Bounds-checked little-endian reader over a byte slice.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    #[inline]
    pub fn skip(&mut self, n: usize) -> Result<(), ChilyError> {
        if self.remaining() < n {
            return Err(ChilyError::Truncated);
        }
        self.pos += n;
        Ok(())
    }

    #[inline]
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], ChilyError> {
        if self.remaining() < n {
            return Err(ChilyError::Truncated);
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    #[inline]
    pub fn u8(&mut self) -> Result<u8, ChilyError> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    pub fn u16(&mut self) -> Result<u16, ChilyError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn u32(&mut self) -> Result<u32, ChilyError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn i32(&mut self) -> Result<i32, ChilyError> {
        Ok(self.u32()? as i32)
    }

    #[inline]
    pub fn u64(&mut self) -> Result<u64, ChilyError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Peek a u32 at the current position without consuming it.
    #[inline]
    pub fn peek_u32(&self) -> Result<u32, ChilyError> {
        if self.remaining() < 4 {
            return Err(ChilyError::Truncated);
        }
        let b = &self.data[self.pos..self.pos + 4];
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Read a fixed-size array.
    #[inline]
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], ChilyError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }
}

/// Read a little-endian u16 at an absolute offset of a slice.
#[inline]
pub fn read_u16(data: &[u8], off: usize) -> Result<u16, ChilyError> {
    let b = data.get(off..off + 2).ok_or(ChilyError::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

/// Read a little-endian u32 at an absolute offset of a slice.
#[inline]
pub fn read_u32(data: &[u8], off: usize) -> Result<u32, ChilyError> {
    let b = data.get(off..off + 4).ok_or(ChilyError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read a little-endian u64 at an absolute offset of a slice.
#[inline]
pub fn read_u64(data: &[u8], off: usize) -> Result<u64, ChilyError> {
    let b = data.get(off..off + 8).ok_or(ChilyError::Truncated)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Decode little-endian UTF-16 into a fixed-capacity ASCII-safe buffer.
///
/// Registry key and value names are UTF-16. For matching purposes we only need
/// ASCII-equivalent comparison, so non-ASCII code units are encoded as `?`
/// unless they fit into the caller's buffer as their low byte. Returns the
/// number of bytes written.
pub fn utf16_to_ascii_lossy(src: &[u16], dst: &mut [u8]) -> usize {
    let mut n = 0;
    for &unit in src {
        if n >= dst.len() {
            break;
        }
        dst[n] = if unit < 0x80 { unit as u8 } else { b'?' };
        n += 1;
    }
    n
}

/// Decode UTF-16 (without surrogate handling) to ASCII bytes, replacing
/// non-ASCII code units with `?`. The output is truncated to `out.len()`.
pub fn utf16_to_ascii(src: &[u16], out: &mut [u8]) -> usize {
    let mut n = 0;
    for &unit in src {
        if n >= out.len() {
            break;
        }
        out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
        n += 1;
    }
    n
}

/// Case-insensitive ASCII equality for byte slices.
#[inline]
pub fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Case-insensitive ASCII ordering: less than, equal, greater.
#[inline]
pub fn ascii_cmp_ignore_case(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let n = core::cmp::min(a.len(), b.len());
    for i in 0..n {
        let x = a[i].to_ascii_lowercase();
        let y = b[i].to_ascii_lowercase();
        if x != y {
            return x.cmp(&y);
        }
    }
    a.len().cmp(&b.len())
}
