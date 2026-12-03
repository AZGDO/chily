// SPDX-License-Identifier: MIT OR Apache-2.0
//! Read-only parser for Windows registry hive files (`regf`).
//!
//! Both the Boot Configuration Data store and the SYSTEM hive the Windows
//! loader consumes are registry hives. This parser is allocation-free: it
//! borrows the hive image and returns views into it.
//!
//! Supported: primary hive files with version 1.x, all stable subkey list
//! variants (`lf`, `lh`, `li`, `ri`), inline and cell-stored value data,
//! ASCII/UTF-16 names, and the standard value types. Big-data (`db`) values
//! are rejected as [`ChilyError::Unsupported`].

use core::fmt;

use crate::util::{read_u16, read_u32, ChilyError, Reader};

const BASE_BLOCK_SIZE: usize = 0x1000;

/// A parsed registry hive image.
#[derive(Clone, Copy)]
pub struct Hive<'a> {
    data: &'a [u8],
    root_cell: u32,
    bins_size: u32,
}

impl fmt::Debug for Hive<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hive")
            .field("root_cell", &self.root_cell)
            .field("bins_size", &self.bins_size)
            .finish()
    }
}

/// A key inside a hive.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    hive: Hive<'a>,
    cell: u32,
}

impl fmt::Debug for Key<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key(cell={:#x})", self.cell)
    }
}

/// A value inside a hive key.
#[derive(Clone, Copy)]
pub struct Value<'a> {
    hive: Hive<'a>,
    cell: u32,
    name_len: u16,
    data_size: u32,
    data_offset: u32,
    value_type: u32,
    flags: u16,
    _marker: core::marker::PhantomData<&'a ()>,
}

/// Registry value data types.
pub mod value_type {
    pub const NONE: u32 = 0;
    pub const SZ: u32 = 1;
    pub const EXPAND_SZ: u32 = 2;
    pub const BINARY: u32 = 3;
    pub const DWORD: u32 = 4;
    pub const DWORD_BIG_ENDIAN: u32 = 5;
    pub const LINK: u32 = 6;
    pub const MULTI_SZ: u32 = 7;
    pub const RESOURCE_LIST: u32 = 8;
    pub const FULL_RESOURCE_DESCRIPTOR: u32 = 9;
    pub const RESOURCE_REQUIREMENTS_LIST: u32 = 10;
    pub const QWORD: u32 = 11;
}

impl<'a> Hive<'a> {
    /// Parse and validate a hive image.
    pub fn parse(data: &'a [u8]) -> Result<Self, ChilyError> {
        if data.len() < BASE_BLOCK_SIZE {
            return Err(ChilyError::Truncated);
        }
        if &data[0..4] != b"regf" {
            return Err(ChilyError::BadMagic);
        }
        let seq1 = read_u32(data, 0x04)?;
        let seq2 = read_u32(data, 0x08)?;
        if seq1 != seq2 {
            // A hive that was not cleanly flushed; callers may still want to
            // parse it, so this is not an error. The checksum below is.
        }
        let major = read_u32(data, 0x14)?;
        if major != 1 {
            return Err(ChilyError::Unsupported);
        }
        let file_type = read_u32(data, 0x1C)?;
        if file_type != 0 {
            // Log files (1) are not primary hives.
            return Err(ChilyError::Unsupported);
        }
        let root_cell = read_u32(data, 0x24)?;
        let bins_size = read_u32(data, 0x28)?;
        let hive = Hive {
            data,
            root_cell,
            bins_size,
        };
        // Validate the root cell early so later operations cannot hit it out of range.
        let root = hive.cell(root_cell)?;
        if root.len() < 0x4c || &root[0..2] != b"nk" {
            return Err(ChilyError::BadCell);
        }
        Ok(hive)
    }

    /// Total size of the hive image: base block plus bins.
    pub fn image_size(&self) -> usize {
        BASE_BLOCK_SIZE + self.bins_size as usize
    }

    /// The size in bytes of the hive bins data.
    pub fn bins_size(&self) -> u32 {
        self.bins_size
    }

    /// Raw hive image.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Verify the base-block XOR checksum.
    pub fn verify_checksum(&self) -> Result<(), ChilyError> {
        let stored = read_u32(self.data, 0x1fc)?;
        let mut sum: u32 = 0;
        for chunk in self.data[0..0x1fc].chunks_exact(4) {
            sum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        if sum == 0xffff_ffff {
            sum = 0;
        } else if sum == 0 {
            sum = 1;
        }
        if sum == stored {
            Ok(())
        } else {
            Err(ChilyError::BadChecksum)
        }
    }

    /// Returns true if the hive is marked dirty (not cleanly flushed).
    pub fn is_dirty(&self) -> Result<bool, ChilyError> {
        Ok(read_u32(self.data, 0x70)? & 1 != 0)
    }

    /// Return the data of an allocated cell. Cell indexes are offsets relative
    /// to the start of the hive bins data.
    fn cell(&self, index: u32) -> Result<&'a [u8], ChilyError> {
        // Only the hive image is valid: callers may pass a larger buffer
        // (e.g. a whole file with trailing data), and cells must never read
        // past the declared bins size.
        let end = BASE_BLOCK_SIZE
            .checked_add(self.bins_size as usize)
            .ok_or(ChilyError::BadOffset)?;
        if index >= self.bins_size {
            return Err(ChilyError::BadOffset);
        }
        let start = BASE_BLOCK_SIZE
            .checked_add(index as usize)
            .ok_or(ChilyError::BadOffset)?;
        if start + 4 > end || start + 4 > self.data.len() {
            return Err(ChilyError::BadOffset);
        }
        let size = read_u32(self.data, start)? as i32;
        if size >= 0 {
            // Free cell.
            return Err(ChilyError::BadCell);
        }
        let size = (-(size as i64)) as usize;
        if size < 4 || start + size > end || start + size > self.data.len() {
            return Err(ChilyError::BadCell);
        }
        Ok(&self.data[start + 4..start + size])
    }

    /// The root key of the hive.
    pub fn root(&self) -> Result<Key<'a>, ChilyError> {
        Ok(Key {
            hive: *self,
            cell: self.root_cell,
        })
    }

    /// Open a key by a `\`-separated path relative to the root, e.g.
    /// `Objects\{guid}\Elements`. Matching is ASCII case-insensitive.
    pub fn open_key(&self, path: &str) -> Result<Key<'a>, ChilyError> {
        let mut key = self.root()?;
        for component in path.split(['\\', '/']) {
            if component.is_empty() {
                continue;
            }
            key = self
                .find_subkey(&key, component)?
                .ok_or(ChilyError::NotFound)?;
        }
        Ok(key)
    }

    /// Find a direct subkey by name (ASCII case-insensitive).
    pub fn find_subkey(&self, key: &Key<'a>, name: &str) -> Result<Option<Key<'a>>, ChilyError> {
        let count = key.subkey_count()?;
        let mut name_buf = [0u8; 256];
        for i in 0..count {
            let sub = match key.subkey_at(i) {
                Ok(sub) => sub,
                Err(_) => continue,
            };
            let len = sub.name(&mut name_buf);
            if crate::util::ascii_eq_ignore_case(&name_buf[..len], name.as_bytes()) {
                return Ok(Some(sub));
            }
        }
        Ok(None)
    }
}

impl<'a> Key<'a> {
    fn node(&self) -> Result<&'a [u8], ChilyError> {
        let cell = self.hive.cell(self.cell)?;
        if cell.len() < 0x4c || &cell[0..2] != b"nk" {
            return Err(ChilyError::BadCell);
        }
        Ok(cell)
    }

    /// Number of stable subkeys.
    pub fn subkey_count(&self) -> Result<u32, ChilyError> {
        let node = self.node()?;
        read_u32(node, 0x14)
    }

    /// Number of values.
    pub fn value_count(&self) -> Result<u32, ChilyError> {
        let node = self.node()?;
        read_u32(node, 0x24)
    }

    /// Name of this key in ASCII (non-ASCII characters become `?`).
    /// Returns the number of bytes written.
    pub fn name(&self, out: &mut [u8]) -> usize {
        let Ok(node) = self.node() else { return 0 };
        let Ok(name_len) = read_u16(node, 0x48) else {
            return 0;
        };
        let flags = read_u16(node, 0x02).unwrap_or(0);
        let start = 0x4c;
        let len = name_len as usize;
        if start + len > node.len() {
            return 0;
        }
        let raw = &node[start..start + len];
        if flags & 0x0020 != 0 {
            // Compressed (ASCII) name.
            let n = core::cmp::min(raw.len(), out.len());
            out[..n].copy_from_slice(&raw[..n]);
            n
        } else {
            let units: &[u8] = raw;
            let mut n = 0;
            let mut i = 0;
            while i + 1 < units.len() && n < out.len() {
                let unit = u16::from_le_bytes([units[i], units[i + 1]]);
                out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
                n += 1;
                i += 2;
            }
            n
        }
    }

    /// Name as a `NameBuf`, convenient for formatting without allocation.
    pub fn name_buf(&self) -> NameBuf {
        let mut buf = NameBuf {
            bytes: [0u8; 128],
            len: 0,
        };
        buf.len = self.name(&mut buf.bytes);
        buf
    }

    fn subkey_list(&self) -> Result<(u32, u32), ChilyError> {
        let node = self.node()?;
        let count = read_u32(node, 0x14)?;
        let list = read_u32(node, 0x1c)?;
        Ok((list, count))
    }

    /// Iterate the subkey lists, including `ri` indirection.
    pub fn subkey_at(&self, index: u32) -> Result<Key<'a>, ChilyError> {
        let (list, count) = self.subkey_list()?;
        if index >= count {
            return Err(ChilyError::BadOffset);
        }
        let mut remaining = index;
        self.resolve_subkey_list(list, &mut remaining)
    }

    fn resolve_subkey_list(&self, list: u32, remaining: &mut u32) -> Result<Key<'a>, ChilyError> {
        let cell = self.hive.cell(list)?;
        if cell.len() < 4 {
            return Err(ChilyError::BadCell);
        }
        match &cell[0..2] {
            b"ri" => {
                let count = read_u16(cell, 2)? as u32;
                let entries = 4;
                for i in 0..count {
                    let off_pos = entries + (i as usize) * 4;
                    let sub = read_u32(cell, off_pos)?;
                    // Determine how many keys this sublist holds by probing its count.
                    let sub_count = self.subkey_list_count(sub)?;
                    if *remaining < sub_count {
                        return self.resolve_subkey_list(sub, remaining);
                    }
                    *remaining -= sub_count;
                }
                Err(ChilyError::BadOffset)
            }
            b"li" | b"lf" | b"lh" => {
                let count = read_u16(cell, 2)? as u32;
                if *remaining >= count {
                    return Err(ChilyError::BadOffset);
                }
                // `li` entries are a 4-byte key offset; `lf` and `lh` entries
                // are 8 bytes: key offset + name hint.
                let entry_size = if &cell[0..2] == b"li" { 4 } else { 8 };
                let entry_pos = 4 + (*remaining as usize) * entry_size;
                let key_cell = read_u32(cell, entry_pos)?;
                Ok(Key {
                    hive: self.hive,
                    cell: key_cell,
                })
            }
            _ => Err(ChilyError::BadCell),
        }
    }

    fn subkey_list_count(&self, list: u32) -> Result<u32, ChilyError> {
        let cell = self.hive.cell(list)?;
        if cell.len() < 4 {
            return Err(ChilyError::BadCell);
        }
        match &cell[0..2] {
            b"ri" | b"li" | b"lf" | b"lh" => Ok(read_u16(cell, 2)? as u32),
            _ => Err(ChilyError::BadCell),
        }
    }

    /// Value at index.
    pub fn value_at(&self, index: u32) -> Result<Value<'a>, ChilyError> {
        let node = self.node()?;
        let count = read_u32(node, 0x24)?;
        if index >= count {
            return Err(ChilyError::BadOffset);
        }
        let list = read_u32(node, 0x28)?;
        let list_cell = self.hive.cell(list)?;
        let vk_cell = read_u32(list_cell, (index as usize) * 4)?;
        let vk = self.hive.cell(vk_cell)?;
        if vk.len() < 0x14 || &vk[0..2] != b"vk" {
            return Err(ChilyError::BadCell);
        }
        let mut r = Reader::new(vk);
        r.skip(2)?;
        let name_len = r.u16()?;
        let data_size = r.u32()?;
        let data_offset = r.u32()?;
        let value_type = r.u32()?;
        let flags = r.u16()?;
        if 0x14 + name_len as usize > vk.len() {
            return Err(ChilyError::BadCell);
        }
        Ok(Value {
            hive: self.hive,
            cell: vk_cell,
            name_len,
            data_size,
            data_offset,
            value_type,
            flags,
            _marker: core::marker::PhantomData,
        })
    }

    /// Read a DWORD value whose name is the decimal representation of `id`.
    /// Used for `StartOverride\<hardware-profile-id>`.
    pub fn dword_from_u32(&self, id: u32) -> Result<Option<u32>, ChilyError> {
        let mut buf = [0u8; 10];
        let n;
        let mut v = id;
        if v == 0 {
            buf[0] = b'0';
            n = 1;
        } else {
            let mut digits = [0u8; 10];
            let mut d = 0;
            while v > 0 {
                digits[d] = b'0' + (v % 10) as u8;
                v /= 10;
                d += 1;
            }
            for i in 0..d {
                buf[i] = digits[d - 1 - i];
            }
            n = d;
        }
        let name = core::str::from_utf8(&buf[..n]).map_err(|_| ChilyError::BadString)?;
        self.dword(name)
    }

    /// Find a value by name (ASCII case-insensitive).
    pub fn find_value(&self, name: &str) -> Result<Option<Value<'a>>, ChilyError> {
        let count = self.value_count()?;
        let mut name_buf = [0u8; 256];
        for i in 0..count {
            let value = match self.value_at(i) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let len = value.name(&mut name_buf);
            if crate::util::ascii_eq_ignore_case(&name_buf[..len], name.as_bytes()) {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Read a DWORD value, if present and of the right type/size.
    pub fn dword(&self, name: &str) -> Result<Option<u32>, ChilyError> {
        let Some(value) = self.find_value(name)? else {
            return Ok(None);
        };
        if value.value_type != value_type::DWORD || value.data_size() != 4 {
            return Ok(None);
        }
        let mut buf = [0u8; 8];
        let data = value.data(&mut buf)?;
        if data.len() < 4 {
            return Ok(None);
        }
        Ok(Some(u32::from_le_bytes([
            data[0], data[1], data[2], data[3],
        ])))
    }

    /// Read value data into `out`, returning the used slice.
    pub fn value_data<'o>(
        &self,
        value: &Value<'a>,
        out: &'o mut [u8],
    ) -> Result<&'o [u8], ChilyError> {
        value.data(out)
    }
}

impl<'a> Value<'a> {
    /// Value data type (see [`value_type`]).
    pub fn value_type(&self) -> u32 {
        self.value_type
    }

    /// Value data size in bytes.
    pub fn data_size(&self) -> u32 {
        self.data_size & 0x7fff_ffff
    }

    /// Raw data-size field, including the inline-data flag.
    pub fn raw_data_size(&self) -> u32 {
        self.data_size
    }

    /// Raw flags field (bit 0: name is ASCII).
    pub fn flags(&self) -> u16 {
        self.flags
    }

    /// Value name in ASCII, returning the number of bytes written.
    pub fn name(&self, out: &mut [u8]) -> usize {
        let Ok(vk) = self.hive.cell(self.cell) else {
            return 0;
        };
        let start = 0x14;
        let len = self.name_len as usize;
        if start + len > vk.len() {
            return 0;
        }
        let raw = &vk[start..start + len];
        if self.flags & 0x0001 != 0 {
            let n = core::cmp::min(raw.len(), out.len());
            out[..n].copy_from_slice(&raw[..n]);
            n
        } else {
            let mut n = 0;
            let mut i = 0;
            while i + 1 < raw.len() && n < out.len() {
                let unit = u16::from_le_bytes([raw[i], raw[i + 1]]);
                out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
                n += 1;
                i += 2;
            }
            n
        }
    }

    /// Copy the value data into `out` and return the filled slice.
    pub fn data<'o>(&self, out: &'o mut [u8]) -> Result<&'o [u8], ChilyError> {
        let size = self.data_size();
        if size as usize > out.len() {
            return Err(ChilyError::BufferTooSmall);
        }
        if self.data_size & 0x8000_0000 != 0 {
            // Data is stored inline in the offset field (max 4 bytes).
            let bytes = self.data_offset.to_le_bytes();
            let n = core::cmp::min(size as usize, 4);
            out[..n].copy_from_slice(&bytes[..n]);
            return Ok(&out[..n]);
        }
        if size == 0 {
            return Ok(&out[..0]);
        }
        let cell = self.hive.cell(self.data_offset)?;
        if &cell[0..2.min(cell.len())] == b"db" {
            return Err(ChilyError::Unsupported);
        }
        if cell.len() < size as usize {
            return Err(ChilyError::BadCell);
        }
        out[..size as usize].copy_from_slice(&cell[..size as usize]);
        Ok(&out[..size as usize])
    }
}

/// A small stack-allocated key name.
#[derive(Clone, Copy)]
pub struct NameBuf {
    bytes: [u8; 128],
    len: usize,
}

impl NameBuf {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl fmt::Display for NameBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
