// SPDX-License-Identifier: MIT OR Apache-2.0
//! Read-only NTFS subset for boot-file loading.
//!
//! Supports uncompressed resident/non-resident data streams, MFT mapping
//! pairs, and filename lookup by scanning `$I30` directory indexes. Attribute
//! lists, compression, encryption, and reparse-point expansion are deliberately
//! rejected; freshly copied boot volumes do not require them.

use crate::util::{read_u16, read_u32, read_u64, ChilyError};

pub trait BlockRead {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ChilyError>;
}

const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xa0;
const ATTR_END: u32 = 0xffff_ffff;
const INDX: u32 = 0x5844_4e49;
const FILE: u32 = 0x454c_4946;
const INDEX_ENTRY_LAST: u32 = 2;
const ROOT_DIR_INODE: u64 = 5;
const MAX_EXTENTS: usize = 256;

#[derive(Clone, Copy, Default)]
struct Extent { vcn: u64, lcn: u64, clusters: u64, sparse: bool }

#[derive(Clone, Copy)]
struct Extents { list: [Extent; MAX_EXTENTS], len: usize }

impl Extents {
    const fn empty() -> Self { Self { list: [Extent { vcn: 0, lcn: 0, clusters: 0, sparse: false }; MAX_EXTENTS], len: 0 } }
    fn push(&mut self, e: Extent) -> Result<(), ChilyError> {
        if self.len >= MAX_EXTENTS { return Err(ChilyError::Unsupported); }
        self.list[self.len] = e;
        self.len += 1;
        Ok(())
    }
}

/// Parsed NTFS volume geometry and the MFT extent map.
pub struct Ntfs {
    pub bytes_per_sector: u32,
    pub cluster_size: u32,
    pub file_record_size: u32,
    pub index_record_size: u32,
    mft: Extents,
}

/// Scratch memory for NTFS parsing.
pub struct NtfsScratch {
    pub inode: [u8; 4096],
    pub index_root: [u8; 4096],
    pub index_record: [u8; 8192],
}

impl NtfsScratch {
    pub const fn new() -> Self {
        Self { inode: [0; 4096], index_root: [0; 4096], index_record: [0; 8192] }
    }
}

fn runlist(data: &[u8]) -> Result<Extents, ChilyError> {
    let mut out = Extents::empty();
    let mut pos = 0usize;
    let mut vcn = 0u64;
    let mut lcn = 0i64;
    while pos < data.len() && data[pos] != 0 {
        let h = data[pos];
        pos += 1;
        let ll = (h & 0xf) as usize;
        let ol = (h >> 4) as usize;
        if ll > 8 || ol > 8 || pos + ll + ol > data.len() { return Err(ChilyError::Truncated); }
        let mut clusters = 0u64;
        for i in 0..ll { clusters |= (data[pos + i] as u64) << (i * 8); }
        pos += ll;
        let mut delta = 0i64;
        for i in 0..ol { delta |= (data[pos + i] as i64) << (i * 8); }
        if ol > 0 && ol < 8 && (data[pos + ol - 1] & 0x80) != 0 { delta |= -1i64 << (ol * 8); }
        pos += ol;
        let sparse = ol == 0;
        if !sparse { lcn = lcn.wrapping_add(delta); }
        out.push(Extent { vcn, lcn: if sparse { 0 } else { lcn as u64 }, clusters, sparse })?;
        vcn = vcn.saturating_add(clusters);
    }
    Ok(out)
}

fn fixups(record: &mut [u8], sector_size: usize) -> Result<(), ChilyError> {
    let usa = read_u16(record, 4)? as usize;
    let count = read_u16(record, 6)? as usize;
    let sectors = record.len() / sector_size;
    if usa + count * 2 > record.len() || count < sectors + 1 { return Err(ChilyError::InvalidData); }
    let usn = read_u16(record, usa)?;
    for i in 0..sectors {
        let tail = (i + 1) * sector_size - 2;
        if read_u16(record, tail)? != usn { return Err(ChilyError::InvalidData); }
        let orig = read_u16(record, usa + 2 + i * 2)?;
        record[tail..tail + 2].copy_from_slice(&orig.to_le_bytes());
    }
    Ok(())
}

fn atype(a: &[u8]) -> u32 { u32::from_le_bytes([a[0], a[1], a[2], a[3]]) }
fn alen(a: &[u8]) -> usize { u16::from_le_bytes([a[4], a[5]]) as usize }
fn aname_len(a: &[u8]) -> usize { a[9] as usize }

fn aname_matches(a: &[u8], wanted: &[u8]) -> bool {
    let n = aname_len(a);
    let off = u16::from_le_bytes([a[10], a[11]]) as usize;
    if n != wanted.len() || off + n * 2 > a.len() { return false; }
    for i in 0..n {
        let c = u16::from_le_bytes([a[off + i * 2], a[off + i * 2 + 1]]) as u8;
        if c.to_ascii_uppercase() != wanted[i].to_ascii_uppercase() { return false; }
    }
    true
}

fn aruns(a: &[u8]) -> Result<&[u8], ChilyError> {
    if a.len() < 0x40 { return Err(ChilyError::Truncated); }
    let off = u16::from_le_bytes([a[0x20], a[0x21]]) as usize;
    if off > a.len() { return Err(ChilyError::Truncated); }
    Ok(&a[off..])
}

fn anonresident_size(a: &[u8]) -> Result<u64, ChilyError> {
    if a.len() < 0x38 { return Err(ChilyError::Truncated); }
    Ok(u64::from_le_bytes([a[0x30], a[0x31], a[0x32], a[0x33], a[0x34], a[0x35], a[0x36], a[0x37]]))
}

fn scan_attrs<'a, F>(record: &'a [u8], mut f: F) -> Result<(), ChilyError>
where F: FnMut(&'a [u8], Option<&'a [u8]>) -> Result<bool, ChilyError> {
    let mut off = read_u16(record, 0x14)? as usize;
    while off + 16 <= record.len() {
        let ty = read_u32(record, off)?;
        if ty == ATTR_END || ty == 0 { break; }
        let len = read_u32(record, off + 4)? as usize;
        if len < 16 || off + len > record.len() { return Err(ChilyError::InvalidData); }
        let a = &record[off..off + len];
        let resident = if a[8] == 0 {
            let vl = read_u32(a, 0x10)? as usize;
            let vo = read_u16(a, 0x14)? as usize;
            if vo + vl > a.len() { return Err(ChilyError::Truncated); }
            Some(&a[vo..vo + vl])
        } else { None };
        if !f(a, resident)? { break; }
        off += len;
    }
    Ok(())
}

fn ascii_casecmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let n = core::cmp::min(a.len(), b.len());
    for i in 0..n {
        let x = a[i].to_ascii_uppercase();
        let y = b[i].to_ascii_uppercase();
        if x != y { return x.cmp(&y); }
    }
    a.len().cmp(&b.len())
}


const DIR_CACHE_SLOTS: usize = 8;
const DIR_CACHE_ENTRIES: usize = 1024;

#[derive(Clone, Copy)]
struct DirCacheEntry { inode: u64, len: u8, name: [u8; 255] }
#[derive(Clone, Copy)]
struct DirCache { dir: u64, len: usize, entries: [DirCacheEntry; DIR_CACHE_ENTRIES] }
const EMPTY_CACHE_ENTRY: DirCacheEntry = DirCacheEntry { inode: 0, len: 0, name: [0; 255] };
static mut DIR_CACHES: [DirCache; DIR_CACHE_SLOTS] = [DirCache { dir: 0, len: 0, entries: [EMPTY_CACHE_ENTRY; DIR_CACHE_ENTRIES] }; DIR_CACHE_SLOTS];

fn dir_cache_lookup(dir: u64, wanted: &[u8]) -> Option<u64> {
    unsafe {
        for cache in (*core::ptr::addr_of_mut!(DIR_CACHES)).iter_mut() {
            if cache.dir != dir { continue }
            for ent in &cache.entries[..cache.len] {
                if ascii_casecmp(wanted, &ent.name[..ent.len as usize]).is_eq() { return Some(ent.inode) }
            }
        }
    }
    None
}

fn dir_cache_insert(dir: u64, inode: u64, name: &[u8; 255], len: usize) {
    if len == 0 { return }
    unsafe {
        let caches = &mut *core::ptr::addr_of_mut!(DIR_CACHES);
        let mut slot = None;
        for (i, cache) in caches.iter().enumerate() {
            if cache.dir == dir { slot = Some(i); break }
            if cache.dir == 0 && slot.is_none() { slot = Some(i) }
        }
        let i = slot.unwrap_or(DIR_CACHE_SLOTS - 1);
        if caches[i].dir != dir { caches[i] = DirCache { dir, len: 0, entries: [EMPTY_CACHE_ENTRY; DIR_CACHE_ENTRIES] }; }
        let cache = &mut caches[i];
        if cache.len < DIR_CACHE_ENTRIES {
            cache.entries[cache.len] = DirCacheEntry { inode, len: len as u8, name: *name };
            cache.len += 1;
        }
    }
}

impl Ntfs {
    pub fn init<R: BlockRead>(reader: &mut R) -> Result<Self, ChilyError> {
        let mut boot = [0u8; 512];
        reader.read_at(0, &mut boot)?;
        if &boot[3..11] != b"NTFS    " { return Err(ChilyError::BadMagic); }
        let bytes_per_sector = read_u16(&boot, 0x0b)? as u32;
        let spc = boot[0x0d] as u32;
        if bytes_per_sector == 0 || spc == 0 { return Err(ChilyError::InvalidData); }
        let cluster_size = bytes_per_sector * spc;
        let mft_lcn = read_u64(&boot, 0x30)?;
        let rr = boot[0x40] as i8;
        let ir = boot[0x44] as i8;
        let file_record_size = if rr >= 0 { rr as u32 * cluster_size } else { 1u32 << (-rr as u32) };
        let index_record_size = if ir >= 0 { ir as u32 * cluster_size } else { 1u32 << (-ir as u32) };
        if !(512..=4096).contains(&file_record_size) { return Err(ChilyError::Unsupported); }
        let mut rec = [0u8; 4096];
        let n = file_record_size as usize;
        reader.read_at(mft_lcn * cluster_size as u64, &mut rec[..n])?;
        if read_u32(&rec, 0)? != FILE { return Err(ChilyError::BadMagic); }
        fixups(&mut rec[..n], bytes_per_sector as usize)?;
        let mut mft = Extents::empty();
        scan_attrs(&rec[..n], |a, resident| {
            if atype(a) == ATTR_DATA && aname_len(a) == 0 && resident.is_none() && mft.len == 0 {
                mft = runlist(aruns(a)?)?;
            }
            Ok(true)
        })?;
        if mft.len == 0 { return Err(ChilyError::InvalidData); }
        Ok(Self { bytes_per_sector, cluster_size, file_record_size, index_record_size, mft })
    }

    fn read_extents<R: BlockRead>(&self, reader: &mut R, extents: &Extents, offset: u64, buf: &mut [u8]) -> Result<(), ChilyError> {
        if buf.is_empty() { return Ok(()); }
        let end = offset.saturating_add(buf.len() as u64);
        let mut covered = 0usize;
        for e in &extents.list[..extents.len] {
            let start = e.vcn * self.cluster_size as u64;
            let eend = start + e.clusters * self.cluster_size as u64;
            if end <= start || offset >= eend { continue; }
            let s = core::cmp::max(offset, start);
            let en = core::cmp::min(end, eend);
            let dst = (s - offset) as usize;
            let n = (en - s) as usize;
            if e.sparse { buf[dst..dst + n].fill(0); }
            else { reader.read_at(e.lcn * self.cluster_size as u64 + (s - start), &mut buf[dst..dst + n])?; }
            covered = covered.max(dst + n);
        }
        if covered < buf.len() { return Err(ChilyError::Truncated); }
        Ok(())
    }

    pub fn read_inode<R: BlockRead>(&self, reader: &mut R, inode: u64, out: &mut [u8]) -> Result<(), ChilyError> {
        let n = self.file_record_size as usize;
        if out.len() < n { return Err(ChilyError::BufferTooSmall); }
        self.read_extents(reader, &self.mft, inode * n as u64, &mut out[..n])?;
        if read_u32(out, 0)? != FILE { return Err(ChilyError::BadMagic); }
        fixups(&mut out[..n], self.bytes_per_sector as usize)
    }

    pub fn lookup_path<R: BlockRead>(&self, reader: &mut R, path: &str, scratch: &mut NtfsScratch) -> Result<u64, ChilyError> {
        let mut inode = ROOT_DIR_INODE;
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            inode = self.lookup_in_dir(reader, inode, part.as_bytes(), scratch)?;
        }
        Ok(inode)
    }

    fn entry_parts(&self, ent: &[u8]) -> Option<(u64, [u8; 255], usize)> {
        let stream_len = read_u16(ent, 10).ok()? as usize;
        if stream_len < 0x42 { return None; }
        let nlen = *ent.get(16 + 0x40)? as usize;
        let namespace = *ent.get(16 + 0x41)?;
        if namespace == 2 || stream_len < 0x42 + nlen * 2 || nlen > 255 { return None; }
        let mut name = [0u8; 255];
        for i in 0..nlen { name[i] = read_u16(ent, 16 + 0x42 + i * 2).ok()? as u8; }
        Some((read_u64(ent, 0).ok()? & 0x0000_ffff_ffff_ffff, name, nlen))
    }

    // Scan one index node completely. Boot loading resolves dozens of files
    // from the same system32\drivers directory; caching every encountered
    // name avoids rescanning the NTFS index for each boot driver.
    fn scan_index_entries(&self, data: &[u8], first: usize, wanted: &[u8], dir: u64) -> Option<Result<u64, ChilyError>> {
        let mut off = first;
        let mut found = None;
        while off + 16 <= data.len() {
            let ent = &data[off..];
            let elen = read_u16(ent, 8).ok()? as usize;
            let flags = read_u32(ent, 12).ok()?;
            if elen < 16 { return Some(Err(ChilyError::InvalidData)); }
            if let Some((inode, name, nlen)) = self.entry_parts(ent) {
                dir_cache_insert(dir, inode, &name, nlen);
                if found.is_none() && ascii_casecmp(wanted, &name[..nlen]).is_eq() { found = Some(Ok(inode)); }
            }
            if flags & INDEX_ENTRY_LAST != 0 { break; }
            off += elen;
        }
        found
    }

    fn lookup_in_dir<R: BlockRead>(&self, reader: &mut R, dir: u64, name: &[u8], scratch: &mut NtfsScratch) -> Result<u64, ChilyError> {
        if let Some(inode) = dir_cache_lookup(dir, name) { return Ok(inode) }
        let rn = self.file_record_size as usize;
        self.read_inode(reader, dir, &mut scratch.inode[..rn])?;
        // Split the borrow: attributes are parsed before mutating index scratch below.
        let mut root_len = 0usize;
        let mut alloc = Extents::empty();
        let mut alloc_size = 0u64;
        {
            let rec = &scratch.inode[..rn];
            scan_attrs(rec, |a, resident| {
                match atype(a) {
                    ATTR_INDEX_ROOT if aname_matches(a, b"$I30") => {
                        if let Some(data) = resident {
                            root_len = data.len().min(scratch.index_root.len());
                            scratch.index_root[..root_len].copy_from_slice(&data[..root_len]);
                        }
                    }
                    ATTR_INDEX_ALLOCATION if aname_matches(a, b"$I30") => {
                        if resident.is_none() && alloc.len == 0 {
                            alloc = runlist(aruns(a)?)?;
                            alloc_size = anonresident_size(a)?;
                        }
                    }
                    _ => {}
                }
                Ok(true)
            })?;
        }
        if root_len >= 24 {
            let first = read_u32(&scratch.index_root, 16)? as usize;
            if let Some(r) = self.scan_index_entries(&scratch.index_root[..root_len], 16 + first, name, dir) { return r; }
        }
        // Scan every INDX record in the allocation. This is slightly less
        // efficient than B-tree descent but simpler and robust for boot-time
        // directories of only a few thousand entries.
        let recsz = core::cmp::min(self.index_record_size as usize, scratch.index_record.len());
        if recsz < 512 { return Err(ChilyError::Unsupported); }
        let mut pos = 0u64;
        while pos < alloc_size {
            self.read_extents(reader, &alloc, pos, &mut scratch.index_record[..recsz])?;
            if read_u32(&scratch.index_record, 0)? == INDX {
                fixups(&mut scratch.index_record[..recsz], self.bytes_per_sector as usize)?;
                let first = read_u32(&scratch.index_record, 24)? as usize;
                if let Some(r) = self.scan_index_entries(&scratch.index_record[..recsz], 24 + first, name, dir) { return r; }
            }
            pos += recsz as u64;
        }
        Err(ChilyError::NotFound)
    }

    pub fn file_size<R: BlockRead>(&self, reader: &mut R, inode: u64, scratch: &mut NtfsScratch) -> Result<u64, ChilyError> {
        let rn = self.file_record_size as usize;
        self.read_inode(reader, inode, &mut scratch.inode[..rn])?;
        let rec = &scratch.inode[..rn];
        let mut out = None;
        scan_attrs(rec, |a, resident| {
            if atype(a) == ATTR_DATA && aname_len(a) == 0 {
                out = Some(if let Some(d) = resident { d.len() as u64 } else { anonresident_size(a)? });
                return Ok(false);
            }
            Ok(true)
        })?;
        out.ok_or(ChilyError::NotFound)
    }

    pub fn read_file<R: BlockRead>(&self, reader: &mut R, inode: u64, offset: u64, buf: &mut [u8], scratch: &mut NtfsScratch) -> Result<usize, ChilyError> {
        let rn = self.file_record_size as usize;
        self.read_inode(reader, inode, &mut scratch.inode[..rn])?;
        let rec = &scratch.inode[..rn];
        let mut result = Err(ChilyError::NotFound);
        scan_attrs(rec, |a, resident| {
            if atype(a) != ATTR_DATA || aname_len(a) != 0 { return Ok(true); }
            if let Some(d) = resident {
                if offset as usize >= d.len() { result = Ok(0); }
                else {
                    let n = (d.len() - offset as usize).min(buf.len());
                    buf[..n].copy_from_slice(&d[offset as usize..offset as usize + n]);
                    result = Ok(n);
                }
                return Ok(false);
            }
            let size = anonresident_size(a)?;
            if offset >= size { result = Ok(0); return Ok(false); }
            let n = ((size - offset) as usize).min(buf.len());
            let extents = runlist(aruns(a)?)?;
            self.read_extents(reader, &extents, offset, &mut buf[..n])?;
            result = Ok(n);
            Ok(false)
        })?;
        result
    }
}
