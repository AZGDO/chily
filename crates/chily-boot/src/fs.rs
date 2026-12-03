// SPDX-License-Identifier: MIT OR Apache-2.0
//! Read-only FAT12/16/32 file access over `EFI_BLOCK_IO_PROTOCOL`.
//!
//! The EFI System Partition is FAT. Reading it through block I/O (instead of
//! the file-system protocol) gives Chily full control over I/O sizes and
//! caching, which is where the boot-time win comes from.

use crate::efi::{BlockIoProtocol, EfiStatus, EFI_NOT_FOUND};

pub const SECTOR_SIZE: usize = 512;
pub const MAX_CLUSTER_BYTES: usize = 32 * 1024;

/// Geometry parsed from the FAT boot sector.
#[derive(Clone, Copy)]
pub struct FatVolume {
    pub fat_kind: FatKind,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    pub total_sectors: u32,
    pub fat_size: u32,
    pub root_cluster: u32,
    pub cluster_count: u32,
    pub first_data_sector: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

/// Maximum long file name length (FAT LFN limit is 255 UTF-16 units).
pub const MAX_LFN: usize = 255;

/// A directory entry.
#[derive(Clone, Copy)]
pub struct DirEntry {
    pub name: [u8; 11],
    pub attributes: u8,
    pub first_cluster: u32,
    pub size: u32,
    /// Long file name (UTF-16 code units), when LFN entries precede this one.
    pub lfn: [u16; MAX_LFN],
    pub lfn_len: u16,
}

impl DirEntry {
    pub const ATTR_DIRECTORY: u8 = 0x10;
    pub const ATTR_VOLUME_ID: u8 = 0x08;
    pub const ATTR_LONG_NAME: u8 = 0x0f;

    /// Actual long-name length: LFN entries are padded with 0x0000/0xFFFF.
    pub fn lfn_name_len(&self) -> usize {
        let mut n = self.lfn_len as usize;
        while n > 0 && (self.lfn[n - 1] == 0xffff || self.lfn[n - 1] == 0) {
            n -= 1;
        }
        n
    }

    /// Match a path component (ASCII, case-insensitive) against the long
    /// name when present, otherwise against the 8.3 short name.
    pub fn matches(&self, name: &str) -> bool {
        if self.lfn_len > 0 {
            // Compare UTF-16 long name with the ASCII needle.
            let bytes = name.as_bytes();
            if bytes.len() != self.lfn_name_len() {
                return false;
            }
            for (i, &b) in bytes.iter().enumerate() {
                let unit = self.lfn[i];
                if unit > 0x7f || (unit as u8).to_ascii_uppercase() != b.to_ascii_uppercase() {
                    return false;
                }
            }
            return true;
        }
        let mut expected = [b' '; 11];
        let mut pos = 0;
        for &b in name.as_bytes() {
            if b == b'.' {
                pos = 8;
                continue;
            }
            if pos >= 11 {
                return false;
            }
            expected[pos] = b.to_ascii_uppercase();
            pos += 1;
        }
        expected == self.name
    }

    pub fn is_directory(&self) -> bool {
        self.attributes & Self::ATTR_DIRECTORY != 0
    }

    pub fn is_end(&self) -> bool {
        self.name[0] == 0
    }

    pub fn is_deleted(&self) -> bool {
        self.name[0] == 0xe5
    }
}

impl FatVolume {
    /// Parse geometry from a 512-byte boot sector.
    pub fn parse(bs: &[u8]) -> Result<Self, EfiStatus> {
        if bs.len() < 512 || (bs[510] != 0x55 || bs[511] != 0xaa) {
            return Err(EFI_NOT_FOUND);
        }
        let bytes_per_sector = u16::from_le_bytes([bs[11], bs[12]]);
        let sectors_per_cluster = bs[13];
        let reserved_sectors = u16::from_le_bytes([bs[14], bs[15]]);
        let num_fats = bs[16];
        let root_entry_count = u16::from_le_bytes([bs[17], bs[18]]);
        let total16 = u16::from_le_bytes([bs[19], bs[20]]) as u32;
        let fat16 = u16::from_le_bytes([bs[22], bs[23]]) as u32;
        let total32 = u32::from_le_bytes([bs[32], bs[33], bs[34], bs[35]]);
        let total_sectors = if total16 != 0 { total16 } else { total32 };
        let fat_size = if fat16 != 0 {
            fat16
        } else {
            u32::from_le_bytes([bs[36], bs[37], bs[38], bs[39]])
        };
        let root_cluster = if fat16 == 0 {
            u32::from_le_bytes([bs[44], bs[45], bs[46], bs[47]])
        } else {
            0
        };
        let root_dir_sectors =
            ((root_entry_count as u32 * 32) + (bytes_per_sector as u32 - 1)) / bytes_per_sector as u32;
        let first_data_sector = reserved_sectors as u32
            + (num_fats as u32 * fat_size)
            + root_dir_sectors;
        if total_sectors <= first_data_sector || sectors_per_cluster == 0 {
            return Err(EFI_NOT_FOUND);
        }
        let cluster_count =
            (total_sectors - first_data_sector) / sectors_per_cluster as u32;
        let fat_kind = if cluster_count < 4085 {
            FatKind::Fat12
        } else if cluster_count < 65525 {
            FatKind::Fat16
        } else {
            FatKind::Fat32
        };
        Ok(Self {
            fat_kind,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            root_entry_count,
            total_sectors,
            fat_size,
            root_cluster,
            cluster_count,
            first_data_sector,
        })
    }

    pub fn cluster_bytes(&self) -> usize {
        self.sectors_per_cluster as usize * self.bytes_per_sector as usize
    }

    pub fn cluster_to_sector(&self, cluster: u32) -> u32 {
        self.first_data_sector + (cluster - 2) * self.sectors_per_cluster as u32
    }
}

/// Fat file system reader bound to a block device.
pub struct FatReader {
    pub volume: FatVolume,
    pub block_io: *mut BlockIoProtocol,
    pub lba_offset: u64,
    pub sector_size: usize,
    pub media_id: u32,
    /// One-sector cache for FAT reads.
    fat_cache: [u8; 4096],
    fat_cache_sector: u32,
    fat_cache_valid: bool,
}

impl FatReader {
    pub unsafe fn new(
        block_io: *mut BlockIoProtocol,
        lba_offset: u64,
    ) -> Result<Self, EfiStatus> {
        let media = unsafe { &*(*block_io).media };
        let sector_size = media.block_size as usize;
        if sector_size == 0 || sector_size > 4096 {
            return Err(EFI_NOT_FOUND);
        }
        let mut reader = Self {
            volume: FatVolume {
                fat_kind: FatKind::Fat32,
                bytes_per_sector: 0,
                sectors_per_cluster: 0,
                reserved_sectors: 0,
                num_fats: 0,
                root_entry_count: 0,
                total_sectors: 0,
                fat_size: 0,
                root_cluster: 0,
                cluster_count: 0,
                first_data_sector: 0,
            },
            block_io,
            lba_offset,
            sector_size,
            media_id: media.media_id,
            fat_cache: [0; 4096],
            fat_cache_sector: 0,
            fat_cache_valid: false,
        };
        let mut boot = [0u8; 512];
        reader.read_bytes(0, &mut boot)?;
        reader.volume = FatVolume::parse(&boot)?;
        Ok(reader)
    }

    /// Read raw bytes starting at a byte offset of the volume.
    pub fn read_bytes(&mut self, offset: u64, out: &mut [u8]) -> Result<(), EfiStatus> {
        let mut done = 0usize;
        while done < out.len() {
            let abs = offset + done as u64;
            let sector = abs / self.sector_size as u64;
            let within = (abs % self.sector_size as u64) as usize;
            let mut sector_buf = [0u8; 4096];
            let chunk = core::cmp::min(self.sector_size, out.len() - done);
            if within != 0 || chunk != self.sector_size {
                let buf = &mut sector_buf[..self.sector_size];
                self.read_sectors(sector, 1, buf)?;
                let n = core::cmp::min(chunk, self.sector_size - within);
                out[done..done + n].copy_from_slice(&buf[within..within + n]);
                done += n;
            } else {
                let buf = &mut out[done..done + chunk];
                self.read_sectors(sector, 1, buf)?;
                done += chunk;
            }
        }
        Ok(())
    }

    /// Read `count` sectors into `out`.
    pub fn read_sectors(&mut self, lba: u64, count: usize, out: &mut [u8]) -> Result<(), EfiStatus> {
        if out.len() < count * self.sector_size {
            return Err(EFI_NOT_FOUND);
        }
        let status = unsafe {
            ((*self.block_io).read_blocks)(
                self.block_io,
                self.media_id,
                self.lba_offset + lba,
                count * self.sector_size,
                out.as_mut_ptr() as *mut core::ffi::c_void,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(status)
        }
    }

    /// Next cluster in the chain.
    pub fn next_cluster(&mut self, cluster: u32) -> Result<u32, EfiStatus> {
        match self.volume.fat_kind {
            FatKind::Fat32 => {
                let off = cluster as u64 * 4;
                let mut buf = [0u8; 4];
                self.read_fat_bytes(off, &mut buf)?;
                let next = u32::from_le_bytes(buf) & 0x0fff_ffff;
                if next >= 0x0fff_fff8 {
                    Ok(0)
                } else {
                    Ok(next)
                }
            }
            FatKind::Fat16 => {
                let off = cluster as u64 * 2;
                let mut buf = [0u8; 2];
                self.read_fat_bytes(off, &mut buf)?;
                let next = u16::from_le_bytes(buf) as u32;
                if next >= 0xfff8 {
                    Ok(0)
                } else {
                    Ok(next)
                }
            }
            FatKind::Fat12 => {
                let off = cluster as u64 + cluster as u64 / 2;
                let mut buf = [0u8; 2];
                self.read_fat_bytes(off, &mut buf)?;
                let raw = u16::from_le_bytes(buf);
                let next = if cluster & 1 == 0 {
                    (raw & 0x0fff) as u32
                } else {
                    (raw >> 4) as u32
                };
                if next >= 0xff8 {
                    Ok(0)
                } else {
                    Ok(next)
                }
            }
        }
    }

    fn read_fat_bytes(&mut self, offset: u64, out: &mut [u8]) -> Result<(), EfiStatus> {
        let fat_start = self.volume.reserved_sectors as u64 * self.volume.bytes_per_sector as u64;
        let abs = fat_start + offset;
        let sector = (abs / self.sector_size as u64) as u32;
        let within = (abs % self.sector_size as u64) as usize;
        if !self.fat_cache_valid || self.fat_cache_sector != sector {
            let mut buf = [0u8; 4096];
            let buf = &mut buf[..self.sector_size];
            self.read_sectors(sector as u64, 1, buf)?;
            self.fat_cache[..self.sector_size].copy_from_slice(buf);
            self.fat_cache_sector = sector;
            self.fat_cache_valid = true;
        }
        let n = core::cmp::min(out.len(), self.sector_size - within);
        out[..n].copy_from_slice(&self.fat_cache[within..within + n]);
        Ok(())
    }

    /// Iterate directory entries of a directory cluster chain, invoking `f`
    /// until it returns `Ok(Some(x))`.
    pub fn find_in_dir<T>(
        &mut self,
        first_cluster: u32,
        mut f: impl FnMut(&DirEntry) -> Result<Option<T>, EfiStatus>,
    ) -> Result<Option<T>, EfiStatus> {
        let mut cluster_buf = [0u8; MAX_CLUSTER_BYTES];
        let mut cluster = first_cluster;
        loop {
            let n = self.volume.cluster_bytes();
            if n > cluster_buf.len() {
                return Err(EFI_NOT_FOUND);
            }
            let sector = self.volume.cluster_to_sector(cluster) as u64;
            let sectors = self.volume.sectors_per_cluster as usize;
            self.read_sectors(sector, sectors, &mut cluster_buf[..n])?;
            let mut lfn = [0u16; MAX_LFN];
            let mut lfn_len = 0usize;
            for entry_bytes in cluster_buf[..n].chunks_exact(32) {
                if entry_bytes[11] == 0x0f {
                    // LFN entries precede their short entry and are stored in
                    // descending sequence order, each holding 13 UTF-16 units.
                    let seq = entry_bytes[0];
                    if seq & 0x40 != 0 {
                        // Last entry of this name: total capacity is known.
                        lfn = [0u16; MAX_LFN];
                        lfn_len = (seq & 0x3f) as usize * 13;
                    }
                    let base = ((seq & 0x3f) as usize).saturating_sub(1) * 13;
                    let offsets = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                    for (i, off) in offsets.iter().enumerate() {
                        if base + i < MAX_LFN {
                            lfn[base + i] =
                                u16::from_le_bytes([entry_bytes[*off], entry_bytes[*off + 1]]);
                        }
                    }
                    continue;
                }
                let entry = DirEntry {
                    name: [
                        entry_bytes[0], entry_bytes[1], entry_bytes[2], entry_bytes[3],
                        entry_bytes[4], entry_bytes[5], entry_bytes[6], entry_bytes[7],
                        entry_bytes[8], entry_bytes[9], entry_bytes[10],
                    ],
                    attributes: entry_bytes[11],
                    // FAT32: low word at 26, high word at 20 (FAT12/16: high is 0).
                    first_cluster: (u16::from_le_bytes([entry_bytes[26], entry_bytes[27]]) as u32)
                        | ((u16::from_le_bytes([entry_bytes[20], entry_bytes[21]]) as u32) << 16),
                    size: u32::from_le_bytes([
                        entry_bytes[28], entry_bytes[29], entry_bytes[30], entry_bytes[31],
                    ]),
                    lfn,
                    lfn_len: lfn_len as u16,
                };
                // Reset LFN accumulator after each short entry.
                lfn = [0u16; MAX_LFN];
                lfn_len = 0;
                if entry.is_end() {
                    return Ok(None);
                }
                if entry.is_deleted() {
                    continue;
                }
                if let Some(value) = f(&entry)? {
                    return Ok(Some(value));
                }
            }
            cluster = self.next_cluster(cluster)?;
            if cluster == 0 {
                return Ok(None);
            }
        }
    }

    /// Root directory first cluster (0 for FAT12/16, handled separately).
    pub fn root_dir_cluster(&self) -> u32 {
        match self.volume.fat_kind {
            FatKind::Fat32 => self.volume.root_cluster,
            _ => 0,
        }
    }

    /// Resolve a path like `EFI\Microsoft\Boot\BCD` to a directory entry.
    pub fn lookup(&mut self, path: &str) -> Result<Option<DirEntry>, EfiStatus> {
        let mut cluster = self.root_dir_cluster();
        let mut found: Option<DirEntry> = None;
        for component in path.split(['\\', '/']).filter(|c| !c.is_empty()) {
            if cluster == 0 {
                // FAT12/16 root directory: fixed area.
                let root_start = self.volume.reserved_sectors as u64 * self.volume.bytes_per_sector as u64
                    + self.volume.num_fats as u64 * self.volume.fat_size as u64 * self.volume.bytes_per_sector as u64;
                let root_bytes = self.volume.root_entry_count as usize * 32;
                let mut buf = [0u8; 4096];
                let mut off = 0usize;
                let mut entry_found = None;
                while off < root_bytes {
                    let n = core::cmp::min(buf.len(), root_bytes - off);
                    self.read_bytes(root_start + off as u64, &mut buf[..n])?;
                    let mut lfn = [0u16; MAX_LFN];
                    let mut lfn_len = 0usize;
                    for entry_bytes in buf[..n].chunks_exact(32) {
                        if entry_bytes[11] == 0x0f {
                            let seq = entry_bytes[0];
                            if seq & 0x40 != 0 {
                                lfn = [0u16; MAX_LFN];
                                lfn_len = (seq & 0x3f) as usize * 13;
                            }
                            let base = ((seq & 0x3f) as usize).saturating_sub(1) * 13;
                            let offsets =
                                [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                            for (i, off) in offsets.iter().enumerate() {
                                if base + i < MAX_LFN {
                                    lfn[base + i] = u16::from_le_bytes(
                                        [entry_bytes[*off], entry_bytes[*off + 1]],
                                    );
                                }
                            }
                            continue;
                        }
                        let entry = DirEntry {
                            name: [entry_bytes[0], entry_bytes[1], entry_bytes[2], entry_bytes[3],
                                entry_bytes[4], entry_bytes[5], entry_bytes[6], entry_bytes[7],
                                entry_bytes[8], entry_bytes[9], entry_bytes[10]],
                            attributes: entry_bytes[11],
                            first_cluster: u16::from_le_bytes([entry_bytes[26], entry_bytes[27]]) as u32,
                            size: u32::from_le_bytes([entry_bytes[28], entry_bytes[29], entry_bytes[30], entry_bytes[31]]),
                            lfn,
                            lfn_len: lfn_len as u16,
                        };
                        lfn = [0u16; MAX_LFN];
                        lfn_len = 0;
                        if entry.is_end() {
                            break;
                        }
                        if entry.matches(component) {
                            entry_found = Some(entry);
                            break;
                        }
                    }
                    if entry_found.is_some() {
                        break;
                    }
                    off += n;
                }
                found = entry_found;
            } else {
                let needle = component;
                found = self.find_in_dir(cluster, |entry| {
                    if entry.matches(needle) {
                        Ok(Some(*entry))
                    } else {
                        Ok(None)
                    }
                })?;
            }
            let Some(entry) = found else { return Ok(None) };
            cluster = entry.first_cluster;
            if entry.is_directory() {
                if cluster == 0 {
                    cluster = 0; // subdir always has a cluster
                }
            } else {
                return Ok(Some(entry));
            }
        }
        Ok(found)
    }

    /// Read a whole file into `out`, returning the file length.
    pub fn read_file(&mut self, entry: &DirEntry, out: &mut [u8]) -> Result<usize, EfiStatus> {
        let size = entry.size as usize;
        if size > out.len() {
            return Err(EFI_NOT_FOUND);
        }
        let mut cluster = entry.first_cluster;
        let mut done = 0usize;
        let cluster_bytes = self.volume.cluster_bytes();
        let mut buf = [0u8; MAX_CLUSTER_BYTES];
        while done < size && cluster != 0 {
            let sector = self.volume.cluster_to_sector(cluster) as u64;
            let sectors = self.volume.sectors_per_cluster as usize;
            let n = core::cmp::min(cluster_bytes, size - done);
            self.read_sectors(sector, sectors, &mut buf[..cluster_bytes])?;
            out[done..done + n].copy_from_slice(&buf[..n]);
            done += n;
            cluster = self.next_cluster(cluster)?;
        }
        Ok(done)
    }
}
