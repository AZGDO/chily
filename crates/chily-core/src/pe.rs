// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ parser, mapper and relocation engine.
//!
//! Handles the images the Windows boot chain consumes: EFI applications
//! (subsystem 10), boot applications (subsystem 16) and native kernel
//! drivers/`ntoskrnl.exe` (subsystem 1). Allocation-free: mapping writes into
//! a caller-provided image buffer.

use crate::util::{read_u16, read_u32, read_u64, ChilyError};

pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14c;

pub const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;
pub const IMAGE_SUBSYSTEM_EFI_APPLICATION: u16 = 10;
pub const IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION: u16 = 16;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;

pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
pub const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;

pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;

pub const IMAGE_REL_BASED_ABSOLUTE: u8 = 0;
pub const IMAGE_REL_BASED_DIR64: u8 = 10;
pub const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
pub const IMAGE_REL_BASED_HIGH: u8 = 1;
pub const IMAGE_REL_BASED_LOW: u8 = 2;

pub const MAX_SECTIONS: usize = 96;

/// A PE32+ section header.
#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn name_str(&self) -> &str {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }

    pub fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }

    pub fn is_uninitialized(&self) -> bool {
        self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
    }
}

/// A parsed PE32+ image header.
#[derive(Clone, Copy)]
pub struct PeImage<'a> {
    pub data: &'a [u8],
    pub machine: u16,
    pub number_of_sections: u16,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
    pub entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub checksum: u32,
    pub data_directories: [DataDirectory; 16],
    sections: [Section; MAX_SECTIONS],
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

impl DataDirectory {
    pub fn is_present(&self) -> bool {
        self.virtual_address != 0 && self.size != 0
    }
}

impl<'a> PeImage<'a> {
    /// Parse headers from a file image.
    pub fn parse(data: &'a [u8]) -> Result<Self, ChilyError> {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return Err(ChilyError::BadMagic);
        }
        let e_lfanew = read_u32(data, 0x3c)? as usize;
        if e_lfanew + 24 > data.len() {
            return Err(ChilyError::Truncated);
        }
        if read_u32(data, e_lfanew)? != IMAGE_NT_SIGNATURE {
            return Err(ChilyError::BadMagic);
        }
        let coff = e_lfanew + 4;
        let machine = read_u16(data, coff)?;
        let number_of_sections = read_u16(data, coff + 2)?;
        let size_of_optional_header = read_u16(data, coff + 16)?;
        let characteristics = read_u16(data, coff + 18)?;
        let opt = coff + 20;
        if opt + size_of_optional_header as usize > data.len() {
            return Err(ChilyError::Truncated);
        }
        let magic = read_u16(data, opt)?;
        if magic != 0x20b {
            // PE32 (0x10b) is not supported: the boot chain is 64-bit only.
            return Err(ChilyError::Unsupported);
        }
        let entry_point = read_u32(data, opt + 16)?;
        let image_base = read_u64(data, opt + 24)?;
        let section_alignment = read_u32(data, opt + 32)?;
        let file_alignment = read_u32(data, opt + 36)?;
        let size_of_image = read_u32(data, opt + 56)?;
        let size_of_headers = read_u32(data, opt + 60)?;
        let subsystem = read_u16(data, opt + 68)?;
        let dll_characteristics = read_u16(data, opt + 70)?;
        let stack_reserve = read_u64(data, opt + 72)?;
        let stack_commit = read_u64(data, opt + 80)?;
        let heap_reserve = read_u64(data, opt + 88)?;
        let heap_commit = read_u64(data, opt + 96)?;
        let checksum = read_u32(data, opt + 64)?;
        let mut data_directories = [DataDirectory::default(); 16];
        for i in 0..16 {
            data_directories[i] = DataDirectory {
                virtual_address: read_u32(data, opt + 112 + i * 8)?,
                size: read_u32(data, opt + 112 + i * 8 + 4)?,
            };
        }
        if number_of_sections as usize > MAX_SECTIONS {
            return Err(ChilyError::Unsupported);
        }
        let section_table = opt + size_of_optional_header as usize;
        let mut sections = [Section {
            name: [0; 8],
            virtual_size: 0,
            virtual_address: 0,
            size_of_raw_data: 0,
            pointer_to_raw_data: 0,
            characteristics: 0,
        }; MAX_SECTIONS];
        for i in 0..number_of_sections as usize {
            let s = section_table + i * 40;
            if s + 40 > data.len() {
                return Err(ChilyError::Truncated);
            }
            let mut name = [0u8; 8];
            name.copy_from_slice(&data[s..s + 8]);
            sections[i] = Section {
                name,
                virtual_size: read_u32(data, s + 8)?,
                virtual_address: read_u32(data, s + 12)?,
                size_of_raw_data: read_u32(data, s + 16)?,
                pointer_to_raw_data: read_u32(data, s + 20)?,
                characteristics: read_u32(data, s + 36)?,
            };
        }
        Ok(Self {
            data,
            machine,
            number_of_sections,
            size_of_optional_header,
            characteristics,
            entry_point,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem,
            dll_characteristics,
            stack_reserve,
            stack_commit,
            heap_reserve,
            heap_commit,
            checksum,
            data_directories,
            sections,
        })
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections[..self.number_of_sections as usize]
    }

    pub fn directory(&self, index: usize) -> DataDirectory {
        self.data_directories.get(index).copied().unwrap_or_default()
    }

    /// True if the image prefers to be loaded at an address other than its base.
    pub fn is_relocatable(&self) -> bool {
        self.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0
    }

    pub fn has_relocations(&self) -> bool {
        self.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC).is_present()
    }

    /// Convert an RVA to a file offset using the section table.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for section in self.sections() {
            let start = section.virtual_address;
            let size = core::cmp::max(section.virtual_size, section.size_of_raw_data);
            if rva >= start && rva < start.saturating_add(size) {
                let delta = rva - start;
                if delta >= section.size_of_raw_data {
                    return None; // in zero-filled virtual padding
                }
                return Some(section.pointer_to_raw_data as usize + delta as usize);
            }
        }
        None
    }

    /// Slice of the file backing an RVA range, if fully backed.
    pub fn rva_slice(&self, rva: u32, len: u32) -> Result<&'a [u8], ChilyError> {
        let off = self.rva_to_offset(rva).ok_or(ChilyError::BadOffset)?;
        self.data
            .get(off..off + len as usize)
            .ok_or(ChilyError::Truncated)
    }

    /// Copy headers and sections into `image` (must be `size_of_image` bytes)
    /// and apply base relocations for `load_base`.
    pub fn map(&self, image: &mut [u8], load_base: u64) -> Result<(), ChilyError> {
        if image.len() < self.size_of_image as usize {
            return Err(ChilyError::BufferTooSmall);
        }
        let size = self.size_of_image as usize;
        unsafe { core::ptr::write_bytes(image.as_mut_ptr(), 0, size) };
        let headers = core::cmp::min(self.size_of_headers as usize, self.data.len());
        image[..headers].copy_from_slice(&self.data[..headers]);
        for section in self.sections() {
            if section.is_uninitialized() {
                continue;
            }
            let raw = section.pointer_to_raw_data as usize;
            let raw_len = section.size_of_raw_data as usize;
            if raw + raw_len > self.data.len() {
                return Err(ChilyError::Truncated);
            }
            let dest = section.virtual_address as usize;
            let len = core::cmp::min(raw_len, section.virtual_size as usize);
            if dest + len > size {
                return Err(ChilyError::BadOffset);
            }
            image[dest..dest + len].copy_from_slice(&self.data[raw..raw + len]);
        }
        let delta = load_base.wrapping_sub(self.image_base);
        if delta != 0 && self.has_relocations() {
            self.apply_relocations(image, delta)?;
        }
        // Some x64 native images (notably hal.dll) ship without a relocation
        // table because their code/data references are position-independent.
        // They are still intentionally loaded at the Windows high-memory VA.
        Ok(())
    }

    /// Apply base relocations with the given delta.
    pub fn apply_relocations(&self, image: &mut [u8], delta: u64) -> Result<(), ChilyError> {
        let dir = self.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
        if !dir.is_present() {
            return Ok(());
        }
        let mut offset = 0usize;
        let block_end = dir.size as usize;
        while offset + 8 <= block_end {
            let rva = dir.virtual_address as usize + offset;
            if rva + 8 > image.len() {
                return Err(ChilyError::BadOffset);
            }
            let page_rva = read_u32(image, rva)?;
            let block_size = read_u32(image, rva + 4)? as usize;
            if block_size < 8 || offset + block_size > block_end {
                return Err(ChilyError::BadOffset);
            }
            let entries = (block_size - 8) / 2;
            for i in 0..entries {
                let entry_off = rva + 8 + i * 2;
                let entry = read_u16(image, entry_off)?;
                let kind = (entry >> 12) as u8;
                let ofs = (entry & 0xfff) as usize;
                let target = page_rva as usize + ofs;
                match kind {
                    IMAGE_REL_BASED_ABSOLUTE => {}
                    IMAGE_REL_BASED_DIR64 => {
                        if target + 8 > image.len() {
                            return Err(ChilyError::BadOffset);
                        }
                        let value = read_u64(image, target)?.wrapping_add(delta);
                        image[target..target + 8].copy_from_slice(&value.to_le_bytes());
                    }
                    IMAGE_REL_BASED_HIGHLOW => {
                        if target + 4 > image.len() {
                            return Err(ChilyError::BadOffset);
                        }
                        let value = (read_u32(image, target)? as u64).wrapping_add(delta) as u32;
                        image[target..target + 4].copy_from_slice(&value.to_le_bytes());
                    }
                    _ => return Err(ChilyError::Unsupported),
                }
            }
            offset += block_size;
        }
        Ok(())
    }


    /// Find an exported function by ASCII name in a mapped image.
    ///
    /// `mapped` is the image after [`PeImage::map`]; unlike file parsing, RVAs
    /// are direct offsets into this buffer. The returned RVA may be a forwarder
    /// RVA if it lies inside the export directory.
    pub fn export_by_name(&self, mapped: &[u8], wanted: &str) -> Result<Option<u32>, ChilyError> {
        let dir = self.directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        if !dir.is_present() { return Ok(None); }
        let base = dir.virtual_address as usize;
        if base + 40 > mapped.len() { return Err(ChilyError::Truncated); }
        let number_of_names = read_u32(mapped, base + 24)? as usize;
        let functions = read_u32(mapped, base + 28)? as usize;
        let names = read_u32(mapped, base + 32)? as usize;
        let ordinals = read_u32(mapped, base + 36)? as usize;
        // PE export name tables are sorted. Binary search is important here:
        // boot import binding otherwise performs millions of string scans under TCG.
        let wanted_b = wanted.as_bytes();
        let mut lo = 0usize;
        let mut hi = number_of_names;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let nrva = read_u32(mapped, names + mid * 4)? as usize;
            if nrva >= mapped.len() { return Err(ChilyError::BadOffset); }
            let end = mapped[nrva..].iter().position(|&b| b == 0).ok_or(ChilyError::Truncated)?;
            let name = &mapped[nrva..nrva + end];
            match name.cmp(wanted_b) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => {
                    let ord = read_u16(mapped, ordinals + mid * 2)? as usize;
                    let rva = read_u32(mapped, functions + ord * 4)?;
                    return Ok(Some(rva));
                }
            }
        }
        Ok(None)
    }
    /// Find an exported function by ordinal in a mapped image.
    pub fn export_by_ordinal(&self, mapped: &[u8], ordinal: u16) -> Result<Option<u32>, ChilyError> {
        let dir = self.directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        if !dir.is_present() { return Ok(None); }
        let base = dir.virtual_address as usize;
        if base + 40 > mapped.len() { return Err(ChilyError::Truncated); }
        let ordinal_base = read_u32(mapped, base + 16)?;
        let number_of_functions = read_u32(mapped, base + 20)? as usize;
        let functions = read_u32(mapped, base + 28)? as usize;
        if (ordinal as u32) < ordinal_base { return Ok(None); }
        let index = (ordinal as u32 - ordinal_base) as usize;
        if index >= number_of_functions || functions + index * 4 + 4 > mapped.len() { return Ok(None); }
        Ok(Some(read_u32(mapped, functions + index * 4)?))
    }

    /// Resolve all imports naming `dll_name` against `provider` loaded at
    /// `provider_base`, patching the IAT in this mapped image.
    pub fn resolve_imports_from(
        &self,
        mapped: &mut [u8],
        dll_name: &str,
        provider: &PeImage<'_>,
        provider_mapped: &[u8],
        provider_base: u64,
    ) -> Result<bool, ChilyError> {
        let mut any = false;
        for index in 0..64 {
            let Some(desc) = self.import_descriptor(index)? else { break };
            if !desc.dll_name().eq_ignore_ascii_case(dll_name) { continue; }
            any = true;
            let thunk_rva = if desc.original_first_thunk != 0 { desc.original_first_thunk } else { desc.first_thunk } as usize;
            let iat_rva = desc.first_thunk as usize;
            for n in 0..4096usize {
                if thunk_rva + n * 8 + 8 > mapped.len() || iat_rva + n * 8 + 8 > mapped.len() {
                    return Err(ChilyError::BadOffset);
                }
                let thunk = read_u64(mapped, thunk_rva + n * 8)?;
                if thunk == 0 { break; }
                let value = if thunk & (1u64 << 63) != 0 {
                    return Err(ChilyError::Unsupported); // ordinal imports are not needed for the core boot set
                } else {
                    let hint_name = thunk as usize;
                    if hint_name + 2 >= mapped.len() { return Err(ChilyError::BadOffset); }
                    let end = mapped[hint_name + 2..].iter().position(|&b| b == 0).ok_or(ChilyError::Truncated)?;
                    let name_bytes = &mapped[hint_name + 2..hint_name + 2 + end];
                    let name = core::str::from_utf8(name_bytes).map_err(|_| ChilyError::BadString)?;
                    let rva = provider.export_by_name(provider_mapped, name)?.ok_or(ChilyError::NotFound)?;
                    provider_base.wrapping_add(rva as u64)
                };
                mapped[iat_rva + n * 8..iat_rva + n * 8 + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        Ok(any)
    }

    /// Resolve every import descriptor against a set of provider images,
    /// binding each thunk to the first provider that exports the name.
    /// Returns the number of imports left unresolved.
    pub fn resolve_all(
        &self,
        mapped: &mut [u8],
        providers: &[Option<(PeImage<'_>, &[u8], u64, &str)>],
        self_base: u64,
    ) -> usize {
        let mut unresolved = 0usize;
        for index in 0..64 {
            let Ok(Some(desc)) = self.import_descriptor(index) else { break };
            let Some(desc) = Some(desc) else { break };
            let dll = desc.dll_name();
            let has_exact = providers.iter().flatten().any(|(_, _, _, pname)| pname.eq_ignore_ascii_case(dll));
            let thunk_rva = if desc.original_first_thunk != 0 { desc.original_first_thunk } else { desc.first_thunk } as usize;
            let iat_rva = desc.first_thunk as usize;
            for n in 0..4096usize {
                if thunk_rva + n * 8 + 8 > mapped.len() || iat_rva + n * 8 + 8 > mapped.len() { break }
                let Ok(thunk) = read_u64(mapped, thunk_rva + n * 8) else { break };
                if thunk == 0 { break }
                if thunk & (1u64 << 63) != 0 {
                    let ordinal = (thunk & 0xffff) as u16;
                    let mut bound = false;
                    for (pe, pmap, base, pname) in providers.iter().flatten() {
                        if *base == self_base { continue }
                        if has_exact && !pname.eq_ignore_ascii_case(dll) { continue }
                        if let Ok(Some(rva)) = pe.export_by_ordinal(pmap, ordinal) {
                            let value = base.wrapping_add(rva as u64);
                            mapped[iat_rva + n * 8..iat_rva + n * 8 + 8].copy_from_slice(&value.to_le_bytes());
                            bound = true;
                            break;
                        }
                    }
                    if !bound { unresolved += 1 }
                    continue
                }
                let hint_name = thunk as usize;
                if hint_name + 2 >= mapped.len() { break }
                let Some(end) = mapped[hint_name + 2..].iter().position(|&b| b == 0) else { break };
                let Ok(name) = core::str::from_utf8(&mapped[hint_name + 2..hint_name + 2 + end]) else { unresolved += 1; continue };
                let mut bound = false;
                for (pe, pmap, base, pname) in providers.iter().flatten() {
                    if *base == self_base { continue }
                    if has_exact && !pname.eq_ignore_ascii_case(dll) { continue }
                    if let Ok(Some(rva)) = pe.export_by_name(pmap, name) {
                        let mut value = base.wrapping_add(rva as u64);
                        // Forwarded exports point into the exporting image's export
                        // directory as ASCII module.function strings. The Server 2022
                        // hal.dll is almost entirely such forwards to ntoskrnl.
                        let ed = pe.directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
                        if ed.is_present() && rva >= ed.virtual_address && rva < ed.virtual_address.wrapping_add(ed.size) {
                            let fr = rva as usize;
                            if fr < pmap.len() {
                                if let Some(end) = pmap[fr..].iter().position(|&b| b == 0) {
                                    if let Ok(fwd) = core::str::from_utf8(&pmap[fr..fr + end]) {
                                        if let Some(dot) = fwd.find('.') {
                                            let fname = &fwd[dot + 1..];
                                            // hal.dll forwards to ntoskrnl; the kernel is
                                            // by far the largest provider image here.
                                            let mut best_len = 0usize;
                                            let mut best_val = None;
                                            for (pe2, pm2, b2, _) in providers.iter().flatten() {
                                                if pm2.len() > best_len {
                                                    best_len = pm2.len();
                                                    best_val = Some((pe2, pm2, b2));
                                                }
                                            }
                                            if let Some((pe2, pm2, b2)) = best_val {
                                                if let Ok(Some(rr)) = pe2.export_by_name(pm2, fname) {
                                                    value = (*b2).wrapping_add(rr as u64);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        mapped[iat_rva + n * 8..iat_rva + n * 8 + 8].copy_from_slice(&value.to_le_bytes());
                        bound = true;
                        break;
                    }
                }
                if !bound { unresolved += 1 }
            }
        }
        unresolved
    }

    /// Entry point as an RVA.
    pub fn entry_rva(&self) -> u32 {
        self.entry_point
    }

    /// Entry point virtual address when loaded at `load_base`.
    pub fn entry_va(&self, load_base: u64) -> u64 {
        load_base.wrapping_add(self.entry_point as u64)
    }

    /// Recompute the PE checksum.
    pub fn compute_checksum(&self) -> u32 {
        let mut sum: u64 = 0;
        let mut i = 0;
        let data = self.data;
        while i + 1 < data.len() {
            sum += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
            i += 2;
        }
        if i < data.len() {
            sum += data[i] as u64;
        }
        let checksum_off = self.checksum_offset();
        if let Some(cs_off) = checksum_off {
            // The checksum field itself is excluded.
            let old = read_u32(data, cs_off).unwrap_or(0) as u64;
            let old_word = (old & 0xffff) + (old >> 16);
            sum -= old_word;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u32 + data.len() as u32
    }

    fn checksum_offset(&self) -> Option<usize> {
        if self.data.len() < 0x40 {
            return None;
        }
        let e_lfanew = read_u32(self.data, 0x3c).ok()? as usize;
        Some(e_lfanew + 4 + 20 + 64)
    }

    /// Iterate import descriptors (name + IAT RVA + size).
    pub fn import_descriptor(&self, index: usize) -> Result<Option<ImportDescriptor>, ChilyError> {
        let dir = self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
        if !dir.is_present() {
            return Ok(None);
        }
        let base = dir.virtual_address as usize + index * 20;
        if index * 20 + 20 > dir.size as usize {
            return Ok(None);
        }
        let off = self.rva_to_offset(base as u32).ok_or(ChilyError::BadOffset)?;
        if off + 20 > self.data.len() {
            return Err(ChilyError::Truncated);
        }
        let original_first_thunk = read_u32(self.data, off)?;
        let name_rva = read_u32(self.data, off + 12)?;
        let first_thunk = read_u32(self.data, off + 16)?;
        if name_rva == 0 && first_thunk == 0 {
            return Ok(None);
        }
        let name_off = self.rva_to_offset(name_rva).ok_or(ChilyError::BadOffset)?;
        let end = self.data[name_off..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(ChilyError::Truncated)?;
        let mut name = [0u8; 64];
        let n = end.min(63);
        name[..n].copy_from_slice(&self.data[name_off..name_off + n]);
        Ok(Some(ImportDescriptor {
            name,
            name_len: n as u8,
            original_first_thunk,
            first_thunk,
        }))
    }
}

/// One import descriptor, DLL name as ASCII.
#[derive(Clone, Copy)]
pub struct ImportDescriptor {
    name: [u8; 64],
    name_len: u8,
    pub original_first_thunk: u32,
    pub first_thunk: u32,
}

impl ImportDescriptor {
    pub fn dll_name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}
