// SPDX-License-Identifier: MIT OR Apache-2.0
//! Physical-memory bookkeeping and x86-64 paging for the direct Windows handoff.

use crate::efi::{BootServicesRef, MemoryMap as EfiMemoryMap};
use crate::serial;
use core::ptr;

pub const PAGE: u64 = 0x1000;
pub const KERNEL_VA_BASE: u64 = 0xfffff80000000000;
pub const KERNEL_IMAGE_VA: u64 = 0xfffff80800000000;
pub const SELFMAP: u64 = 0xfffff68000000000;
pub const HAL_MEMORY: u64 = 0xffffffffffc00000;

pub const LOADER_SYSTEM_BLOCK: u32 = 1;
pub const LOADER_FREE: u32 = 2;
pub const LOADER_BAD: u32 = 3;
pub const LOADER_FIRMWARE_TEMPORARY: u32 = 5;
pub const LOADER_FIRMWARE_PERMANENT: u32 = 6;
pub const LOADER_OSLOADER_STACK: u32 = 8;
pub const LOADER_SYSTEM_CODE: u32 = 9;
pub const LOADER_HAL_CODE: u32 = 10;
pub const LOADER_BOOT_DRIVER: u32 = 11;
pub const LOADER_STARTUP_KERNEL_STACK: u32 = 15;
pub const LOADER_STARTUP_PCR_PAGE: u32 = 17;
pub const LOADER_REGISTRY_DATA: u32 = 19;
pub const LOADER_MEMORY_DATA: u32 = 20;
pub const LOADER_NLS_DATA: u32 = 21;
pub const LOADER_SPECIAL_MEMORY: u32 = 22;

pub const MAX_MAPPINGS: usize = 1536;

#[derive(Clone, Copy, Default)]
pub struct Mapping {
    pub va: u64,
    pub pa: u64,
    pub pages: u64,
    pub typ: u32,
}

pub struct MemoryMap {
    pub entries: [Mapping; MAX_MAPPINGS],
    pub len: usize,
    pub next_va: u64,
    pub pml4: u64,
}

impl MemoryMap {
    pub const fn new() -> Self {
        Self { entries: [Mapping { va: 0, pa: 0, pages: 0, typ: 0 }; MAX_MAPPINGS], len: 0, next_va: KERNEL_VA_BASE, pml4: 0 }
    }

    fn insert_at(&mut self, index: usize, m: Mapping) -> Result<(), ()> {
        if self.len >= MAX_MAPPINGS || index > self.len { return Err(()); }
        let mut i = self.len;
        while i > index {
            self.entries[i] = self.entries[i - 1];
            i -= 1;
        }
        self.entries[index] = m;
        self.len += 1;
        Ok(())
    }

    fn insert_sorted(&mut self, m: Mapping) -> Result<(), ()> {
        let mut i = 0usize;
        while i < self.len && self.entries[i].pa < m.pa { i += 1; }
        self.insert_at(i, m)
    }

    /// Insert a free physical range.
    pub fn add_free(&mut self, pa: u64, pages: u64) -> Result<(), ()> {
        if pages == 0 { return Ok(()); }
        self.insert_sorted(Mapping { va: 0, pa, pages, typ: LOADER_FREE })
    }

    /// Insert a non-free range that is not expected to overlap free memory.
    pub fn add_nonfree(&mut self, va: u64, pa: u64, pages: u64, typ: u32) -> Result<(), ()> {
        if pages == 0 { return Ok(()); }
        self.insert_sorted(Mapping { va, pa, pages, typ })
    }

    /// Carve an allocated range out of the free list and record its type.
    pub fn reserve(&mut self, va: u64, pa: u64, pages: u64, typ: u32) -> Result<(), ()> {
        if pages == 0 { return Ok(()); }
        let end = pa + pages * PAGE;
        for i in 0..self.len {
            let e = self.entries[i];
            if e.typ != LOADER_FREE { continue; }
            let eend = e.pa + e.pages * PAGE;
            if pa < e.pa || end > eend { continue; }

            if pa == e.pa && end == eend {
                self.entries[i] = Mapping { va, pa, pages, typ };
                return Ok(());
            }
            if pa == e.pa {
                self.entries[i].pa = end;
                self.entries[i].pages = (eend - end) / PAGE;
                return self.insert_at(i, Mapping { va, pa, pages, typ });
            }
            if end == eend {
                self.entries[i].pages = (pa - e.pa) / PAGE;
                return self.insert_at(i + 1, Mapping { va, pa, pages, typ });
            }

            let tail = Mapping { va: 0, pa: end, pages: (eend - end) / PAGE, typ: LOADER_FREE };
            self.entries[i].pages = (pa - e.pa) / PAGE;
            self.insert_at(i + 1, tail)?;
            return self.insert_at(i + 1, Mapping { va, pa, pages, typ });
        }

        // Firmware sometimes reports small holes inconsistently. Keep the
        // allocation visible rather than silently losing it.
        self.insert_sorted(Mapping { va, pa, pages, typ })
    }

    pub fn find_va(&self, pa: u64) -> Option<u64> {
        for e in &self.entries[..self.len] {
            if e.va != 0 && pa >= e.pa && pa < e.pa + e.pages * PAGE {
                return Some(e.va + (pa - e.pa));
            }
        }
        None
    }

    /// Process the UEFI memory map into Windows loader memory types.
    pub unsafe fn process_firmware_map<'a>(&mut self, bs: BootServicesRef, buf: &'a mut [u8]) -> Result<EfiMemoryMap<'a>, crate::efi::EfiStatus> {
        let map = unsafe { bs.memory_map(buf) }?;
        let mut off = 0usize;
        while off + 40 <= map.data.len() {
            let typ = u32::from_le_bytes(map.data[off..off+4].try_into().unwrap());
            let pa = u64::from_le_bytes(map.data[off+8..off+16].try_into().unwrap());
            let pages = u64::from_le_bytes(map.data[off+24..off+32].try_into().unwrap());
            // Reserved memory is deliberately not represented, matching Quibble:
            // holes often contain PCI BARs and must not be used or mapped.
            if typ != 0 && pages != 0 {
                // Only known-reclaimable RAM becomes allocatable free memory.
                // MMIO apertures (11/12) and runtime code/data (5/6) are device
                // or firmware-owned and must never be handed to Windows as RAM.
                // `wt == u32::MAX` means omit the range entirely; the loop
                // cursor is advanced below regardless of the outcome.
                let wt = match typ {
                    1 | 2 | 3 | 4 | 7 => LOADER_FREE,
                    9 | 10 | 13 => LOADER_SPECIAL_MEMORY,
                    8 => LOADER_BAD,
                    // EFI runtime services code/data must be visible to the
                    // kernel as firmware-permanent: it uses these descriptors
                    // to perform SetVirtualAddressMap and call runtime
                    // services. Omitting them leaves the kernel executing
                    // garbage when it calls into firmware.
                    5 | 6 => 6, // LoaderFirmwarePermanent
                    _ => u32::MAX, // reserved/MMIO: omit entirely
                };
                if wt == LOADER_FREE {
                    let _ = self.add_free(pa, pages);
                } else if wt != u32::MAX {
                    let va = self.next_va;
                    self.next_va += pages * PAGE;
                    let _ = self.add_nonfree(va, pa, pages, wt);
                }
                // Keep loader code/data identity-mapped in the loader map. The
                // first-4GiB large-page map also covers it, but recording the
                // correct Windows memory type matters for the handoff MDL.
                if typ == 1 || typ == 2 {
                    let _ = self.reserve(pa, pa, pages, LOADER_FIRMWARE_TEMPORARY);
                }
            }
            off += map.descriptor_size;
        }
        Ok(map)
    }

    /// Allocate pages and reserve them in the Windows memory map.
    pub unsafe fn allocate_mapped(&mut self, bs: BootServicesRef, pages: u64, typ: u32) -> Result<u64, crate::efi::EfiStatus> {
        let pa = unsafe { bs.allocate_pages(2, pages as usize) }?; // EfiLoaderData
        let va = self.next_va;
        self.next_va += pages * PAGE;
        if self.reserve(va, pa, pages, typ).is_err() {
            serial::print_str("CHILY: memory-map reservation overflow\r\n");
            return Err(crate::efi::EFI_LOAD_ERROR);
        }
        Ok(pa)
    }
}

#[inline]
fn pte_present_write(pa: u64) -> u64 {
    (pa & 0x000f_ffff_ffff_f000) | 0x3
}

unsafe fn alloc_table(bs: BootServicesRef, map: &mut MemoryMap) -> Result<u64, crate::efi::EfiStatus> {
    let pa = unsafe { bs.allocate_pages(3, 1) }?; // EfiBootServicesData
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE as usize) };
    if map.reserve(0, pa, 1, LOADER_MEMORY_DATA).is_err() {
        return Err(crate::efi::EFI_LOAD_ERROR);
    }
    Ok(pa)
}

/// Map one 4KiB page in the Chily-created x86-64 page tables.
pub unsafe fn map_4k(bs: BootServicesRef, map: &mut MemoryMap, va: u64, pa: u64) -> Result<(), crate::efi::EfiStatus> {
    let pml4 = map.pml4 as *mut u64;
    let i1 = ((va >> 39) & 0x1ff) as usize;
    let i2 = ((va >> 30) & 0x1ff) as usize;
    let i3 = ((va >> 21) & 0x1ff) as usize;
    let i4 = ((va >> 12) & 0x1ff) as usize;

    let mut e = unsafe { pml4.add(i1).read() };
    let pdpt = if e & 1 == 0 {
        let t = unsafe { alloc_table(bs, map) }?;
        unsafe { pml4.add(i1).write(pte_present_write(t)) };
        t
    } else { e & 0x000f_ffff_ffff_f000 };

    let pdptp = pdpt as *mut u64;
    e = unsafe { pdptp.add(i2).read() };
    let pd = if e & 1 == 0 {
        let t = unsafe { alloc_table(bs, map) }?;
        unsafe { pdptp.add(i2).write(pte_present_write(t)) };
        t
    } else { e & 0x000f_ffff_ffff_f000 };

    let pdp = pd as *mut u64;
    e = unsafe { pdp.add(i3).read() };
    if e & 0x81 == 0x81 {
        // Present 2 MiB large-page leaf, not a page-table pointer: descending
        // would write into the leaf's physical target (physical zero for the
        // first identity leaf). The identity map already covers exactly these
        // pages, so an equivalent mapping is complete.
        if e & 0x000f_ffff_ffff_f000 == pa & !0x1f_ffff {
            return Ok(());
        }
        return Err(crate::efi::EFI_LOAD_ERROR);
    }
    let pt = if e & 1 == 0 {
        let t = unsafe { alloc_table(bs, map) }?;
        unsafe { pdp.add(i3).write(pte_present_write(t)) };
        t
    } else { e & 0x000f_ffff_ffff_f000 };

    unsafe { (pt as *mut u64).add(i4).write(pte_present_write(pa)) };
    Ok(())
}

pub unsafe fn map_range(bs: BootServicesRef, map: &mut MemoryMap, va: u64, pa: u64, pages: u64) -> Result<(), crate::efi::EfiStatus> {
    for i in 0..pages {
        unsafe { map_4k(bs, map, va + i * PAGE, pa + i * PAGE) }?;
    }
    Ok(())
}

/// Create the paging root, identity-map the first 4 GiB with 2 MiB pages, and
/// install the Windows PTE self-map entry.
pub unsafe fn init_paging(bs: BootServicesRef, map: &mut MemoryMap) -> Result<(), crate::efi::EfiStatus> {
    let pml4 = unsafe { alloc_table(bs, map) }?;
    map.pml4 = pml4;

    let pdpt = unsafe { alloc_table(bs, map) }?;
    unsafe { (pml4 as *mut u64).write(pte_present_write(pdpt)) };

    for gb in 0..4u64 {
        let pd = unsafe { alloc_table(bs, map) }?;
        unsafe { (pdpt as *mut u64).add(gb as usize).write(pte_present_write(pd)) };
        for j in 0..512u64 {
            let phys = gb * 0x4000_0000 + j * 0x20_0000;
            unsafe { (pd as *mut u64).add(j as usize).write((phys & 0x000f_ffff_ffff_f000) | 0x83) };
        }
    }

    // Windows canonical self-map. Point one PML4 slot back at the root.
    let idx = ((SELFMAP >> 39) & 0x1ff) as usize;
    unsafe { (pml4 as *mut u64).add(idx).write(pte_present_write(pml4)) };
    // Windows Server 2022 selects and installs its dynamic PTE self-map slot
    // itself during MiRebaseDynamicRelocationRegions. Do not pre-populate the
    // dynamic region: top-level VA assignment allocates those PML4 slots.

    // The AMD64 HAL requires page directories for the last four megabytes of
    // virtual address space to exist before kernel entry. It uses
    // 0xffffffffffc00000 as a temporary mapping window while initializing its
    // own memory allocator. Leaf PTEs are intentionally left clear.
    let hi1 = ((HAL_MEMORY >> 39) & 0x1ff) as usize;
    let hi2 = ((HAL_MEMORY >> 30) & 0x1ff) as usize;
    let hi3 = ((HAL_MEMORY >> 21) & 0x1ff) as usize;
    let pdpt_hi = unsafe { alloc_table(bs, map) }?;
    unsafe { (pml4 as *mut u64).add(hi1).write(pte_present_write(pdpt_hi)) };
    let pd_hi = unsafe { alloc_table(bs, map) }?;
    unsafe { (pdpt_hi as *mut u64).add(hi2).write(pte_present_write(pd_hi)) };
    for i in 0..2usize {
        let pt_hi = unsafe { alloc_table(bs, map) }?;
        unsafe { (pd_hi as *mut u64).add(hi3 + i).write(pte_present_write(pt_hi)) };
    }

    let _ = HAL_MEMORY;
    Ok(())
}

/// Map every mapping that has a virtual address.
pub unsafe fn map_all(bs: BootServicesRef, map: &mut MemoryMap) -> Result<(), crate::efi::EfiStatus> {
    // Snapshot the mapping list first: map_range allocates page-table pages,
    // and each allocation inserts a new sorted entry into map.entries, shifting
    // later elements. Iterating the live array would silently skip entries.
    static mut SNAPSHOT: [Mapping; MAX_MAPPINGS] = [Mapping { va: 0, pa: 0, pages: 0, typ: 0 }; MAX_MAPPINGS];
    let snap = unsafe { &mut *ptr::addr_of_mut!(SNAPSHOT) };
    let n = map.len;
    snap[..n].copy_from_slice(&map.entries[..n]);
    for i in 0..n {
        let m = snap[i];
        if m.va != 0 {
            unsafe { map_range(bs, map, m.va, m.pa, m.pages) }?;
        }
    }
    // Page zero is deliberately mapped: old HAL initialization paths read the
    // real-mode IVT/BDA unless legacy services are explicitly disabled.
    unsafe { map_4k(bs, map, 0, 0) }?;
    Ok(())
}

/// Write the Windows x64 memory-descriptor list into freshly allocated pages.
/// Returns (physical, virtual, pages).
pub unsafe fn build_mdl(bs: BootServicesRef, map: &mut MemoryMap, list_head_va: u64) -> Result<(u64, u64, u64), crate::efi::EfiStatus> {
    // Budget generously for reservation growth: interior splits of free
    // ranges add entries, and mapping this buffer itself may allocate page
    // tables that reserve further entries. Everything is finalized before
    // serialization so list length and links are consistent.
    let count = map.len + 64;
    let bytes = count * 0x30;
    let pages = ((bytes + PAGE as usize - 1) / PAGE as usize) as u64;
    let pa = unsafe { map.allocate_mapped(bs, pages, LOADER_MEMORY_DATA) }?;
    let va = map.find_va(pa).ok_or(crate::efi::EFI_LOAD_ERROR)?;

    // Map the buffer before serializing: page-table allocations and their
    // reservations are complete before the list is written.
    unsafe { map_range(bs, map, va, pa, pages) }?;

    if map.len > count {
        serial::print_str("CHILY: memory descriptor overflow\r\n");
        return Err(crate::efi::EFI_LOAD_ERROR);
    }

    for i in 0..map.len {
        let at = pa + i as u64 * 0x30;
        let next = if i + 1 < map.len { va + (i as u64 + 1) * 0x30 } else { list_head_va };
        let prev = if i == 0 { list_head_va } else { va + (i as u64 - 1) * 0x30 };
        unsafe {
            (at as *mut u64).write(next);
            ((at + 8) as *mut u64).write(prev);
            ((at + 0x18) as *mut u32).write(map.entries[i].typ);
            ((at + 0x20) as *mut u64).write(map.entries[i].pa / PAGE);
            ((at + 0x28) as *mut u64).write(map.entries[i].pages);
        }
    }

    Ok((pa, va, pages))
}

