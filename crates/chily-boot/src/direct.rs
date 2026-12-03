// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native direct Windows kernel loader.
//!
//! This is intentionally architecture-specific: x86-64 Windows 10/Server 2019+
//! booting from UEFI. The layout constants are the Windows kernel loader ABI,
//! not UEFI ABI.

use crate::{disk, efi, memory, serial};
use crate::efi::{BootServicesRef, EfiHandle, EfiStatus, SystemTable};
use chily_core::ntfs::{BlockRead, Ntfs, NtfsScratch};
use chily_core::pe::PeImage;
use chily_core::util::ChilyError;
use core::fmt::Write;
use core::ptr;

const EFI_LOAD_ERROR: EfiStatus = efi::EFI_LOAD_ERROR;
const PAGE: u64 = memory::PAGE;
const KI_USER_SHARED_DATA: u64 = 0xfffff78000000000;
const KERNEL_STACK_PAGES: u64 = 8;
const IDTGDT_PAGES: u64 = 7;
const PCR_PAGES: u64 = 0xc;
const LOADER_BLOCK_SIZE: usize = 0x160;
const EXTENSION_SIZE: usize = 0xe38;
const STORE_PAGES: u64 = 8;
const MAX_FILE: u64 = 96 * 1024 * 1024;

fn pages_for(size: u64) -> u64 { (size + PAGE - 1) / PAGE }

unsafe fn w32(pa: u64, v: u32) { unsafe { ptr::write(pa as *mut u32, v) } }
unsafe fn w64(pa: u64, v: u64) { unsafe { ptr::write(pa as *mut u64, v) } }
unsafe fn w16(pa: u64, v: u16) { unsafe { ptr::write(pa as *mut u16, v) } }
unsafe fn w8(pa: u64, v: u8) { unsafe { ptr::write(pa as *mut u8, v) } }

unsafe fn write_ascii(pa: u64, s: &str) -> u64 {
    for (i, b) in s.bytes().enumerate() { unsafe { w8(pa + i as u64, b) } }
    unsafe { w8(pa + s.len() as u64, 0) };
    s.len() as u64 + 1
}

unsafe fn write_utf16(pa: u64, s: &str) -> u64 {
    let mut n = 0u64;
    for c in s.encode_utf16() {
        unsafe { w16(pa + n * 2, c) };
        n += 1;
    }
    unsafe { w16(pa + n * 2, 0) };
    (n + 1) * 2
}

unsafe fn self_list(pa: u64, va: u64, off: u64) {
    let p = va + off;
    unsafe {
        w64(pa + off, p);
        w64(pa + off + 8, p);
    }
}

pub struct BootImage {
    pub file_pa: u64,
    pub file_size: u64,
    pub image_pa: u64,
    pub image_pages: u64,
    pub va: u64,
    pub size: u32,
    pub entry: u64,
    pub checksum: u32,
}

unsafe fn allocate_at(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    va: u64,
    pages: u64,
    typ: u32,
) -> Result<u64, EfiStatus> {
    let pa = unsafe { bs.allocate_pages(2, pages as usize) }?;
    if map.reserve(va, pa, pages, typ).is_err() { return Err(EFI_LOAD_ERROR); }
    unsafe { ptr::write_bytes(pa as *mut u8, 0, (pages * PAGE) as usize) };
    Ok(pa)
}

unsafe fn allocate_next(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    pages: u64,
    typ: u32,
) -> Result<(u64, u64), EfiStatus> {
    let pa = unsafe { map.allocate_mapped(bs, pages, typ) }?;
    let va = map.find_va(pa).ok_or(EFI_LOAD_ERROR)?;
    unsafe { ptr::write_bytes(pa as *mut u8, 0, (pages * PAGE) as usize) };
    Ok((pa, va))
}

unsafe fn read_ntfs_file(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    ntfs: &Ntfs,
    reader: &mut disk::EfiBlockReader<'_>,
    path: &str,
    typ: u32,
) -> Result<(u64, u64, u64), EfiStatus> {
    static mut SCRATCH: NtfsScratch = NtfsScratch::new();
    let scratch = unsafe { &mut *ptr::addr_of_mut!(SCRATCH) };
    let inode = ntfs.lookup_path(reader, path, scratch).map_err(|_| EFI_LOAD_ERROR)?;
    let size = ntfs.file_size(reader, inode, scratch).map_err(|_| EFI_LOAD_ERROR)?;
    if size == 0 || size > MAX_FILE { return Err(EFI_LOAD_ERROR); }
    let pages = pages_for(size);
    let (pa, va) = unsafe { allocate_next(bs, map, pages, typ) }?;
    let slice = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, size as usize) };
    let got = ntfs.read_file(reader, inode, 0, slice, scratch).map_err(|_| EFI_LOAD_ERROR)?;
    if got as u64 != size { return Err(EFI_LOAD_ERROR); }
    Ok((pa, va, size))
}

unsafe fn load_pe_at(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    file_pa: u64,
    file_size: u64,
    va: u64,
    typ: u32,
) -> Result<BootImage, EfiStatus> {
    let file = unsafe { core::slice::from_raw_parts(file_pa as *const u8, file_size as usize) };
    let pe = PeImage::parse(file).map_err(|_| EFI_LOAD_ERROR)?;
    let pages = pages_for(pe.size_of_image as u64);
    let image_pa = unsafe { allocate_at(bs, map, va, pages, typ) }?;
    let mapped = unsafe { core::slice::from_raw_parts_mut(image_pa as *mut u8, pe.size_of_image as usize) };
    pe.map(mapped, va).map_err(|e| {
        serial::print_str("CHILY: PE map failed: ");
        serial::fmt_err(&e);
        serial::print_str("\r\n");
        EFI_LOAD_ERROR
    })?;
    Ok(BootImage {
        file_pa,
        file_size,
        image_pa,
        image_pages: pages,
        va,
        size: pe.size_of_image,
        entry: pe.entry_va(va),
        checksum: pe.checksum,
    })
}

fn image_parts(img: &BootImage) -> (&'static [u8], &'static mut [u8]) {
    unsafe {
        (
            core::slice::from_raw_parts(img.file_pa as *const u8, img.file_size as usize),
            core::slice::from_raw_parts_mut(img.image_pa as *mut u8, img.size as usize),
        )
    }
}

unsafe fn resolve_pair(a: &BootImage, aname: &str, b: &BootImage) -> Result<(), EfiStatus> {
    let (af, am) = image_parts(a);
    let (bf, bm) = image_parts(b);
    let ape = PeImage::parse(af).map_err(|_| EFI_LOAD_ERROR)?;
    let bpe = PeImage::parse(bf).map_err(|_| EFI_LOAD_ERROR)?;
    ape.resolve_imports_from(am, aname, &bpe, bm, b.va).map_err(|e| {
        serial::print_str("CHILY: import resolution failed: ");
        serial::fmt_err(&e);
        serial::print_str("\r\n");
        EFI_LOAD_ERROR
    })?;
    Ok(())
}

/// Generate KLDR_DATA_TABLE_ENTRY records for kernel/HAL in one contiguous
/// allocation. x64 layout size is 0xe8; offsets follow the native ABI.
unsafe fn generate_image_entries(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    kernel: &BootImage,
    hal: &BootImage,
    head_pa: u64,
    head_va: u64,
) -> Result<(), EfiStatus> {
    // Both fixed-size records come first; the variable-length name strings
    // follow them. Interleaving strings between records put the HAL record at
    // a variable offset, and the explicit circular wiring below then overwrote
    // the kernel name bytes with list links.
    let (pa, va) = unsafe { allocate_next(bs, map, 1, memory::LOADER_SYSTEM_BLOCK) }?;
    let first_pa = pa;
    let second_pa = pa + 0xe8;
    let first_va2 = va;
    let second_va = va + 0xe8;
    let mut p_pa = pa + 2 * 0xe8;
    let mut p_va = va + 2 * 0xe8;

    for (img, name, full, is_hal, dte_pa) in [
        (kernel, "ntoskrnl.exe", r"\Windows\system32\ntoskrnl.exe", false, first_pa),
        (hal, "hal.dll", r"\Windows\system32\hal.dll", true, second_pa),
    ] {
        unsafe {
            w64(dte_pa + 0x10, 0);
            w32(dte_pa + 0x18, 0);
            w64(dte_pa + 0x30, img.va);
            w64(dte_pa + 0x38, img.entry);
            w32(dte_pa + 0x40, img.size);
            w32(dte_pa + 0x78, img.checksum);
            w32(dte_pa + 0x68, if is_hal { 0x04004000 } else { 0x4000 });
            w16(dte_pa + 0x6c, 1);
        }

        let base_len = name.encode_utf16().count() as u16 * 2;
        let base_pa = p_pa;
        let base_va = p_va;
        let used = unsafe { write_utf16(base_pa, name) };
        p_pa += used;
        p_va += used;
        unsafe {
            w16(dte_pa + 0x58, base_len);
            w16(dte_pa + 0x5a, base_len);
            w64(dte_pa + 0x60, base_va);
        }

        let full_len = full.encode_utf16().count() as u16 * 2;
        let full_pa = p_pa;
        let full_va = p_va;
        let used = unsafe { write_utf16(full_pa, full) };
        p_pa += used;
        p_va += used;
        unsafe {
            w16(dte_pa + 0x48, full_len);
            w16(dte_pa + 0x4a, full_len);
            w64(dte_pa + 0x50, full_va);
        }
    }

    unsafe {
        w64(head_pa, first_va2);
        w64(head_pa + 8, second_va);
        w64(first_pa, second_va);
        w64(first_pa + 8, head_va);
        w64(second_pa, head_va);
        w64(second_pa + 8, first_va2);
    }
    Ok(())
}

unsafe fn init_loader_store(
    store_pa: u64,
    store_va: u64,
    registry_va: u64,
    registry_size: u64,
    kernel_stack_va: u64,
    pcr_va: u64,
    nls: [u64; 3],
) {
    let lp_pa = store_pa;
    let lp_va = store_va;
    let ext_pa = store_pa + 0x200;
    let ext_va = store_va + 0x200;
    let nls_pa = store_pa + 0x1100;
    let nls_va = store_va + 0x1100;
    let arc_pa = store_pa + 0x1120;
    let arc_va = store_va + 0x1120;
    let str_pa = store_pa + 0x1200;
    let str_va = store_va + 0x1200;

    unsafe {
        ptr::write_bytes(store_pa as *mut u8, 0, (STORE_PAGES * PAGE) as usize);

        w32(lp_pa, 10);
        w32(lp_pa + 4, 0);
        w32(lp_pa + 8, LOADER_BLOCK_SIZE as u32);
        w32(lp_pa + 0xc, 1);
        self_list(lp_pa, lp_va, 0x10);
        self_list(lp_pa, lp_va, 0x20);
        self_list(lp_pa, lp_va, 0x30);
        self_list(lp_pa, lp_va, 0x40);
        self_list(lp_pa, lp_va, 0x50);
        self_list(lp_pa, lp_va, 0x60);
        self_list(lp_pa, lp_va, 0x70);
        w64(lp_pa + 0x80, kernel_stack_va);
        w64(lp_pa + 0x88, pcr_va + 0x180);
        w64(lp_pa + 0xa0, KERNEL_STACK_PAGES * PAGE);
        w32(lp_pa + 0xa4, registry_size as u32);
        w64(lp_pa + 0xa8, registry_va);
        w64(lp_pa + 0xb0, 0); // ConfigurationRoot: filled by the hardware tree implementation
        w64(lp_pa + 0xe0, nls_va);
        w64(lp_pa + 0xe8, arc_va);
        w64(lp_pa + 0xf0, ext_va);

        // FirmwareInformation: EFI bit in the first dword.
        w32(lp_pa + 0x108, 1);

        // NLS_DATA_BLOCK.
        w64(nls_pa, nls[0]);
        w64(nls_pa + 8, nls[1]);
        w64(nls_pa + 0x10, nls[2]);

        // ARC_DISK_INFORMATION has an empty signature list for now.
        self_list(arc_pa, arc_va, 0);

        // ARC and path strings.
        let mut a = str_pa;
        let mut v = str_va;
        let arc = "multi(0)disk(0)rdisk(0)partition(4)";
        let n = write_ascii(a, arc);
        w64(lp_pa + 0xb8, v);
        a += n; v += n;
        let n = write_ascii(a, arc);
        w64(lp_pa + 0xc0, v);
        a += n; v += n;
        let n = write_ascii(a, r"\Windows\");
        w64(lp_pa + 0xc8, v);
        a += n; v += n;
        let n = write_ascii(a, "\\");
        w64(lp_pa + 0xd0, v);
        a += n; v += n;
        let n = write_ascii(a, "DEBUG DEBUGPORT=COM1 BAUDRATE=115200");
        w64(lp_pa + 0xd8, v);
        let _ = (a, v);

        // Win10 21H1+ loader extension. Most optional pointers remain zero;
        // mandatory list heads are self-linked and version/time/frequency are set.
        w32(ext_pa, EXTENSION_SIZE as u32);
        w32(ext_pa + 4, 2); // Profile.Status
        self_list(ext_pa, ext_va, 0x68);  // FirmwareDescriptorListHead
        w64(ext_pa + 0x78, 1);            // AcpiTable sentinel used by freeldr/Quibble
        self_list(ext_pa, ext_va, 0xe8);  // BootApplicationPersistentData
        self_list(ext_pa, ext_va, 0x138); // AttachedHives
        w32(ext_pa + 0x158, 10);          // max entropy sources
        w64(ext_pa + 0x9c0, 3_000_000_000); // processor counter frequency approximation
        self_list(ext_pa, ext_va, 0xa18); // HalExtensionModuleList
        self_list(ext_pa, ext_va, 0xa90); // ApiSetSchemaExtensions
        w64(ext_pa + 0xa40, 2);           // DbgRtcBootTime
        w32(ext_pa + 0xb88, 0x0a000008);  // NTDDI_WIN10_20H1
    }
}

unsafe fn write_tss(tss_pa: u64, rsp0: u64, ist: [u64; 8]) {
    unsafe {
        w64(tss_pa + 4, rsp0); // x64 KTSS has a u32 reserved field before Rsp0
        for (i, v) in ist.iter().enumerate() {
            w64(tss_pa + 0x24 + i as u64 * 8, *v);
        }
        w16(tss_pa + 0x66, 0x68); // IoMapBase = end of TSS
    }
}

fn print_hex64(prefix: &str, v: u64) {
    serial::print_str(prefix);
    serial::print_fmt(format_args!("{:#x}\r\n", v));
}

/// Locate, load and enter the Windows kernel directly. Returns only when a
/// preparatory step fails; success never returns.
pub unsafe fn direct_boot(image_handle: EfiHandle, _st: &mut SystemTable, bs: BootServicesRef) -> Result<EfiStatus, EfiStatus> {
    static mut MAPBUF: [u8; 256 * 1024] = [0; 256 * 1024];
    static mut BOUNCE: [u8; 64 * 1024] = [0; 64 * 1024];
    static mut SCRATCH: NtfsScratch = NtfsScratch::new();

    serial::print_str("CHILY: native direct kernel boot starting\r\n");

    let buf = unsafe { &mut *ptr::addr_of_mut!(MAPBUF) };
    let mut map = memory::MemoryMap::new();
    unsafe { map.process_firmware_map(bs, buf) }?;
    unsafe { memory::init_paging(bs, &mut map) }?;

    // edk2 executes boot applications at their PE preferred-base linear
    // addresses (0x140000000+ for this binary), not at the identity-mapped
    // physical load address. The Windows handoff page tables must therefore
    // translate that high execution window to the same physical pages, or the
    // very first instruction fetch after switching CR3 faults.
    // The execution alias is only a virtual mapping: the physical pages are
    // already described once by the firmware-map conversion, so this range is
    // mapped into the page tables after map_all without a second MDL entry.
    let mut own_img_pa = 0u64;
    let mut own_img_pages = 0u64;
    if let Ok(proto) = unsafe { bs.handle_protocol(image_handle, &efi::EFI_LOADED_IMAGE_PROTOCOL_GUID) } {
        let li = proto as *mut efi::LoadedImageProtocol;
        own_img_pa = unsafe { (*li).image_base } as u64;
        let img_size = unsafe { (*li).image_size };
        own_img_pages = (img_size + PAGE - 1) / PAGE;
        print_hex64("CHILY: own image phys ", own_img_pa);
    }

    // Find the first NTFS volume containing the real Windows kernel.
    let handles = unsafe { disk::block_devices(bs) }.unwrap_or(&mut []);
    let mut chosen: *mut efi::BlockIoProtocol = core::ptr::null_mut();
    let mut ntfs_opt: Option<Ntfs> = None;
    for h in handles.iter() {
        let Ok(proto) = (unsafe { bs.handle_protocol(*h, &efi::EFI_BLOCK_IO_PROTOCOL_GUID) }) else { continue };
        let bounce = unsafe { &mut *ptr::addr_of_mut!(BOUNCE) };
        let Ok(mut reader) = (unsafe { disk::EfiBlockReader::new(proto as *mut efi::BlockIoProtocol, bounce) }) else { continue };
        if let Ok(ntfs) = Ntfs::init(&mut reader) {
            let scratch = unsafe { &mut *ptr::addr_of_mut!(SCRATCH) };
            if ntfs.lookup_path(&mut reader, r"Windows\System32\ntoskrnl.exe", scratch).is_ok() {
                chosen = proto as *mut efi::BlockIoProtocol;
                ntfs_opt = Some(ntfs);
                break;
            }
        }
    }
    if chosen.is_null() {
        serial::print_str("CHILY: no NTFS Windows volume found\r\n");
        return Err(efi::EFI_NOT_FOUND);
    }
    let ntfs = ntfs_opt.unwrap();
    let bounce = unsafe { &mut *ptr::addr_of_mut!(BOUNCE) };
    let mut reader = unsafe { disk::EfiBlockReader::new(chosen, bounce) }.map_err(|_| EFI_LOAD_ERROR)?;

    serial::print_str("CHILY: loading kernel, HAL, registry and NLS from NTFS\r\n");
    let (kfile_pa, _kfile_va, kfile_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\System32\ntoskrnl.exe", memory::LOADER_SYSTEM_BLOCK) }?;
        let mut ksum = 0u64;
    for i in 0..kfile_size {
        ksum = ksum.wrapping_mul(0x100000001b3).wrapping_add(unsafe { ptr::read((kfile_pa + i) as *const u8) } as u64);
    }
    print_hex64("CHILY: ntoskrnl file fnv ", ksum);
let kernel = unsafe { load_pe_at(bs, &mut map, kfile_pa, kfile_size, memory::KERNEL_IMAGE_VA, memory::LOADER_SYSTEM_CODE) }?;
    print_hex64("CHILY: ntoskrnl entry ", kernel.entry);

    let hal_va = memory::KERNEL_IMAGE_VA + kernel.image_pages * PAGE;
    let (hfile_pa, _hfile_va, hfile_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\System32\hal.dll", memory::LOADER_SYSTEM_BLOCK) }?;
    let hal = unsafe { load_pe_at(bs, &mut map, hfile_pa, hfile_size, hal_va, memory::LOADER_HAL_CODE) }?;
    print_hex64("CHILY: hal entry ", hal.entry);

    // Core boot modules the kernel and HAL import from. bootvid/pshed/kdcom
    // are required: the kernel calls BOOTVID functions through its IAT very
    // early in initialization, and unresolved IAT slots still hold their
    // original hint/name RVAs, which sends execution into low memory.
    let mut extra: [Option<BootImage>; 3] = [None, None, None];
    let mut next_va = memory::KERNEL_IMAGE_VA + kernel.image_pages * PAGE + hal.image_pages * PAGE;
    for (i, name) in [r"Windows\System32\bootvid.dll", r"Windows\System32\pshed.dll", r"Windows\System32\kdcom.dll"].iter().enumerate() {
        if let Ok((fpa, _fva, fsize)) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, name, memory::LOADER_SYSTEM_BLOCK) } {
            if let Ok(img) = unsafe { load_pe_at(bs, &mut map, fpa, fsize, next_va, memory::LOADER_SYSTEM_CODE) } {
                next_va += img.image_pages * PAGE;
                extra[i] = Some(img);
            }
        }
    }

    unsafe { resolve_pair(&kernel, "hal.dll", &hal)? };
    unsafe { resolve_pair(&hal, "ntoskrnl.exe", &kernel)? };

    // Resolve every remaining import across the whole core module set,
    // including API-set contract names (ext-ms-win-ntos-*) satisfied from
    // kernel/HAL exports where possible.
    {
        let mut plist: [(PeImage, &[u8], u64); 5] = unsafe { core::mem::zeroed() };
        let mut pn = 0usize;
        let mut all: [Option<&BootImage>; 5] = [Some(&hal), Some(&kernel), None, None, None];
        let mut ei = 2;
        for e in extra.iter() {
            if let Some(e) = e { if ei < 5 { all[ei] = Some(e); ei += 1; } }
        }
        for im in all.iter().flatten() {
            let (f, m) = image_parts(im);
            if pn < 5 {
                if let Ok(peimg) = PeImage::parse(f) {
                    plist[pn] = (peimg, m, im.va);
                    pn += 1;
                }
            }
        }
        let plist = &plist[..pn];
        let mut total_unresolved = 0usize;
        for im in all.iter().flatten() {
            let (f, m) = image_parts(im);
            if let Ok(peimg) = PeImage::parse(f) {
                total_unresolved += peimg.resolve_all(m, plist);
            }
        }
        serial::print_fmt(format_args!("CHILY: core imports bound, {} unresolved\r\n", total_unresolved));
    }
    serial::print_str("CHILY: kernel/HAL imports resolved\r\n");

    let (reg_pa, reg_va, reg_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\System32\config\SYSTEM", memory::LOADER_REGISTRY_DATA) }?;
    serial::print_fmt(format_args!("CHILY: SYSTEM hive {} bytes\r\n", reg_size));

    let mut nls_ptrs = [0u64; 3];
    for (i, path) in [r"Windows\System32\c_1252.nls", r"Windows\System32\c_437.nls", r"Windows\System32\l_intl.nls"].iter().enumerate() {
        if let Ok((_pa, va, _sz)) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, path, memory::LOADER_NLS_DATA) } {
            nls_ptrs[i] = va;
        }
    }

    // Loader block/extension and small shared objects.
    let (store_pa, store_va) = unsafe { allocate_next(bs, &mut map, STORE_PAGES, memory::LOADER_SYSTEM_BLOCK) }?;

    // PCR and user-shared data page.
    let (pcr_pa, pcr_va) = unsafe { allocate_next(bs, &mut map, PCR_PAGES, memory::LOADER_STARTUP_PCR_PAGE) }?;
    let _usd_pa = unsafe { allocate_at(bs, &mut map, KI_USER_SHARED_DATA, 1, memory::LOADER_STARTUP_PCR_PAGE) }?;

    // Windows 10 20H2+ expects GDT/TSS/IDT together in seven pages.
    let (idtgdt_pa, idtgdt_va) = unsafe { allocate_next(bs, &mut map, IDTGDT_PAGES, memory::LOADER_MEMORY_DATA) }?;
    let gdt_pa = idtgdt_pa;
    let gdt_va = idtgdt_va;
    let tss_pa = idtgdt_pa + 0x400;
    let tss_va = idtgdt_va + 0x400;
    let idt_pa = idtgdt_pa + 3 * PAGE;
    let idt_va = idtgdt_va + 3 * PAGE;
    unsafe { crate::x64::initialize_gdt(gdt_pa, tss_pa, tss_va) };

    // Kernel stack. Quibble's empirical upper bound includes dispatcher/ISR
    // headroom for modern kernels; keeping it costs little boot time.
    let initial_stack_pages = (KERNEL_STACK_PAGES + 1) * 2 + 800;
    let (stack_pa, stack_va) = unsafe { allocate_next(bs, &mut map, initial_stack_pages, memory::LOADER_STARTUP_KERNEL_STACK) }?;
    let kernel_stack_mid = stack_va + (KERNEL_STACK_PAGES + 1) * PAGE;

    // The kernel is entered at the end of a separate normal stack. Eight IST
    // stacks are also populated because early exception/NMI paths use them.
    let boot_stack_pages = KERNEL_STACK_PAGES + 1;
    let (_rsp_pa, rsp_va) = unsafe { allocate_next(bs, &mut map, boot_stack_pages, memory::LOADER_STARTUP_KERNEL_STACK) }?;
    let rsp0 = rsp_va + boot_stack_pages * PAGE;
    let mut ist = [0u64; 8];
    for item in ist.iter_mut() {
        let (_pa, va) = unsafe { allocate_next(bs, &mut map, boot_stack_pages, memory::LOADER_STARTUP_KERNEL_STACK) }?;
        *item = va + boot_stack_pages * PAGE;
    }
    unsafe { write_tss(tss_pa, rsp0, ist) };
    let _ = stack_pa;

    unsafe { init_loader_store(store_pa, store_va, reg_va, reg_size, kernel_stack_mid, pcr_va, nls_ptrs) };

    // Generate kernel/HAL loader entries and attach them to LoadOrderListHead.
    unsafe { generate_image_entries(bs, &mut map, &kernel, &hal, store_pa + 0x10, store_va + 0x10)? };
    serial::print_str("CHILY: loader block initialized\r\n");

    // Map all high-memory objects in the new page tables before building the
    // final Windows memory descriptor list.
    unsafe { memory::map_all(bs, &mut map) }?;
    if own_img_pages != 0 {
        // The rust UEFI link layout leaves a several-hundred-MiB gap before
        // .eh_frame, so the loaded image spans far more memory than its code
        // and data use. Mapping the entire span one 4 KiB page at a time is
        // pathologically slow for zero benefit: only the low megabytes with
        // .text/.rdata/.data execute during the transition.
        let alias_pages = own_img_pages.min(4096);
        unsafe { memory::map_range(bs, &mut map, 0x140000000, own_img_pa, alias_pages) }?;
    }
    let (_mdl_pa, mdl_va, _mdl_pages) = unsafe { memory::build_mdl(bs, &mut map, store_va + 0x20) }?;
    if map.len != 0 {
        let first = mdl_va;
        let last = mdl_va + (map.len as u64 - 1) * 0x28;
        unsafe {
            w64(store_pa + 0x20, first);
            w64(store_pa + 0x28, last);
        }
    }
    serial::print_fmt(format_args!("CHILY: {} memory descriptors, paging root {:#x}\r\n", map.len, map.pml4));

    // Exit boot services with a fresh key. No UEFI boot-service call is legal
    // after this point.
    let mut final_map_buf = [0u8; 128 * 1024];
    let final_map = unsafe { bs.memory_map(&mut final_map_buf) }?;
    serial::print_str("CHILY: exiting UEFI boot services\r\n");
    let status = unsafe { ((*bs.0).exit_boot_services)(image_handle, final_map.map_key) };
    if status != efi::EFI_SUCCESS {
        serial::print_fmt(format_args!("CHILY: ExitBootServices failed {:#x}\r\n", status));
        return Err(status);
    }

    // Switch to the Windows-style page tables. The first 4GiB identity map keeps
    // this trampoline, its stack and the remaining pre-handoff code executable.
    unsafe {
        crate::x64::write_cr4(crate::x64::read_cr4() | 0x80); // PGE
        crate::x64::write_cr0((crate::x64::read_cr0() | 0x10000 | 0x40000) & !2); // WP|AM, clear MP
        serial::print_str("CHILY: pre-cr3 ok\r\n");
        let rip_now: u64;
        unsafe { core::arch::asm!("lea {}, [rip]", out(reg) rip_now) };
        print_hex64("CHILY: runtime rip ", rip_now);
        crate::x64::write_cr3(map.pml4);
    }
    serial::print_str("CHILY: cr3 switched\r\n");

    // From here only virtual addresses in the Windows loader map are safe for
    // handoff-owned objects.
    unsafe {
        crate::x64::set_gdt(gdt_va);
        serial::print_str("CHILY: gdt ok\r\n");
        crate::x64::set_idt(idt_va);
        serial::print_str("CHILY: idt ok\r\n");
        crate::x64::wrmsr(0xc0000080, crate::x64::rdmsr(0xc0000080) | 1); // EFER.SCE
    }

    serial::print_str("CHILY: calling KiSystemStartup\r\n");
    unsafe { crate::x64::enter_kernel(rsp0, store_va, kernel.entry) }
}
