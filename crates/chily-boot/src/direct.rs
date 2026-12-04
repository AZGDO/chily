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
const LOADER_BLOCK_SIZE: usize = 0x170;
const EXTENSION_SIZE: usize = 0xec8;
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

#[derive(Clone, Copy)]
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
    serial::print_fmt(format_args!("CHILY: allocat {:#x}..{:#x} va {:#x} typ {}\r\n", pa, pa + pages * PAGE, va, typ));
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
    serial::print_fmt(format_args!("CHILY: allocn {:#x}..{:#x} va {:#x} typ {} pages {}\r\n", pa, pa + pages * PAGE, va, typ, pages));
    unsafe { ptr::write_bytes(pa as *mut u8, 0, (pages * PAGE) as usize) };
    Ok((pa, va))
}

unsafe fn read_esp_file(
    image_handle: efi::EfiHandle,
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    path: &str,
    typ: u32,
    max_pages: u64,
) -> Result<(u64, u64, u64), EfiStatus> {
    static mut ESP_STAGE: [u8; 4 * 1024 * 1024] = [0; 4 * 1024 * 1024];
    let li = unsafe { bs.handle_protocol(image_handle, &efi::EFI_LOADED_IMAGE_PROTOCOL_GUID) }? as *mut efi::LoadedImageProtocol;
    let dev = unsafe { (*li).device_handle };
    let fs = unsafe { bs.handle_protocol(dev, &efi::EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID) }? as *mut efi::SimpleFileSystemProtocol;
    let mut root: *mut efi::FileProtocol = core::ptr::null_mut();
    if unsafe { ((*fs).open_volume)(fs, &mut root) } != efi::EFI_SUCCESS { return Err(EFI_LOAD_ERROR); }
    let mut wide = [0u16; 160];
    efi::ascii_to_uefi_path(path, &mut wide);
    let file = unsafe { efi::open_file(root, &wide) }?;
    let cap = ((max_pages * PAGE) as usize).min(4 * 1024 * 1024);
    let stage = unsafe { &mut *ptr::addr_of_mut!(ESP_STAGE) };
    let mut got = 0usize;
    loop {
        let mut chunk = cap - got;
        if chunk == 0 { break }
        let st = unsafe { ((*file).read)(file, &mut chunk, stage[got..].as_mut_ptr() as *mut core::ffi::c_void) };
        if st != efi::EFI_SUCCESS || chunk == 0 { break; }
        got += chunk;
        if got >= cap { break; }
    }
    unsafe { ((*file).close)(file) };
    if got == 0 { return Err(EFI_LOAD_ERROR); }
    let pages = pages_for(got as u64);
    let pa = unsafe { map.allocate_mapped(bs, pages, typ) }?;
    let va = map.find_va(pa).ok_or(EFI_LOAD_ERROR)?;
    unsafe { ptr::copy_nonoverlapping(stage.as_ptr(), pa as *mut u8, got) };
    let tail = (pages * PAGE) as usize - got;
    if tail != 0 { unsafe { ptr::write_bytes((pa + got as u64) as *mut u8, 0, tail) }; }
    Ok((pa, va, got as u64))
}

unsafe fn read_boot_file(
    image_handle: efi::EfiHandle,
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    ntfs: &Ntfs,
    reader: &mut disk::EfiBlockReader<'_>,
    path: &str,
    typ: u32,
) -> Result<(u64, u64, u64), EfiStatus> {
    if let Ok(x) = unsafe { read_ntfs_file(bs, map, ntfs, reader, path, typ) } { return Ok(x) }
    let base = path.rsplit('\\').next().unwrap_or(path);
    let mut esp = [0u8; 128];
    let prefix = b"EFI\\BOOT\\files\\";
    if prefix.len() + base.len() + 1 > esp.len() { return Err(EFI_LOAD_ERROR) }
    esp[..prefix.len()].copy_from_slice(prefix);
    esp[prefix.len()..prefix.len() + base.len()].copy_from_slice(base.as_bytes());
    esp[prefix.len() + base.len()] = 0;
    let end = prefix.len() + base.len();
    let ep = core::str::from_utf8(&esp[..end]).map_err(|_| EFI_LOAD_ERROR)?;
    unsafe { read_esp_file(image_handle, bs, map, ep, typ, 1024) }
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
    // File contents fully overwrite the allocation; avoid zero-filling tens of
    // megabytes before the read. Only the final page tail needs scrubbing.
    let pa = unsafe { map.allocate_mapped(bs, pages, typ) }?;
    let va = map.find_va(pa).ok_or(EFI_LOAD_ERROR)?;
    let slice = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, size as usize) };
    let got = ntfs.read_file(reader, inode, 0, slice, scratch).map_err(|_| EFI_LOAD_ERROR)?;
    if got as u64 != size { return Err(EFI_LOAD_ERROR); }
    let tail = (pages * PAGE - size) as usize;
    if tail != 0 { unsafe { ptr::write_bytes((pa + size) as *mut u8, 0, tail) }; }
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
    // Windows expects the loader to randomize each image's /GS security
    // cookie. The kernel fast-fails if its cookie still contains zero.
    let lc = pe.directory(10); // IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
    if lc.is_present() && lc.virtual_address as usize + 0x60 <= mapped.len() {
        let lca = lc.virtual_address as usize;
        let cookie_abs = u64::from_le_bytes(mapped[lca + 0x58..lca + 0x60].try_into().unwrap());
        let base = if cookie_abs >= va { va } else { pe.image_base };
        if cookie_abs >= base {
            let cookie_rva = (cookie_abs - base) as usize;
            if cookie_rva + 8 <= mapped.len() {
                // Top 16 bits must be clear on x64.
                mapped[cookie_rva..cookie_rva + 8].copy_from_slice(&0x00004e695a5a0001u64.to_le_bytes());
            }
        }
    }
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

unsafe fn install_hal_forward_stubs(hal: &BootImage, kernel: &BootImage) {
    let (kf, _) = image_parts(kernel);
    let (hf, hm) = image_parts(hal);
    let Ok(kpe) = PeImage::parse(kf) else { return };
    let Ok(hpe) = PeImage::parse(hf) else { return };
    let ed = hpe.directory(0);
    if !ed.is_present() { return }
    let base = ed.virtual_address as usize;
    if base + 40 > hm.len() { return }
    let nfunc = u32::from_le_bytes(hm[base + 20..base + 24].try_into().unwrap()) as usize;
    let funcs = u32::from_le_bytes(hm[base + 28..base + 32].try_into().unwrap()) as usize;
    let mut nstub = 0usize;
    for i in 0..nfunc {
        if funcs + i * 4 + 4 > hm.len() { break }
        let rva = u32::from_le_bytes(hm[funcs + i * 4..funcs + i * 4 + 4].try_into().unwrap());
        if rva < ed.virtual_address || rva >= ed.virtual_address + ed.size { continue }
        let off = rva as usize;
        let Some(end) = hm[off..].iter().position(|&b| b == 0) else { continue };
        let Ok(fwd) = core::str::from_utf8(&hm[off..off + end]) else { continue };
        let Some(dot) = fwd.find('.') else { continue };
        if !fwd[..dot].eq_ignore_ascii_case("ntoskrnl") { continue }
        if kpe.export_by_name(kf, &fwd[dot + 1..]).ok().flatten().is_some() { nstub += 1 }
    }
    if nstub == 0 { return }
    // Place trampoline stubs in raw section padding outside .edata. Keeping the
    // forwarder strings intact is required: Windows parses them while resolving
    // imports for drivers loaded after the boot-loader phase.
    let mut stub_rva = 0usize;
    let mut stub_sec = 0usize;
    for (si, s) in hpe.sections().iter().enumerate() {
        let start = s.virtual_address as usize + s.virtual_size as usize;
        let end = s.virtual_address as usize + s.size_of_raw_data as usize;
        if s.size_of_raw_data > s.virtual_size && start + nstub * 8 <= end {
            stub_rva = (start + 15) & !15;
            stub_sec = si;
            break;
        }
    }
    if stub_rva == 0 || stub_rva + nstub * 8 > hm.len() { return }
    let mut slot = 0usize;
    for i in 0..nfunc {
        if funcs + i * 4 + 4 > hm.len() { break }
        let rva = u32::from_le_bytes(hm[funcs + i * 4..funcs + i * 4 + 4].try_into().unwrap());
        if rva < ed.virtual_address || rva >= ed.virtual_address + ed.size { continue }
        let off = rva as usize;
        let Some(end) = hm[off..].iter().position(|&b| b == 0) else { continue };
        let Ok(fwd) = core::str::from_utf8(&hm[off..off + end]) else { continue };
        let Some(dot) = fwd.find('.') else { continue };
        if !fwd[..dot].eq_ignore_ascii_case("ntoskrnl") { continue }
        let Ok(Some(kr)) = kpe.export_by_name(kf, &fwd[dot + 1..]) else { continue };
        let srva = stub_rva + slot * 8;
        let src = hal.va + srva as u64;
        let dst = kernel.va + kr as u64;
        let rel = (dst as i64 - (src as i64 + 5)) as i32;
        hm[srva] = 0xe9;
        hm[srva + 1..srva + 5].copy_from_slice(&rel.to_le_bytes());
        hm[funcs + i * 4..funcs + i * 4 + 4].copy_from_slice(&(srva as u32).to_le_bytes());
        slot += 1;
    }
    // Mark the section containing the trampoline page executable.
    let e_lfanew = u32::from_le_bytes(hm[0x3c..0x40].try_into().unwrap()) as usize;
    let optsz = u16::from_le_bytes(hm[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sh = e_lfanew + 24 + optsz + stub_sec * 40;
    let flags = u32::from_le_bytes(hm[sh + 36..sh + 40].try_into().unwrap()) | 0x20000000;
    hm[sh + 36..sh + 40].copy_from_slice(&flags.to_le_bytes());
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
) -> Result<(u64, u64), EfiStatus> {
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
        (kernel, "ntoskrnl.exe", r"\SystemRoot\system32\ntoskrnl.exe", false, first_pa),
        (hal, "hal.dll", r"\SystemRoot\system32\hal.dll", true, second_pa),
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
    Ok((pa, va))
}

unsafe fn append_extra_image_entries(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    extras: &[Option<BootImage>; 80],
    entries_pa: u64,
    entries_va: u64,
    head_pa: u64,
    head_va: u64,
) -> Result<(u64, u64), EfiStatus> {
    let (pa, va) = unsafe { allocate_next(bs, map, 8, memory::LOADER_SYSTEM_BLOCK) }?;
    let mut p_pa = pa + 80 * 0xe8;
    let mut p_va = va + 80 * 0xe8;
    let mut last_pa = entries_pa + 0xe8;
    let mut last_va = entries_va + 0xe8;
    let specs = [
        ("bootvid.dll", r"\SystemRoot\system32\bootvid.dll"),
        ("pshed.dll", r"\SystemRoot\system32\pshed.dll"),
        ("kdcom.dll", r"\SystemRoot\system32\kdcom.dll"),
        ("CI.dll", r"\SystemRoot\system32\CI.dll"),
        ("cng.sys", r"\SystemRoot\system32\drivers\cng.sys"),
        ("msrpc.sys", r"\SystemRoot\system32\drivers\msrpc.sys"),
        ("clfs.sys", r"\SystemRoot\system32\drivers\clfs.sys"),
        ("tm.sys", r"\SystemRoot\system32\drivers\tm.sys"),
        ("clipsp.sys", r"\SystemRoot\system32\drivers\clipsp.sys"),
        ("cmimcext.sys", r"\SystemRoot\system32\drivers\cmimcext.sys"),
        ("ntosext.sys", r"\SystemRoot\system32\drivers\ntosext.sys"),
        ("werkernel.sys", r"\SystemRoot\system32\drivers\werkernel.sys"),
        ("fltmgr.sys", r"\SystemRoot\system32\drivers\fltmgr.sys"),
        ("ksecdd.sys", r"\SystemRoot\system32\drivers\ksecdd.sys"),
        ("WDFLDR.SYS", r"\SystemRoot\system32\drivers\WDFLDR.SYS"),
        ("WppRecorder.sys", r"\SystemRoot\system32\drivers\WppRecorder.sys"),
        ("wmilib.sys", r"\SystemRoot\system32\drivers\wmilib.sys"),
        ("PCIIDEX.SYS", r"\SystemRoot\system32\drivers\PCIIDEX.SYS"),
        ("ataport.SYS", r"\SystemRoot\system32\drivers\ataport.SYS"),
        ("storport.sys", r"\SystemRoot\system32\drivers\storport.sys"),
        ("CLASSPNP.SYS", r"\SystemRoot\system32\drivers\CLASSPNP.SYS"),
        ("acpiex.sys", r"\SystemRoot\system32\drivers\acpiex.sys"),
        ("msisadrv.sys", r"\SystemRoot\system32\drivers\msisadrv.sys"),
        ("pci.sys", r"\SystemRoot\system32\drivers\pci.sys"),
        ("partmgr.sys", r"\SystemRoot\system32\drivers\partmgr.sys"),
        ("ACPI.sys", r"\SystemRoot\system32\drivers\ACPI.sys"),
        ("pciide.sys", r"\SystemRoot\system32\drivers\pciide.sys"),
        ("atapi.sys", r"\SystemRoot\system32\drivers\atapi.sys"),
        ("storahci.sys", r"\SystemRoot\system32\drivers\storahci.sys"),
        ("disk.sys", r"\SystemRoot\system32\drivers\disk.sys"),
        ("volmgr.sys", r"\SystemRoot\system32\drivers\volmgr.sys"),
        ("mountmgr.sys", r"\SystemRoot\system32\drivers\mountmgr.sys"),
        ("volume.sys", r"\SystemRoot\system32\drivers\volume.sys"),
        ("Wdf01000.sys", r"\SystemRoot\system32\drivers\Wdf01000.sys"),
        ("ntfs.sys", r"\SystemRoot\system32\drivers\ntfs.sys"),
        ("pcw.sys", r"\SystemRoot\system32\drivers\pcw.sys"),
        ("vdrvroot.sys", r"\SystemRoot\system32\drivers\vdrvroot.sys"),
        ("isapnp.sys", r"\SystemRoot\system32\drivers\isapnp.sys"),
        ("pdc.sys", r"\SystemRoot\system32\drivers\pdc.sys"),
        ("intelide.sys", r"\SystemRoot\system32\drivers\intelide.sys"),
        ("hwpolicy.sys", r"\SystemRoot\system32\drivers\hwpolicy.sys"),
        ("stornvme.sys", r"\SystemRoot\system32\drivers\stornvme.sys"),
        ("cea.sys", r"\SystemRoot\system32\drivers\cea.sys"),
        ("sacdrv.sys", r"\SystemRoot\system32\drivers\sacdrv.sys"),
        ("spaceport.sys", r"\SystemRoot\system32\drivers\spaceport.sys"),
        ("volmgrx.sys", r"\SystemRoot\system32\drivers\volmgrx.sys"),
        ("vmbus.sys", r"\SystemRoot\system32\drivers\vmbus.sys"),
        ("vpci.sys", r"\SystemRoot\system32\drivers\vpci.sys"),
        ("EhStorTcgDrv.sys", r"\SystemRoot\system32\drivers\EhStorTcgDrv.sys"),
        ("EhStorClass.sys", r"\SystemRoot\system32\drivers\EhStorClass.sys"),
        ("storvsc.sys", r"\SystemRoot\system32\drivers\storvsc.sys"),
        ("scmbus.sys", r"\SystemRoot\system32\drivers\scmbus.sys"),
        ("volsnap.sys", r"\SystemRoot\system32\drivers\volsnap.sys"),
        ("pmem.sys", r"\SystemRoot\system32\drivers\pmem.sys"),
        ("nvdimm.sys", r"\SystemRoot\system32\drivers\nvdimm.sys"),
        ("Ramdisk.sys", r"\SystemRoot\system32\drivers\Ramdisk.sys"),
        ("MsSecCore.sys", r"\SystemRoot\system32\drivers\MsSecCore.sys"),
        ("WindowsTrustedRT.sys", r"\SystemRoot\system32\drivers\WindowsTrustedRT.sys"),
        ("intelpep.sys", r"\SystemRoot\system32\drivers\intelpep.sys"),
        ("WindowsTrustedRTProxy.sys", r"\SystemRoot\system32\drivers\WindowsTrustedRTProxy.sys"),
        ("IntelPMT.sys", r"\SystemRoot\system32\drivers\IntelPMT.sys"),
        ("bttflt.sys", r"\SystemRoot\system32\drivers\bttflt.sys"),
        ("viostor.sys", r"\SystemRoot\system32\drivers\viostor.sys"),
        ("netio.sys", r"\SystemRoot\system32\drivers\netio.sys"),
        ("hvsocket.sys", r"\SystemRoot\system32\drivers\hvsocket.sys"),
        ("vmbkmcl.sys", r"\SystemRoot\system32\drivers\vmbkmcl.sys"),
        ("winhv.sys", r"\SystemRoot\system32\drivers\winhv.sys"),
        ("ndis.sys", r"\SystemRoot\system32\drivers\ndis.sys"),
        ("fwpkclnt.sys", r"\SystemRoot\system32\drivers\fwpkclnt.sys"),
        ("ksecpkg.sys", r"\SystemRoot\system32\drivers\ksecpkg.sys"),
        ("tcpip.sys", r"\SystemRoot\system32\drivers\tcpip.sys"),
        ("wfplwfs.sys", r"\SystemRoot\system32\drivers\wfplwfs.sys"),
    ];
    for (i, item) in extras.iter().enumerate() {
        let Some(img) = item else { continue };
        let (name, full) = specs[i];
        let dte_pa = pa + i as u64 * 0xe8;
        let dte_va = va + i as u64 * 0xe8;
        unsafe {
            w64(dte_pa + 0x10, 0);
            w32(dte_pa + 0x18, 0);
            w64(dte_pa + 0x30, img.va);
            w64(dte_pa + 0x38, img.entry);
            w32(dte_pa + 0x40, img.size);
            w32(dte_pa + 0x78, img.checksum);
            let is_service = matches!(i, 4 | 6 | 7 | 12 | 13 | 21..=62 | 67 | 69..=71);
            w32(dte_pa + 0x68, if is_service { 0x4000 } else { 0x04004000 });
            w16(dte_pa + 0x6c, 1);
        }
        let base_len = name.encode_utf16().count() as u16 * 2;
        let base_va = p_va;
        let used = unsafe { write_utf16(p_pa, name) };
        p_pa += used; p_va += used;
        unsafe {
            w16(dte_pa + 0x58, base_len);
            w16(dte_pa + 0x5a, base_len);
            w64(dte_pa + 0x60, base_va);
        }
        let full_len = full.encode_utf16().count() as u16 * 2;
        let full_va = p_va;
        let used = unsafe { write_utf16(p_pa, full) };
        p_pa += used; p_va += used;
        unsafe {
            w16(dte_pa + 0x48, full_len);
            w16(dte_pa + 0x4a, full_len);
            w64(dte_pa + 0x50, full_va);
            // Append after the current tail (initially the HAL entry), then
            // make the new entry the tail. The head's Flink remains ntoskrnl.
            w64(dte_pa, head_va);
            w64(dte_pa + 8, last_va);
            w64(last_pa, dte_va);
            w64(head_pa + 8, dte_va);
            last_pa = dte_pa;
            last_va = dte_va;
        }
    }
    Ok((pa, va))
}

unsafe fn generate_boot_driver_entries(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    extras: &[Option<BootImage>; 80],
    extra_entries_va: u64,
    head_pa: u64,
    head_va: u64,
    core_head_pa: u64,
    core_head_va: u64,
) -> Result<(), EfiStatus> {
    let services: [(usize, &str, &str); 49] = [
        // ServiceGroupOrder approximation. ACPI and CNG are group Core and
        // are linked into CoreDriverListHead below.
        (35, "pcw.sys", "pcw"), (33, "Wdf01000.sys", "Wdf01000"),
        (22, "msisadrv.sys", "msisadrv"), (36, "vdrvroot.sys", "vdrvroot"),
        (23, "pci.sys", "pci"), (37, "isapnp.sys", "isapnp"),
        (21, "acpiex.sys", "acpiex"), (24, "partmgr.sys", "partmgr"),
        (38, "pdc.sys", "pdc"), (30, "volmgr.sys", "volmgr"),
        (26, "pciide.sys", "pciide"), (39, "intelide.sys", "intelide"),
        (31, "mountmgr.sys", "mountmgr"), (27, "atapi.sys", "atapi"),
        (28, "storahci.sys", "storahci"), (41, "stornvme.sys", "stornvme"),
        (29, "disk.sys", "disk"),
        (12, "fltmgr.sys", "FltMgr"), (6, "clfs.sys", "CLFS"),
        (13, "ksecdd.sys", "KSecDD"), (32, "volume.sys", "volume"),
        (40, "hwpolicy.sys", "hwpolicy"), (34, "ntfs.sys", "Ntfs"),
        (43, "sacdrv.sys", "sacdrv"), (44, "spaceport.sys", "spaceport"),
        (45, "volmgrx.sys", "volmgrx"), (46, "vmbus.sys", "vmbus"),
        (47, "vpci.sys", "vpci"), (48, "EhStorTcgDrv.sys", "EhStorTcgDrv"),
        (49, "EhStorClass.sys", "EhStorClass"), (50, "storvsc.sys", "storvsc"),
        (51, "scmbus.sys", "scmbus"), (52, "volsnap.sys", "volsnap"),
        (53, "pmem.sys", "pmem"), (54, "nvdimm.sys", "nvdimm"),
        (55, "Ramdisk.sys", "Ramdisk"), (56, "MsSecCore.sys", "MsSecCore"),
        (57, "WindowsTrustedRT.sys", "WindowsTrustedRT"), (58, "intelpep.sys", "intelpep"),
        (59, "WindowsTrustedRTProxy.sys", "WindowsTrustedRTProxy"), (60, "IntelPMT.sys", "IntelPMT"),
        (61, "bttflt.sys", "bttflt"), (62, "viostor.sys", "viostor"), (67, "ndis.sys", "NDIS"),
        (69, "ksecpkg.sys", "KSecPkg"), (70, "tcpip.sys", "Tcpip"), (71, "wfplwfs.sys", "WFPLWFS"),
        (25, "ACPI.sys", "ACPI"), (4, "cng.sys", "CNG"),
    ];
    let (pa, va) = unsafe { allocate_next(bs, map, 6, memory::LOADER_SYSTEM_BLOCK) }?;
    let mut p_pa = pa + services.len() as u64 * 0x40;
    let mut p_va = va + services.len() as u64 * 0x40;
    let mut last_pa = head_pa;
    let mut last_va = head_va;
    let mut last_core_pa = core_head_pa;
    let mut last_core_va = core_head_va;
    for (n, (idx, file, service)) in services.iter().enumerate() {
        if extras[*idx].is_none() { continue }
        let rec_pa = pa + n as u64 * 0x40;
        let rec_va = va + n as u64 * 0x40;
        let file_va = p_va;
        let mut flen = 0u16;
        unsafe {
            flen = write_utf16(p_pa, r"\system32\drivers\") as u16;
            // write_utf16 returns bytes including NUL; overwrite the NUL with the file name.
            p_pa += flen as u64 - 2; p_va += flen as u64 - 2;
            let used = write_utf16(p_pa, file);
            flen = flen - 2 + used as u16 - 2;
            p_pa += used; p_va += used;
            w16(rec_pa + 0x10, flen);
            w16(rec_pa + 0x12, flen);
            w64(rec_pa + 0x18, file_va);
        }
        let reg_va = p_va;
        let mut rlen = 0u16;
        unsafe {
            rlen = write_utf16(p_pa, r"\Registry\Machine\System\CurrentControlSet\Services\") as u16;
            p_pa += rlen as u64 - 2; p_va += rlen as u64 - 2;
            let used = write_utf16(p_pa, service);
            rlen = rlen - 2 + used as u16 - 2;
            p_pa += used; p_va += used;
            w16(rec_pa + 0x20, rlen);
            w16(rec_pa + 0x22, rlen);
            w64(rec_pa + 0x28, reg_va);
            w64(rec_pa + 0x30, extra_entries_va + *idx as u64 * 0xe8);
            w32(rec_pa + 0x38, 0);
            let core = matches!(*service, "ACPI" | "CNG");
            let (hp, hv, lp, lv) = if core {
                (core_head_pa, core_head_va, last_core_pa, last_core_va)
            } else {
                (head_pa, head_va, last_pa, last_va)
            };
            w64(rec_pa, hv);
            w64(rec_pa + 8, lv);
            w64(lp, rec_va);
            w64(hp + 8, rec_va);
            if core {
                last_core_pa = rec_pa;
                last_core_va = rec_va;
            } else {
                last_pa = rec_pa;
                last_va = rec_va;
            }
        }
    }
    Ok(())
}

unsafe fn init_graphics(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    system_font_va: u64,
    system_font_size: u64,
    console_font_va: u64,
    console_font_size: u64,
) -> Result<u64, EfiStatus> {
    let gop_guid = efi::Guid::new(0x9042a9de, 0x23dc, 0x4a38, [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a]);
    let locate: unsafe extern "efiapi" fn(*const efi::Guid, *mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> EfiStatus =
        unsafe { core::mem::transmute((*bs.0).locate_protocol) };
    let mut gop: *mut core::ffi::c_void = core::ptr::null_mut();
    if unsafe { locate(&gop_guid, core::ptr::null_mut(), &mut gop) } != efi::EFI_SUCCESS || gop.is_null() {
        serial::print_str("CHILY: gop unavailable\r\n");
        return Ok(0);
    }
    let mode = unsafe { (gop as *const u64).add(3).read() as *const u8 };
    if mode.is_null() { return Ok(0); }
    let info = unsafe { (mode.add(8) as *const u64).read() as *const u8 };
    let fb_base = unsafe { (mode.add(0x18) as *const u64).read() };
    let fb_size = unsafe { (mode.add(0x20) as *const u64).read() };
    if info.is_null() || fb_base == 0 || fb_size == 0 { return Ok(0); }
    let width = unsafe { (info.add(4) as *const u32).read() };
    let height = unsafe { (info.add(8) as *const u32).read() };
    let ppsl = unsafe { (info.add(0x20) as *const u32).read() };

    let fb_pa = fb_base & !(PAGE - 1);
    let fb_off = fb_base - fb_pa;
    let fb_pages = pages_for(fb_size + fb_off);
    let fb_map_va = map.next_va;
    map.next_va += fb_pages * PAGE;
    if map.reserve(fb_map_va, fb_pa, fb_pages, memory::LOADER_FIRMWARE_PERMANENT).is_err() { return Err(EFI_LOAD_ERROR); }
    let fb_va = fb_map_va + fb_off;

    // x64 BOOT_GRAPHICS_CONTEXT_V4 followed by its 16 KiB reserve pool.
    let (bgc_pa, bgc_va) = unsafe { allocate_next(bs, map, 5, memory::LOADER_FIRMWARE_PERMANENT) }?;
    let reserve_va = bgc_va + PAGE;
    unsafe {
        ptr::write_bytes(bgc_pa as *mut u8, 0, (5 * PAGE) as usize);
        w8(bgc_pa + 0x20, 1);
        w8(bgc_pa + 0x21, 1);
        w8(bgc_pa + 0x23, 0xc4);
        w32(bgc_pa + 0x24, height);
        w32(bgc_pa + 0x28, width);
        w32(bgc_pa + 0x2c, ppsl);
        w32(bgc_pa + 0x30, 5);
        w32(bgc_pa + 0x34, 32);
        w64(bgc_pa + 0x40, fb_va);
        w64(bgc_pa + 0x48, system_font_va);
        w32(bgc_pa + 0x50, system_font_size as u32);
        w64(bgc_pa + 0x58, console_font_va);
        w32(bgc_pa + 0x60, console_font_size as u32);
        w32(bgc_pa + 0x74, 5); // Server 2022 requires BOOT_GRAPHICS_CONTEXT version 5
        w64(bgc_pa + 0xf0, reserve_va);
        w32(bgc_pa + 0xf8, 0x4000);
    }
    serial::print_fmt(format_args!("CHILY: gop {}x{} ppsl {} fb phys {:#x} virt {:#x} bgc {:#x}\r\n", width, height, ppsl, fb_base, fb_va, bgc_va));
    Ok(bgc_va)
}

#[repr(C)]
struct EfiTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad1: u8,
    nanosecond: u32,
    time_zone: i16,
    daylight: u8,
    pad2: u8,
}

fn boot_julian_day(year: i32, month: i32, day: i32) -> i32 {
    let aa = (month - 14) / 12;
    let a = ((aa + year + 4800) * 1461) >> 2;
    let b = ((aa * -12 + month - 2) * 367) / 12;
    let c = (((month - 14) / 12 + year + 4900) / 100 * 3) >> 2;
    a + b - c + day - 32075
}

fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

unsafe fn firmware_system_time(st: &efi::SystemTable) -> (u64, u64) {
    let mut tm = EfiTime { year: 0, month: 0, day: 0, hour: 0, minute: 0, second: 0, pad1: 0, nanosecond: 0, time_zone: 0, daylight: 0, pad2: 0 };
    let slot = unsafe { (st.runtime_services as *mut u8).add(0x18) as *const usize };
    let get_time: unsafe extern "efiapi" fn(*mut EfiTime, *mut core::ffi::c_void) -> EfiStatus = unsafe { core::mem::transmute(ptr::read(slot)) };
    let status = unsafe { get_time(&mut tm, ptr::null_mut()) };
    let stamp = rdtsc();
    if status != efi::EFI_SUCCESS || tm.year < 2001 {
        serial::print_fmt(format_args!("CHILY: firmware GetTime failed {:#x}\r\n", status));
        return (0, stamp);
    }
    let mut days = boot_julian_day(tm.year as i32, tm.month as i32, tm.day as i32) as i64;
    days -= 2305814;
    let mut t = days as u64 * 86_400 + tm.hour as u64 * 3600 + tm.minute as u64 * 60 + tm.second as u64;
    t *= 10_000_000;
    serial::print_fmt(format_args!("CHILY: firmware time {}-{}-{} {}:{}:{} filetime {:#x} tsc {:#x}\r\n", tm.year, tm.month, tm.day, tm.hour, tm.minute, tm.second, t, stamp));
    (t, stamp)
}

unsafe fn init_loader_store(
    store_pa: u64,
    store_va: u64,
    registry_va: u64,
    registry_size: u64,
    kernel_stack_va: u64,
    pcr_va: u64,
    nls: [u64; 3],
    firmware_revision: u32,
    runtime_services_va: u64,
    apiset_va: u64,
    apiset_size: u32,
    drvdb_va: u64,
    drvdb_size: u64,
    eminf_va: u64,
    eminf_size: u64,
    fc_va: u64,
    bgc_va: u64,
    system_time: u64,
    timestamp_at_read: u64,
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
        w32(lp_pa + 0xc, 2);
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

        // FirmwareInformation (Windows 8.1+ EFI layout). The union starts
        // at +0x110 because the pointer members are naturally aligned.
        w32(lp_pa + 0x108, 1); // FirmwareTypeEfi
        w32(lp_pa + 0x110, firmware_revision);
        w64(lp_pa + 0x118, runtime_services_va);
        w32(lp_pa + 0x120, 0); // SetVirtualAddressMapStatus: EFI_SUCCESS
        w32(lp_pa + 0x124, 0); // MissedMappingsCount
        self_list(lp_pa, lp_va, 0x128); // FirmwareResourceList

        // NLS_DATA_BLOCK.
        w64(nls_pa, nls[0]);
        w64(nls_pa + 8, nls[1]);
        w64(nls_pa + 0x10, nls[2]);

        // ARC_DISK_INFORMATION with the boot disk signature list.
        self_list(arc_pa, arc_va, 0);
        let sig_pa = arc_pa + 0x20;
        let sig_va = arc_va + 0x20;
        let arcname_pa = arc_pa + 0xa0;
        let arcname_va = arc_va + 0xa0;
        w64(arc_pa, sig_va);
        w64(arc_pa + 8, sig_va);
        w64(sig_pa, arc_va);
        w64(sig_pa + 8, arc_va);
        w32(sig_pa + 0x10, 0x5a3e3705);
        w64(sig_pa + 0x18, arcname_va);
        w32(sig_pa + 0x20, 0xfc7d78bb);
        w8(sig_pa + 0x24, 1); // ValidPartitionTable
        w8(sig_pa + 0x26, 1); // IsGpt
        let gpt_guid: [u8; 16] = [0xa0,0xe9,0x0b,0x7f,0x7e,0x46,0x2d,0x40,0xa2,0x70,0x7a,0xa6,0x9d,0x85,0x9b,0x58];
        ptr::copy_nonoverlapping(gpt_guid.as_ptr(), (sig_pa + 0x28) as *mut u8, 16);
        write_ascii(arcname_pa, "multi(0)disk(0)rdisk(1)");

        // ARC and path strings.
        let mut a = str_pa;
        let mut v = str_va;
        let arc = "multi(0)disk(0)rdisk(1)partition(3)";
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

        // Server 2022 loader extension. Most optional pointers remain zero;
        // mandatory list heads are self-linked and version/time/frequency are set.
        w32(ext_pa, EXTENSION_SIZE as u32);
        w32(ext_pa + 4, 2); // Profile.Status
        self_list(ext_pa, ext_va, 0x68);  // FirmwareDescriptorListHead
        w64(ext_pa + 0x18, eminf_va);     // EmInfFileImage
        w64(ext_pa + 0x20, eminf_size);   // EmInfFileSize
        w64(ext_pa + 0x40, drvdb_va);     // DrvDBImage
        w64(ext_pa + 0x48, drvdb_size);   // DrvDBSize
        w64(ext_pa + 0x120, bgc_va);    // BgContext (Win11/Server 2022 x64)
        w64(ext_pa + 0x78, 1);            // AcpiTable sentinel used by freeldr/Quibble
        self_list(ext_pa, ext_va, 0xe8);  // BootApplicationPersistentData
        self_list(ext_pa, ext_va, 0x138); // AttachedHives
        w32(ext_pa + 0x158, 10);          // max entropy sources
        w64(ext_pa + 0x9c0, 3_000_000_000); // processor counter frequency approximation
        self_list(ext_pa, ext_va, 0xa18); // HalExtensionModuleList
        self_list(ext_pa, ext_va, 0xa28); // PrmUpdateModuleList (Server 2022 layout)
        self_list(ext_pa, ext_va, 0xa38); // PrmFirmwareModuleList (Server 2022 layout)
        w64(ext_pa + 0xaa0, apiset_va);   // ApiSetSchema
        w32(ext_pa + 0xaa8, apiset_size); // ApiSetSchemaSize
        self_list(ext_pa, ext_va, 0xab0); // ApiSetSchemaExtensions (Server 2022 layout)
        w64(ext_pa + 0xa48, system_time);      // SystemTime
        w64(ext_pa + 0xa50, timestamp_at_read); // TimeStampAtSystemTimeRead
        w64(ext_pa + 0xa60, 2);                  // InternalBootFlags.DbgRtcBootTime
        w32(ext_pa + 0xba8, 0x0a00000a);  // Server 2022 major release
        // No boot-time feature configuration overrides. Quibble leaves this
        // structure zeroed; synthesizing nonempty but unformatted buffers makes
        // early FC consumers corrupt their state.
    }
}

unsafe fn init_config_tree(
    bs: BootServicesRef,
    map: &mut memory::MemoryMap,
    st: &SystemTable,
) -> Result<u64, EfiStatus> {
    let (pa, va) = unsafe { allocate_next(bs, map, 1, memory::LOADER_SYSTEM_BLOCK) }?;
    unsafe { ptr::write_bytes(pa as *mut u8, 0, PAGE as usize) };

    let acpi1 = efi::Guid::new(0xeb9d2d30, 0x2d88, 0x11d3, [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d]);
    let acpi2 = efi::Guid::new(0x8868e871, 0xe4f1, 0x11d3, [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81]);
    let mut rsdp = 0u64;
    for i in 0..st.number_of_table_entries {
        let ct = unsafe { st.configuration_table.add(i) };
        let g = unsafe { (*ct).vendor_guid };
        if g == acpi2 || (rsdp == 0 && g == acpi1) {
            rsdp = unsafe { (*ct).vendor_table } as u64;
            if g == acpi2 { break; }
        }
    }

    let root_pa = pa;
    let root_va = va;
    let root_res_pa = pa + 0x48;
    let acpi_pa = pa + 0x100;
    let acpi_va = va + 0x100;
    let ident_pa = acpi_pa + 0x48;
    let ident_va = acpi_va + 0x48;
    let acpi_res_pa = acpi_pa + 0x58;

    unsafe {
        // Root system component. Its resource list carries one empty int13
        // drive-parameter descriptor, as in the native boot loaders.
        w64(root_pa + 0x18, acpi_va); // ComponentEntry is at +0x18; child link below corrected below
        w64(root_pa + 0x8, acpi_va); // Child
        w32(root_pa + 0x18, 0);  // SystemClass
        w32(root_pa + 0x1c, 41); // MaximumType
        w32(root_pa + 0x2c, 0xffffffff);
        w32(root_pa + 0x30, 42); // ConfigurationDataLength
        w64(root_pa + 0x40, va + 0x48); // ConfigurationData

        w16(root_res_pa, 0);
        w16(root_res_pa + 2, 0);
        w32(root_res_pa + 4, 1);
        w8(root_res_pa + 8, 5); // DeviceSpecific
        w32(root_res_pa + 12, 14);
        w32(root_res_pa + 28 + 2, 0xffffffff); // MaxCylinders
        w16(root_res_pa + 28 + 8, 0xffff); // MaxHeads
        w16(root_res_pa + 28 + 10, 1); // NumberDrives

        if rsdp != 0 {
            let revision = unsafe { ((rsdp + 15) as *const u8).read() };
            // ACPI 2.x RSDPs point to the XSDT; revision 0 uses the legacy RSDT.
            let table = if revision == 0 {
                unsafe { ((rsdp + 16) as *const u32).read() as u64 }
            } else {
                unsafe { ((rsdp + 24) as *const u64).read() }
            };

            w64(acpi_pa, root_va); // Parent
            w32(acpi_pa + 0x18, 3);  // AdapterClass
            w32(acpi_pa + 0x1c, 12); // MultiFunctionAdapter
            w32(acpi_pa + 0x2c, 0xffffffff);
            w32(acpi_pa + 0x30, 44); // ConfigurationDataLength
            w32(acpi_pa + 0x34, 10); // IdentifierLength
            w64(acpi_pa + 0x38, ident_va);
            w64(acpi_pa + 0x40, acpi_va + 0x58);
            ptr::copy_nonoverlapping(b"ACPI BIOS\0".as_ptr(), ident_pa as *mut u8, 10);

            w16(acpi_res_pa, 0);
            w16(acpi_res_pa + 2, 0);
            w32(acpi_res_pa + 4, 1);
            w8(acpi_res_pa + 8, 5); // DeviceSpecific
            w32(acpi_res_pa + 12, 16); // ACPI_BIOS_DATA size
            w64(acpi_res_pa + 28, table); // RSDT/XSDT physical address
            w64(acpi_res_pa + 36, 0); // memory-map count
            serial::print_fmt(format_args!("CHILY: ACPI root table {:#x}\r\n", table));
            // Windows' ARC enumerator expects the legacy ISA disk topology as
            // well as the ACPI node. Add one disk peripheral whose identifier
            // matches the signature record in ArcDiskInformation.
            let isa_pa = pa + 0x200;
            let isa_va = va + 0x200;
            let diskcon_pa = pa + 0x300;
            let diskcon_va = va + 0x300;
            let disk_pa = pa + 0x400;
            let disk_va = va + 0x400;
            let isa_ident_pa = isa_pa + 0x48;
            let isa_ident_va = isa_va + 0x48;
            let disk_ident_pa = disk_pa + 0x48;
            let disk_ident_va = disk_va + 0x48;

            // root.Child is the ACPI node; ACPI sibling is the ISA node.
            w64(root_pa + 8, acpi_va);
            w64(acpi_pa + 0x10, isa_va);
            w64(isa_pa, root_va);
            w64(isa_pa + 8, diskcon_va);
            w32(isa_pa + 0x18, 3);  // AdapterClass
            w32(isa_pa + 0x1c, 12); // MultiFunctionAdapter
            w32(isa_pa + 0x2c, 0xffffffff);
            w32(isa_pa + 0x34, 4);
            w64(isa_pa + 0x38, isa_ident_va);
            ptr::copy_nonoverlapping(b"ISA\0".as_ptr(), isa_ident_pa as *mut u8, 4);

            w64(diskcon_pa, isa_va);
            w64(diskcon_pa + 8, disk_va);
            w32(diskcon_pa + 0x18, 4);  // ControllerClass
            w32(diskcon_pa + 0x1c, 13); // DiskController
            w32(diskcon_pa + 0x2c, 0xffffffff);

            w64(disk_pa, diskcon_va);
            w32(disk_pa + 0x18, 5);  // PeripheralClass
            w32(disk_pa + 0x1c, 25); // DiskPeripheral
            w32(disk_pa + 0x20, 0x60); // input|output
            w32(disk_pa + 0x2c, 0xffffffff);
            w32(disk_pa + 0x34, 20);
            w64(disk_pa + 0x38, disk_ident_va);
            ptr::copy_nonoverlapping(b"fc7d78bb-5a3e3705-A\0".as_ptr(), disk_ident_pa as *mut u8, 20);
        }
    }
    Ok(root_va)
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
pub unsafe fn direct_boot(image_handle: EfiHandle, st: &mut SystemTable, bs: BootServicesRef) -> Result<EfiStatus, EfiStatus> {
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
    // Server 2022 deliberately bugchecks if RtlQueryFeatureConfiguration runs
    // above APC level outside a power transition. Early storage interrupt
    // affinity canonicalization reaches this unsupported state; return the
    // documented STATUS_TOO_LATE instead of terminating boot. Patch the JE
    print_hex64("CHILY: ntoskrnl entry ", kernel.entry);

    let hal_va = memory::KERNEL_IMAGE_VA + kernel.image_pages * PAGE;
    let (hfile_pa, _hfile_va, hfile_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\System32\hal.dll", memory::LOADER_SYSTEM_BLOCK) }?;
    let hal = unsafe { load_pe_at(bs, &mut map, hfile_pa, hfile_size, hal_va, memory::LOADER_HAL_CODE) }?;
    print_hex64("CHILY: hal entry ", hal.entry);

    // Core boot modules the kernel and HAL import from. bootvid/pshed/kdcom
    // are required: the kernel calls BOOTVID functions through its IAT very
    // early in initialization, and unresolved IAT slots still hold their
    // original hint/name RVAs, which sends execution into low memory.
    let mut extra: [Option<BootImage>; 80] = [None; 80];
    let mut extra_names: [Option<&'static str>; 80] = [None; 80];
    let mut next_va = memory::KERNEL_IMAGE_VA + kernel.image_pages * PAGE + hal.image_pages * PAGE;
    for (i, name) in [
        r"Windows\System32\bootvid.dll",
        r"Windows\System32\pshed.dll",
        r"Windows\System32\kdcom.dll",
        r"Windows\System32\CI.dll",
        r"Windows\System32\drivers\cng.sys",
        r"Windows\System32\drivers\msrpc.sys",
        r"Windows\System32\drivers\clfs.sys",
        r"Windows\System32\drivers\tm.sys",
        r"Windows\System32\drivers\clipsp.sys",
        r"Windows\System32\drivers\cmimcext.sys",
        r"Windows\System32\drivers\ntosext.sys",
        r"Windows\System32\drivers\werkernel.sys",
        r"Windows\System32\drivers\fltmgr.sys",
        r"Windows\System32\drivers\ksecdd.sys",
        r"Windows\System32\drivers\WDFLDR.SYS",
        r"Windows\System32\drivers\WppRecorder.sys",
        r"Windows\System32\drivers\wmilib.sys",
        r"Windows\System32\drivers\PCIIDEX.SYS",
        r"Windows\System32\drivers\ataport.SYS",
        r"Windows\System32\drivers\storport.sys",
        r"Windows\System32\drivers\CLASSPNP.SYS",
        r"Windows\System32\drivers\acpiex.sys",
        r"Windows\System32\drivers\msisadrv.sys",
        r"Windows\System32\drivers\pci.sys",
        r"Windows\System32\drivers\partmgr.sys",
        r"Windows\System32\drivers\ACPI.sys",
        r"Windows\System32\drivers\pciide.sys",
        r"Windows\System32\drivers\atapi.sys",
        r"Windows\System32\drivers\storahci.sys",
        r"Windows\System32\drivers\disk.sys",
        r"Windows\System32\drivers\volmgr.sys",
        r"Windows\System32\drivers\mountmgr.sys",
        r"Windows\System32\drivers\volume.sys",
        r"Windows\System32\drivers\Wdf01000.sys",
        r"Windows\System32\drivers\ntfs.sys",
        r"Windows\System32\drivers\pcw.sys",
        r"Windows\System32\drivers\vdrvroot.sys",
        r"Windows\System32\drivers\isapnp.sys",
        r"Windows\System32\drivers\pdc.sys",
        r"Windows\System32\drivers\intelide.sys",
        r"Windows\System32\drivers\hwpolicy.sys",
        r"Windows\System32\drivers\stornvme.sys",
        r"Windows\System32\drivers\cea.sys",
        r"Windows\System32\drivers\sacdrv.sys",
        r"Windows\System32\drivers\spaceport.sys",
        r"Windows\System32\drivers\volmgrx.sys",
        r"Windows\System32\drivers\vmbus.sys",
        r"Windows\System32\drivers\vpci.sys",
        r"Windows\System32\drivers\EhStorTcgDrv.sys",
        r"Windows\System32\drivers\EhStorClass.sys",
        r"Windows\System32\drivers\storvsc.sys",
        r"Windows\System32\drivers\scmbus.sys",
        r"Windows\System32\drivers\volsnap.sys",
        r"Windows\System32\drivers\pmem.sys",
        r"Windows\System32\drivers\nvdimm.sys",
        r"Windows\System32\drivers\Ramdisk.sys",
        r"Windows\System32\drivers\MsSecCore.sys",
        r"Windows\System32\drivers\WindowsTrustedRT.sys",
        r"Windows\System32\drivers\intelpep.sys",
        r"Windows\System32\drivers\WindowsTrustedRTProxy.sys",
        r"Windows\System32\drivers\IntelPMT.sys",
        r"Windows\System32\drivers\bttflt.sys",
        r"Windows\System32\drivers\viostor.sys",
        r"Windows\System32\drivers\netio.sys",
        r"Windows\System32\drivers\hvsocket.sys",
        r"Windows\System32\drivers\vmbkmcl.sys",
        r"Windows\System32\drivers\winhv.sys",
        r"Windows\System32\drivers\ndis.sys",
        r"Windows\System32\drivers\fwpkclnt.sys",
        r"Windows\System32\drivers\ksecpkg.sys",
        r"Windows\System32\drivers\tcpip.sys",
        r"Windows\System32\drivers\wfplwfs.sys",
    ].iter().enumerate() {
        if let Ok((fpa, _fva, fsize)) = unsafe { read_boot_file(image_handle, bs, &mut map, &ntfs, &mut reader, name, memory::LOADER_SYSTEM_BLOCK) } {
            if let Ok(img) = unsafe { load_pe_at(bs, &mut map, fpa, fsize, next_va, memory::LOADER_SYSTEM_CODE) } {
                next_va += img.image_pages * PAGE;
                extra[i] = Some(img);
                extra_names[i] = Some(name);
            }
        }
    }

    unsafe { resolve_pair(&kernel, "hal.dll", &hal)? };
    unsafe { resolve_pair(&hal, "ntoskrnl.exe", &kernel)? };

    // Resolve every remaining import across the whole core module set,
    // including API-set contract names (ext-ms-win-ntos-*) satisfied from
    // kernel/HAL exports where possible.
    {
        static mut PLIST: [Option<(PeImage<'static>, &'static [u8], u64, &'static str)>; 96] = [None; 96];
        let plist = unsafe { &mut *ptr::addr_of_mut!(PLIST) };
        let mut pn = 0usize;
        let mut all: [Option<(&BootImage, &'static str)>; 96] = [None; 96];
        all[0] = Some((&hal, "hal.dll"));
        all[1] = Some((&kernel, "ntoskrnl.exe"));
        let mut ei = 2;
        for (xi, e) in extra.iter().enumerate() {
            if let Some(e) = e {
                if ei < 96 {
                    if let Some(n) = extra_names[xi] {
                        let base = n.rsplit(|c| c as u32 == 92).next().unwrap_or(n);
                        all[ei] = Some((e, base));
                        ei += 1;
                    }
                }
            }
        }
        for (im, pname) in all.iter().flatten() {
            let (f, m) = image_parts(im);
            if pn < plist.len() {
                if let Ok(peimg) = PeImage::parse(f) {
                    plist[pn] = Some((peimg, m, im.va, pname));
                    pn += 1;
                }
            }
        }
        let plist = &plist[..pn];
        let mut total_unresolved = 0usize;
        for (im, _) in all.iter().flatten() {
            let (f, m) = image_parts(im);
            if let Ok(peimg) = PeImage::parse(f) {
                total_unresolved += peimg.resolve_all(m, plist, im.va);
            }
        }
        serial::print_fmt(format_args!("CHILY: core imports bound, {} unresolved\r\n", total_unresolved));
    }
    unsafe { install_hal_forward_stubs(&hal, &kernel) };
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

    // Copy the .apiset section out of apisetschema.dll. Windows 8.1+
    // expects the extension to point at schema bytes, not the PE image.
    let mut apiset_va = 0u64;
    let mut apiset_size = 0u32;
    if let Ok((api_pa, _api_file_va, api_file_size)) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\System32\apisetschema.dll", memory::LOADER_SYSTEM_BLOCK) } {
        let api_file = unsafe { core::slice::from_raw_parts(api_pa as *const u8, api_file_size as usize) };
        if let Ok(api_pe) = PeImage::parse(api_file) {
            for sec in api_pe.sections() {
                if &sec.name == b".apiset " {
                    let vsize = sec.virtual_size;
                    let start = sec.pointer_to_raw_data as usize;
                    let raw_len = sec.size_of_raw_data as usize;
                    if start + raw_len <= api_file.len() && vsize != 0 {
                        let pages = ((vsize as u64) + PAGE - 1) / PAGE;
                        if let Ok((dst_pa, dst_va)) = unsafe { allocate_next(bs, &mut map, pages, memory::LOADER_SYSTEM_BLOCK) } {
                            let copy_len = (vsize as usize).min(raw_len);
                            unsafe { ptr::copy_nonoverlapping(api_file[start..start + copy_len].as_ptr(), dst_pa as *mut u8, copy_len) };
                            apiset_va = dst_va;
                            apiset_size = vsize;
                            serial::print_fmt(format_args!("CHILY: apiset schema {} bytes va {:#x}
", vsize, dst_va));
                        }
                    }
                    break;
                }
            }
        }
    }

    // drvmain.sdb is the errata-manager database consumed by EmInitSystem.
    let mut drvdb_va = 0u64;
    let mut drvdb_size = 0u64;
    if let Ok((_pa, va, sz)) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\AppPatch\drvmain.sdb", memory::LOADER_REGISTRY_DATA) } {
        drvdb_va = va;
        drvdb_size = sz;
    } else if let Ok((_pa, va, sz)) = unsafe { read_esp_file(image_handle, bs, &mut map, r"EFI\BOOT\drvmain.sdb", memory::LOADER_REGISTRY_DATA, 128) } {
        // Minimal test images can lack AppPatch even when the reference host
        // has drvmain.sdb. Carrying the small database on the ESP preserves
        // the same loader-block handoff contract.
        drvdb_va = va;
        drvdb_size = sz;
    }
    if drvdb_size != 0 {
        serial::print_fmt(format_args!("CHILY: drvdb {} bytes va {:#x}
", drvdb_size, drvdb_va));
    }

    // Errata Manager INF. EmInitSystem parses extension +0x18/+0x20,
    // independently of the drvdb SDB used by later errata components.
    let mut eminf_va = 0u64;
    let mut eminf_size = 0u64;
    if let Ok((_pa, va, sz)) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\inf\errata.inf", memory::LOADER_REGISTRY_DATA) } {
        eminf_va = va;
        eminf_size = sz;
    } else if let Ok((_pa, va, sz)) = unsafe { read_esp_file(image_handle, bs, &mut map, r"EFI\BOOT\errata.inf", memory::LOADER_REGISTRY_DATA, 32) } {
        eminf_va = va;
        eminf_size = sz;
    }
    if eminf_size != 0 {
        serial::print_fmt(format_args!("CHILY: errata inf {} bytes va {:#x}
", eminf_size, eminf_va));
    }

    let (_fc_pa, fc_va) = unsafe { allocate_next(bs, &mut map, 3, memory::LOADER_SYSTEM_BLOCK) }?;
    let (sysfont_va, sysfont_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\Fonts\arial.ttf", memory::LOADER_FIRMWARE_PERMANENT) }.map(|x| (x.1, x.2)).unwrap_or((0, 0));
    let (confont_va, confont_size) = unsafe { read_ntfs_file(bs, &mut map, &ntfs, &mut reader, r"Windows\Fonts\cour.ttf", memory::LOADER_FIRMWARE_PERMANENT) }.map(|x| (x.1, x.2)).unwrap_or((0, 0));
    serial::print_fmt(format_args!("CHILY: boot fonts {} {} bytes
", sysfont_size, confont_size));
    let bgc_va = unsafe { init_graphics(bs, &mut map, sysfont_va, sysfont_size, confont_va, confont_size) }.unwrap_or(0);
    let runtime_services_va = map.find_va(st.runtime_services as u64).unwrap_or(st.runtime_services as u64);
    serial::print_fmt(format_args!("CHILY: runtime services phys {:#x} virt {:#x}\r\n", st.runtime_services as u64, runtime_services_va));
    let (system_time, timestamp_at_read) = unsafe { firmware_system_time(st) };
    unsafe { init_loader_store(store_pa, store_va, reg_va, reg_size, kernel_stack_mid, pcr_va, nls_ptrs, st.hdr.revision, runtime_services_va + 0x18, apiset_va, apiset_size, drvdb_va, drvdb_size, eminf_va, eminf_size, fc_va, bgc_va, system_time, timestamp_at_read) };
    match unsafe { init_config_tree(bs, &mut map, st) } {
        Ok(root_va) => unsafe { w64(store_pa + 0xb0, root_va) },
        Err(_) => serial::print_str("CHILY: config tree allocation failed
"),
    }

    // Generate kernel/HAL loader entries and attach them to LoadOrderListHead.
    let image_entries = unsafe { generate_image_entries(bs, &mut map, &kernel, &hal, store_pa + 0x10, store_va + 0x10)? };
    let extra_entries = unsafe { append_extra_image_entries(bs, &mut map, &extra, image_entries.0, image_entries.1, store_pa + 0x10, store_va + 0x10)? };
    unsafe { generate_boot_driver_entries(bs, &mut map, &extra, extra_entries.1, store_pa + 0x30, store_va + 0x30, store_pa + 0x50, store_va + 0x50)? };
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
        let last = mdl_va + (map.len as u64 - 1) * 0x30;
        unsafe {
            w64(store_pa + 0x20, first);
            w64(store_pa + 0x28, last);
        }
    }
    serial::print_fmt(format_args!("CHILY: {} memory descriptors, paging root {:#x}\r\n", map.len, map.pml4));

    // Exit boot services with a fresh key. No UEFI boot-service call is legal
    // after this point. Keep the large buffer in BSS: a 128 KiB stack object
    // exceeds edk2's boot-service stack and overwrites live firmware pool data.
    static mut FINAL_MAP_BUF: [u8; 128 * 1024] = [0; 128 * 1024];
    let final_map_buf = unsafe { &mut *ptr::addr_of_mut!(FINAL_MAP_BUF) };
    serial::print_fmt(format_args!("CHILY: selfmap pte {:#x}
", unsafe { ((map.pml4 + 0x1ed * 8) as *const u64).read() }));
    static mut RT_SRC: [u8; 128 * 1024] = [0; 128 * 1024];
    static mut RT_MAP: [u8; 16 * 1024] = [0; 16 * 1024];
    let rt_src = unsafe { &mut *ptr::addr_of_mut!(RT_SRC) };
    let rt_out = unsafe { &mut *ptr::addr_of_mut!(RT_MAP) };
    let mut rt_map_size = 0usize;
    let mut rt_desc_size = 0usize;
    let mut rt_version = 0u32;
    if let Ok(src_map) = unsafe { bs.memory_map(rt_src) } {
        rt_desc_size = src_map.descriptor_size;
        rt_version = src_map.descriptor_version;
        let mut off = 0usize;
        while off + 40 <= src_map.data.len() && rt_map_size + rt_desc_size <= rt_out.len() {
            let pa = u64::from_le_bytes(src_map.data[off+8..off+16].try_into().unwrap());
            let attr = u64::from_le_bytes(src_map.data[off+32..off+40].try_into().unwrap());
            if pa >= 0x70000000 && pa < 0x81000000 {
                let typ = u32::from_le_bytes(src_map.data[off..off+4].try_into().unwrap());
                let pages = u64::from_le_bytes(src_map.data[off+24..off+32].try_into().unwrap());
                serial::print_fmt(format_args!("CHILY: efi map pa {:#x} pages {:#x} typ {} attr {:#x}
", pa, pages, typ, attr));
            }
            if attr & (1u64 << 63) != 0 {
                rt_out[rt_map_size..rt_map_size + rt_desc_size].copy_from_slice(&src_map.data[off..off + rt_desc_size]);
                let va = map.find_va(pa).unwrap_or(pa);
                let pages = u64::from_le_bytes(src_map.data[off+24..off+32].try_into().unwrap());
                serial::print_fmt(format_args!("CHILY: efi rt pa {:#x} pages {:#x} va {:#x} attr {:#x}
", pa, pages, va, attr));
                rt_out[rt_map_size + 16..rt_map_size + 24].copy_from_slice(&va.to_le_bytes());
                rt_map_size += rt_desc_size;
            }
            off += rt_desc_size;
        }
    }
    let mut rt_out_pa = 0u64;
    if rt_map_size != 0 {
        if let Ok(pa) = unsafe { bs.allocate_pages(2, pages_for(rt_map_size as u64) as usize) } {
            unsafe { ptr::copy_nonoverlapping(rt_out.as_ptr(), pa as *mut u8, rt_map_size) };
            rt_out_pa = pa;
        }
    }
    serial::print_fmt(format_args!("CHILY: efi runtime map {} bytes desc {} pa {:#x}
", rt_map_size, rt_desc_size, rt_out_pa));
    let mut status = efi::EFI_SUCCESS;
    for _ in 0..8 {
        let final_map = unsafe { bs.memory_map(final_map_buf) }?;
        status = unsafe { ((*bs.0).exit_boot_services)(image_handle, final_map.map_key) };
        if status == efi::EFI_SUCCESS { break }
    }
    if status != efi::EFI_SUCCESS {
        serial::print_fmt(format_args!("CHILY: ExitBootServices failed {:#x}
", status));
        return Err(status);
    }
    serial::print_str("CHILY: exited UEFI boot services
");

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

    if rt_map_size != 0 && rt_desc_size >= 40 {
        let fp = unsafe { (st.runtime_services as *const u64).add(7).read() };
        let svam: unsafe extern "efiapi" fn(usize, usize, u32, *mut u8) -> EfiStatus = unsafe { core::mem::transmute(fp) };
        let stt = unsafe { svam(rt_map_size, rt_desc_size, rt_version, rt_out_pa as *mut u8) };
        serial::print_fmt(format_args!("CHILY: SetVirtualAddressMap {:#x}
", stt));
    }

    serial::print_always("CHILY: calling KiSystemStartup\r\n");
    unsafe { crate::x64::enter_kernel(rsp0, store_va, kernel.entry) }
}
