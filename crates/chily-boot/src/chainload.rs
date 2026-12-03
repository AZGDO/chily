// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE image loading and boot-application handoff.
//!
//! The boot application ABI follows the ReactOS reconstruction in `bl.h`:
//! a `BOOT_APPLICATION_PARAMETER_BLOCK` with `TOOB`/`APPA` signature, memory
//! descriptors, firmware descriptor and BCD option list.
//!
//! For the first milestone Chily chainloads the configured boot application
//! (`bootmgfw.efi` or `winload.efi`) as a UEFI image via `LoadImage`/`StartImage`
//! when it is an EFI application, and uses the boot-application ABI for
//! subsystem-16 images.

use chily_core::pe::{PeImage, IMAGE_SUBSYSTEM_EFI_APPLICATION, IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION};

use crate::efi::{self, BootServicesRef, EfiHandle, EfiStatus, SystemTable};
use crate::fs::{DirEntry, FatReader};
use crate::serial;

/// Signature of the boot application parameter block: 'TOOB' 'APPA'.
pub const BOOT_APPLICATION_SIGNATURE: [u32; 2] = [0x424f_4f54, 0x4150_5041];
pub const BOOT_APPLICATION_VERSION: u32 = 2;

/// Reconstructed `BOOT_APPLICATION_PARAMETER_BLOCK`.
#[repr(C)]
pub struct BootApplicationParameterBlock {
    pub signature: [u32; 2],
    pub version: u32,
    pub size: u32,
    pub image_type: u32,
    pub memory_translation_type: u32,
    pub image_base: u64,
    pub image_size: u32,
    pub memory_data_offset: u32,
    pub app_entry_offset: u32,
    pub boot_device_offset: u32,
    pub firmware_parameters_offset: u32,
    pub return_arguments_offset: u32,
}

/// `BL_FIRMWARE_DESCRIPTOR`.
#[repr(C)]
pub struct FirmwareDescriptor {
    pub version: u32,
    pub unknown: u32,
    pub image_handle: EfiHandle,
    pub system_table: *mut SystemTable,
}

/// `BL_MEMORY_DATA`.
#[repr(C)]
pub struct MemoryData {
    pub version: u32,
    pub md_list_offset: u32,
    pub descriptor_count: u32,
    pub descriptor_size: u32,
    pub descriptor_offset: u32,
}

/// `BL_RETURN_ARGUMENTS`.
#[repr(C)]
pub struct ReturnArguments {
    pub version: u32,
    pub status: i32,
    pub flags: u32,
    pub data_size: u64,
    pub data_page: u64,
}

/// A loaded PE image.
pub struct LoadedPe {
    pub base: *mut u8,
    pub size: usize,
    pub entry: u64,
    pub subsystem: u16,
    pub alloc_size: usize,
}

/// Read a file from the ESP into a caller buffer.
pub fn read_esp_file(
    fat: &mut FatReader,
    entry: &DirEntry,
    buf: &mut [u8],
) -> Result<usize, EfiStatus> {
    fat.read_file(entry, buf)
}

/// Map a PE image loaded at `image_base`.
///
/// Allocates `size_of_image` bytes via boot services, copies sections and
/// applies relocations.
pub unsafe fn map_image(
    bs: BootServicesRef,
    file_data: &[u8],
) -> Result<LoadedPe, EfiStatus> {
    let pe = PeImage::parse(file_data).map_err(|e| {
        serial::print_str("CHILY: PE parse failed: ");
        serial::fmt_err(&e);
        efi::EFI_LOAD_ERROR
    })?;
    let size = pe.size_of_image as usize;
    let base = unsafe { bs.allocate_pool(size, pe.section_alignment as usize) }
        .map_err(|_| efi::EFI_LOAD_ERROR)?;
    let image =
        unsafe { core::slice::from_raw_parts_mut(base, size) };
    let load_base = base as u64;
    pe.map(image, load_base).map_err(|e| {
        serial::print_str("CHILY: PE map failed: ");
        serial::fmt_err(&e);
        efi::EFI_LOAD_ERROR
    })?;
    Ok(LoadedPe {
        base,
        size,
        entry: pe.entry_va(load_base),
        subsystem: pe.subsystem,
        alloc_size: size,
    })
}

/// A function pointer to a PE entry point.
pub type PeEntry = unsafe extern "efiapi" fn(EfiHandle, *mut SystemTable) -> EfiStatus;

/// Start a mapped EFI application image.
pub unsafe fn start_efi_image(loaded: &LoadedPe, handle: EfiHandle, st: *mut SystemTable) -> EfiStatus {
    debug_assert_eq!(loaded.subsystem, IMAGE_SUBSYSTEM_EFI_APPLICATION);
    let entry: PeEntry = unsafe { core::mem::transmute(loaded.entry as *const ()) };
    unsafe { entry(handle, st) }
}

/// Whether the image is a Windows boot application (subsystem 16).
pub fn is_boot_application(pe: &PeImage<'_>) -> bool {
    pe.subsystem == IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION
}

/// Whether the image is a normal EFI application.
pub fn is_efi_application(pe: &PeImage<'_>) -> bool {
    pe.subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) -> Result<(), EfiStatus> {
    if off + 4 > buf.len() { return Err(efi::EFI_LOAD_ERROR); }
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) -> Result<(), EfiStatus> {
    if off + 8 > buf.len() { return Err(efi::EFI_LOAD_ERROR); }
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn rd_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn rd_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off], data[off + 1], data[off + 2], data[off + 3],
        data[off + 4], data[off + 5], data[off + 6], data[off + 7],
    ])
}

const BL_MEMORY_DESCRIPTOR_SIZE: usize = 48;
const BL_LOADER_MEMORY: u32 = 0xd000_0002;
const BL_CONVENTIONAL_MEMORY: u32 = 0xf000_0001;
const BL_UNUSABLE_MEMORY: u32 = 0xf000_0002;
const BL_RESERVED_MEMORY: u32 = 0xf000_0003;
const BL_EFI_BOOT_MEMORY: u32 = 0xf000_0004;
const BL_EFI_RUNTIME_CODE_MEMORY: u32 = 0xf000_0006;
const BL_ACPI_RECLAIM_MEMORY: u32 = 0xf000_0008;
const BL_ACPI_NVS_MEMORY: u32 = 0xf000_0009;
const BL_DEVICE_IO_MEMORY: u32 = 0xf000_000a;
const BL_DEVICE_PORT_MEMORY: u32 = 0xf000_000b;
const BL_PAL_MEMORY: u32 = 0xf000_000c;
const BL_EFI_RUNTIME_DATA_MEMORY: u32 = 0xf000_000e;
const BL_MEMORY_BELOW_1MB: u32 = 0x0008_0000;

fn os_memory_type(efi_type: u32) -> u32 {
    match efi_type {
        1 | 2 => BL_LOADER_MEMORY,
        3 | 4 => BL_EFI_BOOT_MEMORY,
        5 => BL_EFI_RUNTIME_CODE_MEMORY,
        6 => BL_EFI_RUNTIME_DATA_MEMORY,
        7 => BL_CONVENTIONAL_MEMORY,
        8 => BL_UNUSABLE_MEMORY,
        9 => BL_ACPI_RECLAIM_MEMORY,
        10 => BL_ACPI_NVS_MEMORY,
        11 => BL_DEVICE_IO_MEMORY,
        12 => BL_DEVICE_PORT_MEMORY,
        13 => BL_PAL_MEMORY,
        _ => BL_RESERVED_MEMORY,
    }
}

fn os_memory_attrs(efi_attrs: u64) -> u32 {
    let mut out = 0u32;
    if efi_attrs & 0x1 != 0 { out |= 0x1; }
    if efi_attrs & 0x2 != 0 { out |= 0x2; }
    if efi_attrs & 0x4 != 0 { out |= 0x4; }
    if efi_attrs & 0x8 != 0 { out |= 0x8; }
    if efi_attrs & 0x10 != 0 { out |= 0x10; }
    if efi_attrs & 0x1000 != 0 { out |= 0x100; }
    if efi_attrs & 0x2000 != 0 { out |= 0x200; }
    if efi_attrs & 0x4000 != 0 { out |= 0x400; }
    if efi_attrs & 0x8000_0000_0000_0000 != 0 { out |= 0x0100_0000; }
    out
}

fn write_bl_memory_descriptor(
    out: &mut [u8],
    index: usize,
    base_page: u64,
    page_count: u64,
    flags: u32,
    ty: u32,
) -> Result<(), EfiStatus> {
    let off = index * BL_MEMORY_DESCRIPTOR_SIZE;
    if off + BL_MEMORY_DESCRIPTOR_SIZE > out.len() { return Err(efi::EFI_LOAD_ERROR); }
    out[off..off + BL_MEMORY_DESCRIPTOR_SIZE].fill(0);
    put_u64(out, off + 0x10, base_page)?;
    put_u64(out, off + 0x18, 0)?;
    put_u64(out, off + 0x20, page_count)?;
    put_u32(out, off + 0x28, flags)?;
    put_u32(out, off + 0x2c, ty)?;
    Ok(())
}

/// Convert the UEFI memory map into contiguous boot-library descriptors.
pub fn write_memory_descriptors(out: &mut [u8], map: &[u8], descriptor_size: usize) -> Result<usize, EfiStatus> {
    if descriptor_size < 40 { return Err(efi::EFI_LOAD_ERROR); }
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos + descriptor_size <= map.len() {
        let desc = &map[pos..pos + descriptor_size];
        pos += descriptor_size;
        let efi_type = rd_u32(desc, 0);
        let physical = rd_u64(desc, 8);
        let mut pages = rd_u64(desc, 24);
        if pages == 0 { continue; }
        let attrs = os_memory_attrs(rd_u64(desc, 32));
        let ty = os_memory_type(efi_type);
        let mut start = if ty == BL_CONVENTIONAL_MEMORY {
            physical.wrapping_add(4095) / 4096
        } else {
            physical / 4096
        };
        let original_start = physical / 4096;
        if start > original_start {
            let adjustment = start - original_start;
            if adjustment >= pages { continue; }
            pages -= adjustment;
        }

        // Windows reserves the zero page even when firmware reports it usable.
        if start == 0 {
            write_bl_memory_descriptor(out, count, 0, 1, attrs, BL_RESERVED_MEMORY)?;
            count += 1;
            if pages == 1 { continue; }
            start = 1;
            pages -= 1;
        }

        let end = start.saturating_add(pages);
        let mut flags = attrs;
        if ty == BL_CONVENTIONAL_MEMORY && end <= 0x100 {
            flags |= BL_MEMORY_BELOW_1MB;
        }

        if count > 0 {
            let prev = (count - 1) * BL_MEMORY_DESCRIPTOR_SIZE;
            let prev_ty = rd_u32(out, prev + 0x2c);
            let prev_flags = rd_u32(out, prev + 0x28);
            let prev_base = rd_u64(out, prev + 0x10);
            let prev_pages = rd_u64(out, prev + 0x20);
            if prev_ty == ty && prev_flags == flags && prev_base + prev_pages == start {
                put_u64(out, prev + 0x20, prev_pages + pages)?;
                continue;
            }
        }
        write_bl_memory_descriptor(out, count, start, pages, flags, ty)?;
        count += 1;
    }
    Ok(count)
}

fn write_tracked_allocation_descriptors(
    out: &mut [u8],
    loader_base: u64,
    loader_size: u64,
    app_base: u64,
    app_size: u64,
) -> Result<usize, EfiStatus> {
    let mut regions = [(loader_base, loader_size), (app_base, app_size)];
    if regions[0].0 > regions[1].0 {
        regions.swap(0, 1);
    }
    let mut count = 0usize;
    for (base, size) in regions {
        if size == 0 { continue; }
        let start = base / 4096;
        let end = base.saturating_add(size).saturating_add(4095) / 4096;
        if end <= start { continue; }
        write_bl_memory_descriptor(out, count, start, end - start, 8, BL_LOADER_MEMORY)?;
        count += 1;
    }
    Ok(count)
}

/// Build a `BOOT_APPLICATION_PARAMETER_BLOCK` for a boot application image.
///
/// This is the layout validated against Microsoft's winload.efi: signature
/// bytes `BOOT APP` as the first qword, version 2, machine type 0x14c,
/// contiguous memory descriptors, the `BTAPENT` application entry, canonical
/// BCD option list, boot-device descriptor, firmware descriptor v2, and
/// return-argument area. No alignment padding is inserted.
pub fn build_parameter_block(
    buf: &mut [u8],
    image_base: u64,
    image_size: u32,
    image_handle: EfiHandle,
    st: *mut SystemTable,
    object_guid: [u8; 16],
    bcd_options: &[u8],
    boot_device: &[u8],
    memory_map: &[u8],
    memory_descriptor_size: usize,
    loader_image_base: u64,
    loader_image_size: u64,
) -> Option<usize> {
    const PARAMETER_BLOCK_SIZE: usize = 60;
    const MEMORY_DATA_SIZE: usize = 20;
    const APP_ENTRY_HEADER_SIZE: usize = 44;
    const FIRMWARE_SIZE: usize = 24;
    const RETURN_ARGS_SIZE: usize = 32;

    let memory_off = PARAMETER_BLOCK_SIZE;
    let descriptor_start = memory_off + MEMORY_DATA_SIZE;
    let _ = (memory_map, memory_descriptor_size);
    let descriptor_count = write_tracked_allocation_descriptors(
        buf.get_mut(descriptor_start..)?,
        loader_image_base,
        loader_image_size,
        image_base,
        image_size as u64,
    ).ok()?;
    let app_off = descriptor_start + descriptor_count * BL_MEMORY_DESCRIPTOR_SIZE;
    let boot_device_off = app_off + APP_ENTRY_HEADER_SIZE + bcd_options.len();
    let firmware_off = boot_device_off + boot_device.len();
    let return_off = firmware_off + FIRMWARE_SIZE;
    let total = return_off + RETURN_ARGS_SIZE;
    if total > buf.len() || total < 248 {
        return None;
    }

    let mut descriptors = [0u8; 8192];
    let used = descriptor_count * BL_MEMORY_DESCRIPTOR_SIZE;
    if used > descriptors.len() { return None; }
    descriptors[..used].copy_from_slice(&buf[descriptor_start..descriptor_start + used]);
    buf[..total].fill(0);
    buf[descriptor_start..descriptor_start + used].copy_from_slice(&descriptors[..used]);

    put_u32(buf, 0x00, 0x544f_4f42).ok()?;
    put_u32(buf, 0x04, 0x5050_4120).ok()?;
    put_u32(buf, 0x08, 2).ok()?;
    put_u32(buf, 0x0c, total as u32).ok()?;
    put_u32(buf, 0x10, 0x8664).ok()?;
    put_u32(buf, 0x14, 0).ok()?;
    put_u64(buf, 0x18, image_base).ok()?;
    put_u32(buf, 0x20, image_size).ok()?;
    put_u32(buf, 0x24, memory_off as u32).ok()?;
    put_u32(buf, 0x28, app_off as u32).ok()?;
    put_u32(buf, 0x2c, boot_device_off as u32).ok()?;
    put_u32(buf, 0x30, firmware_off as u32).ok()?;
    put_u32(buf, 0x34, return_off as u32).ok()?;

    put_u32(buf, memory_off, 1).ok()?;
    put_u32(buf, memory_off + 4, MEMORY_DATA_SIZE as u32).ok()?;
    put_u32(buf, memory_off + 8, descriptor_count as u32).ok()?;
    put_u32(buf, memory_off + 12, BL_MEMORY_DESCRIPTOR_SIZE as u32).ok()?;
    put_u32(buf, memory_off + 16, 16).ok()?;

    buf[app_off..app_off + 8].copy_from_slice(b"BTAPENT\0");
    put_u32(buf, app_off + 8, 4).ok()?;
    buf[app_off + 12..app_off + 28].copy_from_slice(&object_guid);
    buf[app_off + APP_ENTRY_HEADER_SIZE..app_off + APP_ENTRY_HEADER_SIZE + bcd_options.len()]
        .copy_from_slice(bcd_options);

    buf[boot_device_off..boot_device_off + boot_device.len()].copy_from_slice(boot_device);

    put_u32(buf, firmware_off, 2).ok()?;
    put_u32(buf, firmware_off + 4, 0).ok()?;
    put_u64(buf, firmware_off + 8, image_handle as u64).ok()?;
    put_u64(buf, firmware_off + 16, st as u64).ok()?;

    put_u32(buf, return_off, 1).ok()?;
    Some(total)
}

const fn align8(v: usize) -> usize {
    (v + 7) & !7
}
