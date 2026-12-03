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

/// Build a `BOOT_APPLICATION_PARAMETER_BLOCK` for a boot application image.
///
/// The block and firmware descriptor are written into `buf`; returns the total
/// used length. Memory descriptors are intentionally empty in this milestone:
/// winload builds its own memory map from UEFI.
pub fn build_parameter_block(
    buf: &mut [u8],
    image_base: u64,
    image_size: u32,
    image_handle: EfiHandle,
    st: *mut SystemTable,
    boot_device: &[u8],
) -> Option<usize> {
    let header = core::mem::size_of::<BootApplicationParameterBlock>();
    let firmware_off = align8(header);
    let boot_device_off = align8(firmware_off + core::mem::size_of::<FirmwareDescriptor>());
    let memory_off = align8(boot_device_off + boot_device.len());
    let return_off = align8(memory_off + core::mem::size_of::<MemoryData>());
    let total = align8(return_off + core::mem::size_of::<ReturnArguments>());
    if buf.len() < total {
        return None;
    }
    buf[..total].fill(0);
    let pab = BootApplicationParameterBlock {
        signature: BOOT_APPLICATION_SIGNATURE,
        version: BOOT_APPLICATION_VERSION,
        size: total as u32,
        image_type: 0,
        memory_translation_type: 1,
        image_base,
        image_size,
        memory_data_offset: memory_off as u32,
        app_entry_offset: 0,
        boot_device_offset: boot_device_off as u32,
        firmware_parameters_offset: firmware_off as u32,
        return_arguments_offset: return_off as u32,
    };
    unsafe {
        core::ptr::write(buf.as_mut_ptr() as *mut BootApplicationParameterBlock, pab);
        let firmware = FirmwareDescriptor {
            version: 1,
            unknown: 0,
            image_handle,
            system_table: st,
        };
        core::ptr::write(
            buf.as_mut_ptr().add(firmware_off) as *mut FirmwareDescriptor,
            firmware,
        );
        let memory = MemoryData {
            version: 1,
            md_list_offset: 0,
            descriptor_count: 0,
            descriptor_size: 0,
            descriptor_offset: 0,
        };
        core::ptr::write(buf.as_mut_ptr().add(memory_off) as *mut MemoryData, memory);
        let ret = ReturnArguments {
            version: 1,
            status: 0,
            flags: 0,
            data_size: 0,
            data_page: 0,
        };
        core::ptr::write(buf.as_mut_ptr().add(return_off) as *mut ReturnArguments, ret);
    }
    buf[boot_device_off..boot_device_off + boot_device.len()].copy_from_slice(boot_device);
    Some(total)
}

const fn align8(v: usize) -> usize {
    (v + 7) & !7
}
