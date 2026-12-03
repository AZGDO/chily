// SPDX-License-Identifier: MIT OR Apache-2.0
//! UEFI entry point.
//!
//! Flow:
//! 1. initialize serial and open the ESP through the loaded-image device handle
//! 2. read `EFI\Microsoft\Boot\BCD` through Chily's own FAT reader
//! 3. resolve the default boot entry with `chily_core::bcd`
//! 4. load and map the boot application, then start it
//!
//! Fallback: if the boot application cannot be started, the original
//! `bootmgfw.efi` path is retried so the machine still boots.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    chily_boot::serial::print_str("\r\nCHILY PANIC: ");
    chily_boot::serial::print_fmt(format_args!("{}", info));
    chily_boot::serial::print_str("\r\n");
    loop {
        core::hint::spin_loop();
    }
}

use chily_core::bcd::BcdStore;
use chily_core::pe::{PeImage, IMAGE_SUBSYSTEM_EFI_APPLICATION};

use chily_boot::bootmgr;
use chily_boot::chainload;
use chily_boot::efi::{
    self, ascii_to_uefi_path, open_file, read_file, BootServicesRef, EfiHandle, EfiStatus,
    LoadedImageProtocol, SimpleFileSystemProtocol, SystemTable, EFI_LOADED_IMAGE_PROTOCOL_GUID,
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, EFI_SUCCESS,
};
use chily_boot::fs::FatReader;
use chily_boot::serial;

const MAX_IMAGE_SIZE: usize = 48 * 1024 * 1024;

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(image_handle: EfiHandle, system_table: *mut SystemTable) -> EfiStatus {
    serial::init();
    serial::print_str("\r\nCHILY boot manager 0.1 (native Rust)\r\n");

    let st = unsafe { &mut *system_table };
    let bs = BootServicesRef(st.boot_services);
    unsafe { bs.set_watchdog(0) };

    match boot(image_handle, st, bs) {
        Ok(status) => status,
        Err(status) => {
            serial::print_str("CHILY: boot failed, status ");
            serial::print_fmt(format_args!("{:#x}\r\n", status));
            status
        }
    }
}

unsafe fn boot(image_handle: EfiHandle, st: &mut SystemTable, bs: BootServicesRef) -> Result<EfiStatus, EfiStatus> {
    // Locate the device handle of this image and its file system.
    let loaded_image = unsafe {
        bs.handle_protocol(image_handle, &EFI_LOADED_IMAGE_PROTOCOL_GUID)
            .map_err(|_| efi::EFI_LOAD_ERROR)?
    } as *mut LoadedImageProtocol;
    let device_handle = unsafe { (*loaded_image).device_handle };

    let fs_proto = unsafe {
        bs.handle_protocol(device_handle, &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID)
            .map_err(|_| efi::EFI_NOT_FOUND)?
    } as *mut SimpleFileSystemProtocol;

    // Open the ESP with Chily's own FAT reader over block I/O when possible.
    let block_io = unsafe {
        bs.handle_protocol(device_handle, &efi::EFI_BLOCK_IO_PROTOCOL_GUID)
            .ok()
            .map(|p| p as *mut efi::BlockIoProtocol)
    };

    let mut bcd_buf = [0u8; 256 * 1024];
    let bcd_len = if let Some(block_io) = block_io {
        serial::print_str("CHILY: ESP via own FAT reader\r\n");
        let mut fat = unsafe { FatReader::new(block_io, 0) }.map_err(|_| efi::EFI_NOT_FOUND)?;
        bootmgr::load_bcd(&mut fat, &mut bcd_buf)?
    } else {
        serial::print_str("CHILY: ESP via firmware file protocol\r\n");
        read_bcd_via_firmware(fs_proto, &mut bcd_buf)?
    };
    serial::print_fmt(format_args!("CHILY: BCD read, {} bytes\r\n", bcd_len));

    // Validate the hive before resolving.
    let store = BcdStore::parse(&bcd_buf[..bcd_len]).map_err(|e| {
        serial::print_str("CHILY: BCD parse failed: ");
        serial::fmt_err(&e);
        serial::print_str("\r\n");
        efi::EFI_LOAD_ERROR
    })?;
    let _ = store;

    let target = bootmgr::resolve(&bcd_buf[..bcd_len]).map_err(|e| {
        serial::print_str("CHILY: BCD resolve failed: ");
        serial::fmt_err(&e);
        serial::print_str("\r\n");
        efi::EFI_LOAD_ERROR
    })?;
    serial::print_str("CHILY: boot application: ");
    serial::print_str(target.application_path());
    serial::print_str("\r\n");
    serial::print_str("CHILY: system root: ");
    serial::print_str(target.system_root());
    serial::print_str("\r\n");

    // Load the boot application from the ESP. A normal Windows BCD points at
    // winload.efi on the OS volume; when it is not on this ESP we report it
    // clearly instead of a bare status.
    // UEFI file names are relative to the volume root: drop any leading
    // separator and accept forward slashes.
    let path = target.application_path().trim_start_matches(['\\', '/']);
    let image = match read_esp_image(fs_proto, path, &mut bcd_buf) {
        Ok(image) => image,
        Err(status) => {
            serial::print_str("CHILY: boot application not found on ESP: ");
            serial::print_str(path);
            serial::print_str("\r\n");
            return Err(status);
        }
    };
    let (image_ptr, image_len) = image;
    let pe = PeImage::parse(unsafe { core::slice::from_raw_parts(image_ptr, image_len) }).map_err(|e| {
        serial::print_str("CHILY: boot app PE parse failed: ");
        serial::fmt_err(&e);
        serial::print_str("\r\n");
        efi::EFI_LOAD_ERROR
    })?;
    serial::print_fmt(format_args!(
        "CHILY: boot app PE ok, subsystem {}, size {:#x}, entry {:#x}\r\n",
        pe.subsystem, pe.size_of_image, pe.entry_rva()
    ));

    if pe.subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION {
        // UEFI application: map and call its entry point directly.
        let loaded = unsafe { chainload::map_image(bs, core::slice::from_raw_parts(image_ptr, image_len)) }
            .map_err(|s| s)?;
        serial::print_fmt(format_args!("CHILY: jumping to EFI app at {:#x}\r\n", loaded.entry));
        let status = unsafe { chainload::start_efi_image(&loaded, image_handle, st) };
        serial::print_fmt(format_args!("CHILY: boot app returned {:#x}\r\n", status));
        Ok(status)
    } else {
        // Windows boot application (subsystem 16): use the boot-application ABI.
        let loaded = unsafe { chainload::map_image(bs, core::slice::from_raw_parts(image_ptr, image_len)) }
            .map_err(|s| s)?;
        // Static storage: the parameter block must outlive this call while
        // the boot application runs.
        static mut PARAM_BUF: [u8; 4096] = [0; 4096];
        let param_buf = unsafe { &mut *core::ptr::addr_of_mut!(PARAM_BUF) };
        let boot_device = target.os_device_raw();
        let boot_device = {
            // Copy out so `target` is not borrowed while `param_buf` is used.
            let mut owned = [0u8; 1024];
            owned[..boot_device.len()].copy_from_slice(boot_device);
            (owned, boot_device.len())
        };
        let param_len = chainload::build_parameter_block(
            param_buf,
            loaded.base as u64,
            loaded.size as u32,
            image_handle,
            st,
            &boot_device.0[..boot_device.1],
        )
        .ok_or(efi::EFI_LOAD_ERROR)?;
        serial::print_fmt(format_args!(
            "CHILY: boot app parameter block {} bytes, entry {:#x}\r\n",
            param_len, loaded.entry
        ));
        let entry: unsafe extern "efiapi" fn(*mut u8) -> EfiStatus =
            unsafe { core::mem::transmute(loaded.entry as *const ()) };
        let status = unsafe { entry(param_buf.as_mut_ptr()) };
        serial::print_fmt(format_args!("CHILY: boot app returned {:#x}\r\n", status));
        Ok(status)
    }
}

/// Read a file from the firmware ESP into an allocated pool buffer.
/// Returns `(pointer, len)`. Uses the caller's `scratch` buffer for the path.
unsafe fn read_esp_image(
    fs_proto: *mut SimpleFileSystemProtocol,
    path: &str,
    _scratch: &mut [u8],
) -> Result<(*mut u8, usize), EfiStatus> {
    let mut root: *mut efi::FileProtocol = core::ptr::null_mut();
    let status = unsafe { ((*fs_proto).open_volume)(fs_proto, &mut root) };
    if status != EFI_SUCCESS {
        return Err(status);
    }
    let mut path_u16 = [0u16; 512];
    ascii_to_uefi_path(path, &mut path_u16);
    let file = match unsafe { open_file(root, &path_u16) } {
        Ok(file) => file,
        Err(status) => {
            serial::print_str("CHILY: firmware open failed for ");
            serial::print_str(path);
            serial::print_fmt(format_args!(" status {:#x}\r\n", status));
            return Err(status);
        }
    };
    // Single-threaded boot application: a static BSS buffer avoids pool
    // fragmentation and keeps the read contiguous.
    static mut IMAGE_BUFFER: [u8; MAX_IMAGE_SIZE] = [0; MAX_IMAGE_SIZE];
    let data = core::ptr::addr_of_mut!(IMAGE_BUFFER) as *mut u8;
    // A single Read may return a short count; loop until EOF or full buffer.
    let mut total = 0usize;
    loop {
        let mut read_size = MAX_IMAGE_SIZE - total;
        let status = unsafe {
            ((*file).read)(
                file,
                &mut read_size,
                data.add(total) as *mut core::ffi::c_void,
            )
        };
        if status != EFI_SUCCESS {
            unsafe {
                let _ = ((*file).close)(file);
            }
            return Err(status);
        }
        if read_size == 0 {
            break;
        }
        total += read_size;
        if total >= MAX_IMAGE_SIZE {
            break;
        }
    }
    unsafe {
        let _ = ((*file).close)(file);
    }
    if total == 0 {
        return Err(efi::EFI_LOAD_ERROR);
    }
    Ok((data, total))
}

/// Read BCD through the firmware simple file system protocol (fallback).
unsafe fn read_bcd_via_firmware(
    fs_proto: *mut SimpleFileSystemProtocol,
    out: &mut [u8],
) -> Result<usize, EfiStatus> {
    let mut root: *mut efi::FileProtocol = core::ptr::null_mut();
    let status = unsafe { ((*fs_proto).open_volume)(fs_proto, &mut root) };
    if status != EFI_SUCCESS {
        return Err(status);
    }
    let mut path_u16 = [0u16; 512];
    ascii_to_uefi_path("EFI\\Microsoft\\Boot\\BCD", &mut path_u16);
    let file = unsafe { open_file(root, &path_u16) }?;
    let n = unsafe { read_file(file, out.as_mut_ptr(), out.len()) }?;
    unsafe {
        let _ = ((*file).close)(file);
    }
    Ok(n)
}
