// SPDX-License-Identifier: MIT OR Apache-2.0
//! Boot-manager logic: locate the Windows installation, resolve the default
//! boot entry from BCD, and decide which boot application to chainload.

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::device::DeviceDescriptor;

use crate::fs::{DirEntry, FatReader};
use crate::serial;

/// A resolved Windows boot target.
pub struct BootTarget {
    /// Path of the boot application on the ESP, e.g. `EFI\Microsoft\Boot\bootmgfw.efi`.
    pub application_path: [u8; 128],
    pub application_path_len: u16,
    /// `\Windows` style system root on the OS volume.
    pub system_root: [u8; 128],
    pub system_root_len: u16,
    pub kernel_path: [u8; 128],
    pub kernel_path_len: u16,
    pub hal_path: [u8; 128],
    pub hal_path_len: u16,
    /// Default boot object GUID, in textual byte order.
    pub object: Guid,
    /// OS partition descriptor from BCD.
    pub os_device: DeviceDescriptor,
    /// Raw application-device BCD device body.
    pub application_device_bytes: [u8; 1024],
    pub application_device_len: u16,
    /// Raw descriptor bytes, preserved for the boot-application ABI.
    pub os_device_bytes: [u8; 1024],
    pub os_device_len: u16,
    pub timeout_ms: u32,
    pub has_timeout: bool,
}

impl BootTarget {
    pub fn application_path(&self) -> &str {
        core::str::from_utf8(&self.application_path[..self.application_path_len as usize])
            .unwrap_or("")
    }

    pub fn system_root(&self) -> &str {
        core::str::from_utf8(&self.system_root[..self.system_root_len as usize]).unwrap_or("")
    }

    pub fn kernel_path(&self) -> &str {
        core::str::from_utf8(&self.kernel_path[..self.kernel_path_len as usize]).unwrap_or("")
    }

    pub fn hal_path(&self) -> &str {
        core::str::from_utf8(&self.hal_path[..self.hal_path_len as usize]).unwrap_or("")
    }

    /// Raw boot device descriptor bytes for the boot-application ABI.
    pub fn os_device_raw(&self) -> &[u8] {
        &self.os_device_bytes[..self.os_device_len as usize]
    }
}

fn copy_str(dst: &mut [u8], src: &str) -> u16 {
    let n = core::cmp::min(dst.len(), src.len());
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
    n as u16
}

/// Defaults matching a normal Windows installation.
const DEFAULT_APPLICATION: &str = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
const DEFAULT_SYSTEM_ROOT: &str = "\\Windows";
const DEFAULT_KERNEL: &str = "\\System32\\ntoskrnl.exe";
const DEFAULT_HAL: &str = "\\System32\\hal.dll";

/// Resolve the boot target from a BCD hive image.
///
/// `bcd_data` is the raw hive file. Falls back to Windows defaults when
/// optional elements are absent, matching boot manager behavior.
pub fn resolve(bcd_data: &[u8]) -> Result<BootTarget, chily_core::ChilyError> {
    let mut target = BootTarget {
        application_path: [0; 128],
        application_path_len: 0,
        system_root: [0; 128],
        system_root_len: 0,
        kernel_path: [0; 128],
        kernel_path_len: 0,
        hal_path: [0; 128],
        hal_path_len: 0,
        object: Guid([0; 16]),
        os_device: DeviceDescriptor::empty(),
        application_device_bytes: [0; 1024],
        application_device_len: 0,
        os_device_bytes: [0; 1024],
        os_device_len: 0,
        timeout_ms: 0,
        has_timeout: false,
    };
    let store = BcdStore::parse(bcd_data)?;
    let bootmgr = Guid::parse(bcd::object::BOOTMGR)?;

    // Timeout (milliseconds) for menu display decisions.
    if let Some(timeout) = store.integer(bootmgr, bcd::element::BOOTMGR_TIMEOUT)? {
        target.timeout_ms = timeout;
        target.has_timeout = true;
    }

    // Default boot object, then its application entry.
    let default_object = store
        .guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT)?
        .unwrap_or(bootmgr);

    target.object = default_object;

    let mut app_path_buf = [0u8; 256];
    let app_len = store.string_element(
        default_object,
        bcd::element::LIBRARY_APPLICATION_PATH,
        &mut app_path_buf,
    )?;
    if app_len > 0 {
        let path = core::str::from_utf8(&app_path_buf[..app_len]).unwrap_or(DEFAULT_APPLICATION);
        target.application_path_len = copy_str(&mut target.application_path, path);
    } else {
        target.application_path_len =
            copy_str(&mut target.application_path, DEFAULT_APPLICATION);
    }

    let mut system_root_buf = [0u8; 256];
    let sr_len = store.string_element(
        default_object,
        bcd::element::OSLOADER_SYSTEM_ROOT,
        &mut system_root_buf,
    )?;
    if sr_len > 0 {
        target.system_root_len = copy_str(&mut target.system_root, core::str::from_utf8(&system_root_buf[..sr_len]).unwrap_or(DEFAULT_SYSTEM_ROOT));
    } else {
        target.system_root_len = copy_str(&mut target.system_root, DEFAULT_SYSTEM_ROOT);
    }

    let mut kernel_buf = [0u8; 256];
    let k_len = store.string_element(
        default_object,
        bcd::element::OSLOADER_KERNEL_PATH,
        &mut kernel_buf,
    )?;
    if k_len > 0 {
        target.kernel_path_len = copy_str(&mut target.kernel_path, core::str::from_utf8(&kernel_buf[..k_len]).unwrap_or(DEFAULT_KERNEL));
    } else {
        target.kernel_path_len = copy_str(&mut target.kernel_path, DEFAULT_KERNEL);
    }

    let mut hal_buf = [0u8; 256];
    let h_len = store.string_element(default_object, bcd::element::OSLOADER_HAL_PATH, &mut hal_buf)?;
    if h_len > 0 {
        target.hal_path_len = copy_str(&mut target.hal_path, core::str::from_utf8(&hal_buf[..h_len]).unwrap_or(DEFAULT_HAL));
    } else {
        target.hal_path_len = copy_str(&mut target.hal_path, DEFAULT_HAL);
    }

    // OS device descriptor and application-device descriptor. Both are
    // canonical BCD_DEVICE_OPTION bodies; chainload extracts the embedded
    // BL_DEVICE_DESCRIPTOR for the handoff block.
    let mut dev_buf = [0u8; 1024];
    if let Some(data) = store.element_raw(default_object, bcd::element::OSLOADER_OS_DEVICE, &mut dev_buf)? {
        if let Ok(desc) = DeviceDescriptor::parse(data) {
            target.os_device = desc;
        }
        let n = core::cmp::min(data.len(), target.os_device_bytes.len());
        target.os_device_bytes[..n].copy_from_slice(&data[..n]);
        target.os_device_len = n as u16;
    }
    let mut app_dev_buf = [0u8; 1024];
    if let Some(data) = store.element_raw(default_object, bcd::element::LIBRARY_APPLICATION_DEVICE, &mut app_dev_buf)? {
        let n = core::cmp::min(data.len(), target.application_device_bytes.len());
        target.application_device_bytes[..n].copy_from_slice(&data[..n]);
        target.application_device_len = n as u16;
    }

    Ok(target)
}

/// Find and read the BCD store from the ESP.
///
/// Search order matches the boot manager: `EFI\Microsoft\Boot\BCD` on the ESP,
/// with `BCD.bak` as a recovery fallback.
pub fn load_bcd(
    fat: &mut FatReader,
    out: &mut [u8],
) -> Result<usize, crate::efi::EfiStatus> {
    const CANDIDATES: &[&str] = &[
        "EFI\\Microsoft\\Boot\\BCD",
        "EFI\\Microsoft\\Boot\\BCD.bak",
    ];
    for candidate in CANDIDATES {
        serial::print_str("CHILY: probing ");
        serial::print_str(candidate);
        serial::print_str("\r\n");
        if let Some(entry) = fat.lookup(candidate)? {
            if entry.size as usize <= out.len() {
                let n = fat.read_file(&entry, out)?;
                return Ok(n);
            }
        }
    }
    Err(crate::efi::EFI_NOT_FOUND)
}

/// Open a file on the ESP.
pub fn open_esp_file(fat: &mut FatReader, path: &str) -> Result<Option<DirEntry>, crate::efi::EfiStatus> {
    fat.lookup(path)
}
