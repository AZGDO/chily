// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal UEFI bindings for the boot application.
//!
//! Only the tables and protocols Chily uses are declared. All pointers are
//! firmware-owned and valid only before `ExitBootServices`.

use core::ffi::c_void;

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;

pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_LOAD_ERROR: EfiStatus = 1;
pub const EFI_NOT_FOUND: EfiStatus = 14;

/// A simple UEFI memory buffer. `data` may be a NULL sentinel for zero-size.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Buffer {
    pub size: usize,
    pub data: *mut c_void,
}

impl Buffer {
    pub const fn null() -> Self {
        Self {
            size: 0,
            data: core::ptr::null_mut(),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        if self.data.is_null() || self.size == 0 {
            &[]
        } else {
            // SAFETY: firmware guarantees `data` points to `size` valid bytes
            // for the lifetime of the buffer.
            unsafe { core::slice::from_raw_parts(self.data as *const u8, self.size) }
        }
    }

    pub fn as_slice_mut(&mut self) -> &mut [u8] {
        if self.data.is_null() || self.size == 0 {
            &mut []
        } else {
            // SAFETY: as above; the buffer is uniquely owned by the caller.
            unsafe { core::slice::from_raw_parts_mut(self.data as *mut u8, self.size) }
        }
    }
}

/// UEFI GUID.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: Guid =
    Guid::new(0x5b1b31a1, 0x9562, 0x11d2, [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: Guid =
    Guid::new(0x964e5b22, 0x6459, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const EFI_BLOCK_IO_PROTOCOL_GUID: Guid =
    Guid::new(0x964e5b21, 0x6459, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const EFI_DEVICE_PATH_PROTOCOL_GUID: Guid =
    Guid::new(0x09576e91, 0x6d3f, 0x11d2, [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
pub const EFI_LOAD_FILE_PROTOCOL_GUID: Guid =
    Guid::new(0x56ec3091, 0x954c, 0x11d2, [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct EfiTable {
    pub hdr: TableHeader,
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *mut u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut SimpleTextOutput,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut SimpleTextOutput,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut ConfigurationTable,
}

#[repr(C)]
pub struct ConfigurationTable {
    pub vendor_guid: Guid,
    pub vendor_table: *mut c_void,
}

#[repr(C)]
pub struct SimpleTextOutput {
    pub reset: usize,
    pub output_string: unsafe extern "efiapi" fn(this: *mut SimpleTextOutput, string: *mut u16) -> EfiStatus,
    pub test_string: usize,
    pub query_mode: usize,
    pub set_mode: usize,
    pub set_attribute: usize,
    pub clear_screen: unsafe extern "efiapi" fn(this: *mut SimpleTextOutput) -> EfiStatus,
    pub set_cursor_position: usize,
    pub enable_cursor: usize,
    pub mode: *mut c_void,
}

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    pub raise_tpl: usize,
    pub restore_tpl: usize,
    pub allocate_pages: unsafe extern "efiapi" fn(alloc_type: u32, memory_type: u32, pages: usize, memory: *mut u64) -> EfiStatus,
    pub free_pages: unsafe extern "efiapi" fn(memory: u64, pages: usize) -> EfiStatus,
    pub get_memory_map: unsafe extern "efiapi" fn(
        memory_map_size: *mut usize,
        memory_map: *mut c_void,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> EfiStatus,
    pub allocate_pool: unsafe extern "efiapi" fn(pool_type: u32, size: usize, memory: *mut *mut c_void) -> EfiStatus,
    pub free_pool: unsafe extern "efiapi" fn(memory: *mut c_void) -> EfiStatus,
    pub create_event: usize,
    pub set_timer: usize,
    pub wait_for_event: usize,
    pub signal_event: usize,
    pub close_event: usize,
    pub check_event: usize,
    pub install_protocol_interface: usize,
    pub reinstall_protocol_interface: usize,
    pub uninstall_protocol_interface: usize,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const Guid,
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    pub reserved: usize,
    pub register_protocol_notify: usize,
    pub locate_handle: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const Guid,
        search_key: *mut c_void,
        no_handles: *mut usize,
        buffer: *mut EfiHandle,
    ) -> EfiStatus,
    pub locate_device_path: usize,
    pub install_configuration_table: usize,
    pub load_image: usize,
    pub start_image: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        exit_data_size: *mut usize,
        exit_data: *mut *mut u16,
    ) -> EfiStatus,
    pub exit: usize,
    pub unload_image: usize,
    pub exit_boot_services: unsafe extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus,
    pub get_next_monotonic_count: usize,
    pub stall: unsafe extern "efiapi" fn(microseconds: usize) -> EfiStatus,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        watchdog_code: u64,
        data_size: usize,
        watchdog_data: *mut u16,
    ) -> EfiStatus,
    pub connect_controller: usize,
    pub disconnect_controller: usize,
    pub open_protocol: usize,
    pub close_protocol: usize,
    pub open_protocol_information: usize,
    pub protocols_per_handle: usize,
    pub locate_handle_buffer: unsafe extern "efiapi" fn(
        search_type: u32,
        protocol: *const Guid,
        search_key: *mut c_void,
        no_handles: *mut usize,
        buffer: *mut *mut EfiHandle,
    ) -> EfiStatus,
    pub locate_protocol: usize,
    pub install_multiple_protocol_interfaces: usize,
    pub uninstall_multiple_protocol_interfaces: usize,
    pub calculate_crc32: usize,
    pub copy_mem: usize,
    pub set_mem: usize,
    pub create_event_ex: usize,
}

#[repr(C)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: EfiHandle,
    pub system_table: *mut SystemTable,
    pub device_handle: EfiHandle,
    pub file_path: *mut c_void,
    pub reserved: *mut c_void,
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    pub unload: usize,
}

#[repr(C)]
pub struct SimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume: unsafe extern "efiapi" fn(
        this: *mut SimpleFileSystemProtocol,
        root: *mut *mut FileProtocol,
    ) -> EfiStatus,
}

#[repr(C)]
pub struct FileProtocol {
    pub revision: u64,
    pub open: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        new_handle: *mut *mut FileProtocol,
        file_name: *mut u16,
        open_mode: u64,
        attributes: u64,
    ) -> EfiStatus,
    pub close: unsafe extern "efiapi" fn(this: *mut FileProtocol) -> EfiStatus,
    pub delete: usize,
    pub read: unsafe extern "efiapi" fn(
        this: *mut FileProtocol,
        buffer_size: *mut usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub write: usize,
    pub get_position: usize,
    pub set_position: unsafe extern "efiapi" fn(this: *mut FileProtocol, position: u64) -> EfiStatus,
    pub get_info: usize,
    pub set_info: usize,
    pub flush: usize,
    pub open_ex: usize,
    pub read_ex: usize,
    pub write_ex: usize,
    pub get_info_ex: usize,
    pub set_info_ex: usize,
    pub flush_ex: usize,
}

#[repr(C)]
pub struct BlockIoProtocol {
    pub revision: u64,
    pub media: *mut BlockIoMedia,
    pub reset: usize,
    pub read_blocks: unsafe extern "efiapi" fn(
        this: *mut BlockIoProtocol,
        media_id: u32,
        lba: u64,
        buffer_size: usize,
        buffer: *mut c_void,
    ) -> EfiStatus,
    pub write_blocks: usize,
    pub flush_blocks: usize,
}

#[repr(C)]
pub struct BlockIoMedia {
    pub media_id: u32,
    pub removable_media: u8,
    pub media_present: u8,
    pub logical_partition: u8,
    pub read_only: u8,
    pub write_caching: u8,
    pub _pad: [u8; 3],
    pub block_size: u32,
    pub io_align: u32,
    pub last_block: u64,
    pub lowest_align: u32,
    pub logical_blocks_per_physical_block: u32,
    pub optimal_transfer_length_granularity: u32,
}

/// Typed access to the boot services table.
#[derive(Clone, Copy)]
pub struct BootServicesRef(pub *mut BootServices);

impl BootServicesRef {
    pub unsafe fn handle_protocol(
        &self,
        handle: EfiHandle,
        guid: &Guid,
    ) -> Result<*mut c_void, EfiStatus> {
        let mut interface: *mut c_void = core::ptr::null_mut();
        // SAFETY: caller guarantees the boot services pointer is valid.
        let status = unsafe { ((*self.0).handle_protocol)(handle, guid, &mut interface) };
        if status == EFI_SUCCESS {
            Ok(interface)
        } else {
            Err(status)
        }
    }

    pub unsafe fn locate_handle_buffer(
        &self,
        search_type: u32,
        guid: &Guid,
    ) -> Result<&'static mut [EfiHandle], EfiStatus> {
        let mut no_handles: usize = 0;
        let mut buffer: *mut EfiHandle = core::ptr::null_mut();
        // SAFETY: caller guarantees the boot services pointer is valid.
        let status = unsafe {
            ((*self.0).locate_handle_buffer)(
                search_type,
                guid,
                core::ptr::null_mut(),
                &mut no_handles,
                &mut buffer,
            )
        };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        // SAFETY: firmware returned a valid buffer of `no_handles` handles.
        Ok(unsafe { core::slice::from_raw_parts_mut(buffer, no_handles) })
    }


    /// Allocate page-aligned physical memory. `alloc_type` 0 is AllocateAnyPages.
    pub unsafe fn allocate_pages(&self, memory_type: u32, pages: usize) -> Result<u64, EfiStatus> {
        let mut addr = 0u64;
        let status = unsafe { ((*self.0).allocate_pages)(0, memory_type, pages, &mut addr) };
        if status == EFI_SUCCESS { Ok(addr) } else { Err(status) }
    }

    pub unsafe fn allocate_pool(
        &self,
        size: usize,
        align: usize,
    ) -> Result<*mut u8, EfiStatus> {
        // EfiBootServicesData = 4, EfiLoaderData = 2
        let mut ptr: *mut c_void = core::ptr::null_mut();
        let status = unsafe { ((*self.0).allocate_pool)(4, size + align, &mut ptr) };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        let base = ptr as usize;
        let aligned = (base + align - 1) & !(align - 1);
        Ok(aligned as *mut u8)
    }

    pub unsafe fn stall(&self, microseconds: usize) {
        unsafe {
            let _ = ((*self.0).stall)(microseconds);
        }
    }

    pub unsafe fn set_watchdog(&self, seconds: usize) {
        unsafe {
            let _ = ((*self.0).set_watchdog_timer)(seconds, 0, 0, core::ptr::null_mut());
        }
    }
}


/// UEFI memory-map snapshot.
pub struct MemoryMap<'a> {
    pub data: &'a [u8],
    pub descriptor_size: usize,
    pub descriptor_version: u32,
    pub map_key: usize,
}

impl BootServicesRef {
    /// Read the firmware memory map into `buf`.
    pub unsafe fn memory_map<'a>(&self, buf: &'a mut [u8]) -> Result<MemoryMap<'a>, EfiStatus> {
        let mut size = buf.len();
        let mut key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_version = 0u32;
        let status = unsafe {
            ((*self.0).get_memory_map)(
                &mut size,
                buf.as_mut_ptr() as *mut c_void,
                &mut key,
                &mut desc_size,
                &mut desc_version,
            )
        };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        if desc_size < 40 || size > buf.len() {
            return Err(EFI_LOAD_ERROR);
        }
        Ok(MemoryMap {
            data: &buf[..size],
            descriptor_size: desc_size,
            descriptor_version: desc_version,
            map_key: key,
        })
    }
}

/// Open a file on the given root, returning a handle.
pub unsafe fn open_file(root: *mut FileProtocol, path: &[u16]) -> Result<*mut FileProtocol, EfiStatus> {
    let mut handle: *mut FileProtocol = core::ptr::null_mut();
    // EFI_FILE_MODE_READ = 1
    let status = unsafe {
        ((*root).open)(
            root,
            &mut handle,
            path.as_ptr() as *mut u16,
            1,
            0,
        )
    };
    if status == EFI_SUCCESS {
        Ok(handle)
    } else {
        Err(status)
    }
}

/// Read an entire file into a buffer of `size` bytes.
pub unsafe fn read_file(file: *mut FileProtocol, buf: *mut u8, size: usize) -> Result<usize, EfiStatus> {
    let mut read_size = size;
    let status = unsafe { ((*file).read)(file, &mut read_size, buf as *mut c_void) };
    if status == EFI_SUCCESS {
        Ok(read_size)
    } else {
        Err(status)
    }
}

/// Convert an ASCII path to a NUL-terminated UTF-16 buffer.
pub fn ascii_to_uefi_path(ascii: &str, out: &mut [u16]) -> usize {
    let mut n = 0;
    let mut bytes = ascii.bytes().peekable();
    // Skip leading separators: paths are relative to the volume root.
    while let Some(&b) = bytes.peek() {
        if b == b'\\' || b == b'/' {
            bytes.next();
        } else {
            break;
        }
    }
    for b in bytes {
        if n + 1 >= out.len() {
            break;
        }
        out[n] = if b == b'/' { b'\\' as u16 } else { b as u16 };
        n += 1;
    }
    out[n] = 0;
    n + 1
}
