// SPDX-License-Identifier: MIT OR Apache-2.0
//! BCD device descriptor decoding.
//!
//! BCD device elements are binary blobs:
//!
//! ```text
//! ULONG Length;      // total, including header
//! ULONG Version;     // 1
//! { ULONG Type; ULONG Length; UCHAR Data[Length]; } ... // elements
//! ```
//!
//! Element types follow ReactOS `bl.h`. The relevant ones for locating the
//! Windows volume are the partition offset/length, disk signature, MBR
//! signature, GPT disk/partition GUIDs and the optional file path.

use crate::util::{read_u16, read_u32, read_u64, ChilyError};

pub const DEVICE_DESCRIPTOR_VERSION: u32 = 1;

/// Device element types (ReactOS `bl.h`).
pub mod element_type {
    pub const DEVICE_TYPE: u32 = 1;
    pub const PARTITION_OFFSET: u32 = 2;
    pub const PARTITION_LENGTH: u32 = 3;
    pub const DISK_SIGNATURE: u32 = 4;
    pub const DISK_OFFSET: u32 = 5;
    pub const MBR_SIGNATURE: u32 = 6;
    pub const PATH: u32 = 7;
    pub const GPT_PARTITION_GUID: u32 = 8;
    pub const GPT_PARTITION_ATTRIBUTES: u32 = 9;
    pub const GPT_PARTITION_NAME: u32 = 10;
    pub const GPT_DISK_GUID: u32 = 11;
}

/// Device classes.
pub mod device_type {
    pub const UNKNOWN: u32 = 0;
    pub const DISK: u32 = 1;
    pub const CDROM: u32 = 2;
    pub const FLOPPY: u32 = 3;
    pub const FILE: u32 = 4;
    pub const RAMDISK: u32 = 5;
    pub const VIRTUAL_DISK: u32 = 6;
    pub const LOCAL: u32 = 7;
}

/// Maximum path stored in a descriptor.
pub const MAX_DESCRIPTOR_PATH: usize = 260;

/// A decoded BCD device descriptor.
#[derive(Clone, Copy)]
pub struct DeviceDescriptor {
    pub device_type: u32,
    pub partition_offset: u64,
    pub has_partition_offset: bool,
    pub partition_length: u64,
    pub has_partition_length: bool,
    pub disk_signature: u32,
    pub has_disk_signature: bool,
    pub mbr_signature: u32,
    pub has_mbr_signature: bool,
    pub gpt_partition_guid: [u8; 16],
    pub has_gpt_partition_guid: bool,
    pub gpt_disk_guid: [u8; 16],
    pub has_gpt_disk_guid: bool,
    pub path: [u8; MAX_DESCRIPTOR_PATH],
    pub path_len: u16,
}

impl DeviceDescriptor {
    pub const fn empty() -> Self {
        Self {
            device_type: device_type::UNKNOWN,
            partition_offset: 0,
            has_partition_offset: false,
            partition_length: 0,
            has_partition_length: false,
            disk_signature: 0,
            has_disk_signature: false,
            mbr_signature: 0,
            has_mbr_signature: false,
            gpt_partition_guid: [0; 16],
            has_gpt_partition_guid: false,
            gpt_disk_guid: [0; 16],
            has_gpt_disk_guid: false,
            path: [0; MAX_DESCRIPTOR_PATH],
            path_len: 0,
        }
    }

    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.path[..self.path_len as usize]).unwrap_or("")
    }

    /// Parse a device descriptor.
    pub fn parse(data: &[u8]) -> Result<Self, ChilyError> {
        if data.len() < 8 {
            return Err(ChilyError::Truncated);
        }
        let length = read_u32(data, 0)? as usize;
        let version = read_u32(data, 4)?;
        if version > DEVICE_DESCRIPTOR_VERSION + 1 {
            return Err(ChilyError::Unsupported);
        }
        let end = core::cmp::min(length, data.len());
        let mut offset = 8;
        let mut desc = Self::empty();
        while offset + 8 <= end {
            let elem_type = read_u32(data, offset)?;
            let elem_len = read_u32(data, offset + 4)? as usize;
            let data_start = offset + 8;
            let data_end = data_start.checked_add(elem_len).ok_or(ChilyError::BadOffset)?;
            if data_end > end {
                return Err(ChilyError::Truncated);
            }
            let elem = &data[data_start..data_end];
            match elem_type {
                element_type::DEVICE_TYPE => {
                    desc.device_type = read_u32(elem, 0)?;
                }
                element_type::PARTITION_OFFSET => {
                    desc.partition_offset = read_u64(elem, 0)?;
                    desc.has_partition_offset = true;
                }
                element_type::PARTITION_LENGTH => {
                    desc.partition_length = read_u64(elem, 0)?;
                    desc.has_partition_length = true;
                }
                element_type::DISK_SIGNATURE => {
                    desc.disk_signature = read_u32(elem, 0)?;
                    desc.has_disk_signature = true;
                }
                element_type::MBR_SIGNATURE => {
                    desc.mbr_signature = read_u32(elem, 0)?;
                    desc.has_mbr_signature = true;
                }
                element_type::GPT_PARTITION_GUID => {
                    if elem.len() >= 16 {
                        desc.gpt_partition_guid.copy_from_slice(&elem[..16]);
                        desc.has_gpt_partition_guid = true;
                    }
                }
                element_type::GPT_DISK_GUID => {
                    if elem.len() >= 16 {
                        desc.gpt_disk_guid.copy_from_slice(&elem[..16]);
                        desc.has_gpt_disk_guid = true;
                    }
                }
                element_type::PATH => {
                    let mut n = 0;
                    let mut i = 0;
                    while i + 1 < elem.len() && n < MAX_DESCRIPTOR_PATH {
                        let unit = read_u16(elem, i)?;
                        if unit == 0 {
                            break;
                        }
                        desc.path[n] = if unit < 0x80 { unit as u8 } else { b'?' };
                        n += 1;
                        i += 2;
                    }
                    desc.path_len = n as u16;
                }
                _ => {}
            }
            offset = data_end;
        }
        Ok(desc)
    }

    /// Decode a GPT partition GUID array into `{...}` text.
    pub fn gpt_partition_guid_str(&self) -> GuidText {
        GuidText::new(&self.gpt_partition_guid)
    }
}

/// Format a 16-byte GUID (mixed-endian, as stored on disk) as text.
pub struct GuidText {
    text: [u8; 38],
}

impl GuidText {
    pub fn new(bytes: &[u8; 16]) -> Self {
        // On-disk GUIDs are mixed-endian: data1/data2/data3 little-endian.
        let mut be = [0u8; 16];
        be[..4].copy_from_slice(&bytes[0..4]);
        be[..4].reverse();
        be[4..6].copy_from_slice(&bytes[4..6]);
        be[4..6].reverse();
        be[6..8].copy_from_slice(&bytes[6..8]);
        be[6..8].reverse();
        be[8..].copy_from_slice(&bytes[8..]);
        let mut text = [0u8; 38];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0;
        text[pos] = b'{';
        pos += 1;
        for (i, b) in be.iter().enumerate() {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                text[pos] = b'-';
                pos += 1;
            }
            text[pos] = HEX[(b >> 4) as usize];
            text[pos + 1] = HEX[(b & 0xf) as usize];
            pos += 2;
        }
        text[pos] = b'}';
        Self { text }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text).unwrap_or("")
    }
}
