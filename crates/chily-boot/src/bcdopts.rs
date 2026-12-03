// SPDX-License-Identifier: MIT OR Apache-2.0
//! Serialization of BCD hive elements into the private `BL_BCD_OPTION` list
//! consumed by Windows boot applications.

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::ChilyError;

fn write_u32_at(out: &mut [u8], off: usize, value: u32) -> Result<(), ChilyError> {
    if off + 4 > out.len() {
        return Err(ChilyError::BufferTooSmall);
    }
    out[off..off + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn utf16_unit(data: &[u8], pos: usize) -> u16 {
    if pos + 1 < data.len() {
        u16::from_le_bytes([data[pos], data[pos + 1]])
    } else {
        0
    }
}

fn parse_utf16_guid(data: &[u8], start: usize) -> Option<(Guid, usize)> {
    let mut ascii = [0u8; 64];
    let mut n = 0usize;
    let mut pos = start;
    while pos + 1 < data.len() {
        let unit = utf16_unit(data, pos);
        pos += 2;
        if unit == 0 {
            break;
        }
        if n >= ascii.len() || unit >= 0x80 {
            return None;
        }
        ascii[n] = unit as u8;
        n += 1;
    }
    let text = core::str::from_utf8(&ascii[..n]).ok()?;
    Some((Guid::parse(text).ok()?, pos))
}

/// Convert a GUID from textual byte order to Windows' in-memory mixed-endian form.
pub fn guid_windows_bytes(guid: Guid) -> [u8; 16] {
    let g = guid.0;
    [
        g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12],
        g[13], g[14], g[15],
    ]
}

struct OptionWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
    previous: usize,
    emitted: [u32; 192],
    emitted_count: usize,
}

impl<'a> OptionWriter<'a> {
    fn already_emitted(&self, ty: u32) -> bool {
        self.emitted[..self.emitted_count].contains(&ty)
    }

    fn emit(&mut self, ty: u32, data: &[u8]) -> Result<(), ChilyError> {
        if self.already_emitted(ty) {
            return Ok(());
        }
        let start = self.pos;
        let end = start
            .checked_add(24 + data.len())
            .ok_or(ChilyError::BufferTooSmall)?;
        if end > self.out.len() {
            return Err(ChilyError::BufferTooSmall);
        }
        if self.previous != usize::MAX {
            write_u32_at(self.out, self.previous + 16, start as u32)?;
        }
        self.out[start..end].fill(0);
        write_u32_at(self.out, start, ty)?;
        write_u32_at(self.out, start + 4, 24)?;
        write_u32_at(self.out, start + 8, data.len() as u32)?;
        self.out[start + 24..end].copy_from_slice(data);
        if self.emitted_count < self.emitted.len() {
            self.emitted[self.emitted_count] = ty;
            self.emitted_count += 1;
        }
        self.previous = start;
        self.pos = end;
        Ok(())
    }
}

fn convert_element(ty: u32, raw: &[u8], out: &mut [u8; 2048]) -> Result<usize, ChilyError> {
    let format = (ty >> 24) & 0xf;
    match format {
        // Device, string, integer, Boolean and integer-list registry encodings
        // are the canonical boot-option encodings.
        1 | 2 | 5 | 6 | 7 => {
            if raw.len() > out.len() {
                return Err(ChilyError::BufferTooSmall);
            }
            out[..raw.len()].copy_from_slice(raw);
            Ok(raw.len())
        }
        // Object: registry stores one UTF-16 GUID string; ABI stores a binary GUID.
        3 => {
            let Some((guid, _)) = parse_utf16_guid(raw, 0) else {
                return Err(ChilyError::BadString);
            };
            out[..16].copy_from_slice(&guid_windows_bytes(guid));
            Ok(16)
        }
        // Object list: registry stores consecutive UTF-16 GUID strings; ABI
        // stores a packed array of binary GUIDs.
        4 => {
            let mut in_pos = 0usize;
            let mut out_pos = 0usize;
            while in_pos + 1 < raw.len() && utf16_unit(raw, in_pos) != 0 {
                let Some((guid, next)) = parse_utf16_guid(raw, in_pos) else {
                    break;
                };
                if out_pos + 16 > out.len() {
                    return Err(ChilyError::BufferTooSmall);
                }
                out[out_pos..out_pos + 16].copy_from_slice(&guid_windows_bytes(guid));
                out_pos += 16;
                in_pos = next;
            }
            Ok(out_pos)
        }
        _ => Err(ChilyError::Unsupported),
    }
}

fn write_object_options_recursive(
    store: &BcdStore<'_>,
    object: Guid,
    writer: &mut OptionWriter<'_>,
    depth: usize,
) -> Result<(), ChilyError> {
    if depth >= 8 {
        return Ok(());
    }
    let key = match store.object(object) {
        Ok(k) => k,
        Err(ChilyError::NotFound) => return Ok(()),
        Err(e) => return Err(e),
    };
    let elements = match store.hive.find_subkey(&key, "Elements")? {
        Some(e) => e,
        None => return Ok(()),
    };
    let count = elements.subkey_count()?;
    let mut inherit_raws = [[0u8; 1024]; 8];
    let mut inherit_lens = [0usize; 8];
    let mut inherit_count = 0usize;

    for i in 0..count {
        let elem = elements.subkey_at(i)?;
        let mut name = [0u8; 16];
        let name_len = elem.name(&mut name);
        if name_len != 8 {
            continue;
        }
        let mut ty = 0u32;
        let mut valid = true;
        for &c in &name[..8] {
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => {
                    valid = false;
                    0
                }
            };
            if !valid {
                break;
            }
            ty = (ty << 4) | digit as u32;
        }
        if !valid {
            continue;
        }
        let Some(value) = elem.find_value("Element")? else {
            continue;
        };
        let mut raw = [0u8; 2048];
        let raw_data = value.data(&mut raw)?;
        if ty == bcd::element::LIBRARY_INHERITED_OBJECTS && inherit_count < inherit_raws.len() {
            let n = raw_data.len().min(1024);
            inherit_raws[inherit_count][..n].copy_from_slice(&raw_data[..n]);
            inherit_lens[inherit_count] = n;
            inherit_count += 1;
        }
        let mut converted = [0u8; 2048];
        let converted_len = convert_element(ty, raw_data, &mut converted)?;
        writer.emit(ty, &converted[..converted_len])?;
    }

    // Expand inherited objects after the object's own elements so explicit
    // settings win (the boot library returns the first matching option).
    for i in 0..inherit_count {
        let raw = &inherit_raws[i][..inherit_lens[i]];
        let mut pos = 0usize;
        while pos + 1 < raw.len() && utf16_unit(raw, pos) != 0 {
            let Some((guid, next)) = parse_utf16_guid(raw, pos) else {
                break;
            };
            write_object_options_recursive(store, guid, writer, depth + 1)?;
            pos = next;
        }
    }
    Ok(())
}

/// Serialize all BCD elements of `object` as a contiguous BL_BCD_OPTION list.
///
/// Headers are 24 bytes, data follows each header immediately, and
/// `NextEntryOffset` is an absolute offset from the start of the list.
pub fn write_boot_option_list(
    bcd_data: &[u8],
    object: Guid,
    out: &mut [u8],
) -> Result<usize, ChilyError> {
    out.fill(0);
    let store = BcdStore::parse(bcd_data)?;
    let mut writer = OptionWriter {
        out,
        pos: 0,
        previous: usize::MAX,
        emitted: [0; 192],
        emitted_count: 0,
    };
    write_object_options_recursive(&store, object, &mut writer, 0)?;
    Ok(writer.pos)
}

/// Extract the BL_DEVICE_DESCRIPTOR from a canonical BCD device option body.
/// The body is a 16-byte associated-entry GUID followed by the descriptor.
pub fn device_descriptor_from_bcd_body(raw: &[u8], out: &mut [u8]) -> Result<usize, ChilyError> {
    if raw.len() < 24 {
        return Err(ChilyError::Truncated);
    }
    let size = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
    if size == 0 || 16 + size > raw.len() || size > out.len() {
        return Err(ChilyError::Truncated);
    }
    out[..size].copy_from_slice(&raw[16..16 + size]);
    Ok(size)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::println;

    fn rd32(data: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    }

    #[test]
    fn serializes_host_bcd_options() {
        let bcd = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/BCD.hive")).unwrap();
        let object = Guid::parse("{0528013a-d827-11f1-b7fb-f6f9664c97bf}").unwrap();
        let mut out = [0u8; 32768];
        let len = write_boot_option_list(&bcd, object, &mut out).unwrap();
        assert!(len > 100);
        let mut pos = 0usize;
        let mut types = std::vec::Vec::new();
        while pos + 24 <= len {
            let ty = rd32(&out, pos);
            let data_off = rd32(&out, pos + 4);
            let data_len = rd32(&out, pos + 8);
            assert_eq!(data_off, 24);
            assert!(24 + data_len as usize <= len - pos);
            types.push(ty);
            let next = rd32(&out, pos + 16) as usize;
            if next == 0 { break; }
            assert!(next > pos);
            pos = next;
        }
        println!("serialized {} bytes types {:x?}", len, types);
        assert!(types.contains(&0x22000002));
        assert!(types.contains(&0x11000001));
        assert!(types.contains(&0x21000001));
    }
}
