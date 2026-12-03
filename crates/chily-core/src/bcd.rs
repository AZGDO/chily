// SPDX-License-Identifier: MIT OR Apache-2.0
//! Boot Configuration Data access on top of [`crate::regf`].
//!
//! BCD stores are registry hives. Objects live under `\Objects\{GUID}` and
//! their settings under `\Objects\{GUID}\Elements\<8-hex-digit element id>`,
//! as a value named `Element`. The boot manager object is `{bootmgr}`, the
//! default application object is referenced from `{bootmgr}` element
//! `0x23000003` (DefaultObject).

use crate::regf::{Hive, Key};
use crate::util::{read_u16, ChilyError};

/// BCD element classes (high nibble of the element id).
pub mod class {
    pub const LIBRARY: u32 = 1;
    pub const APPLICATION: u32 = 2;
    pub const DEVICE: u32 = 3;
    pub const TEMPLATE: u32 = 4;
}

/// BCD element formats (second nibble of the element id).
pub mod format {
    pub const DEVICE: u32 = 1;
    pub const STRING: u32 = 2;
    pub const GUID: u32 = 3;
    pub const OBJECT: u32 = 3;
    pub const OBJECT_LIST: u32 = 4;
    pub const INTEGER: u32 = 5;
    pub const BOOLEAN: u32 = 6;
    pub const INTEGER_LIST: u32 = 7;
}

/// Well-known BCD elements.
pub mod element {
    // Boot manager
    pub const BOOTMGR_DISPLAY_ORDER: u32 = 0x2400_0001;
    pub const BOOTMGR_BOOT_SEQUENCE: u32 = 0x2400_0002;
    pub const BOOTMGR_DEFAULT_OBJECT: u32 = 0x2300_0003;
    pub const BOOTMGR_TIMEOUT: u32 = 0x2500_0004;
    pub const BOOTMGR_ATTEMPT_RESUME: u32 = 0x2600_0005;
    pub const BOOTMGR_RESUME_OBJECT: u32 = 0x2300_0006;
    pub const BOOTMGR_DISPLAY_BOOT_MENU: u32 = 0x2600_0020;

    // OS loader
    pub const OSLOADER_OS_DEVICE: u32 = 0x2100_0001;
    pub const OSLOADER_SYSTEM_ROOT: u32 = 0x2200_0002;
    pub const OSLOADER_KERNEL_PATH: u32 = 0x2200_0011;
    pub const OSLOADER_HAL_PATH: u32 = 0x2200_0012;
    pub const OSLOADER_NX_POLICY: u32 = 0x2500_0020;
    pub const OSLOADER_PAE_POLICY: u32 = 0x2500_0021;
    pub const OSLOADER_HYPERVISOR_LAUNCH_TYPE: u32 = 0x2500_00F0;

    // Library
    pub const LIBRARY_APPLICATION_PATH: u32 = 0x1200_0002;
    pub const LIBRARY_INHERITED_OBJECTS: u32 = 0x1400_0006;
    pub const LIBRARY_APPLICATION_DEVICE: u32 = 0x1100_0001;
    pub const LIBRARY_DESCRIPTION: u32 = 0x1200_0004;
}

/// A BCD object GUID.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Parse `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
    pub fn parse(s: &str) -> Result<Self, ChilyError> {
        let s = s.trim_matches(['{', '}']);
        let mut guid = Guid([0; 16]);
        let hex = |c: u8| -> Result<u8, ChilyError> {
            match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                b'A'..=b'F' => Ok(c - b'A' + 10),
                _ => Err(ChilyError::BadString),
            }
        };
        let bytes = s.as_bytes();
        let mut out = 0;
        let mut i = 0;
        while i < bytes.len() && out < 16 {
            if bytes[i] == b'-' {
                i += 1;
                continue;
            }
            if i + 1 >= bytes.len() {
                return Err(ChilyError::BadString);
            }
            guid.0[out] = (hex(bytes[i])? << 4) | hex(bytes[i + 1])?;
            out += 1;
            i += 2;
        }
        if out != 16 {
            return Err(ChilyError::BadString);
        }
        Ok(guid)
    }

    /// Format into a caller buffer, returning `{...}` (38 bytes).
    pub fn write<'a>(&self, out: &'a mut [u8; 38]) -> &'a str {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut pos = 0;
        out[pos] = b'{';
        pos += 1;
        for (i, b) in self.0.iter().enumerate() {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                out[pos] = b'-';
                pos += 1;
            }
            out[pos] = HEX[(b >> 4) as usize];
            out[pos + 1] = HEX[(b & 0xf) as usize];
            pos += 2;
        }
        out[pos] = b'}';
        core::str::from_utf8(&out[..38]).unwrap_or("")
    }

}

impl core::fmt::Debug for Guid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut buf = [0u8; 38];
        f.write_str(self.write(&mut buf))
    }
}

/// A BCD element value.
pub enum ElementValue<'a> {
    Device(&'a [u8]),
    String(&'a [u8]),
    Object(Guid),
    ObjectList(&'a [u8]),
    Integer(u32),
    Boolean(bool),
    IntegerList(&'a [u8]),
}

/// A BCD store view.
#[derive(Clone, Copy)]
pub struct BcdStore<'a> {
    pub hive: Hive<'a>,
}

impl<'a> BcdStore<'a> {
    pub fn new(hive: Hive<'a>) -> Self {
        Self { hive }
    }

    pub fn parse(data: &'a [u8]) -> Result<Self, ChilyError> {
        Ok(Self {
            hive: Hive::parse(data)?,
        })
    }

    /// Open the object key for a GUID.
    pub fn object(&self, guid: Guid) -> Result<Key<'a>, ChilyError> {
        let mut path = [0u8; 8 + 38];
        path[..7].copy_from_slice(b"Objects");
        path[7] = b'\\';
        let mut text = [0u8; 38];
        let s = guid.write(&mut text);
        path[8..8 + s.len()].copy_from_slice(s.as_bytes());
        let path = core::str::from_utf8(&path[..8 + s.len()]).map_err(|_| ChilyError::BadString)?;
        self.hive.open_key(path)
    }

    /// Get an element's raw data into `out`.
    pub fn element_raw<'b>(
        &self,
        object: Guid,
        element_id: u32,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, ChilyError> {
        let key = match self.object(object) {
            Ok(key) => key,
            Err(ChilyError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let elements = match self.hive.find_subkey(&key, "Elements")? {
            Some(e) => e,
            None => return Ok(None),
        };
        let mut name_buf = [0u8; 16];
        let name = format_hex8(element_id, &mut name_buf);
        let Some(elem_key) = self.hive.find_subkey(&elements, name)? else {
            return Ok(None);
        };
        let Some(value) = elem_key.find_value("Element")? else {
            return Ok(None);
        };
        let data = value.data(out)?;
        Ok(Some(data))
    }

    /// Typed access for an element.
    pub fn element<'b>(
        &self,
        object: Guid,
        element_id: u32,
        out: &'b mut [u8],
    ) -> Result<Option<ElementValue<'b>>, ChilyError> {
        let Some(data) = self.element_raw(object, element_id, out)? else {
            return Ok(None);
        };
        let fmt = (element_id >> 24) & 0xf;
        let value = match fmt {
            format::DEVICE => ElementValue::Device(data),
            format::STRING => ElementValue::String(data),
            format::GUID => {
                // Modern stores write object GUIDs as a UTF-16 string
                // ("{883a7999-...}"); older ones as 16 raw bytes.
                if data.len() >= 4 && data[0] == b'{' && data[1] == 0 {
                    let mut ascii = [0u8; 64];
                    let mut n = 0;
                    let mut i = 0;
                    while i + 1 < data.len() && n < ascii.len() {
                        let unit = u16::from_le_bytes([data[i], data[i + 1]]);
                        if unit == 0 {
                            break;
                        }
                        ascii[n] = if unit < 0x80 { unit as u8 } else { b'?' };
                        n += 1;
                        i += 2;
                    }
                    let text = core::str::from_utf8(&ascii[..n]).map_err(|_| ChilyError::BadString)?;
                    ElementValue::Object(Guid::parse(text)?)
                } else {
                    if data.len() < 16 {
                        return Err(ChilyError::Truncated);
                    }
                    let mut g = [0u8; 16];
                    g.copy_from_slice(&data[..16]);
                    ElementValue::Object(Guid(g))
                }
            }
            format::OBJECT_LIST => ElementValue::ObjectList(data),
            format::INTEGER => {
                if data.len() < 4 {
                    return Err(ChilyError::Truncated);
                }
                ElementValue::Integer(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
            }
            format::BOOLEAN => {
                if data.len() < 4 {
                    return Err(ChilyError::Truncated);
                }
                ElementValue::Boolean(
                    u32::from_le_bytes([data[0], data[1], data[2], data[3]]) != 0,
                )
            }
            format::INTEGER_LIST => ElementValue::IntegerList(data),
            _ => return Err(ChilyError::Unsupported),
        };
        Ok(Some(value))
    }

    /// Convenience: integer element.
    pub fn integer(&self, object: Guid, element_id: u32) -> Result<Option<u32>, ChilyError> {
        let mut buf = [0u8; 16];
        match self.element(object, element_id, &mut buf)? {
            Some(ElementValue::Integer(v)) => Ok(Some(v)),
            Some(ElementValue::Boolean(b)) => Ok(Some(b as u32)),
            _ => Ok(None),
        }
    }

    /// Convenience: GUID element.
    pub fn guid_element(&self, object: Guid, element_id: u32) -> Result<Option<Guid>, ChilyError> {
        let mut buf = [0u8; 128];
        match self.element(object, element_id, &mut buf)? {
            Some(ElementValue::Object(g)) => Ok(Some(g)),
            _ => Ok(None),
        }
    }

    /// Convenience: object list element decoded into `out`.
    pub fn object_list<'o>(
        &'o self,
        object: Guid,
        element_id: u32,
        out: &'o mut [u8],
    ) -> Result<Option<ObjectList<'o>>, ChilyError> {
        let data = match self.element_raw(object, element_id, out)? {
            Some(d) => d,
            None => return Ok(None),
        };
        if data.len() < 4 {
            return Ok(Some(ObjectList { entries: &[] }));
        }
        let count = read_u16(data, 0)? as usize;
        let entries = (data.len() - 4) / 16;
        let count = count.min(entries);
        let offset = 4;
        Ok(Some(ObjectList {
            entries: &data[offset..offset + count * 16],
        }))
    }

    /// Decode a string element (UTF-16LE, NUL-terminated) into ASCII.
    /// Returns the number of bytes written.
    pub fn string_element(
        &self,
        object: Guid,
        element_id: u32,
        out: &mut [u8],
    ) -> Result<usize, ChilyError> {
        let mut buf = [0u8; 512];
        let Some(data) = self.element_raw(object, element_id, &mut buf)? else {
            return Ok(0);
        };
        let mut n = 0;
        let mut i = 0;
        while i + 1 < data.len() && n < out.len() {
            let unit = u16::from_le_bytes([data[i], data[i + 1]]);
            if unit == 0 {
                break;
            }
            out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
            n += 1;
            i += 2;
        }
        Ok(n)
    }
}

/// Iterator over a BCD object list.
pub struct ObjectList<'a> {
    entries: &'a [u8],
}

impl<'a> ObjectList<'a> {
    pub fn len(&self) -> usize {
        self.entries.len() / 16
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<Guid> {
        let start = index * 16;
        let bytes = self.entries.get(start..start + 16)?;
        let mut g = [0u8; 16];
        g.copy_from_slice(bytes);
        Some(Guid(g))
    }
}

fn format_hex8(value: u32, out: &mut [u8; 16]) -> &str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // BCD element subkeys are named with the 8-digit lowercase hex id,
    // e.g. "23000003".
    for i in 0..8 {
        let nibble = ((value >> (4 * (7 - i))) & 0xf) as usize;
        out[i] = HEX[nibble];
    }
    core::str::from_utf8(&out[..8]).unwrap_or("")
}

/// Well-known BCD object GUIDs (textual form).
pub mod object {
    pub const BOOTMGR: &str = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
    pub const MEMDIAG: &str = "{b2721d73-1db4-4c62-bf78-c548a880142d}";
    pub const GLOBAL_SETTINGS: &str = "{7ea2e1ac-2e61-4728-aaa3-896d9d0a9f0e}";
}
