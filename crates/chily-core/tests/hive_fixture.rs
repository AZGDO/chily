// SPDX-License-Identifier: MIT OR Apache-2.0
//! Builds minimal but format-valid registry hive images for tests.
//!
//! This is a test-only writer, intentionally independent from the parser so a
//! parser bug cannot be masked by a matching writer bug. Layout follows the
//! documented `regf`/`hbin`/`nk`/`vk`/`lf` structures.

#![allow(dead_code)]

/// A key in the tree to build.
pub struct Key {
    pub name: &'static str,
    pub children: Vec<Key>,
    pub values: Vec<Val>,
}

/// A value in the tree to build.
pub struct Val {
    pub name: &'static str,
    pub value_type: u32,
    pub data: Vec<u8>,
}

pub fn key(name: &'static str) -> Key {
    Key {
        name,
        children: Vec::new(),
        values: Vec::new(),
    }
}

pub fn val(name: &'static str, value_type: u32, data: Vec<u8>) -> Val {
    Val {
        name,
        value_type,
        data,
    }
}

impl Key {
    pub fn child(mut self, child: Key) -> Self {
        self.children.push(child);
        self
    }

    pub fn value(mut self, value: Val) -> Self {
        self.values.push(value);
        self
    }
}

pub struct HiveBuilder {
    bins: Vec<u8>,
}

impl HiveBuilder {
    pub fn new() -> Self {
        // Start with the hbin header so cell indexes are relative to bins
        // start, matching the on-disk format.
        let mut bins = Vec::new();
        bins.extend_from_slice(b"hbin");
        bins.extend_from_slice(&0u32.to_le_bytes());
        bins.extend_from_slice(&0u32.to_le_bytes()); // size patched in build
        bins.extend_from_slice(&0u64.to_le_bytes());
        bins.extend_from_slice(&0u32.to_le_bytes());
        bins.extend_from_slice(&0u32.to_le_bytes());
        // The first cell starts at offset 0x20 of the bins data.
        bins.resize(0x20, 0);
        Self { bins }
    }

    fn alloc(&mut self, payload: &[u8]) -> u32 {
        let total = (payload.len() + 4 + 7) & !7;
        // Cell indexes are offsets into the hive bins data, whose first 32
        // bytes are the hbin header, so the first cell is at index 0x20.
        let index = self.bins.len() as u32;
        let mut cell = Vec::with_capacity(total);
        cell.extend_from_slice(&(-(total as i32)).to_le_bytes());
        cell.extend_from_slice(payload);
        while cell.len() < total {
            cell.push(0);
        }
        self.bins.extend_from_slice(&cell);
        index
    }

    fn build_key(&mut self, spec: &Key) -> u32 {
        let mut subkey_cells = Vec::new();
        for child in &spec.children {
            subkey_cells.push(self.build_key(child));
        }
        let mut value_cells = Vec::new();
        for value in &spec.values {
            let data_cell = self.alloc(&value.data);
            let mut vk = Vec::new();
            vk.extend_from_slice(b"vk");
            vk.extend_from_slice(&(value.name.len() as u16).to_le_bytes());
            vk.extend_from_slice(&(value.data.len() as u32).to_le_bytes());
            vk.extend_from_slice(&data_cell.to_le_bytes());
            vk.extend_from_slice(&value.value_type.to_le_bytes());
            vk.extend_from_slice(&1u16.to_le_bytes()); // flags: name is ASCII
            vk.extend_from_slice(&0u16.to_le_bytes());
            vk.extend_from_slice(value.name.as_bytes());
            value_cells.push(self.alloc(&vk));
        }
        let value_list = if value_cells.is_empty() {
            u32::MAX
        } else {
            let mut list = Vec::new();
            for c in &value_cells {
                list.extend_from_slice(&c.to_le_bytes());
            }
            self.alloc(&list)
        };
        let subkey_list = if subkey_cells.is_empty() {
            u32::MAX
        } else {
            let mut list = Vec::new();
            list.extend_from_slice(b"lf");
            list.extend_from_slice(&(subkey_cells.len() as u16).to_le_bytes());
            for c in &subkey_cells {
                list.extend_from_slice(&c.to_le_bytes());
                // `lf` entries are 8 bytes: key offset + name hint.
                list.extend_from_slice(&[0u8; 4]);
            }
            self.alloc(&list)
        };
        let mut nk = Vec::new();
        nk.extend_from_slice(b"nk");
        nk.extend_from_slice(&0x0020u16.to_le_bytes()); // compressed name
        nk.extend_from_slice(&0u64.to_le_bytes()); // timestamp
        nk.extend_from_slice(&0u32.to_le_bytes()); // access bits
        nk.extend_from_slice(&u32::MAX.to_le_bytes()); // parent
        nk.extend_from_slice(&(subkey_cells.len() as u32).to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes()); // volatile subkeys
        nk.extend_from_slice(&subkey_list.to_le_bytes());
        nk.extend_from_slice(&u32::MAX.to_le_bytes()); // volatile list
        nk.extend_from_slice(&(value_cells.len() as u32).to_le_bytes());
        nk.extend_from_slice(&value_list.to_le_bytes());
        nk.extend_from_slice(&u32::MAX.to_le_bytes()); // security
        nk.extend_from_slice(&u32::MAX.to_le_bytes()); // class
        nk.extend_from_slice(&[0u8; 20]);
        nk.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
        nk.extend_from_slice(&0u16.to_le_bytes()); // class len
        nk.extend_from_slice(spec.name.as_bytes());
        self.alloc(&nk)
    }

    pub fn build(mut self, root: &Key) -> Vec<u8> {
        let root_cell = self.build_key(root);
        // Patch hbin size.
        let bins_size = self.bins.len() as u32;
        self.bins[8..12].copy_from_slice(&bins_size.to_le_bytes());
        // Pad bins to 4096.
        while (self.bins.len() + 0x1000) % 4096 != 0 {
            self.bins.push(0);
        }
        let mut base = vec![0u8; 0x1000];
        base[0..4].copy_from_slice(b"regf");
        base[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // seq1
        base[0x08..0x0c].copy_from_slice(&1u32.to_le_bytes()); // seq2
        base[0x0c..0x14].copy_from_slice(&0u64.to_le_bytes()); // timestamp
        base[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // major
        base[0x18..0x1c].copy_from_slice(&5u32.to_le_bytes()); // minor
        base[0x1c..0x20].copy_from_slice(&0u32.to_le_bytes()); // primary
        base[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // format
        base[0x24..0x28].copy_from_slice(&root_cell.to_le_bytes());
        base[0x28..0x2c].copy_from_slice(&bins_size.to_le_bytes());
        base[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes()); // clustering
        let name = "TESTHIVE";
        for (i, u) in name.encode_utf16().enumerate() {
            base[0x30 + i * 2..0x30 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        let mut sum: u32 = 0;
        for chunk in base[0..0x1fc].chunks_exact(4) {
            sum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        if sum == 0xffff_ffff {
            sum = 0;
        } else if sum == 0 {
            sum = 1;
        }
        base[0x1fc..0x200].copy_from_slice(&sum.to_le_bytes());
        base.extend_from_slice(&self.bins);
        base
    }
}

/// Encode a string as NUL-terminated UTF-16LE (registry SZ data).
pub fn sz(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Encode a MULTI_SZ.
pub fn multi_sz(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in items {
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Encode a DWORD.
pub fn dword(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}
