// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hive parser tests: round-trip against the independent fixture writer,
//! malformed input handling, and parsing real hives when available.

mod hive_fixture;

use chily_core::regf::{value_type, Hive};
use hive_fixture::{dword, key, multi_sz, sz, val, HiveBuilder};

fn sample_hive() -> Vec<u8> {
    let root = key("ROOT")
        .child(
            key("Software")
                .value(val("Name", value_type::SZ, sz("Chily")))
                .value(val("Count", value_type::DWORD, dword(42)))
                .child(key("Nested").value(val("Items", value_type::MULTI_SZ, multi_sz(&["a", "b"])))),
        )
        .child(key("Empty"));
    HiveBuilder::new().build(&root)
}

#[test]
fn parses_root_and_children() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    assert_eq!(hive.root().unwrap().subkey_count().unwrap(), 2);
    let software = hive.open_key("Software").unwrap();
    assert_eq!(software.value_count().unwrap(), 2);
}

#[test]
fn finds_subkeys_case_insensitively() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    assert!(hive.find_subkey(&hive.root().unwrap(), "software").unwrap().is_some());
    assert!(hive.find_subkey(&hive.root().unwrap(), "SOFTWARE").unwrap().is_some());
    assert!(hive.find_subkey(&hive.root().unwrap(), "missing").unwrap().is_none());
}

#[test]
fn reads_dword_and_string_values() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    let software = hive.open_key("Software").unwrap();
    assert_eq!(software.dword("Count").unwrap(), Some(42));
    let name = software.find_value("Name").unwrap().unwrap();
    let mut buf = [0u8; 64];
    let raw = name.data(&mut buf).unwrap();
    let text: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    assert_eq!(String::from_utf16(&text).unwrap(), "Chily");
}

#[test]
fn reads_multi_sz() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    let nested = hive.open_key("Software\\Nested").unwrap();
    let items = nested.find_value("Items").unwrap().unwrap();
    let mut buf = [0u8; 64];
    let raw = items.data(&mut buf).unwrap();
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(units, vec![b'a' as u16, 0, b'b' as u16, 0, 0]);
}

#[test]
fn validates_checksum() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    assert!(hive.verify_checksum().is_ok());
    let mut corrupt = data.clone();
    corrupt[0x100] ^= 0xff;
    let hive = Hive::parse(&corrupt).unwrap();
    assert!(hive.verify_checksum().is_err());
}

#[test]
fn rejects_bad_magic_and_truncation() {
    assert!(Hive::parse(b"not a hive").is_err());
    let mut data = sample_hive();
    data[0] = b'x';
    assert!(Hive::parse(&data).is_err());
    let data = sample_hive();
    assert!(Hive::parse(&data[..0x100]).is_err());
}

#[test]
fn rejects_out_of_range_cells() {
    let mut data = sample_hive();
    // Root cell offset is at 0x24; point it far beyond the bins.
    data[0x24..0x28].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(Hive::parse(&data).is_err());
}

#[test]
fn missing_key_is_not_found() {
    let data = sample_hive();
    let hive = Hive::parse(&data).unwrap();
    assert_eq!(
        hive.open_key("No\\Such\\Key").unwrap_err(),
        chily_core::ChilyError::NotFound
    );
}

/// Parse the real machine's BCD template or boot hive if readable.
#[test]
fn parses_real_windows_hive_if_available() {
    let candidates = [
        "C:\\Windows\\Boot\\BCD",
        "C:\\Windows\\System32\\config\\BCD-Template",
    ];
    for path in candidates {
        let Ok(data) = std::fs::read(path) else {
            continue;
        };
        let hive = Hive::parse(&data).expect("real hive should parse");
        assert!(hive.root().unwrap().subkey_count().unwrap() > 0);
        return;
    }
    eprintln!("no readable real hive; skipping");
}
