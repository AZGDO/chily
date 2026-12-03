// SPDX-License-Identifier: MIT OR Apache-2.0
//! Regression tests against hives captured from this machine
//! (`testdata/BCD.hive`, `testdata/SYSTEM.hive`).
//!
//! These encode real-world format details the synthetic fixtures missed:
//! `lf` list entries with 8-byte records, inline DWORD data, UTF-16 object
//! GUIDs, and 63-tag groups.

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::load_order;
use chily_core::regf::Hive;

fn read_testdata(name: &str) -> Option<Vec<u8>> {
    let path = format!("{}/testdata/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(path).ok()
}

#[test]
fn live_bcd_resolves_default_entry() {
    let Some(bcd) = read_testdata("BCD.hive") else {
        eprintln!("BCD.hive not present; skipping");
        return;
    };
    let store = BcdStore::parse(&bcd).unwrap();
    let bootmgr = Guid::parse(bcd::object::BOOTMGR).unwrap();
    let default = store
        .guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT)
        .unwrap()
        .expect("bootmgr has a default object");
    let mut app = [0u8; 256];
    let n = store
        .string_element(default, bcd::element::LIBRARY_APPLICATION_PATH, &mut app)
        .unwrap();
    let app = std::str::from_utf8(&app[..n]).unwrap();
    assert!(app.to_ascii_lowercase().contains("winload.efi"), "app path: {app}");
    let mut root = [0u8; 256];
    let n = store
        .string_element(default, bcd::element::OSLOADER_SYSTEM_ROOT, &mut root)
        .unwrap();
    assert_eq!(std::str::from_utf8(&root[..n]).unwrap().to_ascii_lowercase(), "\\windows");
}

#[test]
fn live_system_load_order() {
    let Some(data) = read_testdata("SYSTEM.hive") else {
        eprintln!("SYSTEM.hive not present; skipping");
        return;
    };
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let hive = Hive::parse(&data).unwrap();
            let select = hive.open_key("Select").unwrap().dword("Default").unwrap().unwrap_or(1);
            load_order::compute(&hive, select).unwrap()
        })
        .unwrap();
    let entries = handle.join().unwrap();
    let names: Vec<String> = entries.iter().map(|e| e.image_path().to_ascii_lowercase()).collect();
    assert!(names.len() > 40, "expected a full boot set, got {}", names.len());
    assert_eq!(names[0], "system32\\ntoskrnl.exe");
    assert_eq!(names[1], "system32\\hal.dll");
    // Core driver services are moved to the front, after the kernel binaries.
    let pos = |needle: &str| names.iter().position(|n| n.contains(needle));
    let wdf = pos("wdf01000.sys").expect("wdf01000 is a boot driver");
    let ntfs = pos("ntfs.sys").expect("ntfs is the boot file system");
    assert!(wdf < ntfs);
    // Every entry is a plausible path.
    assert!(names.iter().all(|n| n.ends_with(".sys") || n.ends_with(".exe") || n.ends_with(".dll")));
}

#[test]
fn live_system_select_reads() {
    let Some(data) = read_testdata("SYSTEM.hive") else {
        return;
    };
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let hive = Hive::parse(&data).unwrap();
            hive.open_key("Select").unwrap().dword("Default").unwrap()
        })
        .unwrap();
    assert!(handle.join().unwrap().is_some());
}
