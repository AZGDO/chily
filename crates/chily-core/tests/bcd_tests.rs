// SPDX-License-Identifier: MIT OR Apache-2.0
//! BCD and device descriptor tests.

mod hive_fixture;

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::device::DeviceDescriptor;
use chily_core::regf::{value_type, Hive};
use hive_fixture::{key, val, HiveBuilder};

fn guid_bytes(g: &Guid) -> Vec<u8> {
    g.0.to_vec()
}

fn element_key(id: u32, data: Vec<u8>) -> hive_fixture::Key {
    let name: &'static str = Box::leak(format!("{:08x}", id).into_boxed_str());
    // Element data keeps its own type: BCD stores integers as REG_DWORD,
    // strings as REG_SZ, GUIDs as REG_BINARY, etc.
    let value_type = match (id >> 24) & 0xf {
        5 | 6 => value_type::DWORD,
        2 => value_type::SZ,
        _ => value_type::BINARY,
    };
    key(name).value(val("Element", value_type, data))
}

fn objects_key(objects: Vec<hive_fixture::Key>) -> hive_fixture::Key {
    let mut k = key("Objects");
    for o in objects {
        k = k.child(o);
    }
    k
}

fn bcd_guid_str(g: &Guid) -> &'static str {
    let mut buf = [0u8; 38];
    let s = g.write(&mut buf);
    Box::leak(s.to_string().into_boxed_str())
}

#[test]
fn parses_guid_text() {
    let g = Guid::parse("{9dea862c-5cdd-4e70-acc1-f32b344d4795}").unwrap();
    let mut buf = [0u8; 38];
    assert_eq!(g.write(&mut buf), "{9dea862c-5cdd-4e70-acc1-f32b344d4795}");
    assert!(Guid::parse("not-a-guid").is_err());
}

#[test]
fn resolves_default_object_and_timeout() {
    let bootmgr = Guid::parse(bcd::object::BOOTMGR).unwrap();
    let app = Guid::parse("{11111111-2222-3333-4444-555555555555}").unwrap();
    let hive = HiveBuilder::new().build(
        &key("BCD00000000").child(objects_key(vec![
            key(bcd_guid_str(&bootmgr))
                .child(key("Elements").child(element_key(
                    bcd::element::BOOTMGR_DEFAULT_OBJECT,
                    guid_bytes(&app),
                )).child(element_key(
                    bcd::element::BOOTMGR_TIMEOUT,
                    hive_fixture::dword(30000),
                ))),
            key(bcd_guid_str(&app)).child(
                key("Elements")
                    .child(element_key(
                        bcd::element::OSLOADER_SYSTEM_ROOT,
                        hive_fixture::sz("\\Windows"),
                    ))
                    .child(element_key(
                        bcd::element::OSLOADER_KERNEL_PATH,
                        hive_fixture::sz("\\System32\\ntoskrnl.exe"),
                    )),
            ),
        ])),
    );
    let store = BcdStore::parse(&hive).unwrap();
    assert_eq!(
        store.guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT).unwrap(),
        Some(app)
    );
    assert_eq!(store.integer(bootmgr, bcd::element::BOOTMGR_TIMEOUT).unwrap(), Some(30000));
    let mut buf = [0u8; 64];
    let n = store
        .string_element(app, bcd::element::OSLOADER_SYSTEM_ROOT, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"\\Windows");
}

#[test]
fn missing_object_returns_none() {
    let hive = HiveBuilder::new().build(&key("BCD00000000").child(objects_key(vec![])));
    let store = BcdStore::parse(&hive).unwrap();
    let g = Guid::parse(bcd::object::BOOTMGR).unwrap();
    assert_eq!(store.guid_element(g, bcd::element::BOOTMGR_DEFAULT_OBJECT).unwrap(), None);
    assert_eq!(store.integer(g, bcd::element::BOOTMGR_TIMEOUT).unwrap(), None);
}

#[test]
fn decodes_gpt_device_descriptor() {
    // Length, version, then Type/PartitionOffset/PartitionLength/GptPartitionGuid.
    let mut data = Vec::new();
    let mut elements = Vec::new();
    let mut push = |kind: u32, payload: &[u8]| {
        elements.extend_from_slice(&kind.to_le_bytes());
        elements.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        elements.extend_from_slice(payload);
    };
    push(1, &1u32.to_le_bytes()); // device type: disk
    push(2, &1_048_576u64.to_le_bytes()); // partition offset
    push(3, &268_435_456u64.to_le_bytes()); // partition length
    push(8, &[0x11; 16]); // GPT partition GUID
    let total = 8 + elements.len();
    data.extend_from_slice(&(total as u32).to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&elements);
    let desc = DeviceDescriptor::parse(&data).unwrap();
    assert_eq!(desc.partition_offset, 1_048_576);
    assert!(desc.has_partition_offset);
    assert_eq!(desc.partition_length, 268_435_456);
    assert!(desc.has_gpt_partition_guid);
    assert_eq!(desc.gpt_partition_guid, [0x11; 16]);
}

#[test]
fn rejects_truncated_descriptor() {
    assert!(DeviceDescriptor::parse(&[0u8; 4]).is_err());
    let mut data = 32u32.to_le_bytes().to_vec();
    data.extend_from_slice(&1u32.to_le_bytes());
    // Element claims 100 bytes but none follow.
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&100u32.to_le_bytes());
    assert!(DeviceDescriptor::parse(&data).is_err());
}

#[test]
fn real_bcd_if_available() {
    let path = "C:\\Windows\\Boot\\BCD";
    let Ok(data) = std::fs::read(path) else {
        eprintln!("BCD not readable; skipping");
        return;
    };
    let hive = Hive::parse(&data).unwrap();
    let store = BcdStore::new(hive);
    let bootmgr = Guid::parse(bcd::object::BOOTMGR).unwrap();
    // The real store must at least have a bootmgr object with a default entry.
    let default = store.guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT).unwrap();
    println!("real BCD default object: {default:?}");
    assert!(default.is_some());
}
