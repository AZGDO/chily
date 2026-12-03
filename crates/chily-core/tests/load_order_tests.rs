// SPDX-License-Identifier: MIT OR Apache-2.0
//! Load-order tests over a synthetic SYSTEM hive.

mod hive_fixture;

use chily_core::load_order;
use chily_core::regf::{value_type, Hive};
use hive_fixture::{dword, key, multi_sz, sz, val, HiveBuilder};

fn service(name: &'static str, group: &str, tag: u32, start: u32) -> hive_fixture::Key {
    key(name)
        .value(val("Start", value_type::DWORD, dword(start)))
        .value(val("Group", value_type::SZ, sz(group)))
        .value(val("Tag", value_type::DWORD, dword(tag)))
        .value(val(
            "ImagePath",
            value_type::SZ,
            sz(&format!("System32\\drivers\\{}.sys", name.to_lowercase())),
        ))
}

fn system_hive() -> Vec<u8> {
    let control = key("Control")
        .child(
            key("ServiceGroupOrder").value(val(
                "List",
                value_type::MULTI_SZ,
                multi_sz(&["Early-Launch", "Boot Bus Extender", "Core", "File System", "PNP_TDI"]),
            )),
        )
        .child(
            key("GroupOrderList")
                .value(val(
                    "Boot Bus Extender",
                    value_type::BINARY,
                    {
                        let mut v = 2u32.to_le_bytes().to_vec();
                        v.extend_from_slice(&1u32.to_le_bytes());
                        v.extend_from_slice(&2u32.to_le_bytes());
                        v
                    },
                ))
                .value(val("File System", value_type::BINARY, {
                    let mut v = 1u32.to_le_bytes().to_vec();
                    v.extend_from_slice(&1u32.to_le_bytes());
                    v
                })),
        )
        .child(
            key("Services")
                .child(service("aaa", "Boot Bus Extender", 2, 0))
                .child(service("bbb", "Core", 1, 0))
                .child(service("ccc", "File System", 1, 0))
                .child(service("ddd", "Boot Bus Extender", 1, 0))
                // Not a boot driver.
                .child(service("eee", "Core", 5, 3))
                // Demoted by StartOverride.
                .child(
                    service("fff", "Core", 9, 0)
                        .child(
                            key("StartOverride")
                                .value(val("0", value_type::DWORD, dword(3))),
                        ),
                ),
        );

    let _ = control;
    let root = key("SYSTEM")
        .child(key("Select").value(val("Default", value_type::DWORD, dword(1))))
        .child(key("HardwareConfig").value(val("LastId", value_type::DWORD, dword(0))));
    // ControlSet001 must contain the Control/Services tree.
    let mut control2 = key("Control");
    control2 = control2
        .child(
            key("ServiceGroupOrder").value(val(
                "List",
                value_type::MULTI_SZ,
                multi_sz(&["Early-Launch", "Boot Bus Extender", "Core", "File System", "PNP_TDI"]),
            )),
        )
        .child(
            key("GroupOrderList")
                .value(val("Boot Bus Extender", value_type::BINARY, {
                    let mut v = 2u32.to_le_bytes().to_vec();
                    v.extend_from_slice(&1u32.to_le_bytes());
                    v.extend_from_slice(&2u32.to_le_bytes());
                    v
                }))
                .value(val("File System", value_type::BINARY, {
                    let mut v = 1u32.to_le_bytes().to_vec();
                    v.extend_from_slice(&1u32.to_le_bytes());
                    v
                })),
        );
    // Services live at ControlSet001\Services, a sibling of Control.
    let services = key("Services")
        .child(service("aaa", "Boot Bus Extender", 2, 0))
        .child(service("bbb", "Core", 1, 0))
        .child(service("ccc", "File System", 1, 0))
        .child(service("ddd", "Boot Bus Extender", 1, 0))
        .child(service("eee", "Core", 5, 3))
        .child(
            service("fff", "Core", 9, 0)
                .child(
                    key("StartOverride")
                        .value(val("0", value_type::DWORD, dword(3))),
                ),
        )
        .child(service("ntfs", "Boot File System", 1, 1));
    let root = root.child(key("ControlSet001").child(control2).child(services));
    HiveBuilder::new().build(&root)
}

#[test]
fn selects_boot_start_services() {
    let data = system_hive();
    let hive = Hive::parse(&data).unwrap();
    let info = load_order::load_from_registry(&hive, "ntfs", 1).unwrap();
    let names: Vec<String> = info
        .entries
        .iter()
        .map(|e| e.image_path().to_string())
        .collect();
    println!("{names:#?}");
    assert!(names.iter().any(|n| n.contains("aaa.sys")));
    assert!(names.iter().any(|n| n.contains("bbb.sys")));
    assert!(names.iter().any(|n| n.contains("ccc.sys")));
    assert!(names.iter().any(|n| n.contains("ddd.sys")));
    assert!(!names.iter().any(|n| n.contains("eee.sys")), "Start=3 is not boot");
    assert!(
        !names.iter().any(|n| n.contains("fff.sys")),
        "StartOverride=3 demotes the driver"
    );
    assert!(names.iter().any(|n| n.contains("ntfs.sys")));
}

#[test]
fn group_order_and_tags_apply() {
    let data = system_hive();
    let hive = Hive::parse(&data).unwrap();
    let info = load_order::load_from_registry(&hive, "ntfs", 1).unwrap();
    let names: Vec<String> = info
        .entries
        .iter()
        .map(|e| e.image_path().to_string())
        .collect();
    let pos = |needle: &str| names.iter().position(|n| n.contains(needle)).unwrap();
    // "Boot Bus Extender" precedes "Core" and "File System" in ServiceGroupOrder.
    assert!(pos("ddd.sys") < pos("bbb.sys"));
    assert!(pos("ddd.sys") < pos("ccc.sys"));
    // Within Boot Bus Extender, tag 1 before tag 2.
    assert!(pos("ddd.sys") < pos("aaa.sys"));
}

#[test]
fn full_pipeline_adds_kernel_binaries_first() {
    let data = system_hive();
    let hive = Hive::parse(&data).unwrap();
    let entries = load_order::compute(&hive, 1).unwrap();
    let names: Vec<String> = entries.iter().map(|e| e.image_path().to_string()).collect();
    assert_eq!(names[0], "System32\\ntoskrnl.exe");
    assert_eq!(names[1], "System32\\hal.dll");
    assert!(names.iter().any(|n| n.contains("aaa.sys")));
}

#[test]
fn index_list_move_semantics() {
    // The ordering algorithm depends on linked-list moves; verify the list
    // primitive itself against a model.
    use chily_core::list::IndexList;
    let mut list: IndexList<u32, 8> = IndexList::new();
    let a = list.push_front(1);
    let b = list.push_front(2);
    let c = list.push_front(3);
    assert_eq!(list.iter().copied().collect::<Vec<_>>(), vec![3, 2, 1]);
    list.move_before(a, c);
    assert_eq!(list.iter().copied().collect::<Vec<_>>(), vec![1, 3, 2]);
    let d = list.insert_after(b, 4);
    assert_eq!(list.iter().copied().collect::<Vec<_>>(), vec![1, 3, 2, 4]);
    assert_eq!(list.get_previous_index(d), Some(b));
    assert_eq!(list.get_next_index(b), Some(d));
}


