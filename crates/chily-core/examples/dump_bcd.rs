use chily_core::bcd::{self, BcdStore, Guid};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
}

fn main() {
    let data = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/BCD.hive")).unwrap();
    let store = BcdStore::parse(&data).unwrap();
    let bootmgr = Guid::parse(bcd::object::BOOTMGR).unwrap();
    let default = store.guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT).unwrap().unwrap();
    println!("default {default:?}");
    let object = std::env::args().nth(1).and_then(|s| Guid::parse(&s).ok()).unwrap_or(default);
    let key = store.object(object).unwrap();
    let elements = store.hive.find_subkey(&key, "Elements").unwrap().unwrap();
    let count = elements.subkey_count().unwrap();
    for i in 0..count {
        let elem = elements.subkey_at(i).unwrap();
        let mut name = [0u8; 64];
        let n = elem.name(&mut name);
        let name = std::str::from_utf8(&name[..n]).unwrap();
        let val = elem.find_value("Element").unwrap().unwrap();
        let mut buf = [0u8; 2048];
        let data = val.data(&mut buf).unwrap();
        println!("{name}: len {} hex {}", data.len(), hex(data));
    }
}
