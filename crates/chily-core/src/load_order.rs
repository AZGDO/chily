// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reproduction of the Windows boot loader's driver load order.
//!
//! The algorithm follows Colin Finck's reverse-engineering (MIT/Apache-2.0
//! `nt-load-order`). Ordering depends on linked-list move semantics rather
//! than a comparison sort, so it is implemented over [`IndexList`].
//!
//! Entry points:
//! - [`compute`]: full pipeline over an in-memory SYSTEM hive image
//! - [`load_from_registry`]: service discovery and tag/group sort
//! - [`sort_by_hardcoded_groups`], [`sort_by_hardcoded_service_lists`]: fixed lists

use crate::list::IndexList;
use crate::regf::{value_type, Hive, Key};
use crate::util::ChilyError;
use core::fmt;

/// Maximum number of load-order entries. A typical Windows system has ~50
/// boot drivers plus their imports; 256 leaves ample headroom.
pub const MAX_ENTRIES: usize = 256;
/// Maximum length of an image path.
pub const MAX_PATH: usize = 260;
/// Maximum length of a group name.
pub const MAX_GROUP: usize = 64;

/// One entry in the boot load order.
#[derive(Clone, Copy)]
pub struct LoadOrderEntry {
    pub image_path: [u8; MAX_PATH],
    pub image_path_len: u16,
    pub group: [u8; MAX_GROUP],
    pub group_len: u16,
    pub has_group: bool,
    pub tag: u32,
    pub has_tag: bool,
    /// Bit flags describing why this entry is in the list (see [`reason`]).
    pub reason: u16,
    pub is_kernel_binary: bool,
}

/// Reason bits for [`LoadOrderEntry::reason`].
pub mod reason {
    pub const START_VALUE: u16 = 1 << 0;
    pub const START_OVERRIDE: u16 = 1 << 1;
    pub const BOOT_FILE_SYSTEM: u16 = 1 << 2;
    pub const HARDCODED_GROUP: u16 = 1 << 3;
    pub const HARDCODED_SERVICE: u16 = 1 << 4;
    pub const KERNEL_BINARY: u16 = 1 << 5;
}

impl LoadOrderEntry {
    pub const fn empty() -> Self {
        Self {
            image_path: [0; MAX_PATH],
            image_path_len: 0,
            group: [0; MAX_GROUP],
            group_len: 0,
            has_group: false,
            tag: 0,
            has_tag: false,
            reason: 0,
            is_kernel_binary: false,
        }
    }

    pub fn image_path(&self) -> &str {
        core::str::from_utf8(&self.image_path[..self.image_path_len as usize]).unwrap_or("")
    }

    pub fn group(&self) -> &str {
        core::str::from_utf8(&self.group[..self.group_len as usize]).unwrap_or("")
    }

    fn set_image_path(&mut self, path: &[u8]) {
        let n = core::cmp::min(path.len(), MAX_PATH);
        self.image_path[..n].copy_from_slice(&path[..n]);
        self.image_path_len = n as u16;
    }

    fn set_group(&mut self, group: &[u8]) {
        let n = core::cmp::min(group.len(), MAX_GROUP);
        self.group[..n].copy_from_slice(&group[..n]);
        self.group_len = n as u16;
        self.has_group = true;
    }

    pub fn path_eq_ignore_case(&self, other: &[u8]) -> bool {
        crate::util::ascii_eq_ignore_case(&self.image_path[..self.image_path_len as usize], other)
    }

    fn group_eq_ignore_case(&self, other: &[u8]) -> bool {
        crate::util::ascii_eq_ignore_case(&self.group[..self.group_len as usize], other)
    }
}

impl fmt::Debug for LoadOrderEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadOrderEntry")
            .field("image_path", &self.image_path())
            .field("group", &self.group())
            .field("tag", &self.tag)
            .finish()
    }
}

pub type LoadOrderList = IndexList<LoadOrderEntry, MAX_ENTRIES>;

/// A group name from `ServiceGroupOrder`.
#[derive(Clone, Copy)]
pub struct GroupName {
    bytes: [u8; MAX_GROUP],
    len: u16,
}

impl GroupName {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

pub const MAX_GROUPS: usize = 96;

/// `ServiceGroupOrder\List` in order.
#[derive(Clone)]
pub struct GroupOrder {
    groups: [GroupName; MAX_GROUPS],
    len: usize,
}

impl GroupOrder {
    pub const fn new() -> Self {
        Self {
            groups: [GroupName {
                bytes: [0; MAX_GROUP],
                len: 0,
            }; MAX_GROUPS],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[GroupName] {
        &self.groups[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ChilyError> {
        if self.len >= MAX_GROUPS {
            return Err(ChilyError::Unsupported);
        }
        let n = core::cmp::min(bytes.len(), MAX_GROUP);
        let mut group = GroupName {
            bytes: [0; MAX_GROUP],
            len: n as u16,
        };
        group.bytes[..n].copy_from_slice(&bytes[..n]);
        self.groups[self.len] = group;
        self.len += 1;
        Ok(())
    }
}

impl Default for GroupOrder {
    fn default() -> Self {
        Self::new()
    }
}

/// `GroupOrderList\<group>` contents: an ordered set of tags.
/// Maximum tags in one `GroupOrderList` entry. Real systems use up to ~63
/// ("SCSI Miniport"); 128 leaves headroom.
pub const MAX_GROUP_TAGS: usize = 128;

pub struct GroupTags {
    name: [u8; MAX_GROUP],
    name_len: u16,
    tags: [u32; MAX_GROUP_TAGS],
    len: usize,
}

/// Group tag sets indexed for lookup.
pub struct GroupTagsTable {
    entries: [GroupTags; 64],
    len: usize,
}

impl GroupTagsTable {
    pub const fn new() -> Self {
        Self {
            entries: [const {
                GroupTags {
                    name: [0; MAX_GROUP],
                    name_len: 0,
                    tags: [0; MAX_GROUP_TAGS],
                    len: 0,
                }
            }; 64],
            len: 0,
        }
    }

    fn push(&mut self, name: &[u8], data: &[u8]) -> Result<(), ChilyError> {
        if self.len >= self.entries.len() {
            return Err(ChilyError::Unsupported);
        }
        let mut entry = GroupTags {
            name: [0; MAX_GROUP],
            name_len: 0,
            tags: [0; MAX_GROUP_TAGS],
            len: 0,
        };
        let n = core::cmp::min(name.len(), MAX_GROUP);
        entry.name[..n].copy_from_slice(&name[..n]);
        entry.name_len = n as u16;
        if data.len() >= 8 {
            let count = crate::util::read_u32(data, 0)? as usize;
            let available = (data.len() - 4) / 4;
            if count > entry.tags.len() || count > available {
                return Err(ChilyError::Unsupported);
            }
            for i in 0..count {
                entry.tags[i] = crate::util::read_u32(data, 4 + i * 4)?;
            }
            entry.len = count;
        }
        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    fn get_index_of(&self, name: &[u8], tag: u32) -> Option<usize> {
        for entry in &self.entries[..self.len] {
            if crate::util::ascii_eq_ignore_case(&entry.name[..entry.name_len as usize], name) {
                for (i, &t) in entry.tags[..entry.len].iter().enumerate() {
                    if t == tag {
                        return Some(i);
                    }
                }
                return None;
            }
        }
        None
    }

    fn contains_group(&self, name: &[u8]) -> bool {
        self.entries[..self.len]
            .iter()
            .any(|e| crate::util::ascii_eq_ignore_case(&e.name[..e.name_len as usize], name))
    }
}

impl Default for GroupTagsTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of service discovery before ordering.
pub struct RegistryInfo {
    pub entries: LoadOrderList,
    pub groups: GroupTagsTable,
    pub service_group_order: GroupOrder,
}

fn read_sz(key: &Key<'_>, name: &str, out: &mut [u8]) -> Option<usize> {
    let value = key.find_value(name).ok().flatten()?;
    if value.value_type() != value_type::SZ && value.value_type() != value_type::EXPAND_SZ {
        return None;
    }
    let data = value.data(out).ok()?;
    // Strings are NUL-terminated UTF-16; keep the raw bytes for ASCII paths.
    Some(data.len())
}

/// Decode a UTF-16 string stored in `raw` (registry SZ data) into ASCII bytes in `out`.
fn utf16_str_to_ascii(raw: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i + 1 < raw.len() && n < out.len() {
        let unit = u16::from_le_bytes([raw[i], raw[i + 1]]);
        if unit == 0 {
            break;
        }
        out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
        n += 1;
        i += 2;
    }
    n
}

/// Split a UTF-16 MULTI_SZ buffer into components, invoking `f` for each.
fn multi_sz_each(raw: &[u8], mut f: impl FnMut(&[u8]) -> Result<(), ChilyError>) -> Result<(), ChilyError> {
    let mut buf = [0u8; MAX_GROUP];
    let mut start = 0;
    let mut i = 0;
    loop {
        if i + 1 >= raw.len() {
            break;
        }
        let unit = u16::from_le_bytes([raw[i], raw[i + 1]]);
        if unit == 0 {
            if i == start {
                // Double NUL terminates the list.
                break;
            }
            // `i - start` is a byte span; each character is one buf byte.
            let len = ((i - start) / 2).min(buf.len());
            f(&buf[..len])?;
            start = i + 2;
        } else if (i - start) / 2 < buf.len() {
            buf[(i - start) / 2] = if unit < 0x80 { unit as u8 } else { b'?' };
        }
        i += 2;
    }
    Ok(())
}

/// Read `HKLM\SYSTEM` services and produce the unordered-but-sorted-by-tag/group list.
///
/// `control_set` is the active control set number (from `Select\Default`).
pub fn load_from_registry(
    hive: &Hive<'_>,
    boot_file_system: &str,
    control_set: u32,
) -> Result<RegistryInfo, ChilyError> {
    const SERVICE_BOOT_START: u32 = 0;
    let mut control_set_name = [0u8; 32];
    let prefix = b"ControlSet";
    control_set_name[..prefix.len()].copy_from_slice(prefix);
    let digits = 3;
    for i in 0..digits {
        let d = ((control_set / 10u32.pow((digits - 1 - i) as u32)) % 10) as u8;
        control_set_name[prefix.len() + i] = b'0' + d;
    }
    let control_set_name = core::str::from_utf8(&control_set_name[..prefix.len() + digits])
        .map_err(|_| ChilyError::BadString)?;

    // HardwareConfig\LastId selects which StartOverride value applies.
    let hardware_config_id = hive
        .open_key("HardwareConfig")?
        .dword("LastId")?
        .unwrap_or(0);

    // ServiceGroupOrder\List
    let mut service_group_order = GroupOrder::new();
    let mut path_buf = [0u8; 96];
    let mut path_buf2 = [0u8; 96];
    let cs_control = join2(&mut path_buf, control_set_name, "Control");
    let mut cs_control_buf = [0u8; 96];
    let cs_control_len = cs_control.len();
    cs_control_buf[..cs_control_len].copy_from_slice(cs_control.as_bytes());
    let cs_control = core::str::from_utf8(&cs_control_buf[..cs_control_len]).unwrap_or("");
    let sgo_value = hive
        .open_key(&join2(&mut path_buf2, cs_control, "ServiceGroupOrder"))?
        .find_value("List")?;
    if let Some(value) = sgo_value {
        let mut buf = [0u8; 8192];
        let raw = value.data(&mut buf)?;
        multi_sz_each(raw, |group| service_group_order.push(group))?;
    }

    // GroupOrderList\<group> values
    let mut groups = GroupTagsTable::new();
    let group_order_key = hive.open_key(&join2(&mut path_buf2, cs_control, "GroupOrderList"))?;
    let count = group_order_key.value_count()?;
    let mut name_buf = [0u8; MAX_GROUP];
    let mut data_buf = [0u8; 4096];
    for i in 0..count {
        let Ok(value) = group_order_key.value_at(i) else {
            continue;
        };
        let name_len = value.name(&mut name_buf);
        let Ok(data) = value.data(&mut data_buf) else {
            continue;
        };
        // Copy name before reusing buffers.
        let mut name = [0u8; MAX_GROUP];
        name[..name_len].copy_from_slice(&name_buf[..name_len]);
        groups.push(&name[..name_len], data)?;
    }

    // Services
    let mut services_buf = [0u8; 96];
    let services_path = join2(&mut services_buf, control_set_name, "Services");
    let services = hive.open_key(services_path)?;
    let service_count = services.subkey_count()?;
    let mut unordered: LoadOrderList = IndexList::new();
    let mut name_buf = [0u8; 128];

    for i in 0..service_count {
        let Ok(service) = services.subkey_at(i) else {
            continue;
        };
        let mut start: Option<(u32, u16)> = None;
        if let Ok(Some(dword)) = service.dword("Start") {
            start = Some((dword, reason::START_VALUE));
        }
        if let Ok(Some(override_key)) = hive.find_subkey(&service, "StartOverride") {
            if let Ok(Some(dword)) = override_key.dword_from_u32(hardware_config_id) {
                start = Some((dword, reason::START_OVERRIDE));
            }
        }
        if let Some((value, reason_bit)) = start {
            if value == SERVICE_BOOT_START {
                let name_len = service.name(&mut name_buf);
                add_service(&mut unordered, &service, &name_buf[..name_len], reason_bit)?;
            }
        }
    }

    // The boot file system driver is always included.
    if let Ok(Some(fs)) = hive
        .open_key(services_path)
        .and_then(|k| hive.find_subkey(&k, boot_file_system))
    {
        let name_len = fs.name(&mut name_buf);
        add_service(&mut unordered, &fs, &name_buf[..name_len], reason::BOOT_FILE_SYSTEM)?;
    }

    // Initial order: registry enumeration is alphabetical, but the loader
    // pushes entries to the front, so the list starts in reverse order.
    // `unordered` was built with push_front, so it already holds that order.
    let mut entries = unordered;
    sort_by_tag_and_group(&mut entries, &groups, &service_group_order);

    Ok(RegistryInfo {
        entries,
        groups,
        service_group_order,
    })
}

/// Join a registry path prefix and suffix into `buf`, returning the slice.
fn join2<'b>(buf: &'b mut [u8; 96], a: &str, b: &str) -> &'b str {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let n = core::cmp::min(a.len(), 47);
    buf[..n].copy_from_slice(&a[..n]);
    buf[n] = b'\\';
    let m = core::cmp::min(b.len(), 96 - n - 1);
    buf[n + 1..n + 1 + m].copy_from_slice(&b[..m]);
    core::str::from_utf8(&buf[..n + 1 + m]).unwrap_or("")
}

fn add_service(
    list: &mut LoadOrderList,
    service: &Key<'_>,
    name: &[u8],
    reason_bit: u16,
) -> Result<(), ChilyError> {
    if list.is_full() {
        return Err(ChilyError::Unsupported);
    }
    let mut entry = LoadOrderEntry::empty();
    entry.reason = reason_bit;

    // ImagePath value (UTF-16 registry string), or derive from the service name.
    let mut path = [0u8; MAX_PATH];
    let mut path_len = 0;
    let mut raw_path = [0u8; MAX_PATH * 2];
    if let Some(len) = read_sz(service, "ImagePath", &mut raw_path) {
        path_len = utf16_str_to_ascii(&raw_path[..len], &mut path);
    }
    if path_len == 0 {
        let prefix = b"System32\\Drivers\\";
        let suffix = b".sys";
        if name.len() + prefix.len() + suffix.len() <= MAX_PATH {
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..prefix.len() + name.len()].copy_from_slice(name);
            path[prefix.len() + name.len()..prefix.len() + name.len() + suffix.len()]
                .copy_from_slice(suffix);
            path_len = prefix.len() + name.len() + suffix.len();
        }
    }
    entry.set_image_path(&path[..path_len]);

    let mut group_raw = [0u8; MAX_GROUP * 2];
    if let Some(len) = read_sz(service, "Group", &mut group_raw) {
        let mut ascii = [0u8; MAX_GROUP];
        let n = utf16_str_to_ascii(&group_raw[..len], &mut ascii);
        entry.set_group(&ascii[..n]);
    }

    if let Ok(Some(tag)) = service.dword("Tag") {
        entry.tag = tag;
        entry.has_tag = true;
    }

    list.push_front(entry);
    Ok(())
}

/// Sort by tag, then by group, reproducing the loader's list moves.
pub fn sort_by_tag_and_group(
    entries: &mut LoadOrderList,
    groups: &GroupTagsTable,
    service_group_order: &GroupOrder,
) {
    sort_list_by_tag(entries, groups);
    sort_list_by_group(entries, service_group_order);
}

fn sort_list_by_tag(entries: &mut LoadOrderList, groups: &GroupTagsTable) {
    let (Some(start), Some(end)) = (entries.front_index(), entries.back_index()) else {
        return;
    };
    if start == end {
        return;
    }
    let mut current = start;
    while current != end {
        let Some(next) = entries.get_next_index(current) else {
            break;
        };
        let current_entry = *entries.get(current).unwrap();
        let next_entry = *entries.get(next).unwrap();
        if compare_tags(&current_entry, &next_entry, groups) == core::cmp::Ordering::Greater {
            let mut target = entries.front_index().unwrap();
            while target != current {
                let target_entry = *entries.get(target).unwrap();
                match compare_tags(&next_entry, &target_entry, groups) {
                    core::cmp::Ordering::Less | core::cmp::Ordering::Equal => break,
                    core::cmp::Ordering::Greater => {
                        target = entries.get_next_index(target).unwrap()
                    }
                }
            }
            entries.move_before(next, target);
        }
        current = next;
    }
}

fn sort_list_by_group(entries: &mut LoadOrderList, service_group_order: &GroupOrder) {
    let mut first_moved = None;
    for group in service_group_order.as_slice().iter().rev() {
        move_matching_to_front(entries, &mut first_moved, |entry| {
            entry.has_group && entry.group_eq_ignore_case(group.as_bytes())
        });
    }
}

fn compare_tags(a: &LoadOrderEntry, b: &LoadOrderEntry, groups: &GroupTagsTable) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    let (a_tag, b_tag) = match (a.has_tag, b.has_tag) {
        (false, false) => return Ordering::Equal,
        (false, true) => return Ordering::Greater,
        (true, false) => return Ordering::Less,
        (true, true) => (a.tag, b.tag),
    };
    let (a_group, b_group) = match (a.has_group, b.has_group) {
        (false, false) => return Ordering::Equal,
        (false, true) => return Ordering::Greater,
        (true, false) => return Ordering::Less,
        (true, true) => (a, b),
    };
    let a_index = get_tag_index(a_tag, a_group.group(), groups);
    let b_index = get_tag_index(b_tag, b_group.group(), groups);
    a_index.cmp(&b_index)
}

fn get_tag_index(tag: u32, group: &str, groups: &GroupTagsTable) -> usize {
    let group_bytes = group.as_bytes();
    if groups.contains_group(group_bytes) {
        if let Some(index) = groups.get_index_of(group_bytes, tag) {
            index + 1
        } else {
            0xffff_fffe
        }
    } else {
        tag as usize
    }
}

fn move_matching_to_front(
    entries: &mut LoadOrderList,
    first_moved: &mut Option<u16>,
    mut f: impl FnMut(&mut LoadOrderEntry) -> bool,
) {
    let Some(mut current) = entries.back_index() else {
        return;
    };
    loop {
        let previous = entries.get_previous_index(current);
        let matches = {
            let entry = entries.get_mut(current).unwrap();
            f(entry)
        };
        if matches {
            let front = entries.front_index().unwrap();
            if current != front {
                entries.move_before(current, front);
            }
            if first_moved.is_none() {
                *first_moved = Some(current);
            }
        }
        if previous == *first_moved {
            break;
        }
        match previous {
            Some(previous) => current = previous,
            None => break,
        }
    }
}

/// Move members of hardcoded groups to the front.
pub fn sort_by_hardcoded_groups(entries: &mut LoadOrderList) {
    const HARDCODED_GROUPS: &[&str] = &[
        "Early-Launch",
        "Core Platform Extensions",
        "Core Security Extensions",
    ];
    let mut first_moved = None;
    for group_name in HARDCODED_GROUPS.iter().rev() {
        move_matching_to_front(entries, &mut first_moved, |entry| {
            if entry.has_group && entry.group_eq_ignore_case(group_name.as_bytes()) {
                entry.reason |= reason::HARDCODED_GROUP;
                true
            } else {
                false
            }
        });
    }
}

/// Move services from hardcoded service lists to the front.
pub fn sort_by_hardcoded_service_lists(entries: &mut LoadOrderList) {
    const CORE_DRIVER_SERVICES: &[&str] = &[
        "system32\\drivers\\verifierext.sys",
        "system32\\drivers\\wdf01000.sys",
        "system32\\drivers\\acpiex.sys",
        "system32\\drivers\\cng.sys",
        "system32\\drivers\\mssecflt.sys",
        "system32\\drivers\\sgrmagent.sys",
        "system32\\drivers\\lxss.sys",
        "system32\\drivers\\palcore.sys",
    ];
    const TPM_CORE_DRIVER_SERVICES: &[&str] =
        &["system32\\drivers\\acpisim.sys", "system32\\drivers\\acpi.sys"];

    let mut first_moved = None;
    for list in [TPM_CORE_DRIVER_SERVICES, CORE_DRIVER_SERVICES] {
        for service in list.iter().rev() {
            move_matching_to_front(entries, &mut first_moved, |entry| {
                let matches = entry.path_eq_ignore_case(service.as_bytes());
                if matches {
                    entry.reason |= reason::HARDCODED_SERVICE;
                }
                matches
            });
        }
    }
}

/// Add `ntoskrnl.exe` and `hal.dll` to the front (kernel binaries).
pub fn add_basic_kernel_binaries(entries: &mut LoadOrderList) -> u16 {
    let mut ntoskrnl = LoadOrderEntry::empty();
    ntoskrnl.set_image_path(b"System32\\ntoskrnl.exe");
    ntoskrnl.reason = reason::KERNEL_BINARY;
    ntoskrnl.is_kernel_binary = true;
    let ntoskrnl_index = entries.push_front(ntoskrnl);
    add_kernel_binary(entries, ntoskrnl_index, b"System32\\hal.dll")
}

/// Insert a kernel binary after `after`.
pub fn add_kernel_binary(entries: &mut LoadOrderList, after: u16, path: &[u8]) -> u16 {
    let mut entry = LoadOrderEntry::empty();
    entry.set_image_path(path);
    entry.reason = reason::KERNEL_BINARY;
    entry.is_kernel_binary = true;
    entries.insert_after(after, entry)
}

/// Full load-order pipeline over a SYSTEM hive: registry services, ordering,
/// hardcoded lists, kernel binaries.
pub fn compute(system_hive: &Hive<'_>, control_set: u32) -> Result<LoadOrderList, ChilyError> {
    let info = load_from_registry(system_hive, "ntfs", control_set)?;
    let mut entries = info.entries;
    sort_by_hardcoded_groups(&mut entries);
    sort_by_hardcoded_service_lists(&mut entries);
    add_basic_kernel_binaries(&mut entries);
    Ok(entries)
}
