// SPDX-License-Identifier: MIT OR Apache-2.0
//! Differential harness: Chily's load-order engine vs the reference
//! `nt-load-order` crate (Colin Finck), on the same SYSTEM hive.
//!
//! Both are configured identically: NTFS boot file system, control set 1,
//! tag/group sorting, hardcoded groups and service lists, kernel binaries.
//! Imports are disabled in the reference because Chily's milestone does not
//! resolve imports yet; the comparison covers the ordering pipeline.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut path = "testdata/SYSTEM.hive".to_string();
    let args: Vec<String> = std::env::args().collect();
    if let Some(p) = args.get(1) {
        path = p.clone();
    }
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Reference implementation reads `<root>\system32\config\SYSTEM`.
    // The path passed to this harness is `<root>\system32\config\SYSTEM`.
    let root = std::path::Path::new(&path)
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| ".".to_string());
    let reference = match nt_load_order::NtLoadOrder::new()
        .system_root(Some(root))
        .add_imports(false)
        .get()
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("reference failed: {e:#}");
            return ExitCode::FAILURE;
        }
    };

    // Chily.
    let chily = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let hive = chily_core::regf::Hive::parse(&data).unwrap();
            let select = hive
                .open_key("Select")
                .unwrap()
                .dword("Default")
                .unwrap()
                .unwrap_or(1);
            chily_core::load_order::compute(&hive, select).unwrap()
        })
        .unwrap()
        .join()
        .unwrap();
    let chily_names: Vec<String> = chily.iter().map(|e| e.image_path().to_string()).collect();
    let reference_names: Vec<String> = reference.iter().map(|e| e.image_path.clone()).collect();

    println!("reference entries: {}", reference_names.len());
    println!("chily entries:     {}", chily_names.len());

    let r: Vec<String> = reference_names
        .iter()
        .map(|n| n.replace('/', "\\").to_ascii_lowercase())
        .collect();
    let c: Vec<String> = chily_names
        .iter()
        .map(|n| n.replace('/', "\\").to_ascii_lowercase())
        .collect();

    if r == c {
        println!("MATCH: identical sequence");
        return ExitCode::SUCCESS;
    }

    // Report first divergence.
    let mut same: usize = 0;
    for (a, b) in r.iter().zip(c.iter()) {
        if a != b {
            break;
        }
        same += 1;
    }
    println!("MISMATCH at index {same}:");
    let chily_meta: Vec<(String, Option<u32>)> = chily
        .iter()
        .map(|e| (e.group().to_string(), if e.has_tag { Some(e.tag) } else { None }))
        .collect();
    let reference_meta: Vec<(String, Option<u32>)> = reference
        .iter()
        .map(|e| {
            (
                e.group.as_ref().map(|g| g.display_name.clone()).unwrap_or_default(),
                e.tag,
            )
        })
        .collect();
    for i in same.saturating_sub(2)..(same + 8).min(r.len().max(c.len())) {
        let rv = r.get(i).map(String::as_str).unwrap_or("<none>");
        let cv = c.get(i).map(String::as_str).unwrap_or("<none>");
        let mark = if rv == cv { " " } else { "!" };
        let rm = reference_meta.get(i).map(|(g, t)| format!("{g}/{t:?}")).unwrap_or_default();
        let cm = chily_meta.get(i).map(|(g, t)| format!("{g}/{t:?}")).unwrap_or_default();
        println!("{mark} [{i:3}] ref={rv:<50} {rm:<28} chily={cv:<50} {cm}");
    }
    ExitCode::FAILURE
}
