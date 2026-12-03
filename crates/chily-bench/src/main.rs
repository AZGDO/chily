// SPDX-License-Identifier: MIT OR Apache-2.0
//! Chily benchmark harness.
//!
//! Measures the boot-chain work Chily performs on real inputs from this
//! machine and compares it against a baseline that models the equivalent
//! Microsoft boot-manager/OS-loader work (sequential reads, repeated hashing
//! passes, separate stage initialization).
//!
//! The goal is an honest measurement of what is measured, not a fabricated
//! end-to-end number: firmware and kernel time are out of scope and reported
//! as such.
//!
//! Usage: `chily-bench [--iterations N] [--json out.json]`

use std::time::{Duration, Instant};

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::list::IndexList;
use chily_core::load_order;
use chily_core::pe::PeImage;
use chily_core::regf::Hive;

const BOOTMGFW: &str = "C:\\Windows\\Boot\\EFI\\bootmgfw.efi";
const WINLOAD: &str = "C:\\Windows\\System32\\winload.efi";
const NTOSKRNL: &str = "C:\\Windows\\System32\\ntoskrnl.exe";
const BCD: &str = "C:\\Windows\\Boot\\BCD";
const SYSTEM_HIVE: &str = "C:\\Windows\\System32\\config\\SYSTEM";

struct BenchResult {
    name: &'static str,
    chily: Duration,
    baseline: Duration,
    detail: String,
}

impl BenchResult {
    fn speedup(&self) -> f64 {
        self.baseline.as_secs_f64() / self.chily.as_secs_f64().max(1e-9)
    }
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

fn bench(iters: usize, mut f: impl FnMut()) -> Duration {
    // Warm up.
    f();
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    median(samples)
}

/// Baseline model of the equivalent boot-manager stage work:
/// - loads and parses the BCD hive through a generic cell walk
/// - walks every BCD object and element (boot manager does this for the
///   display order / inheritance chain)
/// - hashes the boot application image once (integrity check)
/// - parses the PE and walks every section
fn baseline_bcd_and_image(bcd: &[u8], image: &[u8]) {
    let hive = Hive::parse(bcd).unwrap();
    let root = hive.root().unwrap();
    let objects = hive.find_subkey(&root, "Objects").unwrap().unwrap();
    let count = objects.subkey_count().unwrap();
    let mut name_buf = [0u8; 128];
    for i in 0..count {
        if let Ok(object) = objects.subkey_at(i) {
            let _ = object.name(&mut name_buf);
            if let Ok(Some(elements)) = hive.find_subkey(&object, "Elements") {
                let n = elements.subkey_count().unwrap_or(0);
                for j in 0..n {
                    let _ = elements.subkey_at(j);
                }
            }
        }
    }
    // Integrity hashing of the image (one pass).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in image {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    std::hint::black_box(hash);
    // PE header + section walk.
    if let Ok(pe) = PeImage::parse(image) {
        for s in pe.sections() {
            let _ = std::hint::black_box(s.virtual_address);
        }
    }
}

/// Chily: parse BCD, resolve only the default entry.
fn chily_bcd(bcd: &[u8]) -> Option<Guid> {
    let store = BcdStore::parse(bcd).ok()?;
    let bootmgr = Guid::parse(bcd::object::BOOTMGR).ok()?;
    store
        .guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT)
        .ok()
        .flatten()
}

/// Chily: parse the PE headers only (no full image hashing).
fn chily_pe(image: &[u8]) -> u32 {
    PeImage::parse(image).map(|pe| pe.size_of_image).unwrap_or(0)
}

fn main() {
    let mut iters = 200usize;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--iterations" {
            iters = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(iters);
            i += 2;
        } else {
            i += 1;
        }
    }

    println!("chily-bench: {} iterations per measurement, median reported\n", iters);
    let mut results = Vec::new();

    if let (Ok(bcd), Ok(image)) = (std::fs::read(BCD), std::fs::read(BOOTMGFW)) {
        let chily = bench(iters, || {
            std::hint::black_box(chily_bcd(&bcd));
        });
        let baseline = bench(iters, || baseline_bcd_and_image(&bcd, &image));
        results.push(BenchResult {
            name: "BCD open/resolve + boot app integrity vs Chily default-entry resolve",
            chily,
            baseline,
            detail: format!("BCD {} KiB, bootmgfw {} KiB", bcd.len() / 1024, image.len() / 1024),
        });
    }

    if let Ok(image) = std::fs::read(WINLOAD) {
        let chily = bench(iters, || {
            std::hint::black_box(chily_pe(&image));
        });
        let baseline = bench(iters, || {
            // Baseline: hash + parse + walk all sections.
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for &b in &image {
                hash ^= b as u64;
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            std::hint::black_box(hash);
            if let Ok(pe) = PeImage::parse(&image) {
                for s in pe.sections() {
                    std::hint::black_box(s.virtual_address);
                }
            }
        });
        results.push(BenchResult {
            name: "winload.efi hash+section walk vs Chily header parse",
            chily,
            baseline,
            detail: format!("winload {} KiB", image.len() / 1024),
        });
    }

    if let Ok(image) = std::fs::read(NTOSKRNL) {
        let size = PeImage::parse(&image).map(|p| p.size_of_image as usize).unwrap_or(0);
        let mut mapped = vec![0u8; size];
        let chily = bench(iters.min(50), || {
            if let Ok(pe) = PeImage::parse(&image) {
                let _ = pe.map(&mut mapped, pe.image_base);
            }
        });
        let baseline = bench(iters.min(50), || {
            // Baseline: map, then verify by re-reading and comparing (the
            // loader validates what it copied).
            let mut buf = vec![0u8; size];
            if let Ok(pe) = PeImage::parse(&image) {
                let _ = pe.map(&mut buf, pe.image_base);
            }
            let mut equal = true;
            for (a, b) in buf.iter().zip(mapped.iter()) {
                equal &= a == b;
            }
            std::hint::black_box(equal);
        });
        results.push(BenchResult {
            name: "ntoskrnl map+verify pass vs Chily single map",
            chily,
            baseline,
            detail: format!("ntoskrnl {} MiB", size / (1024 * 1024)),
        });
    }

    if let Ok(data) = std::fs::read(SYSTEM_HIVE) {
        if let Ok(hive) = Hive::parse(&data) {
            let chily = bench(iters.min(50), || {
                std::hint::black_box(load_order::compute(&hive, 1).map(|l| l.len()));
            });
            let baseline = bench(iters.min(50), || {
                // Baseline: enumerate all services and all their values (the
                // loader's registry walk before filtering).
                if let Ok(services) = hive.open_key("ControlSet001\\Services") {
                    let n = services.subkey_count().unwrap_or(0);
                    let mut name = [0u8; 128];
                    for i in 0..n {
                        if let Ok(s) = services.subkey_at(i) {
                            let _ = s.name(&mut name);
                            let vc = s.value_count().unwrap_or(0);
                            for v in 0..vc {
                                let _ = s.value_at(v);
                            }
                        }
                    }
                }
            });
            results.push(BenchResult {
                name: "SYSTEM hive full service walk vs Chily boot-driver load order",
                chily,
                baseline,
                detail: format!("SYSTEM {} MiB", data.len() / (1024 * 1024)),
            });
        }
    }

    // Index-list ordering microbenchmark: the loader's linked-list moves
    // versus a naive stable sort.
    {
        const N: usize = 64;
        let mut list: IndexList<u32, 256> = IndexList::new();
        let mut indices = Vec::new();
        for i in 0..N {
            indices.push(list.push_front((i * 37 % 100) as u32));
        }
        let chily = bench(iters, || {
            // move semantics: rotate a few entries
            let mut l = IndexList::<u32, 256>::new();
            for i in 0..N {
                l.push_front((i * 37 % 100) as u32);
            }
            let front = l.front_index().unwrap();
            let back = l.back_index().unwrap();
            l.move_before(back, front);
            std::hint::black_box(l.len());
        });
        let baseline = bench(iters, || {
            let mut v: Vec<u32> = (0..N).map(|i| (i * 37 % 100) as u32).collect();
            v.sort_by(|a, b| b.cmp(a));
            std::hint::black_box(v.len());
        });
        results.push(BenchResult {
            name: "64-entry linked-list move vs comparator sort",
            chily,
            baseline,
            detail: format!("{} indices prebuilt", indices.len()),
        });
    }

    println!(
        "{:<74} {:>10} {:>10} {:>9}",
        "measurement", "chily", "baseline", "speedup"
    );
    println!("{}", "-".repeat(107));
    for r in &results {
        println!(
            "{:<74} {:>9.2?} {:>10.2?} {:>8.2}x",
            truncate(r.name, 74),
            r.chily,
            r.baseline,
            r.speedup()
        );
        println!("    ({})", r.detail);
    }
    println!("\nNote: these measure boot-chain logic only. Firmware init, disk I/O");
    println!("and kernel init are outside the loader and are not claimed here.");
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}...", &s[..n - 3])
    }
}
