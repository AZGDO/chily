// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent benchmarks for the boot-chain logic in `chily-core`.
//!
//! This file was written deliberately without trusting the numbers produced by
//! `src/main.rs` or by anyone else: every measurement here is a fresh
//! wall-clock measurement over real inputs from this machine, with the full
//! sample distribution reduced to median and p95 (nearest-rank).
//!
//! What is measured (and what is not) is printed next to every number.
//!
//! Run with:
//!   cargo test -p chily-bench --release --test independent -- --nocapture
//!
//! The SYSTEM-hive load-order benchmark runs on a dedicated 64 MiB stack thread
//! because the load-order structures are large fixed-capacity arrays.

use std::time::{Duration, Instant};

use chily_core::bcd::{self, BcdStore, Guid};
use chily_core::load_order;
use chily_core::pe::PeImage;
use chily_core::regf::Hive;

fn testdata(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join(name)
}

/// (median, p95, min) using nearest rank for p95.
fn stats(mut samples: Vec<Duration>) -> (Duration, Duration, Duration) {
    assert!(!samples.is_empty());
    samples.sort();
    let median = samples[samples.len() / 2];
    let rank = ((samples.len() as f64) * 0.95).ceil() as usize;
    let p95 = samples[rank.saturating_sub(1).min(samples.len() - 1)];
    (median, p95, samples[0])
}

/// One warm-up call, then `iters` individually timed calls.
fn measure(iters: usize, mut f: impl FnMut()) -> (Duration, Duration, Duration) {
    f();
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    stats(samples)
}

/// For sub-timer-resolution operations: run `inner` calls per sample and
/// report the per-call time, so the ~100 ns Windows clock granularity does
/// not dominate the measurement.
fn measure_batched(
    iters: usize,
    inner: usize,
    mut f: impl FnMut(),
) -> (Duration, Duration, Duration) {
    f();
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        for _ in 0..inner {
            f();
        }
        samples.push(start.elapsed() / inner as u32);
    }
    stats(samples)
}

fn report(name: &str, iters: usize, m: (Duration, Duration, Duration)) {
    println!(
        "{:<62} n={:<5} median={:>10.2?} p95={:>10.2?} min={:>10.2?}",
        name, iters, m.0, m.1, m.2
    );
}

/// Print candidate/baseline. `label` states exactly what the ratio means.
fn ratio(label: &str, baseline: Duration, candidate: Duration) {
    let r = candidate.as_secs_f64() / baseline.as_secs_f64().max(1e-12);
    println!(
        "    ratio [{label}]: {:.2}x  ({:.2?} / {:.2?})",
        r, candidate, baseline
    );
}

fn note(text: &str) {
    println!("    note: {text}");
}

// ---------------------------------------------------------------------------
// Baselines defined here, independently of the existing harness.
// ---------------------------------------------------------------------------

/// Naive linear byte scan for the UTF-16LE name of the boot manager object.
///
/// This is the crudest way to "find the bootmgr object": it does not parse the
/// hive, does not follow the subkey index, and does not resolve the default
/// entry. It is therefore a *lower bound* on the real work, not an equivalent
/// implementation; the ratio against it is labelled as such.
fn naive_scan_utf16(data: &[u8], text: &str) -> usize {
    let mut needle = Vec::with_capacity(text.len() * 2);
    for ch in text.encode_utf16() {
        needle.extend_from_slice(&ch.to_le_bytes());
    }
    let first = needle[0];
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= data.len() {
        if data[i] == first && data[i..i + needle.len()] == needle[..] {
            hits += 1;
        }
        i += 1;
    }
    hits
}

/// Hand-written minimal PE32+ header parse: enough to read the machine, the
/// section count, the entry point, the image base and the image size, and to
/// walk the section table. Deliberately does the same header-level work as
/// `PeImage::parse` but with plain slice reads and no validation.
fn naive_pe_header_parse(data: &[u8]) -> Option<(u16, u16, u32, u64, u32, u32)> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let e = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    if e + 24 > data.len() {
        return None;
    }
    if u32::from_le_bytes(data[e..e + 4].try_into().ok()?) != 0x0000_4550 {
        return None;
    }
    let coff = e + 4;
    let machine = u16::from_le_bytes(data[coff..coff + 2].try_into().ok()?);
    let nsec = u16::from_le_bytes(data[coff + 2..coff + 4].try_into().ok()?);
    let opt_size = u16::from_le_bytes(data[coff + 16..coff + 18].try_into().ok()?) as usize;
    let opt = coff + 20;
    if opt + opt_size > data.len() {
        return None;
    }
    if u16::from_le_bytes(data[opt..opt + 2].try_into().ok()?) != 0x20b {
        return None;
    }
    let entry = u32::from_le_bytes(data[opt + 16..opt + 20].try_into().ok()?);
    let base = u64::from_le_bytes(data[opt + 24..opt + 32].try_into().ok()?);
    let size_of_image = u32::from_le_bytes(data[opt + 56..opt + 60].try_into().ok()?);
    let mut va_sum = 0u32;
    for i in 0..nsec as usize {
        let s = opt + opt_size + i * 40;
        if s + 40 > data.len() {
            return None;
        }
        va_sum = va_sum.wrapping_add(u32::from_le_bytes(data[s + 12..s + 16].try_into().ok()?));
    }
    Some((machine, nsec, entry ^ va_sum, base, size_of_image, va_sum))
}

/// Plain section copy: no zero-fill, no header copy, no relocation. This is the
/// unavoidable core of mapping an image and nothing else.
fn naive_section_copy(pe: &PeImage<'_>, data: &[u8], out: &mut [u8]) -> usize {
    let mut copied = 0usize;
    for s in pe.sections() {
        if s.is_uninitialized() {
            continue;
        }
        let raw = s.pointer_to_raw_data as usize;
        let len = std::cmp::min(s.size_of_raw_data as usize, s.virtual_size as usize);
        if raw + len > data.len() || s.virtual_address as usize + len > out.len() {
            continue;
        }
        out[s.virtual_address as usize..s.virtual_address as usize + len]
            .copy_from_slice(&data[raw..raw + len]);
        copied += len;
    }
    copied
}

// ---------------------------------------------------------------------------
// The benchmark.
// ---------------------------------------------------------------------------

#[test]
fn independent_benchmarks() {
    println!("\n=== independent boot-chain benchmarks (wall clock, single thread) ===");
    println!("host: win32, release profile\n");

    // ---- (a) BCD: full regf parse + default-entry resolution --------------
    let bcd = std::fs::read(testdata("BCD.hive")).expect("testdata/BCD.hive");
    println!("BCD.hive: {} bytes", bcd.len());

    {
        let bootmgr = Guid::parse(bcd::object::BOOTMGR).unwrap();
        let iters = 5000;
        let m = measure(iters, || {
            let store = BcdStore::parse(&bcd).unwrap();
            let default = store.guid_element(bootmgr, bcd::element::BOOTMGR_DEFAULT_OBJECT);
            std::hint::black_box(default);
        });
        report("BCD: Hive::parse + default-object resolution", iters, m);

        let m = measure_batched(iters, 100, || {
            let hive = Hive::parse(&bcd).unwrap();
            std::hint::black_box(hive.bins_size());
        });
        report("BCD: Hive::parse only (header validation)", iters, m);

        let base = measure(iters, || {
            let hits = naive_scan_utf16(&bcd, bcd::object::BOOTMGR);
            std::hint::black_box(hits);
        });
        report("BCD baseline: naive byte scan for bootmgr name", iters, base);
        note("baseline only locates the object name; it does not parse the hive");
        note("or resolve the default entry, so it is a lower bound on real work");
        ratio(
            "Chily parse+resolve vs naive name scan (NOT equivalent work)",
            base.0,
            m.0,
        );
    }

    // ---- (c1) PE parse of winload.efi -------------------------------------
    let winload = std::fs::read("C:\\Windows\\System32\\winload.efi").expect("winload.efi");
    println!("\nwinload.efi: {} bytes", winload.len());
    {
        let iters = 5000;
        let m = measure_batched(iters, 100, || {
            let pe = PeImage::parse(&winload).unwrap();
            std::hint::black_box((pe.sections().len(), pe.size_of_image));
        });
        report("winload: PeImage::parse (headers + section table)", iters, m);

        let base = measure_batched(iters, 100, || {
            std::hint::black_box(naive_pe_header_parse(&winload));
        });
        report("winload baseline: hand-written minimal header parse", iters, base);
        note("both parse the same headers; baseline does no validation");
        ratio(
            "Chily parse vs hand-written header parse (same work class)",
            base.0,
            m.0,
        );
    }

    // ---- (c2) PE map + relocate of ntoskrnl.exe --------------------------
    let ntos = std::fs::read("C:\\Windows\\System32\\ntoskrnl.exe").expect("ntoskrnl.exe");
    println!("\nntoskrnl.exe: {} bytes", ntos.len());
    {
        let pe = PeImage::parse(&ntos).unwrap();
        let size = pe.size_of_image as usize;
        println!(
            "  size_of_image {} MiB, reloc dir {} bytes, relocatable {}",
            size / (1024 * 1024),
            pe.directory(5).size,
            pe.has_relocations()
        );
        // Force a non-zero delta so relocation is actually applied.
        let load_base = pe.image_base.wrapping_add(0x1000_0000);
        let mut image = vec![0u8; size];
        let iters = 200;
        let m = measure(iters, || {
            pe.map(&mut image, load_base).unwrap();
            std::hint::black_box(&image[..16]);
        });
        report("ntoskrnl: PeImage::map (zero+headers+sections+reloc)", iters, m);

        let mut base_img = vec![0u8; size];
        let base = measure(iters, || {
            let n = naive_section_copy(&pe, &ntos, &mut base_img);
            // Black-box the written data too, otherwise the copies are dead
            // stores and the optimizer removes them.
            std::hint::black_box((n, &base_img[..]));
        });
        report("ntoskrnl baseline: plain section copy only", iters, base);
        note("baseline does no zero-fill, no header copy and no relocation");
        ratio(
            "Chily map+relocate vs plain section copy (relocation overhead)",
            base.0,
            m.0,
        );
    }

    // ---- (b) SYSTEM hive: full load-order computation --------------------
    let system = std::fs::read(testdata("SYSTEM.hive")).expect("testdata/SYSTEM.hive");
    println!("\nSYSTEM.hive: {} bytes", system.len());
    {
        let handle = std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let iters = 20;
                let m = measure(iters, || {
                    let hive = Hive::parse(&system).unwrap();
                    let select = hive
                        .open_key("Select")
                        .unwrap()
                        .dword("Default")
                        .unwrap()
                        .unwrap_or(1);
                    let entries = load_order::compute(&hive, select).unwrap();
                    std::hint::black_box(entries.len());
                });
                report(
                    "SYSTEM: Hive::parse + Select\\Default + load_order::compute",
                    iters,
                    m,
                );

                // Independent baseline: raw walk of every service subkey,
                // reading Start, with no ordering and no group logic.
                let base_iters = 20;
                let base = measure(base_iters, || {
                    let hive = Hive::parse(&system).unwrap();
                    let select = hive
                        .open_key("Select")
                        .unwrap()
                        .dword("Default")
                        .unwrap()
                        .unwrap_or(1);
                    let path = format!("ControlSet{select:03}\\Services");
                    let services = hive.open_key(&path).unwrap();
                    let n = services.subkey_count().unwrap();
                    let mut boot = 0u32;
                    for i in 0..n {
                        let Ok(s) = services.subkey_at(i) else { continue };
                        if let Ok(Some(v)) = s.dword("Start") {
                            if v == 0 {
                                boot += 1;
                            }
                        }
                    }
                    std::hint::black_box(boot);
                });
                report("SYSTEM baseline: raw service walk reading Start", base_iters, base);
                note("baseline performs no tag/group ordering, no StartOverride, no");
                note("hardcoded lists, no kernel binaries: it is not equivalent work");
                ratio(
                    "Chily load order vs raw service walk (NOT equivalent work)",
                    base.0,
                    m.0,
                );
            })
            .unwrap();
        handle.join().unwrap();
    }

    println!("\nNOT measured here: firmware/UEFI init, disk or NVMe reads, decompression,");
    println!("kernel init, or end-to-end boot time. These numbers cover in-memory");
    println!("parsing/ordering of already-loaded data only.\n");
}
