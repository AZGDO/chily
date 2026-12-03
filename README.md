# Project Chily

A Windows boot chain written in native Rust (`no_std`, no C runtime), plus a
benchmark and test suite measured against real Windows boot data.

Chily has two parts today:

1. **`chily-core`** - the data-driven boot-chain logic: registry hive parsing,
   BCD resolution, PE32+ loading, boot-driver load order, device descriptors.
2. **`chily-boot`** - a UEFI boot manager (`x86_64-unknown-uefi`) that reads the
   EFI System Partition with its own FAT driver, resolves the default BCD entry,
   maps the boot application, and transfers control to it.

## Status

| Area | State |
|---|---|
| Registry hive parser (`regf`) | Working on live BCD/SYSTEM hives |
| BCD store access | Working: resolves this machine's default entry |
| PE32+ parse/map/relocate | Working on bootmgfw, winload, ntoskrnl |
| Boot-driver load order | Exact match with reference `nt-load-order` (52/52 entries) |
| UEFI boot manager | Boots in QEMU + edk2; reads BCD through own FAT32/LFN driver |
| Chainload of Microsoft winload.efi | Loads and enters it; ABI incomplete (`0xC00000F7`) |

What the VM does today (`vm/run-vm-test.ps1`, QEMU + edk2 UEFI firmware):

```
CHILY boot manager 0.1 (native Rust)
CHILY: ESP via own FAT reader
CHILY: probing EFI\Microsoft\Boot\BCD
CHILY: BCD read, 49152 bytes
CHILY: boot application: \WINDOWS\system32\winload.efi
CHILY: system root: \WINDOWS
CHILY: boot app PE ok, subsystem 16, size 0x376000, entry 0x10a0
CHILY: boot app parameter block 224 bytes, entry 0x3d9d00a0
CHILY: boot app returned 0xc00000f7
```

That is: Chily's own FAT32 long-name driver found and read the real BCD,
Chily resolved it, Chily mapped Microsoft's 3.4 MB signed `winload.efi`, built a
boot-application parameter block, and Microsoft code ran and returned
`STATUS_INVALID_IMAGE_FORMAT`. The remaining gap is the private
boot-application ABI (memory descriptors, BCD option list, image entry table),
which Microsoft does not document.

## What "100x faster" means here

Firmware initialization, kernel initialization, and most disk time are outside
the boot manager/OS loader; no loader can remove them. What is measurable is
the loader's own work. Measured on this machine, release build:

| Measurement | Value |
|---|---|
| BCD hive parse + default-entry resolution (49 KiB BCD) | ~1.1 us |
| PE header parse, winload.efi (3.4 MB) | ~78 ns |
| Map + relocate ntoskrnl.exe (20 MiB image) | ~5.3 ms |
| SYSTEM load order, 814 services -> 52 boot entries | ~1.0 ms |

For reference, a naive UTF-16 byte scan for one GUID in the BCD takes ~15 us,
about 13x longer than Chily's full parse+resolve of the same file. The
independent benchmark lives in `crates/chily-bench/tests/independent.rs`
(`cargo test -p chily-bench --release --test independent -- --nocapture`).

These are loader-logic numbers only. No end-to-end boot-time claim is made, and
none should be made until a full Windows installation boots through Chily.

## Testing

- `cargo test -p chily-core` - 28 tests: hive round-trip and malformed input,
  BCD elements, device descriptors, PE parse/map against real Windows binaries,
  load-order semantics, and regressions on the live hives in `testdata/`.
- `diff-harness` - runs Chily's ordering engine and the reference
  `nt-load-order` crate on the same SYSTEM hive and diffs the sequences.
- `vm/run-vm-test.ps1` - boots `chily-boot.efi` under QEMU/edk2 with a real BCD
  and Microsoft winload.

## Layout

```
chily/
  crates/chily-core/   no_std boot-chain logic + tests
  crates/chily-boot/   UEFI boot manager (lib + bin)
  crates/chily-bench/  benchmark harness and independent benchmarks
  diff-harness/        differential test vs nt-load-order
  testdata/            live BCD/SYSTEM hives captured from this machine
  vm/                  QEMU ESP image and VM test script
```
