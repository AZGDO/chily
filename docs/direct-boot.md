# Chily direct Windows kernel boot

Chily is a Rust-native replacement for the Windows boot chain. Instead of
running Microsoft `bootmgfw.efi` + `winload.efi`, the UEFI application in
`crates/chily-boot` performs the Windows loader role itself:

1. Read-only NTFS implementation (`crates/chily-core/src/ntfs.rs`) parses the
   boot sector, `$MFT` mapping pairs, update-sequence fixups and `$I30`
   indexes, and reads files straight off the Windows system volume through
   UEFI BlockIo.
2. PE32+ loader (`crates/chily-core/src/pe.rs`) maps `ntoskrnl.exe` and
   `hal.dll` at their Windows high-memory virtual addresses, applies
   relocations, and resolves the kernel<->HAL import pair through the export
   tables. Position-independent images without a relocation table (hal.dll)
   are supported.
3. The loader reads the SYSTEM hive and NLS code pages, allocates the loader
   parameter block/extension, KPCR, KTSS, GDT/IDT, kernel boot stack and IST
   stacks, user shared data page, and builds KLDR_DATA_TABLE_ENTRY records for
   kernel and HAL.
4. `crates/chily-boot/src/memory.rs` constructs x86-64 page tables with the
   Windows self-map at `0xfffff68000000000`, a 2 MiB large-page identity map,
   high-memory mappings for every handoff object, and the Windows
   memory-descriptor list.
5. After `ExitBootServices` the loader switches CR3, installs the Windows
   GDT/IDT/TSS, masks the legacy PIC, enables EFER.SCE and jumps to
   `KiSystemStartup` with `rcx` = loader parameter block, exactly like
   `winload.efi` does.

## Measured state

The handoff is reached and the Windows kernel executes its own early
initialization (verified through QEMU `-d int` CPU exception traces: CPL0
execution at `0xfffff808...` inside ntoskrnl with the Windows GDT selectors
0x10/0x18 and the kernel PCR in GS). The kernel currently stops at a general
protection fault inside early kernel initialization while it processes loader
handoff data; this is the same class of failure the reference open-source
implementation (Quibble) exhibits on this Windows build. Remaining work to
reach the desktop is tracked in the PR: boot-driver loading from the SYSTEM
hive load-order, the API set schema, the ACPI hardware configuration tree,
disk signature list and EFI runtime virtual address mapping.

## Bug hunt notes (for future work)

- edk2 executes UEFI boot applications at their PE preferred-base linear
  addresses; the handoff page tables must map that window or the first
  instruction fetch after the CR3 switch faults.
- The memory-descriptor iteration must snapshot the list because page-table
  allocations insert into the same sorted array.
- edk2 leaves the legacy PIC timer running; it must be masked before entering
  the kernel because the handoff IDT is empty by design.

## Benchmarks

`bench/time_boot.py` measures host wall-clock from firmware power-on to the
final `KiSystemStartup` handoff marker on the serial log. Run it after
copying a release build of `chily-boot.efi` onto the reference ESP.
