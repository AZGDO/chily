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

## Kernel debugging state (December 2026)

### Fixed: x64 ABI stack alignment at kernel entry
The kernel faulted on `movaps xmm0, [rsp+0x20]` because the handoff jumped
with a page-aligned stack. The x64 ABI requires `rsp % 16 == 8` at function
entry. Fixed in a3a9999 with `sub rsp, 8` before the jump. Validated: the
kernel now runs deep into phase-0 initialization, installs its own IDT, and
handles its own faults at CPL0 with Windows selectors.

### Open: kernel indirect jump into low-memory data
After hundreds of thousands of correct instructions, the kernel performs an
indirect jump to physical 0x80201a in low memory. QEMU monitor inspection
shows that memory contains page-table-entry-like data (0xe3 flag bytes), not
code — byte 0x60 at the fault IP is invalid in long mode, producing v=06.
Registers at the fault: most GPRs zeroed or 0xffffffff, R10 pointing into the
kernel image's INIT region (0xfffff80800b09010). The kernel's own exception
handling then enters a nested int3/page-fault cascade (CR2=0x7fffffff0000)
with ever-shrinking stack — consistent with corrupted handoff state rather
than a simple missing-memory problem.

Prime suspects:
1. KLDR_DATA_TABLE_ENTRY physical load address fields are inferred, not ABI-
   validated; the kernel may compute physical aliases of its own image from
   them.
2. Loader extension fields not yet populated: ACPI/HW configuration tree,
   boot driver list, API set schema, disk signatures, drvdb/errata.
3. The kernel may expect its image at a specific low physical placement.

### Validated benchmark (fixed build, 3 runs)
power-on → kernel-handoff: min 2.611s mean 2.647s
loader stage (BdsDxe bootstart → handoff): min 0.609s mean 0.612s
Independent re-validation measured best-case loader stage 0.484s; timing is
host-load sensitive. ~2.0s of power-on time is edk2 firmware before any boot
code. No Microsoft-chain baseline measurement exists yet.


## Import resolution breakthrough (December 2026, commit ccb4719)

gdbstub breakpoints proved the v=06 invalid-opcode at physical 0x80201a was
the kernel's first BOOTVID.dll call through an unresolved IAT slot:
ntoskrnl imports BOOTVID (IAT at image offset 0x134000), PSHED, kdcom and
67 API-set contracts beyond hal.dll. IAT entries in the raw file hold bare
hint/name RVAs (e.g. 0x135922), so unresolved slots send execution into low
memory. bootvid/pshed/kdcom now load and all core-module imports cross-bind.

After the fix, the v=06 is gone: the kernel passes the BOOTVID call and
reaches a controlled kernel bugcheck instead � v=0e page fault probes at
CR2=0x7fffffff0000 interleaved with int3 debugger breaks at 0xfffff8080043a4c0,
the kernel's own exception cascade in the absence of a debugger/crashdump
path. The remaining bugcheck trigger is the next investigation target;
67 ext-ms-win-ntos-* API-set imports await the API set schema implementation.

Gotcha worth remembering: `-p chily-boot` alone does not reliably relink the
.efi � use `cargo build -p chily-boot --bin chily-boot --target x86_64-unknown-uefi --release`.

## Bugcheck-cascade analysis notes for continuation (December 2026)

gdbstub breakpoint at the first int3 (0xfffff8080043a4c0) captures:
- rcx=4 at the int3; return chain 0xfffff80800557172 <- 0x557230 <- 0x556d30
  (all in the same kernel .text region around image offsets 0x556-0x557xxx)
- STATUS_UNSUCCESSFUL (0xffffffffc0000001) present on the stack at rsp+0x20
- a near-PCR value 0xfffff80000000004 at rsp+0x38

Static disassembly (vm/ntoskrnl-analysis.exe is the extracted reference kernel;
do NOT commit it) around 0x556c00 shows the kernel passing small constants
(4, 0x63, 0x20000) in ecx to a common subroutine before reaching the int3 —
consistent with an initialization failure path. The kernel INIT code at the
end of the image is where boot-time failures funnel into KeBugCheck early
processing.

Next concrete steps:
1. Disassemble the exact callers at 0x557172/0x557230/0x556d30 (objdump or
   capstone on vm/ntoskrnl-analysis.exe) to name the failing operation.
2. The ext-ms-win-ntos-* unresolved imports (67) are prime suspects if the
   failing init calls one of them: implement the API set schema parser
   (apisetschema.dll in System32 - schema v6 for Win11) and bind contracts to
   host modules per quibble's apiset.cpp.
3. Boot-driver list population (SYSTEM hive ControlSet Services start=0) is
   required regardless - the kernel cannot reach the boot device without it.
4. Working harness: qemu gdbstub (-s -S) + the Python gdb client pattern used
   in session 47d5eefcfacb475cb0a2e28aac814174; breakpoint at candidate fault
   RIPs, read registers+stack. bench/time_boot.py still validates handoff.
