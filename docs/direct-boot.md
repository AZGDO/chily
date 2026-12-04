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


## December 2026 continuation - firmware corruption root cause fixed locally

The edk2 `CR has Bad Signature` / `ExitBootServices` hang was not a Windows
kernel fault. gdbstub write-watchpoints proved Chily's 128 KiB stack-local
`final_map_buf` zeroing ran upward through live edk2 pool memory (for example
an event object at 0x3fb15098) because edk2's boot-service stack is too small
for that object. The memset hit was inside Chily at roughly image+0x13dfd,
called from the final memory-map preparation near image+0x9250. Moving the
final memory-map buffer to static BSS fixed the corruption. After the fix the
serial log reaches: `pre-cr3 ok`, runtime RIP in the Chily image,
`cr3 switched`, `gdt ok`, `idt ok`, and `calling KiSystemStartup`.

The kernel then enters ntoskrnl and ends in the previously documented early
kernel failure cascade. A live gdbstub sample after the fixed handoff showed
RIP `0xfffff8080038cf32` spinning at the kernel `eb fe` loop, with
`rsi=0x7fffffff0000` and kernel-stack frames around `0xfffff80002042xxx`.
This confirms execution inside the Windows kernel after the new page tables,
not a firmware assert/reset.

API-set mapping evidence from Windows Server 2022 `apisetschema.dll` schema
v6: ext-ms-win-fs-clfs -> clfs.sys; ntos-tm -> tm.sys; ntos-clipsp ->
clipsp.sys; ntos-kcminitcfg -> cmimcext.sys; ntos-ucode -> ntosext.sys;
ntos-werkernel -> werkernel.sys. Several other ntos contracts have empty
hosts. The kernel also directly imports CI.dll, msrpc.sys and cng.sys. These
modules are not yet loaded by Chily and are the next boot-chain implementation
step, together with boot-driver list population.

Temporary diagnostic `allocn`/`allocat` serial lines are present in
`direct.rs` and should be removed once allocation behavior is validated.


## Register-allocation handoff fix and module-loading progress

After loading the additional import-provider modules, the first triple fault
was in Chily's `enter_kernel` trampoline, not Windows: Rust allocated the
kernel entry input to rcx while the inline assembly also used rcx manually for
the loader-block pointer. The generated code overwrote the entry with the
loader block and jumped to `loader_block+8`. Pinning the ABI inputs to
r8/stack, rcx/loader-block and rdx/entry (`jmp rdx`) fixed that regression.

The direct module set now loads CI.dll, cng.sys, msrpc.sys, clfs.sys, tm.sys,
clipsp.sys, cmimcext.sys, ntosext.sys and werkernel.sys when present in the
VHD. Unresolved imports fell from 67 to 41. With both fixes the kernel again
reaches the controlled early failure cascade: repeated page-fault probes at
`0xfffff8080046eec9` with CR2 `0x00007fffffff0000`, then the spin at
`0xfffff8080038cf32` (`rsi=0x7fffffff0000`). Next work: identify the failing
kernel operation from the faulting call chain, bind/stub remaining optional
API-set contracts correctly, and implement boot-driver list population plus
loader extension hardware/ACPI/API-set fields.


Early-cascade disassembly detail: the first INT3 is a call to the kernel's
one-byte break/ret stub at image offset 0x43a4c0 with ecx=4. The call chain
is 0x557160 <- 0x556d26/0x556d2b. Immediately before that, 0x556d21 calls
0x4fe470. The faulting probes at 0x46eec9 deliberately clamp input addresses
to 0x7fffffff0000 and byte-probe them, so the page faults themselves are not
necessarily the root failure. Function 0x4fe470 invokes early initialization
subcalls including 0x3e3440(4), 0x4f6c3c, 0x337550, optionally 0x5136d8,
then 0x4fe5cc(0,0). Identifying which subcall fails is the next gdbstub step.


## 2025-12-04: Server 2022 memory descriptors and paging corruption

Microsoft symbol-server PDB access is working. `vm/enumsyms.py` enumerates
`ntkrnlmp.pdb` into `vm/ntos-symbols.txt` (about 42k symbols), making kernel
offsets directly identifiable.

With symbols, the first controlled failure was identified as bugcheck 0x5c
`HAL_INITIALIZATION_FAILED` from `HalpTimerInitSystem` stage 1 / index 18.
`HalpTimerRegister` failed with `STATUS_INSUFFICIENT_RESOURCES` because the
memory-descriptor layout was the pre-Server-2022 0x28-byte layout. Server 2022
uses a 0x30-byte `MEMORY_ALLOCATION_DESCRIPTOR` whose first qwords are a
`RTL_BALANCED_NODE` union: type at +0x18, BasePage at +0x20, PageCount at
+0x28. `memory.rs` was updated accordingly.

After that fix the boot progressed to bugcheck 0xa
`IRQL_NOT_LESS_OR_EQUAL`, parameter 1 `0xffffe07fffffe000`, inside the
`HalpTimerRegister` -> `HalpAllocPhysicalMemory` -> `HalpMap` ->
`HalpMmGetPteAddressSafe` path. The handoff self-map entry is correct before
`ExitBootServices` (for example PML4 `0x3d649000`, entry `0x3d649003`), but at
the bugcheck CR3 is still that same PML4 and its self-map entry is zero. The
PML4 page itself is still represented in the MDL as LoaderMemoryData, so this
is not obviously a free-list reuse. Hardware watchpoint work on
`pml4+0x1ed*8` showed repeated pre-kernel writes/poisoning patterns and needs
to be continued to identify the exact clearing write. This is the next
decisive debugging step.

Watchpoint update: the self-map clearing write is in kernel `MiRebaseDynamicRelocationRegions+0xe5` (rip image offset 0xaccc15), writing zero through recursive address 0xfffff6fb7dbedf68 with rcx pointing at that address. This is legitimate Windows memory-manager rebase/paging initialization, not firmware corruption. Next: implement the paging layout/loader metadata it expects rather than treating the clear as random corruption.

MiRebaseDynamicRelocationRegions around self-map write:
0xaccb90 shr eax, 0x27
0xaccb93 movabs rdx, 0xfffff6fb7dbedf68
0xaccb9d and eax, 0x1ff
0xaccba2 xor edi, edi
0xaccba4 lea r14, [rcx + rax*8]
0xaccba8 cmp r14, rdx
0xaccbab je 0xaccc27
0xaccbad mov rcx, rdx
0xaccbb0 call 0x2a1ff0
0xaccbb5 mov rcx, r14
0xaccbb8 mov rbx, rax
0xaccbbb mov r12d, edi
0xaccbbe call 0x2a2060
0xaccbc3 movabs rdx, 0x8000000000000000
0xaccbcd test eax, eax
0xaccbcf jne 0xb0f026
0xaccbd5 mov qword ptr [r14], rbx
0xaccbd8 test r12d, r12d
0xaccbdb jne 0xb0f078
0xaccbe1 test dword ptr [rip + 0x244bd5], 0x200000
0xaccbeb jne 0xaccc1e
0xaccbed mov rbx, qword ptr [rip - 0xaadd6c]
0xaccbf4 movabs r12, 0xfffff6fb7dbedf68
0xaccbfe mov rcx, r12
0xaccc01 mov r14d, edi
0xaccc04 call 0x2a2060
0xaccc09 test eax, eax
0xaccc0b jne 0xb0f089
0xaccc11 mov qword ptr [r12], rbx
0xaccc15 test r14d, r14d
0xaccc18 jne 0xb0f0e5
0xaccc1e mov dl, 1
0xaccc20 xor ecx, ecx
0xaccc22 call 0x3c2470
0xaccc27 mov rbx, rsi
0xaccc2a mov r14d, 0x27
0xaccc30 movabs r12, 0x7ffffffff8
0xaccc3a mov edx, dword ptr [rbp + 0x40]
0xaccc3d mov r9, rbx
0xaccc40 mov rcx, qword ptr [rbp + 0x30]
0xaccc44 mov r8, r15
0xaccc47 call 0xaccd08
0xaccc4c mov rcx, r14


## Server 2022 progression past loader validation

- `ExpValidateLoader` requires LPB size 0x170, extension size 0xec8, and extension MajorRelease 0x0a00000a at +0xba8.
- Loader must rewrite each PE load-config SecurityCookie after relocation; all-zero or linker-default cookie causes bugcheck 0x139/6.
- FirmwareInformation requires EFI runtime pointer at LPB +0x118, successful status at +0x120, zero missed mappings at +0x124, FirmwareResourceList at +0x128.
- Configuration tree must expose ACPI BIOS RSDT/XSDT physical address. Current bugcheck is ACPI_BIOS_ERROR 0xa5/0x1000a (RSDP/XSDT not found), meaning config-tree shape or RSDP handoff remains wrong.

## Exact checkpoint before ACPI_BIOS_ERROR investigation

Current reproducible state: Chily exits UEFI, enters KiSystemStartup, passes ExpValidateLoader, initializes enough HAL firmware/interrupt setup to load or invoke ACPI, then bugchecks `0xa5 ACPI_BIOS_ERROR`, params `0x1000a,0,0,0` = RSDP/XSDT not found.

Fixes just made and validated:
- LOADER_PARAMETER_BLOCK size must be 0x170 (Server 2022), not 0x160.
- LOADER_PARAMETER_EXTENSION size must be 0xec8, MajorRelease at extension+0xba8 must be 0x0a00000a.
- `/GS` SecurityCookie must be randomized after PE relocation. Read load-config directory index 10, qword at +0x58; if relocated (`>= target va`) subtract target VA, otherwise subtract preferred image base; write nonzero top16-zero cookie. This fixed 0x139/6.
- FirmwareInformation natural layout: LPB+0x108 flags bit0 EFI, +0x110 firmware revision, +0x118 VirtualEfiRuntimeServices, +0x120 SetVirtualAddressMapStatus, +0x124 MissedMappingsCount, +0x128 self-linked FirmwareResourceList. Chily now populates these. This fixed 0x5c/0x5000.
- MDL backward-link computation corrected from descriptor stride 0x28 to 0x30.
- Added `init_config_tree` in direct.rs. It allocates one page after loader store, builds root CCD and ACPI BIOS child, and stores root at LPB+0xb0. Runtime memory inspection showed apparently correct layout:
  - root child at CCD+8 points to ACPI child
  - root class/type at +0x18/+0x1c = SystemClass 0 / MaximumType 41
  - ACPI child parent points root, class/type = AdapterClass 3 / MultiFunctionAdapter 12
  - identifier ptr at child+0x38 -> `ACPI BIOS\0`
  - configdata ptr at child+0x40 -> child+0x58
  - resource list at child+0x58: version/revision 0, count 1, descriptor type 5, DeviceSpecific DataSize 16
  - ACPI_BIOS_MULTI_NODE begins at resource+24: first qword table physical, second qword count 0
- The original table value was XSDT physical 0x3fe640e8. ACPI_BIOS_ERROR persisted. Experimental change now uses RSDP physical itself (`let table = rsdp`) but bugcheck remains identical, so tree shape/traversal/resource format/memory type is still wrong or modern kernel expects something else.
- Do not forget `w64(root_pa + 0x18, acpi_va)` is a temporary stray write in init_config_tree immediately overwritten by class/type writes; it is harmless but should be removed.
- Current useful test harness: build release, copy BOOTX64.EFI, launch QEMU gdbstub, software breakpoint `fffff80800430100` (KeBugCheckEx) and print rcx/rdx/r8/r9.
- Serial runtime-services line example: phys 0x3fcd3b98 virt 0xfffff800002b6b98.
- Loader store VA example: 0xfffff800024b8000; config tree VA example 0xfffff80002856000.

Next investigation direction:
1. Disassemble Server 2022 `HalpAcpiFindRsdp` / `HalpAcpiTableCacheInit` precisely (symbols available in vm/ntos-symbols.txt) and determine how it searches ConfigurationRoot and validates ACPI_BIOS_MULTI_NODE.
2. Check whether Count=0 E820 entries is rejected; Quibble FIXME uses 0 but modern Windows may expect entries.
3. Check correct physical table semantics: RSDP vs RSDT vs XSDT.
4. Check whether resource list sizing/packing differs on x64 Server 2022.
5. Consider the ACPI memory ranges need type LoaderFirmwarePermanent or special memory and identity mapping.
Disassembly breakthrough: Server2022 HalpAcpiFindRsdp reads ACPI child configdata as CM_PARTIAL_RESOURCE_LIST whose x64 size is 0x1c, not 0x18. CM_PARTIAL_RESOURCE_DESCRIPTOR is 20 bytes because Interrupt union is 16 bytes. It copies NodeData from configdata+0x1c and reads Count at configdata+0x24. Thus initial config tree placed ACPI_BIOS_MULTI_NODE 4 bytes too early. Fixed resource lengths root 42, ACPI 44 and node payloads shifted from +0x18 to +0x1c.
Further exact HalpAcpiFindRsdp notes: it finds AdapterClass=3/MultiFunctionAdapter=12, compares Identifier string `ACPI BIOS`, then rsi=ConfigurationData. It reads count dword at rsi+0x24, allocates count*24+16 bytes, copies from rsi+0x1c. Therefore node layout starts with RSDT/XSDT qword at +0x1c and Count qword at +0x24. The function itself does not obviously reject count zero. Persisting 0xa5/0x1000a may occur later when cached RSDT/XSDT is absent/invalid, not necessarily because configuration-node lookup failed.

## Post-ACPI-node checkpoint

After shifting ACPI_BIOS_MULTI_NODE to resource+0x1c and using the RSDT physical address (`*(u32*)(rsdp+16)`), the boot no longer hit KeBugCheckEx within the 20s harness window. QEMU instead terminated after a nested page fault/double fault. qemu-int tail: RIP `fffff808002a1ff0` = `MI_READ_PTE_LOCK_FREE`, CR2 `fffff800024cf0e0` inside the handoff IDT page (`IDT base fffff800024cf000`), CR3 0x3d649000, GS/PCR fffff800024c0000, GDT fffff800024cc000, TR fffff800024cc400. `check_exception old: 0x8 (DBLE) new 0xe (PAGE)`. This indicates the original ACPI_BIOS_ERROR is bypassed or changed, but early memory-management page-table manipulation now invalidates or fails around the IDT/PCR/self-map. Investigate first `v=0e` in qemu-int.log, not only the tail, and correlate whether kernel removed/overwrote the loader-created high-memory mappings when rebasing the dynamic PTE self-map or creating HAL temporary mappings.
Root cause found for post-ACPI nested fault: first CR2 was ffffe0f07e020000. Its top two PTE indices are 0x1c1,0x1c1, so Server2022 dynamic self-map recursive slot is PML4 index 0x1c1 in this boot, not only 0x1c0. Added recursive root alias at PML4 0x1c1 in addition to 0x1c0.
After adding 0x1c1 alias, next run still nested-faulted but CR2 changed to ffffe170781f0000. Decode indices [pml4,pdpt,pd,pt]=[0x1c2,0x1c1,0x1c0,0x1f0]. This indicates dynamic self-map placement is randomized/changing per boot, not a fixed 0x1c0/0x1c1. Hardcoding aliases is insufficient. Next step: reverse MiRebaseDynamicRelocationRegions and MiInitializeDynamicBITMAP/self-map selection. Determine which PML4 slot Windows expects the loader to reserve or how entropy controls slot. Do not blindly alias all high slots because kernel high memory uses 0x1f0.
Dynamic selfmap detailed evidence: at MiRebase+write-done, rsi=PTE base ffffe10000000000 (dynamic PML4 slot 0x1c2). Physical PML4[0x1c2]=0x3d649023 and legacy 0x1ed was cleared. Despite this, first fault is MI_READ_PTE_LOCK_FREE reading rcx/rbx=ffffe170781f0000. Inverting PTE_BASE+(va>>9) gives target VA approximately ffffe0f03e000000, whose PML4 slot is 0x1c1. Fault registers: rdx=ffffe170b85c27f8, rsi=0x3d649, r14=ffffe170781f0ff8, r13=0xffffffffff, prior/caller RIP 0x26ed5a. This is not simply the missing root recursive slot; Windows writes that correctly. Likely missing dynamic-region page-table hierarchy or incorrect loader page-table/memory map layout.
Correction: pre-seeding PML4 0x1c0/0x1c1 as recursive aliases was wrong. MiRebaseDynamicRelocationRegions itself copies the legacy self-map PTE into the newly assigned dynamic slot. Those slots are dynamically assigned top-level VA regions; loader aliases collide with Windows' own dynamic layout and caused recursive walks into the wrong tables. Remove them; retain only canonical legacy self-map 0x1ed.
After removing bogus dynamic aliases, boot progressed to bugcheck 0x196 LOADER_ROLLBACK_DETECTED with params loader security version 1, OS security version 2. LPB+0xc OsLoaderSecurityVersion must be 2 for Server 2022; fixed.
Bugcheck 0x7e/c0000005 faulted at INIT+0xb1cb36 with rbx=0, CR2=0x30. Register state showed rsi=extension+0xa28. Server 2022 uses the Windows 11 loader-extension layout: +0xa18 HalExtensionModuleList, +0xa28 PrmUpdateModuleList, +0xa38 PrmFirmwareModuleList. Only +0xa18 was initialized; PRM list heads were zero. Initialize both as empty circular lists.
Post-PRM progress reached no bugcheck but CPU spun in ntoskrnl export/import thunk 0x3e91f0 (TmInitSystem). Runtime bytes showed mov r10,[IAT]; jmp -12 because the IAT pointed back to the kernel thunk itself. Cause: resolve_all satisfied every import from the first exporting provider, including the importing image itself. Kernel exports such as TmInitSystem are forwarding/import thunks whose real implementation is in tm.sys. Skip self as a provider in resolve_all.
Next fault was 0x1e/c0000005 executing hal.dll export padding at hal+0x4737 during CI.dll/SepInitializeCodeIntegrity. Root cause: Server 2022 hal.dll exports are PE forwarder strings to ntoskrnl, but export resolution treated forwarder-string RVAs as code addresses. Implement forwarded-export resolution, targeting the kernel provider image.
CURRENT STATE 2026-12-04: continue direct Windows boot debugging. Do not stop. Latest fixes committed only locally in working tree (not git commit): removed bad dynamic PML4 aliases 0x1c0/0x1c1; LPB+0xc OsLoaderSecurityVersion=2; initialized Server2022/Win11 extension PRM list heads ext+0xa28/+0xa38; resolve_all skips self provider and handles hal.dll PE forwarder exports crudely by resolving forwarded names against largest provider (kernel). Latest result: bugcheck 0x65 MEMORY1_INITIALIZATION_FAILED params (rcx=0x65, rdx=0, r8=1, r9=4). This happens much later, after CI.dll/SepInitializeCodeIntegrity path progressed. Before that: 0x1e was caused by hal.dll exports being forwarder strings treated as code. Investigate 0x65 exact call site: breakpoint KeBugCheckEx rva 0x430100; prior gdb read of bugcheck stack failed E14. May need use monitor or better gdb. Candidate causes: memory descriptor list types/count/zero page/low-memory reservation/PFN ranges. Runtime facts: LPB store VA fffff800024b8000; extension starts store+0x200; kernel base fffff80800000000, size 0x1047000; hal base 1047000 size 0x6000; CI base 1081000 size e9000. Build command cargo build -p chily-boot --bin chily-boot --target x86_64-unknown-uefi --release; copy to vm/esp/EFI/BOOT/BOOTX64.EFI. QEMU command in shell history. docs/direct-boot.md has detailed running notes.
Bugcheck 0x65 root-caused by checkpointing MiInitSystem: MiSectionInitialization, MiCreateEnclaveRegions and MiInitializeMemoryEvents succeed; MiInitializeApiSets returns 0xc00000f2. It reads ApiSetSchema pointer at extension+0xaa0 and size at +0xaa8, creates a section and memmoves the schema. Chily left them zero. Quibble apiset.cpp shows winload extracts the raw .apiset section from apisetschema.dll, copies it into pages typed LoaderSystemBlock, and passes schema VA/size in the extension. Implement that; Server 2022 ApiSetSchemaExtensions is +0xab0.
After API-set schema loading, memory-manager phase 1 completes. Next bugcheck 0x32 PHASE1_INITIALIZATION_FAILED status c0000225 subtype 8 was traced to EmInitSystem. Cause: extension DrvDBImage/DrvDBSize were zero. Quibble loads Windows\AppPatch\drvmain.sdb as LoaderRegistryData and passes VA/size at extension +0x50/+0x58. Implement that.
EmInitSystem still failed after drvmain.sdb because disassembly shows it actually parses extension +0x18/+0x20: EmInfFileImage/EmInfFileSize. Quibble reads the INF name from SYSTEM Control\Errata InfName (normally inf\errata.inf), loads it as LoaderRegistryData, and passes those fields. DrvDBImage at +0x50 is separate. Implement errata.inf loading.
Bugcheck 0x13d subtype 0xa was traced into the kernel boot-image hashing/validation logic. r9=5 was the tm.sys PAGE section index and r8 was inside tm.sys; bytes matched the file, so corruption was ruled out. The loader incorrectly marked extra boot-driver images as LoaderSystemCode instead of LoaderBootDriver, causing them to be validated/classified as kernel/HAL code. Correct memory type implemented.
Adding KLDR_DATA_TABLE_ENTRY records for all hand-loaded boot images and linking them into LoadOrderListHead eliminated the 0x13d PatchGuard critical initialization failure. Boot now reaches device/driver initialization and bugchecks 0x7b INACCESSIBLE_BOOT_DEVICE with status 0xc0000034, proving kernel phase progression but missing boot-device/ARC storage contract.
Added an initial QEMU-focused boot-driver set: dependency library drivers plus ACPI/PCI/storage stack modules, LoadOrder entries, and BOOT_DRIVER_LIST_ENTRY records linked into LPB+0x30. First run did not hit KeBugCheckEx within 25s; import resolution still reports 23 unresolved. Needs live-state diagnosis and proper registry-driven generalization.

Boot-driver list did not by itself fix 0x7b. PnpBootDeviceWait timeout still ends status 0xc0000034. RDX is UNICODE_STRING; inspect next.

RDX decoded to \ArcName\multi(0)disk(0)rdisk(0)partition(4). Chily hardcoded partition(4), but the test VHD has a single Windows partition; corrected ARC boot/HAL device strings to partition(1).
Retest with partition(1) still ends in 0x7b/c0000034 after the PNP boot-device wait. Thus the ARC partition correction is necessary but insufficient: no storage device is being enumerated/linked yet. Next areas: ARC disk/controller hardware tree, exact QEMU disk topology (rdisk index/interface), storage boot-driver initialization and unresolved imports.

## Full graphical boot validation (December 2026)

Chily now boots the reference Windows Server 2022 volume directly into an
interactive graphical desktop without bootmgfw/winload. Validated evidence in
this debugging cycle includes:

- graphical logon and secure-attention UI at 1280x800 through the GOP
  BOOT_GRAPHICS_CONTEXT v5 handoff;
- correct desktop wallpaper, taskbar, shell icons, window frames, and system
  tray (`vm/screen19.png`, `vm/screen24.png`);
- keyboard input, Ctrl+Alt+Del secure attention, and Task Manager running as a
  normal interactive window (`vm/screen27.png`);
- correct wall-clock date/time after implementing loader-extension
  SystemTime/TimeStampAtSystemTimeRead and the DbgRtcBootTime flag;
- boot-time font handoff after fixing the corrupted `arial.ttf` path.

Important ABI fixes in this cycle: firmware time is converted to FILETIME at
extension +0xa48 with the rdtsc timestamp at +0xa50; InternalBootFlags is at
+0xa60. An earlier write to +0xa40 was both the wrong flag offset and a list
corruption. BOOT_GRAPHICS_CONTEXT is zeroed, version 5, and references mapped
framebuffer/font memory.

Remaining validation work: complete AppX/Start-menu repair verification after
restoring correct ACLs and resetting profiles created while time was zero;
run repeatable warm-boot wall-clock benchmarks and publish the Microsoft-chain
baseline beside Chily's kernel-handoff benchmark.

## Final SMP benchmark and optimization checkpoint (2026-12-04)

The benchmark reference image was cleaned of nonstandard host artifacts (cloudbase-init, OpenSSH, UltraVNC, Docker/WSL startup services, Docker Desktop/Azure Arc run entries, Devin/activation startup tasks). Standard Windows services and shell components were left enabled. Both chains then used identical QEMU hardware: q35, TCG, two vCPUs, 4 GiB RAM, the same virtio-boot VHD in snapshot mode, e1000 networking, edk2 firmware, and no input injection.

Repeatable desktop-detection results, two runs each:

- Chily: 111.635 s and 111.638 s; mean 111.637 s.
- Microsoft chain: 128.387 s and 139.414 s; mean 133.901 s.
- Measured end-to-end speedup: 1.199x.
- Chily kernel handoff: 4.032 s and 4.243 s after QEMU start; internal loader execution 2.117 s and 2.318 s after the firmware started Chily.
- Microsoft chain first high-canonical kernel RIP probe: 8.212 s after QEMU start. This is an upper bound because gdb stop/resume polling perturbs execution.

Optimizations in this checkpoint: verbose UART logging is compile-time disabled while retaining milestone markers, formatting is skipped when verbose logging is disabled, file allocations are no longer zero-filled before being fully overwritten by NTFS/ESP reads, and the benchmark uses two vCPUs. These changes reduced Chily internal loader time from about 3.9 s to 2.1-2.3 s and made two consecutive boots highly repeatable.

The same measurements falsify a 100x end-to-end claim. Windows kernel initialization, service startup, logon, shell startup, and device initialization dominate the boot. Only about 2.2 s of the 111.6 s Chily boot is inside the OS loader. Even if the loader cost were reduced to zero, the end-to-end boot would change by only about 2%. A 100x end-to-end claim would require either a multi-hour Microsoft baseline or a complete Windows boot in about 1.3 s on identical functionality/hardware. Neither is technically supported by the measured boot chain. The honest substantiated improvement is approximately 1.2x end-to-end, 2.0x firmware-to-kernel handoff, and roughly 2.8x in internal loader-stage execution.

The full graphical boot chain itself is implemented and repeatable: direct NTFS reads, kernel/HAL/boot-driver loading, import binding, loader block/extension, memory descriptors, ACPI/config tree, runtime-services virtualization, time handoff, boot graphics, multiprocessor kernel startup, service/logon startup, DWM/Explorer desktop, correct clock, keyboard input, Run dialog, administrative cmd.exe, and Task Manager. Evidence captures: vm/bench-chily1.png, vm/bench-chily2.png, vm/bench-std1.png, vm/bench-std2.png; machine-readable results: vm/boot-benchmark.json.

## Network boot-driver parity fix (2026-12-04)

Functional validation exposed a remaining direct-boot defect: the Intel PRO/1000 device and `e1g60` driver were present and `tcpip` eventually ran, but the adapter had no IPv4 binding and `wfplwfs` was stopped. Registry inspection showed `Tcpip`, `KSecPkg`, and `WFPLWFS` are Start=0 boot-start drivers, while the Chily handoff omitted them. Adding them initially caused `UNEXPECTED_KERNEL_MODE_TRAP`; dependency inspection then showed `tcpip.sys` and `wfplwfs.sys` both import `fwpkclnt.sys`, which also had to be preloaded as a dependency-only image. The final handoff loads `fwpkclnt.sys` plus boot-start `ksecpkg.sys`, `tcpip.sys`, and `wfplwfs.sys` in ServiceGroupOrder order.

The fixed build boots to a graphical desktop. The explorer/startup dialogs still appear, but the later Microsoft-chain control shows they are image artifacts rather than Chily regressions. Network evidence shows Ethernet 3 / Intel PRO/1000 MT Network Connection Up at 1 Gbps, DHCP IPv4 10.0.2.15/24, gateway 10.0.2.2, DNS server 10.0.2.3, `tcpip` RUNNING, `wfplwfs` RUNNING, successful ping replies from the gateway, and successful external DNS resolution for example.com. Evidence: vm/fixed-ipconfig-ipv4.png, vm/fixed-network-services-ping.png, vm/fixed-network-dns.png, vm/fixed-clean-desktop.png.

## Cross-chain functionality control (2026-12-04)

The same VHD was booted through the Microsoft boot chain as a control. Explorer `Unknown Hard Error`, Shutdown Event Tracker, and broken Start-menu behavior reproduce in the Microsoft chain too, so those are copied-image/profile artifacts rather than Chily boot-chain regressions. Standard-boot networking receives the same QEMU DHCP address as fixed Chily.

An initial interactive result suggested mouse button input might be Chily-specific, but that inference was wrong. A dedicated WinForms test (`vm/MouseTest.cs`, copied to the VHD as `C:\MouseTest.exe`) proved low-level mouse movement and full button press/release reach ordinary application windows in both chains. Chily finished with moves=63 downs=1 ups=1 clicks=1; Microsoft finished with moves=91 downs=1 ups=1 clicks=1. Thus remaining Start/Recycle Bin/modal-click issues are higher-level shell/windowing artifacts shared with the damaged reference image, not loss of mouse-button delivery. Evidence: vm/mousetest-chily.png, vm/mousetest-std.png, vm/std-control-explorer-hard-error.png, vm/std-control-ipconfig-dhcp.png.

## Final network-complete benchmark (supersedes earlier pre-network numbers)

After adding the network boot drivers and dependency, two clean serial benchmark boots measured desktop at 111.625 s and 100.721 s (mean 106.173 s). The same Microsoft baseline remained 128.387 s and 139.414 s (mean 133.901 s). Final measured end-to-end speedup is therefore 1.261x. Chily kernel handoff was 3.730/4.045 s (mean 3.887 s); internal loader execution was 2.017/2.320 s (mean 2.168 s). Against the Microsoft first-kernel-RIP upper-bound probe at 8.212 s, handoff speedup is about 2.11x and estimated internal loader-stage speedup about 2.91x. These are the authoritative numbers in vm/boot-benchmark.json. They still falsify 100x end-to-end for the reasons above: the loader is only about 2% of total boot time.

Boot-time optimization audit (2026-12-04)
- Visual phase profile before repair: Chily logon 63.1s/desktop 127.8s; Microsoft logon 89.0s/desktop 145.2s. Post-logon shell initialization, not loader code, dominates both chains.
- Loader TSC profile showed extra boot-file reads dominating; about 60% was repeated NTFS directory-index scanning and about 40% data reads. PE mapping/import binding was minor after export binary search.
- Optimizations validated: binary PE export lookup, removal of unconditional 11MiB kernel FNV debug hash, and persistent NTFS directory-entry caching. Final clean handoff median was about 1.82-1.91s loader time versus about 2.17s before; full desktop boot validated at 111.63s.
- Aggressive hardware-driver pruning was tested but caused an immediate post-handoff reset and was reverted; functionality parity takes priority.
- The missing Users\Administrator profile in the copied reference image was restored from Users\Default. This removes the Explorer hard-error artifact in the validated Chily boot but did not materially reduce wall-clock boot time.

Post-repair control note: after restoring the missing profile directory, a Microsoft-chain control remained in Personalized Settings beyond ten minutes and was terminated. This is further evidence that shell/user-mode initialization in the reference image, not loader code, is the dominant and unpredictable residual cost.
