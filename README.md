# Project Chily

A native Rust (`no_std`) UEFI Windows boot chain. Chily reads the Windows
NTFS boot volume directly, loads `ntoskrnl.exe`, `hal.dll`, the SYSTEM hive,
NLS data, boot graphics fonts, boot drivers, and builds the complete x64
Windows loader handoff without using `winload.efi`.

## Status

Chily boots Windows Server 2022/Windows 11 x64 to an interactive graphical
desktop in QEMU/edk2. Validated functionality includes graphical boot display,
DWM/Win32k windowing, logon/session startup, Explorer/taskbar, keyboard input,
Run dialog, administrative `cmd.exe`, Task Manager, correct wall-clock time,
low-level mouse movement/button input,
storage, multiprocessor boot (`-smp 2`), and networking. The e1000/Intel PRO/1000 adapter is Up at 1 Gbps, receives DHCP IPv4 `10.0.2.15`, `tcpip`/`wfplwfs` are running, gateway ping succeeds, and DNS resolves external names.

The direct handoff implements the loader parameter block/extension, memory
descriptor list, kernel/HAL/boot-driver image entries, import resolution,
registry/NLS handoff, ACPI configuration tree, UEFI runtime-service virtual
mapping, KPCR/IDT/GDT/TSS/kernel stacks, firmware time, and version-5 boot
graphics context. Boot-start network drivers `ksecpkg.sys`, `tcpip.sys`, and
`wfplwfs.sys` plus their recursive dependency `fwpkclnt.sys` are loaded in
the same handoff.

Residual Explorer/Startup/Start-menu defects in the reference image were also
reproduced through Microsoft's own boot chain on the same VHD, so they are
copied-image/profile artifacts rather than Chily regressions. A dedicated
WinForms mouse test proves low-level mouse movement and click delivery in both
chains.

## Benchmark evidence

`bench/boot_wall_benchmark.py` measures host wall-clock time from QEMU process
start to a detected interactive desktop. Both boot chains use the same VHD,
firmware, machine, memory, two vCPUs, devices, and `-snapshot`; two runs each:

| Boot chain | Desktop runs | Mean |
|---|---:|---:|
| Chily direct boot | 111.625 s, 100.721 s | **106.173 s** |
| Microsoft boot chain | 128.387 s, 139.414 s | **133.901 s** |

End-to-end speedup: **1.26x**. The Chily runs use the final network-complete
build. Chily kernel-handoff times were 3.730 s and 4.045 s from QEMU start;
internal Chily loader execution was 2.017 s and 2.320 s after firmware
launched it. A QEMU gdbstub probe of the Microsoft chain observed first kernel
execution at 8.212 s (an upper bound because gdb polling perturbs execution),
so the firmware-to-kernel handoff is about **2.11x** faster and the internal
loader-stage improvement is approximately **2.91x**.

These measurements are in `vm/boot-benchmark.json`; desktop captures are
`vm/bench-chily*.png` and `vm/bench-std*.png`.

### Why 100x end-to-end is not a valid loader claim

The benchmark itself falsifies a 100x end-to-end claim: Windows kernel and
user-mode initialization dominate the boot. Chily reaches the desktop in
106.2 s, but only 3.9 s of that is firmware+loader handoff and only 2.2 s is
inside Chily's loader. Even deleting the entire loader cost would change the
end-to-end time by about 2%, not 100x. A 100x end-to-end result would require
either a multi-hour Microsoft boot for comparison or a ~1.3 s complete Windows
kernel/service/logon boot, neither of which occurs on identical functionality
and hardware. Claims are therefore limited to the measured loader/handoff and
end-to-end values above.

## Build

```sh
cargo build -p chily-boot --bin chily-boot --target x86_64-unknown-uefi --release
cp target/x86_64-unknown-uefi/release/chily-boot.efi vm/esp/EFI/BOOT/BOOTX64.EFI
```

`bench/boot_wall_benchmark.py` contains the exact QEMU topology used for the
published measurements. Verbose serial logging is compile-time disabled in the
optimized boot path; milestone markers remain.

## Layout

```
crates/chily-core/   no_std registry/BCD/PE/NTFS boot-chain logic
crates/chily-boot/   UEFI application and direct Windows kernel handoff
bench/               wall-clock boot benchmark and baseline probes
vm/                  QEMU evidence, debug harnesses, and continuation log
docs/direct-boot.md  detailed reverse-engineering and validation notes
```

Machine-specific hives, credentials, VM disks, extracted Windows binaries, and
large transient debug artifacts are intentionally not committed.
