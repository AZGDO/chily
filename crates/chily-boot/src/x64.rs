// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small x86-64 control-structure and control-register helpers.

use core::arch::asm;
use core::ptr;

const TYPE_CODE: u8 = 0x10 | 0x2 | 0x8;
const TYPE_DATA: u8 = 0x10 | 0x2;
const TYPE_TSS64_AVAILABLE: u8 = 0x9;

fn gdt_entry(base: u32, limit: u32, typ: u8, ring: u8, granularity: bool, seg_mode: u8, long_mode: bool) -> u64 {
    let mut lim = limit;
    let mut gran = false;
    if lim >= 0x100000 {
        lim >>= 12;
        gran = true;
    }
    if granularity { gran = true; }
    let mut e = 0u64;
    e |= (lim & 0xffff) as u64;
    e |= ((base & 0xffff) as u64) << 16;
    e |= (((base >> 16) & 0xff) as u64) << 32;
    e |= ((typ & 0x1f) as u64) << 40;
    e |= (((ring & 3) as u64) << 45);
    if typ != 0 { e |= 1u64 << 47; }
    e |= (((lim >> 16) & 0xf) as u64) << 48;
    e |= ((seg_mode & 1) as u64) << 52;
    if long_mode { e |= 1u64 << 53; }
    if seg_mode & 2 != 0 { e |= 1u64 << 54; }
    if gran { e |= 1u64 << 55; }
    e |= (((base >> 24) & 0xff) as u64) << 56;
    e
}

unsafe fn put_gdt(gdt_pa: u64, selector: u16, entry: u64) {
    unsafe { ptr::write((gdt_pa + selector as u64) as *mut u64, entry) };
}

/// Write the x64 Windows kernel GDT into a zeroed seven-page IDT/GDT block.
/// `tss_va` is the high virtual address of the KTSS at block+0x400.
pub unsafe fn initialize_gdt(gdt_pa: u64, tss_pa: u64, tss_va: u64) {
    unsafe {
        put_gdt(gdt_pa, 0x00, 0);
        put_gdt(gdt_pa, 0x10, gdt_entry(0, 0, TYPE_CODE, 0, false, 0, true));
        put_gdt(gdt_pa, 0x18, gdt_entry(0, 0, TYPE_DATA, 0, false, 0, true));
        put_gdt(gdt_pa, 0x20, gdt_entry(0, 0xfffff, TYPE_CODE, 3, true, 2, false));
        put_gdt(gdt_pa, 0x28, gdt_entry(0, 0xfffff, TYPE_DATA, 3, false, 2, false));
        put_gdt(gdt_pa, 0x30, gdt_entry(0, 0, TYPE_CODE, 3, false, 0, true));
        put_gdt(gdt_pa, 0x50, gdt_entry(0, 0xfff, TYPE_DATA, 3, false, 2, false));
        put_gdt(gdt_pa, 0x60, gdt_entry(0, 0xfffff, TYPE_CODE, 0, true, 2, false));

        let low = tss_va as u32;
        let entry = gdt_entry(low, 0x68, TYPE_TSS64_AVAILABLE, 0, false, 0, false);
        put_gdt(gdt_pa, 0x40, entry);
        ptr::write((gdt_pa + 0x48) as *mut u64, tss_va >> 32);
    }
    let _ = tss_pa;
}

#[repr(C, packed)]
struct TableDescriptor {
    limit: u16,
    base: u64,
}

/// Load the Windows GDT and task register, then reload code/data selectors.
pub unsafe fn set_gdt(gdt_va: u64) {
    let desc = TableDescriptor { limit: 8 * 16 - 1, base: gdt_va };
    unsafe {
        asm!(
            "lgdt [{0}]",
            "mov ax, 0x40",
            "ltr ax",
            "push 0x10",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x18",
            "mov ss, ax",
            "mov ds, ax",
            "mov es, ax",
            in(reg) &desc,
            out("rax") _,
            out("rcx") _,
            options(nostack)
        );
    }
}

pub unsafe fn set_idt(idt_va: u64) {
    let desc = TableDescriptor { limit: 256 * 16 - 1, base: idt_va };
    unsafe { asm!("lidt [{0}]", in(reg) &desc, options(nostack)) };
}

pub unsafe fn read_cr0() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr0", out(reg) v) };
    v
}

pub unsafe fn write_cr0(v: u64) {
    unsafe { asm!("mov cr0, {}", in(reg) v) };
}

pub unsafe fn read_cr4() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, cr4", out(reg) v) };
    v
}

pub unsafe fn write_cr4(v: u64) {
    unsafe { asm!("mov cr4, {}", in(reg) v) };
}

pub unsafe fn write_cr3(v: u64) {
    unsafe { asm!("mov cr3, {}", in(reg) v) };
}

pub unsafe fn rdmsr(msr: u32) -> u64 {
    let hi: u32;
    let lo: u32;
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi) };
    ((hi as u64) << 32) | lo as u64
}

pub unsafe fn wrmsr(msr: u32, value: u64) {
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32) };
}

/// Enter the Windows kernel. rcx receives the loader block; rsp is the end of
/// the kernel stack, exactly as expected by KiSystemStartup.
pub unsafe fn enter_kernel(stack: u64, loader_block: u64, entry: u64) -> ! {
    unsafe {
        asm!(
            // Kill legacy PIC interrupts: edk2 leaves the timer ticking, and the
            // handoff IDT is empty by design (the kernel installs its own). Any
            // IRQ delivered before that would vector through a null descriptor.
            "cli",
            "out 0x21, al",
            "out 0xa1, al",
            // KiSystemStartup is entered like a function: the x64 ABI expects
            // rsp % 16 == 8 at entry, as a call instruction would leave it.
            // A bare jmp with the page-aligned stack top violates that and the
            // kernel faults on its first movaps spill.
            "mov rsp, {0}",
            "sub rsp, 8",
            "mov rcx, {1}",
            "jmp {2}",
            in(reg) stack,
            in(reg) loader_block,
            in(reg) entry,
            in("rax") 0xffu64,
            options(noreturn)
        );
    }
}
