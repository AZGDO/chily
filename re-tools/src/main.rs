// SPDX-License-Identifier: MIT OR Apache-2.0
//! Disassemble a PE image entry point and trace where the first argument
//! (RCX, the boot-application parameter block) is dereferenced.
//!
//! Usage: re-tools <pe-file> [entry-rva-hex] [count]

use capstone::arch::x86::{X86InsnDetail, X86OperandType};
use capstone::arch::BuildsCapstone;
use capstone::prelude::*;
use chily_core::pe::PeImage;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: re-tools <pe-file> [entry-rva-hex] [count]");
    let data = std::fs::read(path).unwrap();
    let pe = PeImage::parse(&data).unwrap();
    let entry = match args.get(2) {
        Some(s) => u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap(),
        None => pe.entry_rva(),
    };
    let count: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(200);
    println!(
        "{}: image base {:#x}, entry {:#x}, subsystem {}",
        path, pe.image_base, entry, pe.subsystem
    );
    let off = pe.rva_to_offset(entry).expect("entry not backed by file data");
    let code = &data[off..(off + count * 15).min(data.len())];
    let cs = Capstone::new()
        .x86()
        .mode(arch::x86::ArchMode::Mode64)
        .detail(true)
        .build()
        .unwrap();
    let insns = cs.disasm_all(code, pe.image_base + entry as u64).unwrap();
    for insn in insns.iter().take(count) {
        let mut note = String::new();
        if let Ok(Some(detail)) = cs.insn_detail(insn) {
            let arch_detail = detail.arch_detail();
            if let Some(x86) = arch_detail.detail::<X86InsnDetail>() {
                for op in x86.operands() {
                    if let X86OperandType::Mem(mem) = op.op_type {
                        if mem.base().0 == X86_REG_RCX && mem.disp() != 0 {
                            note.push_str(&format!("   ; RCX+{:#x}", mem.disp()));
                        }
                    }
                }
            }
        }
        println!(
            "{:#012x}: {:<24} {}{}",
            insn.address(),
            insn.bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(),
            insn.mnemonic().unwrap_or(""),
            format_args!(" {}{}", insn.op_str().unwrap_or(""), note)
        );
    }
}

use capstone::arch::x86::X86Reg;
const X86_REG_RCX: X86Reg = X86Reg::X86_REG_RCX;
