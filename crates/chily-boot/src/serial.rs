// SPDX-License-Identifier: MIT OR Apache-2.0
//! COM1 serial output for boot debugging and benchmark traces.
//!
//! Uses port I/O directly so it works before and after `ExitBootServices`.

use core::arch::asm;
use core::fmt;

const COM1: u16 = 0x3f8;

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Initialize COM1 at 115200 8N1 if present.
pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1 + 0, 0x01);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xc7);
        outb(COM1 + 4, 0x03);
    }
}

fn write_byte(byte: u8) {
    unsafe {
        for _ in 0..100_000 {
            if inb(COM1 + 5) & 0x20 != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        outb(COM1, byte);
    }
}

fn write_str_hw(s: &str) {
    for byte in s.bytes() {
        if byte == 10 {
            write_byte(13);
        }
        write_byte(byte);
    }
}

/// Verbose boot logging is compile-time optional. UART byte writes are
/// expensive under emulation, so the optimized release path keeps only
/// explicit milestone/error markers written through `print_always`.
pub const VERBOSE: bool = false;

pub fn print_str(s: &str) {
    if VERBOSE {
        write_str_hw(s);
    }
}

pub fn print_always(s: &str) {
    write_str_hw(s);
}

/// Print a parser error.
pub fn fmt_err(e: &chily_core::ChilyError) {
    print_fmt(format_args!("{:?}", e));
}

pub fn print_fmt(args: fmt::Arguments<'_>) {
    if !VERBOSE {
        return;
    }
    use fmt::Write;
    struct SerialWriter;
    impl Write for SerialWriter {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            print_str(s);
            Ok(())
        }
    }
    let _ = SerialWriter.write_fmt(args);
}
