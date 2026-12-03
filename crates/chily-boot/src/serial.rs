// SPDX-License-Identifier: MIT OR Apache-2.0
//! COM1 serial output for boot debugging and benchmark traces.
//!
//! Uses port I/O directly so it works before and after `ExitBootServices`.

use core::arch::asm;
use core::fmt;

const COM1: u16 = 0x3f8;

#[inline]
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: caller ensures the port is valid for the platform.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: caller ensures the port is valid for the platform.
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Initialize COM1 at 115200 8N1 if present.
pub fn init() {
    // SAFETY: COM1 is the standard PC serial port; on platforms without it the
    // writes are harmless no-ops on the I/O space.
    unsafe {
        outb(COM1 + 1, 0x00); // disable interrupts
        outb(COM1 + 3, 0x80); // enable DLAB
        outb(COM1 + 0, 0x01); // divisor 1 = 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(COM1 + 2, 0xc7); // FIFO enable, clear, 14-byte threshold
        outb(COM1 + 4, 0x03); // DTR + RTS
    }
}

fn write_byte(byte: u8) {
    // SAFETY: COM1 initialized by `init`; loopback test is not required.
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

pub fn print_str(s: &str) {
    for byte in s.bytes() {
        if byte == b'\n' {
            write_byte(b'\r');
        }
        write_byte(byte);
    }
}

/// Print a parser error.
pub fn fmt_err(e: &chily_core::ChilyError) {
    print_fmt(format_args!("{:?}", e));
}

pub fn print_fmt(args: fmt::Arguments<'_>) {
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
