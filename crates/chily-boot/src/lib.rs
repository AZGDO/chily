// SPDX-License-Identifier: MIT OR Apache-2.0
//! Project Chily UEFI boot application.
//!
//! `no_std` UEFI application targeting `x86_64-unknown-uefi`. It locates the
//! Windows Boot Configuration Data store on the EFI System Partition, resolves
//! the default boot entry, and chainloads the configured boot application
//! (`winload.efi`) using the Windows boot-application ABI.
//!
//! Modules:
//! - [`efi`]: minimal UEFI table/protocol bindings
//! - [`serial`]: COM1 debug output
//! - [`fs`]: FAT12/16/32 file access over EFI block I/O
//! - [`bootmgr`]: BCD resolution and boot path selection
//! - [`chainload`]: PE mapping and boot-application handoff

#![no_std]
#![allow(clippy::missing_safety_doc)]

pub mod bcdopts;
pub mod bootmgr;
pub mod chainload;
pub mod disk;
pub mod efi;
pub mod fs;
pub mod serial;

pub mod memory;

pub mod direct;

pub mod x64;
