// SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! `chily-core` implements the data-driven parts of the Windows boot chain in
//! `no_std` Rust so the same code can run inside the UEFI boot application and
//! inside host-side test/benchmark harnesses.
//!
//! Modules:
//! - [`regf`]: read-only parser for Windows registry hive files (used by BCD and SYSTEM)
//! - [`bcd`]: typed Boot Configuration Data access on top of `regf`
//! - [`pe`]: PE32+ image parser, mapper and relocation engine
//! - [`load_order`]: Windows boot driver load-order reproduction
//! - [`device`]: BCD device descriptor decoding
//! - [`util`]: byte readers and UTF-16 helpers
//!
//! The crate is allocation-free: all parsers operate on caller-provided buffers
//! and the fixed-size structures in this crate.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(clippy::needless_range_loop)]

#[cfg(feature = "std")]
extern crate std;

pub mod bcd;
pub mod device;
pub mod list;
pub mod load_order;
pub mod ntfs;
pub mod pe;
pub mod regf;
pub mod util;

pub use util::ChilyError;

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, ChilyError>;
