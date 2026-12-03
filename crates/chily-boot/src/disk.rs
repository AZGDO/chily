// SPDX-License-Identifier: MIT OR Apache-2.0
//! Block-device helpers for OS-volume access.

use chily_core::ntfs::BlockRead;
use chily_core::util::ChilyError;
use crate::efi::{self, BlockIoProtocol, BootServicesRef, EfiHandle};
use core::ffi::c_void;

/// A `BlockIo`-backed random-access reader. `bounce` must be at least one
/// device block and preferably 64 KiB for reasonable throughput.
pub struct EfiBlockReader<'a> {
    pub proto: *mut BlockIoProtocol,
    pub block_size: u32,
    pub media_id: u32,
    pub bounce: &'a mut [u8],
}

impl<'a> EfiBlockReader<'a> {
    pub unsafe fn new(proto: *mut BlockIoProtocol, bounce: &'a mut [u8]) -> Result<Self, ChilyError> {
        let media = unsafe { (*proto).media };
        if media.is_null() { return Err(ChilyError::BadOffset); }
        let block_size = unsafe { (*media).block_size };
        let media_id = unsafe { (*media).media_id };
        if block_size == 0 || bounce.len() < block_size as usize { return Err(ChilyError::BufferTooSmall); }
        Ok(Self { proto, block_size, media_id, bounce })
    }
}

impl<'a> BlockRead for EfiBlockReader<'a> {
    fn read_at(&mut self, offset: u64, mut buf: &mut [u8]) -> Result<(), ChilyError> {
        let bs = self.block_size as u64;
        let mut pos = offset;
        while !buf.is_empty() {
            let misalign = (pos % bs) as usize;
            if misalign == 0 && buf.len() >= bs as usize {
                // Largest aligned run we can read directly, capped by the bounce
                //-independent caller buffer.
                let mut n = buf.len() - (buf.len() % bs as usize);
                if n == 0 { n = bs as usize; }
                let status = unsafe {
                    ((*self.proto).read_blocks)(self.proto, self.media_id, pos / bs, n, buf.as_mut_ptr() as *mut c_void)
                };
                if status != efi::EFI_SUCCESS { return Err(ChilyError::BadOffset); }
                pos += n as u64;
                buf = &mut buf[n..];
            } else {
                let block_start = pos - misalign as u64;
                let ncore = core::cmp::min(self.bounce.len(), bs as usize);
                let status = unsafe {
                    ((*self.proto).read_blocks)(self.proto, self.media_id, block_start / bs, ncore, self.bounce.as_mut_ptr() as *mut c_void)
                };
                if status != efi::EFI_SUCCESS { return Err(ChilyError::BadOffset); }
                let n = core::cmp::min(buf.len(), bs as usize - misalign);
                buf[..n].copy_from_slice(&self.bounce[misalign..misalign + n]);
                pos += n as u64;
                buf = &mut buf[n..];
            }
        }
        Ok(())
    }
}

/// Return BlockIo protocol pointers for every block device handle.
pub unsafe fn block_devices(bs: BootServicesRef) -> Result<&'static mut [EfiHandle], usize> {
    // ByProtocol = 2
    unsafe { bs.locate_handle_buffer(2, &efi::EFI_BLOCK_IO_PROTOCOL_GUID) }
}
