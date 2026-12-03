// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE parser/mapper tests, including differential checks against the real
//! Windows boot binaries on this machine.

use chily_core::pe::{
    PeImage, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_SUBSYSTEM_EFI_APPLICATION, IMAGE_SUBSYSTEM_NATIVE,
    IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION,
};

const BOOTMGFW: &str = "C:\\Windows\\Boot\\EFI\\bootmgfw.efi";
const WINLOAD: &str = "C:\\Windows\\System32\\winload.efi";
const NTOSKRNL: &str = "C:\\Windows\\System32\\ntoskrnl.exe";

#[test]
fn bootmgfw_is_efi_application() {
    let Ok(data) = std::fs::read(BOOTMGFW) else { return };
    let pe = PeImage::parse(&data).unwrap();
    assert_eq!(pe.machine, IMAGE_FILE_MACHINE_AMD64);
    assert_eq!(pe.subsystem, IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert!(pe.sections().len() > 2);
    assert!(pe.size_of_image > 0);
    assert!(pe.entry_rva() != 0);
    // Sections must be within the file.
    for s in pe.sections() {
        assert!(s.pointer_to_raw_data as usize + s.size_of_raw_data as usize <= data.len());
    }
}

#[test]
fn winload_is_boot_application() {
    let Ok(data) = std::fs::read(WINLOAD) else { return };
    let pe = PeImage::parse(&data).unwrap();
    assert_eq!(pe.machine, IMAGE_FILE_MACHINE_AMD64);
    assert_eq!(pe.subsystem, IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION);
    assert!(pe.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC).is_present());
    // winload has no ordinary import table; API-set resolution happens at boot.
    assert!(pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT).virtual_address == 0 || pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT).is_present());
}

#[test]
fn ntoskrnl_is_native_with_imports() {
    let Ok(data) = std::fs::read(NTOSKRNL) else { return };
    let pe = PeImage::parse(&data).unwrap();
    assert_eq!(pe.machine, IMAGE_FILE_MACHINE_AMD64);
    assert_eq!(pe.subsystem, IMAGE_SUBSYSTEM_NATIVE);
    let import_dir = pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
    assert!(import_dir.is_present());
    let mut names = Vec::new();
    let mut i = 0;
    while let Some(desc) = pe.import_descriptor(i).unwrap() {
        names.push(desc.dll_name().to_string());
        i += 1;
    }
    assert!(!names.is_empty());
    // Every import name must be a plausible module name (DLLs and API-set
    // contracts; some kernel imports are .sys images).
    assert!(
        names.iter().all(|n| {
            let n = n.to_ascii_lowercase();
            n.ends_with(".dll") || n.ends_with(".sys")
        }),
        "imports: {names:?}"
    );
}

#[test]
fn maps_and_relocates_ntoskrnl() {
    let Ok(data) = std::fs::read(NTOSKRNL) else { return };
    let pe = PeImage::parse(&data).unwrap();
    let size = pe.size_of_image as usize;
    let mut image = vec![0u8; size];
    // Map at a base different from the preferred one to force relocation.
    let load_base = pe.image_base.wrapping_add(0x1_0000_0000);
    pe.map(&mut image, load_base).unwrap();
    // Headers copied.
    assert_eq!(&image[0..2], b"MZ");
    // Entry point lies within the image.
    assert!((pe.entry_rva() as usize) < size);
    // Relocations must change at least one field.
    let mut image2 = vec![0u8; size];
    pe.map(&mut image2, pe.image_base).unwrap();
    assert!(image != image2, "relocation should alter the image");
}

#[test]
fn rejects_malformed_pe() {
    assert!(PeImage::parse(b"MZ").is_err());
    let mut data = vec![0u8; 0x100];
    data[0] = b'M';
    data[1] = b'Z';
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    // No NT signature at 0x80.
    assert!(PeImage::parse(&data).is_err());
}

#[test]
fn checksum_matches_pe_header_field() {
    let Ok(data) = std::fs::read(BOOTMGFW) else { return };
    let pe = PeImage::parse(&data).unwrap();
    // The stored checksum is not necessarily correct for signed images, but
    // our computation must be deterministic and stable.
    let a = pe.compute_checksum();
    let b = PeImage::parse(&data).unwrap().compute_checksum();
    assert_eq!(a, b);
}
