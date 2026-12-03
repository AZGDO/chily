use chily_core::pe::PeImage;
fn main() {
    let data = std::fs::read(r"C:\Windows\System32\ntoskrnl.exe").unwrap();
    let pe = PeImage::parse(&data).unwrap();
    println!("base {:x} entry {:x} size {:x} reloc {:?}", pe.image_base, pe.entry_point, pe.size_of_image, pe.directory(5));
    let mut img = vec![0u8; pe.size_of_image as usize];
    match pe.map(&mut img, 0xfffff80800000000) {
        Ok(()) => println!("map ok"),
        Err(e) => println!("map err {:?}", e),
    }
}
