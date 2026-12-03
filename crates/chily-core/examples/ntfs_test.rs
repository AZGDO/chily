use chily_core::ntfs::{BlockRead, Ntfs, NtfsScratch};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

struct Dev { f: File, base: u64 }
impl BlockRead for Dev {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), chily_core::ChilyError> {
        self.f.seek(SeekFrom::Start(self.base + offset)).map_err(|_| chily_core::ChilyError::BadOffset)?;
        self.f.read_exact(buf).map_err(|_| chily_core::ChilyError::Truncated)
    }
}

fn main() {
    let dev = std::env::args().nth(1).unwrap_or_else(|| r"\.\PhysicalDrive2".into());
    let off = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(570425344u64);
    let path = std::env::args().nth(3).unwrap_or_else(|| r"Windows\System32\ntoskrnl.exe".into());
    let mut d = Dev { f: File::open(dev).unwrap(), base: off };
    let ntfs = Ntfs::init(&mut d).unwrap();
    println!("ntfs cluster {} record {}", ntfs.cluster_size, ntfs.file_record_size);
    let mut scratch = NtfsScratch::new();
    let ino = ntfs.lookup_path(&mut d, &path, &mut scratch).unwrap();
    let size = ntfs.file_size(&mut d, ino, &mut scratch).unwrap();
    println!("{} inode {} size {}", path, ino, size);
    let mut buf = [0u8; 2];
    ntfs.read_file(&mut d, ino, 0, &mut buf, &mut scratch).unwrap();
    println!("first bytes {:02x?}", buf);
}
