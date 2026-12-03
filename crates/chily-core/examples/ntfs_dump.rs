use chily_core::ntfs::{BlockRead, Ntfs, NtfsScratch};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

struct Dev { f: File, base: u64 }
impl BlockRead for Dev {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), chily_core::ChilyError> {
        self.f.seek(SeekFrom::Start(self.base + offset)).map_err(|_| chily_core::ChilyError::BadOffset)?;
        self.f.read_exact(buf).map_err(|_| chily_core::ChilyError::Truncated)
    }
}

fn main() {
    let dev = std::env::args().nth(1).unwrap();
    let off: u64 = std::env::args().nth(2).unwrap().parse().unwrap();
    let path = std::env::args().nth(3).unwrap();
    let out = std::env::args().nth(4).unwrap();
    let mut d = Dev { f: File::open(dev).unwrap(), base: off };
    let ntfs = Ntfs::init(&mut d).unwrap();
    let mut scratch = NtfsScratch::new();
    let ino = ntfs.lookup_path(&mut d, &path, &mut scratch).unwrap();
    let size = ntfs.file_size(&mut d, ino, &mut scratch).unwrap();
    let mut data = vec![0u8; size as usize];
    let mut done = 0u64;
    while done < size {
        let chunk = std::cmp::min(size - done, 1024 * 1024);
        ntfs.read_file(&mut d, ino, done, &mut data[done as usize..(done + chunk) as usize], &mut scratch).unwrap();
        done += chunk;
    }
    File::create(out).unwrap().write_all(&data).unwrap();
    println!("dumped {} bytes", size);
}
