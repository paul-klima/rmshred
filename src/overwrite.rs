//! Platform-independent overwrite procedure (design §3.4): N random passes and a
//! final zero pass over every allocated range, rounded up to the block size
//! at EOF, with a sync after each pass — per-file parity with
//! GNU `shred -n N -z`. Renaming and unlinking are done by the platform.

use std::io;

use zeroize::Zeroize;

const CHUNK: usize = 1 << 20;

/// What the overwrite engine needs from an open file.
pub trait Target {
    /// Allocated byte ranges `[start, end)` within `[0, len)`. Holes in sparse
    /// files hold no data and are skipped.
    fn data_ranges(&self, len: u64) -> io::Result<Vec<(u64, u64)>>;
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize>;
    fn sync(&self) -> io::Result<()>;
}

/// Overwrite `len` bytes (the file size) with `passes` random passes plus one
/// zero pass. The range that reaches EOF is extended to the next multiple of
/// `block` so the slack in the last block is covered as well.
/// Returns the number of bytes written.
pub fn overwrite(
    t: &impl Target,
    len: u64,
    block: u64,
    passes: u32,
    stop: &dyn Fn() -> bool,
) -> io::Result<u64> {
    if len == 0 {
        return Ok(0);
    }
    let block = block.clamp(512, 1 << 20);
    let rounded = len.div_ceil(block) * block;
    let mut ranges = t.data_ranges(len)?;
    if let Some(last) = ranges.last_mut() {
        if last.1 >= len {
            last.1 = rounded;
        }
    }
    let mut buf = vec![0u8; CHUNK];
    let mut written = 0u64;
    let result = (|| {
        for pass in 0..=passes {
            let random = pass < passes;
            if !random {
                buf.fill(0);
            }
            for &(start, end) in &ranges {
                let mut off = start;
                while off < end {
                    if stop() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
                    }
                    let n = ((end - off) as usize).min(CHUNK);
                    if random {
                        rand::fill(&mut buf[..n]);
                    }
                    write_all_at(t, &buf[..n], off)?;
                    off += n as u64;
                    written += n as u64;
                }
            }
            t.sync()?;
        }
        Ok(written)
    })();
    buf.zeroize();
    result
}

fn write_all_at(t: &impl Target, mut buf: &[u8], mut off: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match t.write_at(buf, off) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            Ok(n) => {
                buf = &buf[n..];
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Random names used for the rename sequence before unlinking: same length
/// as the original first, then halving down to one character (a bounded
/// version of GNU shred's `wipesync`).
pub fn rename_lengths(original_len: usize) -> Vec<usize> {
    let mut v = vec![original_len.clamp(1, 255)];
    let mut l = v[0];
    while l > 1 {
        l /= 2;
        v.push(l.max(1));
    }
    v
}

pub fn random_name(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = vec![0u8; len];
    rand::fill(&mut bytes[..]);
    bytes
        .iter()
        .map(|b| CHARS[*b as usize % CHARS.len()] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Mem {
        data: RefCell<Vec<u8>>,
        ranges: Vec<(u64, u64)>,
        syncs: RefCell<u32>,
    }

    impl Target for Mem {
        fn data_ranges(&self, _len: u64) -> io::Result<Vec<(u64, u64)>> {
            Ok(self.ranges.clone())
        }
        fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
            let mut d = self.data.borrow_mut();
            let end = offset as usize + buf.len();
            if d.len() < end {
                d.resize(end, 0xAA);
            }
            d[offset as usize..end].copy_from_slice(buf);
            Ok(buf.len().min(7000)) // force short writes
        }
        fn sync(&self) -> io::Result<()> {
            *self.syncs.borrow_mut() += 1;
            Ok(())
        }
    }

    #[test]
    fn overwrites_ranges_rounds_to_block_and_ends_with_zeros() {
        let m = Mem {
            data: RefCell::new(vec![0xFF; 10_000]),
            ranges: vec![(0, 10_000)],
            syncs: RefCell::new(0),
        };
        let w = overwrite(&m, 10_000, 4096, 3, &|| false).unwrap();
        assert_eq!(w, 4 * 12_288);
        let d = m.data.borrow();
        assert_eq!(d.len(), 12_288, "rounded up to the block size");
        assert!(d.iter().all(|b| *b == 0));
        assert_eq!(*m.syncs.borrow(), 4, "one sync per pass");
    }

    #[test]
    fn skips_holes() {
        let m = Mem {
            data: RefCell::new(vec![0xFF; 3 * 4096]),
            ranges: vec![(4096, 8192)],
            syncs: RefCell::new(0),
        };
        overwrite(&m, 3 * 4096, 4096, 1, &|| false).unwrap();
        let d = m.data.borrow();
        assert!(d[..4096].iter().all(|b| *b == 0xFF), "hole untouched");
        assert!(d[4096..8192].iter().all(|b| *b == 0));
    }

    #[test]
    fn stops_when_interrupted() {
        let m = Mem {
            data: RefCell::new(vec![1; 100]),
            ranges: vec![(0, 100)],
            syncs: RefCell::new(0),
        };
        let e = overwrite(&m, 100, 512, 3, &|| true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn rename_sequence_halves_to_one() {
        assert_eq!(rename_lengths(10), vec![10, 5, 2, 1]);
        assert_eq!(rename_lengths(1), vec![1]);
        assert_eq!(random_name(8).len(), 8);
    }
}
