//! The entries of an upload as its unpacked bytes go by, so the secret-shape
//! check of an upload ([`crate::rules::Secrets::check_targz`]) can name the
//! file a shape is in.
//!
//! The broker unpacks nothing: it gunzips an upload in 1 MiB windows and scans
//! them, and the guest agent unpacks the tar in the sandbox. This follows the
//! tar's headers through the same windows, so a match can be placed in the
//! entry whose data holds it. Only a header's name, size, type and checksum
//! are read; nothing is kept of any file's data.
//!
//! Best effort by design. A stream that is not a tar, a header this does not
//! read, or the archive's end block leaves what follows unnamed, and the
//! refusal then says the shape alone. What is refused, and when, is the
//! scan's decision alone; nothing here changes that.

use std::collections::VecDeque;

const BLOCK: usize = 512;

/// The most of a GNU long-name or a PAX header's data that is kept, for the
/// name of the entry after it.
const KEPT_MAX: usize = 8192;

/// Follows the entries of a tar as its bytes are fed in, in order.
pub struct Entries {
    /// How many bytes have been fed: where the next one lies in the stream.
    at: u64,
    reading: Reading,
    /// The header block being read: `got` bytes of it.
    block: [u8; BLOCK],
    got: usize,
    /// The next entry's name, from a GNU long-name entry or a PAX `path`
    /// record right before it.
    pending: Option<Vec<u8>>,
    /// The entries whose data a window may still hold, oldest first.
    files: VecDeque<File>,
}

enum Reading {
    /// A header block.
    Header,
    /// An entry's data: `left` bytes of it, then `pad` NULs to the next
    /// block. A GNU long-name entry or a PAX header (`Some`) has its data
    /// kept, for the name of the entry after it.
    Data { left: u64, pad: u64, kept: Option<(u8, Vec<u8>)> },
    /// Not a tar this reads, or the archive's end: nothing more is named.
    Done,
}

/// An entry: where its data lies in the stream, and its name.
struct File {
    start: u64,
    end: u64,
    name: Vec<u8>,
}

impl Default for Entries {
    fn default() -> Self {
        Self::new()
    }
}

impl Entries {
    pub fn new() -> Self {
        Entries {
            at: 0,
            reading: Reading::Header,
            block: [0; BLOCK],
            got: 0,
            pending: None,
            files: VecDeque::new(),
        }
    }

    /// The next `bytes` of the stream.
    pub fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.reading {
                Reading::Done => return,
                Reading::Header => {
                    let n = (BLOCK - self.got).min(bytes.len());
                    self.block[self.got..self.got + n].copy_from_slice(&bytes[..n]);
                    self.got += n;
                    bytes = &bytes[n..];
                    self.at += n as u64;
                }
                Reading::Data { left, pad, kept } => {
                    let n = if *left > 0 {
                        let n = take(*left, bytes.len());
                        if let Some((_, buf)) = kept {
                            let keep = n.min(KEPT_MAX.saturating_sub(buf.len()));
                            buf.extend_from_slice(&bytes[..keep]);
                        }
                        *left -= n as u64;
                        n
                    } else {
                        let n = take(*pad, bytes.len());
                        *pad -= n as u64;
                        n
                    };
                    bytes = &bytes[n..];
                    self.at += n as u64;
                }
            }
            // A whole block, or a whole data: on to the next. A block that
            // just ended leaves `at` at its data's start.
            match &mut self.reading {
                Reading::Header if self.got == BLOCK => {
                    let block = self.block;
                    self.got = 0;
                    self.start(&block);
                }
                Reading::Data { left, pad, kept } if *left == 0 && *pad == 0 => {
                    let kept = kept.take();
                    self.reading = Reading::Header;
                    if let Some((ty, data)) = kept {
                        self.pending = Some(match ty {
                            // A GNU long name: the name, up to its NUL.
                            b'L' => field(&data).to_vec(),
                            // A PAX header: its `path` record, if it has one.
                            _ => pax_path(&data),
                        })
                        .filter(|n: &Vec<u8>| !n.is_empty());
                    }
                }
                _ => {}
            }
        }
    }

    /// Forgets the entries whose data ends at or before `offset`: no match
    /// from now on can be in them.
    pub fn forget_before(&mut self, offset: u64) {
        while self.files.front().is_some_and(|f| f.end <= offset) {
            self.files.pop_front();
        }
    }

    /// The name of the entry whose data lies at `offset`, if one was read.
    pub fn file_at(&self, offset: u64) -> Option<&[u8]> {
        self.files
            .iter()
            .rev()
            .find(|f| f.start <= offset && offset < f.end)
            .map(|f| f.name.as_slice())
    }

    /// A header block just read, whose data starts where `at` now lies.
    fn start(&mut self, block: &[u8; BLOCK]) {
        // The all-zero block ends the archive: what follows is no file's.
        if block.iter().all(|&b| b == 0) {
            self.reading = Reading::Done;
            return;
        }
        let Some((name, size, ty)) = header(block) else {
            self.reading = Reading::Done;
            return;
        };
        let pad = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        match ty {
            // The next entry's name is in the data.
            b'L' | b'x' => self.reading = Reading::Data { left: size, pad, kept: Some((ty, Vec::new())) },
            // A GNU long link target, or a PAX global header: data to pass over.
            b'K' | b'g' => self.reading = Reading::Data { left: size, pad, kept: None },
            _ => {
                let name = self.pending.take().unwrap_or(name);
                self.files.push_back(File { start: self.at, end: self.at.saturating_add(size), name });
                self.reading = Reading::Data { left: size, pad, kept: None };
            }
        }
    }
}

/// A header block: its name (a ustar `prefix` joined on), the size of its
/// data and its type. None if the block is not a header this reads: a
/// checksum that does not match, or a size that is not an octal number.
fn header(b: &[u8; BLOCK]) -> Option<(Vec<u8>, u64, u8)> {
    let sum = b[..148].iter().chain(&b[156..]).map(|&x| x as u32).sum::<u32>() + 8 * b' ' as u32;
    if u64::from(sum) != octal(&b[148..156])? {
        return None;
    }
    let mut name = field(&b[..100]).to_vec();
    // A ustar header splits a long path over `prefix` and `name`. GNU's own
    // magic (`ustar  \0`) has no prefix: its long names come in `L` entries.
    if &b[257..265] == b"ustar\x0000" && !field(&b[345..500]).is_empty() {
        name = [field(&b[345..500]), b"/", name.as_slice()].concat();
    }
    Some((name, octal(&b[124..136])?, b[156]))
}

/// A field of a header: up to its first NUL.
fn field(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&x| x == 0).unwrap_or(b.len())]
}

/// How many of `want` bytes of an entry's data or padding to take from a
/// part of `room` bytes: a header's size is not bounded by this process's
/// `usize`, and is cut by the upload's own cap anyway.
fn take(want: u64, room: usize) -> usize {
    usize::try_from(want).unwrap_or(usize::MAX).min(room)
}

/// A numeric field of a header: octal digits, in NULs or spaces.
fn octal(b: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field(b)).ok()?;
    u64::from_str_radix(s.trim(), 8).ok()
}

/// The `path` of a PAX header, whose data is records of `<length> <key>=<value>`.
fn pax_path(data: &[u8]) -> Vec<u8> {
    data.split(|&b| b == b'\n')
        .find_map(|rec| {
            let sp = rec.iter().position(|&b| b == b' ')?;
            let (key, value) = rec[sp + 1..].split_at(rec[sp + 1..].iter().position(|&b| b == b'=')?);
            (key == b"path").then(|| value[1..].to_vec())
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tar as the `tar` crate writes one (the guest agent's own crate): a
    /// directory, a file whose name is over 100 bytes (a GNU long-name entry
    /// before it) and a file; with where the two files' data lies.
    fn tar() -> (Vec<u8>, u64, u64, String) {
        let long = format!("dir/{}/x.txt", "n".repeat(120));
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(0);
        h.set_mode(0o755);
        h.set_entry_type(tar::EntryType::Directory);
        t.append_data(&mut h, "dir", std::io::empty()).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(11);
        h.set_mode(0o644);
        t.append_data(&mut h, long.as_str(), &b"hello world"[..]).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        t.append_data(&mut h, "y.txt", &b"abc"[..]).unwrap();
        let bytes = t.into_inner().unwrap();
        let at = |d: &[u8]| bytes.windows(d.len()).position(|w| w == d).unwrap() as u64;
        let (hello, abc) = (at(b"hello world"), at(b"abc"));
        (bytes, hello, abc, long)
    }

    #[test]
    fn the_entries_of_a_tar_however_it_is_fed() {
        let (bytes, hello, abc, long) = tar();
        // In chunks of every size up to a few blocks: the same answers.
        for chunk in [1usize, 7, 511, 512, 513, 1000, 4096, usize::MAX] {
            let mut e = Entries::new();
            for part in bytes.chunks(chunk) {
                e.feed(part);
            }
            assert_eq!(e.file_at(hello), Some(long.as_bytes()), "chunk {chunk}");
            assert_eq!(e.file_at(hello + 10), Some(long.as_bytes()), "chunk {chunk}");
            assert_eq!(e.file_at(abc), Some(&b"y.txt"[..]), "chunk {chunk}");
            // Header blocks, the padding after a file and the end blocks are
            // no file's; nor is a directory, which has no data.
            for nowhere in [0, BLOCK as u64, hello + 11, bytes.len() as u64 - 1, bytes.len() as u64 + 99] {
                assert_eq!(e.file_at(nowhere), None, "chunk {chunk}, offset {nowhere}");
            }
        }
    }

    #[test]
    fn what_is_forgotten_and_what_ends_it() {
        let (bytes, hello, abc, _) = tar();
        let mut e = Entries::new();
        e.feed(&bytes);
        e.forget_before(abc);
        assert_eq!(e.file_at(hello), None, "its data ended before: forgotten");
        assert_eq!(e.file_at(abc), Some(&b"y.txt"[..]), "its data ends at the offset: kept");
        e.forget_before(abc + 3);
        assert!(e.file_at(abc).is_none(), "its data ended: forgotten");
        // A stream that is not a tar.
        let mut e = Entries::new();
        e.feed(&[b'x'; 4096]);
        assert!(e.file_at(600).is_none());
        // A header whose checksum does not match.
        let mut bad = bytes.clone();
        bad[0] = b'z';
        let mut e = Entries::new();
        e.feed(&bad);
        assert!(e.file_at(hello).is_none());
    }

    #[test]
    fn a_pax_header_gives_the_path_too() {
        // The `tar` crate writes none, so by hand: a header block with a name,
        // a type, a size, the ustar magic and a matching checksum.
        fn block(name: &[u8], ty: u8, size: u64) -> Vec<u8> {
            let mut b = vec![0u8; BLOCK];
            b[..name.len()].copy_from_slice(name);
            b[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
            b[156] = ty;
            b[257..265].copy_from_slice(b"ustar\x0000");
            let sum: u32 = b[..148].iter().chain(&b[156..]).map(|&x| x as u32).sum::<u32>() + 8 * b' ' as u32;
            b[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            b
        }
        fn padded(data: &[u8]) -> Vec<u8> {
            let mut v = data.to_vec();
            v.resize(v.len() + (BLOCK - v.len() % BLOCK) % BLOCK, 0);
            v
        }
        // A `path` record: `<length> <key>=<value>\n`, the length its own too.
        let long = format!("src/{}/config.json", "p".repeat(120));
        let mut n = long.len() + 8;
        let rec = loop {
            let s = format!("{n} path={long}\n");
            if s.len() == n {
                break s;
            }
            n = s.len();
        };
        let mut bytes = block(b"PaxHeaders/0", b'x', rec.len() as u64);
        bytes.extend(padded(rec.as_bytes()));
        bytes.extend(block(&long.as_bytes()[..100], b'0', 5));
        let data = bytes.len() as u64;
        bytes.extend(padded(b"DATA!"));
        bytes.extend([0u8; 2 * BLOCK]);
        let mut e = Entries::new();
        e.feed(&bytes);
        assert_eq!(e.file_at(data), Some(long.as_bytes()));
        // A PAX header with no `path` record: the entry keeps its header's name.
        let mut bytes = block(b"PaxHeaders/0", b'x', 11);
        bytes.extend(padded(b"11 mtime=1\n"));
        bytes.extend(block(b"plain.txt", b'0', 5));
        let data = bytes.len() as u64;
        bytes.extend(padded(b"DATA!"));
        let mut e = Entries::new();
        e.feed(&bytes);
        assert_eq!(e.file_at(data), Some(&b"plain.txt"[..]));
    }
}
