//! Streaming, deterministic bundle writer.

use std::io::{self, Read, Write};
use flate2::{Compression, GzBuilder, write::GzEncoder};
use sha2::{Digest, Sha256};
use crate::bundle_entry::{Entry, Kind};
use crate::bundle_pax::{MAX_PAX, MAX_XATTR_NAME, MAX_XATTR_VALUE};

fn invalid(s: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, s) }

struct Counted<W> { inner: W, hash: Sha256, count: u64 }
impl<W: Write> Write for Counted<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(b)?;
        self.hash.update(&b[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

/// Statistics for the complete gzip member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub entries: u64,
    pub unpacked_bytes: u64,
    pub compressed_bytes: u64,
    pub sha256: [u8; 32],
}

/// A writer becomes unusable after any failed append.
pub struct Writer<W: Write> {
    gzip: GzEncoder<Counted<W>>,
    tar_hash: Sha256,
    entries: u64,
    unpacked: u64,
    failed: bool,
}

fn octal(dst: &mut [u8], n: u64) -> io::Result<()> {
    let s = format!("{n:o}");
    if s.len() >= dst.len() { return Err(invalid("number does not fit tar field")); }
    dst.fill(b'0');
    let start = dst.len() - 1 - s.len();
    dst[start..start + s.len()].copy_from_slice(s.as_bytes());
    dst[dst.len() - 1] = 0;
    Ok(())
}
/// Octal, or GNU's base-256 where octal is too short: 8 GiB and up in a 12-byte field. For the
/// GNU sparse entries alone, whose offsets no pax record can carry.
fn number(dst: &mut [u8], n: u64) -> io::Result<()> {
    if fits(n, dst.len()) { return octal(dst, n); }
    if dst.len() < 12 { return Err(invalid("number does not fit tar field")); }
    dst.fill(0);
    let at = dst.len() - 8;
    dst[at..].copy_from_slice(&n.to_be_bytes());
    dst[0] = 0x80;
    Ok(())
}
fn fits(n: u64, width: usize) -> bool { format!("{n:o}").len() < width }
fn record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) -> io::Result<()> {
    let base = 1 + key.len() + 1 + value.len() + 1;
    let mut len = base + 1;
    loop { let next = base + len.to_string().len(); if next == len { break; } len = next; }
    if out.len().checked_add(len).is_none_or(|n| n > MAX_PAX) { return Err(invalid("PAX payload too large")); }
    out.extend_from_slice(len.to_string().as_bytes()); out.push(b' ');
    out.extend_from_slice(key); out.push(b'='); out.extend_from_slice(value); out.push(b'\n');
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn header(name: &[u8], kind: u8, mode: u64, uid: u64, gid: u64, size: u64, mtime: u64, link: &[u8], gnu: bool) -> io::Result<[u8; 512]> {
    let mut h = [0; 512];
    if name.len() > 100 || link.len() > 100 { return Err(invalid("tar name too long")); }
    h[..name.len()].copy_from_slice(name); h[157..157+link.len()].copy_from_slice(link);
    octal(&mut h[100..108], mode)?; octal(&mut h[108..116], uid)?;
    octal(&mut h[116..124], gid)?; if gnu { number(&mut h[124..136], size)? } else { octal(&mut h[124..136], size)? }
    octal(&mut h[136..148], mtime)?; h[148..156].fill(b' '); h[156] = kind;
    if gnu { h[257..265].copy_from_slice(b"ustar  \0"); }
    else { h[257..265].copy_from_slice(b"ustar\x0000"); }
    octal(&mut h[329..337], 0)?; octal(&mut h[337..345], 0)?;
    Ok(h)
}
fn checksum(h: &mut [u8; 512]) -> io::Result<()> {
    h[148..156].fill(b' ');
    let sum: u64 = h.iter().map(|&x| u64::from(x)).sum();
    octal(&mut h[148..156], sum)
}
fn printable(b: &[u8]) -> bool { b.iter().all(|x| (0x20..=0x7e).contains(x)) }
fn path_ok(p: &[u8]) -> bool {
    !p.is_empty() && p.len() <= 4096 && !p.contains(&0) && p.split(|&x| x == b'/').all(|s| !s.is_empty() && s != b"." && s != b".." && s.len() <= 255)
}
impl<W: Write> Writer<W> {
    pub fn new(w: W, manifest: &[u8]) -> io::Result<Self> {
        if manifest.len() > 1024 * 1024 { return Err(invalid("manifest too large")); }
        let counted = Counted { inner: w, hash: Sha256::new(), count: 0 };
        let gzip = GzBuilder::new().mtime(0).operating_system(255).write(counted, Compression::default());
        let mut this = Self { gzip, tar_hash: Sha256::new(), entries: 0, unpacked: 0, failed: false };
        this.simple(b"manifest.json", manifest)?;
        Ok(this)
    }
    fn bytes(&mut self, b: &[u8]) -> io::Result<()> { self.gzip.write_all(b)?; self.tar_hash.update(b); Ok(()) }
    fn padding(&mut self, n: u64) -> io::Result<()> { let pad = (512 - n % 512) % 512; self.bytes(&[0; 512][..pad as usize]) }
    fn simple(&mut self, name: &[u8], data: &[u8]) -> io::Result<()> {
        let mut h = header(name, b'0', 0o644, 0, 0, data.len() as u64, 0, b"", false)?;
        checksum(&mut h)?; self.bytes(&h)?; self.bytes(data)?; self.padding(data.len() as u64)
    }
    pub fn append(&mut self, entry: &Entry, data: &mut dyn Read) -> io::Result<()> {
        if self.failed { return Err(invalid("writer unusable")); }
        self.failed = true;
        self.append_inner(entry, data)?;
        self.failed = false; Ok(())
    }
    fn append_inner(&mut self, e: &Entry, data: &mut dyn Read) -> io::Result<()> {
        if self.entries >= 10_000_000 || !path_ok(&e.path) || !(e.path == b"root" || e.path == b"work" || e.path.starts_with(b"root/") || e.path.starts_with(b"work/")) || e.path == b"work/.sb" || e.path.starts_with(b"work/.sb/") || e.mode > 0o7777 || e.mtime.1 >= 1_000_000_000 { return Err(invalid("invalid entry")); }
        let (kind, link, size, segments, sparse, logical) = match &e.kind {
            Kind::File { size, data } => {
                if data.len() > 1_000_000 { return Err(invalid("too many sparse segments")); }
                let mut end = 0u64; let mut total = 0u64;
                for &(off, len) in data { if len == 0 || off < end || off.checked_add(len).is_none_or(|x| x > *size) || (end != 0 && off == end) { return Err(invalid("invalid sparse segments")); } end = off + len; total = total.checked_add(len).ok_or_else(|| invalid("size overflow"))?; }
                (b'0', &[][..], total, &data[..], !(*size == 0 && data.is_empty() || data.len() == 1 && data[0] == (0, *size)), *size)
            }
            Kind::Dir => (b'5', &[][..], 0, &[][..], false, 0),
            Kind::Symlink(p) => (b'2', &p[..], 0, &[][..], false, 0),
            Kind::Hardlink(p) => { if !path_ok(p) || !e.xattrs.is_empty() { return Err(invalid("invalid hard link")); } (b'1', &p[..], 0, &[][..], false, 0) },
            Kind::Fifo => (b'6', &[][..], 0, &[][..], false, 0),
            Kind::Whiteout => { if !e.path.starts_with(b"root/") { return Err(invalid("invalid whiteout")); } (b'3', &[][..], 0, &[][..], false, 0) },
        };
        if link.len() > 4096 || link.contains(&0) { return Err(invalid("invalid link")); }
        let mut mapped: Vec<(u64, u64)> = Vec::new();
        if sparse {
            for &(off, len) in segments {
                let start = off / 512 * 512;
                let end = off.checked_add(len).and_then(|x| x.checked_add(511)).unwrap_or(u64::MAX) / 512 * 512;
                let end = end.min(logical);
                if let Some(last) = mapped.last_mut() {
                    if start <= last.0 + last.1 { last.1 = end.max(last.0 + last.1) - last.0; continue; }
                }
                mapped.push((start, end - start));
            }
        }
        let size = if sparse { mapped.iter().try_fold(0u64, |n, &(_, len)| n.checked_add(len)).ok_or_else(|| invalid("size overflow"))? } else { size };
        let mut pax = Vec::new();
        let path_pax = e.path.len() > 100 || !printable(&e.path);
        let link_pax = link.len() > 100 || !printable(link);
        if path_pax { record(&mut pax, b"path", &e.path)?; }
        if link_pax { record(&mut pax, b"linkpath", link)?; }
        for (key, n, width) in [(b"uid" as &[u8], e.uid as u64, 8), (b"gid", e.gid as u64, 8), (b"size", size, 12)] {
            if !fits(n, width) && !(sparse && key == b"size") { record(&mut pax, key, n.to_string().as_bytes())?; }
        }
        if e.mtime.0 < 0 || e.mtime.1 != 0 || !fits(e.mtime.0 as u64, 12) {
            let ns = i128::from(e.mtime.0) * 1_000_000_000 + i128::from(e.mtime.1);
            let v = if ns < 0 { format!("-{}.{:09}", -ns / 1_000_000_000, -ns % 1_000_000_000) } else { format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000) };
            record(&mut pax, b"mtime", v.as_bytes())?;
        }
        for (name, value) in &e.xattrs {
            if name.is_empty() || name.len() > MAX_XATTR_NAME || name.contains(&0) || name.contains(&b'\n') || value.len() > MAX_XATTR_VALUE { return Err(invalid("invalid xattr")); }
            let mut key = b"SCHILY.xattr.".to_vec();
            for &c in name { match c { b'%' => key.extend_from_slice(b"%25"), b'=' => key.extend_from_slice(b"%3D"), _ => key.push(c) } }
            record(&mut pax, &key, value)?;
        }
        if !pax.is_empty() { let mut h = header(b"PaxHeader", b'x', 0o644, 0, 0, pax.len() as u64, 0, b"", false)?; checksum(&mut h)?; self.bytes(&h)?; self.bytes(&pax)?; self.padding(pax.len() as u64)?; }
        let mtime = if e.mtime.0 >= 0 && fits(e.mtime.0 as u64, 12) { e.mtime.0 as u64 } else { 0 };
        let mut h = header(if path_pax { b"PaxEntry" } else { &e.path }, if sparse { b'S' } else { kind }, e.mode as u64, if fits(e.uid as u64, 8) { e.uid as u64 } else { 0 }, if fits(e.gid as u64, 8) { e.gid as u64 } else { 0 }, if sparse || fits(size, 12) { size } else { 0 }, mtime, if link_pax { b"" } else { link }, sparse)?;
        let mut sparse_map = mapped.clone();
        if sparse && mapped.last().is_none_or(|&(off, len)| off + len < logical) { sparse_map.push((logical, 0)); }
        if sparse {
            for (i, &(off, len)) in sparse_map.iter().take(4).enumerate() { number(&mut h[386+i*24..398+i*24], off)?; number(&mut h[398+i*24..410+i*24], len)?; }
            h[482] = u8::from(sparse_map.len() > 4); number(&mut h[483..495], logical)?;
        }
        checksum(&mut h)?; self.bytes(&h)?;
        if sparse { for chunk in sparse_map.get(4..).unwrap_or(&[]).chunks(21) { let mut ext = [0u8; 512]; for (i, &(off,len)) in chunk.iter().enumerate() { number(&mut ext[i*24..i*24+12], off)?; number(&mut ext[i*24+12..i*24+24], len)?; } ext[504] = u8::from(chunk.as_ptr_range().end != sparse_map.as_ptr_range().end); self.bytes(&ext)?; } }
        let mut buf = [0u8; 32768];
        if sparse {
            let mut index = 0;
            for &(start, len) in &mapped {
                let mut pos = start;
                let end = start + len;
                while pos < end {
                    if index < segments.len() && pos == segments[index].0 {
                        let mut left = segments[index].1;
                        while left > 0 { let n = data.read(&mut buf[..left.min(32768) as usize])?; if n == 0 { return Err(invalid("short entry data")); } self.bytes(&buf[..n])?; left -= n as u64; }
                        pos += segments[index].1; index += 1;
                    } else {
                        let next = if index < segments.len() { segments[index].0.min(end) } else { end };
                        let zeros = [0u8; 512];
                        while pos < next { let n = (next - pos).min(512) as usize; self.bytes(&zeros[..n])?; pos += n as u64; }
                    }
                }
            }
        } else {
            let mut left = size;
            while left > 0 { let n = data.read(&mut buf[..left.min(32768) as usize])?; if n == 0 { return Err(invalid("short entry data")); } self.bytes(&buf[..n])?; left -= n as u64; }
        }
        if data.read(&mut buf[..1])? != 0 { return Err(invalid("extra entry data")); }
        self.padding(size)?; self.entries += 1; self.unpacked = self.unpacked.checked_add(logical).ok_or_else(|| invalid("unpacked size overflow"))?; Ok(())
    }
    pub fn finish(mut self) -> io::Result<Done> {
        if self.failed { return Err(invalid("writer unusable")); }
        let digest = self.tar_hash.clone().finalize();
        let hex = digest.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let end = format!("{{\"entries\":{},\"sha256\":\"{}\"}}", self.entries, hex);
        self.simple(b"end.json", end.as_bytes())?; self.bytes(&[0; 1024])?;
        let counted = self.gzip.finish()?;
        Ok(Done { entries: self.entries, unpacked_bytes: self.unpacked, compressed_bytes: counted.count, sha256: counted.hash.finalize().into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn entry(path: &[u8], kind: Kind) -> Entry { Entry { path: path.to_vec(), kind, mode: 0o755, uid: 0, gid: 0, mtime: (0, 0), xattrs: vec![] } }
    fn build() -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out, b"{}").unwrap();
        for (e, bytes) in [
            (entry(b"root", Kind::Dir), vec![]),
            (entry(b"root/plain", Kind::File { size: 3, data: vec![(0, 3)] }), b"abc".to_vec()),
            (entry(b"root/link", Kind::Symlink(b"plain".to_vec())), vec![]),
            (entry(b"root/hard", Kind::Hardlink(b"root/plain".to_vec())), vec![]),
            (entry(b"root/fifo", Kind::Fifo), vec![]),
            (entry(b"root/white", Kind::Whiteout), vec![]),
            (entry(b"root/unaligned", Kind::File { size: 500, data: (0..200).map(|i| (i * 2, 1)).collect() }), vec![b'x'; 200]),
            (entry(b"root/sparse", Kind::File { size: 205000, data: (0..200).map(|i| (i * 1024, 512)).collect() }), vec![b'x'; 102400]),
        ] { w.append(&e, &mut Cursor::new(bytes)).unwrap(); }
        for n in [100, 101, 255, 4000] {
            let mut path = b"root/".to_vec();
            while path.len() < n { if path.split(|&b| b == b'/').next_back().unwrap().len() == 250 { path.push(b'/'); } else { path.push(b'a'); } }
            let mut e = entry(&path, Kind::File { size: 0, data: vec![] });
            e.xattrs.push((b"user.a%=b".to_vec(), b"hello\n\0world".to_vec()));
            w.append(&e, &mut io::empty()).unwrap();
        }
        let e = entry(b"root/odd\xff", Kind::Symlink(b"odd\xff".to_vec()));
        w.append(&e, &mut io::empty()).unwrap();
        let done = w.finish().unwrap(); assert_eq!(done.entries, 13); assert_eq!(done.sha256, Sha256::digest(&out)[..]);
        out
    }
    #[test]
    fn deterministic_and_tar_readable() {
        let out = build(); assert_eq!(out, build());
        let decoder = flate2::read::GzDecoder::new(&out[..]);
        let mut archive = tar::Archive::new(decoder);
        let names: Vec<_> = archive.entries().unwrap().map(|e| e.unwrap().path_bytes().into_owned()).collect();
        assert!(names.contains(&b"root/plain".to_vec()));
        assert!(names.contains(&b"root/sparse".to_vec()));
    }
    #[test]
    fn short_and_extra_poison_writer() {
        for data in [&b""[..], &b"ab"[..]] {
            let mut w = Writer::new(Vec::new(), b"{}").unwrap();
            let e = entry(b"root/a", Kind::File { size: 1, data: vec![(0,1)] });
            assert!(w.append(&e, &mut Cursor::new(data)).is_err()); assert!(w.finish().is_err());
        }
    }
    #[test]
    fn gnu_tar_extracts() {
        use std::process::Command;
        if !Command::new("tar").arg("--version").output().is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"tar (GNU tar)")) { eprintln!("GNU tar unavailable; skipping interoperability test"); return; }
        let dir = std::env::temp_dir().join(format!("hostside-writer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("test.tar.gz"); std::fs::write(&archive, build()).unwrap();
        assert!(Command::new("tar").arg("-tvf").arg(&archive).output().unwrap().status.success());
        assert!(Command::new("tar").args(["-xf"]).arg(&archive).arg("-C").arg(&dir).args(["root/plain", "root/sparse", "root/unaligned"]).status().unwrap().success());
        assert_eq!(std::fs::read(dir.join("root/plain")).unwrap(), b"abc");
        let mut odd = vec![0; 500]; for i in 0..200 { odd[i * 2] = b'x'; }
        assert_eq!(std::fs::read(dir.join("root/unaligned")).unwrap(), odd);
        let mut expected = vec![0; 205000]; for i in 0..200 { expected[i * 1024..i * 1024 + 512].fill(b'x'); }
        assert_eq!(std::fs::read(dir.join("root/sparse")).unwrap(), expected);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Offsets past octal's 8 GiB: five segments, so one is in an extension block.
    #[test]
    fn a_sparse_file_over_8_gib_keeps_its_offsets() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        use std::process::Command;
        const G: u64 = 1 << 30;
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out, b"{}").unwrap();
        w.append(&entry(b"work", Kind::Dir), &mut io::empty()).unwrap();
        let data: Vec<_> = [0, 7, 8, 9, 19].iter().map(|g| (g * G, 512)).collect();
        w.append(&entry(b"work/disk", Kind::File { size: 20 * G, data }), &mut Cursor::new(vec![b'x'; 5 * 512])).unwrap();
        w.finish().unwrap();
        if !Command::new("tar").arg("--version").output().is_ok_and(|o| o.stdout.starts_with(b"tar (GNU tar)")) { eprintln!("GNU tar unavailable; skipping"); return; }
        let dir = std::env::temp_dir().join(format!("hostside-writer-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("t.gz"), &out).unwrap();
        assert!(Command::new("tar").arg("-xzf").arg(dir.join("t.gz")).arg("-C").arg(&dir).status().unwrap().success());
        let f = std::fs::File::open(dir.join("work/disk")).unwrap();
        assert_eq!(f.metadata().unwrap().len(), 20 * G);
        assert!(f.metadata().unwrap().blocks() < 1024, "the holes stay holes");
        for g in [0, 7, 8, 9, 19] {
            let mut b = [0; 513];
            f.read_exact_at(&mut b, g * G).unwrap();
            assert!(b[..512].iter().all(|&x| x == b'x') && b[512] == 0, "{g} GiB");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
