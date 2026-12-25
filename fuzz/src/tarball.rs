//! Tars from the fuzzer's choices. A header's sum is always right, and so is the digest of a
//! bundle unless the choices say otherwise: the rest may be anything.

use std::io::Write;

use sha2::{Digest, Sha256};

use crate::Src;

pub const MANIFEST: &[u8] = br#"{"format":1,"recorded":{"exported_at":"2026-12-22T21:00:00Z","sandbox":"box","arch":"x86_64","base":"b1","disk_mib":64},"labels":{}}"#;

/// One header's fields, written as they are.
pub struct Head<'a> {
    pub name: &'a [u8],
    pub kind: u8,
    pub mode: u32,
    pub owner: (u32, u32),
    pub size: u64,
    pub mtime: u64,
    pub link: &'a [u8],
    /// 0 ustar, 1 GNU, 2 the old kind with no magic.
    pub magic: u8,
}

fn put(block: &mut [u8; 512], at: usize, room: usize, bytes: &[u8]) {
    let n = bytes.len().min(room);
    block[at..at + n].copy_from_slice(&bytes[..n]);
}

fn number(block: &mut [u8; 512], at: usize, room: usize, n: u64) {
    let text = format!("{n:0width$o}", width = room - 1);
    if text.len() < room {
        put(block, at, room, text.as_bytes());
    } else {
        block[at] = 0x80;
        block[at + room - 8..at + room].copy_from_slice(&n.to_be_bytes());
        if room == 8 {
            block[at] |= 0x80;
        }
    }
}

/// The sum of a header, put right.
pub fn sum(block: &mut [u8; 512]) {
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

pub fn header(h: &Head<'_>) -> [u8; 512] {
    let mut b = [0u8; 512];
    put(&mut b, 0, 100, h.name);
    number(&mut b, 100, 8, u64::from(h.mode));
    number(&mut b, 108, 8, u64::from(h.owner.0));
    number(&mut b, 116, 8, u64::from(h.owner.1));
    number(&mut b, 124, 12, h.size);
    number(&mut b, 136, 12, h.mtime);
    b[156] = h.kind;
    put(&mut b, 157, 100, h.link);
    match h.magic {
        0 => put(&mut b, 257, 8, b"ustar\x0000"),
        1 => put(&mut b, 257, 8, b"ustar  \0"),
        _ => {}
    }
    sum(&mut b);
    b
}

pub fn padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
}

/// A record of a PAX header, its length counted in.
pub fn record(key: &[u8], value: &[u8]) -> Vec<u8> {
    let body = key.len() + value.len() + 3;
    let mut len = body + 1;
    while len != body + len.to_string().len() {
        len = body + len.to_string().len();
    }
    [len.to_string().as_bytes(), b" ", key, b"=", value, b"\n"].concat()
}

/// Stored, not packed: the fuzzer's bytes stay as they are, and a run costs little.
pub fn gzip(tar: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::with_capacity(tar.len() + 64), flate2::Compression::none());
    gz.write_all(tar).expect("gzip in memory");
    gz.finish().expect("gzip in memory")
}

/// What was made, and whether a plain reader of tars is due to read the same out of it.
pub struct Made {
    pub tar: Vec<u8>,
    /// Nothing in it that readers are known to differ on (a PAX value with a newline, two PAX
    /// headers for one entry, a key twice, a sparse map).
    pub plain: bool,
}

const FIRST: [&[u8]; 8] = [b"root", b"work", b"root", b"work", b"..", b"", b"end.json", b"etc"];
const PARTS: [&[u8]; 16] = [
    b"a", b"b", b"c", b"d", b"a", b"b", b"link", b"dir", b"..", b".", b"", b".sb", b"end.json", b"manifest.json", b".applied", b"outside",
];
const LINKS: [&[u8]; 12] = [
    b"a", b"../a", b"../../outside", b"../../../outside/file", b"/", b"/etc/passwd", b"..", b".", b"b/../..", b"root/a", b"work/a", b"root/a/b",
];
const STEPS: [&[u8]; 8] = [b"a", b"b", b"c", b"..", b"..", b".", b"a", b"link"];
const XATTRS: [&[u8]; 8] = [
    b"user.a", b"user.b", b"user.%25", b"user.%3D", b"trusted.x", b"system.posix_acl_access", b"system.posix_acl_default", b"security.capability",
];

fn joined(parent: &[u8], name: &[u8]) -> Vec<u8> {
    if parent.is_empty() { name.to_vec() } else { [parent, b"/", name].concat() }
}

/// A path: mostly under a directory already made, sometimes anything.
pub fn path(s: &mut Src<'_>, dirs: &[Vec<u8>], loose: bool) -> Vec<u8> {
    match s.u8() % 16 {
        0 => s.bytes().to_vec(),
        1 => {
            let mut p = s.pick(&FIRST).to_vec();
            for _ in 0..s.u8() % 5 {
                p = [&p[..], b"/", s.pick(&PARTS)].concat();
            }
            p
        }
        2 => joined(&dirs[usize::from(s.u8()) % dirs.len().max(1)..].first().cloned().unwrap_or_default(), s.bytes()),
        3 if loose => s.pick(&PARTS).to_vec(),
        // A long one, near the limits of a name (255) and of a path (4096).
        4 => {
            let parent = dirs.last().cloned().unwrap_or_default();
            if parent.len() > 4200 { parent } else { joined(&parent, &vec![b'n'; 100 + usize::from(s.u8())]) }
        }
        n => {
            let parent = if n < 10 { dirs.last() } else { dirs.get(usize::from(s.u8()) % dirs.len().max(1)) };
            joined(&parent.cloned().unwrap_or_default(), PARTS[usize::from(s.u8()) % 8])
        }
    }
}

fn pax(s: &mut Src<'_>, name: Option<&[u8]>, link: Option<&[u8]>, made: &mut Made) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut add = |key: &[u8], value: &[u8]| {
        // Of a key given twice the last holds, and the `tar` crate takes the first.
        made.plain &= !value.contains(&b'\n') && !key.contains(&b'=') && !keys.iter().any(|k| k == key);
        keys.push(key.to_vec());
        out.extend(record(key, value));
    };
    if let Some(name) = name {
        add(b"path", name);
    }
    if let Some(link) = link {
        add(b"linkpath", link);
    }
    for _ in 0..s.u8() % 5 {
        match s.u8() % 8 {
            0..=3 => {
                let key = [b"SCHILY.xattr.".as_slice(), s.pick(&XATTRS)].concat();
                add(&key, s.bytes());
            }
            4 => add(b"mtime", s.pick(&[b"1.5".as_slice(), b"-1.25", b"-0.000000001", b"9223372036854775807", b"-9223372036854775808.1", b"0"])),
            5 => add(b"uid", s.pick(&[b"0".as_slice(), b"4294967295", b"4294967296", b"1000"])),
            6 => add(b"size", s.pick(&[b"0".as_slice(), b"1", b"512", b"18446744073709551615", b"9223372036854775807"])),
            _ => {
                let key = s.bytes();
                add(key, s.bytes());
            }
        }
    }
    out
}

/// Entries from the choices, after what `out` holds: how many. `owner` is most entries' owner.
/// `bundle`: the first two are the trees a bundle has.
pub fn entries(s: &mut Src<'_>, out: &mut Made, owner: (u32, u32), bundle: bool) -> u64 {
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    let mut count = 0;
    let plain_head = |name, kind| Head { name, kind, mode: 0o755, owner, size: 0, mtime: 1_700_000_000, link: b"", magic: 0 };
    if bundle && s.u8() != 0xff {
        for root in [b"root".as_slice(), b"work"] {
            out.tar.extend(header(&plain_head(root, b'5')));
            dirs.push(root.to_vec());
            count += 1;
        }
    }
    // A tame tar is of files, directories and links alone, under few names, so that most of it
    // is taken and the links in it meet each other.
    let tame = s.u8() & 1 == 0;
    while !s.is_empty() && count < 200 && out.tar.len() < 1 << 20 {
        let kind = if tame { s.pick(b"05522212") } else { s.pick(b"0055221633S0502g0LxK7\0") };
        let odd = if tame { 0 } else { s.u8() };
        let name = if tame {
            let parent = dirs.get(usize::from(s.u8()) % (dirs.len() + 1)).cloned().unwrap_or_default();
            joined(&parent, s.pick(&[b"a".as_slice(), b"b", b"c", b"link"]))
        } else {
            path(s, &dirs, !bundle)
        };
        let link: Vec<u8> = match kind {
            b'2' => match odd & 1 {
                // Steps through other links, up and down: where one leads is not what its text says.
                0 if s.u8() & 1 == 0 => (0..1 + s.u8() % 5).map(|_| s.pick(&STEPS)).collect::<Vec<_>>().join(&b'/'),
                0 => s.pick(&LINKS).to_vec(),
                _ => path(s, &dirs, true),
            },
            b'1' => path(s, &dirs, true),
            _ if odd == 0xfe => b"a".to_vec(),
            _ => Vec::new(),
        };
        let data = if matches!(kind, b'0' | 0 | b'7' | b'S' | b'g' | b'L' | b'K' | b'x') { s.bytes() } else { &[] };
        // The size as told: the data's, unless the choices lie.
        let size = if odd == 0xfd { s.u64() } else { data.len() as u64 };
        let magic = if kind == b'S' { 1 } else { u8::from(odd & 0x40 != 0) };
        if odd & 6 != 0 || name.len() > 100 || link.len() > 100 {
            for again in 0..1 + u8::from(odd == 0xfc) {
                out.plain &= again == 0;
                let body = pax(s, (odd & 2 != 0 || name.len() > 100).then_some(&name[..]), (!link.is_empty() && (odd & 4 != 0 || link.len() > 100)).then_some(&link[..]), out);
                out.tar.extend(header(&Head { size: body.len() as u64, ..plain_head(b"PaxHeader", b'x') }));
                padded(&mut out.tar, &body);
            }
        }
        let mode = [0o755, 0o644, 0, 0o500, 0o7777, 0o777][usize::from(odd >> 3) % 6];
        let own = if odd == 0xfb { (0, 0) } else { owner };
        let mut head = header(&Head { name: &name, kind, mode, owner: own, size, mtime: 1_700_000_000, link: &link, magic });
        let mut more = Vec::new();
        if kind == b'S' {
            // The sparse map: segments of the data, their offsets from the choices.
            out.plain = false;
            let (mut at, mut left, mut slot) = (0u64, data.len() as u64, 386);
            let mut map = Vec::new();
            for _ in 0..1 + s.u8() % 30 {
                let gap = u64::from(s.u8()) * if s.u8() == 0xff { 1 << 40 } else { 512 };
                let len = left.min(u64::from(s.u8()));
                map.push((at.saturating_add(gap), len));
                at = at.saturating_add(gap).saturating_add(len);
                left -= len;
                if left == 0 {
                    break;
                }
            }
            let mut field = [0u8; 512];
            for (i, (offset, len)) in map.iter().take(4).enumerate() {
                let _ = i;
                number(&mut head, slot, 12, *offset);
                number(&mut head, slot + 12, 12, *len);
                slot += 24;
            }
            for (i, group) in map[map.len().min(4)..].chunks(21).enumerate() {
                let _ = i;
                field.fill(0);
                for (j, (offset, len)) in group.iter().enumerate() {
                    number(&mut field, j * 24, 12, *offset);
                    number(&mut field, j * 24 + 12, 12, *len);
                }
                more.extend_from_slice(&field);
            }
            head[482] = u8::from(!more.is_empty());
            let last = more.len();
            if last > 512 {
                more[504] = 1;
            }
            number(&mut head, 483, 12, at.saturating_add(u64::from(s.u8())));
            sum(&mut head);
        }
        if odd == 0xfa {
            // A byte of the header changed, its sum put right again.
            let at = usize::from(s.u16()) % 512;
            head[at] = s.u8();
            sum(&mut head);
            out.plain = false;
        }
        out.tar.extend(head);
        out.tar.extend(more);
        padded(&mut out.tar, data);
        if kind == b'5' {
            dirs.push(name);
        }
        out.plain &= !matches!(kind, b'g' | b'L' | b'x' | b'K') && size == data.len() as u64;
        count += 1;
    }
    count
}

/// A bundle: the manifest, the entries, `end.json` with the count and the digest.
pub fn bundle(s: &mut Src<'_>, owner: (u32, u32)) -> Made {
    let mut made = Made { tar: Vec::new(), plain: true };
    let how = s.u8();
    let manifest = if how == 0xff { s.bytes() } else { MANIFEST };
    let head = |name, size: usize| header(&Head { name, kind: b'0', mode: 0o644, owner: (0, 0), size: size as u64, mtime: 0, link: b"", magic: 0 });
    made.tar.extend(head(b"manifest.json", manifest.len()));
    padded(&mut made.tar, manifest);
    let count = entries(s, &mut made, owner, true);
    let digest: String = Sha256::digest(&made.tar).iter().map(|b| format!("{b:02x}")).collect();
    let end = format!(r#"{{"entries":{},"sha256":"{digest}"}}"#, count + u64::from(how == 0xfe));
    made.tar.extend(head(b"end.json", end.len()));
    padded(&mut made.tar, end.as_bytes());
    made.tar.resize(made.tar.len() + 1024, 0);
    if how == 0xfd {
        let at = usize::from(s.u16()) * 7 % made.tar.len();
        made.tar[at] ^= 1 | s.u8();
        made.plain = false;
    }
    made
}
