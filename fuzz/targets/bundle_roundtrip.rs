//! What the bundle's writer writes, the reader gives back (crates/agent, bundle_write.rs and
//! bundle_read.rs): every field of every entry, and a file's bytes at their places. A
//! segment may come back wider, to whole blocks: the bytes around it are then zeros.
#![no_main]

use std::io::Cursor;

use hostside_agent::bundle_entry::{Entry, Kind};
use hostside_agent::bundle_read::Reader;
use hostside_agent::bundle_write::Writer;
use hostside_fuzz::{tarball, Src};
use libfuzzer_sys::fuzz_target;

/// The bytes that are not zero, each at its place.
fn at_places(map: &[(u64, u64)], data: &[u8]) -> Vec<(u64, u8)> {
    let places = map.iter().flat_map(|&(at, len)| at..at + len);
    places.zip(data).filter(|(_, b)| **b != 0).map(|(at, b)| (at, *b)).collect()
}

fn entry(s: &mut Src<'_>, dirs: &mut Vec<Vec<u8>>, files: &mut Vec<Vec<u8>>) -> (Entry, Vec<u8>) {
    let path = tarball::path(s, dirs, false);
    let mut data = Vec::new();
    let kind = match s.u8() % 10 {
        0 | 1 => Kind::Dir,
        2 => Kind::Symlink(if s.u8() & 1 == 0 { s.bytes().to_vec() } else { vec![b'l'; usize::from(s.u16() % 4200)] }),
        3 => Kind::Hardlink(files.get(usize::from(s.u8()) % files.len().max(1)).cloned().unwrap_or_default()),
        4 => Kind::Fifo,
        5 => Kind::Whiteout,
        6 | 7 => {
            data = s.bytes().to_vec();
            Kind::File { size: data.len() as u64, data: if data.is_empty() { vec![] } else { vec![(0, data.len() as u64)] } }
        }
        _ => {
            // Holes: segments from the choices, some far apart, some of a byte.
            let (mut at, mut map) = (0u64, Vec::new());
            for i in 0..s.u8() % 60 {
                let gap = u64::from(s.u8()) * s.pick(&[1u64, 1, 512, 4096, 1 << 33]);
                let piece = s.bytes();
                if piece.is_empty() || (gap == 0 && i > 0) {
                    break;
                }
                at += gap;
                map.push((at, piece.len() as u64));
                at += piece.len() as u64;
                data.extend_from_slice(piece);
            }
            Kind::File { size: at + u64::from(s.u16()), data: map }
        }
    };
    let mut xattrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for _ in 0..s.u8() % 3 {
        let (name, value) = (s.bytes().to_vec(), s.bytes().to_vec());
        // A file has each name once.
        if !matches!(kind, Kind::Hardlink(_)) && xattrs.iter().all(|(n, _)| *n != name) {
            xattrs.push((name, value));
        }
    }
    let mtime = (s.pick(&[0i64, 1, -1, 1_700_000_000, 8_589_934_592, i64::MAX, i64::MIN, -5]), s.pick(&[0u32, 1, 500_000_000, 999_999_999]));
    let id = [0u32, 1000, 2_097_152, u32::MAX];
    (Entry { path, kind, mode: u32::from(s.u16()) & 0o7777, uid: s.pick(&id), gid: s.pick(&id), mtime, xattrs }, data)
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let mut out = Vec::new();
    let mut w = Writer::new(&mut out, tarball::MANIFEST).expect("the manifest");
    let plain = |path: &[u8]| Entry { path: path.to_vec(), kind: Kind::Dir, mode: 0o755, uid: 0, gid: 0, mtime: (0, 0), xattrs: vec![] };
    let mut gave = vec![(plain(b"root"), vec![]), (plain(b"work"), vec![])];
    for (e, _) in &gave {
        w.append(e, &mut std::io::empty()).expect("a tree's root");
    }
    let mut dirs = vec![b"root".to_vec(), b"work".to_vec()];
    let mut files = Vec::new();
    while !s.is_empty() && gave.len() < 100 {
        let (e, data) = entry(&mut s, &mut dirs, &mut files);
        if w.append(&e, &mut Cursor::new(&data)).is_err() {
            // Refused, and the writer with it: nothing to read back.
            assert!(w.finish().is_err());
            return;
        }
        match e.kind {
            Kind::Dir => dirs.push(e.path.clone()),
            Kind::File { .. } => files.push(e.path.clone()),
            _ => {}
        }
        gave.push((e, data));
    }
    let done = w.finish().expect("finished");
    assert_eq!(done.compressed_bytes, out.len() as u64);

    let mut r = Reader::new(&out[..], u64::MAX).expect("the head reads");
    for (e, data) in &gave {
        // What the writer does not look at (a path twice, no directory above) the reader refuses.
        let Ok(got) = r.next() else { return };
        let got = got.expect("an entry fewer");
        let mut back = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match r.read_data(&mut buf).expect("data") {
                0 => break,
                n => back.extend_from_slice(&buf[..n]),
            }
        }
        match (&e.kind, &got.kind) {
            (Kind::File { size, data: map }, Kind::File { size: size2, data: map2 }) => {
                assert_eq!(size, size2);
                assert_eq!(at_places(map, data), at_places(map2, &back), "a file's bytes moved");
            }
            (ours, theirs) => assert_eq!(ours, theirs),
        }
        assert_eq!(Entry { kind: Kind::Dir, ..got }, Entry { kind: Kind::Dir, ..e.clone() });
    }
    assert_eq!(r.next().expect("the end"), None);
    let stats = r.finish().expect("whole");
    assert_eq!((stats.entries, done.entries), (gave.len() as u64, gave.len() as u64));
});
