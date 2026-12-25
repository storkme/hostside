//! The guest helper's reader of an imported bundle (crates/agent, bundle_read.rs).
//!
//! - The same entries and the same end, in one piece and in many.
//! - Every path is of the two trees, plain, once, under a directory that came before it.
//! - No more data comes out than was allowed.
//! - The `tar` crate reads the same out of a bundle that holds nothing readers differ on.
#![no_main]

use std::collections::HashMap;
use std::io::Read;

use hostside_agent::bundle_entry::{Entry, Kind};
use hostside_agent::bundle_read::{Reader, Stats};
use hostside_fuzz::{tarball, Io, Src};
use libfuzzer_sys::fuzz_target;

const MAX: u64 = 1 << 21;

type Said = (Vec<(Entry, Vec<u8>)>, Result<Stats, String>);

fn read(bytes: &[u8], seed: u8) -> Said {
    let mut out = Vec::new();
    let end = (|| {
        let mut r = Reader::new(Io::new(bytes, seed), MAX).map_err(|e| e.to_string())?;
        while let Some(entry) = r.next().map_err(|e| e.to_string())? {
            let mut data = Vec::new();
            let mut buf = vec![0; 1 + usize::from(seed) * 37];
            loop {
                match r.read_data(&mut buf).map_err(|e| e.to_string())? {
                    0 => break,
                    n => data.extend_from_slice(&buf[..n]),
                }
            }
            out.push((entry, data));
        }
        r.finish().map_err(|e| e.to_string())
    })();
    (out, end)
}

fn judge(said: &Said) {
    let mut seen: HashMap<&[u8], &Kind> = HashMap::new();
    let mut unpacked = 0u64;
    for (e, data) in &said.0 {
        let p = &e.path[..];
        let parts: Vec<_> = p.split(|&b| b == b'/').collect();
        assert!(parts[0] == b"root" || parts[0] == b"work", "{}", p.escape_ascii());
        assert!(parts.iter().all(|c| !c.is_empty() && *c != b"." && *c != b".." && c.len() <= 255 && !c.contains(&0)), "{}", p.escape_ascii());
        assert!(p.len() <= 4096 && !(parts[0] == b"work" && parts.get(1) == Some(&&b".sb"[..])));
        if let Some(cut) = p.iter().rposition(|&b| b == b'/') {
            assert!(matches!(seen.get(&p[..cut]), Some(Kind::Dir)), "no directory for {}", p.escape_ascii());
        }
        assert!(e.mode <= 0o7777 && e.mtime.1 < 1_000_000_000);
        assert!(e.xattrs.iter().all(|(n, v)| !n.is_empty() && n.len() <= 255 && !n.contains(&0) && v.len() <= 65536));
        match &e.kind {
            Kind::File { size, data: map } => {
                let mut end = 0;
                let mut sum = 0;
                for (i, (at, len)) in map.iter().enumerate() {
                    assert!(*len > 0 && (*at > end || (i == 0 && *at == 0)), "segments {map:?}");
                    end = at.checked_add(*len).expect("a segment's end");
                    sum += len;
                }
                assert!(end <= *size);
                assert_eq!(sum, data.len() as u64);
                unpacked += sum;
            }
            Kind::Hardlink(to) => {
                assert!(matches!(seen.get(&to[..]), Some(Kind::File { .. })), "a hard link to {}", to.escape_ascii());
                assert_eq!(to.split(|&b| b == b'/').next(), Some(parts[0]), "a hard link across the trees");
            }
            Kind::Symlink(to) => assert!(!to.contains(&0) && to.len() <= 4096),
            Kind::Whiteout => assert_eq!(parts[0], b"root"),
            Kind::Dir | Kind::Fifo => {}
        }
        assert!(matches!(e.kind, Kind::File { .. }) || data.is_empty());
        assert!(seen.insert(p, &e.kind).is_none(), "twice: {}", p.escape_ascii());
    }
    assert!(unpacked <= MAX, "{unpacked} bytes");
    if let Ok(stats) = &said.1 {
        assert_eq!(stats.entries, said.0.len() as u64);
    }
}

fn against_tar(said: &Said, tar: &[u8]) {
    let mut archive = tar::Archive::new(tar);
    let mut theirs = archive.entries().expect("entries");
    let mut next = || theirs.next().expect("an entry more").expect("the tar crate refuses it");
    assert_eq!(&*next().path_bytes(), b"manifest.json");
    for (e, data) in &said.0 {
        let mut t = next();
        let name = t.path_bytes().into_owned();
        assert_eq!(name.strip_suffix(b"/").unwrap_or(&name).escape_ascii().to_string(), e.path.escape_ascii().to_string());
        assert_eq!(t.header().mode().unwrap() & 0o7777, e.mode);
        match &e.kind {
            Kind::Symlink(to) | Kind::Hardlink(to) => assert_eq!(t.link_name_bytes().as_deref(), Some(&to[..])),
            Kind::File { size, .. } => {
                let mut got = Vec::new();
                t.read_to_end(&mut got).expect("data");
                assert!(&got == data && *size == got.len() as u64, "other bytes");
            }
            _ => {}
        }
    }
    assert_eq!(&*next().path_bytes(), b"end.json");
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, seed) = (s.u8(), s.u8());
    let made = if how % 8 == 0 { None } else { Some(tarball::bundle(&mut s, (1000, 1000))) };
    let bytes = made.as_ref().map_or_else(|| s.0.to_vec(), |m| tarball::gzip(&m.tar));
    let whole = read(&bytes, 0);
    judge(&whole);
    if seed != 0 {
        assert_eq!(read(&bytes, seed), whole, "in pieces and whole");
    }
    if let (Some(made), Ok(_)) = (&made, &whole.1) {
        if made.plain {
            against_tar(&whole, &made.tar);
        }
        let more = [&bytes[..], b"\0"].concat();
        assert!(read(&more, seed).1.is_err(), "a byte after the bundle was taken");
        let cut = usize::from(s.u16()) % bytes.len();
        assert!(read(&bytes[..cut], seed).1.is_err(), "a bundle cut at {cut} was taken");
    }
});
