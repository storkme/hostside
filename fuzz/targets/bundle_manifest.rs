//! The two readers of a bundle's `manifest.json`: the CLI's on the host (crates/cli,
//! manifest.rs), which decides what sandbox is made, and the guest helper's (crates/agent,
//! bundle_read.rs), which unpacks. Where both take a bundle, they took the same manifest.
#![no_main]

#[path = "../../crates/cli/src/manifest.rs"]
#[allow(dead_code)]
mod manifest;

use hostside_agent::bundle_read::Reader;
use hostside_fuzz::{tarball, Io, Src};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, seed) = (s.u8(), s.u8());
    let bytes = match how % 4 {
        0 => s.0.to_vec(),
        1 => tarball::gzip(s.0),
        _ => {
            let edits = s.u8() % 4;
            let edits: Vec<_> = (0..edits).map(|_| (usize::from(s.u16()) % 512, s.u8())).collect();
            let magic = s.u8() % 3;
            let text = if how & 4 == 0 { s.0 } else { tarball::MANIFEST };
            let mut head = tarball::header(&tarball::Head { name: b"manifest.json", kind: b'0', mode: 0o644, owner: (0, 0), size: text.len() as u64, mtime: 0, link: b"", magic });
            for (at, b) in edits {
                head[at] = b;
            }
            if how & 8 == 0 {
                tarball::sum(&mut head);
            }
            let mut tar = head.to_vec();
            tarball::padded(&mut tar, text);
            if how & 16 != 0 {
                // A second member: the first ends inside the entry.
                let at = usize::from(seed) * 8 % tar.len();
                [tarball::gzip(&tar[..at]), tarball::gzip(&tar[at..])].concat()
            } else {
                tarball::gzip(&tar)
            }
        }
    };
    let ours = manifest::read_manifest(&bytes[..]);
    assert_eq!(manifest::read_manifest(Io::new(&bytes, seed)), ours, "in pieces and whole");
    let guests = Reader::new(&bytes[..], u64::MAX);
    if let Ok(m) = &ours {
        assert_eq!(m.format, 1);
        assert!(m.disk_mib > 0 && !m.arch.is_empty() && !m.base.is_empty() && !m.sandbox.is_empty());
        assert_eq!(manifest::parse_manifest_value(m.raw.clone()).as_ref(), Ok(m));
        if let Ok(guests) = &guests {
            assert_eq!(guests.manifest(), &m.raw, "two manifests in one bundle");
        }
    }
});
