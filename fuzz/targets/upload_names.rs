//! The names of an upload's entries, for a refusal's words (crates/broker, tar_entries.rs):
//! the same however the bytes come, and of a tar that readers agree on, the `tar` crate's.
#![no_main]

#[path = "../../crates/broker/src/tar_entries.rs"]
#[allow(dead_code)]
mod tar_entries;

use hostside_fuzz::{pieces, tarball, Src};
use libfuzzer_sys::fuzz_target;
use tar_entries::Entries;

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let (how, seed) = (s.u8(), s.u8());
    let mut made = tarball::Made { tar: Vec::new(), plain: true };
    if how == 0xff {
        made = tarball::Made { tar: s.0.to_vec(), plain: false };
    } else {
        tarball::entries(&mut s, &mut made, (0, 0), false);
        made.tar.resize(made.tar.len() + 1024, 0);
    }
    let mut whole = Entries::new();
    whole.feed(&made.tar);
    let mut parts = Entries::new();
    for piece in pieces(&made.tar, seed) {
        parts.feed(&piece);
    }
    for at in (0..made.tar.len() as u64).step_by(256).chain([u64::MAX]) {
        assert_eq!(whole.file_at(at), parts.file_at(at), "in pieces and whole, at {at}");
    }
    if made.plain {
        let mut archive = tar::Archive::new(&made.tar[..]);
        for entry in archive.entries().unwrap() {
            // A size in a PAX header may be a lie: what follows is then nobody's.
            let Ok(entry) = entry else { break };
            if entry.size() != entry.header().entry_size().unwrap_or(u64::MAX) {
                break;
            }
            // Of a PAX header 8 KiB are kept, and a longer name is cut there.
            if entry.size() > 0 && entry.path_bytes().len() < 8000 {
                let ours = whole.file_at(entry.raw_file_position()).map(|n| n.escape_ascii().to_string());
                assert_eq!(ours, Some(entry.path_bytes().escape_ascii().to_string()));
            }
        }
    }
    let half = made.tar.len() as u64 / 2;
    parts.forget_before(half);
    assert_eq!(whole.file_at(half), parts.file_at(half));
});
