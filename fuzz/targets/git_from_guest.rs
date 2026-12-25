//! What `hostside git` reads out of a sandbox (crates/cli, git/): a bundle's header, the facts
//! of its repository, its history; and a command's stream of lines (ndjson.rs).
//!
//! An object id that comes out is one, and nothing a `git` command line could take for an
//! option or a name: these ids are given to the host's own git.
#![no_main]

use hostside_client::git::{bundle::bundle_header, fetch, push};
use hostside_client::ndjson::{parse, Splitter};
use hostside_fuzz::{pieces, Io};
use libfuzzer_sys::fuzz_target;

fn id(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fuzz_target!(|data: &[u8]| {
    let Some((&seed, bytes)) = data.split_first() else { return };

    let header = bundle_header(bytes).ok();
    assert_eq!(bundle_header(Io::new(bytes, seed)).ok(), header, "in pieces and whole");
    if let Some(h) = header {
        assert!(id(&h.head) && h.prerequisites.iter().all(|p| id(p)));
        assert!(bytes[..h.pack_offset].ends_with(b"\n\n") && h.pack_offset <= 64 * 1024);
        assert_eq!(bytes[..h.pack_offset].iter().filter(|&&b| b == b'\n').count(), h.prerequisites.len() + 3);
    }

    let mut lines = Splitter::default();
    let mut whole = lines.push(bytes);
    whole.extend(lines.rest());
    let mut lines = Splitter::default();
    let mut parts: Vec<_> = pieces(bytes, seed).iter().flat_map(|p| lines.push(p)).collect();
    parts.extend(lines.rest());
    assert_eq!(parts, whole, "in pieces and whole");
    for line in &whole {
        assert!(!line.contains(&b'\n'));
        parse(line);
    }

    // As the CLI has it: what is no UTF-8 is replaced first.
    let text = String::from_utf8_lossy(bytes);
    if let Ok(Ok(commit)) = fetch::fuzz::probe(&text) {
        assert!(id(&commit), "{commit:?}");
    }
    if let Ok(history) = fetch::fuzz::history(&text) {
        assert!(history.iter().all(|(c, parents)| id(c) && parents.iter().all(|p| id(p))));
    }
    if let Ok(ids) = push::fuzz::facts(&text) {
        assert!(ids.iter().all(|i| id(i)), "{ids:?}");
    }
});
