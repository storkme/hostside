//! Validation of the bundle header used to transfer Git objects.
//!
//! A header is not evidence that its pack is safe: a caller must still validate
//! the pack in quarantine before making its objects or its ref visible.

use std::io::{self, Read};

const HEADER_MAX: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct BundleHeader {
    pub prerequisites: Vec<String>,
    pub head: String,
    pub pack_offset: usize,
}

/// Read the v2, single-HEAD bundle format used for sandbox transfers.
pub fn bundle_header(mut input: impl Read) -> io::Result<BundleHeader> {
    let mut bytes = Vec::new();
    input.by_ref().take(HEADER_MAX as u64).read_to_end(&mut bytes)?;
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
    const MAGIC: &[u8] = b"# v2 git bundle\n";
    if !bytes.starts_with(MAGIC) {
        return Err(invalid("not a v2 git bundle"));
    }
    let end = bytes.windows(2).position(|w| w == b"\n\n")
        .ok_or_else(|| invalid("bundle header is incomplete or too large"))?;
    if end < MAGIC.len() {
        return Err(invalid("bundle header does not name one HEAD"));
    }
    let mut prerequisites = Vec::new();
    let mut head = None;
    let oid = |s: &[u8]| s.len() == 40 && s.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
    for line in bytes[MAGIC.len()..end].split(|b| *b == b'\n') {
        if line.first() == Some(&b'-') && line.len() >= 41 && oid(&line[1..41])
            && (line.len() == 41 || line[41] == b' ')
        {
            prerequisites.push(String::from_utf8(line[1..41].to_vec()).unwrap());
        } else if line.len() == 45 && oid(&line[..40]) && &line[40..] == b" HEAD" && head.is_none() {
            head = Some(String::from_utf8(line[..40].to_vec()).unwrap());
        } else {
            return Err(invalid("unexpected bundle header line"));
        }
    }
    Ok(BundleHeader {
        prerequisites,
        head: head.ok_or_else(|| invalid("bundle header does not name one HEAD"))?,
        pack_offset: end + 2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_header_and_pack_offset() {
        let parent = "a".repeat(40);
        let tip = "b".repeat(40);
        let data = format!("# v2 git bundle\n-{parent} parent\n{tip} HEAD\n\nPACK");
        let h = bundle_header(data.as_bytes()).unwrap();
        assert_eq!(h.prerequisites, [parent]);
        assert_eq!(h.head, tip);
        assert_eq!(&data.as_bytes()[h.pack_offset..], b"PACK");
    }

    #[test]
    fn refuses_other_formats_and_refs() {
        let tip = "a".repeat(40);
        for data in [format!("# v3 git bundle\n{tip} HEAD\n\n"),
            format!("# v2 git bundle\n{tip} refs/heads/main\n\n"),
            format!("# v2 git bundle\n{tip} HEAD\n{tip} HEAD\n\n"),
            format!("# v2 git bundle\n{tip} HEAD\n")] {
            assert!(bundle_header(data.as_bytes()).is_err());
        }
    }
}
