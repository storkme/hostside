//! PAX records (crates/agent, bundle_pax.rs): what is read is the whole payload, record by
//! record; records written are read back; an attribute's name survives its escaping.
#![no_main]

use hostside_agent::bundle_pax::{records, xattr_name, MAX_PAX};
use hostside_fuzz::{tarball::record, Src};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(found) = records(data) {
        let mut at = 0;
        for (key, value) in &found {
            assert!(!key.is_empty() && !key.contains(&b'=') && !key.contains(&0));
            // The length may have zeros before it, so it is found, not written again.
            let digits = data[at..].iter().position(|&b| b == b' ').unwrap();
            let len = digits + key.len() + value.len() + 3;
            assert_eq!(std::str::from_utf8(&data[at..at + digits]).unwrap().parse(), Ok(len));
            assert_eq!(&data[at + digits + 1..at + len], [key, b"=".as_slice(), value, b"\n"].concat());
            at += len;
        }
        assert_eq!(at, data.len(), "bytes that are in no record");
    }

    let mut s = Src(data);
    let mut pairs = Vec::new();
    while !s.is_empty() {
        let key: Vec<u8> = s.bytes().iter().copied().filter(|b| !b"=\0\n".contains(b)).collect();
        if !key.is_empty() {
            pairs.push((key, s.bytes().to_vec()));
        }
    }
    let written: Vec<u8> = pairs.iter().flat_map(|(k, v)| record(k, v)).collect();
    if written.len() <= MAX_PAX {
        let read = records(&written).expect("what was written reads");
        assert!(read.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).eq(pairs));
    }

    let escape = |name: &[u8]| name.iter().flat_map(|b| match b {
        b'%' => b"%25".to_vec(),
        b'=' => b"%3D".to_vec(),
        b => vec![*b],
    }).collect::<Vec<_>>();
    if let Ok(name) = xattr_name(data) {
        assert!(!name.is_empty() && name.len() <= 255 && !name.contains(&0));
        assert_eq!(xattr_name(&escape(&name)).unwrap(), name);
    }
    if !data.is_empty() && data.len() <= 255 && !data.contains(&0) {
        assert_eq!(xattr_name(&escape(data)).unwrap(), data);
    }
});
