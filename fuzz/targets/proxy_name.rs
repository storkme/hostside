//! The name of a request and the policy's entries (crates/proxy, name.rs; crates/frame, names.rs).
//!
//! - A name taken is in its one form: taken again it is the same.
//! - It is no address to the C library, whose resolver would read it as one.
//! - The runner's rule for an entry (`hostside_frame::names`) and the proxy's agree: what the
//!   runner takes the proxy takes, unchanged, and a name the proxy made the runner takes.
//! - What a policy passes is an entry, or under a `*.` entry.
#![no_main]

use hostside_frame::names::valid_name;
use hostside_proxy::{fuzz::normalise, Policy};
use libfuzzer_sys::fuzz_target;

extern "C" {
    fn inet_aton(text: *const libc::c_char, out: *mut libc::in_addr) -> libc::c_int;
}

fn an_address(name: &str) -> bool {
    let c = std::ffi::CString::new(name).expect("no NUL in a name");
    let mut out = libc::in_addr { s_addr: 0 };
    // SAFETY: `c` is a C string and `out` an `in_addr`, both alive over the call.
    unsafe { inet_aton(c.as_ptr(), &mut out) != 0 }
}

fuzz_target!(|data: &[u8]| {
    let (entry, asked) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, data),
    };
    let name = normalise(asked);
    if let Some(name) = &name {
        assert_eq!(normalise(name.as_bytes()).as_ref(), Some(name));
        assert!(name.eq_ignore_ascii_case(std::str::from_utf8(asked).unwrap().trim_end_matches('.')));
        assert!(name.len() <= 253 && name.contains('.') && !name.starts_with('.') && !name.ends_with('.'));
        assert!(valid_name(name), "the runner refuses what the proxy takes: {name}");
        assert!(name.parse::<std::net::IpAddr>().is_err() && !an_address(name), "an address: {name}");
    }

    let Ok(entry) = std::str::from_utf8(entry) else { return };
    let policy = Policy { names: vec![entry.to_string()], ports: [443].into_iter().collect(), any_name: false };
    let made = policy.normalised();
    assert_eq!(made.normalised(), made);
    if valid_name(entry) {
        assert_eq!(policy.check(), Ok(()), "the proxy refuses what the runner takes: {entry}");
        assert_eq!(made, policy, "an exact entry was changed: {entry}");
    }
    if policy.check().is_ok() {
        assert_eq!(made.check(), Ok(()));
        // A `*.` entry over 253 bytes, which the runner refuses, is one no name is under.
        assert!(valid_name(&made.names[0]) || (made.names[0].starts_with("*.") && made.names[0].len() > 253));
        if let Some(name) = &name {
            let passes = made.passes(name, 443).is_ok();
            let due = match made.names[0].strip_prefix("*") {
                Some(under) => name.len() > under.len() && name.ends_with(under),
                None => *name == made.names[0],
            };
            assert_eq!(passes, due, "{} and {name}", made.names[0]);
            assert!(made.passes(name, 80).is_err());
        }
    }
});
