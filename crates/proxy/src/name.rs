//! The name of a request, as the proxy takes one (docs/runner.md, *One
//! connection*, step 2), and the policy that judges it (step 3).
//!
//! A name is lower-cased and one trailing dot dropped; then it must be a
//! hostname: 1 to 253 bytes, labels of 1 to 63 ASCII letters, digits and
//! hyphens (a hyphen at neither end of a label), **with at least one dot**,
//! and not an address literal: its last label must not begin with a digit
//! (a decimal or a `0x`; no real top-level domain does, and the system's
//! resolver would read such a whole name as an address — `1.2.3.4`, and
//! `0x7f.0x0.0x0.0x1`, which glibc takes as 127.0.0.1; punycode's `xn--`
//! begins with a letter and stays). The bridge sends every address as a
//! name, literals included, so a literal arrives here and is refused here.
//! A name refused here never reaches the resolver, nor the log.

use crate::refusal::Refusal;

/// The most bytes in a name, without the root's dot (RFC 1035).
pub const NAME_MAX: usize = 253;
/// The most bytes in a label.
pub const LABEL_MAX: usize = 63;

/// The name as the proxy takes it: lower-cased, one trailing dot dropped,
/// and judged. `None` when it is not a hostname as above.
pub fn normalise(asked: &[u8]) -> Option<String> {
    let mut lower = asked.to_vec();
    lower.make_ascii_lowercase();
    let name: &[u8] = lower.strip_suffix(b".").unwrap_or(&lower);
    if name.is_empty() || name.len() > NAME_MAX {
        return None;
    }
    let mut labels = name.split(|&b| b == b'.');
    let mut count = 0usize;
    let mut last: &[u8] = &[];
    for label in labels.by_ref() {
        if !a_label(label) {
            return None;
        }
        count += 1;
        last = label;
    }
    // At least one dot: two labels at the least.
    if count < 2 {
        return None;
    }
    // An address literal is not a name: the system's resolver would read
    // such a whole name as one. A last label that begins with a digit — a
    // decimal (`1.2.3.4`, `1.2.3.4.`, `010.0.0.1`, `2130706433`) or a `0x`
    // (`0x7f.0x0.0x0.0x1`, glibc's 127.0.0.1) — is refused: no real
    // top-level domain begins with a digit. Punycode's `xn--` begins with a
    // letter and stays.
    if last[0].is_ascii_digit() {
        return None;
    }
    // ASCII, as the labels were judged: always UTF-8.
    String::from_utf8(name.to_vec()).ok()
}

fn a_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= LABEL_MAX
        && label.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && label[0] != b'-'
        && label[label.len() - 1] != b'-'
}

impl crate::Policy {
    /// The policy with its names taken as the proxy takes names: each
    /// lower-cased, one trailing dot dropped, a `*.` entry's suffix with
    /// them. An entry that is not a name as the proxy takes one (and whose
    /// suffix, for a `*.` entry, is not one) is kept as it is written.
    ///
    /// Kept is not harmless. Nothing here or in [`crate::Policy::passes`]
    /// judges an entry's form: an exact entry that is no name matches
    /// nothing (no request's name normalises to it), but a `*.` entry whose
    /// suffix has no dot does match: `*.com` passes every name under `com`.
    /// That no such entry is in a policy is [`crate::Policy::check`]'s to
    /// say, and its caller's to ask: the binary checks every policy line
    /// before it takes it (`main`, `checked`), and the runner refuses such a
    /// name before that. `Proxy::bind`, `Proxy::from_listener` and
    /// `Proxy::set_policy` do not check.
    pub fn normalised(&self) -> crate::Policy {
        crate::Policy {
            names: self
                .names
                .iter()
                .map(|n| match wildcard_suffix(n).and_then(|s| normalise(s.as_bytes())) {
                    Some(suffix) => format!("*.{suffix}"),
                    None => normalise(n.as_bytes()).unwrap_or_else(|| n.clone()),
                })
                .collect(),
            ports: self.ports.clone(),
            any_name: self.any_name,
        }
    }

    /// Step 3: whether the policy lets `name` (as the proxy takes it) go to
    /// `port`: the name on the list, exactly or under a `*.suffix` entry of
    /// it, or any name at all; and the port on the list. The name is judged
    /// first.
    pub fn passes(&self, name: &str, port: u16) -> Result<(), Refusal> {
        if !self.any_name && !self.names.iter().any(|n| entry_matches(n, name)) {
            return Err(Refusal::NotAllowed);
        }
        if !self.ports.contains(&port) {
            return Err(Refusal::Port);
        }
        Ok(())
    }

    /// Whether every entry of the policy is one the proxy takes: a hostname
    /// (as given, but for case and a trailing dot), or `*.` with a hostname
    /// of at least one dot after it. Anything else holding a `*` is not.
    /// The binary refuses a policy that fails this: its peer is the runner
    /// alone.
    pub fn check(&self) -> Result<(), usize> {
        match self.names.iter().position(|n| !an_entry(n)) {
            Some(i) => Err(i),
            None => Ok(()),
        }
    }
}

/// The suffix of a `*.suffix` entry, or `None` for any other entry.
fn wildcard_suffix(entry: &str) -> Option<&str> {
    entry.strip_prefix("*.").filter(|suffix| !suffix.contains('*'))
}

/// Whether an entry is one the proxy takes: a hostname, or `*.` with a
/// hostname of at least one dot after it.
fn an_entry(entry: &str) -> bool {
    match wildcard_suffix(entry) {
        Some(suffix) => normalise(suffix.as_bytes()).is_some(),
        None => !entry.contains('*') && normalise(entry.as_bytes()).is_some(),
    }
}

/// Whether an entry matches a name as the proxy takes it: exactly, or, for
/// a `*.suffix` entry, with the name under the suffix: at least one label
/// before it (the dot is in the match, so the suffix itself and a name
/// merely ending with its letters are never taken).
fn entry_matches(entry: &str, name: &str) -> bool {
    match wildcard_suffix(entry) {
        Some(suffix) => name.strip_suffix(suffix).is_some_and(|before| before.ends_with('.')),
        None => entry == name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_as_the_proxy_takes_them() {
        assert_eq!(normalise(b"example.com").as_deref(), Some("example.com"));
        assert_eq!(normalise(b"Example.COM.").as_deref(), Some("example.com"), "lower-cased, one trailing dot dropped");
        assert_eq!(normalise(b"crates.io").as_deref(), Some("crates.io"));
        assert_eq!(normalise(b"a-b.c-d.e").as_deref(), Some("a-b.c-d.e"));
        assert_eq!(normalise(b"xn--bcher-kva.example").as_deref(), Some("xn--bcher-kva.example"), "punycode is a name");
        assert_eq!(normalise(b"0x7f.example").as_deref(), Some("0x7f.example"), "a first label that looks hex is a name; only the last label is judged");
        assert_eq!(normalise(b"x1y.example").as_deref(), Some("x1y.example"));
        let longest = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(longest.len(), 253);
        assert_eq!(normalise(longest.as_bytes()).as_deref(), Some(longest.as_str()));
        assert_eq!(normalise(format!("{longest}.").as_bytes()).as_deref(), Some(longest.as_str()));
    }

    #[test]
    fn names_that_are_not() {
        let bad: &[&[u8]] = &[
            b"",
            b".",
            b"..",
            b"example",
            b"example..com",
            b".example.com",
            b"example.com..",
            b"-a.example.com",
            b"a-.example.com",
            b"a_b.example.com",
            b"a b.example.com",
            b"a/b.example.com",
            b"a@b.example.com",
            b"[::1]",
            b"::1",
            b"::ffff:1.2.3.4",
            b"1.2.3.4",
            b"1.2.3.4.",
            b"127.1",
            b"0x7f.1",
            b"0x7f.0x0.0x0.0x1",
            b"example.0x1",
            b"a.1com",
            b"010.0.0.1",
            b"2130706433",
            b"example.123",
            &[b'a'; 64],
            &vec![b'a'; NAME_MAX + 1],
            &[0xff, b'.', b'c'],
            b"\xc3\xa9xample.com",
        ];
        for name in bad {
            assert!(normalise(name).is_none(), "{:?}", String::from_utf8_lossy(name));
        }
        // A label of 64 is too long; one of 63 is fine.
        let mut long = vec![b'a'; LABEL_MAX + 1];
        long.extend_from_slice(b".com");
        assert!(normalise(&long).is_none());
        let mut ok = vec![b'a'; LABEL_MAX];
        ok.extend_from_slice(b".com");
        assert!(normalise(&ok).is_some());
    }

    #[test]
    fn the_policy_judges_the_name_then_the_port() {
        let policy = crate::Policy { names: vec!["example.com".into()], ports: vec![443], any_name: false };
        assert_eq!(policy.passes("example.com", 443), Ok(()));
        assert_eq!(policy.passes("other.com", 443), Err(Refusal::NotAllowed));
        assert_eq!(policy.passes("example.com", 80), Err(Refusal::Port));
        assert_eq!(policy.passes("other.com", 80), Err(Refusal::NotAllowed), "the name first");
        assert_eq!(policy.passes("example.org", 443), Err(Refusal::NotAllowed), "exact: no suffix");
        let any = crate::Policy { names: vec![], ports: vec![443], any_name: true };
        assert_eq!(any.passes("other.com", 443), Ok(()));
        assert_eq!(any.passes("other.com", 80), Err(Refusal::Port));
        // The policy's names are taken as names.
        let p = crate::Policy { names: vec!["Example.COM.".into()], ports: vec![443], any_name: false }.normalised();
        assert_eq!(p.passes("example.com", 443), Ok(()));
        assert_eq!(p.check(), Ok(()));
        assert_eq!(crate::Policy { names: vec!["ok.com".into(), "literal".into()], ports: vec![], any_name: false }.check(), Err(1));
    }

    #[test]
    fn a_wildcard_matches_under_its_suffix_never_the_suffix() {
        let policy = crate::Policy {
            names: vec!["*.example.org".into()],
            ports: vec![443],
            any_name: false,
        };
        assert_eq!(policy.check(), Ok(()));
        for name in ["a.example.org", "a.b.example.org", "x-y.example.org"] {
            assert_eq!(policy.passes(name, 443), Ok(()), "{name}");
        }
        // `passes` takes a name as the proxy takes it (the handshake
        // normalises first), so these are the real shapes it can be.
        for name in ["example.org", "evilexample.org", "xexample.org", "other.com"] {
            assert_eq!(policy.passes(name, 443), Err(Refusal::NotAllowed), "{name}");
        }
        // The entry is taken as an entry: case and one trailing dot forgiven.
        let p = crate::Policy { names: vec!["*.Example.ORG.".into()], ports: vec![443], any_name: false };
        assert_eq!(p.check(), Ok(()));
        assert_eq!(p.normalised().names, vec!["*.example.org".to_string()]);
        assert_eq!(p.normalised().passes("a.example.org", 443), Ok(()));
        // What check refuses: a star anywhere but the `*.` at the front, a
        // suffix that is not a hostname of at least one dot.
        for bad in ["*", "*.", "*.com", "*example.org", "a*b.com", "*.ex*ample.org", "*.EXAMPLE", ".*.example.org"] {
            assert_eq!(crate::Policy { names: vec![bad.into()], ports: vec![443], any_name: false }.check(), Err(0), "{bad}");
        }
        // What an entry `check` refuses would do if it were taken unchecked: an exact
        // one that is no name matches nothing, a wildcard over a bare suffix matches
        // every name under it. `check` is what keeps it out, not `passes`.
        let unchecked = crate::Policy { names: vec!["*.com".into(), "localhost".into()], ports: vec![443], any_name: false }.normalised();
        assert_eq!(unchecked.names, vec!["*.com".to_string(), "localhost".to_string()], "kept as written");
        assert_eq!(unchecked.check(), Err(0));
        assert_eq!(unchecked.passes("anything.com", 443), Ok(()));
        assert_eq!(unchecked.passes("anything.org", 443), Err(Refusal::NotAllowed));
        // Mixed: the star is judged by its place.
        assert_eq!(crate::Policy { names: vec!["ok.com".into(), "*.".into()], ports: vec![], any_name: false }.check(), Err(1));
        // A wildcard and an exact entry together; `any_name` needs no names.
        let both = crate::Policy { names: vec!["example.com".into(), "*.example.org".into()], ports: vec![443], any_name: false };
        assert_eq!(both.check(), Ok(()));
        assert_eq!(both.passes("example.com", 443), Ok(()));
        assert_eq!(both.passes("a.example.org", 443), Ok(()));
        assert_eq!(both.passes("a.other.com", 443), Err(Refusal::NotAllowed));
        let any = crate::Policy { names: vec![], ports: vec![443], any_name: true };
        assert_eq!(any.passes("a.example.org", 443), Ok(()));
        // A port still judged after the name.
        assert_eq!(policy.passes("a.example.org", 80), Err(Refusal::Port));
    }
}
