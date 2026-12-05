//! Ids and names, validated before anything is made: the broker's id of a
//! guest, and the names of a policy as the proxy takes them (docs/runner.md,
//! *One connection*, step 2, and *The API*).

/// An id: `^[a-z0-9][a-z0-9-]{0,39}$`. The broker's, opaque to the runner.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 40 {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// An entry of a policy, as the proxy's binary takes one (its `Policy::check`): a hostname,
/// or `*.` with a hostname: a hostname has at most 253 bytes, in labels of ASCII letters,
/// digits and hyphens (a label 1 to 63 bytes, neither empty nor starting or ending with a
/// hyphen), **at least one dot**, and a **last label that does not begin with a digit** (the
/// resolver would read `1.2.3.4` or `0x7f.0.0.1` as an address); a `*.` entry's suffix is a
/// hostname with at least one dot, and nothing else may hold a `*`. Beyond the proxy, which
/// forgives case and a trailing dot, the runner insists on lower-case and no trailing dot:
/// a policy is exact, and the broker's profiles are written so. A line the proxy would refuse
/// ends it (exit 2), so nothing the runner refuses here reaches it.
pub fn valid_name(name: &str) -> bool {
    name_fault(name).is_none()
}

/// Why an entry is refused, in a closed word (never the entry); `None` when it is one.
pub fn name_fault(name: &str) -> Option<&'static str> {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Some("length_or_ascii");
    }
    if let Some(suffix) = name.strip_prefix("*.") {
        if suffix.contains('*') {
            return Some("wildcard");
        }
        return hostname_fault(suffix, "a wildcard's suffix");
    }
    if name.contains('*') {
        return Some("wildcard");
    }
    hostname_fault(name, "a name")
}

/// The rules both judge by; `what` is for the caller's word (unused here: the words are closed).
fn hostname_fault(name: &str, _what: &'static str) -> Option<&'static str> {
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Some("length_or_ascii");
    }
    if name.ends_with('.') {
        return Some("trailing_dot");
    }
    if name.contains(':') || name.contains('[') || name.contains(']') {
        return Some("address_literal");
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Some("no_dot");
    }
    if labels[0].is_empty() {
        return Some("label");
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Some("label");
        }
        if !label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Some("case_or_character");
        }
        if label.bytes().any(|c| c.is_ascii_uppercase()) {
            return Some("case_or_character");
        }
    }
    if labels.last().unwrap().as_bytes()[0].is_ascii_digit() {
        return Some("address_literal");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(valid_id("v-12"));
        assert!(valid_id("a"));
        assert!(valid_id(&"a".repeat(40)));
        assert!(!valid_id(&"a".repeat(41)));
        assert!(!valid_id(""));
        assert!(!valid_id("-abc"));
        assert!(!valid_id("Abc"));
        assert!(!valid_id("a_b"));
        assert!(!valid_id("a.b"));
        assert!(!valid_id("../x"));
        assert!(!valid_id("a\n"));
    }

    #[test]
    fn names() {
        for good in ["github.com", "a.b", "x-y.z-w.example", "1.2.com", "crates.io", "xn--r8jz45g.xn--zckzah", "*.github.com", "*.example.co.uk"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "", "localhost", "GitHub.com", "github.com.", "github..com", ".github.com", "github.com-*", "*.github.com.*", "*.*.com",
            "127.0.0.1", "::1", "[::1]", "1.2.3", "a.2b", "0x7f.0.0.1", "github.com..", "-a.b", "a-.b", "git hub.com", "github.com:443",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(!valid_name("*.com"), "a wildcard's suffix has at least one dot");
        assert!(!valid_name("*com"), "a star alone");
        assert!(!valid_name("*"), "a star alone");
        assert!(valid_name(&format!("{}.{}", "a".repeat(63), "b".repeat(63))));
        assert!(name_fault("*.x") == Some("no_dot"));
        assert!(name_fault("*a.b") == Some("wildcard"));
        assert!(name_fault("localhost") == Some("no_dot"));
        assert!(name_fault("A.b") == Some("case_or_character"));
        assert!(name_fault("127.0.0.1") == Some("address_literal"));
        assert!(name_fault("a.2b") == Some("address_literal"));
    }
}
