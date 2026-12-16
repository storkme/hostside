//! The entry rule of a proxy's policy (docs/runner.md, *The proxy*), in one place: the runner holds
//! every entry to it, the broker's profile parser and a client's own names (`allow`, HS-157) are
//! judged by it, so a name the broker takes is one the runner takes. std only.

/// An entry of a policy, as the proxy's binary takes one (its `Policy::check`): a hostname,
/// or `*.` with a hostname: a hostname has at most 253 bytes, in labels of ASCII letters,
/// digits and hyphens (a label 1 to 63 bytes, neither empty nor starting or ending with a
/// hyphen), **at least one dot**, and a **last label that does not begin with a digit** (the
/// resolver would read a dotted-number name or `0x7f.0.0.1` as an address); a `*.` entry's suffix is a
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
    fn the_rule() {
        for good in ["a.b", "api.example.com", "*.example.com", "xn--a.example"] {
            assert_eq!(name_fault(good), None, "{good}");
        }
        for (bad, why) in [
            ("", "length_or_ascii"),
            ("localhost", "no_dot"),
            ("192.0.2.7", "address_literal"),
            ("a.example.", "trailing_dot"),
            ("*", "wildcard"),
            ("*.com", "no_dot"),
            ("A.example", "case_or_character"),
            ("a..example", "label"),
            ("-a.example", "label"),
        ] {
            assert_eq!(name_fault(bad), Some(why), "{bad:?}");
        }
        assert!(name_fault(&format!("{}.com", "a".repeat(250))).is_some());
    }
}
