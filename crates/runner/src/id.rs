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

pub use hostside_frame::names::{name_fault, valid_name};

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
