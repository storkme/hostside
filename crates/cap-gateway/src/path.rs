//! The one shape of path the gateway takes (proposal 0005, `H-17`).
//!
//! A caller's path is never decoded, joined or cleaned. It is either in the
//! plain form below, or it is refused; and what goes on to a tool is built
//! from the pieces that passed, never from the caller's bytes as they came.
//!
//! The plain form: `/` and whole segments, each of one or more of the bytes
//! a URI leaves unreserved or uses as a sub-delimiter. So no `%` (nothing is
//! percent-encoded, and so nothing can be encoded twice), no `\`, no empty
//! segment (`//`, a trailing `/`), no `.` or `..` (nor `..;` or `.;…`, which
//! some servers read as them), no control byte, nothing
//! outside ASCII.

/// The longest path taken.
pub const PATH_MAX: usize = 2048;

fn plain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@')
}

fn plain_segment(seg: &str) -> bool {
    // A segment is also judged as far as its first `;`: servers that read `;`
    // as the start of a path parameter (Tomcat, Jetty, Spring) take `..;` and
    // `.;x` for `..` and `.`, and would walk out of a prefix (an earlier review
    // found this).
    let before_params = seg.split(';').next().unwrap_or("");
    !seg.is_empty() && seg != "." && seg != ".." && before_params != "." && before_params != ".." && seg.bytes().all(plain_byte)
}

/// Whether `path` is in the plain form: `/seg` once or more.
pub fn canonical(path: &str) -> bool {
    path.len() <= PATH_MAX && path.starts_with('/') && path[1..].split('/').all(plain_segment)
}

/// A call as its path names it.
#[derive(Debug, PartialEq, Eq)]
pub struct Call<'a> {
    /// The capability asked for: any plain segment, on the menu or not.
    pub cap: &'a str,
    /// What follows it: `""`, or `/seg` once or more.
    pub rest: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    /// Not in the plain form.
    Bad,
    /// Plain, and not `/call/<cap>…`.
    NotACall,
}

pub fn parse_call(path: &str) -> Result<Call<'_>, PathError> {
    if !canonical(path) {
        return Err(PathError::Bad);
    }
    let after = path.strip_prefix("/call/").ok_or(PathError::NotACall)?;
    match after.find('/') {
        None => Ok(Call { cap: after, rest: "" }),
        Some(i) => Ok(Call { cap: &after[..i], rest: &after[i..] }),
    }
}

/// Whether a menu's prefixes admit `rest`, on whole segments: `/read` admits
/// `/read` and `/read/x`, never `/readme`.
pub fn prefix_allows(prefixes: &[String], rest: &str) -> bool {
    let rest = if rest.is_empty() { "/" } else { rest };
    prefixes.iter().any(|p| {
        p == "/" || rest == p || (rest.len() > p.len() && rest.starts_with(p.as_str()) && rest.as_bytes()[p.len()] == b'/')
    })
}

/// Why a query string may not pass: the first fault [`query_refused`] finds,
/// for the refusal's message and the log's line beside it.
#[derive(Debug, PartialEq, Eq)]
pub enum QueryFault<'a> {
    /// A raw `;`. Some servers part a query at `;` as at `&` (Rack before
    /// 3.0, Python's `parse_qs` before 3.10): to those, `state=open;admin=1`
    /// is two keys, where this read one listed key and its value. A call
    /// that leaves with a credential is refused it, so that the keys the
    /// menu lists are the keys its upstream reads; a `;` that belongs to a
    /// value is written `%3B`.
    SecondSeparator,
    /// The key of the first pair the list does not cover, as its bytes
    /// stand. Never a value.
    Key(&'a str),
}

/// The first reason a query string may not pass, and the one judgement of it:
/// `query_allowed` is this in a plain yes and no, and whoever builds the
/// refusal's message and the log's line asks here, never over the query again.
/// The key is the pair's key as its bytes stand, so the caller's message can
/// name it when it is a plain name ([`plain_name`]), and is never a value.
pub fn query_refused<'a>(query: Option<&'a str>, allow_any: bool, keys: &[String]) -> Option<QueryFault<'a>> {
    let q = query.filter(|q| !q.is_empty())?;
    if allow_any {
        return None;
    }
    fn key_of(pair: &str) -> &str {
        pair.split('=').next().unwrap_or("")
    }
    // Before the list is looked at: the answer does not tell an empty list from another.
    // Some servers part a query at `;` as at `&`: to those, `a=1;b=2` is two
    // keys where this read one. With a list of keys, the keys listed must be
    // the keys read; a `;` that belongs to a value is written `%3B`.
    if q.contains(';') {
        return Some(QueryFault::SecondSeparator);
    }
    let pair = q.split('&').find(|pair| !keys.iter().any(|k| *k == key_of(pair)))?;
    Some(QueryFault::Key(key_of(pair)))
}

/// Whether a query string may pass: none always may; any, when the menu
/// says so; otherwise each `key=value` pair's key must be listed, as its
/// bytes stand (a key that needs decoding matches nothing).
pub fn query_allowed(query: Option<&str>, allow_any: bool, keys: &[String]) -> bool {
    query_refused(query, allow_any, keys).is_none()
}

/// Whether a name the caller sent may be said back to the caller: ASCII
/// letters and digits, `.`, `_` and `-`, and short. The one rule for echoing
/// a caller's bytes in a refusal's message: a capability name
/// (`serve::not_granted`) and a query key (`plan::query_refusal`) are named
/// by it, and nothing else the caller sent ever is.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_plain_form_is_a_path() {
        for ok in ["/a", "/call/web.fetch/read", "/a/b-c_d~e/f:g@h", "/x/(y)/z,w;v=1", "/..a/b..", "/..."] {
            assert!(canonical(ok), "{ok}");
        }
        let long = format!("/{}", "a".repeat(PATH_MAX));
        for bad in [
            "", "a", "/", "//", "/a/", "/a//b", "/.", "/..", "/a/./b", "/a/../b", "/a/..", "/a%2fb", "/a%2Fb", "/%2e%2e/x",
            "/a\\b", "/a b", "/a\tb", "/a\0b", "/a\nb", "/a?b", "/a#b", "/é", "/a/\u{202e}b", "/a\"b", "/a<b", "/{a}", "/a|b", "/a^b", "/a`b",
            "/a[b]", "/a%", long.as_str(),
        ] {
            assert!(!canonical(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_call_names_a_capability_and_a_rest() {
        assert_eq!(parse_call("/call/web.fetch"), Ok(Call { cap: "web.fetch", rest: "" }));
        assert_eq!(parse_call("/call/web.fetch/read"), Ok(Call { cap: "web.fetch", rest: "/read" }));
        assert_eq!(parse_call("/call/a/b/c"), Ok(Call { cap: "a", rest: "/b/c" }));
        assert_eq!(parse_call("/_grants"), Err(PathError::NotACall));
        assert_eq!(parse_call("/call"), Err(PathError::NotACall));
        assert_eq!(parse_call("/calls/x"), Err(PathError::NotACall));
        for bad in ["/call/", "/call//x", "/call/a/../b", "/call/a/%2e%2e/b", "/call/a/b/", "/call/a\\b"] {
            assert_eq!(parse_call(bad), Err(PathError::Bad), "{bad}");
        }
    }

    #[test]
    fn a_prefix_ends_on_a_segment() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(prefix_allows(&p(&["/read"]), "/read"));
        assert!(prefix_allows(&p(&["/read"]), "/read/x/y"));
        assert!(!prefix_allows(&p(&["/read"]), "/read_secret"));
        assert!(!prefix_allows(&p(&["/read"]), "/readme"));
        assert!(!prefix_allows(&p(&["/read"]), "/rea"));
        assert!(!prefix_allows(&p(&["/read"]), ""));
        assert!(!prefix_allows(&p(&["/read/x"]), "/read"));
        assert!(prefix_allows(&p(&["/a", "/b/c"]), "/b/c/d"));
        assert!(!prefix_allows(&p(&["/a", "/b/c"]), "/b"));
        assert!(prefix_allows(&p(&["/"]), ""));
        assert!(prefix_allows(&p(&["/"]), "/anything/at/all"));
    }

    #[test]
    fn a_refused_query_says_its_first_fault_and_never_a_value() {
        let keys = vec!["q".to_string(), "page".to_string()];
        assert_eq!(query_refused(None, false, &keys), None);
        assert_eq!(query_refused(Some(""), false, &keys), None, "an empty query is none");
        assert_eq!(query_refused(Some("anything=%00;admin"), true, &[]), None, "any query is any query");
        // With nothing listed, the first key of it is the one not allowed: no key is.
        assert_eq!(query_refused(Some("beta=1&admin=2"), false, &[]), Some(QueryFault::Key("beta")));
        // The first pair that is not listed, by its key alone, never a value.
        assert_eq!(query_refused(Some("q=secret&admin=hush"), false, &keys), Some(QueryFault::Key("admin")));
        assert_eq!(query_refused(Some("q=1&admin=hush&x=2"), false, &keys), Some(QueryFault::Key("admin")));
        // As its bytes stand: encoded, odd, empty, and a bare key.
        assert_eq!(query_refused(Some("q=1&st%61te=open"), false, &keys), Some(QueryFault::Key("st%61te")));
        assert_eq!(query_refused(Some("q!x=1"), false, &keys), Some(QueryFault::Key("q!x")));
        assert_eq!(query_refused(Some("q=1&"), false, &keys), Some(QueryFault::Key("")));
        assert_eq!(query_refused(Some("q"), false, &keys), None);
        // The separator, whatever the pairs around it say.
        assert_eq!(query_refused(Some("q=1;admin=1"), false, &keys), Some(QueryFault::SecondSeparator));
        assert_eq!(query_refused(Some(";"), false, &keys), Some(QueryFault::SecondSeparator));
        assert_eq!(query_refused(Some("beta=1;x=2"), false, &[]), Some(QueryFault::SecondSeparator), "an empty list answers as any other");
    }

    #[test]
    fn a_plain_name_is_short_ascii_letters_and_digits_and_no_more() {
        for yes in ["web.fetch", "git_push-2", "a", "A.9_"] {
            assert!(plain_name(yes), "{yes}");
        }
        let long = "a".repeat(65);
        for no in ["", &long, "a b", "a!b", "café", "a\nb", "a;b", "a/b", "%71"] {
            assert!(!plain_name(no), "{no:?}");
        }
        assert!(plain_name(&"a".repeat(64)), "64 is plain");
    }

    #[test]
    fn a_query_passes_by_its_keys() {
        let keys = vec!["q".to_string(), "page".to_string()];
        assert!(query_allowed(None, false, &[]));
        assert!(query_allowed(Some(""), false, &[]));
        assert!(!query_allowed(Some("q=1"), false, &[]));
        assert!(query_allowed(Some("anything=%00&x"), true, &[]));
        assert!(query_allowed(Some("q=1"), false, &keys));
        assert!(query_allowed(Some("q=a%20b&page=2&q=3"), false, &keys));
        assert!(query_allowed(Some("q"), false, &keys));
        assert!(!query_allowed(Some("q=1&admin=1"), false, &keys));
        assert!(!query_allowed(Some("%71=1"), false, &keys), "an encoded key is not the key");
        assert!(!query_allowed(Some("q=1&"), false, &keys), "an empty pair");
        assert!(!query_allowed(Some("=1"), false, &keys));
        assert!(!query_allowed(Some("q=1;admin=1"), false, &keys), "a second separator some servers read");
        assert!(query_allowed(Some("q=1%3Badmin"), false, &keys), "written out, it is part of the value");
        assert!(query_allowed(Some("q=1;admin=1"), true, &[]), "any query is any query");
        assert!(!query_allowed(Some("Q=1"), false, &keys));
    }
}
