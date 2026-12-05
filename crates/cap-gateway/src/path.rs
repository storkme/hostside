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

/// Whether a query string may pass: none always may; any, when the menu
/// says so; otherwise each `key=value` pair's key must be listed, as its
/// bytes stand (a key that needs decoding matches nothing).
pub fn query_allowed(query: Option<&str>, allow_any: bool, keys: &[String]) -> bool {
    let Some(q) = query.filter(|q| !q.is_empty()) else { return true };
    if allow_any {
        return true;
    }
    if keys.is_empty() {
        return false;
    }
    // Some servers part a query at `;` as at `&`: to those, `a=1;b=2` is two
    // keys where this read one. With a list of keys, the keys listed must be
    // the keys read; a `;` that belongs to a value is written `%3B`.
    if q.contains(';') {
        return false;
    }
    q.split('&').all(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        keys.iter().any(|k| k == key)
    })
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
