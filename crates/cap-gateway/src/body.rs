//! What an `http_route`'s body may say (docs/cap.md, *Body rules*; proposal
//! 0006, `R-23`, `H-21`).
//!
//! A route's path is one operation; its body is the rest of what is asked.
//! A menu entry that lists the body's keys (`body_keys`) holds a body to
//! what the entry is for: those top-level keys and no other, each once,
//! each a string, a number or a boolean. On that it may say more: that
//! some keys hold no mention (`no_mentions`), that some hold one of a few
//! strings (`body_values`), that some must be there (`body_require`), and that one names the head branch of a new
//! pull request, under the calling grant's prefix (`github_pull_head_key`).
//!
//! A body is judged from its own bytes, read whole, before anything is
//! connected to. It is sent on exactly as it came or not at all: nothing
//! here rewrites one. So what is judged must be what the upstream will
//! read, and every reading two parsers could differ on is refused: bytes
//! that are not UTF-8, anything after the object, and **a key named
//! twice** (GitHub keeps the last; another reader keeps the first).
//!
//! Nothing nested is read, so nothing nested is sent: an array or an
//! object under an allowed key refuses the body.

use std::collections::BTreeMap;
use std::fmt;

use hyper::StatusCode;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::backend::Refusal;
use crate::gitpkt;

const fn content(message: &'static str) -> Refusal {
    Refusal { word: "content", status: StatusCode::UNPROCESSABLE_ENTITY, message: std::borrow::Cow::Borrowed(message) }
}

pub const NOT_AN_OBJECT: Refusal = content("the body is not one JSON object");
pub const TWICE: Refusal = content("the body names a key twice");
pub const KEY: Refusal = content("the body has a key this capability does not take");
pub const NESTED: Refusal = content("a value in the body is not a string, a number or a boolean");
pub const NOT_TEXT: Refusal = content("a value in the body that must be a string is not one");
pub const MENTION: Refusal = content("the body holds an @ or a character reference (&#, &commat) where this capability takes none");
pub const MISSING: Refusal = content("the body lacks a key this capability requires");
pub const VALUE: Refusal = content("a value in the body is not one this capability takes");
pub const HEAD: Refusal = content("the body does not name a branch as the pull request's head");
/// The one failure of a body that is not `content`: the head is a branch,
/// and not one of the caller's. "This is not yours", where the rest say
/// "change what you sent".
pub const HEAD_OUTSIDE: Refusal = Refusal { word: "scope", status: StatusCode::FORBIDDEN, message: std::borrow::Cow::Borrowed("the head is not one of this capability's own branches; name a head branch under the prefix listed at GET /_grants, no other head will be taken") };

/// A capability's body rules, for one grant: the menu's, with the head
/// prefix the grant is held to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyRules {
    /// The top-level keys a body may have. Empty: no rule is set, and the
    /// body is not read.
    pub keys: Vec<String>,
    /// The keys whose values hold no mention.
    pub no_mentions: Vec<String>,
    /// A key to the strings its value may be.
    pub values: BTreeMap<String, Vec<String>>,
    /// The keys that must be there.
    pub require: Vec<String>,
    /// The key that names a new pull request's head branch, and the prefix
    /// that branch must be under.
    pub head: Option<(String, String)>,
}

/// A top-level value, as far as a rule reads one.
enum Leaf {
    Text(String),
    /// A number or a boolean.
    Plain,
    /// An array, an object or `null`.
    Other,
}

struct LeafVisitor;

impl<'de> Visitor<'de> for LeafVisitor {
    type Value = Leaf;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<Leaf, E> {
        Ok(Leaf::Text(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Leaf, E> {
        Ok(Leaf::Text(v))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Leaf, E> {
        Ok(Leaf::Plain)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Leaf, E> {
        Ok(Leaf::Plain)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Leaf, E> {
        Ok(Leaf::Plain)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Leaf, E> {
        Ok(Leaf::Plain)
    }

    fn visit_unit<E>(self) -> Result<Leaf, E> {
        Ok(Leaf::Other)
    }

    // What is nested is read to its end, so that the body is known to be
    // JSON, and none of it is kept: the body is refused for holding it.
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Leaf, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Leaf::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Leaf, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Leaf::Other)
    }
}

struct LeafSeed;

impl<'de> DeserializeSeed<'de> for LeafSeed {
    type Value = Leaf;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Leaf, D::Error> {
        d.deserialize_any(LeafVisitor)
    }
}

/// The top level of a body: its keys in the order they came, each as it
/// decodes (`"\u0062ody"` is `"body"`, and is a second `"body"`).
struct Top;

impl<'de> Visitor<'de> for Top {
    type Value = Vec<(String, Leaf)>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            seen.push((key, map.next_value_seed(LeafSeed)?));
        }
        Ok(seen)
    }
}

impl<'de> DeserializeSeed<'de> for Top {
    type Value = Vec<(String, Leaf)>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl BodyRules {
    /// Whether the body is under rules: it is read as JSON only if it is.
    pub fn any(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Judges a body, whole. `Content-Type` is not asked: the bytes are.
    pub fn judge(&self, body: &[u8]) -> Result<(), Refusal> {
        // UTF-8 first, all of it: what one parser repairs another refuses.
        let text = std::str::from_utf8(body).map_err(|_| NOT_AN_OBJECT)?;
        let mut de = serde_json::Deserializer::from_str(text);
        let top = Top.deserialize(&mut de).map_err(|_| NOT_AN_OBJECT)?;
        de.end().map_err(|_| NOT_AN_OBJECT)?;

        for (i, (key, leaf)) in top.iter().enumerate() {
            if top[..i].iter().any(|(k, _)| k == key) {
                return Err(TWICE);
            }
            if !self.keys.contains(key) {
                return Err(KEY);
            }
            if matches!(leaf, Leaf::Other) {
                return Err(NESTED);
            }
        }
        if self.require.iter().any(|key| !top.iter().any(|(k, _)| k == key)) {
            return Err(MISSING);
        }
        let value = |key: &str| top.iter().find(|(k, _)| k == key).map(|(_, leaf)| leaf);
        for key in &self.no_mentions {
            match value(key) {
                None => {}
                Some(Leaf::Text(text)) if !mentions(text) => {}
                Some(Leaf::Text(_)) => return Err(MENTION),
                Some(_) => return Err(NOT_TEXT),
            }
        }
        for (key, allowed) in &self.values {
            match value(key) {
                None => {}
                Some(Leaf::Text(text)) if allowed.contains(text) => {}
                Some(_) => return Err(VALUE),
            }
        }
        if let Some((key, prefix)) = &self.head {
            let Some(Leaf::Text(head)) = value(key) else { return Err(HEAD) };
            if !branch_name(head) {
                return Err(HEAD);
            }
            if !under(head, prefix) {
                return Err(HEAD_OUTSIDE);
            }
        }
        Ok(())
    }
}

/// Whether `name` is a name Git would take for a branch. So it is not
/// `owner:branch`, which names another repository's.
pub fn branch_name(name: &str) -> bool {
    gitpkt::check_ref_format(&format!("refs/heads/{name}"))
}

/// Whether a branch is under a prefix, as a push's ref is judged: on the
/// bytes as they are, and the prefix alone is not under itself.
pub fn under(branch: &str, prefix: &str) -> bool {
    branch.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty())
}

/// Whether a string could mention someone (proposal 0006, `R-23`, `K-27`):
/// it holds an `@`, or `&#` (a numeric character reference: one for `@`,
/// or one for a letter after an `@` elsewhere), or `&commat` in any case.
///
/// Nothing around an `@` is read, on purpose. GitHub does not publish what
/// it takes for a mention, and every narrower rule tried was a bet on its
/// renderer that lost: `_x_@name` (emphasis takes the `_`), `&#64name`
/// without its `;`, `&#4294967360;name` (the number wraps to 64). So a
/// mail address is refused too, and code that holds an `@`. `＠` (U+FF20)
/// is not an `@`, here or at GitHub.
pub fn mentions(text: &str) -> bool {
    let b = text.as_bytes();
    b.contains(&b'@') || b.windows(2).any(|w| w == b"&#") || b.windows(7).any(|w| w.eq_ignore_ascii_case(b"&commat"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> BodyRules {
        BodyRules { keys: vec!["title".into(), "body".into(), "head".into(), "base".into(), "draft".into()], ..Default::default() }
    }

    /// An address, made of its halves: the repository's scrub reads a
    /// written-out one as somebody's.
    fn mail(user: &str, domain: &str) -> String {
        format!("{user}@{domain}")
    }

    #[test]
    fn the_mention_rule_takes_no_at_and_no_reference() {
        let refused = [
            "@name".to_string(),
            "thanks @name".into(),
            "(@name)".into(),
            "@org/team".into(),
            "`@name`".into(),
            // Each of these passed a narrower rule and is a mention to GitHub.
            "_x_@name".into(),
            "__x__@name".into(),
            "_@name_".into(),
            "@&#110;ame".into(),
            "&#64name".into(),
            "&#64;name".into(),
            "&#X40name".into(),
            "&#x40;name".into(),
            "x&nbsp@name".into(),
            "x&#32@name".into(),
            "&#4294967360;name".into(),
            "www.example.test@name".into(),
            "&commat;name".into(),
            "&COMMAT;name".into(),
            "&CoMmAt;name".into(),
            "&commatname".into(),
            // The cost: none of these would have notified anyone.
            mail("someone", "example.test"),
            format!("write to {} about it", mail("someone", "example.test")),
            "@".into(),
            "a @ b".into(),
            "@ name".into(),
            "@-x".into(),
            "@_x".into(),
            "ends with @".into(),
            "&#39;quoted&#39;".into(),
            "&#".into(),
            "a\n@\nb".into(),
        ];
        for text in &refused {
            assert!(mentions(text), "{text:?} is to be refused");
        }
        let passes = [
            "",
            "thanks, fixed in the next push",
            "＠name",
            "﹫name",
            "a & b",
            "&amp; &nbsp; &lt;",
            "# 64",
            "&comma;",
            "&comm at;",
            "& #64;",
            "issue #12 & more",
            "100% of it; see `fn main()`",
        ];
        for text in passes {
            assert!(!mentions(text), "{text:?} is to pass");
        }
    }

    #[test]
    fn a_body_is_one_json_object_with_each_key_once() {
        let r = rules();
        assert_eq!(r.judge(br#"{"title":"t","body":"b","head":"bot/x","base":"main","draft":true}"#), Ok(()));
        assert_eq!(r.judge(b"{}"), Ok(()));
        assert_eq!(r.judge(b" \n{ \"title\" : \"t\" }\n "), Ok(()));
        for bad in [
            &b""[..],
            b"null",
            b"[]",
            br#"["title"]"#,
            br#""title""#,
            b"7",
            b"title=t",
            br#"{"title":"t""#,
            br#"{"title":"t"} x"#,
            br#"{"title":"t"}{"title":"t"}"#,
            br#"{"title":"t",}"#,
            br#"{'title':'t'}"#,
            br#"{"title":t}"#,
            // Not UTF-8, in a key and in a value.
            b"{\"title\":\"\xff\"}",
            b"{\"t\xc3\":\"x\"}",
            // A byte order mark is not JSON.
            b"\xef\xbb\xbf{}",
            // Half of a surrogate pair is no character.
            br#"{"title":"\ud83d"}"#,
        ] {
            assert_eq!(r.judge(bad), Err(NOT_AN_OBJECT), "{:?}", String::from_utf8_lossy(bad));
        }
        for twice in [
            &br#"{"title":"a","title":"b"}"#[..],
            br#"{"title":"a","body":"b","title":"c"}"#,
            // The same key, spelt with an escape: it decodes to the same name.
            br#"{"title":"a","\u0074itle":"b"}"#,
            // Named twice with a value that would be refused alone too.
            br#"{"title":"a","title":["b"]}"#,
        ] {
            assert_eq!(r.judge(twice), Err(TWICE), "{:?}", String::from_utf8_lossy(twice));
        }
        // An unlisted key is refused before its twin is counted: either way it does not pass.
        assert_eq!(r.judge(br#"{"other":"a","other":"b"}"#), Err(KEY));
    }

    #[test]
    fn a_body_has_the_listed_keys_and_plain_values() {
        let r = rules();
        for bad in [&br#"{"title":"t","maintainer_can_modify":true}"#[..], br#"{"Title":"t"}"#, br#"{"":"t"}"#, br#"{"title ":"t"}"#] {
            assert_eq!(r.judge(bad), Err(KEY), "{:?}", String::from_utf8_lossy(bad));
        }
        // A string, a number, a boolean.
        assert_eq!(r.judge(br#"{"title":"t","base":7,"draft":false,"body":1.5e3}"#), Ok(()));
        // Nothing nested, and no null: what is not read is not sent.
        for bad in [
            &br#"{"body":["@name"]}"#[..],
            br#"{"body":{"text":"@name"}}"#,
            br#"{"body":null}"#,
            br#"{"body":[]}"#,
            br#"{"body":{}}"#,
            br#"{"title":"t","draft":[true]}"#,
        ] {
            assert_eq!(r.judge(bad), Err(NESTED), "{:?}", String::from_utf8_lossy(bad));
        }
        // However deep: it costs no stack, and is refused all the same.
        let deep = format!(r#"{{"body":{}{}}}"#, "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(r.judge(deep.as_bytes()), Err(NESTED));
        let torn = format!(r#"{{"body":{}}}"#, "[".repeat(100_000));
        assert_eq!(r.judge(torn.as_bytes()), Err(NOT_AN_OBJECT));
    }

    #[test]
    fn a_key_that_mentions_nobody_is_a_string_without_an_at() {
        let r = BodyRules { no_mentions: vec!["title".into(), "body".into()], ..rules() };
        assert_eq!(r.judge(br#"{"title":"t","body":"thanks, fixed"}"#), Ok(()));
        // The key need not be there.
        assert_eq!(r.judge(br#"{"base":"main"}"#), Ok(()));
        // A key the rule does not name may hold one.
        assert_eq!(r.judge(br#"{"base":"@name"}"#), Ok(()));
        for bad in [
            &br#"{"body":"thanks @name"}"#[..],
            br#"{"title":"@name"}"#,
            // As the string decodes: an escaped @ is an @.
            br#"{"body":"thanks \u0040name"}"#,
            br#"{"body":"&#64;name"}"#,
            br#"{"body":"\u0026#64;name"}"#,
            br#"{"body":"&commat;name"}"#,
        ] {
            assert_eq!(r.judge(bad), Err(MENTION), "{:?}", String::from_utf8_lossy(bad));
        }
        assert_eq!(r.judge(format!(r#"{{"body":"{}"}}"#, mail("someone", "example.test")).as_bytes()), Err(MENTION));
        // Present and not a string: there is nothing to read, so it is not sent.
        for bad in [&br#"{"body":7}"#[..], br#"{"title":true}"#] {
            assert_eq!(r.judge(bad), Err(NOT_TEXT), "{:?}", String::from_utf8_lossy(bad));
        }
        // Without the rule the same body passes.
        assert_eq!(rules().judge(br#"{"body":"thanks @name"}"#), Ok(()));
    }

    #[test]
    fn a_key_with_listed_values_holds_one_of_them() {
        let r = BodyRules { keys: vec!["state".into(), "title".into()], values: BTreeMap::from([("state".to_string(), vec!["closed".to_string()])]), ..Default::default() };
        assert_eq!(r.judge(br#"{"state":"closed"}"#), Ok(()));
        assert_eq!(r.judge(br#"{"state":"closed"}"#), Ok(()));
        assert_eq!(r.judge(br#"{"title":"t"}"#), Ok(()));
        for bad in [&br#"{"state":"open"}"#[..], br#"{"state":"Closed"}"#, br#"{"state":"closed "}"#, br#"{"state":""}"#, br#"{"state":true}"#, br#"{"state":0}"#] {
            assert_eq!(r.judge(bad), Err(VALUE), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_required_key_is_there() {
        let r = BodyRules { keys: vec!["organization".into(), "default_branch_only".into()], require: vec!["organization".into()], ..Default::default() };
        assert_eq!(r.judge(br#"{"organization":"example-org"}"#), Ok(()));
        assert_eq!(r.judge(br#"{"organization":"example-org","default_branch_only":true}"#), Ok(()));
        for bad in [&b"{}"[..], br#"{"default_branch_only":true}"#] {
            assert_eq!(r.judge(bad), Err(MISSING), "{:?}", String::from_utf8_lossy(bad));
        }
        // The key spelt with an escape decodes to the same name, and meets the requirement.
        let escaped = format!("{{\"{}u006frganization\":\"example-org\"}}", '\\');
        assert!(escaped.contains("\\u006f"), "{escaped}");
        assert_eq!(r.judge(escaped.as_bytes()), Ok(()));
        // Presence is all it reads: an empty or false value is there.
        assert_eq!(r.judge(br#"{"organization":""}"#), Ok(()));
        assert_eq!(r.judge(br#"{"organization":false}"#), Ok(()));
        // A body that is not an object is told first, as is a key not taken.
        assert_eq!(r.judge(b""), Err(NOT_AN_OBJECT));
        assert_eq!(r.judge(br#"{"other":"x"}"#), Err(KEY));
        // Present, it is judged as any other value: with values.
        let v = BodyRules { values: BTreeMap::from([("organization".to_string(), vec!["example-org".to_string()])]), ..r.clone() };
        assert_eq!(v.judge(br#"{"organization":"example-org"}"#), Ok(()));
        assert_eq!(v.judge(br#"{"organization":"other-org"}"#), Err(VALUE));
        assert_eq!(v.judge(br#"{"default_branch_only":true}"#), Err(MISSING));
        // And with no_mentions: present and not text is refused as before.
        let m = BodyRules { no_mentions: vec!["organization".into()], ..r };
        assert_eq!(m.judge(br#"{"organization":7}"#), Err(NOT_TEXT));
        assert_eq!(m.judge(br#"{"organization":"@x"}"#), Err(MENTION));
    }

    #[test]
    fn the_head_is_a_branch_under_the_prefix() {
        let r = BodyRules { head: Some(("head".into(), "bot/".into())), ..rules() };
        assert_eq!(r.judge(br#"{"title":"t","head":"bot/x","base":"main"}"#), Ok(()));
        assert_eq!(r.judge(br#"{"head":"bot/a/b"}"#), Ok(()));
        // Absent, not a string, or not a branch's name: change what you sent.
        for bad in [
            &br#"{"title":"t","base":"main"}"#[..],
            br#"{"head":7}"#,
            br#"{"head":true}"#,
            br#"{"head":""}"#,
            // Another owner's branch, as GitHub's API spells one.
            br#"{"head":"other-org:bot/x"}"#,
            br#"{"head":"example-org:bot/x"}"#,
            br#"{"head":"bot/"}"#,
            br#"{"head":"bot/../main"}"#,
            br#"{"head":"bot/x y"}"#,
            br#"{"head":"bot/x.lock"}"#,
            br#"{"head":"refs/heads/bot/x:y"}"#,
        ] {
            assert_eq!(r.judge(bad), Err(HEAD), "{:?}", String::from_utf8_lossy(bad));
        }
        // A branch, and not one of the caller's: this is not yours.
        for outside in [&br#"{"head":"main"}"#[..], br#"{"head":"Bot/x"}"#, br#"{"head":"bot"}"#, br#"{"head":"refs/heads/bot/x"}"#, br#"{"head":"feature/bot/x"}"#] {
            assert_eq!(r.judge(outside), Err(HEAD_OUTSIDE), "{:?}", String::from_utf8_lossy(outside));
        }
        // A grant's narrower prefix is the one that holds.
        let narrow = BodyRules { head: Some(("head".into(), "bot/agent-a/".into())), ..rules() };
        assert_eq!(narrow.judge(br#"{"head":"bot/agent-a/x"}"#), Ok(()));
        assert_eq!(narrow.judge(br#"{"head":"bot/agent-b/x"}"#), Err(HEAD_OUTSIDE));
        assert_eq!(narrow.judge(br#"{"head":"bot/x"}"#), Err(HEAD_OUTSIDE));
        // A body's other faults are told first: `scope` is said of a body that is otherwise one to send.
        let both = BodyRules { no_mentions: vec!["title".into()], ..r.clone() };
        assert_eq!(both.judge(br#"{"title":"@name","head":"main"}"#), Err(MENTION));
    }

    #[test]
    fn no_rules_read_nothing() {
        assert!(!BodyRules::default().any());
        assert!(rules().any());
    }
}
