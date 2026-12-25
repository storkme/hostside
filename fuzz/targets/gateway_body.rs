//! A route's body and a pull request's answer (crates/cap-gateway, body.rs, pull.rs), against
//! readers that take JSON as an upstream does.
//!
//! - A body taken is one object of listed keys, each once however it is escaped, each a string,
//!   a number or a boolean, and the rules hold of what `serde_json::Value` reads.
//! - An answer judged "own" is the asked number's, of the asked repository, its head in it.
#![no_main]

use hostside_fuzz::Src;
use hostside_gateway::body::BodyRules;
use hostside_gateway::pull::{number, own_head, Judged};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// How many keys a flat object has, counted by its colons outside strings.
fn colons(text: &str) -> usize {
    let (mut n, mut inside, mut skip) = (0, false, false);
    for c in text.chars() {
        match c {
            _ if skip => skip = false,
            '\\' if inside => skip = true,
            '"' => inside = !inside,
            ':' if !inside => n += 1,
            _ => {}
        }
    }
    n
}

/// JSON of the shapes the two readers look for, its keys and values from the choices.
fn made(s: &mut Src<'_>) -> Vec<u8> {
    const KEYS: [&str; 10] = [r#""title""#, r#""body""#, r#""head""#, r#""base""#, r#""draft""#, r#""b\u0061se""#, r#""\u0068ead""#, r#""Title""#, r#""x""#, r#""title""#];
    const TEXTS: [&str; 24] = [
        "bot/", "x", "main", "dev", "a", "@", r"\u0040", "&#", "&", "#64;", "&commat", "&CommAt;", r"\u0026", ":", "..", ".", "/", r"\n", r"\ud83d\ude00", r"\u0000", " ", "~", "é", "bot",
    ];
    fn value(s: &mut Src<'_>, deep: u8) -> String {
        match s.u8() % 16 {
            0 => s.pick(&["1", "true", "null", "1e999", "-0", "7", "18446744073709551616"]).to_string(),
            1 if deep < 4 => format!("[{}]", value(s, deep + 1)),
            2 if deep < 4 => format!(r#"{{"ref":{}}}"#, value(s, deep + 1)),
            3 => format!("\"{}\"", String::from_utf8_lossy(s.bytes()).replace(['"', '\\'], "")),
            _ => format!("\"{}\"", (0..1 + s.u8() % 4).map(|_| s.pick(&TEXTS)).collect::<String>()),
        }
    }
    let mut parts = Vec::new();
    if s.u8() & 1 == 0 {
        for _ in 0..1 + s.u8() % 6 {
            parts.push(format!("{}:{}", s.pick(&KEYS), value(s, 0)));
        }
    } else {
        // A pull request's answer.
        let id = |s: &mut Src<'_>| s.pick(&["1", "1", "1", "2", "null", "-1", "1.0", "\"1\""]);
        parts.push(format!(r#""number":{}"#, s.pick(&["7", "7", "7", "8", "7.0", "null"])));
        let (ours, theirs) = (id(s), id(s));
        let repo = s.pick(&["null", "{}", "", "", ""]);
        let repo = if repo.is_empty() { format!(r#"{{"id":{ours}}}"#) } else { repo.to_string() };
        parts.push(format!(r#""head":{{"ref":{},"repo":{repo}}}"#, value(s, 3)));
        let name = s.pick(&["own/repo", "Own/Repo", "own/other", ""]);
        parts.push(format!(r#""base":{{"repo":{{"id":{theirs},"full_name":"{name}"}}}}"#));
        if s.u8() % 4 == 0 {
            parts.push(format!(r#""head":{}"#, value(s, 0)));
        }
    }
    format!("{{{}}}{}", parts.join(","), s.pick(&["", "", "", " ", "{}", "x"])).into_bytes()
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();
    let bytes = if how & 4 == 0 { s.0.to_vec() } else { made(&mut s) };
    let body = &bytes[..];
    let list = |of: &[&str]| of.iter().map(|k| k.to_string()).collect::<Vec<_>>();
    let rules = BodyRules {
        keys: list(&["title", "body", "head", "base", "draft"]),
        no_mentions: list(&["title", "body"]),
        values: [("base".to_string(), list(&["main", "dev"]))].into(),
        require: if how & 1 == 0 { list(&["title"]) } else { Vec::new() },
        head: (how & 2 == 0).then(|| ("head".to_string(), "bot/".to_string())),
    };
    if rules.judge(body).is_ok() {
        let text = std::str::from_utf8(body).expect("UTF-8");
        let value: Value = serde_json::from_slice(body).expect("JSON");
        let object = value.as_object().expect("an object");
        assert_eq!(object.len(), colons(text), "a key twice: {text}");
        for (key, v) in object {
            assert!(rules.keys.contains(key) && (v.is_string() || v.is_number() || v.is_boolean()), "{key}: {v}");
        }
        for key in ["title", "body"] {
            if let Some(v) = object.get(key) {
                let v = v.as_str().expect("a string").to_ascii_lowercase();
                assert!(!v.contains('@') && !v.contains("&#") && !v.contains("&commat"));
            }
        }
        assert!(object.get("base").is_none_or(|v| v == "main" || v == "dev"));
        assert!(how & 1 != 0 || object.contains_key("title"));
        if how & 2 == 0 {
            let head = object["head"].as_str().expect("a head");
            assert!(head.starts_with("bot/") && head.len() > 4 && !head.contains(':') && !head.contains(".."));
        }
    }

    if let Judged::Own(head) = own_head(body, 7, "own/repo") {
        let v: Value = serde_json::from_slice(body).expect("JSON");
        assert_eq!(v["number"], 7);
        assert_eq!(v["head"]["ref"], head.as_str());
        assert!(v["head"]["repo"]["id"].is_u64() && v["head"]["repo"]["id"] == v["base"]["repo"]["id"]);
        assert!(v["base"]["repo"]["full_name"].as_str().unwrap().eq_ignore_ascii_case("own/repo"));
        assert!(!head.contains(':') && !head.is_empty());
    }
    if let Some(n) = std::str::from_utf8(body).ok().and_then(number) {
        assert_eq!(n.to_string().as_bytes(), body, "a number of two spellings");
        assert!(n > 0);
    }
});
