//! The private audit (ADR-0009; SPEC.md, *The audit*): what the clients ask
//! of the broker, kept in its own database (the `audit` table), never logged
//! and never served over `/v1`, pruned by the sweep after
//! `audit.retention_days`. Never command output, file contents, env values,
//! addresses or bytes of a tunnel. A refused call is kept by its kind, client,
//! sandbox and code alone.
//!
//! This module holds its closed words and what is made of the runner's and
//! the table's records for it; the rows are written by `App::audit` (and
//! `Db::audit`), and read on the host by `hostsided audit` and `ps`
//! (`admin`).

use crate::db::CmdRow;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The kinds of rows, closed.
pub mod kind {
    pub const COMMAND: &str = "command";
    pub const FILES_PUT: &str = "files_put";
    pub const FILES_GET: &str = "files_get";
    pub const PROFILE: &str = "profile";
    pub const GRANTS: &str = "grants";
    pub const CREATE: &str = "create";
    pub const STOP: &str = "stop";
    pub const RESUME: &str = "resume";
    pub const DELETE: &str = "delete";
    pub const EXTEND: &str = "extend";
    pub const SESSION: &str = "session";
    pub const STREAM: &str = "stream";
    /// The operator's release of a held sandbox (control socket only).
    pub const RELEASE: &str = "release";
    /// The client's protect or unprotect of a sandbox (`protected` says which).
    pub const PROTECT: &str = "protect";
    /// An environment made or replaced (`PUT /v1/environments/{name}`, HS-88).
    pub const ENVIRONMENT_PUT: &str = "environment_put";
    /// An environment deleted by its client, or the operator (`by: "control"`).
    pub const ENVIRONMENT_DELETE: &str = "environment_delete";

    pub const ALL: [&str; 16] = [
        COMMAND,
        FILES_PUT,
        FILES_GET,
        PROFILE,
        GRANTS,
        CREATE,
        STOP,
        RESUME,
        DELETE,
        EXTEND,
        SESSION,
        STREAM,
        RELEASE,
        PROTECT,
        ENVIRONMENT_PUT,
        ENVIRONMENT_DELETE,
    ];
}

/// The kind of row a `/v1` call is kept under, by the broker's op: the
/// calls that ask something of a sandbox. Reads of the table (a sandbox's
/// GET, the lists, a command's status, its logs) and the notices are not.
pub fn of_op(op: &str) -> Option<&'static str> {
    Some(match op {
        "create" => kind::CREATE,
        "delete" => kind::DELETE,
        "stop" => kind::STOP,
        "resume" => kind::RESUME,
        "extend" => kind::EXTEND,
        "profile" => kind::PROFILE,
        "grants" => kind::GRANTS,
        "protected" => kind::PROTECT,
        "files_put" => kind::FILES_PUT,
        "files_get" => kind::FILES_GET,
        "cmd" => kind::COMMAND,
        "stream" => kind::STREAM,
        "environment_put" => kind::ENVIRONMENT_PUT,
        "environment_delete" => kind::ENVIRONMENT_DELETE,
        _ => return None,
    })
}

/// How a command ended, as `hostside_commands_total{outcome}` counts
/// it and its audit row says: closed words.
pub mod outcome {
    /// It exited 0.
    pub const OK: &str = "ok";
    /// It exited with another code.
    pub const NONZERO: &str = "nonzero";
    /// A signal ended it (a kill, a timeout's).
    pub const SIGNAL: &str = "signal";
    /// The guest's OOM killer killed while it ran.
    pub const OOM: &str = "oom";
    /// The guest ended under it, or its record could not be had.
    pub const LOST: &str = "lost";
    /// The agent could not spawn it.
    pub const SPAWN_FAILED: &str = "spawn_failed";

    pub const ALL: [&str; 6] = [OK, NONZERO, SIGNAL, OOM, LOST, SPAWN_FAILED];
}

/// The proxy's refusal words, closed (docs/runner.md, *Refusal words*): the
/// only `word` labels of `hostside_proxy_refusals_total`, and the only
/// words a session's row keeps. A word the runner gives that is none of them
/// is dropped.
pub const PROXY_WORDS: [&str; 19] = [
    "greeting",
    "command",
    "address_type",
    "bad_name",
    "not_allowed",
    "port",
    "no_answer",
    "lookup_timeout",
    "address_rule",
    "refused",
    "unreachable",
    "handshake_timeout",
    "policy_changed",
    "bad_frame",
    "cap",
    "tls_name",
    "tls_no_name",
    "tls_ech",
    "not_tls",
];

/// Closed refusal words for capability grants (`R-11`), used for
/// `hostside_cap_refusals_total` and `session` audit rows.
pub const CAP_WORDS: [&str; 13] = [
    "not_granted",
    "scope",
    "content",
    "rate_limit",
    "budget",
    "quota",
    "concurrency",
    "bad_request",
    "too_large",
    "revoked",
    "upstream_error",
    "upstream_timeout",
    "other",
];

/// The proxy's entry for the names past its 256.
pub const OTHERS: &str = "(others)";
/// The most names a session's row keeps: the proxy's 256, and `(others)`.
pub const NAMES_MAX: usize = 257;

/// A command's end, by the table's record: the first that holds of lost,
/// oom, a signal, an exit code (0 or not); none of them is a command
/// the agent could not spawn.
pub fn outcome_of(c: &CmdRow) -> &'static str {
    if c.status == "lost" {
        outcome::LOST
    } else if c.oom {
        outcome::OOM
    } else if c.signal.is_some() {
        outcome::SIGNAL
    } else {
        match c.exit_code {
            Some(0) => outcome::OK,
            Some(_) => outcome::NONZERO,
            None => outcome::SPAWN_FAILED,
        }
    }
}

/// The most bytes of a command's argv the audit keeps, all its words
/// together: what a steered client sends is bounded by the JSON body (1 MiB)
/// alone, and the audit would otherwise grow with it.
pub const ARGV_MAX: usize = 4096;
/// The most bytes of any other string a client supplies that a row keeps
/// (a cwd, a path, a git URL, a task, an env name).
pub const STRING_MAX: usize = 1024;
/// The most env names a row keeps.
pub const ENV_NAMES_MAX: usize = 64;
/// A row's details, whatever was put in them, are at most this long as JSON:
/// the last bound, over the ones above.
pub const DETAILS_MAX: usize = 32 * 1024;

/// The most bytes of JSON a session's row keeps of its `names`, and of its `caps`: 256 names
/// of 253 bytes are well over a row's `DETAILS_MAX`, and a guest chooses the names its proxy
/// refuses. Together, and with the row's other fields, they stay under `DETAILS_MAX`, so the
/// last bound never replaces a session's row.
pub const NAMES_BYTES_MAX: usize = 20 * 1024;
pub const CAPS_BYTES_MAX: usize = 8 * 1024;
/// Room kept for `(others)` when a list is shortened: every closed word with a full count, as
/// a refusal and as a warning.
const OTHERS_ROOM: usize = 1536;

/// A session's `names` or `caps` (as [`names`] and [`caps`] give them), within `max` bytes of
/// JSON. A list over that is shortened, never dropped: the entries something was granted
/// under are kept first, then the refused-only ones, while they fit; the counts of the rest
/// are added to `(others)`, which is how a list says it holds more names than it shows.
pub fn fit(counts: Value, max: usize) -> Value {
    let Value::Object(mut all) = counts else { return counts };
    if serde_json::to_string(&all).map_or(0, |s| s.len()) <= max {
        return Value::Object(all);
    }
    let granted_of = |c: &Value| c.get("granted").and_then(Value::as_u64).unwrap_or(0);
    let (mut granted, mut refused): (u64, BTreeMap<String, u64>) = (0, BTreeMap::new());
    let mut warned: BTreeMap<String, u64> = BTreeMap::new();
    let mut fold = |c: &Value| {
        granted = granted.saturating_add(granted_of(c));
        for (words, sums) in [("refused", &mut refused), ("warned", &mut warned)] {
            for (word, n) in c.get(words).and_then(Value::as_object).into_iter().flatten() {
                let sum = sums.entry(word.clone()).or_default();
                *sum = sum.saturating_add(n.as_u64().unwrap_or(0));
            }
        }
    };
    if let Some(others) = all.remove(OTHERS) {
        fold(&others);
    }
    let mut kept = Map::new();
    let mut used = OTHERS_ROOM;
    for with_grants in [true, false] {
        for (name, c) in all.iter().filter(|(_, c)| (granted_of(c) > 0) == with_grants) {
            // `"name":{...},`
            let size = name.len() + c.to_string().len() + 4;
            if used + size <= max {
                used += size;
                kept.insert(name.clone(), c.clone());
            } else {
                fold(c);
            }
        }
    }
    let mut others = json!({"granted": granted, "refused": refused});
    if !warned.is_empty() {
        others["warned"] = json!(warned);
    }
    kept.insert(OTHERS.into(), others);
    Value::Object(kept)
}

/// `s` cut to at most `max` bytes, on a char boundary.
pub fn cut_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A command's argv as the audit keeps it: whole while all its words are
/// [`ARGV_MAX`] bytes or fewer together; otherwise the words cut there (the
/// last one on a char boundary, the rest dropped), with `argv_bytes` (its
/// whole size) and `argv_truncated: true` beside it.
pub fn argv(argv: &[String]) -> Map<String, Value> {
    let total: usize = argv.iter().map(String::len).sum();
    let mut m = Map::new();
    if total <= ARGV_MAX {
        m.insert("argv".into(), json!(argv));
        return m;
    }
    let mut left = ARGV_MAX;
    let mut kept = Vec::new();
    for w in argv {
        if left == 0 {
            break;
        }
        let w = cut_str(w, left);
        left -= w.len();
        kept.push(w);
    }
    m.insert("argv".into(), json!(kept));
    m.insert("argv_bytes".into(), json!(total));
    m.insert("argv_truncated".into(), json!(true));
    m
}

/// `key: s` into a row's details, `s` cut to [`STRING_MAX`]; if it was cut,
/// `<key>_bytes` (its whole size) and `<key>_truncated: true` beside it.
pub fn put(m: &mut Map<String, Value>, key: &str, s: &str) {
    m.insert(key.into(), json!(cut_str(s, STRING_MAX)));
    if s.len() > STRING_MAX {
        m.insert(format!("{key}_bytes"), json!(s.len()));
        m.insert(format!("{key}_truncated"), json!(true));
    }
}

/// [`put`] of an optional string: `null` when there is none.
pub fn put_opt(m: &mut Map<String, Value>, key: &str, s: Option<&str>) {
    match s {
        Some(s) => put(m, key, s),
        None => {
            m.insert(key.into(), Value::Null);
        }
    }
}

/// A trusted client's secret shape, as a row records it (SPEC.md, *The audit*): the kind's
/// plain name, where it was (`command`, `args` or `env`) and, for `env`, the variable's name.
/// Never a byte of the value.
pub fn secret_found(m: &mut Map<String, Value>, f: &crate::rules::SecretFound) {
    put(m, "secret_shape", &f.shape);
    m.insert("secret_shape_in".into(), json!(f.place));
    if let Some(env) = &f.env {
        put(m, "secret_shape_env", env);
    }
}

/// Env names as a row keeps them: at most [`ENV_NAMES_MAX`], each cut to
/// [`STRING_MAX`]; `env_names_truncated: true` if any were left out.
pub fn env_names<'a>(names: impl Iterator<Item = &'a String>, m: &mut Map<String, Value>) {
    let all: Vec<&String> = names.collect();
    let kept: Vec<&str> = all.iter().take(ENV_NAMES_MAX).map(|n| cut_str(n, STRING_MAX)).collect();
    m.insert("env_names".into(), json!(kept));
    if all.len() > ENV_NAMES_MAX {
        m.insert("env_names_truncated".into(), json!(true));
        m.insert("env_names_count".into(), json!(all.len()));
    }
}

/// The word of a refusal in a command's outcome: the agent's or the
/// broker's own code, if it is shaped like one (lower-case letters, digits
/// and underscores, at most 48 bytes), else `other`.
pub fn refused(code: &str) -> String {
    let ok = !code.is_empty() && code.len() <= 48 && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    format!("refused: {}", if ok { code } else { "other" })
}

/// The outcome of a command that was sent to the agent and whose answer
/// never came whole (the connection broke, a frame was bad): it may have run.
pub const UNKNOWN: &str = "unknown";

/// What a command's row gains at its end.
pub fn command_end(c: &CmdRow) -> Map<String, Value> {
    let v = json!({
        "outcome": outcome_of(c),
        "ended_ms": c.ended_ms,
        "duration_ms": c.ended_ms.zip(c.started_ms).map(|(e, s)| e - s),
        "exit_code": c.exit_code,
        "signal": c.signal,
        "oom": c.oom,
        "capped": c.capped,
        "log_full": c.log_full,
        "lost": c.status == "lost",
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// A name as the proxy counts one: a hostname as it normalises them (ASCII
/// lower-case letters, digits, hyphens and dots, 1 to 253 bytes, a dot in
/// it), or its `(others)`. Anything else in a runner's answer (a proxy that
/// was taken could write any string) is not kept.
fn name_shaped(s: &str) -> bool {
    s == OTHERS
        || (!s.is_empty()
            && s.len() <= 253
            && s.contains('.')
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
}

fn cap_shaped(s: &str) -> bool {
    s == OTHERS || crate::config::valid_cap_name(s)
}

/// The only words a `warned` map holds: the name check's four.
pub const WARNED_WORDS: [&str; 4] = ["tls_name", "tls_no_name", "tls_ech", "not_tls"];

fn sanitize_usage_counts(
    given: &Value,
    shape: fn(&str) -> bool,
    allowed_words: &'static [&'static str],
    warned_words: &'static [&'static str],
) -> (Value, BTreeMap<&'static str, u64>) {
    let mut kept = Map::new();
    let mut by_word: BTreeMap<&'static str, u64> = BTreeMap::new();
    let Some(all) = given.as_object() else { return (Value::Object(kept), by_word) };
    for (name, counts) in all.iter().filter(|(n, _)| shape(n)).take(NAMES_MAX) {
        let granted = counts.get("granted").and_then(Value::as_u64).unwrap_or(0);
        let mut refused = Map::new();
        if let Some(words) = counts.get("refused").and_then(Value::as_object) {
            for (word, n) in words {
                let (Some(word), Some(n)) = (allowed_words.iter().find(|w| **w == word), n.as_u64()) else { continue };
                refused.insert(word.to_string(), json!(n));
                let sum = by_word.entry(word).or_default();
                *sum = sum.saturating_add(n);
            }
        }
        // What the name check's `log` mode would have refused (HS-71): the same closed words,
        // kept beside `refused` only when there is one, so a name without any is as it was.
        let mut warned = Map::new();
        if let Some(words) = counts.get("warned").and_then(Value::as_object) {
            for (word, n) in words {
                let (Some(word), Some(n)) = (warned_words.iter().find(|w| **w == word), n.as_u64()) else { continue };
                warned.insert(word.to_string(), json!(n));
            }
        }
        let mut entry = json!({"granted": granted, "refused": refused});
        if !warned.is_empty() {
            entry["warned"] = Value::Object(warned);
        }
        kept.insert(name.clone(), entry);
    }
    (Value::Object(kept), by_word)
}

/// A session's names as the runner's `last_end.usage.names` gives them,
/// kept as the proxy's own shape (`{"<name>": {"granted": n, "refused":
/// {"<word>": n}, "warned": {"<word>": n}}}`, `warned` only when there is
/// one), and the refusals summed by word (warnings are not refusals). Only name-shaped
/// keys, the proxy's closed words and whole counts are kept, at most
/// [`NAMES_MAX`] names.
pub fn names(given: &Value) -> (Value, BTreeMap<&'static str, u64>) {
    sanitize_usage_counts(given, name_shaped, &PROXY_WORDS, &WARNED_WORDS)
}

/// A session's capability counters as `last_end.usage.caps` gives them,
/// bounded at [`NAMES_MAX`] valid capability names (or `"(others)"`) and
/// closed [`CAP_WORDS`].
pub fn caps(given: &Value) -> (Value, BTreeMap<&'static str, u64>) {
    sanitize_usage_counts(given, cap_shaped, &CAP_WORDS, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(status: &str, exit: Option<i64>, signal: Option<&str>, oom: bool, capped: bool) -> CmdRow {
        CmdRow {
            id: "c-1".into(),
            sandbox: 1,
            session: "s-1".into(),
            created: 0,
            status: status.into(),
            started_ms: Some(1000),
            ended_ms: Some(1500),
            exit_code: exit,
            signal: signal.map(String::from),
            capped,
            log_full: false,
            oom,
            timeout_at: None,
            kind: "attached".into(),
            timed_out: false,
        }
    }

    #[test]
    fn warned_is_kept_by_closed_word_and_folds_into_others() {
        let given = json!({
            "a.example.com": {"granted": 2, "refused": {"port": 1}, "warned": {"tls_name": 3, "not_tls": 1, "bogus": 9, "tls_ech": -1}},
            "b.example.com": {"granted": 1, "refused": {}},
        });
        let (kept, refused) = names(&given);
        assert_eq!(kept["a.example.com"], json!({"granted": 2, "refused": {"port": 1}, "warned": {"tls_name": 3, "not_tls": 1}}));
        assert_eq!(kept["b.example.com"], json!({"granted": 1, "refused": {}}), "no warned key when there is none");
        assert_eq!(refused, [("port", 1)].into_iter().collect(), "a warning is not a refusal");
        // A refusal word is not a warning's: it is dropped, whatever its count.
        let (kept, _) = names(&json!({"a.example.com": {"granted": 1, "refused": {}, "warned": {"not_allowed": u64::MAX, "tls_ech": 1}}}));
        assert_eq!(kept["a.example.com"]["warned"], json!({"tls_ech": 1}));
        let (kept, _) = names(&json!({"a.example.com": {"granted": 1, "refused": {}, "warned": {"not_allowed": u64::MAX}}}));
        assert!(kept["a.example.com"].get("warned").is_none());
        // Over the bound, the warnings of the names folded away are summed into `(others)`.
        let long = |i: usize| format!("{i:03}{}.example.com", "x".repeat(240));
        let mut all: Map<String, Value> = (0..40).map(|i| (long(i), json!({"granted": 0, "refused": {"not_allowed": 1}, "warned": {"tls_name": 2}}))).collect();
        all.insert("keep.example.com".into(), json!({"granted": 5, "refused": {}}));
        let fitted = fit(Value::Object(all), 4096);
        let others = &fitted[OTHERS];
        let shown = fitted.as_object().unwrap().len() as u64 - 2;
        assert_eq!(others["warned"]["tls_name"], json!((40 - shown) * 2));
        assert_eq!(others["refused"]["not_allowed"], json!(40 - shown));
        assert!(fitted.get("keep.example.com").is_some());
        // None to fold: `(others)` has no `warned`.
        let plain: Map<String, Value> = (0..40).map(|i| (long(i), json!({"granted": 0, "refused": {"not_allowed": 1}}))).collect();
        assert!(fit(Value::Object(plain), 4096)[OTHERS].get("warned").is_none());
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome_of(&cmd("finished", Some(0), None, false, false)), outcome::OK);
        assert_eq!(outcome_of(&cmd("finished", Some(3), None, false, false)), outcome::NONZERO);
        assert_eq!(outcome_of(&cmd("finished", Some(137), Some("SIGKILL"), false, false)), outcome::SIGNAL);
        assert_eq!(outcome_of(&cmd("finished", Some(137), Some("SIGKILL"), true, false)), outcome::OOM);
        assert_eq!(outcome_of(&cmd("finished", Some(0), None, false, true)), outcome::OK);
        assert_eq!(outcome_of(&cmd("finished", Some(143), Some("SIGTERM"), false, true)), outcome::SIGNAL);
        assert_eq!(outcome_of(&cmd("lost", None, None, false, false)), outcome::LOST);
        assert_eq!(outcome_of(&cmd("finished", None, None, false, false)), outcome::SPAWN_FAILED);
        let end = command_end(&cmd("finished", Some(3), None, false, false));
        assert_eq!(end["duration_ms"], 500);
        assert_eq!(end["outcome"], "nonzero");
        assert_eq!(end["lost"], false);
    }

    #[test]
    fn names_keep_the_proxy_s_shape_and_nothing_else() {
        let given = json!({
            "github.com": {"granted": 3, "refused": {}},
            "evil.example.com": {"granted": 0, "refused": {"not_allowed": 2, "port": 1, "no-such-word": 9, "address_rule": -1}},
            "(others)": {"granted": 1, "refused": {"not_allowed": 5}},
            "\u{1b}[2J.example.com": {"granted": 1},
            "UPPER.example.com": {"granted": 1},
            "nodot": {"granted": 1},
        });
        let (kept, by_word) = names(&given);
        assert_eq!(
            kept,
            json!({
                "github.com": {"granted": 3, "refused": {}},
                "evil.example.com": {"granted": 0, "refused": {"not_allowed": 2, "port": 1}},
                "(others)": {"granted": 1, "refused": {"not_allowed": 5}},
            })
        );
        assert_eq!(by_word, [("not_allowed", 7), ("port", 1)].into_iter().collect());
        assert_eq!(names(&Value::Null).0, json!({}));
        let many: Map<String, Value> = (0..400).map(|i| (format!("n{i}.example.com"), json!({"granted": 1}))).collect();
        assert_eq!(names(&Value::Object(many)).0.as_object().unwrap().len(), NAMES_MAX);
    }

    #[test]
    fn a_list_too_long_for_its_row_is_shortened_into_others_not_dropped() {
        // What fits is left as it is.
        let small = json!({"github.com": {"granted": 3, "refused": {}}, "(others)": {"granted": 1, "refused": {"port": 2}}});
        assert_eq!(fit(small.clone(), NAMES_BYTES_MAX), small);
        // 256 names of 253 bytes, refused once each (a guest's doing), two real ones among
        // them, and the proxy's own `(others)`.
        let long = |i: usize| format!("{i:03}{}.{}.{}.{}", "a".repeat(60), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(long(0).len(), 253);
        let mut given: Map<String, Value> =
            (0..254).map(|i| (long(i), json!({"granted": 0, "refused": {"not_allowed": 1}}))).collect();
        given.insert("zz.example.com".into(), json!({"granted": 7, "refused": {"port": 1}}));
        given.insert("github.com".into(), json!({"granted": 2, "refused": {}}));
        given.insert(OTHERS.into(), json!({"granted": 1, "refused": {"not_allowed": 10}}));
        let (all, _) = names(&Value::Object(given));
        assert!(all.to_string().len() > DETAILS_MAX);
        let kept = fit(all, NAMES_BYTES_MAX);
        assert!(kept.to_string().len() <= NAMES_BYTES_MAX, "{}", kept.to_string().len());
        // Whatever was granted under is kept, though it sorts last; the refused-only names
        // while they fit.
        assert_eq!(kept["zz.example.com"], json!({"granted": 7, "refused": {"port": 1}}));
        assert_eq!(kept["github.com"], json!({"granted": 2, "refused": {}}));
        let shown = kept.as_object().unwrap().len() - 3;
        assert!(shown > 50 && shown < 254, "{shown}");
        // No count is lost: the rest are under `(others)`, with what it held.
        assert_eq!(kept[OTHERS], json!({"granted": 1, "refused": {"not_allowed": 10 + (254 - shown)}}));
        // A row of both lists at their bounds, with its other fields, is under the last bound.
        const _: () = assert!(NAMES_BYTES_MAX + CAPS_BYTES_MAX + 1024 <= DETAILS_MAX);
    }

    #[test]
    fn caps_keep_valid_cap_names_and_closed_words_only() {
        let given = json!({
            "gh.read": {"granted": 4, "refused": {"scope": 2, "not_granted": 1, "bogus": 9, "rate_limit": -1}},
            "(others)": {"granted": 1, "refused": {"other": 3}},
            "BadCap": {"granted": 1},
            "-bad": {"granted": 1},
            "\u{1b}[2J": {"granted": 1},
            "a".repeat(65): {"granted": 1},
        });
        let (kept, by_word) = caps(&given);
        assert_eq!(
            kept,
            json!({
                "gh.read": {"granted": 4, "refused": {"scope": 2, "not_granted": 1}},
                "(others)": {"granted": 1, "refused": {"other": 3}},
            })
        );
        assert_eq!(
            by_word,
            [("not_granted", 1), ("other", 3), ("scope", 2)].into_iter().collect()
        );
        assert_eq!(caps(&Value::Null).0, json!({}));
        let many: Map<String, Value> = (0..400).map(|i| (format!("cap.{i}"), json!({"granted": 1}))).collect();
        assert_eq!(caps(&Value::Object(many)).0.as_object().unwrap().len(), NAMES_MAX);
    }

    #[test]
    fn kinds_of_ops() {
        assert_eq!(of_op("cmd"), Some(kind::COMMAND));
        assert_eq!(of_op("files_get"), Some(kind::FILES_GET));
        assert_eq!(of_op("stream"), Some(kind::STREAM));
        assert_eq!(of_op("grants"), Some(kind::GRANTS));
        assert_eq!(of_op("protected"), Some(kind::PROTECT));
        assert_eq!(of_op("environment_put"), Some(kind::ENVIRONMENT_PUT));
        assert_eq!(of_op("environment_delete"), Some(kind::ENVIRONMENT_DELETE));
        for op in [
            "get", "list", "cmd_list", "cmd_get", "logs", "kill", "notices", "ack", "status", "environment_list",
            "environment_get", "unknown",
        ] {
            assert_eq!(of_op(op), None, "{op}");
        }
    }
}
