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
    pub const OWN_KEYS: &str = "own_keys";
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
    /// One connection attempt of a session that kept its records (HS-111).
    pub const CONNECTION: &str = "connection";
    /// A session's total of the connection attempts without a row of their own (HS-111): one
    /// row, when any were omitted.
    pub const CONNECTION_TOTAL: &str = "connection_total";

    /// The operator's drain switch turned on, replaced or off (control socket only; its row's
    /// client is `drain::AUDIT_CLIENT`).
    pub const DRAIN: &str = "drain";

    /// A named network grant given, withdrawn or ended (proposal 0019; `action` says which).
    pub const NETWORK_GRANT: &str = "network_grant";

    /// A config put in force (proposal 0020): by a reload, or by a start on other bytes than the
    /// last row's (`by` says which). Its client is `reload::AUDIT_CLIENT`.
    pub const CONFIG: &str = "config";

    pub const ALL: [&str; 22] = [
        COMMAND,
        FILES_PUT,
        FILES_GET,
        PROFILE,
        GRANTS,
        OWN_KEYS,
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
        CONNECTION,
        CONNECTION_TOTAL,
        DRAIN,
        NETWORK_GRANT,
        CONFIG,
    ];
}

/// The `reason` of a `profile` row for a revoke that was neither cut nor stopped (HS-294): the
/// guest may still hold the access.
pub const REVOKE_FAILED: &str = "revoke_failed";
/// The `reason` of the one for that session's revoke, applied by a later try.
pub const REVOKE_APPLIED: &str = "revoke_applied";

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
        "own_keys" => kind::OWN_KEYS,
        "protected" => kind::PROTECT,
        "files_put" => kind::FILES_PUT,
        "files_get" => kind::FILES_GET,
        "cmd" => kind::COMMAND,
        "stream" => kind::STREAM,
        "environment_put" => kind::ENVIRONMENT_PUT,
        "environment_delete" => kind::ENVIRONMENT_DELETE,
        "network_grant_put" | "network_grant_delete" => kind::NETWORK_GRANT,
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
pub const CAP_WORDS: [&str; 14] = [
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
    "key_failed",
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
/// The JSON byte budget for the env name list, including its brackets.
pub const ENV_NAMES_BYTES_MAX: usize = 8 * 1024;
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

/// How a granted tunnel or an attempt ended, as the proxy's record says it (docs/runner.md,
/// *Connection records*): its refusal words ([`PROXY_WORDS`]) and these closed ones. A word
/// the runner gives that is none of them is not the proxy's, and its row is not kept.
pub const CONNECTION_END_WORDS: [&str; 8] = ["both_fin", "guest_rst", "outside_rst", "guest_closed", "outside_failed", "shutdown", "fault", "closed"];

/// The most connection records a session's rows keep: the proxy's and the runner's bound.
pub const CONNECTIONS_MAX: usize = 4096;

/// A count as the runner's answer gives it, clamped to what the audit keeps: a nonnegative
/// signed 64-bit integer (a negative one to 0, one over the range to its maximum); a value
/// that is not a number is none, and the row it is in is not the proxy's.
pub fn clamped(v: Option<&Value>) -> Option<i64> {
    let n = v?.as_number()?;
    if let Some(i) = n.as_i64() {
        return Some(i.max(0));
    }
    if let Some(u) = n.as_u64() {
        return Some(i64::try_from(u).unwrap_or(i64::MAX));
    }
    n.as_f64().map(|f| (f.max(0.0) as i128).clamp(0, i64::MAX as i128) as i64)
}

/// A session's connection records as the runner's `GET /v1/vms/{id}/connections` answers them
/// (HS-111), judged again as they are read: a record is kept only with a hostname as the proxy
/// normalises one (never an address literal: a last label that does not begin with a digit,
/// which [`name_shaped`] does not ask) or `null`, a port that is one or `null`, an outcome that
/// is one of the closed words, and numbers (clamped by [`clamped`]) for its time and counts;
/// any other is dropped, and the set is lost. Gives each kept row with the `at` its time makes
/// (the details have none: the audit's `at` is the attempt's), the total's row the same way
/// when the answer gave one, whether the set is whole (the answer's own `lost`, a record that
/// was not the proxy's, or more records than the bound), and whether attempts were omitted
/// (the total counts some, or the bound was passed).
pub struct Records {
    pub rows: Vec<(i64, Map<String, Value>)>,
    pub total: Option<(i64, Map<String, Value>)>,
    pub lost: bool,
    pub capped: bool,
}

pub fn connections(answer: &crate::runner::Connections, session: &str) -> Records {
    let mut rows = Vec::new();
    let mut lost = answer.lost;
    for row in answer.connections.iter().take(CONNECTIONS_MAX) {
        let Some(o) = row.as_object() else {
            lost = true;
            continue;
        };
        let mut m = Map::new();
        m.insert("session".to_string(), json!(session));
        match o.get("host") {
            None | Some(Value::Null) => {
                m.insert("host".into(), Value::Null);
            }
            Some(Value::String(h)) if host_shaped(h) => {
                m.insert("host".into(), json!(h));
            }
            Some(_) => {
                lost = true;
                continue;
            }
        }
        match o.get("port") {
            None | Some(Value::Null) => {
                m.insert("port".into(), Value::Null);
            }
            Some(p) => match clamped(Some(p)).filter(|p| *p <= i64::from(u16::MAX)) {
                Some(p) => {
                    m.insert("port".into(), json!(p));
                }
                None => {
                    lost = true;
                    continue;
                }
            },
        }
        match o.get("outcome") {
            Some(Value::String(w)) if PROXY_WORDS.contains(&w.as_str()) || CONNECTION_END_WORDS.contains(&w.as_str()) => {
                m.insert("outcome".into(), json!(w));
            }
            _ => {
                lost = true;
                continue;
            }
        }
        let (Some(at_ms), Some(egress), Some(ingress), Some(duration)) =
            (clamped(o.get("at_ms")), clamped(o.get("egress_bytes")), clamped(o.get("ingress_bytes")), clamped(o.get("duration_ms")))
        else {
            lost = true;
            continue;
        };
        m.insert("egress_bytes".into(), json!(egress));
        m.insert("ingress_bytes".into(), json!(ingress));
        m.insert("duration_ms".into(), json!(duration));
        rows.push((at_ms, m));
    }
    let capped = answer.connections.len() > CONNECTIONS_MAX;
    if capped {
        lost = true;
    }
    // By the time of each attempt, whatever order the answer came in (which attempts of a
    // class the proxy kept is not promised: SPEC.md, *The audit*).
    rows.sort_by_key(|(at, _)| *at);
    let total = answer.total.as_ref().and_then(|t| {
        let o = t.as_object()?;
        let count = clamped(o.get("count"))?;
        let mut m = Map::new();
        m.insert("session".to_string(), json!(session));
        m.insert("count".into(), json!(count));
        for k in ["egress_bytes", "ingress_bytes", "duration_ms"] {
            m.insert(k.into(), json!(clamped(o.get(k))?));
        }
        Some((clamped(o.get("at_ms"))?, m))
    });
    if answer.total.is_some() && total.is_none() {
        lost = true;
    }
    let capped = capped || total.as_ref().is_some_and(|(_, t)| t["count"].as_i64() > Some(0));
    Records { rows, total, lost, capped }
}

/// A hostname exactly as the proxy keeps one in a record: the rule of `crates/proxy/src/name.rs`
/// (`normalise`, on the request's name) reapplied here, as the runner's `id::name_fault` has
/// it. The proxy normalises before it keeps (lower-case, one trailing dot dropped), so a
/// record's host is exact: 1 to 253 bytes of ASCII, labels of 1 to 63 lower-case letters,
/// digits and hyphens (a hyphen at neither end), at least two labels, and a last label that
/// does not begin with a digit: an address literal (`192.0.2.1`, `0x7f.0.0.0.1`) is never a
/// name. An upper-case letter, a trailing dot, an empty or a long label, a wildcard is not the
/// proxy's, and the row is not kept. (`name_shaped`, the count rule, asks less: it was never
/// meant for a single record.)
fn host_shaped(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.is_ascii() {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
        && !labels.last().is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit()))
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

/// A command's argv, bounded by the serialized JSON array's size. The last word may be
/// cut on a character boundary; omitted bytes are reported using the original raw byte count.
pub fn argv(argv: &[String]) -> Map<String, Value> {
    let total: usize = argv.iter().map(String::len).sum();
    let mut kept = Vec::new();
    let mut bytes = 2; // Array brackets.
    let mut truncated = false;
    for word in argv {
        let comma = usize::from(!kept.is_empty());
        let size = serde_json::to_string(word).expect("a string serializes").len();
        if bytes + comma + size <= ARGV_MAX {
            bytes += comma + size;
            kept.push(word.as_str());
            continue;
        }
        truncated = true;
        // Include a prefix only if there is room for its quotes and the separator.
        if bytes + comma + 2 <= ARGV_MAX {
            let mut available = ARGV_MAX - bytes - comma - 2;
            let mut end = 0;
            for (i, ch) in word.char_indices() {
                let escaped = serde_json::to_string(&ch.to_string()).expect("a character serializes").len() - 2;
                if escaped > available { break; }
                available -= escaped;
                end = i + ch.len_utf8();
            }
            if end > 0 {
                kept.push(&word[..end]);
            }
        }
        break;
    }
    let mut m = Map::new();
    m.insert("argv".into(), json!(kept));
    if truncated {
        m.insert("argv_bytes".into(), json!(total));
        m.insert("argv_truncated".into(), json!(true));
    }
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
/// [`STRING_MAX`] and the list bounded by [`ENV_NAMES_BYTES_MAX`] JSON bytes;
/// `env_names_truncated: true` and `env_names_count` if any were left out.
pub fn env_names<'a>(names: impl Iterator<Item = &'a String>, m: &mut Map<String, Value>) {
    let all: Vec<&String> = names.collect();
    let mut kept = Vec::new();
    let mut bytes = 2; // JSON array brackets
    for name in all.iter().take(ENV_NAMES_MAX) {
        let name = cut_str(name, STRING_MAX);
        let size = serde_json::to_string(name).expect("a string serializes").len() + usize::from(!kept.is_empty());
        if bytes + size > ENV_NAMES_BYTES_MAX {
            break;
        }
        bytes += size;
        kept.push(name);
    }
    let cut = kept.len() < all.len();
    m.insert("env_names".into(), json!(kept));
    if cut {
        m.insert("env_names_truncated".into(), json!(true));
        m.insert("env_names_count".into(), json!(all.len()));
    }
}

/// Leave room for the rest of a row, including a command's later end fields.
/// Only the optional env name entries are removed; the original count survives.
pub fn fit_env_names(details: &mut Value, max: usize) {
    let Some(m) = details.as_object_mut() else { return };
    let Some(names) = m.get("env_names").and_then(Value::as_array) else { return };
    let count = m.get("env_names_count").and_then(Value::as_u64).unwrap_or(names.len() as u64);
    while Value::Object(m.clone()).to_string().len() > max {
        let Some(names) = m.get_mut("env_names").and_then(Value::as_array_mut) else { break };
        if names.pop().is_none() {
            break;
        }
        m.insert("env_names_truncated".into(), json!(true));
        m.insert("env_names_count".into(), json!(count));
    }
}

/// The fields of a row that may go whole when it is over [`DETAILS_MAX`] (SEC-LOG-02, HS-212): the bulky lists and maps a client fills, none of them a security
/// decision's own record. Each leaves `<field>_truncated: true` and `<field>_bytes` (its whole
/// size) behind. The core fields (`argv`, `root`, `secret_shape`, `widened`, `profiles`,
/// `grants`, `by`, `held`, the command's end, ...) are each bounded on their own and are never
/// touched: a request cannot make a row that wipes them.
pub const TRIMMABLE: [&str; 17] = [
    "scopes",
    "limits",
    "network",
    "from_allow",
    "to_allow",
    "allow",
    "own",
    "own_granted",
    "until",
    "from",
    "to",
    "from_profiles",
    "to_profiles",
    "secret_env_allowed",
    "names",
    "caps",
    "env_names",
];

/// A row over `max` bytes of JSON, brought under it without replacing it: the bulky fields of
/// [`TRIMMABLE`] go one by one, each for its `*_truncated` marker and `*_bytes`, until it fits.
/// Nothing else is touched, and a row that fits is left as it is.
pub fn fit_details(details: &mut Value, max: usize) {
    if details.to_string().len() <= max {
        return;
    }
    let Some(m) = details.as_object_mut() else { return };
    let size = |m: &Map<String, Value>| serde_json::to_string(m).map_or(0, |s| s.len());
    while size(m) > max {
        let before = size(m);
        let mut largest: Option<(&str, usize, Map<String, Value>)> = None;
        for field in TRIMMABLE {
            let Some(value) = m.get(field) else { continue };
            let value_size = value.to_string().len();
            let mut candidate = m.clone();
            candidate.remove(field);
            if field != "env_names" || !candidate.contains_key("env_names_count") {
                candidate.insert(format!("{field}_bytes"), json!(value_size));
            }
            candidate.insert(format!("{field}_truncated"), json!(true));
            if size(&candidate) < before && largest.as_ref().is_none_or(|(_, n, _)| value_size > *n) {
                largest = Some((field, value_size, candidate));
            }
        }
        match largest {
            Some((_, _, candidate)) => *m = candidate,
            None => break,
        }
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

/// The words a capability's `supplier` may be (proposal 0016, `R-104`): kept as the gateway
/// says it when it is one of them, and left out otherwise.
pub const SUPPLIERS: [&str; 2] = ["host", "client"];

fn sanitize_usage_counts(
    given: &Value,
    shape: fn(&str) -> bool,
    allowed_words: &'static [&'static str],
    warned_words: &'static [&'static str],
    keep_supplier: bool,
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
        if keep_supplier {
            if let Some(supplier) = counts.get("supplier").and_then(Value::as_str).and_then(|s| SUPPLIERS.into_iter().find(|w| *w == s)) {
                entry["supplier"] = json!(supplier);
            }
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
    sanitize_usage_counts(given, name_shaped, &PROXY_WORDS, &WARNED_WORDS, false)
}

/// A session's capability counters as `last_end.usage.caps` gives them,
/// bounded at [`NAMES_MAX`] valid capability names (or `"(others)"`) and
/// closed [`CAP_WORDS`], each with who supplied it ([`SUPPLIERS`]) where the gateway says so.
pub fn caps(given: &Value) -> (Value, BTreeMap<&'static str, u64>) {
    sanitize_usage_counts(given, cap_shaped, &CAP_WORDS, &[], true)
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

    /// A capability's supplier is kept as the gateway says it, one of two words, and a name's
    /// is not: a proxy's names have none (proposal 0016, `R-104`).
    #[test]
    fn a_capability_keeps_its_supplier_and_nothing_else_does() {
        let given = json!({
            "git.fetch": {"granted": 2, "refused": {}, "supplier": "client"},
            "a.read": {"granted": 1, "refused": {"quota": 1}, "supplier": "host"},
            "b.read": {"granted": 1, "refused": {}, "supplier": "someone"},
            "(others)": {"granted": 0, "refused": {"not_granted": 1}},
        });
        let (kept, _) = caps(&given);
        assert_eq!(kept["git.fetch"]["supplier"], "client");
        assert_eq!(kept["a.read"]["supplier"], "host");
        assert!(kept["b.read"].get("supplier").is_none(), "{kept}");
        assert!(kept["(others)"].get("supplier").is_none(), "{kept}");
        let (names_kept, _) = names(&json!({"a.example.com": {"granted": 1, "refused": {}, "supplier": "host"}}));
        assert!(names_kept["a.example.com"].get("supplier").is_none(), "{names_kept}");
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
        assert_eq!(of_op("own_keys"), Some(kind::OWN_KEYS));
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

    /// A record as the runner's answer carries it (no `seq`: the file's rows).
    fn rec(host: Value, outcome: &str) -> Value {
        json!({"at_ms": 1765000000000u64, "host": host, "port": 443, "outcome": outcome, "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3})
    }

    fn answer(rows: Vec<Value>) -> crate::runner::Connections {
        crate::runner::Connections { session: 7, connections: rows, total: None, lost: false }
    }

    /// HS-111: the proxy's hostname rule, reapplied to every non-null host of a runner's
    /// answer (the count rule alone would keep some of these), the closed words, a port that is
    /// one, numbers; what is not the proxy's is dropped, and the set says lost.
    #[test]
    fn a_record_is_kept_only_with_a_hostname_exactly_as_the_proxy_keeps_one() {
        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_name = format!("{}.{}.example.com", "a".repeat(63), "b".repeat(63));
        assert_eq!(long_name.len(), 63 + 1 + 63 + 1 + 11, "253 bytes, the most a name has");
        let dropped = [
            "192.0.2.1", "0x7f.0x0.0x0x1", "Example.com", "example.com.", "example", "a..b.com", "-a.example.com", "a-.example.com",
            &long_label, "*.example.com", "(others)", "exa_mple.com", "example.com:443", "[::1]",
        ];
        let mut rows: Vec<Value> = dropped.iter().map(|h| rec(json!(h), "both_fin")).collect();
        rows.push(rec(json!(long_name), "both_fin"));
        rows.push(rec(Value::Null, "greeting"));
        rows.push(rec(json!("example.com"), "made_up"));
        rows.push(json!({"at_ms": 1, "host": "example.com", "port": 70000, "outcome": "both_fin", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3}));
        rows.push(json!({"at_ms": 1, "host": "example.com", "port": 443, "outcome": "both_fin", "egress_bytes": -5, "ingress_bytes": u64::MAX, "duration_ms": 3}));
        let r = connections(&answer(rows), "s-1");
        assert_eq!(r.rows.len(), 3, "the long name, the null host, and the one with counts clamped: {:?}", r.rows);
        assert!(r.lost, "what was dropped says so");
        assert!(!r.capped, "nothing omitted, the bound not passed");
        // By the time of each attempt: the clamped one first (its attempt was earliest).
        assert_eq!((r.rows[0].0, r.rows[1].0), (1, 1765000000000), "each with the `at` of its attempt");
        assert_eq!(r.rows[0].1["egress_bytes"], 0, "a negative count, clamped to 0");
        assert_eq!(r.rows[0].1["ingress_bytes"], i64::MAX, "one over the range, clamped to its maximum");
        assert_eq!(r.rows[0].1["session"], "s-1", "the broker's session id, the one it ends");
        assert_eq!(r.rows[1].1["host"], json!(long_name));
        assert_eq!(r.rows[2].1["host"], Value::Null);
        for h in dropped {
            assert!(!host_shaped(h), "{h} is not the proxy's");
        }
        assert!(host_shaped(&long_name) && host_shaped("a-b.c-d.example") && host_shaped("a.b") && !host_shaped("a.b-"));
    }

    /// HS-111: the bound of the records a session's rows keep is the proxy's and the runner's;
    /// an answer over it keeps the first 4096 and says capped and lost, as a total that counts
    /// some says capped alone.
    #[test]
    fn the_bound_is_4096_and_a_total_says_capped() {
        let rows: Vec<Value> = (0..(CONNECTIONS_MAX + 5)).map(|_| rec(json!("example.com"), "both_fin")).collect();
        let r = connections(&answer(rows), "s-1");
        assert_eq!(r.rows.len(), CONNECTIONS_MAX);
        assert!(r.lost && r.capped, "over the bound: both");
        let a = crate::runner::Connections { total: Some(json!({"count": 3, "at_ms": 1, "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 4})), ..answer(vec![]) };
        let r = connections(&a, "s-1");
        assert!(!r.lost && r.capped, "a total alone: capped, not lost");
        assert_eq!(Value::Object(r.total.unwrap().1), json!({"session": "s-1", "count": 3, "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 4}));
        // A total that is not whole numbers is not kept, and says lost.
        let a = crate::runner::Connections { total: Some(json!({"count": -1})), ..answer(vec![]) };
        let r = connections(&a, "s-1");
        assert!(r.lost && r.total.is_none());
        // A count of 0 is no omission.
        let a = crate::runner::Connections { total: Some(json!({"count": 0, "at_ms": 1, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0})), ..answer(vec![]) };
        assert!(!connections(&a, "s-1").capped);
    }

    #[test]
    fn fit_details_trims_largest_first_and_skips_tiny_fields() {
        // `scopes` is earlier in TRIMMABLE than `allow`, and larger than its markers,
        // but `allow` is larger and trimming `allow` alone fits `max`, so `scopes` stays.
        let mut d = json!({
            "scopes": {"git": {"repos": ["org/".to_string() + &"a".repeat(120)]}},
            "allow": ["b".repeat(500)],
            "from": null,
            "profiles": ["github"],
        });
        fit_details(&mut d, 400);
        assert_eq!(d["allow_truncated"], true);
        assert!(d.get("scopes").is_some() && d.get("scopes_truncated").is_none());
        assert!(d.get("from").is_some() && d["from"].is_null());

        // A tiny TRIMMABLE field whose serialized size is not larger than its replacement
        // markers is never replaced, even when the row stays above `max`.
        let mut tiny = json!({
            "from": null,
            "scopes": {"a": 1},
            "profiles": ["github"],
        });
        let before = tiny.clone();
        fit_details(&mut tiny, 10);
        assert_eq!(tiny, before);
    }
}
