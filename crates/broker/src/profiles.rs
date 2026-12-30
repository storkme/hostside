//! Profiles that compose (SPEC.md, *Profiles that compose*; HS-87, proposal 0011 `R-50`).
//!
//! A sandbox is on a list of its client's profiles: one, as before, or up to eight, whose
//! network is their union. Everything about a list is here: naming one (checks 1 to 5), the
//! switch rule over unions (check 6), how a list is stored, the key rule its records follow,
//! and [`now`], the one place a stored list is read: by the config as it stands, a stored list
//! that would now fail checks 3 to 5 counts as `deny-all`, the whole list.

use crate::config::{ClientCfg, Config, Profile, Widen};
use crate::error::BrokerError;
use axum::http::StatusCode;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::error;

/// The most profiles one list may name.
pub const PROFILES_MAX: usize = 8;
/// The most names the union of a list of two or more, or of any list with names of its own,
/// may hold.
pub const UNION_MAX: usize = 100;
/// The key a client's own host names go under, in a create, a change and an environment's
/// defaults, and in every record that carries them (SPEC.md, *A client's own hosts*). The one
/// place its name is written: a rename is this line.
pub const ALLOW: &str = "allow";

/// Checks 1 and 2 on a create's body, a profile change's body or an environment's defaults:
/// both keys (check 1), then each key's shape (check 2). `prefix` goes before a key's name
/// in a message (`sandbox.` for an environment's defaults). The names in the order given,
/// none judged; `None` when the map names neither.
pub fn parse(m: &Map<String, Value>, prefix: &str) -> Result<Option<Vec<String>>, BrokerError> {
    both(m, prefix)?;
    shape(m, prefix)
}

/// `allow` in a body, at check 2's place, after the profile keys: the client's own host names,
/// lowercased, sorted, each once; empty when the map has no such key. From a client that may
/// not name its own (`ClientCfg::may_name_own`) the key at all is `broker_refused`, whatever its
/// value; then its shape and each entry, `broker_bad_request`. `prefix` is as for [`parse`].
pub fn parse_allow(a: &ClientCfg, m: &Map<String, Value>, prefix: &str) -> Result<Vec<String>, BrokerError> {
    let Some(v) = m.get(ALLOW) else {
        return Ok(Vec::new());
    };
    if !a.trusted {
        return Err(BrokerError::refused(format!(
            "only a trusted client may name its own hosts ({prefix}{ALLOW}); a profile from the operator that allows them would do"
        )));
    }
    if !a.may_name_own() {
        return Err(BrokerError::refused(format!(
            "this client's profiles are written in its config, so it may not name its own hosts ({prefix}{ALLOW}); a profile from the operator that allows them would do"
        )));
    }
    let shape = || BrokerError::bad(format!("{prefix}{ALLOW} must be an array of one or more host names"));
    let Value::Array(items) = v else {
        return Err(shape());
    };
    if items.is_empty() {
        return Err(shape());
    }
    let mut set = BTreeSet::new();
    for item in items {
        let name = item.as_str().ok_or_else(shape)?.to_ascii_lowercase();
        if let Some(why) = crate::config::entry_fault(&name) {
            return Err(BrokerError::bad(format!(
                "{prefix}{ALLOW}: {} is not a host name or a *. entry ({why})",
                shown_entry(&name)
            )));
        }
        set.insert(name);
    }
    Ok(set.into_iter().collect())
}

/// Check 1: `profile` and `profiles` in one map.
fn both(m: &Map<String, Value>, prefix: &str) -> Result<(), BrokerError> {
    if m.contains_key("profile") && m.contains_key("profiles") {
        return Err(BrokerError::bad(format!("give {prefix}profile or {prefix}profiles, not both")));
    }
    Ok(())
}

/// Check 2: a `profile` that is not a string; a `profiles` that is not an array of strings,
/// is empty, holds more than eight, or holds a name twice (refused, never merged). The list
/// named, in its order; `profile` is the list of its one name.
fn shape(m: &Map<String, Value>, prefix: &str) -> Result<Option<Vec<String>>, BrokerError> {
    if let Some(v) = m.get("profile") {
        return match v {
            Value::String(s) => Ok(Some(vec![s.clone()])),
            _ => Err(BrokerError::bad(format!("{prefix}profile must be a string"))),
        };
    }
    let Some(v) = m.get("profiles") else {
        return Ok(None);
    };
    let not_names = || BrokerError::bad(format!("{prefix}profiles must be an array of profile names"));
    let Value::Array(items) = v else {
        return Err(not_names());
    };
    let mut list = Vec::with_capacity(items.len());
    for item in items {
        list.push(item.as_str().ok_or_else(not_names)?.to_string());
    }
    if list.is_empty() || list.len() > PROFILES_MAX {
        return Err(BrokerError::bad(format!("{prefix}profiles names one to eight profiles")));
    }
    let mut seen = BTreeSet::new();
    for n in &list {
        if !seen.insert(n.as_str()) {
            return Err(BrokerError::bad(format!("{prefix}profiles names {n:?} twice")));
        }
    }
    Ok(Some(list))
}

/// A client's entry for a message: cut at 80 characters, escaped.
fn shown_entry(s: &str) -> String {
    let mut out = format!("{:?}", s.chars().take(80).collect::<String>());
    if s.chars().count() > 80 {
        out.push_str("...");
    }
    out
}

/// Does this profile stand alone: `deny-all`, a name `allow-all`, or one configured with a
/// `mode`, whatever its name? Judged by name and by what it is.
pub fn stands_alone(a: &ClientCfg, name: &str) -> bool {
    name == "deny-all" || name == "allow-all" || matches!(a.profile(name), Some(Profile::DenyAll | Profile::AllowAll))
}

/// Why a list does not pass checks 3 to 5 under a client's config.
enum Fault {
    /// Check 3: the first name, in the list's order, that is not the client's.
    Unknown(String),
    /// Check 4: the first member that stands alone, in a list of two or more.
    Alone(String),
    /// Check 4, with names of its own: the one profile allows every host (a mode `allow-all`, or
    /// one named `allow-all` that is not configured `mode = "deny-all"`).
    EveryHost(String),
    /// Check 5: the union's size, over [`UNION_MAX`]; whether the sandbox has names of its own.
    Union(usize, bool),
}

impl Fault {
    fn refusal(self, a: &ClientCfg) -> BrokerError {
        match self {
            Fault::Unknown(n) => crate::rules::unknown_profile(&n, &a.profile_names()),
            Fault::Alone(n) => BrokerError::bad(format!("{n} stands alone: it cannot be in a list with another profile")),
            Fault::EveryHost(n) => BrokerError::bad(format!("{n} allows every host: it cannot be named with hosts of the client's own")),
            Fault::Union(n, false) => BrokerError::bad(format!("these profiles allow {n} names together, over {UNION_MAX}")),
            Fault::Union(n, true) => BrokerError::bad(format!("these profiles and hosts allow {n} names together, over {UNION_MAX}")),
        }
    }
}

/// Checks 3, 4 and 5 on a list and the sandbox's own names, in the list's given order: its
/// union, or the first fault. Names beside a list make it a union however long the list is (a
/// list of one included, counted), and let `deny-all` (or a profile configured `mode =
/// "deny-all"`) stand alone beside them: the network is then the names alone. `allow-all` never
/// is beside names.
fn union_of(a: &ClientCfg, list: &[String], names: &[String]) -> Result<Profile, Fault> {
    let mut each = Vec::with_capacity(list.len());
    for n in list {
        each.push(a.profile(n).ok_or_else(|| Fault::Unknown(n.clone()))?);
    }
    if names.is_empty() {
        if let [one] = each.as_slice() {
            return Ok(one.clone());
        }
    }
    if let ([only], [p]) = (list, each.as_slice()) {
        if !names.is_empty() && (*p == Profile::AllowAll || (only == "allow-all" && *p != Profile::DenyAll)) {
            return Err(Fault::EveryHost(only.clone()));
        }
    }
    let beside_names_alone = !names.is_empty() && matches!(each.as_slice(), [Profile::DenyAll]);
    if !beside_names_alone {
        if let Some(n) = list.iter().find(|n| stands_alone(a, n)) {
            return Err(Fault::Alone(n.clone()));
        }
    }
    let mut union: BTreeSet<String> = names.iter().cloned().collect();
    for p in each {
        match p {
            Profile::Allow(set) => union.extend(set),
            // `deny-all` beside names, the one member that stands alone and is allowed beside
            // them; every other standing-alone member was refused above.
            Profile::DenyAll => {}
            Profile::AllowAll => unreachable!("checked by stands_alone"),
        }
    }
    if union.len() > UNION_MAX {
        return Err(Fault::Union(union.len(), !names.is_empty()));
    }
    Ok(match union.is_empty() {
        true => Profile::DenyAll,
        false => Profile::Allow(union),
    })
}

/// Checks 3, 4 and 5 on a list a call names, with the sandbox's own names beside it (already
/// judged by [`parse_allow`]: lowercased, sorted, once): the list sorted, and its union. A list
/// of one, with no names, is its profile, as before lists; a list of two or more, or any list
/// with names, is the allowlist of every name its members and the names allow.
pub fn judge(a: &ClientCfg, list: &[String], names: &[String]) -> Result<(Vec<String>, Profile), BrokerError> {
    let union = union_of(a, list, names).map_err(|f| f.refusal(a))?;
    let mut sorted = list.to_vec();
    sorted.sort();
    Ok((sorted, union))
}

/// A named network grant's hosts under the config as it is now (proposal 0019): its union, an
/// allowlist, or `None` when the grant would now be refused (a profile since removed, one that
/// now stands alone, hosts of the client's own it may no longer name), which then opens nothing.
pub fn grant_union(a: &ClientCfg, list: &[String], names: &[String]) -> Option<Profile> {
    if !names.is_empty() && !a.may_name_own() {
        return None;
    }
    if list.iter().any(|n| stands_alone(a, n)) {
        return None;
    }
    match union_of(a, list, names) {
        Ok(p @ Profile::Allow(_)) => Some(p),
        _ => None,
    }
}

/// A stored list, read under the config as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Now {
    /// The list as stored.
    pub list: Vec<String>,
    /// The sandbox's own names as stored (sorted; empty for none), kept when the network fell back.
    pub names: Vec<String>,
    /// The list would now fail check 3, 4 or 5: it counts as `deny-all`, the whole list.
    pub fell_back: bool,
    /// Its union, or `deny-all` when it fell back.
    pub union: Profile,
    /// The smallest of its members' limits, whether it fell back or not ([`limit`]).
    pub limit: i64,
}

impl Now {
    /// Does the sandbox's network leave `deny-all`, for the taint's gauge and log line? A list
    /// that fell back does: its running proxy keeps the names it was given until a call hands
    /// it others, as a sandbox on a removed profile's does (SPEC.md, *A stored list, under the
    /// config as it is now*).
    pub fn off_deny_all(&self) -> bool {
        self.fell_back || self.union != Profile::DenyAll
    }

    /// The list a resume boots on, and its union: `deny-all` when the list fell back.
    pub fn booted(&self) -> (Vec<String>, Vec<String>, Profile) {
        match self.fell_back {
            true => (vec!["deny-all".to_string()], Vec::new(), Profile::DenyAll),
            false => (self.list.clone(), self.names.clone(), self.union.clone()),
        }
    }
}

/// The one place a stored list is read: decoded, then checks 3 to 5 under the config as it
/// is now. A list that fails them, a client no longer in the config, or a text the broker
/// cannot decode (its own bug, logged) counts as `deny-all`.
pub fn now(cfg: &Config, client: &str, stored: &str, allow: Option<&str>) -> Now {
    let list = decode(stored);
    let names = decode_names(allow);
    let union = match cfg.clients.get(client) {
        // Names with a client that may no longer name its own count as `deny-all`, the whole
        // network (SPEC.md, *A client's own hosts*).
        Some(a) if !list.is_empty() && (names.is_empty() || a.may_name_own()) => union_of(a, &list, &names).ok(),
        _ => None,
    };
    Now {
        limit: limit(cfg, client, &list, &names),
        names,
        fell_back: union.is_none(),
        union: union.unwrap_or(Profile::DenyAll),
        list,
    }
}

/// How long a list may keep the network open: the smallest of its members' limits, each its
/// `open_secs` or `[sweep].network_open_secs` (a member the config no longer has, or one with
/// a `mode`, counting as one without `open_secs`). One rule whether the list passes or falls
/// back: composing never lengthens a limit, and nor does falling back.
pub fn limit(cfg: &Config, client: &str, list: &[String], names: &[String]) -> i64 {
    // The sandbox's own names are a member with no `open_secs`: the host's window.
    let own = (!names.is_empty()).then_some(cfg.sweep.network_open_secs);
    list.iter()
        .map(|m| cfg.open_limit(client, m))
        .chain(own)
        .min()
        .unwrap_or(cfg.sweep.network_open_secs)
}

/// The switch rule over lists (SPEC.md, *The switch rule over lists*): may a sandbox on `cur`
/// (as read now) move to `new`, whose union is `new_union`? `tighten-only`, and any revoked
/// sandbox: the new union within the current one. `own-profiles`: anything but a union that
/// allows every host, or a profile named `allow-all` that is not configured `deny-all`.
pub fn check_switch(
    a: &ClientCfg,
    cur: &Now,
    new: &[String],
    new_names: &[String],
    new_union: &Profile,
    revoked: bool,
) -> Result<(), BrokerError> {
    let ok = match (revoked, a.widen) {
        (true, _) | (false, Widen::TightenOnly) => new_union.subset_of(&cur.union),
        // The profiles as before; each new name must already be one of the current union's:
        // a name a client writes is not one of the operator's profiles (SPEC.md, *A client's
        // own names*).
        (false, Widen::OwnProfiles) => {
            (*new_union == Profile::DenyAll
                || (*new_union != Profile::AllowAll
                    // The predicate of *A client's own hosts*: named `allow-all`, unless configured `mode = "deny-all"`.
                    && !new.iter().any(|n| n == "allow-all" && a.profile(n) != Some(Profile::DenyAll))))
                && new_names.iter().all(|n| matches!(&cur.union, Profile::Allow(s) if s.contains(n)))
        }
    };
    match ok {
        true => Ok(()),
        false => Err(BrokerError::new(
            StatusCode::FORBIDDEN,
            "broker_widen",
            format!("this client may not move from profile {} to {}", network_text(&cur.list, &cur.names), network_text(new, new_names)),
        )),
    }
}

/// [`check_switch`] for a caller, and whether the change is one `tighten-only` would have
/// refused. A trusted client with no `widen` (`widen_rule()` is `None`) on a sandbox the
/// operator has not revoked has no rule: the answer is `Ok(true)` for a change that widens, so
/// its audit row can say so (SPEC.md, *Trusted clients*). Any other caller is judged by
/// [`check_switch`] and the answer is `Ok(false)`.
pub fn judge_switch(
    a: &ClientCfg,
    cur: &Now,
    new: &[String],
    new_names: &[String],
    new_union: &Profile,
    revoked: bool,
) -> Result<bool, BrokerError> {
    if !revoked && a.widen_rule().is_none() {
        return Ok(!new_union.subset_of(&cur.union));
    }
    check_switch(a, cur, new, new_names, new_union, revoked).map(|()| false)
}

/// The column's text: a list of one is its name; two or more a JSON array, sorted as given.
pub fn encode(list: &[String]) -> String {
    match list {
        [one] => one.clone(),
        _ => serde_json::to_string(list).expect("a list of strings"),
    }
}

/// A column's text as a list: a name never begins with `[`, so a text that does is an array.
/// One that does not parse, or an empty one (`encode` never writes either), is the broker's own
/// bug: logged once, and taken as the text as stored, a name no client has, which [`now`] reads
/// as `deny-all` and people's output shows as it is (never an empty name).
pub fn decode(stored: &str) -> Vec<String> {
    if !stored.starts_with('[') {
        return vec![stored.to_string()];
    }
    let why = match serde_json::from_str::<Vec<String>>(stored) {
        Ok(list) if !list.is_empty() => return list,
        Ok(_) => "an empty list".to_string(),
        Err(e) => e.to_string(),
    };
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed) {
        error!(error = %why, "a sandbox's stored profiles do not decode; read as deny-all");
    }
    vec![stored.to_string()]
}

/// The `allow` column's text: the names as a JSON array, sorted as given; `None` (NULL) for none.
pub fn encode_names(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| serde_json::to_string(names).expect("a list of strings"))
}

/// A column's text as the names: none for NULL, an empty or an unreadable text (the broker's own
/// bug, which `encode_names` never writes, read as no names, the safe side).
pub fn decode_names(stored: Option<&str>) -> Vec<String> {
    stored.and_then(|t| serde_json::from_str::<Vec<String>>(t).ok()).unwrap_or_default()
}

/// A network for people: the profiles joined by `+`, then the names `+`-joined after them
/// (`github+api.example.com`); the names alone are `deny-all+api.example.com`.
pub fn network_text(list: &[String], names: &[String]) -> String {
    let mut parts: Vec<&str> = list.iter().map(String::as_str).collect();
    parts.extend(names.iter().map(String::as_str));
    parts.join("+")
}

/// The key rule (SPEC.md, *The key rule*): the list under `profiles` always, and its one name
/// under `profile` when it has one.
pub fn keys(list: &[String], names: &[String]) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("profiles".into(), json!(list));
    if let [one] = list {
        m.insert("profile".into(), json!(one));
    }
    if !names.is_empty() {
        m.insert(ALLOW.into(), json!(names));
    }
    m
}

/// The key rule for a change: `from_profiles` and `to_profiles` always, `from` and `to` for a
/// side of one name.
pub fn change_keys(from: &[String], from_names: &[String], to: &[String], to_names: &[String]) -> Map<String, Value> {
    let mut m = Map::new();
    if !from_names.is_empty() {
        m.insert(format!("from_{ALLOW}"), json!(from_names));
    }
    if !to_names.is_empty() {
        m.insert(format!("to_{ALLOW}"), json!(to_names));
    }
    m.insert("from_profiles".into(), json!(from));
    m.insert("to_profiles".into(), json!(to));
    if let [one] = from {
        m.insert("from".into(), json!(one));
    }
    if let [one] = to {
        m.insert("to".into(), json!(one));
    }
    m
}

/// `o` with the key rule's keys of `list` added.
pub fn with_keys(mut o: Value, list: &[String], names: &[String]) -> Value {
    if let Some(m) = o.as_object_mut() {
        m.extend(keys(list, names));
    }
    o
}

/// A list for people: its names joined by `+` (`deps-rust+github`).
pub fn joined(list: &[String]) -> String {
    list.join("+")
}

/// A record's list for people: `profiles` joined, else the one `profile` (a record written
/// before lists), else `-`.
pub fn shown(v: &Value, list_key: &str, one_key: &str) -> Option<String> {
    match v.get(list_key).and_then(Value::as_array) {
        Some(items) => Some(items.iter().map(|i| i.as_str().unwrap_or("?")).collect::<Vec<_>>().join("+")),
        None => v.get(one_key).and_then(Value::as_str).map(String::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [sweep]
        network_open_secs = 900
        [profiles.github]
        allow = ["github.com"]
        open_secs = 600
        [profiles.deps-rust]
        allow = ["index.crates.io", "static.crates.io"]
        [profiles.deps-npm]
        allow = ["registry.npmjs.org"]
        [profiles.both]
        allow = ["github.com", "registry.npmjs.org"]
        open_secs = 1800
        [profiles.open]
        mode = "allow-all"
        [profiles.shut]
        mode = "deny-all"
        [profiles.allow-all]
        allow = ["example.com"]
        [profiles.wild]
        allow = ["*.example.org"]
        [profiles.one]
        allow = ["a.example.org"]
        [clients.bot]
        listen = { kind = "unix", path = "/tmp/x/bot.sock", uid = 1 }
        widen = "own-profiles"
        profiles = ["github", "deps-rust", "deps-npm", "both", "open", "shut", "allow-all"]
        [clients.tight]
        listen = { kind = "unix", path = "/tmp/x/tight.sock", uid = 2 }
        profiles = ["github", "deps-rust", "deps-npm", "shut", "wild", "one"]
    "#;

    fn cfg() -> Config {
        Config::parse(CFG).unwrap()
    }

    fn l(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// Checks 1 and 2, in order, with their messages.
    #[test]
    fn naming_a_list() {
        let p = |v: Value| parse(&m(v), "");
        assert_eq!(p(json!({})).unwrap(), None);
        assert_eq!(p(json!({"profile": "github"})).unwrap(), Some(l(&["github"])));
        assert_eq!(p(json!({"profiles": ["github", "deps-rust"]})).unwrap(), Some(l(&["github", "deps-rust"])), "in the order given");
        let msg = |v: Value| {
            let e = p(v).unwrap_err();
            assert_eq!(e.code, "broker_bad_request");
            e.message.clone()
        };
        assert_eq!(msg(json!({"profile": 5, "profiles": ["x", "x"]})), "give profile or profiles, not both", "check 1 first");
        assert_eq!(msg(json!({"profile": 5})), "profile must be a string");
        for bad in [json!("github"), json!([1]), json!(["a", null]), json!({})] {
            assert_eq!(msg(json!({"profiles": bad})), "profiles must be an array of profile names", "{bad}");
        }
        assert_eq!(msg(json!({"profiles": []})), "profiles names one to eight profiles");
        let nine: Vec<String> = (0..9).map(|i| format!("p{i}")).collect();
        assert_eq!(msg(json!({"profiles": nine})), "profiles names one to eight profiles");
        assert_eq!(p(json!({"profiles": nine[..8]})).unwrap().unwrap().len(), 8);
        assert_eq!(msg(json!({"profiles": ["github", "github"]})), "profiles names \"github\" twice", "never merged");
        assert_eq!(parse(&m(json!({"profile": 1})), "sandbox.").unwrap_err().message, "sandbox.profile must be a string");
        assert_eq!(parse(&m(json!({"profile": "a", "profiles": ["a"]})), "sandbox.").unwrap_err().message, "give sandbox.profile or sandbox.profiles, not both");
    }

    /// Checks 3 to 5, in order: a list of one as before, two or more an allowlist, sorted.
    #[test]
    fn judging_a_list() {
        let c = cfg();
        let a = &c.clients["bot"];
        let code = |list: &[&str]| judge(a, &l(list), &[]).unwrap_err();
        assert_eq!(judge(a, &l(&["github"]), &[]).unwrap(), (l(&["github"]), a.profile("github").unwrap()));
        assert_eq!(judge(a, &l(&["open"]), &[]).unwrap().1, Profile::AllowAll, "alone, as before");
        assert_eq!(judge(a, &l(&["deny-all"]), &[]).unwrap().1, Profile::DenyAll);
        let (sorted, union) = judge(a, &l(&["github", "deps-rust"]), &[]).unwrap();
        assert_eq!(sorted, l(&["deps-rust", "github"]));
        assert_eq!(union.runner_names(), (l(&["github.com", "index.crates.io", "static.crates.io"]), false));
        // Check 3, in the given order, before 4.
        let e = code(&["github", "nope", "also-nope"]);
        assert_eq!((e.code, e.message.contains("\"nope\"")), ("broker_unknown_profile", true), "{}", e.message);
        assert_eq!(code(&["nope", "deny-all", "github"]).code, "broker_unknown_profile");
        // Check 4: each that stands alone, by name or by mode, first in the order given.
        for list in [&["deny-all", "github"][..], &["github", "deny-all"], &["open", "github"], &["shut", "github"], &["allow-all", "github"], &["github", "open", "shut"]] {
            let e = code(list);
            assert_eq!(e.code, "broker_bad_request", "{list:?}");
            assert!(e.message.ends_with("stands alone: it cannot be in a list with another profile"), "{list:?}: {}", e.message);
        }
        assert!(code(&["github", "open", "shut"]).message.starts_with("open "));
        // A name in two members is one.
        assert_eq!(judge(a, &l(&["github", "both"]), &[]).unwrap().1.runner_names().0, l(&["github.com", "registry.npmjs.org"]));
    }

    /// Check 5: the union counted as configured, over 100 refused; a list of one never counted.
    #[test]
    fn a_union_past_one_hundred() {
        let names = |from: usize, to: usize| (from..to).map(|i| format!("\"h{i}.example\"")).collect::<Vec<_>>().join(", ");
        let text = format!(
            "{CFG}\n        [profiles.a]\n        allow = [{}]\n        [profiles.b]\n        allow = [{}]\n        [profiles.c]\n        allow = [{}]\n        [profiles.big]\n        allow = [{}]\n        [profiles.star]\n        allow = [\"*.example.org\", {}]\n        [clients.wide]\n        listen = {{ kind = \"unix\", path = \"/tmp/x/wide.sock\", uid = 3 }}\n        profiles = [\"a\", \"b\", \"c\", \"big\", \"star\"]\n",
            names(0, 60),
            names(60, 120),
            names(20, 80),
            names(0, 150),
            names(0, 50),
        );
        let c = Config::parse(&text).unwrap();
        let a = &c.clients["wide"];
        let e = judge(a, &l(&["a", "b"]), &[]).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), ("broker_bad_request", "these profiles allow 120 names together, over 100"));
        assert_eq!(judge(a, &l(&["a", "c"]), &[]).unwrap().1.runner_names().0.len(), 80, "overlapping: a name in two is one");
        assert_eq!(judge(a, &l(&["big"]), &[]).unwrap().1.runner_names().0.len(), 150, "one alone is not counted");
        assert_eq!(judge(a, &l(&["a", "star"]), &[]).unwrap().1.runner_names().0.len(), 61, "*.example.org is one");
        // Check 4 before 5.
        assert!(judge(a, &l(&["deny-all", "big", "a"]), &[]).unwrap_err().message.contains("stands alone"));
    }

    /// A stored list read now: each way it can fall back, and its limit in every case (H2).
    #[test]
    fn a_stored_list_under_the_config_as_it_is_now() {
        let c = cfg();
        let n = |stored: &str| now(&c, "bot", stored, None);
        let ok = n("github");
        assert_eq!((ok.list.clone(), ok.fell_back, ok.limit), (l(&["github"]), false, 600));
        assert!(ok.off_deny_all());
        let two = n(r#"["deps-rust","github"]"#);
        assert_eq!((two.fell_back, two.limit, two.union.runner_names().0.len()), (false, 600, 3));
        assert_eq!(n("deny-all"), Now { list: l(&["deny-all"]), names: vec![], fell_back: false, union: Profile::DenyAll, limit: 900 });
        assert!(!n("deny-all").off_deny_all());
        assert!(!n("shut").off_deny_all(), "a profile of mode deny-all is shut");
        assert_eq!(n("open").union, Profile::AllowAll, "one alone, as before");
        // A text that is not a list decodes as a name no client has.
        let bad = n("[github");
        assert_eq!((bad.fell_back, bad.union.clone(), bad.limit), (true, Profile::DenyAll, 900));
        let empty = n("[]");
        assert_eq!((empty.list.clone(), empty.fell_back, empty.union.clone(), empty.limit), (l(&["[]"]), true, Profile::DenyAll, 900));
        assert_eq!(joined(&empty.list), "[]", "never an empty name in people's output");
        assert!(now(&c, "gone", "github", None).fell_back, "a client no longer in the config");
        // Under a changed config: the member removed, now allow-all, now deny-all, a union past 100.
        let changed = |from: &str, to: &str| {
            let from = from.replace('\n', "\n        ");
            let to = to.replace('\n', "\n        ");
            let mut text = CFG.replacen(&from, &to, 1);
            if to.is_empty() {
                if let Some(name) = from.strip_prefix("[profiles.").and_then(|n| n.split(']').next()) {
                    text = text.replace(&format!(", \"{name}\""), "").replace(&format!("\"{name}\", "), "");
                }
            }
            Config::parse(&text).unwrap()
        };
        let removed = changed("[profiles.deps-rust]\nallow = [\"index.crates.io\", \"static.crates.io\"]", "");
        let fb = now(&removed, "bot", r#"["deps-rust","github"]"#, None);
        assert_eq!((fb.fell_back, fb.union.clone(), fb.limit), (true, Profile::DenyAll, 600), "the limit stays the smallest");
        assert!(fb.off_deny_all(), "its running proxy keeps what it was given");
        assert_eq!(fb.booted(), (l(&["deny-all"]), vec![], Profile::DenyAll));
        assert_eq!(fb.list, l(&["deps-rust", "github"]), "the list as stored");
        let wide = changed("[profiles.deps-rust]\nallow = [\"index.crates.io\", \"static.crates.io\"]", "[profiles.deps-rust]\nmode = \"allow-all\"");
        let fb = now(&wide, "bot", r#"["deps-rust","github"]"#, None);
        assert_eq!((fb.fell_back, fb.union, fb.limit), (true, Profile::DenyAll, 600), "never read as allow-all");
        assert_eq!(now(&wide, "bot", "deps-rust", None).union, Profile::AllowAll, "one alone is what it is");
        let shut = changed("[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600", "[profiles.github]\nmode = \"deny-all\"");
        let fb = now(&shut, "bot", r#"["deps-rust","github"]"#, None);
        assert_eq!((fb.fell_back, fb.limit), (true, 900), "github gave the limit: with a mode it gives the sweep's");
        let many = (0..100).map(|i| format!("\"h{i}.example\"")).collect::<Vec<_>>().join(", ");
        let grown = changed("[profiles.deps-npm]\nallow = [\"registry.npmjs.org\"]", &format!("[profiles.deps-npm]\nallow = [{many}]"));
        let fb = now(&grown, "bot", r#"["deps-npm","github"]"#, None);
        assert_eq!((fb.fell_back, fb.limit), (true, 600), "101 names now");
        assert!(!now(&grown, "bot", "deps-npm", None).fell_back, "one alone is not counted");
        // H2: the smallest whether it passes or falls back; only the member that set it lengthens it.
        let gone_github = changed("[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600", "");
        assert_eq!(now(&gone_github, "bot", r#"["both","github"]"#, None).limit, 900, "the one that set it removed: the sweep's");
        assert_eq!(now(&c, "bot", r#"["both","github"]"#, None).limit, 600);
        assert_eq!(limit(&c, "bot", &l(&["both", "deps-rust"]), &[]), 900);
        assert_eq!(limit(&c, "bot", &[], &[]), 900);
    }

    /// The switch rule over unions, each way, under both rules and revoked.
    #[test]
    fn the_switch_rule_over_lists() {
        let c = cfg();
        let go = |client: &str, cur: &str, new: &[&str], revoked: bool| {
            let a = &c.clients[client];
            let (new, union) = judge(a, &l(new), &[]).unwrap();
            check_switch(a, &now(&c, client, cur, None), &new, &[], &union, revoked)
        };
        let two = r#"["deps-rust","github"]"#;
        // tighten-only (the second client): within the current union.
        for (cur, new) in [(two, &["github"][..]), (two, &["deps-rust"]), (two, &["deps-rust", "github"]), (two, &["deny-all"]), (two, &["shut"]), ("github", &["shut"])] {
            assert!(go("tight", cur, new, false).is_ok(), "{cur} -> {new:?}");
        }
        for (cur, new) in [("github", &["deps-rust", "github"][..]), (two, &["deps-npm"]), ("deny-all", &["github"])] {
            let e = go("tight", cur, new, false).unwrap_err();
            assert_eq!(e.code, "broker_widen", "{cur} -> {new:?}");
        }
        // Names compared as written: a wildcard covers itself alone.
        let wild = r#"["github","wild"]"#;
        for (cur, new) in [("wild", &["wild"][..]), (wild, &["wild"]), (wild, &["github"])] {
            assert!(go("tight", cur, new, false).is_ok(), "{cur} -> {new:?}");
        }
        for (cur, new) in [("wild", &["one"][..]), (wild, &["github", "one"]), ("one", &["wild"])] {
            assert_eq!(go("tight", cur, new, false).unwrap_err().code, "broker_widen", "{cur} -> {new:?}");
        }
        assert_eq!(
            go("tight", "github", &["github", "deps-rust"], false).unwrap_err().message,
            "this client may not move from profile github to deps-rust+github"
        );
        // own-profiles: any list of its own, never allow-all; allow-all by name only when shut.
        for (cur, new) in [("github", &["deps-rust", "github"][..]), (two, &["github"]), ("github", &["deps-npm", "deps-rust"]), ("deny-all", &["shut"])] {
            assert!(go("bot", cur, new, false).is_ok(), "{cur} -> {new:?}");
        }
        assert_eq!(go("bot", "github", &["open"], false).unwrap_err().code, "broker_widen");
        assert_eq!(go("bot", "github", &["allow-all"], false).unwrap_err().code, "broker_widen", "named allow-all with a list");
        let named = Config::parse(&CFG.replace("[profiles.allow-all]\n        allow = [\"example.com\"]", "[profiles.allow-all]\n        mode = \"deny-all\"")).unwrap();
        let a = &named.clients["bot"];
        let (new, union) = judge(a, &l(&["allow-all"]), &[]).unwrap();
        assert!(check_switch(a, &now(&named, "bot", "github", None), &new, &[], &union, false).is_ok(), "named allow-all, configured deny-all");
        // Revoked: tighten-only under either.
        assert_eq!(go("bot", "github", &["deps-rust", "github"], true).unwrap_err().code, "broker_widen");
        assert!(go("bot", two, &["github"], true).is_ok());
        // A current list that fell back is deny-all: only deny-all, or a profile of that mode.
        let removed = Config::parse(&CFG
            .replace("[profiles.deps-rust]\n        allow = [\"index.crates.io\", \"static.crates.io\"]", "")
            .replace(", \"deps-rust\"", "")
            .replace("\"deps-rust\", ", ""))
        .unwrap();
        let a = &removed.clients["tight"];
        let cur = now(&removed, "tight", two, None);
        let (new, union) = judge(a, &l(&["github"]), &[]).unwrap();
        assert_eq!(check_switch(a, &cur, &new, &[], &union, false).unwrap_err().code, "broker_widen");
        let (new, union) = judge(a, &l(&["shut"]), &[]).unwrap();
        assert!(check_switch(a, &cur, &new, &[], &union, false).is_ok());
        // A corrupt stored list is named as stored.
        let (new, union) = judge(a, &l(&["github"]), &[]).unwrap();
        let e = check_switch(a, &now(&removed, "tight", "[]", None), &new, &[], &union, false).unwrap_err();
        assert_eq!(e.message, "this client may not move from profile [] to github");
    }

    /// The column's text both ways: a bare name is a list of one, a JSON array the array.
    #[test]
    fn stored_text() {
        assert_eq!(encode(&l(&["github"])), "github");
        assert_eq!(encode(&l(&["deps-rust", "github"])), r#"["deps-rust","github"]"#);
        assert_eq!(decode("github"), l(&["github"]));
        assert_eq!(decode("deny-all"), l(&["deny-all"]));
        assert_eq!(decode(r#"["deps-rust","github"]"#), l(&["deps-rust", "github"]));
        assert_eq!(decode("[nope"), l(&["[nope"]));
        // An empty array is as corrupt: `encode` never writes one. Read as the text stored.
        assert_eq!(decode("[]"), l(&["[]"]));
        assert_eq!(decode("[ ]"), l(&["[ ]"]));
        for list in [l(&["a"]), l(&["a", "b"]), l(&["a-b_c", "d", "e"])] {
            assert_eq!(decode(&encode(&list)), list);
        }
    }

    /// The key rule, for a list of one and of two, and a change each way.
    #[test]
    fn the_key_rule() {
        assert_eq!(Value::Object(keys(&l(&["github"]), &[])), json!({"profile": "github", "profiles": ["github"]}));
        assert_eq!(Value::Object(keys(&l(&["deps-rust", "github"]), &[])), json!({"profiles": ["deps-rust", "github"]}));
        assert_eq!(
            Value::Object(change_keys(&l(&["github"]), &[], &l(&["deps-rust", "github"]), &[])),
            json!({"from": "github", "from_profiles": ["github"], "to_profiles": ["deps-rust", "github"]})
        );
        assert_eq!(
            Value::Object(change_keys(&l(&["deps-rust", "github"]), &[], &l(&["github"]), &[])),
            json!({"from_profiles": ["deps-rust", "github"], "to": "github", "to_profiles": ["github"]})
        );
        assert_eq!(
            Value::Object(change_keys(&l(&["deps-rust", "github"]), &[], &l(&["deps-npm", "github"]), &[])),
            json!({"from_profiles": ["deps-rust", "github"], "to_profiles": ["deps-npm", "github"]}),
            "two to two: the lists alone"
        );
        assert_eq!(joined(&l(&["deps-rust", "github"])), "deps-rust+github");
        assert_eq!(shown(&json!({"profiles": ["a", "b"], "profile": "x"}), "profiles", "profile").as_deref(), Some("a+b"));
        assert_eq!(shown(&json!({"profile": "x"}), "profiles", "profile").as_deref(), Some("x"), "a row from before lists");
        assert_eq!(shown(&json!({}), "profiles", "profile"), None);
    }

    /// A client's own hosts beside a list (`R-76`): the union, check 4's exception for
    /// `deny-all`, `allow-all` never beside names, the count with a list of one, and the
    /// window.
    #[test]
    fn names_beside_a_list() {
        let c = cfg();
        let a = &c.clients["bot"];
        let own = l(&["api.example.com", "b.example.com"]);
        let (sorted, union) = judge(a, &l(&["github"]), &own).unwrap();
        assert_eq!((sorted, union.runner_names().0), (l(&["github"]), l(&["api.example.com", "b.example.com", "github.com"])));
        // Names alone: `deny-all` (by name or by mode) and the names.
        for list in [&["deny-all"][..], &["shut"]] {
            assert_eq!(judge(a, &l(list), &own).unwrap().1.runner_names(), (own.clone(), false), "{list:?}");
        }
        // Never beside another profile, or beside allow-all, by name or by mode.
        for list in [&["deny-all", "github"][..], &["shut", "github"], &["open", "github"], &["allow-all", "github"]] {
            let e = judge(a, &l(list), &own).unwrap_err();
            assert!(e.message.ends_with("stands alone: it cannot be in a list with another profile"), "{list:?}: {}", e.message);
        }
        for (list, name) in [(&["open"][..], "open"), (&["allow-all"], "allow-all")] {
            let e = judge(a, &l(list), &own).unwrap_err();
            assert_eq!((e.code, e.message.clone()), ("broker_bad_request", format!("{name} allows every host: it cannot be named with hosts of the client's own")), "{list:?}");
        }
        // A profile named allow-all but configured `mode = "deny-all"` is shut: beside names, the names alone.
        let shut = Config::parse(&CFG.replace("[profiles.allow-all]\n        allow = [\"example.com\"]", "[profiles.allow-all]\n        mode = \"deny-all\"")).unwrap();
        assert_eq!(judge(&shut.clients["bot"], &l(&["allow-all"]), &own).unwrap().1.runner_names().0, own);
        // ... and under own-profiles a switch to it with names the sandbox already has is allowed.
        let a = &shut.clients["bot"];
        let (new, union) = judge(a, &l(&["allow-all"]), &own).unwrap();
        let mut cur = now(&shut, "bot", "deny-all", None);
        cur.union = judge(a, &l(&["deny-all"]), &own).unwrap().1;
        assert!(check_switch(a, &cur, &new, &own, &union, false).is_ok());
        let cur = now(&shut, "bot", "deny-all", None);
        assert!(check_switch(a, &cur, &new, &own, &union, false).is_err(), "a new name is not in the current union");
    }

    /// The switch rule over names, under both rules and revoked.
    #[test]
    fn the_switch_rule_over_names() {
        let c = cfg();
        let cur = |client: &str, stored: &str, allow: Option<&str>| {
            let mut n = now(&c, client, stored, allow);
            // `bot` and `tight` are not trusted here: read the stored network as it stands.
            n.union = judge(&c.clients[client], &decode(stored), &decode_names(allow)).unwrap().1;
            n
        };
        let go = |client: &str, now_: &Now, new: &[&str], names: &[&str], revoked: bool| {
            let a = &c.clients[client];
            let (new, union) = judge(a, &l(new), &l(names)).unwrap();
            check_switch(a, now_, &new, &l(names), &union, revoked).map_err(|e| e.code)
        };
        // tighten-only: every name within the current union, compared as written.
        let t = cur("tight", "github", Some(r#"["api.example.com"]"#));
        assert!(go("tight", &t, &["github"], &["api.example.com"], false).is_ok());
        assert!(go("tight", &t, &["deny-all"], &["github.com"], false).is_ok(), "a profile's name kept as a name");
        assert!(go("tight", &t, &["github"], &[], false).is_ok());
        assert_eq!(go("tight", &t, &["github"], &["x.example.com"], false), Err("broker_widen"));
        // own-profiles: profiles as before; a new name must be in the current union.
        assert!(go("bot", &t, &["deps-rust"], &["api.example.com"], false).is_ok());
        assert!(go("bot", &t, &["deps-rust"], &["github.com"], false).is_ok(), "in the current union through a profile");
        assert_eq!(go("bot", &t, &["deps-rust"], &["x.example.com"], false), Err("broker_widen"));
        let shut = cur("bot", "deny-all", None);
        assert_eq!(go("bot", &shut, &["deny-all"], &["x.example.com"], false), Err("broker_widen"));
        // Revoked: tighten-only under either.
        assert_eq!(go("bot", &t, &["github"], &["x.example.com"], true), Err("broker_widen"));
        assert!(go("bot", &t, &["github"], &["api.example.com"], true).is_ok());
        // The widening a trusted client with no `widen` is not judged for.
        let trusted = Config::parse(&CFG.replace("widen = \"own-profiles\"\n", "trusted = true\n")).unwrap();
        let a = &trusted.clients["bot"];
        let nw = now(&trusted, "bot", "github", None);
        let (new, union) = judge(a, &l(&["github"]), &l(&["x.example.com"])).unwrap();
        assert!(judge_switch(a, &nw, &new, &l(&["x.example.com"]), &union, false).unwrap());
        assert_eq!(judge_switch(a, &nw, &new, &l(&["x.example.com"]), &union, true).unwrap_err().code, "broker_widen");
    }

    /// The key rule carries the names; the column's text both ways; a name for people.
    #[test]
    fn names_in_records() {
        let own = l(&["api.example.com"]);
        assert_eq!(Value::Object(keys(&l(&["github"]), &own)), json!({"profile": "github", "profiles": ["github"], "allow": ["api.example.com"]}));
        assert_eq!(
            Value::Object(change_keys(&l(&["github"]), &own, &l(&["deny-all"]), &[])),
            json!({"from": "github", "from_profiles": ["github"], "from_allow": ["api.example.com"], "to": "deny-all", "to_profiles": ["deny-all"]})
        );
        assert_eq!(encode_names(&[]), None);
        assert_eq!(decode_names(encode_names(&own).as_deref()), own);
        assert_eq!(decode_names(Some("garbage")), Vec::<String>::new());
        assert_eq!(network_text(&l(&["github"]), &own), "github+api.example.com");
    }

    /// One entry rule: an entry a profile's `allow` takes in the config is one a client's names
    /// take, and the other way, over a corpus of the good and the bad.
    #[test]
    fn the_config_and_the_names_take_the_same_entries() {
        let trusted = Config::parse(&CFG.replace("widen = \"own-profiles\"", "trusted = true").replace(
            "        profiles = [\"github\", \"deps-rust\", \"deps-npm\", \"both\", \"open\", \"shut\", \"allow-all\"]\n",
            "",
        ))
        .unwrap();
        let a = &trusted.clients["bot"];
        let long = format!("{}.com", "a".repeat(250));
        let corpus = [
            "api.example.com", "API.Example.COM", "*.example.com", "a.b", "xn--e1afmkfd.example", "localhost", "192.0.2.7", "a.example.com.",
            "*", "*.com", "a*.example.com", "-a.example.com", "a-.example.com", "a..example.com", "a b.example.com", "", "a_b.example.com",
            "0x7f.0.0.1", "a.2b", "[::1]", "a.example.com:443", &long,
        ];
        for entry in corpus {
            let config = Config::parse_all(&format!("{CFG}\n        [profiles.probe]\n        allow = [{}]\n", serde_json::to_string(entry).unwrap()));
            let names = parse_allow(a, json!({"allow": [entry]}).as_object().unwrap(), "");
            assert_eq!(config.is_ok(), names.is_ok(), "{entry:?}: config {config:?}, names {names:?}");
            if let Err(e) = config {
                assert!(e[0].contains("probe") && e[0].contains("bad domain"), "{e:?}");
            }
        }
    }
}
