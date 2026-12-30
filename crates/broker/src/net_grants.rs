//! Named network grants (proposal 0019; SPEC.md, *Network grants*).
//!
//! A sandbox holds the grant `default`, which is the row's `profile`, `allow`, `net_since` and
//! `net_warned` as they always were, and any number of named grants beside it, in the row's
//! `net_grants`. A host is open while any grant covers it. [`now`] is the one answer to "what may
//! this sandbox reach": every caller that asks goes through it. [`may_use`] is the one rule for
//! who may give or withdraw a named grant.

use crate::config::{ClientCfg, Config, Profile, Widen};
use crate::db::Row;
use crate::error::BrokerError;
use crate::profiles::{self, Now};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::error;

/// The name of the grant the old keys give (`profile`, `profiles`, `allow`).
pub const DEFAULT: &str = "default";
/// The most named grants a sandbox holds.
pub const GRANTS_MAX: usize = 32;
/// What `until` says of a grant with no end.
pub const WITHDRAWN: &str = "withdrawn";

/// One named grant as the row keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Profiles, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    /// Hosts of the client's own, lowercased, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Unix ms it ends at; `None` until withdrawn.
    pub until: Option<i64>,
    /// Its warning was given, or none is due (given for less than the warning time).
    #[serde(default)]
    pub warned: bool,
}

/// The named grants by name.
pub type Grants = BTreeMap<String, Grant>;

/// The column's text as the grants. NULL is none; a text that does not decode (the broker's own
/// bug, logged once) is none too, the safe side.
pub fn decode(stored: Option<&str>) -> Grants {
    let Some(t) = stored else { return Grants::new() };
    match serde_json::from_str(t) {
        Ok(g) => g,
        Err(e) => {
            static SAID: AtomicBool = AtomicBool::new(false);
            if !SAID.swap(true, Ordering::Relaxed) {
                error!(error = %e, "a sandbox's stored network grants do not decode; read as none");
            }
            Grants::new()
        }
    }
}

/// The column's text: `None` (NULL) for no grants.
pub fn encode(g: &Grants) -> Option<String> {
    (!g.is_empty()).then(|| serde_json::to_string(g).expect("grants serialize"))
}

/// The one rule for who may give and withdraw named grants, at a create and at each call: a client
/// that may open its network on a running sandbox, which is one no rule judges (trusted, no
/// `widen`) or one on `own-profiles`; on a sandbox the operator has not revoked. Stored grants
/// count only while it holds ([`now`]). [`may_name_hosts`] says which of them name hosts.
pub fn may_use(a: &ClientCfg, revoked: bool) -> Result<(), BrokerError> {
    if a.widen_rule() == Some(Widen::TightenOnly) {
        return Err(BrokerError::refused(
            "this client's network may only be tightened (widen = tighten-only): it gives no named network grants",
        ));
    }
    if revoked {
        return Err(BrokerError::refused("an operator revoked this sandbox: it is given no network grants"));
    }
    Ok(())
}

/// May this client's named grants hold hosts of its own (`allow`)? Not on `own-profiles`, whose
/// client opens the operator's profiles and nothing else.
fn may_name_hosts(a: &ClientCfg) -> bool {
    a.may_name_own() && a.widen_rule().is_none()
}

/// Whether [`may_use`] passes, for a reader.
fn counts(a: &ClientCfg, revoked: bool) -> bool {
    may_use(a, revoked).is_ok()
}

/// A grant's name: 1 to 32 of `a-z`, `0-9` and `-`, starting with a letter or a digit, and not
/// `default`.
pub fn check_name(name: &str) -> Result<(), BrokerError> {
    let ok = (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-');
    if !ok {
        return Err(BrokerError::bad(format!(
            "a network grant's name is 1 to 32 of a-z, 0-9 and -, starting with a letter or a digit; not {}",
            shown(name)
        )));
    }
    if name == DEFAULT {
        return Err(BrokerError::bad(
            "the grant default is the profile's: PUT …/profile states it, and DELETE closes it",
        ));
    }
    Ok(())
}

fn shown(s: &str) -> String {
    format!("{:?}", s.chars().take(40).collect::<String>())
}

/// A grant's end from `for_ms` or `until` (a time as the sandbox object shows one, or
/// `"withdrawn"`): exactly one of the two. `Ok(None)`: until withdrawn. `prefix` goes before a
/// key's name in a message. The limits are a capability's (`for_ms`, `until` of `PUT …/grants`).
pub fn parse_end(m: &Map<String, Value>, prefix: &str, at: i64) -> Result<Option<i64>, BrokerError> {
    let ceiling = crate::rules::TIME_CEILING_MS;
    match (m.get("for_ms"), m.get("until")) {
        (Some(_), Some(_)) => Err(BrokerError::bad(format!("give {prefix}for_ms or {prefix}until, not both"))),
        (None, None) => Err(BrokerError::bad(format!(
            "a network grant states its end: {prefix}for_ms, or {prefix}until with a time or \"withdrawn\""
        ))),
        (Some(v), None) => {
            let ms = v
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| BrokerError::bad(format!("{prefix}for_ms must be whole milliseconds above 0")))?;
            if ms > ceiling {
                return Err(crate::rules::past_ceiling(&format!("{prefix}for_ms"), ms, ceiling));
            }
            Ok(Some(at + ms as i64))
        }
        (None, Some(v)) => {
            if v.as_str() == Some(WITHDRAWN) {
                return Ok(None);
            }
            let end = v.as_str().and_then(crate::api::until_ms).ok_or_else(|| {
                BrokerError::bad(format!("{prefix}until must be a time as the sandbox object shows it, or \"withdrawn\""))
            })?;
            if end <= at {
                return Err(BrokerError::bad(format!("{prefix}until names a time already passed")));
            }
            if end - at > ceiling as i64 {
                return Err(BrokerError::bad(format!("{prefix}until is over {ceiling} ms from now, the most any host allows")));
            }
            Ok(Some(end))
        }
    }
}

/// A grant's body (`PUT …/network/grants/{name}`, or one entry of a create's `network`): its
/// hosts, judged by the checks a profile change uses, and its end. A profile that is `deny-all`
/// or allows every host is refused.
pub fn parse(a: &ClientCfg, m: &Map<String, Value>, prefix: &str, at: i64, warn_ms: i64) -> Result<Grant, BrokerError> {
    if let Some(k) = m.keys().find(|k| !matches!(k.as_str(), "profile" | "profiles" | profiles::ALLOW | "for_ms" | "until")) {
        return Err(BrokerError::bad(format!(
            "{prefix}{k} is not a network grant's: it takes profile or profiles, allow, and for_ms or until"
        )));
    }
    let list = profiles::parse(m, prefix)?.unwrap_or_default();
    let hosts = profiles::parse_allow(a, m, prefix)?;
    if !hosts.is_empty() && !may_name_hosts(a) {
        return Err(BrokerError::refused("on widen = own-profiles a named network grant holds profiles alone, no hosts of the client's own"));
    }
    if list.is_empty() && hosts.is_empty() {
        return Err(BrokerError::bad(format!("a network grant names its hosts: {prefix}profile, {prefix}profiles or {prefix}allow")));
    }
    if let Some(n) = list.iter().find(|n| profiles::stands_alone(a, n)) {
        return Err(BrokerError::bad(format!("{n} is deny-all or allows every host: it can't be in a named network grant")));
    }
    let (sorted, union) = profiles::judge(a, &list, &hosts)?;
    if !matches!(union, Profile::Allow(_)) {
        return Err(BrokerError::bad("a named network grant opens some hosts and never every host"));
    }
    let until = parse_end(m, prefix, at)?;
    // One given for less than the warning time gives none.
    let warned = until.is_some_and(|end| end - at < warn_ms);
    Ok(Grant { profiles: sorted, allow: hosts, until, warned })
}

/// A create's `network`: an object by grant name. The client must be one [`may_use`] lets.
pub fn parse_create(a: &ClientCfg, v: &Value, at: i64, warn_ms: i64) -> Result<Grants, BrokerError> {
    let obj = v
        .as_object()
        .ok_or_else(|| BrokerError::bad("network must be an object: each network grant by its name"))?;
    may_use(a, false)?;
    let mut out = Grants::new();
    for (name, body) in obj {
        check_name(name)?;
        let m = body
            .as_object()
            .ok_or_else(|| BrokerError::bad(format!("network.{name} must be an object")))?;
        out.insert(name.clone(), parse(a, m, &format!("network.{name}."), at, warn_ms)?);
    }
    within_limits(a, &out, &Profile::DenyAll)?;
    Ok(out)
}

/// At most [`GRANTS_MAX`] named grants, and the network they make with `default` (`base`) at most
/// [`profiles::UNION_MAX`] hosts.
pub fn within_limits(a: &ClientCfg, grants: &Grants, base: &Profile) -> Result<(), BrokerError> {
    if grants.len() > GRANTS_MAX {
        return Err(BrokerError::bad(format!("a sandbox holds at most {GRANTS_MAX} named network grants")));
    }
    // With none, `default` is judged as it always was (one profile alone may hold more).
    if grants.is_empty() {
        return Ok(());
    }
    // Beside an allow-all `default` the named ones are counted alone: they are what is left when
    // it closes.
    let base = if *base == Profile::AllowAll { &Profile::DenyAll } else { base };
    let all = hosts(&union_with(a, base, grants)).map_or(0, |h| h.len());
    if all > profiles::UNION_MAX {
        return Err(BrokerError::bad(format!("these network grants allow {all} names together, over {}", profiles::UNION_MAX)));
    }
    Ok(())
}

/// The named grants that hold at `at`: not ended, and judged under the config as it is now
/// (the client still one [`may_use`] lets, on a sandbox not revoked). Each with its hosts.
pub fn live<'a>(cfg: &Config, client: &str, revoked: bool, grants: &'a Grants, at: i64) -> Vec<(&'a String, &'a Grant, BTreeSet<String>)> {
    let Some(a) = cfg.clients.get(client).filter(|a| counts(a, revoked)) else {
        return Vec::new();
    };
    grants
        .iter()
        .filter(|(_, g)| g.until.is_none_or(|end| end > at) && (g.allow.is_empty() || may_name_hosts(a)))
        .filter_map(|(n, g)| match profiles::grant_union(a, &g.profiles, &g.allow) {
            Some(Profile::Allow(set)) => Some((n, g, set)),
            _ => None,
        })
        .collect()
}

/// The network of this row now: `default` and every named grant that holds. THE answer to what
/// a sandbox may reach; nothing asks the row's `profile` for it.
pub fn now(cfg: &Config, row: &Row) -> Now {
    with(cfg, row, &row.profile, row.allow.as_deref(), &decode(row.net_grants.as_deref()), crate::now_ms())
}

/// [`now`] with `default` as `profile`/`allow` and the named grants `grants`, at `at`: what a
/// change would leave.
pub fn with(cfg: &Config, row: &Row, profile: &str, allow: Option<&str>, grants: &Grants, at: i64) -> Now {
    let base = profiles::now(cfg, &row.client, profile, allow);
    let named = live(cfg, &row.client, row.revoked, grants, at);
    if named.is_empty() {
        return base;
    }
    let union = match &base.union {
        Profile::AllowAll => Profile::AllowAll,
        other => {
            let mut all = match other {
                Profile::Allow(s) => s.clone(),
                _ => BTreeSet::new(),
            };
            for (_, _, set) in &named {
                all.extend(set.iter().cloned());
            }
            Profile::Allow(all)
        }
    };
    let mut list: BTreeSet<String> = base.list.iter().cloned().collect();
    let mut names: BTreeSet<String> = base.names.iter().cloned().collect();
    for (_, g, _) in &named {
        list.extend(g.profiles.iter().cloned());
        names.extend(g.allow.iter().cloned());
    }
    if list.len() > 1 {
        list.remove("deny-all");
    }
    if list.is_empty() {
        list.insert("deny-all".into());
    }
    Now { list: list.into_iter().collect(), names: names.into_iter().collect(), fell_back: base.fell_back, union, limit: base.limit }
}

/// The network `base` (`default`) and `grants` make together, every grant counted: a create's.
pub fn union_with(a: &ClientCfg, base: &Profile, grants: &Grants) -> Profile {
    let mut all = match base {
        Profile::AllowAll => return Profile::AllowAll,
        Profile::Allow(s) => s.clone(),
        Profile::DenyAll => BTreeSet::new(),
    };
    for g in grants.values() {
        if let Some(Profile::Allow(set)) = profiles::grant_union(a, &g.profiles, &g.allow) {
            all.extend(set);
        }
    }
    match all.is_empty() {
        true => Profile::DenyAll,
        false => Profile::Allow(all),
    }
}

/// Whether `default` opens anything: a list other than `deny-all` alone, or hosts.
pub fn default_open(row: &Row) -> bool {
    row.profile != "deny-all" || row.allow.is_some()
}

/// The hosts `p` opens, for comparing; `None` for every host.
fn hosts(p: &Profile) -> Option<BTreeSet<String>> {
    match p {
        Profile::DenyAll => Some(BTreeSet::new()),
        Profile::AllowAll => None,
        Profile::Allow(s) => Some(s.clone()),
    }
}

/// The hosts that really close when the network goes from `before` to `after`: what `before`
/// opens and `after` does not. `None` when `before` opens every host and `after` does not.
pub fn closing(before: &Profile, after: &Profile) -> Option<Vec<String>> {
    match (hosts(before), hosts(after)) {
        (_, None) => Some(Vec::new()),
        (Some(b), Some(a)) => Some(b.difference(&a).cloned().collect()),
        (None, Some(_)) => None,
    }
}

/// The sandbox object's `network`: each grant by name, in the shape a create takes, with its
/// `until`: a time, or `"withdrawn"`. `default` is there while it opens anything, its `until` the
/// end of its clock, or null while that does not run (a stopped sandbox).
pub fn shown_object(cfg: &Config, row: &Row) -> Value {
    let mut o = Map::new();
    if default_open(row) {
        let mut d = profiles::keys(&profiles::decode(&row.profile), &profiles::decode_names(row.allow.as_deref()));
        let limit = profiles::now(cfg, &row.client, &row.profile, row.allow.as_deref()).limit;
        d.insert("until".into(), json!(row.net_since.map(|t| crate::rfc3339_ms((t + limit) * 1000))));
        o.insert(DEFAULT.into(), Value::Object(d));
    }
    let all = decode(row.net_grants.as_deref());
    for (name, g, _) in live(cfg, &row.client, row.revoked, &all, crate::now_ms()) {
        let mut m = grant_keys(g);
        m.insert("until".into(), until_shown(g.until));
        o.insert(name.clone(), Value::Object(m));
    }
    Value::Object(o)
}

/// A grant's hosts by the key rule: `profiles` (and `profile` for one) when it names any, and
/// `allow` when it has hosts.
pub fn grant_keys(g: &Grant) -> Map<String, Value> {
    let mut m = Map::new();
    if !g.profiles.is_empty() {
        m = profiles::keys(&g.profiles, &g.allow);
    } else if !g.allow.is_empty() {
        m.insert(profiles::ALLOW.into(), json!(g.allow));
    }
    m
}

/// `until` as shown: a time, or `"withdrawn"`.
pub fn until_shown(until: Option<i64>) -> Value {
    match until {
        Some(t) => json!(crate::rfc3339_ms(t)),
        None => json!(WITHDRAWN),
    }
}

/// The row's named grants that are over at `at`, and those that stand: one is over when its time
/// has passed, and when the config as it is now no longer allows it (a client whose trust or
/// profile was taken away), whatever its end.
pub fn over(cfg: &Config, row: &Row, at: i64) -> (Grants, Grants) {
    let all = decode(row.net_grants.as_deref());
    let standing: BTreeSet<String> = live(cfg, &row.client, row.revoked, &all, at).into_iter().map(|(n, _, _)| n.clone()).collect();
    all.into_iter().partition(|(n, _)| !standing.contains(n))
}

/// When a named grant of the row is next over: its earliest end, or 0 (now) for one the config no
/// longer allows.
pub fn next_end(cfg: &Config, row: &Row) -> Option<i64> {
    let (over, standing) = over(cfg, row, i64::MIN);
    if !over.is_empty() {
        return Some(0);
    }
    standing.values().filter_map(|g| g.until).min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["a", "lookup", "0-x", "a-b-c", &"a".repeat(32)] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "A", "a_b", "a.b", "default", &"a".repeat(33), "é"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ends() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(parse_end(&m(json!({"for_ms": 5})), "", 100).unwrap(), Some(105));
        assert_eq!(parse_end(&m(json!({"until": "withdrawn"})), "", 100).unwrap(), None);
        assert!(parse_end(&m(json!({})), "", 100).is_err());
        assert!(parse_end(&m(json!({"for_ms": 5, "until": "withdrawn"})), "", 100).is_err());
        assert!(parse_end(&m(json!({"for_ms": 0})), "", 100).is_err());
        assert!(parse_end(&m(json!({"for_ms": 1.5})), "", 100).is_err());
        assert!(parse_end(&m(json!({"for_ms": crate::rules::TIME_CEILING_MS + 1})), "", 100).is_err());
        assert!(parse_end(&m(json!({"until": "2000-01-01T00:00:00Z"})), "", crate::now_ms()).is_err());
        assert!(parse_end(&m(json!({"until": "soon"})), "", 100).is_err());
    }

    #[test]
    fn closing_hosts() {
        let p = |h: &[&str]| Profile::Allow(h.iter().map(|s| s.to_string()).collect());
        assert_eq!(closing(&p(&["x", "z"]), &p(&["x"])), Some(vec!["z".to_string()]));
        assert_eq!(closing(&p(&["x"]), &p(&["x", "z"])), Some(vec![]));
        assert_eq!(closing(&Profile::AllowAll, &p(&["x"])), None);
    }

    #[test]
    fn round_trip() {
        let mut g = Grants::new();
        assert_eq!(encode(&g), None);
        g.insert("a".into(), Grant { profiles: vec![], allow: vec!["x.example.com".into()], until: None, warned: false });
        assert_eq!(decode(encode(&g).as_deref()), g);
        assert!(decode(Some("not json")).is_empty());
    }
}
