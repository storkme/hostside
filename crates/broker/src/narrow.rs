//! Narrowing a grant's scope for one sandbox (HS-64).
//!
//! A grant's scope comes from the client's config. A request may carry
//! `narrow`: `{"<capability>": {<scope keys>}}`, which replaces keys of the
//! configured scope with narrower values. The broker reads no scope as a
//! whole (the gateway's menu is the vocabulary, and the broker does not have
//! it), so the check goes by the key's name, the names the gateway gives its
//! scopes:
//!
//! - `repos`: entries `owner/repo` or `owner/*`, compared lowercased with one
//!   trailing `.git` off the repo; each must be covered by a configured entry
//!   (`owner/*` covers that owner's repositories, and only `owner/*` covers
//!   `owner/*`).
//! - `branch_prefix`, `tag_prefix`: a valid ref prefix that begins with the
//!   configured one.
//! - `allow_tags`, `allow_delete`, `allow_update_existing`: `false` always;
//!   `true` unless the config says `false`.
//! - `protected_refs`: a list holding every configured entry.
//! - any other key is a placeholder's list of values: each must be in the
//!   configured list.
//!
//! Where the config has no value for a key, the broker holds the narrowed one
//! to its shape only and the gateway judges it against its menu when the
//! grant is registered (`broker_grant_refused`, as for any scope). A key the
//! gateway does not know is refused there too.
//!
//! The effective scopes of the narrowed grants are kept with the sandbox's
//! grants ([`Scopes`]) and sent to the runner in place of the configured ones.

use serde_json::{Map, Value};

use crate::config::ClientCfg;
use crate::error::BrokerError;

/// Capability name to its effective scope, for the grants whose scope is not
/// the configured one. A grant not in it has the configured scope.
pub type Scopes = Map<String, Value>;

const LIST_MAX: usize = 256;

/// Why a key's value fails.
enum Fail {
    /// Malformed: `broker_bad_request`, with this said of the key.
    Bad(String),
    /// Outside what it may be: `broker_widen`, with this shown of the value.
    Outside(String),
}

fn segment(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The gateway's rule for a branch or tag prefix.
fn ref_prefix(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        && !s.starts_with('/')
        && !s.contains("//")
        && !s.contains("..")
        && !s.split('/').any(|c| c.starts_with('.') || c.ends_with(".lock"))
}

/// `(owner, repo)` lowercased; `repo` is `None` for `owner/*`.
fn repo_pat(s: &str) -> Option<(String, Option<String>)> {
    let (owner, repo) = s.split_once('/')?;
    if !segment(owner) {
        return None;
    }
    let owner = owner.to_ascii_lowercase();
    if repo == "*" {
        return Some((owner, None));
    }
    let lower = repo.to_ascii_lowercase();
    let name = lower.strip_suffix(".git").unwrap_or(&lower);
    segment(name).then(|| (owner, Some(name.to_string())))
}

fn strings(v: &Value) -> Option<Vec<&str>> {
    let list = v.as_array()?;
    if list.is_empty() || list.len() > LIST_MAX {
        return None;
    }
    list.iter().map(Value::as_str).collect()
}

/// Whether `val` is a legitimate value of `key` given the value `ceil` the
/// scope it narrows has (or none).
fn check_key(key: &str, val: &Value, ceil: Option<&Value>) -> Result<(), Fail> {
    if ceil == Some(val) {
        return Ok(());
    }
    match key {
        "repos" => {
            let list = strings(val).ok_or_else(|| {
                Fail::Bad("must be a non-empty list of \"owner/repo\" or \"owner/*\" entries".into())
            })?;
            let mut mine = Vec::new();
            for e in list {
                mine.push((e, repo_pat(e).ok_or_else(|| Fail::Bad(format!("{e:?} is not \"owner/repo\" or \"owner/*\"")))?));
            }
            let Some(ceil) = ceil else { return Ok(()) };
            let theirs: Vec<_> = strings(ceil).unwrap_or_default().into_iter().filter_map(repo_pat).collect();
            for (e, (owner, repo)) in mine {
                let covered = theirs.iter().any(|(o, r)| *o == owner && (r.is_none() || *r == repo));
                if !covered {
                    return Err(Fail::Outside(format!("{e:?}")));
                }
            }
            Ok(())
        }
        "branch_prefix" | "tag_prefix" => {
            let s = val
                .as_str()
                .filter(|s| ref_prefix(s))
                .ok_or_else(|| Fail::Bad("must be a branch or tag prefix: letters, digits, . _ - and /".into()))?;
            match ceil {
                None => Ok(()),
                Some(Value::String(c)) if s.starts_with(c.as_str()) => Ok(()),
                Some(_) => Err(Fail::Outside(format!("{s:?}"))),
            }
        }
        "allow_tags" | "allow_delete" | "allow_update_existing" => match (val, ceil) {
            (Value::Bool(false), _) | (Value::Bool(true), None | Some(Value::Bool(true))) => Ok(()),
            (Value::Bool(true), Some(_)) => Err(Fail::Outside("true".into())),
            _ => Err(Fail::Bad("must be true or false".into())),
        },
        "protected_refs" => {
            let list = strings(val).ok_or_else(|| Fail::Bad("must be a non-empty list of ref names".into()))?;
            let Some(ceil) = ceil else { return Ok(()) };
            for c in strings(ceil).unwrap_or_default() {
                if !list.contains(&c) {
                    return Err(Fail::Outside(format!("a list without {c:?}")));
                }
            }
            Ok(())
        }
        _ => {
            let list = strings(val)
                .filter(|l| l.iter().all(|v| segment(v)))
                .ok_or_else(|| Fail::Bad("must be a non-empty list of values (letters, digits, . _ -)".into()))?;
            let Some(ceil) = ceil else { return Ok(()) };
            let allowed = strings(ceil).unwrap_or_default();
            match list.iter().find(|v| !allowed.contains(v)) {
                Some(v) => Err(Fail::Outside(format!("{v:?}"))),
                None => Ok(()),
            }
        }
    }
}

/// The request's `narrow`, if it has one: an object. A key that names a capability of `own`, the
/// names of the sandbox's own part, is refused: in that sandbox the name is the client's
/// capability (proposal 0016, `R-88`; [`crate::rules::OWN_NARROWED`]).
pub fn parse<'a>(m: &'a Map<String, Value>, own: &[String]) -> Result<Option<&'a Map<String, Value>>, BrokerError> {
    match m.get("narrow") {
        None => Ok(None),
        Some(Value::Object(n)) => {
            crate::rules::own_narrowed(n.keys(), own)?;
            Ok(Some(n))
        }
        Some(_) => Err(BrokerError::bad(
            "narrow must be an object keyed by capability name, each a scope object",
        )),
    }
}

fn configured(a: &ClientCfg, cap: &str) -> Map<String, Value> {
    a.grants.get(cap).and_then(|g| g.scope.as_object().cloned()).unwrap_or_default()
}

/// The scope sandbox grant `cap` has now: the configured one with the stored keys laid over it,
/// except a stored key that is past the configured scope (the operator tightened the config
/// since): that key has the configured value, and the others stand.
fn current(a: &ClientCfg, stored: &Scopes, cap: &str) -> Map<String, Value> {
    let base = configured(a, cap);
    let Some(Value::Object(held)) = stored.get(cap) else { return base };
    let mut out = base.clone();
    for (key, val) in held {
        if check_key(key, val, base.get(key)).is_ok() {
            out.insert(key.clone(), val.clone());
        }
    }
    out
}

/// The first key of a stored scope that is no longer within the configured scope of `cap`
/// (the operator tightened the config since it was stored), or one the config now holds that
/// the stored scope lacks.
fn past_config(a: &ClientCfg, cap: &str, stored: &Value) -> Option<String> {
    let base = configured(a, cap);
    let empty = Map::new();
    let have = stored.as_object().unwrap_or(&empty);
    have.iter()
        .find(|(k, v)| check_key(k, v, base.get(*k)).is_err())
        .map(|(k, _)| k.clone())
        .or_else(|| base.keys().find(|k| !have.contains_key(*k)).cloned())
}

/// The scopes the grants `names` come to (`held`: those the sandbox holds now): for a
/// capability `narrow` names, its current scope (the configured one for a grant not held)
/// with the narrowed keys replaced (each within the configured value); for the others, the `stored` one when there is one, which must still be
/// within the configured scope (`broker_widen` when the config has been tightened past it;
/// a narrow for that grant replaces it). Only a scope
/// that differs from the configured one is kept.
pub fn effective(
    a: &ClientCfg,
    held: &[String],
    names: &[String],
    narrow: Option<&Map<String, Value>>,
    stored: &Scopes,
) -> Result<Scopes, BrokerError> {
    if let Some(n) = narrow {
        if let Some(cap) = n.keys().find(|c| !names.contains(c)) {
            return Err(BrokerError::bad(format!(
                "narrow.{cap:?}: {cap:?} is not among the grants selected"
            )));
        }
    }
    let mut out = Scopes::new();
    for cap in names {
        match narrow.and_then(|n| n.get(cap)) {
            Some(Value::Object(want)) => {
                let base = configured(a, cap);
                // A grant the sandbox holds is narrowed from what it has now: a key the narrow
                // omits keeps the current value. A grant newly selected starts from the config.
                let mut eff = if held.contains(cap) { current(a, stored, cap) } else { base.clone() };
                for (key, val) in want {
                    check_key(key, val, base.get(key)).map_err(|f| match f {
                        Fail::Bad(why) => BrokerError::bad(format!("narrow.{cap:?}.{key}: {why}")),
                        Fail::Outside(v) => BrokerError::new(
                            axum::http::StatusCode::FORBIDDEN,
                            "broker_widen",
                            format!("narrow.{cap:?}.{key}: {v} is not within this client's scope for {cap}"),
                        ),
                    })?;
                    eff.insert(key.clone(), val.clone());
                }
                if eff.get("allow_delete") == Some(&Value::Bool(true))
                    && eff.get("allow_update_existing") == Some(&Value::Bool(false))
                {
                    // The gateway's rule: deleting a ref and creating it again moves it.
                    return Err(BrokerError::bad(format!(
                        "narrow.{cap:?}: allow_update_existing false with allow_delete true would still move refs (delete, then create): turn allow_delete off too"
                    )));
                }
                if eff != base {
                    out.insert(cap.clone(), Value::Object(eff));
                }
            }
            Some(_) => {
                return Err(BrokerError::bad(format!("narrow.{cap:?} must be a scope object")));
            }
            None => {
                if let Some(s) = stored.get(cap) {
                    if let Some(key) = past_config(a, cap, s) {
                        return Err(BrokerError::new(
                            axum::http::StatusCode::FORBIDDEN,
                            "broker_widen",
                            format!(
                                "narrow.{cap:?}.{key}: this sandbox's stored scope for {cap} is past the client's configured scope (the config changed); send a narrow within the configured scope"
                            ),
                        ));
                    }
                    out.insert(cap.clone(), s.clone());
                }
            }
        }
    }
    Ok(out)
}

/// Whether some grant in both `cur` and `next` has, in `next`, a scope not
/// within its scope in `cur`: a key the current scope holds dropped, or a
/// value past the current one.
pub fn widens(a: &ClientCfg, cur: &[String], cur_scopes: &Scopes, next: &[String], next_scopes: &Scopes) -> bool {
    next.iter().filter(|c| cur.contains(c)).any(|cap| {
        let was = current(a, cur_scopes, cap);
        let now = current(a, next_scopes, cap);
        was.iter().any(|(key, ceil)| match now.get(key) {
            None => true,
            Some(v) => check_key(key, v, Some(ceil)).is_err(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(key: &str, val: Value, ceil: Value) -> bool {
        check_key(key, &val, Some(&ceil)).is_ok()
    }

    #[test]
    fn repos_are_covered_by_a_configured_entry() {
        let ceil = json!(["Org/*", "other/one"]);
        assert!(ok("repos", json!(["org/x", "ORG/y.git", "other/one"]), ceil.clone()));
        assert!(ok("repos", json!(["org/*"]), ceil.clone()));
        assert!(!ok("repos", json!(["other/two"]), ceil.clone()));
        assert!(!ok("repos", json!(["other/*"]), ceil.clone()));
        assert!(!ok("repos", json!(["third/x"]), ceil.clone()));
        assert!(!ok("repos", json!(["*"]), ceil.clone()));
        assert!(matches!(check_key("repos", &json!([]), Some(&ceil)), Err(Fail::Bad(_))));
        assert!(matches!(check_key("repos", &json!("org/x"), Some(&ceil)), Err(Fail::Bad(_))));
        assert!(matches!(check_key("repos", &json!(["org"]), Some(&ceil)), Err(Fail::Bad(_))));
        assert!(matches!(check_key("repos", &json!(["third/x"]), Some(&ceil)), Err(Fail::Outside(_))));
        assert!(check_key("repos", &json!(["any/thing"]), None).is_ok());
    }

    #[test]
    fn prefixes_begin_with_the_configured_one() {
        assert!(ok("branch_prefix", json!("bot/job-1/"), json!("bot/")));
        assert!(!ok("branch_prefix", json!("bo"), json!("bot/")));
        assert!(!ok("branch_prefix", json!("Bot/a/"), json!("bot/")));
        assert!(matches!(check_key("branch_prefix", &json!("bot/../x"), None), Err(Fail::Bad(_))));
        assert!(matches!(check_key("branch_prefix", &json!(["bot/"]), None), Err(Fail::Bad(_))));
        assert!(check_key("branch_prefix", &json!("x/"), None).is_ok());
    }

    #[test]
    fn placeholders_and_flags() {
        assert!(ok("owner", json!(["a"]), json!(["a", "b"])));
        assert!(!ok("owner", json!(["a", "c"]), json!(["a", "b"])));
        assert!(matches!(check_key("owner", &json!(["a/b"]), None), Err(Fail::Bad(_))));
        assert!(matches!(check_key("owner", &json!("a"), None), Err(Fail::Bad(_))));
        assert!(check_key("owner", &json!(["z"]), None).is_ok());
        assert!(ok("allow_delete", json!(false), json!(true)));
        assert!(!ok("allow_delete", json!(true), json!(false)));
        assert!(matches!(check_key("allow_delete", &json!("no"), None), Err(Fail::Bad(_))));
        assert!(ok("protected_refs", json!(["a", "b"]), json!(["a"])));
        assert!(!ok("protected_refs", json!(["b"]), json!(["a"])));
    }
}
