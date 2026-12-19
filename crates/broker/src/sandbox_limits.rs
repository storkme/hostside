//! Limits for one sandbox (HS-159, proposal 0014 `R-77`).
//!
//! A grant's `per_minute` and `concurrent` come from the capability's ceiling and the client's
//! grant. A request may carry `limits`: `{"<capability>": {"per_minute": n, "concurrent": n}}`,
//! beside `narrow`, which lowers them for that sandbox. It follows `narrow`'s rules for what is
//! kept ([`crate::narrow`]): the grants it names must be among those selected; a key a request
//! omits keeps the value the grant has now; a grant newly selected starts with none; a grant the
//! request does not name keeps what it has. A key given `null` drops the sandbox's own value.
//!
//! The broker does not read the gateway's menu, so it judges only against the client's own grant
//! `limits` (where it writes the key); a value over the capability's ceiling is the gateway's
//! refusal at the registration (`over_ceiling`, as for any grant). Raising a stored limit is not
//! a widen: nothing here feeds `narrow::widens`.

use serde_json::{Map, Value};

use crate::config::ClientCfg;
use crate::error::BrokerError;

/// Capability name to the limits the sandbox itself holds for it: an object with `per_minute`,
/// `concurrent`, or both. A grant with none has no entry.
pub type Limits = Map<String, Value>;

const KEYS: [&str; 2] = ["per_minute", "concurrent"];

/// The request's `limits`, if it has one: an object. A key that names a capability of `own`, the
/// names of the sandbox's own part, is refused: in that sandbox the name is the client's
/// capability (proposal 0016, `R-88`; [`crate::rules::OWN_NARROWED`]).
pub fn parse<'a>(m: &'a Map<String, Value>, own: &[String]) -> Result<Option<&'a Map<String, Value>>, BrokerError> {
    match m.get("limits") {
        None => Ok(None),
        Some(Value::Object(n)) => {
            crate::rules::own_narrowed(n.keys(), own)?;
            Ok(Some(n))
        }
        Some(_) => Err(BrokerError::bad(
            "limits must be an object keyed by grant name, each {\"per_minute\": n, \"concurrent\": n}",
        )),
    }
}

/// One key's value in a request: `None` for `null` (drop), else the number.
fn key_value(cap: &str, key: &str, v: &Value) -> Result<Option<u64>, BrokerError> {
    match (key, v) {
        ("per_minute" | "concurrent", Value::Null) => Ok(None),
        ("per_minute", v) => match v.as_u64() {
            Some(n) if n >= 1 => Ok(Some(n)),
            _ => Err(BrokerError::bad(format!("limits.{cap:?}.per_minute: a whole number from 1, or null"))),
        },
        ("concurrent", v) => match v.as_u64() {
            Some(n) if (1..=u32::MAX as u64).contains(&n) => Ok(Some(n)),
            _ => Err(BrokerError::bad(format!(
                "limits.{cap:?}.concurrent: a whole number from 1 to 4294967295, or null"
            ))),
        },
        ("per_day", _) => Err(BrokerError::bad(format!(
            "limits.{cap:?}.per_day: a sandbox's limits are per_minute and concurrent; a day's count is the client's, shared by its sandboxes"
        ))),
        _ => Err(BrokerError::bad(format!(
            "limits.{cap:?}.{key}: a sandbox's limits are per_minute and concurrent"
        ))),
    }
}

/// The number the client's grant for `cap` writes for `key`, if it does.
fn written(a: &ClientCfg, cap: &str, key: &str) -> Option<u64> {
    a.grants.get(cap).and_then(|g| g.limits.json().get(key).and_then(Value::as_u64))
}

/// Whether one stored entry is what [`effective`] writes: a non-empty object of `per_minute` and
/// `concurrent` alone, each a whole number from 1 (`concurrent` at most `u32::MAX`).
fn stored_entry_ok(v: &Value) -> bool {
    let Value::Object(m) = v else { return false };
    !m.is_empty()
        && m.iter().all(|(k, n)| match (k.as_str(), n.as_u64()) {
            ("per_minute", Some(n)) => n >= 1,
            ("concurrent", Some(n)) => (1..=u32::MAX as u64).contains(&n),
            _ => false,
        })
}

/// The limits the grants `names` come to (`held`: those the sandbox holds now; `stored`: the
/// limits it has stored). Each grant: the stored limits when held, then the request's keys laid
/// over them (`null` drops one); an entry is kept only if it has a key. Every number is judged
/// against the client's grant where it writes the key: over it is `over_ceiling` (409), the
/// stored value's message naming it as the sandbox's stored one.
pub fn effective(
    a: &ClientCfg,
    held: &[String],
    names: &[String],
    asked: Option<&Map<String, Value>>,
    stored: &Limits,
) -> Result<Limits, BrokerError> {
    if let Some(n) = asked {
        if let Some(cap) = n.keys().find(|c| !names.contains(c)) {
            return Err(BrokerError::bad(format!("limits.{cap:?}: {cap:?} is not among the grants selected")));
        }
    }
    // What is stored must be what this module wrote: an entry of any other shape cannot be read,
    // and an unreadable limit fails closed, never to the client's numbers.
    if !stored.values().all(stored_entry_ok) {
        tracing::error!("a stored limits entry is not a non-empty object of per_minute and concurrent, each a whole number from 1");
        return Err(BrokerError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "broker_internal",
            "the stored limits of this sandbox's grants are unreadable; see the broker's log",
        ));
    }
    let mut out = Limits::new();
    for cap in names {
        let mut entry = match stored.get(cap) {
            Some(Value::Object(s)) if held.contains(cap) => s.clone(),
            _ => Map::new(),
        };
        let mut from_request: Vec<&str> = Vec::new();
        match asked.and_then(|n| n.get(cap)) {
            Some(Value::Object(want)) if !want.is_empty() => {
                for (key, v) in want {
                    match key_value(cap, key, v)? {
                        Some(n) => {
                            entry.insert(key.clone(), Value::from(n));
                            from_request.push(key.as_str());
                        }
                        None => {
                            entry.remove(key);
                        }
                    }
                }
            }
            Some(_) => {
                return Err(BrokerError::bad(format!(
                    "limits.{cap:?} must be an object with per_minute, concurrent or both"
                )));
            }
            None => {}
        }
        for key in KEYS {
            let (Some(n), Some(grant)) = (entry.get(key).and_then(Value::as_u64), written(a, cap, key)) else { continue };
            if n > grant {
                let whose = if from_request.contains(&key) { "" } else { "the sandbox's stored " };
                return Err(BrokerError::grant_refused(
                    cap,
                    "over_ceiling",
                    &format!("{whose}limits.{key} {n} is over this client's grant's {grant}"),
                ));
            }
        }
        if !entry.is_empty() {
            out.insert(cap.clone(), Value::Object(entry));
        }
    }
    Ok(out)
}
