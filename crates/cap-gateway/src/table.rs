//! The slot table: who a connection on `front.sock` is, and what it holds
//! (proposal 0004, `H-11`; proposal 0005, `H-16`, `R-16`).
//!
//! The runner is the table's one writer, over `register.sock`
//! (`crate::register`). A slot's record names the uid its capability front
//! runs as, the principal the broker stamped, and its grants as the menu
//! judged them. A call is looked up by the uid the kernel reports for its
//! connection, **again for every request**: nothing a caller sends is read
//! for identity, and a record changed or removed under a connection is
//! changed or removed for that connection's next request.
//!
//! Each registration connection owns the slots it wrote. Its end removes
//! them (a runner that died holds no grants), and only them: a connection
//! that ends after a newer one has synced takes nothing of the newer one's.
//!
//! Every grant carries a cancel signal. It fires when the grant is removed
//! or changed, when its slot is cleared, and when its connection ends, and
//! every call in flight under the grant ends with it (`P-19`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::config::{Capability, Grant, GrantError};

/// The words a refusal is counted under: the broker's closed list
/// (`crates/broker/src/audit.rs`, `CAP_WORDS`), which keeps no other. `budget` is the
/// broker's too, and nothing here says it yet.
pub const WORDS: [&str; 12] = [
    "not_granted",
    "scope",
    "content",
    "rate_limit",
    "quota",
    "concurrency",
    "bad_request",
    "too_large",
    "revoked",
    "upstream_error",
    "upstream_timeout",
    "other",
];

/// The one counter key that is not a menu name: every call for a capability
/// the menu does not hold, and every call too malformed to name one. A
/// guest's own strings never become keys, so it cannot push real names out
/// of the broker's 256.
pub const OTHERS: &str = "(others)";

/// The longest field of a principal, as the runner bounds it.
pub const PRINCIPAL_FIELD_MAX: usize = 128;

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= PRINCIPAL_FIELD_MAX && s.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    // compat(HS-86): `agent` is the old key, from a peer daemon not yet redeployed.
    #[serde(alias = "agent")]
    pub client: String,
    pub sandbox: String,
    pub session: String,
    /// The sandbox's client is trusted (proposal 0014, `R-77`): its grants have no
    /// default daily count. Never sent as `false`; an absent key reads `false`, the
    /// stricter reading, so an old runner's registration is judged as before.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Principal {
    fn is_valid(&self) -> bool {
        valid_field(&self.client) && valid_field(&self.sandbox) && valid_field(&self.session)
    }
}

/// A slot as the runner sends it, in `set` and in each entry of `sync`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSlot {
    pub slot: u16,
    pub uid: u32,
    #[serde(default)]
    pub generation: u64,
    pub principal: Principal,
    #[serde(default)]
    pub grants: BTreeMap<String, Value>,
}

/// Ends the calls made under one grant. Cloned into each call as a receiver.
#[derive(Debug)]
pub struct Cancel(watch::Sender<bool>);

impl Cancel {
    pub fn new() -> Cancel {
        Cancel(watch::channel(false).0)
    }

    pub fn fire(&self) {
        self.0.send_replace(true);
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
}

impl Default for Cancel {
    fn default() -> Self {
        Cancel::new()
    }
}

/// Resolves when the grant a call was made under is gone: fired, or dropped.
pub async fn cancelled(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|gone| *gone).await;
}

/// One grant in force: what the menu judged, and the signal that ends it.
#[derive(Debug)]
pub struct Held {
    pub grant: Grant,
    pub cancel: Cancel,
    /// As the runner sent it, to tell a grant that changed from one that did not.
    raw: Value,
}

impl Held {
    pub fn new(grant: Grant, raw: Value) -> Arc<Held> {
        Arc::new(Held { grant, cancel: Cancel::new(), raw })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub granted: u64,
    pub refused: BTreeMap<&'static str, u64>,
}

struct Record {
    conn: u64,
    uid: u32,
    generation: u64,
    principal: Arc<Principal>,
    grants: BTreeMap<String, Arc<Held>>,
    counters: BTreeMap<String, Counts>,
}

#[derive(Default)]
struct Inner {
    slots: BTreeMap<u16, Record>,
    by_uid: HashMap<u32, u16>,
    /// The registration connection whose `sync` came last: the one whose
    /// `set` and `clear` are taken.
    active_conn: u64,
}

/// A caller's grants by name, as one request sees them.
pub type Holds = Vec<(String, Arc<Held>)>;

/// What `front.sock` learns of a caller's uid.
pub enum Lookup {
    /// No slot has this uid.
    Nobody,
    /// A slot has it, and does not hold the capability.
    NotGranted(Arc<Principal>),
    Granted(Arc<Principal>, Arc<Held>),
}

#[derive(Default)]
pub struct SlotTable {
    inner: Mutex<Inner>,
}

/// The menu as the table needs it: a name's ceiling, to judge a grant.
pub type Menu = BTreeMap<String, Capability>;

fn judge(menu: &Menu, name: &str, raw: &Value, trusted: bool) -> Result<Grant, GrantError> {
    menu.get(name).ok_or(GrantError::UnknownCapability)?.judge_for(raw, trusted)
}

impl SlotTable {
    pub fn new() -> SlotTable {
        SlotTable::default()
    }

    /// The whole table, as a connection that has just arrived gives it.
    /// The connection becomes the one whose words count. A slot or a grant
    /// that does not pass is **left out** and counted, and the rest stands:
    /// one stale guest after the menu tightened must not take every other
    /// guest's grants with it, nor keep the runner from ever syncing.
    /// Returns how many slots and grants were left out.
    pub fn sync(&self, conn: u64, slots: Vec<Value>, menu: &Menu) -> u64 {
        let mut rejected = 0u64;
        let mut inner = self.inner.lock().unwrap();
        let mut old = std::mem::take(&mut inner.slots);
        inner.by_uid.clear();
        inner.active_conn = conn;
        for raw in slots {
            let Ok(raw) = serde_json::from_value::<RawSlot>(raw) else {
                rejected += 1;
                continue;
            };
            if !raw.principal.is_valid() || raw.uid == 0 || inner.slots.contains_key(&raw.slot) || inner.by_uid.contains_key(&raw.uid) {
                rejected += 1;
                continue;
            }
            let before = old.remove(&raw.slot);
            let same = before.as_ref().is_some_and(|b| b.uid == raw.uid && *b.principal == raw.principal);
            let mut grants = BTreeMap::new();
            for (name, value) in &raw.grants {
                match judge(menu, name, value, raw.principal.trusted) {
                    Ok(grant) => {
                        let kept = before.as_ref().filter(|_| same).and_then(|b| b.grants.get(name)).filter(|h| h.raw == *value && h.grant == grant);
                        grants.insert(name.clone(), kept.cloned().unwrap_or_else(|| Held::new(grant, value.clone())));
                    }
                    Err(_) => rejected += 1,
                }
            }
            let mut counters = BTreeMap::new();
            if let Some(b) = before {
                end_all_but(&b.grants, &grants);
                if same {
                    counters = b.counters;
                }
            }
            inner.by_uid.insert(raw.uid, raw.slot);
            inner.slots.insert(
                raw.slot,
                Record { conn, uid: raw.uid, generation: raw.generation, principal: Arc::new(raw.principal), grants, counters },
            );
        }
        for gone in old.values() {
            end_all_but(&gone.grants, &BTreeMap::new());
        }
        rejected
    }

    /// One slot, registered or changed. Refused whole, and loudly, if any
    /// part does not pass: the runner fails the create or the grant change.
    /// Calls in flight under a grant that is removed or changed end.
    pub fn set(&self, conn: u64, raw: RawSlot, menu: &Menu) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        if conn != inner.active_conn {
            return Err("stale connection".into());
        }
        if !raw.principal.is_valid() {
            return Err("principal".into());
        }
        if raw.uid == 0 {
            return Err("uid".into());
        }
        if inner.by_uid.get(&raw.uid).is_some_and(|other| *other != raw.slot) {
            return Err("uid: another slot's".into());
        }
        let mut judged = Vec::with_capacity(raw.grants.len());
        for (name, value) in &raw.grants {
            match judge(menu, name, value, raw.principal.trusted) {
                Ok(grant) => judged.push((name.clone(), grant, value.clone())),
                // The name is the operator's own config (the broker's grant
                // table), never a guest's string.
                Err(e) => return Err(format!("grant {name}: {e}")),
            }
        }
        let before = inner.slots.remove(&raw.slot);
        if let Some(b) = &before {
            inner.by_uid.remove(&b.uid);
        }
        let same = before.as_ref().is_some_and(|b| b.uid == raw.uid && *b.principal == raw.principal);
        let mut grants = BTreeMap::new();
        for (name, grant, value) in judged {
            let kept = before.as_ref().filter(|_| same).and_then(|b| b.grants.get(&name)).filter(|h| h.raw == value && h.grant == grant);
            let held = kept.cloned().unwrap_or_else(|| Held::new(grant, value));
            grants.insert(name, held);
        }
        let mut counters = BTreeMap::new();
        if let Some(b) = before {
            end_all_but(&b.grants, &grants);
            if same {
                counters = b.counters;
            }
        }
        inner.by_uid.insert(raw.uid, raw.slot);
        inner.slots.insert(
            raw.slot,
            Record { conn, uid: raw.uid, generation: raw.generation, principal: Arc::new(raw.principal), grants, counters },
        );
        Ok(())
    }

    /// A slot's end: every call under it ends, and its counters are the
    /// answer, in the shape the broker's audit reads.
    pub fn clear(&self, conn: u64, slot: u16) -> Result<Value, String> {
        let mut inner = self.inner.lock().unwrap();
        if conn != inner.active_conn {
            return Err("stale connection".into());
        }
        let Some(rec) = inner.slots.remove(&slot) else {
            return Ok(json!({}));
        };
        inner.by_uid.remove(&rec.uid);
        end_all_but(&rec.grants, &BTreeMap::new());
        Ok(counters_json(&rec.counters))
    }

    /// A slot's counters so far, as [`SlotTable::clear`] would answer them, the slot left as it
    /// is: what the runner serves of a running session to its sandbox's own client (HS-59). A
    /// slot that is not held has none.
    pub fn counts(&self, conn: u64, slot: u16) -> Result<Value, String> {
        let inner = self.inner.lock().unwrap();
        if conn != inner.active_conn {
            return Err("stale connection".into());
        }
        Ok(inner.slots.get(&slot).map_or_else(|| json!({}), |rec| counters_json(&rec.counters)))
    }

    /// A registration connection's end: what it owned is gone. How many.
    pub fn drop_conn(&self, conn: u64) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let gone: Vec<u16> = inner.slots.iter().filter(|(_, r)| r.conn == conn).map(|(s, _)| *s).collect();
        for slot in &gone {
            if let Some(rec) = inner.slots.remove(slot) {
                inner.by_uid.remove(&rec.uid);
                end_all_but(&rec.grants, &BTreeMap::new());
            }
        }
        gone.len()
    }

    pub fn lookup(&self, uid: u32, cap: &str) -> Lookup {
        let inner = self.inner.lock().unwrap();
        let Some(rec) = inner.by_uid.get(&uid).and_then(|slot| inner.slots.get(slot)) else {
            return Lookup::Nobody;
        };
        match rec.grants.get(cap) {
            Some(held) => Lookup::Granted(Arc::clone(&rec.principal), Arc::clone(held)),
            None => Lookup::NotGranted(Arc::clone(&rec.principal)),
        }
    }

    /// Who a uid is and everything it holds, as of now: what each request is judged by.
    pub fn held_by(&self, uid: u32) -> Option<(Arc<Principal>, Holds)> {
        let inner = self.inner.lock().unwrap();
        let rec = inner.by_uid.get(&uid).and_then(|slot| inner.slots.get(slot))?;
        Some((Arc::clone(&rec.principal), rec.grants.iter().map(|(n, h)| (n.clone(), Arc::clone(h))).collect()))
    }

    /// Whether any slot is registered under `uid`.
    pub fn knows(&self, uid: u32) -> bool {
        self.inner.lock().unwrap().by_uid.contains_key(&uid)
    }

    /// Counts one call's outcome for the session it was made in: `None` is
    /// granted, `Some(word)` a refusal. `key` is a menu name or [`OTHERS`].
    /// A call that outlived its session counts nowhere.
    pub fn count(&self, uid: u32, principal: &Principal, key: &str, refused: Option<&'static str>) {
        let mut inner = self.inner.lock().unwrap();
        let Some(slot) = inner.by_uid.get(&uid).copied() else { return };
        let Some(rec) = inner.slots.get_mut(&slot) else { return };
        if *rec.principal != *principal {
            return;
        }
        let c = rec.counters.entry(key.to_string()).or_default();
        match refused {
            None => c.granted += 1,
            Some(word) => *c.refused.entry(word).or_default() += 1,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A slot's generation, as the runner last set it.
    pub fn generation(&self, slot: u16) -> Option<u64> {
        self.inner.lock().unwrap().slots.get(&slot).map(|r| r.generation)
    }
}

/// Ends every grant of `old` that `new` does not carry on as the same object.
fn end_all_but(old: &BTreeMap<String, Arc<Held>>, new: &BTreeMap<String, Arc<Held>>) {
    for (name, held) in old {
        if !new.get(name).is_some_and(|n| Arc::ptr_eq(n, held)) {
            held.cancel.fire();
        }
    }
}

fn counters_json(counters: &BTreeMap<String, Counts>) -> Value {
    let mut out = serde_json::Map::new();
    for (name, c) in counters {
        out.insert(name.clone(), json!({ "granted": c.granted, "refused": c.refused }));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ceiling;

    fn menu() -> Menu {
        let cap = |per_day| Capability::Backend {
            upstream: "u".into(),
            description: None,
            methods: vec!["GET".into()],
            allow_prefixes: vec!["/".into()],
            allow_query: false,
            allow_query_keys: vec![],
            ceiling: Ceiling { per_day, per_minute: None, concurrent: 2, body_max_bytes: 10, response_max_bytes: 10, max_secs: 600 }.into(),
        };
        BTreeMap::from([("a.read".to_string(), cap(100)), ("a.write".to_string(), cap(10))])
    }

    fn slot(slot: u16, uid: u32, session: &str, grants: Value) -> Value {
        json!({"slot": slot, "uid": uid, "generation": 1, "principal": {"client": "agent-a", "sandbox": format!("sw-agent-a-{slot}"), "session": session}, "grants": grants})
    }

    fn raw(v: Value) -> RawSlot {
        serde_json::from_value(v).unwrap()
    }

    /// compat(HS-86): a runner not yet redeployed registers the principal with the old `agent` key.
    #[test]
    fn a_principal_under_the_old_agent_key_is_read_and_both_keys_are_refused() {
        let old = json!({"slot": 1, "uid": 920001, "principal": {"agent": "agent-a", "sandbox": "sw-agent-a-1", "session": "s-1"}});
        let new = json!({"slot": 1, "uid": 920001, "principal": {"client": "agent-a", "sandbox": "sw-agent-a-1", "session": "s-1"}});
        assert_eq!(raw(old).principal, raw(new).principal);
        let both = json!({"slot": 1, "uid": 920001, "principal": {"agent": "a", "client": "a", "sandbox": "s", "session": "1"}});
        assert!(serde_json::from_value::<RawSlot>(both).is_err());
    }

    fn trust_menu() -> Menu {
        use crate::config::CeilingSpec;
        let cap = |ceiling: CeilingSpec| Capability::Backend {
            upstream: "u".into(),
            description: None,
            methods: vec!["GET".into()],
            allow_prefixes: vec!["/".into()],
            allow_query: false,
            allow_query_keys: vec![],
            ceiling,
        };
        BTreeMap::from([
            ("none.written".to_string(), cap(CeilingSpec::default())),
            ("day.written".to_string(), cap(CeilingSpec { per_day: Some(30), ..Default::default() })),
        ])
    }

    fn trusted_slot(trusted: bool, grants: Value) -> Value {
        let mut v = slot(0, 920000, "s-1", grants);
        if trusted {
            v["principal"]["trusted"] = json!(true);
        }
        v
    }

    /// HS-159 (`R-77`): a trusted slot has the ceiling's WRITTEN daily number or none.
    #[test]
    fn a_trusted_slot_has_no_default_day_and_a_written_one_holds() {
        let m = trust_menu();
        let day = |trusted: bool, grants: Value| {
            let t = SlotTable::new();
            t.sync(1, vec![], &m);
            let r = t.set(1, raw(trusted_slot(trusted, grants)), &m);
            r.map(|_| {
                let l = granted(&t, 920000, "none.written").map(|h| h.grant.limits).or_else(|| granted(&t, 920000, "day.written").map(|h| h.grant.limits)).unwrap();
                l
            })
        };
        // No daily number written: the kind's default (200) for anyone else, none for a trusted slot.
        assert_eq!(day(false, json!({"none.written": {}})).unwrap().per_day, Some(200));
        assert_eq!(day(true, json!({"none.written": {}})).unwrap().per_day, None);
        // A grant's own number: over the default is refused for anyone else, taken for a trusted slot.
        assert!(day(false, json!({"none.written": {"limits": {"per_day": 1000000}}})).unwrap_err().contains("over_ceiling"));
        assert_eq!(day(true, json!({"none.written": {"limits": {"per_day": 1000000}}})).unwrap().per_day, Some(1000000));
        assert!(day(true, json!({"none.written": {"limits": {"per_day": 0}}})).unwrap_err().contains("bad_limits"));
        // A written number holds everyone, and is the trusted slot's number where the grant gives none.
        assert_eq!(day(true, json!({"day.written": {}})).unwrap().per_day, Some(30));
        assert_eq!(day(false, json!({"day.written": {}})).unwrap().per_day, Some(30));
        assert!(day(true, json!({"day.written": {"limits": {"per_day": 31}}})).unwrap_err().contains("over_ceiling"));
        // The other keys are the kind's defaults for a trusted slot too.
        let l = day(true, json!({"none.written": {}})).unwrap();
        assert_eq!((l.per_minute, l.concurrent), (Some(10), 2));
    }

    #[test]
    fn a_trusted_sync_is_judged_the_same_way_and_a_change_of_trust_is_a_new_holder() {
        let m = trust_menu();
        let t = SlotTable::new();
        let grants = json!({"none.written": {"limits": {"per_day": 500}}});
        assert_eq!(t.sync(1, vec![trusted_slot(false, grants.clone())], &m), 1, "over the default: left out");
        assert_eq!(t.sync(2, vec![trusted_slot(true, grants.clone())], &m), 0);
        assert_eq!(granted(&t, 920000, "none.written").unwrap().grant.limits.per_day, Some(500));
        // Trust withdrawn at the next registration: the held grant is judged again, and refused.
        assert!(t.set(2, raw(trusted_slot(false, grants)), &m).is_err());
    }

    #[test]
    fn the_principals_trust_is_never_sent_false_and_an_old_one_reads_untrusted() {
        let old: Principal = serde_json::from_value(json!({"client": "a", "sandbox": "s", "session": "1"})).unwrap();
        assert!(!old.trusted);
        assert_eq!(serde_json::to_value(&old).unwrap(), json!({"client": "a", "sandbox": "s", "session": "1"}), "no key for false");
        let new: Principal = serde_json::from_value(json!({"client": "a", "sandbox": "s", "session": "1", "trusted": true})).unwrap();
        assert_eq!(serde_json::to_value(&new).unwrap()["trusted"], true);
        // A principal with another extra key is still refused: a set whole, a sync leaves the slot out.
        let odd = |v: Value| json!({"slot": 0, "uid": 920000, "principal": v, "grants": {}});
        assert!(serde_json::from_value::<RawSlot>(odd(json!({"client": "a", "sandbox": "s", "session": "1", "extra": 1}))).is_err());
        let t = SlotTable::new();
        let m = trust_menu();
        assert_eq!(t.sync(1, vec![odd(json!({"client": "a", "sandbox": "s", "session": "1", "extra": 1})), odd(json!({"client": "a", "sandbox": "s", "session": "1"}))], &m), 1);
        assert!(matches!(t.lookup(920000, "none.written"), Lookup::NotGranted(_)), "the one with no extra key stands");
    }

    fn granted(t: &SlotTable, uid: u32, cap: &str) -> Option<Arc<Held>> {
        match t.lookup(uid, cap) {
            Lookup::Granted(_, h) => Some(h),
            _ => None,
        }
    }

    #[test]
    fn a_uid_holds_its_own_slots_grants_and_no_others() {
        let (t, m) = (SlotTable::new(), menu());
        assert_eq!(t.sync(1, vec![], &m), 0);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        t.set(1, raw(slot(1, 920001, "s-2", json!({"a.write": {}}))), &m).unwrap();
        assert!(granted(&t, 920000, "a.read").is_some());
        assert!(granted(&t, 920000, "a.write").is_none(), "slot 0 does not hold slot 1's grant");
        assert!(granted(&t, 920001, "a.write").is_some());
        assert!(matches!(t.lookup(920001, "a.read"), Lookup::NotGranted(p) if p.sandbox == "sw-agent-a-1"));
        assert!(matches!(t.lookup(920002, "a.read"), Lookup::Nobody));
        assert!(matches!(t.lookup(0, "a.read"), Lookup::Nobody));
        // A uid is one slot's: a second slot may not claim it.
        assert!(t.set(1, raw(slot(2, 920000, "s-3", json!({}))), &m).is_err());
        assert!(granted(&t, 920000, "a.read").is_some(), "and the refused set changed nothing");
        // A cleared slot's uid is nobody at once.
        t.clear(1, 0).unwrap();
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::Nobody));
    }

    #[test]
    fn a_set_is_refused_whole_and_changes_nothing() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let before = granted(&t, 920000, "a.read").unwrap();
        for bad in [
            json!({"a.read": {}, "nope": {}}),
            json!({"a.read": {"limits": {"per_day": 101}}}),
            json!({"a.read": {"limits": {"per_fortnight": 1}}}),
            json!({"a.read": {"scope": 7}}),
        ] {
            let err = t.set(1, raw(slot(0, 920000, "s-1", bad.clone())), &m).unwrap_err();
            assert!(err.starts_with("grant "), "{bad}: {err}");
        }
        assert!(t.set(1, raw(slot(0, 0, "s-1", json!({}))), &m).is_err(), "uid 0");
        let mut no_client = raw(slot(0, 920000, "s-1", json!({})));
        no_client.principal.client = "two words".into();
        assert!(t.set(1, no_client, &m).is_err());
        let after = granted(&t, 920000, "a.read").unwrap();
        assert!(Arc::ptr_eq(&before, &after) && !*before.cancel.subscribe().borrow());
    }

    #[test]
    fn a_change_ends_the_calls_it_touches_and_no_others() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {}}))), &m).unwrap();
        let read = granted(&t, 920000, "a.read").unwrap();
        let write = granted(&t, 920000, "a.write").unwrap();
        let (r, w) = (read.cancel.subscribe(), write.cancel.subscribe());

        // The same again: nothing ends.
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {}}))), &m).unwrap();
        assert!(!*r.borrow() && !*w.borrow());
        // One narrowed: its calls end, the other's go on.
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {"limits": {"per_day": 1}}}))), &m).unwrap();
        assert!(!*r.borrow() && *w.borrow());
        assert_eq!(granted(&t, 920000, "a.write").unwrap().grant.limits.per_day, Some(1));
        // One removed.
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.write": {"limits": {"per_day": 1}}}))), &m).unwrap();
        assert!(*r.borrow());
        assert!(granted(&t, 920000, "a.read").is_none());
        // All of them, as a revoke sends it.
        let w2 = granted(&t, 920000, "a.write").unwrap().cancel.subscribe();
        t.set(1, raw(slot(0, 920000, "s-1", json!({}))), &m).unwrap();
        assert!(*w2.borrow());
        // And a clear ends what is left.
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let r2 = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        t.clear(1, 0).unwrap();
        assert!(*r2.borrow());
    }

    #[test]
    fn a_new_session_on_a_slot_is_a_new_holder() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let p1 = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p1, "a.read", None);
        let old = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        // The runner never does this without a clear between; if it did, the
        // old session's calls end and its counts are not the new one's.
        t.set(1, raw(slot(0, 920000, "s-2", json!({"a.read": {}}))), &m).unwrap();
        assert!(*old.borrow());
        t.count(920000, &p1, "a.read", None); // a late call of the old session: counted nowhere
        assert_eq!(t.clear(1, 0).unwrap(), json!({}));
    }

    #[test]
    fn counters_keep_to_the_session_and_come_back_on_clear() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let p = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p, "a.read", None);
        t.count(920000, &p, "a.read", None);
        t.count(920000, &p, "a.read", Some("rate_limit"));
        t.count(920000, &p, OTHERS, Some("not_granted"));
        // A grant change keeps the session's counts.
        t.set(1, raw(slot(0, 920000, "s-1", json!({}))), &m).unwrap();
        t.count(920000, &p, "a.read", Some("not_granted"));
        let so_far = json!({"a.read": {"granted": 2, "refused": {"rate_limit": 1, "not_granted": 1}}, "(others)": {"granted": 0, "refused": {"not_granted": 1}}});
        assert_eq!(t.counts(1, 0).unwrap(), so_far, "the counts so far, the slot left held");
        assert_eq!(t.counts(1, 0).unwrap(), so_far);
        assert_eq!(t.counts(2, 0).unwrap_err(), "stale connection");
        assert_eq!(t.counts(1, 7).unwrap(), json!({}), "a slot not held has none");
        assert!(!matches!(t.lookup(920000, "a.read"), Lookup::Nobody), "the slot still held");
        assert_eq!(
            t.clear(1, 0).unwrap(),
            json!({"a.read": {"granted": 2, "refused": {"rate_limit": 1, "not_granted": 1}}, "(others)": {"granted": 0, "refused": {"not_granted": 1}}})
        );
        assert_eq!(t.clear(1, 0).unwrap(), json!({}), "a second clear is empty, not an error");
    }

    #[test]
    fn a_sync_keeps_what_passes_and_drops_what_does_not() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        t.set(1, raw(slot(1, 920001, "s-2", json!({"a.read": {}}))), &m).unwrap();
        let p0 = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p0, "a.read", None);
        let kept = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        let dropped = granted(&t, 920001, "a.read").unwrap().cancel.subscribe();

        // A new connection: slot 0 as it was; slot 1 gone; slot 2 with one
        // grant the menu no longer allows and one it does; a slot that does
        // not parse; and a second claim on slot 0's uid.
        let rejected = t.sync(
            2,
            vec![
                slot(0, 920000, "s-1", json!({"a.read": {}})),
                slot(2, 920002, "s-3", json!({"a.read": {}, "a.write": {"limits": {"per_day": 11}}, "gone.cap": {}})),
                json!({"slot": "x"}),
                slot(3, 920000, "s-4", json!({})),
            ],
            &m,
        );
        assert_eq!(rejected, 4);
        assert!(!*kept.borrow(), "an unchanged grant's calls go on across a sync");
        assert!(*dropped.borrow(), "a slot the sync leaves out ends");
        assert!(matches!(t.lookup(920001, "a.read"), Lookup::Nobody));
        assert!(granted(&t, 920002, "a.read").is_some());
        assert!(granted(&t, 920002, "a.write").is_none(), "over its ceiling: left out, not clamped");
        assert_eq!(t.len(), 2);
        assert_eq!(t.clear(2, 0).unwrap(), json!({"a.read": {"granted": 1, "refused": {}}}), "and its counts came across");
    }

    #[test]
    fn a_connection_owns_what_it_wrote() {
        let (t, m) = (SlotTable::new(), menu());
        t.sync(1, vec![], &m);
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        // The runner reconnects: connection 2 syncs the same slot.
        t.sync(2, vec![slot(0, 920000, "s-1", json!({"a.read": {}}))], &m);
        // Connection 1 is stale: its words are refused, and its end takes nothing.
        assert_eq!(t.set(1, raw(slot(1, 920001, "s-2", json!({}))), &m).unwrap_err(), "stale connection");
        assert_eq!(t.clear(1, 0).unwrap_err(), "stale connection");
        assert_eq!(t.drop_conn(1), 0);
        assert!(granted(&t, 920000, "a.read").is_some());
        // A connection that never synced has no say either.
        assert_eq!(t.set(3, raw(slot(1, 920001, "s-2", json!({}))), &m).unwrap_err(), "stale connection");
        // Connection 2's end is the runner's end: everything goes, and ends.
        let live = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        assert_eq!(t.drop_conn(2), 1);
        assert!(*live.borrow());
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::Nobody));
    }
}
