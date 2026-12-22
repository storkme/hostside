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
//! Each registration connection owns the slots it wrote, and those a `claim`
//! handed to it. Its end removes them (a runner that died holds no grants),
//! and only them: a connection that ends after a newer one has claimed takes
//! nothing of the newer one's. A `claim` keeps a slot only when the record
//! was set under the claiming runner process's own `instance`: a generation
//! is one process's count from zero, so two processes can name the same slot
//! and generation, and one's grants are never handed to the other's
//! connection (`crate::register`).
//!
//! **One runner process holds the registration at a time.** The gateway knows
//! a caller by its uid, and every runner numbers its slots from the same base,
//! so with two runner processes alive on one gateway the second's `set`s would
//! register its grants under uids the first's guests still run as, and the
//! first's sandbox would be served the second's grants. So the table keeps,
//! for each connection that has claimed and not ended, the `instance` of its
//! claim ([`SlotTable::claim`]), and refuses a claim under another `instance`
//! while one such connection stands. Under the same `instance` the claim is
//! taken as always: that is a runner reconnecting before the gateway has seen
//! its old connection end. A connection's end forgets its claim, and the next
//! runner's is taken.
//!
//! Every grant carries a cancel signal. It fires when the grant is removed
//! or changed, when its slot is cleared, and when its connection ends, and
//! every call in flight under the grant ends with it (`P-19`).
//!
//! A slot may also hold a trusted client's **own capabilities** (proposal
//! 0013, `crate::own`): the `own` part of its `set`, judged whole before
//! anything is touched, as its grants are, and kept as the grants are: a `set`
//! without the part is refused, an equal part keeps it as it is
//! (its calls go on), `null` removes it and ends its calls, and so does the
//! slot's end.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::config::{Capability, Grant, GrantError};
use crate::own::{self, Kept, OwnSet, Setting};

/// The words a refusal is counted under: the broker's closed list
/// (`crates/broker/src/audit.rs`, `CAP_WORDS`), which keeps no other. `budget` is the
/// broker's too, and nothing here says it yet.
pub const WORDS: [&str; 13] = [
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
    "key_failed",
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

/// A slot as the runner sends it in `set`.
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
    /// The names of the slot's own part that are granted (HS-206): absent, the slot is refused
    /// ([`OWN_GRANTS_MISSING`]); `[]` when none. `grants` is the menu's alone; a name here is a
    /// capability of the part on the same line, or the set is refused.
    #[serde(default)]
    pub own_grants: Option<Vec<String>>,
    /// The trusted client's own capabilities (proposal 0013): absent, the slot
    /// is refused; `null` removes them; an object replaces them. Judged by [`SlotTable::set`] before anything is touched.
    #[serde(default)]
    pub own: OwnField,
    /// A renewal of the own part's keys (proposal 0016, `R-112`): the part is taken only if its
    /// upstreams and capabilities are the ones the slot holds; else it is refused `changed`, and
    /// the slot keeps what it held.
    #[serde(default)]
    pub renew: bool,
}

/// The `own` part of a `set`: absent is refused, `null` removes it, and anything else is a part, judged
/// whole ([`own::judge`]) or refused whole. A part holds keys, so it prints
/// nothing of itself.
#[derive(Clone, Default)]
pub enum OwnField {
    #[default]
    Missing,
    Remove,
    Part(Value),
}

impl<'de> Deserialize<'de> for OwnField {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        // Not an object and not `null` is a part that does not read: refused by
        // `set` as `own: part: not_a_part`, not as a slot that does not read.
        Ok(match v {
            Value::Null => OwnField::Remove,
            v => OwnField::Part(v),
        })
    }
}

impl fmt::Debug for OwnField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OwnField::Missing => "Missing",
            OwnField::Remove => "Remove",
            OwnField::Part(_) => "Part(..)",
        })
    }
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

/// One grant in force: what was judged, who supplied the capability it grants, and the signal
/// that ends it.
#[derive(Debug)]
pub struct Held {
    pub grant: Grant,
    pub cancel: Cancel,
    /// Who supplied the capability this grants (HS-206): the host's menu for a key of a `set`'s
    /// `grants`, the slot's own part for a name of its `own_grants`. Fixed when the grant is
    /// made, and what the call path, `GET /_grants`, the counters and the audit row read: no
    /// reader works the supplier out from the name.
    pub supplier: own::Supplier,
    /// As the runner sent it, to tell a grant that changed from one that did not.
    raw: Value,
}

impl Held {
    /// A grant of the host's menu (a slot's `grants`, or a host caller's).
    pub fn new(grant: Grant, raw: Value) -> Arc<Held> {
        Arc::new(Held { grant, cancel: Cancel::new(), supplier: own::Supplier::Host, raw })
    }

    /// A grant of a capability of a slot's own part (a name of its `own_grants`).
    pub fn own(grant: Grant) -> Arc<Held> {
        Arc::new(Held { grant, cancel: Cancel::new(), supplier: own::Supplier::Client, raw: Value::Object(Default::default()) })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub granted: u64,
    pub refused: BTreeMap<&'static str, u64>,
    /// Who supplied the capability counted (proposal 0016, `R-104`); none for [`OTHERS`]. In one
    /// slot a name is one capability, so a name's counts are of one supplier.
    pub supplier: Option<own::Supplier>,
}

struct Record {
    conn: u64,
    /// The runner process whose `set` wrote it, as its `claim` named itself
    /// (`instance`): a claim from another process keeps nothing of it.
    instance: u64,
    uid: u32,
    generation: u64,
    principal: Arc<Principal>,
    grants: BTreeMap<String, Arc<Held>>,
    counters: BTreeMap<String, Counts>,
    /// The slot's own capabilities, where it holds any (proposal 0013).
    own: Option<Kept>,
}

#[derive(Default)]
struct Inner {
    slots: BTreeMap<u16, Record>,
    by_uid: HashMap<u32, u16>,
    /// The registration connection whose `claim` came last: the one whose
    /// `set` and `clear` are taken, and the `instance` it claimed under, which
    /// every record its `set` writes carries.
    active_conn: u64,
    active_instance: u64,
    /// Each registration connection that has made a successful claim and has
    /// not ended, with the `instance` it claimed under: while one stands, a
    /// claim under another `instance` is refused ([`ANOTHER_RUNNER`]).
    claims: HashMap<u64, u64>,
}

/// The words of a refused `claim` while another runner process holds the
/// registration ([`SlotTable::claim`]): what `register.rs` answers after
/// `claim: `. Closed, and all a log line or an answer carries of it.
pub const ANOTHER_RUNNER: &str = "another runner holds the registration";

/// The refusal of a `set` without `own_grants` (HS-206): every line says which of the slot's
/// granted names are its own part's, `[]` when none, as it says the part or `null`.
pub const OWN_GRANTS_MISSING: &str = "a set names the slot's own grants, or []";

/// A caller's grants by name, as one request sees them.
pub type Holds = Vec<(String, Arc<Held>)>;

/// Who a uid is and everything it holds, as of now: what each request is
/// judged by.
pub struct HeldBy {
    pub principal: Arc<Principal>,
    pub grants: Holds,
    /// Its own capabilities (proposal 0013), where it holds any: each call to
    /// one is judged against this set alone.
    pub own: Option<Arc<OwnSet>>,
}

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
    /// What own parts are judged and reached by (proposal 0013).
    own: Setting,
}

/// The menu as the table needs it: a name's ceiling, to judge a grant.
pub type Menu = BTreeMap<String, Capability>;

/// A grant's name is looked up in the menu alone: a slot's own capabilities
/// come by the `own` field of `set`, not by a grant, whatever their names.
fn judge(menu: &Menu, name: &str, raw: &Value, trusted: bool) -> Result<Grant, GrantError> {
    menu.get(name).ok_or(GrantError::UnknownCapability)?.judge_for(raw, trusted)
}

impl SlotTable {
    pub fn new() -> SlotTable {
        SlotTable::default()
    }

    /// With what own parts are judged and reached by (proposal 0013): the
    /// host's own addresses, and the operator's `[own] allow_private`.
    pub fn with_own(own: Setting) -> SlotTable {
        SlotTable { inner: Mutex::new(Inner::default()), own }
    }

    /// A connection's `claim`, under the runner process's own `instance`: the
    /// table keeps what the runner says it holds, and nothing else, in one
    /// step. The connection becomes the one whose words count. A slot named
    /// by its number **and** its generation is kept exactly as it is: its
    /// grants, so a call in flight under them goes on, and its counters; the
    /// runner's next `set` for it, unchanged, keeps them too. Every other slot
    /// (not named, named with another generation, or set under another
    /// `instance`: another runner process's, whatever slot and generation it
    /// names) is removed and every call under it ends. The kept slots become
    /// this connection's, so the one they were takes nothing at its end. The
    /// list is whole and well formed, and `instance` an unsigned integer, or
    /// refused before this is called (`register.rs`): a claim never leaves the
    /// table with more than it had.
    ///
    /// **One runner process at a time.** Refused whole, [`ANOTHER_RUNNER`],
    /// while another connection that has not ended holds a claim under
    /// another `instance`: nothing changes, not the table, not whose words
    /// count, and the holder's slots, grants and calls in flight are as they
    /// were. (Every runner numbers its slots from the same base, so a second
    /// runner's `set`s would register its grants under the uids the first's
    /// guests run as.) Under the same `instance` the claim is taken as
    /// always: a runner's new connection, before the gateway has seen its old
    /// one end. The claim is remembered with this connection until the
    /// connection's end ([`SlotTable::drop_conn`]), which is what lets the
    /// next runner process's claim in.
    ///
    /// Returns how many slots were removed.
    pub fn claim(&self, conn: u64, instance: u64, claimed: &[(u16, u64)]) -> Result<usize, &'static str> {
        let mut inner = self.inner.lock().unwrap();
        if inner.claims.iter().any(|(&other, &under)| other != conn && under != instance) {
            return Err(ANOTHER_RUNNER);
        }
        let claimed: HashSet<(u16, u64)> = claimed.iter().copied().collect();
        let gone: Vec<u16> = inner.slots.iter().filter(|(slot, r)| r.instance != instance || !claimed.contains(&(**slot, r.generation))).map(|(slot, _)| *slot).collect();
        for slot in &gone {
            if let Some(rec) = inner.slots.remove(slot) {
                inner.by_uid.remove(&rec.uid);
                end_record(&rec);
            }
        }
        // A slot kept by the claim is kept whole: its grants, its counters, and its own
        // capabilities (proposal 0013), calls in flight under them included.
        for rec in inner.slots.values_mut() {
            rec.conn = conn;
        }
        inner.active_conn = conn;
        inner.active_instance = instance;
        inner.claims.insert(conn, instance);
        Ok(gone.len())
    }

    /// One slot, registered or changed. Refused whole, and loudly, if any
    /// part does not pass: the runner fails the create or the grant change.
    /// Calls in flight under a grant that is removed or changed end.
    pub fn set(&self, conn: u64, raw: RawSlot, menu: &Menu) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        if conn != inner.active_conn {
            return Err("stale connection".into());
        }
        if matches!(raw.own, OwnField::Missing) {
            return Err("a set names the slot's own part, or null".into());
        }
        let Some(own_grants) = &raw.own_grants else {
            return Err(OWN_GRANTS_MISSING.into());
        };
        if !raw.principal.is_valid() {
            return Err("principal".into());
        }
        if raw.uid == 0 {
            return Err("uid".into());
        }
        if inner.by_uid.get(&raw.uid).is_some_and(|other| *other != raw.slot) {
            return Err("uid: another slot's".into());
        }
        // The own part (proposal 0013), judged whole before anything is touched, as the
        // grants are: one that does not pass refuses the set whole, grants included, and
        // nothing of it is kept.
        let part: Option<Kept> = match &raw.own {
            OwnField::Missing => unreachable!("missing own is refused"),
            OwnField::Remove => None,
            // Only a trusted client's (`NG-66`, `H-62`): from any other sender the field is refused,
            // as a part that does not pass, and the set with it.
            OwnField::Part(v) if !raw.principal.trusted => return Err(own::Refused::part(own::UNTRUSTED).to_string()),
            OwnField::Part(v) => match own::judge_for_client(v, &self.own, &raw.principal.client) {
                Ok(set) => Some(Kept::new(v.clone(), set)),
                Err(e) => return Err(e.to_string()),
            },
        };
        // A renewal of the part's keys (proposal 0016, `R-112`): taken only if its upstreams and
        // capabilities are the ones the slot holds, else `changed` and nothing of the slot moves.
        if raw.renew {
            let held = inner.slots.get(&raw.slot).filter(|b| b.uid == raw.uid && *b.principal == raw.principal).and_then(|b| b.own.as_ref());
            match (&part, held) {
                (Some(built), Some(old)) => old.renewal_of(built).map_err(|e| e.to_string())?,
                (Some(_), None) => return Err(own::Refused::part(own::CHANGED).to_string()),
                (None, _) => return Err(own::Refused::part(own::NOT_A_PART).to_string()),
            }
        }
        // Each granted name comes with its supplier, by the field it is in (HS-206), and is judged
        // by that supplier alone, the whole set before anything is touched: a name of
        // `own_grants` is a capability of the part on this line, or the set is refused; a key of
        // `grants` is the menu's, and never one the part on this line has. Neither field is ever
        // read as the other: nothing here works a supplier out from a name.
        let own_after = part.as_ref().map(|p| &p.set);
        let own_granted: BTreeSet<String> = own_grants.iter().cloned().collect();
        for name in &own_granted {
            if !own_after.is_some_and(|set| set.lookup(name).is_some()) {
                // A name the runner sent is echoed only where it passes the menu's rule.
                let plain = crate::config::valid_cap_name(name);
                return Err(own::Refused::of("capability", name, plain, own::NOT_ALLOWED).to_string());
            }
        }
        let mut judged = Vec::with_capacity(raw.grants.len());
        for (name, value) in &raw.grants {
            // In one slot a name is one capability (proposal 0016, `R-88`): the menu's of a name
            // the part has is not granted beside it, and the client's is granted by `own_grants`.
            if own_after.is_some_and(|set| set.lookup(name).is_some()) {
                return Err(format!("grant {name}: {}", GrantError::BadGrant));
            }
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
        let kept = before.as_ref().filter(|_| same);
        // What the slot holds of its own: the part it sent, as built, unless it is the same
        // part the slot held (then that one is kept, and its calls go on); `null` holds none.
        let mut keys_only = false;
        let own = match part {
            None => None,
            Some(mut built) => {
                if let Some(old) = kept.and_then(|b| b.own.as_ref()) {
                    if old.same_part(&built) {
                        built = old.clone();
                    } else if old.same_definitions(&built) {
                        built.carry_calls_from(old);
                        keys_only = true;
                    }
                }
                Some(built)
            },
        };
        let mut grants = BTreeMap::new();
        for (name, grant, value) in judged {
            // Only the menu's grant of that name, unchanged, is kept: one the part supplied before
            // is another capability, and its calls end.
            let kept = kept.and_then(|b| b.grants.get(&name)).filter(|h| h.supplier == own::Supplier::Host && h.raw == value && h.grant == grant);
            let held = kept.cloned().unwrap_or_else(|| Held::new(grant, value));
            grants.insert(name, held);
        }
        // A granted own capability's grant: the one it had, while the set it is of goes on (the
        // same set, or the same definitions with new keys), so its calls go on; else a new one,
        // of the set's own limits. One ungranted, or of a set that went, ends its calls.
        let set_goes_on = match (&own, kept.and_then(|b| b.own.as_ref())) {
            (Some(new), Some(old)) => keys_only || Arc::ptr_eq(&new.set, &old.set),
            _ => false,
        };
        if let Some(new) = &own {
            for name in own_granted {
                // Every name was found in this part above, or the set was refused.
                let Some((_, of_set)) = new.set.lookup(&name) else { continue };
                let held = kept
                    .filter(|_| set_goes_on)
                    .and_then(|b| b.grants.get(&name))
                    .filter(|h| h.supplier == own::Supplier::Client)
                    .cloned()
                    .unwrap_or_else(|| Held::own(of_set.grant.clone()));
                grants.insert(name, held);
            }
        }
        let mut counters = BTreeMap::new();
        if let Some(b) = before {
            end_all_but(&b.grants, &grants);
            // A part that went, or was replaced by another, ends its calls; one kept is not touched.
            if let Some(old) = &b.own {
                if !keys_only && !own.as_ref().is_some_and(|n| Arc::ptr_eq(&n.set, &old.set)) {
                    old.set.end();
                }
            }
            if same {
                counters = b.counters;
            }
        }
        let instance = inner.active_instance;
        inner.by_uid.insert(raw.uid, raw.slot);
        inner.slots.insert(
            raw.slot,
            Record { conn, instance, uid: raw.uid, generation: raw.generation, principal: Arc::new(raw.principal), grants, counters, own },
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
        end_record(&rec);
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

    /// A registration connection's end: what it owned is gone, and so is its
    /// claim, which held the registration to its runner process: the next
    /// runner process's claim is taken. How many slots went.
    pub fn drop_conn(&self, conn: u64) -> usize {
        let mut inner = self.inner.lock().unwrap();
        inner.claims.remove(&conn);
        let gone: Vec<u16> = inner.slots.iter().filter(|(_, r)| r.conn == conn).map(|(s, _)| *s).collect();
        for slot in &gone {
            if let Some(rec) = inner.slots.remove(slot) {
                inner.by_uid.remove(&rec.uid);
                end_record(&rec);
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
    pub fn held_by(&self, uid: u32) -> Option<HeldBy> {
        let inner = self.inner.lock().unwrap();
        let rec = inner.by_uid.get(&uid).and_then(|slot| inner.slots.get(slot))?;
        Some(HeldBy {
            principal: Arc::clone(&rec.principal),
            grants: rec.grants.iter().map(|(n, h)| (n.clone(), Arc::clone(h))).collect(),
            own: rec.own.as_ref().map(|k| Arc::clone(&k.set)),
        })
    }

    /// Whether any slot is registered under `uid`.
    pub fn knows(&self, uid: u32) -> bool {
        self.inner.lock().unwrap().by_uid.contains_key(&uid)
    }

    /// Counts one call's outcome for the session it was made in: `None` is
    /// granted, `Some(word)` a refusal. `key` is a capability's name, with who
    /// supplied it, or [`OTHERS`] with no supplier.
    /// A call that outlived its session counts nowhere.
    pub fn count(&self, uid: u32, principal: &Principal, key: &str, supplier: Option<own::Supplier>, refused: Option<&'static str>) {
        let mut inner = self.inner.lock().unwrap();
        let Some(slot) = inner.by_uid.get(&uid).copied() else { return };
        let Some(rec) = inner.slots.get_mut(&slot) else { return };
        if *rec.principal != *principal {
            return;
        }
        // A name is of one supplier in a slot at a time (proposal 0016, `R-88`): its grant's, as
        // the `set` that made it said (HS-206); for a name not granted, the part's where the part
        // has it (a call refused `not_granted`), else the host's. A call made under the supplier
        // the name had before ends after the change counts nowhere, as a call that outlived its
        // session does: its count must not land on the other supplier's capability of that name.
        if let Some(supplier) = supplier {
            let now = match rec.grants.get(key) {
                Some(held) => held.supplier,
                None if rec.own.as_ref().is_some_and(|k| k.set.lookup(key).is_some()) => own::Supplier::Client,
                None => own::Supplier::Host,
            };
            if supplier != now {
                return;
            }
        }
        let c = rec.counters.entry(key.to_string()).or_default();
        // The first count under the name's new supplier: what the other supplier's capability
        // of that name counted is another capability's, so it is dropped (its numbers logged),
        // and no record gives one supplier's calls to the other.
        if supplier.is_some() && c.supplier.is_some() && c.supplier != supplier {
            // The name is not logged: a client's capability names are in no log line.
            tracing::warn!(slot, granted = c.granted, refused = c.refused.values().sum::<u64>(), "a capability's supplier changed in one session: its counts start afresh");
            *c = Counts::default();
        }
        if supplier.is_some() {
            c.supplier = supplier;
        }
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

/// A slot's end: every call under its grants ends, and every call under its own
/// capabilities (proposal 0013).
fn end_record(rec: &Record) {
    end_all_but(&rec.grants, &BTreeMap::new());
    if let Some(own) = &rec.own {
        own.set.end();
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
        let mut entry = json!({ "granted": c.granted, "refused": c.refused });
        if let Some(supplier) = c.supplier {
            entry["supplier"] = json!(supplier.word());
        }
        out.insert(name.clone(), entry);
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
        json!({"slot": slot, "uid": uid, "generation": 1, "principal": {"client": "agent-a", "sandbox": format!("sw-agent-a-{slot}"), "session": session}, "grants": grants, "own_grants": []})
    }

    fn raw(mut v: Value) -> RawSlot {
        if v.get("own").is_none() { v["own"] = Value::Null; }
        if v.get("own_grants").is_none() { v["own_grants"] = json!([]); }
        serde_json::from_value(v).unwrap()
    }

    /// The runner process's `instance` in the tests with one registry: every connection of it,
    /// the first and each one after a reconnect, claims under the same number. The test with
    /// two processes names its own.
    const ONE_RUNNER: u64 = 1;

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
            t.claim(1, ONE_RUNNER, &[]).unwrap();
            let r = t.set(1, raw(trusted_slot(trusted, grants)), &m);
            r.map(|_| {
                
                granted(&t, 920000, "none.written").map(|h| h.grant.limits).or_else(|| granted(&t, 920000, "day.written").map(|h| h.grant.limits)).unwrap()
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

    /// A claim judges nothing: the `set` the runner sends after it is judged as any set is,
    /// trusted or not, and the held grant is judged again at the next registration.
    #[test]
    fn a_set_after_a_claim_is_judged_the_same_way_and_a_change_of_trust_is_a_new_holder() {
        let m = trust_menu();
        let t = SlotTable::new();
        let grants = json!({"none.written": {"limits": {"per_day": 500}}});
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        assert!(t.set(1, raw(trusted_slot(false, grants.clone())), &m).unwrap_err().contains("over_ceiling"), "over the default: refused whole");
        assert!(t.set(1, raw(trusted_slot(true, grants.clone())), &m).is_ok());
        assert_eq!(granted(&t, 920000, "none.written").unwrap().grant.limits.per_day, Some(500));
        // A new connection claims the slot as it is, and the same line is taken again unchanged.
        t.claim(2, ONE_RUNNER, &[(0, 1)]).unwrap();
        t.set(2, raw(trusted_slot(true, grants.clone())), &m).unwrap();
        assert_eq!(granted(&t, 920000, "none.written").unwrap().grant.limits.per_day, Some(500));
        // Trust withdrawn at the next registration: the held grant is judged again, and refused.
        assert!(t.set(2, raw(trusted_slot(false, grants)), &m).is_err());
        assert!(granted(&t, 920000, "none.written").is_some(), "and the refused set changed nothing");
    }

    #[test]
    fn the_principals_trust_is_never_sent_false_and_an_old_one_reads_untrusted() {
        let old: Principal = serde_json::from_value(json!({"client": "a", "sandbox": "s", "session": "1"})).unwrap();
        assert!(!old.trusted);
        assert_eq!(serde_json::to_value(&old).unwrap(), json!({"client": "a", "sandbox": "s", "session": "1"}), "no key for false");
        let new: Principal = serde_json::from_value(json!({"client": "a", "sandbox": "s", "session": "1", "trusted": true})).unwrap();
        assert_eq!(serde_json::to_value(&new).unwrap()["trusted"], true);
        // A principal with another extra key is still refused: a set whole, at the parse; after a
        // claim, the one with no extra key stands.
        let odd = |v: Value| json!({"slot": 0, "uid": 920000, "principal": v, "grants": {}});
        assert!(serde_json::from_value::<RawSlot>(odd(json!({"client": "a", "sandbox": "s", "session": "1", "extra": 1}))).is_err());
        let t = SlotTable::new();
        let m = trust_menu();
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(odd(json!({"client": "a", "sandbox": "s", "session": "1"}))), &m).unwrap();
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
        t.claim(1, ONE_RUNNER, &[]).unwrap();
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
        t.claim(1, ONE_RUNNER, &[]).unwrap();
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
        t.claim(1, ONE_RUNNER, &[]).unwrap();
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
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let p1 = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p1, "a.read", Some(own::Supplier::Host), None);
        let old = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        // The runner never does this without a clear between; if it did, the
        // old session's calls end and its counts are not the new one's.
        t.set(1, raw(slot(0, 920000, "s-2", json!({"a.read": {}}))), &m).unwrap();
        assert!(*old.borrow());
        t.count(920000, &p1, "a.read", Some(own::Supplier::Host), None); // a late call of the old session: counted nowhere
        assert_eq!(t.clear(1, 0).unwrap(), json!({}));
    }

    #[test]
    fn counters_keep_to_the_session_and_come_back_on_clear() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let p = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), None);
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), None);
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), Some("rate_limit"));
        t.count(920000, &p, OTHERS, None, Some("not_granted"));
        // A grant change keeps the session's counts.
        t.set(1, raw(slot(0, 920000, "s-1", json!({}))), &m).unwrap();
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), Some("not_granted"));
        let so_far = json!({"a.read": {"granted": 2, "refused": {"rate_limit": 1, "not_granted": 1}, "supplier": "host"}, "(others)": {"granted": 0, "refused": {"not_granted": 1}}});
        assert_eq!(t.counts(1, 0).unwrap(), so_far, "the counts so far, the slot left held");
        assert_eq!(t.counts(1, 0).unwrap(), so_far);
        assert_eq!(t.counts(2, 0).unwrap_err(), "stale connection");
        assert_eq!(t.counts(1, 7).unwrap(), json!({}), "a slot not held has none");
        assert!(!matches!(t.lookup(920000, "a.read"), Lookup::Nobody), "the slot still held");
        assert_eq!(
            t.clear(1, 0).unwrap(),
            json!({"a.read": {"granted": 2, "refused": {"rate_limit": 1, "not_granted": 1}, "supplier": "host"}, "(others)": {"granted": 0, "refused": {"not_granted": 1}}})
        );
        assert_eq!(t.clear(1, 0).unwrap(), json!({}), "a second clear is empty, not an error");
    }

    /// A name's counts are of one supplier: the one the slot's part gives it now (`R-88`). A
    /// call made under the supplier the name had before a `set` replaced the part, ending after
    /// it, counts nowhere, so it neither lands on the other supplier's count nor resets it; the
    /// first count under the new supplier starts afresh, and the record never gives the client's
    /// calls to the host or the reverse.
    #[test]
    fn a_name_that_changes_supplier_starts_its_counts_afresh() {
        let (t, m) = (own_table(), menu());
        let mut named = part("k1");
        let def = named["capabilities"]["own.search.query"].take();
        named["capabilities"] = json!({ "a.read": def });
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        // The part has `a.read`: in this slot the name is the client's.
        let mut with_part = own_slot(0, 920000, named);
        with_part["grants"] = json!({});
        t.set(1, raw(with_part.clone()), &m).unwrap();
        let p = raw(with_part).principal;
        t.count(920000, &p, "a.read", Some(own::Supplier::Client), None);
        t.count(920000, &p, "a.read", Some(own::Supplier::Client), Some("rate_limit"));
        let client = json!({"a.read": {"granted": 1, "refused": {"rate_limit": 1}, "supplier": "client"}});
        assert_eq!(t.counts(1, 0).unwrap(), client);
        // A count of the host's `a.read` while the name is the client's (no call makes one) counts nowhere.
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), Some("revoked"));
        assert_eq!(t.counts(1, 0).unwrap(), client, "the client's counts stand, the host's is not added");
        // The part goes, and the menu's `a.read` is granted. A call of the client's that ends late counts nowhere.
        t.set(1, raw(own_slot(0, 920000, Value::Null)), &m).unwrap();
        t.count(920000, &p, "a.read", Some(own::Supplier::Client), Some("revoked"));
        assert_eq!(t.counts(1, 0).unwrap(), client, "a late call of the client's is not counted");
        // The host's first call starts its counts afresh.
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), None);
        assert_eq!(t.counts(1, 0).unwrap(), json!({"a.read": {"granted": 1, "refused": {}, "supplier": "host"}}), "the host's alone");
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), Some("scope"));
        t.count(920000, &p, "a.read", Some(own::Supplier::Client), None);
        assert_eq!(t.clear(1, 0).unwrap(), json!({"a.read": {"granted": 1, "refused": {"scope": 1}, "supplier": "host"}}));
    }

    /// What a `sync` did in one line is the runner's `claim` and then a `set` a slot: the slot
    /// it names as it was stands with its counts, the one it leaves out ends, and what the menu
    /// no longer allows is refused at that slot's `set` alone (whole, as any set), so one stale
    /// guest does not take the others with it.
    #[test]
    fn a_claim_keeps_what_it_names_and_drops_what_it_does_not() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        t.set(1, raw(slot(1, 920001, "s-2", json!({"a.read": {}}))), &m).unwrap();
        let p0 = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p0, "a.read", Some(own::Supplier::Host), None);
        let kept = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        let dropped = granted(&t, 920001, "a.read").unwrap().cancel.subscribe();

        // A new connection of the same runner: slot 0 as it was; slot 1 gone. Then the runner's
        // sets: slot 2 with one grant the menu no longer allows and one it does, which is refused
        // whole and leaves nothing under slot 2; and a second claim on slot 0's uid, refused too.
        assert_eq!(t.claim(2, ONE_RUNNER, &[(0, 1)]), Ok(1));
        assert!(!*kept.borrow(), "an unchanged grant's calls go on across a claim");
        assert!(*dropped.borrow(), "a slot the claim leaves out ends");
        assert!(matches!(t.lookup(920001, "a.read"), Lookup::Nobody));
        let refused = t.set(2, raw(slot(2, 920002, "s-3", json!({"a.read": {}, "a.write": {"limits": {"per_day": 11}}, "gone.cap": {}}))), &m).unwrap_err();
        assert!(refused.starts_with("grant "), "over its ceiling: refused, not clamped: {refused}");
        assert!(matches!(t.lookup(920002, "a.read"), Lookup::Nobody), "a set is whole: nothing of the refused one is held");
        assert!(t.set(2, raw(slot(3, 920000, "s-4", json!({}))), &m).is_err(), "a second claim on slot 0's uid");
        assert_eq!(t.len(), 1);
        assert!(granted(&t, 920000, "a.read").is_some(), "and the others' refusals changed nothing");
        assert_eq!(t.clear(2, 0).unwrap(), json!({"a.read": {"granted": 1, "refused": {}, "supplier": "host"}}), "and its counts came across");
    }

    /// A claim keeps a named slot with the same `Held` records and its counters (a call in
    /// flight under it does not end), removes an unnamed slot and ends its calls, removes a slot
    /// named with another generation, and moves ownership: after it, the old connection's
    /// `drop_conn` removes nothing and the new one's removes the kept slots. The runner is one
    /// process throughout, reconnecting: every connection claims under its one `instance`.
    #[test]
    fn a_claim_keeps_a_slot_as_it_is_drops_the_others_and_moves_ownership() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        for (s, uid) in [(0, 920000), (1, 920001), (2, 920002), (3, 920003)] {
            t.set(1, raw(slot(s, uid, "s-1", json!({"a.read": {}}))), &m).unwrap();
        }
        let p0 = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p0, "a.read", Some(own::Supplier::Host), None);
        t.count(920000, &p0, "a.read", Some(own::Supplier::Host), Some("rate_limit"));
        let held: Vec<Arc<Held>> = (920000..920004).map(|uid| granted(&t, uid, "a.read").unwrap()).collect();
        let fires: Vec<_> = held.iter().map(|h| h.cancel.subscribe()).collect();

        // Connection 2 claims slot 0 and slot 3 as they are (generation 1), slot 1 with another
        // generation, and slot 2 not at all.
        assert_eq!(t.claim(2, ONE_RUNNER, &[(3, 1), (1, 2), (0, 1)]), Ok(2));
        assert!(Arc::ptr_eq(&held[0], &granted(&t, 920000, "a.read").unwrap()), "the same Held");
        assert!(Arc::ptr_eq(&held[3], &granted(&t, 920003, "a.read").unwrap()), "the same Held");
        assert!(!*fires[0].borrow() && !*fires[3].borrow(), "a call in flight under a kept slot goes on");
        assert!(*fires[1].borrow() && *fires[2].borrow(), "the others' calls end");
        assert!(matches!(t.lookup(920001, "a.read"), Lookup::Nobody));
        assert!(matches!(t.lookup(920002, "a.read"), Lookup::Nobody));
        assert_eq!(t.len(), 2);
        assert_eq!(
            t.counts(2, 0).unwrap(),
            json!({"a.read": {"granted": 1, "refused": {"rate_limit": 1}, "supplier": "host"}}),
            "the kept slot's counters came across"
        );
        assert_eq!(t.counts(1, 0).unwrap_err(), "stale connection", "and the old connection's words count no more");

        // Ownership moved: connection 1's end takes nothing; connection 2's takes both, and ends them.
        assert_eq!(t.drop_conn(1), 0);
        assert!(granted(&t, 920000, "a.read").is_some() && granted(&t, 920003, "a.read").is_some());
        assert!(!*fires[0].borrow() && !*fires[3].borrow());
        assert_eq!(t.drop_conn(2), 2);
        assert!(*fires[0].borrow() && *fires[3].borrow());
        assert!(t.is_empty());
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::Nobody));

        // An empty list is valid, and clears the table.
        t.claim(3, ONE_RUNNER, &[]).unwrap();
        t.set(3, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        assert_eq!(t.claim(4, ONE_RUNNER, &[]), Ok(1));
        assert!(t.is_empty());
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::Nobody));
    }

    /// HS-207: what the gateway does while a runner holds a timed-out connection across the
    /// next claim alone. A call is in flight on slot A under connection 1; connection 2 (the
    /// same runner process, its claim naming A at its generation and slot B not at all) is
    /// taken while connection 1 stands: A and the call in flight under it become connection
    /// 2's, and B — a slot connection 2 did not name — has had its fired at the claim. Then
    /// connection 1's end (the runner closing the retired connection the moment the claim was
    /// answered) takes nothing of connection 2's: the call's cancel has not fired, A is served
    /// from connection 2 on, and connection 1's words are not taken any more.
    #[test]
    fn a_claim_before_the_old_connection_s_end_keeps_the_named_call_and_ends_only_the_unnamed() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-a", json!({"a.read": {}}))), &m).unwrap();
        t.set(1, raw(slot(1, 920001, "s-b", json!({"a.read": {}}))), &m).unwrap();
        let a_call = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        let b_call = granted(&t, 920001, "a.read").unwrap().cancel.subscribe();

        // The reconnect (a retired connection held open): connection 2 names slot 0 at its
        // generation, and not slot 1.
        assert_eq!(t.claim(2, ONE_RUNNER, &[(0, 1)]), Ok(1));
        assert!(!*a_call.borrow(), "the call in flight under the named slot goes on");
        assert!(*b_call.borrow(), "a slot connection 2 did not name has had its fired, at the claim");
        // Connection 1's end takes nothing of connection 2's.
        assert_eq!(t.drop_conn(1), 0);
        assert!(!*a_call.borrow());
        assert!(granted(&t, 920000, "a.read").is_some());
        // From here connection 2 has the say, and connection 1 has none.
        assert_eq!(t.set(1, raw(slot(2, 920002, "s-c", json!({}))), &m).unwrap_err(), "stale connection");
        t.set(2, raw(slot(0, 920000, "s-a", json!({"a.read": {}}))), &m).unwrap();
        assert!(granted(&t, 920000, "a.read").is_some());
        assert!(!*a_call.borrow(), "the re-registered grant is the one the call was made under");
        // And connection 2's end is the runner's end: everything goes.
        let live = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        assert_eq!(t.drop_conn(2), 1);
        assert!(*live.borrow());
        assert!(t.is_empty());
    }

    /// One runner process at a time ([`ANOTHER_RUNNER`]). The gateway knows a caller by its
    /// uid, and every runner numbers its slots from the same base: with two live runners on one
    /// gateway, B's `set` would register B's grants under the uid A's guest runs as, and A's
    /// sandbox would be served them. So while A's connection stands with its claim, B's claim
    /// (another `instance`) is refused whole: A's record is the same object, A's call in flight
    /// goes on, A's `set` is still taken, and B has no say, its `set` and `clear` a stale
    /// connection's. An empty list is refused too: it would clear A's table. B's claim is taken
    /// once A's connection has ended, which took A's slot with it; then, and only then, does
    /// B's `set` under the uid A had registered serve B's grants.
    #[test]
    fn a_claim_is_refused_while_another_runner_process_holds_the_registration() {
        let (t, m) = (SlotTable::new(), menu());
        const A: u64 = 3;
        const B: u64 = 4;
        let of = |client: &str, session: &str, grants: Value| {
            json!({"slot": 0, "uid": 920000, "generation": 1, "principal": {"client": client, "sandbox": format!("sw-{client}-0"), "session": session}, "grants": grants})
        };
        // Runner A: connection 1, the slot as it set it, a call in flight under it.
        assert_eq!(t.claim(1, A, &[]), Ok(0));
        t.set(1, raw(of("agent-a", "s-a", json!({"a.read": {}}))), &m).unwrap();
        let a_read = granted(&t, 920000, "a.read").unwrap();
        let a_call = a_read.cancel.subscribe();

        // Runner B: connection 2, the same slot and generation under its own instance, while A's
        // connection is open. Refused whole, in the decided words, and nothing changes.
        assert_eq!(t.claim(2, B, &[(0, 1)]), Err(ANOTHER_RUNNER));
        assert!(Arc::ptr_eq(&a_read, &granted(&t, 920000, "a.read").unwrap()), "A's record as it was");
        assert!(!*a_call.borrow(), "A's call in flight goes on");
        assert_eq!((t.len(), t.generation(0)), (1, Some(1)));
        assert_eq!(t.claim(2, B, &[]), Err(ANOTHER_RUNNER), "an empty list too: it would clear A's table");
        assert!(Arc::ptr_eq(&a_read, &granted(&t, 920000, "a.read").unwrap()) && t.len() == 1, "and it changed nothing either");
        // B has no say: its words are a stale connection's, and its set registers nothing.
        assert_eq!(t.set(2, raw(of("agent-b", "s-b", json!({"a.write": {}}))), &m).unwrap_err(), "stale connection");
        assert_eq!(t.clear(2, 0).unwrap_err(), "stale connection");
        assert_eq!(t.counts(2, 0).unwrap_err(), "stale connection");
        assert!(granted(&t, 920000, "a.read").is_some() && granted(&t, 920000, "a.write").is_none());
        // A still holds the registration: its set and clear are taken.
        t.set(1, raw(of("agent-a", "s-a", json!({"a.read": {}, "a.write": {}}))), &m).unwrap();
        assert!(granted(&t, 920000, "a.write").is_some());

        // A's connection ends: its slot and its call go with it, and with its claim gone B's is taken.
        assert_eq!(t.drop_conn(1), 1);
        assert!(*a_call.borrow());
        assert!(t.is_empty());
        assert_eq!(t.claim(2, B, &[(0, 1)]), Ok(0));
        // B's set, under the uid A had registered, serves B's grants from here on, and never A's.
        t.set(2, raw(of("agent-b", "s-b", json!({"a.write": {"limits": {"per_day": 1}}}))), &m).unwrap();
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::NotGranted(p) if p.client == "agent-b"), "A's read grant is not B's");
        assert_eq!(granted(&t, 920000, "a.write").unwrap().grant.limits.per_day, Some(1), "B's own grant, as B asked it");
    }

    /// A record's `instance` is still what a claim judges a slot by: a connection that claims
    /// again under another `instance` than before (no runner does: a process picks its number
    /// once) keeps nothing it set under the first, and the call in flight under it ends.
    #[test]
    fn a_claim_under_another_instance_keeps_no_slot_set_under_the_first() {
        let (t, m) = (SlotTable::new(), menu());
        assert_eq!(t.claim(1, 5, &[]), Ok(0));
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let call = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        assert_eq!(t.claim(1, 6, &[(0, 1)]), Ok(1));
        assert!(*call.borrow());
        assert!(t.is_empty());
    }

    /// The reconnect case, and what each end forgets. A runner's new connection claims under the
    /// same `instance` while its old one is still open: taken as always, the kept slot becomes
    /// the new connection's, and the old connection's end takes nothing of it. That end forgets
    /// the old connection's claim alone: the new one's stands, so another runner process is
    /// still refused until the new connection's end too. A refused claim is not remembered: the
    /// connection refused has no claim standing once the holder has gone, and holds nothing
    /// against the one that comes after it.
    #[test]
    fn the_same_instance_on_a_second_connection_is_taken_and_each_end_forgets_its_own_claim() {
        let (t, m) = (SlotTable::new(), menu());
        const OTHER: u64 = ONE_RUNNER + 1;
        assert_eq!(t.claim(1, ONE_RUNNER, &[]), Ok(0));
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        let read = granted(&t, 920000, "a.read").unwrap();
        let call = read.cancel.subscribe();
        // The reconnect: connection 2, the same instance, the first still open.
        assert_eq!(t.claim(2, ONE_RUNNER, &[(0, 1)]), Ok(0));
        assert!(Arc::ptr_eq(&read, &granted(&t, 920000, "a.read").unwrap()) && !*call.borrow());
        // Another runner process is refused for as long as either stands, and has no say.
        assert_eq!(t.claim(3, OTHER, &[]), Err(ANOTHER_RUNNER));
        assert_eq!(t.claim(3, OTHER, &[(0, 1)]), Err(ANOTHER_RUNNER));
        assert_eq!(t.set(3, raw(slot(1, 920001, "s-2", json!({}))), &m).unwrap_err(), "stale connection");
        // The old connection's end: nothing of the second's, and not the second's claim.
        assert_eq!(t.drop_conn(1), 0);
        assert!(Arc::ptr_eq(&read, &granted(&t, 920000, "a.read").unwrap()) && !*call.borrow());
        assert_eq!(t.claim(3, OTHER, &[]), Err(ANOTHER_RUNNER), "connection 2 stands");
        // The second's end: its slot and its call, and the registration with it. The connection
        // refused before has no claim standing: the next runner's is taken, and holds it.
        assert_eq!(t.drop_conn(2), 1);
        assert!(*call.borrow());
        assert_eq!(t.claim(3, OTHER, &[]), Ok(0));
        t.set(3, raw(slot(1, 920001, "s-2", json!({"a.write": {}}))), &m).unwrap();
        assert!(granted(&t, 920001, "a.write").is_some());
        assert_eq!(t.claim(2, ONE_RUNNER, &[]), Err(ANOTHER_RUNNER), "connection 3 holds it now");
    }

    /// A `set` after a `claim` on an unchanged slot keeps its `Held` and its counters; on a
    /// changed grant it ends that grant's calls only.
    #[test]
    fn a_set_after_a_claim_keeps_an_unchanged_slot_and_ends_only_what_changed() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {}}))), &m).unwrap();
        let p = raw(slot(0, 920000, "s-1", json!({}))).principal;
        t.count(920000, &p, "a.read", Some(own::Supplier::Host), None);
        let read = granted(&t, 920000, "a.read").unwrap();
        let write = granted(&t, 920000, "a.write").unwrap();
        let (r, w) = (read.cancel.subscribe(), write.cancel.subscribe());

        // The runner reconnects: connection 2 claims slot 0 as it is, then sets the same line again.
        t.claim(2, ONE_RUNNER, &[(0, 1)]).unwrap();
        t.set(2, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {}}))), &m).unwrap();
        assert!(Arc::ptr_eq(&read, &granted(&t, 920000, "a.read").unwrap()));
        assert!(Arc::ptr_eq(&write, &granted(&t, 920000, "a.write").unwrap()));
        assert!(!*r.borrow() && !*w.borrow());
        assert_eq!(t.counts(2, 0).unwrap(), json!({"a.read": {"granted": 1, "refused": {}, "supplier": "host"}}), "the counters came across");

        // One narrowed: its calls end, the other's go on, and the counts stay.
        t.set(2, raw(slot(0, 920000, "s-1", json!({"a.read": {}, "a.write": {"limits": {"per_day": 1}}}))), &m).unwrap();
        assert!(!*r.borrow() && *w.borrow());
        assert!(Arc::ptr_eq(&read, &granted(&t, 920000, "a.read").unwrap()));
        assert_eq!(granted(&t, 920000, "a.write").unwrap().grant.limits.per_day, Some(1));
        assert_eq!(t.counts(2, 0).unwrap()["a.read"]["granted"], 1);
    }

    #[test]
    fn a_connection_owns_what_it_wrote() {
        let (t, m) = (SlotTable::new(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        // The runner reconnects: connection 2 claims the same slot.
        t.claim(2, ONE_RUNNER, &[(0, 1)]).unwrap();
        t.set(2, raw(slot(0, 920000, "s-1", json!({"a.read": {}}))), &m).unwrap();
        // Connection 1 is stale: its words are refused, and its end takes nothing.
        assert_eq!(t.set(1, raw(slot(1, 920001, "s-2", json!({}))), &m).unwrap_err(), "stale connection");
        assert_eq!(t.clear(1, 0).unwrap_err(), "stale connection");
        assert_eq!(t.drop_conn(1), 0);
        assert!(granted(&t, 920000, "a.read").is_some());
        // A connection that never claimed has no say either.
        assert_eq!(t.set(3, raw(slot(1, 920001, "s-2", json!({}))), &m).unwrap_err(), "stale connection");
        // Connection 2's end is the runner's end: everything goes, and ends.
        let live = granted(&t, 920000, "a.read").unwrap().cancel.subscribe();
        assert_eq!(t.drop_conn(2), 1);
        assert!(*live.borrow());
        assert!(matches!(t.lookup(920000, "a.read"), Lookup::Nobody));
    }

    // ---- own capabilities (proposal 0013) ----

    fn own_table() -> SlotTable {
        SlotTable::with_own(own::Setting { allow_private: true, ..own::Setting::default() })
    }

    fn part(key: &str) -> Value {
        json!({
            "upstreams": { "search": { "kind": "http", "base": "http://127.0.0.1:8080", "auth": { "kind": "bearer" } } },
            "capabilities": { "own.search.query": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}" } },
            "keys": { "search": key },
        })
    }

    fn own_of(t: &SlotTable, uid: u32) -> Option<Arc<own::OwnSet>> {
        t.held_by(uid).and_then(|h| h.own)
    }

    /// A trusted client's slot (`own` is its own part, `null` to remove it): only a trusted
    /// client's is taken (`NG-66`).
    fn own_slot(n: u16, uid: u32, own: Value) -> Value {
        let mut v = slot(n, uid, "s-1", json!({"a.read": {}}));
        v["principal"]["trusted"] = json!(true);
        v["own"] = own;
        v
    }

    /// HS-206, `C`: a part that leaves `upstreams` or `capabilities` out and one that writes
    /// them `null` or `{}` are judged the same, so they are the same part: the set and its calls go on.
    #[test]
    fn equivalent_empty_part_fields_keep_the_same_set() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(own_slot(0, 920000, json!({"keys": {}}))), &m).unwrap();
        let before = own_of(&t, 920000).unwrap();
        t.set(1, raw(own_slot(0, 920000, json!({"upstreams": null, "capabilities": null, "keys": {}}))), &m).unwrap();
        assert!(Arc::ptr_eq(&before, &own_of(&t, 920000).unwrap()));
    }

    /// HS-206: each granted name's supplier is the field it came in, and a set that does not
    /// hold to that is refused whole, the slot and its calls as they were.
    #[test]
    fn supplier_is_explicit_and_refusal_preserves_the_slot() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        let mut v = own_slot(0, 920000, part("OWN-KEY-a1"));
        v["grants"] = json!({"a.read": {}});
        v["own_grants"] = json!(["own.search.query"]);
        t.set(1, raw(v.clone()), &m).unwrap();
        let held = granted(&t, 920000, "own.search.query").unwrap();
        let cancel = held.cancel.subscribe();
        let mut absent = v.clone();
        absent["own_grants"] = json!(["missing"]);
        assert_eq!(t.set(1, raw(absent), &m).unwrap_err(), "own: capability missing: not_allowed");
        assert!(Arc::ptr_eq(&held, &granted(&t, 920000, "own.search.query").unwrap()));
        assert!(!*cancel.borrow());
        let mut collision = v.clone();
        collision["grants"]["own.search.query"] = json!({});
        assert_eq!(t.set(1, raw(collision), &m).unwrap_err(), "grant own.search.query: bad_grant");
        let mut missing_part = v.clone();
        missing_part["own"] = Value::Null;
        missing_part["own_grants"] = json!(["a.read"]);
        assert_eq!(t.set(1, raw(missing_part), &m).unwrap_err(), "own: capability a.read: not_allowed");
        assert!(!*cancel.borrow());
        let mut no_field = v.clone();
        no_field.as_object_mut().unwrap().remove("own_grants");
        assert_eq!(t.set(1, serde_json::from_value::<RawSlot>(no_field).unwrap(), &m).unwrap_err(), OWN_GRANTS_MISSING);
        assert!(!*cancel.borrow(), "a line without the field changed nothing");
        let mut menu_only = v;
        menu_only["own"] = Value::Null;
        menu_only["own_grants"] = json!([]);
        t.set(1, raw(menu_only), &m).unwrap();
        assert!(*cancel.borrow());
        assert!(granted(&t, 920000, "a.read").is_some());
    }

    /// HS-206, the invariant, by every combination: for a name the menu has and one it does not,
    /// with a part on the line that has it or no part, sent in `own_grants`, in `grants`, in both
    /// or in neither. A set is taken exactly where each name is in the field of its supplier; a
    /// name taken is granted with that supplier, the part's if and only if it came in
    /// `own_grants`, and never with both.
    #[test]
    fn a_granted_name_has_the_supplier_of_its_field_in_every_combination() {
        let m = menu();
        for name in ["a.read", "own.search.query", "b.none"] {
            for part_has in [false, true] {
                for (in_own, in_menu) in [(false, false), (true, false), (false, true), (true, true)] {
                    let t = own_table();
                    t.claim(1, ONE_RUNNER, &[]).unwrap();
                    let mut p = part("OWN-KEY-a1");
                    if part_has {
                        let cap = p["capabilities"]["own.search.query"].clone();
                        p["capabilities"] = json!({ name: cap });
                    } else {
                        p["capabilities"] = json!({ "own.other": p["capabilities"]["own.search.query"].clone() });
                    }
                    let mut v = own_slot(0, 920000, if part_has || name == "b.none" { p } else { Value::Null });
                    v["grants"] = if in_menu { json!({ name: {} }) } else { json!({}) };
                    v["own_grants"] = if in_own { json!([name]) } else { json!([]) };
                    let what = format!("{name}: part has it {part_has}, own_grants {in_own}, grants {in_menu}");
                    let r = t.set(1, raw(v), &m);
                    let menu_has = m.contains_key(name);
                    let taken = match (in_own, in_menu) {
                        (false, false) => true,
                        (true, false) => part_has,
                        (false, true) => !part_has && menu_has,
                        (true, true) => false,
                    };
                    assert_eq!(r.is_ok(), taken, "{what}: {r:?}");
                    let held = t.held_by(920000).and_then(|h| h.grants.into_iter().find(|(n, _)| n == name).map(|(_, h)| h.supplier));
                    let want = match (taken, in_own, in_menu) {
                        (true, true, false) => Some(own::Supplier::Client),
                        (true, false, true) => Some(own::Supplier::Host),
                        _ => None,
                    };
                    assert_eq!(held, want, "{what}");
                }
            }
        }
    }

    /// HS-206: a change of `own_grants` that keeps a name granted keeps its calls, and one that
    /// moves it out ends them; a name moved from `own_grants` to `grants` (with the part gone)
    /// is another capability, whose grant is new, and the old one's calls end.
    #[test]
    fn a_change_of_own_grants_keeps_the_calls_of_what_stays_and_ends_the_rest() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        let mut p = part("OWN-KEY-a1");
        p["capabilities"]["own.other"] = p["capabilities"]["own.search.query"].clone();
        let mut v = own_slot(0, 920000, p.clone());
        v["own_grants"] = json!(["own.other", "own.search.query"]);
        t.set(1, raw(v.clone()), &m).unwrap();
        let (stays, goes) = (granted(&t, 920000, "own.search.query").unwrap(), granted(&t, 920000, "own.other").unwrap());
        let (stays_rx, goes_rx) = (stays.cancel.subscribe(), goes.cancel.subscribe());
        v["own_grants"] = json!(["own.search.query"]);
        t.set(1, raw(v), &m).unwrap();
        assert!(Arc::ptr_eq(&stays, &granted(&t, 920000, "own.search.query").unwrap()) && !*stays_rx.borrow(), "the one kept goes on");
        assert!(*goes_rx.borrow() && granted(&t, 920000, "own.other").is_none(), "the one moved out ends");
        // The same name, the menu's now: the part is gone, and the client's grant ends with it.
        let mut menu_now = own_slot(0, 920000, Value::Null);
        menu_now["grants"] = json!({"a.read": {}});
        t.set(1, raw(menu_now), &m).unwrap();
        assert!(*stays_rx.borrow());
        assert_eq!(granted(&t, 920000, "a.read").unwrap().supplier, own::Supplier::Host);
    }

    /// Proposal 0016, `R-90`: a capability of the part is held; `own_grants` grants it by its
    /// name (HS-206). Its calls go on while it stays granted and its part goes on, and end when
    /// it is ungranted or the part goes.
    #[test]
    fn an_own_capability_is_held_and_granted_only_where_the_grants_name_it() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        let name = "own.search.query";
        let with = |part: Value, grants: Value| {
            let mut s = own_slot(0, 920000, part);
            let mut grants = grants;
            if grants.get(name).is_some_and(|v| v == &json!({})) {
                grants.as_object_mut().unwrap().remove(name);
                s["own_grants"] = json!([name]);
            }
            s["grants"] = grants;
            raw(s)
        };
        t.set(1, with(part("k1"), json!({})), &m).unwrap();
        assert!(own_of(&t, 920000).is_some() && granted(&t, 920000, name).is_none(), "held, not granted");
        t.set(1, with(part("k1"), json!({name: {}})), &m).unwrap();
        let held = granted(&t, 920000, name).unwrap();
        let cancel = held.cancel.subscribe();
        // A change that keeps it, and new keys for the same definitions, keep its calls.
        t.set(1, with(part("k1"), json!({name: {}, "a.read": {}})), &m).unwrap();
        t.set(1, with(part("k2"), json!({name: {}})), &m).unwrap();
        assert!(Arc::ptr_eq(&held, &granted(&t, 920000, name).unwrap()) && !*cancel.borrow());
        // Any other value for it is refused, the set whole: nothing changes.
        assert_eq!(t.set(1, with(part("k2"), json!({name: {"scope": {}}})), &m).unwrap_err(), format!("grant {name}: bad_grant"));
        assert!(Arc::ptr_eq(&held, &granted(&t, 920000, name).unwrap()) && !*cancel.borrow());
        // Ungranted: its calls end, and the part stays.
        t.set(1, with(part("k2"), json!({})), &m).unwrap();
        assert!(*cancel.borrow() && granted(&t, 920000, name).is_none() && own_of(&t, 920000).is_some());
        // Granted again: a grant of its own, not the one that ended.
        t.set(1, with(part("k2"), json!({name: {}})), &m).unwrap();
        let again = granted(&t, 920000, name).unwrap();
        let cancel = again.cancel.subscribe();
        assert!(!Arc::ptr_eq(&held, &again) && !*cancel.borrow());
        // A part with other definitions: a new grant, and the old one's calls end.
        let mut other = part("k2");
        other["capabilities"][name]["path_template"] = json!("/other/{id}");
        t.set(1, with(other, json!({name: {}})), &m).unwrap();
        assert!(*cancel.borrow() && granted(&t, 920000, name).is_some());
        // The part removed: the grant goes with it.
        let cancel = granted(&t, 920000, name).unwrap().cancel.subscribe();
        t.set(1, with(Value::Null, json!({})), &m).unwrap();
        assert!(*cancel.borrow() && granted(&t, 920000, name).is_none());
        // With no part of that name, the name is the menu's: here, none.
        assert_eq!(t.set(1, raw(trusted_slot(true, json!({name: {}}))), &m).unwrap_err(), format!("grant {name}: unknown_capability"));
    }

    #[test]
    fn an_own_part_is_kept_replaced_and_removed_as_the_grants_are() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(own_slot(0, 920000, part("k1"))), &m).unwrap();
        let first = own_of(&t, 920000).unwrap();
        let cancel = first.lookup("own.search.query").unwrap().1.cancel.subscribe();
        // What the table holds of its own prints nothing of the definition, and neither does what it hands out for a call.
        assert_eq!(format!("{first:?} {first:#?}"), "OwnSet(..) OwnSet(..)");
        let (cap, _) = first.lookup("own.search.query").unwrap();
        assert_eq!(format!("{cap:?} {cap:#?}"), "OwnCapability(..) OwnCapability(..)");
        // An omitted part is refused without changing the held slot.
        let missing = serde_json::from_value(trusted_slot(true, json!({"a.read": {}}))).unwrap();
        assert_eq!(t.set(1, missing, &m).unwrap_err(), "a set names the slot's own part, or null");
        assert!(Arc::ptr_eq(&first, &own_of(&t, 920000).unwrap()));
        assert!(!*cancel.borrow());
        // An equal part keeps it too; changing keys preserves calls.
        t.set(1, raw(own_slot(0, 920000, part("k1"))), &m).unwrap();
        assert!(Arc::ptr_eq(&first, &own_of(&t, 920000).unwrap()));
        t.set(1, raw(own_slot(0, 920000, part("k2"))), &m).unwrap();
        let second = own_of(&t, 920000).unwrap();
        assert!(!Arc::ptr_eq(&first, &second) && !*cancel.borrow());
        let cancel = second.lookup("own.search.query").unwrap().1.cancel.subscribe();
        // `null` removes it and ends its calls; the grants are kept as they were.
        t.set(1, raw(own_slot(0, 920000, Value::Null)), &m).unwrap();
        assert!(own_of(&t, 920000).is_none() && *cancel.borrow());
        assert!(granted(&t, 920000, "a.read").is_some());
        // A part that does not pass refuses the whole set, grants included: nothing changes.
        let mut refused = own_slot(0, 920000, part("k3"));
        refused["grants"] = json!({"a.write": {}});
        refused["own"]["capabilities"]["own.search.query"]["upstream"] = json!("nowhere");
        let e = t.set(1, raw(refused), &m).unwrap_err();
        assert_eq!(e, "own: capability own.search.query: upstream");
        assert!(own_of(&t, 920000).is_none() && granted(&t, 920000, "a.write").is_none());
        // A claim keeps a slot whole, own part and all; a slot it does not name loses it, calls ended.
        t.set(1, raw(own_slot(0, 920000, part("k3"))), &m).unwrap();
        t.set(1, raw(own_slot(1, 920001, part("k4"))), &m).unwrap();
        let (kept, gone) = (own_of(&t, 920000).unwrap(), own_of(&t, 920001).unwrap());
        let cancel = gone.lookup("own.search.query").unwrap().1.cancel.subscribe();
        t.claim(2, ONE_RUNNER, &[(0, 1)]).unwrap();
        assert!(Arc::ptr_eq(&kept, &own_of(&t, 920000).unwrap()) && own_of(&t, 920001).is_none() && *cancel.borrow());
        // A clear, and a connection's end, end the rest.
        let cancel = kept.lookup("own.search.query").unwrap().1.cancel.subscribe();
        t.clear(2, 0).unwrap();
        assert!(own_of(&t, 920000).is_none() && *cancel.borrow());
        t.set(2, raw(own_slot(0, 920000, part("k3"))), &m).unwrap();
        let cancel = own_of(&t, 920000).unwrap().lookup("own.search.query").unwrap().1.cancel.subscribe();
        assert_eq!(t.drop_conn(2), 1);
        assert!(*cancel.borrow() && t.held_by(920000).is_none());
        // What a slot holds of its own prints nothing, and a refused part's error ends with its word.
        assert_eq!(format!("{:?}", raw(own_slot(0, 920000, part("k3"))).own), "Part(..)");
    }

    #[test]
    fn an_own_part_with_a_new_holder_is_not_kept() {
        let (t, m) = (own_table(), menu());
        t.claim(1, ONE_RUNNER, &[]).unwrap();
        t.set(1, raw(own_slot(0, 920000, part("k1"))), &m).unwrap();
        let first = own_of(&t, 920000).unwrap();
        let cancel = first.lookup("own.search.query").unwrap().1.cancel.subscribe();
        // Another session on the slot: a new holder, with nothing of the old one's own.
        let mut new = own_slot(0, 920000, Value::Null);
        new["principal"]["session"] = json!("s-2");
        t.set(1, raw(new), &m).unwrap();
        assert!(own_of(&t, 920000).is_none() && *cancel.borrow());

        // A sender that is not trusted (`NG-66`): the field is refused, the set with it, and
        // nothing changes.
        t.set(1, raw(own_slot(0, 920000, part("k2"))), &m).unwrap();
        let (kept, cancel) = (own_of(&t, 920000).unwrap(), own_of(&t, 920000).unwrap().lookup("own.search.query").unwrap().1.cancel.subscribe());
        let mut untrusted = own_slot(0, 920000, part("k3"));
        untrusted["principal"]["trusted"] = json!(false);
        untrusted["grants"] = json!({"a.write": {}});
        assert_eq!(t.set(1, raw(untrusted), &m).unwrap_err(), "own: part: untrusted");
        assert!(Arc::ptr_eq(&kept, &own_of(&t, 920000).unwrap()) && !*cancel.borrow() && granted(&t, 920000, "a.write").is_none());
    }
}
