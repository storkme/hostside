//! A trusted client's own capabilities (proposal 0013): HTTP, GitHub App and
//! Unix upstreams, HTTP, Git and backend capabilities that come with a
//! sandbox's registration, as the `own` part of its `set` on `register.sock`
//! (`crate::register`), each call made with a key of the client's own, and
//! resolved in **that sandbox's slot alone** (`H-57`).
//!
//! What is judged here is a closed set: a capability of the part may name an
//! upstream of the same part, and no other; its calls go to that upstream's
//! addresses under the host's own address list, by the menu's own rules for a
//! base, a route, its headers, its body rules and its ceiling. An upstream's
//! rules are judged by the one function the menu's load calls
//! (`config::check_http_upstream`), a route's by the menu's own check
//! (`config::check_capability`), so a definition is judged exactly as the menu
//! is, and a rule added to the menu's cannot miss an own one.
//! An own capability's name is any name the menu's rule allows (proposal 0016,
//! `R-86`), a menu capability's name included: in the sandbox whose part has
//! it, that name is the client's capability, and nothing of the menu's of that
//! name attaches to it (`R-88`). What tells the two apart is where a name was
//! found, its [`Supplier`], never its spelling.
//!
//! **Nothing of a definition is said back** (`H-60`): a refusal is
//! `own: <where>: <word>`, where the where is a name that passes the menu's
//! rule for it (and no name where it does not), and the word is one of
//! [`WORDS`]. No base, host, header name, path or key is in a refusal, an
//! error, a log line, a metric or a `Debug` line. The part is judged whole
//! before anything is touched: one that does not pass refuses the whole `set`,
//! grants included. Nor is anything of one in a `Debug` line by the way of
//! the menu's types, which print an operator's own configuration as it is:
//! what an [`OwnSet`] holds is behind [`OwnCapability`], [`OwnUpstreams`] and
//! [`OwnNet`], whose `Debug` say a fixed word each, and a [`config::Fault`]
//! is read for its word alone.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Duration;

use hyper::header::HeaderValue;
use serde_json::Value;

use crate::config::{self, Capability, Upstream};
use crate::net::{AppUp, Credential, HttpUp, Net};
use crate::github::AppKey;
use crate::outbound::{Base, Own, Resolver, Target};
use crate::scope;
use crate::table::Held;

/// Who supplied a capability a call or a count is of (proposal 0016, `R-87`): the host's menu,
/// or the sandbox's client, in its slot's own part. Records say it; nothing decides it by a
/// name's spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Supplier {
    Host,
    Client,
}

impl Supplier {
    /// The word records carry: `host` or `client`.
    pub fn word(self) -> &'static str {
        match self {
            Supplier::Host => "host",
            Supplier::Client => "client",
        }
    }
}

/// The most upstreams, and the most capabilities, one part may hold.
pub const MOST: usize = 8;

/// A key is one byte at least and this many at most, and a header's value.
pub const KEY_MAX: usize = 4096;

pub const NOT_A_PART: &str = "not_a_part";
pub const TOO_MANY: &str = "too_many";
pub const KIND: &str = "kind";
pub const UPSTREAM: &str = "upstream";
pub const NO_UPSTREAM: &str = "no_upstream";
pub const NO_KEY: &str = "no_key";
pub const KEY: &str = "key";
pub const PER_DAY: &str = "per_day";
pub const OVER_PER_MINUTE: &str = "over_per_minute";
pub const OVER_CONCURRENT: &str = "over_concurrent";
pub const OVER_BODY_MAX_BYTES: &str = "over_body_max_bytes";
pub const OVER_RESPONSE_MAX_BYTES: &str = "over_response_max_bytes";
pub const OVER_MAX_SECS: &str = "over_max_secs";

pub const NOT_ALLOWED: &str = "not_allowed";
pub const ADDRESS: &str = "address";
pub const BAD_DEFINITION: &str = "bad_definition";
pub const SOCKET: &str = "socket";
/// The sender is not a trusted client (`NG-66`, `H-62`): from any other, the field is refused.
pub const UNTRUSTED: &str = "untrusted";
/// A renewal's part whose upstreams or capabilities are not the ones the slot holds (proposal
/// 0016, `R-112`): its keys are not taken, so that a key never goes to a host its definition no
/// longer names.
pub const CHANGED: &str = "changed";

/// Every word a refusal of an own part ends with (docs/cap.md, *Own
/// capabilities*). A closed list: the runner's log may carry the gateway's
/// `error` whole, and a client reads it, so nothing a sender wrote is in it.
pub const WORDS: [&str; 19] = [ADDRESS, BAD_DEFINITION, CHANGED, KEY, KIND, NO_KEY, NO_UPSTREAM, NOT_A_PART, NOT_ALLOWED, OVER_BODY_MAX_BYTES, OVER_CONCURRENT, OVER_MAX_SECS, OVER_PER_MINUTE, OVER_RESPONSE_MAX_BYTES, PER_DAY, SOCKET, TOO_MANY, UNTRUSTED, UPSTREAM];

/// The keys an own upstream's definition, its `auth`, an own capability's and
/// its `ceiling` may hold. Other keys are [`NOT_ALLOWED`], including
/// `allow_private`, `ca_file` and host file paths. `per_day` has its own
/// refusal word ([`PER_DAY`]); no own capability has a daily limit.
const UPSTREAM_KEYS: [&str; 4] = ["kind", "base", "auth", "timeout_secs"];
const UNIX_KEYS: [&str; 3] = ["kind", "socket", "timeout_secs"];
const APP_KEYS: [&str; 6] = ["kind", "app_id", "installations", "api_base", "git_base", "timeout_secs"];
const APP_KEY_MAX: usize = 8192;
const AUTH_KEYS: [&str; 2] = ["kind", "header"];
const CAPABILITY_KEYS: [&str; 12] = ["kind", "description", "upstream", "methods", "path_template", "allow_headers", "allow_query_keys", "ceiling", "body_keys", "no_mentions", "body_values", "body_require"];
const API_KEYS: [&str; 9] = ["kind", "description", "upstream", "methods", "allow_prefixes", "allow_query", "allow_query_keys", "allow_headers", "ceiling"];
const BACKEND_KEYS: [&str; 8] = ["kind", "description", "upstream", "methods", "allow_prefixes", "allow_query", "allow_query_keys", "ceiling"];
const FETCH_KEYS: [&str; 6] = ["kind", "description", "upstream", "permissions", "repos", "ceiling"];
const PUSH_KEYS: [&str; 12] = ["kind", "description", "upstream", "permissions", "repos", "branch_prefix", "allow_tags", "tag_prefix", "allow_delete", "allow_update_existing", "protected_refs", "ceiling"];
const CEILING_KEYS: [&str; 6] = ["per_minute", "concurrent", "body_max_bytes", "pack_max_bytes", "response_max_bytes", "max_secs"];

/// Why a part was refused: `own: <where>: <word>`, as the runner's `set` is
/// answered. Nothing of the definition is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(String);

impl Refused {
    /// A refusal of the part as a whole, by one of [`WORDS`].
    pub(crate) fn part(word: &str) -> Refused {
        debug_assert!(WORDS.contains(&word));
        Refused(format!("own: part: {word}"))
    }

    /// A definition's, naming it where its name passes the menu's rule, and
    /// naming nothing where it does not: a sender's string is never echoed
    /// as it came, and the literal `(name)` stands in its place.
    pub(crate) fn of(kind: &str, name: &str, plain: bool, word: &str) -> Refused {
        debug_assert!(WORDS.contains(&word));
        if plain {
            Refused(format!("own: {kind} {name}: {word}"))
        } else {
            Refused(format!("own: {kind} (name): {word}"))
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the gateway needs to judge and reach own parts: the host's own
/// addresses, which the menu's upstreams are held to too; the operator's
/// `[own] allow_private`; and a lookup seam for tests.
#[derive(Clone)]
pub struct Setting {
    /// This host's own addresses, which no own upstream's name may resolve to:
    /// the menu's own list, shared and refreshed with it.
    pub addrs: Arc<Own>,
    /// `[own] allow_private`: an own upstream may be plain `http`, and on this
    /// host or its network. Off, it is `https`, to a name, at public addresses
    /// only, as a menu's upstream is without `allow_private`.
    pub allow_private: bool,
    pub ceiling: config::OwnCeiling,
    /// Operator's root for per-client socket directories.
    pub sockets: Option<PathBuf>,
    /// A seam for tests, as `Target::with_resolver`: the addresses an own
    /// upstream's name resolves to come from here, and nothing else changes.
    pub resolver: Option<Resolver>,
    /// UID excluded from owning a client directory; defaults to the gateway UID.
    pub gateway_uid: u32,
}

impl Default for Setting {
    /// Nothing private, and the system's own answers.
    fn default() -> Setting {
        Setting { addrs: Arc::new(Own::fixed(Vec::new())), allow_private: false, ceiling: config::OwnCeiling::default(), sockets: None, resolver: None, gateway_uid: config::euid() }
    }
}

impl fmt::Debug for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Setting(..)")
    }
}

/// One own capability's definition, in the menu's shape ([`Capability`]: what
/// the shared call path judges by, and `GET /_grants` shows), behind a `Debug`
/// that says nothing of it. The menu's own `Debug` of a `Capability` prints its
/// upstream's name, its path template, its allowed headers and the rest: the
/// operator's own configuration, which may be printed as it is. An own one is a
/// client's (`H-60`), so it is held here, and [`OwnSet::lookup`] hands this
/// out: a caller that needs the menu's type derefs it at the point of use, and
/// never stores or formats it.
pub struct OwnCapability(Capability);

impl OwnCapability {
    fn new(cap: Capability) -> OwnCapability {
        OwnCapability(cap)
    }
}

impl Deref for OwnCapability {
    type Target = Capability;

    fn deref(&self) -> &Capability {
        &self.0
    }
}

impl fmt::Debug for OwnCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnCapability(..)")
    }
}

/// The part's upstreams in the menu's shape ([`Upstream`]): what `plan::plan`
/// is given beside the net (an `http_route` reads its upstream from the net
/// alone). Behind a `Debug` that says nothing of them, as an `Upstream`'s own
/// prints its base, which is a client's here. It derefs to the map where the
/// shared call path takes it, at the point of use.
pub struct OwnUpstreams(BTreeMap<String, Upstream>);

impl Deref for OwnUpstreams {
    type Target = BTreeMap<String, Upstream>;

    fn deref(&self) -> &BTreeMap<String, Upstream> {
        &self.0
    }
}

impl fmt::Debug for OwnUpstreams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnUpstreams(..)")
    }
}

/// The net of one slot's own set: its upstreams alone ([`Net`]), each
/// carrying its targets and credentials, including App keys and its own
/// token cache. Behind a `Debug` that says nothing of them. It derefs to the net where
/// the shared call path takes it, at the point of use; what a net holds of the
/// menu's types prints nothing of a base or a host either (a `Target`'s
/// `Debug` says its two switches alone, and nothing else in a net implements
/// `Debug`).
pub struct OwnNet(Net);

impl Deref for OwnNet {
    type Target = Net;

    fn deref(&self) -> &Net {
        &self.0
    }
}

impl fmt::Debug for OwnNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnNet(..)")
    }
}

/// The first rule a definition broke, as its word alone: a [`config::Fault`]'s
/// message quotes a definition (the operator's own text, said by
/// `--check-config`), and an own part's is a client's (`H-60`). A fault is
/// read here, for its word, and leaves this module never.
fn first_word(faults: &[config::Fault]) -> Option<&'static str> {
    faults.first().map(|f| f.word)
}

/// An own upstream's credential: where its key goes.
enum OwnAuth {
    Bearer,
    Header(String),
}

impl OwnAuth {
    /// The header a caller may not send on because the key goes there: none
    /// for a bearer, whose header no caller's ever is.
    fn header(&self) -> Option<&str> {
        match self {
            OwnAuth::Bearer => None,
            OwnAuth::Header(h) => Some(h),
        }
    }

    fn credential(&self, key: &str) -> Result<Credential, String> {
        match self {
            OwnAuth::Bearer => Credential::bearer_value(key),
            OwnAuth::Header(h) => Credential::header_value(h, key),
        }
    }
}

/// One own upstream, judged: an HTTP menu shape or a path-free App record.
struct JudgedUpstream {
    target: Option<Target>,
    timeout: Duration,
    auth: Option<OwnAuth>,
    menu: Option<Upstream>,
    app: Option<OwnApp>,
}

/// An own App has no file path or per-upstream address-rule switch.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnApp {
    app_id: u64,
    installations: BTreeMap<String, u64>,
    #[serde(default = "config::github_api")]
    api_base: String,
    #[serde(default = "config::github_git")]
    git_base: String,
    #[serde(default = "own_timeout")]
    timeout_secs: u64,
}

fn own_timeout() -> u64 { 60 }

/// One slot's own set, as it stands: what was built of its part. Its calls go
/// by its own [`Net`], with the key sent for each upstream; nothing of the
/// menu's is reached through it, and nothing of it is in the menu. What it
/// holds in the menu's types is behind wrappers whose `Debug` say nothing
/// (`H-60`): [`OwnCapability`], [`OwnUpstreams`] and [`OwnNet`].
pub struct OwnSet {
    /// Upstreams in the menu's shape. Unix sockets are names here, resolved
    /// against this slot's directory before the call goes out.
    pub(crate) upstreams: OwnUpstreams,
    /// The net its calls go by.
    pub(crate) net: OwnNet,
    /// Validated at registration; its owner is deliberately not cached.
    pub(crate) socket_dir: Option<(PathBuf, u32)>,
    caps: BTreeMap<String, (OwnCapability, Arc<Held>)>,
}

impl OwnSet {
    /// The capability's definition and its grant, where the set holds it. The
    /// definition is behind [`OwnCapability`]: a caller that needs the menu's
    /// [`Capability`] derefs it where it is taken (the shared call path,
    /// `GET /_grants`), and never stores or formats it.
    pub fn lookup(&self, name: &str) -> Option<(&OwnCapability, &Arc<Held>)> {
        self.caps.get(name).map(|(c, h)| (c, h))
    }

    /// Every call under the set ends: its part went, or was replaced.
    pub fn end(&self) {
        for (_, held) in self.caps.values() {
            held.cancel.fire();
        }
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }

    /// The set's capabilities, by name.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.caps.keys().map(String::as_str)
    }

    /// Each capability with its definition and its grant (the tests' view of a set: `GET
    /// /_grants` shows a capability by its grant, `serve.rs`).
    #[cfg(test)]
    pub(crate) fn caps(&self) -> impl Iterator<Item = (&str, &(OwnCapability, Arc<Held>))> {
        self.caps.iter().map(|(n, c)| (n.as_str(), c))
    }
}

impl fmt::Debug for OwnSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnSet(..)")
    }
}

/// A slot's own part as the table keeps it: what was sent, to tell the same
/// part from another, and what was built of it.
#[derive(Clone)]
pub struct Kept {
    raw: Value,
    pub set: Arc<OwnSet>,
}

impl Kept {
    pub fn new(raw: Value, set: Arc<OwnSet>) -> Kept {
        let mut raw = raw;
        if let Some(obj) = raw.as_object_mut() {
            for key in ["upstreams", "capabilities", "keys"] {
                if obj.get(key).is_some_and(|value| value.is_null() || value.as_object().is_some_and(|map| map.is_empty())) {
                    obj.remove(key);
                }
            }
        }
        Kept { raw, set }
    }

    /// Whether `other` is the part this kept, as it was judged: then this one is
    /// kept in its place, and its calls go on.
    pub fn same_part(&self, other: &Kept) -> bool {
        self.raw == other.raw
    }

    pub fn same_definitions(&self, other: &Kept) -> bool {
        self.raw.get("upstreams") == other.raw.get("upstreams")
            && self.raw.get("capabilities") == other.raw.get("capabilities")
    }

    /// A renewal's part against the one this kept (`R-112`): `Ok` where its upstreams and
    /// capabilities are these, exactly; else the refusal, naming the first upstream (by name)
    /// and then the first capability that differs, is missing, or is new.
    pub fn renewal_of(&self, other: &Kept) -> Result<(), Refused> {
        let empty = serde_json::Map::new();
        let table = |k: &Kept, t: &str| k.raw.get(t).and_then(Value::as_object).unwrap_or(&empty).clone();
        for (kind, t, plain) in [("upstream", "upstreams", config::valid_plain_name as fn(&str) -> bool), ("capability", "capabilities", config::valid_cap_name)] {
            let (old, new) = (table(self, t), table(other, t));
            let names: std::collections::BTreeSet<String> = old.keys().chain(new.keys()).cloned().collect();
            let first = names.into_iter().find(|n| old.get(n) != new.get(n));
            if let Some(name) = first {
                return Err(Refused::of(kind, &name, plain(&name), CHANGED));
            }
        }
        Ok(())
    }

    pub fn carry_calls_from(&mut self, old: &Kept) {
        let set = Arc::get_mut(&mut self.set).expect("new own set is unshared");
        for (name, (_, held)) in &mut set.caps {
            *held = Arc::clone(&old.set.caps[name].1);
        }
    }
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Kept(..)")
    }
}

/// Judges a part whole, and builds what its calls need. Nothing is touched
/// before every rule has passed: an `Err` leaves nothing behind, not a target,
/// not a key.
pub fn judge(part: &Value, setting: &Setting) -> Result<Arc<OwnSet>, Refused> {
    let Some(obj) = part.as_object() else { return Err(Refused::part(NOT_A_PART)) };
    if obj.keys().any(|k| !matches!(k.as_str(), "upstreams" | "capabilities" | "keys")) {
        return Err(Refused::part(NOT_A_PART));
    }
    let empty = serde_json::Map::new();
    let list = |key: &str| -> Result<&serde_json::Map<String, Value>, Refused> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(&empty),
            Some(Value::Object(m)) => Ok(m),
            Some(_) => Err(Refused::part(NOT_A_PART)),
        }
    };
    let upstreams = list("upstreams")?;
    let capabilities = list("capabilities")?;
    let keys = list("keys")?;
    if upstreams.len() > MOST || capabilities.len() > MOST {
        return Err(Refused::part(TOO_MANY));
    }

    // Upstreams: each as the menu judges one, by the menu's own check.
    let mut ups: BTreeMap<String, JudgedUpstream> = BTreeMap::new();
    for (name, def) in upstreams {
        ups.insert(name.clone(), judge_upstream(name, def, setting)?);
    }
    // The part is a closed set: a capability's upstream is one of the part's,
    // so the menu it is checked against is the part's upstreams alone.
    let menu: BTreeMap<String, Upstream> = ups.iter().filter_map(|(name, up)| up.menu.as_ref().map(|u| (name.clone(), u.clone()))).collect();
    let mut caps = BTreeMap::new();
    for (name, def) in capabilities {
        caps.insert(name.clone(), judge_capability(name, def, &ups, setting.ceiling)?);
    }
    // Keys: one for each upstream that sends one, and for no other. A key for an upstream the part
    // does not name is `no_upstream`; one for an upstream that has no `auth` is `key`, as no key
    // is sent for it and none belongs: it is not dropped, the part is refused.
    let mut creds: BTreeMap<String, Credential> = BTreeMap::new();
    let mut app_keys: BTreeMap<String, AppKey> = BTreeMap::new();
    for (name, key) in keys {
        let plain = config::valid_plain_name(name);
        if !plain {
            return Err(Refused::of("key", "", false, BAD_DEFINITION));
        }
        let Some(up) = ups.get(name) else { return Err(Refused::of("key", name, true, NO_UPSTREAM)) };
        if up.app.is_some() {
            let pem = key.as_str().filter(|k| (1..=APP_KEY_MAX).contains(&k.len())).ok_or_else(|| Refused::of("key", name, true, KEY))?;
            let parsed = AppKey::from_pem(pem.as_bytes()).map_err(|_| Refused::of("key", name, true, KEY))?;
            app_keys.insert(name.clone(), parsed);
            continue;
        }
        let Some(auth) = &up.auth else { return Err(Refused::of("key", name, true, KEY)) };
        let Some(key) = key.as_str().filter(|k| (1..=KEY_MAX).contains(&k.len()) && HeaderValue::from_str(k).is_ok()) else {
            return Err(Refused::of("key", name, true, KEY));
        };
        creds.insert(name.clone(), auth.credential(key).map_err(|_| Refused::of("key", name, true, KEY))?);
    }
    for (name, up) in &ups {
        if (up.auth.is_some() && !creds.contains_key(name)) || (up.app.is_some() && !app_keys.contains_key(name)) {
            return Err(Refused::of("upstream", name, true, NO_KEY));
        }
    }

    // Built: the net of the part's upstreams alone, on the host's own address list.
    let mut http = BTreeMap::new();
    let mut apps = BTreeMap::new();
    for (name, JudgedUpstream { target, timeout, auth: _, menu: _, app }) in ups {
        if let Some(target) = target {
            http.insert(name.clone(), Arc::new(HttpUp::own(&name, target, timeout, creds.remove(&name))));
        } else if let Some(OwnApp { app_id, installations, api_base, git_base, timeout_secs }) = app {
            let target = |base: &str| -> Result<Target, Refused> {
                let base = Base::parse(base).map_err(|_| Refused::of("upstream", &name, true, BAD_DEFINITION))?;
                let target = Target::new(base, setting.allow_private, None).map_err(|_| Refused::of("upstream", &name, true, BAD_DEFINITION))?;
                Ok(match setting.resolver.clone() { Some(resolver) => target.with_resolver(resolver), None => target })
            };
            let api = target(&api_base)?;
            let git = target(&git_base)?;
            let key = app_keys.remove(&name).expect("app key was checked");
            apps.insert(name.clone(), Arc::new(AppUp::own(name, app_id, api, git, installations, Duration::from_secs(timeout_secs), key)));
        }
    }
    Ok(Arc::new(OwnSet { upstreams: OwnUpstreams(menu), net: OwnNet(Net::with_own(http, apps, Arc::clone(&setting.addrs))), socket_dir: None, caps }))
}

/// Judge a registration using the slot principal, including the operator's
/// per-client directory. Only the directory, never its current owner, is kept.
pub(crate) fn judge_for_client(part: &Value, setting: &Setting, client: &str) -> Result<Arc<OwnSet>, Refused> {
    let mut set = judge(part, setting)?;
    let unix = set.upstreams.iter().find(|(_, up)| matches!(up, Upstream::Unix { .. })).map(|(name, _)| name.clone());
    if let Some(name) = unix {
        let no = || Refused::of("upstream", &name, true, SOCKET);
        if client.is_empty() || matches!(client, "." | "..") || client.contains('/') || client.contains('\0') {
            return Err(no());
        }
        let dir = setting.sockets.as_ref().ok_or_else(no)?.join(client);
        open_client_dir(&dir, setting.gateway_uid).map_err(|_| no())?;
        Arc::get_mut(&mut set).expect("new own set has one owner").socket_dir = Some((dir, setting.gateway_uid));
    }
    Ok(set)
}

pub(crate) fn allowed_client_owner(owner: u32, gateway_uid: u32) -> bool {
    owner != 0 && owner != gateway_uid
}

pub(crate) fn open_client_dir(dir: &Path, gateway_uid: u32) -> Result<std::fs::File, ()> {
    let root_path = dir.parent().ok_or(())?;
    let name = dir.file_name().ok_or(())?;
    let root = config::open_own_root(root_path, config::euid()).map_err(|_| ())?;
    let fd = rustix::fs::openat(&root, name, rustix::fs::OFlags::from_bits_retain(config::PIN_DIR as _) | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty()).map_err(|_| ())?;
    let file = std::fs::File::from(fd);
    if !allowed_client_owner(file.metadata().map_err(|_| ())?.uid(), gateway_uid) { return Err(()); }
    Ok(file)
}

/// One own upstream: an `http` one, with nothing the operator alone may set,
/// and by the menu's own check of an `http` upstream ([`config::check_http_upstream`],
/// the one function the menu's load goes through too): its name, its base, its
/// timeout and its credential's header.
fn judge_upstream(name: &str, def: &Value, setting: &Setting) -> Result<JudgedUpstream, Refused> {
    let plain = config::valid_plain_name(name);
    let no = |word: &str| Refused::of("upstream", name, plain, word);
    let Some(def) = def.as_object() else { return Err(no(NOT_A_PART)) };
    if def.get("kind").and_then(Value::as_str) == Some("unix") {
        if def.keys().any(|k| !UNIX_KEYS.contains(&k.as_str())) { return Err(no(NOT_ALLOWED)); }
        let socket = def.get("socket").and_then(Value::as_str).ok_or_else(|| no(BAD_DEFINITION))?;
        if !plain_socket_name(socket) || !plain { return Err(no(BAD_DEFINITION)); }
        let timeout_secs = match def.get("timeout_secs") {
            None => 60,
            Some(v) => v.as_u64().ok_or_else(|| no(BAD_DEFINITION))?,
        };
        if !(1..=300).contains(&timeout_secs) { return Err(no(BAD_DEFINITION)); }
        let menu = Upstream::Unix { socket: socket.into(), timeout_secs };
        return Ok(JudgedUpstream { target: None, timeout: Duration::from_secs(timeout_secs), auth: None, menu: Some(menu), app: None });
    }
    if def.get("kind").and_then(Value::as_str) == Some("github_app") {
        if def.keys().any(|k| !APP_KEYS.contains(&k.as_str())) { return Err(no(NOT_ALLOWED)); }
        let mut value = def.clone();
        value.remove("kind");
        let app: OwnApp = serde_json::from_value(Value::Object(value)).map_err(|_| no(BAD_DEFINITION))?;
        let mut faults = Vec::new();
        config::check_github_app_upstream(&mut faults, name, config::GithubAppUpstream {
            app_id: app.app_id, installations: &app.installations, api_base: &app.api_base,
            git_base: &app.git_base, timeout_secs: app.timeout_secs, allow_private: setting.allow_private,
            private_key_file: None, ca_file: None,
        });
        if let Some(word) = first_word(&faults) { return Err(no(word)); }
        return Ok(JudgedUpstream { target: None, timeout: Duration::from_secs(app.timeout_secs), auth: None, menu: None, app: Some(app) });
    }
    if def.keys().any(|k| !UPSTREAM_KEYS.contains(&k.as_str())) {
        return Err(no(NOT_ALLOWED));
    }
    if def.get("kind").and_then(Value::as_str) != Some("http") {
        return Err(no(KIND));
    }
    let Some(base) = def.get("base").and_then(Value::as_str) else { return Err(no(BAD_DEFINITION)) };
    // The credential's shape, the client's to give: a bearer, or a header of its own naming. The
    // header's rule is the menu's, judged below with the rest.
    let auth = match def.get("auth") {
        None | Some(Value::Null) => None,
        Some(a) => {
            let Some(a) = a.as_object() else { return Err(no(NOT_A_PART)) };
            if a.keys().any(|k| !AUTH_KEYS.contains(&k.as_str())) {
                return Err(no(NOT_ALLOWED));
            }
            match (a.get("kind").and_then(Value::as_str), a.get("header")) {
                (Some("bearer"), None | Some(Value::Null)) => Some(OwnAuth::Bearer),
                (Some("header"), Some(Value::String(h))) => Some(OwnAuth::Header(h.to_ascii_lowercase())),
                _ => return Err(no(BAD_DEFINITION)),
            }
        }
    };
    let timeout_secs = match def.get("timeout_secs") {
        None | Some(Value::Null) => 60,
        Some(v) => v.as_u64().ok_or_else(|| no(BAD_DEFINITION))?,
    };
    // The menu's own check, by the one function its load calls: nothing of an own upstream's
    // rules is judged anywhere else, so a rule the menu gains, this gains. The menu's messages
    // are the operator's; here the word alone is taken, and the fault is kept nowhere.
    let mut faults = Vec::new();
    config::check_http_upstream(
        &mut faults,
        name,
        "",
        config::HttpUpstream {
            base,
            timeout_secs,
            allow_private: setting.allow_private,
            credential_header: auth.as_ref().and_then(OwnAuth::header),
            credential_file: None,
        },
    );
    if let Some(word) = first_word(&faults) {
        return Err(no(word));
    }
    let menu = Upstream::Http { base: base.to_string(), auth: None, timeout_secs, allow_private: setting.allow_private, ca_file: None, user_agent: None };
    let base = Base::parse(base).map_err(|_| no(BAD_DEFINITION))?;
    let target = Target::new(base, setting.allow_private, None).map_err(|_| no(BAD_DEFINITION))?;
    let target = match setting.resolver.clone() {
        Some(resolver) => target.with_resolver(resolver),
        None => target,
    };
    Ok(JudgedUpstream { target: Some(target), timeout: Duration::from_secs(timeout_secs), auth, menu: Some(menu), app: None })
}

fn plain_socket_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// One own capability, named by the menu's rule for a name (`R-86`), by the menu's
/// own check against the part's upstreams; its grant is its ceiling's (the kind's OWN
/// default where the part leaves a key out, [`config::CapKind::default_own_ceiling`]),
/// with no scope, and no day. Its definition is kept behind [`OwnCapability`].
fn judge_capability(name: &str, def: &Value, ups: &BTreeMap<String, JudgedUpstream>, host: config::OwnCeiling) -> Result<(OwnCapability, Arc<Held>), Refused> {
    let plain = config::valid_cap_name(name);
    let no = |word: &str| Refused::of("capability", name, plain, word);
    if !plain {
        return Err(no(BAD_DEFINITION));
    }
    let Some(def) = def.as_object() else { return Err(no(NOT_A_PART)) };
    let keys: &[&str] = match def.get("kind").and_then(Value::as_str) {
        Some("http_route") => &CAPABILITY_KEYS,
        Some("http_api") => &API_KEYS,
        Some("backend") => &BACKEND_KEYS,
        Some("git_fetch") => &FETCH_KEYS,
        Some("git_push") => &PUSH_KEYS,
        _ => return Err(no(KIND)),
    };
    if def.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err(no(NOT_ALLOWED));
    }
    match def.get("ceiling") {
        None | Some(Value::Null) => {}
        Some(c) => {
            let Some(c) = c.as_object() else { return Err(no(NOT_A_PART)) };
            if c.contains_key("per_day") {
                return Err(no(PER_DAY));
            }
            if c.keys().any(|k| !CEILING_KEYS.contains(&k.as_str()) || (k == "pack_max_bytes" && def.get("kind").and_then(Value::as_str) != Some("git_push"))) {
                return Err(no(NOT_ALLOWED));
            }
        }
    }
    // Inspect written numbers before deserializing into narrower menu types, so even
    // a large concurrent value is refused as over the host's limit.
    let max = host.resolve(config::CapKind::HttpApi);
    if let Some(written) = def.get("ceiling").and_then(Value::as_object) {
        let checks = [
            (written.get("per_minute"), max.per_minute, OVER_PER_MINUTE),
            (written.get("concurrent"), Some(u64::from(max.concurrent)), OVER_CONCURRENT),
            (written.get("body_max_bytes").or_else(|| written.get("pack_max_bytes")), Some(max.body_max_bytes), OVER_BODY_MAX_BYTES),
            (written.get("response_max_bytes"), Some(max.response_max_bytes), OVER_RESPONSE_MAX_BYTES),
            (written.get("max_secs"), Some(max.max_secs), OVER_MAX_SECS),
        ];
        for (asked, limit, word) in checks {
            if let (Some(asked), Some(limit)) = (asked.and_then(Value::as_u64), limit) {
                if asked > limit {
                    tracing::warn!(key = word.trim_start_matches("over_"), asked, limit, "own capability exceeds host ceiling");
                    return Err(no(word));
                }
            }
        }
    }
    // The rest is the menu's reading of the capability, and the menu's rules for it: a fault's
    // message may quote the definition, so the word alone is taken, and the fault kept nowhere.
    let cap: Capability = serde_json::from_value(Value::Object(def.clone())).map_err(|_| no(BAD_DEFINITION))?;
    let (resolved, sources) = cap.ceiling_spec().resolve_own_on(cap.kind(), host);
    let up = ups.get(cap.upstream());
    if let Some(up) = up {
        let is_unix = matches!(up.menu, Some(Upstream::Unix { .. }));
        if matches!(cap, Capability::Backend { .. }) != is_unix {
            return Err(no(KIND));
        }
        let is_git = matches!(cap, Capability::GitFetch { .. } | Capability::GitPush { .. });
        if is_git != up.app.is_some() {
            return Err(no(KIND));
        }
    }
    let check_up = up.map(|up| match &up.app {
        Some(app) => config::CapabilityUpstream::GithubApp(&app.installations),
        None if matches!(up.menu, Some(Upstream::Unix { .. })) => config::CapabilityUpstream::Unix,
        None => config::CapabilityUpstream::Http(None),
    });
    let faults = config::check_capability_on(name, &cap, check_up);
    if let Some(word) = first_word(&faults) {
        return Err(Refused::of("capability", name, plain, word));
    }
    if matches!(cap, Capability::Backend { .. }) {
        let mut grant = resolved.judge_day(&Value::Object(Default::default()), None).map_err(|_| no(BAD_DEFINITION))?;
        grant.sources = sources;
        return Ok((OwnCapability::new(cap), Held::own(grant)));
    }
    if let Capability::GitFetch { upstream, repos, .. } | Capability::GitPush { upstream, repos, .. } = &cap {
        let Some(app) = ups.get(upstream).and_then(|up| up.app.as_ref()) else { return Err(no(KIND)) };
        let installations = &app.installations;
        // A missing repos ceiling means every installed owner, including when there are more
        // owners than a single menu grant's list can carry. Each pattern has already been
        // checked against the installations by the menu's validation above.
        let patterns = repos.clone().unwrap_or_else(|| installations.keys().map(|owner| format!("{owner}/*")).collect());
        let repos = scope::RepoSet(patterns.iter().map(|p| scope::RepoPat::parse(p).expect("validated repository pattern")).collect());
        let mut grant = resolved.judge_day(&Value::Object(Default::default()), None).map_err(|_| no(BAD_DEFINITION))?;
        grant.scope = serde_json::json!({"repos": patterns});
        grant.rules = scope::Rules::Git { repos, push: cap.push_policy() };
        grant.sources = sources;
        return Ok((OwnCapability::new(cap), Held::own(grant)));
    }
    let (allow_headers, upstream, names) = match &cap {
        Capability::HttpRoute { allow_headers, path_template, upstream, .. } => (allow_headers, upstream, crate::route::Template::parse(path_template).map(|t| t.placeholders()).unwrap_or_default()),
        Capability::HttpApi { allow_headers, upstream, .. } => (allow_headers, upstream, Vec::new()),
        _ => return Err(no(KIND)),
    };
    // The header its upstream's key goes in is not one a caller may send on.
    let credential = ups.get(upstream).and_then(|up| up.auth.as_ref()).and_then(OwnAuth::header);
    let mut faults = Vec::new();
    config::check_header_not_credential(&mut faults, "", allow_headers, credential);
    if let Some(word) = first_word(&faults) {
        return Err(no(word));
    }
    // Its grant: the ceiling's, with no scope to hold and no unit of a day.
    let mut grant = resolved.judge_day(&Value::Object(Default::default()), None).map_err(|_| no(BAD_DEFINITION))?;
    grant.sources = sources;
    grant.rules = scope::route_rules(&grant.scope, &names, false, None, None).map_err(|_| no(BAD_DEFINITION))?;
    Ok((OwnCapability::new(cap), Held::own(grant)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_limits_over_host_are_refused_in_key_order() {
        let setting = Setting { ceiling: config::OwnCeiling { per_minute: Some(3), concurrent: Some(2), body_max_bytes: Some(10), response_max_bytes: Some(20), max_secs: Some(30) }, ..Setting::default() };
        let mut part = json!({"upstreams":{"tool":{"kind":"unix","socket":"notes.sock"}}, "capabilities":{"notes":{"kind":"backend","upstream":"tool","methods":["GET"],"allow_prefixes":["/"]}}});
        for (key, value, word) in [("per_minute", 4, OVER_PER_MINUTE), ("concurrent", 3, OVER_CONCURRENT), ("body_max_bytes", 11, OVER_BODY_MAX_BYTES), ("response_max_bytes", 21, OVER_RESPONSE_MAX_BYTES), ("max_secs", 31, OVER_MAX_SECS)] {
            part["capabilities"]["notes"]["ceiling"] = json!({key: value});
            assert_eq!(refused(&part, &setting), format!("own: capability notes: {word}"));
        }
        part["capabilities"]["notes"]["ceiling"] = json!({"per_minute": 4, "concurrent": 3});
        assert_eq!(refused(&part, &setting), "own: capability notes: over_per_minute");
    }

    #[test]
    fn client_directory_owner_excludes_root_and_gateway() {
        assert!(!allowed_client_owner(0, 1000));
        assert!(!allowed_client_owner(1000, 1000));
        assert!(allowed_client_owner(1001, 1000));
    }
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn unix_and_backend_definitions_are_closed_and_use_menu_rules() {
        let part = json!({"upstreams":{"tool":{"kind":"unix","socket":"notes.sock"}},
            "capabilities":{"notes":{"kind":"backend","upstream":"tool","methods":["GET"],"allow_prefixes":["/"]}}});
        let setting = Setting::default();
        assert!(judge(&part, &setting).is_ok());
        for socket in ["", ".", "..", ".hidden", "a/b", "a\\b", "x y", &"a".repeat(65)] {
            let mut bad = part.clone(); bad["upstreams"]["tool"]["socket"] = json!(socket);
            assert_eq!(refused(&bad, &setting), "own: upstream tool: bad_definition", "{socket}");
        }
        for timeout in [json!(0), json!(301), json!(null), json!("1")] {
            let mut bad = part.clone(); bad["upstreams"]["tool"]["timeout_secs"] = timeout;
            assert_eq!(refused(&bad, &setting), "own: upstream tool: bad_definition");
        }
        let mut bad = part.clone(); bad["upstreams"]["tool"]["auth"] = json!({});
        assert_eq!(refused(&bad, &setting), "own: upstream tool: not_allowed");
        let mut bad = part.clone(); bad["keys"] = json!({"tool":"secret"});
        assert_eq!(refused(&bad, &setting), "own: key tool: key");
        let mut bad = part.clone(); bad["capabilities"]["notes"]["ceiling"] = json!({"per_day":1});
        assert_eq!(refused(&bad, &setting), "own: capability notes: per_day");
        let mut bad = part.clone(); bad["capabilities"]["notes"]["allow_headers"] = json!([]);
        assert_eq!(refused(&bad, &setting), "own: capability notes: not_allowed");
        let mut bad = part.clone(); bad["capabilities"]["notes"]["methods"] = json!(["BOGUS"]);
        assert_eq!(refused(&bad, &setting), "own: capability notes: bad_definition");
        for kind in ["http_api", "http_route", "git_fetch", "git_push"] {
            let mut bad = part.clone();
            bad["capabilities"]["notes"] = match kind {
                "http_api" => json!({"kind":kind,"upstream":"tool","methods":["GET"],"allow_prefixes":["/"]}),
                "http_route" => json!({"kind":kind,"upstream":"tool","methods":["GET"],"path_template":"/"}),
                "git_fetch" => json!({"kind":kind,"upstream":"tool","permissions":{"contents":"read"}}),
                _ => json!({"kind":kind,"upstream":"tool","permissions":{"contents":"write"},"branch_prefix":"bot/"}),
            };
            assert_eq!(refused(&bad, &setting), "own: capability notes: kind", "{kind}");
        }
        for upstream in [json!({"kind":"http","base":"https://x.example"}), json!({"kind":"github_app","app_id":1,"installations":{"example":1}})] {
            let mut bad = part.clone(); bad["upstreams"]["tool"] = upstream;
            assert_eq!(refused(&bad, &setting), "own: capability notes: kind");
        }
    }

    /// What the recognisable definition (`recognisable`) holds, in every place one can.
    const SECRET_HOST: &str = "search.internal.example";
    const SECRET_KEY: &str = "sk-live-5d2e8f10b6a9c7";
    const SECRET_HEADER: &str = "x-internal-key";
    const SECRET_DESCR: &str = "a description of the client's own";

    fn private() -> Setting {
        Setting { allow_private: true, ..Setting::default() }
    }

    fn search(base: &str) -> Value {
        json!({
            "upstreams": { "search": { "kind": "http", "base": base, "auth": { "kind": "bearer" } } },
            "capabilities": { "search.query": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}" } },
            "keys": { "search": "a-key-of-the-clients-own-7f3e" },
        })
    }

    fn refused(part: &Value, setting: &Setting) -> String {
        match judge(part, setting) {
            Ok(_) => panic!("taken"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_well_formed_part_is_judges_and_built() {
        let set = judge(&search("http://127.0.0.1:8080"), &private()).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.names().collect::<Vec<_>>(), ["search.query"]);
        let (cap, held) = set.lookup("search.query").unwrap();
        // The menu's type, by the deref at the point of use.
        let entry: &Capability = cap;
        assert!(matches!(entry, Capability::HttpRoute { .. }));
        // The ceiling's, with no day: a call of its own spends no unit.
        assert_eq!(held.grant.limits.per_day, None);
        // The host's maxima, where the part writes nothing (HS-203, carried further
        // 2026-12-19): no minute's limit, and no limit but these; the menu's kind holds
        // 5 a minute and 64 KiB a body.
        assert_eq!(held.grant.limits.per_minute, None);
        assert_eq!((held.grant.limits.concurrent, held.grant.limits.body_max_bytes, held.grant.limits.response_max_bytes, held.grant.limits.max_secs), (64, config::BODY_CEILING, config::RESPONSE_CEILING, config::MAX_SECS as u64));
        assert!(held.grant.scope.as_object().is_some_and(|m| m.is_empty()));
        assert!(set.lookup("search").is_none() && set.lookup("search.query.x").is_none());
        // The key is in the net, under its upstream, and nowhere in the set's own shapes.
        let up = set.net.http.get("search").unwrap();
        assert_eq!(up.credential().unwrap().value.to_str().unwrap(), "Bearer a-key-of-the-clients-own-7f3e");
        assert!(matches!(set.upstreams["search"], Upstream::Http { auth: None, .. }));
        // Its end ends every call under it.
        let cancel = held.cancel.subscribe();
        set.end();
        assert!(*cancel.borrow());
    }

    #[test]
    fn the_whole_set_is_closed_and_the_menu_refuses_its_own_names() {
        // A capability whose upstream is not the part's.
        let mut part = search("http://127.0.0.1:8080");
        part["capabilities"]["search.query"]["upstream"] = json!("hub");
        assert_eq!(refused(&part, &private()), "own: capability search.query: upstream");
        // A key for an upstream the part does not name.
        let mut part = search("http://127.0.0.1:8080");
        part["keys"]["other"] = json!("x");
        assert_eq!(refused(&part, &private()), "own: key other: no_upstream");
        // A key for an upstream that has no `auth`: none belongs, and the part is refused whole,
        // not kept with the key dropped.
        let mut part = search("http://127.0.0.1:8080");
        part["upstreams"]["plain"] = json!({ "kind": "http", "base": "https://plain.example" });
        part["keys"]["plain"] = json!("a-key-nobody-sends-5d2e8f");
        assert_eq!(refused(&part, &private()), "own: key plain: key");
        let e = refused(&part, &private());
        assert!(!e.contains("a-key-nobody-sends"), "{e}");
        // Without that key the part stands.
        part["keys"].as_object_mut().unwrap().remove("plain");
        assert!(judge(&part, &private()).is_ok());
        // The menu may name a capability `own.…` (proposal 0016, `R-102`): it is a name like any other.
        let loaded = config::Config::parse(
            "db_path = \"/tmp/x.db\"\n[listen]\nfront_sock = \"/tmp/f.sock\"\nregister_sock = \"/tmp/r.sock\"\n[capabilities.\"own.x\"]\nkind = \"http_route\"\nupstream = \"u\"\nmethods = [\"GET\"]\npath_template = \"/x\"\n[upstreams.u]\nkind = \"http\"\nbase = \"https://u.example\"\n",
        );
        assert!(loaded.is_ok(), "{:?}", loaded.err());
    }

    #[test]
    fn every_word_is_said_and_nothing_of_a_definition_is() {
        let base = "http://192.0.2.7:8080/some-prefix";
        let cases: Vec<(Value, &str, &str)> = vec![
            (json!("x"), "part", NOT_A_PART),
            (json!({ "upstreams": [], "capabilities": {}, "keys": {} }), "part", NOT_A_PART),
            (json!({ "capabilities": {}, "other": {} }), "part", NOT_A_PART),
            (json!({ "upstreams": { "a": {"kind":"http","base":"https://a.example"}, "b": {"kind":"http","base":"https://b.example"}, "c": {"kind":"http","base":"https://c.example"}, "d": {"kind":"http","base":"https://d.example"}, "e": {"kind":"http","base":"https://e.example"}, "f": {"kind":"http","base":"https://f.example"}, "g": {"kind":"http","base":"https://g.example"}, "h": {"kind":"http","base":"https://h.example"}, "i": {"kind":"http","base":"https://i.example"} }, "capabilities": {}, "keys": {} }), "part", TOO_MANY),
            (json!({ "upstreams": { "search": { "kind": "unix" } }, "capabilities": {}, "keys": {} }), "upstream search", BAD_DEFINITION),
            (json!({ "upstreams": { "search": { "kind": "unknown" } }, "capabilities": {}, "keys": {} }), "upstream search", KIND),
            (json!({ "upstreams": { "search": { "kind": "github_app" } }, "capabilities": {}, "keys": {} }), "upstream search", BAD_DEFINITION),
            (json!({ "upstreams": { "search": "https://x" }, "capabilities": {}, "keys": {} }), "upstream search", NOT_A_PART),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "allow_private": true } }, "capabilities": {}, "keys": {} }), "upstream search", NOT_ALLOWED),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "ca_file": "/etc/ca.pem" } }, "capabilities": {}, "keys": {} }), "upstream search", NOT_ALLOWED),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "user_agent": "bot/1.0" } }, "capabilities": {}, "keys": {} }), "upstream search", NOT_ALLOWED),
            (json!({ "upstreams": { "search": { "kind": "http" } }, "capabilities": {}, "keys": {} }), "upstream search", BAD_DEFINITION),
            (json!({ "upstreams": { "search": { "kind": "http", "base": base } }, "capabilities": {}, "keys": {} }), "upstream search", ADDRESS),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "http://127.0.0.1" } }, "capabilities": {}, "keys": {} }), "upstream search", ADDRESS),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://[::1]" } }, "capabilities": {}, "keys": {} }), "upstream search", ADDRESS),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "basic" } } }, "capabilities": {}, "keys": {} }), "upstream search", BAD_DEFINITION),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "timeout_secs": 0 } }, "capabilities": {}, "keys": {} }), "upstream search", BAD_DEFINITION),
            (json!({ "upstreams": { "Search": { "kind": "http", "base": "https://x.example" } }, "capabilities": {}, "keys": {} }), "upstream (name)", BAD_DEFINITION),
            // Capabilities.
            // Any name by the menu's rule, with no prefix (proposal 0016, `R-86`): judged for what it holds.
            (json!({ "upstreams": {}, "capabilities": { "search": {} }, "keys": {} }), "capability search", KIND),
            (json!({ "upstreams": {}, "capabilities": { "own.": {} }, "keys": {} }), "capability own.", KIND),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "backend" } }, "keys": {} }), "capability x", BAD_DEFINITION),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "permissions": {} } }, "keys": {} }), "capability x", NOT_ALLOWED),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "github_pull_head_key": "head" } }, "keys": {} }), "capability x", NOT_ALLOWED),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "ceiling": { "per_day": 5 } } }, "keys": {} }), "capability x", PER_DAY),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "ceiling": { "pack_max_bytes": 5 } } }, "keys": {} }), "capability x", NOT_ALLOWED),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "methods": ["FOO"] } }, "keys": {} }), "capability x", BAD_DEFINITION),
            (json!({ "upstreams": {}, "capabilities": { "x": { "kind": "http_route", "methods": ["GET"], "path_template": "/x", "allow_headers": ["authorization"] } }, "keys": {} }), "capability x", BAD_DEFINITION),
            (json!({ "upstreams": {}, "capabilities": { "Own.x": { "kind": "http_route" } }, "keys": {} }), "capability (name)", BAD_DEFINITION),
            // Keys.
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "bearer" } } }, "capabilities": {}, "keys": {} }), "upstream search", NO_KEY),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "bearer" } } }, "capabilities": {}, "keys": { "search": "" } }), "key search", KEY),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "bearer" } } }, "capabilities": {}, "keys": { "search": "a\nb" } }), "key search", KEY),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "bearer" } } }, "capabilities": {}, "keys": { "search": 7 } }), "key search", KEY),
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example", "auth": { "kind": "bearer" } } }, "capabilities": {}, "keys": { "Search": "x" } }), "key (name)", BAD_DEFINITION),
            // A key for an upstream with no `auth`, and one for an upstream the part does not name.
            (json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example" } }, "capabilities": {}, "keys": { "search": "x" } }), "key search", KEY),
            (json!({ "upstreams": {}, "capabilities": {}, "keys": { "search": "x" } }), "key search", NO_UPSTREAM),
        ];
        let mut said = std::collections::BTreeSet::new();
        for (part, r#where, word) in cases {
            let e = refused(&part, &Setting::default());
            assert_eq!(e, format!("own: {where}: {word}"), "of {part}");
            said.insert(word);
        }
        let ceiling = config::OwnCeiling { per_minute: Some(1), concurrent: Some(1), body_max_bytes: Some(1), response_max_bytes: Some(1), max_secs: Some(1) };
        let setting = Setting { ceiling, ..Setting::default() };
        for (key, word) in [("per_minute", OVER_PER_MINUTE), ("concurrent", OVER_CONCURRENT), ("body_max_bytes", OVER_BODY_MAX_BYTES), ("response_max_bytes", OVER_RESPONSE_MAX_BYTES), ("max_secs", OVER_MAX_SECS)] {
            let part = json!({"upstreams": {"tool": {"kind": "unix", "socket": "tool.sock"}}, "capabilities": {"x": {"kind": "backend", "upstream": "tool", "methods": ["GET"], "allow_prefixes": ["/"], "ceiling": {key: 2}}}});
            assert_eq!(refused(&part, &setting), format!("own: capability x: {word}"));
            said.insert(word);
        }
        // A socket needs the registration's principal and operator setting.
        let socket_part = json!({"upstreams":{"tool":{"kind":"unix","socket":"tool.sock"}},"capabilities":{}});
        assert_eq!(judge_for_client(&socket_part, &Setting::default(), "alpha").unwrap_err().to_string(), "own: upstream tool: socket");
        said.insert(SOCKET);
        // `changed` is a renewal's, against the part the slot holds (proposal 0016, `R-112`).
        let held = json!({ "upstreams": { "search": { "kind": "http", "base": "https://x.example" } }, "capabilities": {}, "keys": {} });
        let kept = |v: &Value| Kept::new(v.clone(), judge(v, &Setting::default()).unwrap());
        let mut moved = held.clone();
        moved["upstreams"]["search"]["base"] = json!("https://y.example");
        assert_eq!(kept(&held).renewal_of(&kept(&moved)).unwrap_err().to_string(), "own: upstream search: changed");
        let mut odd = held.clone();
        odd["upstreams"]["Odd!"] = json!({ "kind": "http", "base": "https://y.example" });
        assert_eq!(kept(&held).renewal_of(&Kept::new(odd, kept(&held).set)).unwrap_err().to_string(), "own: upstream (name): changed");
        assert!(kept(&held).renewal_of(&kept(&held)).is_ok());
        said.insert(CHANGED);
        // `upstream` is said by the test above, and `untrusted` by the table's,
        // which alone knows the sender.
        for word in WORDS {
            assert!(said.contains(word) || matches!(word, UPSTREAM | UNTRUSTED), "{word} is never said by a case");
        }
        // The list is closed, in order, and once each.
        let mut sorted = WORDS;
        sorted.sort_unstable();
        assert_eq!(sorted, WORDS);
    }

    #[test]
    fn an_own_upstream_is_judged_by_the_menus_own_check() {
        // The same upstream, as the menu's load judges an `http` one and as an own part gives it:
        // one word each, and the same word, for every rule the one function holds (the name, the
        // base, the timeout, the credential's header).
        let cases: Vec<(&str, u64, Option<&str>)> = vec![
            ("https://x.example", 60, None),
            ("http://x.example", 60, None),
            ("https://127.0.0.1", 60, None),
            ("https://[::1]", 60, None),
            ("ftp://x.example", 60, None),
            ("https://", 60, None),
            ("https://x.example", 0, None),
            ("https://x.example", 301, None),
            ("https://x.example", 60, Some("Host")),
            ("https://x.example", 60, Some("x_key!")),
            ("https://x.example", 60, Some("X-Key")),
        ];
        let mut words = std::collections::BTreeSet::new();
        for (base, timeout_secs, header) in cases {
            for name in ["u", "Search"] {
                let auth = header.map(|h| config::Auth::HeaderFile { header: h.to_string(), file: "/keys/k".into() });
                let up = Upstream::Http { base: base.to_string(), auth, timeout_secs, allow_private: false, ca_file: None, user_agent: None };
                let menu = config::check_upstream(name, &up, &BTreeSet::new()).first().map(|f| f.word);
                let auth = header.map(|h| json!({ "kind": "header", "header": h }));
                let def = json!({ "kind": "http", "base": base, "timeout_secs": timeout_secs, "auth": auth });
                let own = judge_upstream(name, &def, &Setting { allow_private: false, ..Setting::default() }).err().map(|r| r.0.rsplit(' ').next().unwrap().to_string());
                assert_eq!(own.as_deref(), menu, "{name} at {base}, {timeout_secs}, {header:?}");
                words.insert(menu.unwrap_or_default());
            }
        }
        assert!(words.contains(ADDRESS) && words.contains(BAD_DEFINITION), "{words:?}");
    }

    #[test]
    fn nothing_of_a_definition_reaches_a_refusal_or_a_debug_line() {
        let (host, key) = ("search.internal.example", "sk-live-5d2e8f10b6a9c7");
        let mut part = search(&format!("https://{host}:8443/prefix"));
        part["upstreams"]["search"]["auth"] = json!({ "kind": "header", "header": "x-internal-key" });
        part["keys"]["search"] = json!(key);
        part["capabilities"]["search.query"]["path_template"] = json!("/private/{secret_path}");
        // Refused: the header the key goes in is one a caller may send on.
        part["capabilities"]["search.query"]["allow_headers"] = json!(["x-internal-key"]);
        let e = refused(&part, &Setting::default());
        assert_eq!(e, "own: capability search.query: not_allowed");
        for s in [host, "8443", "prefix", "x-internal-key", key, "private", "secret_path"] {
            assert!(!e.contains(s), "the refusal says {s:?}: {e}");
        }
        // Judged: nothing of it in a Debug line.
        part["capabilities"]["search.query"]["allow_headers"] = json!([]);
        let set = judge(&part, &Setting::default()).unwrap();
        let kept = Kept::new(part.clone(), set);
        let debug = format!("{kept:?} {:?}", kept.set);
        assert_eq!(debug, "Kept(..) OwnSet(..)");
    }

    #[test]
    fn api_definition_is_not_in_debug_output() {
        let (mut part, _) = recognisable();
        part["capabilities"]["search.query"] = json!({"kind": "http_api", "upstream": "search", "description": SECRET_DESCR, "methods": ["GET"], "allow_prefixes": ["/private"], "allow_query_keys": ["q_secret"], "allow_headers": ["x-allow-me"]});
        let set = judge(&part, &Setting::default()).unwrap();
        let found = set.lookup("search.query").unwrap();
        let all: Vec<_> = set.caps().collect();
        let kept = Kept::new(part, Arc::clone(&set));
        let debug = format!("{found:?} {found:#?} {:?} {:#?} {:?} {:#?} {set:?} {set:#?} {kept:?} {kept:#?} {:?} {:#?} {:?} {:#?} {all:?} {all:#?}", found.0, found.0, found.1, found.1, set.upstreams, set.upstreams, set.net, set.net);
        for secret in [SECRET_HOST, SECRET_KEY, SECRET_HEADER, SECRET_DESCR, "/private", "q_secret", "x-allow-me", "base-prefix"] {
            assert!(!debug.contains(secret), "debug output contains {secret}");
        }
    }

    /// A definition with something recognisable in every place one can be: a scheme, a host, a
    /// port, a prefix, a credential's header, a key, a description, a path template, an allowed
    /// header, a query key, a timeout. The part holding it, and what must never be printed.
    fn recognisable() -> (Value, Vec<String>) {
        let part = json!({
            "upstreams": { "search": { "kind": "http", "base": format!("https://{SECRET_HOST}:8443/base-prefix"), "auth": { "kind": "header", "header": SECRET_HEADER }, "timeout_secs": 17 } },
            "capabilities": { "search.query": {
                "kind": "http_route", "upstream": "search", "description": SECRET_DESCR, "methods": ["GET"], "path_template": "/private/{secret_path}",
                "allow_headers": ["x-allow-me"], "allow_query_keys": ["q_secret"], "ceiling": { "per_minute": 3 },
            } },
            "keys": { "search": SECRET_KEY },
        });
        let secrets = ["https://", SECRET_HOST, "8443", "base-prefix", SECRET_HEADER, SECRET_KEY, SECRET_DESCR, "/private", "secret_path", "x-allow-me", "q_secret"];
        assert!(judge(&part, &Setting::default()).is_ok(), "the recognisable definition stands");
        (part, secrets.map(String::from).to_vec())
    }

    fn clean(secrets: &[String]) -> impl Fn(&str, &str) + '_ {
        move |what: &str, text: &str| {
            for s in secrets {
                assert!(!text.contains(s.as_str()), "{what} says {s:?}: {text}");
            }
        }
    }

    #[test]
    fn nothing_of_a_definition_is_in_a_debug_line_of_the_set_or_of_anything_it_holds() {
        let (part, secrets) = recognisable();
        let clean = clean(&secrets);
        let set = judge(&part, &Setting::default()).unwrap();
        // (a) What `lookup` hands out: the definition behind its wrapper, and the grant.
        let found = set.lookup("search.query").unwrap();
        for text in [format!("{found:?}"), format!("{found:#?}"), format!("{:?}", found.0), format!("{:#?}", found.0), format!("{:?}", found.1), format!("{:#?}", found.1)] {
            clean("a Debug of what lookup returns", &text);
        }
        assert_eq!(format!("{:?} {:#?}", found.0, found.0), "OwnCapability(..) OwnCapability(..)");
        // The menu's type is taken where it must be, by the deref at the point of use: the shared
        // call path's reading of it is as ever, and nothing of it is stored or formatted.
        let entry: &Capability = found.0;
        assert!(matches!(entry, Capability::HttpRoute { path_template, allow_headers, .. } if path_template == "/private/{secret_path}" && allow_headers.len() == 1 && allow_headers[0] == "x-allow-me"));
        assert_eq!(found.1.grant.limits.per_minute, Some(3));
        assert!(set.lookup("search").is_none());
        // (b) The set itself, and the table record that holds it.
        let kept = Kept::new(part.clone(), Arc::clone(&set));
        for text in [format!("{set:?}"), format!("{set:#?}"), format!("{kept:?}"), format!("{kept:#?}")] {
            clean("a Debug of the set", &text);
        }
        assert_eq!(format!("{set:?} {set:#?}"), "OwnSet(..) OwnSet(..)");
        assert_eq!(format!("{kept:?} {kept:#?}"), "Kept(..) Kept(..)");
        // (c) The upstream map and the net, which carry the base, the host, the header's name and the key.
        for text in [format!("{:?}", set.upstreams), format!("{:#?}", set.upstreams), format!("{:?}", set.net), format!("{:#?}", set.net)] {
            clean("a Debug of the upstreams and the net", &text);
        }
        assert_eq!(format!("{:?} {:#?}", set.upstreams, set.upstreams), "OwnUpstreams(..) OwnUpstreams(..)");
        assert_eq!(format!("{:?} {:#?}", set.net, set.net), "OwnNet(..) OwnNet(..)");
        // Every capability, as `GET /_grants` lists them.
        let all: Vec<_> = set.caps().collect();
        clean("a Debug of the capabilities", &format!("{all:?} {all:#?}"));
        // The menu's shapes are still reached where the call path takes them: by the deref, at the point of use.
        assert!(matches!(set.upstreams.get("search"), Some(Upstream::Http { timeout_secs: 17, auth: None, .. })));
        let up = set.net.http.get("search").unwrap();
        assert_eq!(up.credential().unwrap().name.as_str(), SECRET_HEADER);
        assert_eq!(format!("{:?}", up.target), "Target { https: true, allow_private: false, .. }");
    }

    #[test]
    fn every_error_the_own_path_can_return_says_its_word_and_nothing_of_the_definition() {
        let (good, secrets) = recognisable();
        let clean = clean(&secrets);
        // Every way the recognisable definition can be refused: a change of it that breaks one
        // rule, so that whatever a message may quote (a base, a host, a header's name, a path, a key)
        // is in the definition every error is made of.
        let mut broken: Vec<(&str, Value)> = Vec::new();
        let mut break_it = |what: &'static str, change: &dyn Fn(&mut Value)| {
            let mut part = good.clone();
            change(&mut part);
            broken.push((what, part));
        };
        break_it("part: not a part", &|p| *p = json!("x"));
        break_it("part: too many", &|p| {
            for i in 0..MOST {
                p["capabilities"][format!("c{i}")] = json!({ "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/x" });
            }
        });
        break_it("upstream: kind", &|p| p["upstreams"]["search"]["kind"] = json!("unknown"));
        break_it("upstream: not allowed", &|p| p["upstreams"]["search"]["ca_file"] = json!("/etc/own-ca.pem"));
        break_it("upstream: bad definition (timeout)", &|p| p["upstreams"]["search"]["timeout_secs"] = json!(0));
        // The invalid credential header: the menu's message quotes it, and the refusal may not.
        break_it("upstream: bad definition (the credential's header)", &|p| p["upstreams"]["search"]["auth"]["header"] = json!("x_internal_key!"));
        break_it("upstream: bad definition (no base)", &|p| {
            p["upstreams"]["search"].as_object_mut().unwrap().remove("base");
        });
        break_it("upstream: bad definition (the base)", &|p| p["upstreams"]["search"]["base"] = json!(format!("https://{SECRET_HOST}:8443/base?{SECRET_KEY}")));
        break_it("upstream: address", &|p| p["upstreams"]["search"]["base"] = json!(format!("http://{SECRET_HOST}:8443/base-prefix")));
        break_it("upstream: no key", &|p| p["keys"] = json!({}));
        break_it("capability: upstream", &|p| p["capabilities"]["search.query"]["upstream"] = json!("nowhere"));
        break_it("capability: kind", &|p| p["capabilities"]["search.query"] = json!({"kind":"backend", "upstream":"search", "methods":["GET"], "allow_prefixes":["/"]}));
        break_it("capability: per day", &|p| p["capabilities"]["search.query"]["ceiling"] = json!({ "per_day": 5 }));
        break_it("capability: not allowed (permissions)", &|p| p["capabilities"]["search.query"]["permissions"] = json!({ "contents": "read" }));
        // The credential's header named in `allow_headers`: the menu's message quotes it too.
        break_it("capability: not allowed (the credential's header in allow_headers)", &|p| p["capabilities"]["search.query"]["allow_headers"] = json!([SECRET_HEADER]));
        break_it("capability: bad definition (a method)", &|p| p["capabilities"]["search.query"]["methods"] = json!(["FETCH"]));
        break_it("capability: bad definition (a header)", &|p| p["capabilities"]["search.query"]["allow_headers"] = json!(["X-Allow-Me"]));
        break_it("capability: bad definition (the template)", &|p| p["capabilities"]["search.query"]["path_template"] = json!(format!("/private/{{{SECRET_HOST}}}")));
        break_it("capability: bad definition (a query key)", &|p| p["capabilities"]["search.query"]["allow_query_keys"] = json!([format!("q secret {SECRET_KEY}")]));
        break_it("capability: bad definition (the description)", &|p| p["capabilities"]["search.query"]["description"] = json!(format!("{SECRET_DESCR}\u{7f}")));
        break_it("key: no upstream", &|p| p["keys"]["elsewhere"] = json!(SECRET_KEY));
        break_it("key: bad definition (the name)", &|p| p["keys"][format!("{SECRET_HEADER}!")] = json!(SECRET_KEY));
        break_it("key: key (empty)", &|p| p["keys"]["search"] = json!(""));
        break_it("key: key (over the length)", &|p| p["keys"]["search"] = json!(format!("{SECRET_KEY}{}", "a".repeat(KEY_MAX))));
        break_it("key: key (a control byte)", &|p| p["keys"]["search"] = json!(format!("{SECRET_KEY}\u{1}")));
        break_it("key: key (not a string)", &|p| p["keys"]["search"] = json!({ "v": SECRET_KEY }));

        // Judged whole: each is refused by a word of the list, and the error says nothing of the
        // definition, however it is formatted.
        let setting = Setting::default();
        let mut said: BTreeSet<String> = BTreeSet::new();
        for (what, part) in &broken {
            let err = judge(part, &setting).err().unwrap_or_else(|| panic!("{what}: taken"));
            for text in [format!("{err:?}"), format!("{err:#?}"), err.to_string()] {
                clean(what, &text);
            }
            assert_eq!(format!("{err:?}"), format!("Refused({:?})", err.to_string()), "{what}");
            said.insert(err.0.rsplit(' ').next().unwrap().to_string());
        }
        let setting_small = Setting { ceiling: config::OwnCeiling { per_minute: Some(1), concurrent: Some(1), body_max_bytes: Some(1), response_max_bytes: Some(1), max_secs: Some(1) }, ..Setting::default() };
        for (key, word) in [("per_minute", OVER_PER_MINUTE), ("concurrent", OVER_CONCURRENT), ("body_max_bytes", OVER_BODY_MAX_BYTES), ("response_max_bytes", OVER_RESPONSE_MAX_BYTES), ("max_secs", OVER_MAX_SECS)] {
            let mut part = good.clone();
            part["capabilities"]["search.query"]["ceiling"] = json!({key: 2});
            let err = judge(&part, &setting_small).unwrap_err().to_string();
            clean(key, &err);
            assert_eq!(err, format!("own: capability search.query: {word}"));
            said.insert(word.to_string());
        }
        assert_eq!(said, WORDS.iter().filter(|w| **w != UNTRUSTED && **w != SOCKET && **w != CHANGED).map(|w| w.to_string()).collect(), "every other word is said by a broken recognisable definition");
        // A renewal's `changed` names the place alone, whatever differs.
        let whole = Kept::new(good.clone(), judge(&good, &setting).unwrap());
        for (what, part) in &broken {
            let other = Kept::new(part.clone(), Arc::clone(&whole.set));
            if let Err(err) = whole.renewal_of(&other) {
                for text in [format!("{err:?}"), format!("{err:#?}"), err.to_string()] {
                    clean(what, &text);
                }
            }
        }

        // Through the table, as the runner is answered: the `set`'s error for a part, and for a
        // sender that is not trusted, the one word the table alone says.
        let t = crate::table::SlotTable::with_own(setting.clone());
        t.claim(1, 7, &[]).unwrap();
        let slot = |trusted: bool, own: Value| {
            serde_json::from_value::<crate::table::RawSlot>(json!({
                "slot": 3, "uid": 920003, "generation": 7,
                "principal": { "client": "agent-a", "sandbox": "sw-agent-a-3", "session": "s-1", "trusted": trusted },
                "grants": {}, "own_grants": [], "own": own,
            }))
            .unwrap()
        };
        let menu: crate::table::Menu = BTreeMap::new();
        let (what, part) = broken.iter().find(|(what, _)| *what == "capability: not allowed (the credential's header in allow_headers)").unwrap();
        let e = t.set(1, slot(true, part.clone()), &menu).unwrap_err();
        assert_eq!(e, "own: capability search.query: not_allowed");
        clean(what, &e);
        let e = t.set(1, slot(false, good.clone()), &menu).unwrap_err();
        assert_eq!(e, "own: part: untrusted");
        clean("part: untrusted", &e);
        assert!(t.held_by(920003).is_none(), "a refused set registers nothing");
        // The good definition stands, and what the table then holds, and hands out, prints nothing of it.
        t.set(1, slot(true, good), &menu).unwrap();
        let own = t.held_by(920003).unwrap().own;
        assert_eq!(format!("{own:?}"), "Some(OwnSet(..))");
        assert_eq!(format!("{own:#?}"), "Some(\n    OwnSet(..),\n)");
        let found = own.as_deref().and_then(|s| s.lookup("search.query")).unwrap();
        clean("what the table's set hands out", &format!("{found:?} {found:#?}"));
    }

    #[test]
    fn a_key_is_one_to_4096_bytes_and_a_headers_value() {
        let key = |n: usize| format!("{}k", "a".repeat(n - 1));
        let with_key = |k: Value| {
            let mut part = search("https://x.example");
            part["keys"]["search"] = k;
            part
        };
        assert!(judge(&with_key(json!(key(1))), &Setting::default()).is_ok());
        assert!(judge(&with_key(json!(key(4096))), &Setting::default()).is_ok());
        assert_eq!(refused(&with_key(json!(key(4097))), &Setting::default()), "own: key search: key");
        assert_eq!(refused(&with_key(json!("a\u{1}b")), &Setting::default()), "own: key search: key", "a control byte is not a header's value");
    }

    #[test]
    fn every_key_a_definition_may_hold_is_listed_and_nothing_else_is_taken() {
        // An upstream with every key it may hold.
        let mut part = json!({ "upstreams": { "s": { "kind": "http", "base": "https://x.example", "auth": { "kind": "header", "header": "X-Key" }, "timeout_secs": 5 } }, "capabilities": {}, "keys": { "s": "k" } });
        assert!(judge(&part, &Setting::default()).is_ok());
        part["upstreams"]["s"]["extra"] = json!(1);
        assert_eq!(refused(&part, &Setting::default()), "own: upstream s: not_allowed");
        // A capability with every key it may hold.
        let part = json!({ "upstreams": { "s": { "kind": "http", "base": "https://x.example" } }, "capabilities": { "c": { "kind": "http_route", "upstream": "s", "description": "d", "methods": ["POST"], "path_template": "/x/{id}", "allow_headers": ["accept"], "allow_query_keys": ["q"], "ceiling": { "per_minute": 3, "concurrent": 1, "body_max_bytes": 10, "response_max_bytes": 10, "max_secs": 5 }, "body_keys": ["a"], "no_mentions": ["a"], "body_values": { "a": ["x"] }, "body_require": ["a"] } }, "keys": {} });
        assert!(judge(&part, &Setting::default()).is_ok());
        // Each key the menu's route takes and an own one does not.
        for k in ["github_owner_placeholder", "github_repo_placeholder", "permissions", "repos", "github_pull_head_prefix", "github_pull_placeholder", "github_pull_head_key"] {
            let mut part = part.clone();
            part["capabilities"]["c"][k] = json!({});
            assert_eq!(refused(&part, &Setting::default()), "own: capability c: not_allowed", "{k}");
        }
    }
}
