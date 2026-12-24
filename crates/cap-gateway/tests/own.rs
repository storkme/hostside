//! A trusted client's own capabilities, end to end (proposal 0013, stage 1; `H-57` to
//! `H-62`, `NG-66`, `NG-69`, `NG-71`): a real `hostside-gateway` built as `start` builds
//! it, on sockets in a temporary directory, with the runner's own words on `register.sock`
//! (raw JSON lines: the runner's client does not carry the `own` part yet), two guests'
//! fronts, a client on the host, and behind the gateway an API of the test's own
//! (`common::hub`), which keeps every request it is ever sent.
//!
//! What is asserted is what that API was sent: which key, under which header, on which path,
//! and "nothing was sent" is a count of zero.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)] // the tests are not behind the walls

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

use hostside_gateway::config::Config;
use hostside_gateway::net::Net;
use hostside_gateway::outbound::Resolver;
use hostside_gateway::own;
use hostside_gateway::serve::{serve_conn, Caller, Gateway, HostCaller};
use hostside_gateway::store::{self, Store};
use hostside_gateway::{register, table::Held};

mod common;
use common::hub::Hub;
use common::{call, parse, request, until, Reply};

// ------------------------------------------------------------------ the log

/// Everything any gateway in this test binary logged.
static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt().with_writer(|| Capture).with_ansi(false).with_max_level(tracing::Level::TRACE).finish();
        tracing::subscriber::set_global_default(subscriber).expect("this test binary has one subscriber");
    });
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).to_string()
}

// ------------------------------------------------------------------ the secrets

/// The host's key for its own upstream, and two clients' keys for theirs of the same name.
const HOST_KEY: &str = "static-bearer-of-the-host-0f3a9c71d2";
const KEY_A: &str = "own-key-of-agent-a-sandbox-1-7f3e9c";
const KEY_B: &str = "own-key-of-agent-a-sandbox-2-b4d82160";
/// What a guest sends as its own credential, which must never go on.
const CALLERS_OWN: &str = "the-guests-own-credential-5d2e8f";

/// Two uids no process has: the fronts are labeled with them by the test, as the kernel
/// labels a guest's front with its slot's uid.
const UID_A: u32 = 920_101;
const UID_B: u32 = 920_102;
const SLOT_A: u16 = 1;
const SLOT_B: u16 = 2;
const GENERATION: u64 = 1;
/// The runner process's `instance`.
const INSTANCE: u64 = 7;

// ------------------------------------------------------------------ the rig

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    gw: Arc<Gateway>,
    hub: Hub,
    front_a: PathBuf,
    front_b: PathBuf,
    host: PathBuf,
    reg: PathBuf,
    /// The root of the own Unix sockets, when the rig was built with one.
    sockets: Option<PathBuf>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.gw.stop();
    }
}

/// A menu with one upstream, `engine`, and one capability over it; a client on the host
/// holding the capability. The two guests' own parts name an upstream `engine` too, and a
/// capability `search.query`: the same names, three keys.
fn config_text(dir: &Path, authority: &str) -> String {
    let d = dir.to_str().unwrap();
    let uid = common::uid();
    format!(
        r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
runner_uid = {uid}
[upstreams.engine]
kind = "http"
base = "http://{authority}"
auth = {{ kind = "bearer_file", file = "{d}/host-bearer" }}
allow_private = true
[capabilities."hub.search"]
kind = "http_route"
upstream = "engine"
methods = ["GET"]
path_template = "/static/host/{{id}}"
ceiling = {{ per_day = 1000, per_minute = 1000, concurrent = 64 }}
[host_callers.agent-h]
listen = {{ path = "{d}/agent-h.sock", uid = {uid} }}
[host_callers.agent-h.grants."hub.search"]
"#
    )
}

fn bind(path: &Path, mode: u32) -> UnixListener {
    let l = UnixListener::bind(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    l
}

impl Rig {
    async fn new(allow_private: bool, resolver: Option<Resolver>) -> Rig {
        Rig::build(allow_private, resolver, &[], false, Default::default(), false).await
    }

    /// As [`Rig::new`], with `hub.search` also in the menu under each name of `aliases`,
    /// held by the client on the host as a grant too: a menu built past the loader, which
    /// refuses some names (`H-58`), for the rules that must hold even then.
    async fn with_menu(allow_private: bool, resolver: Option<Resolver>, aliases: &[&str]) -> Rig {
        Rig::build(allow_private, resolver, aliases, false, Default::default(), false).await
    }

    /// As [`Rig::new`], with an own sockets directory, so a part may carry a `backend`
    /// over its own Unix upstream. The client's directory under it is made by the test,
    /// as the gateway judges its owner at the `set`.
    async fn with_sockets(allow_private: bool, resolver: Option<Resolver>) -> Rig {
        Rig::build(allow_private, resolver, &[], true, Default::default(), false).await
    }

    async fn build(allow_private: bool, resolver: Option<Resolver>, aliases: &[&str], sockets: bool, ceiling: hostside_gateway::config::OwnCeiling, small_menu: bool) -> Rig {
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("host-bearer"), format!("{HOST_KEY}\n")).unwrap();
        std::fs::set_permissions(dir.path().join("host-bearer"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let hub = Hub::start(None, None, &[]).await;
        let mut config = config_text(dir.path(), &hub.authority());
        if small_menu { config = config.replace("per_minute = 1000, concurrent = 64", "per_minute = 2, concurrent = 1, max_secs = 1"); }
        let cfg = Config::parse(&config).unwrap_or_else(|e| panic!("{e:?}"));
        let mut menu = cfg.capabilities.clone();
        for alias in aliases {
            menu.insert((*alias).to_string(), cfg.capabilities["hub.search"].clone());
        }
        let net = Net::build(&cfg.upstreams).unwrap();
        let store = Store::open(&cfg.db_path, 30).unwrap();
        let root = dir.path().join("private-own-root");
        if sockets {
            std::fs::create_dir(&root).unwrap();
        }
        let own = own::Setting { addrs: Arc::clone(&net.own), allow_private, ceiling, sockets: sockets.then(|| root.clone()), resolver, gateway_uid: 921_999 };
        let gw = Gateway::with_own(menu.clone(), cfg.upstreams.clone(), net, store, own);
        let mut tasks = Vec::new();

        // A front per guest: the test says whose connection it is, where `start` asks the kernel.
        let mut fronts = Vec::new();
        for (uid, name) in [(UID_A, "front-a.sock"), (UID_B, "front-b.sock")] {
            let listener = bind(&dir.path().join(name), 0o666);
            let gw = Arc::clone(&gw);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let gw = Arc::clone(&gw);
                    tokio::spawn(async move {
                        serve_conn(gw, stream, Caller::Front(uid)).await;
                    });
                }
            }));
            fronts.push(dir.path().join(name));
        }

        // The client on the host, as `start` wires it: its socket, its uid checked at the accept;
        // it holds every capability of the menu, granted as the config grants `hub.search`.
        let (name, a) = cfg.host_callers.iter().next().unwrap();
        let grants = menu.iter().map(|(n, entry)| (n.clone(), Held::new(entry.judge(&json!({})).unwrap(), json!({})))).collect();
        let client = Arc::new(HostCaller { name: name.clone(), grants });
        let host = dir.path().join("agent-h.sock");
        let listener = bind(&host, 0o660);
        let uid = a.listen.uid.resolve().unwrap();
        let (gateway, client) = (Arc::clone(&gw), client);
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == uid => {}
                    _ => continue,
                }
                let (g, c) = (Arc::clone(&gateway), Arc::clone(&client));
                tokio::spawn(async move {
                    serve_conn(g, stream, Caller::Host(c)).await;
                });
            }
        }));

        let reg = dir.path().join("register.sock");
        let register = bind(&reg, 0o600);
        tasks.push(tokio::spawn(register::serve(Arc::clone(&gw), register, common::uid())));

        let [front_a, front_b] = [fronts[0].clone(), fronts[1].clone()];
        Rig { dir, cfg, gw, hub, front_a, front_b, host, reg, sockets: sockets.then_some(root), tasks }
    }

    /// A GET on `front`, read to the connection's end: a client on the host keeps its
    /// connections alive, so its asks say `Connection: close`.
    async fn send(&self, front: &Path, path: &str, headers: &[(&str, &str)]) -> Reply {
        let mut headers = headers.to_vec();
        if front == self.host {
            headers.push(("Connection", "close"));
        }
        call(front, &request("GET", path, &headers, b"")).await
    }

    async fn get(&self, front: &Path, path: &str) -> Reply {
        self.send(front, path, &[]).await
    }

    /// The audit's rows, once `n` of them are written.
    async fn audit(&self, n: usize) -> Vec<store::AuditRow> {
        let all = || store::read(&self.cfg.db_path, &store::Query { limit: 1000, ..Default::default() }).unwrap_or_default();
        until("the audit's rows are written", || all().len() >= n).await;
        self.gw.store.flush().await;
        all()
    }

    fn metrics(&self) -> String {
        let gw = &self.gw;
        gw.metrics.render(gw.table.len(), gw.quotas.inflight(), gw.net.minter.counts(), gw.net.minter.repeats())
    }

    /// A client's directory of own Unix sockets: made by the caller before the `set`.
    fn socket_dir(&self, client: &str) -> PathBuf {
        self.sockets.as_ref().expect("this rig was built without a sockets directory").join(client)
    }

    /// What a slot holds of its own, as the table keeps it.
    fn own_of(&self, uid: u32) -> Option<Arc<own::OwnSet>> {
        self.gw.table.held_by(uid)?.own
    }
}

// ------------------------------------------------------------------ the runner's words

/// A connection on `register.sock`, as the runner's: JSON lines, one answer each.
struct Runner {
    writer: tokio::net::unix::OwnedWriteHalf,
    reader: tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
}

impl Runner {
    /// Connects and claims under `instance`, keeping `slots` as they are.
    async fn claim(rig: &Rig, instance: u64, slots: Value) -> Runner {
        let stream = UnixStream::connect(&rig.reg).await.unwrap();
        let (r, w) = stream.into_split();
        let mut runner = Runner { writer: w, reader: tokio::io::BufReader::new(r) };
        assert_eq!(runner.say(json!({"op": "claim", "instance": instance, "slots": slots})).await, json!({"ok": true}));
        runner
    }

    async fn say(&mut self, msg: Value) -> Value {
        let mut line = serde_json::to_vec(&msg).unwrap();
        line.push(b'\n');
        self.writer.write_all(&line).await.unwrap();
        let mut out = String::new();
        self.reader.read_line(&mut out).await.unwrap();
        serde_json::from_str(out.trim()).unwrap()
    }

    /// A `set` for `slot` under `uid`: `sandbox`'s session, the grants, and the own part
    /// (`None` or `Some(json!(null))` for no part, `Some(part)` to set). Every capability of
    /// a part it sends is granted too (`{}`, proposal 0016, `R-90`), beside `grants`; a test of
    /// a capability held and not granted uses [`Runner::set_exact`].
    async fn set(&mut self, slot: u16, uid: u32, sandbox: &str, trusted: bool, grants: Value, own: Option<Value>) -> Value {
        let mut grants = grants;
        if let (Some(caps), Some(map)) = (own.as_ref().and_then(|o| o.get("capabilities")).and_then(Value::as_object), grants.as_object_mut()) {
            for name in caps.keys() {
                map.entry(name.clone()).or_insert(json!({}));
            }
        }
        self.set_exact(slot, uid, sandbox, trusted, grants, own).await
    }

    /// A `set` with exactly the grants given.
    async fn set_exact(&mut self, slot: u16, uid: u32, sandbox: &str, trusted: bool, grants: Value, own: Option<Value>) -> Value {
        let mut grants = grants;
        let names: Vec<String> = own.as_ref().and_then(|o| o.get("capabilities")).and_then(Value::as_object)
            .map(|caps| caps.keys().filter(|name| grants.get(*name).is_some_and(|v| v == &json!({}))).cloned().collect()).unwrap_or_default();
        for name in &names { grants.as_object_mut().unwrap().remove(name); }
        let msg = json!({
            "op": "set", "slot": slot, "uid": uid, "generation": GENERATION,
            "principal": {"client": "agent-a", "sandbox": sandbox, "session": "s-1", "trusted": trusted},
            "grants": grants, "own_grants": names, "own": own.unwrap_or(Value::Null),
        });
        self.say(msg).await
    }

    /// A renewal of `slot`'s own part (proposal 0016, `R-112`): the part with fresh keys, and
    /// `renew: true`; the grants as [`Runner::set`] gives them.
    /// A renewal's line (proposal 0016, `R-112`): every capability of the part granted, in
    /// `own_grants` (HS-206), the menu's `grants` empty, and `"renew": true`.
    async fn renew(&mut self, slot: u16, uid: u32, sandbox: &str, own: Value) -> Value {
        let names: Vec<String> = own["capabilities"].as_object().unwrap().keys().cloned().collect();
        self.say(json!({
            "op": "set", "slot": slot, "uid": uid, "generation": GENERATION,
            "principal": {"client": "agent-a", "sandbox": sandbox, "session": "s-1", "trusted": true},
            "grants": {}, "own_grants": names, "own": own, "renew": true,
        }))
        .await
    }

    async fn clear(&mut self, slot: u16) -> Value {
        self.say(json!({"op": "clear", "slot": slot})).await
    }

    /// A `set` of slot A with exactly the three fields given, and nothing worked out from them:
    /// `grants` (the menu's), `own_grants` (the part's names granted) and `own`.
    async fn set_fields(&mut self, grants: Value, own_grants: Value, own: Value) -> Value {
        self.say(json!({
            "op": "set", "slot": SLOT_A, "uid": UID_A, "generation": GENERATION,
            "principal": {"client": "agent-a", "sandbox": "sw-a-1", "session": "s-1", "trusted": true},
            "grants": grants, "own_grants": own_grants, "own": own,
        }))
        .await
    }
}

// ------------------------------------------------------------------ the parts

/// An own part with one bearer upstream `engine` and one capability `search.query`: a
/// route `path/{id}` under it.
fn part(base: &str, path: &str, key: &str) -> Value {
    json!({
        "upstreams": { "engine": { "kind": "http", "base": base, "auth": { "kind": "bearer" } } },
        "capabilities": { "search.query": { "kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": format!("{path}/{{id}}") } },
        "keys": { "engine": key },
    })
}

/// As [`part`], with the key in a header of the client's own naming.
fn header_part(base: &str, path: &str, header: &str, key: &str) -> Value {
    let mut p = part(base, path, key);
    p["upstreams"]["engine"]["auth"] = json!({ "kind": "header", "header": header });
    p
}

/// The template a part of [`part`] routes on.
fn template(path: &str) -> String {
    format!("{path}/{{id}}")
}

/// A call under the own capability, to its route `path/{id}`.
fn own_call(path: &str, id: u32) -> String {
    format!("/call/search.query{path}/{id}")
}

/// A call to the menu's capability over the host's upstream, on its route.
fn host_call(id: u32) -> String {
    format!("/call/hub.search/static/host/{id}")
}

/// A caller's credential of its own, which must never go on.
const CALLERS_HEADERS: [(&str, &str); 2] = [("authorization", "Bearer the-guests-own-credential-5d2e8f"), ("x-api-key", "the-guests-own-credential-5d2e8f")];

/// A `set` of slot A with one own part: the bearer upstream `engine` at `base`, and nothing else.
async fn set_part(runner: &mut Runner, base: &str) -> Value {
    runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(base, "/static/a", KEY_A))).await
}

// ------------------------------------------------------------------ the calls

/// A GET on `front` with a caller's own credential, as [`Rig::send`] makes it, for a task
/// of its own: owned, so many may be sent at once.
async fn get(front: PathBuf, host: PathBuf, path: String) -> Reply {
    let mut headers = CALLERS_HEADERS.to_vec();
    if front == host {
        headers.push(("Connection", "close"));
    }
    call(&front, &request("GET", &path, &headers, b"")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_guests_and_the_host_reach_three_engines_of_the_same_name_by_their_own_keys() {
    // Three stand-ins, observed apart: the host's (`rig.hub`), and one per guest, the base of its own part.
    let rig = Rig::new(true, None).await;
    let (hub_a, hub_b) = (Hub::start(None, None, &[]).await, Hub::start(None, None, &[]).await);
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let (base_a, base_b) = (format!("http://{}", hub_a.authority()), format!("http://{}", hub_b.authority()));
    let (a, b) = (part(&base_a, "/static/a", KEY_A), header_part(&base_b, "/static/b", "X-Internal-Key", KEY_B));
    for p in [&a, &b] {
        assert_eq!(p["capabilities"]["search.query"]["ceiling"], json!(null));
    }
    let mut a = a;
    let mut b = b;
    for p in [&mut a, &mut b] {
        p["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 1000, "concurrent": 64});
    }
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(a)).await, json!({"ok": true}));
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(b)).await, json!({"ok": true}));
    assert_eq!(runner.set(SLOT_A + 10, UID_A + 10, "sw-a-3", true, json!({"hub.search": {}}), None).await, json!({"ok": true}));

    // Sixty calls at once, spawned together before any is awaited: the guests' forty, alternating
    // the two slots, and the host's twenty among them. What the API was sent is whose key, under
    // which header, on which path.
    let mut at_once = Vec::new();
    for i in 0..40u32 {
        let (front, path) = if i % 2 == 0 { (&rig.front_a, own_call("/static/a", i)) } else { (&rig.front_b, own_call("/static/b", i)) };
        at_once.push(tokio::spawn(get(front.clone(), rig.host.clone(), path)));
    }
    for i in 0..20u32 {
        at_once.push(tokio::spawn(get(rig.host.clone(), rig.host.clone(), host_call(i))));
    }
    let mut replies = Vec::new();
    for t in at_once {
        replies.push(t.await.unwrap());
    }
    assert_eq!(replies.len(), 60);
    for r in &replies {
        assert_eq!(r.status, 200, "{}", r.text());
        for h in ["authorization", "proxy-authorization", "x-internal-key"] {
            assert!(r.header(h).is_none(), "an answer carries {h}: {:?}", r.headers);
        }
    }
    // Each stand-in saw its own caller's calls alone, twenty, each with that caller's key under
    // its header and a caller's own credential on none: the host's upstream saw the host's.
    let (seen_a, seen_b, seen_h) = (hub_a.calls(), hub_b.calls(), rig.hub.calls());
    assert_eq!((seen_a.len(), seen_b.len(), seen_h.len()), (20, 20, 20));
    let paths = |seen: &[common::hub::Seen]| {
        let mut p: Vec<String> = seen.iter().map(|s| s.path.clone()).collect();
        p.sort();
        p
    };
    fn want(path: &str, ids: impl Iterator<Item = u32>) -> Vec<String> {
        let mut p: Vec<String> = ids.map(|i| format!("{path}/{i}")).collect();
        p.sort();
        p
    }
    assert_eq!(paths(&seen_a), want("/static/a", (0..40u32).filter(|i| i % 2 == 0)));
    assert_eq!(paths(&seen_b), want("/static/b", (0..40u32).filter(|i| i % 2 == 1)));
    assert_eq!(paths(&seen_h), want("/static/host", 0..20u32));
    for seen in seen_a.iter().chain(&seen_h) {
        assert_eq!(seen.header("authorization"), Some(format!("Bearer {}", if seen.path.starts_with("/static/a/") { KEY_A } else { HOST_KEY }).as_str()), "{seen:?}");
        assert!(seen.header("x-internal-key").is_none(), "{seen:?}");
    }
    for seen in &seen_b {
        assert_eq!(seen.header("x-internal-key"), Some(KEY_B), "{seen:?}");
        assert!(seen.header("authorization").is_none(), "{seen:?}");
    }
    for seen in seen_a.iter().chain(&seen_b).chain(&seen_h) {
        assert!(!seen.names().contains(&"x-api-key"), "a caller's own header went on: {seen:?}");
        assert_eq!(seen.method, "GET");
    }

    // What each holds: the guests' own capabilities show as a menu's do, and nothing of the key, the
    // address or the upstream's name is in it.
    for (front, path) in [(&rig.front_a, "/static/a"), (&rig.front_b, "/static/b")] {
        let holds = rig.get(front, "/_grants").await.json();
        let cap = &holds["capabilities"]["search.query"];
        assert_eq!(cap["kind"], "http_route");
        assert_eq!(cap["call"], "/call/search.query");
        assert_eq!(cap["path"], template(path));
        assert_eq!(cap["methods"], json!(["GET"]));
        assert_eq!(cap["limits"]["per_minute"], 1000, "the ceiling the part wrote: {cap}");
        assert!(cap["limits"].get("per_day").is_none(), "no day: {cap}");
        assert!(cap.get("used_today").is_none(), "no day is counted: {cap}");
        assert!(cap.get("headers").is_none() || cap["headers"] == json!([]), "{cap}");
        assert!(holds["capabilities"].get("hub.search").is_none(), "a guest holds nothing of the menu: {holds}");
        let text = holds.to_string();
        for s in [KEY_A, KEY_B, HOST_KEY, rig.hub.authority().as_str(), base_a.as_str(), base_b.as_str(), "x-internal-key", "engine"] {
            assert!(!text.contains(s), "the page says {s:?}: {text}");
        }
    }
    let holds = rig.get(&rig.host, "/_grants").await.json();
    assert!(holds["capabilities"].get("search.query").is_none(), "the host holds no own capability: {holds}");
    assert!(holds["capabilities"]["hub.search"].get("used_today").is_some(), "a menu's counts its day: {holds}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_name_is_granted_to_its_slot_alone() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(&base, "/static/a", KEY_A))).await, json!({"ok": true}));
    // A grant of the menu under an own name is the menu's refusal, and nothing of the own part's.
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({"search.query": {}}), None).await["error"], "grant search.query: unknown_capability");

    // The other guest, the client on the host: not granted, and nothing is sent.
    let sent = rig.hub.calls().len();
    assert_eq!(rig.get(&rig.front_b, &own_call("/static/a", 1)).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.get(&rig.host, &own_call("/static/a", 1)).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.hub.calls().len(), sent);
    assert!(rig.own_of(UID_B).is_none());

    // The slot cleared and set again for another sandbox: the same uid, nothing of the old one's own.
    assert_eq!(runner.clear(SLOT_A).await["ok"], json!(true));
    assert!(rig.own_of(UID_A).is_none());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-9", true, json!({}), None).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 2)).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.hub.calls().len(), sent, "nothing reached the API");

    // With a new key, for the new sandbox: its key is the one sent, and the old one never again.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-9", true, json!({}), Some(part(&base, "/static/a", KEY_B))).await, json!({"ok": true}));
    let r = rig.get(&rig.front_a, &own_call("/static/a", 3)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    assert_eq!(calls.last().unwrap().header("authorization"), Some(format!("Bearer {KEY_B}").as_str()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clients_capability_named_as_the_menus_is_the_clients_in_its_sandbox_and_nowhere_else() {
    // Proposal 0016, `R-88`: the menu has `search.query` (a route on the host's upstream, with
    // the host's key), and sandbox A's own part has a capability of that name too. In A the name
    // is the client's: called, listed, counted, kept in the audit and labelled as the client's,
    // with nothing of the menu's. In B, granted the menu's, and for the client on the host, the
    // name is the menu's, as before.
    let rig = Rig::with_menu(true, None, &["search.query"]).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(&base, "/static/a", KEY_A))).await, json!({"ok": true}));
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({"search.query": {}}), None).await, json!({"ok": true}));

    // A's call goes by its own definition and its own key; the menu's path is not its.
    let r = rig.get(&rig.front_a, &own_call("/static/a", 1)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(format!("Bearer {KEY_A}").as_str()));
    let sent = rig.hub.calls().len();
    assert_ne!(rig.get(&rig.front_a, "/call/search.query/static/host/1").await.status, 200, "the menu's route is not A's");
    assert_eq!(rig.hub.calls().len(), sent, "nothing went out with the host's key for A");
    // B, and the client on the host, call the menu's, with the host's key.
    for front in [&rig.front_b, &rig.host] {
        let r = rig.get(front, "/call/search.query/static/host/2").await;
        assert_eq!(r.status, 200, "{}: {}", front.display(), r.text());
        assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(format!("Bearer {HOST_KEY}").as_str()));
    }

    // `GET /_grants`: A's is the client's, with its own route and no day; B's is the host's.
    let a = rig.get(&rig.front_a, "/_grants").await.json();
    let cap = &a["capabilities"]["search.query"];
    assert_eq!(cap["supplier"], "client", "{a}");
    assert_eq!(cap["call"], "/call/search.query");
    assert!(cap.get("used_today").is_none(), "{a}");
    assert_eq!(a["capabilities"].as_object().unwrap().len(), 1, "{a}");
    let b = rig.get(&rig.front_b, "/_grants").await.json();
    assert_eq!(b["capabilities"]["search.query"]["supplier"], "host", "{b}");
    assert!(b["capabilities"]["search.query"].get("used_today").is_some(), "{b}");

    // In one slot a name is one capability: where the part has it, a grant of that name is the
    // client's and takes the value `{}` alone (`R-90`); a menu grant's value for it is refused
    // whole, and the slot keeps what it held.
    let menu_value = json!({"search.query": {"scope": {}}});
    let both = runner.set(SLOT_A, UID_A, "sw-a-1", true, menu_value.clone(), Some(part(&base, "/static/a", KEY_A))).await;
    assert_eq!(both["error"], "grant search.query: bad_grant", "{both}");
    let kept = runner.set(SLOT_A, UID_A, "sw-a-1", true, menu_value.clone(), Some(part(&base, "/static/a", KEY_A))).await;
    assert_eq!(kept["error"], "grant search.query: bad_grant", "{kept}");
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 2)).await.status, 200, "A still holds its own");
    // A part given to B beside its grant of that name: the same.
    let b_both = runner.set(SLOT_B, UID_B, "sw-a-2", true, menu_value, Some(part(&base, "/static/b", KEY_B))).await;
    assert_eq!(b_both["error"], "grant search.query: bad_grant", "{b_both}");

    // The audit, the metrics and the counters say who supplied each call.
    let rows = rig.audit(5).await;
    let of = |sandbox: &str| rows.iter().filter(|r| r.sandbox == sandbox && r.capability == "search.query" && r.outcome == "granted").map(|r| r.supplier).collect::<Vec<_>>();
    assert_eq!(of("sw-a-1"), vec![Some(own::Supplier::Client); 2], "{rows:?}");
    assert_eq!(of("sw-a-2"), vec![Some(own::Supplier::Host)], "{rows:?}");
    let metrics = rig.metrics();
    assert!(metrics.contains("capability=\"own.*\",outcome=\"granted\"} 2"), "{metrics}");
    assert!(metrics.contains("capability=\"search.query\",outcome=\"granted\"} 1"), "B's alone: {metrics}");
    assert_eq!(runner.clear(SLOT_A).await["caps"]["search.query"]["supplier"], "client");
    assert_eq!(runner.clear(SLOT_B).await["caps"]["search.query"]["supplier"], "host");
}

/// HS-206, the invariant at the gateway: a slot's call to a name is served from its own part if
/// and only if its `set` named it in `own_grants` and the part on that line has it, and from the
/// menu if and only if the name is a key of its `grants`; never both, and never by inference
/// from whether a part is held. The menu and the part both have `search.query` here, the case
/// in which a wrong guess would put the client's name on the host's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_is_served_by_the_supplier_its_field_names_and_never_by_inference() {
    let rig = Rig::with_menu(true, None, &["search.query"]).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let held = part(&base, "/static/a", KEY_A);
    let host_route = "/call/search.query/static/host/1";
    let last_key = |rig: &Rig| rig.hub.calls().last().and_then(|c| c.header("authorization").map(str::to_string));
    let supplier = |page: Value| page["capabilities"]["search.query"]["supplier"].clone();

    // In `own_grants`, and the part has it: the part's, with the part's key, listed as the client's.
    assert_eq!(runner.set_fields(json!({}), json!(["search.query"]), held.clone()).await, json!({"ok": true}));
    let r = rig.get(&rig.front_a, &own_call("/static/a", 1)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(last_key(&rig), Some(format!("Bearer {KEY_A}")));
    assert_eq!(supplier(rig.get(&rig.front_a, "/_grants").await.json()), json!("client"));
    let sent = rig.hub.calls().len();
    assert_ne!(rig.get(&rig.front_a, host_route).await.status, 200, "the menu's route is not the part's");
    assert_eq!(rig.hub.calls().len(), sent, "nothing went out on the host's key");

    // Each of these is refused whole, and the slot keeps the part's grant as it was.
    for (grants, own_grants, own, error) in [
        // In `own_grants`, and the line holds no part: refused, whatever the menu has.
        (json!({}), json!(["search.query"]), Value::Null, "own: capability search.query: not_allowed"),
        // In `own_grants`, and the part on the line has no capability of that name.
        (json!({}), json!(["search.query"]), json!({"upstreams": held["upstreams"], "keys": held["keys"]}), "own: capability search.query: not_allowed"),
        // A key of `grants` the part on the line also has: never the client's by that road.
        (json!({"search.query": {}}), json!([]), held.clone(), "grant search.query: bad_grant"),
        // In both fields.
        (json!({"search.query": {}}), json!(["search.query"]), held.clone(), "grant search.query: bad_grant"),
    ] {
        let answer = runner.set_fields(grants.clone(), own_grants.clone(), own).await;
        assert_eq!(answer["error"], error, "{grants} {own_grants}: {answer}");
        let r = rig.get(&rig.front_a, &own_call("/static/a", 2)).await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(last_key(&rig), Some(format!("Bearer {KEY_A}")), "still the part's");
    }
    // A line without `own_grants` is refused, and changes nothing either.
    let missing = json!({"op": "set", "slot": SLOT_A, "uid": UID_A, "generation": GENERATION,
        "principal": {"client": "agent-a", "sandbox": "sw-a-1", "session": "s-1", "trusted": true},
        "grants": {"search.query": {}}, "own": null});
    assert_eq!(runner.say(missing).await["error"], hostside_gateway::table::OWN_GRANTS_MISSING, "a line without the field is not taken");
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 3)).await.status, 200);

    // Held and not granted: not served by the part, and not by the menu in its place.
    assert_eq!(runner.set_fields(json!({}), json!([]), held.clone()).await, json!({"ok": true}));
    let sent = rig.hub.calls().len();
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 4)).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.get(&rig.front_a, host_route).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.hub.calls().len(), sent, "nothing was sent");

    // No part, and a key of `grants`: the menu's, on the host's key, listed as the host's.
    assert_eq!(runner.set_fields(json!({"search.query": {}}), json!([]), Value::Null).await, json!({"ok": true}));
    let r = rig.get(&rig.front_a, host_route).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(last_key(&rig), Some(format!("Bearer {HOST_KEY}")));
    assert_eq!(supplier(rig.get(&rig.front_a, "/_grants").await.json()), json!("host"));

    // Every served call's row carries the supplier its grant named.
    // Seven served (six of the part's, then the menu's) and three refused.
    let rows = rig.audit(10).await;
    let served: Vec<_> = rows.iter().filter(|r| r.capability == "search.query" && r.outcome == "granted").map(|r| r.supplier).collect();
    let (client, host) = (served.iter().filter(|s| **s == Some(own::Supplier::Client)).count(), served.iter().filter(|s| **s == Some(own::Supplier::Host)).count());
    assert_eq!((client, host, served.len()), (6, 1, 7), "{rows:?}");
}

/// A name that changes supplier in one sandbox (the menu's, then the client's) is another
/// capability: its minute's window and its counts start afresh (proposal 0016, `R-88`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_changes_supplier_has_windows_and_counts_of_its_own() {
    let rig = Rig::with_menu(true, None, &["search.query"]).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), None).await, json!({"ok": true}));
    for i in 0..3 {
        assert_eq!(rig.get(&rig.front_a, &format!("/call/search.query/static/host/{i}")).await.status, 200);
    }
    // The same sandbox, now holding a capability of that name of its client's with a minute of two.
    let mut tight = part(&base, "/static/a", KEY_A);
    tight["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 2, "concurrent": 4});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(tight)).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.status, 200, "the menu's three calls are not the client's minute");
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 2)).await.status, 200);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 3)).await.refusal(), (429, "rate_limit"));
    // The counts are the client's alone: the host's three are not given to it.
    let caps = runner.clear(SLOT_A).await["caps"].clone();
    assert_eq!(caps["search.query"], json!({"granted": 2, "refused": {"rate_limit": 1}, "supplier": "client"}), "{caps}");
}

/// Proposal 0016, `R-90` and `R-87`: two capabilities sent, one granted. The guest calls the granted
/// one; the other answers `not_granted`, as any name not granted does, and nothing is sent for it;
/// `GET /_grants` lists the granted one alone, and nothing of the other's definition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_capability_is_called_and_listed_only_once_granted() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut two = part(&base, "/static/a", KEY_A);
    two["capabilities"]["search.items"] = json!({ "kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": "/static/held/{id}" });
    assert_eq!(runner.set_exact(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), Some(two.clone())).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.status, 200);
    let sent = rig.hub.calls().len();
    assert_eq!(rig.get(&rig.front_a, "/call/search.items/static/held/1").await.refusal(), (403, "not_granted"));
    assert_eq!(rig.hub.calls().len(), sent, "nothing sent for the held one");
    let page = rig.get(&rig.front_a, "/_grants").await.json();
    let caps = page["capabilities"].as_object().unwrap();
    assert_eq!(caps.keys().collect::<Vec<_>>(), vec!["search.query"], "{page}");
    assert!(!page.to_string().contains("/static/held"), "nothing of the held one's definition: {page}");
    // Granted by a change of grants alone, the part kept: callable and listed.
    assert_eq!(runner.set_exact(SLOT_A, UID_A, "sw-a-1", true, json!({"search.items": {}}), Some(two)).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, "/call/search.items/static/held/2").await.status, 200);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 2)).await.refusal(), (403, "not_granted"), "ungranted");
    let page = rig.get(&rig.front_a, "/_grants").await.json();
    assert_eq!(page["capabilities"].as_object().unwrap().keys().collect::<Vec<_>>(), vec!["search.items"], "{page}");
    assert_eq!(page["capabilities"]["search.items"]["supplier"], "client");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_own_names_are_one_label_in_the_metrics_and_neither_name_is_in_them() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut two = part(&base, "/static/a", KEY_A);
    two["capabilities"]["search.items"] = json!({ "kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": "/static/items/{id}" });
    for name in ["search.query", "search.items"] {
        two["capabilities"][name]["ceiling"] = json!({"per_minute": 1000});
    }
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(two)).await, json!({"ok": true}));
    // Two own names, called: two and three times; and a third the slot does not hold.
    for i in 0..2 {
        assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", i)).await.status, 200);
    }
    for i in 0..3 {
        assert_eq!(rig.get(&rig.front_a, &format!("/call/search.items/static/items/{i}")).await.status, 200);
    }
    assert_eq!(rig.get(&rig.front_a, "/call/search.none/x").await.refusal(), (403, "not_granted"));
    // The metrics: the five under one label, and none of the names anywhere in the text.
    let metrics = rig.metrics();
    assert!(metrics.contains("capability=\"own.*\",outcome=\"granted\"} 5"), "{metrics}");
    assert!(metrics.contains("capability=\"(others)\",outcome=\"not_granted\"} 1"), "{metrics}");
    for name in ["search.query", "search.items", "search.none"] {
        assert!(!metrics.contains(name), "the metrics say {name:?}: {metrics}");
    }
    // The slot's counters, by the runner's `clear`, do answer each name under itself.
    let caps = runner.clear(SLOT_A).await["caps"].clone();
    assert_eq!(caps["search.query"]["granted"], 2, "{caps}");
    assert_eq!(caps["search.items"]["granted"], 3, "{caps}");
    assert!(caps.get("search.none").is_none(), "{caps}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_refusal_refuses_the_whole_set_and_the_slot_keeps_what_it_held() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/held", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 1000});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"hub.search": {}}), Some(held.clone())).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/held", 0)).await.status, 200);

    let nine: Vec<String> = (0..9).map(|i| format!("u{i}")).collect();
    let many = |part: &mut Value| {
        part["upstreams"] = json!({});
        for n in &nine {
            part["upstreams"][n] = json!({ "kind": "http", "base": "https://x.example" });
        }
    };
    let mut too_many = held.clone();
    many(&mut too_many);
    let mut bad_kind = held.clone();
    bad_kind["upstreams"]["engine"]["kind"] = json!("unknown");
    let mut nowhere = held.clone();
    nowhere["capabilities"]["search.query"]["upstream"] = json!("nowhere");
    let mut key_nowhere = held.clone();
    key_nowhere["keys"]["elsewhere"] = json!(KEY_B);
    // A key for an upstream that has no `auth`: no key is its own, so none belongs.
    let mut stray_key = held.clone();
    stray_key["upstreams"]["plain"] = json!({ "kind": "http", "base": "https://plain.example" });
    stray_key["keys"]["plain"] = json!(KEY_B);
    let mut nine_caps = held.clone();
    nine_caps["capabilities"] = json!({});
    for i in 0..9 {
        nine_caps["capabilities"][format!("c{i}")] = json!({ "kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": "/x/{id}" });
    }
    let mut roots = held.clone();
    roots["upstreams"]["engine"]["ca_file"] = json!("/etc/hostside-gateway/own-ca.pem");
    let mut backend = held.clone();
    backend["capabilities"]["search.query"] = json!({"kind":"backend", "upstream":"engine", "methods":["GET"], "allow_prefixes":["/"]});
    let mut no_key = held.clone();
    no_key["keys"] = json!({});
    let mut long_key = held.clone();
    long_key["keys"]["engine"] = json!(format!("{}{}", KEY_A, "x".repeat(4096)));
    let mut per_day = held.clone();
    per_day["capabilities"]["search.query"]["ceiling"] = json!({"per_day": 5});
    let mut not_allowed = held.clone();
    not_allowed["upstreams"]["engine"]["allow_private"] = json!(true);
    let mut credential_header = header_part(&base, "/static/held", "X-Internal-Key", KEY_A);
    credential_header["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 1000});
    credential_header["capabilities"]["search.query"]["allow_headers"] = json!(["x-internal-key"]);

    let cases: Vec<(&str, Value)> = vec![
        ("not_a_part", json!(5)),
        ("not_a_part", json!({"upstreams": [], "capabilities": {}, "keys": {}})),
        ("too_many", too_many),
        ("too_many", nine_caps),
        ("kind", bad_kind),
        ("kind", backend),
        ("upstream", nowhere),
        ("no_upstream", key_nowhere),
        ("key", stray_key),
        ("no_key", no_key),
        ("key", long_key),
        ("per_day", per_day),
        ("not_allowed", not_allowed),
        ("not_allowed", roots),
        ("not_allowed", credential_header),
        ("bad_definition", json!({"upstreams": {"engine": {"kind": "http", "base": base, "timeout_secs": 0}}, "capabilities": {}, "keys": {}})),
    ];
    // Nothing of a definition is in the error: not an address, a key, an upstream's name, a path.
    let secrets = [base.as_str(), KEY_A, KEY_B, "own-ca.pem", "plain.example", "x.example", "static/held"];
    let kept = rig.own_of(UID_A).unwrap();
    for (word, part) in &cases {
        // The grants of the refused set: a tightening of the menu's grant, which must not land either.
        let grants = json!({"hub.search": {"limits": {"per_day": 5}}});
        let reply = runner.set(SLOT_A, UID_A, "sw-a-1", true, grants, Some(part.clone())).await;
        assert_eq!(reply["ok"], json!(false), "{word}: {part}");
        let error = reply["error"].as_str().unwrap();
        assert!(error.starts_with("own: ") && error.ends_with(&format!(": {word}")), "{word}: {error}");
        assert!(!secrets.iter().any(|s| error.contains(s)), "{word}: the error says something of the definition: {error}");
        // Nothing changed: the grants as they were, the own set the very one it was, and its calls go on.
        let holds = rig.get(&rig.front_a, "/_grants").await.json();
        assert_eq!(holds["capabilities"]["hub.search"]["limits"]["per_day"], json!(1000), "{word}: the refused set's grants landed: {holds}");
        assert!(rig.own_of(UID_A).is_some_and(|s| Arc::ptr_eq(&s, &kept)), "{word}: the own set was replaced");
        assert_eq!(rig.get(&rig.front_a, &own_call("/static/held", 1)).await.status, 200, "{word}");
    }
    // A sender that is not trusted: the field is refused, and the set with it.
    let reply = runner.set(SLOT_A, UID_A, "sw-a-1", false, json!({}), Some(held.clone())).await;
    assert_eq!(reply, json!({"ok": false, "error": "own: part: untrusted"}));
    assert!(rig.own_of(UID_A).is_some());
    // Where a name does not pass the menu's rule, no name is said: the literal `(name)` stands in.
    let mut odd = held.clone();
    odd["upstreams"] = json!({ "Engine!": { "kind": "http", "base": "https://x.example" } });
    let reply = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(odd)).await;
    assert_eq!(reply["error"], "own: upstream (name): bad_definition");
    let mut odd = held.clone();
    odd["capabilities"] = json!({ "Own.x": held["capabilities"]["search.query"].clone() });
    let reply = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(odd)).await;
    assert_eq!(reply["error"], "own: capability (name): bad_definition");
    let mut odd = held.clone();
    odd["keys"] = json!({ "Engine!": KEY_A });
    let reply = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(odd)).await;
    assert_eq!(reply["error"], "own: key (name): bad_definition");
    assert!(rig.own_of(UID_A).is_some_and(|s| Arc::ptr_eq(&s, &kept)));

    // Every word the gateway may say is one of the closed list, and the log's line ends with it.
    let words = ["address", "bad_definition", "changed", "key", "kind", "no_key", "no_upstream", "not_a_part", "not_allowed", "over_body_max_bytes", "over_concurrent", "over_max_secs", "over_per_minute", "over_response_max_bytes", "per_day", "socket", "too_many", "untrusted", "upstream"];
    assert_eq!(own::WORDS, words);
    let log = logged();
    let said: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("set refused"))
        .filter_map(|l| l.split("reason=").nth(1))
        .map(|r| r.split(' ').next().unwrap().trim_matches('"'))
        .collect();
    // (The log is every test's in this binary: a line of another's may say a grant's word.)
    for (word, _) in &cases {
        assert!(said.contains(word), "the log never said {word:?}: {said:?}");
    }
    assert!(said.contains(&"untrusted"), "{said:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_of_a_definition_reaches_a_refusal_the_log_the_audit_the_metrics_or_the_database() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let authority = rig.hub.authority();
    let (key, header, prefix) = ("own-key-of-agent-a-sandbox-1-7f3e9c", "x-internal-key", "private-path");
    let base = format!("http://{authority}");
    let api_hub = Hub::start(None, None, &[]).await;
    let api_base = format!("http://{}", api_hub.authority());
    let api_key = "api-secret-key-92c5d7";
    let api_description = "api-secret-description-92c5d7";
    let api_prefix = "/static/api-private-92c5d7";
    let api_header = "x-api-private-92c5d7";
    let api_query = "api-query-92c5d7";
    let api_path = format!("{api_prefix}/item");
    let mut held = header_part(&base, &format!("/static/{prefix}"), header, key);
    held["upstreams"]["api-private"] = json!({"kind":"http", "base":api_base, "auth":{"kind":"bearer"}});
    held["keys"]["api-private"] = json!(api_key);
    held["capabilities"]["api"] = json!({"kind":"http_api", "upstream":"api-private", "description":api_description, "methods":["GET"], "allow_prefixes":[api_prefix], "allow_headers":[api_header], "allow_query_keys":[api_query]});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    let mut refused = held.clone();
    refused["capabilities"]["search.query"]["allow_headers"] = json!([header]);
    let reply = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(refused)).await;
    assert_eq!(reply["error"], "own: capability search.query: not_allowed");

    let mut heard = Vec::new();
    for i in 0..3 {
        heard.push(rig.send(&rig.front_a, &own_call(&format!("/static/{prefix}"), i), &CALLERS_HEADERS).await);
        assert_eq!(heard.last().unwrap().status, 200);
    }
    let api_answer = rig.get(&rig.front_a, &format!("/call/api{api_path}")).await;
    assert_eq!(api_answer.status, 200);
    assert_eq!(api_hub.calls()[0].header("authorization"), Some(format!("Bearer {api_key}").as_str()));
    let api_refusal = rig.get(&rig.front_a, "/call/api/outside").await;
    assert_eq!(api_refusal.refusal(), (403, "scope"));
    assert_eq!(api_hub.calls().len(), 1);
    let grants = rig.get(&rig.front_a, "/_grants").await;
    let api_grant = &grants.json()["capabilities"]["api"];
    assert_eq!(api_grant["description"], api_description);
    assert_eq!(api_grant["paths"], json!([api_prefix]));
    assert_eq!(api_grant["headers"], json!([api_header]));
    assert_eq!(api_grant["query"], json!([api_query]));
    heard.push(grants);
    heard.push(rig.get(&rig.front_b, &own_call("/static/private-path", 0)).await);
    heard.push(rig.get(&rig.host, &own_call("/static/private-path", 0)).await);
    // A call the API refuses, and one it does not answer: the upstream's words are not the caller's either.
    rig.hub.knob(|k| k.redirect = Some((302, "/static/elsewhere".to_string())));
    heard.push(rig.get(&rig.front_a, &own_call("/static/private-path", 3)).await);
    assert_eq!(heard.last().unwrap().status, 302);
    rig.hub.knob(|k| k.redirect = None);
    assert_eq!(rig.hub.calls().len(), 4, "a redirect is not followed");

    let secrets = [key.to_string(), header.to_string(), format!("{authority}/static"), authority.clone(), CALLERS_OWN.to_string(), api_key.to_string(), api_base.clone(), api_hub.authority()];
    let clean = |what: &str, text: &str| {
        for s in &secrets {
            assert!(!text.contains(s.as_str()), "{what} holds {}…", &s[..8.min(s.len())]);
        }
    };
    for r in &heard {
        clean("an answer", &r.text());
        assert!(r.header("x-internal-key").is_none() && r.header("authorization").is_none());
    }
    // The audit: a row per call, under the own name, with the target it asked for.
    let rows = rig.audit(7).await;
    let audit = format!("{rows:?}");
    clean("the audit", &audit);
    // The called path is intentionally audited. No other definition fields are.
    let api_secrets = [api_description, api_prefix, api_header, api_query];
    let clean_api = |what: &str, text: &str| {
        for secret in api_secrets { assert!(!text.contains(secret), "{what} holds {secret}"); }
    };
    clean_api("the audit apart from the called target", &audit.replace(&api_path, "<called-path>"));
    assert!(rows.iter().any(|r| r.capability == "api" && r.target == api_path && r.outcome == "granted"));
    clean("the API answer", &api_answer.text());
    clean("the API refusal", &api_refusal.text());
    clean_api("the API answer apart from its echoed target", &api_answer.text().replace(&api_path, "<called-path>"));
    clean_api("the API refusal", &api_refusal.text());
    let own: Vec<&store::AuditRow> = rows.iter().filter(|r| r.capability == "search.query").collect();
    assert_eq!(own.len(), 4, "{rows:?}");
    assert!(own.iter().all(|r| r.caller == "vm" && r.client == "agent-a" && r.sandbox == "sw-a-1"), "{own:?}");
    assert_eq!(own.iter().filter(|r| r.outcome == "granted" && r.target == "/static/private-path/0").count(), 1, "{own:?}");
    // The metrics: every own name is one label, and the name is nowhere else.
    let metrics = rig.metrics();
    clean("the metrics", &metrics);
    clean_api("the metrics", &metrics);
    assert!(metrics.contains("capability=\"own.*\",outcome=\"granted\"} 5"), "three route answers, the redirect, and the API answer: {metrics}");
    assert!(!metrics.contains("search.query"), "{metrics}");
    // The log: the gateway's lines say closed words and counts.
    let log = logged();
    clean("the log", &log);
    clean_api("the log", &log);
    for line in log.lines().filter(|l| l.contains("hostside_gateway")) {
        for s in ["search.query", "://", "/call/", "/items/", "engine", "set refused own"] {
            assert!(!line.contains(s), "the log says {s:?}: {line}");
        }
    }
    assert!(log.contains("set refused"), "the log was captured");
    // The database as it lies on the disk, WAL and all.
    for file in ["audit.db", "audit.db-wal", "audit.db-shm"] {
        let Ok(bytes) = std::fs::read(rig.dir.path().join(file)) else { continue };
        let disk = String::from_utf8_lossy(&bytes);
        clean(file, &disk);
        clean_api(file, &disk.replace(&api_path, "<called-path>"));
    }
    // What the table holds prints nothing of it either, nor what the set hands out for a call.
    let own = rig.gw.table.held_by(UID_A).unwrap().own;
    assert_eq!(own.as_deref().and_then(|s| s.lookup("search.query")).map(|(c, _)| format!("{c:?} {c:#?}")), Some("OwnCapability(..) OwnCapability(..)".to_string()));
    let debug = format!("{own:?} {own:#?} {:?}", own.as_deref().and_then(|s| s.lookup("search.query")));
    clean("the table's Debug", &debug);
    clean_api("the table's Debug", &debug);
    let api_debug = format!("{:?}", own.as_deref().and_then(|s| s.lookup("api")));
    clean("the API lookup Debug", &api_debug);
    clean_api("the API lookup Debug", &api_debug);
    assert_eq!(format!("{own:?}"), "Some(OwnSet(..))");
    assert_eq!(format!("{own:#?}"), "Some(\n    OwnSet(..),\n)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_address_rule_holds_for_an_own_upstream_unless_the_operator_lifts_it() {
    // A lookup seam, as `Target::with_resolver` takes one: a name of the client's own that
    // resolves to the loopback, and one nobody knows.
    let resolver: Resolver = Arc::new(|name: &str| match name.trim_end_matches('.') {
        "loopback.internal.example" => Ok(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
        "nx.internal.example" => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no answer")),
        _ => Err(std::io::Error::other("a name the seam does not know")),
    });
    let rig = Rig::new(false, Some(Arc::clone(&resolver))).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let port = rig.hub.port;

    // `https`, a name, a public address: nothing else, by the menu's own rule for a base. An
    // address written out is for an upstream marked `allow_private`, which no own one is.
    for base in [format!("http://127.0.0.1:{port}/x"), format!("https://127.0.0.1:{port}/x"), format!("https://[::1]:{port}/x"), "https://192.0.2.7/x".to_string()] {
        let reply = set_part(&mut runner, &base).await;
        assert_eq!(reply, json!({"ok": false, "error": "own: upstream engine: address"}), "{base}");
        assert!(rig.own_of(UID_A).is_none(), "{base}");
    }

    // A name is taken at the set, and judged at the call: one that resolves to the loopback is refused
    // before any connection, and nothing is sent. One that resolves to nothing is refused too.
    assert_eq!(set_part(&mut runner, "https://loopback.internal.example").await, json!({"ok": true}));
    // (The caller is told `upstream_error`, as for any upstream that cannot be reached: which
    // name, which address, is not for a caller. The log has the word.)
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 0)).await.refusal(), (502, "upstream_error"));
    assert_eq!(set_part(&mut runner, "https://nx.internal.example").await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.refusal(), (502, "upstream_error"));
    assert_eq!(rig.hub.conns(), 0, "nothing was connected to");
    let log = logged();
    let reasons: Vec<&str> = log.lines().filter(|l| l.contains("an upstream could not be connected to")).filter_map(|l| l.split("reason=").nth(1)).map(|r| r.split(' ').next().unwrap().trim_matches('"')).collect();
    assert_eq!(reasons, ["address_refused", "lookup_failed"], "{log}");

    // The operator's provisional setting: the rule is lifted for every own upstream, and the
    // loopback is reached over plain `http`, by an address and by a name.
    let rig = Rig::new(true, Some(resolver)).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let plain = format!("http://{}/static", rig.hub.authority());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(&plain, "/plain", KEY_A))).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/plain", 2)).await.status, 200);
    let by_name = format!("http://loopback.internal.example:{}/static", rig.hub.port);
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(part(&by_name, "/by-name", KEY_B))).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_b, &own_call("/by-name", 3)).await.status, 200);
    assert_eq!(rig.hub.conns(), 2, "reached by the name, once");
    let calls = rig.hub.calls();
    assert_eq!(calls.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(), ["/static/plain/2", "/static/by-name/3"]);
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {KEY_A}").as_str()));
    assert_eq!(calls[1].header("authorization"), Some(format!("Bearer {KEY_B}").as_str()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewing_keys_keeps_inflight_calls_and_refusal_keeps_new_keys() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;
    held["keys"]["engine"] = json!(KEY_B);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    let mut invalid = held.clone();
    invalid["keys"]["unknown"] = json!(KEY_A);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(invalid)).await["ok"], false);
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    assert_eq!(parse(&raw).status, 200);
    rig.hub.knob(|k| k.stall = None);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.status, 200);
    let calls = rig.hub.calls();
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {KEY_A}").as_str()));
    assert_eq!(calls[1].header("authorization"), Some(format!("Bearer {KEY_B}").as_str()));
}

/// A renewal (proposal 0016, `R-112`) takes fresh keys only for the definitions the slot holds:
/// the same ones swap the keys and a call in flight finishes; a changed upstream (its base),
/// a capability's methods or its path, an upstream or a capability added or gone, is refused
/// `changed`, naming the first that differs, and the slot keeps the keys it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_takes_keys_only_for_the_definitions_held() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 100, "concurrent": 4});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    // The same definitions, a call in flight: the keys swap, and the call finishes.
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;
    let mut fresh = held.clone();
    fresh["keys"]["engine"] = json!(KEY_B);
    assert_eq!(runner.renew(SLOT_A, UID_A, "sw-a-1", fresh.clone()).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = None);
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    assert_eq!(parse(&raw).status, 200, "the call in flight finished");
    assert_eq!(rig.hub.calls()[0].header("authorization"), Some(format!("Bearer {KEY_A}").as_str()), "with the keys it began with");
    // Each change: refused by name, the keys KEY_B still used.
    let changed = |f: &dyn Fn(&mut Value)| {
        let mut p = fresh.clone();
        p["keys"]["engine"] = json!(KEY_A);
        f(&mut p);
        p
    };
    let cases: Vec<(Value, &str)> = vec![
        (changed(&|p| p["upstreams"]["engine"]["base"] = json!("https://elsewhere.example.com")), "own: upstream engine: changed"),
        (changed(&|p| p["capabilities"]["search.query"]["methods"] = json!(["GET", "POST"])), "own: capability search.query: changed"),
        (changed(&|p| p["capabilities"]["search.query"]["path_template"] = json!("/static/b/{id}")), "own: capability search.query: changed"),
        (
            changed(&|p| {
                p["upstreams"]["extra"] = json!({ "kind": "http", "base": base.clone(), "auth": { "kind": "bearer" } });
                p["capabilities"]["extra.read"] = json!({ "kind": "http_route", "upstream": "extra", "methods": ["GET"], "path_template": "/static/x/{id}" });
                p["keys"]["extra"] = json!(KEY_A);
            }),
            "own: upstream extra: changed",
        ),
        (
            changed(&|p| {
                p["capabilities"]["also.read"] = json!({ "kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": "/static/y/{id}" });
            }),
            "own: capability also.read: changed",
        ),
    ];
    for (p, says) in cases {
        assert_eq!(runner.renew(SLOT_A, UID_A, "sw-a-1", p).await, json!({"ok": false, "error": says}));
        assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.status, 200);
        assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(format!("Bearer {KEY_B}").as_str()), "{says}: the keys it had");
    }
    // A `changed` refusal with a call in flight: the slot's part, and its calls, as they were.
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let before = rig.hub.calls().len();
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 2), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == before + 1).await;
    let moved = changed(&|p| p["upstreams"]["engine"]["base"] = json!("https://elsewhere.example.com"));
    assert_eq!(runner.renew(SLOT_A, UID_A, "sw-a-1", moved).await, json!({"ok": false, "error": "own: upstream engine: changed"}));
    rig.hub.knob(|k| k.stall = None);
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    assert_eq!(parse(&raw).status, 200, "the call in flight finished under the part it began on");
    assert_eq!(rig.hub.calls()[before].header("authorization"), Some(format!("Bearer {KEY_B}").as_str()));
    // An upstream gone: the slot holding two, a renewal of one.
    let mut two = fresh.clone();
    two["upstreams"]["extra"] = json!({ "kind": "http", "base": base.clone(), "auth": { "kind": "bearer" } });
    two["capabilities"]["extra.read"] = json!({ "kind": "http_route", "upstream": "extra", "methods": ["GET"], "path_template": "/static/x/{id}" });
    two["keys"]["extra"] = json!(KEY_B);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(two)).await, json!({"ok": true}));
    assert_eq!(runner.renew(SLOT_A, UID_A, "sw-a-1", fresh.clone()).await, json!({"ok": false, "error": "own: upstream extra: changed"}));
    // A slot that holds no part: nothing to renew.
    assert_eq!(runner.renew(SLOT_B, UID_B, "sw-b-1", fresh).await, json!({"ok": false, "error": "own: part: changed"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_only_swap_keeps_the_minute_and_the_concurrency_honest() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 2, "concurrent": 1});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));

    // A call in flight under the set holds the capability's one concurrency permit.
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;

    // The keys alone change: the old-set call's permit still counts across the swap.
    held["keys"]["engine"] = json!(KEY_B);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.refusal(), (429, "concurrency"));

    // The call ends, and releases its permit once: the next call is admitted. The minute's
    // count carried too (two admits this minute), so the one after that is refused.
    rig.hub.knob(|k| k.stall = None);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    assert_eq!(parse(&raw).status, 200);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 2)).await.status, 200);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 3)).await.refusal(), (429, "rate_limit"));
    until("the ended calls free their places", || rig.gw.quotas.inflight() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_still_running_under_an_old_set_after_a_swap_is_ended_by_a_change_a_revoke_a_new_holder_and_a_lost_connection() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let part_a = part(&base, "/static/a", KEY_A);
    let mut part_b = part_a.clone();
    part_b["keys"]["engine"] = json!(KEY_B);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_a.clone())).await, json!({"ok": true}));

    // A change of definitions, after a swap: the call that still runs under the old set ends.
    // The call is held on the hub's gate, which stays shut: its ending at all, and as `403
    // revoked`, is the cut's doing, not the API's answer's.
    let gate = Arc::new(tokio::sync::Notify::new());
    rig.hub.knob(|k| k.api_gate = Some(gate.clone()));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_b.clone())).await, json!({"ok": true}));
    let mut changed = part_b.clone();
    changed["capabilities"]["search.query"]["description"] = json!("changed definition");
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(changed)).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);
    assert!(rig.own_of(UID_A).is_some(), "the slot holds the changed set");

    // A revoke after a swap ends it too, and leaves the slot without the part.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_a.clone())).await, json!({"ok": true}));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 1), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 2).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_b.clone())).await, json!({"ok": true}));
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(json!(null))).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);
    assert!(rig.own_of(UID_A).is_none());

    // A holder change after a swap (the slot now holds another sandbox) ends it too, though the
    // part it sends is the one the slot held.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_a.clone())).await, json!({"ok": true}));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 2), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 3).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_b.clone())).await, json!({"ok": true}));
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-2", true, json!({}), Some(part_b.clone())).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);

    // A lost registration connection after a swap ends the rest.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_a.clone())).await, json!({"ok": true}));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 4), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 4).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part_b.clone())).await, json!({"ok": true}));
    drop(runner);
    assert!(ended(&mut waiting).await);
    until("the connection's end is seen", || rig.own_of(UID_A).is_none()).await;
    rig.hub.knob(|k| k.api_gate = None);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 5)).await.refusal(), (403, "not_granted"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_part_is_refused_and_a_cleared_slot_uses_the_part_sent() {
    let rig = Rig::with_menu(true, None, &["search.query"]).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let held = part(&base, "/static/a", KEY_A);
    assert_eq!(runner.set_exact(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), Some(held.clone())).await, json!({"ok": true}));
    let missing = json!({"op":"set", "slot":SLOT_A, "uid":UID_A, "generation":GENERATION, "principal":{"client":"agent-a", "sandbox":"sw-a-1", "session":"s-1", "trusted":true}, "grants":{"search.query":{}}, "own_grants":[]});
    assert_eq!(runner.say(missing).await["error"], "a set names the slot's own part, or null");
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 7)).await.status, 200);
    assert_eq!(rig.get(&rig.front_a, "/_grants").await.json()["capabilities"]["search.query"]["supplier"], "client");
    runner.clear(SLOT_A).await;
    assert_eq!(runner.set_exact(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), Some(held)).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, "/_grants").await.json()["capabilities"]["search.query"]["supplier"], "client");
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 8)).await.status, 200);
    assert_eq!(runner.set_exact(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), None).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, "/_grants").await.json()["capabilities"]["search.query"]["supplier"], "host");
    assert_eq!(rig.get(&rig.front_a, "/call/search.query/static/host/9").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_set_with_the_same_part_keeps_the_set_and_its_calls_and_null_ends_them() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let held = part(&base, "/static/a", KEY_A);
    let gate = Arc::new(tokio::sync::Notify::new());
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"hub.search": {}}), Some(held.clone())).await, json!({"ok": true}));
    let set = rig.own_of(UID_A).unwrap();

    // A call waiting on the API, and a `set` that changes the grants and sends the same part: the
    // same set is kept, and the call goes on.
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;
    // (The own capability stays granted, `{}`: proposal 0016, `R-90`.)
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"search.query": {}}), Some(held.clone())).await, json!({"ok": true}));
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the kept call did not end");
    assert_eq!(parse(&raw).status, 200);
    assert!(Arc::ptr_eq(&set, &rig.own_of(UID_A).unwrap()));
    assert_eq!(runner.say(json!({"op":"counts", "slot":SLOT_A})).await["caps"]["search.query"]["granted"], 1);
    assert!(rig.get(&rig.front_a, "/_grants").await.json()["capabilities"].get("hub.search").is_none(), "the grants changed");

    // The same part sent again: kept as it is, and a call in flight under it goes on.
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 1), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 2).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"hub.search": {}}), Some(held.clone())).await, json!({"ok": true}));
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the kept call did not end");
    assert_eq!(parse(&raw).status, 200);
    assert!(Arc::ptr_eq(&set, &rig.own_of(UID_A).unwrap()));

    // Another part replaces it, and ends the calls of the old one. The call is held on
    // the hub's gate, which stays shut: its ending, and as `403 revoked`, is the cut's
    // doing, not the API's answer's.
    rig.hub.knob(|k| {
        k.stall = None;
        k.api_gate = Some(gate.clone());
    });
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 2), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 3).await;
    let mut other = held.clone();
    other["capabilities"]["search.query"]["description"] = json!("changed definition");
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(other)).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);
    assert!(!Arc::ptr_eq(&set, &rig.own_of(UID_A).unwrap()));

    // `null` removes it, and ends its calls; the slot and its grants stay.
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 3), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 4).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"hub.search": {}}), Some(json!(null))).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);
    assert!(rig.own_of(UID_A).is_none());
    rig.hub.knob(|k| k.api_gate = None);
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 4)).await.refusal(), (403, "not_granted"));
    assert_eq!(rig.get(&rig.front_a, &host_call(4)).await.status, 200);
    until("the ended calls free their places", || rig.gw.quotas.inflight() == 0).await;
    let rows = rig.audit(6).await;
    assert_eq!(rows.iter().filter(|r| r.outcome == "refused:revoked" && r.capability == "search.query").count(), 2, "{rows:?}");
}

/// A call cut by its set's end: the connection ends with `403 revoked` while the hub
/// still holds the call on its gate, which the test never opens — so it was the cut
/// that ended it, and nothing the API said, however slow the machine. (The old form
/// timed the cut against a second; under load the timing said nothing of the gateway
/// and failed on a sound one.)
async fn ended(waiting: &mut UnixStream) -> bool {
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the call went on waiting");
    parse(&raw).refusal() == (403, "revoked")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_keeps_a_slots_own_set_and_the_runners_end_clears_it() {
    let rig = Rig::new(true, None).await;
    let base = format!("http://{}", rig.hub.authority());
    let held = part(&base, "/static/a", KEY_A);
    let gate = Arc::new(tokio::sync::Notify::new());
    let mut first = Runner::claim(&rig, INSTANCE, json!([])).await;
    assert_eq!(first.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    let set = rig.own_of(UID_A).unwrap();

    // A call in flight, and the runner's next connection claiming the slot by number and generation:
    // kept whole, the call goes on.
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 1).await;
    let mut second = Runner::claim(&rig, INSTANCE, json!([[SLOT_A, GENERATION]])).await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the kept call did not end");
    assert_eq!(parse(&raw).status, 200);
    assert!(Arc::ptr_eq(&set, &rig.own_of(UID_A).unwrap()));
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.status, 200);
    drop(first);

    // Another runner process, while this one's connection stands: refused, nothing changes.
    let other = UnixStream::connect(&rig.reg).await.unwrap();
    let (r, w) = other.into_split();
    let mut other = Runner { writer: w, reader: tokio::io::BufReader::new(r) };
    assert_eq!(other.say(json!({"op": "claim", "instance": INSTANCE + 1, "slots": [[SLOT_A, GENERATION]]})).await["ok"], json!(false));
    assert!(Arc::ptr_eq(&set, &rig.own_of(UID_A).unwrap()));

    // A claim under another generation: the slot is not kept, and its calls end. A call in
    // flight under the set is held on the hub's gate, which stays shut: with the claim's
    // answer back and the call over with `403 revoked`, it was the claim that ended it, and
    // nothing the API said — however slow the machine (the old form timed the claim against
    // a second, which under load said nothing of the gateway and failed on a sound one).
    rig.hub.knob(|k| k.api_gate = Some(gate.clone()));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 2), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() == 3).await;
    assert_eq!(second.say(json!({"op": "claim", "instance": INSTANCE, "slots": [[SLOT_A, GENERATION + 1]]})).await, json!({"ok": true}));
    assert!(ended(&mut waiting).await);
    assert!(rig.own_of(UID_A).is_none());
    rig.hub.knob(|k| k.api_gate = None);

    // Set again, and the connection's end: gone.
    assert_eq!(second.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held.clone())).await, json!({"ok": true}));
    assert!(rig.own_of(UID_A).is_some());
    drop(second);
    until("the connection's end is seen", || rig.own_of(UID_A).is_none()).await;
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 3)).await.refusal(), (403, "not_granted"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_call_counts_no_day_and_holds_its_minute_and_its_concurrency() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 1000, "concurrent": 8});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({"hub.search": {}}), Some(held.clone())).await, json!({"ok": true}));
    // Sixty calls: more than any kind's day, and the day store is never asked.
    for i in 0..60 {
        assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", i)).await.status, 200);
    }
    assert_eq!(rig.get(&rig.front_a, &host_call(0)).await.status, 200);
    let rows = rig.audit(61).await;
    assert_eq!(rows.iter().filter(|r| r.capability == "search.query" && r.outcome == "granted").count(), 60);
    let days = rig.gw.store.used_today("agent-a").await;
    assert_eq!(days.get("hub.search"), Some(&1), "a menu's call counts its day: {days:?}");
    assert!(!days.contains_key("search.query"), "an own call counts no day: {days:?}");
    let holds = rig.get(&rig.front_a, "/_grants").await.json();
    assert!(holds["capabilities"]["search.query"].get("used_today").is_none());

    // The minute's and the concurrency's are the kind's, held per sandbox and name as a menu's are.
    let mut tight = part(&base, "/static/t", KEY_A);
    tight["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 2, "concurrent": 1});
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(tight)).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_b).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/t", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || rig.hub.calls().len() >= 62).await;
    assert_eq!(rig.get(&rig.front_b, &own_call("/static/t", 1)).await.refusal(), (429, "concurrency"));
    // The other sandbox's own call, of the same name, is not held against it.
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 100)).await.status, 200);
    rig.hub.knob(|k| k.stall = None);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the call did not end");
    assert_eq!(parse(&raw).status, 200);
    assert_eq!(rig.get(&rig.front_b, &own_call("/static/t", 2)).await.status, 200);
    assert_eq!(rig.get(&rig.front_b, &own_call("/static/t", 3)).await.refusal(), (429, "rate_limit"));
    // The counters answer a `clear` under the own name, as a menu's do.
    let caps = runner.clear(SLOT_B).await["caps"].clone();
    assert!(caps.get("search.query").is_some(), "{caps}");
}

/// HS-203: a capability a client supplies with no `ceiling` written takes the host's
/// maxima, not the menu's — an own capability has no limit unless its definition writes
/// one: eight calls in a row inside one minute are granted (the menu's table would
/// refuse the sixth `rate_limit`), and a body of 100 KiB is taken (the menu's would
/// refuse it `too_large`); a key the part WRITES still wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_capability_with_no_ceiling_takes_the_hosts_maxima() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    // An `http_api` of the client's, no `ceiling` written, on slot A; the same shape
    // with `per_minute = 3` written, on slot B. Hosts in tests are under example.com
    // or the recorder; keys look like `OWN-KEY-a1`.
    let api = |path: &str| json!({ "kind": "http_api", "upstream": "engine", "methods": ["GET", "POST"], "allow_prefixes": [path] });
    let mut plain = part(&base, "/static/a", KEY_A);
    plain["capabilities"]["search.query"] = api("/static/a");
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(plain)).await, json!({"ok": true}));
    let mut tight = part(&base, "/static/b", KEY_B);
    let mut defined = api("/static/b");
    defined["ceiling"] = json!({"per_minute": 3});
    tight["capabilities"]["search.query"] = defined;
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(tight)).await, json!({"ok": true}));

    // Eight calls in a row, inside the minute: the own default has no minute's limit.
    for i in 0..8 {
        assert_eq!(rig.get(&rig.front_a, &format!("/call/search.query/static/a/{i}")).await.status, 200, "call {i}");
    }
    // A body of 100 KiB, over the menu's 64 KiB: taken whole, and passed on whole.
    let body = vec![b'x'; 100 << 10];
    let posted = call(&rig.front_a, &request("POST", "/call/search.query/static/a/big", &CALLERS_HEADERS, &body)).await;
    assert_eq!(posted.status, 200, "{}", posted.text());
    let calls = rig.hub.calls();
    let seen = calls.last().unwrap();
    assert_eq!((seen.method.as_str(), seen.path.as_str(), seen.body.len()), ("POST", "/static/a/big", 100 << 10), "the API had the whole body");

    // The same capability with `per_minute = 3` written: it wins, and the fourth call
    // in the minute is refused `rate_limit`.
    for i in 0..3 {
        assert_eq!(rig.get(&rig.front_b, &format!("/call/search.query/static/b/{i}")).await.status, 200, "call {i}");
    }
    assert_eq!(rig.get(&rig.front_b, "/call/search.query/static/b/3").await.refusal(), (429, "rate_limit"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_headers_name_is_the_clients_own_and_its_credential_header_is_no_callers() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    // The key in a header of the client's naming: sent under that name alone, in the case it was given.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(header_part(&base, "/static/a", "X-Custom-Token", KEY_A))).await, json!({"ok": true}));
    let r = rig.send(&rig.front_a, &own_call("/static/a", 0), &[("X-Custom-Token", CALLERS_OWN), ("authorization", "Bearer the-guests-own")]).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    let seen = calls.last().unwrap();
    assert_eq!(seen.header("x-custom-token"), Some(KEY_A));
    assert!(seen.header("authorization").is_none() && seen.header("x-api-key").is_none(), "{seen:?}");
    assert!(r.header("x-custom-token").is_none(), "the key comes not back: {:?}", r.headers);

    // A header that is not a credential's: one a request is rerouted or hidden by, or no token.
    for header in ["Capability-Client", "Host", "Cookie", "Proxy-Authorization", "X-Forwarded-For", "Content-Length", "x_token!", "x token", ""] {
        let reply = runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(header_part(&base, "/static/b", header, KEY_B))).await;
        assert_eq!(reply["error"], "own: upstream engine: bad_definition", "{header:?}");
        assert!(rig.own_of(UID_B).is_none());
    }
    // `authorization` is taken, as a bearer's is: the key goes there, and a caller's own never does.
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(header_part(&base, "/static/b", "Authorization", KEY_B))).await, json!({"ok": true}));
    let r = rig.send(&rig.front_b, &own_call("/static/b", 0), &[("Authorization", "Bearer the-guests-own"), ("X-Custom-Token", CALLERS_OWN)]).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    let seen = calls.last().unwrap();
    assert_eq!(seen.header("authorization"), Some(KEY_B));
    assert!(seen.header("x-custom-token").is_none(), "{seen:?}");
    assert!(r.header("authorization").is_none(), "the key comes not back: {:?}", r.headers);
    // A key that is not a header's value: refused, and the set held before is kept as it was.
    let kept = rig.own_of(UID_B).unwrap();
    let mut control = header_part(&base, "/static/b", "X-Custom-Token", "a\u{1}b");
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(control.clone())).await["error"], "own: key engine: key");
    control["keys"]["engine"] = json!("");
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(control)).await["error"], "own: key engine: key");
    assert!(Arc::ptr_eq(&kept, &rig.own_of(UID_B).unwrap()));
}

// ------------------------------------------------- the deadline, the page, the kinds, the ceiling written

/// A tool on an own Unix socket: answers every connection at once, and keeps nothing.
async fn unix_tool(path: &Path, answer: &'static str) -> JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut one = [0; 1];
                if stream.read_exact(&mut one).await.is_err() { break; }
                head.push(one[0]);
                assert!(head.len() < 16384);
            }
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    })
}

/// The name of the socket an own backend test's tool sits on.
const TOOL_SOCKET: &str = "recorder.sock";

/// The deadline is the call's judged limits (`limits.max_secs`, serve.rs),
/// not the menu entry's ceiling: an own capability whose definition writes
/// `max_secs = 1` and an upstream that stalls is cut at about 1 s with the
/// refusal a time cut gives — well before the menu's 600 s (the machine's
/// clock can step, so the test bounds the cut above only).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_capability_is_cut_at_the_max_secs_its_definition_writes() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({ "max_secs": 1 });
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held)).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(30)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || !rig.hub.calls().is_empty()).await;
    let began = Instant::now();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(25), waiting.read_to_end(&mut raw)).await.expect("the call was not cut");
    let cut = began.elapsed();
    assert!(cut < Duration::from_secs(20), "the cut took {cut:?}: the deadline is not the definition's max_secs");
    assert_eq!(parse(&raw).refusal(), (504, "upstream_timeout"), "{}", parse(&raw).text());
    rig.hub.knob(|k| k.stall = None);
}

/// `GET /_grants` shows an own capability's limits as its definition and the
/// host's maxima judge them: no `ceiling` written means no `per_minute` key
/// and the host's numbers for the rest; a `per_minute` the part writes shows
/// as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_grants_page_shows_an_own_capability_no_minute_and_the_hosts_maxima() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    // Hosts in tests are under example.com or the recorder; keys like `OWN-KEY-a1`.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(&base, "/static/a", KEY_A))).await, json!({"ok": true}));
    let mut minute = part(&base, "/static/b", KEY_B);
    minute["capabilities"]["search.query"]["ceiling"] = json!({ "per_minute": 30 });
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(minute)).await, json!({"ok": true}));

    let a = rig.get(&rig.front_a, "/_grants").await.json();
    let limits = &a["capabilities"]["search.query"]["limits"];
    assert!(limits.get("per_minute").is_none(), "no minute's limit, no key: {limits}");
    assert!(limits.get("per_day").is_none(), "no day: {limits}");
    assert_eq!((limits["concurrent"].as_u64(), limits["body_max_bytes"].as_u64(), limits["response_max_bytes"].as_u64(), limits["max_secs"].as_u64()),
        (Some(64), Some(16 << 20), Some(1 << 30), Some(3600)), "{limits}");
    let b = rig.get(&rig.front_b, "/_grants").await.json();
    let limits = &b["capabilities"]["search.query"]["limits"];
    assert_eq!(limits["per_minute"], json!(30), "a written minute shows 30: {limits}");
    assert_eq!(limits["max_secs"], json!(3600), "{limits}");
}

/// The no-ceiling default is the host's maxima for an own `http_route` and an
/// own `backend` too, not the menu's kind: six calls of the route inside one
/// minute are answered where the menu's 5 would refuse the sixth, and eleven
/// of the backend where the menu's 10 would refuse the eleventh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_route_and_backend_with_no_ceiling_answer_more_than_the_menus_minute() {
    let rig = Rig::with_sockets(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    // An own `http_route`, no ceiling: six calls in the minute.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(part(&base, "/static/a", KEY_A))).await, json!({"ok": true}));
    for i in 0..6 {
        assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", i)).await.status, 200, "route call {i}");
    }
    // An own `backend` over its own Unix upstream, no ceiling: eleven calls in the minute.
    let dir = rig.socket_dir("agent-a");
    std::fs::create_dir(&dir).unwrap();
    let tool = unix_tool(&dir.join(TOOL_SOCKET), "ok").await;
    let held = json!({
        "upstreams": { "tool": { "kind": "unix", "socket": TOOL_SOCKET } },
        "capabilities": { "tool.hit": { "kind": "backend", "upstream": "tool", "methods": ["GET"], "allow_prefixes": ["/notes"] } },
        "keys": {},
    });
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(held)).await, json!({"ok": true}));
    for i in 0..11 {
        assert_eq!(rig.get(&rig.front_b, &format!("/call/tool.hit/notes/{i}")).await.status, 200, "backend call {i}");
    }
    tool.abort();
}

/// A `concurrent` an own definition writes is enforced: one call in flight
/// against a stalled upstream, and the second is refused `concurrency`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_concurrency_an_own_definition_writes_is_enforced() {
    let rig = Rig::new(true, None).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut held = part(&base, "/static/a", KEY_A);
    held["capabilities"]["search.query"]["ceiling"] = json!({ "concurrent": 1 });
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(held)).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || !rig.hub.calls().is_empty()).await;
    assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", 1)).await.refusal(), (429, "concurrency"));
    rig.hub.knob(|k| k.stall = None);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), waiting.read_to_end(&mut raw)).await.expect("the call did not end");
    assert_eq!(parse(&raw).status, 200);
}

// ------------------------------------------------------------------ the menu, the check and the start

const BIN: &str = env!("CARGO_BIN_EXE_hostside-gateway");
const OWN_WARNING: &str = "own.allow_private sets allow_private: every own upstream is reached without the address rule, and may be reached without TLS";

fn written(dir: &Path, text: &str) -> PathBuf {
    let file = dir.join("config.toml");
    std::fs::write(&file, text).unwrap();
    file
}

fn lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes).lines().map(String::from).collect()
}

fn check(file: &Path) -> Output {
    Command::new(BIN).arg("--check-config").arg(file).output().unwrap()
}

fn logged_at_start(file: &Path) -> Vec<String> {
    let mut child = Command::new(BIN).arg("--config").arg(file).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let logged = Arc::new(Mutex::new(Vec::new()));
    let reader = BufReader::new(child.stderr.take().unwrap());
    let sink = Arc::clone(&logged);
    let thread = std::thread::spawn(move || {
        for line in reader.lines() {
            sink.lock().unwrap().push(line.unwrap());
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !logged.lock().unwrap().iter().any(|l| l.contains("serving")) {
        let ended = child.try_wait().unwrap();
        assert!(ended.is_none() && Instant::now() < deadline, "the gateway did not start: {ended:?}: {:?}", logged.lock().unwrap());
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    thread.join().unwrap();
    Arc::try_unwrap(logged).ok().unwrap().into_inner().unwrap()
}

#[test]
fn the_menu_may_name_a_capability_own_dot_anything_at_the_load_and_at_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let text = |cap: &str| {
        format!(
            r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
[upstreams.engine]
kind = "http"
base = "https://x.example"
[capabilities.{cap}]
kind = "http_route"
upstream = "engine"
methods = ["GET"]
path_template = "/x"
"#
        )
    };
    // Proposal 0016, `R-102`: the prefix is a name like any other, at the load and at the check.
    for name in ["\"own.x\"", "\"search.x\""] {
        let file = written(dir.path(), &text(name));
        assert_eq!(Config::load(&file).unwrap().warnings, Vec::<String>::new(), "{name}");
        assert!(check(&file).status.success(), "{name}");
    }
}

#[test]
fn the_operators_provisional_setting_is_warned_of_at_the_check_and_once_at_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let text = |own: &str| {
        format!(
            r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
{own}
"#
        )
    };
    let on = written(dir.path(), &text("[own]\nallow_private = true\n"));
    let out = check(&on);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(lines(&out.stderr), [format!("hostside-gateway: WARNING: {OWN_WARNING}")]);
    let logged = logged_at_start(&on);
    let said: Vec<&String> = logged.iter().filter(|l| l.contains(OWN_WARNING)).collect();
    assert_eq!(said.len(), 1, "once at the start");
    assert!(said[0].contains("WARN"), "{}", said[0]);
    // Off, the default: nothing is said.
    let off = written(dir.path(), &text(""));
    assert_eq!(lines(&check(&off).stderr), Vec::<String>::new());
    assert!(!logged_at_start(&off).iter().any(|l| l.contains("allow_private")));
    // The key is the operator's alone: nothing else is read under `[own]`.
    let odd = written(dir.path(), &text("[own]\nallow_private = true\nallow_http = true\n"));
    assert!(!check(&odd).status.success());
    let said = String::from_utf8_lossy(&check(&odd).stderr).to_string();
    assert!(said.contains("unknown field `allow_http`") && said.contains("in `own`"), "an unknown key is refused: {said}");
    assert!(!Config::parse(&text("[own]\nallow_private = \"yes\"\n")).is_ok());
}


#[tokio::test]
async fn own_api_and_route_use_their_own_upstreams() {
    let rig = Rig::new(true, None).await;
    let a = Hub::start(None, None, &[]).await;
    let b = Hub::start(None, None, &[]).await;
    let base_a = format!("http://{}", a.authority());
    let base_b = format!("http://{}", b.authority());
    let mut p = part(&base_a, "/static/a", KEY_A);
    p["upstreams"]["other"] = json!({"kind":"http", "base":base_b, "auth":{"kind":"bearer"}});
    p["keys"]["other"] = json!(KEY_B);
    p["capabilities"]["api"] = json!({"kind":"http_api", "upstream":"other", "methods":["GET"], "allow_prefixes":["/static/api"], "allow_query_keys":["ok"], "allow_headers":["accept"]});
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    for (field, value, word) in [("ceiling", json!({"per_day":1}), "per_day"), ("unknown", json!(true), "not_allowed")] {
        let mut bad = p.clone();
        bad["capabilities"]["api"][field] = value;
        assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(bad)).await["error"], format!("own: capability api: {word}"));
    }
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p)).await, json!({"ok":true}));
    let holds = rig.get(&rig.front_a, "/_grants").await.json();
    assert_eq!(holds["capabilities"]["api"]["paths"], json!(["/static/api"]));
    for secret in [&base_a, &base_b, &KEY_A.to_string(), &KEY_B.to_string()] { assert!(!holds.to_string().contains(secret)); }
    assert_eq!(rig.get(&rig.front_a, "/call/search.query/static/a/1").await.status, 200);
    assert_eq!(rig.send(&rig.front_a, "/call/api/static/api/1?ok=yes", &[("x-unlisted", "no")]).await.status, 200);
    assert_eq!(a.calls()[0].header("authorization"), Some(format!("Bearer {KEY_A}").as_str()));
    assert_eq!(b.calls()[0].header("authorization"), Some(format!("Bearer {KEY_B}").as_str()));
    assert!(b.calls()[0].header("x-unlisted").is_none());
    assert_eq!(rig.get(&rig.front_a, "/call/api/static/no").await.refusal(), (403, "scope"));
    assert_eq!(rig.get(&rig.front_a, "/call/api/static/api/1?no=1").await.refusal(), (400, "bad_request"));
    assert_eq!(call(&rig.front_a, &request("POST", "/call/api/static/api/1", &[], b"")).await.refusal(), (405, "bad_request"));
    assert_eq!(b.calls().len(), 1);
}

#[tokio::test]
async fn mcp_over_an_own_route() {
    let rig = Rig::new(true, None).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, mut release_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let server = tokio::spawn(async move {
        for i in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            loop {
                let mut buf = [0; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..end]);
                    let len = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                    if raw.len() >= end + 4 + len { break; }
                }
            }
            seen_tx.send(String::from_utf8_lossy(&raw).to_ascii_lowercase()).unwrap();
            match i {
                0 => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: session-1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap(),
                1 => {
                    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\ndata: 1\n\n\r\n").await.unwrap();
                    release_rx.recv().await.unwrap();
                    sock.write_all(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n").await.unwrap();
                }
                _ => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap(),
            }
        }
    });
    let mut p = part(&format!("http://{addr}"), "/static/a", KEY_A);
    p["capabilities"]["search.query"] = json!({"kind":"http_route", "upstream":"engine", "methods":["POST","GET","DELETE"], "path_template":"/mcp", "allow_headers":["content-type","accept","mcp-session-id","mcp-protocol-version"], "ceiling":{"per_minute":100}});
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p)).await, json!({"ok":true}));
    let init = call(&rig.front_a, &request("POST", "/call/search.query/mcp", &[("content-type", "application/json"), ("accept", "application/json")], br#"{"method":"initialize"}"#)).await;
    assert_eq!(init.header("mcp-session-id"), Some("session-1"));
    assert_eq!(init.json(), json!({}));
    let init_seen = seen_rx.recv().await.unwrap();
    assert!(init_seen.contains("content-type: application/json") && init_seen.contains("accept: application/json"));
    let mut stream = UnixStream::connect(&rig.front_a).await.unwrap();
    stream.write_all(&request("POST", "/call/search.query/mcp", &[("mcp-session-id", "session-1"), ("mcp-protocol-version", "2025-03-26"), ("accept", "text/event-stream")], b"{}")).await.unwrap();
    let second = seen_rx.recv().await.unwrap();
    for h in ["mcp-session-id: session-1", "mcp-protocol-version: 2025-03-26", "accept: text/event-stream", &format!("authorization: bearer {}", KEY_A.to_ascii_lowercase())] { assert!(second.contains(h), "{h}: {second}"); }
    let mut first = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async { while !first.windows(7).any(|w| w == b"data: 1") { let mut buf = [0; 1024]; let n = stream.read(&mut buf).await.unwrap(); assert!(n > 0); first.extend_from_slice(&buf[..n]); } }).await.unwrap();
    assert!(String::from_utf8_lossy(&first).to_ascii_lowercase().contains("content-type: text/event-stream"));
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut first)).await.expect("the MCP stream did not end").unwrap();
    assert!(String::from_utf8_lossy(&first).contains("data: 2"));
    for method in ["GET", "DELETE"] {
        assert_eq!(call(&rig.front_a, &request(method, "/call/search.query/mcp", &[], b"")).await.status, 200);
        assert!(seen_rx.recv().await.unwrap().starts_with(&method.to_ascii_lowercase()));
    }
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_and_definition_minute_limits_and_menu_are_reported() {
    let ceiling = hostside_gateway::config::OwnCeiling { per_minute: Some(3), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, ceiling, true).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut p = part(&base, "/static/a", KEY_A);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    for id in 0..3 { assert_eq!(rig.get(&rig.front_a, &own_call("/static/a", id)).await.status, 200); }
    let r = rig.get(&rig.front_a, &own_call("/static/a", 3)).await;
    assert_eq!(r.refusal(), (429, "rate_limit"));
    assert!(r.text().contains("3 a minute: this host's limit"), "{}", r.text());
    p["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 2});
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    for id in 0..2 { assert_eq!(rig.get(&rig.front_b, &own_call("/static/a", id)).await.status, 200); }
    let r = rig.get(&rig.front_b, &own_call("/static/a", 2)).await;
    assert_eq!(r.refusal(), (429, "rate_limit"));
    assert!(r.text().contains("2 a minute: the limit its definition asks for"), "{}", r.text());
    p["capabilities"]["search.query"]["ceiling"] = json!({"per_minute": 5});
    let r = runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p)).await;
    assert!(r.to_string().contains("own: capability search.query: over_per_minute"), "{r}");
    assert!(logged().lines().any(|line| line.contains("own capability exceeds host ceiling") && line.contains("asked=5") && line.contains("limit=3") && line.contains("per_minute")), "{}", logged());
    for id in 0..2 { assert_eq!(rig.get(&rig.host, &host_call(id)).await.status, 200); }
    let r = rig.get(&rig.host, &host_call(2)).await;
    assert_eq!(r.refusal(), (429, "rate_limit"));
    assert!(r.text().contains("2 a minute: this capability's ceiling on the host's menu"), "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_concurrency_and_time_limits_are_reported() {
    let ceiling = hostside_gateway::config::OwnCeiling { concurrent: Some(1), max_secs: Some(1), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, ceiling, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let p = part(&base, "/static/a", KEY_A);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p)).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let start = Instant::now();
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || !rig.hub.calls().is_empty()).await;
    let r = rig.get(&rig.front_a, &own_call("/static/a", 1)).await;
    assert_eq!(r.refusal(), (429, "concurrency"));
    assert!(r.text().contains("1 at once: this host's limit"), "{}", r.text());
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    assert!(start.elapsed() < Duration::from_secs(20));
    let r = parse(&raw);
    assert_eq!(r.refusal(), (504, "upstream_timeout"));
    assert!(r.text().contains("1 seconds: this host's limit"), "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lower_definition_concurrency_and_time_are_reported_and_over_limit_refused() {
    let ceiling = hostside_gateway::config::OwnCeiling { concurrent: Some(2), max_secs: Some(2), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, ceiling, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut p = part(&base, "/static/a", KEY_A);
    p["capabilities"]["search.query"]["ceiling"] = json!({"concurrent": 1, "max_secs": 1});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.front_a).await.unwrap();
    waiting.write_all(&request("GET", &own_call("/static/a", 0), &[], b"")).await.unwrap();
    until("the call is with the API", || !rig.hub.calls().is_empty()).await;
    let r = rig.get(&rig.front_a, &own_call("/static/a", 1)).await;
    assert_eq!(r.refusal(), (429, "concurrency"));
    assert!(r.text().contains("1 at once: the limit its definition asks for"), "{}", r.text());
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    let r = parse(&raw);
    assert_eq!(r.refusal(), (504, "upstream_timeout"));
    assert!(r.text().contains("1 seconds: the limit its definition asks for"), "{}", r.text());
    for (key, word) in [("concurrent", "over_concurrent"), ("max_secs", "over_max_secs")] {
        p["capabilities"]["search.query"]["ceiling"] = json!({key: 3});
        let r = runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p.clone())).await;
        assert!(r.to_string().contains(word), "{r}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn menu_concurrency_and_time_limits_are_reported() {
    let rig = Rig::build(true, None, &[], false, Default::default(), true).await;
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    let mut waiting = UnixStream::connect(&rig.host).await.unwrap();
    waiting.write_all(&request("GET", &host_call(0), &[("Connection", "close")], b"")).await.unwrap();
    until("the menu call is with the API", || !rig.hub.calls().is_empty()).await;
    let r = rig.get(&rig.host, &host_call(1)).await;
    assert_eq!(r.refusal(), (429, "concurrency"));
    assert!(r.text().contains("1 at once: this capability's ceiling on the host's menu"), "{}", r.text());
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), waiting.read_to_end(&mut raw)).await.unwrap().unwrap();
    let r = parse(&raw);
    assert_eq!(r.refusal(), (504, "upstream_timeout"));
    assert!(r.text().contains("1 seconds: this capability's ceiling on the host's menu"), "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_and_answer_limits_say_the_number_and_whose_they_are() {
    // HS-204: a refusal by the body or the answer limit names the number and its source. A
    // key the definition WRITES is "the limit its definition asks for"; one it leaves out is
    // the host's `[own] ceiling`, "this host's limit for a client's own capabilities". An
    // answer whose Content-Length is known over the limit is refused before a byte of it
    // streams.
    let ceiling = hostside_gateway::config::OwnCeiling { body_max_bytes: Some(64), response_max_bytes: Some(256), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, ceiling, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut p = part(&base, "/static/a", KEY_A);
    p["capabilities"]["search.query"]["methods"] = json!(["GET", "POST"]);
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    // A request body over the host's ceiling, nothing written: the host's.
    let r = call(&rig.front_a, &request("POST", &own_call("/static/a", 0), &CALLERS_HEADERS, &[b'x'; 65])).await;
    assert_eq!(r.refusal(), (413, "too_large"), "{}", r.text());
    assert!(r.text().contains("the request body is over this capability's limit (64 bytes: this host's limit for a client's own capabilities)"), "{}", r.text());
    // The same limit, the definition's written key: its own.
    p["capabilities"]["search.query"]["ceiling"] = json!({"body_max_bytes": 32});
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    let r = call(&rig.front_b, &request("POST", &own_call("/static/a", 1), &CALLERS_HEADERS, &[b'x'; 33])).await;
    assert_eq!(r.refusal(), (413, "too_large"), "{}", r.text());
    assert!(r.text().contains("the request body is over this capability's limit (32 bytes: the limit its definition asks for)"), "{}", r.text());
    // An answer over the answer limit: the hub's body is padded past the ceiling, says its
    // length, and is refused whole. The written key first, then the host's, nothing written.
    p["capabilities"]["search.query"]["ceiling"] = json!({"response_max_bytes": 128});
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    rig.hub.knob(|k| k.pad = 4096);
    let r = rig.get(&rig.front_b, &own_call("/static/a", 2)).await;
    assert_eq!(r.refusal(), (502, "too_large"), "{}", r.text());
    assert!(r.text().contains("the tool's answer is over this capability's limit (128 bytes: the limit its definition asks for)"), "{}", r.text());
    assert!(!r.text().contains("pppp"), "nothing of the body was streamed: {}", r.text());
    p["capabilities"]["search.query"].as_object_mut().unwrap().remove("ceiling");
    assert_eq!(runner.set(SLOT_B, UID_B, "sw-a-2", true, json!({}), Some(p)).await, json!({"ok": true}));
    let r = rig.get(&rig.front_b, &own_call("/static/a", 3)).await;
    assert_eq!(r.refusal(), (502, "too_large"), "{}", r.text());
    assert!(r.text().contains("the tool's answer is over this capability's limit (256 bytes: this host's limit for a client's own capabilities)"), "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_s_lowered_limit_is_reported_as_its_own() {
    // HS-204: a trusted client's create may lower a menu capability's grant (`limits`), as
    // the broker's `limits` field does; a refusal by that lowered limit says the number and
    // whose: this sandbox's own limit.
    let rig = Rig::build(true, None, &[], false, Default::default(), true).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let grant = json!({"hub.search": {"limits": {"per_minute": 1}}});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, grant, None).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, &host_call(0)).await.status, 200);
    let r = rig.get(&rig.front_a, &host_call(1)).await;
    assert_eq!(r.refusal(), (429, "rate_limit"), "{}", r.text());
    assert!(r.text().contains("1 a minute: this sandbox's own limit"), "{}", r.text());
    // The page shows the sandbox's number where it shows the limits in force.
    let holds = rig.get(&rig.front_a, "/_grants").await.json();
    assert_eq!(holds["capabilities"]["hub.search"]["limits"]["per_minute"], 1, "{holds}");
}

/// HS-204 after HS-206, the sequence a review found: a slot holds its own capability `foo`
/// (the menu also has a capability of that name), whose definition writes `concurrent = 8` and
/// the host's `[own] ceiling` takes it. The gateway restarts with a LOWER ceiling,
/// `concurrent = 4`: the runner's `set` is refused `own: capability foo: over_concurrent`, and
/// nothing is registered for the slot. A later change of grants for it (`own_grants: ["foo"]`,
/// `grants: {}`, the same part) is refused the same way, and the slot has no grants: a call to
/// `foo` is `not_granted`, and at no point is the MENU's `foo` served to it, though the name is
/// on the menu here and a supplier guessed from the name alone would serve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_under_a_lower_ceiling_refuses_the_part_again_and_serves_no_menu_name_in_its_place() {
    // The first gateway: the host takes `concurrent = 8`, and the menu also holds `foo`.
    let high = hostside_gateway::config::OwnCeiling { concurrent: Some(8), ..Default::default() };
    let rig = Rig::build(true, None, &["foo"], false, high, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let base = format!("http://{}", rig.hub.authority());
    let mut p = part(&base, "/static/a", KEY_A);
    p["capabilities"] = json!({"foo": {"kind": "http_route", "upstream": "engine", "methods": ["GET"], "path_template": "/static/a/{id}", "ceiling": {"concurrent": 8}}});
    // The set names `foo` in `own_grants` (the helper grants every capability of the part) and
    // `grants` holds the menu's alone: `{}` here.
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    assert_eq!(rig.get(&rig.front_a, "/call/foo/static/a/1").await.status, 200);
    drop(runner);
    drop(rig);

    // The gateway restarts with the lower ceiling; the runner claims its slot and sets it again.
    let low = hostside_gateway::config::OwnCeiling { concurrent: Some(4), ..Default::default() };
    let rig = Rig::build(true, None, &["foo"], false, low, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([[SLOT_A, GENERATION]])).await;
    let answer = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await;
    assert_eq!(answer["error"], "own: capability foo: over_concurrent", "{answer}");
    assert!(rig.gw.table.held_by(UID_A).is_none(), "nothing is registered for the slot");

    // A later change of grants for the slot: the same fields again, refused the same way, and
    // still nothing registered.
    let answer = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p)).await;
    assert_eq!(answer["error"], "own: capability foo: over_concurrent", "{answer}");
    assert!(rig.gw.table.held_by(UID_A).is_none(), "nothing is registered for the slot");

    // The slot has no grants — `GET /_grants` says no sandbox is registered —, a call to the
    // name is not granted, and nothing was served: the menu's `foo` would have answered on its
    // own route, and did not.
    let page = rig.get(&rig.front_a, "/_grants").await;
    assert_eq!(page.refusal(), (403, "not_granted"), "{}", page.text());
    assert!(page.text().contains("no sandbox is registered for this connection"), "{}", page.text());
    let r = rig.get(&rig.front_a, "/call/foo/static/a/2").await;
    assert_eq!(r.refusal(), (403, "not_granted"), "{}", r.text());
    assert!(rig.hub.calls().is_empty(), "nothing was served, the menu's `foo` least of all: {:?}", rig.hub.calls());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_after_restart_with_lower_ceiling_registers_nothing() {
    let high = hostside_gateway::config::OwnCeiling { concurrent: Some(8), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, high, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let mut p = part(&format!("http://{}", rig.hub.authority()), "/static/a", KEY_A);
    p["capabilities"]["search.query"]["ceiling"] = json!({"concurrent": 8});
    assert_eq!(runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await, json!({"ok": true}));
    drop(runner);
    drop(rig);

    let low = hostside_gateway::config::OwnCeiling { concurrent: Some(4), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, low, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([[SLOT_A, GENERATION]])).await;
    p["keys"]["engine"] = json!(KEY_B);
    let answer = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p.clone())).await;
    assert_eq!(answer["error"], "own: capability search.query: over_concurrent", "{answer}");
    assert!(rig.gw.table.held_by(UID_A).is_none(), "renewal registered nothing");
    // A key renewal (`"renew": true`) of the same part is judged against the ceiling first too:
    // the part is over it, whatever the slot holds, and nothing is registered.
    let answer = runner.renew(SLOT_A, UID_A, "sw-a-1", p).await;
    assert_eq!(answer["error"], "own: capability search.query: over_concurrent", "{answer}");
    assert!(rig.gw.table.held_by(UID_A).is_none(), "a key renewal registered nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_push_pack_over_host_body_ceiling_is_refused() {
    let ceiling = hostside_gateway::config::OwnCeiling { body_max_bytes: Some(1024), ..Default::default() };
    let rig = Rig::build(true, None, &[], false, ceiling, false).await;
    let mut runner = Runner::claim(&rig, INSTANCE, json!([])).await;
    let p = json!({
        "upstreams": {"gh": {"kind": "github_app", "app_id": 1, "installations": {"example-org": 7}}},
        "capabilities": {"repo.push": {"kind": "git_push", "upstream": "gh", "permissions": {"contents": "write"}, "repos": ["example-org/repo"], "branch_prefix": "bot/", "ceiling": {"pack_max_bytes": 1025}}},
        "keys": {"gh": common::app_pem()}
    });
    let answer = runner.set(SLOT_A, UID_A, "sw-a-1", true, json!({}), Some(p)).await;
    assert_eq!(answer["error"], "own: capability repo.push: over_body_max_bytes", "{answer}");
    assert!(rig.gw.table.held_by(UID_A).is_none(), "refusal registered nothing");
}
