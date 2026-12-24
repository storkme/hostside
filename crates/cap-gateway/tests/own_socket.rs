//! Own Unix backends through the slot table and the real gateway call path.
#![allow(clippy::disallowed_types)] // the tests are not behind the walls
use std::collections::BTreeMap;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use hostside_gateway::net::Net;
use hostside_gateway::own::Setting;
use hostside_gateway::serve::{serve_conn, Caller, Gateway};
use hostside_gateway::store::{self, Store};
use hostside_gateway::table::RawSlot;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

mod common;
use common::{call, request, Reply};

const UIDS: [u32; 2] = [921_101, 921_102];
const SOCK: &str = "hidden-tool.sock";
const CAP: &str = "own.notes";

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());
struct Capture;
impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(|| Capture).with_ansi(false).finish()).unwrap();
    });
}

fn part() -> Value {
    json!({"upstreams":{"tool":{"kind":"unix","socket":SOCK}},
        "capabilities":{CAP:{"kind":"backend","upstream":"tool","methods":["GET"],"allow_prefixes":["/notes"],
        "ceiling":{"per_minute":1000,"concurrent":10}}}})
}

struct Rig {
    dir: tempfile::TempDir,
    root: PathBuf,
    marker: String,
    gw: Arc<Gateway>,
    fronts: Vec<PathBuf>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.gw.stop();
        for task in &self.tasks { task.abort(); }
    }
}

impl Rig {
    async fn new(enabled: bool) -> Self {
        Self::with_gateway_uid(enabled, 921_999).await
    }

    async fn with_gateway_uid(enabled: bool, gateway_uid: u32) -> Self {
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().file_name().unwrap().to_string_lossy().into_owned();
        let root = dir.path().join("private-own-root");
        std::fs::create_dir(&root).unwrap();
        let ups = BTreeMap::new();
        let net = Net::build(&ups).unwrap();
        let setting = Setting { addrs: Arc::clone(&net.own), sockets: enabled.then(|| root.clone()), gateway_uid, ..Setting::default() };
        let store = Store::open(&dir.path().join("audit.db"), 30).unwrap();
        let gw = Gateway::with_own(BTreeMap::new(), ups, net, store, setting);
        gw.table.claim(1, 1, &[]).unwrap();
        let mut fronts = Vec::new();
        let mut tasks = Vec::new();
        for (idx, uid) in UIDS.into_iter().enumerate() {
            let path = dir.path().join(format!("front-{idx}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let g = Arc::clone(&gw);
            tasks.push(tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let g = Arc::clone(&g);
                    tokio::spawn(async move { serve_conn(g, stream, Caller::Front(uid)).await; });
                }
            }));
            fronts.push(path);
        }
        Self { dir, root, marker, gw, fronts, tasks }
    }

    fn mkdir(&self, client: &str) -> PathBuf {
        let dir = self.root.join(client);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// The part's capabilities, every one granted (proposal 0016, `R-90`).
    fn set(&self, idx: usize, client: &str, value: Value) -> Result<(), String> {
        let grants: serde_json::Map<String, Value> =
            value.get("capabilities").and_then(Value::as_object).map(|c| c.keys().map(|k| (k.clone(), json!({}))).collect()).unwrap_or_default();
        let slot: RawSlot = serde_json::from_value(json!({"slot":idx + 1,"uid":UIDS[idx],"generation":1,
            "principal":{"client":client,"sandbox":format!("sandbox-{}-{idx}", self.marker),"session":"session-1","trusted":true},
            "grants":{},"own_grants":grants.keys().collect::<Vec<_>>(),"own":value})).unwrap();
        self.gw.table.set(1, slot, &BTreeMap::new())
    }

    async fn get(&self, idx: usize, path: &str, headers: &[(&str, &str)]) -> Reply {
        call(&self.fronts[idx], &request("GET", path, headers, b"")).await
    }
}

/// A single connection, with a deliberately delayed second chunk.
fn tool(path: &Path, answer: &'static str) -> (oneshot::Receiver<String>, oneshot::Sender<()>, JoinHandle<()>) {
    let listener = UnixListener::bind(path).unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let (go_tx, go_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            if stream.read_exact(&mut b).await.is_err() { return; }
            bytes.push(b[0]);
            assert!(bytes.len() < 16384);
        }
        let _ = seen_tx.send(String::from_utf8(bytes).unwrap());
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n").await.unwrap();
        stream.write_all(format!("{:x}\r\n{}\r\n", answer.len(), answer).as_bytes()).await.unwrap();
        let _ = go_rx.await;
        stream.write_all(b"5\r\n tail\r\n0\r\n\r\n").await.unwrap();
    });
    (seen_rx, go_tx, task)
}

#[tokio::test]
async fn backend_stamps_headers_streams_and_lists_without_exposing_socket() {
    let rig = Rig::new(true).await;
    let client_dir = rig.mkdir("alpha");
    rig.set(0, "alpha", part()).unwrap();
    let held = rig.gw.table.held_by(UIDS[0]).unwrap();
    let debug = format!("{:?}", held.own);
    assert!(!debug.contains(SOCK) && !debug.contains("private-own-root"), "{debug}");
    let grants = rig.get(0, "/_grants", &[]).await.json();
    let cap = &grants["capabilities"][CAP];
    assert_eq!(cap["kind"], "backend");
    assert_eq!(cap["methods"], json!(["GET"]));
    assert_eq!(cap["call"], "/call/own.notes");
    let shown = grants.to_string();
    assert!(!shown.contains(SOCK) && !shown.contains("private-own-root"), "{shown}");

    let (seen, go, task) = tool(&client_dir.join(SOCK), "first");
    let mut front = UnixStream::connect(&rig.fronts[0]).await.unwrap();
    front.write_all(&request("GET", "/call/own.notes/notes/item", &[("Authorization", "Bearer private"), ("X-Request-Id", "hello")], b"")).await.unwrap();
    let headers = tokio::time::timeout(Duration::from_secs(5), seen).await.unwrap().unwrap().to_ascii_lowercase();
    for header in ["capability-client: alpha", "capability-caller: vm", "capability-name: own.notes", "capability-session: session-1", "x-request-id: hello"] {
        assert!(headers.contains(header), "missing {header}: {headers}");
    }
    assert!(headers.contains(&format!("capability-sandbox: sandbox-{}-0", rig.marker.to_ascii_lowercase())));
    assert!(!headers.contains("authorization:") && !headers.contains("bearer private"), "{headers}");
    let mut first = vec![0; 4096];
    let mut raw = Vec::new();
    while !raw.windows(5).any(|w| w == b"first") {
        let n = tokio::time::timeout(Duration::from_secs(5), front.read(&mut first)).await.unwrap().unwrap();
        assert_ne!(n, 0); raw.extend_from_slice(&first[..n]);
    }
    assert!(!raw.windows(5).any(|w| w == b" tail"));
    go.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), front.read_to_end(&mut raw)).await.unwrap().unwrap();
    let response = common::parse(&raw);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"first tail");
    assert!(response.whole);
    task.await.unwrap();
    rig.gw.store.flush().await;
    let rows = store::read(&rig.dir.path().join("audit.db"), &store::Query { limit: 100, ..Default::default() }).unwrap();
    assert!(rows.iter().any(|r| r.capability == CAP && r.target == "/notes/item" && r.outcome == "granted"), "{rows:?}");
    let audit = format!("{rows:?}");
    assert!(!audit.contains(SOCK) && !audit.contains("private-own-root"), "{audit}");
}

#[tokio::test]
async fn socket_directory_refusals_and_definition_refusals() {
    let rig = Rig::new(true).await;
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
    std::fs::write(rig.root.join("alpha"), b"not a directory").unwrap();
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
    std::fs::remove_file(rig.root.join("alpha")).unwrap();
    symlink(rig.dir.path(), rig.root.join("alpha")).unwrap();
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
    std::fs::remove_file(rig.root.join("alpha")).unwrap();
    rig.mkdir("alpha");
    for name in ["/bad", "..", ".hidden", &"x".repeat(65)] {
        let mut bad = part(); bad["upstreams"]["tool"]["socket"] = json!(name);
        let error = rig.set(0, "alpha", bad).unwrap_err();
        assert_eq!(error, "own: upstream tool: bad_definition");
        assert!(!error.contains(name));
    }
    let mut bad = part(); bad["keys"] = json!({"tool":"any"});
    assert_eq!(rig.set(0, "alpha", bad).unwrap_err(), "own: key tool: key");
    let mut bad = part(); bad["capabilities"][CAP]["ceiling"]["per_day"] = json!(1);
    assert_eq!(rig.set(0, "alpha", bad).unwrap_err(), "own: capability own.notes: per_day");
    let mut bad = part(); bad["upstreams"]["tool"]["auth"] = json!({});
    assert_eq!(rig.set(0, "alpha", bad).unwrap_err(), "own: upstream tool: not_allowed");
    for kind in ["http_route", "http_api", "git_fetch", "git_push"] {
        let mut bad = part();
        bad["capabilities"][CAP] = match kind {
            "http_route" => json!({"kind":kind,"upstream":"tool","methods":["GET"],"path_template":"/x"}),
            "http_api" => json!({"kind":kind,"upstream":"tool","methods":["GET"],"allow_prefixes":["/"]}),
            "git_fetch" => json!({"kind":kind,"upstream":"tool","permissions":{"contents":"read"}}),
            _ => json!({"kind":kind,"upstream":"tool","permissions":{"contents":"write"},"branch_prefix":"bot/"}),
        };
        assert_eq!(rig.set(0, "alpha", bad).unwrap_err(), "own: capability own.notes: kind", "{kind}");
    }
    for upstream in [json!({"kind":"http","base":"https://x.example"}), json!({"kind":"github_app","app_id":1,"installations":{"example":1}})] {
        let mut bad = part(); bad["upstreams"]["tool"] = upstream;
        assert_eq!(rig.set(0, "alpha", bad).unwrap_err(), "own: capability own.notes: kind");
    }
    assert_eq!(rig.set(0, "..", part()).unwrap_err(), "own: upstream tool: socket");
    let unset = Rig::new(false).await;
    unset.mkdir("alpha");
    assert_eq!(unset.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
}

#[tokio::test]
async fn symlink_after_set_is_refused_before_connecting() {
    let rig = Rig::new(true).await;
    let dir = rig.mkdir("alpha");
    rig.set(0, "alpha", part()).unwrap();
    let elsewhere = rig.dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let listener = UnixListener::bind(elsewhere.join(SOCK)).unwrap();
    std::fs::rename(&dir, rig.root.join("old-alpha")).unwrap();
    symlink(&elsewhere, &dir).unwrap();
    let reply = rig.get(0, "/call/own.notes/notes/x", &[]).await;
    assert_eq!(reply.refusal(), (502, "upstream_error"));
    assert!(!reply.text().contains(SOCK) && !reply.text().contains("private-own-root"));
    assert!(tokio::time::timeout(Duration::from_millis(150), listener.accept()).await.is_err());
    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    let warning = log.lines().find(|line| line.contains("own socket unavailable") && line.contains(&format!("sandbox-{}-0", rig.marker))).expect("warning names the sandbox");
    assert!(warning.contains("own.notes"), "{warning}");
    assert!(!warning.contains(SOCK) && !warning.contains("private-own-root"), "{warning}");
}

#[tokio::test]
async fn a_missing_socket_can_appear_on_the_next_call() {
    let rig = Rig::new(true).await;
    let dir = rig.mkdir("alpha");
    rig.set(0, "alpha", part()).unwrap();
    let reply = rig.get(0, "/call/own.notes/notes/x", &[]).await;
    assert_eq!(reply.refusal(), (502, "upstream_error"));
    assert!(!reply.text().contains(SOCK) && !reply.text().contains("private-own-root"));
    let (seen, go, task) = tool(&dir.join(SOCK), "ready");
    go.send(()).unwrap();
    let reply = rig.get(0, "/call/own.notes/notes/x", &[]).await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, b"ready tail");
    assert!(seen.await.unwrap().contains("capability-client: alpha"));
    task.await.unwrap();
}

#[tokio::test]
async fn equal_socket_names_reach_each_clients_own_directory() {
    let rig = Rig::new(true).await;
    let a = rig.mkdir("alpha");
    let b = rig.mkdir("beta");
    rig.set(0, "alpha", part()).unwrap();
    rig.set(1, "beta", part()).unwrap();
    let (seen_a, go_a, task_a) = tool(&a.join(SOCK), "alpha");
    let (seen_b, go_b, task_b) = tool(&b.join(SOCK), "beta");
    go_a.send(()).unwrap(); go_b.send(()).unwrap();
    let (a, b) = tokio::join!(rig.get(0, "/call/own.notes/notes/x", &[]), rig.get(1, "/call/own.notes/notes/x", &[]));
    assert_eq!(a.body, b"alpha tail"); assert_eq!(b.body, b"beta tail");
    assert!(seen_a.await.unwrap().contains("capability-client: alpha"));
    assert!(seen_b.await.unwrap().contains("capability-client: beta"));
    task_a.await.unwrap(); task_b.await.unwrap();
}

#[tokio::test]
async fn own_backend_rate_limits_are_per_sandbox_and_capability_name() {
    let rig = Rig::new(true).await;
    let dir = rig.mkdir("alpha");
    let mut definitions = part();
    definitions["capabilities"][CAP]["ceiling"]["per_minute"] = json!(1);
    definitions["capabilities"]["own.other"] = definitions["capabilities"][CAP].clone();
    rig.set(0, "alpha", definitions.clone()).unwrap();
    rig.set(1, "alpha", definitions).unwrap();
    let socket = dir.join(SOCK);
    for (idx, cap) in [(0, "own.notes"), (1, "own.notes"), (0, "own.other")] {
        let (seen, go, task) = tool(&socket, "yes");
        go.send(()).unwrap();
        let reply = rig.get(idx, &format!("/call/{cap}/notes/x"), &[]).await;
        assert_eq!(reply.status, 200, "{idx} {cap}: {}", reply.text());
        seen.await.unwrap(); task.await.unwrap();
        std::fs::remove_file(&socket).unwrap();
        if idx == 0 && cap == "own.notes" {
            assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (429, "rate_limit"));
        }
    }
}

#[tokio::test]
async fn socket_name_must_be_a_socket_not_a_link_or_file() {
    let rig = Rig::new(true).await;
    let dir = rig.mkdir("alpha");
    rig.set(0, "alpha", part()).unwrap();
    let elsewhere = rig.dir.path().join("elsewhere.sock");
    let listener = UnixListener::bind(&elsewhere).unwrap();
    let socket = dir.join(SOCK);
    symlink(&elsewhere, &socket).unwrap();
    assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (502, "upstream_error"));
    assert!(tokio::time::timeout(Duration::from_millis(150), listener.accept()).await.is_err());
    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, b"file").unwrap();
    assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (502, "upstream_error"));
    std::fs::remove_file(&socket).unwrap();
    // By the program: rustix has no call for it on a Mac.
    assert!(std::process::Command::new("mkfifo").arg("-m").arg("600").arg(&socket).status().unwrap().success());
    assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (502, "upstream_error"));
}

#[tokio::test]
async fn own_root_is_rechecked_and_gateway_owned_client_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new(true).await;
    rig.mkdir("alpha");
    rig.set(0, "alpha", part()).unwrap();
    std::fs::set_permissions(&rig.root, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
    assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (502, "upstream_error"));
    std::fs::set_permissions(&rig.root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old = rig.dir.path().join("old-root");
    std::fs::rename(&rig.root, &old).unwrap();
    symlink(&old, &rig.root).unwrap();
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
    assert_eq!(rig.get(0, "/call/own.notes/notes/x", &[]).await.refusal(), (502, "upstream_error"));

    let me = rustix::process::geteuid().as_raw();
    let rig = Rig::with_gateway_uid(true, me).await;
    rig.mkdir("alpha");
    assert_eq!(rig.set(0, "alpha", part()).unwrap_err(), "own: upstream tool: socket");
}
