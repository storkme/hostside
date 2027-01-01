//! The runner's API over a Unix socket, with the fake launcher (no jailer,
//! no guest): the refusals, the state machine, deadlines, limits, turns,
//! `copy_of`, the end's reasons, `open`'s relay, the peer-uid wall, and the
//! reconciliation at a start. The proxy's process is exercised against the
//! fake proxy binary (`hostside-fake-proxy`), fd 3 and all.

#![allow(clippy::field_reassign_with_default)] // a test's limits: the defaults, and the one it moves

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hostside_runner::api;
use hostside_runner::config::{Config, Limits};
use hostside_runner::launcher::{fake_agent_socket, FakeLauncher};
use hostside_runner::meta::State;
use hostside_runner::proxy::{Policy, ProxyProcess, ProxySpec};
use hostside_runner::runtime::Runtime;
use tokio::net::UnixStream;

#[path = "../../cli/tests/retry/mod.rs"]
mod retry;

fn setup(name: &str, limits: Limits, slots: Option<u16>) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf) {
    setup_with(name, limits, slots, |_| {})
}

/// `setup`, with the config changed by `adjust` before the runtime is made (an image that is a file, say).
fn setup_with(name: &str, limits: Limits, slots: Option<u16>, adjust: impl FnOnce(&mut Config)) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf) {
    let dir = tempfile::Builder::new().prefix(&format!("hostside-runner-{name}-")).tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let mut cfg = Config::for_tests(state, sock.clone(), limits);
    if let Some(s) = slots {
        cfg.slots = s;
    }
    // Most tests are about slots, not memory: unless one sets a budget, this one is never the limit.
    if cfg.limits.mem_budget_mib == Limits::default().mem_budget_mib {
        cfg.limits.mem_budget_mib = 1 << 20;
    }
    adjust(&mut cfg);
    let cfg = Arc::new(cfg);
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (dir, rt, fake, server, sock)
}

/// A HTTP/1.1 request over the socket, answered with its status, headers and body (by
/// Content-Length, chunked, or the end of the stream).
fn http(sock: &Path, method: &str, path: &str, body: Option<&str>, headers: &[(&str, &str)]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let given = |k: &str| headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: runner\r\n");
    if !given("Connection") {
        req.push_str("Connection: close\r\n");
    }
    if !given("Content-Type") {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if let Some(b) = body {
        s.write_all(b.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a response came");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect::<Vec<_>>();
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked")) {
        body = unchunk(&body);
    }
    (status, headers, body)
}

fn unchunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let n = b.windows(2).position(|w| w == b"\r\n").unwrap_or(b.len());
        let size = usize::from_str_radix(String::from_utf8_lossy(&b[..n]).trim(), 16).unwrap_or(0);
        b = &b[n + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
    out
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(body)))
}

fn now_ms() -> i64 {
    hostside_runner::meta::now_ms()
}

fn create_body(id: &str, deadline_ms: i64) -> String {
    format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["example.com"],"any_name":false,"deadline_ms":{deadline_ms}}}"#)
}

fn create(sock: &Path, id: &str, deadline_ms: i64) -> (u16, serde_json::Value) {
    let (status, _, body) = http(sock, "POST", "/v1/vms", Some(&create_body(id, deadline_ms)), &[]);
    (status, json(&body))
}

fn get(sock: &Path, id: &str) -> serde_json::Value {
    let (status, _, body) = http(sock, "GET", &format!("/v1/vms/{id}"), None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    json(&body)
}

async fn wait_state(sock: &Path, id: &str, state: &str, limit: Duration) -> serde_json::Value {
    let t0 = Instant::now();
    loop {
        let v = get(sock, id);
        if v["state"] == state {
            return v;
        }
        assert!(t0.elapsed() < limit, "not {state} within {limit:?}: {v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_and_the_refusals() {
    let (_dir, rt, _fake, server, sock) = setup("refusals", Limits::default(), None);
    let (status, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(status, 200);
    let h = json(&body);
    assert_eq!(h["running"], 0);
    assert_eq!(h["slots_free"], 2);
    assert!(h["version"].is_string() && h["state_free_bytes"].is_u64());
    // Computed here the same way the runner computes it: a character device at /dev/kvm.
    #[cfg(target_os = "macos")] // or, on a Mac, what the system says of its hypervisor
    let kvm = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "kern.hv_support"]).output().unwrap().stdout == b"1\n";
    #[cfg(target_os = "linux")]
    let kvm = std::fs::metadata("/dev/kvm").map(|m| std::os::unix::fs::FileTypeExt::is_char_device(&m.file_type())).unwrap_or(false);
    assert!(h["kvm"].is_boolean(), "{h}");
    assert_eq!(h["arch"], std::env::consts::ARCH, "{h}");
    assert_eq!(h["kvm"].as_bool(), Some(kvm), "{h}");

    let (status, _, body) = http(&sock, "GET", "/v1/vms/nope", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (404, "not_found"));
    let (status, _, body) = http(&sock, "GET", "/v1/vms/Bad_Id", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some("{not json"), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    let big = format!(r#"{{"id":"big","pad":"{}"}}"#, "x".repeat(70 * 1024));
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&big), &[]);
    let text = String::from_utf8_lossy(&body).to_string();
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "a body over 64 KiB is bad_request: {text}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some("{}"), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    let (status, _, body) = http(&sock, "GET", "/v1/nothing", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (404, "not_found"));
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(json(&body)["error"]["code"].as_str().unwrap(), "not_found", "a wrong method is the API's error, not an empty {status}");
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/open", None, &[]);
    assert_eq!(status, 400, "open without the upgrade headers");
    server.abort();
    let _ = rt;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_stop_start_delete() {
    let (dir, rt, fake, server, sock) = setup("lifecycle", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["state"], "running");
    assert_eq!(v["disk_size_bytes"], 64 << 20);
    assert_eq!(v["vcpus"], 1);
    assert!(v["boot_ms"].is_u64());
    assert!(v["last_end"].is_null());
    assert!(v["deadline_ms"].as_i64().unwrap() > now_ms());
    let disk = dir.path().join("state/vms/v-1/work.ext4");
    assert!(disk.exists());
    assert_eq!(fake.alive(), 1);
    assert_eq!(rt.slots_held(), vec![Some("v-1".to_string()), None]);

    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-1", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "exists"));

    // names: swapped on a running guest; a bad name is refused by its fault word
    let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-1/names", Some(r#"{"names":["github.com"],"any_name":false}"#), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-1/names", Some(r#"{"names":["*.com"],"any_name":false}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    assert!(String::from_utf8_lossy(&body).contains("no_dot"), "a wildcard's suffix needs a dot: {}", String::from_utf8_lossy(&body));

    // the deadline moves
    let later = now_ms() + 120_000;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{later}}}"#)), &[]);
    assert_eq!(status, 200);
    assert_eq!(json(&body)["deadline_ms"], later);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{}}}"#, now_ms() - 1)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));

    // stop: ended by halt, with its usage; the disk stays
    fake.burn(1_500_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!(v["state"], "stopped");
    assert_eq!(v["last_end"]["reason"], "halt");
    assert_eq!(v["last_end"]["usage"]["cpu_usec"], 1_500_000);
    assert!(v["last_end"]["usage"]["duration_ms"].as_u64().unwrap() < 60_000);
    assert!(disk.exists());
    assert_eq!(fake.alive(), 0);
    assert_eq!(rt.slots_held(), vec![None, None]);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    // a stopped guest's deadline does not move: refused, and nothing kept in its record
    let kept = get(&sock, "v-1")["deadline_ms"].clone();
    let other = kept.as_i64().unwrap() + 60_000;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{other}}}"#)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    assert!(String::from_utf8_lossy(&body).contains("the guest is stopped"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(get(&sock, "v-1")["deadline_ms"], kept, "a refused deadline was kept");

    // list
    let (status, _, body) = http(&sock, "GET", "/v1/vms", None, &[]);
    assert_eq!(status, 200);
    assert_eq!(json(&body)["vms"].as_array().unwrap().len(), 1);

    // start again, on its disk; then delete
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!(v["state"], "running");
    assert_eq!(v["mem_mib"], 512);
    assert!(!v["last_end"].is_null(), "the last end stays until a new one");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert!(body.is_empty());
    assert!(!disk.exists());
    let (status, _, _) = http(&sock, "GET", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 404);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ids_names_and_limits() {
    let mut limits = Limits::default();
    limits.vcpus_max = 1;
    limits.mem_mib_max = 1024;
    limits.disk_mib_max = 128;
    limits.disks_max_bytes = 200 << 20;
    limits.max_lifetime_secs = Some(3600);
    let (_dir, rt, _fake, server, sock) = setup("limits", limits, Some(1));
    let soon = now_ms() + 60_000;
    for (body, code) in [
        (create_body("Bad", now_ms() + 60_000), "bad_request"),
        (r#"{"id":"v-2","vcpus":0,"mem_mib":1024,"disk":{"new_mib":64},"names":[],"any_name":false,"deadline_ms":99999999999999}"#.to_string(), "bad_request"), // the deadline: in the past is checked first? no: sizes first

        (format!(r#"{{"id":"v-2","vcpus":2,"mem_mib":1024,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":{}}}"#, soon), "too_big"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":2048,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":{}}}"#, soon), "too_big"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":256}},"names":[],"any_name":false,"deadline_ms":{}}}"#, soon), "too_big"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["NoDot"],"any_name":false,"deadline_ms":{}}}"#, soon), "bad_request"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["127.0.0.1"],"any_name":false,"deadline_ms":{}}}"#, soon), "bad_request"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"nope"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000), "not_found"),
        (format!(r#"{{"id":"v-2","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 3600 * 1000 + 5_000), "too_long"), // a session over max_lifetime_secs (an hour here)
    ] {
        let (status, _, resp) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
        let text = String::from_utf8_lossy(&resp).to_string();
        assert_eq!(json(&resp)["error"]["code"].as_str().unwrap(), code, "{body}: {text}");
        if code == "too_big" {
            assert_eq!(status, 400, "{body}: {text}");
        }
        assert_ne!(status, 201);
    }
    assert_eq!(rt.list().len(), 0, "nothing was made");
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-2", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"), "one slot");
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reserve_and_the_disks_sum() {
    let mut limits = Limits::default();
    limits.disks_max_bytes = 100 << 20;
    let (_dir, _rt, _fake, _server, sock) = setup("disks", limits, None);
    let (status, _) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-2", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"), "two 64 MiB disks are over 100 MiB");
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204);

    let mut limits = Limits::default();
    limits.disks_max_bytes = 100 << 20;
    let (_dir, _rt, _fake, _server, sock) = setup("single-disk-over-total", limits, None);
    let body = create_body("v-1", now_ms() + 60_000).replace("\"new_mib\":64", "\"new_mib\":128");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_big"));

    let mut limits = Limits::default();
    limits.state_reserve_bytes = 1 << 50;
    let (dir, _rt, _fake, _server, sock) = setup("reserve", limits, None);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-1", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"));
    assert!(!dir.path().join("state/vms/v-1").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadlines_end_the_guest_whatever_the_broker_does() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    let (_dir, rt, _fake, _server, sock) = setup("deadline", limits, None);
    let (status, v) = create(&sock, "v-1", now_ms() + 1_500);
    assert_eq!(status, 201, "{v}");
    let v = wait_state(&sock, "v-1", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "deadline");
    assert_eq!(rt.slots_free(), 2);

    // moved further: the guest lives past the first deadline
    let (status, _) = create(&sock, "v-2", now_ms() + 1_500);
    assert_eq!(status, 201);
    let later = now_ms() + 60_000;
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-2/deadline", Some(&format!(r#"{{"deadline_ms":{later}}}"#)), &[]);
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(get(&sock, "v-2")["state"], "running", "the deadline moved");
    // moved nearer: it ends
    let (status, _) = create(&sock, "v-3", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-3/deadline", Some(&format!(r#"{{"deadline_ms":{}}}"#, now_ms() + 700)), &[]);
    assert_eq!(status, 200);
    let v = wait_state(&sock, "v-3", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "deadline");
}

/// `max_lifetime_secs` bounds one session, from its own start: a guest whose create is older
/// than that is resumed as any other (a kept workspace lives as long as it is used), and the
/// session it then runs is bounded from the resume, not from the create.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_is_resumed_whatever_the_age_of_its_create() {
    let mut limits = Limits::default();
    limits.max_lifetime_secs = Some(3600);
    let (dir, rt, _fake, server, sock) = setup("lifetime-resume", limits, None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let created = v["session_start_ms"].as_i64().unwrap();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));

    // A create ten days back: the record says so on disk too, as one an older runner wrote.
    let ten_days_ago = created - 10 * 86_400_000;
    let g = rt.get("v-1").unwrap();
    g.update(|m| m.session_start_ms = ten_days_ago);
    g.persist();
    let record = std::fs::read(dir.path().join("state/vms/v-1/meta.json")).unwrap();
    assert_eq!(json(&record)["session_start_ms"], ten_days_ago);

    // Resumed all the same, for a minute: the session starts now, and the record says so.
    let before = now_ms();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    let started = v["session_start_ms"].as_i64().unwrap();
    assert!(before <= started && started <= now_ms(), "the session's start is this start: {started}");
    let record = std::fs::read(dir.path().join("state/vms/v-1/meta.json")).unwrap();
    assert_eq!(json(&record)["session_start_ms"], started, "the record on disk says so too");

    // That session has the hour from its own start: an extend past it is `too_long` and moves
    // nothing; one within it moves the deadline.
    let past = started + 3600 * 1000 + 1;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{past}}}"#)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_long"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(get(&sock, "v-1")["deadline_ms"], v["deadline_ms"], "the deadline did not move");
    let within = now_ms() + 3_000_000;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{within}}}"#)), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body)["deadline_ms"], within);
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204);
    server.abort();
}

/// What stays refused: a session asked to run for more than `max_lifetime_secs`, at a create, a
/// start or an extend. It is `too_long`, a code of its own, and nothing moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_past_max_lifetime_is_too_long() {
    let mut limits = Limits::default();
    limits.max_lifetime_secs = Some(3600);
    let (_dir, rt, _fake, server, sock) = setup("lifetime-limit", limits, None);
    let far = now_ms() + 3600 * 1000 + 60_000;
    let too_long = |status: u16, body: &[u8]| {
        let e = &json(body)["error"];
        assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "too_long", "no deadline further than 3600 s after the session's start"), "{}", String::from_utf8_lossy(body));
    };
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-2", far)), &[]);
    too_long(status, &body);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{far}}}"#)), &[]);
    too_long(status, &body);
    assert_eq!(get(&sock, "v-1")["deadline_ms"], v["deadline_ms"], "the deadline did not move");

    // Stopped, then a start that asks for as much: refused, and the guest is as it was.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let stopped = get(&sock, "v-1");
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{far}}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start), &[]);
    too_long(status, &body);
    assert_eq!(get(&sock, "v-1"), stopped, "a refused start changes nothing");
    assert_eq!(rt.slots_held(), vec![None, None]);
    assert!(rt.get("v-2").is_err(), "the refused create made nothing");
    // The hour is a whole session's: a start within it runs.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204);
    server.abort();
}

/// `"deadline_ms": "none"`: refused, `too_long` with the limit, by a host whose
/// `max_lifetime_secs` is a number, at a create and a start alike, with nothing made or moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_deadline_is_too_long_on_a_host_with_a_maximum() {
    let mut limits = Limits::default();
    limits.max_lifetime_secs = Some(3600);
    let (_dir, rt, _fake, server, sock) = setup("no-end-refused", limits, None);
    let too_long = |status: u16, body: &[u8]| {
        assert_eq!(
            (status, json(body)),
            (400, serde_json::json!({"error": {"code": "too_long", "message": "no session without a deadline: this host's max_lifetime_secs is 3600 s, not \"none\"", "limit": "max_lifetime_secs", "max": 3600}})),
            "{}",
            String::from_utf8_lossy(body)
        );
    };
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_end_create_body("v-2")), &[]);
    too_long(status, &body);
    assert!(rt.get("v-2").is_err(), "the refused create made nothing");
    let (status, _) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]).0, 200);
    let stopped = get(&sock, "v-1");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&no_end_start_body()), &[]);
    too_long(status, &body);
    assert_eq!(get(&sock, "v-1"), stopped, "a refused start changes nothing");
    // A field left out is not none: it is refused as ever.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(r#"{"vcpus":1,"mem_mib":512}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{}", String::from_utf8_lossy(&body));
    // Nor is null, or any other word.
    for word in ["null", r#""None""#, r#""never""#] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_end_create_body("v-3").replace(r#""none""#, word)), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{word}: {}", String::from_utf8_lossy(&body));
        assert!(json(&body)["error"]["message"].as_str().unwrap().contains("a deadline is milliseconds since the Unix epoch, or \"none\""), "{word}: {}", String::from_utf8_lossy(&body));
    }
    assert_eq!(rt.slots_held(), vec![None, None]);
    server.abort();
}

fn no_end_create_body(id: &str) -> String {
    format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":"none"}}"#)
}

fn no_end_start_body() -> String {
    r#"{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":"none"}"#.to_string()
}

/// `max_lifetime_secs = "none"`: a session may have no deadline. It says `"none"`, in the answer
/// and the record; it has none to move; it ends as any other (a stop here), and its end leaves
/// null; a far deadline is taken whole. A reload that brings a maximum back lets the one that
/// runs go on, and refuses the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_with_no_end() {
    let mut limits = Limits::default();
    limits.max_lifetime_secs = None;
    let (dir, rt, _fake, server, sock) = setup("no-end", limits, None);
    let on_disk = |id: &str| json(&std::fs::read(dir.path().join(format!("state/vms/{id}/meta.json"))).unwrap());
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_end_create_body("v-1")), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body)["deadline_ms"], "none");
    assert_eq!(get(&sock, "v-1")["deadline_ms"], "none");
    assert_eq!(on_disk("v-1")["deadline_ms"], "none", "the record says so");
    assert!(rt.get("v-1").unwrap().live().unwrap().deadline.borrow().is_none(), "no timer is armed");

    // No deadline to move: refused in words, and it has none still.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["message"].as_str().unwrap()), (400, "the session has no deadline: there is none to move"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(get(&sock, "v-1")["deadline_ms"], "none");

    // A far deadline, with no maximum: taken, and said as asked, never wrapped.
    let far = now_ms() + 1_000 * 365 * 86_400_000;
    if cfg!(target_os = "linux") {
        let (status, v) = create(&sock, "v-2", far);
        assert_eq!(status, 201, "{v}");
        let said = v["deadline_ms"].as_i64().unwrap();
        assert!((said - far).abs() < 10_000, "{v}");
        assert_eq!(http(&sock, "DELETE", "/v1/vms/v-2", None, &[]).0, 204);
    }

    // A reload that brings a maximum back: the session that runs goes on, with no deadline;
    // a new one is refused.
    let mut capped = (*rt.cfg()).clone();
    capped.limits.max_lifetime_secs = Some(3600);
    rt.apply_live(&capped);
    assert_eq!(get(&sock, "v-1")["state"], "running");
    assert_eq!(get(&sock, "v-1")["deadline_ms"], "none");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_end_create_body("v-3")), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_long"), "{}", String::from_utf8_lossy(&body));

    // It ends as any other: a stop. The record's deadline is null again.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!((v["state"].as_str(), v["last_end"]["reason"].as_str(), &v["deadline_ms"]), (Some("stopped"), Some("halt"), &serde_json::Value::Null));
    assert_eq!(on_disk("v-1")["deadline_ms"], serde_json::Value::Null);
    // And it is not started again with none while the maximum is a number.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&no_end_start_body()), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_long"), "{}", String::from_utf8_lossy(&body));
    let mut open = (*rt.cfg()).clone();
    open.limits.max_lifetime_secs = None;
    rt.apply_live(&open);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&no_end_start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body)["deadline_ms"], "none");
    server.abort();
}

/// A runner that restarts under a session with no end ends it as any other (`runner_restart`),
/// and its record's deadline is null; a record from before (a number, or none) reads as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_under_a_session_with_no_end() {
    let mut limits = Limits::default();
    limits.max_lifetime_secs = None;
    let (dir, rt, _fake, server, sock) = setup("no-end-restart", limits, None);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_end_create_body("v-1")), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    let (status, v) = create(&sock, "v-2", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    // A record the runner before wrote: no deadline_ms at all.
    let state = dir.path().join("state");
    let before = state.join("vms/v-3");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::write(before.join("work.ext4"), b"").unwrap();
    std::fs::write(before.join("meta.json"), r#"{"id":"v-3","state":"stopped","vcpus":1,"mem_mib":512,"disk_size_bytes":0,"session_start_ms":1}"#).unwrap();
    server.abort();
    let rt2 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    let one = rt2.get("v-1").unwrap().meta();
    assert_eq!((one.state, one.last_end.unwrap().reason.as_str(), one.deadline_ms), (State::Stopped, "runner_restart", None));
    let record = json(&std::fs::read(state.join("vms/v-1/meta.json")).unwrap());
    assert_eq!(record["deadline_ms"], serde_json::Value::Null, "{record}");
    let two = rt2.get("v-2").unwrap().meta();
    assert_eq!(two.deadline_ms, v["deadline_ms"].as_i64().map(hostside_runner::meta::Deadline::At), "a finite deadline stays, as ever");
    assert_eq!(rt2.get("v-3").unwrap().meta().deadline_ms, None, "a record from before reads as none known");
}

/// A start that fails after its deadline was checked leaves the record's `session_start_ms`
/// where it was: the new session's start is written with its `running` record alone, so a
/// guest whose start failed still says the session before, on disk too, until a start runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_fails_leaves_the_session_s_start_as_it_was() {
    let (dir, _rt, fake, server, sock) = setup("lifetime-failed-start", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let created = v["session_start_ms"].as_i64().unwrap();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let on_disk = || json(&std::fs::read(dir.path().join("state/vms/v-1/meta.json")).unwrap());

    fake.set(|b| b.fail_boot = true);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (502, "boot_failed"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(get(&sock, "v-1")["state"], "stopped");
    assert_eq!(get(&sock, "v-1")["session_start_ms"], created, "the guest says the session before");
    assert_eq!(on_disk()["state"], "stopped");
    assert_eq!(on_disk()["session_start_ms"], created, "and so does the record on disk");

    // The start that runs is the one the record says.
    fake.set(|b| b.fail_boot = false);
    let before = now_ms();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let started = json(&body)["session_start_ms"].as_i64().unwrap();
    assert!(before <= started && started <= now_ms(), "{started}");
    assert_eq!(on_disk()["session_start_ms"], started, "the record on disk says so too");
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_a_killed_guest_and_a_failed_boot() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, _rt, fake, _server, sock) = setup("ends", limits, None);
    fake.set(|b| b.exit_after = Some(Duration::from_millis(400)));
    let (status, _) = create(&sock, "crash", now_ms() + 60_000);
    assert_eq!(status, 201);
    let v = wait_state(&sock, "crash", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "crash");

    fake.set(|b| {
        b.exit_after = None;
        b.ignore_halt = true;
    });
    let (status, _) = create(&sock, "stubborn", now_ms() + 60_000);
    assert_eq!(status, 201);
    let t0 = Instant::now();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/stubborn/stop", None, &[]);
    assert_eq!(status, 200);
    let v = json(&body);
    assert_eq!(v["last_end"]["reason"], "killed");
    assert!(t0.elapsed() >= Duration::from_millis(900) && t0.elapsed() < Duration::from_secs(6), "the grace, then SIGKILL: {:?}", t0.elapsed());

    fake.set(|b| {
        b.ignore_halt = false;
        b.fail_boot = true;
    });
    let (status, _, resp) = http(&sock, "POST", "/v1/vms", Some(&create_body("noboot", now_ms() + 60_000)), &[]);
    fake.set(|b| b.fail_boot = false);
    let text = String::from_utf8_lossy(&resp).to_string();
    assert_eq!((status, json(&resp)["error"]["code"].as_str().unwrap()), (502, "boot_failed"), "{text}");
    assert!(text.contains("ready"), "{text}");
    let (status, _, _) = http(&sock, "GET", "/v1/vms/noboot", None, &[]);
    assert_eq!(status, 404, "a failed create removes everything it made");
    let (status, _, _resp) = http(&sock, "POST", "/v1/vms", Some(&create_body("kept", now_ms() + 60_000)), &[]);
    assert_eq!(status, 201);
    http(&sock, "POST", "/v1/vms/kept/stop", None, &[]);
    fake.set(|b| b.fail_boot = true);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/kept/start", Some(&format!(r#"{{"vcpus":1,"mem_mib":1024,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (502, "boot_failed"));
    assert_eq!(get(&sock, "kept")["state"], "stopped", "a failed start leaves the guest stopped, its disk kept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_with_an_oom_kill_counted_is_out_of_memory_and_nothing_else_is() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, _rt, fake, _server, sock) = setup("oom", limits, None);
    // A guest that ends on its own: its cgroup's count says what killed it.
    for (id, kills, reason) in [("oom-1", Some(1), "out_of_memory"), ("oom-3", Some(3), "out_of_memory"), ("oom-0", Some(0), "crash"), ("oom-unread", None, "crash")] {
        fake.set(|b| {
            b.exit_after = Some(Duration::from_millis(300));
            b.oom_kills = kills;
        });
        let (status, _) = create(&sock, id, now_ms() + 60_000);
        assert_eq!(status, 201);
        let v = wait_state(&sock, id, "stopped", Duration::from_secs(10)).await;
        assert_eq!(v["last_end"]["reason"], reason, "{id}: {v}");
    }
    // A stop, a SIGKILL after the grace, a deadline: what ended the session stays its reason,
    // a count or not.
    fake.set(|b| {
        b.exit_after = None;
        b.oom_kills = Some(1);
    });
    let (status, _) = create(&sock, "stopped-oom", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/stopped-oom/stop", None, &[]);
    assert_eq!((status, json(&body)["last_end"]["reason"].as_str()), (200, Some("halt")));
    fake.set(|b| b.ignore_halt = true);
    let (status, _) = create(&sock, "killed-oom", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/killed-oom/stop", None, &[]);
    assert_eq!((status, json(&body)["last_end"]["reason"].as_str()), (200, Some("killed")));
    fake.set(|b| b.ignore_halt = false);
    let (status, _) = create(&sock, "deadline-oom", now_ms() + 1_000);
    assert_eq!(status, 201);
    let v = wait_state(&sock, "deadline-oom", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "deadline", "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_that_ends_without_a_status_ends_as_a_crash() {
    // The waiter's wait gave no status: the process has ended all the same. The guest's task
    // must end it (it asked again at once, without end), and its end must not take it for a
    // process that survived SIGKILL.
    let (_dir, rt, fake, _server, sock) = setup("no-status", Limits::default(), None);
    fake.set(|b| {
        b.exit_after = Some(Duration::from_millis(300));
        b.exit_without_status = true;
    });
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let v = wait_state(&sock, "g", "stopped", Duration::from_secs(5)).await;
    assert_eq!(v["last_end"]["reason"], "crash", "{v}");
    assert_eq!(rt.slots_free(), 2, "its slot is free again");
    assert_eq!(fake.state.halts.load(Ordering::SeqCst), 0, "a guest that has ended is not asked to halt");
    assert_eq!(fake.alive(), 0, "and it was finished");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_of_a_stopped_guest() {
    let (dir, _rt, _fake, _server, sock) = setup("copy", Limits::default(), None);
    let (status, _) = create(&sock, "src", now_ms() + 60_000);
    assert_eq!(status, 201);
    let body = format!(r#"{{"id":"dst","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"src"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, resp) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    assert_eq!((status, json(&resp)["error"]["code"].as_str().unwrap()), (409, "conflict"), "copy_of of a running guest");
    let (status, _, _) = http(&sock, "POST", "/v1/vms/src/stop", None, &[]);
    assert_eq!(status, 200);
    // the source's bytes: a pattern in its disk file, found in the copy
    let src = dir.path().join("state/vms/src/work.ext4");
    let mut f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap();
    f.write_all(b"the workspace's bytes").unwrap();
    drop(f);
    let (status, _, v) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    let text = String::from_utf8_lossy(&v).to_string();
    assert_eq!(status, 201, "{text}");
    let v = json(&v);
    assert_eq!(v["disk_size_bytes"], 64 << 20);
    let dst = dir.path().join("state/vms/dst/work.ext4");
    let bytes = std::fs::read(&dst).unwrap();
    assert_eq!(&bytes[(1 << 20)..(1 << 20) + 21], b"the workspace's bytes");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_relays_without_reading() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (dir, _rt, fake, _server, sock) = setup("open", Limits::default(), None);
    fake_agent_socket(&fake, "relay", dir.path(), |mut s: UnixStream| {
        tokio::spawn(async move {
            s.write_all(&[0, 0, 0, 30, 0x01, b'{']).await.unwrap(); // a ready frame's first bytes, the broker's to read
            let mut buf = [0u8; 1024];
            loop {
                let n = match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if s.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
    });
    let (status, _) = create(&sock, "relay", now_ms() + 60_000);
    assert_eq!(status, 201);
    let mut s = UnixStream::connect(&sock).await.unwrap();
    s.write_all(b"POST /v1/vms/relay/open HTTP/1.1\r\nHost: runner\r\nConnection: upgrade\r\nUpgrade: hostside-agent\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        s.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("upgrade: hostside-agent"), "{head}");
    let mut got = Vec::new();
    let mut sent = false;
    let t0 = Instant::now();
    while got.len() < 6 + 21 && t0.elapsed() < Duration::from_secs(10) {
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
        if got.len() >= 6 && !sent {
            sent = true;
            s.write_all(b"the broker's own bytes\n").await.unwrap();
        }
    }
    assert_eq!(got, [b"\x00\x00\x00\x1e\x01{".to_vec(), b"the broker's own bytes\n".to_vec()].concat());
    // a stopped guest: conflict
    http(&sock, "POST", "/v1/vms/relay/stop", None, &[]);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/relay/open", None, &[("Connection", "close, upgrade"), ("Upgrade", "hostside-agent")]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    // With the broker's exact headers (no `close`): the refusal still comes, as the broker reads it.
    let mut s = UnixStream::connect(&sock).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        s.write_all(b"POST /v1/vms/relay/open HTTP/1.1\r\nHost: runner\r\nConnection: upgrade\r\nUpgrade: hostside-agent\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = s.read(&mut byte).await.unwrap();
            assert!(n > 0);
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(buf).unwrap()
    })
    .await
    .expect("the refusal comes within 5 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_uid_is_closed_before_a_byte_is_read() {
    // The listener admits uid 0 alone; the test runs as another uid, so its connection is closed
    // unread: an end of stream, not a response.
    let (dir, rt, _fake, server, _sock) = setup("peer", Limits::default(), None);
    let mut cfg = (*rt.cfg()).clone();
    cfg.listen.path = dir.path().join("api2.sock");
    let cfg = Arc::new(cfg);
    let listener = api::bind(&cfg).await.unwrap();
    let router = api::router(rt.clone());
    let refused = listener.refused.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    drop(server);
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        srv.abort();
        return; // root is the configured peer here; nothing to show
    }
    let mut s = std::os::unix::net::UnixStream::connect(dir.path().join("api2.sock")).unwrap();
    // A Mac refuses this once the other end has closed, and then the read below waits for nothing.
    let limited = s.set_read_timeout(Some(Duration::from_secs(5)));
    assert!(limited.is_ok() || cfg!(target_os = "macos"), "{limited:?}");
    // The runner may close the connection before this write lands (that is the point): a broken
    // pipe here is the same refusal seen sooner, not a failure.
    match s.write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n") {
        Ok(()) => {}
        Err(e) if matches!(e.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected) => {}
        Err(e) => panic!("{e}"),
    }
    let mut buf = [0u8; 16];
    // The helper wants a time limit, which a Mac may just have refused.
    let answer = if cfg!(target_os = "macos") { s.read(&mut buf) } else { retry::read(&mut s, &mut buf) };
    match answer {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        answer => panic!("not closed before a byte was read: {answer:?}"),
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while refused.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(refused.load(Ordering::SeqCst), 1);
    let st = std::fs::metadata(dir.path().join("api2.sock")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(st.permissions().mode() & 0o777, 0o600);
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_finds_what_the_last_runner_left() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let vms = state.join("vms");
    std::fs::create_dir_all(vms.join("running-1")).unwrap();
    std::fs::create_dir_all(vms.join("starting-1")).unwrap();
    std::fs::create_dir_all(vms.join("stopped-1")).unwrap();
    std::fs::create_dir_all(vms.join("restarting-1")).unwrap();
    std::fs::create_dir_all(state.join("jail/firecracker/running-1/root")).unwrap();
    std::fs::create_dir_all(state.join("jail/firecracker/running-1/root/dev")).unwrap();
    std::fs::write(state.join("jail/firecracker/running-1/root/vm.json"), "{}").unwrap();
    for (id, st) in [("running-1", "running"), ("starting-1", "starting"), ("stopped-1", "stopped"), ("restarting-1", "starting")] {
        std::fs::write(vms.join(id).join("work.ext4"), vec![0u8; 4096]).unwrap();
        let now = now_ms();
        // A create that never finished has no `started_ms`; a start that never finished does.
        let started = if id == "starting-1" { "null".to_string() } else { (now - 4000).to_string() };
        let text = format!(
            r#"{{"id":"{id}","state":"{st}","vcpus":1,"mem_mib":1024,"disk_size_bytes":1048576,"session_start_ms":{now},"started_ms":{started},"deadline_ms":{},"boot_ms":1000,"work":"rw","last_end":null,"last_cpu_usec":321000{},"slot":1}}"#,
            now + 60000,
            // The others are as a runner from before the wait wrote them.
            if id == "running-1" { r#","last_cpu_wait_usec":45000"# } else { "" }
        );
        std::fs::write(vms.join(id).join("meta.json"), text).unwrap();
    }
    let sock = dir.path().join("api.sock");
    let cfg = Arc::new(Config::for_tests(state.clone(), sock, Limits::default()));
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake as Arc<dyn hostside_runner::launcher::Launcher>);
    rt.reconcile();
    let v: serde_json::Value = serde_json::to_value(rt.list()).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 3, "{v}");
    assert!(v.as_array().unwrap().iter().all(|g| g.get("slot").is_none()), "the record's slot is not the API's: {v}");
    let r = rt.get("restarting-1").unwrap();
    assert_eq!(r.state(), State::Stopped, "a start that never finished leaves its guest stopped");
    assert!(r.meta().last_end.is_none(), "its last end is the one before");
    assert!(vms.join("restarting-1/work.ext4").exists(), "its disk is kept");
    assert_eq!(rt.slots_free(), 2, "no stale process: no slot kept");
    let r = rt.get("running-1").unwrap();
    assert_eq!(r.state(), State::Stopped);
    assert_eq!(r.meta().last_end.unwrap().reason, "runner_restart");
    assert_eq!(r.meta().last_end.unwrap().usage.cpu_usec, Some(321000), "the last reading stands");
    assert_eq!(r.meta().last_end.unwrap().usage.cpu_wait_usec, Some(45000), "and the wait's");
    let d = r.meta().last_end.unwrap().usage.duration_ms;
    assert!((3900..=5000).contains(&d), "duration {d}");
    assert!(r.meta().last_end.unwrap().usage.egress_bytes == 0);
    assert!(r.meta().last_end.unwrap().usage.names.is_empty(), "no last counters: no names");
    assert!(r.meta().last_end.unwrap().usage.counts_lost, "its names and caps were lost, not none (HS-59)");
    let n = serde_json::to_value(rt.network("running-1").await.unwrap()).unwrap();
    assert_eq!(n, serde_json::json!({"live": false, "names": {}, "caps": {}, "counts_lost": true}), "the read says they were lost");
    let n = serde_json::to_value(rt.network("stopped-1").await.unwrap()).unwrap();
    assert_eq!(n, serde_json::json!({"live": false, "names": {}, "caps": {}}), "a guest with no end has none, and lost none");
    let s = rt.get("stopped-1").unwrap();
    assert!(s.meta().last_end.is_none(), "a stopped guest is left as it was");
    assert!(rt.get("starting-1").is_err(), "a create that never finished goes");
    assert!(!vms.join("starting-1").exists());
    assert!(!state.join("jail/firecracker/running-1").exists(), "the stale jail is gone");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(vms.join("running-1/work.ext4")).unwrap().permissions().mode() & 0o777, 0o600);
    // the meta on disk says stopped too
    let text = std::fs::read_to_string(vms.join("running-1/meta.json")).unwrap();
    assert!(text.contains("\"state\": \"stopped\"") || text.contains("\"state\":\"stopped\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_proxy_process_speaks_the_control_protocol() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: PathBuf::from(env!("CARGO_BIN_EXE_hostside-fake-proxy")),
        own: vec!["10.0.0.0/8".into()],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    let policy = Policy { names: vec!["example.com".into()], any_name: false };
    let mut p = ProxyProcess::start(&spawner, spec.clone(), &policy).await.expect("the fake proxy starts");
    p.set_policy(&Policy { names: vec![], any_name: true }).await.expect("ok");
    let c = p.counters().await.expect("counters");
    assert_eq!((c.tunnels_open, c.granted, c.egress_bytes, c.ingress_bytes), (0, 0, 0, 0));
    // The names, as the fake counts its policies: one grant for the start's, and its drop.
    let example = hostside_runner::meta::NameCounts { granted: 1, refused: [("policy_changed".to_string(), 1)].into_iter().collect(), warned: Default::default() };
    assert_eq!(c.names, [("example.com".to_string(), example.clone())].into_iter().collect());
    let joined = if cfg!(target_os = "linux") { "0\n" } else { "" }; // a Mac has no cgroups
    assert_eq!(std::fs::read_to_string(&cgroup).unwrap_or_default(), joined, "the proxy joined its cgroup before exec");
    // Two questions at once: the counters asked, their answer not yet waited for, then a policy
    // swapped. Each answer goes to its own question (HS-59: a read holds the client for its
    // question alone).
    let asked = p.ask_counters().await.expect("asked");
    p.set_policy(&Policy { names: vec!["github.com".into()], any_name: false }).await.expect("ok, while the counters' answer waits");
    assert_eq!(asked.counters().await.expect("the counters went to their own question").names.len(), 1);
    let last = p.shutdown().await.expect("the shutdown's counters");
    assert_eq!((last.tunnels_open, last.granted, last.egress_bytes, last.ingress_bytes), (0, 0, 0, 0));
    let github = hostside_runner::meta::NameCounts { granted: 1, refused: Default::default(), warned: Default::default() };
    assert_eq!(last.names, [("example.com".to_string(), example), ("github.com".to_string(), github)].into_iter().collect(), "the last counters carry the names");
    // A line that does not parse ends the proxy: exit 2.
    let listener2 = std::os::unix::net::UnixListener::bind(dir.path().join("v2.sock_1080")).unwrap();
    let spec2 = ProxySpec { listener: listener2.as_raw_fd(), ..spec.clone() };
    let mut p2 = ProxyProcess::start(&spawner, spec2, &policy).await.unwrap();
    p2.send_raw(b"not a line the proxy knows\n").await.unwrap();
    let status = p2.exited().await.expect("the proxy ended");
    assert_eq!(status.code(), Some(2));
    // stdin's end is a shutdown: dropped without a shutdown line, the proxy exits 0 and is gone.
    let listener3 = std::os::unix::net::UnixListener::bind(dir.path().join("v3.sock_1080")).unwrap();
    let spec3 = ProxySpec { listener: listener3.as_raw_fd(), ..spec.clone() };
    let p3 = ProxyProcess::start(&spawner, spec3, &policy).await.unwrap();
    let pid = p3.pid();
    drop(p3);
    let t0 = Instant::now();
    while is_there(pid as i32) && t0.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!is_there(pid as i32), "the proxy ended with stdin");
}

/// Whether a process of this user's is there, one not reaped yet included. Not by `/proc`: a Mac has none.
fn is_there(pid: i32) -> bool {
    let kill = std::process::Command::new("kill").args(["-0", &pid.to_string()]).stderr(std::process::Stdio::null()).status();
    kill.expect("kill runs").success()
}

/// A question that gave up keeps its place: its answer, when it comes late, is dropped, and
/// never taken for the next question's (the fake proxy started as `-slow` answers its first
/// `counters` 6 s late, past the runner's 5 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_answer_of_the_proxy_s_goes_to_no_later_question() {
    use std::os::unix::io::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let slow = dir.path().join("hostside-fake-proxy-slow");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside-fake-proxy"), &slow).unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: slow,
        own: vec![],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    let mut p = ProxyProcess::start(&spawner, spec, &Policy { names: vec!["example.com".into()], any_name: false }).await.expect("ready");
    let late = p.counters().await.expect_err("the first counters come too late");
    assert!(matches!(late, hostside_runner::proxy::ProxyError::TimedOut(_)), "{late}");
    // The late counters come before this one's ok: dropped, and the ok is the swap's.
    p.set_policy(&Policy { names: vec!["github.com".into()], any_name: false }).await.expect("ok, never the late counters");
    let c = p.counters().await.expect("the next counters are this question's");
    assert_eq!(c.names.len(), 2, "{c:?}");
    p.shutdown().await;
}

/// A proxy killed for the lines it writes answers the question waiting `Gone` at once, as its
/// stdout's end would: never at the question's time's end (the fake proxy started as `-babble`
/// answers `counters` with eight lines it does not speak).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_killed_for_its_lines_answers_the_question_waiting_gone_at_once() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let babble = dir.path().join("hostside-fake-proxy-babble");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside-fake-proxy"), &babble).unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: babble,
        own: vec![],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    let t0 = Instant::now();
    let e = p.counters().await.expect_err("no counters from a proxy killed for its lines");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::Gone(_)), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(3), "answered at the kill, not at the 5 s limit: {:?}", t0.elapsed());
    let status = p.exited().await.expect("the proxy was ended");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// The file a side process writes itself into, in the place of its cgroup's.
#[cfg(target_os = "linux")]
fn bounds(cgroup: &Path) -> hostside_runner::os::Bounds {
    hostside_runner::os::Bounds { cgroup_procs: std::ffi::CString::new(cgroup.as_os_str().as_encoded_bytes()).unwrap() }
}

#[cfg(target_os = "macos")]
fn bounds(_: &Path) -> hostside_runner::os::Bounds {
    hostside_runner::os::Bounds { mem_mib: 128 }
}

/// The fake proxy started under the name `hostside-fake-proxy-<as>` (a symlink in `dir`), with
/// the listener it is given as fd 3 (kept open until it has started).
fn fake_proxy_as(dir: &Path, r#as: &str) -> (ProxySpec, std::os::unix::net::UnixListener) {
    use std::os::unix::io::AsRawFd;
    let path = dir.join(format!("hostside-fake-proxy-{as}"));
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside-fake-proxy"), &path).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(dir.join(format!("{as}.sock_1080"))).unwrap();
    let cgroup = dir.join(format!("{as}.cgroup.procs"));
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path,
        own: vec![],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    (spec, listener)
}

/// A proxy that reads its questions and answers none is killed once it has owed an answer for
/// its bound (`SILENCE_MAX`, here 1 s) and given none (the fake proxy started as `-mute`), and a
/// question still waiting is answered at once; never before the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_that_answers_nothing_is_killed_once_silent_for_its_bound() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "mute");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    p.silence_after(Duration::from_secs(1));
    // One question still waiting, then one that gives up (its caller goes).
    let waiting = p.ask_counters().await.expect("asked");
    drop(p.ask_counters().await.unwrap_or_else(|e| panic!("asked: {e}")));
    drop(p.ask_counters().await.unwrap_or_else(|e| panic!("not silent yet: {e}")));
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let t0 = Instant::now();
    let e = p.ask_counters().await.err().expect("a question to a silent proxy is not asked");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::TimedOut(_)), "{e}");
    let e = waiting.counters().await.expect_err("the question waiting has no answer");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::Gone(_)), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(3), "answered at the kill: {:?}", t0.elapsed());
    let status = p.exited().await.expect("the proxy was ended");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    // It never gave its counters: its end has none, never an empty set (HS-59).
    let (last, exited) = p.shutdown_checked().await;
    assert_eq!((last, exited), (None, true));
}

/// A swap waits in its turn: behind 30 reads that gave up, which a slow proxy answers 250 ms
/// each (7.5 s in all, past the 5 s one answer is waited for), each answer ahead of it starts
/// its time again, so its `ok` is taken and the proxy lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_behind_a_slow_proxy_s_answers_is_confirmed_in_its_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "sluggish");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    for n in 0..30 {
        drop(p.ask_counters().await.unwrap_or_else(|e| panic!("question {n} is asked: {e}")));
    }
    let t0 = Instant::now();
    p.set_policy(&Policy { names: vec!["github.com".into()], any_name: false }).await.expect("the swap is confirmed in its turn");
    assert!(t0.elapsed() > Duration::from_secs(6), "it waited behind the reads: {:?}", t0.elapsed());
    assert!(p.exit_status().is_none(), "it runs");
    let c = p.counters().await.expect("the next question has its own answer");
    assert_eq!(c.names.len(), 1, "{c:?}");
    assert!(p.shutdown().await.is_some(), "its last counters");
}

/// A swap's turn has a bound all the same: past it (`SILENCE_MAX`, here 3 s) from its asking,
/// however the proxy answers the questions ahead of it, the swap fails closed and the proxy is
/// killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_still_unconfirmed_at_its_bound_kills_the_proxy_however_it_answers_the_rest() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "sluggish");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    p.swap_within(Duration::from_secs(3));
    for n in 0..30 {
        drop(p.ask_counters().await.unwrap_or_else(|e| panic!("question {n} is asked: {e}")));
    }
    let t0 = Instant::now();
    let e = p.set_policy(&Policy { names: vec![], any_name: false }).await.expect_err("not confirmed in its bound");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::TimedOut(_)), "{e}");
    // Under 8 s for a loaded machine: TimedOut alone shows the bound fired, as the swap would
    // have been confirmed at about 7.5 s.
    assert!(t0.elapsed() >= Duration::from_secs(3) && t0.elapsed() < Duration::from_secs(8), "at its bound: {:?}", t0.elapsed());
    assert_eq!(p.exited().await.expect("killed").signal(), Some(libc::SIGKILL));
}

/// A policy swap the proxy does not confirm fails closed: at the swap's 5 s the proxy is killed
/// through its pidfd, and the guest (here a `sleep`, as Firecracker would be) with it, rather
/// than run on names it may no longer hold. The swap's error is the caller's, as it was (the
/// fake proxy started as `-mute` answers nothing after `ready`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_the_proxy_does_not_confirm_kills_it_and_its_guest() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "mute");
    let mut guest = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let guest_pidfd = Arc::new(hostside_runner::os::Pidfd::open(guest.id()).unwrap());
    let (guest_tx, guest_rx) = tokio::sync::watch::channel(None);
    let waiter = std::thread::spawn(move || {
        let _ = guest_tx.send(Some(guest.wait().ok()));
    });
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    hostside_runner::proxy::end_the_guest_with_its_proxy(p.exit_watch(), guest_rx.clone(), guest_pidfd);
    let t0 = Instant::now();
    let e = p.set_policy(&Policy { names: vec![], any_name: false }).await.expect_err("no ok came");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::TimedOut(_)), "the swap's own error: {e}");
    assert!(t0.elapsed() >= Duration::from_secs(5) && t0.elapsed() < Duration::from_secs(8), "at the swap's time: {:?}", t0.elapsed());
    let status = p.exited().await.expect("the proxy was killed");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    let mut rx = guest_rx;
    let ended = *tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| s.is_some())).await.expect("the guest ended with its proxy").unwrap();
    assert_eq!(ended.flatten().and_then(|s| s.signal()), Some(libc::SIGKILL));
    waiter.join().unwrap();
    // Nothing is asked of it again, and its end has no counters, as it never gave any.
    assert!(matches!(p.ask_counters().await.err(), Some(hostside_runner::proxy::ProxyError::Gone(_))));
    assert_eq!(p.shutdown_checked().await, (None, true));
}

/// A proxy that answers, however slowly, is never killed for it: questions that gave up pile
/// up past the bound's age while each answer (the fake proxy started as `-sluggish` gives one
/// every 250 ms) starts its time again, and the last question has its own answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_proxy_that_answers_is_never_killed() {
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "sluggish");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    p.silence_after(Duration::from_secs(1));
    // Eight that give up at once (more than a count of four would let live), then 2 s of
    // them, the oldest well past the 1 s bound.
    for n in 0..8 {
        drop(p.ask_counters().await.unwrap_or_else(|e| panic!("question {n} is asked: {e}")));
    }
    for n in 0..8 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(p.ask_counters().await.unwrap_or_else(|e| panic!("question {} is asked of a proxy that answers: {e}", 8 + n)));
    }
    p.set_policy(&Policy { names: vec!["github.com".into()], any_name: false }).await.expect("a swap is asked, and answered in its turn");
    let c = p.counters().await.expect("the last question has its own answer");
    assert_eq!(c.names.len(), 1, "{c:?}");
    assert!(p.exit_status().is_none(), "it runs");
    assert!(p.shutdown().await.is_some(), "its last counters");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_that_floods_the_runner_is_killed_and_its_guest_with_it() {
    use std::os::unix::io::AsRawFd;
    // The fake proxy started under a name ending in `-flood` writes answers nobody asked for,
    // without end. The runner drops QUEUE_MAX of them (none is queued), and the next, the 5th
    // with no question waiting, kills it through its pidfd; the guest (here a `sleep`, as
    // Firecracker would be) is killed with it.
    let dir = tempfile::tempdir().unwrap();
    let flood = dir.path().join("hostside-fake-proxy-flood");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside-fake-proxy"), &flood).unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: flood,
        own: vec![],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    let mut guest = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let guest_pidfd = Arc::new(hostside_runner::os::Pidfd::open(guest.id()).unwrap());
    let (guest_tx, guest_rx) = tokio::sync::watch::channel(None);
    let waiter = std::thread::spawn(move || {
        let _ = guest_tx.send(Some(guest.wait().ok()));
    });
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready came first");
    hostside_runner::proxy::end_the_guest_with_its_proxy(p.exit_watch(), guest_rx.clone(), guest_pidfd);
    use std::os::unix::process::ExitStatusExt;
    let status = p.exited().await.expect("the flooding proxy was ended");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    let mut rx = guest_rx;
    let ended = *tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| s.is_some())).await.expect("the guest ended with its proxy").unwrap();
    assert_eq!(ended.flatten().and_then(|s| s.signal()), Some(libc::SIGKILL));
    waiter.join().unwrap();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_whose_start_fails_is_killed_and_reaped_before_the_error() {
    use std::os::unix::io::AsRawFd;
    // The fake proxy under a name ending in `-deaf` closes its control channel at once and never
    // exits on its own: the start fails, and must not leave it running (it would hold its
    // cgroup, and so its slot's next boot, for ever).
    let dir = tempfile::tempdir().unwrap();
    let deaf = dir.path().join("hostside-fake-proxy-deaf");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_hostside-fake-proxy"), &deaf).unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: deaf.clone(),
        own: vec![],
        tls_name_check: Default::default(),
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        listener: listener.as_raw_fd(),
        bounds: bounds(&cgroup),
    };
    let t0 = Instant::now();
    let started = ProxyProcess::start(&spawner, spec, &Policy::default()).await;
    assert!(started.is_err(), "a proxy that closed its control channel did not start");
    assert!(t0.elapsed() < Duration::from_secs(8), "it failed at once, not at the ready's limit: {:?}", t0.elapsed());
    let pid: i32 = std::fs::read_to_string(dir.path().join("hostside-fake-proxy-deaf.pid")).unwrap().trim().parse().unwrap();
    let left = is_there(pid);
    if left {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    assert!(!left, "the proxy is killed and reaped before the start's error comes back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_and_restarted_guest_is_not_ended_by_the_old_session_s_task() {
    // The task of the first session sees its process exit (the stop's halt) only after the start
    // has put a new session in the guest: it must not end that one as a crash.
    let (_dir, _rt, fake, _server, sock) = setup("aba", Limits::default(), None);
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/start", Some(&format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!(status, 200);
    tokio::time::sleep(Duration::from_millis(800)).await;
    let v = get(&sock, "g");
    assert_eq!(v["state"], "running", "{v}");
    assert_eq!(v["work"], "rw");
    assert!(v["boot_ms"].is_u64());
    assert_eq!(fake.alive(), 1);
    assert_eq!(fake.state.finishes.load(Ordering::SeqCst), 1, "only the first session was finished");
}

/// The guest's word for its peak memory is in its end, kept across a read; more than the guest
/// has is none, and an end the agent did not speak at has none, never the last session's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_has_the_peak_memory_the_agent_said() {
    let (_dir, _rt, fake, _server, sock) = setup("mem-peak", Limits::default(), None);
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    assert!(get(&sock, "g")["last_end"].is_null());
    let start = || {
        let body = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
        assert_eq!(http(&sock, "POST", "/v1/vms/g/start", Some(&body), &[]).0, 200);
    };
    for (said, kept) in [
        (Some(300 << 20), json_u64(300 << 20)),
        (Some(512 << 20), json_u64(512 << 20)),
        (Some((512 << 20) + 1), serde_json::Value::Null),
        (Some(u64::MAX), serde_json::Value::Null),
        (None, serde_json::Value::Null),
    ] {
        fake.set(|b| b.mem_peak_bytes = said);
        let (status, _, body) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
        assert_eq!(status, 200);
        assert_eq!(json(&body)["last_end"]["usage"]["mem_peak_bytes"], kept, "{said:?}");
        assert_eq!(get(&sock, "g")["last_end"]["usage"]["mem_peak_bytes"], kept, "{said:?}");
        start();
    }
}

fn json_u64(n: u64) -> serde_json::Value {
    n.into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_process_that_survives_sigkill_keeps_its_slot() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, rt, fake, _server, sock) = setup("unkillable", limits, Some(1));
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    let v = json(&body);
    assert_eq!(v["state"], "stopped");
    assert_eq!(v["last_end"]["reason"], "killed");
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["slots_free"], 0, "the slot stays taken while the process lives");
    assert_eq!(fake.alive(), 1, "nothing was finished under the live process");
    assert_eq!(rt.slots_held(), vec![Some("g".to_string())]);
    // Another create cannot take that slot.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("h", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_slot_is_never_freed_by_another_session_and_its_guest_neither_starts_nor_goes() {
    // Two slots: the one a process that survived SIGKILL keeps, and one free. A start of that
    // guest would build its jail over the live process's and free the kept slot at its end:
    // it is refused, and so is a delete while the process is there (the record says which
    // slot a restart keeps). The delete that finds it gone frees the slot.
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, rt, fake, _server, sock) = setup("kept", limits, Some(2));
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    // Its process is still there (SIGKILL does nothing yet); the next guest's halts are heard.
    fake.set(|b| b.ignore_halt = false);
    assert_eq!(rt.slots_held(), vec![Some("g".to_string()), None]);
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/start", Some(&start), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "{}", String::from_utf8_lossy(&body));
    // So are a growth of its disk and a copy of it.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "{}", String::from_utf8_lossy(&body));
    let copy = format!(r#"{{"id":"dst","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"g"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&copy), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/g", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "the delete keeps its own word");
    assert!(_dir.path().join("state/vms/g/meta.json").exists(), "the record stays");
    let text = std::fs::read_to_string(_dir.path().join("state/vms/g/meta.json")).unwrap();
    assert!(text.contains("\"slot\": 0"), "the record says the slot it keeps: {text}");
    assert!(get(&sock, "g").get("slot").is_none(), "the slot is the record's, not the API's");
    // Another guest takes the free slot; its end frees that slot alone.
    let (status, _) = create(&sock, "h", now_ms() + 60_000);
    assert_eq!(status, 201);
    assert_eq!(rt.slots_held(), vec![Some("g".to_string()), Some("h".to_string())]);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/h/stop", None, &[]);
    assert_eq!(status, 200);
    wait_slots(&rt, &[Some("g"), None]).await;
    // The process has gone at last. A start is still refused (only a delete or a restart asks
    // again), and the delete that finds it gone clears what it left and frees its slot.
    fake.set(|b| b.ignore_kill = false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/start", Some(&start), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/g", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(*fake.state.cleared.lock().unwrap(), ["g", "g"], "asked at each delete, of that guest");
    assert_eq!(rt.slots_held(), vec![None, None]);
    assert!(!_dir.path().join("state/vms/g").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_boot_whose_process_survives_keeps_its_slot() {
    let (_dir, rt, fake, _server, sock) = setup("boot-survives", Limits::default(), Some(3));
    fake.set(|b| {
        b.fail_boot = true;
        b.fail_boot_survives = true;
    });
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("c", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (502, "boot_failed"));
    assert_eq!(rt.slots_held(), vec![Some("c".to_string()), None, None], "the create's slot stays taken");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("c", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "its id is not made again");
    // A start whose boot fails so: the guest stays stopped, its slot taken, its record says which.
    fake.set(|b| b.fail_boot = false);
    let (status, _) = create(&sock, "s", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/s/stop", None, &[]);
    assert_eq!(status, 200);
    fake.set(|b| b.fail_boot = true);
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/s/start", Some(&start), &[]);
    assert_eq!(status, 502);
    assert_eq!(get(&sock, "s")["state"], "stopped");
    assert_eq!(rt.slots_held(), vec![Some("c".to_string()), Some("s".to_string()), None]);
    assert!(std::fs::read_to_string(_dir.path().join("state/vms/s/meta.json")).unwrap().contains("\"slot\": 1"));
    fake.set(|b| b.fail_boot = false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/s/start", Some(&start), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_create_whose_process_survives_keeps_its_record_so_a_restart_keeps_its_slot_alone() {
    // The record is what tells a restart which slot a stale process holds where /proc does not
    // (ProtectProc=invisible): a failed create whose process survived its SIGKILL keeps it, so
    // the restart keeps that one slot, not every slot.
    let (dir, rt, fake, _server, sock) = setup("survivor-record", Limits::default(), Some(3));
    let (status, _) = create(&sock, "a", now_ms() + 60_000);
    assert_eq!(status, 201);
    fake.set(|b| {
        b.fail_boot = true;
        b.fail_boot_survives = true;
    });
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&create_body("c", now_ms() + 60_000)), &[]);
    assert_eq!(status, 502);
    assert_eq!(rt.slots_held(), vec![Some("a".to_string()), Some("c".to_string()), None]);
    let record = dir.path().join("state/vms/c/meta.json");
    let text = std::fs::read_to_string(&record).expect("the record is kept");
    assert!(text.contains("\"slot\": 1") && text.contains("\"starting\""), "{text}");
    let (status, _, _) = http(&sock, "GET", "/v1/vms/c", None, &[]);
    assert_eq!(status, 404, "a create that failed is no guest");
    // A restart with the process still in its cgroup, its uid hidden: its slot alone is kept.
    let hidden = 0x3fff_fff0;
    let rt2 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile_with_stale_for_test(vec![("c".to_string(), vec![hidden])]);
    assert_eq!(rt2.slots_held(), vec![None, Some("c".to_string()), None], "that slot, not every slot");
    assert!(rt2.get("c").is_err(), "still no guest");
    assert!(rt2.get("a").is_ok());
    assert!(record.exists(), "and the record stays for the next restart");
    // A restart once the process is gone: the record goes, and so does the slot.
    let rt3 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt3.reconcile();
    assert_eq!(rt3.slots_free(), 3);
    assert!(!dir.path().join("state/vms/c").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_of_one_id_at_once_take_one_slot() {
    // The id is claimed under the map's write lock before a slot is taken: of creates of one id
    // at once, one is made and every other is `exists`, none takes a slot or frees another's.
    let (_dir, rt, fake, _server, sock) = setup("same-id", Limits::default(), Some(3));
    fake.set(|b| b.boot_delay = Duration::from_millis(300));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (sock, barrier) = (sock.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("dup", now_ms() + 60_000)), &[]);
                (status, json(&body))
            })
        })
        .collect();
    let answers: Vec<(u16, serde_json::Value)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let made = answers.iter().filter(|(s, _)| *s == 201).count();
    assert_eq!(made, 1, "{answers:?}");
    for (status, v) in answers.iter().filter(|(s, _)| *s != 201) {
        assert_eq!((*status, v["error"]["code"].as_str().unwrap()), (409, "exists"), "{v}");
    }
    assert_eq!(rt.slots_held().iter().filter(|s| s.is_some()).count(), 1, "{:?}", rt.slots_held());
    assert_eq!(get(&sock, "dup")["state"], "running");
    let (status, _, _) = http(&sock, "POST", "/v1/vms/dup/stop", None, &[]);
    assert_eq!(status, 200);
    assert_eq!(rt.slots_free(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_refused_for_want_of_a_slot_reserves_nothing() {
    // One slot and room for two 64 MiB disks: creates refused `no slot free` must not leave
    // their disks' bytes reserved, or the pool shrinks with every refusal.
    let mut limits = Limits::default();
    limits.disks_max_bytes = 150 << 20;
    let (_dir, _rt, _fake, _server, sock) = setup("leak", limits, Some(1));
    let (status, _) = create(&sock, "a", now_ms() + 60_000);
    assert_eq!(status, 201);
    for id in ["b", "c", "d"] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body(id, now_ms() + 60_000)), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"));
        assert!(String::from_utf8_lossy(&body).contains("slot"), "{}", String::from_utf8_lossy(&body));
        assert!(json(&body)["error"].get("reason").is_none(), "a slot refusal has no reason word: {}", String::from_utf8_lossy(&body));
    }
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/a", None, &[]);
    assert_eq!(status, 204);
    let (status, v) = create(&sock, "e", now_ms() + 60_000);
    assert_eq!(status, 201, "the refusals reserved nothing: {v}");
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["disks_bytes"], 64 << 20);
}

/// HS-232: the runner's total-disk refusal is the one `limit` that carries a reason word,
/// so the broker answers it in the disks' words instead of "wait for a sandbox to end".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_disk_refusal_carries_its_reason_word() {
    let mut limits = Limits::default();
    limits.disks_max_bytes = 130 << 20; // two 64 MiB disks fit, a third does not
    let (_dir, _rt, _fake, _server, sock) = setup("disks-full", limits, None);
    for id in ["a", "b"] {
        let (status, v) = create(&sock, id, now_ms() + 60_000);
        assert_eq!(status, 201, "{v}");
    }
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("c", now_ms() + 60_000)), &[]);
    let text = String::from_utf8_lossy(&body);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"), "{text}");
    assert!(text.contains("the disks would hold"), "{text}");
    assert_eq!(json(&body)["error"]["reason"].as_str(), Some("disks_full"), "{text}");
    // A further create is refused the same way: the word is on every total-disk refusal.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("d", now_ms() + 60_000)), &[]);
    assert_eq!(status, 429);
    assert_eq!(json(&body)["error"]["reason"].as_str(), Some("disks_full"), "{}", String::from_utf8_lossy(&body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_refuses_a_planted_socket_unwritten_and_ends_the_guest() {
    // The guest's vsock is served by another process than its Firecracker (a guest that left
    // its VMM): `open` closes it before a byte is written (no CONNECT line arrives), answers an
    // error, and ends the guest.
    let (dir, _rt, fake, _server, sock) = setup("planted", Limits::default(), None);
    let relayed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let r2 = relayed.clone();
    fake_agent_socket(&fake, "p", dir.path(), move |_s: UnixStream| {
        r2.fetch_add(1, Ordering::SeqCst);
    });
    let (status, _) = create(&sock, "p", now_ms() + 60_000);
    assert_eq!(status, 201);
    let mut guest = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    fake.set(|b| b.agent_peer_pid = Some(guest.id()));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/p/open", None, &[("Connection", "close, upgrade"), ("Upgrade", "hostside-agent")]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (500, "internal"), "{}", String::from_utf8_lossy(&body));
    let v = wait_state(&sock, "p", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "crash", "{v}");
    assert!(fake.state.vsock_connections.load(Ordering::SeqCst) >= 1, "the runner did connect");
    assert_eq!(fake.state.vsock_connect_lines.load(Ordering::SeqCst), 0, "and wrote nothing");
    assert_eq!(relayed.load(Ordering::SeqCst), 0);
    let _ = guest.kill();
    let _ = guest.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_process_whose_uid_is_hidden_keeps_its_slot() {
    // Under the unit's ProtectProc=invisible the runner cannot read another uid's /proc entry:
    // the slot of a stale process is then its record's, and with no record every slot is kept.
    let (_dir, rt, _fake, _server, _sock) = setup("hidden", Limits::default(), Some(3));
    let gone_pid = 0x3fff_fff0; // no such process: its uid cannot be read, as under ProtectProc
    rt.keep_slots_of_stale_for_test("old-1", &[gone_pid], Some(1), Some(512));
    assert_eq!(rt.slots_held(), vec![None, Some("old-1".to_string()), None]);
    rt.keep_slots_of_stale_for_test("old-2", &[gone_pid], None, None);
    assert_eq!(rt.slots_held(), vec![Some("old-2".to_string()), Some("old-1".to_string()), Some("old-2".to_string())], "fail closed: every slot");
    // A uid /proc does show, of a slot's: that slot (this test's own uid is none of the slots'
    // and falls back to the record, which says 2).
    let (_dir2, rt2, _f, _s, _k) = setup("hidden2", Limits::default(), Some(3));
    rt2.keep_slots_of_stale_for_test("old-3", &[std::process::id()], Some(2), Some(512));
    assert_eq!(rt2.slots_held(), vec![None, None, Some("old-3".to_string())]);
    let (status, _, body) = http(&_k, "POST", "/v1/vms", Some(&create_body("old-3", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"), "the id of a kept slot is not made again");
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_guest_s_disk_grows_and_never_shrinks() {
    let mut limits = Limits::default();
    limits.disk_mib_max = 256;
    limits.disks_max_bytes = 200 << 20;
    let (_dir, _rt, _fake, _server, sock) = setup("disk", limits, None);
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"), "it runs");
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    let disk = _dir.path().join("state/vms/g/work.ext4");
    let used = |d: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(d).map(|m| m.blocks() * 512).unwrap_or(0)
    };
    let before = used(&disk);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#), &[]);
    let text = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 200, "{text}");
    let v = json(&body);
    assert_eq!(v["disk_size_bytes"], 128 << 20);
    assert_eq!(std::fs::metadata(&disk).unwrap().len(), 128 << 20, "a sparse truncate");
    assert!(used(&disk) <= before + 4096, "nothing was written: {}", used(&disk));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&disk).unwrap().permissions().mode() & 0o777, 0o600);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#), &[]);
    assert_eq!(status, 200, "the same size is no change");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":64}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "never a shrink");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":512}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_big"), "over disk_mib_max");
    let (status, _) = create(&sock, "h", now_ms() + 60_000);
    assert_eq!(status, 201);
    // This resulting disk alone exceeds disks_max_bytes.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":250}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "too_big"), "one disk over disks_max_bytes");
    // 128 MiB plus another guest's 64 MiB: 190 MiB is within the per-disk total but the sum is not.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":190}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"), "aggregate disks_max_bytes");
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/start", Some(&format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)), &[]);
    assert_eq!(status, 200);
    let (_, _, body) = http(&sock, "GET", "/v1/vms/g", None, &[]);
    assert_eq!(json(&body)["disk_size_bytes"], 128 << 20, "the record kept it through a start");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_of_a_disk_over_the_hosts_limit_says_both_numbers() {
    let mut limits = Limits::default();
    limits.disk_mib_max = 256;
    let (_dir, _rt, _fake, _server, sock) = setup("over-disk", limits, None);
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    // A guest in the wrong state keeps `conflict`; the new word is for the disk alone.
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/start", Some(&start), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    let (status, _, _) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    // The disk grows outside the runner, past the limit: the record says less than the file,
    // and the file is the truth.
    let disk = _dir.path().join("state/vms/g/work.ext4");
    let f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
    f.set_len(300 << 20).unwrap();
    drop(f);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/start", Some(&start), &[]);
    let text = String::from_utf8_lossy(&body).to_string();
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "disk_too_big"), "{text}");
    assert!(text.contains("the disk is 300 MiB, over disk_mib_max (256)"), "{text}");
    let v = get(&sock, "g");
    assert_eq!(v["state"], "stopped", "the guest stays stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_whose_deadline_passes_while_the_disk_is_made_makes_nothing() {
    let mut limits = Limits::default();
    // The copy waits this long for the source; its deadline is well inside, and far enough off
    // that a busy machine still gets the call to the runner before it.
    limits.halt_grace_secs = 5;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, _server, sock) = setup("late", limits, None);
    let (status, _) = create(&sock, "src", now_ms() + 60_000);
    assert_eq!(status, 201);
    // A deadline in the past when the call arrives is `bad_request`, as before.
    let body = format!(r#"{{"id":"dst","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"src"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() - 1_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    // The stop holds the source's turn for its whole halt grace: a copy of it waits there, and
    // a deadline that passes in the wait fires the check made after the disk. Nothing is kept.
    fake.set(|b| b.ignore_halt = true);
    let stop_sock = sock.clone();
    let stop = tokio::spawn(async move { http(&stop_sock, "POST", "/v1/vms/src/stop", None, &[]).0 });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let body = format!(r#"{{"id":"dst","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"src"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 2_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    let text = String::from_utf8_lossy(&body).to_string();
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "deadline_passed"), "{text}");
    assert!(text.contains("the deadline passed while the disk was made"), "{text}");
    assert_eq!(stop.await.unwrap(), 200, "the stop went on and ended its guest");
    let (status, _, _) = http(&sock, "GET", "/v1/vms/dst", None, &[]);
    assert_eq!(status, 404, "nothing was kept of the late copy");
    assert!(!dir.path().join("state/vms/dst").exists());
    assert_eq!(rt.slots_free(), 2, "its slot is free, and so is the source's");
    let v = get(&sock, "src");
    assert_eq!(v["state"], "stopped", "the source is as the stop left it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wildcard_entries_pass_as_they_are() {
    let (dir, _rt, fake, _server, sock) = setup("wild", Limits::default(), None);
    let body = format!(
        r#"{{"id":"w","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["*.github.com","github.com"],"any_name":false,"deadline_ms":{}}}"#,
        now_ms() + 60_000
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&body), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    for bad in [r#"{"names":["*"],"any_name":false}"#, r#"{"names":["*.com"],"any_name":false}"#, r#"{"names":["*github.com"],"any_name":false}"#, r#"{"names":["a.2b"],"any_name":false}"#] {
        let (status, _, resp) = http(&sock, "PUT", "/v1/vms/w/names", Some(bad), &[]);
        let text = String::from_utf8_lossy(&resp).to_string();
        assert_eq!((status, json(&resp)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{bad}: {text}");
    }
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/w/names", Some(r#"{"names":["*.github.com"],"any_name":false}"#), &[]);
    assert_eq!(status, 200);
    let _ = dir;
    let _ = fake;
}

/// The proxy's last names reach the guest's `last_end.usage.names`, in the stop's answer, the
/// guest's object and the list, and a new session's end replaces them (an end the runner did
/// not see, its own restart, has none: `a_start_finds_what_the_last_runner_left`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_proxy_s_names_are_in_the_session_s_usage() {
    let (dir, rt, fake, server, sock) = setup("names", Limits::default(), None);
    let names = |n: u64| -> std::collections::BTreeMap<String, hostside_runner::meta::NameCounts> {
        [
            ("github.com".to_string(), hostside_runner::meta::NameCounts { granted: n, refused: Default::default(), warned: Default::default() }),
            ("evil.example.com".to_string(), hostside_runner::meta::NameCounts { granted: 0, refused: [("not_allowed".to_string(), 2)].into_iter().collect(), warned: Default::default() }),
        ]
        .into_iter()
        .collect()
    };
    *fake.state.names.lock().unwrap() = names(3);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let want = serde_json::json!({"github.com": {"granted": 3, "refused": {}}, "evil.example.com": {"granted": 0, "refused": {"not_allowed": 2}}});
    assert_eq!(json(&body)["last_end"]["usage"]["names"], want);
    assert_eq!(get(&sock, "v-1")["last_end"]["usage"]["names"], want);
    let (_, _, body) = http(&sock, "GET", "/v1/vms", None, &[]);
    assert_eq!(json(&body)["vms"][0]["last_end"]["usage"]["names"], want);
    // The record keeps them (root's), for a restart's answers.
    let record = std::fs::read_to_string(dir.path().join("state/vms/v-1/meta.json")).unwrap();
    assert!(record.contains("evil.example.com"), "{record}");

    // A new session's end: its own names.
    *fake.state.names.lock().unwrap() = names(1);
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start), &[]);
    assert_eq!(status, 200);
    let (_, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(json(&body)["last_end"]["usage"]["names"]["github.com"]["granted"], 1);
    drop(rt);
    server.abort();
}

/// HS-59: an end whose proxy never gave its counters (killed, ended or deaf before its first
/// counters answer, a read's or the shutdown's) read no names: its usage says they were lost,
/// never an empty set, and the next session's end, whose proxy gives them, lost none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_without_the_proxy_s_counters_says_its_counts_were_lost() {
    let (_dir, rt, fake, server, sock) = setup("no-counters", Limits::default(), None);
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    fake.set(|b| b.no_counters = true);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let usage = json(&body)["last_end"]["usage"].clone();
    assert_eq!(usage["counts_lost"], true, "{usage}");
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-1/network", None, &[]);
    assert_eq!((status, json(&body)), (200, serde_json::json!({"live": false, "names": {}, "caps": {}, "counts_lost": true})));

    fake.set(|b| b.no_counters = false);
    let start = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-1/start", Some(&start), &[]).0, 200);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    assert!(json(&body)["last_end"]["usage"].get("counts_lost").is_none(), "{}", String::from_utf8_lossy(&body));
    drop(rt);
    server.abort();
}

/// HS-59: a guest's network counts, a running session's live from its proxy, then the last
/// session's once it has ended, whatever its proxy reports after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_s_network_counts_are_live_then_its_last_session_s() {
    let (_dir, rt, fake, server, sock) = setup("network", Limits::default(), None);
    let names = |n: u64| -> std::collections::BTreeMap<String, hostside_runner::meta::NameCounts> {
        [
            ("registry.npmjs.org".to_string(), hostside_runner::meta::NameCounts { granted: n, refused: Default::default(), warned: Default::default() }),
            ("(others)".to_string(), hostside_runner::meta::NameCounts { granted: 0, refused: [("not_allowed".to_string(), 12)].into_iter().collect(), warned: Default::default() }),
        ]
        .into_iter()
        .collect()
    };
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-1/network", None, &[]);
    assert_eq!((status, json(&body)), (200, serde_json::json!({"live": true, "names": {}, "caps": {}})));
    *fake.state.names.lock().unwrap() = names(41);
    let want = serde_json::json!({"registry.npmjs.org": {"granted": 41, "refused": {}}, "(others)": {"granted": 0, "refused": {"not_allowed": 12}}});
    let (_, _, body) = http(&sock, "GET", "/v1/vms/v-1/network", None, &[]);
    assert_eq!(json(&body), serde_json::json!({"live": true, "names": want, "caps": {}}), "read now");
    assert_eq!(http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]).0, 200);
    *fake.state.names.lock().unwrap() = names(7);
    let (_, _, body) = http(&sock, "GET", "/v1/vms/v-1/network", None, &[]);
    assert_eq!(json(&body), serde_json::json!({"live": false, "names": want, "caps": {}}), "the last session's");
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-9/network", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str()), (404, Some("not_found")));
    drop(rt);
    server.abort();
}

/// A read that finds the session ending waits for its end (its halt, then its finish), and
/// answers the counts that end gave: never the session as it was, never an error for an end
/// that is merely slow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_read_during_an_end_waits_for_the_end() {
    let (_dir, _rt, fake, server, sock) = setup("network-end", Limits::default(), None);
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    *fake.state.names.lock().unwrap() =
        [("registry.npmjs.org".to_string(), hostside_runner::meta::NameCounts { granted: 3, refused: Default::default(), warned: Default::default() })].into_iter().collect();
    fake.set(|b| b.halt_takes = Duration::from_millis(1500));
    let stop = {
        let sock = sock.clone();
        std::thread::spawn(move || http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]).0)
    };
    let t0 = Instant::now();
    while fake.state.halts.load(Ordering::SeqCst) == 0 {
        assert!(t0.elapsed() < Duration::from_secs(5), "no halt");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(get(&sock, "v-1")["state"], "stopping");
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-1/network", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body), serde_json::json!({"live": false, "names": {"registry.npmjs.org": {"granted": 3, "refused": {}}}, "caps": {}}));
    assert_eq!(get(&sock, "v-1")["state"], "stopped", "answered once the end was whole");
    assert_eq!(stop.join().unwrap(), 200);
    server.abort();
}

// ---------------------------------------------------------------- the memory budget

/// What a guest of `mem` MiB takes of the budget with the overheads' defaults (128 and 64).
fn cost(mem: u64) -> u64 {
    mem + 128 + 64
}

fn limits_with_budget(budget: u64, mem_max: u32) -> Limits {
    let mut l = Limits::default();
    l.mem_budget_mib = budget as u32;
    l.mem_mib_max = mem_max;
    l.halt_grace_secs = 1;
    l.halt_ack_secs = 1;
    l
}

fn create_mem(sock: &Path, id: &str, mem: u32) -> (u16, serde_json::Value) {
    let body = create_body(id, now_ms() + 60_000).replace("\"mem_mib\":1024", &format!("\"mem_mib\":{mem}"));
    let (status, _, body) = http(sock, "POST", "/v1/vms", Some(&body), &[]);
    (status, json(&body))
}

fn start_body() -> String {
    format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)
}

fn health(sock: &Path) -> serde_json::Value {
    let (status, _, body) = http(sock, "GET", "/v1/health", None, &[]);
    assert_eq!(status, 200);
    json(&body)
}

fn refused_for_memory(status: u16, v: &serde_json::Value) {
    assert_eq!((status, v["error"]["code"].as_str().unwrap()), (429, "limit"), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("memory budget"), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_over_the_whole_memory_budget_is_too_big() {
    let budget = cost(512) - 1;
    let (_dir, _rt, _fake, _server, sock) = setup("single-guest-over-budget", limits_with_budget(budget, 512), Some(4));
    let (status, v) = create_mem(&sock, "g-1", 512);
    assert_eq!((status, v["error"]["code"].as_str().unwrap()), (400, "too_big"), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("mem_budget_mib"), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_over_size_maxima_is_too_big_and_at_the_maxima_is_admitted() {
    let mut limits = Limits::default();
    limits.vcpus_max = 1;
    limits.mem_mib_max = 512;
    let (_dir, _rt, _fake, _server, sock) = setup("start-size-maxima", limits, Some(4));
    let (status, _) = create_mem(&sock, "g", 256);
    assert_eq!(status, 201);
    assert_eq!(post(&sock, "/v1/vms/g/stop", None).0, 200);
    for (vcpus, mem_mib, max) in [(2, 256, "vcpus_max"), (1, 1024, "mem_mib_max")] {
        let body = format!(r#"{{"vcpus":{vcpus},"mem_mib":{mem_mib},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
        let (status, b) = post(&sock, "/v1/vms/g/start", Some(&body));
        assert_eq!((status, code(&b)), (400, "too_big".to_string()), "{max}: {}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains(max));
        assert_eq!(get(&sock, "g")["state"], "stopped");
    }
    let body = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    assert_eq!(post(&sock, "/v1/vms/g/start", Some(&body)).0, 200, "the maxima themselves are accepted");

    let mut limits = Limits::default();
    limits.mem_budget_mib = cost(512) as u32 - 1;
    limits.mem_mib_max = 512;
    let (_dir, _rt, _fake, _server, sock) = setup("start-budget-max", limits, Some(4));
    let (status, _) = create_mem(&sock, "g", 256);
    assert_eq!(status, 201);
    assert_eq!(post(&sock, "/v1/vms/g/stop", None).0, 200);
    let body = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&body));
    assert_eq!((status, code(&b)), (400, "too_big".to_string()), "a guest whose cost exceeds the whole budget");
    assert!(String::from_utf8_lossy(&b).contains("mem_budget_mib"));
    let body = format!(r#"{{"vcpus":1,"mem_mib":256,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    assert_eq!(post(&sock, "/v1/vms/g/start", Some(&body)).0, 200, "a guest whose cost fits is admitted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guests_are_admitted_up_to_the_budget_and_not_over_it() {
    // Three guests of 512 MiB fill the budget exactly: a fourth is refused with the limit error
    // and a message that says why, though slots are free; a stop gives its share back.
    let (dir, rt, _fake, _server, sock) = setup("budget-edge", limits_with_budget(3 * cost(512), 512), Some(12));
    let h = health(&sock);
    assert_eq!((h["mem_budget_mib"].as_u64().unwrap(), h["mem_budget_free_mib"].as_u64().unwrap()), (3 * cost(512), 3 * cost(512)));
    for (i, free) in [(1, 2 * cost(512)), (2, cost(512)), (3, 0)] {
        let (status, v) = create_mem(&sock, &format!("g-{i}"), 512);
        assert_eq!(status, 201, "{v}");
        assert_eq!(health(&sock)["mem_budget_free_mib"], free);
    }
    assert!(rt.slots_free() >= 9, "slots are not what binds");
    let (status, v) = create_mem(&sock, "g-4", 512);
    refused_for_memory(status, &v);
    assert!(!dir.path().join("state/vms/g-4").exists(), "nothing of the refused create is left");
    assert_eq!(rt.guests().len(), 3);
    assert_eq!(http(&sock, "POST", "/v1/vms/g-2/stop", None, &[]).0, 200);
    assert_eq!(health(&sock)["mem_budget_free_mib"], cost(512), "released on the end");
    let (status, v) = create_mem(&sock, "g-4", 512);
    assert_eq!(status, 201, "{v}");
    // A start is admitted by the same rule: g-2 is stopped and the budget is full again.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g-2/start", Some(&start_body()), &[]);
    refused_for_memory(status, &json(&body));
    assert_eq!(get(&sock, "g-2")["state"], "stopped");
    assert_eq!(health(&sock)["mem_budget_free_mib"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mix_of_big_and_small_guests_fits_or_does_not() {
    // 3600 MiB (not the default, which setup lifts): one of 1536 and two of 512 take 1728 + 704 + 704 = 3136; a third of 512 (704)
    // would make 3840. Two big ones (3456) leave 144, short of any guest.
    let (_dir, _rt, _fake, _server, sock) = setup("budget-mix", limits_with_budget(3600, 1536), Some(12));
    for (id, mem) in [("big", 1536), ("s-1", 512), ("s-2", 512)] {
        let (status, v) = create_mem(&sock, id, mem);
        assert_eq!(status, 201, "{v}");
    }
    assert_eq!(health(&sock)["mem_budget_free_mib"], 3600 - 3136);
    let (status, v) = create_mem(&sock, "s-3", 512);
    refused_for_memory(status, &v);
    let (status, v) = create_mem(&sock, "tiny", 256);
    assert_eq!(status, 201, "256 + 192 = 448 fits the 464 left: {v}");
    assert_eq!(health(&sock)["mem_budget_free_mib"], 16);
    for id in ["s-1", "s-2", "tiny"] {
        assert_eq!(http(&sock, "POST", &format!("/v1/vms/{id}/stop"), None, &[]).0, 200);
    }
    // 1536 + 1536 fit (3456); nothing more does.
    let (status, v) = create_mem(&sock, "big-2", 1536);
    assert_eq!(status, 201, "{v}");
    assert_eq!(health(&sock)["mem_budget_free_mib"], 144);
    let (status, v) = create_mem(&sock, "one", 1);
    refused_for_memory(status, &v);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_budget_comes_back_when_a_boot_fails() {
    let (_dir, _rt, fake, _server, sock) = setup("budget-undo", limits_with_budget(2 * cost(512), 512), Some(12));
    fake.set(|b| b.fail_boot = true);
    assert_eq!(create_mem(&sock, "c", 512).0, 502);
    assert_eq!(health(&sock)["mem_budget_free_mib"], 2 * cost(512), "a failed create gives its share back");
    fake.set(|b| b.fail_boot = false);
    assert_eq!(create_mem(&sock, "s", 512).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/s/stop", None, &[]).0, 200);
    assert_eq!(health(&sock)["mem_budget_free_mib"], 2 * cost(512));
    fake.set(|b| b.fail_boot = true);
    assert_eq!(http(&sock, "POST", "/v1/vms/s/start", Some(&start_body()), &[]).0, 502);
    assert_eq!(health(&sock)["mem_budget_free_mib"], 2 * cost(512), "a failed start too");
    // A guest that ends on its own releases it as well.
    fake.set(|b| {
        b.fail_boot = false;
        b.exit_after = Some(Duration::from_millis(100));
    });
    assert_eq!(http(&sock, "POST", "/v1/vms/s/start", Some(&start_body()), &[]).0, 200);
    wait_state(&sock, "s", "stopped", Duration::from_secs(10)).await;
    assert_eq!(health(&sock)["mem_budget_free_mib"], 2 * cost(512));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_survivor_keeps_its_budget() {
    // A process that survives SIGKILL keeps its slot, and the memory it may still use.
    let (_dir, rt, fake, _server, sock) = setup("budget-survivor", limits_with_budget(3 * cost(512), 512), Some(12));
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    assert_eq!(create_mem(&sock, "g", 512).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/g/stop", None, &[]).0, 200);
    assert_eq!(health(&sock)["mem_budget_free_mib"], 2 * cost(512), "the stopped guest's survivor still holds its share");
    // A failed boot whose process lives holds it too.
    fake.set(|b| {
        b.ignore_halt = false;
        b.ignore_kill = false;
        b.fail_boot = true;
        b.fail_boot_survives = true;
    });
    assert_eq!(create_mem(&sock, "c", 512).0, 502);
    assert_eq!(health(&sock)["mem_budget_free_mib"], cost(512));
    assert_eq!(rt.slots_held().iter().filter(|s| s.is_some()).count(), 2);
    // A restart's stale process: its record's memory, or the most a guest may be where there is
    // none; with no slot known every slot is kept, and the budget goes with them.
    let (_d, rt2, _f, _s, sock2) = setup("budget-stale", limits_with_budget(3 * cost(512), 512), Some(3));
    let gone_pid = 0x3fff_fff0;
    rt2.keep_slots_of_stale_for_test("old-1", &[gone_pid], Some(1), Some(256));
    assert_eq!(health(&sock2)["mem_budget_free_mib"], 3 * cost(512) - cost(256));
    rt2.keep_slots_of_stale_for_test("old-2", &[gone_pid], Some(2), None);
    assert_eq!(health(&sock2)["mem_budget_free_mib"], 3 * cost(512) - cost(256) - cost(512), "no record of its memory: the most a guest may have");
    rt2.keep_slots_of_stale_for_test("old-3", &[gone_pid], None, Some(512));
    assert_eq!(health(&sock2)["mem_budget_free_mib"], 3 * cost(512) - cost(256) - 2 * cost(512), "the one slot left, at the most a guest may be");
    assert_eq!(health(&sock2)["slots_free"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundle_and_entrypoint_are_validated_and_forwarded() {
    let dir = tempfile::Builder::new().prefix("hostside-runner-bundle-").tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let bundle_file = dir.path().join("bot-runtime.ext4");
    std::fs::write(&bundle_file, b"bundle").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&bundle_file).unwrap().permissions();
        perms.set_mode(0o444);
        std::fs::set_permissions(&bundle_file, perms).unwrap();
    }
    let sock = dir.path().join("api.sock");
    let mut cfg = Config::for_tests(state, sock.clone(), Limits::default());
    cfg.limits.mem_budget_mib = 1 << 20;
    cfg.bundles.insert("bot-runtime".into(), bundle_file.clone());
    let cfg = Arc::new(cfg);
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let deadline = now_ms() + 60_000;
    // Unknown bundle, invalid daemon_entrypoint, and the withdrawn daemon_isolation key
    // (proposal 0004, H-14) refused with 400 bad_request.
    for bad in [
        format!(r#"{{"id":"v-bad","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"bundle":"nope"}}"#),
        format!(r#"{{"id":"v-bad","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"daemon_entrypoint":"rel/path"}}"#),
        format!(r#"{{"id":"v-bad","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"daemon_entrypoint":"/opt/bot daemon"}}"#),
        format!(r#"{{"id":"v-bad","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"daemon_entrypoint":"/opt/../bot"}}"#),
        format!(r#"{{"id":"v-bad","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"daemon_isolation":true}}"#),
    ] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&bad), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{bad}");
    }

    // Valid create forwards daemon_entrypoint and the resolved bundle path.
    let ok_create = format!(
        r#"{{"id":"v-iso","vcpus":1,"mem_mib":512,"disk":{{"new_mib":64}},"deadline_ms":{deadline},"daemon_entrypoint":"/opt/bundle/bot-daemon","bundle":"bot-runtime"}}"#
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&ok_create), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(http(&sock, "POST", "/v1/vms/v-iso/stop", None, &[]).0, 200);

    // Invalid start refused before taking a slot.
    for bad_start in [
        format!(r#"{{"vcpus":1,"mem_mib":512,"deadline_ms":{deadline},"bundle":"missing"}}"#),
        format!(r#"{{"vcpus":1,"mem_mib":512,"deadline_ms":{deadline},"daemon_entrypoint":"rel/path"}}"#),
        format!(r#"{{"vcpus":1,"mem_mib":512,"deadline_ms":{deadline},"daemon_isolation":true}}"#),
    ] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms/v-iso/start", Some(&bad_start), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    }

    // Valid start forwards them too.
    let ok_start = format!(
        r#"{{"vcpus":1,"mem_mib":512,"deadline_ms":{deadline},"daemon_entrypoint":"/opt/bundle/bot-daemon","bundle":"bot-runtime"}}"#
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-iso/start", Some(&ok_start), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));

    let boots = fake.state.boots.lock().unwrap().clone();
    assert_eq!(boots.len(), 2);
    for b in boots {
        assert_eq!(b.id, "v-iso");
        assert_eq!(b.daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));
        assert_eq!(b.bundle.as_deref(), Some(bundle_file.as_path()));
    }
    server.abort();
}

// ---------------------------------------------------------------- capability pipe & registration

#[derive(Default)]
struct StandInCapState {
    slots: std::collections::BTreeMap<u16, serde_json::Value>,
    ops: Vec<String>,
    /// The `instance` of every claim, as it came: the registry's own, the same on every one.
    claim_instances: Vec<u64>,
    /// For each held slot, the `instance` its `set` was made under, as the gateway keeps it: a
    /// `claim` keeps a slot only under the same one.
    set_under: std::collections::BTreeMap<u16, u64>,
    /// A `set` whose grants hold this name is refused.
    reject_cap: Option<String>,
    /// The name the refusal names instead of `reject_cap` (a gateway that names a grant the call did not send).
    reject_as: Option<String>,
    /// The refusal's last word (one of the gateway's closed words unless a test says otherwise).
    reject_word: Option<String>,
    clear_caps: serde_json::Value,
    /// How many `clear`s to read and never answer (a gateway that is stuck): the slot stays
    /// until the connection ends, as the gateway's does.
    withhold_clears: usize,
    /// How many connections have ended: each end clears every slot.
    ended: usize,
    /// Every `set` is answered with this error in place of ok (a gateway that refuses the
    /// line: a refused own part, `own: <where>: <word>`, as its `table.rs` words it).
    refuse_set: Option<String>,
    /// This many `set`s are read and never answered, and the connection closes on each: a
    /// connection dropped mid-set.
    drop_sets: usize,
    /// How long each `set`'s answer is held back.
    set_delay: Duration,
}

fn spawn_standin_cap_server(
    reg_sock: &Path,
    state: Arc<std::sync::Mutex<StandInCapState>>,
) -> (tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let _ = std::fs::remove_file(reg_sock);
    let listener = tokio::net::UnixListener::bind(reg_sock).unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = stop_rx.changed() => break,
                r = listener.accept() => r,
            };
            let Ok((stream, _)) = accepted else { break };
            let st = Arc::clone(&state);
            let mut stop = stop_rx.clone();
            conns.spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                // This connection's `instance`, as its `claim` named it: what its `set`s are set under.
                let mut instance: Option<u64> = None;
                loop {
                    line.clear();
                    let n = tokio::select! {
                        _ = stop.changed() => break,
                        r = reader.read_line(&mut line) => r.unwrap_or(0),
                    };
                    if n == 0 {
                        // EOF from hostside-runner clears all slots fail-closed.
                        let mut s = st.lock().unwrap();
                        s.slots.clear();
                        s.set_under.clear();
                        s.ended += 1;
                        break;
                    }
                    let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    let op = v["op"].as_str().unwrap().to_string();
                    if op == "set" && st.lock().unwrap().drop_sets > 0 {
                        st.lock().unwrap().drop_sets -= 1;
                        break;
                    }
                    let reply = {
                        let mut s = st.lock().unwrap();
                        s.ops.push(op.clone());
                        match op.as_str() {
                            "claim" => {
                                // As the gateway (crates/cap-gateway/src/register.rs, table.rs): a
                                // claim without an unsigned `instance` is refused whole; else the
                                // slots named are kept, each as it is, if set under that same
                                // instance, and no other; the runner's sets follow.
                                match v["instance"].as_u64() {
                                    None => serde_json::json!({ "ok": false, "error": "claim: instance: not an unsigned integer" }),
                                    Some(i) => {
                                        instance = Some(i);
                                        s.claim_instances.push(i);
                                        let kept: Vec<(u64, u64)> = v["slots"]
                                            .as_array()
                                            .unwrap()
                                            .iter()
                                            .map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap()))
                                            .collect();
                                        let state = &mut *s;
                                        state.slots.retain(|slot, entry| {
                                            state.set_under.get(slot) == Some(&i) && kept.contains(&(*slot as u64, entry["generation"].as_u64().unwrap()))
                                        });
                                        state.set_under.retain(|slot, _| state.slots.contains_key(slot));
                                        serde_json::json!({ "ok": true })
                                    }
                                }
                            }
                            "set" => {
                                if let Some(e) = &s.refuse_set {
                                    serde_json::json!({ "ok": false, "error": e })
                                } else if let Some(bad) = &s.reject_cap {
                                    if v["grants"].get(bad).is_some() {
                                        // As the gateway words it (cap-gateway/src/table.rs): `grant <name>: <word>`.
                                        let name = s.reject_as.as_deref().unwrap_or(bad);
                                        let word = s.reject_word.as_deref().unwrap_or("unknown_capability");
                                        serde_json::json!({ "error": format!("grant {name}: {word}") })
                                    } else {
                                        let slot = v["slot"].as_u64().unwrap() as u16;
                                        s.slots.insert(slot, v);
                                        s.set_under.insert(slot, instance.expect("a set follows a claim on its connection"));
                                        serde_json::json!({ "ok": true })
                                    }
                                } else {
                                    let slot = v["slot"].as_u64().unwrap() as u16;
                                    s.slots.insert(slot, v);
                                    s.set_under.insert(slot, instance.expect("a set follows a claim on its connection"));
                                    serde_json::json!({ "ok": true })
                                }
                            }
                            "clear" if s.withhold_clears > 0 => {
                                s.withhold_clears -= 1;
                                serde_json::Value::Null
                            }
                            "clear" => {
                                let slot = v["slot"].as_u64().unwrap() as u16;
                                s.slots.remove(&slot);
                                s.set_under.remove(&slot);
                                serde_json::json!({ "ok": true, "caps": s.clear_caps })
                            }
                            _ => serde_json::json!({ "error": "bad op" }),
                        }
                    };
                    if reply.is_null() {
                        continue; // withheld: no answer
                    }
                    let delay = if op == "set" { st.lock().unwrap().set_delay } else { Duration::ZERO };
                    tokio::time::sleep(delay).await;
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    if w.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
        // Stopped: no new connection, and the ones there are end before this task does. One may have been
        // accepted as the stop came, and would write its `claim` down after a restart has cleared the state.
        drop(listener);
        while conns.join_next().await.is_some() {}
    });
    (stop_tx, task)
}

fn setup_with_cap(
    name: &str,
    limits: Limits,
    slots: u16,
    reg_sock: PathBuf,
    front_sock: PathBuf,
) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf) {
    let dir = tempfile::Builder::new().prefix(&format!("hostside-runner-{name}-")).tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let mut cfg = Config::for_tests(state, sock.clone(), limits);
    cfg.slots = slots;
    cfg.cap_front = Some(PathBuf::from("/nonexistent/hostside-gateway-front"));
    cfg.cap_uid_base = Some(920000);
    cfg.cap_front_sock = Some(front_sock);
    cfg.cap_register_sock = Some(reg_sock);
    cfg.cap_service_uid = Some(hostside_runner::config::Uid::Number(unsafe { libc::geteuid() }));
    let cfg = Arc::new(cfg);
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (dir, rt, fake, server, sock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cap_lifecycle_grants_swap_restart_claim_eof_and_usage_caps() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        clear_caps: serde_json::json!({
            "git.push": { "granted": 3, "refused": { "scope": 1 } }
        }),
        ..Default::default()
    }));
    let (stop1, t1) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1024;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, rt, fake, server, sock) = setup_with_cap("cap-life", limits, 4, reg_sock.clone(), front_sock);

    let deadline = now_ms() + 60_000;
    // Empty-grants fast path skips CapRegistry, cap_front, and cap_front_mem_mib (32 MiB).
    let fast_body = format!(
        r#"{{"id":"v-fast","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{deadline}}}"#
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&fast_body), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(health(&sock)["mem_budget_free_mib"], 1024 - (256 + 128 + 64));
    assert!(!fake.state.boots.lock().unwrap()[0].cap_enabled);
    assert!(st.lock().unwrap().slots.is_empty());

    // Cap-enabled guest takes cap_front_mem_mib (32 MiB) and registers slot BEFORE boot.
    let cap_body = format!(
        r#"{{"id":"v-cap","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{deadline},"cap_enabled":true,"own_grants":[],"principal":{{"client":"agent-b","sandbox":"sw-agent-b-1","session":"s-9"}},"grants":{{"git.push":{{"scope":{{"repo":"acme/app"}}}}}}}}"#
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cap_body), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        health(&sock)["mem_budget_free_mib"],
        1024 - (256 + 128 + 64) - (256 + 128 + 64 + 32)
    );
    assert!(fake.state.boots.lock().unwrap()[1].cap_enabled);
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&1]["uid"], 920001);
        assert_eq!(s.slots[&1]["generation"], 1);
        assert_eq!(s.slots[&1]["principal"]["sandbox"], "sw-agent-b-1");
    }

    // PUT /v1/vms/{id}/grants bumps generation; a removal leaves the front alone (the gateway
    // ends the removed grant's calls, proposal 0016 stage 4).
    let (status, _, body) = http(
        &sock,
        "PUT",
        "/v1/vms/v-cap/grants",
        Some(r#"{"own_grants":[],"grants":{}}"#),
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);
    assert_eq!(st.lock().unwrap().slots[&1]["generation"], 2);
    assert_eq!(st.lock().unwrap().slots[&1]["grants"], serde_json::json!({}));

    // Calling PUT .../grants on fast-path guest without cap_enabled is refused (409 conflict).
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-fast/grants", Some(r#"{"own_grants":[],"grants":{}}"#), &[]);
    assert_eq!(status, 409);

    // HS-197: a keys renewal of a guest with no own part is `no_own` (409), with capabilities on
    // (no part was sent) or off, and sends nothing to the gateway; an id with no guest is the
    // guest lookup's `not_found`, whose message is not the router's `no such call`.
    let generation = st.lock().unwrap().slots[&1]["generation"].clone();
    for id in ["v-cap", "v-fast"] {
        let (status, _, body) = http(&sock, "PUT", &format!("/v1/vms/{id}/own/keys"), Some(r#"{"own":{"upstreams":{},"capabilities":{},"keys":{"search":"OWN-RENEW-KEY-a1"}}}"#), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str()), (409, Some("no_own")), "{id}: {}", String::from_utf8_lossy(&body));
        assert!(!String::from_utf8_lossy(&body).contains("OWN-RENEW-KEY-a1"), "{id}");
    }
    assert_eq!(st.lock().unwrap().slots[&1]["generation"], generation, "a refused renewal sends no set");
    // Proposal 0016, `R-112`: a body of keys alone (HS-197's) is not a renewal's: `bad_request`,
    // nothing sent; nor is an `own` that is not an object.
    for old in [r#"{"keys":{"search":"OWN-RENEW-KEY-a1"}}"#, r#"{"own":"OWN-RENEW-KEY-a1"}"#] {
        let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-cap/own/keys", Some(old), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str()), (400, Some("bad_request")), "{}", String::from_utf8_lossy(&body));
        assert!(!String::from_utf8_lossy(&body).contains("OWN-RENEW-KEY-a1"));
    }
    assert_eq!(st.lock().unwrap().slots[&1]["generation"], generation, "a refused renewal sends no set");
    let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-none/own/keys", Some(r#"{"own":{}}"#), &[]);
    assert_eq!(status, 404, "{}", String::from_utf8_lossy(&body));
    assert_eq!((json(&body)["error"]["code"].as_str(), json(&body)["error"]["message"].as_str()), (Some("not_found"), Some("no such guest")));

    // Capability service restart: the runner's reconnect claims slot 1 (generation 2, as the
    // grants change left it) and sets it again, the line it sends at a create.
    let _ = stop1.send(true);
    t1.await.unwrap();
    st.lock().unwrap().slots.clear();
    st.lock().unwrap().ops.clear();
    let (stop2, t2) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let t0 = Instant::now();
    loop {
        if st.lock().unwrap().slots.contains_key(&1) {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(3), "did not register its slots again after cap restart");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let s = st.lock().unwrap();
        assert_eq!(s.ops.first().map(String::as_str), Some("claim"), "{:?}", s.ops);
        assert!(s.ops.contains(&"set".to_string()) && !s.ops.contains(&"sync".to_string()), "{:?}", s.ops);
        assert_eq!(s.slots[&1]["generation"], 2, "the set after the claim carries the slot's generation, not a new one");
        assert_eq!(s.slots[&1]["grants"], serde_json::json!({}), "as the grants change left it");
        // Each claim carries the registry's `instance`: the same one before the restart and after
        // it, a number any JSON reader takes exactly.
        let instances = s.claim_instances.clone();
        assert!(instances.len() >= 2, "a claim a connection: {instances:?}");
        assert!(instances.iter().all(|i| *i == instances[0] && *i < 1 << 53), "{instances:?}");
    }

    // Stop v-cap -> clear(1) returns caps into last_end.usage.caps.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-cap/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let stopped = json(&body);
    assert_eq!(
        stopped["last_end"]["usage"]["caps"]["git.push"],
        serde_json::json!({ "granted": 3, "refused": { "scope": 1 } })
    );
    assert!(!st.lock().unwrap().slots.contains_key(&1));

    // Stop v-fast -> usage has NO "caps" key (G-15).
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-fast/stop", None, &[]);
    assert_eq!(status, 200);
    assert!(json(&body)["last_end"]["usage"].get("caps").is_none());

    // HS-197: a stopped guest's renewal is `conflict`.
    let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-cap/own/keys", Some(r#"{"own":{}}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str()), (409, Some("conflict")), "{}", String::from_utf8_lossy(&body));

    // Start v-cap again, then stop it and verify a separate CapRegistry drop wipes active slots on EOF.
    let start_cap = format!(
        r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"agent-b","sandbox":"sw-agent-b-1","session":"s-10"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-cap/start", Some(&start_cap), &[]);
    assert_eq!(status, 200);
    assert!(st.lock().unwrap().slots.contains_key(&0));
    assert_eq!(http(&sock, "POST", "/v1/vms/v-cap/stop", None, &[]).0, 200);

    // The runtime's own connection ends some time after these two lines, when the aborted server
    // lets go of its handle, and its end clears every slot at the stand-in: wait for that end, or
    // it may come after the next registry's slot is set and take that one with it.
    let ended = st.lock().unwrap().ended;
    server.abort();
    drop(rt);
    let t0 = Instant::now();
    while st.lock().unwrap().ended == ended {
        assert!(t0.elapsed() < Duration::from_secs(3), "the runtime's registry connection did not end");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Drop an active CapRegistry while a slot is registered -> register.sock EOF wipes slots fail-closed.
    let reg2 = hostside_runner::cap::CapRegistry::new(reg_sock.clone(), Some(unsafe { libc::geteuid() }));
    reg2.set_menu(
        2,
        920002,
        hostside_runner::cap::Principal { client: "agent-b".into(), sandbox: "sw-agent-b-2".into(), session: "s-11".into(), trusted: false },
        serde_json::json!({"git.push":{}}))
    .await
    .unwrap();
    assert!(st.lock().unwrap().slots.contains_key(&2));
    drop(reg2);
    let t0 = Instant::now();
    loop {
        if st.lock().unwrap().slots.is_empty() {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(3), "register.sock EOF did not wipe slots");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = stop2.send(true);
    t2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cap_menu_refusal_aborts_boot_and_slot_stays_or_cap_front_quarantine_clears_slot() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        reject_cap: Some("bad.cap".into()),
        clear_caps: serde_json::json!({ "git.push": { "granted": 1, "refused": {} } }),
        ..Default::default()
    }));
    let (stop, t) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup_with_cap("cap-edge", limits, 4, reg_sock, front_sock);

    // 1. Menu refusal on create aborts boot, leaves no dir, frees slot.
    let bad_create = format!(
        r#"{{"id":"v-bad","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s","session":"1"}},"grants":{{"bad.cap":{{}}}}}}"#,
        now_ms() + 60_000
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&bad_create), &[]);
    // The grant of this create and the gateway's closed word are fields (HS-9); the gateway's own sentence is not passed on (F-18).
    let error = &json(&body)["error"];
    assert_eq!((status, error["code"].as_str().unwrap()), (400, "grant_refused"), "{}", String::from_utf8_lossy(&body));
    assert_eq!((error["grant"].as_str().unwrap(), error["word"].as_str().unwrap()), ("bad.cap", "unknown_capability"));
    let body_text = String::from_utf8_lossy(&body);
    assert!(!body_text.contains("unknown capability") && !body_text.contains("grant bad.cap"), "F-18 leaked service text: {body_text}");
    assert!(!dir.path().join("state/vms/v-bad").exists());
    assert_eq!(rt.slots_free(), 4);
    assert!(fake.state.boots.lock().unwrap().is_empty());

    // 2. Unconditional clear(slot) even when slot_stays == true (guest survives SIGKILL).
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    let ok1 = format!(
        r#"{{"id":"v-stuck-vm","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s1","session":"1"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&ok1), &[]).0, 201);
    assert!(st.lock().unwrap().slots.contains_key(&0));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-stuck-vm/stop", None, &[]);
    assert_eq!(status, 200);
    assert!(!st.lock().unwrap().slots.contains_key(&0), "slot 0 must be cleared on cap server even when slot_stays == true");
    assert_eq!(json(&body)["last_end"]["usage"]["caps"]["git.push"]["granted"], 1);
    assert_eq!(rt.slots_held()[0].as_deref(), Some("v-stuck-vm"));

    // 3. Slot quarantine when cap_front survives SIGKILL (even if VM exited cleanly).
    fake.set(|b| {
        b.ignore_halt = false;
        b.ignore_kill = false;
        b.cap_front_survives = true;
    });
    let ok2 = format!(
        r#"{{"id":"v-stuck-cf","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s2","session":"2"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&ok2), &[]).0, 201);
    assert!(st.lock().unwrap().slots.contains_key(&1));
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-stuck-cf/stop", None, &[]);
    assert_eq!(status, 200);
    assert!(!st.lock().unwrap().slots.contains_key(&1));
    assert_eq!(rt.slots_held()[1].as_deref(), Some("v-stuck-cf"), "slot 1 quarantined while cap_front survives");
    let meta_text = std::fs::read_to_string(dir.path().join("state/vms/v-stuck-cf/meta.json")).unwrap();
    assert!(meta_text.contains("\"slot\": 1"), "{meta_text}");

    // 4. Slot quarantine when hostside-proxy survives SIGKILL (`Q-1`).
    fake.set(|b| {
        b.cap_front_survives = false;
        b.proxy_survives = true;
    });
    let ok3 = format!(
        r#"{{"id":"v-stuck-px","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s3","session":"3"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&ok3), &[]).0, 201);
    assert!(st.lock().unwrap().slots.contains_key(&2));
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-stuck-px/stop", None, &[]);
    assert_eq!(status, 200);
    assert!(!st.lock().unwrap().slots.contains_key(&2));
    assert_eq!(rt.slots_held()[2].as_deref(), Some("v-stuck-px"), "slot 2 quarantined while proxy survives");
    let meta_text = std::fs::read_to_string(dir.path().join("state/vms/v-stuck-px/meta.json")).unwrap();
    assert!(meta_text.contains("\"slot\": 2"), "{meta_text}");

    server.abort();
    drop(rt);
    let _ = stop.send(true);
    t.await.unwrap();
}

/// HS-9: a grant the gateway refuses is `grant_refused` with the grant and the gateway's word,
/// for a create and for a start alike. A name the gateway gives that the call did not send, or a
/// word that is not one of the gateway's closed ones, is not the caller's to be told of: the
/// answer is `boot_failed`, as any other failure of the registration, with the cause in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_grant_is_answered_with_its_name_and_word_only_from_the_call_s_own_grants() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        reject_cap: Some("git.push".into()),
        ..Default::default()
    }));
    let (stop, t) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup_with_cap("cap-refused", limits, 2, reg_sock, front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let create = |id: &str, grants: &str| {
        format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{grants}}}"#)
    };
    let error = |body: &[u8]| json(body)["error"].clone();

    // 1. The refused grant is one the create sent: named, with the gateway's word.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-one", r#"{"git.push":{},"web.fetch":{}}"#)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap()), (400, "grant_refused"), "{}", String::from_utf8_lossy(&body));
    assert_eq!((e["grant"].as_str().unwrap(), e["word"].as_str().unwrap()), ("git.push", "unknown_capability"), "{e}");
    assert_eq!(e.as_object().unwrap().len(), 4, "code, message, grant and word alone: {e}");
    assert!(!dir.path().join("state/vms/v-one").exists());
    assert_eq!(rt.slots_free(), 2);
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing was booted");
    assert!(st.lock().unwrap().slots.is_empty());

    // 2. The gateway names a grant the call did not send: `boot_failed`, and no name in the answer.
    st.lock().unwrap().reject_as = Some("other.cap".into());
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-other", r#"{"git.push":{}}"#)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap()), (502, "boot_failed"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
    assert!(!dir.path().join("state/vms/v-other").exists());
    assert_eq!(rt.slots_free(), 2);

    // 3. A word that is not one of the gateway's closed ones: the same.
    st.lock().unwrap().reject_as = None;
    st.lock().unwrap().reject_word = Some("Sec-ret".into());
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-word", r#"{"git.push":{}}"#)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap()), (502, "boot_failed"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
    st.lock().unwrap().reject_word = None;

    // 4. A start: a guest made without the refused grant, stopped, then started with it.
    st.lock().unwrap().reject_cap = Some("web.fetch".into());
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-start", r#"{"git.push":{}}"#)), &[]).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-start/stop", None, &[]).0, 200);
    assert_eq!(rt.slots_free(), 2);
    let start = format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}},"web.fetch":{{}}}}}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-start/start", Some(&start), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap()), (400, "grant_refused"), "{}", String::from_utf8_lossy(&body));
    assert_eq!((e["grant"].as_str().unwrap(), e["word"].as_str().unwrap()), ("web.fetch", "unknown_capability"), "{e}");
    assert!(rt.get("v-start").unwrap().state() == hostside_runner::meta::State::Stopped, "the guest stays stopped");
    assert_eq!(rt.slots_free(), 2, "its slot is given back");
    assert_eq!(fake.state.boots.lock().unwrap().len(), 1, "no second boot");
    // Its disk is kept, and a start without the refused grant boots.
    let start = format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}}}}"#);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-start/start", Some(&start), &[]).0, 200);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-start/stop", None, &[]).0, 200);

    server.abort();
    drop(rt);
    let _ = stop.send(true);
    t.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_clears_cap_registry_and_revokes_before_halt_grace() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        clear_caps: serde_json::json!({ "git.push": { "granted": 4, "refused": {} } }),
        ..Default::default()
    }));
    let (stop, t) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 2;
    limits.halt_ack_secs = 1;
    let (_dir, _rt, fake, server, sock) = setup_with_cap("cap-early-clear", limits, 2, reg_sock, front_sock);

    // Guest ignores halt so `end()` spends 2 s in halt_grace before killing & finishing.
    fake.set(|b| b.ignore_halt = true);
    let body = format!(
        r#"{{"id":"v-early","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"agent-a","sandbox":"sb-1","session":"s-1"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&body), &[]).0, 201);
    assert!(st.lock().unwrap().slots.contains_key(&0));

    let sock_stop = sock.clone();
    let stop_call = tokio::task::spawn_blocking(move || http(&sock_stop, "POST", "/v1/vms/v-early/stop", None, &[]));

    // Well before the 2 s halt_grace finishes, the slot must already be cleared and cap_front revoked.
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        let cleared = !st.lock().unwrap().slots.contains_key(&0);
        let revoked = fake.state.cap_revokes.load(Ordering::SeqCst) >= 1;
        if cleared && revoked {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "end() did not clear/revoke before halt_grace: cleared={cleared} revoked={revoked}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let (status, _, resp) = stop_call.await.unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    assert_eq!(
        json(&resp)["last_end"]["usage"]["caps"]["git.push"]["granted"],
        4,
        "early clear counters must still be preserved in last_end.usage.caps"
    );
    assert!(json(&resp)["last_end"]["usage"].get("counts_lost").is_none(), "an acked clear's caps are read");

    server.abort();
    let _ = stop.send(true);
    t.await.unwrap();
}

/// HS-59: an end whose slot's clear the gateway never answers did not read the session's caps,
/// and says so (`counts_lost`), with grants and without (the gateway counts a guest's refused
/// calls). The second clear, on a new connection, is answered, with counts this stand-in gives
/// whatever it holds: no count of the session is taken from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_whose_clear_is_never_answered_says_its_counts_were_lost() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        clear_caps: serde_json::json!({ "git.push": { "granted": 4, "refused": {} } }),
        ..Default::default()
    }));
    let (stop, t) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, _rt, _fake, server, sock) = setup_with_cap("cap-clear-lost", limits, 2, reg_sock, front_sock);

    for (id, grants) in [("v-granted", r#"{"git.push":{}}"#), ("v-ungranted", "{}")] {
        let body = format!(
            r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"agent-a","sandbox":"sb-1","session":"s-1"}},"grants":{grants}}}"#,
            now_ms() + 60_000
        );
        assert_eq!(http(&sock, "POST", "/v1/vms", Some(&body), &[]).0, 201, "{id}");
        st.lock().unwrap().withhold_clears = 1;

        let sock_stop = sock.clone();
        let path = format!("/v1/vms/{id}/stop");
        let (status, _, resp) = tokio::task::spawn_blocking(move || http(&sock_stop, "POST", &path, None, &[])).await.unwrap();
        assert_eq!(status, 200, "{id}: {}", String::from_utf8_lossy(&resp));
        assert_eq!(st.lock().unwrap().withhold_clears, 0, "{id}: the first clear was withheld");
        let usage = &json(&resp)["last_end"]["usage"];
        assert_eq!(usage["counts_lost"], true, "{id}: caps never read are lost, not none");
        assert!(usage.get("caps").is_none(), "{id}: the second clear's answer is no count of the session: {usage}");

        let sock_read = sock.clone();
        let path = format!("/v1/vms/{id}/network");
        let (status, _, body) = tokio::task::spawn_blocking(move || http(&sock_read, "GET", &path, None, &[])).await.unwrap();
        assert_eq!(status, 200, "{id}");
        let n = json(&body);
        assert_eq!((n["live"].as_bool(), n["counts_lost"].as_bool()), (Some(false), Some(true)), "{id}: the read says they were lost: {n}");
    }

    server.abort();
    let _ = stop.send(true);
    t.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn principal_validation_and_set_grants_revoke_semantics_and_f18() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState {
        reject_cap: Some("secret.cap".into()),
        ..Default::default()
    }));
    let (stop, t) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, _rt, fake, server, sock) = setup_with_cap("cap-nits", limits, 2, reg_sock, front_sock);
    let dl = now_ms() + 60_000;

    // F-22: principal fields reject empty, CR/LF, whitespace, non-ASCII, and > 128 bytes.
    let overlong = "a".repeat(129);
    for bad_client in ["", "bad\nline", "bad\rline", "has space", "café", &overlong] {
        let bad_body = serde_json::json!({
            "id": "v-pbad",
            "vcpus": 1,
            "mem_mib": 256,
            "disk": { "new_mib": 32 },
            "deadline_ms": dl,
            "cap_enabled": true,
            "own_grants": [],
            "principal": { "client": bad_client, "sandbox": "sb-1", "session": "s-1" },
            "grants": {}
        })
        .to_string();
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&bad_body), &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{bad_client:?}");
        assert_ne!(json(&body)["error"]["message"], hostside_runner::api::OWN_GRANTS_REQUIRED, "refused for its principal: {bad_client:?}");
    }

    // Create a valid cap-enabled guest with `git.push`.
    let ok_body = format!(
        r#"{{"id":"v-g","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],"principal":{{"client":"agent-a","sandbox":"sb-1","session":"s-1"}},"grants":{{"git.push":{{"scope":"a"}}}}}}"#
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&ok_body), &[]).0, 201);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // F-18: the gateway's refusal of a grant the call sent is `grant_refused` (HS-64: the change is
    // refused whole, nothing applied), naming that grant and the closed word, as a create's does,
    // and says nothing else of the gateway; the message is the runner's own.
    let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{"secret.cap":{}}}"#), &[]);
    let err = json(&body);
    assert_eq!((status, err["error"]["code"].as_str()), (400, Some("grant_refused")), "{err}");
    assert_eq!(err["error"]["grant"], "secret.cap");
    let err_msg = String::from_utf8_lossy(&body);
    assert!(!err_msg.contains("unknown capability"), "F-18 leaked: {err_msg}");
    assert!(err_msg.contains("capability registration failed"), "{err_msg}");

    // F-22: pure no-op does NOT revoke cap_front.
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{"git.push":{"scope":"a"}}}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // F-22: pure addition (widening) does NOT revoke cap_front.
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{"git.push":{"scope":"a"},"web.fetch":{}}}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // Proposal 0016 stage 4: changing an existing grant's value does NOT revoke cap_front: the
    // gateway ends that grant's calls, and a tunnel carrying another capability's call goes on.
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{"git.push":{"scope":"b"},"web.fetch":{}}}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // Nor does removing one grant while another stays (it did before stage 4: finding 17).
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{"git.push":{"scope":"b"}}}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // Nor removing the last: the gateway ends its calls; nothing else is in the front to end.
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{}}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);

    // A revoke of the sandbox does: every tunnel ends, whatever it carried.
    let (status, _, _) = http(&sock, "PUT", "/v1/vms/v-g/grants", Some(r#"{"own_grants":[],"grants":{},"revoke":true}"#), &[]);
    assert_eq!(status, 200);
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 1);

    server.abort();
    let _ = stop.send(true);
    t.await.unwrap();
}

#[test]
fn empty_grants_fast_path_works_without_cap_config() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let cfg = Config::for_tests(state, sock.clone(), Limits::default());
    let rt = Runtime::new(Arc::new(cfg), Arc::new(FakeLauncher::new()));
    rt.reconcile();
    let rt_handle = tokio::runtime::Runtime::new().unwrap();
    let listener = rt_handle.block_on(async { tokio::net::UnixListener::bind(&sock).unwrap() });
    let server = rt_handle.spawn({
        let rt = rt.clone();
        async move {
            let _ = axum::serve(listener, api::router(rt)).await;
        }
    });

    // cap_enabled = true fails cleanly when runner has no cap_* configured: `no_capabilities`, its own code.
    let bad = format!(
        r#"{{"id":"v-nocap","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s","session":"1"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&bad), &[]);
    let error = &json(&body)["error"];
    assert_eq!((status, error["code"].as_str().unwrap()), (400, "no_capabilities"), "{}", String::from_utf8_lossy(&body));
    assert!(error.get("grant").is_none() && error.get("word").is_none(), "nothing of the grants is the answer: {error}");
    assert_eq!(error["message"].as_str().unwrap(), "capabilities are not configured on this runner");
    assert!(!dir.path().join("state/vms/v-nocap").exists());

    // cap_enabled = false succeeds without cap_* configured.
    let ok = format!(
        r#"{{"id":"v-ok","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{}}}"#,
        now_ms() + 60_000
    );
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&ok), &[]).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-ok/stop", None, &[]).0, 200);

    // The same of a `start`: the guest stays stopped, and nothing of the grants is the answer.
    let start = format!(
        r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s","session":"2"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    );
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-ok/start", Some(&start), &[]);
    let error = &json(&body)["error"];
    assert_eq!((status, error["code"].as_str().unwrap()), (400, "no_capabilities"), "{}", String::from_utf8_lossy(&body));
    assert!(error.get("grant").is_none() && error.get("word").is_none(), "{error}");
    assert!(rt.get("v-ok").unwrap().state() == hostside_runner::meta::State::Stopped);
    server.abort();
}

#[test]
fn h8_runner_cargo_toml_has_no_proto_proxy_or_cap_front() {
    let cargo_toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let deps_section = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .expect("missing [dependencies] section");
    let deps_only = deps_section.split("\n[").next().unwrap_or(deps_section);
    for forbidden in ["hostside-proto", "hostside-proxy", "hostside-gateway-front"] {
        assert!(
            !deps_only.lines().any(|l| {
                let t = l.trim();
                !t.starts_with('#') && t.contains(forbidden)
            }),
            "H-8 violated: {forbidden} found in crates/runner/Cargo.toml dependencies:\n{deps_only}"
        );
    }
    assert!(deps_only.contains("hostside-frame"), "hostside-frame must be present");
}

/// A request written to the socket by a caller that then hangs up before any answer (the
/// broker's call timeout, or a broker that restarts in the call): once `entered` says the
/// server is in the call's work (the fake launcher saw it), not after some time on the clock.
async fn hang_up(sock: &Path, method: &str, path: &str, body: Option<&str>, entered: impl Fn() -> bool) {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: runner\r\nContent-Type: application/json\r\n");
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if let Some(b) = body {
        s.write_all(b.as_bytes()).unwrap();
    }
    let t0 = Instant::now();
    while !entered() {
        assert!(t0.elapsed() < Duration::from_secs(5), "the server did not begin {method} {path} within 5 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(s);
}

/// Waits until the slots are held as `want` says: a record says `stopped` a moment before its
/// slot is free (the record is written first), so a test that has just seen the state polls.
async fn wait_slots(rt: &Arc<Runtime>, want: &[Option<&str>]) {
    let want: Vec<Option<String>> = want.iter().map(|s| s.map(str::to_string)).collect();
    let t0 = Instant::now();
    while rt.slots_held() != want {
        assert!(t0.elapsed() < Duration::from_secs(5), "the slots are {:?}, not {want:?}, within 5 s", rt.slots_held());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_whose_caller_hangs_up_runs_to_its_end() {
    let (dir, rt, fake, server, sock) = setup("hangup-create", Limits::default(), None);
    fake.set(|b| b.boot_delay = Duration::from_millis(1500));
    hang_up(&sock, "POST", "/v1/vms", Some(&create_body("v-1", now_ms() + 60_000)), || fake.state.boots.lock().unwrap().len() == 1).await;
    assert_eq!(get(&sock, "v-1")["state"], "starting", "the caller left in the boot");
    // Nobody waits for it, and it is made all the same: no record left `starting` with its slot.
    wait_state(&sock, "v-1", "running", Duration::from_secs(5)).await;
    wait_slots(&rt, &[Some("v-1"), None]).await;
    assert_eq!(fake.alive(), 1);
    // What the broker does with a guest it gave up on: its delete ends and removes it.
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(rt.slots_held(), vec![None, None]);
    assert_eq!(fake.alive(), 0);
    assert!(!dir.path().join("state/vms/v-1").exists());
    assert_eq!(health(&sock)["slots_free"], 2);
    server.abort();
}

/// HS-253: a session whose cgroup was never read ends with `cpu_usec` null, never a 0, and never
/// the session before's figure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_with_no_cpu_reading_says_null() {
    let (_dir, _rt, fake, server, sock) = setup("no-cpu", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    fake.burn(700_000);
    let (_, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(json(&body)["last_end"]["usage"]["cpu_usec"], 700_000);
    fake.state.cpu_unread.store(true, Ordering::SeqCst);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let usage = json(&body)["last_end"]["usage"].clone();
    assert_eq!(usage.get("cpu_usec"), Some(&serde_json::Value::Null), "named, and null: {usage}");
    assert!(usage["duration_ms"].is_u64(), "the rest is known: {usage}");
    server.abort();
}

/// The wait for a core is in the usage beside the CPU, null where the kernel gives none, which
/// loses nothing else; and a session's is never the one before's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_tells_the_wait_for_a_core_or_null() {
    let (_dir, _rt, fake, server, sock) = setup("cpu-wait", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    fake.burn(700_000);
    for (said, want) in [(Some(90_000), json_u64(90_000)), (None, serde_json::Value::Null), (Some(0), json_u64(0))] {
        fake.set(|b| b.cpu_wait_usec = said);
        let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let usage = json(&body)["last_end"]["usage"].clone();
        assert_eq!(usage.get("cpu_wait_usec"), Some(&want), "{said:?}: {usage}");
        assert_eq!(usage["cpu_usec"], 700_000);
        assert!(usage.get("counts_lost").is_none(), "{usage}");
        assert_eq!(http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]).0, 200);
    }
    server.abort();
}

/// The health says how busy the host is, from the kernel this runs on: a percentage, or null
/// where it keeps no PSI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_health_says_the_hosts_cpu_wait() {
    let (_dir, _rt, _fake, server, sock) = setup("host-wait", Limits::default(), None);
    let h = health(&sock);
    let said = h.get("host_cpu_wait_percent").expect("always there");
    if std::fs::read_to_string("/proc/pressure/cpu").is_ok() {
        assert!(said.as_f64().is_some_and(|p| (0.0..=100.0).contains(&p)), "{h}");
    } else {
        assert!(said.is_null(), "{h}");
    }
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_whose_caller_hangs_up_runs_to_its_end() {
    let (_dir, rt, fake, server, sock) = setup("hangup-stop", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    fake.set(|b| b.halt_takes = Duration::from_millis(1500));
    fake.burn(700_000);
    hang_up(&sock, "POST", "/v1/vms/v-1/stop", None, || fake.state.halts.load(Ordering::SeqCst) == 1).await;
    assert_eq!(get(&sock, "v-1")["state"], "stopping", "the caller left in the halt's grace");
    // The end goes on without its caller: stopped, its usage kept, its slot free.
    let v = wait_state(&sock, "v-1", "stopped", Duration::from_secs(5)).await;
    assert_eq!(v["last_end"]["reason"], "halt");
    assert_eq!(v["last_end"]["usage"]["cpu_usec"], 700_000);
    wait_slots(&rt, &[None, None]).await;
    assert_eq!(fake.alive(), 0);
    assert_eq!(fake.state.finishes.load(Ordering::SeqCst), 1);
    // And the guest is whole: it starts again, and goes.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204);
    assert_eq!(rt.slots_held(), vec![None, None]);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_whose_caller_hangs_up_runs_to_its_end() {
    let (dir, rt, fake, server, sock) = setup("hangup-delete", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    fake.set(|b| b.halt_takes = Duration::from_millis(1500));
    hang_up(&sock, "DELETE", "/v1/vms/v-1", None, || fake.state.halts.load(Ordering::SeqCst) == 1).await;
    assert_eq!(get(&sock, "v-1")["state"], "stopping", "the caller left in the halt's grace");
    // The delete goes on without its caller: the session ended, the guest and its record gone.
    let t0 = Instant::now();
    while http(&sock, "GET", "/v1/vms/v-1", None, &[]).0 != 404 {
        assert!(t0.elapsed() < Duration::from_secs(5), "the guest is still there 5 s after its delete: {}", get(&sock, "v-1"));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_slots(&rt, &[None, None]).await;
    assert_eq!(fake.alive(), 0);
    assert_eq!(fake.state.finishes.load(Ordering::SeqCst), 1);
    assert!(!dir.path().join("state/vms/v-1").exists());
    assert_eq!(health(&sock)["slots_free"], 2);
    // And its id is free: made again.
    fake.set(|b| b.halt_takes = Duration::from_millis(50));
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    server.abort();
}

fn create_req(id: &str) -> hostside_runner::runtime::CreateReq {
    hostside_runner::runtime::CreateReq {
        id: id.to_string(),
        vcpus: 1,
        mem_mib: 512,
        disk: hostside_runner::runtime::DiskSpec::New(64),
        policy: Policy { names: vec![], any_name: false },
        deadline_ms: hostside_runner::meta::Deadline::At(now_ms() + 60_000),
        daemon_entrypoint: None,
        bundle: None,
        cap_enabled: false,
        principal: None,
        grants: serde_json::Value::Null,
        own_grants: vec![],
        audit_connections: false,
        own: None,
        share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
    }
}

/// Waits until the runtime's guest `id` is in `state`.
async fn wait_rt_state(rt: &Arc<Runtime>, id: &str, state: State) {
    let t0 = Instant::now();
    while rt.get(id).map(|g| g.state()).ok() != Some(state) {
        assert!(t0.elapsed() < Duration::from_secs(5), "{id} is not {state:?} within 5 s");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// A call whose task ends half-way (here: aborted at one of its waits, as a panic would end it)
// undoes nothing. What it leaves between two states, `delete` clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_clears_a_create_and_a_start_that_stopped_half_way() {
    let (dir, rt, fake, server, sock) = setup("half-start", Limits::default(), None);
    fake.set(|b| b.boot_delay = Duration::from_secs(30));
    let call = tokio::spawn({
        let rt = rt.clone();
        async move { rt.create(create_req("v-1")).await }
    });
    wait_rt_state(&rt, "v-1", State::Starting).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!(get(&sock, "v-1")["state"], "starting");
    assert_eq!(rt.slots_held(), vec![Some("v-1".to_string()), None], "nothing undid it");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    // What it left will not die: everything stays, as for any process that survives its kill.
    fake.set(|b| b.ignore_kill = true);
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    assert_eq!(rt.slots_held(), vec![Some("v-1".to_string()), None]);
    assert!(dir.path().join("state/vms/v-1/work.ext4").exists());
    // It dies: the delete clears what was left, and the slot and its budget are free.
    fake.set(|b| b.ignore_kill = false);
    let free_before = rt.mem_budget_free_mib();
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(*fake.state.cleared.lock().unwrap(), ["v-1", "v-1"], "that guest, once for each delete");
    assert_eq!(rt.slots_held(), vec![None, None]);
    assert!(rt.mem_budget_free_mib() > free_before);
    assert!(!dir.path().join("state/vms/v-1").exists());
    assert_eq!(http(&sock, "GET", "/v1/vms/v-1", None, &[]).0, 404);

    // The same for a start: the id is free again, made, stopped, and its start ends half-way.
    // Another guest runs beside it: the delete clears the one it names, and nothing of the other.
    fake.set(|b| b.boot_delay = Duration::ZERO);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert_eq!(http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]).0, 200);
    wait_slots(&rt, &[None, None]).await;
    let (status, v) = create(&sock, "v-2", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    fake.set(|b| b.boot_delay = Duration::from_secs(30));
    let call = tokio::spawn({
        let rt = rt.clone();
        async move {
            let req = hostside_runner::runtime::StartReq {
                vcpus: 1,
                mem_mib: 512,
                policy: Policy { names: vec![], any_name: false },
                deadline_ms: hostside_runner::meta::Deadline::At(now_ms() + 60_000),
                daemon_entrypoint: None,
                bundle: None,
                cap_enabled: false,
                principal: None,
                grants: serde_json::Value::Null,
        own_grants: vec![],
                audit_connections: false,
                own: None,
                share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
            };
            rt.start("v-1", req).await
        }
    });
    wait_rt_state(&rt, "v-1", State::Starting).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!(rt.slots_held(), vec![Some("v-2".to_string()), Some("v-1".to_string())]);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(*fake.state.cleared.lock().unwrap(), ["v-1", "v-1", "v-1"], "never the guest beside it");
    assert_eq!(rt.slots_held(), vec![Some("v-2".to_string()), None]);
    assert!(!dir.path().join("state/vms/v-1").exists());
    assert_eq!((get(&sock, "v-2")["state"].as_str().unwrap(), fake.alive()), ("running", 1));
    server.abort();
}

/// A running guest whose `stop` ended half-way: the record `stopping`, the session taken out
/// of the guest and its halt never awaited.
async fn a_stop_that_stopped_half_way(name: &str, deadline_ms: i64) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf) {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup(name, limits, None);
    let (status, v) = create(&sock, "v-1", deadline_ms);
    assert_eq!(status, 201, "{v}");
    fake.set(|b| b.ignore_halt = true);
    let call = tokio::spawn({
        let rt = rt.clone();
        async move { rt.stop("v-1").await }
    });
    wait_rt_state(&rt, "v-1", State::Stopping).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!(get(&sock, "v-1")["state"], "stopping");
    assert_eq!(rt.slots_held(), vec![Some("v-1".to_string()), None], "nothing undid it");
    assert_eq!(fake.alive(), 1, "its process still runs");
    (dir, rt, fake, server, sock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_ends_a_session_whose_stop_stopped_half_way() {
    let (dir, rt, fake, server, sock) = a_stop_that_stopped_half_way("half-stop", now_ms() + 60_000).await;
    // The delete takes up the end where it was left: the process killed, everything removed.
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(rt.slots_held(), vec![None, None]);
    assert_eq!(fake.alive(), 0);
    assert_eq!(fake.state.finishes.load(Ordering::SeqCst), 1);
    assert!(!dir.path().join("state/vms/v-1").exists());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_ends_a_session_whose_stop_stopped_half_way() {
    let (_dir, rt, fake, server, sock) = a_stop_that_stopped_half_way("half-stop-stop", now_ms() + 60_000).await;
    // With the turn in hand no end is under way, so `stopping` is not a reason to refuse: the
    // stop takes the end up. The halt is ignored still, so the grace runs out.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let v = json(&body);
    assert_eq!((v["state"].as_str().unwrap(), v["last_end"]["reason"].as_str().unwrap()), ("stopped", "killed"), "{v}");
    wait_slots(&rt, &[None, None]).await;
    assert_eq!((fake.alive(), fake.state.finishes.load(Ordering::SeqCst)), (0, 1));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopping_guest_s_deadline_does_not_move() {
    let (_dir, _rt, _fake, server, sock) = a_stop_that_stopped_half_way("half-stop-move", now_ms() + 60_000).await;
    let kept = get(&sock, "v-1")["deadline_ms"].clone();
    let other = kept.as_i64().unwrap() + 60_000;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/deadline", Some(&format!(r#"{{"deadline_ms":{other}}}"#)), &[]);
    assert_eq!(status, 409, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json(&body)["error"]["code"], "conflict");
    assert!(String::from_utf8_lossy(&body).contains("the guest is stopping"), "{}", String::from_utf8_lossy(&body));
    assert_eq!(get(&sock, "v-1")["deadline_ms"], kept, "a refused deadline was kept");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_deadline_ends_a_session_whose_stop_stopped_half_way() {
    // H-7 by the deadline's own way, not by a side effect: nobody calls the runner again.
    let (_dir, rt, fake, server, sock) = a_stop_that_stopped_half_way("half-stop-deadline", now_ms() + 4_000).await;
    let v = wait_state(&sock, "v-1", "stopped", Duration::from_secs(20)).await;
    assert_eq!(v["last_end"]["reason"], "killed", "the halt was ignored: the grace ran out");
    wait_slots(&rt, &[None, None]).await;
    assert_eq!(fake.alive(), 0);
    assert_eq!(fake.state.finishes.load(Ordering::SeqCst), 1);
    // The guest is whole again: it starts.
    fake.set(|b| b.ignore_halt = false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_taken_up_keeps_the_reason_of_the_end_that_began_it() {
    // A stop halts the guest and its task ends before the guest has gone (the record
    // `stopping`). The guest then ends by that halt, with nobody waiting, and the session's
    // own task takes the end up when it sees the process gone: the session was halted, it did
    // not crash.
    let (_dir, rt, fake, server, sock) = setup("half-stop-reason", Limits::default(), None);
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    // The halt takes 1.5 s, as in the hang-up tests: that is the room between seeing the halt
    // and ending the stop's task, so a stalled machine does not let the stop finish first.
    fake.set(|b| b.halt_takes = Duration::from_millis(1500));
    let call = tokio::spawn({
        let rt = rt.clone();
        async move { rt.stop("v-1").await }
    });
    let t0 = Instant::now();
    while fake.state.halts.load(Ordering::SeqCst) == 0 {
        assert!(t0.elapsed() < Duration::from_secs(5), "the stop did not halt the guest within 5 s");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled(), "the stop's task was ended in the halt's 1.5 s");
    let v = wait_state(&sock, "v-1", "stopped", Duration::from_secs(15)).await;
    assert_eq!(v["last_end"]["reason"], "halt", "{v}");
    assert_eq!(fake.state.halts.load(Ordering::SeqCst), 1, "it had ended: not halted again");
    wait_slots(&rt, &[None, None]).await;
    assert_eq!((fake.alive(), fake.state.finishes.load(Ordering::SeqCst)), (0, 1));
    // Whole again: a stop of a stopped guest is refused as ever, and it starts.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "conflict"));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_cgroup_that_will_not_empty_keeps_its_slot() {
    // The guest's process ended, and something it left in its cgroup survives `cgroup.kill`:
    // the slot's uid is still in use, so the slot is no other guest's.
    let (_dir, rt, fake, server, sock) = setup("guest-cgroup", Limits::default(), Some(1));
    fake.set(|b| b.guest_cgroup_survives = true);
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!(status, 200);
    let v = json(&body);
    assert_eq!((v["state"].as_str().unwrap(), v["last_end"]["reason"].as_str().unwrap()), ("stopped", "halt"));
    assert_eq!(health(&sock)["slots_free"], 0);
    assert_eq!(rt.slots_held(), vec![Some("g".to_string())]);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("h", now_ms() + 60_000)), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (429, "limit"));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/start", Some(&start_body()), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/g", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
    assert_eq!(rt.slots_held(), vec![Some("g".to_string())], "asked once more, and still there");
    assert_eq!(*fake.state.cleared.lock().unwrap(), ["g"]);
    // It has gone by the next delete: what it left is cleared, the slot is another guest's.
    fake.set(|b| b.guest_cgroup_survives = false);
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/g", None, &[]);
    assert_eq!(status, 204, "{}", String::from_utf8_lossy(&body));
    assert_eq!(*fake.state.cleared.lock().unwrap(), ["g", "g"]);
    assert_eq!(rt.slots_held(), vec![None]);
    assert_eq!(http(&sock, "GET", "/v1/vms/g", None, &[]).0, 404);
    let (status, v) = create(&sock, "h", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_survivor_s_disk_is_neither_copied_nor_grown() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup("survivor-disk", limits, None);
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/stop", None, &[]);
    assert_eq!((status, json(&body)["state"].as_str().unwrap()), (200, "stopped"));
    assert_eq!(rt.slots_held(), vec![Some("g".to_string()), None], "its process lives");
    // Stopped in its record, but the process may still write the disk.
    let (status, _, body) = http(&sock, "POST", "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
    assert_eq!(std::fs::metadata(dir.path().join("state/vms/g/work.ext4")).unwrap().len(), 64 << 20);
    let copy = format!(r#"{{"id":"h","vcpus":1,"mem_mib":1024,"disk":{{"copy_of":"g"}},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&copy), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (409, "slot_kept"));
    assert_eq!(rt.slots_held(), vec![Some("g".to_string()), None], "the refused create took nothing");
    assert_eq!(http(&sock, "GET", "/v1/vms/h", None, &[]).0, 404);
    server.abort();
}

/// The token of before the rename upgrades nothing: a broker that old is told what to
/// send, and the guest's socket is not opened. Catches the old name being taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_refuses_the_old_upgrade_token() {
    let (_dir, _rt, _fake, _server, sock) = setup("openold", Limits::default(), None);
    let (status, _) = create(&sock, "relay", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/relay/open", None, &[("Connection", "close, upgrade"), ("Upgrade", "sb-agent")]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// `GET /v1/vms/{id}/console`: a guest's console from its directory while the runner has it,
/// from the pool once a delete kept it, until its time; `console-cut` says whether its start
/// was dropped; the pool keeps its cap, oldest first out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_while_it_runs_and_after_its_delete() {
    let mut limits = Limits::default();
    limits.console_keep_bytes = 4096;
    // Each entry is counted its console and 4096 (kept::ENTRY_BYTES): room for "tail of it" and
    // one full console, not two.
    limits.consoles_kept_max_bytes = 13_000;
    let (dir, rt, fake, server, sock) = setup("console", limits, Some(4));
    let state = dir.path().join("state");
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    // The fake launcher writes no console: the test does, as the console's reader would.
    let console = |id: &str| state.join("vms").join(id).join("console.log");
    // A guest whose console has nothing yet reads as empty and whole.
    let (status, h, body) = http(&sock, "GET", "/v1/vms/v-1/console", None, &[]);
    assert_eq!((status, header(&h, "console-cut"), body.len()), (200, Some("false"), 0));
    let mut text = b"boot\n".to_vec();
    text.extend_from_slice(&[0xE2, 0x82, 0xAC, 0xFF, b'\n']); // a euro sign, and a byte that is no UTF-8: passed as they are
    std::fs::write(console("v-1"), &text).unwrap();
    let (status, h, body) = http(&sock, "GET", "/v1/vms/v-1/console", None, &[]);
    assert_eq!(status, 200);
    assert_eq!(header(&h, "content-type"), Some("application/octet-stream"));
    assert_eq!(header(&h, "console-cut"), Some("false"));
    assert_eq!(body, text, "the bytes as they are");
    let (_, h, body) = http(&sock, "GET", "/v1/vms/v-1/console?tail_bytes=3", None, &[]);
    assert_eq!((header(&h, "console-cut"), body.as_slice()), (Some("true"), &[0xAC, 0xFF, b'\n'][..]), "a tail leaves the start out");
    let (_, h, body) = http(&sock, "GET", "/v1/vms/v-1/console?tail_bytes=1000", None, &[]);
    assert_eq!((header(&h, "console-cut"), body.len()), (Some("false"), text.len()));
    // A file over the keep (between two compactions) is read to its last console_keep_bytes.
    std::fs::write(console("v-1"), vec![b'z'; 5000]).unwrap();
    let (_, h, body) = http(&sock, "GET", "/v1/vms/v-1/console", None, &[]);
    assert_eq!((header(&h, "console-cut"), body.len()), (Some("true"), 4096));
    // The mark of a compacted console: cut, however much is read.
    std::fs::write(console("v-1"), b"tail of it").unwrap();
    std::fs::write(state.join("vms/v-1/console.cut"), b"").unwrap();
    let (_, h, body) = http(&sock, "GET", "/v1/vms/v-1/console", None, &[]);
    assert_eq!((header(&h, "console-cut"), body.as_slice()), (Some("true"), &b"tail of it"[..]));
    // The queries.
    for q in ["tail_bytes=-1", "tail_bytes=x", "tail_bytes=1&tail_bytes=2", "other=1"] {
        let (status, _, body) = http(&sock, "GET", &format!("/v1/vms/v-1/console?{q}"), None, &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "{q}");
    }
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-9/console", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (404, "not_found"));
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-1?keep_until_ms=soon", None, &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"));
    assert!(rt.get("v-1").is_ok(), "a refused delete deletes nothing");

    // A delete that keeps: the guest is gone, its console read from the pool.
    let until = now_ms() + 60_000;
    let (status, _, _) = http(&sock, "DELETE", &format!("/v1/vms/v-1?keep_until_ms={until}"), None, &[]);
    assert_eq!(status, 204);
    assert!(!state.join("vms/v-1").exists());
    let (status, _, _) = http(&sock, "GET", "/v1/vms/v-1", None, &[]);
    assert_eq!(status, 404, "the guest is gone");
    let (status, h, body) = http(&sock, "GET", "/v1/vms/v-1/console", None, &[]);
    assert_eq!((status, header(&h, "console-cut"), body.as_slice()), (200, Some("true"), &b"tail of it"[..]));
    assert!(!http(&sock, "GET", "/v1/vms", None, &[]).2.windows(3).any(|w| w == b"v-1"), "nor in the list");

    // A delete without the query keeps nothing; one whose time has passed neither. "Passed" by
    // a minute: a time sync can step the wall clock back by about a second between this and
    // the runner's own reading (HS-81), and a millisecond ago would then be to come.
    for (id, q) in [("v-2", String::new()), ("v-3", format!("?keep_until_ms={}", now_ms() - 60_000))] {
        assert_eq!(create(&sock, id, now_ms() + 60_000).0, 201);
        std::fs::write(console(id), b"x").unwrap();
        assert_eq!(http(&sock, "DELETE", &format!("/v1/vms/{id}{q}"), None, &[]).0, 204);
        let (status, _, body) = http(&sock, "GET", &format!("/v1/vms/{id}/console"), None, &[]);
        assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (404, "not_found"), "{id}");
    }

    // The pool's cap (13 000 bytes): a second full console drops the first kept, then the next.
    for id in ["v-4", "v-5"] {
        assert_eq!(create(&sock, id, now_ms() + 60_000).0, 201);
        std::fs::write(console(id), vec![b'k'; 4096]).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await; // a later `at_ms`
        assert_eq!(http(&sock, "DELETE", &format!("/v1/vms/{id}?keep_until_ms={until}"), None, &[]).0, 204);
    }
    assert_eq!(http(&sock, "GET", "/v1/vms/v-1/console", None, &[]).0, 404, "the oldest kept went first");
    assert_eq!(http(&sock, "GET", "/v1/vms/v-4/console", None, &[]).0, 404, "then the next, while over the cap");
    let (status, _, body) = http(&sock, "GET", "/v1/vms/v-5/console", None, &[]);
    assert_eq!((status, body.len()), (200, 4096), "the newest stays");

    // A kept console's time runs out: gone at the next read or trim.
    assert_eq!(create(&sock, "v-6", now_ms() + 60_000).0, 201);
    std::fs::write(console("v-6"), b"short-lived").unwrap();
    // Long enough for the delete and the read below on a busy machine.
    let until_v6 = now_ms() + 3000;
    assert_eq!(http(&sock, "DELETE", &format!("/v1/vms/v-6?keep_until_ms={until_v6}"), None, &[]).0, 204);
    assert_eq!(http(&sock, "GET", "/v1/vms/v-6/console", None, &[]).0, 200);
    // Wait on the wall clock the pool reads, not for a fixed time on the monotonic one: a
    // time sync steps the wall clock back by about a second (HS-81).
    while now_ms() <= until_v6 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The clock can step back between that reading and the trim's, so the trim is asked until
    // its own reading is past the time too.
    let t0 = std::time::Instant::now();
    loop {
        rt.trim_kept();
        if !state.join("kept/v-6").exists() {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "the trim took it");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(http(&sock, "GET", "/v1/vms/v-6/console", None, &[]).0, 404);

    // A create's boot starts its console empty; a start's goes on after the earlier boots'
    // (the real launcher's reader: console.rs).
    assert_eq!(create(&sock, "v-7", now_ms() + 60_000).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-7/stop", None, &[]).0, 200);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-7/start", Some(&start_body()), &[]).0, 200);
    let boots: Vec<bool> =
        fake.state.boots.lock().unwrap().iter().filter(|b| b.id == "v-7").map(|b| b.fresh_console).collect();
    assert_eq!(boots, [true, false]);

    // A create of an id whose console is kept starts with none of it.
    assert_eq!(create(&sock, "v-5", now_ms() + 60_000).0, 201);
    let (status, h, body) = http(&sock, "GET", "/v1/vms/v-5/console", None, &[]);
    assert_eq!((status, header(&h, "console-cut"), body.len()), (200, Some("false"), 0));
    assert!(!state.join("kept/v-5").exists());

    // One kept of an earlier guest that will not go: the create fails, having claimed nothing,
    // so no read of the id finds that console as a new guest's. (Root removes it whatever the
    // mode: the refusal is seen only by a user that is not.)
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let stuck = state.join("kept/v-8/held");
    std::fs::create_dir_all(&stuck).unwrap();
    std::fs::write(stuck.join("f"), b"").unwrap();
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::metadata(&stuck).unwrap().uid() != 0 {
        let (status, body) = create(&sock, "v-8", now_ms() + 60_000);
        assert_eq!((status, body["error"]["code"].as_str().unwrap()), (500, "internal"));
        assert_eq!(http(&sock, "GET", "/v1/vms/v-8", None, &[]).0, 404, "the id is not claimed");
        assert!(!state.join("vms/v-8").exists());
    }
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(create(&sock, "v-8", now_ms() + 60_000).0, 201, "nothing of the refused create is held");
    assert!(!state.join("kept/v-8").exists());
    assert_eq!(http(&sock, "GET", "/v1/vms/v-8/console", None, &[]).2.len(), 0);
    server.abort();
}

/// A runner that starts finds the pool as it was left: a keep it died in after the console
/// moved is finished; what is past its time, and what is not a whole entry, goes; the rest is
/// read as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_kept_consoles_in_their_time() {
    let (dir, rt, _fake, server, sock) = setup("console-restart", Limits::default(), None);
    let state = dir.path().join("state");
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    std::fs::write(state.join("vms/v-1/console.log"), b"kept across").unwrap();
    assert_eq!(http(&sock, "DELETE", &format!("/v1/vms/v-1?keep_until_ms={}", now_ms() + 60_000), None, &[]).0, 204);
    std::fs::create_dir_all(state.join("kept/.v-2.new")).unwrap();
    std::fs::create_dir_all(state.join("kept/v-3")).unwrap();
    // A keep the runner died in after the console moved: its record, then the console.
    let half = state.join("kept/.v-4.new");
    std::fs::create_dir_all(&half).unwrap();
    std::fs::write(half.join("kept.json"), format!("{{\"at_ms\":1,\"until_ms\":{}}}", now_ms() + 60_000)).unwrap();
    std::fs::write(half.join("console.log"), b"died keeping").unwrap();
    server.abort();
    drop(rt);
    let sock2 = dir.path().join("api2.sock");
    let mut cfg = Config::for_tests(state.clone(), sock2.clone(), Limits::default());
    cfg.limits.mem_budget_mib = 1 << 20;
    let rt2 = Runtime::new(Arc::new(cfg), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    assert_eq!(std::fs::read_dir(state.join("kept")).unwrap().count(), 2, "the broken entries went, the half-kept one was finished");
    let read = rt2.console("v-1", None).unwrap();
    assert_eq!((read.bytes.as_slice(), read.cut), (&b"kept across"[..], false));
    assert_eq!(rt2.console("v-4", None).unwrap().bytes, b"died keeping");
    assert!(rt2.list().is_empty(), "a kept console is no guest");
}

/// HS-268: a create whose boot fails leaves its console in the pool, for a day, under the pool's
/// cap; the create's answer, its slot and its directory are as they were without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_boots_console_is_kept() {
    let mut limits = Limits::default();
    limits.console_keep_bytes = 4096;
    limits.consoles_kept_max_bytes = 13_000; // one full console and a short one, not two full ones
    let (dir, rt, fake, server, sock) = setup("failed-console", limits, Some(4));
    let state = dir.path().join("state");
    let fail = |id: &str, text: Option<&[u8]>| {
        fake.set(|b| {
            b.fail_boot = true;
            b.boot_console = text.map(<[u8]>::to_vec);
        });
        let (status, body) = create(&sock, id, now_ms() + 60_000);
        assert_eq!((status, &body["error"]), (502, &serde_json::json!({"code": "boot_failed", "message": "ready: no ready frame within 30 s (fake)"})));
        assert!(!state.join("vms").join(id).exists(), "{id}: nothing else of it stays");
        assert_eq!(rt.slots_free(), 4, "{id}: its slot is free");
        assert_eq!(http(&sock, "GET", &format!("/v1/vms/{id}"), None, &[]).0, 404);
    };
    let read = |id: &str| {
        let (status, _, body) = http(&sock, "GET", &format!("/v1/vms/{id}/console"), None, &[]);
        (status, body)
    };

    // With text, for a day from now.
    let before = now_ms();
    fail("v-1", Some(b"jailer: no such file"));
    assert_eq!(read("v-1"), (200, b"jailer: no such file".to_vec()));
    let record = json(&std::fs::read(state.join("kept/v-1/kept.json")).unwrap());
    let day = 24 * 60 * 60 * 1000;
    let until = record["until_ms"].as_i64().unwrap();
    // The wall clock can step back a second or so between the two readings (HS-81).
    assert!((before + day - 10_000..=now_ms() + day + 10_000).contains(&until), "{until}");
    assert!(rt.list().is_empty(), "a kept console is no guest");

    // Empty: kept as such. No console at all (a failure before the process): no entry.
    fail("v-2", Some(b""));
    assert_eq!(read("v-2"), (200, vec![]));
    fail("v-3", None);
    assert_eq!(read("v-3").0, 404);
    assert!(!state.join("kept/v-3").exists());

    // At its cap the pool drops the oldest first, however many creates fail.
    for id in ["v-4", "v-5", "v-6"] {
        fail(id, Some(&[b'k'; 4096]));
    }
    assert_eq!((read("v-1").0, read("v-4").0, read("v-5").0), (404, 404, 404));
    assert_eq!(read("v-6").1.len(), 4096, "the newest stays");
    assert_eq!(std::fs::read_dir(state.join("kept")).unwrap().count(), 1);

    // One a delete kept, whose client was promised it, stays whatever fails after it.
    fake.set(|b| b.fail_boot = false);
    assert_eq!(create(&sock, "d-1", now_ms() + 60_000).0, 201);
    std::fs::write(state.join("vms/d-1/console.log"), b"promised").unwrap();
    assert_eq!(http(&sock, "DELETE", &format!("/v1/vms/d-1?keep_until_ms={}", now_ms() + 60_000), None, &[]).0, 204);
    for id in ["v-8", "v-9", "v-6"] {
        fail(id, Some(&[b'k'; 4096]));
    }
    assert_eq!(read("d-1"), (200, b"promised".to_vec()));
    assert_eq!((read("v-8").0, read("v-9").0, read("v-6").0), (404, 404, 200));

    // Past its time it goes.
    std::fs::write(state.join("kept/v-6/kept.json"), format!("{{\"at_ms\":1,\"until_ms\":{}}}", now_ms() - 60_000)).unwrap();
    rt.trim_kept();
    assert_eq!(read("v-6").0, 404);

    // The id is free for a create, which starts with none of it.
    fail("v-7", Some(b"the first try"));
    fake.set(|b| {
        b.fail_boot = false;
        b.boot_console = None;
    });
    assert_eq!(create(&sock, "v-7", now_ms() + 60_000).0, 201);
    assert_eq!(read("v-7"), (200, vec![]));
    server.abort();
}

/// A pool of 0 keeps no failed boot's console either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_boots_console_is_not_kept_where_none_are() {
    let mut limits = Limits::default();
    limits.consoles_kept_max_bytes = 0;
    let (dir, _rt, fake, server, sock) = setup("failed-console-none", limits, None);
    fake.set(|b| {
        b.fail_boot = true;
        b.boot_console = Some(b"text".to_vec());
    });
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 502);
    assert_eq!(http(&sock, "GET", "/v1/vms/v-1/console", None, &[]).0, 404);
    assert_eq!(std::fs::read_dir(dir.path().join("state/kept")).unwrap().count(), 0);
    server.abort();
}

/// A restart leaves a failed boot's kept console as it is, and keeps the one of a create that
/// never finished (the runner died in it, or its process outlived it) before its directory goes,
/// with the mark a keep the last runner died in had moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_the_console_of_a_create_that_never_finished() {
    let (dir, rt, fake, server, sock) = setup("failed-console-restart", Limits::default(), Some(4));
    let state = dir.path().join("state");
    fake.set(|b| {
        b.fail_boot = true;
        b.boot_console = Some(b"failed".to_vec());
    });
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 502);
    fake.set(|b| {
        b.fail_boot_survives = true;
        b.boot_console = Some(b"survived".to_vec());
    });
    assert_eq!(create(&sock, "v-2", now_ms() + 60_000).0, 502);
    assert!(state.join("vms/v-2/console.log").exists(), "a survivor's directory stays whole");
    assert!(!state.join("kept/v-2").exists());
    // A keep of it that a runner died in, its mark moved and its console not yet.
    let half = state.join("kept/.v-2.new");
    std::fs::create_dir_all(&half).unwrap();
    std::fs::write(half.join("kept.json"), format!("{{\"at_ms\":1,\"until_ms\":{}}}", now_ms() + 60_000)).unwrap();
    std::fs::write(half.join("console.cut"), b"").unwrap();
    server.abort();

    let restarted = || Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    // Its process still there: nothing of it is moved.
    let rt2 = restarted();
    rt2.reconcile_with_stale_for_test(vec![("v-2".to_string(), vec![0x3fff_fff0])]);
    assert!(state.join("vms/v-2/console.log").exists());
    assert_eq!(rt2.console("v-1", None).unwrap().bytes, b"failed");
    // Gone: the directory goes, its console is kept.
    let rt3 = restarted();
    rt3.reconcile();
    assert!(!state.join("vms/v-2").exists());
    let read = rt3.console("v-2", None).unwrap();
    assert_eq!((read.bytes.as_slice(), read.cut), (&b"survived"[..], true));
    assert_eq!(rt3.console("v-1", None).unwrap().bytes, b"failed");
}


// ------------------------------------------------------------------------------ HS-88: seal,
// the grown copy, the image's hash (docs/runner.md: *Sealed guests*, *The image*, *The API*)

fn code(body: &[u8]) -> String {
    json(body)["error"]["code"].as_str().unwrap_or("").to_string()
}

fn post(sock: &Path, path: &str, body: Option<&str>) -> (u16, Vec<u8>) {
    let (status, _, b) = http(sock, "POST", path, body, &[]);
    (status, b)
}

/// A created and stopped guest.
fn stopped(sock: &Path, id: &str) {
    let (status, v) = create(sock, id, now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, b) = post(sock, &format!("/v1/vms/{id}/stop"), None);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
}

fn seal(sock: &Path, id: &str) -> (u16, Vec<u8>) {
    post(sock, &format!("/v1/vms/{id}/seal"), None)
}

fn copy_body(id: &str, disk: &str) -> String {
    format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":1024,"disk":{disk},"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)
}

fn record_stamp(dir: &Path, id: &str) -> (std::time::SystemTime, u64) {
    let m = std::fs::metadata(dir.join("state/vms").join(id).join("meta.json")).unwrap();
    use std::os::unix::fs::MetadataExt;
    (m.modified().unwrap(), m.ino())
}

/// A base image of some bytes in the test's directory, for `cfg.image`.
fn write_image(dir: &Path, bytes: &[u8]) -> PathBuf {
    let path = dir.join("image.ext4");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A setup whose image is a file of `bytes`, in the test's own directory (it goes with it).
fn setup_image(name: &str, bytes: &'static [u8]) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf, PathBuf) {
    let (dir, rt, fake, server, sock) = setup_with(name, Limits::default(), None, move |cfg| {
        let image = write_image(cfg.state_dir.parent().unwrap(), bytes);
        cfg.image = image;
    });
    let image = dir.path().join("image.ext4");
    (dir, rt, fake, server, sock, image)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_a_stopped_guest() {
    let (dir, _rt, _fake, server, sock) = setup("seal", Limits::default(), None);
    stopped(&sock, "g");
    let (status, b) = seal(&sock, "g");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    let v = json(&b);
    assert_eq!(v["sealed"], true);
    assert_eq!(v["state"], "stopped");
    assert_eq!(get(&sock, "g")["sealed"], true);
    let (_, _, list) = http(&sock, "GET", "/v1/vms", None, &[]);
    assert_eq!(json(&list)["vms"][0]["sealed"], true);
    let text = std::fs::read_to_string(dir.path().join("state/vms/g/meta.json")).unwrap();
    assert!(text.contains("\"sealed\": true"), "{text}");
    // Sealed again: the same answer, and nothing written.
    let before = record_stamp(dir.path(), "g");
    std::thread::sleep(Duration::from_millis(30));
    let (status, b2) = seal(&sock, "g");
    assert_eq!(status, 200);
    assert_eq!(json(&b2), v);
    assert_eq!(record_stamp(dir.path(), "g"), before, "a seal of a sealed guest writes nothing");
    // An unsealed guest's object leaves `sealed` out.
    stopped(&sock, "h");
    assert!(get(&sock, "h").get("sealed").is_none());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_refuses_a_running_guest() {
    let (dir, _rt, _fake, server, sock) = setup("seal-running", Limits::default(), None);
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, b) = seal(&sock, "g");
    assert_eq!((status, code(&b)), (409, "conflict".to_string()));
    assert!(get(&sock, "g").get("sealed").is_none());
    assert!(!std::fs::read_to_string(dir.path().join("state/vms/g/meta.json")).unwrap().contains("sealed"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_refuses_a_survivors_slot() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (_dir, rt, fake, server, sock) = setup("seal-survivor", limits, Some(1));
    fake.set(|b| {
        b.ignore_halt = true;
        b.ignore_kill = true;
    });
    let (status, _) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, b) = post(&sock, "/v1/vms/g/stop", None);
    assert_eq!(status, 200);
    assert_eq!(json(&b)["state"], "stopped");
    assert_eq!(rt.slots_held(), vec![Some("g".to_string())], "its slot is kept for the process that survived");
    let (status, b) = seal(&sock, "g");
    assert_eq!((status, code(&b)), (409, "slot_kept".to_string()));
    assert!(get(&sock, "g").get("sealed").is_none());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_waits_behind_a_queued_start() {
    let (_dir, _rt, fake, server, sock) = setup("seal-queued", Limits::default(), None);
    stopped(&sock, "g");
    fake.set(|b| b.boot_delay = Duration::from_millis(600));
    let s2 = sock.clone();
    let start = std::thread::spawn(move || post(&s2, "/v1/vms/g/start", Some(&start_body())));
    // The start holds the turn once it is in its boot.
    let t0 = Instant::now();
    while get(&sock, "g")["state"] != "starting" {
        assert!(t0.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    let began = Instant::now();
    let (status, b) = seal(&sock, "g");
    assert_eq!((status, code(&b)), (409, "conflict".to_string()), "it answers after the boot, to a running guest");
    assert!(began.elapsed() > Duration::from_millis(200), "it waited for the turn: {:?}", began.elapsed());
    let (status, b) = start.join().unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    assert!(get(&sock, "g").get("sealed").is_none());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_guest_never_starts_again() {
    let (dir, rt, _fake, server, sock) = setup("sealed-start", Limits::default(), None);
    stopped(&sock, "g");
    assert_eq!(seal(&sock, "g").0, 200);
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()));
    let (status, b) = post(&sock, "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()), "its disk does not grow either");
    assert_eq!(get(&sock, "g")["disk_size_bytes"], 64 << 20);
    // A runner that restarts on the same state: still sealed, still never started.
    server.abort();
    let fake2 = Arc::new(FakeLauncher::new());
    let rt2 = Runtime::new(rt.cfg(), fake2 as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    let sock2 = dir.path().join("api2.sock");
    let listener = tokio::net::UnixListener::bind(&sock2).unwrap();
    let router = api::router(rt2.clone());
    let server2 = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let (status, b) = post(&sock2, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()), "after a restart");
    let (status, b) = post(&sock2, "/v1/vms/g/disk", Some(r#"{"new_mib":128}"#));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()));
    server2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_guest_copies_and_deletes() {
    let (dir, _rt, _fake, server, sock) = setup("sealed-copy", Limits::default(), None);
    stopped(&sock, "g");
    assert_eq!(seal(&sock, "g").0, 200);
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("c", r#"{"copy_of":"g"}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    let v = json(&b);
    assert!(v.get("sealed").is_none(), "the copy is not sealed: {v}");
    assert_eq!(v["state"], "running");
    let (status, _, _) = http(&sock, "DELETE", "/v1/vms/g", None, &[]);
    assert_eq!(status, 204);
    assert!(!dir.path().join("state/vms/g").exists());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_body_with_a_field_is_bad_request() {
    let (_dir, _rt, _fake, server, sock) = setup("seal-body", Limits::default(), None);
    stopped(&sock, "g");
    for body in [r#"{"x":1}"#, r#"{"sealed":true}"#, "[]", "null", "{not json"] {
        let (status, b) = post(&sock, "/v1/vms/g/seal", Some(body));
        assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "{body}");
    }
    assert!(get(&sock, "g").get("sealed").is_none(), "nothing was sealed");
    // `{}` and no body are the same seal.
    assert_eq!(post(&sock, "/v1/vms/g/seal", Some("{}")).0, 200);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_body_is_judged_before_the_turn() {
    // A bad body is 400 at once, though the guest's turn is held by a slow boot.
    let (_dir, _rt, fake, server, sock) = setup("seal-body-early", Limits::default(), None);
    stopped(&sock, "g");
    fake.set(|b| b.boot_delay = Duration::from_millis(800));
    let s2 = sock.clone();
    let start = std::thread::spawn(move || post(&s2, "/v1/vms/g/start", Some(&start_body())));
    let t0 = Instant::now();
    while get(&sock, "g")["state"] != "starting" {
        assert!(t0.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    let began = Instant::now();
    let (status, b) = post(&sock, "/v1/vms/g/seal", Some(r#"{"x":1}"#));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    assert!(began.elapsed() < Duration::from_millis(400), "it did not wait for the turn: {:?}", began.elapsed());
    assert_eq!(start.join().unwrap().0, 200);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_of_no_guest_is_not_found() {
    let (_dir, _rt, _fake, server, sock) = setup("seal-none", Limits::default(), None);
    let (status, b) = seal(&sock, "nope");
    assert_eq!((status, code(&b)), (404, "not_found".to_string()));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_answer_carries_size_used_and_image() {
    let (dir, _rt, _fake, server, sock, image) = setup_image("seal-answer", b"an image of bytes");
    stopped(&sock, "g");
    // Something in the disk, so what it holds is not nothing.
    let disk = dir.path().join("state/vms/g/work.ext4");
    let mut f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
    f.write_all(&vec![7u8; 1 << 20]).unwrap();
    drop(f);
    let (status, b) = seal(&sock, "g");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    let v = json(&b);
    assert_eq!(v["disk_size_bytes"], 64 << 20);
    assert!(v["disk_used_bytes"].as_u64().unwrap() >= 1 << 20, "{v}");
    assert_eq!(v["image"], sha256_hex(&std::fs::read(&image).unwrap()));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_guest_is_conflict_before_its_sizes() {
    let mut limits = Limits::default();
    limits.disk_mib_max = 256;
    let (_dir, _rt, fake, server, sock) = setup("sealed-order", limits, None);
    stopped(&sock, "g");
    assert_eq!(seal(&sock, "g").0, 200);
    for (body, what) in [(r#"{"new_mib":32}"#, "smaller"), (r#"{"new_mib":64}"#, "the same"), (r#"{"new_mib":128}"#, "larger")] {
        let (status, b) = post(&sock, "/v1/vms/g/disk", Some(body));
        assert_eq!((status, code(&b)), (409, "conflict".to_string()), "{what}");
    }
    // What is judged first stays first: the body's shape, then its sizes alone.
    let (status, b) = post(&sock, "/v1/vms/g/disk", Some(r#"{"new_mib":"x"}"#));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    let (status, b) = post(&sock, "/v1/vms/g/disk", Some(r#"{"new_mib":0}"#));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    let (status, b) = post(&sock, "/v1/vms/g/disk", Some(r#"{"new_mib":1000}"#));
    assert_eq!((status, code(&b)), (400, "too_big".to_string()));
    // A start whose deadline is already past when it is sent is `bad_request`, sealed or not.
    let past = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() - 1000);
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&past));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(r#"{"vcpus":1}"#));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "a body of the wrong shape");
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()));
    assert_eq!(fake.alive(), 0);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_guests_start_whose_deadline_passes_in_the_wait() {
    let (_dir, rt, _fake, server, sock) = setup("sealed-deadline-wait", Limits::default(), None);
    stopped(&sock, "g");
    stopped(&sock, "h");
    assert_eq!(seal(&sock, "g").0, 200);
    // Each guest's turn is held for 800 ms; a start with 300 ms to its deadline waits, and the
    // deadline passes in the wait.
    let held = [rt.get("g").unwrap(), rt.get("h").unwrap()];
    let holders: Vec<_> = held
        .into_iter()
        .map(|guest| {
            tokio::spawn(async move {
                let _turn = guest.turn.lock().await;
                tokio::time::sleep(Duration::from_millis(800)).await;
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let short = format!(r#"{{"vcpus":1,"mem_mib":512,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 300);
    let (s1, s2) = (sock.clone(), sock.clone());
    let (b1, b2) = (short.clone(), short);
    let sealed = std::thread::spawn(move || post(&s1, "/v1/vms/g/start", Some(&b1)));
    let plain = std::thread::spawn(move || post(&s2, "/v1/vms/h/start", Some(&b2)));
    let (status, b) = sealed.join().unwrap();
    assert_eq!((status, code(&b)), (409, "conflict".to_string()), "a sealed guest's: conflict, not bad_request");
    let (status, b) = plain.join().unwrap();
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "an unsealed guest's: the deadline, as before");
    for h in holders {
        h.await.unwrap();
    }
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seal_whose_record_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root writes into a directory whatever its mode");
        return;
    }
    let (dir, _rt, _fake, server, sock) = setup("seal-unwritable", Limits::default(), None);
    stopped(&sock, "g");
    let gdir = dir.path().join("state/vms/g");
    let before = std::fs::read_to_string(gdir.join("meta.json")).unwrap();
    std::fs::set_permissions(&gdir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (status, b) = seal(&sock, "g");
    assert_eq!((status, code(&b)), (500, "internal".to_string()), "{}", String::from_utf8_lossy(&b));
    assert!(get(&sock, "g").get("sealed").is_none(), "nothing is marked in memory");
    std::fs::set_permissions(&gdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(std::fs::read_to_string(gdir.join("meta.json")).unwrap(), before, "the record on disk is as it was");
    let strays: Vec<_> = std::fs::read_dir(&gdir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(".meta.")).collect();
    assert!(strays.is_empty(), "no temporary file is left: {strays:?}");
    // Unwritable again: a start still boots the guest, for it is not sealed.
    std::fs::set_permissions(&gdir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    std::fs::set_permissions(&gdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (status, _) = post(&sock, "/v1/vms/g/stop", None);
    assert_eq!(status, 200);
    // Writable again: the seal goes through.
    let (status, b) = seal(&sock, "g");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    assert_eq!(get(&sock, "g")["sealed"], true);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seal_survives_a_restart() {
    let (dir, rt, _fake, server, sock) = setup("seal-restart", Limits::default(), None);
    stopped(&sock, "g");
    assert_eq!(seal(&sock, "g").0, 200);
    server.abort();
    // The same state directory, a runner that starts anew.
    let rt2 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    let sock2 = dir.path().join("api2.sock");
    let listener = tokio::net::UnixListener::bind(&sock2).unwrap();
    let router = api::router(rt2.clone());
    let server2 = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    assert_eq!(get(&sock2, "g")["sealed"], true, "read back with the record");
    let (status, b) = post(&sock2, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!((status, code(&b)), (409, "conflict".to_string()));
    let before = record_stamp(dir.path(), "g");
    std::thread::sleep(Duration::from_millis(30));
    let (status, b) = seal(&sock2, "g");
    assert_eq!(status, 200);
    assert_eq!(json(&b)["sealed"], true);
    assert_eq!(record_stamp(dir.path(), "g"), before, "a sealed guest sealed again writes nothing");
    server2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disk_shapes_are_closed() {
    let (dir, rt, _fake, server, sock) = setup("disk-shapes", Limits::default(), None);
    stopped(&sock, "src");
    for disk in [
        r#"{"copy_of":"src","new_mib":128,"x":1}"#,
        r#"{"new_mib":128,"x":1}"#,
        r#"{"copy_of":"src","x":1}"#,
        r#"{}"#,
        r#"{"copy_of":"src","new_mib":"big"}"#,
    ] {
        let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", disk)));
        assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "{disk}");
        assert!(rt.get("dst").is_err() && !dir.path().join("state/vms/dst").exists(), "{disk}: nothing made");
    }
    // The two keys are the grown copy: never a plain copy that drops `new_mib`.
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":128}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["disk_size_bytes"], 128 << 20);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_of_no_guest_is_not_found() {
    let (dir, rt, _fake, server, sock) = setup("copy-none", Limits::default(), None);
    for disk in [r#"{"copy_of":"nope"}"#, r#"{"copy_of":"nope","new_mib":128}"#] {
        let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", disk)));
        assert_eq!((status, code(&b)), (404, "not_found".to_string()), "{disk}");
        assert!(rt.get("dst").is_err() && !dir.path().join("state/vms/dst").exists(), "{disk}: nothing made");
    }
    assert_eq!(health(&sock)["disks_bytes"], 0);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grown_copy_admitted_and_recorded_at_new_mib() {
    let (dir, _rt, _fake, server, sock) = setup("grown", Limits::default(), None);
    stopped(&sock, "src");
    let disk = dir.path().join("state/vms/src/work.ext4");
    let mut f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap();
    f.write_all(b"the workspace's bytes").unwrap();
    drop(f);
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":200}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    let v = json(&b);
    assert_eq!(v["disk_size_bytes"], 200u64 << 20);
    let dst = dir.path().join("state/vms/dst/work.ext4");
    assert_eq!(std::fs::metadata(&dst).unwrap().len(), 200u64 << 20, "the file's length too");
    let bytes = std::fs::read(&dst).unwrap();
    assert_eq!(&bytes[(1 << 20)..(1 << 20) + 21], b"the workspace's bytes");
    assert_eq!(get(&sock, "dst")["disk_size_bytes"], 200u64 << 20);
    assert!(std::fs::read_to_string(dir.path().join("state/vms/dst/meta.json")).unwrap().contains(&format!("{}", 200u64 << 20)));
    assert_eq!(health(&sock)["disks_bytes"], (64u64 << 20) + (200u64 << 20));
    assert_eq!(get(&sock, "src")["disk_size_bytes"], 64 << 20, "the source is as it was");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grown_copy_smaller_than_source_is_bad_request() {
    // Room for the 64 MiB source and one more 64 MiB: a refused grown copy must give back what
    // it reserved, or the create that follows would not fit.
    let mut limits = Limits::default();
    limits.disks_max_bytes = 140 << 20;
    let (dir, rt, _fake, server, sock) = setup("grown-smaller", limits, None);
    stopped(&sock, "src");
    for mib in [32, 63] {
        let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", &format!(r#"{{"copy_of":"src","new_mib":{mib}}}"#))));
        assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "{mib} MiB: {}", String::from_utf8_lossy(&b));
        assert!(rt.get("dst").is_err() && !dir.path().join("state/vms/dst").exists(), "nothing made");
        assert_eq!(health(&sock)["disks_bytes"], 64 << 20);
    }
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":70}"#)));
    assert_eq!(status, 201, "the reservation was released: {}", String::from_utf8_lossy(&b));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grown_copy_over_disk_mib_max_is_too_big() {
    let mut limits = Limits::default();
    limits.disk_mib_max = 128;
    let (dir, rt, _fake, server, sock) = setup("grown-max", limits, None);
    stopped(&sock, "src");
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":129}"#)));
    assert_eq!((status, code(&b)), (400, "too_big".to_string()));
    assert!(rt.get("dst").is_err() && !dir.path().join("state/vms/dst").exists());
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":0}"#)));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    let (status, _) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":128}"#)));
    assert_eq!(status, 201, "the limit itself is allowed");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_and_grown_copies_over_disks_max_bytes_are_too_big() {
    let mut limits = Limits::default();
    limits.disks_max_bytes = 100 << 20;
    let (dir, rt, _fake, server, sock) = setup("copy-over-disks-total", limits, None);
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("src", r#"{"new_mib":32}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    assert_eq!(post(&sock, "/v1/vms/src/stop", None).0, 200);

    // The file grew without its record being updated; copying it makes one disk exceed the pool.
    let source_disk = dir.path().join("state/vms/src/work.ext4");
    std::fs::OpenOptions::new().write(true).open(&source_disk).unwrap().set_len(128 << 20).unwrap();
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("plain", r#"{"copy_of":"src"}"#)));
    assert_eq!((status, code(&b)), (400, "too_big".to_string()), "a plain copy's actual disk size");
    assert!(rt.get("plain").is_err());

    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("grown", r#"{"copy_of":"src","new_mib":128}"#)));
    assert_eq!((status, code(&b)), (400, "too_big".to_string()), "a grown copy's resulting disk size");
    assert!(rt.get("grown").is_err());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grown_copy_over_the_disks_cap_is_limit_at_the_final_size() {
    // The reservation is at `new_mib`, not at the source's size.
    let mut limits = Limits::default();
    limits.disks_max_bytes = 200 << 20;
    let (_dir, rt, _fake, server, sock) = setup("grown-cap", limits, None);
    stopped(&sock, "src");
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":160}"#)));
    assert_eq!((status, code(&b)), (429, "limit".to_string()), "64 + 160 is over 200");
    assert!(rt.get("dst").is_err());
    let (status, _) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":130}"#)));
    assert_eq!(status, 201);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grown_copy_same_size_is_no_growth() {
    let (dir, _rt, _fake, server, sock) = setup("grown-same", Limits::default(), None);
    stopped(&sock, "src");
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("dst", r#"{"copy_of":"src","new_mib":64}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["disk_size_bytes"], 64 << 20);
    assert_eq!(std::fs::metadata(dir.path().join("state/vms/dst/work.ext4")).unwrap().len(), 64 << 20);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_carries_the_image_hash() {
    let (_dir, _rt, _fake, server, sock, image) = setup_image("health-image", b"the base image");
    let h = health(&sock);
    let hash = h["image"].as_str().expect("a hash");
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(hash, sha256_hex(&std::fs::read(&image).unwrap()));
    server.abort();
}

/// `image_without` is the ext4 label of the file that is there now, read again at each health.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_says_what_the_image_was_built_without() {
    let (dir, _rt, _fake, server, sock, image) = setup_image("health-without", b"not a filesystem");
    let h = health(&sock);
    assert!(h.as_object().unwrap().contains_key("image_without") && h["image_without"].is_null(), "{h}");
    let sixteen = "sixteen-bytes-ab";
    let none = serde_json::json!([]);
    for (label, want) in [
        ("without-rust", serde_json::json!(["rust"])),
        ("", none.clone()),
        ("mine", none.clone()),
        (sixteen, none),
        ("without-node", serde_json::Value::Null),
        ("without-", serde_json::Value::Null),
    ] {
        let mut file = vec![0u8; 4096];
        file[1080..1082].copy_from_slice(&[0x53, 0xef]);
        file[1144..1144 + label.len()].copy_from_slice(label.as_bytes());
        // What follows the label's 16 bytes is not of it.
        file[1160..1164].copy_from_slice(b"rust");
        let new = dir.path().join("image.new");
        std::fs::write(&new, &file).unwrap();
        std::fs::rename(&new, &image).unwrap();
        assert_eq!(health(&sock)["image_without"], want, "label {label:?}");
    }
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_rehashes_a_replaced_image() {
    let (dir, rt, fake, server, sock, image) = setup_image("health-rehash", b"the first image");
    let first = health(&sock)["image"].as_str().unwrap().to_string();
    assert_eq!(first, sha256_hex(b"the first image"));
    let made = rt.image.made();
    assert_eq!(health(&sock)["image"], first.as_str());
    assert_eq!(rt.image.made(), made, "an unchanged identity takes the hash kept");
    // A new inode (written beside, renamed over).
    let other = dir.path().join("image.new");
    std::fs::write(&other, b"the second image").unwrap();
    std::fs::rename(&other, &image).unwrap();
    assert_eq!(health(&sock)["image"], sha256_hex(b"the second image").as_str());
    // The same inode, other bytes of another size.
    std::fs::write(&image, b"the third image, longer").unwrap();
    assert_eq!(health(&sock)["image"], sha256_hex(b"the third image, longer").as_str());
    // The same inode, the same size, another mtime.
    let f = std::fs::OpenOptions::new().write(true).open(&image).unwrap();
    use std::io::{Seek, Write as _};
    let mut f2 = &f;
    f2.seek(std::io::SeekFrom::Start(0)).unwrap();
    f2.write_all(b"THE").unwrap();
    f.set_modified(std::time::SystemTime::now() + Duration::from_secs(5)).unwrap();
    drop(f);
    let mut bytes = b"the third image, longer".to_vec();
    bytes[..3].copy_from_slice(b"THE");
    assert_eq!(health(&sock)["image"], sha256_hex(&bytes).as_str());
    assert_eq!(fake.state.boots.lock().unwrap().len(), 0, "and no boot between");
    assert_eq!(rt.image.made(), made + 3);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_hash_runs_at_a_time() {
    let (dir, rt, _fake, server, sock, image) = setup_image("hash-one", b"small");
    let made = rt.image.made();
    // A file big enough for the hash to take a while, put in place under the image's name.
    let big = dir.path().join("image.big");
    std::fs::write(&big, vec![9u8; 24 << 20]).unwrap();
    std::fs::rename(&big, &image).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (sock, barrier) = (sock.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                health(&sock)["image"].as_str().unwrap().to_string()
            })
        })
        .collect();
    let hashes: Vec<String> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(hashes.iter().all(|h| *h == hashes[0]), "{hashes:?}");
    assert_eq!(hashes[0], sha256_hex(&vec![9u8; 24 << 20]));
    assert_eq!(rt.image.made(), made + 1, "eight reads at once, one hash");
    assert_eq!(rt.image.most_at_once(), 1);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_image_reaches_the_next_boot() {
    let (dir, _rt, _fake, server, sock, image) = setup_image("image-boot", b"the first image");
    let first = sha256_hex(b"the first image");
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["image"], first.as_str());
    let (status, _) = post(&sock, "/v1/vms/g/stop", None);
    assert_eq!(status, 200);
    let other = dir.path().join("image.new");
    std::fs::write(&other, b"the second image").unwrap();
    std::fs::rename(&other, &image).unwrap();
    let second = sha256_hex(b"the second image");
    // The start, with no health read between: the identity is checked at the boot.
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["image"], second.as_str());
    assert_eq!(get(&sock, "g")["image"], second.as_str());
    let record = std::fs::read_to_string(dir.path().join("state/vms/g/meta.json")).unwrap();
    assert!(record.contains(&second), "kept in meta.json: {record}");
    // And a create after another replacement.
    let other = dir.path().join("image.new");
    std::fs::write(&other, b"the third image").unwrap();
    std::fs::rename(&other, &image).unwrap();
    let (status, v) = create(&sock, "h", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["image"], sha256_hex(b"the third image").as_str());
    assert_eq!(get(&sock, "g")["image"], second.as_str(), "a running guest keeps its boot's");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhashable_image_is_null_and_boots() {
    // The configured image is not there (the default of the tests).
    let (_dir, _rt, _fake, server, sock) = setup("image-null", Limits::default(), None);
    assert!(health(&sock)["image"].is_null());
    assert!(health(&sock).as_object().unwrap().contains_key("image"), "the key is there, null");
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert!(v["image"].is_null() && v.as_object().unwrap().contains_key("image"), "{v}");
    let (status, _) = post(&sock, "/v1/vms/g/stop", None);
    assert_eq!(status, 200);
    let (status, b) = post(&sock, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    assert!(json(&b)["image"].is_null());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_that_cannot_be_read_is_null_and_boots() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root reads a file whatever its mode");
        return;
    }
    let (_dir, _rt, _fake, server, sock, image) = setup_image("image-unreadable", b"an image");
    assert!(health(&sock)["image"].is_string());
    std::fs::write(&image, b"another, and unreadable").unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(health(&sock)["image"].is_null());
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert!(v["image"].is_null());
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(health(&sock)["image"], sha256_hex(b"another, and unreadable").as_str(), "a file that can be read again is hashed again");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_from_before_reads_image_null() {
    // A `meta.json` of before HS-88: neither field. It loads, `image` null, no `sealed`.
    let (dir, rt, _fake, server, sock) = setup("record-before", Limits::default(), None);
    stopped(&sock, "g");
    server.abort();
    let path = dir.path().join("state/vms/g/meta.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let object = record.as_object_mut().unwrap();
    object.remove("image");
    object.remove("sealed");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    let rt2 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    let sock2 = dir.path().join("api2.sock");
    let listener = tokio::net::UnixListener::bind(&sock2).unwrap();
    let router = api::router(rt2.clone());
    let server2 = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let v = get(&sock2, "g");
    assert!(v["image"].is_null() && v.as_object().unwrap().contains_key("image"), "{v}");
    assert!(v.get("sealed").is_none(), "{v}");
    let (status, b) = post(&sock2, "/v1/vms/g/start", Some(&start_body()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    server2.abort();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_file_longer_than_its_record_is_the_truth() {
    // A growth whose record could not be written leaves the file longer than the record says.
    // Seal, a grown copy and a plain copy go by the file under the source's turn.
    let (dir, rt, _fake, server, sock) = setup("stale-size", Limits::default(), None);
    stopped(&sock, "src");
    let disk = dir.path().join("state/vms/src/work.ext4");
    let f = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
    f.set_len(160 << 20).unwrap();
    use std::io::Seek;
    let mut f = f;
    f.seek(std::io::SeekFrom::Start(150 << 20)).unwrap();
    f.write_all(b"a marker high in the disk").unwrap();
    drop(f);
    assert_eq!(get(&sock, "src")["disk_size_bytes"], 64 << 20, "the record is stale");
    // A grown copy below the file's length is refused, nothing made.
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("low", r#"{"copy_of":"src","new_mib":128}"#)));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "{}", String::from_utf8_lossy(&b));
    assert!(rt.get("low").is_err() && !dir.path().join("state/vms/low").exists());
    assert_eq!(health(&sock)["disks_bytes"], 64 << 20, "nothing left reserved or counted");
    // The seal reports what the file holds, and writes it.
    let (status, b) = seal(&sock, "src");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["disk_size_bytes"], 160u64 << 20);
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.path().join("state/vms/src/meta.json")).unwrap()).unwrap();
    assert_eq!(record["disk_size_bytes"], 160u64 << 20);
    // A grown copy between is refused; above it, it keeps the marker and carries its size.
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("low", r#"{"copy_of":"src","new_mib":150}"#)));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()));
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("up", r#"{"copy_of":"src","new_mib":200}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["disk_size_bytes"], 200u64 << 20);
    let bytes = std::fs::read(dir.path().join("state/vms/up/work.ext4")).unwrap();
    assert_eq!(&bytes[(150 << 20)..(150 << 20) + 25], b"a marker high in the disk");
    // A plain copy is recorded at the file's length.
    let (status, b) = post(&sock, "/v1/vms", Some(&copy_body("plain", r#"{"copy_of":"src"}"#)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json(&b)["disk_size_bytes"], 160u64 << 20);
    assert_eq!(std::fs::metadata(dir.path().join("state/vms/plain/work.ext4")).unwrap().len(), 160u64 << 20);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_takes_the_disk_files_length_when_it_is_longer_than_its_record() {
    let (dir, rt, _fake, server, sock) = setup("stale-restart", Limits::default(), None);
    stopped(&sock, "g");
    server.abort();
    let disk = dir.path().join("state/vms/g/work.ext4");
    std::fs::OpenOptions::new().write(true).open(&disk).unwrap().set_len(160 << 20).unwrap();
    let rt2 = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    rt2.reconcile();
    assert_eq!(rt2.get("g").unwrap().meta().disk_size_bytes, 160u64 << 20);
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.path().join("state/vms/g/meta.json")).unwrap()).unwrap();
    assert_eq!(record["disk_size_bytes"], 160u64 << 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_hash_read_never_lets_a_second_hash_start() {
    let (dir, rt, _fake, server, _sock, image) = setup_image("hash-cancel", b"small");
    let big = dir.path().join("image.big");
    std::fs::write(&big, vec![5u8; 48 << 20]).unwrap();
    std::fs::rename(&big, &image).unwrap();
    let first = {
        let rt = rt.clone();
        tokio::spawn(async move { rt.image.current().await })
    };
    let t0 = Instant::now();
    while rt.image.running() == 0 {
        assert!(t0.elapsed() < Duration::from_secs(10), "the hash did not start");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    first.abort();
    let _ = first.await;
    let second = rt.image.current().await;
    assert_eq!(second, Some(sha256_hex(&vec![5u8; 48 << 20])));
    assert_eq!(rt.image.most_at_once(), 1, "never two readers at once");
    assert_eq!(rt.image.running(), 0, "the count comes down when the work ends");
    assert_eq!(rt.image.made(), 2, "the start's, and the one the cancelled read began and its successor took");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_waiting_on_the_image_hash_still_meets_its_deadline() {
    let (dir, _rt, fake, server, sock, image) = setup_image("hash-deadline", b"small");
    let big = dir.path().join("image.big");
    std::fs::write(&big, vec![3u8; 96 << 20]).unwrap();
    std::fs::rename(&big, &image).unwrap();
    // Room for the hash on a busy machine: a deadline that passes during it is refused.
    let asked = now_ms() + 4_000;
    let (status, b) = post(&sock, "/v1/vms", Some(&create_body("g", asked)));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&b));
    let v = json(&b);
    let reported = v["deadline_ms"].as_i64().unwrap();
    assert!((reported - asked).abs() < 150, "the deadline kept is the one asked for: asked {asked}, reported {reported}");
    let ended = wait_state(&sock, "g", "stopped", Duration::from_secs(15)).await;
    assert_eq!(ended["last_end"]["reason"], "deadline");
    assert_eq!(fake.alive(), 0);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_body_goes_through_the_apis_body_handling() {
    let (_dir, _rt, _fake, server, sock) = setup("seal-body-shape", Limits::default(), None);
    stopped(&sock, "g");
    let big = " ".repeat(65 * 1024 + 1);
    let (status, b) = post(&sock, "/v1/vms/g/seal", Some(&big));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "an oversized body is the JSON error: {}", String::from_utf8_lossy(&b));
    let (status, b) = post(&sock, "/v1/vms/g/seal", Some(" "));
    assert_eq!((status, code(&b)), (400, "bad_request".to_string()), "whitespace alone is no JSON object");
    assert!(get(&sock, "g").get("sealed").is_none());
    assert_eq!(post(&sock, "/v1/vms/g/seal", Some("{}")).0, 200);
    server.abort();
}

// ---- HS-111: a session's connection records

/// A record as the proxy keeps one (a page's row, with its `seq`).
fn rec(seq: u64, host: &str, port: u16, outcome: &str) -> serde_json::Value {
    serde_json::json!({"seq": seq, "at_ms": 1765000000000u64 + seq, "host": host, "port": port, "outcome": outcome, "egress_bytes": 10 * seq, "ingress_bytes": 20 * seq, "duration_ms": 30})
}

fn total() -> serde_json::Value {
    serde_json::json!({"count": 2, "at_ms": 1765000000005u64, "egress_bytes": 7, "ingress_bytes": 9, "duration_ms": 11})
}

/// What a fake guest's end hands back: the records of one page, final, and the total.
fn collected(rows: &[serde_json::Value], total: serde_json::Value) -> hostside_runner::records::Collected {
    let mut c = hostside_runner::records::Collected::on();
    c.merge(&serde_json::json!({"connections": rows, "more": false, "total": total}));
    c.finish();
    c
}

fn records() -> Vec<serde_json::Value> {
    vec![
    serde_json::json!({"seq": 1, "at_ms": 1765000000001u64, "host": "records.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30}),
    serde_json::json!({"seq": 2, "at_ms": 1765000000002u64, "host": "other-records.example.net", "port": 8443, "outcome": "not_allowed", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 2}),
    ]
}

/// The two records as the route answers them (no `seq`).
fn answered() -> serde_json::Value {
    serde_json::json!([
        {"at_ms": 1765000000001u64, "host": "records.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30},
        {"at_ms": 1765000000002u64, "host": "other-records.example.net", "port": 8443, "outcome": "not_allowed", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 2},
    ])
}

fn audit_create_body(id: &str, deadline_ms: i64) -> String {
    format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["example.com"],"any_name":false,"deadline_ms":{deadline_ms},"audit_connections":true}}"#)
}

fn audit_create(sock: &Path, id: &str, deadline_ms: i64) -> (u16, serde_json::Value) {
    let (status, _, body) = http(sock, "POST", "/v1/vms", Some(&audit_create_body(id, deadline_ms)), &[]);
    (status, json(&body))
}

fn audit_start_body() -> String {
    format!(r#"{{"vcpus":1,"mem_mib":512,"names":["example.com"],"any_name":false,"deadline_ms":{},"audit_connections":true}}"#, now_ms() + 60_000)
}

fn connections(sock: &Path, id: &str) -> (u16, serde_json::Value) {
    let (status, _, body) = http(sock, "GET", &format!("/v1/vms/{id}/connections"), None, &[]);
    (status, json(&body))
}

fn records_file(dir: &Path, id: &str) -> PathBuf {
    dir.join("state").join("vms").join(id).join("connections.json")
}

/// The health says the runner keeps connection records; a session asked to keep them says so
/// in its guest object; while it runs the route is refused like every stopped-guest-only
/// call; at its end, by a stop, the deadline, a crash or a delete, the records are written
/// to their private file, and a stopped guest's route answers them: whole, with the total,
/// and in no other answer (G-9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_keeps_connection_records_has_them_at_its_end_however_it_ends() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, _rt, fake, _server, sock) = setup("records", Limits::default(), None);
    fake.set(|b| b.connections = collected(&records(), total()));
    assert_eq!(health(&sock)["connection_audit"], true, "the runner keeps connection records");

    // A stop.
    let (status, v) = audit_create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert_eq!(v["audit_connections"], true, "the session keeps records: the guest object says so");
    let (status, v) = connections(&sock, "v-1");
    assert_eq!((status, v["error"]["code"].as_str()), (409, Some("conflict")), "a running guest's are not read: {v}");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let stopped = json(&body);
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["audit_connections"], true);
    let (status, v) = connections(&sock, "v-1");
    assert_eq!(status, 200, "{v}");
    assert_eq!(v, serde_json::json!({"session": 1, "connections": answered(), "total": total(), "lost": false}));
    let file = records_file(dir.path(), "v-1");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600, "private from its first instant");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("records.example.net"), "the file holds them");
    // In no other answer: the guest object, the list, the health.
    for text in [get(&sock, "v-1").to_string(), String::from_utf8_lossy(&http(&sock, "GET", "/v1/vms", None, &[]).2).into_owned(), health(&sock).to_string(), stopped.to_string()] {
        assert!(!text.contains("records.example.net") && !text.contains("other-records") && !text.contains("\"connections\":"), "never a record outside the route (G-9): {text}");
    }

    // The deadline.
    let (status, v) = audit_create(&sock, "v-2", now_ms() + 1500);
    assert_eq!(status, 201, "{v}");
    let v = wait_state(&sock, "v-2", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "deadline");
    assert_eq!(connections(&sock, "v-2"), (200, serde_json::json!({"session": 1, "connections": answered(), "total": total(), "lost": false})));

    // A crash.
    fake.set(|b| b.exit_after = Some(Duration::from_millis(300)));
    let (status, v) = audit_create(&sock, "v-3", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let v = wait_state(&sock, "v-3", "stopped", Duration::from_secs(10)).await;
    assert_eq!(v["last_end"]["reason"], "crash");
    fake.set(|b| b.exit_after = None);
    assert_eq!(connections(&sock, "v-3"), (200, serde_json::json!({"session": 1, "connections": answered(), "total": total(), "lost": false})));

    // A delete: the records are written at the end, and go with the guest.
    let (status, v) = audit_create(&sock, "v-4", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let (status, _, body) = http(&sock, "DELETE", "/v1/vms/v-4", None, &[]);
    assert!(status == 204 || status == 200, "{}", String::from_utf8_lossy(&body));
    assert!(!records_file(dir.path(), "v-4").exists(), "gone with the guest's directory");
    assert_eq!(connections(&sock, "v-4").0, 404);
}

/// A session that ran with the setting off keeps none, whatever its sides hand back: empty
/// and not lost, and the guest object says nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_ran_with_the_records_off_keeps_none_whatever_its_sides_say() {
    let (dir, _rt, fake, _server, sock) = setup("records-off", Limits::default(), None);
    fake.set(|b| b.connections = collected(&records(), total()));
    let (status, v) = create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert!(v.get("audit_connections").is_none(), "off: the guest object says nothing");
    http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(connections(&sock, "v-1"), (200, serde_json::json!({"session": 1, "connections": [], "total": null, "lost": false})));
    // No file is written for an off session (SPEC.md, *Connection audit*: off writes none): the
    // route's answer comes from the guest's own setting.
    assert!(!records_file(dir.path(), "v-1").exists(), "nothing written: an off session keeps no records file");
}

/// A session that ran with the setting on and whose records never came whole says so: lost,
/// never a complete empty record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_records_never_came_whole_says_lost() {
    let (_dir, _rt, fake, _server, sock) = setup("records-lost", Limits::default(), None);
    fake.set(|b| b.connections = hostside_runner::records::Collected::on());
    let (status, _) = audit_create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201);
    http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(connections(&sock, "v-1"), (200, serde_json::json!({"session": 1, "connections": [], "total": null, "lost": true})));
}

/// A proxy from before the records (one whose `ready` says nothing of them) is asked for
/// none: the session runs, its guest object says it keeps none, and its route answers empty
/// and not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_from_before_the_records_is_asked_for_none_and_the_session_is_not_lost() {
    let (_dir, _rt, fake, _server, sock) = setup("records-old-proxy", Limits::default(), None);
    fake.set(|b| {
        b.proxy_lacks_records = true;
        b.connections = collected(&records(), total());
    });
    let (status, v) = audit_create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    assert!(v.get("audit_connections").is_none(), "the proxy keeps none: the guest object says nothing");
    http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(connections(&sock, "v-1"), (200, serde_json::json!({"session": 1, "connections": [], "total": null, "lost": false})));
}

/// Each session's records are its own: a new boot goes with the last one's file, and its end
/// writes its own, under its own session number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_session_replaces_the_last_one_s_records() {
    let (dir, _rt, fake, _server, sock) = setup("records-sessions", Limits::default(), None);
    fake.set(|b| b.connections = collected(&records()[..1], total()));
    let (status, _) = audit_create(&sock, "v-1", now_ms() + 60_000);
    assert_eq!(status, 201);
    http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(connections(&sock, "v-1").1["session"], 1);
    assert_eq!(connections(&sock, "v-1").1["connections"].as_array().unwrap().len(), 1);
    fake.set(|b| b.connections = collected(&records(), total()));
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&audit_start_body()), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert!(!records_file(dir.path(), "v-1").exists(), "the last session's file went at the start");
    assert_eq!(connections(&sock, "v-1").0, 409);
    http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    let v = connections(&sock, "v-1").1;
    assert_eq!((v["session"].as_u64(), v["connections"].as_array().unwrap().len()), (Some(2), 2), "{v}");
}

/// The proxy's own pages (the fake proxy binary, which answers them as the real one does after
/// its `shutdown`, until stdin's end): the runner turns the recording on with the line after
/// `ready`, and at the shutdown drains them into one copy before it lets the proxy go, so the
/// proxy's exit (0, at stdin's end) is awaited only once the last page is in. A proxy from
/// before the records is never asked, and lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_records_are_drained_from_the_proxy_after_its_shutdown_before_it_is_let_go() {
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "paged");
    let mut rows = records();
    // A record answered open, then final: the final version is the one kept.
    let mut open = rec(3, "third.example.net", 443, "both_fin");
    open["outcome"] = serde_json::Value::Null;
    rows.push(open);
    rows.push(rec(3, "third.example.net", 443, "shutdown"));
    rows.push(rec(4, "fourth.example.net", 443, "guest_rst"));
    std::fs::write(dir.path().join("hostside-fake-proxy-paged.records.json"), serde_json::to_string(&rows).unwrap()).unwrap();
    std::fs::write(dir.path().join("hostside-fake-proxy-paged.total.json"), total().to_string()).unwrap();
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    assert_eq!(p.records(), Some(true), "its ready says it keeps records");
    assert!(!p.recording());
    p.record_connections().await.expect("the recording is on");
    assert!(p.recording());
    let t0 = Instant::now();
    let s = p.shutdown_collecting().await;
    assert!(s.counters.is_some(), "its last counters");
    assert!(s.exited, "it exited at stdin's end");
    assert_eq!(s.status.unwrap().code(), Some(0), "by itself, at stdin's end: not killed");
    assert!(t0.elapsed() < Duration::from_secs(4), "the pages came at once, and then its exit: {:?}", t0.elapsed());
    assert!(!s.connections.lost(), "every page came whole, before the proxy was let go");
    assert_eq!(s.connections.len(), 4, "the open one's final version replaced it");
    assert_eq!(s.connections.rows()[2].outcome, "shutdown");
    assert_eq!(s.connections.total().map(|t| t.count), Some(2));
    assert_eq!(s.connections.rows()[0].host.as_deref(), Some("records.example.net"));
}

/// A proxy that gives no page after its shutdown (the fake proxy started as `-mute-pages`)
/// is given up at the reply's bound: the records are lost, never a complete empty record, and
/// the proxy is let go and its exit awaited as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_records_are_lost_when_the_proxy_gives_no_page_and_its_exit_is_still_awaited() {
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "mute-pages");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    p.record_connections().await.expect("the recording is on");
    let t0 = Instant::now();
    let s = p.shutdown_collecting().await;
    assert!(s.counters.is_some());
    assert!(t0.elapsed() >= Duration::from_secs(5) && t0.elapsed() < Duration::from_secs(8), "the reply's bound, then its exit: {:?}", t0.elapsed());
    assert!(s.exited && s.status.unwrap().code() == Some(0), "let go at stdin's end, it exits 0: {:?}", s.status);
    assert!(s.connections.lost() && s.connections.is_empty(), "lost, never a complete empty record");
}

/// A proxy from before the records (the fake proxy started as `-old`): `ready` says nothing of
/// `connections`; the runner never sends the field, and asking for the recording is refused
/// without a word to the proxy, which lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_from_before_the_records_is_never_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let (spec, _listener) = fake_proxy_as(dir.path(), "old");
    let mut p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("ready");
    assert_eq!(p.records(), Some(false));
    let e = p.record_connections().await.expect_err("never asked");
    assert!(matches!(e, hostside_runner::proxy::ProxyError::Bad(_)), "{e}");
    assert!(!p.recording());
    assert!(p.exit_status().is_none(), "it lives: the field was never sent");
    let c = p.counters().await.expect("it answers as ever");
    assert_eq!(c.names.len(), 0);
    let s = p.shutdown_collecting().await;
    assert!(s.exited && !s.connections.lost() && s.connections.is_empty(), "off: nothing kept, nothing lost");
}

// ---------------------------------------------------------------- a sandbox's own capabilities (proposal 0013)

/// A part as a trusted client sends it: an upstream with its base and auth, a capability on it,
/// and its key. Nothing in it is the runner's to read (`H-56`): the test's marks are the key and
/// the upstream's host, which must appear in no file, no log and no `{:?}`.
fn own_part(marker: &str) -> serde_json::Value {
    serde_json::json!({
        "upstreams": {
            "search": { "kind": "http", "base": format!("https://{marker}.ownpart.test/v1"), "auth": { "kind": "bearer" } }
        },
        "capabilities": {
            "own.search.query": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}" }
        },
        "keys": { "search": format!("OWNPART-KEY-{marker}") }
    })
}

/// Every byte under `root`, as text where it is text: all the runner wrote.
fn everything_under(root: &Path) -> String {
    fn walk(p: &Path, out: &mut Vec<u8>) {
        for e in std::fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            } else if e.file_type().unwrap().is_file() {
                out.extend_from_slice(&std::fs::read(e.path()).unwrap());
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn assert_no_trace(text: &str, marker: &str, what: &str) {
    assert!(
        !text.contains(&format!("OWNPART-KEY-{marker}")) && !text.contains(&format!("{marker}.ownpart.test")),
        "{what} holds the part's key or host"
    );
}

async fn restart_standin(
    st: &Arc<std::sync::Mutex<StandInCapState>>,
    reg_sock: &Path,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    want: &[u16],
) -> (tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let _ = stop.send(true);
    task.await.unwrap();
    {
        let mut s = st.lock().unwrap();
        s.slots.clear();
        s.set_under.clear();
        s.ops.clear();
    }
    let (stop, task) = spawn_standin_cap_server(reg_sock, Arc::clone(st));
    let t0 = Instant::now();
    while !want.iter().all(|slot| st.lock().unwrap().slots.contains_key(slot)) {
        assert!(t0.elapsed() < Duration::from_secs(5), "did not register its slots again after a gateway restart: {:?}", st.lock().unwrap().ops);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(st.lock().unwrap().ops.first().map(String::as_str), Some("claim"), "a reconnect claims first");
    (stop, task)
}

/// Proposal 0013: a create (and a start) carries a trusted client's own capabilities to the
/// gateway with the slot's registration, unread, as the bytes that came; a registration without
/// a part sends `own: null`; a grants change sends the retained part; a reconnect
/// re-sends it; a later session starts from what its own call sends, restoring nothing; and no
/// file under the state directory ever holds a byte of it (`H-56`). A part with no grants at all
/// is registered the same and gets the front: the registration is made for `cap_enabled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_part_is_carried_to_the_registration_unread_and_written_nowhere() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup_with_cap("own-part", limits, 3, reg_sock.clone(), front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let part = own_part("k1");
    let own = |o: Option<&serde_json::Value>| o.map(|o| format!(r#","own":{o}"#)).unwrap_or_default();
    let create = |id: &str, grants: &str, o: Option<&serde_json::Value>| {
        format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{grants}{}}}"#, own(o))
    };

    // 1. A create with a part and a grant: the line carries the part as it came, beside the grants.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-own", r#"{"git.push":{}}"#, Some(&part))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert!(fake.state.boots.lock().unwrap()[0].cap_enabled, "the guest has the front");
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&0]["own"], part, "carried as it came");
        assert_eq!(s.slots[&0]["own"].to_string(), part.to_string(), "the same bytes");
        assert_eq!(s.slots[&0]["grants"], serde_json::json!({"git.push":{}}));
    }

    // 2. A create with a part and no grants: registered the same, with the front.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-bare", "{}", Some(&part))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert!(fake.state.boots.lock().unwrap()[1].cap_enabled, "the grants are not what the registration is made for");
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&1]["own"], part);
        assert_eq!(s.slots[&1]["grants"], serde_json::json!({}));
    }

    // 3. A create without a part: `own: null`.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-plain", "{}", None)), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!(st.lock().unwrap().slots[&2].get("own"), Some(&serde_json::Value::Null));

    // 4. Nothing of the part is on disk, and `{:?}` of its holder is a fixed word.
    assert_no_trace(&everything_under(dir.path()), "k1", "the state directory");
    let holder = hostside_runner::cap::OwnPart::of_body(Some(part.clone())).unwrap().unwrap();
    assert_eq!(format!("{holder:?}"), "OwnPart(..)");

    // 5. Three grants changes: each sends the part, the generation moves,
    //    and the front is left alone (proposal 0016 stage 4: the gateway ends what changed).
    for (i, grants) in [r#"{"git.push":{"scope":{"repo":"a/b"}}}"#, r#"{"git.push":{}}"#, r#"{"web.fetch":{}}"#].iter().enumerate() {
        let (status, _, body) = http(&sock, "PUT", "/v1/vms/v-own/grants", Some(&format!(r#"{{"own_grants":[],"grants":{grants}}}"#)), &[]);
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let s = st.lock().unwrap();
        // One counter for every set of the registry: the three creates took 1 to 3.
        assert_eq!(s.slots[&0]["generation"], 4 + i as u64);
        assert_eq!(s.slots[&0]["grants"], serde_json::from_str::<serde_json::Value>(grants).unwrap());
        assert_eq!(s.slots[&0].get("own"), Some(&part));
    }
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), 0);
    assert_no_trace(&everything_under(dir.path()), "k1", "the state directory");

    // 6. The gateway restarts: the reconnect claims and sets each slot again, v-own's with the same
    //    bytes of the part, v-plain's with null.
    let (stop, task) = restart_standin(&st, &reg_sock, stop, task, &[0, 1, 2]).await;
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&0]["own"].to_string(), part.to_string(), "the same bytes re-sent");
        assert_eq!(s.slots[&1]["own"], part);
        assert_eq!(s.slots[&2].get("own"), Some(&serde_json::Value::Null));
    }

    // 7. Stop v-own and start it with the part: the set carries it (what a start sends is what
    //    the session holds; nothing is restored from the session before). Stop and start without
    //    a part: null.
    assert_eq!(http(&sock, "POST", "/v1/vms/v-own/stop", None, &[]).0, 200);
    assert_eq!(rt.slots_free(), 1);
    let start = |o: Option<&serde_json::Value>| format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}}{}}}"#, own(o));
    assert_eq!(http(&sock, "POST", "/v1/vms/v-own/start", Some(&start(Some(&part))), &[]).0, 200, "{}", "a start with a part");
    assert_eq!(st.lock().unwrap().slots[&0]["own"], part, "a start's set carries the part");
    assert_eq!(http(&sock, "POST", "/v1/vms/v-own/stop", None, &[]).0, 200);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-own/start", Some(&start(None)), &[]).0, 200, "a start without a part");
    assert_eq!(st.lock().unwrap().slots[&0].get("own"), Some(&serde_json::Value::Null));

    // 8. Still nothing on disk.
    assert_no_trace(&everything_under(dir.path()), "k1", "the state directory");
    let _ = stop.send(true);
    task.await.unwrap();
    server.abort();
}

/// HS-206: the names of the client's part a create, a start or a change grants travel in
/// `own_grants`, never as keys of `grants`, and the runner holds and sends them on every line. A
/// body that puts a name in both, or names one with no part to have it, is refused before
/// anything is sent; so is a change that names one after a revoke took the part, and a create, a
/// start or a change with capabilities that names no `own_grants`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_grants_ride_beside_the_menu_s_grants_and_are_refused_without_a_part() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, _rt, _fake, server, sock) = setup_with_cap("own-grants", limits, 4, reg_sock.clone(), front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let part = own_part("k3");
    let create = |id: &str, tail: &str| format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,{principal},"grants":{{"git.push":{{}}}}{tail}}}"#);
    let put = |id: &str, body: &str| http(&sock, "PUT", &format!("/v1/vms/{id}/grants"), Some(body), &[]);

    // A create refused before anything is made or sent: a name in both fields, a name with no part,
    // no `own_grants` at all (an older broker's body, which sends a client's names as keys of
    // `grants`), `own_grants` without capabilities.
    let no_caps = format!(r#"{{"id":"v-no","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"own_grants":[]}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&no_caps), &[]);
    assert_eq!((status, json(&body)["error"]["message"].as_str().unwrap_or("")), (400, "own_grants requires cap_enabled"));
    for (tail, says) in [
        (String::new(), hostside_runner::api::OWN_GRANTS_REQUIRED),
        (format!(r#","own":{part}"#), hostside_runner::api::OWN_GRANTS_REQUIRED),
        (format!(r#","own":{part},"own_grants":["git.push"]"#), "a name cannot be in both grants and own_grants"),
        (r#","own_grants":["own.search.query"]"#.to_string(), "own_grants name capabilities of the own part, and the body has none"),
    ] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-no", &tail)), &[]);
        let e = json(&body)["error"].clone();
        assert_eq!((status, e["message"].as_str().unwrap_or("")), (400, says), "{e}");
    }
    assert!(st.lock().unwrap().slots.is_empty(), "nothing was registered");
    assert_eq!(json(&http(&sock, "GET", "/v1/vms", None, &[]).2)["vms"], serde_json::json!([]), "nothing was made");

    // The create's line: the menu's in `grants`, the client's in `own_grants`, sorted, once each.
    let tail = format!(r#","own":{part},"own_grants":["own.search.query","own.search.query"]"#);
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-one", &tail)), &[]).0, 201);
    {
        let s = st.lock().unwrap();
        assert_eq!((s.slots[&0]["grants"].clone(), s.slots[&0]["own_grants"].clone()), (serde_json::json!({"git.push": {}}), serde_json::json!(["own.search.query"])));
    }
    // A change must say both: one without `own_grants` is refused, and nothing is sent.
    let generation = st.lock().unwrap().slots[&0]["generation"].clone();
    let (status, _, body) = put("v-one", r#"{"grants":{}}"#);
    assert_eq!((status, json(&body)["error"]["message"].as_str().unwrap_or("")), (400, hostside_runner::api::OWN_GRANTS_REQUIRED));
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], generation, "nothing was sent");
    // A change keeps saying both; one that names a name twice over is refused.
    assert_eq!(put("v-one", r#"{"grants":{},"own_grants":["own.search.query"]}"#).0, 200);
    assert_eq!(st.lock().unwrap().slots[&0]["own_grants"], serde_json::json!(["own.search.query"]));
    assert_eq!(put("v-one", r#"{"grants":{"own.search.query":{}},"own_grants":["own.search.query"]}"#).0, 400);
    // After a revoke, a change that names one is refused, and nothing is sent.
    assert_eq!(put("v-one", r#"{"own_grants":[],"grants":{},"revoke":true}"#).0, 200);
    let generation = st.lock().unwrap().slots[&0]["generation"].clone();
    let (status, _, body) = put("v-one", r#"{"grants":{},"own_grants":["own.search.query"]}"#);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (500, "internal"));
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], generation, "nothing was sent");
    assert_eq!(st.lock().unwrap().slots[&0]["own_grants"], serde_json::json!([]));

    // A start with capabilities must say it too: one without `own_grants` is refused, nothing is
    // sent and the guest stays stopped.
    assert_eq!(http(&sock, "POST", "/v1/vms/v-one/stop", None, &[]).0, 200);
    let ops = st.lock().unwrap().ops.len();
    let start = format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,{principal},"grants":{{"git.push":{{}}}},"own":{part}}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-one/start", Some(&start), &[]);
    assert_eq!((status, json(&body)["error"]["message"].as_str().unwrap_or("")), (400, hostside_runner::api::OWN_GRANTS_REQUIRED));
    assert_eq!(st.lock().unwrap().ops.len(), ops, "nothing was sent");
    assert_eq!(json(&http(&sock, "GET", "/v1/vms/v-one", None, &[]).2)["state"], "stopped");

    let _ = stop.send(true);
    task.await.unwrap();
    server.abort();
    drop(dir);
}

/// Proposal 0013, §5.2: `revoke: true` with empty grants takes a sandbox's own capabilities back
/// with its grants. The registry drops the part from its memory first, then sends `"own": null`
/// beside the empty grants, and the front is revoked whatever the grants were. A revoke the
/// gateway refuses, or whose line is dropped mid-set, leaves no part behind either: the first is
/// today's failed change (`internal`, which the broker fails closed on), the second goes again on
/// a fresh connection without the part, and succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_takes_the_own_part_first_and_sends_null_with_empty_grants() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, _rt, fake, server, sock) = setup_with_cap("own-revoke", limits, 4, reg_sock.clone(), front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let part = own_part("k2");
    let create = |id: &str| format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}},"own":{part}}}"#);
    let put = |id: &str, body: &str| http(&sock, "PUT", &format!("/v1/vms/{id}/grants"), Some(body), &[]);

    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-one")), &[]).0, 201);
    assert_eq!(st.lock().unwrap().slots[&0]["own"], part);

    let (status, _, _) = put("v-one", r#"{"grants":{"git.push":{}},"own_grants":["git.push"]}"#);
    assert_eq!(status, 400, "a name in both fields is refused");
    // 1. A revoke with grants is not a revoke: refused before anything is sent.
    let (status, _, body) = put("v-one", r#"{"own_grants":[],"grants":{"git.push":{}},"revoke":true}"#);
    let e = json(&body)["error"].clone();
    assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "a revoke takes empty grants"), "{e}");
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], 1, "nothing was sent");

    // 2. The revoke: `"own": null` with empty grants, a new generation, the front revoked.
    let revokes = fake.state.cap_revokes.load(Ordering::SeqCst);
    let (status, _, body) = put("v-one", r#"{"own_grants":[],"grants":{},"revoke":true}"#);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(fake.state.cap_revokes.load(Ordering::SeqCst), revokes + 1, "the front is revoked for the revoke itself");
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&0]["generation"], 2);
        assert_eq!(s.slots[&0]["grants"], serde_json::json!({}));
        assert_eq!(s.slots[&0]["own"], serde_json::Value::Null, "the part is taken: null, not an absent key");
    }

    // 3. After a gateway restart the reconnect's set carries `own: null` and the empty grants; a
    //    later grants change sends no part either.
    let (stop, task) = restart_standin(&st, &reg_sock, stop, task, &[0]).await;
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&0].get("own"), Some(&serde_json::Value::Null));
        assert_eq!(s.slots[&0]["grants"], serde_json::json!({}));
    }
    assert_eq!(put("v-one", r#"{"own_grants":[],"grants":{"git.push":{}}}"#).0, 200);
    assert_eq!(st.lock().unwrap().slots[&0].get("own"), Some(&serde_json::Value::Null));

    // 4. A revoke the gateway refuses: the registry dropped the part first, so nothing of it is left
    //    to re-send; the call fails as today's failed change, with no fields.
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-two")), &[]).0, 201);
    assert_eq!(st.lock().unwrap().slots[&1]["own"], part);
    st.lock().unwrap().refuse_set = Some("stale connection".into());
    let (status, _, body) = put("v-two", r#"{"own_grants":[],"grants":{},"revoke":true}"#);
    let e = json(&body)["error"].clone();
    assert_eq!((status, e["code"].as_str().unwrap()), (500, "internal"), "{e}");
    assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
    assert_eq!(e["message"].as_str().unwrap(), "capability registration failed");
    st.lock().unwrap().refuse_set = None;
    let (stop, task) = restart_standin(&st, &reg_sock, stop, task, &[0, 1]).await;
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots[&1].get("own"), Some(&serde_json::Value::Null));
        // Nor its grants: a slot set again without its part carries no grant, so no client's
        // name granted `{}` is judged as the menu's of that name (proposal 0016, `R-88`).
        assert_eq!(s.slots[&1]["grants"], serde_json::json!({}), "the revoke's empty grants");
    }

    // 5. A line dropped mid-set: the connection ends, the registry reconnects and sets every slot
    //    again, the revoke's line with `"own": null`; the call succeeds.
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-three")), &[]).0, 201);
    assert_eq!(st.lock().unwrap().slots[&2]["own"], part);
    st.lock().unwrap().drop_sets = 1;
    let (status, _, body) = put("v-three", r#"{"own_grants":[],"grants":{},"revoke":true}"#);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    {
        let s = st.lock().unwrap();
        assert_eq!(s.ops.iter().filter(|o| o.as_str() == "claim").count(), 2, "claimed again on a fresh connection: {:?}", s.ops);
        assert_eq!(s.slots[&2]["own"], serde_json::Value::Null, "the line that went again carries null");
        assert_eq!(s.slots[&2]["grants"], serde_json::json!({}));
        assert!(s.slots.len() == 3, "every slot is set again: {:?}", s.slots);
    }

    // 6. The same, with the line that goes again refused too: the call fails as today's, and the
    //    part is gone all the same.
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-four")), &[]).0, 201);
    assert_eq!(st.lock().unwrap().slots[&3]["own"], part);
    st.lock().unwrap().drop_sets = 1;
    st.lock().unwrap().refuse_set = Some("stale connection".into());
    let (status, _, body) = put("v-four", r#"{"own_grants":[],"grants":{},"revoke":true}"#);
    let e = json(&body)["error"].clone();
    assert_eq!((status, e["code"].as_str().unwrap()), (500, "internal"), "{e}");
    assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
    st.lock().unwrap().refuse_set = None;
    let (stop, task) = restart_standin(&st, &reg_sock, stop, task, &[0, 1, 2]).await;
    {
        let s = st.lock().unwrap();
        assert_eq!(s.slots.len(), 3, "nothing is left of v-four's slot in the registry's memory: {:?}", s.slots);
        assert!(s.slots.values().all(|line| line.get("own") == Some(&serde_json::Value::Null)), "{:?}", s.slots);
    }

    // 7. Nothing of the part was ever written.
    assert_no_trace(&everything_under(dir.path()), "k2", "the state directory");
    let _ = stop.send(true);
    task.await.unwrap();
    server.abort();
}

/// The two fields are judged by hand, never by serde: a `Value` comes in and the refusal is a
/// fixed sentence quoting nothing (axum's own refusal echoes serde's message, which can quote the
/// body). `own` is a JSON object or absent, and `revoke` is `true` or absent: a JSON `null` is a
/// value given, refused as a string or an array is (the two are read apart, where serde's own
/// `Option` makes them one); a revoke takes empty grants; a part has no registration to travel
/// with without `cap_enabled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_and_revoke_are_judged_in_fixed_sentences_that_quote_nothing() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup_with_cap("own-bodies", limits, 4, reg_sock, front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let cap = |id: &str, tail: &str| format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{}}{tail}}}"#);
    let error = |body: &[u8]| json(body)["error"].clone();
    let put = |id: &str, body: &str| http(&sock, "PUT", &format!("/v1/vms/{id}/grants"), Some(body), &[]);

    // 1. `own` not an object: refused in one sentence, with nothing of the body in it; no guest,
    //    no slot, nothing sent. A JSON `null` is a value given, and is refused the same: absent
    //    alone is no part.
    for bad in [r#""own":"OWNPART-QUOTED-1""#, r#""own":["OWNPART-QUOTED-2"]"#, r#""own":1"#, r#""own":true"#, r#""own":null"#] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cap("v-bad", &format!(",{bad}"))), &[]);
        let e = error(&body);
        assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "own must be a JSON object"), "{e}");
        assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
        assert!(!String::from_utf8_lossy(&body).contains("OWNPART-QUOTED"), "nothing of the body is in the answer");
    }
    assert!(!dir.path().join("state/vms/v-bad").exists());
    assert_eq!(rt.slots_free(), 4);
    assert!(!st.lock().unwrap().ops.iter().any(|o| o == "set"), "nothing was sent to the gateway: {:?}", st.lock().unwrap().ops);
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing was booted");

    // 2. The field absent: no part, accepted, and the line has null.
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap("v-null", "")), &[]).0, 201);
    assert_eq!(st.lock().unwrap().slots[&0].get("own"), Some(&serde_json::Value::Null));

    // 3. A part without `cap_enabled`: there is no registration to carry it.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&format!(r#"{{"id":"v-nocap","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"own":{{"keys":{{"a":"OWNPART-NOCAP"}}}}}}"#)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "own requires cap_enabled"), "{e}");
    assert!(!dir.path().join("state/vms/v-nocap").exists());

    // 4. A start: the same sentence, and the guest stays stopped.
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap("v-start", "")), &[]).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-start/stop", None, &[]).0, 200);
    let start = |tail: &str| format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{}}{tail}}}"#);
    for bad in [r#","own":"OWNPART-QUOTED-3""#, r#","own":null"#] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms/v-start/start", Some(&start(bad)), &[]);
        let e = error(&body);
        assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "own must be a JSON object"), "{e}");
        assert!(rt.get("v-start").unwrap().state() == hostside_runner::meta::State::Stopped, "the guest stays stopped");
        assert!(!String::from_utf8_lossy(&body).contains("OWNPART-QUOTED"), "nothing of the body is in the answer");
    }
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], 1, "nothing was sent for the starts");

    // 5. `revoke` other than `true`: one sentence, quoting nothing; nothing sent. `null` too: it is
    //    a value given, and only an absent field is no revoke.
    for bad in [r#""revoke":false"#, r#""revoke":"yes""#, r#""revoke":1"#, r#""revoke":"OWNPART-QUOTED-4""#, r#""revoke":null"#] {
        let (status, _, body) = put("v-null", &format!(r#"{{"own_grants":[],"grants":{{}},{bad}}}"#));
        let e = error(&body);
        assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "revoke must be true, or left out"), "{e}");
        assert_eq!(e.as_object().unwrap().len(), 2, "{e}");
        assert!(!String::from_utf8_lossy(&body).contains("OWNPART-QUOTED"), "nothing of the body is in the answer");
    }
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], 1, "nothing was sent");
    // The field absent: no revoke, and the change is made (the registry's counter is one for
    // every set: v-start's create took 2).
    assert_eq!(put("v-null", r#"{"own_grants":[],"grants":{}}"#).0, 200);
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], 3);
    // A revoke with grants: refused before anything is sent.
    let (status, _, body) = put("v-null", r#"{"own_grants":[],"grants":{"git.push":{}},"revoke":true}"#);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["message"].as_str().unwrap()), (400, "bad_request", "a revoke takes empty grants"), "{e}");
    assert_eq!(st.lock().unwrap().slots[&0]["generation"], 3, "nothing was sent");

    // 6. A body over the API's limit, holding a part: the limit's own plain answer, with nothing
    //    of the part in it, and nothing made.
    let filler = "x".repeat(70_000);
    let big = format!(r#"{{"id":"v-big","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{}},"own":{{"upstreams":{{"search":{{"kind":"http","base":"https://OWNPART-BIG.ownpart.test/{filler}"}}}}}}}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&big), &[]);
    assert_eq!((status, json(&body)["error"]["code"].as_str().unwrap()), (400, "bad_request"), "over the body limit, as for any body: {}", String::from_utf8_lossy(&body));
    assert!(!String::from_utf8_lossy(&body).contains("OWNPART-BIG") && !body.windows(100).any(|w| w.iter().all(|&b| b == b'x')), "nothing of the body: {}", String::from_utf8_lossy(&body));
    assert!(!dir.path().join("state/vms/v-big").exists());
    assert_eq!(rt.slots_free(), 3);

    assert_no_trace(&everything_under(dir.path()), "QUOTED", "the state directory");
    let _ = stop.send(true);
    task.await.unwrap();
    server.abort();
}

/// Proposal 0013: the gateway's refusal of a part, `own: <where>: <word>`, is answered as
/// `own_refused` with where and the word, in the gateway's closed forms alone (`part`,
/// `upstream|key <name>`, `capability <name>`, the literal `(name)`; a word of its closed list).
/// A place or a word outside them is the plain refusal of today: `boot_failed`, nothing passed
/// on. Only a call that sent a part is told of one; a grant of the call's refused beside it is
/// answered as a grant (HS-9), as before. A `set` sent again because the connection dropped on
/// the first, and refused then for the part, is answered the same: the gateway judges a line
/// whole, so the one that went again registered nothing, as the first would not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_own_part_is_answered_with_where_and_word_only_in_the_gateway_s_closed_forms() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));

    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    limits.halt_grace_secs = 1;
    limits.halt_ack_secs = 1;
    let (dir, rt, fake, server, sock) = setup_with_cap("own-refused", limits, 2, reg_sock, front_sock);
    let dl = now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    let part = own_part("k3");
    let create = |id: &str, own: bool| format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}}{}}}"#, if own { format!(r#","own":{part}"#) } else { String::new() });
    let error = |body: &[u8]| json(body)["error"].clone();
    let refuse = |r: &str| st.lock().unwrap().refuse_set = Some(r.to_string());

    // 1. A capability refused for its per-day quota: its name and the word, as fields; nothing
    //    of the part in the answer; no guest, no slot, nothing kept.
    refuse("own: capability own.search.query: per_day");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-one", true)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap()), (400, "own_refused"), "{}", String::from_utf8_lossy(&body));
    assert_eq!((e["where"].as_str().unwrap(), e["word"].as_str().unwrap()), ("capability own.search.query", "per_day"), "{e}");
    assert_eq!(e["message"].as_str().unwrap(), "capability registration failed: the gateway refused the sandbox's own capabilities");
    assert_eq!(e.as_object().unwrap().len(), 4, "code, message, where and word alone: {e}");
    assert_no_trace(&String::from_utf8_lossy(&body), "k3", "the answer");
    assert!(!dir.path().join("state/vms/v-one").exists());
    assert_eq!(rt.slots_free(), 2);
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing was booted");
    assert!(st.lock().unwrap().slots.is_empty());

    // 2. The other places the gateway words: the part as a whole, an upstream, a key, a name off
    //    the menu's rule as the literal `(name)`.
    for (r, r#where, word) in [
        ("own: part: untrusted", "part", "untrusted"),
        ("own: upstream search: no_key", "upstream search", "no_key"),
        ("own: upstream (name): bad_definition", "upstream (name)", "bad_definition"),
        ("own: key search: key", "key search", "key"),
        ("own: key (name): too_many", "key (name)", "too_many"),
        ("own: capability own.x: not_allowed", "capability own.x", "not_allowed"),
    ] {
        refuse(r);
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-one", true)), &[]);
        let e = error(&body);
        assert_eq!((status, e["code"].as_str().unwrap(), e["where"].as_str().unwrap(), e["word"].as_str().unwrap()), (400, "own_refused", r#where, word), "{r}: {e}");
    }

    // 3. Outside the forms: a word of no closed list, a place of no form, a name off the rule
    //    (not as `(name)`): the plain refusal, `boot_failed` with two fields, as before.
    for r in [
        "own: capability own.x: s3cr3t",
        "own: weird",
        "own: capability Own.X: per_day",
        "own: upstream Search: no_key",
        "own: capability own.x: bad: per_day",
        "own: capability : per_day",
    ] {
        refuse(r);
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-one", true)), &[]);
        let e = error(&body);
        assert_eq!((status, e["code"].as_str().unwrap()), (502, "boot_failed"), "{r}: {e}");
        assert_eq!(e.as_object().unwrap().len(), 2, "{r}: {e}");
        assert_eq!(e["message"].as_str().unwrap(), "capability registration failed", "{r}");
    }

    // 4. A grant of the call's refused beside the part: a refused grant, as before (HS-9).
    st.lock().unwrap().refuse_set = None;
    st.lock().unwrap().reject_cap = Some("git.push".into());
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-one", true)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["grant"].as_str().unwrap(), e["word"].as_str().unwrap()), (400, "grant_refused", "git.push", "unknown_capability"), "{e}");
    st.lock().unwrap().reject_cap = None;

    // 5. A call without a part that hears `own: ...`: not its own to be told of: `boot_failed`.
    refuse("own: part: untrusted");
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-bare", false)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e.as_object().unwrap().len()), (502, "boot_failed", 2), "{e}");

    // 6. A start with the part: the same answer, and the guest stays stopped.
    st.lock().unwrap().refuse_set = None;
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&create("v-start", false)), &[]).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/v-start/stop", None, &[]).0, 200);
    refuse("own: capability own.search.query: per_day");
    let start = format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}},"own":{part}}}"#);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-start/start", Some(&start), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["where"].as_str().unwrap(), e["word"].as_str().unwrap()), (400, "own_refused", "capability own.search.query", "per_day"), "{e}");
    assert!(rt.get("v-start").unwrap().state() == hostside_runner::meta::State::Stopped, "the guest stays stopped");
    assert_eq!(rt.slots_free(), 2, "its slot is given back");
    assert_eq!(fake.state.boots.lock().unwrap().len(), 1, "no second boot");

    // 7. The connection drops on the create's first set, and the line that goes again is refused
    //    for the part: the same answer, the place and the word, and nothing made.
    st.lock().unwrap().drop_sets = 1;
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create("v-retried", true)), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["where"].as_str().unwrap(), e["word"].as_str().unwrap()), (400, "own_refused", "capability own.search.query", "per_day"), "{e}");
    assert_eq!(e.as_object().unwrap().len(), 4, "code, message, where and word alone: {e}");
    assert_no_trace(&String::from_utf8_lossy(&body), "k3", "the answer");
    assert!(!dir.path().join("state/vms/v-retried").exists());
    assert_eq!(rt.slots_free(), 2);
    assert_eq!(fake.state.boots.lock().unwrap().len(), 1, "no boot but v-start's first");
    assert_eq!(st.lock().unwrap().ops.iter().filter(|o| o.as_str() == "claim").count(), 2, "the line went again on a connection of its own, claimed first: {:?}", st.lock().unwrap().ops);
    // And on a start's: the guest stays stopped.
    st.lock().unwrap().drop_sets = 1;
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-start/start", Some(&start), &[]);
    let e = error(&body);
    assert_eq!((status, e["code"].as_str().unwrap(), e["where"].as_str().unwrap(), e["word"].as_str().unwrap()), (400, "own_refused", "capability own.search.query", "per_day"), "{e}");
    assert!(rt.get("v-start").unwrap().state() == hostside_runner::meta::State::Stopped, "the guest stays stopped");
    assert_eq!(rt.slots_free(), 2, "its slot is given back");
    assert_eq!(fake.state.boots.lock().unwrap().len(), 1, "no second boot");

    // 8. Nothing of the part was ever written.
    assert_no_trace(&everything_under(dir.path()), "k3", "the state directory");
    let _ = stop.send(true);
    task.await.unwrap();
    server.abort();
}

// ---------------------------------------------------------------- the runner's own stop

fn stop_start_body() -> String {
    format!(r#"{{"vcpus":1,"mem_mib":1024,"names":[],"any_name":false,"deadline_ms":{}}}"#, now_ms() + 60_000)
}

fn assert_stopping(status: u16, body: &[u8]) {
    let v = json(body);
    assert_eq!((status, v["error"]["code"].as_str(), v["error"]["message"].as_str()), (500, Some("internal"), Some("the runner is stopping")), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_runner_that_stops_halts_every_guest_at_once_and_boots_nothing_after() {
    let (dir, rt, fake, server, sock) = setup("stop-all", Limits::default(), Some(4));
    fake.set(|b| b.halt_takes = Duration::from_secs(1));
    for id in ["v-1", "v-2", "v-3"] {
        let (status, v) = create(&sock, id, now_ms() + 60_000);
        assert_eq!(status, 201, "{v}");
    }
    fake.burn(7_000);
    let t0 = Instant::now();
    assert_eq!(rt.stop_all(Duration::from_secs(20)).await, Vec::<String>::new());
    assert!(t0.elapsed() < Duration::from_millis(2500), "three halts of a second each, in parallel: {:?}", t0.elapsed());
    assert_eq!(fake.state.halts.load(Ordering::SeqCst), 3);
    assert_eq!(fake.alive(), 0);
    assert_eq!(rt.slots_held(), vec![None; 4]);
    for id in ["v-1", "v-2", "v-3"] {
        let v = get(&sock, id);
        assert_eq!((v["state"].as_str(), v["last_end"]["reason"].as_str()), (Some("stopped"), Some("runner_restart")), "{v}");
        // A whole end: the counts and the CPU were read.
        assert_eq!(v["last_end"]["usage"]["cpu_usec"], 7_000, "{v}");
        assert!(v["last_end"]["usage"].get("counts_lost").is_none_or(|c| c == false), "{v}");
        assert!(dir.path().join(format!("state/vms/{id}/work.ext4")).exists());
    }
    // Nothing boots from here: a create leaves nothing, a start leaves the guest stopped.
    let boots = fake.state.boots.lock().unwrap().len();
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&create_body("v-4", now_ms() + 60_000)), &[]);
    assert_stopping(status, &body);
    assert!(!dir.path().join("state/vms/v-4").exists());
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&stop_start_body()), &[]);
    assert_stopping(status, &body);
    assert_eq!(get(&sock, "v-1")["state"], "stopped");
    assert_eq!(fake.state.boots.lock().unwrap().len(), boots);
    assert_eq!(rt.slots_held(), vec![None; 4]);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_that_ignores_its_halt_delays_no_other_guest_s_end() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 3;
    let (_dir, rt, fake, server, sock) = setup("stop-hang", limits, Some(3));
    for id in ["v-1", "v-2", "v-3"] {
        assert_eq!(create(&sock, id, now_ms() + 60_000).0, 201);
    }
    // The first by id: ends taken one after another would most likely meet it early.
    fake.set(|b| b.ignore_halt_of = Some("v-1".into()));
    let stop = {
        let rt = rt.clone();
        tokio::spawn(async move { rt.stop_all(Duration::from_secs(20)).await })
    };
    for id in ["v-2", "v-3"] {
        wait_state(&sock, id, "stopped", Duration::from_secs(2)).await;
    }
    assert_eq!(get(&sock, "v-1")["state"], "stopping");
    assert_eq!(stop.await.unwrap(), Vec::<String>::new());
    // As at any end whose grace runs out.
    assert_eq!(get(&sock, "v-1")["last_end"]["reason"], "killed");
    assert_eq!(get(&sock, "v-2")["last_end"]["reason"], "runner_restart");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runner_s_stop_holds_its_bound_whatever_the_grace_is() {
    let mut limits = Limits::default();
    limits.halt_grace_secs = 600;
    let (_dir, rt, fake, server, sock) = setup("stop-bound", limits, None);
    for id in ["v-1", "v-2"] {
        assert_eq!(create(&sock, id, now_ms() + 60_000).0, 201);
    }
    fake.set(|b| b.ignore_halt_of = Some("v-1".into()));
    let t0 = Instant::now();
    assert_eq!(rt.stop_all(Duration::from_secs(1)).await, vec!["v-1".to_string()]);
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    assert_eq!(get(&sock, "v-2")["state"], "stopped");
    server.abort();
}

/// A create and a start under way when the stop comes: each is let finish its boot, and the
/// session it made is then ended, under the guest's turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_under_way_when_the_runner_stops_is_ended_after_it() {
    let (_dir, rt, fake, server, sock) = setup("stop-boot", Limits::default(), Some(3));
    assert_eq!(create(&sock, "kept", now_ms() + 60_000).0, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/kept/stop", None, &[]);
    assert_eq!(status, 200);
    fake.set(|b| b.boot_delay = Duration::from_millis(800));
    let created = {
        let sock = sock.clone();
        std::thread::spawn(move || create(&sock, "new", now_ms() + 60_000))
    };
    let started = {
        let sock = sock.clone();
        std::thread::spawn(move || http(&sock, "POST", "/v1/vms/kept/start", Some(&stop_start_body()), &[]).0)
    };
    let t0 = Instant::now();
    while fake.state.boots.lock().unwrap().len() < 3 {
        assert!(t0.elapsed() < Duration::from_secs(5), "the two boots did not begin");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rt.stop_all(Duration::from_secs(20)).await, Vec::<String>::new());
    assert_eq!(created.join().unwrap().0, 201);
    assert_eq!(started.join().unwrap(), 200);
    for id in ["new", "kept"] {
        let v = get(&sock, id);
        assert_eq!((v["state"].as_str(), v["last_end"]["reason"].as_str()), (Some("stopped"), Some("runner_restart")), "{v}");
    }
    assert_eq!(fake.alive(), 0);
    assert_eq!(rt.slots_held(), vec![None; 3]);
    server.abort();
}

/// The unit's side of the stop, as far as its file shows it: the runner alone is signalled
/// (with `control-group` every guest dies as the runner gets its signal), and is given longer
/// than `STOP_BOUND`.
#[test]
fn the_unit_signals_the_runner_alone_and_waits_longer_than_its_bound() {
    let unit = include_str!("../../../deploy/hostside-runner.service");
    let value = |key: &str| unit.lines().find_map(|l| l.strip_prefix(key)).unwrap_or_else(|| panic!("no {key} in the unit"));
    assert_eq!(value("KillMode="), "mixed");
    let wait: u64 = value("TimeoutStopSec=").parse().unwrap();
    assert!(wait >= hostside_runner::runtime::STOP_BOUND.as_secs() + 10, "{wait}");
}

/// The runner is below 0 for the OOM killer, so that its guests, which set themselves back to
/// 0, go first. Not -1000: that would make the runner never killed, whatever it holds.
#[test]
fn the_unit_puts_the_runner_below_its_children_for_the_oom_killer() {
    let unit = include_str!("../../../deploy/hostside-runner.service");
    let adj: i32 = unit.lines().find_map(|l| l.strip_prefix("OOMScoreAdjust=")).expect("no OOMScoreAdjust= in the unit").parse().unwrap();
    assert!((-999..0).contains(&adj), "{adj}");
}

/// The jailer makes `/dev/kvm` and `/dev/net/tun` in each guest's jail, so the unit must
/// leave the device filter open. `ProtectClock=` closes it on systemd 249, by a
/// `DeviceAllow=` of its own.
#[test]
fn the_unit_closes_no_device_to_the_jailer() {
    let unit = include_str!("../../../deploy/hostside-runner.service");
    for key in ["DevicePolicy=", "DeviceAllow=", "PrivateDevices=", "ProtectClock="] {
        assert!(!unit.lines().any(|l| l.starts_with(key)), "{key} in the unit");
    }
}

fn cap_body(id: Option<&str>) -> String {
    let head = match id {
        Some(id) => format!(r#""id":"{id}","disk":{{"new_mib":32}},"#),
        None => String::new(),
    };
    format!(
        r#"{{{head}"vcpus":1,"mem_mib":256,"deadline_ms":{},"cap_enabled":true,"own_grants":[],"principal":{{"client":"a","sandbox":"s","session":"1"}},"grants":{{"git.push":{{}}}}}}"#,
        now_ms() + 60_000
    )
}

/// The gateway that stops answering: the halts do not queue behind its clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_that_hangs_at_the_clear_delays_no_guest_s_halt_for_long() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, rt, fake, server, sock) = setup_with_cap("stop-gateway", limits, 4, reg_sock, cap_dir.path().join("front.sock"));
    for id in ["v-1", "v-2", "v-3", "v-4"] {
        assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some(id))), &[]).0, 201);
    }
    st.lock().unwrap().withhold_clears = 100;
    let t0 = Instant::now();
    let stopping = {
        let rt = rt.clone();
        tokio::spawn(async move { rt.stop_all(Duration::from_secs(25)).await })
    };
    while fake.state.halts.load(Ordering::SeqCst) < 4 {
        assert!(t0.elapsed() < Duration::from_secs(9), "the halts wait on the gateway: {} of 4", fake.state.halts.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stopping.await.unwrap(), Vec::<String>::new());
    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// A create and a start that are still waiting for the gateway's registration when the stop
/// comes boot nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_under_way_when_the_runner_stops_is_not_followed_by_a_boot() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (dir, rt, fake, server, sock) = setup_with_cap("stop-register", limits, 4, reg_sock, cap_dir.path().join("front.sock"));
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some("kept"))), &[]).0, 201);
    assert_eq!(http(&sock, "POST", "/v1/vms/kept/stop", None, &[]).0, 200);
    st.lock().unwrap().set_delay = Duration::from_millis(700);
    let call = |path: &'static str, body: String| {
        let sock = sock.clone();
        std::thread::spawn(move || http(&sock, "POST", path, Some(&body), &[]))
    };
    let created = call("/v1/vms", cap_body(Some("new")));
    let started = call("/v1/vms/kept/start", cap_body(None));
    let t0 = Instant::now();
    // Both have taken their slot (and so are past their first look at the mark).
    while rt.slots_free() != 2 {
        assert!(t0.elapsed() < Duration::from_secs(5), "the two calls did not take their slots");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rt.stop_all(Duration::from_secs(20)).await, Vec::<String>::new());
    for answer in [created.join().unwrap(), started.join().unwrap()] {
        assert_stopping(answer.0, &answer.2);
    }
    assert_eq!(fake.state.boots.lock().unwrap().len(), 1, "the first create's alone");
    assert!(!dir.path().join("state/vms/new").exists());
    assert_eq!(get(&sock, "kept")["state"], "stopped");
    assert_eq!(rt.slots_free(), 4);
    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// A grants change that waits out a slow reconnect holds its guest's turn: the stop does not
/// wait for the whole of it, and that guest is halted like the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grants_change_stuck_on_the_gateway_does_not_keep_its_guest_from_its_halt() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, rt, fake, server, sock) = setup_with_cap("stop-grants", limits, 4, reg_sock.clone(), cap_dir.path().join("front.sock"));
    for id in ["v-1", "v-2", "v-3", "v-4"] {
        assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some(id))), &[]).0, 201);
    }
    // The gateway comes back slow: the registry's reconnect takes four sets of 3 s each.
    let _ = stop.send(true);
    task.await.unwrap();
    {
        let mut s = st.lock().unwrap();
        s.slots.clear();
        s.ops.clear();
        s.set_delay = Duration::from_secs(3);
    }
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let t0 = Instant::now();
    while st.lock().unwrap().ops.is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(5), "no reconnect");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let change = {
        let sock = sock.clone();
        std::thread::spawn(move || http(&sock, "PUT", "/v1/vms/v-4/grants", Some(r#"{"own_grants":[],"grants":{}}"#), &[]))
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = Instant::now();
    let stopping = {
        let rt = rt.clone();
        tokio::spawn(async move { rt.stop_all(Duration::from_secs(25)).await })
    };
    while fake.state.halts.load(Ordering::SeqCst) < 4 {
        assert!(t0.elapsed() < Duration::from_secs(13), "a halt waits on the grants change: {} of 4", fake.state.halts.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stopping.await.unwrap(), Vec::<String>::new());
    let answer = change.join().unwrap();
    assert_stopping(answer.0, &answer.2);
    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// The stop gives up on a clear the gateway does not answer, and fails closed (F-5(b)): the
/// guest's front is revoked before its halt, its counts are said lost, and the clear is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clear_given_up_on_in_the_stop_still_cuts_the_guest_s_capabilities_before_its_halt() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, rt, fake, server, sock) = setup_with_cap("stop-closed", limits, 2, reg_sock, cap_dir.path().join("front.sock"));
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some("v-1"))), &[]).0, 201);
    st.lock().unwrap().withhold_clears = 1;
    st.lock().unwrap().ops.clear();
    assert_eq!(rt.stop_all(Duration::from_secs(25)).await, Vec::<String>::new());
    assert_eq!(*fake.state.revokes_at_halt.lock().unwrap(), vec![1], "revoked before the halt");
    let v = get(&sock, "v-1");
    assert_eq!(v["last_end"]["usage"]["counts_lost"], true, "{v}");
    let t0 = Instant::now();
    loop {
        let (clears, held) = {
            let s = st.lock().unwrap();
            (s.ops.iter().filter(|op| *op == "clear").count(), s.slots.contains_key(&0))
        };
        if clears >= 2 && !held {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(12), "no second clear: {:?}", st.lock().unwrap().ops);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// F-5(b)'s last resort: the clear given up on and a front that neither revokes nor can be
/// killed (no cgroup here): the guest is killed, with no halt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_whose_capabilities_cannot_be_cut_in_the_stop_is_killed() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, rt, fake, server, sock) = setup_with_cap("stop-kill", limits, 2, reg_sock, cap_dir.path().join("front.sock"));
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some("v-1"))), &[]).0, 201);
    st.lock().unwrap().withhold_clears = 1;
    fake.set(|b| b.revoke_fails = true);
    assert_eq!(rt.stop_all(Duration::from_secs(25)).await, Vec::<String>::new());
    assert_eq!(fake.state.halts.load(Ordering::SeqCst), 0, "no halt is given");
    assert_eq!(fake.alive(), 0);
    let v = get(&sock, "v-1");
    assert_eq!((v["state"].as_str(), v["last_end"]["reason"].as_str()), (Some("stopped"), Some("killed")), "{v}");

    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// As above, for a guest that survives SIGKILL too: no halt, and its slot stays taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unkillable_guest_whose_capabilities_cannot_be_cut_gets_no_halt() {
    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let st = Arc::new(std::sync::Mutex::new(StandInCapState::default()));
    let (stop, task) = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let mut limits = Limits::default();
    limits.mem_budget_mib = 1 << 20;
    let (_dir, rt, fake, server, sock) = setup_with_cap("stop-unkillable", limits, 2, reg_sock, cap_dir.path().join("front.sock"));
    assert_eq!(http(&sock, "POST", "/v1/vms", Some(&cap_body(Some("v-1"))), &[]).0, 201);
    st.lock().unwrap().withhold_clears = 1;
    fake.set(|b| {
        b.revoke_fails = true;
        b.ignore_kill = true;
    });
    assert_eq!(rt.stop_all(Duration::from_secs(25)).await, Vec::<String>::new());
    assert_eq!(fake.state.halts.load(Ordering::SeqCst), 0, "no halt is given");
    assert_eq!(rt.slots_held()[0].as_deref(), Some("v-1"));
    let _ = stop.send(true);
    task.abort();
    server.abort();
}

/// A policy change waiting on its proxy holds the guest's turn: the stop does not wait it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_change_waiting_on_its_proxy_does_not_keep_its_guest_from_its_halt() {
    let (_dir, rt, fake, server, sock) = setup("stop-policy", Limits::default(), None);
    assert_eq!(create(&sock, "v-1", now_ms() + 60_000).0, 201);
    fake.set(|b| b.policy_takes = Duration::from_secs(30));
    let change = {
        let sock = sock.clone();
        std::thread::spawn(move || http(&sock, "PUT", "/v1/vms/v-1/names", Some(r#"{"names":[],"any_name":false}"#), &[]))
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = Instant::now();
    assert_eq!(rt.stop_all(Duration::from_secs(20)).await, Vec::<String>::new());
    assert!(t0.elapsed() < Duration::from_secs(9), "{:?}", t0.elapsed());
    let answer = change.join().unwrap();
    assert_stopping(answer.0, &answer.2);
    server.abort();
}

/// HS-272: each row of tests/refusals.json is this runner's own body, whole. The broker's fake
/// runner answers from the same rows, so what the broker's tests read is what this runner says. A
/// state no call can leave a guest in for long is written into a stopped guest's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_listed_refusal_is_the_runners() {
    let (_dir, rt, fake, server, sock) = setup("listed", Limits::default(), Some(4));
    let later = now_ms() + 60_000;
    for id in ["v-runs", "v-stopped", "v-sealed"] {
        let (status, v) = create(&sock, id, later);
        assert_eq!(status, 201, "{v}");
    }
    for call in ["/v1/vms/v-stopped/stop", "/v1/vms/v-sealed/stop", "/v1/vms/v-sealed/seal"] {
        assert_eq!(http(&sock, "POST", call, None, &[]).0, 200, "{call}");
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!("refusals.json")).unwrap();
    for row in rows.into_iter().filter(|r| r["code"] == "conflict") {
        let (call, guest) = (row["call"].as_str().unwrap(), row["guest"].as_str().unwrap());
        let (id, state) = match guest {
            "running" | "no_capabilities" => ("v-runs", None),
            "sealed" => ("v-sealed", None),
            "stopped" => ("v-stopped", None),
            "starting" | "unfinished_start" => ("v-stopped", Some(State::Starting)),
            "stopping" => ("v-stopped", Some(State::Stopping)),
            other => panic!("no such guest: {other}"),
        };
        if let Some(state) = state {
            rt.get(id).unwrap().update(|m| m.state = state);
        }
        fake.set(|b| b.ignore_kill = guest == "unfinished_start");
        let at = |rest: &str| format!("/v1/vms/{id}{rest}");
        let upgrade = [("Connection", "upgrade, close"), ("Upgrade", "hostside-agent")];
        let (method, path, body, headers): (&str, String, Option<String>, &[(&str, &str)]) = match call {
            "create" => ("POST", "/v1/vms".into(), Some(format!(r#"{{"id":"v-copy","vcpus":1,"mem_mib":512,"disk":{{"copy_of":"{id}"}},"deadline_ms":{later}}}"#)), &[]),
            "start" => ("POST", at("/start"), Some(format!(r#"{{"vcpus":1,"mem_mib":512,"deadline_ms":{later}}}"#)), &[]),
            "stop" => ("POST", at("/stop"), None, &[]),
            "delete" => ("DELETE", at(""), None, &[]),
            "connections" => ("GET", at("/connections"), None, &[]),
            "deadline" => ("POST", at("/deadline"), Some(format!(r#"{{"deadline_ms":{later}}}"#)), &[]),
            "seal" => ("POST", at("/seal"), None, &[]),
            "disk" => ("POST", at("/disk"), Some(r#"{"new_mib":128}"#.into()), &[]),
            "names" => ("PUT", at("/names"), Some(r#"{"names":[],"any_name":false}"#.into()), &[]),
            "grants" => ("PUT", at("/grants"), Some(r#"{"grants":{},"own_grants":[]}"#.into()), &[]),
            "own_keys" => ("PUT", at("/own/keys"), Some(r#"{"own":{"upstreams":{},"capabilities":{},"keys":{}}}"#.into()), &[]),
            "open" => ("POST", at("/open"), None, &upgrade),
            other => panic!("no such call: {other}"),
        };
        let (status, _, answer) = http(&sock, method, &path, body.as_deref(), headers);
        let want = serde_json::json!({"error": {"code": row["code"], "message": row["message"], "reason": row["reason"]}});
        assert_eq!((status as u64, json(&answer)), (row["status"].as_u64().unwrap(), want), "{call} at {guest}");
        if state.is_some() {
            rt.get(id).unwrap().update(|m| m.state = State::Stopped);
        }
    }
    server.abort();
}

/// HS-272: each limit's row of tests/refusals.json, at each call it lists: the whole body, with the
/// limit's key and number, and a disk's own size where the disk itself is what is too big.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_listed_limit_is_the_runners() {
    let mut limits = Limits::default();
    limits.vcpus_max = 2;
    limits.mem_mib_max = 2048;
    limits.mem_budget_mib = 1500;
    limits.disk_mib_max = 256;
    limits.disks_max_bytes = 200 << 20;
    limits.max_lifetime_secs = Some(3600);
    let (dir, _rt, _fake, server, sock) = setup("over", limits, None);
    let (status, v) = create(&sock, "g", now_ms() + 60_000);
    assert_eq!(status, 201, "{v}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!("refusals.json")).unwrap();
    let mut stopped = false;
    // The calls on the running guest first, then those on the stopped one, its disk grown last.
    let mut calls: Vec<(String, serde_json::Value)> = rows.iter().filter(|r| !r["limit"].is_null()).flat_map(|r| r["calls"].as_array().unwrap().iter().map(|c| (c.as_str().unwrap().to_string(), r.clone()))).collect();
    calls.sort_by_key(|(call, row)| (call != "deadline", row["code"] == "disk_too_big"));
    for (call, row) in calls {
        let limit = row["limit"].as_str().unwrap();
        if call != "deadline" && !stopped {
            assert_eq!(http(&sock, "POST", "/v1/vms/g/stop", None, &[]).0, 200);
            stopped = true;
        }
        let (mut vcpus, mut mem, mut disk, mut deadline) = (1, 512, 80, now_ms() + 60_000);
        let (max, actual) = match (row["code"].as_str().unwrap(), limit) {
            ("disk_too_big", _) => {
                std::fs::OpenOptions::new().write(true).open(dir.path().join("state/vms/g/work.ext4")).unwrap().set_len(300 << 20).unwrap();
                (256, 300)
            }
            (_, "vcpus_max") => { vcpus = 3; (2, 0) }
            (_, "mem_mib_max") => { mem = 4096; (2048, 0) }
            (_, "mem_budget_mib") => { mem = 1400; (1500, 1400 + u64::from(limits.vmm_overhead_mib) + u64::from(limits.proxy_mem_mib)) }
            (_, "disk_mib_max") => { disk = 257; (256, 0) }
            (_, "disks_max_bytes") => { disk = 220; (200 << 20, 220 << 20) }
            (_, "max_lifetime_secs") => { deadline += 3_600_000; (3600, 0) }
            other => panic!("no such limit: {other:?}"),
        };
        let boot = format!(r#""vcpus":{vcpus},"mem_mib":{mem},"deadline_ms":{deadline}"#);
        let (path, body) = match call.as_str() {
            "create" => ("/v1/vms", format!(r#"{{"id":"v-over","disk":{{"new_mib":{disk}}},{boot}}}"#)),
            "start" => ("/v1/vms/g/start", format!("{{{boot}}}")),
            "disk" => ("/v1/vms/g/disk", format!(r#"{{"new_mib":{disk}}}"#)),
            "deadline" => ("/v1/vms/g/deadline", format!(r#"{{"deadline_ms":{deadline}}}"#)),
            other => panic!("no such call: {other}"),
        };
        let (status, _, answer) = http(&sock, "POST", path, Some(&body), &[]);
        let message = row["message"].as_str().unwrap().replace("{max}", &max.to_string()).replace("{actual}", &actual.to_string()).replace("{asked}", &mem.to_string());
        let mut want = serde_json::json!({"error": {"code": row["code"], "message": message, "limit": limit, "max": max}});
        if row["code"] == "disk_too_big" {
            want["error"]["actual"] = serde_json::json!(actual);
        }
        assert_eq!((status as u64, json(&answer)), (row["status"].as_u64().unwrap(), want), "{call} over {limit}");
    }
    server.abort();
}

/// An image file of 4 MiB with data in two places, and its hash.
fn shared_test_image(dir: &Path, data_mib: u64) -> (PathBuf, String) {
    use std::os::unix::fs::FileExt;
    let path = dir.join("base.ext4");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len((4 + data_mib) << 20).unwrap();
    f.write_all_at(b"an ext4 superblock, more or less", 1024).unwrap();
    f.write_all_at(&vec![0x5au8; (data_mib << 20) as usize], 4 << 20).unwrap();
    drop(f);
    let hash = hostside_runner::image::sha256_file(&path).unwrap();
    (path, hash)
}

/// The broker's key for a client: the SHA-256 of its name.
fn share_key(client: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(client.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn shared_create_body(id: &str, client: Option<&str>) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&create_body(id, now_ms() + 60_000)).unwrap();
    if let Some(c) = client {
        v["share_base_image"] = serde_json::json!(if c.contains(' ') { c.to_string() } else { share_key(c) });
    }
    v.to_string()
}

fn shared_start_body(client: Option<&str>) -> String {
    let mut v = serde_json::json!({"vcpus": 1, "mem_mib": 1024, "names": [], "deadline_ms": now_ms() + 60_000});
    if let Some(c) = client {
        v["share_base_image"] = serde_json::json!(share_key(c));
    }
    v.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_base_image_boots_from_the_clients_own_copy() {
    use std::os::unix::fs::MetadataExt;
    let images = tempfile::tempdir().unwrap();
    let (image, hash) = shared_test_image(images.path(), 1);
    let img = image.clone();
    let (dir, rt, fake, server, sock) = setup_with("shared", Limits::default(), Some(8), move |c| c.image = img);
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["share_base_image"], true);
    let last = || fake.state.boots.lock().unwrap().last().cloned().unwrap();

    // A client with the setting: its own copy, as a shared root.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-1", Some("alice"))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    let alice = rt.shared.path_of(&share_key("alice"));
    assert_eq!((last().image, last().shared_root), (alice.clone(), true));
    assert!(alice.starts_with(dir.path().join("state/shared-images")));
    assert!(!alice.to_string_lossy().contains("alice"), "the name is never a path");
    assert!(alice.ends_with(format!("{}/base.ext4", share_key("alice"))));
    assert_eq!(get(&sock, "v-1")["image"], hash.as_str(), "the copy's hash, which is the image's");
    let (m, mi) = (std::fs::metadata(&alice).unwrap(), std::fs::metadata(&image).unwrap());
    assert_ne!((m.dev(), m.ino()), (mi.dev(), mi.ino()), "a file of its own, never a link of the image");
    assert_eq!(m.mode() & 0o7777, 0o444);
    assert_eq!(std::fs::read(&alice).unwrap(), std::fs::read(&image).unwrap());

    // Another guest of the same client: the same copy, not made again.
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-2", Some("alice"))), &[]);
    assert_eq!(status, 201);
    assert_eq!((last().image, last().shared_root), (alice.clone(), true));
    assert_eq!(rt.shared.made(), 1);

    // Another client: a copy of its own.
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-3", Some("bob"))), &[]);
    assert_eq!(status, 201);
    let bob = rt.shared.path_of(&share_key("bob"));
    assert_ne!(bob, alice);
    assert_eq!((last().image, last().shared_root), (bob.clone(), true));
    assert_ne!(std::fs::metadata(&bob).unwrap().ino(), m.ino());
    assert_eq!(rt.shared.made(), 2);

    // A client without it boots as ever, from the configured image.
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-4", None)), &[]);
    assert_eq!(status, 201);
    assert_eq!((last().image, last().shared_root), (image.clone(), false));
    assert_eq!(get(&sock, "v-4")["image"], hash.as_str());

    // A resume of a guest with the setting, and one whose client turned it off.
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&shared_start_body(Some("alice"))), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!((last().image, last().shared_root), (alice.clone(), true));
    assert_eq!(rt.shared.made(), 2);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&shared_start_body(None)), &[]);
    assert_eq!(status, 200);
    assert_eq!((last().image, last().shared_root), (image.clone(), false));

    // The next runner's start removes every copy.
    let next = Runtime::new(rt.cfg(), Arc::new(FakeLauncher::new()) as Arc<dyn hostside_runner::launcher::Launcher>);
    next.reconcile();
    assert!(!dir.path().join("state/shared-images").exists());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_base_image_is_refused_rather_than_ignored() {
    let images = tempfile::tempdir().unwrap();
    let (image, _) = shared_test_image(images.path(), 1);
    let img = image.clone();
    let (dir, _rt, fake, server, sock) = setup_with("shared-refused", Limits::default(), Some(8), move |c| c.image = img);
    let code = |body: &[u8]| json(body)["error"]["code"].as_str().unwrap().to_string();
    // A key that is not 64 hex (here a name): refused before anything is made.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-1", Some("a b"))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()));
    // A runner whose launcher cannot (a Mac's): its health says so, and the boot is refused.
    fake.set(|b| b.no_shared_root = true);
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["share_base_image"], false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-1", Some("alice"))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()), "{}", String::from_utf8_lossy(&body));
    assert!(json(&body)["error"]["message"].as_str().unwrap().contains("share_base_image"));
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing booted, from the drive or otherwise");
    assert!(!dir.path().join("state/vms/v-1").exists());
    fake.set(|b| b.no_shared_root = false);
    // An image that cannot be hashed: no copy can be checked, so none is made or booted.
    std::fs::remove_file(&image).unwrap();
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-1", Some("alice"))), &[]);
    assert_eq!((status, code(&body)), (500, "internal".into()), "{}", String::from_utf8_lossy(&body));
    assert!(fake.state.boots.lock().unwrap().is_empty());
    assert!(!dir.path().join("state/vms/v-1").exists());
    server.abort();

    // No room for the copy over the state's reserve: `limit`, as for a disk; nothing booted.
    let images = tempfile::tempdir().unwrap();
    let (image, _) = shared_test_image(images.path(), 64);
    let probe = tempfile::tempdir().unwrap();
    // The free space is the whole machine's: when others' writes move it by more than the 32 MiB
    // between the two checks, the create meets another one (or none), and the try says nothing.
    let mut met = Vec::new();
    for _ in 0..20 {
        let free = hostside_runner::os::statfs_available(probe.path()).unwrap();
        let mut limits = Limits::default();
        // Room for the disk's own check, not for the copy's 64 MiB over it.
        limits.state_reserve_bytes = free.saturating_sub(32 << 20);
        let img = image.clone();
        let (dir, _rt, fake, server, sock) = setup_with("shared-room", limits, Some(8), move |c| c.image = img);
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&shared_create_body("v-1", Some("alice"))), &[]);
        let text = String::from_utf8_lossy(&body).to_string();
        if !(status == 429 && text.contains("copy of the image")) {
            assert!(status == 201 || (status == 429 && code(&body) == "limit"), "{status} {text}");
            met.push(text);
            server.abort();
            continue;
        }
        assert_eq!(code(&body), "limit");
        assert!(fake.state.boots.lock().unwrap().is_empty(), "never booted from the ordinary drive instead");
        assert!(!dir.path().join("state/vms/v-1").exists());
        server.abort();
        return;
    }
    panic!("no try was refused for the copy's room: {met:?}");
}

/// A create's body with `guest_cache_keep_mib` set to `keep` (any JSON), or without it.
fn cache_create_body(id: &str, keep: Option<serde_json::Value>, share: Option<&str>) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&create_body(id, now_ms() + 60_000)).unwrap();
    if let Some(k) = keep {
        v["guest_cache_keep_mib"] = k;
    }
    if let Some(c) = share {
        v["share_base_image"] = serde_json::json!(share_key(c));
    }
    v.to_string()
}

fn cache_start_body(keep: Option<u32>) -> String {
    let mut v = serde_json::json!({"vcpus": 1, "mem_mib": 1024, "names": [], "deadline_ms": now_ms() + 60_000});
    if let Some(k) = keep {
        v["guest_cache_keep_mib"] = serde_json::json!(k);
    }
    v.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_cache_keep_reaches_the_boot_at_a_create_and_a_start() {
    let images = tempfile::tempdir().unwrap();
    let (image, _) = shared_test_image(images.path(), 1);
    let img = image.clone();
    let (_dir, rt, fake, server, sock) = setup_with("cache-keep", Limits::default(), Some(8), move |c| c.image = img);
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["guest_cache_keep"], true);
    let last = || fake.state.boots.lock().unwrap().last().cloned().unwrap();

    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-1", Some(serde_json::json!(1536)), None)), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!((last().cache_keep_mib, last().shared_root), (Some(1536), false));
    // The least that is taken.
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-2", Some(serde_json::json!(64)), None)), &[]);
    assert_eq!(status, 201);
    assert_eq!(last().cache_keep_mib, Some(64));
    // Without it, and with a JSON null (absent, as for every optional field): as ever.
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-3", None, None)), &[]);
    assert_eq!(status, 201);
    assert_eq!(last().cache_keep_mib, None);
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-4", Some(serde_json::Value::Null), None)), &[]);
    assert_eq!(status, 201);
    assert_eq!(last().cache_keep_mib, None);
    // With a shared root: both reach the boot.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-5", Some(serde_json::json!(512)), Some("alice"))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert_eq!((last().cache_keep_mib, last().shared_root), (Some(512), true));
    assert_eq!(last().image, rt.shared.path_of(&share_key("alice")));

    // A start carries the setting of its own call, never the create's.
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&cache_start_body(None)), &[]);
    assert_eq!(status, 200);
    assert_eq!((last().id.as_str(), last().cache_keep_mib), ("v-1", None));
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&cache_start_body(Some(2048))), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!((last().id.as_str(), last().cache_keep_mib), ("v-1", Some(2048)));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_cache_keep_is_refused_rather_than_ignored() {
    let (dir, _rt, fake, server, sock) = setup("cache-keep-refused", Limits::default(), Some(8));
    let code = |body: &[u8]| json(body)["error"]["code"].as_str().unwrap().to_string();
    let message = |body: &[u8]| json(body)["error"]["message"].as_str().unwrap().to_string();
    // Below the least, and what is no number of MiB: refused before anything is made.
    for bad in [serde_json::json!(63), serde_json::json!(0), serde_json::json!(-1), serde_json::json!("1024"), serde_json::json!(1.5)] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-1", Some(bad.clone()), None)), &[]);
        assert_eq!((status, code(&body)), (400, "bad_request".into()), "{bad}: {}", String::from_utf8_lossy(&body));
        assert!(message(&body).contains("guest_cache_keep_mib"), "{bad}: {}", message(&body));
    }
    assert!(fake.state.boots.lock().unwrap().is_empty());
    assert!(!dir.path().join("state/vms/v-1").exists());

    // A runner whose launcher cannot (a Mac's): its health says so, and a create is refused.
    fake.set(|b| b.no_cache_keep = true);
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["guest_cache_keep"], false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&cache_create_body("v-1", Some(serde_json::json!(1024)), None)), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()), "{}", String::from_utf8_lossy(&body));
    assert!(message(&body).contains("guest_cache_keep_mib"));
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing booted without it");
    assert!(!dir.path().join("state/vms/v-1").exists());

    // A start too: the guest stays stopped, and is not booted without the setting.
    fake.set(|b| b.no_cache_keep = false);
    let (status, _) = create(&sock, "v-2", now_ms() + 60_000);
    assert_eq!(status, 201);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-2/stop", None, &[]);
    assert_eq!(status, 200);
    fake.set(|b| b.no_cache_keep = true);
    let boots = fake.state.boots.lock().unwrap().len();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-2/start", Some(&cache_start_body(Some(1024))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()), "{}", String::from_utf8_lossy(&body));
    assert_eq!(fake.state.boots.lock().unwrap().len(), boots);
    assert_eq!(get(&sock, "v-2")["state"], "stopped");
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-2/start", Some(&cache_start_body(Some(63))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()));
    assert_eq!(fake.state.boots.lock().unwrap().len(), boots);
    server.abort();
}

/// A create's body with `killed_first` set to `first` (any JSON), or without it.
fn first_create_body(id: &str, first: Option<serde_json::Value>) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&create_body(id, now_ms() + 60_000)).unwrap();
    if let Some(f) = first {
        v["killed_first"] = f;
    }
    v.to_string()
}

fn first_start_body(first: Option<bool>) -> String {
    let mut v = serde_json::json!({"vcpus": 1, "mem_mib": 1024, "names": [], "deadline_ms": now_ms() + 60_000});
    if let Some(f) = first {
        v["killed_first"] = serde_json::json!(f);
    }
    v.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_first_reaches_the_boot_at_a_create_and_a_start() {
    let (_dir, _rt, fake, server, sock) = setup("killed-first", Limits::default(), Some(8));
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["killed_first"], true);
    let last = || fake.state.boots.lock().unwrap().last().cloned().unwrap();
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&first_create_body("v-1", Some(serde_json::json!(true)))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    assert!(last().killed_first);
    // False and absent: as ever.
    for (id, first) in [("v-2", Some(serde_json::json!(false))), ("v-3", None)] {
        let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&first_create_body(id, first)), &[]);
        assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
        assert!(!last().killed_first, "{id}");
    }
    // What is no boolean is refused, nothing made.
    let boots = fake.state.boots.lock().unwrap().len();
    let (status, _, _) = http(&sock, "POST", "/v1/vms", Some(&first_create_body("v-4", Some(serde_json::json!("true")))), &[]);
    assert_eq!(status, 400);
    assert_eq!(fake.state.boots.lock().unwrap().len(), boots);

    // A start carries the setting of its own call, never the create's.
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&first_start_body(None)), &[]);
    assert_eq!(status, 200);
    assert_eq!((last().id.as_str(), last().killed_first), ("v-1", false));
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-1/stop", None, &[]);
    assert_eq!(status, 200);
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-1/start", Some(&first_start_body(Some(true))), &[]);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!((last().id.as_str(), last().killed_first), ("v-1", true));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_first_is_refused_by_a_runner_that_cannot() {
    let (dir, _rt, fake, server, sock) = setup("killed-first-refused", Limits::default(), Some(8));
    let code = |body: &[u8]| json(body)["error"]["code"].as_str().unwrap().to_string();
    let message = |body: &[u8]| json(body)["error"]["message"].as_str().unwrap().to_string();
    // A runner whose launcher cannot (a Mac's): its health says so, and a create is refused.
    fake.set(|b| b.no_killed_first = true);
    let (_, _, body) = http(&sock, "GET", "/v1/health", None, &[]);
    assert_eq!(json(&body)["killed_first"], false);
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&first_create_body("v-1", Some(serde_json::json!(true)))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()), "{}", String::from_utf8_lossy(&body));
    assert!(message(&body).contains("killed_first"));
    assert!(fake.state.boots.lock().unwrap().is_empty(), "nothing booted without it");
    assert!(!dir.path().join("state/vms/v-1").exists());
    // False is what it does: taken.
    let (status, _, body) = http(&sock, "POST", "/v1/vms", Some(&first_create_body("v-2", Some(serde_json::json!(false)))), &[]);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));

    // A start too: the guest stays stopped, and is not booted without the setting.
    let (status, _, _) = http(&sock, "POST", "/v1/vms/v-2/stop", None, &[]);
    assert_eq!(status, 200);
    let boots = fake.state.boots.lock().unwrap().len();
    let (status, _, body) = http(&sock, "POST", "/v1/vms/v-2/start", Some(&first_start_body(Some(true))), &[]);
    assert_eq!((status, code(&body)), (400, "bad_request".into()), "{}", String::from_utf8_lossy(&body));
    assert!(message(&body).contains("killed_first"));
    assert_eq!(fake.state.boots.lock().unwrap().len(), boots);
    assert_eq!(get(&sock, "v-2")["state"], "stopped");
    server.abort();
}
