//! The config in force, swapped whole (proposal 0020, the first of its two pull requests): what a
//! swap through the tests' hook (`App::put_in_force_for_tests`) does to the calls after it and to
//! those open across it. Every decision reads one whole version: a call open at the swap goes on,
//! the next one is judged by the new version, a queued call by the one in force when its turn
//! comes, and a sweep pass by the one in force as it begins.

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MIN: i64 = 60;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// The config `h` started on, as tweaked, put in force.
fn swap(h: &H, tweak: impl FnOnce(String) -> String) {
    let text = tweak(std::fs::read_to_string(&h.config).unwrap());
    h.app.put_in_force_for_tests(hostsided::config::Config::parse(&text).unwrap());
}

/// A key of a client's table set to `value`: its line replaced where the table has one (a key
/// these tests write, and no other table has), else put after the table's head.
fn client_key(client: &str, key: &str, value: &str) -> impl FnOnce(String) -> String {
    let (client, key, value) = (client.to_string(), key.to_string(), value.to_string());
    move |s| {
        let line = format!("{key} = {value}\n");
        if let Some(at) = s.find(&format!("\n{key} = ")) {
            let end = at + 1 + s[at + 1..].find('\n').unwrap() + 1;
            return format!("{}{line}{}", &s[..at + 1], &s[end..]);
        }
        let head = format!("[clients.{client}]\n");
        assert_eq!(s.matches(&head).count(), 1, "{client}");
        s.replacen(&head, &format!("{head}{line}"), 1)
    }
}

fn long_calls(n: usize) -> impl FnOnce(String) -> String {
    client_key("assistant", "long_calls_max", &n.to_string())
}

fn workspaces(n: usize) -> impl FnOnce(String) -> String {
    client_key("assistant", "workspaces_max", &n.to_string())
}

/// A create refused for its memory, in the words of a `mem_mib_max` of 1024.
fn refused_for_mem(r: &Resp) {
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["cap"], "mem");
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("mem_mib_max (1024)"), "{}", String::from_utf8_lossy(&r.body));
}

/// Wait (up to 10 s) until /metrics shows `client` holding `n` long calls.
async fn until_open(h: &H, client: &str, n: usize) {
    let want = format!("hostside_long_calls{{client=\"{client}\"}} {n}\n");
    for _ in 0..500 {
        if h.metrics().await.contains(&want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {want:?}\n{}", h.metrics().await);
}

fn refused_at(r: &Resp, max: usize) {
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["cap"], "long_calls");
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(msg.starts_with(&format!("assistant is at its long_calls_max ({max})")), "{msg}");
}

/// An attached command that runs until it is killed: a long call held open.
async fn hold_stream(h: &Arc<H>, name: &str) -> tokio::task::JoinHandle<Resp> {
    let execs = h.frames_to("exec").len();
    let (h2, p) = (h.clone(), sb(name, "/commands"));
    let s = tokio::spawn(async move { h2.call("assistant", "POST", &p, Some(json!({"command": "yes"}))).await });
    h.until("the command at the agent", |h| h.frames_to("exec").len() > execs).await;
    s
}

/// The commands the streams run, killed: the streams end on their own.
async fn kill_all(h: &H, name: &str) {
    let ids: Vec<String> = {
        let db = h.db();
        let mut st = db.prepare("SELECT id FROM commands WHERE status = 'running'").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    for id in ids {
        let r = h.call("assistant", "POST", &sb(name, &format!("/commands/{id}/kill")), None).await;
        assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    }
}

#[tokio::test]
async fn a_new_limit_judges_the_next_call_and_an_open_call_goes_on() {
    let h = Arc::new(start_with(long_calls(2)).await);
    let name = h.create("assistant", json!({})).await;
    let open = hold_stream(&h, &name).await;
    until_open(&h, "assistant", 1).await;

    // Down to 1 with one held: the held one is not cut, and the next is refused by the new number.
    swap(&h, long_calls(1));
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": ["hi"]}))).await;
    refused_at(&r, 1);
    assert!(!open.is_finished(), "the stream open at the swap goes on");
    until_open(&h, "assistant", 1).await;

    // Another limit, of another kind: a create the old version took is refused by the new one,
    // in the new one's words, and the sandbox made before it is untouched.
    let before = h.create("chatbot-a", json!({"mem_mib": 1536})).await;
    swap(&h, |s| long_calls(1)(s).replace("mem_mib_max = 2048\n", "mem_mib_max = 1024\n"));
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"mem_mib": 1536}))).await;
    refused_for_mem(&r);
    assert_eq!(h.status_of(&before), "running");

    kill_all(&h, &name).await;
    assert_eq!(open.await.unwrap().status, 200, "the stream ended as its command did");
    until_open(&h, "assistant", 0).await;
}

#[tokio::test]
async fn long_calls_max_goes_up_and_down_with_calls_held() {
    let h = Arc::new(start_with(long_calls(2)).await);
    let name = h.create("assistant", json!({})).await;
    let _a = hold_stream(&h, &name).await;
    let _b = hold_stream(&h, &name).await;
    until_open(&h, "assistant", 2).await;
    let echo = || Some(json!({"command": "echo", "args": ["hi"]}));
    refused_at(&h.call("assistant", "POST", &sb(&name, "/commands"), echo()).await, 2);

    // Up: the room is there at once.
    swap(&h, long_calls(3));
    let _c = hold_stream(&h, &name).await;
    until_open(&h, "assistant", 3).await;
    refused_at(&h.call("assistant", "POST", &sb(&name, "/commands"), echo()).await, 3);

    // Down to 1 with three held: none is cut; the count comes down to 1 as they end.
    swap(&h, long_calls(1));
    refused_at(&h.call("assistant", "POST", &sb(&name, "/commands"), echo()).await, 1);
    until_open(&h, "assistant", 3).await;
    kill_all(&h, &name).await;
    until_open(&h, "assistant", 0).await;
    let one = hold_stream(&h, &name).await;
    until_open(&h, "assistant", 1).await;
    refused_at(&h.call("assistant", "POST", &sb(&name, "/commands"), echo()).await, 1);

    // Up again past what a shrink was owed: the places are the new number exactly.
    swap(&h, long_calls(2));
    let _d = hold_stream(&h, &name).await;
    until_open(&h, "assistant", 2).await;
    refused_at(&h.call("assistant", "POST", &sb(&name, "/commands"), echo()).await, 2);
    kill_all(&h, &name).await;
    assert_eq!(one.await.unwrap().status, 200);
    until_open(&h, "assistant", 0).await;
}

/// An upload whose body is half sent: it holds one of its client's upload places until the rest
/// is written ([`finish`]).
struct Held {
    s: tokio::net::UnixStream,
    rest: Vec<u8>,
}

async fn upload_held(h: &H, name: &str) -> Held {
    let body = targz(&[("f.txt", b"abcd")]);
    let (first, rest) = body.split_at(body.len() / 2);
    let mut s = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    let head = format!(
        "PUT {} HTTP/1.1\r\nhost: broker\r\ncontent-type: application/gzip\r\ncontent-length: {}\r\n\r\n",
        sb(name, "/files"),
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(first).await.unwrap();
    Held { s, rest: rest.to_vec() }
}

/// The rest of a held upload's body, and its answer's status line.
async fn finish(mut held: Held) -> String {
    held.s.write_all(&held.rest).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = held.s.read(&mut buf).await.unwrap();
            assert!(n > 0, "the broker closed the upload");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("the upload's answer");
    String::from_utf8_lossy(&got).lines().next().unwrap().to_string()
}

fn put_files(h: &Arc<H>, name: &str) -> tokio::task::JoinHandle<u16> {
    let (h2, p) = (h.clone(), sb(name, "/files"));
    tokio::spawn(async move { h2.send("assistant", &Req::new("PUT", &p).gzip(targz(&[("g.txt", b"efgh")]))).await.status })
}

/// The agent's `files_put` frames so far: an upload with a place has its body read and sent.
fn sent(h: &H) -> usize {
    h.frames_to("files_put").len()
}

#[tokio::test]
async fn upload_places_go_up_and_down_with_uploads_held() {
    // Three places (the assistant's `workspaces_max`), and a sandbox for each upload: uploads to
    // one sandbox take turns of their own, before any place.
    let h = Arc::new(start_with(workspaces(3)).await);
    let a = h.create("assistant", json!({})).await;
    let b = h.create("assistant", json!({})).await;
    let c = h.create("assistant", json!({})).await;

    // Down to one with two held: neither is cut, and a third waits until both have ended.
    let (ha, hb) = (upload_held(&h, &a).await, upload_held(&h, &b).await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    swap(&h, workspaces(1));
    let base = sent(&h);
    let third = put_files(&h, &c);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!third.is_finished(), "no place for it");
    assert!(finish(ha).await.contains("204"), "a held upload is not cut");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!third.is_finished(), "still one held, and one is the size");
    assert!(finish(hb).await.contains("204"));
    assert_eq!(third.await.unwrap(), 204);
    assert_eq!(sent(&h), base + 3);

    // Up to three with one held: a waiting upload goes at once.
    let ha = upload_held(&h, &a).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = put_files(&h, &b);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "no place for it yet");
    swap(&h, workspaces(3));
    assert_eq!(tokio::time::timeout(Duration::from_secs(10), second).await.expect("it goes").unwrap(), 204);
    assert!(finish(ha).await.contains("204"));
}

/// The bot's budget at its running cap: two sandboxes running.
async fn bot_full(h: &H) -> (String, String) {
    (h.create("chatbot-a", json!({})).await, h.create("chatbot-b", json!({})).await)
}

fn queued_create(h: &Arc<H>, body: Value) -> tokio::task::JoinHandle<Resp> {
    let h2 = h.clone();
    tokio::spawn(async move { h2.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await })
}

#[tokio::test]
async fn a_queued_create_is_judged_by_the_config_in_force_at_its_turn() {
    let h = Arc::new(start().await);
    let _full = bot_full(&h).await;
    // Within the old version's mem_mib_max, waiting for a running place.
    let waiting = queued_create(&h, json!({"mem_mib": 1536, "wait_ms": 20000}));
    h.until("the create to wait", |h| h.app.waiting_calls() == 1).await;
    // Its turn comes with the swap: judged by the new version, which it is over.
    swap(&h, |s| s.replace("mem_mib_max = 2048\n", "mem_mib_max = 1024\n"));
    let r = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("judged at once").unwrap();
    refused_for_mem(&r);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_queued_create_goes_when_a_swap_makes_room() {
    let h = Arc::new(start().await);
    let _full = bot_full(&h).await;
    let waiting = queued_create(&h, json!({"wait_ms": 20000}));
    h.until("the create to wait", |h| h.app.waiting_calls() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished());
    // The bot's budget may run three: the head tries again by the new version, and is admitted.
    swap(&h, |s| s.replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 3\n"));
    let r = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("admitted").unwrap();
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn a_sweep_goes_by_the_new_open_and_idle_times() {
    let h = start().await;
    let open = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let quiet = h.create("chatbot-a", json!({})).await;
    // Under the start's times (open 900 s, idle 600 s), nothing is due at +400 s.
    h.sweep(400).await;
    assert_eq!(h.on_runner(&open).1, vec!["registry.npmjs.org".to_string()]);
    assert_eq!((h.status_of(&open), h.status_of(&quiet)), ("running".into(), "running".into()));

    // A shorter open time: the next pass cuts the network by it.
    let shorter_open = |s: String| s.replace("network_open_secs = 900\nnetwork_warn_secs = 300\n", "network_open_secs = 300\nnetwork_warn_secs = 60\n");
    swap(&h, shorter_open);
    h.sweep(400).await;
    assert_eq!(h.on_runner(&open).1, Vec::<String>::new(), "cut by the new open time");
    assert_eq!(h.status_of(&quiet), "running", "the idle time is as it was");

    // A shorter idle time: the next pass stops both by it.
    swap(&h, |s| shorter_open(s).replace("idle_secs = 600\n", "idle_secs = 300\n"));
    h.sweep(400).await;
    // Stopped, and, being kept by neither, deleted after it.
    for name in [&open, &quiet] {
        assert!(["stopped", "deleted"].contains(&h.status_of(name).as_str()), "{name}");
    }
    let reasons: Vec<Value> = h.notices("chatbot-a").await.iter().map(|n| n["reason"].clone()).collect();
    assert_eq!(reasons, [json!("idle")]);
    let _ = MIN;
}

/// Two versions, each whole, that differ in pairs of related keys: the limits a status shows
/// together, and a client's size limits with the refusal that names one.
fn version(b: bool) -> impl FnOnce(String) -> String {
    move |s| {
        if !b {
            return s;
        }
        s.replace("stream_byte_cap = 4096\nupload_max_bytes = 65536\n", "stream_byte_cap = 8192\nupload_max_bytes = 131072\n")
            .replace("mem_mib_max = 2048\ndisk_mib_max = 8192\n", "mem_mib_max = 1024\ndisk_mib_max = 4096\n")
    }
}

/// Which version a status's caps are of, or a panic for one that mixes them.
fn version_of_status(caps: &Value) -> bool {
    let got = (caps["stream_byte_cap"].as_u64(), caps["upload_max_bytes"].as_u64(), caps["mem_mib_max"].as_i64(), caps["disk_mib_max"].as_i64());
    match got {
        (Some(4096), Some(65536), Some(2048), Some(8192)) => false,
        (Some(8192), Some(131072), Some(1024), Some(4096)) => true,
        _ => panic!("a status mixing two versions: {got:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_mixes_two_versions_swapped_under_it() {
    let h = Arc::new(start().await);
    let configs: Vec<_> = [false, true]
        .into_iter()
        .map(|b| hostsided::config::Config::parse(&version(b)(std::fs::read_to_string(&h.config).unwrap())).unwrap())
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let swapper = {
        let (h, stop, swaps) = (h.clone(), stop.clone(), swaps.clone());
        tokio::spawn(async move {
            let mut b = false;
            while !stop.load(Ordering::SeqCst) {
                b = !b;
                h.app.put_in_force_for_tests(configs[b as usize].clone());
                swaps.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_micros(300)).await;
            }
        })
    };
    let seen = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let mut callers = vec![];
    for _ in 0..3 {
        let (h, stop, seen) = (h.clone(), stop.clone(), seen.clone());
        callers.push(tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let r = h.call("chatbot-a", "GET", "/v1/status", None).await;
                assert_eq!(r.status, 200);
                seen[version_of_status(&r.json()["caps"]) as usize].fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    // A create within the first version's mem_mib_max and over the second's: made, or refused in
    // the second's words alone, and deleted again.
    let creates = {
        let (h, stop) = (h.clone(), stop.clone());
        tokio::spawn(async move {
            let (mut made, mut refused) = (0, 0);
            while !stop.load(Ordering::SeqCst) {
                let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"mem_mib": 1536, "disk_mib": 6000}))).await;
                match r.status {
                    201 => {
                        made += 1;
                        assert_eq!(r.json()["mem_mib"], 1536);
                        let name = r.json()["name"].as_str().unwrap().to_string();
                        assert_eq!(h.call("chatbot-a", "DELETE", &sb(&name, ""), None).await.status, 204);
                    }
                    403 => {
                        refused += 1;
                        let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
                        assert!(msg.contains("mem_mib_max (1024)") || msg.contains("disk_mib_max (4096)"), "{msg}");
                    }
                    s => panic!("{s}: {}", String::from_utf8_lossy(&r.body)),
                }
            }
            (made, refused)
        })
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    stop.store(true, Ordering::SeqCst);
    for c in callers {
        c.await.unwrap();
    }
    let (made, refused) = creates.await.unwrap();
    swapper.await.unwrap();
    let (a, b) = (seen[0].load(Ordering::SeqCst), seen[1].load(Ordering::SeqCst));
    assert!(swaps.load(Ordering::SeqCst) > 100, "swapped often");
    assert!(a > 0 && b > 0, "both versions answered: {a} {b}");
    assert!(made + refused > 0, "{made} {refused}");
}

// --- Swaps at the exact points that order a decision (the tests' gates and a held turn) -------

/// A metric's value, 0 when it has no line.
async fn metric(h: &H, line: &str) -> i64 {
    let m = h.metrics().await;
    m.lines().find_map(|l| l.strip_prefix(line).and_then(|v| v.trim().parse().ok())).unwrap_or(0)
}

fn count(h: &H, sql: &str) -> i64 {
    h.sql(sql)
}

/// A gate, set; and a wait for the call to reach it.
fn gate() -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()))
}

async fn reached(n: &tokio::sync::Notify) {
    tokio::time::timeout(Duration::from_secs(10), n.notified()).await.expect("the gate reached");
}

fn spawn_call(h: &Arc<H>, client: &'static str, method: &'static str, path: String, body: Option<Value>) -> tokio::task::JoinHandle<Resp> {
    let h = h.clone();
    tokio::spawn(async move { h.call(client, method, &path, body).await })
}

fn id_of(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT id FROM sandboxes WHERE name = '{name}'"))
}

const CREATES: &str = "hostside_create_seconds_count{client=\"chatbot-a\"}";
const QUOTA: &str = "hostside_refusals_total{client=\"chatbot-a\",code=\"broker_quota\"}";

#[tokio::test]
async fn a_create_caught_by_a_swap_before_its_guard_is_made_once_by_the_new_version() {
    let h = Arc::new(start().await);
    let rows = count(&h, "SELECT count(*) FROM sandboxes");
    let (at, go) = gate();
    h.app.gate_before_admission(at.clone(), go.clone());
    let create = spawn_call(&h, "chatbot-a", "POST", "/v1/sandboxes".into(), Some(json!({})));
    reached(&at).await;
    // Judged so far by a version whose default memory is the base's (512); the new one's is 768.
    swap(&h, client_key("chatbot-a", "mem_mib_default", "768"));
    go.notify_one();
    let r = create.await.unwrap();
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["mem_mib"], 768, "made by the version in force at its guard");
    let name = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(count(&h, "SELECT count(*) FROM sandboxes"), rows + 1, "one row");
    assert_eq!(count(&h, &format!("SELECT count(*) FROM audit WHERE kind = 'create' AND sandbox = '{name}'")), 1);
    assert_eq!(metric(&h, CREATES).await, 1);
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), 1, "one guest asked for");
    until_open(&h, "chatbot-a", 0).await;
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_create_caught_by_a_swap_before_its_guard_is_refused_in_the_new_words() {
    let h = Arc::new(start().await);
    let rows = count(&h, "SELECT count(*) FROM sandboxes");
    let (at, go) = gate();
    h.app.gate_before_admission(at.clone(), go.clone());
    // Within the old version's mem_mib_max; waiting, so that a queue place is at stake too.
    let create = spawn_call(&h, "chatbot-a", "POST", "/v1/sandboxes".into(), Some(json!({"mem_mib": 1536, "wait_ms": 5000})));
    reached(&at).await;
    swap(&h, |s| s.replace("mem_mib_max = 2048\n", "mem_mib_max = 1024\n"));
    go.notify_one();
    refused_for_mem(&create.await.unwrap());
    assert_eq!(count(&h, "SELECT count(*) FROM sandboxes"), rows, "no row, not even a failed one");
    assert_eq!(metric(&h, QUOTA).await, 1, "refused once");
    assert_eq!(metric(&h, CREATES).await, 0);
    assert!(h.reqs_to("POST", "/v1/vms").is_empty());
    assert_eq!(h.app.waiting_calls(), 0);
    until_open(&h, "chatbot-a", 0).await;
}

/// A kept sandbox of chatbot-a's, stopped, booted for `timeout_ms`.
async fn stopped_kept(h: &H) -> String {
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 600000})).await;
    h.stop("chatbot-a", &name).await;
    name
}

fn lifetime(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT expires_ms - started_ms FROM sandboxes WHERE name = '{name}'"))
}

#[tokio::test]
async fn a_resume_caught_by_a_swap_before_its_guard_boots_by_the_new_version() {
    let h = Arc::new(start().await);
    let name = stopped_kept(&h).await;
    let boots = h.reqs_to("POST", "/start").len();
    let (at, go) = gate();
    h.app.gate_before_admission(at.clone(), go.clone());
    let resume = spawn_call(&h, "chatbot-a", "POST", sb(&name, "/resume"), Some(json!({})));
    reached(&at).await;
    swap(&h, |s| s.replacen("timeout_max_ms = 600000\n", "timeout_max_ms = 120000\n", 1));
    go.notify_one();
    let r = resume.await.unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(lifetime(&h, &name), 120000, "cut to the new version's timeout_max_ms");
    assert_eq!(h.reqs_to("POST", "/start").len(), boots + 1, "booted once");
    assert_eq!(count(&h, &format!("SELECT count(*) FROM audit WHERE kind = 'resume' AND sandbox = '{name}'")), 1);
    until_open(&h, "chatbot-a", 0).await;
}

#[tokio::test]
async fn a_resume_caught_by_a_swap_before_its_guard_is_refused_in_the_new_words() {
    let h = Arc::new(start().await);
    let name = stopped_kept(&h).await;
    let other = h.create("chatbot-b", json!({})).await;
    let boots = h.reqs_to("POST", "/start").len();
    let (at, go) = gate();
    h.app.gate_before_admission(at.clone(), go.clone());
    let resume = spawn_call(&h, "chatbot-a", "POST", sb(&name, "/resume"), Some(json!({})));
    reached(&at).await;
    // The bot's budget may run one, and chatbot-b's sandbox runs.
    swap(&h, |s| s.replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 1\n"));
    go.notify_one();
    let r = resume.await.unwrap();
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["cap"], "running");
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("the cap is 1"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(metric(&h, QUOTA).await, 1, "refused once");
    assert_eq!(h.reqs_to("POST", "/start").len(), boots, "nothing booted");
    assert_eq!(h.status_of(&name), "stopped");
    // No place left behind: with chatbot-b's stopped, it resumes.
    h.stop("chatbot-b", &other).await;
    assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await.status, 200);
}

#[tokio::test]
async fn a_sweep_caught_by_a_swap_before_a_lock_leaves_that_sandbox_to_the_next_pass() {
    let h = Arc::new(start_with(|s| s.replace("idle_secs = 600\n", "idle_secs = 300\n")).await);
    let name = h.create("chatbot-a", json!({})).await;
    let (at, go) = gate();
    h.app.gate_sweep_hold(at.clone(), go.clone());
    let app = h.app.clone();
    // Idle at +400 by the pass's version (300 s).
    let pass = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now() + 400).await });
    reached(&at).await;
    swap(&h, |s| s.replace("idle_secs = 300\n", "idle_secs = 600\n"));
    go.notify_one();
    pass.await.unwrap();
    assert_eq!(h.status_of(&name), "running", "untouched by the pass its version left");
    h.sweep(400).await;
    assert_eq!(h.status_of(&name), "running", "the next pass goes by the new 600 s");
    h.sweep(700).await;
    assert!(["stopped", "deleted"].contains(&h.status_of(&name).as_str()));
}

/// A call on `name` that waits for its turn, held by the test, while `tweak` is swapped in.
async fn judged_after_turn(h: &Arc<H>, name: &str, client: &'static str, method: &'static str, path: String, body: Value, tweak: impl FnOnce(String) -> String) -> Resp {
    let turn = h.app.turn_for_tests(id_of(h, name)).await;
    let call = spawn_call(h, client, method, path, Some(body));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!call.is_finished(), "waiting for the turn");
    swap(h, tweak);
    drop(turn);
    call.await.unwrap()
}

#[tokio::test]
async fn a_profile_change_waiting_for_its_turn_is_judged_by_the_new_version() {
    let h = Arc::new(start().await);
    let name = h.create("chatbot-a", json!({})).await;
    let r = judged_after_turn(&h, &name, "chatbot-a", "PUT", sb(&name, "/profile"), json!({"profile": "deps-npm"}), |s| {
        s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "profiles = [\"github\", \"deps-rust\", \"deps-py\"]\n", 1)
    })
    .await;
    assert!(r.status >= 400, "{} {}", r.status, String::from_utf8_lossy(&r.body));
    assert!(h.on_runner(&name).1.is_empty(), "nothing opened");
}

fn bot_grants(both: bool) -> impl FnOnce(String) -> String {
    move |s| {
        let docs = if both { "[clients.chatbot-a.grants.\"docs.search\"]\negress = false\n" } else { "" };
        format!("{s}\n[clients.chatbot-a.grants.\"gh.read\"]\nscope = {{ repos = [\"org/bot\"] }}\n{docs}")
    }
}

#[tokio::test]
async fn a_grant_change_waiting_for_its_turn_is_judged_by_the_new_version() {
    let h = Arc::new(start_with(bot_grants(true)).await);
    let name = h.create("chatbot-a", json!({"grants": ["gh.read", "docs.search"]})).await;
    let r = judged_after_turn(&h, &name, "chatbot-a", "PUT", sb(&name, "/grants"), json!({"grants": ["docs.search"]}), |s| {
        s.replace("[clients.chatbot-a.grants.\"docs.search\"]\negress = false\n", "")
    })
    .await;
    // A narrowing the old version takes; the new one has no docs.search to keep.
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("\"docs.search\" is not configured"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")), r#"["docs.search","gh.read"]"#, "unchanged");
}

#[tokio::test]
async fn an_extend_waiting_for_its_turn_is_clamped_by_the_new_version() {
    let h = Arc::new(start().await);
    let name = h.create("chatbot-a", json!({"timeout_ms": 300000})).await;
    let before: i64 = h.sql(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'"));
    let r = judged_after_turn(&h, &name, "chatbot-a", "POST", sb(&name, "/extend"), json!({"ms": 50000}), |s| {
        s.replacen("extend_max_ms = 60000\n", "extend_max_ms = 10000\n", 1)
    })
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let after: i64 = h.sql(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(after - before, 10000, "the new extend_max_ms");
}

#[tokio::test]
async fn an_environment_put_waiting_for_its_turn_is_judged_by_the_new_version() {
    let h = Arc::new(start_with(client_key("chatbot-a", "environments_max", "2")).await);
    let name = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    h.stop("chatbot-a", &name).await;
    let r = judged_after_turn(&h, &name, "chatbot-a", "PUT", "/v1/environments/e1".into(), json!({"source": {"sandbox": name}}), client_key("chatbot-a", "environments_max", "0")).await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["cap"], "environments");
    assert_eq!(count(&h, "SELECT count(*) FROM environments"), 0);
}

#[tokio::test]
async fn a_swap_wakes_the_grant_timer() {
    let h = Arc::new(start().await);
    let name = h.create("chatbot-a", json!({})).await;
    let r = h.call("chatbot-a", "PUT", &sb(&name, "/network/grants/lookup"), Some(json!({"profile": "github", "until": "withdrawn"}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.on_runner(&name).1, vec!["github.com".to_string()]);
    // Let the timer settle into its wait (a minute, with nothing due).
    tokio::time::sleep(Duration::from_millis(300)).await;
    // github is no longer chatbot-a's: the grant is over by the new version, now.
    swap(&h, |s| s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "profiles = [\"deps-npm\", \"deps-rust\", \"deps-py\"]\n", 1));
    h.until("the grant ended by the timer", |h| h.sql::<Option<String>>(&format!("SELECT net_grants FROM sandboxes WHERE name = '{name}'")).is_none_or(|t| !t.contains("lookup"))).await;
    assert!(h.on_runner(&name).1.is_empty());
}
