//! Long calls (2026-11-14, the egress fence's review, M1; re-scoped when the broker moved onto the runner):
//! a client may hold `long_calls_max` calls open at once (an attached
//! command's stream, a `wait=true` or `wait=<s>` status while it waits, a logs
//! stream, a file read). One more is refused at once, never queued; another
//! client's calls, its own short calls and the broker's own (watchers,
//! timeouts, the sweep) are not counted; a call that ends frees its slot, and
//! so does a client that hangs up, at once. The fake's `slow_ms` keeps a
//! command's stream open, its `frame_delay` holds an agent's answer, a `yes`
//! and a `sleep infinity` run until they are killed, and a numbered `sleep`
//! runs for a while. Nothing below is true only on a fast machine: what must
//! still be open when it is asserted on is ended by the test, not by a clock.

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const MIN: i64 = 60;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// The assistant and both bots at `n` long calls each.
fn capped(n: usize) -> impl FnOnce(String) -> String {
    move |s| {
        s.replace(
            "extend_max_ms = 600000\n",
            &format!("extend_max_ms = 600000\nlong_calls_max = {n}\n"),
        )
        .replace(
            "extend_max_ms = 60000\n",
            &format!("extend_max_ms = 60000\nlong_calls_max = {n}\n"),
        )
    }
}

fn detached() -> Option<Value> {
    Some(json!({"command": "sleep", "args": ["infinity"], "detach": true}))
}

fn attached() -> Option<Value> {
    Some(json!({"command": "echo", "args": ["hi"]}))
}

/// An attached command whose stream stays open until the command is killed.
fn attached_until_killed() -> Option<Value> {
    Some(json!({"command": "yes"}))
}

fn refused_for_long_calls(r: &Resp, client: &str) {
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.code(), "broker_quota");
    assert_eq!(r.json()["error"]["cap"], "long_calls");
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(
        msg.starts_with(&format!("{client} is at its long_calls_max")),
        "{msg}"
    );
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

#[tokio::test]
async fn a_client_at_its_cap_is_refused_and_nothing_else_is() {
    let h = Arc::new(start_with(capped(2)).await);
    let mine = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let theirs = h.create("chatbot-a", json!({})).await;
    // Two detached commands, each watched by the broker: watchers take no
    // slot, so the assistant's two are free.
    for _ in 0..2 {
        let r = h
            .call("assistant", "POST", &sb(&mine, "/commands"), detached())
            .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
    until_open(&h, "assistant", 0).await;
    h.until("each to be watched", |h| h.frames_to("wait").len() == 2).await;

    // Two attached streams, each of a command that runs until it is killed,
    // fill the cap; the slot is taken before the agent is asked. (Each is
    // watched too: every command is the agent's to keep.) They are held open
    // through everything below, the sweep included, and ended by the test.
    let execs = h.frames_to("exec").len();
    let mut streams = vec![];
    for _ in 0..2 {
        let (h2, p) = (h.clone(), sb(&mine, "/commands"));
        streams.push(tokio::spawn(async move { h2.call("assistant", "POST", &p, attached_until_killed()).await }));
    }
    h.until("both commands at the agent", |h| h.frames_to("exec").len() >= execs + 2).await;
    until_open(&h, "assistant", 2).await;
    h.until("all four to be watched", |h| h.frames_to("wait").len() == 4).await;
    let held = h.sql::<String>("SELECT group_concat(id, ' ') FROM (SELECT id FROM commands ORDER BY rowid DESC LIMIT 2)");

    // A third long call of any kind is refused, and the agent is never asked.
    let started = h.frames_to("exec").len();
    let r = h.call("assistant", "POST", &sb(&mine, "/commands"), attached()).await;
    refused_for_long_calls(&r, "assistant");
    let cid = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    let path = sb(&mine, &format!("/commands/{cid}"));
    let r = h
        .call("assistant", "GET", &format!("{path}?wait=true"), None)
        .await;
    refused_for_long_calls(&r, "assistant");
    let r = h.call("assistant", "GET", &format!("{path}/logs"), None).await;
    refused_for_long_calls(&r, "assistant");
    let r = h.call("assistant", "GET", &sb(&mine, "/files?path=x"), None).await;
    refused_for_long_calls(&r, "assistant");
    assert_eq!(h.frames_to("exec").len(), started, "nothing started");
    assert!(h.frames_to("wait").len() == 4 && h.frames_to("attach").is_empty());

    // Its short calls still go: a status without waiting, the sandbox itself.
    assert_eq!(h.call("assistant", "GET", &path, None).await.status, 200);
    assert_eq!(
        h.call("assistant", "GET", &sb(&mine, ""), None).await.status,
        200
    );

    // Another client's long calls are its own.
    let r = h
        .call("chatbot-a", "POST", &sb(&theirs, "/commands"), attached())
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    // The broker's own calls are never counted: with the assistant at its cap it
    // lists, and it cuts its open network (15 minutes) through the runner.
    let lists = h.reqs_to("GET", "/v1/vms").len();
    h.sweep(16 * MIN).await;
    assert!(h.reqs_to("GET", "/v1/vms").len() > lists);
    assert_eq!(
        h.on_runner(&mine).1,
        Vec::<String>::new(),
        "the network cut went through"
    );
    // All of that with its two streams open: the sweep was not counted, and
    // a sandbox with commands running was not idle.
    until_open(&h, "assistant", 2).await;
    assert_eq!(h.status_of(&mine), "running");

    // The streams end (a kill is a short call: it is still at its cap),
    // their slots come back, and so do long calls.
    for id in held.split(' ') {
        let r = h.call("assistant", "POST", &sb(&mine, &format!("/commands/{id}/kill")), None).await;
        assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    }
    for s in streams {
        assert_eq!(s.await.unwrap().status, 200);
    }
    until_open(&h, "assistant", 0).await;
    let r = h
        .call("assistant", "POST", &sb(&mine, "/commands"), attached())
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

#[test]
fn long_calls_max_is_checked_at_load() {
    let parse = |n: Option<usize>| {
        let mut text = base_config("/tmp/sbx-unused/api.sock", "/tmp/sbx-unused", 1000);
        if let Some(n) = n {
            text = capped(n)(text);
        }
        hostsided::config::Config::parse(&text)
    };
    let cfg = parse(None).unwrap();
    assert!(
        cfg.clients.values().all(|a| a.long_calls_max == 24),
        "the default"
    );
    assert_eq!(parse(Some(64)).unwrap().clients["assistant"].long_calls_max, 64);
    for bad in [0, 65] {
        let e = parse(Some(bad)).unwrap_err();
        assert!(e.contains("long_calls_max must be 1..=64"), "{bad}: {e}");
    }
}

// --- Holding, and hanging up (2026-11-14, the fence's second review: N1, N3) --
//
// The clients below are raw sockets the test holds, so that it decides when
// one hangs up: drop the socket, and the broker sees the connection close.

/// A request to the assistant's socket, written and left open.
async fn held(h: &H, method: &str, path: &str, body: &str) -> tokio::net::UnixStream {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::UnixStream::connect(h.sock("assistant"))
        .await
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nhost: broker\r\ncontent-length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        req += "content-type: application/json\r\n";
    }
    req += &format!("\r\n{body}");
    s.write_all(req.as_bytes()).await.unwrap();
    s
}

/// Like `until_open`, but it must happen within `ms`: a slot that comes back
/// only when the agent finally answers is too late.
async fn open_within(h: &H, client: &str, n: usize, ms: u64) {
    let want = format!("hostside_long_calls{{client=\"{client}\"}} {n}\n");
    let until = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < until {
        if h.metrics().await.contains(&want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not {want:?} within {ms} ms\n{}", h.metrics().await);
}

/// A sandbox with one finished attached command, whose id the waits and the
/// logs below read, and a file to read.
async fn with_a_command(h: &H) -> (String, String) {
    let name = h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), attached())
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let cid = h.sql::<String>("SELECT id FROM commands ORDER BY rowid LIMIT 1");
    // A running one too, for a wait that waits.
    h.fake.lock().unwrap().programs.insert(
        "sleep".into(),
        Program::Sleep { ms: 60_000, stdout: b"detached\n".to_vec(), exit: 0 },
    );
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), detached())
        .await;
    assert_eq!(r.status, 200);
    let running = r.json()["id"].as_str().unwrap().to_string();
    (name, format!("{cid} {running}"))
}

/// Two long calls of one kind, held open by the fake, fill the assistant's two slots:
/// a third long call is refused. Then both clients hang up, and the slots are
/// back at once, long before the agent would have answered.
async fn two_held_then_hung_up(_kind: &str, path: impl Fn(&str, &str, &str) -> String, knob: impl FnOnce(&FakeRef)) {
    let h = start_with(capped(2)).await;
    let (name, ids) = with_a_command(&h).await;
    let (cid, running) = ids.split_once(' ').unwrap();
    knob(&h.fake);
    let before = h.reqs().len() + h.frames().len();
    let a = held(&h, "GET", &path(&name, cid, running), "").await;
    let b = held(&h, "GET", &path(&name, cid, running), "").await;
    h.until("both calls at the client", |h| {
        h.reqs().len() + h.frames().len() >= before + 2
    })
    .await;
    // One call alone can be two of those (its `open` and its frame): the
    // refusal below is certain only once both calls hold their slots, which
    // each takes before it asks the agent.
    until_open(&h, "assistant", 2).await;

    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), attached())
        .await;
    refused_for_long_calls(&r, "assistant");
    until_open(&h, "assistant", 2).await;

    drop((a, b));
    open_within(&h, "assistant", 0, 3000).await;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), attached())
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn a_wait_holds_its_slot_and_a_hang_up_frees_it() {
    // A wait on the running command (a 60 s sleep) is held until it ends.
    two_held_then_hung_up("wait", |name, _, running| {
        sb(name, &format!("/commands/{running}?wait=true"))
    }, |_| {})
    .await;
}

#[tokio::test]
async fn a_file_read_holds_its_slot_and_a_hang_up_frees_it() {
    two_held_then_hung_up("files_get", |name, _, _| sb(name, "/files?path=/vercel/x"), |f| {
        f.lock().unwrap().frame_delay.push(("files_get".into(), 30_000));
    })
    .await;
}

#[tokio::test]
async fn logs_held_before_or_during_the_stream_free_their_slot_on_a_hang_up() {
    two_held_then_hung_up("attach", |name, cid, _| sb(name, &format!("/commands/{cid}/logs")), |f| {
        f.lock().unwrap().frame_delay.push(("attach".into(), 30_000));
    })
    .await;

    // During the stream: the agent has answered and streams slowly (a
    // command that writes a line, then 5 s later another). The client takes
    // the headers and hangs up; the slot is back long before the stream ends.
    let h = start_with(capped(2)).await;
    let (name, _) = with_a_command(&h).await;
    h.fake.lock().unwrap().slow_ms = 5000;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "e2e", "detach": true})))
        .await;
    let cid = r.json()["id"].as_str().unwrap().to_string();
    let mut s = held(&h, "GET", &sb(&name, &format!("/commands/{cid}/logs")), "").await;
    let mut first = [0u8; 64];
    use tokio::io::AsyncReadExt;
    let n = s.read(&mut first).await.unwrap();
    assert!(
        first[..n].starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&first[..n])
    );
    until_open(&h, "assistant", 1).await;
    drop(s);
    open_within(&h, "assistant", 0, 3000).await;
}

/// A client that hangs up on an attached command frees its slot at once, and
/// the command runs on to its end (every command is the agent's to
/// keep, and its watcher records the exit: SPEC.md, *Long calls*).
#[tokio::test]
async fn a_command_runs_on_after_its_client_hangs_up() {
    let h = start_with(capped(2)).await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert(
        "sleep".into(),
        Program::Sleep { ms: 1500, stdout: b"detached\n".to_vec(), exit: 7 },
    );
    let body = json!({"command": "sleep", "args": ["1"]}).to_string();
    // The sandbox's own start sent an exec already.
    let before = h.frames_to("exec").len();
    let s = held(&h, "POST", &sb(&name, "/commands"), &body).await;
    h.until("the command at the agent", |h| h.frames_to("exec").len() > before)
        .await;
    drop(s);
    // Freed at once, with the client.
    open_within(&h, "assistant", 0, 3000).await;
    // The command runs on, and its end is recorded by its watcher.
    h.until("the command to end", |h| {
        h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE status = 'finished' AND exit_code = 7") == 1
    })
    .await;
    let ev = h.sql::<i64>("SELECT count(*) FROM events WHERE op = 'cmd'");
    assert_eq!(ev, 1, "the stream's end was recorded");
    let r = h.call("assistant", "GET", &sb(&name, "/commands"), None).await;
    assert_eq!(r.json()["commands"][0]["status"], "finished");
}

/// A network read the runner answers is a long call (HS-59): refused at the cap like the
/// rest, its slot back when it ends. One answered from the row (a deleted sandbox's) asks
/// nothing that waits, and takes none.
#[tokio::test]
async fn a_network_read_takes_a_slot_when_it_asks_the_runner() {
    let h = start_with(capped(1)).await;
    let (name, ids) = with_a_command(&h).await;
    let (_, running) = ids.split_once(' ').unwrap();
    let gone = h.create("assistant", json!({})).await;
    assert_eq!(h.call("assistant", "DELETE", &sb(&gone, ""), None).await.status, 204);
    let network = |n: &str| sb(n, "/network");
    let r = h.call("assistant", "GET", &network(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    open_within(&h, "assistant", 0, 3000).await;
    let wait = held(&h, "GET", &sb(&name, &format!("/commands/{running}?wait=true")), "").await;
    until_open(&h, "assistant", 1).await;
    let r = h.call("assistant", "GET", &network(&name), None).await;
    refused_for_long_calls(&r, "assistant");
    let r = h.call("assistant", "GET", &network(&gone), None).await;
    assert_eq!(r.status, 200, "from the row: {}", String::from_utf8_lossy(&r.body));
    drop(wait);
    open_within(&h, "assistant", 0, 3000).await;
    let r = h.call("assistant", "GET", &network(&name), None).await;
    assert_eq!(r.status, 200);
}
