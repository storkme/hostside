//! A command that runs as a plain exec (an attached one started while eight detached ones run,
//! or any in a sandbox whose workspace is not `rw`) can be waited on and killed by its id like
//! every other (HS-269). The guest's agent has no id for it: its stream's connection is its life.
//!
//! The waits are shortened for every test of this file (never set back: the tests share the
//! process).

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn short() {
    hostsided::agent::shorten_waits_for_tests(1500);
}

/// Eight detached commands, so that the next attached one is a plain exec.
async fn fill(h: &H, name: &str) {
    for _ in 0..8 {
        let body = json!({"command": "sleep", "args": ["infinity"], "detach": true});
        let r = h.call("assistant", "POST", &sb(name, "/commands"), Some(body)).await;
        assert_eq!(r.status, 200, "{}", r.json());
    }
}

/// An attached command that runs until it is killed, its stream read to its end; and its id.
async fn plain(h: &Arc<H>, name: &str) -> (String, JoinHandle<Resp>) {
    let execs = h.frames_to("exec").len();
    let (h2, p) = (h.clone(), sb(name, "/commands"));
    let body = json!({"command": "sleep", "args": ["infinity"]});
    let stream = tokio::spawn(async move { h2.call("assistant", "POST", &p, Some(body)).await });
    h.until("the exec", |h| h.frames_to("exec").len() > execs).await;
    let sent = h.frames_to("exec").pop().unwrap().body;
    assert!(sent.get("id").is_none_or(Value::is_null), "not a plain exec: {sent}");
    (h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1"), stream)
}

async fn get(h: &H, name: &str, cid: &str, q: &str) -> Value {
    h.call("assistant", "GET", &sb(name, &format!("/commands/{cid}{q}")), None).await.json()
}

async fn kill(h: &H, name: &str, cid: &str, signal: i64) {
    let r = h.call("assistant", "POST", &sb(name, &format!("/commands/{cid}/kill")), Some(json!({"signal": signal}))).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
}

async fn ended(stream: JoinHandle<Resp>) -> Resp {
    tokio::time::timeout(Duration::from_secs(10), stream).await.expect("the stream did not end").unwrap()
}

#[tokio::test]
async fn a_ninth_command_is_waited_on_and_killed_by_its_id() {
    short();
    let h = Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    fill(&h, &name).await;
    let (cid, stream) = plain(&h, &name).await;
    // A wait that runs out says that it runs: nothing has ended it.
    let c = get(&h, &name, &cid, "?wait=1").await;
    assert_eq!(c["status"], "running", "a wait on a running command: {c}");
    // One to its end hears the end the kill brings.
    let (h2, n2, c2) = (h.clone(), name.clone(), cid.clone());
    let waiting = tokio::spawn(async move { get(&h2, &n2, &c2, "?wait=true").await });
    kill(&h, &name, &cid, 15).await;
    let c = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("the wait did not end").unwrap();
    assert_eq!((c["status"].as_str(), c["signal"].as_str(), c["exit_code"].as_i64()), (Some("finished"), Some("SIGTERM"), Some(143)), "{c}");
    let r = ended(stream).await;
    assert_eq!(r.lines().last().unwrap()["exit_code"], 143, "{:?}", r.lines());
    // The eight run on, and a kill of a command that has ended is still 204.
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'running'"), 8);
    kill(&h, &name, &cid, 15).await;
}

#[tokio::test]
async fn a_command_on_a_workspace_that_is_not_writable_is_killed_by_its_id() {
    short();
    let h = Arc::new(start().await);
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    for (signal, word, code) in [(15, "SIGTERM", 143), (9, "SIGKILL", 137)] {
        let (cid, stream) = plain(&h, &name).await;
        kill(&h, &name, &cid, signal).await;
        let r = ended(stream).await;
        assert_eq!(r.lines().last().unwrap()["exit_code"], code, "{:?}", r.lines());
        let c = get(&h, &name, &cid, "").await;
        assert_eq!((c["status"].as_str(), c["signal"].as_str()), (Some("finished"), Some(word)), "{c}");
    }
}

/// A guest that takes the SIGKILL and says no end: the command is `lost` after the broker's own
/// wait, and its stream ends, so its connection goes and the command with it.
#[tokio::test]
async fn a_plain_command_that_does_not_end_after_a_sigkill_is_lost() {
    short();
    let h = Arc::new(start().await);
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    let (cid, stream) = plain(&h, &name).await;
    h.fake.lock().unwrap().kill_ignored = true;
    kill(&h, &name, &cid, 9).await;
    let c = tokio::time::timeout(Duration::from_secs(10), get(&h, &name, &cid, "?wait=true")).await.expect("the wait did not end");
    assert_eq!(c["status"], "lost", "{c}");
    let r = ended(stream).await;
    assert!(r.lines().last().unwrap().get("error").is_some(), "{:?}", r.lines());
}

/// `hostsided ps` and a second broker see a plain command as they did: attached, and lost with
/// the broker that held its connection.
#[tokio::test]
async fn a_plain_command_is_recorded_as_one() {
    short();
    let h = Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    fill(&h, &name).await;
    let (cid, stream) = plain(&h, &name).await;
    assert_eq!(h.sql::<String>(&format!("SELECT kind FROM commands WHERE id = '{cid}'")), "plain");
    kill(&h, &name, &cid, 9).await;
    ended(stream).await;
}

/// A client that does not read its stream holds neither its owner's kill nor its timeout's: the
/// command ends whether the stream is read or not.
#[tokio::test]
async fn a_plain_command_whose_client_does_not_read_is_killed() {
    unread(None).await;
}

#[tokio::test]
async fn a_plain_command_whose_client_does_not_read_is_killed_at_its_timeout() {
    unread(Some(4000)).await;
}

async fn unread(timeout_ms: Option<u64>) {
    use tokio::io::AsyncWriteExt;
    short();
    // No cap in the way: past it the broker reads on by itself and sends nothing.
    let h = start_with(|c| c.replace("stream_byte_cap = 4096", "stream_byte_cap = 67108864")).await;
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    let mut s = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    let body = match timeout_ms {
        None => json!({"command": "flood"}),
        Some(ms) => json!({"command": "flood", "timeout_ms": ms}),
    }
    .to_string();
    let head = format!("POST {} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", sb(&name, "/commands"), body.len());
    s.write_all(format!("{head}{body}").as_bytes()).await.unwrap();
    h.until("its first output", |h| !h.frames_from("stdout").is_empty()).await;
    // Until what lies between the guest and the client is full: no more frames come.
    let mut seen = 0;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let n = h.frames_from("stdout").len();
        if n == seen {
            break;
        }
        seen = n;
    }
    let sent: usize = h.frames_from("stdout").iter().filter_map(|f| f.len).sum();
    assert!(sent < 8 << 20, "all of it was taken: the stream is not held");
    assert_eq!(h.sql::<String>("SELECT status FROM commands"), "running");
    if timeout_ms.is_none() {
        kill(&h, &name, "c-1", 9).await;
    }
    h.until("the kill at the agent", |h| h.frames_to("kill").len() == 1).await;
    let c = tokio::time::timeout(Duration::from_secs(10), get(&h, &name, "c-1", "?wait=true")).await.expect("the wait did not end");
    assert_eq!(c["status"], "lost", "its exit was not read: {c}");
    assert_eq!(c["timed_out"], timeout_ms.is_some(), "{c}");
    drop(s);
}

/// A wait on a command the agent does not have (its start under way, say) writes no end: that is
/// its watcher's or its stream's to say.
#[tokio::test]
async fn a_wait_on_a_command_the_agent_does_not_have_does_not_end_it() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.sql_exec(
        "INSERT INTO commands (id, sandbox, session, created, status, started_ms, kind)
         SELECT 'c-90', id, session_id, 0, 'running', 0, 'attached' FROM sandboxes",
        [],
    );
    let asked = std::time::Instant::now();
    let c = get(&h, &name, "c-90", "?wait=1").await;
    assert_eq!(c["status"], "running", "{c}");
    assert!(asked.elapsed() >= Duration::from_millis(900), "the wait ended before its time");
}

/// A kill that comes while the command is being started waits for the start, and is then sent.
#[tokio::test]
async fn a_kill_during_the_start_reaches_the_command() {
    short();
    let h = Arc::new(start().await);
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().frame_delay.push(("exec".into(), 600));
    let before = h.frames_from("started").len();
    let (cid, stream) = plain(&h, &name).await;
    assert_eq!(h.frames_from("started").len(), before, "started already: the test shows nothing");
    kill(&h, &name, &cid, 15).await;
    let r = ended(stream).await;
    assert_eq!(r.lines().last().unwrap()["exit_code"], 143, "{:?}", r.lines());
}
