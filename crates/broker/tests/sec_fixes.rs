//! Regression tests of the 12-20 security review's second round: the sweep and a create in
//! flight (HS-224) and the sweep's re-reading of a guest before `gone`, `ended` or a stray's
//! stop (SEC-STATE-01); a command whose body arrives late under a stop or a resume (HS-241,
//! SEC-STATE-01); a control stop of a guest that halted before the sweep (HS-97,
//! SEC-STATE-03); the audit's last bound (HS-212, SEC-LOG-02); the capability gateway's port
//! (H-13), the agent's own directory (SEC-BOUND-02), a secret in a git URL (HS-225) and a
//! profile switch under an upload (SEC-NET-07); a file read that breaks (SEC-BOUND-03); the
//! error types' `Debug` lines (HS-227, SEC-LOG-01); and a command's timer (SEC-QUOTA-02).

mod common;
use common::*;
use hostsided::audit;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ctl(rest: &str) -> String {
    format!("/control/v1/sandboxes{rest}")
}

const SLACK: i64 = 30;

/// The audit rows of a kind: each row's sandbox and details.
fn audit_of(h: &H, kind: &str) -> Vec<(Option<String>, Value)> {
    let db = h.db();
    let mut st = db.prepare("SELECT sandbox, details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| {
        let d: String = r.get(1)?;
        Ok((r.get(0)?, serde_json::from_str(&d).unwrap()))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn held_of(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT held FROM sandboxes WHERE name = '{name}'"))
}

// ------------------------------------------------------------- HS-224, SEC-STATE-01

/// A create in flight on a `starting` row past the stale time is never failed by the sweep,
/// and its guest is never taken for an orphan; once no create is in flight, the stale row is
/// failed and its guest deleted as before.
#[tokio::test]
async fn an_in_flight_create_survives_the_stale_starting_sweep() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let id: i64 = h.sql(&format!("SELECT id FROM sandboxes WHERE name = '{name}'"));
    let vm = h.vm_id(&name);
    // The row as a create long under way has it: `starting`, made before the stale time.
    h.sql_exec("UPDATE sandboxes SET status = 'starting', created = created - 1000 WHERE id = ?1", rusqlite::params![id]);
    let in_flight = h.app.creating(id);
    for _ in 0..2 {
        h.sweep(SLACK).await;
        assert_eq!(h.status_of(&name), "starting", "a create in flight is never failed as stale");
        assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "its guest is never an orphan's");
    }
    drop(in_flight);
    h.sweep(SLACK).await;
    assert_eq!(h.status_of(&name), "failed", "once no create is in flight, the stale row is failed as before");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm), "and its guest is deleted as an orphan");
}

/// The sweep's list is a snapshot: a guest the list does not have (made since) and one it
/// shows stopped (resumed since) are asked for again under the row's lock before anything is
/// written, so neither is marked `gone`, nor ended and ledgered.
#[tokio::test]
async fn the_sweep_asks_the_runner_again_before_gone_or_ended() {
    let h = start().await;
    let made_since = h.create("assistant", json!({})).await;
    let resumed_since = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().unlisted.insert(h.vm_id(&made_since));
    h.fake.lock().unwrap().listed_stopped.insert(h.vm_id(&resumed_since));
    h.sweep(SLACK).await;
    for name in [&made_since, &resumed_since] {
        assert_eq!(h.status_of(name), "running", "{name}");
        let asked = h.reqs().iter().any(|r| r.method == "GET" && r.path == format!("/v1/vms/{}", h.vm_id(name)));
        assert!(asked, "the guest was not asked for again under the lock");
    }
    assert!(audit_of(&h, audit::kind::SESSION).is_empty(), "no end was ledgered");
    let m = h.metrics().await;
    assert!(!m.contains("hostside_sweep_actions_total{action=\"gone\"}") && !m.contains("hostside_sweep_actions_total{action=\"ended\"}"), "{m}");
    // With the runner's word for it, both go as before: not found is `gone`, stopped is ended.
    {
        let mut f = h.fake.lock().unwrap();
        f.unlisted.clear();
        f.listed_stopped.clear();
        f.vms.remove(&h.vm_id(&made_since));
        f.crash(&h.vm_id(&resumed_since));
    }
    h.sweep(SLACK).await;
    assert_eq!(h.status_of(&made_since), "gone");
    // Ended by the sweep: its end ledgered once, then (not persistent) deleted.
    assert_eq!(h.status_of(&resumed_since), "deleted");
    assert_eq!(audit_of(&h, audit::kind::SESSION).len(), 1);
}

// -------------------------------------------------- HS-241 item 5, SEC-STATE-01

/// The raw answer of a command whose head goes out now and whose body follows after `between`
/// (the pattern of `extend_race.rs`'s `extend_with_body_after`). The change in `between` is
/// made only once the broker has read the row for the dispatch: the handler touches the row
/// (`last_used`) and then goes straight to reading the body, with no await between, so the
/// touch in the table says the row and its session have been read.
async fn command_with_body_after(h: &H, name: &str, between: impl std::future::Future<Output = ()>) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = json!({"command": "true"}).to_string();
    let mut s = tokio::net::UnixStream::connect(h.sock("chatbot-a")).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nhost: broker\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        sb(name, "/commands"),
        body.len()
    );
    h.sql_exec(&format!("UPDATE sandboxes SET last_used = 0 WHERE name = '{name}'"), []);
    s.write_all(head.as_bytes()).await.unwrap();
    h.until("the dispatch to have read the row", |h| {
        h.sql::<i64>(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'")) > 0
    })
    .await;
    between.await;
    s.write_all(body.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
        .await
        .expect("the command was not answered")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).expect("a status line");
    (status, text)
}

/// A command whose body arrives after a stop: the row and its session are read again once the
/// body is in (SEC-STATE-01), so the command is refused as not running and nothing is recorded
/// under the session the stop ended.
#[tokio::test]
async fn a_command_whose_body_arrives_after_a_stop_is_refused_not_the_ended_sessions() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
    let old = h.sid(&name);
    let opens = h.reqs_to("POST", "/open").len();
    let (status, text) = command_with_body_after(&h, &name, async {
        h.stop("chatbot-a", &name).await;
    })
    .await;
    assert_eq!(status, 409, "{text}");
    assert!(text.contains("broker_not_running"), "{text}");
    // The session re-check after the body is what stops this: with it, the runner is never
    // asked to open the guest the stop has just ended.
    assert_eq!(h.reqs_to("POST", "/open").len(), opens, "the stopped guest was asked to open");
    assert_eq!(
        h.sql::<i64>(&format!("SELECT COUNT(*) FROM commands WHERE session = '{old}'")),
        0,
        "no command was recorded under the session the stop ended"
    );
    assert_eq!(h.status_of(&name), "stopped");
}

/// A command whose body arrives after the sandbox was stopped and resumed: it runs, under the
/// resumed session — never under the earlier one the dispatch's first read had (SEC-STATE-01).
#[tokio::test]
async fn a_command_whose_body_arrives_after_a_resume_runs_under_the_new_session() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
    let old = h.sid(&name);
    let (status, text) = command_with_body_after(&h, &name, async {
        h.stop("chatbot-a", &name).await;
        let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    })
    .await;
    assert_eq!(status, 200, "{text}");
    let new = h.sid(&name);
    assert_ne!(new, old, "the resume gave the sandbox a new session");
    assert_eq!(
        h.sql::<i64>(&format!("SELECT COUNT(*) FROM commands WHERE session = '{old}'")),
        0,
        "the command is not the ended session's"
    );
    assert_eq!(
        h.sql::<String>("SELECT session FROM commands"),
        new,
        "the command runs under the resumed session"
    );
}

// ------------------------------------- a stop or a resume while the agent opens, SEC-STATE-01

/// A client's command, asked for beside the test.
fn command_beside(h: &Arc<H>, name: &str, body: Value) -> tokio::task::JoinHandle<Resp> {
    let (h, path) = (h.clone(), sb(name, "/commands"));
    tokio::spawn(async move { h.call("chatbot-a", "POST", &path, Some(body)).await })
}

async fn resume(h: &H, name: &str) {
    let r = h.call("chatbot-a", "POST", &sb(name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

/// Every command in the table: its session and status.
fn commands_of(h: &H) -> Vec<(String, String)> {
    let db = h.db();
    let mut st = db.prepare("SELECT session, status FROM commands ORDER BY rowid").unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
}

/// A stop and a resume that finish while the runner opens the agent, on whichever side of the
/// connection's making: the resumed guest has the same id, so the command is sent to it only as
/// the resumed session's. It runs once, and nothing is recorded under the ended session.
#[tokio::test]
async fn a_command_whose_agent_opens_after_a_resume_runs_under_the_new_session() {
    for (at, detach) in [("open", false), ("open", true), ("opened", false), ("opened", true)] {
        let h = Arc::new(start().await);
        let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
        let (old, execs) = (h.sid(&name), h.frames_to("exec").len());
        let hold = Hold::new(format!("{at} {}", h.vm_id(&name)));
        h.fake.lock().unwrap().holds.push(hold.clone());
        let call = command_beside(&h, &name, json!({"command": "true", "detach": detach}));
        hold.reached.notified().await;
        h.stop("chatbot-a", &name).await;
        resume(&h, &name).await;
        hold.open.notify_one();
        let r = call.await.unwrap();
        assert_eq!(r.status, 200, "{at}: {}", String::from_utf8_lossy(&r.body));
        let new = h.sid(&name);
        assert_ne!(new, old);
        let sessions: Vec<String> = commands_of(&h).into_iter().map(|c| c.0).collect();
        assert_eq!(sessions, [new], "{at}, detach {detach}: one command, the resumed session's");
        assert_eq!(h.frames_to("exec").len(), execs + 1, "{at}, detach {detach}: sent once");
        assert_eq!(audit_of(&h, audit::kind::COMMAND).len(), 1, "{at}, detach {detach}");
    }
}

/// The same with a stop alone: not running, nothing sent, and nothing recorded as run.
#[tokio::test]
async fn a_command_whose_agent_opens_after_a_stop_is_refused_and_not_sent() {
    for at in ["open", "opened"] {
        let h = Arc::new(start().await);
        let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
        let execs = h.frames_to("exec").len();
        let hold = Hold::new(format!("{at} {}", h.vm_id(&name)));
        h.fake.lock().unwrap().holds.push(hold.clone());
        let call = command_beside(&h, &name, json!({"command": "true"}));
        hold.reached.notified().await;
        h.stop("chatbot-a", &name).await;
        hold.open.notify_one();
        let r = call.await.unwrap();
        assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{at}");
        assert_eq!(commands_of(&h), [], "{at}");
        assert_eq!(h.frames_to("exec").len(), execs, "{at}: sent to a guest that was stopped");
        let rows = audit_of(&h, audit::kind::COMMAND);
        assert_eq!(rows.iter().map(|r| r.1.clone()).collect::<Vec<_>>(), [json!({"refused": "broker_not_running"})], "{at}");
    }
}

/// An open that fails says nothing of a session begun since: neither its error nor what the
/// broker makes of it (a guest the runner does not have is `gone`) is the resumed sandbox's.
#[tokio::test]
async fn an_open_that_fails_after_a_resume_is_not_the_new_session_s() {
    for (status, code) in [(404, "not_found"), (409, "conflict"), (500, "internal")] {
        let h = Arc::new(start().await);
        let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
        let hold = Hold::new(format!("open {}", h.vm_id(&name)));
        h.fake.lock().unwrap().holds.push(hold.clone());
        let call = command_beside(&h, &name, json!({"command": "true"}));
        hold.reached.notified().await;
        h.stop("chatbot-a", &name).await;
        resume(&h, &name).await;
        h.fake.lock().unwrap().fail_next = Some((status, json!({"error": {"code": code, "message": "x"}})));
        hold.open.notify_one();
        let r = call.await.unwrap();
        assert_eq!(r.status, 200, "{code}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(h.status_of(&name), "running", "{code}");
        assert_eq!(commands_of(&h), [(h.sid(&name), "finished".to_string())], "{code}");
        // With no resume it is the sandbox's own.
        h.fake.lock().unwrap().fail_next = Some((status, json!({"error": {"code": code, "message": "x"}})));
        let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
        let want = if status == 500 { 502 } else { status };
        assert_eq!(r.status, want, "{code}: {}", String::from_utf8_lossy(&r.body));
    }
}

/// An attached command the agent has no room to keep opens the agent a second time, for its plain
/// exec: that connection is held to the session too. What the first try recorded is a refusal,
/// and the command is not left in the table as one the ended session lost.
#[tokio::test]
async fn a_plain_exec_s_second_open_is_held_to_the_session_too() {
    for resumed in [true, false] {
        let h = Arc::new(start().await);
        let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
        // The agent says `too_many` though the broker counts fewer: the guest has them all.
        for _ in 0..8 {
            let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["infinity"], "detach": true}))).await;
            assert_eq!(r.status, 200);
        }
        h.sql_exec("UPDATE commands SET status = 'lost'", []);
        h.until("the watchers go", |h| h.app.watchers_alive() == 0).await;
        h.sql_exec("DELETE FROM commands", []);
        h.sql_exec("DELETE FROM audit WHERE kind = 'command'", []);
        let execs = h.frames_to("exec").len();
        let hold = Hold::new(format!("open {}", h.vm_id(&name)));
        let after = Hold { key: format!("opened {}", h.vm_id(&name)), ..Hold::new("") };
        h.fake.lock().unwrap().holds.push(after.clone());
        let call = command_beside(&h, &name, json!({"command": "true"}));
        // The first open is made; the second is held.
        after.reached.notified().await;
        h.fake.lock().unwrap().holds.push(hold.clone());
        after.open.notify_one();
        hold.reached.notified().await;
        assert_eq!(h.frames_to("exec").len(), execs + 1, "the first was sent, and refused");
        h.stop("chatbot-a", &name).await;
        if resumed {
            resume(&h, &name).await;
        }
        hold.open.notify_one();
        let r = call.await.unwrap();
        let rows: Vec<Value> = audit_of(&h, audit::kind::COMMAND).into_iter().map(|r| r.1).collect();
        if resumed {
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            assert_eq!(commands_of(&h), [(h.sid(&name), "finished".to_string())]);
            assert_eq!(h.frames_to("exec").len(), execs + 2, "sent to the resumed guest once");
            assert_eq!((rows.len(), &rows[0]["outcome"]), (2, &json!("refused: too_many")), "{rows:?}");
        } else {
            assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"));
            assert_eq!(commands_of(&h), []);
            assert_eq!(h.frames_to("exec").len(), execs + 1);
            assert_eq!((rows.len(), &rows[0]["outcome"]), (2, &json!("refused: too_many")), "{rows:?}");
            assert_eq!(rows[1], json!({"refused": "broker_not_running"}), "what the call came to");
        }
    }
}

/// A detach refused at the bound holds no slot, so it does not queue for the sandbox's turn, which
/// a stop or a revoke would then wait behind.
#[tokio::test]
async fn a_detach_at_the_bound_is_refused_without_the_sandbox_s_turn() {
    let h = Arc::new(start().await);
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
    let detach = json!({"command": "sleep", "args": ["infinity"], "detach": true});
    for _ in 0..8 {
        assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(detach.clone())).await.status, 200);
    }
    // An extend has the turn, for as long as the runner takes to answer it.
    let hold = Hold::new("/deadline");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let extend = {
        let (h, path) = (h.clone(), sb(&name, "/extend"));
        tokio::spawn(async move { h.call("chatbot-a", "POST", &path, Some(json!({"ms": 1000}))).await })
    };
    hold.reached.notified().await;
    let r = tokio::time::timeout(Duration::from_secs(10), command_beside(&h, &name, detach)).await.expect("it waited for the turn").unwrap();
    assert_eq!((r.status, r.json()["error"]["cap"].as_str()), (403, Some("detached")));
    hold.open.notify_one();
    assert_eq!(extend.await.unwrap().status, 200);
}

/// The sandbox's turn is not held while the agent opens, whose pace is the guest's: a stop does
/// not wait for a guest that never says `ready`.
#[tokio::test]
async fn a_stop_does_not_wait_for_a_command_whose_agent_never_says_ready() {
    let h = Arc::new(start().await);
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
    h.fake.lock().unwrap().silent_ready = true;
    let opens = h.reqs_to("POST", "/open").len();
    let call = command_beside(&h, &name, json!({"command": "true"}));
    h.until("the agent's open", |h| h.reqs_to("POST", "/open").len() > opens).await;
    tokio::time::timeout(Duration::from_secs(5), h.stop("chatbot-a", &name)).await.expect("the stop waited for the guest");
    assert_eq!(h.status_of(&name), "stopped");
    call.abort();
}

// ------------------------------------------------- other calls while the agent opens, SEC-STATE-01

/// A call of the client's, asked for beside the test.
fn beside(h: &Arc<H>, req: Req<'static>) -> tokio::task::JoinHandle<Resp> {
    let h = h.clone();
    tokio::spawn(async move { h.send("chatbot-a", &req).await })
}

/// A persistent sandbox, and a hold on the next open of its guest's agent before the guest is
/// looked at, so that a stop and a resume can finish under it: the connection is then to the
/// resumed guest, which has the same id.
async fn held_open(h: &Arc<H>) -> (String, Hold) {
    let name = h.create("chatbot-a", json!({"persistent": true, "timeout_ms": 60_000})).await;
    let hold = Hold::new(format!("open {}", h.vm_id(&name)));
    (name, hold)
}

/// The stop and the resume, under the hold, and the call let go.
async fn stop_and_resume_under(h: &Arc<H>, name: &str, hold: &Hold) {
    hold.reached.notified().await;
    h.stop("chatbot-a", name).await;
    resume(h, name).await;
    hold.open.notify_one();
}

fn leaked(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// An upload judged and tainted under one session writes nothing into the next: it is refused as
/// a call whose session ended, and audited as a refusal.
#[tokio::test]
async fn an_upload_whose_agent_opens_after_a_resume_writes_nothing_into_the_new_session() {
    let h = Arc::new(start().await);
    let (name, hold) = held_open(&h).await;
    h.fake.lock().unwrap().holds.push(hold.clone());
    let path = leaked(sb(&name, "/files"));
    let call = beside(&h, Req::new("PUT", path).gzip(targz(&[("a.txt", b"hello")])));
    stop_and_resume_under(&h, &name, &hold).await;
    let r = call.await.unwrap();
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.frames_to("files_put").len(), 0, "written into the resumed guest");
    let rows: Vec<Value> = audit_of(&h, audit::kind::FILES_PUT).into_iter().map(|r| r.1).collect();
    assert_eq!(rows, [json!({"refused": "broker_not_running"})], "audited as an upload");
}

/// An open that fails after the resume says nothing of the new session either: the runner's
/// `not_found` does not make the resumed sandbox `gone`.
#[tokio::test]
async fn an_upload_whose_open_fails_after_a_resume_leaves_the_new_session_be() {
    let h = Arc::new(start().await);
    let (name, hold) = held_open(&h).await;
    h.fake.lock().unwrap().holds.push(hold.clone());
    let call = beside(&h, Req::new("PUT", leaked(sb(&name, "/files"))).gzip(targz(&[("a.txt", b"hello")])));
    hold.reached.notified().await;
    h.stop("chatbot-a", &name).await;
    resume(&h, &name).await;
    h.fake.lock().unwrap().fail_next = Some((404, json!({"error": {"code": "not_found", "message": "x"}})));
    hold.open.notify_one();
    let r = call.await.unwrap();
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running");
}

/// The same for a stream: no connection is made into the resumed guest.
#[tokio::test]
async fn a_stream_whose_agent_opens_after_a_resume_connects_nothing_in_the_new_session() {
    let h = Arc::new(start().await);
    let (name, hold) = held_open(&h).await;
    h.fake.lock().unwrap().holds.push(hold.clone());
    let mut req = Req::new("POST", leaked(sb(&name, "/stream?port=8080")));
    req.headers.push(("connection", "upgrade".into()));
    req.headers.push(("upgrade", "hostside-stream".into()));
    let call = beside(&h, req);
    stop_and_resume_under(&h, &name, &hold).await;
    let r = call.await.unwrap();
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.frames_to("connect").len(), 0, "connected in the resumed guest");
    let rows: Vec<Value> = audit_of(&h, audit::kind::STREAM).into_iter().map(|r| r.1).collect();
    assert_eq!(rows, [json!({"refused": "broker_not_running"})], "audited as a stream");
}

/// A file read only reads: one that lands in the resumed guest answers the file as the sandbox
/// has it then, and its audit row is written then, after the resume's. Shown, not refused.
#[tokio::test]
async fn a_download_whose_agent_opens_after_a_resume_reads_the_new_session_s_file() {
    let h = Arc::new(start().await);
    let (name, hold) = held_open(&h).await;
    let r = h.send("chatbot-a", &Req::new("PUT", &sb(&name, "/files")).gzip(targz(&[("a.txt", b"hello")]))).await;
    assert_eq!(r.status, 204);
    h.fake.lock().unwrap().holds.push(hold.clone());
    let call = beside(&h, Req::new("GET", leaked(sb(&name, "/files?path=a.txt"))));
    stop_and_resume_under(&h, &name, &hold).await;
    let r = call.await.unwrap();
    assert_eq!((r.status, &r.body[..]), (200, &b"hello"[..]));
    let kinds: Vec<String> = {
        let db = h.db();
        let mut st = db.prepare("SELECT kind FROM audit WHERE sandbox = ?1 ORDER BY id").unwrap();
        st.query_map([&name], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    };
    let at = |k: &str| kinds.iter().rposition(|x| x == k).unwrap();
    assert!(at(audit::kind::RESUME) < at(audit::kind::FILES_GET), "{kinds:?}");
}

/// A kill names a command id, which is never given out twice: one that lands in the resumed guest
/// finds no such command there, and touches none of the new session's. Shown, not refused.
#[tokio::test]
async fn a_kill_whose_agent_opens_after_a_resume_touches_none_of_the_new_session_s_commands() {
    let h = Arc::new(start().await);
    let (name, hold) = held_open(&h).await;
    let forever = json!({"command": "sleep", "args": ["infinity"], "detach": true});
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(forever.clone())).await;
    assert_eq!(r.json()["id"], "c-1");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let call = beside(&h, Req::new("POST", leaked(sb(&name, "/commands/c-1/kill"))).json(&json!({"signal": 9})));
    hold.reached.notified().await;
    h.stop("chatbot-a", &name).await;
    resume(&h, &name).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(forever)).await;
    assert_eq!(r.json()["id"], "c-2");
    hold.open.notify_one();
    let r = call.await.unwrap();
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let kills: Vec<Value> = h.frames_to("cmd_kill").into_iter().map(|f| f.body["id"].clone()).collect();
    assert_eq!(kills, [json!("c-1")]);
    let st = h.call("chatbot-a", "GET", &sb(&name, "/commands/c-2"), None).await;
    assert_eq!(st.json()["status"], "running");
}

// ------------------------------------------------------------------ HS-97, SEC-STATE-03

/// A control stop of a persistent sandbox whose guest halted before the sweep saw it: the
/// runner's `conflict` is read back, the end recorded with the hold kept, 200 `stopped`, and
/// the notice says how the guest ended.
#[tokio::test]
async fn a_control_stop_of_a_guest_that_halted_before_the_sweep_holds_and_answers_200() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    assert_eq!(h.status_of(&name), "running", "the sweep has not seen it");
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!((v["status"].clone(), v["held"].clone(), v["changed"].clone()), (json!("stopped"), json!(true), json!(true)));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(held_of(&h, &name), 1, "the hold is kept, never taken back");
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").expect("a stopped notice");
    assert_eq!(stopped["reason"], "crash", "the notice says how the guest ended");
    let stops = audit_of(&h, audit::kind::STOP);
    assert_eq!(stops.len(), 1);
    assert_eq!((stops[0].1["by"].clone(), stops[0].1["held"].clone(), stops[0].1["guest_already_stopped"].clone()), (json!("control"), json!(true), json!(true)));
    // The end is in the audit once, and the client's resume is refused as on any held one.
    assert_eq!(audit_of(&h, audit::kind::SESSION).len(), 1);
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.code(), "broker_held");
    // A second stop: held as it lies, nothing changed.
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!((r.status, r.json()["changed"].clone(), r.json()["held"].clone()), (200, json!(false), json!(true)));
    assert_eq!(audit_of(&h, audit::kind::STOP).len(), 1, "no second stop row");
}

/// The same with a guest the host's OOM killer killed: the notice and the audit say
/// `out_of_memory`, not `control` and not `crash`.
#[tokio::test]
async fn a_control_stop_of_a_guest_the_oom_killer_ended_says_out_of_memory() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.fake.lock().unwrap().out_of_memory(&h.vm_id(&name));
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").expect("a stopped notice");
    assert_eq!(stopped["reason"], "out_of_memory");
    let stops = audit_of(&h, audit::kind::STOP);
    assert_eq!(stops[0].1["end_reason"], "out_of_memory");
    let sessions = audit_of(&h, audit::kind::SESSION);
    assert_eq!((sessions.len(), sessions[0].1["end"].clone()), (1, json!("out_of_memory")));
}

/// Control stop of a guest that self-halted (`last_end.reason == "halt"`) before the sweep
/// records `end = "halt"` in the session audit and metrics, not `control`.
#[tokio::test]
async fn a_control_stop_of_an_already_halted_guest_records_halt_not_control() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.fake.lock().unwrap().halt(&h.vm_id(&name));
    assert_eq!(h.status_of(&name), "running", "the sweep has not seen it");
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let sessions = audit_of(&h, audit::kind::SESSION);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].1["end"], "halt", "{}", sessions[0].1);
    let metrics = h.metrics().await;
    assert!(metrics.contains("hostside_guest_ends_total{reason=\"halt\"} 1"), "{metrics}");
    assert!(metrics.contains("hostside_guest_ends_total{reason=\"control\"} 0"), "{metrics}");
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").expect("a stopped notice");
    assert_eq!(stopped["reason"], "sweep");
}

// ------------------------------------------------------------- HS-212, SEC-LOG-02

/// A profile change with 100 own hosts before and after is over the audit row's bound: the
/// bulky list goes for its marker, and the row keeps what says what was widened.
#[tokio::test]
async fn huge_allow_lists_never_wipe_the_core_audit_record() {
    let h = start_with(|s| {
        let s = s.replacen("widen = \"own-profiles\"", "widen = \"own-profiles\"\ntrusted = true", 1);
        s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
    })
    .await;
    let label = "h".repeat(56);
    let host = |i: usize| format!("{i:03}-{label}.{label}.{label}.example.com");
    let hosts: Vec<String> = (0..100).map(host).collect();
    let name = h.create("chatbot-a", json!({"allow": hosts})).await;
    // 99 hosts and the profile's: the names together stay within the rule's 100.
    let r = h.call("chatbot-a", "PUT", &sb(&name, "/profile"), Some(json!({"profile": "github", "allow": hosts[..99].to_vec()}))).await;
    assert_eq!(r.status, 200, "{} {}", r.status, String::from_utf8_lossy(&r.body));
    let profiles = audit_of(&h, audit::kind::PROFILE);
    assert_eq!(profiles.len(), 1);
    let d = &profiles[0].1;
    assert!(d.get("details_truncated").is_none(), "the whole row was replaced: {d}");
    assert!(d.to_string().len() <= audit::DETAILS_MAX, "{} bytes", d.to_string().len());
    assert_eq!(d["from_allow_truncated"], true, "the bulky list went for its marker: {d}");
    assert!(d.get("from_allow").is_none());
    assert_eq!(d["from_profiles"], json!(["deny-all"]));
    assert_eq!(d["to_profiles"], json!(["github"]));
    assert_eq!(d["to_allow"].as_array().map(Vec::len), Some(99), "the list that fits stays whole");
}

/// A create's audit with nine large scopes and a grants change's with as many: the scopes go
/// for their marker, and `argv`, `root`, `secret_shape`, `widened`, `profiles`, `grants` and
/// `by`/`held` stay, as the last bound's own function gives them.
#[test]
fn nine_large_scopes_are_trimmed_not_whole_rows() {
    let mut core = json!({
        "cmd": "c-1", "argv": ["sh", "-c", "echo hello"], "root": false, "cwd": "/work/sandbox",
        "secret_shape": "github_token", "secret_shape_in": "args", "widened": true,
        "profiles": ["github", "deps-npm"], "grants": ["git.push", "git.fetch"], "by": "control", "held": true,
        "detach": false, "timeout_ms": 60000,
    });
    let before = core.clone();
    let scope = |i: usize| json!({"repos": (0..20).map(|k| format!("organization-{i}/a-repository-name-{k}-{}", "n".repeat(90))).collect::<Vec<_>>(), "branch_prefix": "x".repeat(1500)});
    let scopes: serde_json::Map<String, Value> = (0..9).map(|i| (format!("capability{i}"), scope(i))).collect();
    core["scopes"] = Value::Object(scopes);
    core["limits"] = json!({"git.push": {"per_minute": 1, "concurrent": 1}});
    assert!(core.to_string().len() > audit::DETAILS_MAX, "the row is over the bound");
    audit::fit_details(&mut core, audit::DETAILS_MAX);
    assert!(core.to_string().len() <= audit::DETAILS_MAX, "{} bytes", core.to_string().len());
    assert_eq!(core["scopes_truncated"], true, "{core}");
    assert!(core.get("scopes").is_none(), "{core}");
    // What fitted once the scopes went stays: the limits, whole.
    assert_eq!(core["limits"], json!({"git.push": {"per_minute": 1, "concurrent": 1}}));
    for (k, v) in before.as_object().unwrap() {
        assert_eq!(&core[k], v, "{k} stays");
    }
    // A row that fits is left as it is, byte for byte.
    let mut small = before.clone();
    small["scopes"] = json!({"a": {"repos": ["o/r"]}});
    let same = small.clone();
    audit::fit_details(&mut small, audit::DETAILS_MAX);
    assert_eq!(small, same);
}

// ------------------------------------------- H-13, SEC-BOUND-02, SEC-CRED-03, SEC-NET-07

/// The capability gateway's port is refused as a stream target, as the bridge's and the
/// agent's are.
#[tokio::test]
async fn the_capability_gateways_port_is_refused_as_a_stream_target() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    for port in [18787, 1080, 2500] {
        let path = sb(&name, &format!("/stream?port={port}"));
        let mut req = Req::new("POST", &path);
        req.headers.push(("connection", "upgrade".into()));
        req.headers.push(("upgrade", "hostside-stream".into()));
        let r = h.send("assistant", &req).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "port {port}: {}", String::from_utf8_lossy(&r.body));
    }
    assert!(h.frames_to("connect").is_empty(), "the agent was not asked");
}

/// The agent's own directory under `/work` is neither written nor read through the broker,
/// however the path is written.
#[tokio::test]
async fn the_agents_own_directory_is_out_of_reach_of_files() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let put = |q: &str| sb(&name, &format!("/files{q}"));
    let tar = targz(&[("x", b"hello")]);
    let refused = |r: Resp, what: &str| {
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{what}: {}", String::from_utf8_lossy(&r.body));
    };
    for cwd in ["/work/.sb", "/work/.sb/", "/work/.sb/cmd", "/work/./.sb", "/work//.sb", "/work/x/../.sb"] {
        let r = h.send("assistant", &Req::new("PUT", &put(&format!("?cwd={}", urlencode(cwd)))).gzip(tar.clone())).await;
        refused(r, cwd);
    }
    for q in [
        "?path=/work/.sb",
        "?path=/work/.sb/cmd/c-1/log",
        "?path=/work/./.sb/daemon/log",
        "?cwd=/work/.sb&path=daemon/log",
        "?cwd=/work&path=.sb/cmd",
        "?cwd=/work/x/..&path=.sb",
    ] {
        let r = h.call("assistant", "GET", &put(q), None).await;
        refused(r, q);
    }
    assert!(h.frames_to("files_put").is_empty() && h.frames_to("files_get").is_empty(), "the agent was not asked");
    // The workspace itself is still written and read.
    let files = sb(&name, "/files");
    let r = h.send("assistant", &Req::new("PUT", &files).gzip(tar)).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("assistant", "GET", &put("?path=x"), None).await;
    assert_eq!((r.status, &r.body[..]), (200, &b"hello"[..]), "{}", String::from_utf8_lossy(&r.body));
}

fn urlencode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'/' => "%2F".into(),
        b'.' => ".".into(),
        b => (b as char).to_string(),
    }).collect()
}

/// A secret shape anywhere in a git source's URL, path and query included, is refused as a
/// command's argument would be.
#[tokio::test]
async fn a_secret_in_a_git_urls_query_is_refused() {
    let h = start().await;
    let before = h.reqs().len();
    for url in [
        format!("https://github.com/org/repo?token={}", a_secret()),
        format!("https://github.com/org/repo/{}/{}/tree/main", "x".repeat(3), a_secret()),
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"profile": "open", "source": {"git": {"url": url}}}))).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"), "{}", String::from_utf8_lossy(&r.body));
        assert!(!String::from_utf8_lossy(&r.body).contains(&a_secret()), "the value is never echoed");
    }
    assert_eq!(h.reqs().len(), before, "the runner was not asked");
    // A plain URL and legitimate percent-encoded URLs clone as before.
    for url in [
        "https://github.com/org/repo?depth=1",
        "https://github.com/org/my%20repo",
        "https://dev.azure.com/org/My%20Project/_git/repo",
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"profile": "open", "source": {"git": {"url": url}}}))).await;
        assert_eq!(r.status, 201, "{url}: {}", String::from_utf8_lossy(&r.body));
    }
}

/// Trusted clients are also held to the git source secret check, on both raw and percent-decoded URLs.
#[tokio::test]
async fn a_trusted_client_git_source_still_refuses_raw_and_percent_encoded_secrets() {
    let h = start_with(|s| s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
    let secret = a_secret();
    for url in [
        format!("https://github.com/org/repo?token={secret}"),
        format!("https://github.com/org/{}", secret.replace('_', "%5F")),
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"profile": "open", "source": {"git": {"url": url}}}))).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"), "{url}");
    }
}

/// An upload under way on a sandbox: a switch of its profile to `allow-all` is refused until
/// the upload ends, and goes through after.
#[tokio::test]
async fn a_switch_to_allow_all_is_refused_while_an_upload_is_in_flight() {
    const PROMPT: Duration = Duration::from_secs(20);
    // A trusted client whose widen rule is not written: no rule judges its switches, so the
    // one to `allow-all` is open to it, upload or no upload.
    let h = start_with(|s| {
        let s = s.replacen("widen = \"own-profiles\"", "trusted = true", 1);
        s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]", "profiles = [\"deps-npm\", \"open\"]", 1)
    })
    .await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "deps-npm"})).await;
    h.fake.lock().unwrap().silent_put = true;
    let before = h.frames_to("files_put").len();
    let files = sb(&name, "/files");
    let req = Req::new("PUT", &files).gzip(targz(&[("a.txt", b"hello")]));
    let mut upload: std::pin::Pin<Box<dyn std::future::Future<Output = Resp> + '_>> =
        Box::pin(h.send(me, &req));
    tokio::select! {
        r = &mut upload => panic!("the stalled upload answered {}", r.status),
        _ = h.until("the upload to reach the agent", |h| h.frames_to("files_put").len() > before) => {}
    }
    let profile = |h: &H| h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'"));
    let r = h.call(me, "PUT", &sb(&name, "/profile"), Some(json!({"profile": "open"}))).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_conflict"), "{}", r.json());
    assert_eq!(profile(&h), "deps-npm", "the network did not open under the upload");
    assert!(h.reqs_to("POST", "/names").is_empty(), "the runner was not asked");
    // A switch that is not to `allow-all` goes as ever.
    let r = h.call(me, "PUT", &sb(&name, "/profile"), Some(json!({"profile": "deny-all"}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    h.fake.lock().unwrap().release_puts = true;
    let r = tokio::time::timeout(PROMPT, &mut upload).await.expect("the upload was not answered");
    assert_eq!(r.status, 204, "{}", r.json());
    drop(upload);
    let r = h.call(me, "PUT", &sb(&name, "/profile"), Some(json!({"profile": "open"}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(profile(&h), "open");
}

// ------------------------------------------------------------- SEC-BOUND-03, HS-227

/// A file read the agent does not finish as it announced (no `end`, fewer bytes, more) breaks
/// the HTTP stream: never a clean 200 with a short or long body.
#[tokio::test]
async fn a_file_read_that_does_not_end_as_announced_breaks_the_stream() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let files = sb(&name, "/files");
    let up = Req::new("PUT", &files).gzip(targz(&[("package.json", b"{}\n")]));
    let r = h.send("assistant", &up).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let path = sb(&name, "/files?path=package.json");
    let whole = h.call("assistant", "GET", &path, None).await;
    assert_eq!(whole.status, 200);
    h.until("complete transfer audit", |h| audit_of(h, audit::kind::FILES_GET).len() == 1).await;
    let rows = audit_of(&h, audit::kind::FILES_GET);
    assert_eq!(rows[0].1["size"], 3);
    assert!(rows[0].1.get("aborted").is_none());
    for (i, (fault, sent)) in [("no_end", 3), ("short", 3), ("long", 0)].into_iter().enumerate() {
        h.fake.lock().unwrap().get_fault = Some(fault);
        let r = h.try_send("assistant", &Req::new("GET", &path)).await;
        assert!(r.is_err(), "{fault}");
        h.until("aborted transfer audit", |h| audit_of(h, audit::kind::FILES_GET).len() == i + 2).await;
        let rows = audit_of(&h, audit::kind::FILES_GET);
        assert_eq!(rows[i + 1].1["size"], sent, "{fault}");
        assert_eq!(rows[i + 1].1["aborted"], true, "{fault}");
    }
    h.fake.lock().unwrap().get_fault = None;
    let again = h.call("assistant", "GET", &path, None).await;
    assert_eq!((again.status, again.body), (200, whole.body));
}

#[tokio::test]
async fn a_file_read_over_the_stream_cap_is_refused() {
    let h = start_with(|s| s.replace("stream_byte_cap = 4096", "stream_byte_cap = 2")).await;
    let name = h.create("assistant", json!({})).await;
    let files = sb(&name, "/files");
    let r = h.send("assistant", &Req::new("PUT", &files).gzip(targz(&[("a", b"123"), ("b", b"12")]))).await;
    assert_eq!(r.status, 204);
    let over = h.call("assistant", "GET", &sb(&name, "/files?path=a"), None).await;
    assert_eq!(over.status, 413);
    let error: Value = serde_json::from_slice(&over.body).unwrap();
    assert_eq!(error["error"]["code"], "broker_too_large");
    assert!(error["error"]["message"].as_str().unwrap().contains("limit of 2 bytes"));
    assert_eq!(audit_of(&h, audit::kind::FILES_GET)[0].1, json!({"refused": "broker_too_large"}));
    let under = h.call("assistant", "GET", &sb(&name, "/files?path=b"), None).await;
    assert_eq!(under.status, 200);
    assert_eq!(under.body.as_ref(), b"12");
}

/// The error types' `Debug` lines and log shapes hold the closed category, code and status
/// alone: never a guest's or a runner's message, grant or where.
#[test]
fn error_debug_lines_hold_no_peer_text() {
    use hostsided::agent::AgentError;
    use hostsided::runner::{RefusedOwn, RunnerError};
    let secret = "a_disk_s_path_private";
    let e = RunnerError::Refused {
        status: 500,
        code: "internal".into(),
        message: format!("{secret} message"),
        grant: Some((format!("{secret}_grant"), "word".into())),
        own: Some(Box::new(RefusedOwn(format!("{secret}_where"), "per_day".into()))),
        reason: None,
        over: None,
    };
    let d = format!("{e:?}");
    assert!(d.contains("internal") && d.contains("500"), "{d}");
    assert!(!d.contains(secret), "{d}");
    assert_eq!(e.shape(), ("refused", Some(500)));
    // A code off the runner API's list is closed too, and an `Unreachable`'s text is not printed.
    let e = RunnerError::Refused { status: 400, code: format!("Bad-{secret}"), message: String::new(), grant: None, own: None, reason: None, over: None };
    let d = format!("{e:?}");
    assert!(d.contains("other") && !d.contains(secret), "{d}");
    let d = format!("{:?}", RunnerError::Unreachable(format!("the runner said {secret}")));
    assert!(!d.contains(secret), "{d}");
    let d = format!("{:?}", RunnerError::TooBig(99999));
    assert!(d.contains("TooBig") && !d.contains("99999") && e.shape() == ("refused", Some(400)));
    // The agent's.
    let e = AgentError::Refused { code: "spawn".into(), message: format!("{secret} message") };
    let d = format!("{e:?}");
    assert!(d.contains("spawn") && !d.contains(secret), "{d}");
    assert_eq!(e.shape(), ("refused", Some("spawn"), None));
    let e = AgentError::Refused { code: format!("Bad-{secret}"), message: format!("{secret} message") };
    let d = format!("{e:?}");
    assert!(d.contains("other") && !d.contains(secret), "{d}");
    let e = AgentError::Runner(RunnerError::Refused { status: 404, code: "not_found".into(), message: format!("{secret} message"), grant: None, own: None, reason: None, over: None });
    let d = format!("{e:?}");
    assert!(d.contains("not_found") && d.contains("404") && !d.contains(secret), "{d}");
    assert_eq!(e.shape(), ("refused", None, Some(404)));
}

// ------------------------------------------------------------- SEC-QUOTA-02

/// A detached command's timeout timer leaves with the command: once the command has ended,
/// no task of the broker sleeps on until its `timeout_ms`.
#[tokio::test]
async fn the_timeout_timer_leaves_with_its_command() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = tokio::runtime::Handle::current().metrics().num_alive_tasks();
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "detach": true, "timeout_ms": 600_000}))).await;
    assert_eq!(r.status, 200, "{} {}", r.status, String::from_utf8_lossy(&r.body));

    let id = r.json()["id"].as_str().unwrap().to_string();
    let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None).await;
    assert_eq!((r.status, r.json()["status"].as_str()), (200, Some("finished")), "{}", r.json());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = tokio::runtime::Handle::current().metrics().num_alive_tasks();
    assert!(after <= before, "the command's timer outlived it: {before} tasks before, {after} after");
}
