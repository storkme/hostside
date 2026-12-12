//! An upload's exchange with the guest's agent is outside the sandbox's turn: the guest sets its
//! pace (a guest's root can hold the agent still), so nothing that takes something away from the
//! guest may wait behind it. A stop, a delete, the operator's revoke and stop, and the sweep's
//! network cut each go through while an upload to the same sandbox stalls. Uploads to one
//! sandbox still take turns among themselves, and a request body that never arrives holds no
//! turn either.

mod common;
use common::*;

/// Headroom past a sweep threshold, so a clock step back under load cannot leave it uncrossed.
const SLACK: i64 = 30;
use serde_json::json;
use std::time::{Duration, Instant};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ctl(rest: &str) -> String {
    format!("/control/v1/sandboxes{rest}")
}

/// What a call may take while an upload stalls: far under the 30 s the sweep once waited and the
/// 10 minutes an upload may last.
const PROMPT: Duration = Duration::from_secs(5);

/// `call`, which must answer within `PROMPT` while `upload` (stalled) does not answer at all.
async fn prompt<T>(what: &str, upload: &mut (impl std::future::Future<Output = Resp> + Unpin), call: impl std::future::Future<Output = T>) -> T {
    let began = Instant::now();
    tokio::select! {
        r = tokio::time::timeout(PROMPT, call) => r.unwrap_or_else(|_| panic!("{what} waited behind the stalled upload")),
        r = upload => panic!("the stalled upload answered {} after {:?}", r.status, began.elapsed()),
    }
}

/// `call`, which takes the guest away and must answer within `PROMPT` although an upload to it
/// stalls. (The upload is answered by then or soon after: `failed_as_a_guest_that_went`.)
async fn takes_away<T>(what: &str, call: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(PROMPT, call).await.unwrap_or_else(|_| panic!("{what} waited behind the stalled upload"))
}

/// What the stalled upload's own caller is answered once its guest went under it: the error
/// of any call on a guest that went, and the taint its bytes brought stays recorded.
async fn failed_as_a_guest_that_went(h: &H, name: &str, upload: &mut (impl std::future::Future<Output = Resp> + Unpin)) {
    let r = tokio::time::timeout(PROMPT, upload).await.expect("the upload whose guest went was not answered");
    assert!(
        matches!((r.status, r.code().as_str()), (502, "broker_upstream") | (409, "broker_not_running")),
        "{} {}",
        r.status,
        r.json()
    );
    assert_eq!(h.sql::<i64>(&format!("SELECT tainted FROM sandboxes WHERE name = '{name}'")), 1, "the taint was not kept");
}

/// An upload of one small file, as a future that owns what it sends.
async fn put(h: &H, client: &str, name: &str, file: &str) -> Resp {
    let path = sb(name, "/files");
    let req = Req::new("PUT", &path).gzip(targz(&[(file, b"hello")]));
    h.send(client, &req).await
}

/// An upload the agent has read and will never answer. Its future is returned: it stays pending,
/// and dropping it is the client's hang-up.
async fn stalled_upload<'a>(h: &'a H, client: &'a str, name: &'a str) -> std::pin::Pin<Box<dyn std::future::Future<Output = Resp> + 'a>> {
    h.fake.lock().unwrap().silent_put = true;
    let before = h.frames_to("files_put").len();
    let mut upload: std::pin::Pin<Box<dyn std::future::Future<Output = Resp> + 'a>> = Box::pin(put(h, client, name, "a.txt"));
    tokio::select! {
        r = &mut upload => panic!("the stalled upload answered {}", r.status),
        _ = h.until("the upload to reach the agent", |h| h.frames_to("files_put").len() > before) => {}
    }
    upload
}

#[tokio::test]
async fn a_stalled_upload_does_not_hold_the_clients_own_stop_or_delete() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let mut upload = stalled_upload(&h, "assistant", &name).await;
    let r = takes_away("a stop", h.call("assistant", "POST", &sb(&name, "/stop"), None)).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(h.status_of(&name), "stopped");
    failed_as_a_guest_that_went(&h, &name, &mut upload).await;
    drop(upload);
    // A delete of a running one, the same.
    let name = h.create("assistant", json!({"persistent": true})).await;
    let mut upload = stalled_upload(&h, "assistant", &name).await;
    let r = takes_away("a delete", h.call("assistant", "DELETE", &sb(&name, ""), None)).await;
    assert_eq!(r.status, 204, "{}", r.json());
    assert_eq!(h.status_of(&name), "deleted");
    failed_as_a_guest_that_went(&h, &name, &mut upload).await;
}

#[tokio::test]
async fn a_stalled_upload_does_not_hold_the_operators_revoke_or_stop() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"profile": "deps-npm", "persistent": true})).await;
    let mut upload = stalled_upload(&h, "assistant", &name).await;
    let r = prompt("a revoke", &mut upload, h.ctl("POST", &ctl(&format!("/{name}/revoke")), None)).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["profile"], "deny-all");
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new(), "the proxy's list was not cut");
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")), 1);
    // The revoke took the network and left the guest: the upload is still with its agent.
    assert!(tokio::time::timeout(Duration::from_millis(300), &mut upload).await.is_err(), "a revoke ended the upload");
    let r = takes_away("a control stop", h.ctl("POST", &ctl(&format!("/{name}/stop")), None)).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(h.status_of(&name), "stopped");
    failed_as_a_guest_that_went(&h, &name, &mut upload).await;
}

#[tokio::test]
async fn a_stalled_upload_does_not_hold_the_sweeps_network_cut() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let mut upload = stalled_upload(&h, "assistant", &name).await;
    // Past network_open_secs (900): the cut is due.
    prompt("the sweep's cut", &mut upload, h.sweep(900 + SLACK)).await;
    assert_eq!(h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")), "deny-all");
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new(), "the proxy's list was not cut");
    // Past idle_secs (600) too, but a call is open on it: the upload is use, as a file read
    // is, so the sweep did not take it for idle and stop it under the upload.
    assert_eq!(h.status_of(&name), "running");
    // The cut took the network and left the guest: the upload ends as its agent says, and
    // its taint was written before its bytes went.
    assert_eq!(h.sql::<i64>(&format!("SELECT tainted FROM sandboxes WHERE name = '{name}'")), 1);
    h.fake.lock().unwrap().release_puts = true;
    let r = tokio::time::timeout(PROMPT, &mut upload).await.expect("the upload was not answered");
    assert_eq!(r.status, 204, "{}", r.json());
}

#[tokio::test]
async fn uploads_to_one_sandbox_still_take_turns() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let mut first = stalled_upload(&h, "assistant", &name).await;
    let mut second = Box::pin(put(&h, "assistant", &name, "b.txt"));
    // The second is not sent to the agent while the first has not ended.
    tokio::select! {
        _ = &mut first => panic!("the stalled upload answered"),
        _ = &mut second => panic!("the second upload answered"),
        _ = tokio::time::sleep(Duration::from_millis(700)) => {}
    }
    assert_eq!(h.frames_to("files_put").len(), 1, "two uploads were with the agent at once");
    // Another sandbox's upload waits for neither.
    let other = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_put = false;
    let r = prompt("another sandbox's upload", &mut first, put(&h, "assistant", &other, "c.txt")).await;
    assert_eq!(r.status, 204, "{}", r.json());
}

/// A request whose head says a body follows and whose body never comes.
async fn headers_only(path: &std::path::Path, method: &str, uri: &str) -> tokio::net::UnixStream {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
    let head = format!("{method} {uri} HTTP/1.1\r\nhost: broker\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    s
}

#[tokio::test]
async fn a_resume_whose_body_never_arrives_holds_no_turn() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let _slow = headers_only(&h.sock("assistant"), "POST", &sb(&name, "/resume")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = tokio::time::timeout(PROMPT, h.ctl("POST", &ctl(&format!("/{name}/stop")), None))
        .await
        .expect("a control stop waited behind a resume whose body never came");
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(h.status_of(&name), "stopped");
}

#[tokio::test]
async fn a_revoke_whose_client_gives_up_is_still_made_and_recorded() {
    use tokio::io::AsyncWriteExt;
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    // The runner applies the swap at once and answers late: the client is gone by then.
    h.fake.lock().unwrap().delay.push(("/names".into(), 500));
    let mut s = tokio::net::UnixStream::connect(h.csock()).await.unwrap();
    let head = format!("POST {} HTTP/1.1\r\nhost: broker\r\ncontent-length: 0\r\n\r\n", ctl(&format!("/{name}/revoke")));
    s.write_all(head.as_bytes()).await.unwrap();
    h.until("the swap to reach the runner", |h| h.on_runner(&name).1.is_empty()).await;
    drop(s);
    h.until("the row to say revoked", |h| h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")) == 1).await;
    assert_eq!(h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")), "deny-all");
}

/// The head of an upload that says `len` bytes of body follow.
fn upload_head(name: &str, len: usize) -> String {
    format!("PUT {} HTTP/1.1\r\nhost: broker\r\ncontent-type: application/gzip\r\ncontent-length: {len}\r\n\r\n", sb(name, "/files"))
}

/// More than a socket's buffers hold: a write of it ends only if the broker reads it.
const BIG: usize = 4 << 20;

/// An upload's body is kept in memory until the guest has it, and the guest sets that pace. So
/// a body is read only when its upload's turn at its sandbox has come: one body a sandbox.
#[tokio::test]
async fn a_sandbox_holds_one_upload_body_at_most() {
    use tokio::io::AsyncWriteExt;
    let h = start_with(|s| s.replace("upload_max_bytes = 65536", "upload_max_bytes = 8388608")).await;
    let name = h.create("assistant", json!({})).await;
    // One with the agent, which holds it.
    let _first = stalled_upload(&h, "assistant", &name).await;
    let big = vec![0u8; BIG];
    let mut second = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    second.write_all(upload_head(&name, big.len()).as_bytes()).await.unwrap();
    let mut write = Box::pin(second.write_all(&big));
    assert!(
        tokio::time::timeout(Duration::from_millis(700), &mut write).await.is_err(),
        "a second upload's body was read while the first was with the guest"
    );
    // The first ends: the second is read.
    h.fake.lock().unwrap().release_puts = true;
    tokio::time::timeout(PROMPT, &mut write).await.expect("the second upload was never read").unwrap();
}

/// Guests that stall their uploads hold nothing of another sandbox's: an upload to a sandbox
/// whose guest answers completes while four others of the same client are held by theirs.
#[tokio::test]
async fn guests_that_stall_their_uploads_do_not_hold_an_upload_to_another_sandbox() {
    let h = start_with(|s| s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 5")).await;
    let mut names = vec![];
    for _ in 0..4 {
        names.push(h.create("assistant", json!({})).await);
    }
    let mut stalled = vec![];
    for name in &names {
        stalled.push(stalled_upload(&h, "assistant", name).await);
    }
    assert_eq!(h.frames_to("files_put").len(), 4);
    // Those four stay held; a guest asked from now on answers.
    let healthy = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_put = false;
    let r = prompt("an upload to a sandbox whose guest answers", &mut stalled[0], put(&h, "assistant", &healthy, "c.txt")).await;
    assert_eq!(r.status, 204, "{}", r.json());
    // And again: nothing of the first round is left to wait for.
    let r = prompt("a second upload to it", &mut stalled[1], put(&h, "assistant", &healthy, "d.txt")).await;
    assert_eq!(r.status, 204, "{}", r.json());
}

/// The ceiling behind the turns: a client holds no more bodies than it may have sandboxes
/// (`workspaces_max`). Its guests cannot reach that; a client can, by sending a body for a
/// sandbox it has since deleted, and then its next body waits unread.
#[tokio::test]
async fn a_client_holds_no_more_bodies_than_it_may_have_sandboxes() {
    use tokio::io::AsyncWriteExt;
    let h = start_with(|s| {
        s.replace("upload_max_bytes = 65536", "upload_max_bytes = 8388608")
            .replace("[clients.assistant]\n", "[clients.assistant]\nworkspaces_max = 2\n")
    })
    .await;
    let gone = h.create("assistant", json!({})).await;
    let held = h.create("assistant", json!({})).await;
    // A body that arrives in part: that part's write ends, so the broker is reading it.
    let part = vec![0u8; BIG];
    let mut slow = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    slow.write_all(upload_head(&gone, BIG + (1 << 20)).as_bytes()).await.unwrap();
    tokio::time::timeout(PROMPT, slow.write_all(&part)).await.expect("the first body was not read").unwrap();
    // Its sandbox is deleted under it and another made: two sandboxes again, three uploads.
    let r = h.call("assistant", "DELETE", &sb(&gone, ""), None).await;
    assert_eq!(r.status, 204, "{}", r.json());
    let fresh = h.create("assistant", json!({})).await;
    let _second = stalled_upload(&h, "assistant", &held).await;
    let mut third = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    third.write_all(upload_head(&fresh, part.len()).as_bytes()).await.unwrap();
    let mut write = Box::pin(third.write_all(&part));
    assert!(
        tokio::time::timeout(Duration::from_millis(700), &mut write).await.is_err(),
        "a third body was read while two were held"
    );
    // The first client gives up: its place is free, and the third is read.
    drop(slow);
    tokio::time::timeout(PROMPT, &mut write).await.expect("the third upload was never read").unwrap();
}

/// The ceiling is as many places as the client may have sandboxes, and a config may write "no
/// cap" as a number far past what a semaphore takes: the broker starts, and uploads work.
#[tokio::test]
async fn a_huge_workspaces_max_starts_and_uploads() {
    let h = start_with(|s| s.replace("[clients.assistant]\n", "[clients.assistant]\nworkspaces_max = 9000000000000000000\n")).await;
    let name = h.create("assistant", json!({})).await;
    let r = put(&h, "assistant", &name, "a.txt").await;
    assert_eq!(r.status, 204, "{}", r.json());
}
