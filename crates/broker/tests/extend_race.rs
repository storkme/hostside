//! An extend whose sandbox has stopped under it answers `broker_not_running`: its body is read
//! before its turn comes, so a stop may land in between; a guest may have ended before the sweep
//! marked its row; and a row may still say running after its expiry has passed. In each case no
//! expiry moves and no successful `extend` is audited.

mod common;
use common::*;
use serde_json::json;
use std::time::Duration;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// Extends that happened: an `extend` row carries `asked_ms`. A refused call's row is only its
/// kind and its refusal code (`api.rs`, the refusal path), so it does not count.
fn extends_audited(h: &H) -> i64 {
    h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'extend' AND details LIKE '%asked_ms%'")
}

/// The refusals of extends that answered `broker_not_running`.
fn not_running_refusals(h: &H) -> i64 {
    h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'extend' AND details = '{\"refused\":\"broker_not_running\"}'")
}

/// The raw answer of an extend whose head goes out now and whose body follows after `between`.
async fn extend_with_body_after(h: &H, name: &str, between: impl std::future::Future<Output = ()>) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = json!({"ms": 30_000}).to_string();
    let mut s = tokio::net::UnixStream::connect(h.sock("chatbot-a")).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nhost: broker\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        sb(name, "/extend"),
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    // The head is in, the body is not: the broker is waiting to read it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    between.await;
    s.write_all(body.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
        .await
        .expect("the extend was not answered")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).expect("a status line");
    (status, text)
}

#[tokio::test]
async fn an_extend_whose_sandbox_is_stopped_while_its_body_arrives_is_not_running() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let was = h.sql::<i64>("SELECT expires_ms FROM sandboxes");
    let deadlines = h.reqs_to("POST", "/deadline").len();
    let (status, text) = extend_with_body_after(&h, &name, async {
        h.stop("chatbot-a", &name).await;
    })
    .await;
    assert_eq!(status, 409, "{text}");
    assert!(text.contains("broker_not_running"), "{text}");
    // The session re-check after the turn is what stops this: with it, no runner call is made.
    assert_eq!(h.reqs_to("POST", "/deadline").len(), deadlines, "the runner was asked for a deadline");
    assert_eq!(extends_audited(&h), 0, "an extend that did not happen was audited");
    assert_eq!(not_running_refusals(&h), 1, "the refusal was not audited as the other refusals are");
    assert_eq!(h.sql::<i64>("SELECT expires_ms FROM sandboxes"), was, "the expiry moved");
    // No `.await` between the answer above and this read: nothing else can move the row here.
    assert_eq!(h.status_of(&name), "stopped");
}

#[tokio::test]
async fn an_extend_of_a_guest_that_ended_under_the_broker_is_not_running() {
    // The guest ends (its runner crashed it) before the broker's sweep has seen it: the row
    // still says running, and the runner refuses the deadline (conflict: the guest is not
    // running), which the broker answers as not running.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let was = h.sql::<i64>("SELECT expires_ms FROM sandboxes");
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().crash(&vm);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(extends_audited(&h), 0, "an extend that did not happen was audited");
    assert_eq!(not_running_refusals(&h), 1, "the refusal was not audited as the other refusals are");
    assert_eq!(h.sql::<i64>("SELECT expires_ms FROM sandboxes"), was, "the expiry moved");
}

#[tokio::test]
async fn an_extend_whose_expiry_has_passed_is_not_running_and_the_runner_is_not_asked() {
    // The guest's deadline passed before the sweep marked the row: `expires + ms` is in the past,
    // which the runner refuses (bad_request). The broker answers the session's end instead.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let past = common::fake_runner::now_ms() - 120_000;
    h.db().execute(&format!("UPDATE sandboxes SET expires_ms = {past} WHERE name = '{name}'"), []).unwrap();
    let deadlines = h.reqs_to("POST", "/deadline").len();
    let audited = extends_audited(&h);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(h.reqs_to("POST", "/deadline").len(), deadlines, "the runner was asked for a deadline");
    assert_eq!(extends_audited(&h), audited, "an extend that did not happen was audited");
    assert_eq!(h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'")), past, "the expiry moved");
    assert_eq!(h.status_of(&name), "running", "the row was changed");
}

#[tokio::test]
async fn an_extend_of_a_legacy_row_whose_guest_ended_is_not_running_and_fills_nothing_in() {
    // A row from before the broker kept its start and expiry, whose guest has ended: the legacy
    // read of the guest must not record its times, since the session has ended.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let vm = h.vm_id(&name);
    h.db()
        .execute("UPDATE sandboxes SET started_ms = NULL, expires_ms = NULL", [])
        .unwrap();
    h.fake.lock().unwrap().crash(&vm);
    let audited = extends_audited(&h);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(extends_audited(&h), audited, "an extend that did not happen was audited");
    assert_eq!(
        h.sql::<Option<i64>>(&format!("SELECT started_ms FROM sandboxes WHERE name = '{name}'")),
        None,
        "the legacy read filled in the start"
    );
    assert_eq!(
        h.sql::<Option<i64>>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'")),
        None,
        "the legacy read filled in the expiry"
    );
}

#[tokio::test]
async fn an_expired_session_at_its_maximum_lifetime_is_not_running_not_a_lifetime_quota() {
    // chatbot-a's timeout_max_ms is 600000. A session that was extended to it and has since
    // passed its deadline (the sweep has not marked it) has ended: the lifetime cap must not
    // answer first.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let past = common::fake_runner::now_ms() - 120_000;
    h.db()
        .execute(&format!("UPDATE sandboxes SET started_ms = {}, expires_ms = {past} WHERE name = '{name}'", past - 600_000), [])
        .unwrap();
    let deadlines = h.reqs_to("POST", "/deadline").len();
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(h.reqs_to("POST", "/deadline").len(), deadlines, "the runner was asked for a deadline");
    assert_eq!(h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'")), past, "the expiry moved");
}

#[tokio::test]
async fn a_live_session_at_its_maximum_lifetime_still_gets_the_lifetime_quota() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let now = common::fake_runner::now_ms();
    h.db()
        .execute(&format!("UPDATE sandboxes SET started_ms = {}, expires_ms = {} WHERE name = '{name}'", now - 590_000, now + 10_000), [])
        .unwrap();
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(r.code(), "broker_quota", "{}", r.json());
    assert_eq!(r.json()["error"]["cap"], "lifetime", "{}", r.json());
}

#[tokio::test]
async fn an_extend_of_a_stopping_guest_is_not_running_and_the_expiry_is_unchanged() {
    // The guest is stopping: the runner refuses the deadline, and neither side stores it.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let was = h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'"));
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopping".into();
    let audited = extends_audited(&h);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(extends_audited(&h), audited, "an extend that did not happen was audited");
    assert_eq!(h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'")), was, "the expiry moved");
    // The runner refused it too: its own record kept the deadline it had.
    assert_eq!(h.fake.lock().unwrap().vms[&vm].deadline_ms, Some(was), "the runner kept a refused deadline");
}

#[tokio::test]
async fn an_extend_at_its_maximum_lifetime_of_a_stopping_guest_is_not_running() {
    // At the cap the broker would answer broker_quota without asking the runner; a guest that
    // is ending is not running, and that answer comes first.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let now = common::fake_runner::now_ms();
    h.db()
        .execute(&format!("UPDATE sandboxes SET started_ms = {}, expires_ms = {} WHERE name = '{name}'", now - 590_000, now + 10_000), [])
        .unwrap();
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopping".into();
    let deadlines = h.reqs_to("POST", "/deadline").len();
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 409, "{}", r.json());
    assert_eq!(r.code(), "broker_not_running", "{}", r.json());
    assert_eq!(h.reqs_to("POST", "/deadline").len(), deadlines, "the runner was asked for a deadline");
}

#[tokio::test]
async fn an_extend_at_its_maximum_lifetime_of_a_guest_the_runner_lost_is_gone_not_a_quota() {
    // At the cap the broker asks the runner before answering broker_quota; that read fails as
    // any runner call does, so a guest the runner no longer has marks the row gone.
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let now = common::fake_runner::now_ms();
    h.db()
        .execute(&format!("UPDATE sandboxes SET started_ms = {}, expires_ms = {} WHERE name = '{name}'", now - 590_000, now + 10_000), [])
        .unwrap();
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_ne!(r.code(), "broker_quota", "{}", r.json());
    assert_eq!(h.status_of(&name), "gone", "{}", r.json());
}
