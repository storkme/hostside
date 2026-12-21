//! An agent that says nothing: the guest's own process, which a guest's root can hold still or
//! speak as. What is answered at once has an end (`agent::ANSWER_TIMEOUT`, shortened here), and
//! a command the agent may have started is not forgotten.
//!
//! Every test of this file shortens the waits to the same length and none sets them back: the
//! tests share the process, and one that set them back would lengthen another's waits mid-way.

mod common;
use common::*;
use serde_json::json;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

#[tokio::test]
async fn an_agent_that_never_says_ready_is_a_502_and_nothing_is_sent() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let execs = h.frames_to("exec").len();
    h.fake.lock().unwrap().silent_ready = true;
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("did not answer in time"));
    assert_eq!(h.frames_to("exec").len(), execs, "no exec was sent to an agent that never said ready");
    h.fake.lock().unwrap().silent_ready = false;
}

#[tokio::test]
async fn an_agent_that_starts_a_command_and_says_nothing_leaves_it_watched_and_asked_to_end() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_started = true;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["infinity"], "detach": true})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    h.fake.lock().unwrap().silent_started = false;
    // The guest did start it, so the row is kept (not forgotten), watched, and the agent is
    // asked to end it; the row then says how it ended.
    h.until("the kill and the watcher", |h| !h.frames_to("cmd_kill").is_empty() && !h.frames_to("wait").is_empty()).await;
    let r = h.call("assistant", "GET", &sb(&name, "/commands/c-1"), None).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await;
    assert!(list.json().to_string().contains("c-1"), "{}", list.json());
}

async fn timed_out_command(h: &common::H, name: &str) -> String {
    let r = h
        .call("assistant", "POST", &sb(name, "/commands"), Some(json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})))
        .await;
    assert_eq!(r.status, 200, "{}", r.json());
    r.json()["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_kill_the_agent_never_answers_leaves_the_command_lost() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_kill = true;
    let id = timed_out_command(&h, &name).await;
    h.until("the row is lost", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) == "lost").await;
}

#[tokio::test]
async fn a_timeout_with_no_ready_ends_the_command_and_frees_its_watcher() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let id = timed_out_command(&h, &name).await;
    h.fake.lock().unwrap().silent_ready = true;
    h.until("the row is lost", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) == "lost").await;
    assert!(h.frames_to("cmd_kill").is_empty());
    assert_eq!(h.sql::<i64>(&format!("SELECT timed_out FROM commands WHERE id = '{id}'")), 1);
    h.until("the watcher goes", |h| h.app.watchers_alive() == 0).await;
}

#[tokio::test]
async fn an_explicit_sigkill_with_no_ready_still_ends_the_command() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command":"sleep", "args":["infinity"], "detach":true}))).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.fake.lock().unwrap().silent_ready = true;
    let r = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), Some(json!({"signal":9}))).await;
    assert_eq!(r.status, 502);
    h.until("the row is lost", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) == "lost").await;
    h.until("the watcher goes", |h| h.app.watchers_alive() == 0).await;
}

/// A guest that stops sending `ready` right after `started` on an attached command: the timeout
/// still starts the kill-end wait, so the command turns `lost`, the attached stream ends with an
/// error, and the watcher slot is freed within bounded time.
#[tokio::test]
async fn an_attached_command_whose_guest_stops_sending_ready_after_started_is_lost() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_ready_after_started = true;
    let path = sb(&name, "/commands");
    let stream = h.call(
        "assistant",
        "POST",
        &path,
        Some(json!({"command": "sleep", "args": ["infinity"], "timeout_ms": 300})),
    );
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), stream)
        .await
        .expect("the attached stream did not end within bounded waits");
    assert_eq!(r.status, 200);
    assert!(r.lines().last().unwrap().get("error").is_some(), "{:?}", r.lines());
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'lost' AND timed_out = 1"), 1);
    h.until("the watcher goes", |h| h.app.watchers_alive() == 0).await;
}

/// A frame cut in two while a command's stream reads it is the guest going mid-write: the end
/// a clean close takes — the command's row `lost` (not `running`), and the client shown what a
/// clean close shows, not a stream error.
#[tokio::test]
async fn a_frame_cut_in_two_mid_command_ends_as_a_clean_close_does() {
    let h = start().await;
    // A workspace that is not writable takes the agent's plain exec: the command's life is
    // its connection, so a frame cut in two kills it where it stands.
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().cut_frame = Some("stdout".into());
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": ["hi"]}))).await;
    let body = String::from_utf8_lossy(&r.body).into_owned();
    assert!(body.contains("the sandbox's guest closed the connection before the command ended"), "{body}");
    assert!(!body.contains("closed the connection (a command"), "{body}");
    h.fake.lock().unwrap().cut_frame = None;
    let c = h.call("assistant", "GET", &sb(&name, "/commands/c-1"), None).await.json();
    assert_eq!(c["status"], "lost", "{c}");
}
