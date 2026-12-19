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
async fn a_kill_that_could_not_reach_the_agent_leaves_the_row_running() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let id = timed_out_command(&h, &name).await;
    // The agent says nothing at its opening from here on: the kill is never sent.
    h.fake.lock().unwrap().silent_ready = true;
    tokio::time::sleep(std::time::Duration::from_millis(4500)).await;
    assert!(h.frames_to("cmd_kill").is_empty(), "the kill was sent");
    assert_eq!(h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")), "running");
    // It reached its timeout all the same: the row is marked, and its end, whenever it comes
    // and whatever writes it, says `timed_out`. Not before: the key is the end's.
    assert_eq!(h.sql::<i64>(&format!("SELECT timed_out FROM commands WHERE id = '{id}'")), 1);
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert!(c["status"] == "running" && c.get("timed_out").is_none(), "{c}");
    h.fake.lock().unwrap().silent_ready = false;
    // Its owner's kill ends it. The end is the SIGKILL's, or `lost` if the agent did not say it
    // within the (shortened) wait for an end after a kill: marked either way.
    let _ = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), Some(json!({"signal": 9}))).await;
    h.until("the end", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) != "running").await;
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    let end = (c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str());
    assert!(end == (Some("finished"), Some(137), Some("SIGKILL")) || end == (Some("lost"), None, None), "{c}");
    assert_eq!(c["timed_out"], true, "{c}");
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
