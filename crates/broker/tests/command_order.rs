//! What a command is refused for first when two refusals apply, and what is already written when
//! the guest's agent is asked to run it (HS-312).

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn commands(h: &H) -> i64 {
    h.sql("SELECT count(*) FROM commands")
}

fn audited(h: &H) -> i64 {
    h.sql("SELECT count(*) FROM audit WHERE kind = 'command'")
}

/// The assistant's command, asked for beside the test.
fn run(h: &Arc<H>, name: &str, body: Value) -> tokio::task::JoinHandle<Resp> {
    let (h, path) = (h.clone(), sb(name, "/commands"));
    tokio::spawn(async move { h.call("assistant", "POST", &path, Some(body)).await })
}

/// Each case breaks two neighbouring rules at once and is answered by the earlier; none leaves
/// a command, uses up an id or asks the agent.
#[tokio::test]
async fn a_command_is_refused_in_order() {
    let h = Arc::new(start_with(|s| {
        s.replacen("extend_max_ms = 600000\n", "extend_max_ms = 600000\nlong_calls_max = 1\n", 1).replacen("[budgets.assistant]\n", "[budgets.assistant]\ncpu_ms_day = 1000\n", 1)
    })
    .await);
    let rw = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().work = "ro".into();
    let ro = h.create("assistant", json!({})).await;
    let before = h.frames_to("exec").len();
    // The client's one long call is taken, by a command that runs until the end of the test.
    let held = run(&h, &rw, json!({"command": "sleep", "args": ["infinity"]}));
    h.until("the command that holds the slot", |h| h.frames_to("exec").len() == before + 1).await;
    let ask = |name: &str, body: Value| {
        let (h, path) = (h.clone(), sb(name, "/commands"));
        async move {
            let r = h.call("assistant", "POST", &path, Some(body)).await;
            (r.status, r.code(), r.json()["error"]["cap"].as_str().unwrap_or("").to_string())
        }
    };
    let said = |status: u16, code: &str, cap: &str| (status, code.to_string(), cap.to_string());

    // The workspace that keeps no log is a detached command's alone; the slot an attached one's.
    assert_eq!(ask(&ro, json!({"command": "true", "detach": true})).await, said(409, "broker_workspace_unavailable", ""));
    assert_eq!(ask(&ro, json!({"command": "true"})).await, said(403, "broker_quota", "long_calls"));
    let day = hostsided::day(hostsided::now());
    h.sql_exec("INSERT INTO usage (agent, day, cpu_ms) VALUES ('assistant', ?1, 1000)", [day]);
    // The CPU budget before the workspace, and before the slot.
    for (name, body) in [(&ro, json!({"command": "true", "detach": true})), (&rw, json!({"command": "true"}))] {
        assert_eq!(ask(name, body).await, said(403, "broker_quota", "cpu_day"));
    }
    // The body before the budget.
    assert_eq!(ask(&ro, json!({"command": "", "detach": true})).await, said(400, "broker_bad_request", ""));

    assert_eq!(commands(&h), 1, "a refused command was recorded");
    assert_eq!(h.frames_to("exec").len(), before + 1, "the agent was asked");
    h.sql_exec("DELETE FROM usage", []);
    let r = h.call("assistant", "POST", &sb(&rw, "/commands"), Some(json!({"command": "true", "detach": true}))).await;
    assert_eq!(r.json()["id"], "c-2", "a refused command used up an id");
    assert_eq!(h.call("assistant", "POST", &sb(&rw, "/commands/c-1/kill"), Some(json!({"signal": 9}))).await.status, 204);
    held.await.unwrap();
}

/// The command's row and its audit row are there only once the agent is open: a guest that never
/// says `ready` leaves neither, and uses up no id.
#[tokio::test]
async fn a_command_has_no_row_until_the_agent_is_open() {
    hostsided::agent::shorten_waits_for_tests(1500);
    let h = Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().silent_ready = true;
    let opens = h.reqs_to("POST", "/open").len();
    let call = run(&h, &name, json!({"command": "true"}));
    h.until("the agent's open", |h| h.reqs_to("POST", "/open").len() > opens).await;
    assert_eq!((commands(&h), audited(&h)), (0, 0));
    let r = call.await.unwrap();
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(commands(&h), 0, "nothing ran");
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM audit WHERE kind = 'command' AND cmd = 'c-1'"), 0);
    h.fake.lock().unwrap().silent_ready = false;
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "detach": true}))).await;
    assert_eq!(r.json()["id"], "c-1");
}

/// Its audit row is there before the agent has said anything of the exec, whatever comes next.
#[tokio::test]
async fn a_command_is_audited_before_the_agent_answers() {
    let h = Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    let before = h.frames_to("exec").len();
    h.fake.lock().unwrap().deaf_after_ready = true;
    let call = run(&h, &name, json!({"command": "true"}));
    h.until("the audit row, with the exec unread", |h| audited(h) == 1).await;
    assert_eq!(h.frames_to("exec").len(), before);
    let details: String = h.sql("SELECT details FROM audit WHERE kind = 'command'");
    let details: Value = serde_json::from_str(&details).unwrap();
    assert_eq!((&details["cmd"], &details["argv"], details.get("outcome")), (&json!("c-1"), &json!(["true"]), None));
    h.fake.lock().unwrap().deaf_after_ready = false;
    let r = call.await.unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(audited(&h), 1, "one row");
}
