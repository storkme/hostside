//! The boot daemon's output (HS-58, SPEC.md *Commands*): `GET /v1/sandboxes/{name}/commands/daemon/logs`
//! reads it as a command's log, through the agent's `attach` under the reserved id `daemon`; a
//! sandbox with none answers as a command unknown does; no command can be the daemon.

mod common;
use common::fake_runner::Cmd;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

use hostside_proto::proto::ty::{STDERR, STDOUT};

fn put_daemon(h: &H, name: &str, log: &[(u8, &[u8])], exit: Option<Value>) {
    let vm = h.vm_id(name);
    let mut f = h.fake.lock().unwrap();
    let log = log.iter().map(|(s, b)| (*s, b.to_vec())).collect();
    f.vms.get_mut(&vm).unwrap().ws.daemon = Some(Cmd::daemon_log(log, exit));
}

fn daemon_path(name: &str) -> String {
    sb(name, "/commands/daemon/logs")
}

/// The output lines' data joined by stream, and the last line.
fn read(r: &Resp) -> (String, String, Value) {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.headers.get("content-type").and_then(|v| v.to_str().ok()), Some("application/x-ndjson"));
    let lines = r.lines();
    let (last, data) = lines.split_last().unwrap();
    let (mut out, mut err) = (String::new(), String::new());
    for l in data {
        match l["stream"].as_str().unwrap() {
            "stdout" => out.push_str(l["data"].as_str().unwrap()),
            "stderr" => err.push_str(l["data"].as_str().unwrap()),
            other => panic!("{other}"),
        }
    }
    (out, err, last.clone())
}

#[tokio::test]
async fn the_daemon_s_output_is_read_as_a_command_s_logs() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    put_daemon(
        &h,
        &name,
        &[(STDOUT, b"one\n"), (STDERR, b"err\n"), (STDOUT, b"two\n")],
        Some(json!({"exit_code": 3, "code": 3, "ended_ms": 5})),
    );
    let r = h.call("assistant", "GET", &daemon_path(&name), None).await;
    let (out, err, last) = read(&r);
    assert_eq!((out.as_str(), err.as_str()), ("one\ntwo\n", "err\n"));
    // The end is a command's: the code, no duration (it is no row of the table).
    assert_eq!(last, json!({"exit_code": 3, "duration_ms": null, "timed_out": false}));
    // The agent was asked as for a command: `attach`, from the start, under the reserved id.
    let attach = h.frames_to("attach");
    assert_eq!(attach.last().unwrap().body["id"], "daemon");
    assert_eq!(attach.last().unwrap().body["offset"], 0);

    // The same query as a command's: the last bytes.
    let r = h.call("assistant", "GET", &format!("{}?tail_bytes=6", daemon_path(&name)), None).await;
    let (out, err, _) = read(&r);
    assert_eq!(format!("{err}{out}").len(), 6);
    assert_eq!(h.frames_to("attach").last().unwrap().body["tail"], 6);
    let r = h.call("assistant", "GET", &format!("{}?tail_bytes=x", daemon_path(&name)), None).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
}

#[tokio::test]
async fn a_sandbox_with_no_daemon_answers_as_an_unknown_command_does() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "GET", &daemon_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(msg.contains("no daemon"), "{msg}");
    // A command unknown is the same code.
    let r = h.call("assistant", "GET", &sb(&name, "/commands/c-99/logs"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // An older guest's agent has no such id either (the fake answers `no_such_command` as it does):
    // that is this answer, not a 500. Another client's sandbox is none of ours.
    let r = h.call("chatbot-a", "GET", &daemon_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // A stopped sandbox has no guest to read: as a command's logs say.
    let persistent = h.create("assistant", json!({"persistent": true})).await;
    assert_eq!(h.call("assistant", "POST", &sb(&persistent, "/stop"), None).await.status, 200);
    let r = h.call("assistant", "GET", &daemon_path(&persistent), None).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"));
}

#[tokio::test]
async fn no_command_is_the_daemon() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    put_daemon(&h, &name, &[(STDOUT, b"x\n")], None);
    // The broker names every command `c-<n>`: a client cannot choose.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "detach": true}))).await;
    let id = r.json()["id"].as_str().unwrap_or("").to_string();
    assert!(id.starts_with("c-"), "{id} {}", String::from_utf8_lossy(&r.body));
    // A body that names an id is refused whole: the field is not one.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "detach": true, "id": "daemon"}))).await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await.json();
    assert!(list["commands"].as_array().unwrap().iter().all(|c| c["id"] != "daemon"), "{list}");
    // The daemon is read through logs and nothing else: it is no row to get, kill or wait for.
    let r = h.call("assistant", "GET", &sb(&name, "/commands/daemon"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "POST", &sb(&name, "/commands/daemon/kill"), Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    assert!(h.frames_to("cmd_kill").is_empty());
    // And the agent refuses the id to a command (the real agent's rule, as the fake has it).
    let guest = h.fake.lock().unwrap().vms.get(&h.vm_id(&name)).map(|v| v.ws.cmds.contains_key("daemon"));
    assert_eq!(guest, Some(false));
}

#[tokio::test]
async fn a_daemon_log_past_the_stream_cap_ends_the_read_and_kills_nothing() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The test config's stream_byte_cap is 4096.
    let chunk = vec![b'x'; 1000];
    let log: Vec<(u8, &[u8])> = (0..10).map(|_| (STDOUT, &chunk[..])).collect();
    put_daemon(&h, &name, &log, None);
    let r = h.call("assistant", "GET", &daemon_path(&name), None).await;
    assert_eq!(r.status, 200);
    let last = r.lines().pop().unwrap();
    assert_eq!(last["error"]["code"], "broker_stream_cap", "{last}");
    assert!(!last["error"]["message"].as_str().unwrap().contains("killed"), "{last}");
    assert!(h.frames_to("cmd_kill").is_empty(), "nothing is killed for a daemon's log");
}
