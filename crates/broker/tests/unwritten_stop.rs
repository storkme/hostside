//! HS-316: a stop whose guest ends but whose disk the drive did not take: the runner answers
//! `internal`, and the guest reads back `stopped`. The end is recorded once, at once, and only
//! the client's own stop answers an error: what a delete, an operator's stop and the sweep asked
//! for is done.

mod common;
use common::*;
use serde_json::{json, Value};

const ME: &str = "assistant";
/// The CPU time the fake runner reports of a session.
const CPU: i64 = 1433;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// A running sandbox, on a host whose every stop from now on leaves its disk unwritten.
async fn running(h: &H, persistent: bool) -> String {
    let name = h.create(ME, json!({"persistent": persistent})).await;
    h.fake.lock().unwrap().unwritten_stops_after = Some(0);
    name
}

/// The sessions recorded as ended, and the CPU time charged.
fn charged(h: &H, name: &str) -> (i64, i64) {
    (
        h.sql(&format!("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND sandbox = '{name}'")),
        h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"),
    )
}

#[tokio::test]
async fn the_clients_stop_answers_the_failure_and_the_sandbox_is_stopped_at_once() {
    let h = start_ctl().await;
    let name = running(&h, true).await;
    let r = h.call(ME, "POST", &sb(&name, "/stop"), None).await;
    let e = r.json()["error"].clone();
    assert_eq!((r.status, &e["code"], &e["upstream_status"], &e["upstream_code"]), (502, &json!("broker_upstream"), &json!(500), &json!("internal")), "{e}");
    assert_eq!(e["message"], format!("{name} is stopped, but its disk may not be on the host's drive: a power cut there could lose its last changes"));
    assert_eq!(charged(&h, &name), (1, CPU));

    // What a client may do next finds a stopped sandbox, not one the row still says runs.
    let show = |v: Value| v["status"].clone();
    assert_eq!(show(h.call(ME, "GET", &sb(&name, ""), None).await.json()), "stopped");
    let again = h.call(ME, "POST", &sb(&name, "/stop"), None).await;
    assert_eq!((again.status, show(again.json())), (200, json!("stopped")), "the failure is said once");
    h.sweep(0).await;
    assert_eq!(charged(&h, &name), (1, CPU), "and the session charged once");
    let r = h.call(ME, "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, show(r.json())), (200, json!("running")));

    // It runs again: a delete stops it first, and is not held up by the drive.
    let vm = h.vm_id(&name);
    let r = h.call(ME, "DELETE", &sb(&name, ""), None).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{vm}/stop")).len(), 2, "both stops went to the runner");
    assert_eq!(h.status_of(&name), "deleted");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm), "the guest is gone");
    assert_eq!(charged(&h, &name), (2, 2 * CPU));
}

/// One that is not kept is deleted after its stop, whatever the stop answered.
#[tokio::test]
async fn a_throwaway_is_deleted_after_it() {
    let h = start_ctl().await;
    let name = running(&h, false).await;
    assert_eq!(h.call(ME, "POST", &sb(&name, "/stop"), None).await.status, 502);
    h.until("the delete after the stop", |h| h.status_of(&name) == "deleted").await;
    assert_eq!(charged(&h, &name), (1, CPU));
}

/// The operator's stop: the sandbox is stopped and held, which is what was asked.
#[tokio::test]
async fn the_operators_stop_keeps_its_hold() {
    let h = start_ctl().await;
    let name = running(&h, true).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    let v = r.json();
    assert_eq!((r.status, &v["status"], &v["held"]), (200, &json!("stopped"), &json!(true)), "{v}");
    assert_eq!(charged(&h, &name), (1, CPU));
    let r = h.call(ME, "POST", &sb(&name, "/resume"), None).await;
    assert_ne!(r.status, 200, "a held sandbox is not resumed: {}", r.json());
    assert_eq!(h.status_of(&name), "stopped");
}

/// The sweep's stop of a guest the table does not count as running is charged, once.
#[tokio::test]
async fn a_strays_end_is_recorded_once() {
    let h = start_ctl().await;
    let name = running(&h, true).await;
    h.sql_exec("UPDATE sandboxes SET status = 'failed' WHERE name = ?1", [&name]);
    let vm = h.vm_id(&name);
    h.sweep(0).await;
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{vm}/stop")).len(), 1);
    assert_eq!(charged(&h, &name), (1, CPU));
}

/// A stop that fails with the guest still running is a failure, for everyone, as ever.
#[tokio::test]
async fn a_stop_that_leaves_the_guest_running_is_no_stop() {
    let h = start_ctl().await;
    let name = h.create(ME, json!({"persistent": true})).await;
    for (method, path) in [("POST", "/stop"), ("DELETE", "")] {
        h.fake.lock().unwrap().fail_on = Some(("/stop ".into(), 500, json!({"error": {"code": "internal", "message": "no"}})));
        let r = h.call(ME, method, &sb(&name, path), None).await;
        assert_eq!((r.status, r.json()["error"]["message"].clone()), (502, json!("the runner failed a stop (500, internal)")));
        assert_eq!(h.status_of(&name), "running");
    }
    assert_eq!(charged(&h, &name), (0, 0));
}
