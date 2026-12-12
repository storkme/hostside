//! B103: one deadline over the whole of a buffered runner call, its connection, its answer's head
//! and its body: a runner that sends the head and stalls in the body is given up on at the
//! call's limit, and what the call held (a client's environments lock, a sandbox's turn) goes
//! with it. A refusal's body read by a streaming call (a console's) has the same deadline. Its
//! own binary: the shortened limit is the whole process's.

mod common;
use common::*;
use serde_json::{json, Value};
use std::time::Duration;

const LIMIT_MS: u64 = 1500;

async fn start_short() -> H {
    hostsided::runner::shorten_calls_for_tests(LIMIT_MS);
    start_with(|s| s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")).await
}

/// A stopped kept sandbox of the assistant's: its name and guest.
async fn kept(h: &H) -> (String, String) {
    let s = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &s).await;
    let vm = h.vm_id(&s);
    (s, vm)
}

/// The call, or a panic once it has taken far longer than the call's limit.
async fn within(h: &H, method: &str, path: &str, body: Option<Value>) -> Resp {
    tokio::time::timeout(Duration::from_secs(15), h.call("assistant", method, path, body))
        .await
        .unwrap_or_else(|_| panic!("{method} {path}: not given up on at the runner call's limit"))
}

/// A seal whose answer's body stalls: the `PUT` is `broker_upstream` at the limit, and its lock
/// and the sandbox's turn are let go: sent again, it is made.
#[tokio::test]
async fn a_seal_whose_body_stalls() {
    let h = start_short().await;
    let (s, vm) = kept(&h).await;
    h.fake.lock().unwrap().stall_body = Some(format!("POST /v1/vms/{vm}/seal"));
    let body = json!({"source": {"sandbox": s}});
    let r = within(&h, "PUT", "/v1/environments/e", Some(body.clone())).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".to_string()), "{}", String::from_utf8_lossy(&r.body));
    let r = within(&h, "PUT", "/v1/environments/e", Some(body)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

/// A delete whose refusal's body stalls: the client's `DELETE` is 204 at the limit, the disk
/// left owed, and the sweep deletes it.
#[tokio::test]
async fn a_delete_whose_body_stalls() {
    let h = start_short().await;
    let (s, vm) = kept(&h).await;
    let r = within(&h, "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": s}}))).await;
    assert_eq!(r.status, 201);
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_on = Some((format!("DELETE /v1/vms/{vm}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
        f.stall_body = Some(format!("DELETE /v1/vms/{vm}"));
    }
    let r = within(&h, "DELETE", "/v1/environments/e", None).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 1, "still owed");
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 0);
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm));
}

/// A console read whose refusal's body stalls: `broker_upstream` at the limit.
#[tokio::test]
async fn a_console_refusal_whose_body_stalls() {
    let h = start_short().await;
    let s = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&s);
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_on = Some((format!("GET /v1/vms/{vm}/console"), 500, json!({"error": {"code": "internal", "message": "no"}})));
        f.stall_body = Some(format!("GET /v1/vms/{vm}/console"));
    }
    let r = within(&h, "GET", &format!("/v1/sandboxes/{s}/console"), None).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".to_string()), "{}", String::from_utf8_lossy(&r.body));
}
