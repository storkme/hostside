//! The operator's drain switch (SPEC.md, *Draining a host*): the control socket's calls, what
//! it refuses and what it leaves alone, the queue a call with `wait_ms` waits in, the status
//! and the metric, the audit, and a restart in the middle.

mod common;
use common::*;
use hostsided::admin;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::task::JoinHandle;

const DRAIN: &str = "/control/v1/drain";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn spawn_call(h: &H, client: &str, method: &'static str, path: String, body: Value) -> JoinHandle<Resp> {
    let socket = h.sock(client);
    tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(socket).await.unwrap();
        send(io, &Req::new(method, &path).json(&body)).await.unwrap()
    })
}

fn spawn_create(h: &H, client: &str, body: Value) -> JoinHandle<Resp> {
    spawn_call(h, client, "POST", "/v1/sandboxes".into(), body)
}

async fn wait_queued(h: &H, count: usize) {
    // A watchdog for a hang, not a measure.
    tokio::time::timeout(Duration::from_secs(20), async {
        while h.app.waiting_calls() < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// A call that is expected to end by itself: failing here means it hung.
async fn ends<T>(t: JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), t).await.expect("the call did not end").unwrap()
}

async fn put(h: &H, body: Value) -> Resp {
    h.ctl("PUT", DRAIN, Some(body)).await
}

async fn on(h: &H) -> Value {
    let r = put(h, json!({"for_secs": 3600})).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

async fn off(h: &H) -> Resp {
    h.ctl("DELETE", DRAIN, None).await
}

async fn status(h: &H, client: &str) -> Value {
    let r = h.call(client, "GET", "/v1/status", None).await;
    assert_eq!(r.status, 200);
    r.json()
}

fn rfc3339(v: &Value) -> bool {
    let s = v.as_str().unwrap_or("");
    s.len() == 20 && s.ends_with('Z') && s.as_bytes()[10] == b'T' && s.as_bytes()[4] == b'-'
}

fn no_control(s: String) -> String {
    s.split("\n[control]").next().unwrap().to_string()
}

/// The runner's creates: guests made, whatever became of them.
fn boots(h: &H) -> usize {
    h.reqs_to("POST", "/v1/vms").len()
}

fn more_running(s: String) -> String {
    s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 30")
}

fn envs(s: String) -> String {
    s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")
}

// ------------------------------------------------------------------ the calls

#[tokio::test]
async fn the_answer_has_every_key_on_and_off() {
    let h = start_ctl().await;
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let want = ["draining", "reason", "running", "since", "until"];
    // Off: the middle three are null.
    let r = h.ctl("GET", DRAIN, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(keys(&r.json()), want);
    assert_eq!(r.json(), json!({"draining": false, "since": null, "until": null, "reason": null, "running": 0}));
    // On, with no reason and no time: an hour.
    let r = put(&h, json!({})).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a = r.json();
    assert_eq!(keys(&a), want);
    assert_eq!((a["draining"].clone(), a["reason"].clone(), a["running"].clone()), (json!(true), Value::Null, json!(0)));
    assert!(rfc3339(&a["since"]) && rfc3339(&a["until"]), "{a}");
    let secs = |v: &Value| -> i64 {
        // Both are whole seconds: the parts are read back from the text.
        let s = v.as_str().unwrap();
        let (d, t) = s.trim_end_matches('Z').split_once('T').unwrap();
        let dd: Vec<i64> = d.split('-').map(|x| x.parse().unwrap()).collect();
        let tt: Vec<i64> = t.split(':').map(|x| x.parse().unwrap()).collect();
        // A day count that only has to be monotonic and exact in a month's span.
        ((dd[0] * 372 + dd[1] * 31 + dd[2]) * 24 + tt[0]) * 3600 + tt[1] * 60 + tt[2]
    };
    assert_eq!(secs(&a["until"]) - secs(&a["since"]), 3600);
    // GET says the same.
    let g = h.ctl("GET", DRAIN, None).await.json();
    assert_eq!(g, a);
    // Off again: DELETE answers the state, the same shape.
    let r = off(&h).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), json!({"draining": false, "since": null, "until": null, "reason": null, "running": 0}));
}

#[tokio::test]
async fn a_second_put_replaces_the_time_and_the_reason() {
    let h = start_ctl().await;
    let first = put(&h, json!({"reason": "kernel", "for_secs": 7200})).await.json();
    assert_eq!(first["reason"], "kernel");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = put(&h, json!({"reason": "kernel and firmware", "for_secs": 60})).await.json();
    assert_eq!(second["reason"], "kernel and firmware");
    assert_eq!(second["since"], first["since"], "the same drain: it began when the first PUT turned it on");
    assert_ne!(second["until"], first["until"]);
    // A PUT with no reason takes the old one away: it replaces, it does not merge.
    let third = put(&h, json!({})).await.json();
    assert_eq!(third["reason"], Value::Null);
    assert_eq!(third["since"], first["since"]);
    // The time is written: the table has the one row.
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM drain"), 1);
}

#[tokio::test]
async fn a_bad_ask_is_refused_and_changes_nothing() {
    let h = start_ctl().await;
    let bad = [
        json!({"for_secs": 0}),
        json!({"for_secs": -1}),
        json!({"for_secs": 86401}),
        json!({"for_secs": "60"}),
        json!({"for_secs": 1.5}),
        json!({"for_secs": null}),
        json!({"reason": 5}),
        json!({"reason": null}),
        json!({"reason": "a\nb"}),
        json!({"reason": "bell\u{7}"}),
        json!({"reason": "x".repeat(201)}),
        json!({"reasons": "x"}),
        json!({"for": 60}),
        json!({"for_secs": 60, "wait": true}),
    ];
    for b in bad {
        let r = put(&h, b.clone()).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{b}: {}", String::from_utf8_lossy(&r.body));
    }
    // Not an object at all.
    let io = tokio::net::UnixStream::connect(h.csock()).await.unwrap();
    let mut req = Req::new("PUT", DRAIN);
    req.body = b"[1]".to_vec();
    assert_eq!(send(io, &req).await.unwrap().status, 400);
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["draining"], false);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM drain"), 0);
    // The edges that are allowed.
    assert_eq!(put(&h, json!({"for_secs": 1})).await.status, 200);
    assert_eq!(put(&h, json!({"for_secs": 86400, "reason": "é".repeat(200)})).await.status, 200);
    // GET and DELETE take no fields, as the control socket's other calls.
    let r = h.ctl("GET", DRAIN, Some(json!({"for_secs": 5}))).await;
    assert_eq!(r.status, 400);
    let r = h.ctl("DELETE", DRAIN, Some(json!({"x": 1}))).await;
    assert_eq!(r.status, 400);
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["draining"], true);
}

#[tokio::test]
async fn delete_when_it_is_off_is_a_200_and_writes_nothing() {
    let h = start_ctl().await;
    let r = off(&h).await;
    assert_eq!((r.status, r.json()), (200, json!({"draining": false, "since": null, "until": null, "reason": null, "running": 0})));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'drain'"), 0);
    on(&h).await;
    assert_eq!(off(&h).await.status, 200);
    assert_eq!(off(&h).await.status, 200);
    // One on and one off: the second DELETE changed nothing, so it is no row.
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'drain'"), 2);
}

#[tokio::test]
async fn a_clients_socket_has_no_drain() {
    let h = start_ctl().await;
    for method in ["GET", "PUT", "DELETE"] {
        let r = h.call("assistant", method, DRAIN, (method == "PUT").then(|| json!({"for_secs": 60}))).await;
        assert_eq!((r.status, r.code().as_str()), (404, "broker_not_allowed"), "{method}");
    }
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["draining"], false);
    // A call the control socket does not have is its own 404.
    let r = h.ctl("POST", DRAIN, None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
}

// ------------------------------------------------------------------ what it refuses

#[tokio::test]
async fn a_create_is_refused_with_its_own_word_and_boots_nothing() {
    let h = start_ctl().await;
    let r = put(&h, json!({"reason": "kernel upgrade, back by 14:00", "for_secs": 600})).await;
    let until = r.json()["until"].clone();
    let before = boots(&h);
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    let e = &r.json()["error"];
    assert_eq!(e["cap"], "draining");
    assert_eq!(e["until"], until);
    assert!(e.get("scope").is_none(), "{e}");
    let msg = e["message"].as_str().unwrap();
    assert!(msg.contains("draining") && msg.contains("kernel upgrade, back by 14:00"), "the operator's reason is shown: {msg}");
    // Nothing booted, nothing is left: no row, no sandbox in the client's status.
    assert_eq!(boots(&h), before);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes"), 0);
    assert_eq!(status(&h, "assistant").await["sandboxes"], json!([]));
    // It is the same for another client, and for one without a reason.
    let r = put(&h, json!({})).await;
    assert!(r.json()["reason"].is_null());
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"profile": "github"}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert!(!r.json()["error"]["message"].as_str().unwrap().contains("operator says"));
    // A full host's refusal is its own, and keeps its word.
    h.fake.lock().unwrap().limits.slots = 0;
    off(&h).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("capacity")));
    assert!(r.json()["error"].get("until").is_none());
}

#[tokio::test]
async fn a_copy_an_environment_and_a_resume_are_refused_too() {
    let h = start_ctl_with(envs).await;
    let src = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &src).await;
    let src2 = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &src2).await;
    let r = h.call("assistant", "PUT", "/v1/environments/base", Some(json!({"source": {"sandbox": src2}}))).await;
    assert!(r.status == 201, "{}", String::from_utf8_lossy(&r.body));
    on(&h).await;
    let before = (boots(&h), h.reqs_to("POST", "/start").len());
    let rows: i64 = h.sql("SELECT COUNT(*) FROM sandboxes");
    for body in [json!({"source": {"from": src}}), json!({"source": {"environment": "base"}}), json!({"profile": "open", "source": {"git": {"url": "https://github.com/o/r"}}})] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{body}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["error"]["cap"], "draining", "{body}");
    }
    let r = h.call("assistant", "POST", &sb(&src, "/resume"), None).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["cap"], "draining");
    // The resume stays stopped, and resumable once the switch is off.
    assert_eq!(h.status_of(&src), "stopped");
    assert_eq!((boots(&h), h.reqs_to("POST", "/start").len()), before);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes"), rows);
    off(&h).await;
    assert_eq!(h.call("assistant", "POST", &sb(&src, "/resume"), None).await.status, 200);
    assert_eq!(h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "base"}}))).await.status, 201);
}

#[tokio::test]
async fn a_draining_host_leaves_running_sandboxes_alone() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({"persistent": true})).await;
    let b = h.create("assistant", json!({"persistent": true})).await;
    let r = put(&h, json!({"reason": "upgrade"})).await.json();
    assert_eq!(r["running"], 2);
    // A command, an upload, an extend, a resume of a running sandbox (it boots nothing), a stop.
    let c = h.call("assistant", "POST", &sb(&a, "/commands"), Some(json!({"command": "echo", "args": ["hi"]}))).await;
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    let u = h.send("assistant", &Req::new("PUT", &sb(&a, "/files")).gzip(targz(&[("x.txt", b"hello")]))).await;
    assert!(u.status < 300, "an upload: {} {}", u.status, String::from_utf8_lossy(&u.body));
    let x = h.call("assistant", "POST", &sb(&a, "/extend"), Some(json!({"ms": 60000}))).await;
    assert_eq!(x.status, 200, "{}", String::from_utf8_lossy(&x.body));
    let before = boots(&h);
    let r = h.call("assistant", "POST", &sb(&a, "/resume"), None).await;
    assert_eq!(r.status, 200, "a resume of a running sandbox boots nothing: {}", String::from_utf8_lossy(&r.body));
    assert_eq!(boots(&h), before);
    h.stop("assistant", &b).await;
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 1);
    // The stopped one cannot come back until the switch is off.
    let r = h.call("assistant", "POST", &sb(&b, "/resume"), None).await;
    assert_eq!(r.status, 403);
    h.stop("assistant", &a).await;
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 0);
    assert_eq!(h.call("assistant", "DELETE", &sb(&b, ""), None).await.status, 204);
}

// ------------------------------------------------------------------ status and the metric

#[tokio::test]
async fn status_and_the_gauge_agree_with_the_refusals() {
    let h = start_ctl().await;
    let gauge = |m: &str| m.lines().find(|l| l.starts_with("hostside_draining ")).map(str::to_string);
    let m = h.metrics().await;
    assert!(m.contains("# TYPE hostside_draining gauge"), "{m}");
    assert_eq!(gauge(&m).as_deref(), Some("hostside_draining 0"));
    for c in ["assistant", "chatbot-a", "chatbot-b"] {
        assert_eq!(status(&h, c).await["draining"], Value::Null, "the key is always there, null when off");
    }
    let on = put(&h, json!({"reason": "upgrade", "for_secs": 900})).await.json();
    for c in ["assistant", "chatbot-a", "chatbot-b"] {
        let d = status(&h, c).await["draining"].clone();
        assert_eq!(d, json!({"since": on["since"], "until": on["until"], "reason": "upgrade"}), "{c}");
    }
    assert_eq!(gauge(&h.metrics().await).as_deref(), Some("hostside_draining 1"));
    assert_eq!(h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await.status, 403);
    // No reason: null, not absent.
    put(&h, json!({})).await;
    assert_eq!(status(&h, "assistant").await["draining"]["reason"], Value::Null);
    off(&h).await;
    assert_eq!(status(&h, "assistant").await["draining"], Value::Null);
    assert_eq!(gauge(&h.metrics().await).as_deref(), Some("hostside_draining 0"));
    assert_eq!(h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await.status, 201);
    let m = h.metrics().await;
    assert!(m.contains("hostside_control_actions_total{action=\"drain\"} 2"), "{m}");
    assert!(m.contains("hostside_control_actions_total{action=\"drain_off\"} 1"), "{m}");
}

#[tokio::test]
async fn a_switch_whose_time_has_passed_is_off_everywhere() {
    let h = start_ctl().await;
    on(&h).await;
    // The row, as a broker that was down past its time finds it.
    h.sql_exec("UPDATE drain SET until = ?1", [hostsided::now() - 5]);
    let r = restart(&h, |s| s).await;
    let _keep = &r;
    let d = status(&h, "assistant").await["draining"].clone();
    assert_eq!(d, Value::Null);
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["draining"], false);
    let io = tokio::net::TcpStream::connect(r.metrics_addr.unwrap()).await.unwrap();
    let m = send(io, &Req::new("GET", "/metrics")).await.unwrap();
    assert!(String::from_utf8_lossy(&m.body).contains("hostside_draining 0"));
    assert_eq!(h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await.status, 201);
}

// ------------------------------------------------------------------ the queue

#[tokio::test]
async fn a_call_with_wait_ms_waits_in_order_until_the_switch_is_deleted() {
    let h = start_ctl_with(more_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    on(&h).await;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    wait_queued(&h, 1).await;
    let second = spawn_create(&h, "chatbot-a", json!({"profile": "github", "wait_ms": 600000}));
    wait_queued(&h, 2).await;
    // The status says what each waits for, in the words of the switch.
    let w = status(&h, "assistant").await["waiting"].clone();
    assert_eq!(w[0]["waits_for"], "draining", "{w}");
    assert_eq!(w[0]["kind"], "create");
    // A call that does not wait is refused at once with the switch's word, not "others are waiting".
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("draining")));
    assert_eq!(boots(&h), 0);
    off(&h).await;
    let (a, b) = (ends(first).await, ends(second).await);
    assert_eq!((a.status, b.status), (201, 201), "{} / {}", String::from_utf8_lossy(&a.body), String::from_utf8_lossy(&b.body));
    // First come, first served: the first to ask was the first to boot.
    let ids: Vec<String> = h.reqs_to("POST", "/v1/vms").iter().map(|r| r.json()["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids.len(), 2);
    let order: Vec<String> = h.sql::<String>("SELECT group_concat(agent, ',') FROM (SELECT agent FROM sandboxes ORDER BY id)").split(',').map(str::to_string).collect();
    assert_eq!(order, ["assistant", "chatbot-a"]);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn the_queue_wakes_when_the_time_runs_out_with_no_other_event() {
    let h = start_ctl().await;
    // Nothing else wakes it: the slow re-check is an hour away, and nobody deletes.
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    assert_eq!(put(&h, json!({"for_secs": 1})).await.status, 200);
    let waiter = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    let behind = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    let r = ends(waiter).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ends(behind).await.status, 201);
    assert_eq!(status(&h, "assistant").await["draining"], Value::Null);
}

#[tokio::test]
async fn a_wait_that_runs_out_says_it_was_draining() {
    let h = start_ctl().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let on = put(&h, json!({"reason": "firmware"})).await.json();
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 300}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    let e = &r.json()["error"];
    assert_eq!((e["cap"].clone(), e["until"].clone()), (json!("draining"), on["until"].clone()));
    let msg = e["message"].as_str().unwrap();
    assert!(msg.starts_with("waited 0 s and this host is still draining, until "), "{msg}");
    assert!(msg.contains("firmware"), "{msg}");
    assert_eq!(h.app.waiting_calls(), 0);
    assert_eq!(boots(&h), 0);
}

#[tokio::test]
async fn a_shorter_put_wakes_the_waiters_to_the_new_time() {
    let h = start_ctl().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    on(&h).await;
    let waiter = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    wait_queued(&h, 1).await;
    assert_eq!(put(&h, json!({"for_secs": 1})).await.status, 200);
    assert_eq!(ends(waiter).await.status, 201);
    // And a longer one keeps them waiting: they read the new end, not the old.
    let h = start_ctl().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    // Not 1: the end is kept in whole seconds, so that could be over before the create is queued.
    assert_eq!(put(&h, json!({"for_secs": 3})).await.status, 200);
    let waiter = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    wait_queued(&h, 1).await;
    assert_eq!(put(&h, json!({"for_secs": 3600})).await.status, 200);
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert!(!waiter.is_finished(), "the end moved out, and the waiter is still waiting");
    assert_eq!(boots(&h), 0);
    off(&h).await;
    assert_eq!(ends(waiter).await.status, 201);
}

#[tokio::test]
async fn a_resume_waits_for_the_end_too() {
    let h = start_ctl().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let a = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &a).await;
    on(&h).await;
    let waiter = spawn_call(&h, "assistant", "POST", sb(&a, "/resume"), json!({"wait_ms": 600000}));
    wait_queued(&h, 1).await;
    let w = status(&h, "assistant").await["waiting"].clone();
    assert_eq!((w[0]["kind"].clone(), w[0]["waits_for"].clone()), (json!("resume"), json!("draining")));
    assert_eq!(h.status_of(&a), "stopped");
    off(&h).await;
    assert_eq!(ends(waiter).await.status, 200);
    assert_eq!(h.status_of(&a), "running");
}

#[tokio::test]
async fn a_call_waiting_for_a_running_place_meets_the_switch_when_the_place_frees() {
    let h = start_ctl_with(|s| s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 1")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let waiter = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    wait_queued(&h, 1).await;
    assert_eq!(status(&h, "assistant").await["waiting"][0]["waits_for"], "running");
    on(&h).await;
    h.stop("assistant", &first).await;
    // The place is free, and the switch is on: the call now waits for the switch.
    h.until("the call to wait for the switch", |_| h.app.waiting_calls() == 1).await;
    for _ in 0..200 {
        if status(&h, "assistant").await["waiting"][0]["waits_for"] == "draining" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status(&h, "assistant").await["waiting"][0]["waits_for"], "draining");
    assert_eq!(boots(&h), 1);
    off(&h).await;
    assert_eq!(ends(waiter).await.status, 201);
}

// ------------------------------------------------------------------ the count, and the race

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_counts_a_create_admitted_before_it() {
    let h = start_ctl().await;
    let (reached_tx, reached) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    h.app.gate_next_admission(reached_tx, release_rx);
    let create = spawn_create(&h, "assistant", json!({}));
    // The create has passed its caps, and holds the table: its row is not written yet.
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(30)).expect("the create reached its admission")).await.unwrap();
    let drain = spawn_call_ctl(&h, "PUT", json!({"reason": "r"}));
    release.send(()).unwrap();
    let c = ends(create).await;
    let d = ends(drain).await;
    // The create saw the switch off, so it booted, and the answer has it: never 0 with it booting.
    assert_eq!(c.status, 201, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(d.json()["running"], 1, "{}", String::from_utf8_lossy(&d.body));
    assert_eq!(boots(&h), 1);
    // Whoever asks after the answer is refused.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(r.json()["error"]["cap"], "draining");
    assert_eq!(boots(&h), 1);
}

/// A boot the runner is making when the switch comes: the table has it `starting`, so the answer
/// counts it though the runner lists no guest yet, and it goes on to run.
#[tokio::test]
async fn a_boot_already_asked_of_the_runner_is_counted_and_goes_on() {
    let h = std::sync::Arc::new(start_ctl().await);
    let hold = Hold::new("POST /v1/vms {");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let create = spawn_create(&h, "assistant", json!({}));
    hold.reached.notified().await;
    let d = put(&h, json!({})).await;
    assert_eq!(d.json()["running"], 1, "{}", String::from_utf8_lossy(&d.body));
    assert_eq!(h.sql::<String>("SELECT status FROM sandboxes"), "starting");
    hold.open.notify_one();
    assert_eq!(ends(create).await.status, 201);
    // A resume that is held at the runner's start is counted the same way.
    off(&h).await;
    let a = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &a).await;
    let hold = Hold::new("/start");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let resume = spawn_call(&h, "assistant", "POST", sb(&a, "/resume"), json!({}));
    hold.reached.notified().await;
    let d = put(&h, json!({})).await;
    assert_eq!(d.json()["running"], 2, "the first create's guest, which runs, and the resume: {}", String::from_utf8_lossy(&d.body));
    hold.open.notify_one();
    assert_eq!(ends(resume).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_counts_a_resume_admitted_before_it() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &a).await;
    let (reached_tx, reached) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    h.app.gate_next_admission(reached_tx, release_rx);
    let resume = spawn_call(&h, "assistant", "POST", sb(&a, "/resume"), json!({}));
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(30)).expect("the resume reached its admission")).await.unwrap();
    let drain = spawn_call_ctl(&h, "PUT", json!({}));
    release.send(()).unwrap();
    let r = ends(resume).await;
    let d = ends(drain).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.json()["running"], 1, "{}", String::from_utf8_lossy(&d.body));
}

fn spawn_call_ctl(h: &H, method: &'static str, body: Value) -> JoinHandle<Resp> {
    let sock = h.csock();
    tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(sock).await.unwrap();
        send(io, &Req::new(method, DRAIN).json(&body)).await.unwrap()
    })
}

/// Many creates against a PUT: every guest the host made is one the answer counted, whenever the
/// switch came between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_create_slips_through_between_the_switch_and_a_boot() {
    for _ in 0..3 {
        let h = start_ctl_with(more_running).await;
        h.fake.lock().unwrap().limits.slots = 64;
        let creates: Vec<_> = (0..16).map(|_| spawn_create(&h, "assistant", json!({}))).collect();
        tokio::task::yield_now().await;
        let drain = spawn_call_ctl(&h, "PUT", json!({}));
        let counted = ends(drain).await.json()["running"].as_i64().unwrap();
        let mut booted = 0;
        for c in creates {
            let r = ends(c).await;
            match (r.status, r.json()["error"]["cap"].as_str()) {
                (201, _) => booted += 1,
                (403, Some("draining")) => {}
                other => panic!("{other:?}: {}", String::from_utf8_lossy(&r.body)),
            }
        }
        assert_eq!(booted, counted, "what booted is what the answer to the PUT counted");
        assert_eq!(boots(&h) as i64, booted);
        assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], booted);
    }
}

#[tokio::test]
async fn running_is_counted_from_the_table_and_from_the_runner() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({})).await;
    let _b = h.create("chatbot-a", json!({"profile": "github"})).await;
    assert_eq!(on(&h).await["running"], 2);
    // The table says stopped, the runner still has the guest: it counts.
    h.sql_exec("UPDATE sandboxes SET status = 'stopped' WHERE name = ?1", [&a]);
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 2);
    // The table says running, the runner has none of it (a guest stopped on its own): the table counts it
    // until the sweep has recorded the end.
    h.sql_exec("UPDATE sandboxes SET status = 'running' WHERE name = ?1", [&a]);
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&a)).unwrap().state = "stopped".into();
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 2);
    // A runner that does not answer its list: the count is not known, and the call answers.
    h.fake.lock().unwrap().fail_on = Some(("GET /v1/vms ".into(), 500, json!({"error": {"code": "internal"}})));
    let r = h.ctl("GET", DRAIN, None).await;
    assert_eq!((r.status, r.json()["running"].clone()), (200, Value::Null));
    h.fake.lock().unwrap().fail_on = None;
    // Not from the last sweep's gauge: stopping changes the count at once, with no sweep between.
    h.stop("chatbot-a", &h.sql::<String>("SELECT name FROM sandboxes WHERE agent = 'chatbot-a'")).await;
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 1);
}

/// The table alone may miss a guest (the sweep can fail an abandoned `starting` row before it has
/// listed the runner), so a runner that does not list leaves the count unknown: `null` on GET,
/// PUT and DELETE, never a number from the table alone.
#[tokio::test]
async fn a_runner_that_does_not_list_leaves_the_count_unknown() {
    let h = start_ctl().await;
    let _a = h.create("assistant", json!({})).await;
    // The fake fails one request each time it is set.
    let fail = || h.fake.lock().unwrap().fail_on = Some(("GET /v1/vms ".into(), 500, json!({"error": {"code": "internal"}})));
    let every_key = |v: &Value| v.as_object().unwrap().len() == 5;
    fail();
    let r = put(&h, json!({"reason": "kernel"})).await;
    assert_eq!(r.status, 200);
    assert!(every_key(&r.json()));
    assert_eq!((r.json()["draining"].clone(), r.json()["running"].clone()), (json!(true), Value::Null));
    fail();
    let r = h.ctl("GET", DRAIN, None).await;
    assert_eq!((r.json()["draining"].clone(), r.json()["running"].clone()), (json!(true), Value::Null));
    fail();
    let r = off(&h).await;
    assert_eq!((r.status, r.json()["draining"].clone(), r.json()["running"].clone()), (200, json!(false), Value::Null));
    // The runner answers again: a number again.
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 1);
}

/// The switch is read after the count: one whose time ran out during a slow list is answered
/// `draining: false`, on a PUT and on a GET.
#[tokio::test]
async fn a_switch_that_ends_during_a_slow_list_is_answered_off() {
    let h = std::sync::Arc::new(start_ctl().await);
    let hold = Hold::new("GET /v1/vms");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let h2 = h.clone();
    let slow_put = tokio::spawn(async move { put(&h2, json!({"for_secs": 1})).await });
    hold.reached.notified().await;
    // The time is whole seconds: two seconds is past it whatever the second's phase.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    hold.open.notify_one();
    let r = ends(slow_put).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), json!({"draining": false, "since": null, "until": null, "reason": null, "running": 0}));
    // A GET the same.
    put(&h, json!({"for_secs": 1})).await;
    let hold = Hold::new("GET /v1/vms");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let h2 = h.clone();
    let slow_get = tokio::spawn(async move { h2.ctl("GET", DRAIN, None).await });
    hold.reached.notified().await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    hold.open.notify_one();
    let r = ends(slow_get).await;
    assert_eq!(r.json()["draining"], false, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["until"], Value::Null);
}

/// A resume whose answer from the runner was lost: the guest reads stopped, and the runner may
/// still boot it. The count is unknown until the sweep has settled the boot.
#[tokio::test]
async fn a_resume_that_was_not_answered_leaves_the_count_unknown() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &a).await;
    on(&h).await;
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 0);
    h.sql_exec("UPDATE sandboxes SET boot_asked_ms = 9999999999999 WHERE name = ?1", [&a]);
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], Value::Null);
    h.sweep(0).await;
    assert_eq!(h.ctl("GET", DRAIN, None).await.json()["running"], 0);
}

/// The switch goes off and on again while a GET counts, and a sandbox boots between. The count
/// began before that boot and would say 0 beside `draining: true`: it is taken again.
#[tokio::test]
async fn a_count_the_switch_was_off_in_is_taken_again() {
    let h = std::sync::Arc::new(start_ctl().await);
    on(&h).await;
    let hold = Hold::new("GET /v1/vms");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let h2 = h.clone();
    let slow_get = tokio::spawn(async move { h2.ctl("GET", DRAIN, None).await });
    hold.reached.notified().await;
    off(&h).await;
    let a = h.create("assistant", json!({})).await;
    // Not in the list the held answer gives either: only the table, read again, has it.
    let id = h.vm_id(&a);
    h.fake.lock().unwrap().vms.remove(&id).unwrap();
    on(&h).await;
    hold.open.notify_one();
    let r = ends(slow_get).await;
    assert_eq!((r.json()["draining"].clone(), r.json()["running"].clone()), (json!(true), json!(1)));
}

#[tokio::test]
async fn a_guest_of_another_database_is_not_counted() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({})).await;
    // The guest is another database's now (its id has another tag), and this table does not run it.
    h.sql_exec("UPDATE sandboxes SET status = 'stopped' WHERE name = ?1", [&a]);
    {
        let mut f = h.fake.lock().unwrap();
        let vm = f.vms.remove(&h.vm_id(&a)).unwrap();
        f.vms.insert("v-zzzzzz-1".into(), vm);
    }
    assert_eq!(on(&h).await["running"], 0);
}

// ------------------------------------------------------------------ the audit

#[tokio::test]
async fn the_audit_says_who_set_it_and_when_it_ended() {
    let h = start_ctl().await;
    put(&h, json!({"reason": "kernel", "for_secs": 600})).await;
    put(&h, json!({"reason": "kernel and firmware"})).await;
    off(&h).await;
    let row: String = h.sql("SELECT details FROM audit WHERE kind = 'drain' ORDER BY id LIMIT 1");
    let d: Value = serde_json::from_str(&row).unwrap();
    assert_eq!((d["by"].clone(), d["on"].clone(), d["reason"].clone(), d["for_secs"].clone()), (json!("control"), json!(true), json!("kernel"), json!(600)));
    assert!(rfc3339(&d["since"]) && rfc3339(&d["until"]));
    assert_eq!(h.sql::<String>("SELECT agent FROM audit WHERE kind = 'drain' LIMIT 1"), "(control)");
    let now = hostsided::now_ms();
    let args = ["--config".to_string(), h.config.to_str().unwrap().to_string(), "--kind".into(), "drain".into()];
    let text = admin::audit(&args, now).unwrap();
    let lines: Vec<&str> = text.lines().skip(1).collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].contains("drain on until") && lines[0].contains("reason kernel (by control)"), "{text}");
    assert!(lines[1].contains("drain replaced until") && lines[1].contains("reason kernel and firmware"), "{text}");
    assert!(lines[2].contains("drain off (by control)"), "{text}");
}

// ------------------------------------------------------------------ restarts

async fn restart(h: &H, tweak: impl FnOnce(String) -> String) -> hostsided::Running {
    common::restart(h, tweak).await
}

#[tokio::test]
async fn a_restart_in_the_middle_keeps_the_switch_and_its_end() {
    let h = start_ctl().await;
    let on = put(&h, json!({"reason": "upgrade", "for_secs": 1800})).await.json();
    let _again = restart(&h, |s| s).await;
    let r = h.ctl("GET", DRAIN, None).await.json();
    assert_eq!((r["draining"].clone(), r["since"].clone(), r["until"].clone(), r["reason"].clone()), (json!(true), on["since"].clone(), on["until"].clone(), json!("upgrade")));
    let c = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((c.status, c.json()["error"]["cap"].clone()), (403, json!("draining")));
    assert_eq!(status(&h, "assistant").await["draining"]["reason"], "upgrade");
    // The end is the one written.
    assert_eq!(c.json()["error"]["until"], on["until"]);
}

#[tokio::test]
async fn a_switch_left_by_an_earlier_config_still_ends_at_its_time() {
    let h = start_ctl().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    put(&h, json!({"for_secs": 1})).await;
    // The broker comes back with no `[control]`: nothing can turn the switch on or off, and it holds.
    let again = restart(&h, no_control).await;
    again.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let waiter = spawn_create(&h, "assistant", json!({"wait_ms": 600000}));
    // It ends by itself, and the call goes on.
    assert_eq!(ends(waiter).await.status, 201);
    assert_eq!(status(&h, "assistant").await["draining"], Value::Null);
}

#[tokio::test]
async fn without_a_control_socket_a_left_switch_refuses_until_its_time() {
    let h = start_ctl().await;
    put(&h, json!({"for_secs": 3600, "reason": "left"})).await;
    let _again = restart(&h, no_control).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("draining")));
    assert_eq!(status(&h, "assistant").await["draining"]["reason"], "left");
}
