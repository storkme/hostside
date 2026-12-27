//! `stopped_reason` on the sandbox object: why a `stopped` sandbox is stopped, as its `stopped`
//! notice's `reason` says it (or `stop`, for the client's own stop, which sends none). One
//! function decides both, so they never disagree; a crash is never shown as `stop`, whichever of
//! the sweep and a client's call sees it first.

mod common;
use common::*;
use common::fake_runner::Hold;
use rusqlite::params;
use serde_json::{json, Value};
use std::time::Duration;

const ME: &str = "assistant";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ctl(name: &str, rest: &str) -> String {
    format!("/control/v1/sandboxes/{name}{rest}")
}

async fn kept(h: &H) -> String {
    h.create(ME, json!({"persistent": true})).await
}

/// The object as `GET` answers it.
async fn object(h: &H, name: &str) -> Value {
    object_of(h, ME, name).await
}

async fn object_of(h: &H, client: &str, name: &str) -> Value {
    h.call(client, "GET", &sb(name, ""), None).await.json()
}

/// (`status`, `stopped_reason`) of a sandbox object.
fn why(o: &Value) -> (String, Option<String>) {
    (o["status"].as_str().unwrap().into(), o["stopped_reason"].as_str().map(str::to_string))
}

/// The `stopped` notices of a sandbox, their reasons.
async fn reasons(h: &H, name: &str) -> Vec<String> {
    reasons_of(h, ME, name).await
}

async fn reasons_of(h: &H, client: &str, name: &str) -> Vec<String> {
    h.notices(client)
        .await
        .iter()
        .filter(|n| n["type"] == "stopped" && n["sandbox"] == name)
        .map(|n| n["reason"].as_str().unwrap().to_string())
        .collect()
}

fn crash(h: &H, name: &str) {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().crash(&vm);
    assert_eq!(h.status_of(name), "running", "the sweep has not seen it");
}

/// What the table keeps, and what the control socket's list says.
async fn elsewhere(h: &H, name: &str, want: &str) {
    assert_eq!(h.sql::<Option<String>>(&format!("SELECT stopped_reason FROM sandboxes WHERE name = '{name}'")).as_deref(), Some(want), "the table");
    let boxes = h.ctl("GET", "/control/v1/sandboxes", None).await.json()["sandboxes"].clone();
    let mine = boxes.as_array().unwrap().iter().find(|s| s["name"] == name).unwrap();
    assert_eq!((mine["status"].clone(), mine["stopped_reason"].clone()), (json!("stopped"), json!(want)), "the control list: {mine}");
}

#[tokio::test]
async fn a_running_sandbox_has_no_reason_and_the_clients_own_stop_says_stop() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    assert_eq!(why(&object(&h, &name).await), ("running".into(), None));
    // The list and the status say the same.
    let list = h.call(ME, "GET", "/v1/sandboxes", None).await.json();
    assert_eq!(why(&list["sandboxes"][0]), ("running".into(), None));
    let r = h.stop(ME, &name).await;
    let o = r.json();
    assert_eq!(why(&o), ("stopped".into(), Some("stop".into())), "the stop's answer: {o}");
    assert!(o["usage"]["duration_ms"].as_i64().unwrap() > 0);
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("stop".into())));
    let list = h.call(ME, "GET", "/v1/sandboxes", None).await.json();
    assert_eq!(why(&list["sandboxes"][0]), ("stopped".into(), Some("stop".into())));
    assert!(reasons(&h, &name).await.is_empty(), "the client's own stop sends no notice");
    elsewhere(&h, &name, "stop").await;
    // A stop again changes nothing.
    let o = h.call(ME, "POST", &sb(&name, "/stop"), None).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("stop".into())));
    // And a sandbox that is not kept is deleted by its stop, as ever: no reason for a deleted one.
    let tmp = h.create(ME, json!({})).await;
    let o = h.stop(ME, &tmp).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("stop".into())));
    h.until("the delete after the stop", |h| h.status_of(&tmp) == "deleted").await;
    assert_eq!(h.call(ME, "GET", &sb(&tmp, ""), None).await.status, 404);
}

/// A stop that finds the guest already ended on its own says so, as the metric does, and the
/// notice says the same word (HS-96, HS-97): never `stop`.
#[tokio::test]
async fn a_stop_that_finds_the_guest_crashed_says_crash() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    crash(&h, &name);
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "{o}");
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    assert_eq!(reasons(&h, &name).await, ["crash"]);
    elsewhere(&h, &name, "crash").await;
    // The sweep finds it recorded: one notice, one end.
    h.sweep(0).await;
    assert_eq!(reasons(&h, &name).await, ["crash"]);
    let m = h.metrics().await;
    let ends = |reason: &str| m.lines().find(|l| l.starts_with(&format!("hostside_guest_ends_total{{reason=\"{reason}\"}} "))).unwrap_or("").to_string();
    assert_eq!(ends("crash"), "hostside_guest_ends_total{reason=\"crash\"} 1", "{m}");
    assert_eq!(ends("stop"), "hostside_guest_ends_total{reason=\"stop\"} 0", "the metric says crash too: {m}");
}

/// The other order: the sweep records the crash first, and the client's stop, which then has
/// nothing to stop, answers the row's word.
#[tokio::test]
async fn a_stop_after_the_sweep_recorded_the_crash_says_crash() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    crash(&h, &name);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(reasons(&h, &name).await, ["crash"]);
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "{o}");
    assert!(h.reqs_to("POST", "/stop").is_empty(), "nothing was asked of the runner");
    assert_eq!(reasons(&h, &name).await, ["crash"], "told once");
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
}

/// The two calls at once: the guest crashes while the sweep is reading it under the row's lock,
/// and the client's stop comes in meanwhile. The stop waits for the lock, and whichever of the
/// two records the end, the answer is `crash` and the client is told `crash` once.
#[tokio::test]
async fn a_stop_during_the_sweeps_record_of_a_crash_says_crash() {
    let h = std::sync::Arc::new(start_ctl().await);
    let name = kept(&h).await;
    let vm = h.vm_id(&name);
    crash(&h, &name);
    let held = Hold::new(format!("GET /v1/vms/{vm}"));
    h.fake.lock().unwrap().holds.push(held.clone());
    let sweep = async { h.sweep(0).await };
    let stop = async {
        held.reached.notified().await;
        // The stop comes in while the sweep holds the row's lock, and waits for it.
        let (h, name) = (h.clone(), name.clone());
        let o = tokio::spawn(async move { h.stop(ME, &name).await.json() });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!o.is_finished(), "the stop waits for the row's lock");
        held.open.notify_one();
        o.await.unwrap()
    };
    let (_, o) = tokio::join!(sweep, stop);
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "{o}");
    assert_eq!(reasons(&h, &name).await, ["crash"]);
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"crash\"} 1"), "{m}");
}

/// The other way round: the crash lands as the runner is about to serve the client's stop, which
/// it then refuses, and the sweep comes behind. Still `crash`, told once.
#[tokio::test]
async fn a_crash_just_before_the_runner_serves_the_stop_is_the_guests_own_end() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().end_before = Some((format!("POST /v1/vms/{vm}/stop"), vm.clone()));
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "{o}");
    assert_eq!(reasons(&h, &name).await, ["crash"]);
    h.sweep(0).await;
    assert_eq!(reasons(&h, &name).await, ["crash"], "the sweep adds nothing");
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"crash\"} 1"), "{m}");
}

/// Every end the runner names is told by its own word, on the row as in the notice, when the
/// sweep records it.
#[tokio::test]
async fn the_sweeps_record_of_an_end_keeps_the_runners_word() {
    let h = start_ctl().await;
    let oom = h.create("chatbot-a", json!({"persistent": true})).await;
    h.fake.lock().unwrap().out_of_memory(&h.vm_id(&oom));
    let halted = h.create("chatbot-a", json!({"persistent": true})).await;
    h.fake.lock().unwrap().halt(&h.vm_id(&halted));
    let restarted = h.create(ME, json!({"persistent": true})).await;
    h.fake.lock().unwrap().restart();
    h.sweep(0).await;
    for (name, word) in [(&oom, "out_of_memory"), (&halted, "sweep")] {
        assert_eq!(why(&object_of(&h, "chatbot-a", name).await), ("stopped".into(), Some(word.into())), "{name}");
        assert_eq!(reasons_of(&h, "chatbot-a", name).await, [word], "{name}");
    }
    assert_eq!(why(&object(&h, &restarted).await), ("stopped".into(), Some("host_restart".into())));
    assert_eq!(reasons(&h, &restarted).await, ["host_restart"]);
    let timed_out = kept(&h).await;
    h.fake.lock().unwrap().deadline(&h.vm_id(&timed_out));
    h.sweep(0).await;
    assert_eq!(why(&object(&h, &timed_out).await), ("stopped".into(), Some("timeout".into())));
    assert_eq!(reasons(&h, &timed_out).await, ["timeout"]);
}

/// An end the runner names with a word the broker does not know has no reason and no notice,
/// as before the field: the metric's `other`.
#[tokio::test]
async fn an_end_the_broker_has_no_word_for_says_nothing() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        f.crash(&vm);
        f.vms.get_mut(&vm).unwrap().last_end.as_mut().unwrap()["reason"] = json!("quantum");
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), None));
    assert!(reasons(&h, &name).await.is_empty(), "no notice for a word the broker does not know");
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"other\"} 1"), "{m}");
    // And a client's stop that finds such an end says nothing either: never `stop`.
    let other = kept(&h).await;
    let vm = h.vm_id(&other);
    {
        let mut f = h.fake.lock().unwrap();
        f.crash(&vm);
        f.vms.get_mut(&vm).unwrap().last_end.as_mut().unwrap()["reason"] = json!("quantum");
    }
    let o = h.stop(ME, &other).await.json();
    assert_eq!(why(&o), ("stopped".into(), None), "{o}");
    assert!(reasons(&h, &other).await.is_empty());
}

/// The broker's own stops say who: the sweep's idle stop, a network it would not cut, a revoke's
/// fallback, an operator's stop; and an operator's stop of a guest that had ended says the
/// guest's end.
#[tokio::test]
async fn the_brokers_own_stops_say_who_stopped_it() {
    // Without holds, so each can be deleted once it has said its word.
    let h = start_ctl_extra("stop_holds = false").await;
    // Idle: the sweep stops it. (chatbot-a may keep three; each is deleted before the next.)
    let idle = h.create("chatbot-a", json!({"persistent": true})).await;
    h.sweep(11 * 60).await;
    assert_eq!(why(&object_of(&h, "chatbot-a", &idle).await), ("stopped".into(), Some("idle".into())));
    assert_eq!(reasons_of(&h, "chatbot-a", &idle).await, ["idle"]);
    assert_eq!(h.call("chatbot-a", "DELETE", &sb(&idle, ""), None).await.status, 204);
    // The network's cut refused: the sweep stops it, and says `sweep`.
    let cut = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    // Not idle at the pass that cuts (a use from now on), so the cut is what stops it.
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", params![hostsided::now() + 3600, cut.clone()]);
    h.fake.lock().unwrap().fail_on = Some(("\"any_name\":false".into(), 500, json!({"error": {"code": "internal", "message": "no"}})));
    h.sweep(16 * 60).await;
    assert_eq!(h.status_of(&cut), "stopped", "stopped fail-closed");
    assert_eq!(why(&object_of(&h, "chatbot-a", &cut).await), ("stopped".into(), Some("sweep".into())));
    assert_eq!(reasons_of(&h, "chatbot-a", &cut).await, ["sweep"]);
    assert_eq!(h.call("chatbot-a", "DELETE", &sb(&cut, ""), None).await.status, 204);
    // A revoke whose cut the runner refuses: the fallback stop is control's.
    let revoked = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    h.fake.lock().unwrap().fail_on = Some(("\"any_name\":false".into(), 500, json!({"error": {"code": "internal", "message": "no"}})));
    let r = h.ctl("POST", &ctl(&revoked, "/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(why(&object_of(&h, "chatbot-a", &revoked).await), ("stopped".into(), Some("control".into())));
    assert_eq!(reasons_of(&h, "chatbot-a", &revoked).await, ["control"]);
    elsewhere(&h, &revoked, "control").await;
    assert_eq!(h.call("chatbot-a", "DELETE", &sb(&revoked, ""), None).await.status, 204);
    h.fake.lock().unwrap().fail_on = None;
    // The operator's stop.
    let stopped = kept(&h).await;
    let r = h.ctl("POST", &ctl(&stopped, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(why(&object(&h, &stopped).await), ("stopped".into(), Some("control".into())));
    assert_eq!(reasons(&h, &stopped).await, ["control"]);
    assert_eq!(h.call(ME, "DELETE", &sb(&stopped, ""), None).await.status, 204);
    // The operator's stop of a guest that had crashed: the guest's end, as the sweep says it.
    let crashed = kept(&h).await;
    crash(&h, &crashed);
    let r = h.ctl("POST", &ctl(&crashed, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(why(&object(&h, &crashed).await), ("stopped".into(), Some("crash".into())));
    assert_eq!(reasons(&h, &crashed).await, ["crash"]);
    assert_eq!(h.call(ME, "DELETE", &sb(&crashed, ""), None).await.status, 204);
    // Of one halted by a stop the broker never heard back from: the sweep's word.
    let halted = kept(&h).await;
    h.fake.lock().unwrap().halt(&h.vm_id(&halted));
    let r = h.ctl("POST", &ctl(&halted, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(why(&object(&h, &halted).await), ("stopped".into(), Some("sweep".into())));
    assert_eq!(reasons(&h, &halted).await, ["sweep"]);
}

/// The reason is the row's: it survives a restart of the broker, and goes when the sandbox
/// runs again.
#[tokio::test]
async fn the_reason_survives_a_restart_and_goes_with_a_resume() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    crash(&h, &name);
    h.sweep(0).await;
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    restart(&h, |t| t).await;
    let o = h.call(ME, "GET", &sb(&name, ""), None).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "across the restart: {o}");
    // Resumed: running, and no reason.
    let o = h.call(ME, "POST", &sb(&name, "/resume"), None).await.json();
    assert_eq!(why(&o), ("running".into(), None), "{o}");
    assert_eq!(h.sql::<Option<String>>(&format!("SELECT stopped_reason FROM sandboxes WHERE name = '{name}'")), None);
    // Stopped again by the client: `stop`, not the old crash.
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("stop".into())));
    // A sandbox stopped by a broker from before the field has none, and says so.
    h.sql_exec("UPDATE sandboxes SET stopped_reason = NULL WHERE name = ?1", [name.clone()]);
    let o = h.call(ME, "GET", &sb(&name, ""), None).await.json();
    assert_eq!(why(&o), ("stopped".into(), None), "{o}");
    let boxes = h.ctl("GET", "/control/v1/sandboxes", None).await.json()["sandboxes"].clone();
    let mine = boxes.as_array().unwrap().iter().find(|s| s["name"] == name).unwrap();
    assert_eq!(mine["stopped_reason"], Value::Null, "{mine}");
}

/// A kept sandbox that went `gone` and comes back keeps the word of its last end: the one its
/// stop wrote, or the one of the session it ran while lost (HS-320).
#[tokio::test]
async fn a_sandbox_that_comes_back_keeps_its_reason() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("stop".into())));
    let vm = h.vm_id(&name);
    let g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(why(&object(&h, &name).await), ("gone".into(), None), "a gone row has none");
    h.fake.lock().unwrap().vms.insert(vm.clone(), g);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("stop".into())));
    // One that ran when it was lost, and crashed there: its end is recorded as it comes back,
    // and the row says so.
    let lost = h.create("chatbot-a", json!({"persistent": true})).await;
    let vm = h.vm_id(&lost);
    let mut g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    g.last_end = Some(json!({"reason": "crash", "at_ms": 1, "usage": {"cpu_usec": 1, "duration_ms": 1, "egress_bytes": 0, "ingress_bytes": 0}}));
    g.state = "stopped".into();
    h.sweep(0).await;
    assert_eq!(h.status_of(&lost), "gone");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{lost}'")), Some(1), "it ran when it was lost");
    h.fake.lock().unwrap().vms.insert(vm, g);
    h.sweep(0).await;
    assert_eq!(h.status_of(&lost), "stopped");
    let o = h.call("chatbot-a", "GET", &sb(&lost, ""), None).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("crash".into())), "the session it ran while lost ended in a crash: {o}");
}

/// A guest that is `stopped` on its runner while the row still says `running` is shown
/// `stopped` with the guest's own end, as the sweep will record it; the row's once it has.
#[tokio::test]
async fn a_row_the_sweep_has_not_recorded_yet_shows_the_guests_own_end() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    crash(&h, &name);
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    h.sweep(0).await;
    assert_eq!(why(&object(&h, &name).await), ("stopped".into(), Some("crash".into())));
    // One killed at the end of a stop's grace: somebody's stop may be under way, so not `crash`.
    let killed = kept(&h).await;
    crash(&h, &killed);
    let vm = h.vm_id(&killed);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().last_end.as_mut().unwrap()["reason"] = json!("killed");
    assert_eq!(why(&object(&h, &killed).await), ("stopped".into(), None));
}

/// A client's stop of a guest that an earlier stop, never answered, had halted: the runner refuses
/// it, and row and notice say `sweep`, as they would had the sweep come first.
#[tokio::test]
async fn a_clients_stop_that_finds_a_halted_guest_says_what_the_sweep_would() {
    let h = start_ctl().await;
    let name = kept(&h).await;
    h.fake.lock().unwrap().halt(&h.vm_id(&name));
    let o = h.stop(ME, &name).await.json();
    assert_eq!(why(&o), ("stopped".into(), Some("sweep".into())), "{o}");
    assert_eq!(reasons(&h, &name).await, ["sweep"]);
}
