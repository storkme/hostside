//! `killed_first` (HS-360): a sandbox the host's OOM killer takes first. The client's setting and
//! a create's own ask, each boot the one or the other as it is then: at a create, at a resume,
//! and after the client's setting changed. A create may only make itself easier to kill, so its
//! `false` under the client's `true` is refused. A runner whose health does not say it can is
//! not asked: the boot is refused, never made at the default level instead.

mod common;
use common::*;
use serde_json::{json, Value};

const ME: &str = "chatbot-a";

fn on(c: String) -> String {
    c.replace("[clients.chatbot-a]\n", "[clients.chatbot-a]\nkilled_first = true\n")
}

/// The config `h` started on, as tweaked, put in force (as a reload does, whole).
fn swap(h: &H, tweak: impl FnOnce(String) -> String) {
    let text = tweak(std::fs::read_to_string(&h.config).unwrap());
    h.app.put_in_force_for_tests(hostsided::config::Config::parse(&text).unwrap());
}

/// The body of the last call to the runner whose path ends so.
fn last_body(h: &H, method: &str, path: &str) -> Option<Value> {
    h.reqs_to(method, path).into_iter().rfind(|r| r.body.first() == Some(&b'{')).map(|r| serde_json::from_slice(&r.body).unwrap())
}

/// What the last boot of that kind was sent: `Some(true)` for the field, None for none. A
/// `false` is never sent.
fn sent(h: &H, path: &str) -> Option<bool> {
    let v = last_body(h, "POST", path).unwrap().get("killed_first").cloned();
    assert_ne!(v, Some(json!(false)), "false is never sent: it is what no field says");
    v.map(|v| v.as_bool().unwrap())
}

/// The row's own `killed_first`, as stored.
fn stored(h: &H, name: &str) -> bool {
    h.db().query_row("SELECT killed_first FROM sandboxes WHERE name = ?1", [name], |r| r.get(0)).unwrap()
}

async fn resume(h: &H, name: &str) -> Resp {
    h.call(ME, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await
}

#[tokio::test]
async fn with_the_client_setting_off_a_create_asks_for_itself_or_not() {
    let h = start().await;
    h.sweep(0).await; // the broker's first read of its runner's health
    // true: sent, and kept in the row.
    let a = h.create(ME, json!({"killed_first": true})).await;
    assert_eq!(sent(&h, "/v1/vms"), Some(true));
    assert!(stored(&h, &a));
    // Left out: the client's, off.
    let b = h.create(ME, json!({})).await;
    assert_eq!(sent(&h, "/v1/vms"), None);
    assert!(!stored(&h, &b));
    // (The client runs two at most.)
    h.stop(ME, &a).await;
    h.stop(ME, &b).await;
    // false: what the sandbox is, taken.
    let c = h.create(ME, json!({"killed_first": false})).await;
    assert_eq!(sent(&h, "/v1/vms"), None);
    assert!(!stored(&h, &c));
    // Not a boolean: refused, nothing made.
    let creates = h.reqs_to("POST", "/v1/vms").len();
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": "yes"}))).await;
    assert_eq!((r.status, r.json()["error"]["code"].as_str()), (400, Some("broker_bad_request")), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), creates);
}

#[tokio::test]
async fn with_the_client_setting_on_a_create_cannot_ask_to_be_spared() {
    let h = start_with(on).await;
    h.sweep(0).await;
    // true and left out: both killed first. Only the create's own ask is kept in the row.
    let a = h.create(ME, json!({"killed_first": true})).await;
    assert_eq!(sent(&h, "/v1/vms"), Some(true));
    assert!(stored(&h, &a));
    let b = h.create(ME, json!({})).await;
    assert_eq!(sent(&h, "/v1/vms"), Some(true));
    assert!(!stored(&h, &b), "the client's setting is read at each boot, not stored");
    // false: refused, saying why; no row, the runner not asked.
    let creates = h.reqs_to("POST", "/v1/vms").len();
    let rows: i64 = h.db().query_row("SELECT COUNT(*) FROM sandboxes", [], |r| r.get(0)).unwrap();
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": false}))).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let e = &r.json()["error"];
    assert_eq!(e["code"], "broker_bad_request");
    let msg = e["message"].as_str().unwrap();
    assert!(msg.contains("killed_first") && msg.contains("Leave the field out"), "{msg}");
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), creates);
    assert_eq!(h.db().query_row("SELECT COUNT(*) FROM sandboxes", [], |r| r.get::<_, i64>(0)).unwrap(), rows);
    // Another client of the same host is not touched by this one's setting.
    h.create("assistant", json!({})).await;
    assert_eq!(sent(&h, "/v1/vms"), None);
}

#[tokio::test]
async fn a_resume_reads_the_row_and_the_client_setting_as_they_are_then() {
    let h = start().await;
    h.sweep(0).await;
    let asked = h.create(ME, json!({"persistent": true, "killed_first": true})).await;
    let left_out = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &asked).await;
    h.stop(ME, &left_out).await;
    // The setting off: the row's own ask alone.
    assert_eq!(resume(&h, &asked).await.status, 200);
    assert_eq!(sent(&h, "/start"), Some(true), "the create's ask, at each boot");
    assert_eq!(resume(&h, &left_out).await.status, 200);
    assert_eq!(sent(&h, "/start"), None);
    h.stop(ME, &asked).await;
    h.stop(ME, &left_out).await;
    // The setting turned on: from the next boot, for both.
    swap(&h, on);
    assert_eq!(resume(&h, &left_out).await.status, 200);
    assert_eq!(sent(&h, "/start"), Some(true), "the client's setting now");
    assert_eq!(resume(&h, &asked).await.status, 200);
    assert_eq!(sent(&h, "/start"), Some(true));
    h.stop(ME, &asked).await;
    h.stop(ME, &left_out).await;
    // And off again: the one that left it out is at the default level once more; the one that
    // asked keeps its own ask.
    swap(&h, |s| s);
    assert_eq!(resume(&h, &left_out).await.status, 200);
    assert_eq!(sent(&h, "/start"), None);
    assert_eq!(resume(&h, &asked).await.status, 200);
    assert_eq!(sent(&h, "/start"), Some(true));
}

#[tokio::test]
async fn a_copy_and_a_create_from_an_environment_inherit_nothing() {
    let h = start().await;
    h.sweep(0).await;
    let src = h.create(ME, json!({"persistent": true, "killed_first": true})).await;
    h.stop(ME, &src).await;
    let copy = h.create(ME, json!({"source": {"from": src}})).await;
    assert_eq!(sent(&h, "/v1/vms"), None, "a copy is a new create");
    assert!(!stored(&h, &copy));
    let copy2 = h.create(ME, json!({"source": {"from": src}, "killed_first": true})).await;
    assert_eq!(sent(&h, "/v1/vms"), Some(true), "and may ask for itself");
    assert!(stored(&h, &copy2));
    // An environment keeps no killed_first among its defaults: its PUT refuses one.
    let r = h.call(ME, "PUT", "/v1/environments/base", Some(json!({"source": {"sandbox": src}, "sandbox": {"killed_first": true}}))).await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("sandbox.killed_first is not a default"));
}

fn refused_as_the_host_lacks_it(r: &Resp, by_create: bool) {
    assert_eq!(r.status, 502, "{}", String::from_utf8_lossy(&r.body));
    let e = &r.json()["error"];
    assert_eq!(e["code"], "broker_upstream", "{e}");
    let msg = e["message"].as_str().unwrap();
    assert!(msg.contains("killed_first"), "{e}");
    assert_eq!(msg.contains("create asked"), by_create, "{e}");
    assert_eq!(msg.contains("or the setting off"), !by_create, "{e}");
}

#[tokio::test]
async fn a_runner_whose_health_does_not_say_it_can_is_not_asked() {
    for health in [None, Some(false)] {
        // The client's setting: as for guest_cache_keep_mib, refused.
        let h = start_with(on).await;
        // A runner from before the setting says nothing of it; a Mac's says false.
        h.fake.lock().unwrap().killed_first = health;
        h.sweep(0).await;
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({}))).await;
        refused_as_the_host_lacks_it(&r, false);
        assert!(last_body(&h, "POST", "/v1/vms").is_none(), "the runner is not asked: nothing booted at the default level");
        // A create that asked, the client's setting off: refused, never ignored.
        let h = start().await;
        h.fake.lock().unwrap().killed_first = health;
        h.sweep(0).await;
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": true}))).await;
        refused_as_the_host_lacks_it(&r, true);
        assert!(last_body(&h, "POST", "/v1/vms").is_none());
        assert!(h.fake.lock().unwrap().vms.is_empty());
        // One that left it out, or said false, boots as ever: nothing is asked of the runner.
        h.create(ME, json!({})).await;
        assert_eq!(sent(&h, "/v1/vms"), None);
        h.create(ME, json!({"killed_first": false})).await;
        assert_eq!(sent(&h, "/v1/vms"), None);
    }
    // Before the broker's first read of the health: no reading is no.
    let h = start().await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": true}))).await;
    refused_as_the_host_lacks_it(&r, true);
}

#[tokio::test]
async fn a_resume_on_a_runner_that_no_longer_can_is_refused_and_the_guest_stays_stopped() {
    let h = start().await;
    h.sweep(0).await;
    let name = h.create(ME, json!({"persistent": true, "killed_first": true})).await;
    h.stop(ME, &name).await;
    // The runner replaced by one from before the setting.
    h.fake.lock().unwrap().killed_first = None;
    h.sweep(0).await;
    let starts = h.reqs_to("POST", "/start").len();
    let r = resume(&h, &name).await;
    refused_as_the_host_lacks_it(&r, true);
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "the runner is not asked");
    assert_eq!(h.fake.lock().unwrap().vms[&h.vm_id(&name)].state, "stopped");
}

#[tokio::test]
async fn a_runner_that_refuses_the_field_is_answered_the_same() {
    // The health said it can; the runner was replaced since, and the broker has not read it
    // again. It refuses the field: as one from before it, and as a Mac's.
    for runner_now in [None, Some(false)] {
        let h = start_with(on).await;
        h.sweep(0).await;
        h.fake.lock().unwrap().killed_first = runner_now;
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({}))).await;
        refused_as_the_host_lacks_it(&r, false);
        assert!(h.fake.lock().unwrap().vms.is_empty());
        let h = start().await;
        h.sweep(0).await;
        h.fake.lock().unwrap().killed_first = runner_now;
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": true}))).await;
        refused_as_the_host_lacks_it(&r, true);
        // A resume of a sandbox whose create asked: the same words.
        h.fake.lock().unwrap().killed_first = Some(true);
        let name = h.create(ME, json!({"persistent": true, "killed_first": true})).await;
        h.stop(ME, &name).await;
        h.fake.lock().unwrap().killed_first = runner_now;
        let r = resume(&h, &name).await;
        refused_as_the_host_lacks_it(&r, true);
        assert_eq!(h.fake.lock().unwrap().vms[&h.vm_id(&name)].state, "stopped");
    }
}

#[tokio::test]
async fn it_is_shown_neither_in_the_sandbox_object_nor_in_the_status() {
    let h = start_with(on).await;
    h.sweep(0).await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"killed_first": true, "persistent": true}))).await;
    assert_eq!(r.status, 201);
    assert!(!String::from_utf8_lossy(&r.body).contains("killed_first"), "the create's answer");
    let name = r.json()["name"].as_str().unwrap().to_string();
    let got = h.call(ME, "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert!(!String::from_utf8_lossy(&got.body).contains("killed_first"), "the sandbox object");
    let status = h.call(ME, "GET", "/v1/status", None).await;
    assert!(!String::from_utf8_lossy(&status.body).contains("killed_first"), "the status");
}
