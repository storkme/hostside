//! `guest_cache_keep_mib`: a client's setting goes to a runner whose health said it can boot a
//! guest with it, at a create and at a resume. To a runner that cannot (one from before the
//! setting, a Mac's), the boot is refused, never booted without it.

mod common;
use common::*;
use serde_json::{json, Value};

fn on(c: String) -> String {
    c.replace("[clients.chatbot-a]\n", "[clients.chatbot-a]\nguest_cache_keep_mib = 1536\n")
}

/// The body of the last call to the runner whose path ends so.
fn last_body(h: &H, method: &str, path: &str) -> Option<Value> {
    h.reqs_to(method, path).into_iter().rfind(|r| r.body.first() == Some(&b'{')).map(|r| serde_json::from_slice(&r.body).unwrap())
}

#[tokio::test]
async fn the_setting_is_sent_at_a_create_and_a_resume() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await; // the broker's first read of its runner's health
    let name = h.create(me, json!({"persistent": true})).await;
    assert_eq!(last_body(&h, "POST", "/v1/vms").unwrap()["guest_cache_keep_mib"], 1536);
    h.stop(me, &name).await;
    let r = h.call(me, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(last_body(&h, "POST", "/start").unwrap()["guest_cache_keep_mib"], 1536, "a resume is asked too");
}

#[tokio::test]
async fn the_setting_off_sends_no_field() {
    let h = start().await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    assert!(last_body(&h, "POST", "/v1/vms").unwrap().get("guest_cache_keep_mib").is_none());
    h.stop(me, &name).await;
    assert_eq!(h.call(me, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 200);
    assert!(last_body(&h, "POST", "/start").unwrap().get("guest_cache_keep_mib").is_none());
}

#[tokio::test]
async fn with_share_base_image_both_are_sent() {
    let h = start_with(|c| on(c).replace("[clients.chatbot-a]\n", "[clients.chatbot-a]\nshare_base_image = true\n")).await;
    h.sweep(0).await;
    h.create("chatbot-a", json!({})).await;
    let body = last_body(&h, "POST", "/v1/vms").unwrap();
    assert_eq!(body["guest_cache_keep_mib"], 1536);
    assert_eq!(body["share_base_image"].as_str().unwrap().len(), 64);
}

fn refused_as_the_host_lacks_it(r: &Resp) {
    assert_eq!(r.status, 502, "{}", String::from_utf8_lossy(&r.body));
    let e = &r.json()["error"];
    assert_eq!(e["code"], "broker_upstream", "{e}");
    assert!(e["message"].as_str().unwrap().contains("guest_cache_keep_mib"), "{e}");
}

#[tokio::test]
async fn a_runner_whose_health_does_not_say_it_can_is_not_asked() {
    for health in [None, Some(false)] {
        let h = start_with(on).await;
        // A runner from before the setting says nothing of it; a Mac's says false.
        h.fake.lock().unwrap().guest_cache_keep = health;
        h.sweep(0).await;
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
        refused_as_the_host_lacks_it(&r);
        assert!(last_body(&h, "POST", "/v1/vms").is_none(), "the runner is not asked: nothing booted without the setting");
        assert!(h.fake.lock().unwrap().vms.is_empty());
    }
    // Before the broker's first read of the health: no reading is no.
    let h = start_with(on).await;
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
    refused_as_the_host_lacks_it(&r);
    assert!(last_body(&h, "POST", "/v1/vms").is_none());
}

#[tokio::test]
async fn a_resume_on_a_runner_that_no_longer_can_is_refused_and_the_guest_stays_stopped() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    h.stop(me, &name).await;
    // The runner replaced by one from before the setting.
    h.fake.lock().unwrap().guest_cache_keep = None;
    h.sweep(0).await;
    let starts = h.reqs_to("POST", "/start").len();
    let r = h.call(me, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    refused_as_the_host_lacks_it(&r);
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
        h.fake.lock().unwrap().guest_cache_keep = runner_now;
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
        refused_as_the_host_lacks_it(&r);
        assert!(h.fake.lock().unwrap().vms.is_empty());
    }
}
