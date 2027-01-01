//! Protected sandboxes (SPEC.md, *Protected sandboxes*): `PUT …/protected`, what a
//! protected sandbox refuses, its expiry, its place in disk pressure and its limits.

mod common;
use common::*;
use serde_json::{json, Value};

const MIN: i64 = 60;
const SLACK: i64 = 30;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
const GIB: i64 = 1 << 30;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

async fn protect(h: &H, client: &str, name: &str, on: bool) -> Resp {
    h.call(client, "PUT", &sb(name, "/protected"), Some(json!({"protected": on}))).await
}

/// A stopped kept sandbox of `client`.
async fn kept(h: &H, client: &str, body: Value) -> String {
    let mut b = json!({"persistent": true});
    if client != "assistant" {
        b["profile"] = json!("github");
    }
    for (k, v) in body.as_object().unwrap() {
        b[k] = v.clone();
    }
    let name = h.create(client, b).await;
    h.stop(client, &name).await;
    name
}

fn used_ago(h: &H, name: &str, secs: i64) {
    let n = h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![hostsided::now() - secs, name],
    );
    assert_eq!(n, 1, "{name} in the table");
}

fn with_reclaim(s: String, keys: &str) -> String {
    s.replacen("[runners.host1]\nsocket = ", &format!("[runners.host1]\n{keys}socket = "), 1)
}

/// The assistant's block (the only one with `max_persistent = 2`) gains lines.
fn assistant_has(s: String, extra: &str) -> String {
    s.replacen("max_persistent = 2\n", &format!("max_persistent = 2\n{extra}\n"), 1)
}

fn audits(h: &H) -> Vec<(String, Value)> {
    let db = h.db();
    let mut st = db.prepare("SELECT agent, details FROM audit WHERE kind = 'protect' ORDER BY id").unwrap();
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap())))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[tokio::test]
async fn protect_and_unprotect_answer_the_sandbox_and_the_field_is_there_only_when_true() {
    let h = start().await;
    let name = kept(&h, "assistant", json!({})).await;
    let got = h.call("assistant", "GET", &sb(&name, ""), None).await.json();
    assert!(got.get("protected").is_none(), "left out when not protected: {got}");

    let r = protect(&h, "assistant", &name, true).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let o = r.json();
    assert_eq!((o["name"].as_str(), o["status"].as_str(), o["protected"].clone()), (Some(name.as_str()), Some("stopped"), json!(true)));
    let got = h.call("assistant", "GET", &sb(&name, ""), None).await.json();
    assert_eq!(got["protected"], json!(true));
    let list = h.call("assistant", "GET", "/v1/sandboxes", None).await.json();
    assert_eq!(list["sandboxes"][0]["protected"], json!(true));
    // The same value again: nothing changes, and it is a 200.
    let again = protect(&h, "assistant", &name, true).await;
    assert_eq!((again.status, again.json()["protected"].clone()), (200, json!(true)));

    let r = protect(&h, "assistant", &name, false).await;
    assert_eq!(r.status, 200);
    assert!(r.json().get("protected").is_none(), "{}", r.json());
    let again = protect(&h, "assistant", &name, false).await;
    assert_eq!(again.status, 200, "unprotecting what is not protected is a no-op");
    assert!(again.json().get("protected").is_none());

    // The audit has each call, with the value it asked and the one it found.
    let a = audits(&h);
    assert_eq!(a.len(), 4, "{a:?}");
    assert_eq!(a[0].1, json!({"protected": true, "was": false}));
    assert_eq!(a[1].1, json!({"protected": true, "was": true}));
    assert_eq!(a[2].1, json!({"protected": false, "was": true}));
}

#[tokio::test]
async fn protecting_is_refused_for_a_running_or_a_non_persistent_sandbox_and_a_bad_body() {
    let h = start().await;
    let running = h.create("assistant", json!({"persistent": true})).await;
    let r = protect(&h, "assistant", &running, true).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("stopped"));
    let plain = h.create("assistant", json!({})).await;
    let r = protect(&h, "assistant", &plain, true).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("persistent"));
    // Another client's sandbox looks like none.
    h.stop("assistant", &running).await;
    let r = protect(&h, "chatbot-a", &running, true).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    for body in [json!({}), json!({"protected": "yes"}), json!({"protected": true, "x": 1}), json!({"protect": true})] {
        let r = h.call("assistant", "PUT", &sb(&running, "/protected"), Some(body.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{body}");
    }
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{running}'")), 0);
    // A refused call is kept by its kind and its code alone.
    assert!(audits(&h).iter().any(|(_, d)| d["refused"] == json!("broker_refused")), "{:?}", audits(&h));
}

#[tokio::test]
async fn a_protected_sandbox_is_not_resumed_or_deleted_until_unprotected() {
    let h = start().await;
    let name = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &name, true).await;
    let vm = h.vm_id(&name);
    for (method, path) in [("POST", sb(&name, "/resume")), ("DELETE", sb(&name, ""))] {
        let r = h.call("assistant", method, &path, if method == "POST" { Some(json!({})) } else { None }).await;
        assert_eq!((r.status, r.code().as_str()), (409, "broker_protected"), "{method}");
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(m.contains("protected") && m.contains("PUT /v1/sandboxes/") && m.contains("hostside unprotect"), "{m}");
    }
    assert_eq!(h.status_of(&name), "stopped");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm));
    // Reads and a stop work as on any stopped sandbox.
    assert_eq!(h.call("assistant", "GET", &sb(&name, ""), None).await.status, 200);
    assert_eq!(h.call("assistant", "GET", &sb(&name, "/commands"), None).await.status, 200);
    assert!(h.metrics().await.contains("hostside_refusals_total{client=\"assistant\",code=\"broker_protected\"} 2"));

    protect(&h, "assistant", &name, false).await;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json().get("protected").is_none());
    h.stop("assistant", &name).await;
    assert_eq!(h.call("assistant", "DELETE", &sb(&name, ""), None).await.status, 204);
    assert_eq!(h.status_of(&name), "deleted");
}

#[tokio::test]
async fn a_copy_of_a_protected_sandbox_is_not_protected() {
    let h = start().await;
    let tpl = kept(&h, "chatbot-b", json!({})).await;
    protect(&h, "chatbot-b", &tpl, true).await;
    let copy = h
        .create("chatbot-b", json!({"profile": "github", "persistent": true, "source": {"from": tpl}}))
        .await;
    let o = h.call("chatbot-b", "GET", &sb(&copy, ""), None).await.json();
    assert!(o.get("protected").is_none(), "{o}");
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{copy}'")), 0);
    let o = h.call("chatbot-b", "GET", &sb(&tpl, ""), None).await.json();
    assert_eq!(o["protected"], json!(true), "the template is as it was");
    // The copy counts among the kept; the template does not.
    let st = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!(st["usage"]["protected"], json!(1));
    let kept_n: i64 = h.sql("SELECT COUNT(*) FROM sandboxes WHERE persistent = 1 AND protected = 0 AND status IN ('running','stopped')");
    assert_eq!(kept_n, 1);
}

#[tokio::test]
async fn protected_max_bounds_protecting_and_templates_take_no_kept_place() {
    let h = start_with(|s| assistant_has(s, "protected_max = 1")).await;
    // Three kept sandboxes, though max_persistent is 2: a protected one is not counted there.
    let a = kept(&h, "assistant", json!({})).await;
    let b = kept(&h, "assistant", json!({})).await;
    assert_eq!(protect(&h, "assistant", &a, true).await.status, 200);
    let c = kept(&h, "assistant", json!({})).await;
    let r = protect(&h, "assistant", &b, true).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!((r.json()["error"]["cap"].clone(), r.json()["error"]["scope"].clone()), (json!("protected"), json!("client")));
    // The kept count is full now (b and c); a create is refused as before.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("persistent")));
    // Unprotecting a would make three kept ones: refused, and a stays protected.
    let r = protect(&h, "assistant", &a, false).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["cap"].clone()), (403, "broker_quota", json!("persistent")));
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{a}'")), 1);
    // Room among the kept, and it works.
    h.call("assistant", "DELETE", &sb(&c, ""), None).await;
    assert_eq!(protect(&h, "assistant", &a, false).await.status, 200);

    // The status shows the limit and the count.
    protect(&h, "assistant", &a, true).await;
    let st = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!((st["caps"]["protected_max"].clone(), st["usage"]["protected"].clone()), (json!(1), json!(1)));
    assert_eq!(st["caps"]["max_persistent"], json!(2));
    // 2 kept + 1 protected + the budget's 3 running.
    assert_eq!(st["caps"]["workspaces_max"], json!(6));
    assert_eq!(st["usage"]["workspaces"], json!(2), "a protected sandbox holds its disk");
}

#[tokio::test]
async fn a_protected_sandbox_still_counts_against_workspaces_max() {
    let h = start_with(|s| assistant_has(s, "workspaces_max = 2")).await;
    let a = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &a, true).await;
    let _b = kept(&h, "assistant", json!({})).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("workspaces")), "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn protected_max_zero_lets_an_client_protect_none() {
    let h = start_with(|s| assistant_has(s, "protected_max = 0")).await;
    let a = kept(&h, "assistant", json!({})).await;
    let r = protect(&h, "assistant", &a, true).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("protected")));
    let st = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(st["caps"]["protected_max"], json!(0));
}

#[tokio::test]
async fn the_default_protected_max_is_four() {
    let h = start().await;
    let st = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!(st["caps"]["protected_max"], json!(4));
    // 3 kept + 4 protected + the budget's 2 running.
    assert_eq!(st["caps"]["workspaces_max"], json!(9));
    let mut names = vec![];
    for _ in 0..4 {
        let n = kept(&h, "chatbot-a", json!({})).await;
        assert_eq!(protect(&h, "chatbot-a", &n, true).await.status, 200);
        names.push(n);
    }
    let n = kept(&h, "chatbot-a", json!({})).await;
    let r = protect(&h, "chatbot-a", &n, true).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("protected")));
}

#[tokio::test]
async fn protecting_clears_the_expiry_and_unprotecting_restores_none() {
    let h = start().await;
    let name = kept(&h, "chatbot-b", json!({"snapshot_expiry_ms": 2 * DAY * 1000})).await;
    assert!(h.sql::<Option<i64>>(&format!("SELECT snapshot_expires FROM sandboxes WHERE name = '{name}'")).is_some());
    let o = protect(&h, "chatbot-b", &name, true).await.json();
    assert_eq!(o["snapshot"]["expires_at"], Value::Null, "{o}");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT snapshot_expires FROM sandboxes WHERE name = '{name}'")), None);
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT snapshot_expiry_ms FROM sandboxes WHERE name = '{name}'")), Some(0));
    h.sweep(3 * DAY).await;
    assert_eq!(h.status_of(&name), "stopped", "past the expiry it had, and not deleted");
    assert!(h.notices("chatbot-b").await.iter().all(|n| n["action"] != json!("delete")));
    // Unprotected, no expiry is back: past the old one, within the seven unused days.
    protect(&h, "chatbot-b", &name, false).await;
    h.sweep(3 * DAY).await;
    assert_eq!(h.status_of(&name), "stopped");
    // A resume and a stop after it do not bring one back.
    h.call("chatbot-b", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    h.stop("chatbot-b", &name).await;
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT snapshot_expires FROM sandboxes WHERE name = '{name}'")), None);
}

#[tokio::test]
async fn the_unused_days_never_delete_a_protected_sandbox() {
    let h = start().await;
    let tpl = kept(&h, "chatbot-b", json!({})).await;
    let plain = kept(&h, "chatbot-b", json!({})).await;
    protect(&h, "chatbot-b", &tpl, true).await;
    h.sweep(8 * DAY + SLACK).await;
    assert_eq!(h.status_of(&plain), "deleted", "the seven unused days delete the other");
    assert_eq!(h.status_of(&tpl), "stopped");
    let ns = h.notices("chatbot-b").await;
    assert!(
        ns.iter().all(|n| n["sandbox"] != json!(tpl) || n["action"] != json!("delete")),
        "no warning of a deletion that will not come: {ns:?}"
    );
    // Once unprotected it is as any: unused, then deleted.
    protect(&h, "chatbot-b", &tpl, false).await;
    h.sweep(16 * DAY).await;
    assert_eq!(h.status_of(&tpl), "stopped", "warned first");
    h.sweep(17 * DAY + SLACK).await;
    assert_eq!(h.status_of(&tpl), "deleted");
}

/// Disk pressure takes the unprotected first, least recently used first, and the protected
/// ones only once none is left.
#[tokio::test]
async fn disk_pressure_reclaims_protected_sandboxes_last() {
    let h = start_with(|s| with_reclaim(s, "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")).await;
    let tpl = kept(&h, "chatbot-b", json!({"disk_mb": 3072})).await;
    let mid = kept(&h, "chatbot-b", json!({"disk_mb": 2048})).await;
    let new = kept(&h, "chatbot-b", json!({"disk_mb": 2048})).await;
    protect(&h, "chatbot-b", &tpl, true).await;
    {
        let mut f = h.fake.lock().unwrap();
        for (name, mib) in [(&tpl, 3072), (&mid, 2048), (&new, 2048)] {
            f.vms.get_mut(&h.vm_id(name)).unwrap().disk_mib = mib;
        }
        // 7 GiB of disks in 8: 1 GiB free, under the 3 GiB trigger.
        f.limits.state_free_bytes = 8 * GIB;
    }
    // Protecting counted as use; the protected one is the oldest all the same.
    used_ago(&h, &tpl, 9 * HOUR);
    used_ago(&h, &mid, 3 * HOUR);
    used_ago(&h, &new, 2 * HOUR);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&mid), "deleted", "the unprotected one that is the least recently used");
    assert_eq!((h.status_of(&tpl).as_str(), h.status_of(&new).as_str()), ("stopped", "stopped"), "3 GiB free is the target");
    // Pressure again: the other unprotected one goes, not the older template.
    h.fake.lock().unwrap().limits.state_free_bytes = 6 * GIB;
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&new), "deleted");
    assert_eq!(h.status_of(&tpl), "stopped");
    // Nothing else is left to take: now the template goes.
    h.fake.lock().unwrap().limits.state_free_bytes = 4 * GIB;
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&tpl), "deleted");
}

/// The exemptions stay: a protected sandbox too young for reclamation is passed over, as is
/// one of a client with `evictable = false`.
#[tokio::test]
async fn the_reclaim_exemptions_still_cover_a_protected_sandbox() {
    let h = start_with(|s| with_reclaim(s, "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 7200\n")).await;
    let tpl = kept(&h, "chatbot-b", json!({"disk_mb": 3072})).await;
    protect(&h, "chatbot-b", &tpl, true).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&h.vm_id(&tpl)).unwrap().disk_mib = 3072;
        f.limits.state_free_bytes = 4 * GIB;
    }
    used_ago(&h, &tpl, HOUR);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&tpl), "stopped", "younger than disk_reclaim_min_age_secs");
    used_ago(&h, &tpl, 3 * HOUR);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&tpl), "deleted", "old enough, and the last candidate");
}

/// The control socket is as it was: a stop of a protected sandbox holds it, and the held
/// refusal is the one the client sees (the operator's hold is the stronger).
#[tokio::test]
async fn the_control_socket_acts_on_a_protected_sandbox_as_on_any() {
    let h = start_ctl().await;
    let name = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &name, true).await;
    let fleet = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(fleet.status, 200);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.json()["held"].clone()), (200, json!(true)), "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("assistant", "DELETE", &sb(&name, ""), None).await;
    assert_eq!(r.code(), "broker_held");
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/release"), None).await;
    assert_eq!(r.status, 200);
    let r = h.call("assistant", "DELETE", &sb(&name, ""), None).await;
    assert_eq!(r.code(), "broker_protected", "released, it is still its client's template");
    let o = h.call("assistant", "GET", &sb(&name, ""), None).await.json();
    assert_eq!(o["protected"], json!(true));
}

/// A client that may not keep sandboxes has a protected limit of 0, as its status says (null):
/// it cannot protect a sandbox it could then never unprotect.
#[tokio::test]
async fn a_client_that_may_not_keep_sandboxes_cannot_protect() {
    let h = start_with(|s| {
        let (head, tail) = s.split_once("[clients.chatbot-b]").unwrap();
        let tail = tail.replacen("persistent_allowed = true\nmax_persistent = 3\n", "persistent_allowed = false\n", 1);
        format!("{head}[clients.chatbot-b]{tail}")
    })
    .await;
    // A kept sandbox the client has from before persistence was turned off.
    let n = kept(&h, "chatbot-a", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET agent = 'chatbot-b' WHERE name = ?1", rusqlite::params![n]);
    let st = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!(st["caps"]["protected_max"], Value::Null);
    let r = protect(&h, "chatbot-b", &n, true).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("protected")), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{n}'")), 0);
}

#[tokio::test]
async fn the_fleet_list_and_ps_show_a_protected_sandbox() {
    let h = start_ctl().await;
    let name = kept(&h, "assistant", json!({})).await;
    let other = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &name, true).await;
    let fleet = h.ctl("GET", "/control/v1/sandboxes", None).await.json();
    let of = |n: &str| fleet["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == json!(n)).unwrap()["protected"].clone();
    assert_eq!((of(&name), of(&other)), (json!(true), json!(false)));
}

/// A sweep pass held on its first delete, so a call can land between its list and its next step.
/// Returns the pass's task; the first delete is of `first`'s guest.
async fn pass_held_on_delete_of(h: &H, first: &str, now_offset: i64) -> tokio::task::JoinHandle<()> {
    let vm = h.vm_id(first);
    h.fake.lock().unwrap().delay.push((format!("DELETE /v1/vms/{vm}"), 1500));
    let app = h.app.clone();
    let at = hostsided::now() + now_offset;
    let task = tokio::spawn(async move { hostsided::sweep::run(&app, at).await });
    h.until("the pass reaches its first delete", |h| !h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).is_empty()).await;
    task
}

/// A sandbox protected after the pass listed its candidates is not reclaimed ahead of the others.
#[tokio::test]
async fn a_protect_during_a_disk_pressure_pass_is_honoured() {
    let h = start_with(|s| with_reclaim(s, "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")).await;
    let a = kept(&h, "chatbot-b", json!({"disk_mb": 2048})).await;
    let b = kept(&h, "chatbot-b", json!({"disk_mb": 2048})).await;
    {
        let mut f = h.fake.lock().unwrap();
        for n in [&a, &b] {
            f.vms.get_mut(&h.vm_id(n)).unwrap().disk_mib = 2048;
        }
        // 0.5 GiB free of 4.5, and 2.5 once one is gone: still under the 3 GiB target.
        f.limits.state_free_bytes = 4 * GIB + GIB / 2;
    }
    used_ago(&h, &a, 5 * HOUR);
    used_ago(&h, &b, 3 * HOUR);
    let pass = pass_held_on_delete_of(&h, &a, MIN).await;
    assert_eq!(protect(&h, "chatbot-b", &b, true).await.status, 200);
    pass.await.unwrap();
    assert_eq!(h.status_of(&a), "deleted");
    assert_eq!(h.status_of(&b), "stopped", "protected since the list: not taken in the same pass");
}

/// A sandbox protected, or used, after the pass listed it gets no deletion warning.
#[tokio::test]
async fn no_deletion_warning_for_a_sandbox_protected_or_used_since_the_list() {
    let h = start().await;
    let due = kept(&h, "chatbot-b", json!({})).await;
    let prot = kept(&h, "chatbot-b", json!({})).await;
    let used = kept(&h, "chatbot-b", json!({})).await;
    used_ago(&h, &due, 8 * DAY);
    // Warned already, long ago: due now.
    h.sql_exec("UPDATE sandboxes SET delete_warned = 1 WHERE name = ?1", [&due]);
    // In the warning window (due in under a day), not yet due.
    used_ago(&h, &prot, 6 * DAY + 12 * HOUR);
    used_ago(&h, &used, 6 * DAY + 12 * HOUR);
    let pass = pass_held_on_delete_of(&h, &due, 0).await;
    assert_eq!(protect(&h, "chatbot-b", &prot, true).await.status, 200);
    // Any call moves `last_used`; put it back, so the protect alone is what stands.
    used_ago(&h, &prot, 6 * DAY + 12 * HOUR);
    assert_eq!(h.call("chatbot-b", "GET", &sb(&used, ""), None).await.status, 200);
    pass.await.unwrap();
    assert_eq!(h.status_of(&due), "deleted");
    for n in [&prot, &used] {
        assert_eq!(h.sql::<i64>(&format!("SELECT delete_warned FROM sandboxes WHERE name = '{n}'")), 0, "{n}");
    }
    let ns = h.notices("chatbot-b").await;
    assert!(ns.iter().all(|n| n["action"] != json!("delete") || n["type"] != json!("warning")), "{ns:?}");
}

#[tokio::test]
async fn usage_protected_leaves_out_a_gone_row_and_the_cap_does_too() {
    let h = start().await;
    let a = kept(&h, "chatbot-a", json!({})).await;
    protect(&h, "chatbot-a", &a, true).await;
    h.sql_exec("UPDATE sandboxes SET status = 'gone' WHERE name = ?1", rusqlite::params![a]);
    let st = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!(st["usage"]["protected"], json!(0));
    for _ in 0..4 {
        let n = kept(&h, "chatbot-a", json!({})).await;
        assert_eq!(protect(&h, "chatbot-a", &n, true).await.status, 200, "the gone one takes no place");
    }
}

#[tokio::test]
async fn the_refusals_say_what_to_do() {
    let h = start_with(|s| assistant_has(s, "protected_max = 0")).await;
    let a = kept(&h, "assistant", json!({})).await;
    let m = protect(&h, "assistant", &a, true).await.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.contains("may protect none"), "{m}");
    // Over the kept limit: the operator's unprotect is named.
    let h = start_with(|s| assistant_has(s, "")).await;
    let a = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &a, true).await;
    let _b = kept(&h, "assistant", json!({})).await;
    let _c = kept(&h, "assistant", json!({})).await;
    let m = protect(&h, "assistant", &a, false).await.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.contains("hostsided control unprotect"), "{m}");
}

#[tokio::test]
async fn ps_and_the_control_ls_show_protected() {
    let h = start_ctl().await;
    let name = kept(&h, "assistant", json!({})).await;
    protect(&h, "assistant", &name, true).await;
    let out = hostsided::admin::ps_text(
        &rusqlite::Connection::open(h.dir.join("broker.db")).unwrap(),
        &h.app.cfg(),
        &Default::default(),
        0,
    )
    .unwrap();
    assert!(out.contains(", PROTECTED"), "{out}");
    let sock = h.csock();
    let o = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .args(["control", "ls", "--socket", sock.to_str().unwrap()])
        .output()
        .await
        .unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    let (head, row) = (t.lines().next().unwrap(), t.lines().find(|l| l.contains(&name)).unwrap());
    assert!(head.contains("PROTECTED"), "{t}");
    let col = head.find("PROTECTED").unwrap();
    assert!(row[col..].starts_with("yes"), "{t}");
}
