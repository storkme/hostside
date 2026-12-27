//! A sandbox's network counts (HS-59, SPEC.md *The network counts*, ADR-0010): the names its
//! proxy granted and refused and its capabilities' counts, served to its own client; a running
//! session's live from the runner, then the last session's, and for `[logs] retention_secs`
//! after the sandbox is deleted, from what its end kept on the row.

mod common;
use common::*;

/// Headroom past a sweep threshold, so a clock step back under load cannot leave it uncrossed.
const SLACK: i64 = 30;
use serde_json::{json, Value};

fn network_path(name: &str) -> String {
    format!("/v1/sandboxes/{name}/network")
}

fn set_counts(h: &H, name: &str, names: Value, caps: Value) {
    let vm = h.vm_id(name);
    let mut f = h.fake.lock().unwrap();
    f.names = names.clone();
    let vm = f.vms.get_mut(&vm).unwrap();
    vm.next_names = names;
    vm.next_caps = caps;
}

fn kept_network(h: &H, name: &str) -> Option<String> {
    h.db()
        .query_row("SELECT network FROM sandboxes WHERE name = ?1", [name], |r| r.get(0))
        .unwrap()
}

fn npm_names() -> Value {
    json!({
        "registry.npmjs.org": {"granted": 41, "refused": {}},
        "registry.yarnpkg.com": {"granted": 0, "refused": {"not_allowed": 3}},
        "(others)": {"granted": 0, "refused": {"not_allowed": 12}},
    })
}

fn pr_caps() -> Value {
    json!({"github.pr": {"granted": 2, "refused": {"too_large": 1}}})
}

#[tokio::test]
async fn the_network_counts_of_a_running_then_a_stopped_sandbox() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json(), json!({"live": true, "names": npm_names(), "caps": pr_caps()}));
    // What the runner gives is kept as the audit keeps it: name-shaped keys and closed words
    // alone, whatever a proxy or gateway that was taken wrote.
    let mut hostile = npm_names();
    hostile["Not A Name"] = json!({"granted": 1, "refused": {}});
    hostile["registry.npmjs.org"]["refused"]["made_up_word"] = json!(5);
    let mut caps = pr_caps();
    caps["NOT A CAP"] = json!({"granted": 9});
    set_counts(&h, &name, hostile, caps);
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.json(), json!({"live": true, "names": npm_names(), "caps": pr_caps()}));

    // Stopped: the last session's, whatever the proxy says after.
    set_counts(&h, &name, npm_names(), pr_caps());
    h.stop("assistant", &name).await;
    set_counts(&h, &name, json!({"other.example.com": {"granted": 1, "refused": {}}}), json!({}));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.json(), json!({"live": false, "names": npm_names(), "caps": pr_caps()}));
    // A read changes nothing, and sends no notice.
    assert_eq!(h.status_of(&name), "stopped");
    assert!(h.notices("assistant").await.iter().all(|n| n["type"] != "stopped" || n["reason"] != "sweep"));
    // Another client's sandbox looks like none.
    let r = h.call("chatbot-a", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "GET", &network_path("sw-assistant-999"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "GET", &network_path("bad.name"), None).await;
    assert_eq!(r.status, 400);
}

/// The name check's warnings (HS-71, `tls_name_check = "log"`) reach the answer, live and after
/// the stop, by closed word and beside `refused`; a name with none is as it was.
#[tokio::test]
async fn warned_reaches_the_network_answer_and_the_kept_copy() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let counted = json!({
        "registry.npmjs.org": {"granted": 41, "refused": {}, "warned": {"tls_name": 2, "not_tls": 1}},
        "registry.yarnpkg.com": {"granted": 3, "refused": {"not_allowed": 1}},
    });
    set_counts(&h, &name, counted.clone(), json!({}));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.json(), json!({"live": true, "names": counted, "caps": {}}));
    // A word that is not the proxy's, and a warned that is not a map, are not kept.
    let mut hostile = counted.clone();
    hostile["registry.npmjs.org"]["warned"]["made_up_word"] = json!(5);
    hostile["registry.yarnpkg.com"]["warned"] = json!("tls_name");
    set_counts(&h, &name, hostile, json!({}));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.json(), json!({"live": true, "names": counted, "caps": {}}));
    // The row keeps it across the stop, and the session's audit row has it.
    set_counts(&h, &name, counted.clone(), json!({}));
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.json(), json!({"live": false, "names": counted, "caps": {}}));
    let kept: Value = serde_json::from_str(&kept_network(&h, &name).expect("kept")).unwrap();
    assert_eq!(kept["names"], counted);
    // The counts go into the audit's `session` row, as the row's own bound keeps them.
    let rows: Vec<String> = {
        let db = h.db();
        let mut q = db.prepare("SELECT details FROM audit WHERE kind = 'session'").unwrap();
        q.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
    };
    let row: Value = serde_json::from_str(rows.last().expect("a session row")).unwrap();
    assert_eq!(row["names"], counted);
}

#[tokio::test]
async fn a_deleted_sandbox_s_network_counts_are_served_until_its_logs_until() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    // Deleted while it runs: the delete's stop ends the session, and its end keeps its counts.
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 204);
    assert_eq!(h.status_of(&name), "deleted");
    let asked = h.reqs_to("GET", "/network").len();
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json(), json!({"live": false, "names": npm_names(), "caps": pr_caps()}));
    assert_eq!(h.reqs_to("GET", "/network").len(), asked, "from the row: the runner is not asked");
    let r = h.call("chatbot-a", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // The same row's GET is none: only the reads of HS-57 and HS-59 go past the delete.
    let r = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 404);
    // Kept none (an end before HS-59): gone, not none.
    let kept = kept_network(&h, &name).expect("kept at the end");
    h.sql_exec("UPDATE sandboxes SET network = NULL WHERE name = ?1", [&name]);
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    h.sql_exec("UPDATE sandboxes SET network = ?1 WHERE name = ?2", [&kept, &name]);
    // A sweep within its time keeps it.
    h.sweep(0).await;
    assert!(kept_network(&h, &name).is_some());
    // Past its logs_until: none, and the next sweep drops what was kept.
    h.sql_exec("UPDATE sandboxes SET logs_until = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 60_000, name]);
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    h.sweep(0).await;
    assert_eq!(kept_network(&h, &name), None);
}

/// A sandbox whose guest the runner lost is `gone`: its end had no usage, so it kept no
/// counts (and an earlier session's are not taken for it): `broker_logs_gone` within its
/// `logs_until`, none past it.
#[tokio::test]
async fn a_gone_sandbox_kept_no_counts() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(kept_network(&h, &name), None);
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    // Neither read of a gone sandbox counts as its use: its last_used stays.
    h.sql_exec("UPDATE sandboxes SET last_used = 1000 WHERE name = ?1", [&name]);
    h.call("assistant", "GET", &network_path(&name), None).await;
    h.call("assistant", "GET", &format!("/v1/sandboxes/{name}/console"), None).await;
    let used: i64 = h.db().query_row("SELECT last_used FROM sandboxes WHERE name = ?1", [&name], |r| r.get(0)).unwrap();
    assert_eq!(used, 1000);
    h.sql_exec("UPDATE sandboxes SET logs_until = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 60_000, name]);
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
}

/// A runner from before HS-59 answers the call with its fallback's 404 `not_found` for every
/// guest. A read changes nothing: the sandbox stays running, no notice, and the sweep after
/// it leaves the guest alone.
#[tokio::test]
async fn a_runner_without_the_network_call_ends_no_sandbox() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some(("/network".to_string(), 404, json!({"error": {"code": "not_found", "message": "no such call"}})));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    assert_eq!(
        (r.json()["error"]["upstream_status"].as_u64(), r.json()["error"]["upstream_code"].as_str()),
        (Some(404), Some("not_found"))
    );
    assert_eq!(h.status_of(&name), "running");
    assert!(h.notices("assistant").await.is_empty());
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "running");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm));
    assert!(h.notices("assistant").await.is_empty());
    // Any other failure (a gateway that gave no counts: the runner's `internal`) is a 502 too.
    h.fake.lock().unwrap().fail_on = Some(("/network".to_string(), 500, json!({"error": {"code": "internal", "message": "no counts"}})));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.status_of(&name), "running");
}

/// A persistent sandbox's last session is the last one that ended with counts. One whose
/// running session the runner lost keeps none (an earlier session's are not taken for it);
/// one the runner lost while stopped keeps its last session's, which a delete then serves.
#[tokio::test]
async fn a_lost_session_keeps_no_earlier_session_s_counts() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    h.stop("assistant", &name).await;
    assert!(kept_network(&h, &name).is_some());
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    set_counts(&h, &name, json!({"other.example.com": {"granted": 1, "refused": {}}}), json!({}));
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(kept_network(&h, &name), None);
    // A persistent sandbox gone has no logs_until; its delete sets one, and there is nothing.
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));

    // Lost while stopped: its last session's stay, through a sweep, and its delete serves them.
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    h.stop("assistant", &name).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"), "no logs_until: as its console");
    h.sweep(0).await;
    assert!(kept_network(&h, &name).is_some(), "a gone sandbox without a logs_until keeps them");
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("assistant", "GET", &network_path(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json(), json!({"live": false, "names": npm_names(), "caps": pr_caps()}));

    // Lost while stopped and never deleted: kept [logs] retention_secs after its last use, then
    // the sweep drops them (the row keeps no time of its going gone).
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    h.stop("assistant", &name).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    h.sweep(86_400 - 60).await;
    assert!(kept_network(&h, &name).is_some(), "within a day of its last use");
    h.sweep(86_400 + SLACK).await;
    assert_eq!(kept_network(&h, &name), None, "a day after its last use: dropped");

    // A call that finds the running guest gone (not the sweep) drops an earlier session's too.
    let name = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &name, npm_names(), pr_caps());
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), None).await;
    assert_eq!(r.status, 200);
    h.app.guest_missing_as_seen("assistant", &name, "running");
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(kept_network(&h, &name), None);
}

/// A runner that restarted under a session lost its names and caps (`counts_lost`): never
/// served as a session that asked for nothing. The read is `broker_logs_gone` whatever reads
/// it (the runner's record, or the row, which keeps nothing of such an end).
#[tokio::test]
async fn counts_a_runner_restart_lost_are_never_served_as_none() {
    let h = start().await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    set_counts(&h, &kept, npm_names(), pr_caps());
    let plain = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().restart();
    // Before the sweep has seen it: the runner's record says lost.
    let r = h.call("assistant", "GET", &network_path(&kept), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"), "{}", r.json());
    assert_eq!(h.status_of(&kept), "running", "a read changes nothing");
    h.sweep(0).await;
    assert_eq!(h.status_of(&kept), "stopped");
    assert_eq!(kept_network(&h, &kept), None, "the end keeps nothing of counts that were lost");
    let r = h.call("assistant", "GET", &network_path(&kept), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    // Deleted: within its logs_until, still gone; past it, none.
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{kept}"), None).await;
    assert_eq!(r.status, 204);
    let r = h.call("assistant", "GET", &network_path(&kept), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    // Not persistent: deleted by the sweep, and the same.
    assert_eq!(h.status_of(&plain), "deleted");
    assert_eq!(kept_network(&h, &plain), None);
    let r = h.call("assistant", "GET", &network_path(&plain), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    h.sql_exec("UPDATE sandboxes SET logs_until = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 1, plain]);
    let r = h.call("assistant", "GET", &network_path(&plain), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
}
