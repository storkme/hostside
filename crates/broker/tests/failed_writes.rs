//! HS-286: a write the database does not take, after (or beside) a step the sandbox has already
//! gone through. The row and the sandbox must not go on telling different stories: access is never
//! wider than the row says, a revoke's record is not lost, and no client is told of more time than
//! its sandbox has.
//!
//! A write is made to fail by a trigger on the one column it alone writes at that point.

mod common;
use common::*;
use serde_json::{json, Value};

const MIN: i64 = 60;
/// Past a limit by more than a slow test's own seconds.
const SLACK: i64 = 30;

fn ctl(name: &str, call: &str) -> String {
    format!("/control/v1/sandboxes/{name}/{call}")
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// Every write of `column` in a sandbox's row fails from now on, where `when` holds.
fn fail_writes(h: &H, column: &str, when: &str) {
    h.sql_exec(&format!("CREATE TRIGGER fail_write BEFORE UPDATE OF {column} ON sandboxes WHEN {when} BEGIN SELECT RAISE(FAIL, 'injected'); END"), []);
}

fn heal(h: &H) {
    h.sql_exec("DROP TRIGGER fail_write", []);
}

fn col<T: rusqlite::types::FromSql>(h: &H, name: &str, column: &str) -> T {
    h.sql(&format!("SELECT {column} FROM sandboxes WHERE name = '{name}'"))
}

/// The details of the audit rows of one kind, for one sandbox, in order.
fn audit(h: &H, kind: &str, name: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 AND sandbox = ?2 ORDER BY id").unwrap();
    let rows = st.query_map([kind, name], |r| r.get::<_, String>(0)).unwrap();
    rows.map(|d| serde_json::from_str(&d.unwrap()).unwrap()).collect()
}

/// The client's notices about one sandbox, as `type/action` (or `type/reason`).
async fn told(h: &H, client: &str, name: &str) -> Vec<String> {
    let word = |n: &Value, k: &str| n[k].as_str().map(str::to_string);
    let ns = h.notices(client).await;
    ns.iter()
        .filter(|n| n["sandbox"] == name)
        .map(|n| format!("{}/{}", word(n, "type").unwrap(), word(n, "action").or(word(n, "reason")).unwrap_or_default()))
        .collect()
}

/// A release or an unprotect whose grace the row did not take is not made at all: the client is
/// not told of a warning period the sweep would not keep, and the sandbox is still kept.
#[tokio::test]
async fn a_release_or_an_unprotect_whose_grace_is_not_written_changes_nothing() {
    for (call, mark, kind) in [("release", "held", "release"), ("unprotect", "protected", "protect")] {
        let h = start_ctl().await;
        let name = h.create("assistant", json!({"persistent": true})).await;
        if call == "release" {
            assert_eq!(h.ctl("POST", &ctl(&name, "stop"), None).await.status, 200);
        } else {
            h.stop("assistant", &name).await;
            assert_eq!(h.call("assistant", "PUT", &sb(&name, "/protected"), Some(json!({"protected": true}))).await.status, 200);
        }
        h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 30 * 86_400, &name]);
        let (told_before, rows_before) = (told(&h, "assistant", &name).await, audit(&h, kind, &name).len());
        fail_writes(&h, "delete_warned", "1");
        let r = h.ctl("POST", &ctl(&name, call), None).await;
        heal(&h);
        assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{call}: {}", text(&r));
        assert_eq!(col::<i64>(&h, &name, mark), 1, "{call}: the row is as it was");
        assert_eq!(told(&h, "assistant", &name).await, told_before, "{call}: no warning of a time it does not have");
        assert_eq!(audit(&h, kind, &name).len(), rows_before, "{call}: nothing was changed, so nothing is recorded");
        h.sweep(0).await;
        assert_eq!(h.status_of(&name), "stopped", "{call}: still kept, not deleted unwarned");
        // Asked again once the table takes writes: the whole of it.
        assert_eq!(h.ctl("POST", &ctl(&name, call), None).await.json()["changed"], true, "{call}");
        assert_eq!(told(&h, "assistant", &name).await.last().unwrap(), "warning/delete", "{call}");
        h.sweep(0).await;
        assert_eq!(h.status_of(&name), "stopped", "{call}: a full warning period first");
    }
}

/// A revoke the runner took, whose clearing of the client's names the row did not: the record and
/// the notice are written all the same, since a revoke asked again reads a row already closed.
#[tokio::test]
async fn a_revoke_whose_names_are_not_cleared_is_recorded_and_told() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true, "profile": "deps-npm"})).await;
    fail_writes(&h, "own", "1");
    let r = h.ctl("POST", &ctl(&name, "revoke"), None).await;
    heal(&h);
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", text(&r));
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new(), "the network was cut");
    assert_eq!(col::<String>(&h, &name, "profile"), "deny-all", "and the row says so");
    let rows = audit(&h, "profile", &name);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0]["from"].clone(), rows[0]["to"].clone(), rows[0]["by"].clone()), (json!("deps-npm"), json!("deny-all"), json!("control")));
    assert_eq!(told(&h, "assistant", &name).await, ["done/cut_network"]);
    let r = h.ctl("POST", &ctl(&name, "revoke"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(audit(&h, "profile", &name).len(), 1, "recorded once");
    assert_eq!(told(&h, "assistant", &name).await, ["done/cut_network"], "told once");
}

/// A revoke that ended in a stop (the runner would not cut), or found its guest ended: the end's
/// own transaction has cleared the names, and no later write stands between it and the record.
#[tokio::test]
async fn a_revoke_of_a_guest_that_stopped_needs_no_write_after_the_end_s() {
    for ended in [false, true] {
        let h = start_ctl().await;
        let name = h.create("assistant", json!({"persistent": true, "profile": "deps-npm"})).await;
        let vm = h.vm_id(&name);
        if ended {
            h.fake.lock().unwrap().deadline(&vm);
        } else {
            h.fake.lock().unwrap().fail_on = Some(("/names".into(), 500, json!({"error": {"code": "internal", "message": "x"}})));
        }
        fail_writes(&h, "own", "OLD.status != 'running'");
        let r = h.ctl("POST", &ctl(&name, "revoke"), None).await;
        heal(&h);
        assert_eq!(r.status, 200, "ended {ended}: {}", text(&r));
        assert_eq!((h.status_of(&name).as_str(), r.json()["stopped"].clone()), ("stopped", json!(!ended)));
        let rows = audit(&h, if ended { "profile" } else { "stop" }, &name);
        assert_eq!(rows.len(), 1, "ended {ended}: {rows:?}");
        assert_eq!(rows[0]["by"], "control", "ended {ended}");
    }
}

/// The sweep's cut the row did not take is told once, by the pass whose row says it.
#[tokio::test]
async fn a_network_cut_whose_row_is_not_written_is_told_once() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    fail_writes(&h, "net_since", "1");
    h.sweep(15 * MIN + SLACK).await;
    heal(&h);
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).1), ("running", vec![]), "cut, and it runs on");
    assert_eq!(col::<String>(&h, &name, "profile"), "deps-npm", "the row still says the network is open");
    assert!(!told(&h, "assistant", &name).await.contains(&"done/cut_network".to_string()), "not told of a cut the row does not say");
    h.sweep(16 * MIN + SLACK).await;
    assert_eq!(col::<String>(&h, &name, "profile"), "deny-all");
    h.sweep(17 * MIN + SLACK).await;
    let done = told(&h, "assistant", &name).await.into_iter().filter(|k| k == "done/cut_network").count();
    assert_eq!(done, 1, "told once");
}

/// An extend the row did not take is taken back: the sandbox ends when its row says.
#[tokio::test]
async fn an_extend_whose_row_is_not_written_is_taken_back() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let was: i64 = col(&h, &name, "expires_ms");
    fail_writes(&h, "expires_ms", "1");
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    heal(&h);
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", text(&r));
    assert_eq!(col::<i64>(&h, &name, "expires_ms"), was);
    let id = h.vm_id(&name);
    assert_eq!(h.fake.lock().unwrap().vms[&id].deadline_ms, Some(was), "the runner ends it when the row says");
    assert_eq!(h.status_of(&name), "running", "and its work goes on");
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!((r.status, col::<i64>(&h, &name, "expires_ms")), (200, was + 30_000), "asked again: one extend");
}

/// Where the runner does not take the old deadline back either (it has passed meanwhile), the guest
/// is stopped and its client told: it never runs past the expiry its row has.
#[tokio::test]
async fn an_extend_that_cannot_be_taken_back_stops_the_guest() {
    for (persistent, after) in [(true, "stopped"), (false, "deleted")] {
        let h = start().await;
        let name = h.create("chatbot-a", json!({"timeout_ms": 60_000, "persistent": persistent})).await;
        h.fake.lock().unwrap().deadline_only_later = true;
        fail_writes(&h, "expires_ms", "1");
        let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
        heal(&h);
        assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", text(&r));
        assert_eq!(h.reqs_to("POST", "/deadline").len(), 2, "moved, then asked back");
        assert_eq!(h.status_of(&name), after);
        assert_eq!(told(&h, "chatbot-a", &name).await, ["stopped/sweep"]);
    }
}

/// A disk's growth the row did not take cannot be taken back (a disk only grows): the next pass
/// of the sweep writes the size the runner has, so what counts the client's disks counts it.
#[tokio::test]
async fn a_disk_growth_whose_row_is_not_written_is_counted_from_the_next_pass() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true, "disk_mib": 1024})).await;
    h.stop("assistant", &name).await;
    fail_writes(&h, "disk_mb", "1");
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"disk_mib": 2048}))).await;
    heal(&h);
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", text(&r));
    let id = h.vm_id(&name);
    assert_eq!(h.fake.lock().unwrap().vms[&id].disk_mib, 2048, "the disk grew");
    assert_eq!(h.status_of(&name), "stopped");
    h.sweep(0).await;
    assert_eq!(col::<i64>(&h, &name, "disk_mb"), 2048, "the row has the runner's size");
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(s["usage"]["disk_bytes"], json!(2048_i64 << 20), "{s}");
}
