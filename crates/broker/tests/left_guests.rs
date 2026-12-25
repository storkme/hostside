//! HS-317: the sweep deletes a guest only where the table has a record that the broker or its
//! client decided to end it (a row `deleted` or `failed`). A guest with this database's tag and no
//! such record stays on its runner, stopped if it ran, with one error in the log and the gauge
//! `hostside_left_guests`.

mod common;

use common::*;
use serde_json::{json, Value};

fn sb(name: &str, what: &str) -> String {
    format!("/v1/sandboxes/{name}{what}")
}

fn envs(t: String) -> String {
    t.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 3\n")
}

fn ids(f: &FakeRef) -> Vec<String> {
    let mut v: Vec<String> = f.lock().unwrap().vms.keys().cloned().collect();
    v.sort();
    v
}

/// A stopped kept sandbox of chatbot-a's: its name and its guest.
async fn kept(h: &H) -> (String, String) {
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    h.stop("chatbot-a", &name).await;
    let vm = h.vm_id(&name);
    (name, vm)
}

/// The environment `e` of a new kept sandbox: its disk.
async fn environment(h: &H) -> String {
    let (src, vm) = kept(h).await;
    let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    vm
}

async fn protect(h: &H, name: &str, on: bool) {
    let r = h.call("chatbot-a", "PUT", &sb(name, "/protected"), Some(json!({"protected": on}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

fn left_guests(metrics: &str) -> i64 {
    let line = metrics.lines().find(|l| l.starts_with("hostside_left_guests ")).expect("the gauge");
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

/// A restarted broker's own metrics.
async fn metrics_of(r: &hostsided::Running) -> String {
    let io = tokio::net::TcpStream::connect(r.metrics_addr.unwrap()).await.unwrap();
    let r = send(io, &Req::new("GET", "/metrics")).await.unwrap();
    String::from_utf8(r.body.to_vec()).unwrap()
}

/// The broker's `[runners.host1]` names another, empty runner for one pass, and is then put
/// back: every kept disk is still there after the passes that follow.
#[tokio::test]
async fn a_wrong_runner_for_one_pass_deletes_nothing() {
    let h = start_with(envs).await;
    let (keep, keep_vm) = kept(&h).await;
    let (safe, safe_vm) = kept(&h).await;
    protect(&h, &safe, true).await;
    let env_vm = environment(&h).await;
    let before = ids(&h.fake);
    assert_eq!(before.len(), 3);

    let (_other, other) = start_fake().await;
    let ours = h.socket.display().to_string();
    let wrong = restart(&h, |t| t.replace(&ours, &other.display().to_string())).await;
    sweep_on(&wrong, 0).await;
    assert_eq!((h.status_of(&keep), h.status_of(&safe)), ("gone".into(), "gone".into()));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 0);

    let back = restart(&h, |t| t).await;
    for _ in 0..3 {
        sweep_on(&back, 0).await;
    }
    assert_eq!(ids(&h.fake), before, "kept {keep_vm}, protected {safe_vm}, environment {env_vm}");
    assert_eq!(left_guests(&metrics_of(&back).await), 3);

    // What the log says works: the client's delete of a sandbox the broker had lost takes its
    // guest with it, a protected one's once it is unprotected.
    protect(&h, &safe, false).await;
    for name in [&keep, &safe] {
        assert_eq!(h.call("chatbot-a", "DELETE", &sb(name, ""), None).await.status, 204);
    }
    assert_eq!(ids(&h.fake), [env_vm]);
    sweep_on(&back, 0).await;
    assert_eq!(left_guests(&metrics_of(&back).await), 1, "the environment's disk is left");
}

/// Two runners' sockets swapped for one start: a sandbox the client resumes and an environment
/// it creates from meanwhile are lost to the table, and neither disk is deleted afterwards.
#[tokio::test]
async fn swapped_runners_delete_nothing() {
    let (_f2, s2) = start_fake().await;
    let h = start_with(|t| {
        let t = envs(t).replacen("[runners.host1]", &format!("[runners.host2]\nsocket = \"{}\"\n\n[runners.host1]", s2.display()), 1);
        t.replacen("budget = \"assistant\"\n", "budget = \"assistant\"\nrunner = \"host2\"\n", 1)
    })
    .await;
    let (keep, _) = kept(&h).await;
    environment(&h).await;
    let before = ids(&h.fake);
    let (one, two) = (h.socket.display().to_string(), s2.display().to_string());
    let _swapped = restart(&h, |t| t.replace(&one, "@").replace(&two, &one).replace('@', &two)).await;
    assert_eq!(h.call("chatbot-a", "POST", &sb(&keep, "/resume"), Some(json!({}))).await.code(), "broker_not_found");
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "e"}}))).await;
    assert_eq!(r.code(), "broker_not_found");
    assert_eq!((h.status_of(&keep), h.sql::<i64>("SELECT COUNT(*) FROM environments")), ("gone".into(), 0));

    let back = restart(&h, |t| t).await;
    sweep_on(&back, 0).await;
    assert_eq!(ids(&h.fake), before);
    assert_eq!(left_guests(&metrics_of(&back).await), 2);
}

/// A guest that ran when it came back is stopped, never deleted, and its end recorded once.
#[tokio::test]
async fn a_guest_that_comes_back_running_is_stopped_and_kept() {
    let h = start().await;
    let kept = h.create("chatbot-a", json!({"persistent": true})).await;
    let plain = h.create("chatbot-a", json!({})).await;
    let guests: Vec<_> = [&kept, &plain].iter().map(|n| (h.vm_id(n), h.fake.lock().unwrap().vms.remove(&h.vm_id(n)).unwrap())).collect();
    h.sweep(0).await;
    assert_eq!((h.status_of(&kept), h.status_of(&plain)), ("gone".into(), "gone".into()));
    for (vm, g) in guests {
        assert_eq!(g.state, "running");
        h.fake.lock().unwrap().vms.insert(vm, g);
    }
    // One with no row at all runs too.
    let lost = h.create("chatbot-b", json!({})).await;
    let lost_vm = h.vm_id(&lost);
    h.sql_exec("DELETE FROM sandboxes WHERE name = ?1", rusqlite::params![lost]);
    for _ in 0..3 {
        h.sweep(0).await;
    }
    for vm in [h.vm_id(&kept), h.vm_id(&plain), lost_vm] {
        assert_eq!(h.fake.lock().unwrap().vms.get(&vm).expect("kept").state, "stopped", "{vm}");
        assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{vm}/stop")).len(), 1);
    }
    let ends: i64 = h.sql("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND agent = 'chatbot-a'");
    assert_eq!(ends, 2, "each end once");
    let m = h.metrics().await;
    assert_eq!(left_guests(&m), 3);
    assert!(m.contains("hostside_orphans_total 0"), "{m}");
    assert!(h.reqs().iter().all(|r| r.method != "DELETE"), "nothing was deleted");
}

/// An old end whose audit row was pruned is not charged a second time when its guest comes back.
#[tokio::test]
async fn an_end_older_than_the_audit_is_not_ledgered_again() {
    let h = start().await;
    let (name, vm) = kept(&h).await;
    let used = "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage";
    let before: i64 = h.sql(used);
    assert!(before > 0);
    let mut g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    h.sql_exec("DELETE FROM audit", []);
    let long_ago = hostsided::now_ms() - 31 * 86_400_000;
    g.last_end.as_mut().expect("it ended")["at_ms"] = Value::from(long_ago);
    h.fake.lock().unwrap().vms.insert(vm, g);
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>(used), before);
}

/// What the broker or the client did decide to end still goes: a create the broker gave up on,
/// and a sandbox its client deleted.
#[tokio::test]
async fn an_abandoned_create_and_a_deleted_sandbox_are_still_cleaned_up() {
    let h = start().await;
    let (_, stays) = kept(&h).await;
    for status in ["failed", "deleted"] {
        let name = h.create("chatbot-b", json!({})).await;
        h.sql_exec("UPDATE sandboxes SET status = ?1 WHERE name = ?2", rusqlite::params![status, name]);
    }
    h.sweep(0).await;
    assert_eq!(ids(&h.fake), [stays]);
    let m = h.metrics().await;
    assert!(m.contains("hostside_orphans_total 2"), "{m}");
    assert_eq!(left_guests(&m), 0);
}

/// A disk the client did delete with its environment, and that the runner did not delete then,
/// is no left guest: it goes when it is listed again.
#[tokio::test]
async fn a_deleted_environments_disk_still_goes() {
    let h = start_with(envs).await;
    let vm = environment(&h).await;
    let disk = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    assert_eq!(h.call("chatbot-a", "DELETE", "/v1/environments/e", None).await.status, 204);
    h.fake.lock().unwrap().vms.insert(vm, disk);
    h.sweep(0).await;
    assert!(ids(&h.fake).is_empty());
}
