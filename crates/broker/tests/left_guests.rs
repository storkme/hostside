//! HS-317: the sweep deletes a guest only where the table has a record that the broker or its
//! client decided to end it (a row `deleted` or `failed`). A guest with this database's tag and no
//! such record stays on its runner, stopped if it ran, with one error in the log and the gauge
//! `hostside_left_guests`. A kept sandbox whose own runner lists its guest again is `stopped`
//! again (HS-320), with its files alone.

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
    assert_eq!(left_guests(&metrics_of(&back).await), 1, "the environment's disk");
    assert_eq!((h.status_of(&keep), h.status_of(&safe)), ("stopped".into(), "stopped".into()));
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{safe}'")), 1);
    let ns = h.notices("chatbot-a").await;
    for name in [&keep, &safe] {
        assert!(ns.iter().any(|n| n["type"] == "reminder" && n["sandbox"] == json!(name) && n["status"] == "stopped"), "{ns:?}");
        assert_eq!(h.call("chatbot-a", "GET", &sb(name, ""), None).await.json()["status"], "stopped");
    }
    protect(&h, &safe, false).await;
    for name in [&keep, &safe] {
        assert_eq!(h.call("chatbot-a", "DELETE", &sb(name, ""), None).await.status, 204);
    }
    assert_eq!(ids(&h.fake), [env_vm]);
    sweep_on(&back, 0).await;
    assert_eq!(left_guests(&metrics_of(&back).await), 1);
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
    assert_eq!(left_guests(&metrics_of(&back).await), 1, "the environment's disk");
    assert_eq!(h.status_of(&keep), "stopped");
    assert_eq!(h.call("chatbot-a", "POST", &sb(&keep, "/resume"), Some(json!({}))).await.status, 200);
}

/// The same swap with a disk threshold set and pressure on the runner that now answers under the
/// other's name: a disk that runner does not list is not reclaimed there, a sandbox's or an
/// environment's. The delete would be answered as done, and the disk given up where it is.
#[tokio::test]
async fn disk_pressure_reclaims_nothing_its_runner_does_not_list() {
    let (f2, s2) = start_fake().await;
    f2.lock().unwrap().limits.state_free_bytes = 1 << 30;
    let reclaim = "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n";
    let h = start_with(|t| {
        let t = envs(t).replacen("[runners.host1]", &format!("[runners.host2]\nsocket = \"{}\"\n\n[runners.host1]\n{reclaim}", s2.display()), 1);
        t.replacen("budget = \"assistant\"\n", "budget = \"assistant\"\nrunner = \"host2\"\n", 1)
    })
    .await;
    let (keep, _) = kept(&h).await;
    environment(&h).await;
    let before = ids(&h.fake);
    let (one, two) = (h.socket.display().to_string(), s2.display().to_string());
    let swapped = restart(&h, |t| t.replace(&one, "@").replace(&two, &one).replace('@', &two)).await;
    for _ in 0..2 {
        sweep_on(&swapped, 0).await;
    }
    assert_eq!((h.status_of(&keep), h.sql::<i64>("SELECT COUNT(*) FROM environments")), ("stopped".into(), 1));
    assert!(f2.lock().unwrap().requests.iter().all(|r| r.method != "DELETE"), "no delete was sent");
    let back = restart(&h, |t| t).await;
    sweep_on(&back, 0).await;
    assert_eq!(ids(&h.fake), before);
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
    assert_eq!((h.status_of(&kept), h.status_of(&plain)), ("stopped".into(), "gone".into()), "only a kept one is given back");
    let ends: i64 = h.sql("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND agent = 'chatbot-a'");
    assert_eq!(ends, 2, "each end once");
    let m = h.metrics().await;
    assert_eq!(left_guests(&m), 2);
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

/// Takes a sandbox's guest off its runner for one pass, so it is `gone`, and puts it back.
async fn lost_and_found(h: &H, name: &str) {
    let vm = h.vm_id(name);
    let g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    h.sweep(0).await;
    assert_eq!(h.status_of(name), "gone");
    h.fake.lock().unwrap().vms.insert(vm, g);
}

const GRANT: &str = "\n[clients.chatbot-a.grants.\"gh.push\"]\nscope = { repos = [\"o/r\"] }\n";

/// It comes back with its files alone: a resume that names nothing gives it neither the network
/// nor the grant it had, and the audit says what was taken.
#[tokio::test]
async fn it_comes_back_with_no_network_and_no_grants() {
    let h = start_with(|t| t + GRANT).await;
    let body = json!({"persistent": true, "profile": "github", "grants": ["gh.push"], "for_ms": {"gh.push": 600_000}});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &name).await;
    lost_and_found(&h, &name).await;
    h.sweep(0).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let o = r.json();
    assert_eq!((o["status"].clone(), o["profile"].clone(), o["grants"].clone()), (json!("running"), json!("deny-all"), json!([])));
    assert!(o.get("until").is_none(), "{o}");
    let of = |kind: &str| serde_json::from_str::<Value>(&h.sql::<String>(&format!("SELECT details FROM audit WHERE kind = '{kind}' AND sandbox = '{name}'"))).unwrap();
    assert_eq!(of("grants"), json!({"from": ["gh.push"], "to": [], "by": "sweep"}));
    let p = of("profile");
    assert_eq!((p["from"].clone(), p["to"].clone(), p["by"].clone()), (json!("github"), json!("deny-all"), json!("sweep")));
}

/// Without a place among its client's kept sandboxes it stays `gone`, and comes back once there
/// is one. A client the config no longer has gets none back.
#[tokio::test]
async fn it_waits_for_a_place_and_for_its_client() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    lost_and_found(&h, &name).await;
    let mut others = vec![];
    loop {
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
        if r.status != 201 {
            assert_eq!((r.code().as_str(), r.json()["error"]["cap"].clone()), ("broker_quota", json!("persistent")));
            break;
        }
        others.push(r.json()["name"].as_str().unwrap().to_string());
        h.stop("chatbot-a", &others[others.len() - 1]).await;
    }
    for _ in 0..2 {
        h.sweep(0).await;
        assert_eq!((h.status_of(&name).as_str(), left_guests(&h.metrics().await)), ("gone", 1));
    }
    assert_eq!(h.call("chatbot-a", "DELETE", &sb(&others[0], ""), None).await.status, 204);
    // There is a place now, but no client to have it.
    h.sql_exec("UPDATE sandboxes SET agent = 'nobody' WHERE name = ?1", [&name]);
    h.sweep(0).await;
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    h.sql_exec("UPDATE sandboxes SET agent = 'chatbot-a' WHERE name = ?1", [&name]);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name).as_str(), left_guests(&h.metrics().await)), ("stopped", 0));
}

/// Only its own runner gives it back.
#[tokio::test]
async fn another_runner_that_lists_it_does_not_give_it_back() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    lost_and_found(&h, &name).await;
    h.sql_exec("UPDATE sandboxes SET runner = 'elsewhere' WHERE name = ?1", [&name]);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name).as_str(), left_guests(&h.metrics().await)), ("gone", 1));
}

/// One long past its time limit is warned of first, and not deleted, by the pass that brings it
/// back or the next; a full warning period later it goes. Its own expiry counts from the return.
#[tokio::test]
async fn it_gets_its_warning_before_a_time_limit_deletes_it() {
    const DAY: i64 = 86_400;
    let h = start().await;
    let (old, _) = kept(&h).await;
    let brief = h.create("chatbot-a", json!({"persistent": true, "snapshot_expiry_ms": 2 * DAY * 1000})).await;
    h.stop("chatbot-a", &brief).await;
    // Past its limit while it is `gone`; the other's pass brings the first back.
    lost_and_found(&h, &brief).await;
    h.sql_exec("UPDATE sandboxes SET snapshot_expires = 1000 WHERE name = ?1", [&brief]);
    lost_and_found(&h, &old).await;
    h.sql_exec("UPDATE sandboxes SET last_used = last_used - ?1 WHERE name = ?2", rusqlite::params![30 * DAY, old]);
    for _ in 0..2 {
        h.sweep(0).await;
    }
    assert_eq!((h.status_of(&old), h.status_of(&brief)), ("stopped".into(), "stopped".into()));
    let ns = h.notices("chatbot-a").await;
    let warned = |name: &str| ns.iter().filter(|n| n["type"] == "warning" && n["action"] == "delete" && n["sandbox"] == json!(name)).count();
    assert_eq!((warned(&old), warned(&brief)), (1, 0), "{ns:?}");
    h.sweep(DAY + 120).await;
    assert_eq!((h.status_of(&old), h.status_of(&brief)), ("deleted".into(), "stopped".into()));
    h.sweep(2 * DAY + 120).await;
    assert_eq!(h.status_of(&brief), "deleted");
}

/// The pass that brings a sandbox back does not reclaim its disk: its client has not heard yet.
#[tokio::test]
async fn disk_pressure_waits_a_pass_for_one_that_came_back() {
    let h = start_with(|t| t.replacen("[runners.host1]\n", "[runners.host1]\ndisk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n", 1)).await;
    let (name, vm) = kept(&h).await;
    lost_and_found(&h, &name).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().disk_mib = 1024;
        f.limits.state_free_bytes = 2 << 30;
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "deleted", "then it is as any other");
}

/// A resume whose boot never ran, its answer lost, before the sandbox was: the last end on the
/// runner is the earlier session's, charged at its stop, and is not charged as the new one's.
#[tokio::test]
async fn an_earlier_sessions_end_is_not_charged_to_a_boot_that_never_ran() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    let used = "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage";
    let sessions = format!("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND sandbox = '{name}'");
    let before = (h.sql::<i64>(used), h.sql::<i64>(&sessions));
    assert!(before.0 > 0);
    h.sql_exec("UPDATE sandboxes SET session_id = 's-999', boot_asked_ms = ?1 WHERE name = ?2", rusqlite::params![hostsided::now_ms() + 1000, name]);
    lost_and_found(&h, &name).await;
    h.sweep(0).await;
    assert_eq!((h.status_of(&name).as_str(), (h.sql::<i64>(used), h.sql::<i64>(&sessions))), ("stopped", before));
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None);
}

/// With no warning period configured, the pass that brings it back still does not delete it.
#[tokio::test]
async fn no_warning_period_still_leaves_it_one_pass() {
    let h = start_with(|t| t.replace("persistent_warn_secs = 86400", "persistent_warn_secs = 0")).await;
    let (name, _) = kept(&h).await;
    lost_and_found(&h, &name).await;
    h.sql_exec("UPDATE sandboxes SET last_used = last_used - 2592000 WHERE name = ?1", [&name]);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert!(h.notices("chatbot-a").await.iter().any(|n| n["type"] == "reminder" && n["sandbox"] == json!(name)));
    h.sweep(1).await;
    assert_eq!(h.status_of(&name), "deleted");
}

/// A command that ran when its sandbox was lost is `lost` with it, and its audit row says so.
#[tokio::test]
async fn a_command_it_ran_ends_as_lost() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    h.sql_exec("INSERT INTO commands (id, sandbox, session, created, status) SELECT 'c-999', id, session_id, created, 'running' FROM sandboxes WHERE name = ?1", [&name]);
    h.sql_exec("INSERT INTO audit (at, agent, sandbox, kind, cmd, details) VALUES (?1, 'chatbot-a', ?2, 'command', 'c-999', '{}')", rusqlite::params![hostsided::now_ms(), name]);
    lost_and_found(&h, &name).await;
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.sql::<String>("SELECT status FROM commands WHERE id = 'c-999'"), "lost");
    let d: Value = serde_json::from_str(&h.sql::<String>("SELECT details FROM audit WHERE cmd = 'c-999'")).unwrap();
    assert_eq!(d["outcome"], "lost", "{d}");
}

/// A guest still starting is neither stopped nor given back before it is one or the other.
#[tokio::test]
async fn a_starting_guest_waits_for_the_next_pass() {
    let h = start().await;
    let (name, vm) = kept(&h).await;
    lost_and_found(&h, &name).await;
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "starting".into();
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopped".into();
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
}

/// The same where the resume was refused and its mark is settled: the row names a session that
/// never ran, and the runner's last end is the one before it, already charged. An end that is
/// not recorded is, once.
#[tokio::test]
async fn an_end_is_charged_once_whatever_session_the_row_names() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    let used = "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage";
    let before: i64 = h.sql(used);
    h.sql_exec("UPDATE sandboxes SET session_id = 's-999' WHERE name = ?1", [&name]);
    lost_and_found(&h, &name).await;
    h.sweep(0).await;
    assert_eq!((h.status_of(&name).as_str(), h.sql::<i64>(used)), ("stopped", before));

    // It ran when it was lost, and had ended by itself when it was found.
    let ran = h.create("chatbot-b", json!({"persistent": true})).await;
    let vm = h.vm_id(&ran);
    let mut g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    h.sweep(0).await;
    assert_eq!(h.status_of(&ran), "gone");
    g.state = "stopped".into();
    g.last_end = Some(json!({"reason": "deadline", "at_ms": hostsided::now_ms(), "usage": {"cpu_usec": 5_000_000, "duration_ms": 1, "egress_bytes": 0, "ingress_bytes": 0}}));
    h.fake.lock().unwrap().vms.insert(vm, g);
    for _ in 0..2 {
        h.sweep(0).await;
    }
    assert_eq!((h.status_of(&ran).as_str(), h.sql::<i64>(used)), ("stopped", before + 5000));
}

/// Its end is recorded from the runner that lists it, also when that is not its own, and a
/// client's delete of it while it is `gone` records it too.
#[tokio::test]
async fn the_end_of_a_lost_session_is_recorded_wherever_it_is_found() {
    let h = start().await;
    let used = "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage";
    let moved = h.create("chatbot-a", json!({"persistent": true})).await;
    lost_and_found(&h, &moved).await;
    h.sql_exec("UPDATE sandboxes SET runner = 'elsewhere' WHERE name = ?1", [&moved]);
    h.sweep(0).await;
    let once: i64 = h.sql(used);
    assert!(once > 0);
    assert_eq!((h.status_of(&moved).as_str(), h.on_runner(&moved).0.as_str()), ("gone", "stopped"));
    h.sql_exec("UPDATE sandboxes SET runner = 'host1' WHERE name = ?1", [&moved]);
    h.sweep(0).await;
    assert_eq!((h.status_of(&moved).as_str(), h.sql::<i64>(used)), ("stopped", once));

    let gone = h.create("chatbot-b", json!({"persistent": true})).await;
    lost_and_found(&h, &gone).await;
    assert_eq!(h.call("chatbot-b", "DELETE", &sb(&gone, ""), None).await.status, 204);
    assert_eq!(h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND sandbox = '{gone}'")), 1);
}

/// Its runner stops the guest and could not write its disk to the drive (HS-316): the sandbox
/// comes back `stopped` and bare all the same, in that pass, its session's end recorded once.
#[tokio::test]
async fn a_stop_that_left_its_disk_unwritten_still_brings_it_back() {
    let h = start_with(|t| t + GRANT).await;
    let body = json!({"persistent": true, "profile": "github", "grants": ["gh.push"]});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    lost_and_found(&h, &name).await;
    let sessions = format!("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND sandbox = '{name}'");
    let charged = || (h.sql::<i64>(&sessions), h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"));
    assert_eq!((charged(), h.on_runner(&name).0.as_str()), ((0, 0), "running"));

    h.fake.lock().unwrap().unwritten_stops_after = Some(0);
    let stop = format!("/v1/vms/{}/stop", h.vm_id(&name));
    let mut once = None;
    for pass in 1..=2 {
        h.sweep(0).await;
        let o = h.call("chatbot-a", "GET", &sb(&name, ""), None).await.json();
        assert_eq!((&o["status"], &o["profile"], &o["grants"]), (&json!("stopped"), &json!("deny-all"), &json!([])), "pass {pass}: {o}");
        let now = charged();
        assert!(now.0 == 1 && now.1 > 0, "pass {pass}: {now:?}");
        assert_eq!(*once.get_or_insert(now), now, "pass {pass}");
        assert_eq!((h.reqs_to("POST", &stop).len(), h.on_runner(&name).0.as_str()), (1, "stopped"), "pass {pass}");
    }
}

/// The `session` audit rows of a sandbox, by the session each names, and all the CPU charged.
fn ledger(h: &H, name: &str) -> (Vec<String>, i64) {
    let sids = h.sql::<String>(&format!(
        "SELECT COALESCE(group_concat(sid), '') FROM (SELECT json_extract(details, '$.session') AS sid FROM audit WHERE kind = 'session' AND sandbox = '{name}' ORDER BY id)"
    ));
    (sids.split(',').filter(|s| !s.is_empty()).map(String::from).collect(), h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"))
}

/// A stopped kept sandbox whose next resume booted it and whose answer was lost: its name, the
/// sessions before and of that boot, and what one session costs.
async fn lost_boot(h: &H) -> (String, String, String, i64) {
    let (name, _) = kept(h).await;
    let (first, cost) = (h.sid(&name), ledger(h, &name).1);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await.status, 502);
    let lost = h.sid(&name);
    assert!(cost > 0 && first != lost);
    (name, first, lost, cost)
}

/// A resume asked again while the guest is missing leaves the boot before it to be settled: it
/// answers that the sandbox is not there, as a resume of any missing guest, and that boot's
/// session is charged once, under its own id, when the guest is found.
#[tokio::test]
async fn a_resume_of_a_missing_guest_keeps_the_boot_before_it_to_settle() {
    for ended in [true, false] {
        let h = start().await;
        let (name, first, lost, cost) = lost_boot(&h).await;
        let vm = h.vm_id(&name);
        if ended {
            h.fake.lock().unwrap().crash(&vm);
        }
        let g = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
        let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
        assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
        assert_eq!((h.status_of(&name).as_str(), h.sid(&name)), ("gone", lost.clone()));
        h.fake.lock().unwrap().vms.insert(vm, g);
        for _ in 0..2 {
            h.sweep(0).await;
            assert_eq!(h.status_of(&name), "stopped");
            assert_eq!(ledger(&h, &name), (vec![first.clone(), lost.clone()], 2 * cost), "ended: {ended}");
        }
        assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await.status, 200);
    }
}

/// The sweep's stop of a guest that no row counts as running, done by the runner and its answer
/// lost: the end is recorded by the next pass, whatever the row is and with no mark on it before
/// (a row an older broker made `gone` has none).
#[tokio::test]
async fn a_strays_end_is_recorded_though_its_stops_answer_was_lost() {
    for (status, then) in [("gone", "stopped"), ("stopped", "stopped"), ("deleted", "deleted")] {
        let h = start().await;
        let name = h.create("chatbot-a", json!({"persistent": true})).await;
        h.sql_exec("UPDATE sandboxes SET status = ?1, boot_asked_ms = NULL WHERE name = ?2", rusqlite::params![status, name]);
        h.fake.lock().unwrap().lose_reply = Some("/stop ".into());
        h.sweep(0).await;
        assert_eq!((h.on_runner(&name).0.as_str(), ledger(&h, &name).0.len()), ("stopped", 0), "{status}");
        for _ in 0..2 {
            h.sweep(0).await;
            let (sids, cpu) = ledger(&h, &name);
            assert_eq!((h.status_of(&name).as_str(), sids), (then, vec![h.sid(&name)]), "{status}");
            assert!(cpu > 0, "{status}");
        }
    }
}

/// A sandbox its client deleted while its guest was missing: the session that ran is charged
/// before the disk is deleted, and a resume that never booted is not.
#[tokio::test]
async fn a_deleted_sandboxs_last_session_is_charged_before_its_disk_goes() {
    let h = start().await;
    let ran = h.create("chatbot-a", json!({"persistent": true})).await;
    let (never, _) = kept(&h).await;
    let (first, cost) = ledger(&h, &never);
    h.sql_exec("UPDATE sandboxes SET session_id = 's-999', boot_asked_ms = ?1 WHERE name = ?2", rusqlite::params![hostsided::now_ms() + 1000, never]);
    h.fake.lock().unwrap().crash(&h.vm_id(&ran));
    let guests = std::mem::take(&mut h.fake.lock().unwrap().vms);
    h.sweep(0).await;
    for name in [&ran, &never] {
        assert_eq!(h.status_of(name), "gone");
        assert_eq!(h.call("chatbot-a", "DELETE", &sb(name, ""), None).await.status, 204);
    }
    h.fake.lock().unwrap().vms = guests;
    h.sweep(0).await;
    assert!(ids(&h.fake).is_empty(), "both disks went");
    assert_eq!(ledger(&h, &ran), (vec![h.sid(&ran)], 2 * cost));
    assert_eq!(ledger(&h, &never).0, first);
}

/// A stop that fails as `internal` for another cause than the disk's, on a guest that was not
/// running: the end the runner has is the session's before the boot, and is not charged again.
#[tokio::test]
async fn a_failed_stop_of_a_stopped_guest_charges_no_earlier_session() {
    let h = start().await;
    let (name, _) = kept(&h).await;
    let before = ledger(&h, &name);
    h.sql_exec("UPDATE sandboxes SET session_id = 's-999', boot_asked_ms = ?1 WHERE name = ?2", rusqlite::params![hostsided::now_ms() + 1000, name]);
    h.fake.lock().unwrap().fail_on = Some(("/stop ".into(), 500, json!({"error": {"code": "internal", "message": "the call ended without an answer"}})));
    for _ in 0..2 {
        h.sweep(0).await;
        assert_eq!(ledger(&h, &name), before);
    }
    assert!(h.fake.lock().unwrap().fail_on.is_none(), "the stop was asked");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None);
}
