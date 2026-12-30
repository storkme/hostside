//! A session's active CPU is charged on the day it is used (SPEC.md, *Budgets and caps*): the
//! sweep charges a running session's CPU since its last charge, from the guest its list
//! gives, and the end charges the rest. Each session is charged its whole CPU once.

mod common;
use common::*;
use serde_json::json;

/// The fake's end figure (`cpu_usec` 1_433_000), in ms.
const END_MS: i64 = 1433;

/// Everything the ledger holds.
fn ledger(h: &H) -> i64 {
    h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage")
}

/// The ledger's row for one UTC day.
fn on_day(h: &H, t: i64) -> i64 {
    h.db()
        .query_row("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE day = ?1", [hostsided::day(t)], |r| r.get(0))
        .unwrap()
}

/// The runner's sampler read the running guest's CPU so far (µs).
fn so_far(h: &H, name: &str, usec: i64) {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().cpu_so_far = Some(usec);
}

fn sessions(h: &H, name: &str) -> Vec<serde_json::Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = 'session' AND sandbox = ?1 ORDER BY id").unwrap();
    st.query_map([name], |r| r.get::<_, String>(0)).unwrap().map(|d| serde_json::from_str(&d.unwrap()).unwrap()).collect()
}

#[tokio::test]
async fn the_sweep_charges_a_running_session_and_its_end_charges_the_rest() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.sweep(0).await;
    assert_eq!(ledger(&h), 0, "no figure read yet: nothing charged, never a guess");
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    assert_eq!(on_day(&h, hostsided::now()), 400, "today's row");
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(status["usage"]["group_cpu_ms_today"], 400, "the status reads the ledger, the running session's charge in it");
    so_far(&h, &name, 900_000);
    h.sweep(0).await;
    assert_eq!(ledger(&h), 900, "the CPU since the last charge");
    h.sweep(0).await;
    assert_eq!(ledger(&h), 900, "the same figure again charges nothing");
    so_far(&h, &name, 800_000);
    h.sweep(0).await;
    assert_eq!(ledger(&h), 900, "a lower figure charges nothing and takes nothing back");
    assert_eq!(h.status_of(&name), "running");
    let r = h.stop("assistant", &name).await;
    assert_eq!(r.json()["usage"]["active_cpu_ms"], END_MS, "the stop's answer has the session's whole CPU");
    assert_eq!(sessions(&h, &name)[0]["usage"]["active_cpu_ms"], END_MS, "and so has its audit row");
    assert_eq!(ledger(&h), END_MS, "the end charged the rest");
    h.sweep(0).await;
    assert_eq!(ledger(&h), END_MS, "once");
}

#[tokio::test]
async fn midnight_between_two_sweeps_splits_the_charge_between_the_days() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // Yesterday's midnight: the sweeps' clock goes back, so no idle stop is due.
    let now = hostsided::now();
    let midnight = now - now.rem_euclid(86_400) - 86_400;
    so_far(&h, &name, 300_000);
    h.sweep(midnight - 30 - now).await;
    so_far(&h, &name, 1_000_000);
    h.sweep(midnight + 30 - now).await;
    assert_eq!(on_day(&h, midnight - 30), 300, "the day before midnight");
    assert_eq!(on_day(&h, midnight + 30), 700, "the day after it");
    h.stop("assistant", &name).await;
    assert_eq!(on_day(&h, hostsided::now()), END_MS - 1000, "the end's rest on the day of the end");
    assert_eq!(ledger(&h), END_MS);
}

#[tokio::test]
async fn a_restart_between_the_sweep_and_the_end_charges_nothing_twice() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    // The broker restarts: what was charged is on the row, not in memory.
    let second = restart(&h, |s| s).await;
    assert_eq!(h.stop("assistant", &name).await.json()["usage"]["active_cpu_ms"], END_MS);
    assert_eq!(ledger(&h), END_MS);
    sweep_on(&second, 0).await;
    assert_eq!(ledger(&h), END_MS);
}

#[tokio::test]
async fn an_end_that_is_not_written_takes_its_charge_back_with_it() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    // The end's transaction fails at its last write (its audit row): the ledger's entry and
    // the row's figure are rolled back with it, and the end is retried.
    h.sql_exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit WHEN NEW.kind = 'session' BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!(r.status, 500, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ledger(&h), 400, "nothing of the end committed");
    assert_eq!(h.sql::<i64>("SELECT cpu_charged_ms FROM sandboxes"), 400);
    h.sql_exec("DROP TRIGGER fail_audit", []);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped", "the sweep recorded the end");
    assert_eq!(ledger(&h), END_MS, "the rest, once");
}

/// The sweep reads its list, the session ends while it waits, and the figure arrives late: the
/// end has charged the session whole, and the late figure (higher here than the end's, as no
/// runner gives, to show that it charges nothing at all) is not charged after the end.
#[tokio::test]
async fn a_sweep_beside_an_end_charges_nothing_after_it() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    so_far(&h, &name, 5_000_000);
    let held = Hold::new("GET /v1/vms ");
    h.fake.lock().unwrap().holds.push(held.clone());
    let meanwhile = async {
        held.reached.notified().await;
        h.stop("assistant", &name).await;
        held.open.notify_one();
    };
    tokio::join!(h.sweep(0), meanwhile);
    assert_eq!(ledger(&h), END_MS);
}

/// As above, and the sandbox is resumed before the late figure arrives: the figure is the
/// session before's, and is not charged to the new one (whose end, lower, would then charge
/// nothing of its own).
#[tokio::test]
async fn a_late_figure_is_never_charged_to_the_next_session() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &name, 5_000_000);
    let held = Hold::new("GET /v1/vms ");
    h.fake.lock().unwrap().holds.push(held.clone());
    let meanwhile = async {
        held.reached.notified().await;
        h.stop("assistant", &name).await;
        let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), None).await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        held.open.notify_one();
    };
    tokio::join!(h.sweep(0), meanwhile);
    assert_eq!(ledger(&h), END_MS, "the first session's end alone");
    h.stop("assistant", &name).await;
    assert_eq!(ledger(&h), 2 * END_MS, "each session its own");
}

#[tokio::test]
async fn an_end_the_sweep_records_and_a_stop_after_it_charge_the_rest_once() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    // The guest ends on its own; the sweep records it, and a stop then finds it recorded.
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(ledger(&h), END_MS);
    h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/stop"), None).await;
    h.sweep(0).await;
    assert_eq!(ledger(&h), END_MS, "a repeated end charges nothing");
}

/// A resume whose start's answer is lost: its guest runs as a stray (the row is stopped), is not
/// charged as a running session, and its end is charged whole once it is settled, from 0: what
/// was charged of the session before is not this one's.
#[tokio::test]
async fn a_lost_boot_settled_later_is_charged_whole_once() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    h.stop("assistant", &name).await;
    assert_eq!(ledger(&h), END_MS);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), None).await;
    assert_eq!(r.status, 502);
    h.fake.lock().unwrap().fail_start_after_boot = false;
    so_far(&h, &name, 300_000);
    h.sweep(0).await;
    assert_eq!(h.on_runner(&name).0, "stopped", "the sweep stopped the stray");
    let s = sessions(&h, &name);
    assert_eq!(s.len(), 2, "{s:?}");
    assert_eq!(s[1]["usage"]["active_cpu_ms"], END_MS);
    assert_eq!(ledger(&h), 2 * END_MS, "the lost boot's session whole");
    h.sweep(0).await;
    assert_eq!(ledger(&h), 2 * END_MS, "once");
}

#[tokio::test]
async fn a_copy_is_charged_its_own_sessions_alone() {
    let h = start().await;
    let from = h.create("assistant", json!({"persistent": true})).await;
    so_far(&h, &from, 400_000);
    h.sweep(0).await;
    h.stop("assistant", &from).await;
    let copy = h.create("assistant", json!({"source": {"from": from}})).await;
    so_far(&h, &copy, 200_000);
    h.sweep(0).await;
    assert_eq!(ledger(&h), END_MS + 200);
    h.stop("assistant", &copy).await;
    assert_eq!(ledger(&h), 2 * END_MS);
}

/// An end whose CPU is not known charges nothing more; what the sweep charged stays, and the end
/// is the lost usage it was.
#[tokio::test]
async fn an_end_with_no_figure_keeps_what_was_charged() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    h.fake.lock().unwrap().cpu_unread = true;
    let r = h.stop("assistant", &name).await;
    assert_eq!(r.json()["usage"]["active_cpu_ms"], serde_json::Value::Null, "not known, as before");
    assert_eq!(sessions(&h, &name)[0]["usage_lost"], true);
    assert_eq!(ledger(&h), 400);
    assert!(h.metrics().await.contains("hostside_usage_lost_total 1"));
}

/// A running sandbox whose guest its runner no longer has: what the sweep charged stays, and
/// the lost usage is counted as before.
#[tokio::test]
async fn a_gone_guest_keeps_what_was_charged() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    so_far(&h, &name, 400_000);
    h.sweep(0).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(ledger(&h), 400);
    assert!(h.metrics().await.contains("hostside_usage_lost_total 1"));
}

/// The caps are judged against the ledger, which now holds the running session's CPU: a new
/// create is refused, and the running sandbox is not stopped for it.
#[tokio::test]
async fn a_running_sessions_charge_counts_against_the_caps_and_never_stops_it() {
    let h = start_with(|s| s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 3\ncpu_ms_day = 1000")).await;
    let name = h.create("assistant", json!({})).await;
    so_far(&h, &name, 1_500_000);
    h.sweep(0).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "cpu_day");
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "running", "no quota stop");
    assert_eq!(h.on_runner(&name).0, "running");
}

/// A runner from before the field gives no figure: the end charges it all, as before. So does
/// a broker whose sweep never runs (`interval_secs = 0`, the tests' own config), whatever the
/// runner gives.
#[tokio::test]
async fn with_no_figure_or_no_sweep_the_end_charges_it_all() {
    let h = start().await;
    let old = h.create("assistant", json!({})).await;
    h.sweep(0).await;
    assert_eq!(ledger(&h), 0, "an older runner's guest: no figure");
    h.stop("assistant", &old).await;
    assert_eq!(ledger(&h), END_MS);
    let unswept = h.create("assistant", json!({})).await;
    so_far(&h, &unswept, 400_000);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(ledger(&h), END_MS, "no sweep, no charge while it runs");
    h.stop("assistant", &unswept).await;
    assert_eq!(ledger(&h), 2 * END_MS);
}
