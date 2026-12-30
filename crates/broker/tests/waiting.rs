mod common;
use common::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::task::JoinHandle;

fn spawn_create(h: &H, client: &str, body: Value) -> JoinHandle<Resp> {
    let socket = h.sock(client);
    tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(socket).await.unwrap();
        send(io, &Req::new("POST", "/v1/sandboxes").json(&body)).await.unwrap()
    })
}

fn spawn_resume(h: &H, client: &str, sandbox: String, body: Value) -> JoinHandle<Resp> {
    let socket = h.sock(client);
    let path = format!("/v1/sandboxes/{sandbox}/resume");
    tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(socket).await.unwrap();
        send(io, &Req::new("POST", &path).json(&body)).await.unwrap()
    })
}

async fn wait_queued(h: &H, count: usize) {
    // A watchdog for a hang, not a measure: a loaded machine may take seconds to get a call into its queue.
    tokio::time::timeout(Duration::from_secs(20), async {
        while h.app.waiting_calls() < count {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
}

fn one_running(s: String) -> String {
    s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 1")
}

fn shared_one_running(s: String) -> String {
    one_running(s).replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")
}

fn shared_two_running(s: String) -> String {
    s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 2")
        .replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")
}

#[tokio::test]
async fn wait_ms_rejects_every_non_positive_or_non_integer_shape() {
    let h = start().await;
    let bad: [Value; 7] = [json!(0), json!(-1), json!(3_600_001), json!("1"), json!(1.5), json!(true), Value::Null];
    for value in bad {
        let body = json!({"wait_ms": value});
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
        assert_eq!(r.json()["error"]["message"], "wait_ms must be a whole number from 1 to 3600000");

        // Validation precedes the sandbox lookup on resume as well.
        let r = h.call("assistant", "POST", "/v1/sandboxes/not-a-sandbox/resume", Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
        assert_eq!(r.json()["error"]["message"], "wait_ms must be a whole number from 1 to 3600000");
    }
}

#[tokio::test]
async fn wait_ms_never_queues_non_room_quota_or_bad_request_refusals() {
    // These caps are decided before either room queue.  A wait request must
    // return them directly, rather than turning into a later timeout.
    let h = start_with(|s| s.replace("max_persistent = 2", "max_persistent = 0")).await;
    let persistent = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true, "wait_ms": 10000})))).await.unwrap();
    assert_eq!((persistent.status, persistent.code().as_str()), (403, "broker_quota"));
    assert_eq!(persistent.json()["error"]["cap"], "persistent");
    assert!(!persistent.json()["error"]["message"].as_str().unwrap().starts_with("waited"));
    assert_eq!(h.app.waiting_calls(), 0);

    let h = start_with(|s| s.replace("max_persistent = 2", "workspaces_max = 1\nmax_persistent = 2")).await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    let workspaces = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 10000})))).await.unwrap();
    assert_eq!((workspaces.status, workspaces.code().as_str()), (403, "broker_quota"));
    assert_eq!(workspaces.json()["error"]["cap"], "workspaces");
    assert!(!workspaces.json()["error"]["message"].as_str().unwrap().starts_with("waited"));
    assert_eq!(h.app.waiting_calls(), 0);

    let h = start_with(|s| s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 3\ncpu_ms_day = 1")).await;
    let spent = h.create("assistant", json!({})).await;
    h.stop("assistant", &spent).await;
    let cpu = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 10000})))).await.unwrap();
    assert_eq!((cpu.status, cpu.code().as_str()), (403, "broker_quota"));
    assert_eq!(cpu.json()["error"]["cap"], "cpu_day");
    assert!(!cpu.json()["error"]["message"].as_str().unwrap().starts_with("waited"));
    assert_eq!(h.app.waiting_calls(), 0);

    let h = start().await;
    // The runner's own per-guest maximum is below what this client may ask: `too_big` is a bad request, never room.
    h.fake.lock().unwrap().limits.mem_mib_max = 128;
    let too_big = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"mem_mib": 512, "wait_ms": 10000})))).await.unwrap();
    assert_eq!((too_big.status, too_big.code().as_str()), (400, "broker_bad_request"));
    assert!(!too_big.json()["error"]["message"].as_str().unwrap().starts_with("waited"));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_client_without_a_budget_can_only_wait_for_capacity() {
    let h = start_with(|s| {
        one_running(s)
            .replace("[clients.assistant]\nbudget = \"assistant\"\n", "[clients.assistant]\n")
            .replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")
    }).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _budget_is_full = h.create("chatbot-a", json!({})).await;
    let created = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(created.status, 201, "a client without a budget must not wait for another client's running cap");
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn running_room_waiter_is_served_when_the_sandbox_stops() {
    let h = start_with(|s| s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 1")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let path = h.sock("assistant");
    let req = Req::new("POST", "/v1/sandboxes").json(&json!({"wait_ms": 5000}));
    let pending = tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(path).await.unwrap();
        send(io, &req).await.unwrap()
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.app.waiting_calls() == 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let stopped = h.call("assistant", "POST", &format!("/v1/sandboxes/{first}/stop"), Some(json!({}))).await;
    assert_eq!(stopped.status, 200);
    let created = pending.await.unwrap();
    assert_eq!(created.status, 201, "{}", String::from_utf8_lossy(&created.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn capacity_refusal_of_a_wait_enabled_create_leaves_no_visible_row() {
    let h = start().await;
    h.fake.lock().unwrap().fail_next = Some((429, json!({"error": {"code": "limit", "message": "no slot free"}})));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 5000}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let listed = h.call("assistant", "GET", "/v1/sandboxes", None).await;
    assert_eq!(listed.json()["sandboxes"].as_array().unwrap().len(), 1);
    let failed: i64 = h.sql("SELECT count(*) FROM sandboxes WHERE status IN ('failed', 'starting')");
    assert_eq!(failed, 0);
    // The probe's row is gone, not left `deleted`, and its name went with it: the sandbox the
    // retry made has the client's first name, as if the refusal had never been.
    let probe_rows: i64 = h.sql("SELECT count(*) FROM sandboxes WHERE status = 'deleted'");
    assert_eq!(probe_rows, 0);
    assert_eq!(r.json()["name"], "assistant-1");
    let spent: i64 = h.sql("SELECT count(*) FROM sandbox_names WHERE agent = 'assistant'");
    assert_eq!(spent, 1);
    assert_eq!(h.app.waiting_calls(), 0);

    // A timed-out probe is invisible too, whereas a non-waiting refusal keeps
    // its failed audit row.
    h.fake.lock().unwrap().limits.slots = 0;
    let timed_out = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 1000}))).await;
    assert_eq!(timed_out.code(), "broker_quota");
    let probe_rows: i64 = h.sql("SELECT count(*) FROM sandboxes WHERE agent = 'chatbot-a' AND status IN ('failed', 'starting')");
    assert_eq!(probe_rows, 0);
    let no_wait = h.call("chatbot-b", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(no_wait.code(), "broker_quota");
    let retained: i64 = h.sql("SELECT count(*) FROM sandboxes WHERE agent = 'chatbot-b' AND status = 'failed'");
    assert_eq!(retained, 1);
}

#[tokio::test]
async fn running_waiter_is_served_when_a_running_sandbox_is_deleted() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    let deleted = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{first}"), None).await;
    assert_eq!(deleted.status, 204);
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn deleting_a_stopped_sandbox_wakes_a_capacity_waiter() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    {
        let mut fake = h.fake.lock().unwrap();
        fake.limits.slots = 4;
        fake.limits.disks_max_bytes = 3 * (1 << 30);
    }
    let saved = h.create("assistant", json!({"persistent": true, "disk_mib": 2048})).await;
    h.stop("assistant", &saved).await;
    let pending = spawn_create(&h, "chatbot-a", json!({"disk_mib": 2048, "wait_ms": 5000}));
    wait_queued(&h, 1).await;
    assert_eq!(h.call("assistant", "DELETE", &format!("/v1/sandboxes/{saved}"), None).await.status, 204);
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn running_waiter_is_served_when_guest_is_found_gone() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.app.guest_missing_as_seen("assistant", &first, "running");
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn running_waiter_is_served_when_sweep_finds_guest_gone() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&first);
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
    // HS-230: the lost session's CPU counts as lost here too, once — no end is recorded
    // for a guest its runner no longer has.
    assert!(h.metrics().await.contains("hostside_usage_lost_total 1"), "{}", h.metrics().await);
}

#[tokio::test]
async fn running_waiter_is_served_when_sweep_finds_a_halted_guest() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&first);
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.fake.lock().unwrap().stop_vm(&vm);
    h.sweep(0).await;
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn stale_starting_sweep_wakes_the_running_queue_head() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let stale = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'starting', created = 0 WHERE name = ?1", [&stale]);
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.sweep(0).await;
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn failed_create_wakes_running_waiter() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let failing = spawn_create(&h, "assistant", json!({}));
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.fake.lock().unwrap().creates_held == 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let waiting = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    {
        let mut fake = h.fake.lock().unwrap();
        fake.boot_fail = true;
        fake.hold_create = None;
    }
    gate.notify_one();
    let failed = failing.await.unwrap();
    assert_eq!(failed.code(), "broker_upstream");
    assert_eq!(waiting.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn an_expired_capacity_attempt_refused_by_the_runner_wakes_the_budget_waiter() {
    let h = start_with(shared_one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let occupant = h.create("chatbot-b", json!({})).await;
    h.fake.lock().unwrap().limits.slots = 0;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 4000})); // a stalled machine must still see it queued
    wait_queued(&h, 1).await;

    let hold = Hold::new("POST /v1/vms {");
    {
        let mut fake = h.fake.lock().unwrap();
        fake.holds.push(hold.clone());
        fake.fail_next = Some((429, json!({"error": {"code": "limit", "message": "no slot free"}})));
        fake.limits.slots = 1;
    }
    h.stop("chatbot-b", &occupant).await;
    hold.reached.notified().await;
    let second = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 2).await;
    // The first deadline (4 s) passes while its runner call remains under way.
    tokio::time::sleep(Duration::from_secs(6)).await;
    hold.open.notify_one();
    assert_eq!(first.await.unwrap().code(), "broker_quota");
    let served = tokio::time::timeout(Duration::from_secs(3), second).await.unwrap().unwrap();
    assert_eq!(served.status, 201, "{}", String::from_utf8_lossy(&served.body));
}

#[tokio::test]
async fn a_waiter_leaving_wakes_the_next_queue_head() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.disks_max_bytes = 3 * (1 << 30);
    let first = h.create("chatbot-b", json!({"disk_mib": 2048})).await;
    // This head cannot fit, while the tail can.  No broker room-freed event
    // happens when the head's deadline removes it.
    // Both queue watchdogs fit within the head's deadline; advance only after both join.
    let leaving = spawn_create(&h, "assistant", json!({"disk_mib": 2048, "wait_ms": 45_000}));
    wait_queued(&h, 1).await;
    let next = spawn_create(&h, "chatbot-a", json!({"disk_mib": 512, "wait_ms": 120_000}));
    wait_queued(&h, 2).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(45)).await;
    tokio::time::resume();
    assert_eq!(leaving.await.unwrap().code(), "broker_quota");
    let served = tokio::time::timeout(Duration::from_secs(5), next).await.unwrap().unwrap();
    assert_eq!(served.status, 201, "{}", String::from_utf8_lossy(&served.body));
    h.stop("chatbot-b", &first).await;
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn client_hangup_while_waiting_makes_nothing_and_wakes_the_next_head() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.disks_max_bytes = 3 * (1 << 30);
    let occupant = h.create("chatbot-b", json!({"disk_mib": 2048})).await;
    // The head cannot fit but the tail can.  Aborting the head is the only
    // event that can let the tail make progress.
    let leaving = spawn_create(&h, "assistant", json!({"disk_mib": 2048, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let next = spawn_create(&h, "chatbot-a", json!({"disk_mib": 512, "wait_ms": 10000}));
    wait_queued(&h, 2).await;
    leaving.abort();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.app.waiting_calls() > 1 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(next.await.unwrap().status, 201);
    h.stop("chatbot-b", &occupant).await;
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_non_head_leaving_does_not_wake_the_head() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 0;
    let head = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count() != 2 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let tail = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 2).await;
    let posts = h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count();
    tail.abort();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.app.waiting_calls() != 1 { tokio::task::yield_now().await; }
    }).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count(), posts,
        "removing a non-head must not make the head retry");
    head.abort();
}

#[tokio::test]
async fn room_freed_between_refusal_and_join_is_seen() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let reached = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    h.app.gate_wait_join(reached.clone(), release.clone());
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    reached.notified().await;
    h.stop("assistant", &first).await;
    release.notify_one();
    assert_eq!(pending.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn two_clients_in_one_budget_are_served_in_arrival_order() {
    let h = start_with(|s| one_running(s).replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let first = h.create("assistant", json!({})).await;
    let earlier = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let later = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 2).await;
    h.stop("assistant", &first).await;
    let first_answer = earlier.await.unwrap();
    assert_eq!(first_answer.status, 201);
    assert_eq!(h.app.waiting_calls(), 1);
    let first_name = first_answer.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &first_name).await;
    assert_eq!(later.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn two_clients_waiting_on_one_runner_are_served_in_arrival_order() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let occupant = h.create("chatbot-b", json!({})).await;
    let earlier = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let later = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 2).await;
    h.stop("chatbot-b", &occupant).await;
    let first_answer = earlier.await.unwrap();
    assert_eq!(first_answer.status, 201);
    assert_eq!(h.app.waiting_calls(), 1);
    let first_name = first_answer.json()["name"].as_str().unwrap().to_string();
    h.stop("assistant", &first_name).await;
    assert_eq!(later.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_call_moves_from_running_to_capacity_without_losing_order() {
    let h = start_with(|s| one_running(s).replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.disks_max_bytes = 3 * (1 << 30);
    // Stopping this persistent guest frees the running place but not its disk.
    let group_occupant = h.create("assistant", json!({"persistent": true, "disk_mib": 2048})).await;
    let earlier = spawn_create(&h, "chatbot-a", json!({"disk_mib": 2048, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let later = spawn_create(&h, "chatbot-b", json!({"disk_mib": 2048, "wait_ms": 10000}));
    wait_queued(&h, 2).await;
    h.stop("assistant", &group_occupant).await;
    // Do not merely observe the old queue length: wait for the actual move. The runner's
    // refusal here is its total-disk one (HS-232), so the row says `disk` in the capacity
    // queue where it said `capacity` before that change.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = h.call("chatbot-a", "GET", "/v1/status", None).await;
            if status.json()["waiting"][0]["waits_for"] == "disk" { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(h.call("assistant", "DELETE", &format!("/v1/sandboxes/{group_occupant}"), None).await.status, 204);
    let first_answer = earlier.await.unwrap();
    assert_eq!(first_answer.status, 201);
    let first_name = first_answer.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &first_name).await;
    assert_eq!(later.await.unwrap().status, 201, "the earlier running waiter must keep its arrival order after moving queues");
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn no_wait_call_is_refused_behind_a_running_queue_even_if_room_is_free() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let occupant = h.create("assistant", json!({})).await;
    let waiting = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    h.sql_exec("UPDATE sandboxes SET status = 'stopped' WHERE name = ?1", rusqlite::params![occupant]);
    let refused = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((refused.status, refused.code().as_str()), (403, "broker_quota"));
    assert_eq!(refused.json()["error"]["cap"], "running");
    assert_eq!(refused.json()["error"]["message"], "other calls are waiting for one of this budget's running places; send wait_ms to wait with them");
    waiting.abort();
}

#[tokio::test]
async fn no_wait_call_is_refused_behind_capacity_queue_even_if_runner_room_is_free() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 0;
    let waiting = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    h.fake.lock().unwrap().limits.slots = 8;
    let refused = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((refused.status, refused.code().as_str()), (403, "broker_quota"));
    assert_eq!(refused.json()["error"]["cap"], "capacity");
    assert_eq!(refused.json()["error"]["message"], "other calls are waiting for room on this host; send wait_ms to wait with them");
    waiting.abort();
}

#[tokio::test]
async fn a_waiting_call_holds_one_long_call_slot_and_releases_it_on_hangup() {
    let h = start_with(|s| {
        one_running(s).replace("[clients.assistant]\n", "[clients.assistant]\nlong_calls_max = 1\n")
    }).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let refused = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 10000}))).await;
    assert_eq!((refused.status, refused.code().as_str()), (403, "broker_quota"));
    assert_eq!(refused.json()["error"]["cap"], "long_calls");
    assert_eq!(h.app.waiting_calls(), 1);
    first.abort();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.app.waiting_calls() != 0 { tokio::task::yield_now().await; }
    }).await.unwrap();
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));
}

#[tokio::test]
async fn a_capacity_head_that_does_not_fit_blocks_a_smaller_guest_behind_it() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    {
        let mut fake = h.fake.lock().unwrap();
        fake.limits.slots = 4;
        fake.limits.disks_max_bytes = 3 * (1 << 30);
    }
    let occupant = h.create("chatbot-b", json!({"disk_mib": 2048})).await;
    let head = spawn_create(&h, "assistant", json!({"disk_mib": 2048, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let small = spawn_create(&h, "chatbot-a", json!({"disk_mib": 512, "wait_ms": 10000}));
    wait_queued(&h, 2).await;
    let small_creates = h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms"
        && serde_json::from_slice::<Value>(&r.body).unwrap()["disk"]["new_mib"] == 512).count();
    assert_eq!(small_creates, 0, "the smaller call must not reach the runner ahead of the capacity head");
    let deleted = h.call("chatbot-b", "DELETE", &format!("/v1/sandboxes/{occupant}"), None).await;
    assert_eq!(deleted.status, 204);
    let first = head.await.unwrap();
    assert_eq!(first.status, 201);
    let first_name = first.json()["name"].as_str().unwrap().to_string();
    h.stop("assistant", &first_name).await;
    assert_eq!(small.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn two_places_freed_while_the_capacity_head_is_held_serve_both_waiters() {
    // Room for a busy machine; the calls themselves wait for longer still.
    const LONG: Duration = Duration::from_secs(20);
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 2;
    let occupant1 = h.create("assistant", json!({"persistent": true})).await;
    let occupant2 = h.create("assistant", json!({"persistent": true})).await;
    let head = spawn_create(&h, "chatbot-b", json!({"wait_ms": 60000}));
    wait_queued(&h, 1).await;
    let next = spawn_create(&h, "chatbot-a", json!({"wait_ms": 60000}));
    wait_queued(&h, 2).await;
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    h.stop("assistant", &occupant1).await;
    tokio::time::timeout(LONG, async {
        while h.fake.lock().unwrap().creates_held != 1 {
            tokio::task::yield_now().await;
        }
    }).await.expect("the head's attempt is held at the runner");
    // A second slot frees while the head's attempt is held: its wake goes to the head (still first) and is unused.
    h.stop("assistant", &occupant2).await;
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_one();
    // Both are served with the re-check out of play. The call behind the head has one thing to wake it: `Queues::admit`,
    // when the runner has made the head's guest. The head's return does not (`leave` wakes only for a call still first, and
    // an admitted head is not). With the wake inside `Queues::admit` removed, this test fails: the second call waits out
    // its time here. The occupants are kept ones because a stop of one that is not kept wakes the queue a second
    // time, when its guest is deleted (`after_stop`), and that later wake would hide the one under test.
    let head = tokio::time::timeout(LONG, head).await.expect("head answered").unwrap();
    assert_eq!(head.status, 201, "{}", String::from_utf8_lossy(&head.body));
    let next = tokio::time::timeout(LONG, next).await.expect("the call behind the head is woken by its admission").unwrap();
    assert_eq!(next.status, 201, "{}", String::from_utf8_lossy(&next.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

/// Advances the paused clock in 10 ms steps until `done`, and fails past `limit` of paused time.
async fn advance_until(limit: Duration, mut done: impl FnMut() -> bool) {
    let start = tokio::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "not done within {limit:?} of paused time");
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
    }
}

/// Two waiters behind a head whose attempt is held at the runner, with the wake `Queues::admit`
/// sends lost: only a waiter's slow re-check can move the call behind the head. Both slots are
/// freed while the head's attempt is held; the gate is still closed when this returns. Real time:
/// the creates go through the guest agent, whose timeouts a paused clock would fire at once.
async fn two_waiters_behind_a_held_head(h: &H, interval: Duration) -> (JoinHandle<Resp>, JoinHandle<Resp>, std::sync::Arc<tokio::sync::Notify>) {
    h.app.set_wait_recheck_interval(interval);
    h.app.lose_admit_wakes();
    h.fake.lock().unwrap().limits.slots = 2;
    let occupant1 = h.create("assistant", json!({"persistent": true})).await;
    let occupant2 = h.create("assistant", json!({"persistent": true})).await;
    let head = spawn_create(h, "chatbot-b", json!({"wait_ms": 60000}));
    wait_queued(h, 1).await;
    let next = spawn_create(h, "chatbot-a", json!({"wait_ms": 60000}));
    wait_queued(h, 2).await;
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    h.stop("assistant", &occupant1).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.fake.lock().unwrap().creates_held != 1 {
            tokio::task::yield_now().await;
        }
    }).await.expect("the head's attempt is held at the runner");
    h.stop("assistant", &occupant2).await;
    (head, next, gate)
}

#[tokio::test]
async fn a_lost_admit_wake_is_recovered_by_the_timer() {
    let h = start().await;
    let interval = Duration::from_millis(300);
    let (head, next, gate) = two_waiters_behind_a_held_head(&h, interval).await;
    // While the head holds its place, the call behind is moved only by its timer: step the clock
    // until it has woken on it twice, then resume real time to release the head.
    tokio::time::pause();
    let wakes = h.app.not_first_timer_wakes();
    advance_until(Duration::from_secs(3), || h.app.not_first_timer_wakes() >= wakes + 2).await;
    tokio::time::resume();
    assert!(!next.is_finished(), "the call behind was answered while the head held its place");
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_one();
    let head = head.await.unwrap();
    assert_eq!(head.status, 201, "{}", String::from_utf8_lossy(&head.body));
    // With the admit wake lost, only its timer can move the call behind (a call left to its 60 s
    // wait_ms is refused, not served). The limit is a watchdog for a loaded machine, not a measure:
    // the create that follows the timer goes through the guest agent in real time.
    let next = tokio::time::timeout(Duration::from_secs(20), next).await.expect("the call behind is moved by its timer").unwrap();
    assert_eq!(next.status, 201, "{}", String::from_utf8_lossy(&next.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn timer_moved_waiters_are_served_in_arrival_order() {
    let h = start().await;
    let (head, next, gate) = two_waiters_behind_a_held_head(&h, Duration::from_millis(300)).await;
    let creates = |h: &H| h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count();
    let held = creates(&h);
    // The call behind wakes on its timer at least twice while the head holds its place, and takes nothing.
    tokio::time::pause();
    let wakes = h.app.not_first_timer_wakes();
    advance_until(Duration::from_secs(3), || h.app.not_first_timer_wakes() >= wakes + 2).await;
    tokio::time::resume();
    assert_eq!(creates(&h), held, "the call behind made a runner call while the head was still first");
    assert!(!next.is_finished(), "the call behind was answered before the head");
    assert_eq!(h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.json()["sandboxes"], json!([]));
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_one();
    let head = head.await.unwrap();
    assert_eq!(head.status, 201, "{}", String::from_utf8_lossy(&head.body));
    // A watchdog, as above: 201 can only come by the timer, and well inside the 60 s wait_ms.
    let next = tokio::time::timeout(Duration::from_secs(20), next).await.expect("the call behind is served after the head").unwrap();
    assert_eq!(next.status, 201, "{}", String::from_utf8_lossy(&next.body));
    assert_eq!(creates(&h), held + 1, "the head created once and the call behind once, after it");
    assert_eq!(h.app.waiting_calls(), 0);
}

/// Two places of one budget taken by kept sandboxes, both freed so that the head of the running queue is woken
/// once and sees room for two: the second place is freed by a write to the table, which wakes nobody, so the
/// head's one wake (the first stop) finds both free. Whatever moves the call behind the head is then the
/// head's own admission (`Queues::admit` through `Meta::admit`), not a stop, not a finish and not a timer.
async fn free_both_running_places(h: &H, o1: &str, o2: &str) {
    assert_eq!(h.sql_exec("UPDATE sandboxes SET status = 'stopped' WHERE name = ?1", [o2]), 1);
    h.stop("assistant", o1).await;
}

#[tokio::test]
async fn a_create_that_claims_the_running_place_wakes_the_call_behind_it() {
    let h = start_with(shared_two_running).await;
    // No timer can help: 3600 s of real time, and the counter shows none has fired.
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let o1 = h.create("assistant", json!({"persistent": true})).await;
    let o2 = h.create("chatbot-a", json!({"persistent": true})).await;
    let head = spawn_create(&h, "assistant", json!({"wait_ms": 60000}));
    wait_queued(&h, 1).await;
    let next = spawn_create(&h, "chatbot-a", json!({"wait_ms": 60000}));
    wait_queued(&h, 2).await;
    // The head's create is held at the runner, after it claimed its place: no finish and no refusal of it
    // can wake the call behind while it is held.
    let hold = Hold::new("POST /v1/vms {");
    h.fake.lock().unwrap().holds.push(hold.clone());
    free_both_running_places(&h, &o1, &o2).await;
    hold.reached.notified().await;
    // With the wake in the create path's `meta.admit(app, 1)` removed, the call behind is never woken here:
    // this watchdog (not a measure: the create goes through the guest agent in real time) runs out.
    let next = tokio::time::timeout(Duration::from_secs(20), next).await.expect("the call behind is woken by the head's claim").unwrap();
    assert_eq!(next.status, 201, "{}", String::from_utf8_lossy(&next.body));
    assert!(!head.is_finished(), "the head was answered while its create was held");
    assert_eq!(h.app.not_first_timer_wakes(), 0, "a timer moved the call behind, not the head's claim");
    hold.open.notify_one();
    let head = head.await.unwrap();
    assert_eq!(head.status, 201, "{}", String::from_utf8_lossy(&head.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_resume_that_claims_the_running_place_wakes_the_call_behind_it() {
    let h = start_with(shared_two_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    // Two stopped sandboxes to resume, then two running ones that fill the budget.
    let r1 = h.create("assistant", json!({"persistent": true})).await;
    let r2 = h.create("chatbot-a", json!({"persistent": true})).await;
    h.stop("assistant", &r1).await;
    h.stop("chatbot-a", &r2).await;
    let o1 = h.create("assistant", json!({"persistent": true})).await;
    let o2 = h.create("chatbot-a", json!({"persistent": true})).await;
    let head = spawn_resume(&h, "assistant", r1, json!({"wait_ms": 60000}));
    wait_queued(&h, 1).await;
    let next = spawn_resume(&h, "chatbot-a", r2, json!({"wait_ms": 60000}));
    wait_queued(&h, 2).await;
    // The head's start is held at the runner, after its claim: nothing but the claim's own wake can move the call behind.
    let hold = Hold::new("/start");
    h.fake.lock().unwrap().holds.push(hold.clone());
    free_both_running_places(&h, &o1, &o2).await;
    hold.reached.notified().await;
    // With the wake in the resume path's `meta.admit(app, 1)` removed, the call behind is never woken here.
    let next = tokio::time::timeout(Duration::from_secs(20), next).await.expect("the call behind is woken by the head's claim").unwrap();
    assert_eq!(next.status, 200, "{}", String::from_utf8_lossy(&next.body));
    assert!(!head.is_finished(), "the head was answered while its start was held");
    assert_eq!(h.app.not_first_timer_wakes(), 0, "a timer moved the call behind, not the head's claim");
    hold.open.notify_one();
    let head = head.await.unwrap();
    assert_eq!(head.status, 200, "{}", String::from_utf8_lossy(&head.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

/// SPEC.md, *Waiting for room*: "A broker restart drops waiting connections; a client that still wants room asks
/// again and joins the back." The first broker runs on a runtime of its own, and the restart is that runtime's end:
/// its tasks, listeners and connections go, as a process's do. (`restart` in `common` starts a second broker beside
/// the first, which keeps its queue and its waiting call, so it cannot show a drop.)
#[tokio::test]
async fn a_restart_drops_waiting_calls_and_remembers_none() {
    let (fake, socket) = start_fake().await;
    let dir = std::env::temp_dir().join(format!("sbx-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir).unwrap());
    let text = one_running(base_config(socket.to_str().unwrap(), dir.to_str().unwrap(), uid));
    let cfg = || hostsided::config::Config::parse(&text).unwrap();
    let call = |client: &str, method: &str, path: &str, body: Option<Value>| {
        let sock = dir.join(client).join("api.sock");
        let (method, path) = (method.to_string(), path.to_string());
        async move {
            let io = tokio::net::UnixStream::connect(sock).await.unwrap();
            let mut req = Req::new(&method, &path);
            if let Some(b) = &body {
                req = req.json(b);
            }
            send(io, &req).await
        }
    };

    // The first broker, on its own runtime in its own thread.
    let (up_tx, up_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let first_cfg = cfg();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let running = rt.block_on(hostsided::start(first_cfg)).unwrap();
        let app = running.app.clone();
        up_tx.send(app.clone()).ok();
        drop(running);
        stop_rx.recv().ok();
        drop(app);
        // The broker stops: every task of the runtime ends, with the connections it held. This waits for the
        // runtime's async tasks to end (blocking work could outlive the limit; the waiting create has none that
        // calls the runner), so once the thread is joined the waiting call's task is gone before room is freed.
        rt.shutdown_timeout(Duration::from_secs(20));
    });
    let app = up_rx.await.unwrap();

    let occupant = {
        let r = call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await.unwrap();
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        r.json()["name"].as_str().unwrap().to_string()
    };
    let waiting = tokio::spawn(call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 3_600_000}))));
    tokio::time::timeout(Duration::from_secs(20), async {
        while app.waiting_calls() < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("the call is waiting");
    let creates = || fake.lock().unwrap().requests.iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count();
    let before = creates();
    drop(app);
    stop_tx.send(()).unwrap();
    thread.join().unwrap();

    // Not served: its connection ended without an answer.
    let answer = tokio::time::timeout(Duration::from_secs(20), waiting).await.expect("the waiting call ended with the broker").unwrap();
    assert!(answer.is_err(), "the waiting call was answered by a broker that stopped: {:?}", answer.map(|r| (r.status, String::from_utf8_lossy(&r.body).to_string())));

    // The restart: the same database, a new process's queues.
    let second = hostsided::start(cfg()).await.unwrap();
    // Not remembered: nothing waits, in the status or the gauge.
    let status = call("assistant", "GET", "/v1/status", None).await.unwrap();
    assert_eq!(status.status, 200);
    assert_eq!(status.json()["waiting"], json!([]), "the restarted broker's queue is not empty");
    assert_eq!(second.app.waiting_calls(), 0);
    // And the room that opens now is nobody's: the call that was waiting makes no sandbox.
    let stopped = call("assistant", "POST", &format!("/v1/sandboxes/{occupant}/stop"), None).await.unwrap();
    assert_eq!(stopped.status, 200, "{}", String::from_utf8_lossy(&stopped.body));
    assert_eq!(creates(), before, "a call that waited before the restart was made a sandbox after it");
    let listed = call("assistant", "GET", "/v1/sandboxes", None).await.unwrap().json();
    assert_eq!(listed["sandboxes"].as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(second.app.waiting_calls(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn running_wait_timeout_has_the_running_refusal_and_releases_queue_and_slot() {
    let h = start_with(|s| one_running(s).replace("[clients.assistant]\n", "[clients.assistant]\nlong_calls_max = 1\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 60}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "running");
    assert_eq!(r.json()["error"]["scope"], "group");
    let body = r.json();
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("waited ") && message.ends_with(" s and this budget still has no running place free"), "{message}");
    assert_eq!(h.app.waiting_calls(), 0);
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));
}

#[tokio::test]
async fn capacity_wait_timeout_has_the_capacity_refusal_and_message() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 0;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 60}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "capacity");
    assert!(r.json()["error"].get("scope").is_none());
    let body = r.json();
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("waited ") && message.ends_with(" s and this host still has no room"), "{message}");
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn an_attempt_started_before_deadline_finishes_after_it() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let occupant = h.create("chatbot-b", json!({})).await;
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 4000})); // a stalled machine must still see it queued
    wait_queued(&h, 1).await;
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    // Free runner room: the notified head enters an attempt which the fake holds.
    h.stop("chatbot-b", &occupant).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.fake.lock().unwrap().creates_held == 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    // The attempt was admitted before its deadline; keep it held until
    // well past that deadline (4 s) before answering it.
    tokio::time::sleep(Duration::from_secs(6)).await;
    gate.notify_one();
    assert_eq!(pending.await.unwrap().status, 201);
}

#[tokio::test]
async fn client_hangup_during_create_attempt_still_creates_then_deletes() {
    let h = start().await;
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 10000}));
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.fake.lock().unwrap().creates_held == 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    pending.abort();
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_one();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let deleted = h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE status = 'deleted'");
            if deleted > 0 { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(h.call("assistant", "GET", "/v1/sandboxes", None).await.json()["sandboxes"], json!([]));
}

#[tokio::test]
async fn queue_head_recheck_finds_runner_room_without_a_broker_event() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_millis(100));
    h.fake.lock().unwrap().limits.slots = 1;
    let _occupant = h.create("chatbot-b", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 15000}));
    wait_queued(&h, 1).await;
    h.fake.lock().unwrap().limits.slots = 2;
    let answer = tokio::time::timeout(Duration::from_secs(2), pending).await.unwrap().unwrap();
    assert_eq!(answer.status, 201, "{}", String::from_utf8_lossy(&answer.body));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_non_head_waiters_recheck_asks_the_runner_for_nothing() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(5));
    h.fake.lock().unwrap().limits.slots = 0;
    let head = spawn_create(&h, "assistant", json!({"wait_ms": 60000}));
    wait_queued(&h, 1).await;
    let tail = spawn_create(&h, "chatbot-a", json!({"wait_ms": 60000}));
    wait_queued(&h, 2).await;
    let creates = |h: &H| h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count();
    let before = creates(&h);
    for round in 1..=3 {
        // The head's attempt runs over real sockets, and its timer starts when the attempt
        // ends: step the paused clock in small pieces until the head has tried again.
        let real = std::time::Instant::now();
        while creates(&h) < before + round {
            assert!(real.elapsed() < Duration::from_secs(10), "the head did not recheck");
            tokio::time::advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
    }
    // The tail's own timer (5 s from when it began to wait) has fired during the head's rounds
    // and again here: each re-check finds it not first and waits again, with no attempt at all.
    tokio::time::advance(Duration::from_secs(4)).await;
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(creates(&h), before + 3, "a non-head re-check must make no runner call: only the head's rounds may create");
    // And no sandbox row either: with no attempt there is no row (api.rs, `insert_starting` is never reached).
    assert_eq!(h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.json()["sandboxes"], json!([]));
    assert_eq!(h.app.waiting_calls(), 2, "the tail is still waiting after its re-checks");
    head.abort();
    tail.abort();
}

#[tokio::test]
async fn stop_class_call_on_resume_target_answers_while_resume_waits() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let blocker = h.create("assistant", json!({})).await;
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let stop = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "POST", &format!("/v1/sandboxes/{target}/stop"), None)).await.unwrap();
    assert_eq!(stop.status, 200);
    h.stop("assistant", &blocker).await;
    assert_eq!(resume.await.unwrap().status, 200);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn deleted_resume_target_is_rejudged_after_room_opens() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let blocker = h.create("assistant", json!({})).await;
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    assert_eq!(h.call("assistant", "DELETE", &format!("/v1/sandboxes/{target}"), None).await.status, 204);
    h.stop("assistant", &blocker).await;
    let refused = resume.await.unwrap();
    assert_eq!((refused.status, refused.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_protected_resume_target_is_rejudged_after_waiting() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let blocker = h.create("assistant", json!({})).await;
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.sql_exec("UPDATE sandboxes SET protected = 1 WHERE name = ?1", [&target]);
    h.stop("assistant", &blocker).await;
    let refused = resume.await.unwrap();
    assert_eq!((refused.status, refused.code().as_str()), (409, "broker_protected"));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn source_from_turn_is_not_held_while_waiting_and_is_rejudged() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let source = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &source).await;
    let blocker = h.create("assistant", json!({})).await;
    let copy = spawn_create(&h, "assistant", json!({"source": {"from": source.clone()}, "wait_ms": 5000}));
    wait_queued(&h, 1).await;
    let delete = tokio::time::timeout(Duration::from_secs(2), h.call("assistant", "DELETE", &format!("/v1/sandboxes/{source}"), None)).await.unwrap();
    assert_eq!(delete.status, 204, "the source turn must not be held during the room wait");
    h.stop("assistant", &blocker).await;
    let refused = copy.await.unwrap();
    // A deleted source is not the caller's persistent sandbox with a guest (SPEC, `broker_not_owner`).
    assert_eq!((refused.status, refused.code().as_str()), (403, "broker_not_owner"));
}

#[tokio::test]
async fn a_resume_timeout_leaves_its_target_stopped_and_resumable() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    h.fake.lock().unwrap().limits.slots = 0;
    let timed_out = h.call("assistant", "POST", &format!("/v1/sandboxes/{target}/resume"), Some(json!({"wait_ms": 1000}))).await;
    assert_eq!(timed_out.code(), "broker_quota");
    assert_eq!(h.status_of(&target), "stopped");
    h.fake.lock().unwrap().limits.slots = 2;
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{target}/resume"), None).await.status, 200);
}

#[tokio::test]
async fn a_no_wait_resume_is_refused_behind_a_capacity_queue() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    h.fake.lock().unwrap().limits.slots = 0;
    let create = spawn_create(&h, "chatbot-b", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    let refused = h.call("assistant", "POST", &format!("/v1/sandboxes/{target}/resume"), None).await;
    assert_eq!((refused.status, refused.code().as_str()), (403, "broker_quota"));
    assert_eq!(refused.json()["error"]["cap"], "capacity");
    assert_eq!(refused.json()["error"]["message"], "other calls are waiting for room on this host; send wait_ms to wait with them");
    create.abort();
}

#[tokio::test]
async fn an_already_running_resume_skips_capacity_and_the_queue() {
    let h = start().await;
    let target = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().limits.slots = 0;
    let waiting = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let resumed = h.call("assistant", "POST", &format!("/v1/sandboxes/{target}/resume"), None).await;
    assert_eq!(resumed.status, 200, "a running resume must not claim capacity or join a room queue");
    assert_eq!(h.app.waiting_calls(), 1);
    waiting.abort();
}

#[tokio::test]
async fn create_from_replaced_environment_is_rejudged_after_waiting() {
    let h = start_with(|s| one_running(s).replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let old_source = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &old_source).await;
    let old = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": old_source}}))).await;
    assert_eq!(old.status, 201);
    let new_source = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &new_source).await;
    let blocker = h.create("assistant", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"source": {"environment": "e"}, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let replaced = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": new_source}}))).await;
    assert_eq!(replaced.status, 200, "{}", String::from_utf8_lossy(&replaced.body));
    h.stop("assistant", &blocker).await;
    let created = pending.await.unwrap();
    assert_eq!(created.status, 201, "{}", String::from_utf8_lossy(&created.body));
    assert_eq!(created.json()["environment"]["build"], replaced.json()["build"]);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn create_from_deleted_environment_is_rejudged_after_waiting() {
    let h = start_with(|s| one_running(s).replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let source = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &source).await;
    assert_eq!(h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": source}}))).await.status, 201);
    let blocker = h.create("assistant", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"source": {"environment": "e"}, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    assert_eq!(h.call("assistant", "DELETE", "/v1/environments/e", None).await.status, 204);
    h.stop("assistant", &blocker).await;
    let refused = pending.await.unwrap();
    assert_eq!((refused.status, refused.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn resume_disk_growth_is_not_repeated_after_capacity_refusal() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let occupant = h.create("chatbot-b", json!({})).await;
    let vm = h.vm_id(&target);
    let resume = spawn_resume(&h, "assistant", target, json!({"disk_mib": 3072, "wait_ms": 10000}));
    wait_queued(&h, 1).await;
    let grows_before = h.reqs().iter().filter(|r| r.method == "POST" && r.path.ends_with(&format!("/vms/{vm}/disk"))).count();
    assert_eq!(grows_before, 1);
    h.stop("chatbot-b", &occupant).await;
    assert_eq!(resume.await.unwrap().status, 200);
    let grows_after = h.reqs().iter().filter(|r| r.method == "POST" && r.path.ends_with(&format!("/vms/{vm}/disk"))).count();
    assert_eq!(grows_after, 1);
    // The audit row of the attempt that booted it names the size an earlier one grew it to.
    let details: String = h.sql("SELECT details FROM audit WHERE kind = 'resume'");
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap()["disk_mb"], 3072, "{details}");
    assert_eq!(h.app.waiting_calls(), 0);
}

/// A resume waits for room on the runner its sandbox is on, not the one its client's creates go
/// to: a create on the other runner is not held up by it, and room freed on its own wakes it.
#[tokio::test]
async fn a_resume_waits_for_room_on_the_runner_its_sandbox_is_on() {
    let (second, sock2) = start_fake().await;
    let sock2 = sock2.to_str().unwrap().to_string();
    let h = start_with(move |s| {
        s.replace("\n[limits]\n", &format!("\n[runners.second]\nsocket = \"{sock2}\"\n\n[limits]\n"))
            .replace("[clients.assistant]\nbudget = \"assistant\"\n", "[clients.assistant]\nbudget = \"assistant\"\nrunner = \"host1\"\n")
    })
    .await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let occupant = h.create("assistant", json!({})).await;
    for name in [&target, &occupant] {
        let vm = h.vm_id(name);
        let moved = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
        second.lock().unwrap().vms.insert(vm, moved);
        h.sql_exec("UPDATE sandboxes SET runner = 'second' WHERE name = ?1", [name]);
    }
    second.lock().unwrap().limits.slots = 1;
    let resume = spawn_resume(&h, "assistant", target, json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    let elsewhere = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(elsewhere.status, 201, "{}", String::from_utf8_lossy(&elsewhere.body));
    assert_eq!(h.app.waiting_calls(), 1);
    h.stop("assistant", &occupant).await;
    assert_eq!(resume.await.unwrap().status, 200);
    assert_eq!(h.app.waiting_calls(), 0);
}

/// The event row of a call that waited has the size of the body its client sent, however many
/// attempts it took.
#[tokio::test]
async fn a_waited_calls_event_has_the_bytes_its_client_sent() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    for (op, path) in [("create", "/v1/sandboxes".to_string()), ("resume", format!("/v1/sandboxes/{target}/resume"))] {
        let blocker = h.create("assistant", json!({})).await;
        let body = format!("{{ \"wait_ms\":   20000 {}}}", " ".repeat(100)).into_bytes();
        let (socket, sent) = (h.sock("assistant"), body.len() as i64);
        let pending = tokio::spawn(async move {
            let io = tokio::net::UnixStream::connect(socket).await.unwrap();
            let mut req = Req::new("POST", &path);
            req.body = body;
            send(io, &req).await.unwrap()
        });
        wait_queued(&h, 1).await;
        h.stop("assistant", &blocker).await;
        let r = pending.await.unwrap();
        assert!(r.status < 300, "{}", String::from_utf8_lossy(&r.body));
        let last = format!("SELECT bytes_in FROM events WHERE op = '{op}' ORDER BY rowid DESC LIMIT 1");
        h.until("the call's event", |h| h.sql::<i64>(&format!("SELECT count(*) FROM events WHERE op = '{op}' AND bytes_in > 100")) == 1).await;
        assert_eq!(h.sql::<i64>(&last), sent, "{op}");
        if op == "create" {
            let made = r.json()["name"].as_str().unwrap().to_string();
            h.stop("assistant", &made).await;
        }
    }
}

#[tokio::test]
async fn a_failed_resume_claim_wakes_the_running_queue_head() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let hold = Hold::new("/start");
    {
        let mut fake = h.fake.lock().unwrap();
        fake.fail_on = Some(("POST /v1/vms/".into(), 500, json!({"error": {"code": "internal", "message": "resume failed"}})));
        fake.holds.push(hold.clone());
    }
    let resume = spawn_resume(&h, "assistant", target, json!({}));
    hold.reached.notified().await;
    let waiting = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    hold.open.notify_one();
    assert_eq!(resume.await.unwrap().code(), "broker_upstream");
    assert_eq!(waiting.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_limit_refused_resume_wakes_a_create_and_keeps_capacity_arrival_order() {
    let h = start_with(shared_two_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let occupant = h.create("chatbot-a", json!({})).await;
    let hold = Hold::new("/start");
    // The one slot is the occupant's: once released, the held start is refused `limit`.
    h.fake.lock().unwrap().holds.push(hold.clone());
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({"wait_ms": 20000}));
    hold.reached.notified().await;
    let create = spawn_create(&h, "chatbot-a", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;

    // The hold is not one-shot: the resume's immediate retry after joining must not be held again.
    h.fake.lock().unwrap().holds.clear();
    hold.open.notify_one();
    // Dropping the limit-refused resume claim wakes the create (waiting for a running place). The resume is
    // older and now waits on the runner's capacity, so the create is judged behind it: it moves to the capacity
    // queue with the resume ahead of it, without a runner probe of its own.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let w = h.call("chatbot-a", "GET", "/v1/status", None).await.json()["waiting"].clone();
            if w.as_array().is_some_and(|w| w.len() == 1 && w[0]["waits_for"] == "capacity" && w[0]["ahead"] == 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("the create is woken and lines up behind the resume on capacity");
    wait_queued(&h, 2).await;

    h.stop("chatbot-a", &occupant).await;
    assert_eq!(resume.await.unwrap().status, 200, "the earlier capacity waiter resumes first");
    h.stop("assistant", &target).await;
    assert_eq!(create.await.unwrap().status, 201, "the create follows the resume in capacity arrival order");
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn a_finishing_resume_does_not_strand_a_running_waiter_after_an_earlier_stop() {
    let h = start_with(|s| shared_one_running(s).replace("max_running = 1", "max_running = 2")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let first = h.create("assistant", json!({})).await;
    let hold = Hold::new("/start");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({}));
    hold.reached.notified().await;
    let waiting = spawn_create(&h, "chatbot-a", json!({"wait_ms": 10000}));
    wait_queued(&h, 1).await;
    h.stop("assistant", &first).await;
    hold.open.notify_one();
    assert_eq!(resume.await.unwrap().status, 200);
    let served = tokio::time::timeout(Duration::from_secs(3), waiting).await.unwrap().unwrap();
    assert_eq!(served.status, 201, "{}", String::from_utf8_lossy(&served.body));
    let running: i64 = h.sql("SELECT count(*) FROM sandboxes WHERE status = 'running'");
    assert_eq!(running, 2, "the resumed sandbox and waiter each have one row");
}

#[tokio::test]
async fn a_finished_resume_consumes_capacity_without_waking_a_capacity_waiter() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 2;
    let target = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &target).await;
    let occupant = h.create("chatbot-b", json!({})).await;
    let hold = Hold::new("/start");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let resume = spawn_resume(&h, "assistant", target.clone(), json!({}));
    hold.reached.notified().await;
    // Four creates when it has joined: the target's, the occupant's, the waiting call's first probe, and the retry it makes
    // at once after joining (the head tries again before it sleeps).
    let waiting = spawn_create(&h, "chatbot-a", json!({"wait_ms": 60000}));
    wait_queued(&h, 1).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count() != 4 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let creates_before_resume_finishes = h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count();
    hold.open.notify_one();
    assert_eq!(resume.await.unwrap().status, 200);
    for _ in 0..2000 { tokio::task::yield_now().await; }
    assert_eq!(h.reqs().iter().filter(|r| r.method == "POST" && r.path == "/v1/vms").count(), creates_before_resume_finishes,
        "a successful resume consumes capacity and must not wake its capacity waiter");
    h.stop("assistant", &target).await;
    h.stop("chatbot-b", &occupant).await;
    assert_eq!(waiting.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
}

#[tokio::test]
async fn queue_is_empty_after_every_exit() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let occupant = h.create("assistant", json!({})).await;
    let served = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    h.stop("assistant", &occupant).await;
    assert_eq!(served.await.unwrap().status, 201);
    assert_eq!(h.app.waiting_calls(), 0);
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));

    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let timeout = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 60}))).await;
    assert_eq!(timeout.code(), "broker_quota");
    assert_eq!(h.app.waiting_calls(), 0);
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));

    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let hung_up = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    hung_up.abort();
    tokio::time::timeout(Duration::from_secs(2), async { while h.app.waiting_calls() != 0 { tokio::task::yield_now().await; } }).await.unwrap();
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));

    let h = start_with(|s| one_running(s).replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let source = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &source).await;
    assert_eq!(h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": source}}))).await.status, 201);
    let blocker = h.create("assistant", json!({})).await;
    let deleted_environment = spawn_create(&h, "assistant", json!({"source": {"environment": "e"}, "wait_ms": 5000}));
    wait_queued(&h, 1).await;
    assert_eq!(h.call("assistant", "DELETE", "/v1/environments/e", None).await.status, 204);
    h.stop("assistant", &blocker).await;
    assert_eq!(deleted_environment.await.unwrap().code(), "broker_not_found");
    assert_eq!(h.app.waiting_calls(), 0);
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));

    let h = start_with(|s| one_running(s).replace("[clients.assistant]\n", "[clients.assistant]\nlong_calls_max = 1\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let slot_holder = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    let refused = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 5000}))).await;
    assert_eq!(refused.json()["error"]["cap"], "long_calls");
    assert_eq!(h.app.waiting_calls(), 1);
    slot_holder.abort();
    tokio::time::timeout(Duration::from_secs(2), async { while h.app.waiting_calls() != 0 { tokio::task::yield_now().await; } }).await.unwrap();
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0"));
}

/// A call that waited keeps its long-call slot over the attempt that serves it, and gives it back
/// with its answer, or, when its client hangs up in the middle of that attempt, at its end.
#[tokio::test]
async fn a_served_waiter_holds_its_slot_until_its_attempt_ends() {
    for hang_up in [false, true] {
        let h = start_with(one_running).await;
        h.app.set_wait_recheck_interval(Duration::from_secs(3600));
        let target = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &target).await;
        for op in ["create", "resume"] {
            let blocker = h.create("assistant", json!({})).await;
            let body = json!({"wait_ms": 20000});
            let pending = match op {
                "create" => spawn_create(&h, "assistant", body),
                _ => spawn_resume(&h, "assistant", target.clone(), body),
            };
            wait_queued(&h, 1).await;
            let hold = Hold::new(if op == "create" { "POST /v1/vms " } else { "/start" });
            h.fake.lock().unwrap().holds.push(hold.clone());
            h.stop("assistant", &blocker).await;
            hold.reached.notified().await;
            assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n"), "{op}: held over the boot");
            if hang_up {
                pending.abort();
                let _ = pending.await;
                assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n"), "{op}: the attempt goes on");
                hold.open.notify_one();
                tokio::time::timeout(Duration::from_secs(20), async {
                    while !h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n") {
                        tokio::task::yield_now().await;
                    }
                }).await.unwrap();
            } else {
                hold.open.notify_one();
                assert!(pending.await.unwrap().status < 300, "{op}");
                assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"), "{op}: back with the answer");
            }
            assert_eq!(h.app.waiting_calls(), 0);
            // Make room for the next round: a create whose client hung up is deleted by the broker.
            h.until("no create in flight", |h| h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status = 'starting'") == 0).await;
            let names: Vec<String> = h.call("assistant", "GET", "/v1/sandboxes", None).await.json()["sandboxes"].as_array().unwrap().iter()
                .filter(|s| s["status"] == "running").map(|s| s["name"].as_str().unwrap().to_string()).collect();
            for name in names {
                h.stop("assistant", &name).await;
            }
        }
    }
}

#[tokio::test]
async fn a_call_that_never_waits_takes_no_slot() {
    let h = start_with(|s| s.replace("[clients.assistant]\n", "[clients.assistant]\nlong_calls_max = 1\n")).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    // The client's one long-call slot is held by an attached command that runs until killed.
    let mine = h.create("assistant", json!({})).await;
    let h = std::sync::Arc::new(h);
    let (h2, path) = (h.clone(), format!("/v1/sandboxes/{mine}/commands"));
    let stream = tokio::spawn(async move { h2.call("assistant", "POST", &path, Some(json!({"command": "yes"}))).await });
    let real = std::time::Instant::now();
    while !h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n") {
        assert!(real.elapsed() < Duration::from_secs(10), "the command's stream never took the slot");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A create that carries wait_ms but finds room at once never waits, so it takes no slot.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 5000}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.app.waiting_calls(), 0);
    stream.abort();
}

#[tokio::test]
async fn hangup_while_waiting_counts_broker_client_gone() {
    let h = start_with(one_running).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let _occupant = h.create("assistant", json!({})).await;
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 5000}));
    wait_queued(&h, 1).await;
    pending.abort();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.app.waiting_calls() != 0 {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if h.metrics().await.contains("hostside_refusals_total{client=\"assistant\",code=\"broker_client_gone\"} 1") {
                break;
            }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
}
