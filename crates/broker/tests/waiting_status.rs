//! `GET /v1/status` `waiting` and the `hostside_waiting_calls` gauge (HS-129).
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
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.app.waiting_calls() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// One running place for the budget, shared by two clients.
fn shared_one(s: String) -> String {
    s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 1")
        .replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")
}

/// Two running places for one budget, shared by assistant and chatbot-a.
fn shared_two(s: String) -> String {
    s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 2")
        .replace("[clients.chatbot-a]\nbudget = \"bot\"", "[clients.chatbot-a]\nbudget = \"assistant\"")
}

async fn waiting_of(h: &H, client: &str) -> Vec<Value> {
    let r = h.call(client, "GET", "/v1/status", None).await;
    assert_eq!(r.status, 200);
    r.json()["waiting"].as_array().expect("`waiting` is always an array").clone()
}

#[tokio::test]
async fn status_has_an_empty_waiting_array_when_nothing_waits() {
    let h = start().await;
    assert!(waiting_of(&h, "assistant").await.is_empty());
    let m = h.metrics().await;
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"running\"} 0"), "{m}");
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"capacity\"} 0"), "{m}");
}

#[tokio::test]
async fn a_claimed_running_place_wakes_the_next_waiter_and_is_not_status_waiting() {
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 1;
    let occupant = h.create("chatbot-b", json!({})).await;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    let second = spawn_create(&h, "chatbot-a", json!({"wait_ms": 20000}));
    wait_queued(&h, 2).await;

    // This is the only room-freed event. It wakes the capacity head; when
    // that head is admitted, `Queues::admit` must wake the tail.
    h.fake.lock().unwrap().limits.slots = 2;
    h.stop("chatbot-b", &occupant).await;

    // The stop only wakes the head. It is listed as waiting until its own
    // attempt has had the runner make its guest, which is after the stop has
    // answered: so the listing is read until the call is gone from it, not
    // once. (Read once, it failed when the machine was busy.)
    let mut waiting = waiting_of(&h, "assistant").await;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while waiting.iter().any(|w| w["kind"] == "create") && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(10)).await;
        waiting = waiting_of(&h, "assistant").await;
    }
    assert!(!waiting.iter().any(|w| w["kind"] == "create"), "a call that has its place is not waiting: {waiting:?}");
    assert_eq!(first.await.unwrap().status, 201);
    let served = tokio::time::timeout(Duration::from_secs(2), second).await.unwrap().unwrap();
    assert_eq!(served.status, 201, "the capacity tail must be woken when the admitted head leaves its order");
}

#[tokio::test]
async fn a_claimed_running_place_does_not_block_a_later_no_wait_call() {
    let h = start_with(shared_two).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let s1 = h.create("assistant", json!({})).await;
    let s2 = h.create("chatbot-a", json!({})).await;
    let hold = Hold::new("POST /v1/vms {");
    h.fake.lock().unwrap().holds.push(hold.clone());
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    h.stop("assistant", &s1).await;
    hold.reached.notified().await;
    h.stop("chatbot-a", &s2).await;

    let later = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(later.status, 201, "a claimed call must not make a free running place look queued");
    hold.open.notify_one();
    assert_eq!(first.await.unwrap().status, 201);
}

#[tokio::test]
async fn a_runner_limit_after_a_running_claim_returns_to_capacity_in_arrival_order() {
    let h = start_with(shared_one).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let occupant = h.create("assistant", json!({})).await;
    // The runner has no slot: a call that claims the budget's one place is refused by the runner.
    h.fake.lock().unwrap().limits.slots = 0;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    h.stop("assistant", &occupant).await;
    let on_capacity = |w: &[Value], ahead: u64| w.len() == 1 && w[0]["waits_for"] == "capacity" && w[0]["ahead"] == ahead;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !on_capacity(&waiting_of(&h, "assistant").await, 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    // The place the refused attempt held is free again: a later call claims it, is refused too, and waits behind the first.
    let second = spawn_create(&h, "chatbot-a", json!({"wait_ms": 20000}));
    tokio::time::timeout(Duration::from_secs(3), async {
        while !on_capacity(&waiting_of(&h, "chatbot-a").await, 1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    assert!(on_capacity(&waiting_of(&h, "assistant").await, 0));
    first.abort();
    second.abort();
}

#[tokio::test]
async fn status_shows_a_clients_own_waiting_calls_with_how_many_are_ahead() {
    let h = start_with(shared_one).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let occupant = h.create("assistant", json!({})).await;
    let first = spawn_create(&h, "assistant", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    let second = spawn_create(&h, "chatbot-a", json!({"wait_ms": 30000}));
    wait_queued(&h, 2).await;

    // Each client sees its own call only; `ahead` counts the other client's call, unnamed.
    let mine = waiting_of(&h, "assistant").await;
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!((mine[0]["kind"].as_str(), mine[0]["waits_for"].as_str(), mine[0]["ahead"].as_u64()), (Some("create"), Some("running"), Some(0)));
    assert!(mine[0].get("sandbox").is_none(), "a create names no sandbox: {:?}", mine[0]);
    let theirs = waiting_of(&h, "chatbot-a").await;
    assert_eq!(theirs.len(), 1, "{theirs:?}");
    assert_eq!(theirs[0]["ahead"], 1);
    assert!(!theirs[0].to_string().contains("assistant"), "another client is never named: {:?}", theirs[0]);

    // The times are strings in the format of `created_at`, the deadline after the arrival.
    for w in mine.iter().chain(theirs.iter()) {
        for k in ["arrived_at", "wait_until"] {
            let t = w[k].as_str().unwrap_or_else(|| panic!("{k} is a string: {w:?}"));
            assert!(t.len() == 20 && t.ends_with('Z') && t.as_bytes()[10] == b'T', "{k} {t}");
        }
        assert!(w["wait_until"].as_str() > w["arrived_at"].as_str(), "{w:?}");
    }

    // The operator's gauge counts everyone's, by client and by what they wait for.
    let m = h.metrics().await;
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"running\"} 1"), "{m}");
    assert!(m.contains("hostside_waiting_calls{client=\"chatbot-a\",cap=\"running\"} 1"), "{m}");
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"capacity\"} 0"), "{m}");

    // Served in order: the list and the gauge empty out.
    h.stop("assistant", &occupant).await;
    assert_eq!(first.await.unwrap().status, 201);
    let after_first = waiting_of(&h, "chatbot-a").await;
    assert_eq!(after_first[0]["ahead"], 0, "{after_first:?}");
    let first_name = h.call("assistant", "GET", "/v1/sandboxes", None).await.json()["sandboxes"][0]["name"].as_str().unwrap().to_string();
    h.stop("assistant", &first_name).await;
    assert_eq!(second.await.unwrap().status, 201);
    assert!(waiting_of(&h, "assistant").await.is_empty());
    assert!(waiting_of(&h, "chatbot-a").await.is_empty());
    let m = h.metrics().await;
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"running\"} 0"), "{m}");
    assert!(m.contains("hostside_waiting_calls{client=\"chatbot-a\",cap=\"running\"} 0"), "{m}");
}

#[tokio::test]
async fn a_waiting_resume_names_its_sandbox_and_a_capacity_wait_says_capacity() {
    let h = start_with(shared_one).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    let blocker = h.create("assistant", json!({})).await;
    let resume = spawn_resume(&h, "assistant", kept.clone(), json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    let w = waiting_of(&h, "assistant").await;
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!((w[0]["kind"].as_str(), w[0]["sandbox"].as_str(), w[0]["waits_for"].as_str()), (Some("resume"), Some(kept.as_str()), Some("running")));
    h.stop("assistant", &blocker).await;
    assert_eq!(resume.await.unwrap().status, 200);
    assert!(waiting_of(&h, "assistant").await.is_empty());

    // A create that waits for the runner's room says `capacity`.
    let h = start().await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    h.fake.lock().unwrap().limits.slots = 0;
    let pending = spawn_create(&h, "assistant", json!({"wait_ms": 20000}));
    wait_queued(&h, 1).await;
    let w = waiting_of(&h, "assistant").await;
    assert_eq!((w[0]["kind"].as_str(), w[0]["waits_for"].as_str(), w[0]["ahead"].as_u64()), (Some("create"), Some("capacity"), Some(0)));
    let m = h.metrics().await;
    assert!(m.contains("hostside_waiting_calls{client=\"assistant\",cap=\"capacity\"} 1"), "{m}");
    h.fake.lock().unwrap().limits.slots = 4;
    pending.abort();
}
