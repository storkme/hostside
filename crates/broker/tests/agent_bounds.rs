//! What the broker holds open toward a guest's agent has bounds of the broker's own: the agent
//! is the guest's process, and a guest's root can speak as it. A command's watcher goes when
//! the command's row has its end, a sandbox has at most eight of them, a wait that breaks is
//! asked again ever more rarely, a command a SIGKILL was sent for (its timeout's or its owner's)
//! is `lost` if the agent, asked, says no end, and a frame the agent does not take is not waited
//! on for ever. The sweep's wait for a runner to delete an orphan is here too, for the
//! shortened waits.
//!
//! The waits are shortened for every test of this file (never set back: the tests share the
//! process).

mod common;
use common::*;

/// Headroom past a sweep threshold, so a clock step back under load cannot leave it uncrossed.
const SLACK: i64 = 30;
use serde_json::json;
use std::time::Duration;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn short() {
    hostsided::agent::shorten_waits_for_tests(1500);
}

async fn detached(h: &H, name: &str, body: serde_json::Value) -> Resp {
    h.call("assistant", "POST", &sb(name, "/commands"), Some(body)).await
}

/// `until`, for what may take a few seconds (a retry, a bound): twenty at most.
async fn in_time(h: &H, what: &str, f: impl Fn(&H) -> bool) {
    for _ in 0..1000 {
        if f(h) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A command's status, as its row says.
fn cmd_status(h: &H, id: &str) -> String {
    h.sql(&format!("SELECT status FROM commands WHERE id = '{id}'"))
}

#[tokio::test]
async fn a_watcher_goes_when_its_commands_end_is_written_by_another_hand() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent holds every wait and says nothing on it; the command's own stream says its exit.
    h.fake.lock().unwrap().silent_wait = true;
    for _ in 0..12 {
        let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
        assert_eq!(r.status, 200, "{}", r.json());
        assert_eq!(r.lines().last().unwrap()["exit_code"], 3, "the fake's default program's exit");
    }
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'finished'"), 12);
    // No watcher is left, and no wait is held open in the guest.
    h.until("the watchers to go", |h| h.app.watchers_alive() == 0 && h.fake.lock().unwrap().waits_held == 0).await;
}

#[tokio::test]
async fn a_sandboxes_watchers_are_at_most_eight_whatever_its_agent_says() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    for i in 0..8 {
        let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
        assert_eq!(r.status, 200, "{i}: {}", r.json());
    }
    assert_eq!(h.app.watchers_alive(), 8);
    let execs = h.frames_to("exec").len();
    // The ninth is refused by the broker's own count: the agent is not asked.
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", r.json());
    assert_eq!(r.json()["error"]["cap"], "detached");
    assert_eq!(h.frames_to("exec").len(), execs, "the agent was asked for a ninth watched command");
    // An attached one still runs, as a plain exec: no id, so nothing to watch.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.lines().last().unwrap()["exit_code"], 3);
    let last = h.frames_to("exec").pop().unwrap();
    assert!(last.body["id"].is_null(), "{}", last.body);
    assert_eq!(h.app.watchers_alive(), 8);
    // Another sandbox has its own eight.
    let other = h.create("assistant", json!({})).await;
    let r = detached(&h, &other, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    // A place comes back with a command's end.
    let r = h.call("assistant", "POST", &sb(&name, "/commands/c-1/kill"), Some(json!({"signal": 9}))).await;
    assert_eq!(r.status, 204, "{}", r.json());
    h.until("the killed command's watcher to go", |h| h.app.watchers_alive() == 8).await;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
}

#[tokio::test]
async fn a_wait_that_keeps_breaking_is_asked_again_ever_more_rarely() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().break_wait = true;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    // Asked at 0 s, 2 s and 6 s (the pause doubles); every 2 s it would be five times by now.
    tokio::time::sleep(Duration::from_millis(9000)).await;
    let asked = h.frames_to("wait").len();
    assert!((2..=3).contains(&asked), "the wait was asked {asked} times in 9 s");
    assert_eq!(cmd_status(&h, "c-1"), "running", "a wait that breaks is not the command's end");
}

#[tokio::test]
async fn a_frame_on_a_wait_that_is_not_its_exit_ends_that_wait() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().chatty_wait = true;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    // The broker hangs up on the first such frame (nothing more of it is read), and asks again.
    h.until("the wait to be dropped", |h| !h.frames_from("stdout").is_empty() && h.fake.lock().unwrap().waits_held == 0).await;
    in_time(&h, "the wait to be asked again", |h| h.frames_to("wait").len() >= 2).await;
}

#[tokio::test]
async fn a_command_whose_timeouts_kill_was_answered_and_that_never_ends_is_lost() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent says `ok` to the kill, kills nothing, and holds every wait.
    h.fake.lock().unwrap().kill_ignored = true;
    // Timed on the monotonic clock: the rows' `ended_ms - started_ms` is wall-clock time, and
    // the host's wall clock steps back by seconds (WSL2's time sync), which made it negative.
    let t0 = std::time::Instant::now();
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let id = r.json()["id"].as_str().unwrap().to_string();
    in_time(&h, "the row to say lost", |h| cmd_status(h, &id) == "lost").await;
    // Not before the agent had its time to say the end: the timeout, then the wait (1.5 s here).
    // (`t0` is before the send and `ran` is read after the poll that saw `lost`, so `ran` is
    // over the command's own run by the send and one 20 ms poll at most: an early `lost` still
    // fails by hundreds of ms.)
    let ran = t0.elapsed();
    assert!(ran >= Duration::from_millis(300 + 1500), "lost after {} ms", ran.as_millis());
    // The end was asked for when the kill went, besides the watcher's own asking.
    assert!(h.frames_to("wait").len() >= 2, "the end was not asked for after the kill");
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
    // The `done` notice of a detached command comes with it, its exit code null.
    let n = h.notices("assistant").await;
    assert!(n.iter().any(|n| n["action"] == "cmd_finished" && n["cmd"] == id.as_str() && n["exit_code"].is_null()), "{n:?}");
}

/// The end as the agent said it, SIGKILL's, and still that once the bound is past.
async fn kept_as_killed(h: &H, id: &str) {
    in_time(h, "the command to end", |h| cmd_status(h, id) != "running").await;
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(cmd_status(h, id), "finished");
    assert_eq!(h.sql::<String>(&format!("SELECT signal FROM commands WHERE id = '{id}'")), "SIGKILL");
    assert_eq!(h.sql::<i64>(&format!("SELECT exit_code FROM commands WHERE id = '{id}'")), 137);
}

#[tokio::test]
async fn a_true_end_after_the_timeouts_kill_is_kept() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    kept_as_killed(&h, &id).await;
}

#[tokio::test]
async fn a_true_end_after_a_timeouts_kill_the_agent_never_answered_is_kept() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent kills, and holds the kill's connection without a word.
    h.fake.lock().unwrap().mute_kill = true;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    kept_as_killed(&h, &id).await;
}

/// The watcher is the one ear a command has while it runs, and it may be deaf when the end
/// comes (between two askings, or on a wait the agent holds, as here). The timeout's kill
/// asks for the end itself: an honest end is not written `lost` for that.
#[tokio::test]
async fn a_timeouts_kill_asks_for_the_end_itself() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The watcher's wait, the first, is held and never answered; later ones are served.
    h.fake.lock().unwrap().silent_waits = 1;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    kept_as_killed(&h, &id).await;
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
}

/// The owner's own SIGKILL has the timeout's rule: an agent that says `ok` to it and never the
/// end does not keep the row `running` and the watcher's place taken. Another signal a command
/// may ignore, and nothing is concluded from it.
#[tokio::test]
async fn a_command_its_owner_sigkilled_that_never_ends_is_lost() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().kill_ignored = true;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let kill = sb(&name, &format!("/commands/{id}/kill"));
    let r = h.call("assistant", "POST", &kill, Some(json!({"signal": 15}))).await;
    assert_eq!(r.status, 204, "{}", r.json());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(cmd_status(&h, &id), "running", "a SIGTERM that was ignored is not an end");
    assert_eq!(h.app.watchers_alive(), 1);
    let r = h.call("assistant", "POST", &kill, Some(json!({"signal": 9}))).await;
    assert_eq!(r.status, 204, "{}", r.json());
    in_time(&h, "the row to say lost", |h| cmd_status(h, &id) == "lost").await;
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
}

/// An attached command's timeout is the same timer's (its stream only reads): the same rule.
#[tokio::test]
async fn an_attached_command_killed_at_its_timeout_that_never_ends_is_lost() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().kill_ignored = true;
    let path = sb(&name, "/commands");
    let stream = h.call("assistant", "POST", &path, Some(json!({"command": "sleep", "args": ["infinity"], "timeout_ms": 300})));
    tokio::select! {
        r = stream => panic!("the stream of a command that never ends ended: {}", r.status),
        _ = in_time(&h, "the row to say lost", |h| h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'lost'") == 1) => {}
    }
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
}

/// The sweep's delete of an orphan waits for the runner for a bounded time only: the pass's
/// cuts and stops of other sandboxes are behind it.
#[tokio::test]
async fn a_slow_orphan_delete_does_not_hold_the_sweeps_cut_of_another_sandbox() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    // A command of its runs: it is not idle, so the cut is what is due, not an idle stop.
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    // Two orphans (guests of this database's with no live row), stopped, whose deletes the
    // runner answers twenty seconds late.
    for _ in 0..2 {
        let orphan = h.create("assistant", json!({"persistent": true})).await;
        let r = h.call("assistant", "POST", &sb(&orphan, "/stop"), None).await;
        assert_eq!(r.status, 200, "{}", r.json());
        let vm = h.vm_id(&orphan);
        h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", [&orphan]);
        h.fake.lock().unwrap().delay.push((format!("DELETE /v1/vms/{vm}"), 20_000));
    }
    let began = std::time::Instant::now();
    // Past network_open_secs (900): the cut is due.
    h.sweep(900 + SLACK).await;
    assert!(began.elapsed() < Duration::from_secs(10), "the pass took {:?}", began.elapsed());
    // The sweep's promise after a pass: the sandbox past its bound is either cut to deny-all
    // and running, or stopped. A cut that fails (the runner's call) stops the guest instead,
    // which is the fail-closed path. Which one fired is named from the sweep's action metric.
    let status = h.sql::<String>(&format!("SELECT status FROM sandboxes WHERE name = '{name}'"));
    let profile = h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'"));
    let metrics = h.metrics().await;
    assert!(metrics.contains("hostside_orphans_total 2"), "the pass had no orphan to wait for");
    let fired: Vec<&str> = ["cut_network", "cut_network_stop", "idle_stop"]
        .into_iter()
        .filter(|a| metrics.contains(&format!("hostside_sweep_actions_total{{action=\"{a}\"}} 1")))
        .collect();
    eprintln!("sweep path for {name}: status={status} profile={profile} actions={fired:?}");
    match fired.as_slice() {
        ["cut_network"] => {
            assert_eq!((status.as_str(), profile.as_str()), ("running", "deny-all"), "the cut did not land");
            assert_eq!(h.on_runner(&name).1, Vec::<String>::new(), "the proxy's list was not cut");
        }
        // Fail closed: a cut the runner refused stops the guest, and a non-persistent one is
        // then deleted (so `deleted`, not `stopped`). Either way it is no longer running.
        // The proxy's list is not read: the guest may be gone.
        ["cut_network_stop"] => assert_ne!(status, "running", "a refused cut left the guest running"),
        // An idle stop means the detached command was not counted as running, so the cut
        // was never what the test exercised.
        other => panic!("the pass neither cut nor failed-closed the sandbox; actions {other:?}"),
    }
}

/// The fail-closed path, forced: the runner refuses the cut's names call, so the sweep stops
/// the guest instead, and a non-persistent guest is deleted after its stop. Nothing is left
/// running on the old profile.
#[tokio::test]
async fn a_refused_cut_stops_the_guest_when_the_pass_is_past_its_bound() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("PUT /v1/vms/{vm}/names"),
        500,
        json!({"error": {"code": "internal", "message": "names refused"}}),
    ));
    h.sweep(901).await;
    let status = h.sql::<String>(&format!("SELECT status FROM sandboxes WHERE name = '{name}'"));
    let metrics = h.metrics().await;
    assert!(metrics.contains("hostside_sweep_actions_total{action=\"cut_network_stop\"} 1"), "the refused cut did not stop the guest: {status}");
    assert!(!metrics.contains("hostside_sweep_actions_total{action=\"cut_network\"}"), "a cut landed after a refusal");
    assert_eq!(status, "deleted", "the stopped guest of a non-persistent sandbox is deleted");
}


#[tokio::test]
async fn an_exec_the_agent_does_not_take_is_a_502_in_time() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().deaf_after_ready = true;
    // More than the buffers between the broker and the agent hold: the send cannot finish.
    let big = "x".repeat(900_000);
    let began = std::time::Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(20),
        h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [big]}))),
    )
    .await
    .expect("the call waited on an agent that reads nothing");
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    assert!(began.elapsed() < Duration::from_secs(15), "{:?}", began.elapsed());
    h.fake.lock().unwrap().deaf_after_ready = false;
    // The attached call's long-call slot is back.
    h.until("the slot to come back", |_| true).await;
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
}

/// An upload the guest's own side fails (`io_error`): the call's own word in the answer, "an
/// upload", through the real upload path — not "an agent call".
#[tokio::test]
async fn an_upload_the_guest_cannot_take_says_an_upload() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().put_io_error = true;
    let tree = targz(&[("a.txt", &b"hi\n"[..])]);
    let r = h.send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(tree)).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".into()), "{}", String::from_utf8_lossy(&r.body));
    let body = String::from_utf8_lossy(&r.body).into_owned();
    assert!(body.contains("the sandbox's guest failed an upload (io_error: staging directory: PermissionDenied)"), "{body}");
    h.fake.lock().unwrap().put_io_error = false;
}
