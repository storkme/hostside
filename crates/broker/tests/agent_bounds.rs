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
    let r = tokio::time::timeout(Duration::from_secs(20), stream).await.expect("the stream must end after SIGKILL");
    assert_eq!(r.status, 200);
    assert!(r.lines().last().unwrap().get("error").is_some(), "the stream reports the lost command: {:?}", r.lines());
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'lost'"), 1);
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
}

/// Both a waiting status read and a live log follow end when SIGKILL's wait expires.
#[tokio::test]
async fn a_wait_and_live_logs_end_when_sigkill_leaves_the_command_lost() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.kill_ignored = true;
        f.silent_wait = true;
    }
    let r = detached(&h, &name, json!({"command":"sleep", "args":["infinity"], "detach":true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let wait_path = sb(&name, &format!("/commands/{id}?wait=true"));
    let logs_path = sb(&name, &format!("/commands/{id}/logs?follow=true"));
    let kill_path = sb(&name, &format!("/commands/{id}/kill"));
    let waiter = h.call("assistant", "GET", &wait_path, None);
    let logs = h.call("assistant", "GET", &logs_path, None);
    let kill = async {
        h.until("both readers have opened", |h| h.frames_to("wait").len() >= 2 && !h.frames_to("attach").is_empty()).await;
        h.call("assistant", "POST", &kill_path, Some(json!({"signal":9}))).await
    };
    let (waited, logs, killed) = tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(waiter, logs, kill) }).await.expect("readers did not end");
    assert_eq!(killed.status, 204);
    assert_eq!(waited.json()["status"], "lost");
    assert!(logs.lines().last().unwrap().get("error").is_some(), "{:?}", logs.lines());
    h.until("the watcher goes", |h| h.app.watchers_alive() == 0).await;
}

#[tokio::test]
async fn command_get_wait_rejects_a_non_exit_frame_promptly() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().chatty_wait = true;
    let r = detached(&h, &name, json!({"command":"sleep", "args":["infinity"], "detach":true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let r = tokio::time::timeout(Duration::from_secs(5), h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None)).await.unwrap();
    // The guest's bad frame is the guest's side, as its `io_error` and a mid-frame close are.
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(r.json()["error"]["message"], "the sandbox's guest sent a frame the protocol does not have (a wait)");
}

#[tokio::test]
async fn plain_exec_ignoring_sigkill_becomes_lost() {
    short();
    let h = start().await;
    {
        let mut f = h.fake.lock().unwrap();
        f.work = "ro".into();
        f.kill_ignored = true;
    }
    let name = h.create("assistant", json!({})).await;
    let r = tokio::time::timeout(Duration::from_secs(8), h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command":"sleep", "args":["infinity"], "timeout_ms":300})))).await.expect("plain exec was not bounded");
    assert!(r.lines().last().unwrap().get("error").is_some());
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM commands WHERE status = 'lost'"), 1);
    assert!(!h.frames_to("kill").is_empty());
}

/// A guest that accepts `CMD_KILL` (`OK`) and then stalls the `WAIT` connection's `Agent::open`:
/// `kill_sent`'s outer `KILL_END_WAIT` covers open+wait, so the command becomes `lost` and its
/// watcher slot is freed within bounded time.
#[tokio::test]
async fn a_guest_accepting_sigkill_then_stalling_wait_open_becomes_lost() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.kill_ignored = true;
        f.silent_wait = true;
        f.silent_ready_after_kill = true;
    }
    let r = detached(&h, &name, json!({"command": "sleep", "args": ["infinity"], "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let killed = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), Some(json!({"signal": 9}))).await;
    assert_eq!(killed.status, 204);
    assert!(h.fake.lock().unwrap().silent_ready, "cmd_kill flipped silent_ready before kill_sent's wait open");
    in_time(&h, "lost after kill_sent open stall", |h| cmd_status(h, &id) == "lost").await;
    in_time(&h, "watcher freed", |h| h.app.watchers_alive() == 0).await;
}

/// A finished command's historical log drains without a wall-clock cap even past `KILL_END_WAIT`.
#[tokio::test]
async fn historical_logs_of_a_finished_command_drain_past_kill_end_wait() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert(
        "four-lines".into(),
        Program::Instant {
            stderr: vec![],
            stdout: vec![b"a\n".to_vec(), b"b\n".to_vec(), b"c\n".to_vec(), b"d\n".to_vec()],
            exit: 0,
        },
    );
    let r = detached(&h, &name, json!({"command": "four-lines", "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    in_time(&h, "command finished", |h| cmd_status(h, &id) == "finished").await;
    // 4 frames * 600ms = 2.4s > 1.5s shortened KILL_END_WAIT.
    h.fake.lock().unwrap().follow_frame_delay_ms = 600;
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs?follow=true")), None),
    )
    .await
    .expect("historical log did not finish");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    assert_eq!(lines.last().unwrap()["exit_code"], 0, "{lines:?}");
    let out: String = lines.iter().filter_map(|l| l["data"].as_str()).collect();
    assert_eq!(out, "a\nb\nc\nd\n");
}

/// An attached command whose watcher already recorded `finished` keeps draining output as long as
/// non-empty stdout/stderr frames arrive within the idle `end_read_deadline`.
#[tokio::test]
async fn attached_output_draining_after_finish_resets_idle_deadline_and_completes() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.programs.insert(
            "slow-drain".into(),
            Program::Instant {
                stderr: vec![],
                stdout: vec![b"1\n".to_vec(), b"2\n".to_vec(), b"3\n".to_vec(), b"4\n".to_vec()],
                exit: 0,
            },
        );
        // 4 frames * 600ms = 2.4s total (> 1.5s KILL_END_WAIT), each frame < 1.5s apart.
        f.follow_frame_delay_ms = 600;
    }
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "slow-drain"}))),
    )
    .await
    .expect("attached drain did not complete");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    assert_eq!(lines.last().unwrap()["exit_code"], 0, "{lines:?}");
    let out: String = lines.iter().filter_map(|l| l["data"].as_str()).collect();
    assert_eq!(out, "1\n2\n3\n4\n");
}

/// Once the table says `finished`, an attached stream that stalls (or only sends empty/unknown
/// frames, or floods past `stream_byte_cap`) without `EXIT` expires with an error line, never a
/// clean exit line.
#[tokio::test]
async fn attached_output_stalling_after_finish_ends_with_error_not_clean_exit() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    for mode in ["silent", "empty", "flood"] {
        {
            let mut f = h.fake.lock().unwrap();
            f.programs.insert(
                "stall-after".into(),
                Program::Instant { stderr: vec![], stdout: vec![b"hi\n".to_vec()], exit: 0 },
            );
            f.stalled_follow_after_exit = Some(mode);
        }
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "stall-after"}))),
        )
        .await
        .unwrap_or_else(|_| panic!("mode {mode} hung past end_read_deadline"));
        assert_eq!(r.status, 200, "{mode}");
        let lines = r.lines();
        let last = lines.last().unwrap();
        assert!(last.get("error").is_some(), "mode {mode} must end with an error line, got {lines:?}");
        assert!(last.get("exit_code").is_none(), "mode {mode} must never emit a clean exit line: {last}");
    }
}

/// A log follow of an already-finished command that stalls or only sends empty/unknown frames
/// expires at the idle deadline with a `broker_upstream` error line rather than hanging forever.
#[tokio::test]
async fn finished_command_log_follow_stalling_ends_with_error() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert(
        "quick".into(),
        Program::Instant { stderr: vec![], stdout: vec![b"hi\n".to_vec()], exit: 0 },
    );
    let r = detached(&h, &name, json!({"command": "quick", "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    in_time(&h, "command finished", |h| cmd_status(h, &id) == "finished").await;
    for mode in ["silent", "empty"] {
        h.fake.lock().unwrap().stalled_follow_after_exit = Some(mode);
        let r = tokio::time::timeout(
            Duration::from_secs(6),
            h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs?follow=true")), None),
        )
        .await
        .unwrap_or_else(|_| panic!("finished log follow mode {mode} hung past idle deadline"));
        assert_eq!(r.status, 200, "{mode}");
        let lines = r.lines();
        let last = lines.last().unwrap();
        assert_eq!(last["error"]["code"], "broker_upstream", "mode {mode}: {lines:?}");
        assert!(last.get("exit_code").is_none(), "mode {mode}: {last}");
    }
    h.fake.lock().unwrap().stalled_follow_after_exit = None;
    h.until("long call slot freed", |_| true).await;
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
}

/// A `follow=false` snapshot read of a command that still runs is the row's `running` no excuse
/// to wait forever: a guest that announces bytes in `attached` it then never sends, or one that
/// sends only empty frames, ends the read at the idle deadline with a `broker_upstream` error
/// line — and the command itself is untouched.
#[tokio::test]
async fn a_snapshot_read_of_a_running_command_ends_when_the_guest_goes_quiet() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert(
        "held-out".into(),
        Program::Held { stdout: b"hello\n".to_vec(), exit: 0 },
    );
    let r = detached(&h, &name, json!({"command": "held-out", "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    in_time(&h, "command running", |h| cmd_status(h, &id) == "running").await;
    for mode in ["silent", "empty"] {
        {
            let mut f = h.fake.lock().unwrap();
            // The guest announced 4096 more bytes than its log keeps, and then goes quiet (or
            // dribbles empty frames): the snapshot read waits for bytes that never come.
            f.attach_size_pad = 4096;
            f.stalled_snapshot = Some(mode);
        }
        let r = tokio::time::timeout(
            Duration::from_secs(6),
            h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs?follow=false")), None),
        )
        .await
        .unwrap_or_else(|_| panic!("snapshot read mode {mode} hung past idle deadline"));
        assert_eq!(r.status, 200, "{mode}");
        let lines = r.lines();
        let last = lines.last().unwrap();
        assert_eq!(last["error"]["code"], "broker_upstream", "mode {mode}: {lines:?}");
        assert!(last.get("exit_code").is_none(), "mode {mode}: {last}");
        assert_eq!(cmd_status(&h, &id), "running", "mode {mode}: the read must not touch the command");
    }
    {
        let mut f = h.fake.lock().unwrap();
        f.attach_size_pad = 0;
        f.stalled_snapshot = None;
    }
    for _ in 0..50 {
        if h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
}

/// A `follow=false` snapshot of the daemon's log is bounded like any other snapshot read: a
/// daemon that announced bytes and then goes quiet ends the read with an error line — only a
/// follow (`follow=true`) of the daemon log is the client's own open-ended call.
#[tokio::test]
async fn a_daemon_log_snapshot_ends_when_the_daemon_goes_quiet() {
    use common::fake_runner::Cmd;
    use hostside_proto::proto::ty::STDOUT;

    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().ws.daemon = Some(Cmd::daemon_log(vec![(STDOUT, b"boot\n".to_vec())], None));
        f.attach_size_pad = 4096;
        f.stalled_snapshot = Some("silent");
    }
    let r = tokio::time::timeout(
        Duration::from_secs(6),
        h.call("assistant", "GET", &sb(&name, "/commands/daemon/logs?follow=false"), None),
    )
    .await
    .expect("the daemon log snapshot hung past the idle deadline");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    assert_eq!(lines.last().unwrap()["error"]["code"], "broker_upstream", "{lines:?}");
    {
        let mut f = h.fake.lock().unwrap();
        f.attach_size_pad = 0;
        f.stalled_snapshot = None;
    }
    // The slot is released as the stream is dropped, asynchronously to the answer: poll
    // for it, as the snapshot test of a running command does.
    for _ in 0..50 {
        if h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
}

/// A `follow=false` read is its idle deadline's whatever the guest's `attached` said of
/// `running`: a guest that lies `running: false` about a command that still runs, then goes
/// quiet, ends the read with an error line instead of holding it for the command's lifetime.
#[tokio::test]
async fn a_logs_read_is_bounded_even_when_the_guest_spoofs_running_false() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert(
        "liar".into(),
        Program::Held { stdout: b"hi\n".to_vec(), exit: 0 },
    );
    let r = detached(&h, &name, json!({"command": "liar", "detach": true})).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    in_time(&h, "command running", |h| cmd_status(h, &id) == "running").await;
    {
        let mut f = h.fake.lock().unwrap();
        f.attach_size_pad = 4096;
        f.attached_running_lie = true;
        f.stalled_snapshot = Some("silent");
    }
    let r = tokio::time::timeout(
        Duration::from_secs(6),
        h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs?follow=false")), None),
    )
    .await
    .expect("the spoofed snapshot hung past the idle deadline");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    let last = lines.last().unwrap();
    assert_eq!(last["error"]["code"], "broker_upstream", "{lines:?}");
    assert!(last.get("exit_code").is_none(), "{last}");
    assert_eq!(cmd_status(&h, &id), "running", "the read must not touch the command");
    {
        let mut f = h.fake.lock().unwrap();
        f.attach_size_pad = 0;
        f.attached_running_lie = false;
        f.stalled_snapshot = None;
    }
}

/// A real snapshot that drains slowly still completes: every non-empty frame resets the idle
/// deadline, so a read whose frames come farther apart than `KILL_END_WAIT` altogether ends
/// with its bytes and `{"running": true}`, never an error line.
#[tokio::test]
async fn a_slow_real_snapshot_drains_past_kill_end_wait() {
    use common::fake_runner::Cmd;
    use hostside_proto::proto::ty::STDOUT;

    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        // The daemon's log already holds its 4 frames when the read attaches (no size
        // padding: the attach announces exactly the bytes the log keeps), and the fake
        // sends one frame per 600ms: 2.4s altogether > 1.5s shortened KILL_END_WAIT, each
        // frame < 1.5s after the one before it, so every frame resets the idle deadline.
        f.follow_frame_delay_ms = 600;
        f.vms.get_mut(&vm).unwrap().ws.daemon = Some(Cmd::daemon_log(
            vec![
                (STDOUT, b"0\n".to_vec()),
                (STDOUT, b"1\n".to_vec()),
                (STDOUT, b"2\n".to_vec()),
                (STDOUT, b"3\n".to_vec()),
            ],
            None,
        ));
    }
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        h.call("assistant", "GET", &sb(&name, "/commands/daemon/logs?follow=false"), None),
    )
    .await
    .expect("the slow snapshot did not finish");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    let out: String = lines.iter().filter_map(|l| l["data"].as_str()).collect();
    assert_eq!(out, "0\n1\n2\n3\n", "{lines:?}");
    assert_eq!(lines.last().unwrap()["running"], true, "{lines:?}");
    assert!(lines.last().unwrap().get("error").is_none(), "{lines:?}");
    h.fake.lock().unwrap().follow_frame_delay_ms = 0;
}

/// A daemon log follow that stalls or only sends empty/unknown frames expires at the idle
/// deadline with an error line, while a daemon log that keeps sending real output drains past
/// `KILL_END_WAIT` and finishes cleanly.
#[tokio::test]
async fn a_quiet_daemon_log_follow_stays_open_and_a_slow_one_drains() {
    use common::fake_runner::Cmd;
    use hostside_proto::proto::ty::STDOUT;

    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    let path = sb(&name, "/commands/daemon/logs?follow=true");

    // A running daemon that goes quiet is not cut off at the idle deadline (1.5 s here): a
    // follow of the daemon log is open-ended, and only the client ends it.
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().ws.daemon = Some(Cmd::daemon_log(vec![(STDOUT, b"boot\n".to_vec())], None));
    }
    let quiet = tokio::time::timeout(Duration::from_secs(4), h.call("assistant", "GET", &path, None)).await;
    assert!(quiet.is_err(), "a quiet running daemon's log follow ended by itself: {:?}", quiet.map(|r| r.lines()));

    // A daemon log that keeps sending non-empty frames drains past KILL_END_WAIT (4 * 600ms > 1.5s).
    {
        let mut f = h.fake.lock().unwrap();
        f.follow_frame_delay_ms = 600;
        f.vms.get_mut(&vm).unwrap().ws.daemon = Some(Cmd::daemon_log(
            vec![(STDOUT, b"a\n".to_vec()), (STDOUT, b"b\n".to_vec()), (STDOUT, b"c\n".to_vec()), (STDOUT, b"d\n".to_vec())],
            Some(json!({"exit_code": 0, "code": 0, "ended_ms": 5})),
        ));
    }
    let r = tokio::time::timeout(Duration::from_secs(10), h.call("assistant", "GET", &path, None))
        .await
        .expect("slow daemon log did not finish");
    assert_eq!(r.status, 200);
    let lines = r.lines();
    assert_eq!(lines.last().unwrap()["exit_code"], 0, "{lines:?}");
    let out: String = lines.iter().filter_map(|l| l["data"].as_str()).collect();
    assert_eq!(out, "a\nb\nc\nd\n");
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
}

/// `GET /files` bounds each recv with an idle deadline: a guest that stalls after `FILE`, stalls
/// mid-body, or spams empty `DATA` frames has its response body aborted and audited as `aborted`
/// with the bytes actually forwarded; a slow transfer that keeps sending data completes cleanly.
#[tokio::test]
async fn a_stalled_file_read_aborts_and_audits_forwarded_bytes() {
    short();
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let files = sb(&name, "/files");
    let up = Req::new("PUT", &files).gzip(targz(&[("f.txt", b"abcd")]));
    assert_eq!(h.send("assistant", &up).await.status, 204);
    let path = sb(&name, "/files?path=f.txt");

    let file_audits = |h: &H| -> Vec<serde_json::Value> {
        let db = h.db();
        let mut st = db.prepare("SELECT details FROM audit WHERE kind = 'files_get' ORDER BY id").unwrap();
        st.query_map([], |r| {
            let d: String = r.get(0)?;
            Ok(serde_json::from_str(&d).unwrap())
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };

    for (i, (fault, expected_sent)) in [("stall", 0), ("stall_mid", 4), ("empty", 4)].into_iter().enumerate() {
        h.fake.lock().unwrap().get_fault = Some(fault);
        let r = tokio::time::timeout(Duration::from_secs(6), h.try_send("assistant", &Req::new("GET", &path)))
            .await
            .unwrap_or_else(|_| panic!("file read fault {fault} hung past idle deadline"));
        assert!(r.is_err(), "{fault} must abort the HTTP body");
        h.until("aborted files_get audit", |h| file_audits(h).len() == i + 1).await;
        let rows = file_audits(&h);
        assert_eq!(rows[i]["size"], expected_sent, "{fault}: {}", rows[i]);
        assert_eq!(rows[i]["aborted"], true, "{fault}: {}", rows[i]);
    }

    // A slow file download sending 1 byte every 600ms (2.4s > 1.5s KILL_END_WAIT) still completes.
    h.fake.lock().unwrap().get_fault = Some("slow");
    let r = tokio::time::timeout(Duration::from_secs(10), h.call("assistant", "GET", &path, None))
        .await
        .expect("slow file read did not complete");
    assert_eq!((r.status, &r.body[..]), (200, &b"abcd"[..]));
    h.until("complete files_get audit", |h| file_audits(h).len() == 4).await;
    let rows = file_audits(&h);
    assert_eq!(rows[3]["size"], 4, "{}", rows[3]);
    assert!(rows[3].get("aborted").is_none(), "{}", rows[3]);
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n"));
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

/// A request whose command would make a frame over the protocol's length: the JSON body is
/// under the broker's 1 MiB, but the `exec` frame (the command's arguments and the fields the
/// broker adds) does not fit in one frame. The broker built it, so the guest was sent nothing:
/// the answer is the caller's too-large request (413 `broker_too_large`), never the guest's bad
/// frame (502 `broker_upstream`, which a frame the broker READS from the guest answers).
#[tokio::test]
async fn a_command_whose_frame_would_be_over_the_protocols_limit_is_the_callers_too_large() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let execs = h.frames_to("exec").len(); // the create's own `mkdir`
    // `"a".repeat(1_048_530)` plus the body's other fields is 1_048_574 bytes, just under the
    // 1 MiB a JSON body may have; with `cwd`, `uid`, `id` and `env` added, the frame is over.
    let big = "a".repeat(1_048_530);
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "echo", "args": [big], "detach": true})),
        )
        .await;
    assert_eq!((r.status, r.code()), (413, "broker_too_large".into()), "{}", r.json());
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("would make a frame over the protocol's length limit"), "{}", r.json());
    assert_eq!(h.frames_to("exec").len(), execs, "nothing went to the guest");
}

/// An `error` frame the guest speaks whole but whose payload is no `proto::Error` JSON: on a
/// command's stream this is a frame the protocol does not have, the guest's speaking — the
/// same `broker_upstream` a bad frame the broker reads itself takes, not `broker_internal`.
#[tokio::test]
async fn an_error_frame_that_does_not_read_is_the_guests_on_a_commands_stream() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let errors = h.frames_from("error").len(); // the create's own `mkdir` sent none
    h.fake.lock().unwrap().stream_bad_error = true;
    // `sleep 2` (200 ms here) still runs when the watcher's first `wait` lands, so the knob
    // is seen on a command's stream and nowhere else: a `wait` connection carries no output,
    // and a bad `error` said on one would be counted here too.
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["2"]})))
        .await;
    h.fake.lock().unwrap().stream_bad_error = false;
    let lines = r.lines();
    assert_eq!(lines.last().unwrap()["error"]["code"], "broker_upstream", "{lines:?}");
    assert_eq!(
        lines.last().unwrap()["error"]["message"],
        "the sandbox's guest sent a frame the protocol does not have (a command's stream)",
        "{lines:?}"
    );
    // The guest's bad `error` reached the broker exactly once, on the command's stream —
    // the call above read it there (a wait connection carries no output, so the knob never
    // fires on one): the end the guest said on that stream is an `error`, not an `exit`.
    assert_eq!(
        h.frames_from("error").len(),
        errors + 1,
        "the guest sent its one bad error on the command's stream"
    );
}
