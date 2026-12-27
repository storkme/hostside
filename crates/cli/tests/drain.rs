//! `hostside drain` against the real broker (crates/broker/tests/common): the operator's switch
//! over the control socket, which sockets it takes and says it could not use, `--wait`, and what
//! a client's `hostside status` shows of it.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl std::fmt::Debug for Out {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "exit {}\n--- stdout\n{}--- stderr\n{}", self.code, self.stdout, self.stderr)
    }
}

fn command(args: &[&str]) -> tokio::process::Command {
    let xdg = std::env::temp_dir().join(format!("hostside-drain-test-xdg-{}", std::process::id()));
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostside"));
    cmd.env("XDG_CONFIG_HOME", xdg.join("config")).env("XDG_STATE_HOME", xdg.join("state"));
    cmd.env_remove("HOSTSIDE_SOCK").env_remove("HOSTSIDE_CONTROL_SOCK");
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    cmd
}

async fn out(cmd: tokio::process::Command) -> Out {
    let mut cmd = cmd;
    let o = tokio::time::timeout(Duration::from_secs(60), cmd.spawn().unwrap().wait_with_output())
        .await
        .expect("hostside ended within a minute")
        .unwrap();
    Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// `hostside --sock SOCK ARGS`.
async fn hs(sock: &Path, args: &[&str]) -> Out {
    let mut all = vec!["--sock", sock.to_str().unwrap()];
    all.extend_from_slice(args);
    out(command(&all)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_turns_the_switch_on_and_off_and_clients_see_it() {
    let h = start_ctl().await;
    let o = hs(&h.csock(), &["drain", "--for", "2h", "--reason", "kernel upgrade"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("draining until 2") && o.stdout.contains("(kernel upgrade); 0 running"), "{o:?}");
    // A client's `status` shows it, with its reason and its time.
    let st = hs(&h.sock("assistant"), &["status"]).await;
    assert_eq!(st.code, 0, "{st:?}");
    let line = st.stdout.lines().find(|l| l.starts_with("draining")).unwrap_or_else(|| panic!("{st:?}"));
    assert!(line.contains("no new sandboxes until 2") && line.contains("kernel upgrade"), "{line}");
    // A create is refused, with the switch's word, and the hint says what to do.
    let c = hs(&h.sock("assistant"), &["new"]).await;
    assert_eq!(c.code, 1, "{c:?}");
    assert!(c.stderr.contains("broker_quota") && c.stderr.contains("cap: draining") && c.stderr.contains("until:"), "{c:?}");
    assert!(c.stderr.contains("kernel upgrade"), "the reason is shown to the client: {c:?}");
    assert!(c.stderr.contains("hostside: hint:") && c.stderr.contains("--wait"), "{c:?}");
    // --json: the answer as it came.
    let j = hs(&h.csock(), &["--json", "drain", "--for", "90s"]).await;
    let v: Value = serde_json::from_str(j.stdout.trim()).unwrap_or_else(|_| panic!("{j:?}"));
    assert_eq!((v["draining"].clone(), v["reason"].clone(), v["running"].clone()), (json!(true), Value::Null, json!(0)));
    // Off.
    let o = hs(&h.csock(), &["drain", "--off"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, "not draining; 0 running\n"), "{o:?}");
    let st = hs(&h.sock("assistant"), &["status"]).await;
    assert!(!st.stdout.lines().any(|l| l.starts_with("draining")), "{st:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_control_socket_comes_from_sock_or_its_own_variable_and_never_the_clients() {
    let h = start_ctl().await;
    // Neither: a usage error that says both, and where the path is, whatever HOSTSIDE_SOCK holds.
    let mut cmd = command(&["drain"]);
    cmd.env("HOSTSIDE_SOCK", h.sock("assistant"));
    let o = out(cmd).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("--sock") && o.stderr.contains("HOSTSIDE_CONTROL_SOCK") && o.stderr.contains("[control]"), "{o:?}");
    assert_eq!(h.ctl("GET", "/control/v1/drain", None).await.json()["draining"], false);
    // The variable.
    let mut cmd = command(&["drain", "--reason", "by the variable"]);
    cmd.env("HOSTSIDE_CONTROL_SOCK", h.csock());
    let o = out(cmd).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(h.ctl("GET", "/control/v1/drain", None).await.json()["reason"], "by the variable");
    // --sock wins over the variable.
    let mut cmd = command(&["--sock", h.csock().to_str().unwrap(), "drain", "--off"]);
    cmd.env("HOSTSIDE_CONTROL_SOCK", "/nonexistent/x.sock");
    assert_eq!(out(cmd).await.code, 0);
    // An ssh address is no control socket.
    let o = out(command(&["--sock", "ssh://op@example.com", "drain"])).await;
    assert_eq!(o.code, 2, "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socket_that_is_not_the_control_socket_is_said_so() {
    let h = start_ctl().await;
    // A client's socket, given by mistake.
    let o = hs(&h.sock("assistant"), &["drain"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("client's socket") && o.stderr.contains("not the control socket"), "{o:?}");
    // Nothing there.
    let gone = h.dir.join("nothing.sock");
    let o = hs(&gone, &["drain", "--off"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains(gone.to_str().unwrap()) && o.stderr.contains("broker is not running") && o.stderr.contains("no [control]"), "{o:?}");
    // A file that is no socket: refused, the same.
    let file = h.dir.join("plain");
    std::fs::write(&file, b"x").unwrap();
    let o = hs(&file, &["drain"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("no [control]"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_options_are_judged_before_anything_is_sent() {
    let h = start_ctl().await;
    for args in [
        vec!["drain", "--for", "0s"],
        vec!["drain", "--for", "25h"],
        vec!["drain", "--for", "1500ms"],
        vec!["drain", "--for", "soon"],
        vec!["drain", "--off", "--for", "1h"],
        vec!["drain", "--off", "--wait"],
        vec!["drain", "--off", "--reason", "x"],
    ] {
        let o = hs(&h.csock(), &args).await;
        assert_eq!(o.code, 2, "{args:?}: {o:?}");
    }
    // The broker's own refusals of a reason are shown, and exit 1.
    let o = hs(&h.csock(), &["drain", "--reason", &"x".repeat(201)]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("broker_bad_request") && o.stderr.contains("reason"), "{o:?}");
    assert_eq!(h.ctl("GET", "/control/v1/drain", None).await.json()["draining"], false);
    // `--for 24h` is the most, and 1s the least.
    assert_eq!(hs(&h.csock(), &["drain", "--for", "24h"]).await.code, 0);
    assert_eq!(hs(&h.csock(), &["drain", "--for", "1s"]).await.code, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_returns_when_nothing_runs_any_more_and_stops_nothing() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({})).await;
    let mut cmd = command(&["--sock", h.csock().to_str().unwrap(), "drain", "--wait", "--for", "1h"]);
    cmd.stdout(Stdio::piped());
    let child = cmd.spawn().unwrap();
    // It is on, and the sandbox is still running: the command is waiting for it.
    h.until("the switch to be on", |h| h.sql::<i64>("SELECT COUNT(*) FROM drain") == 1).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(h.status_of(&a), "running", "drain stops nothing");
    // The client stops it by itself: the command sees nothing runs.
    h.stop("assistant", &a).await;
    let o = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await.expect("drain --wait ended").unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[0].starts_with("draining until") && lines[0].ends_with("; 1 running"), "{stdout}");
    assert!(lines.iter().any(|l| l.starts_with("1 still running: ") && l.contains(&a) && l.contains("(assistant)")), "what still runs is named: {stdout}");
    assert_eq!(lines.last(), Some(&"nothing runs any more"), "{stdout}");
    // The switch is still on: --wait only waits.
    assert_eq!(h.ctl("GET", "/control/v1/drain", None).await.json()["draining"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_exits_non_zero_when_the_time_runs_out_first() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({})).await;
    // The broker keeps the end in whole seconds, so a drain may end up to a second early: with 1s
    // it can be over before its first answer.
    let o = hs(&h.csock(), &["drain", "--wait", "--for", "3s"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("the switch is off") && o.stderr.contains("with 1 still running") && o.stderr.contains("nothing was stopped"), "{o:?}");
    assert!(o.stdout.contains("1 still running"), "{o:?}");
    assert_eq!(h.status_of(&a), "running");
    // With nothing running, --wait is done at once.
    h.stop("assistant", &a).await;
    let o = hs(&h.csock(), &["drain", "--wait", "--for", "1h"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.ends_with("nothing runs any more\n"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_with_json_prints_the_answers_as_they_came() {
    let h = start_ctl().await;
    let o = hs(&h.csock(), &["--json", "drain", "--wait"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<Value> = o.stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 1, "{o:?}");
    assert_eq!((lines[0]["draining"].clone(), lines[0]["running"].clone()), (json!(true), json!(0)));
}

/// A broker whose runner does not answer its list: what runs is not known.
async fn with_a_runner_that_does_not_answer() -> (H, hostsided::Running, String) {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({})).await;
    let r = restart(&h, |s| s.replace(h.socket.to_str().unwrap(), "/nonexistent/runner.sock")).await;
    (h, r, a)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_count_that_is_not_known_is_said_so_and_never_a_number() {
    let (h, _r, _a) = with_a_runner_that_does_not_answer().await;
    let o = hs(&h.csock(), &["drain", "--reason", "kernel"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("cannot tell what runs") && !o.stdout.contains(" 0 running") && !o.stdout.contains("1 running"), "{o:?}");
    let o = hs(&h.csock(), &["--json", "drain"]).await;
    let v: Value = serde_json::from_str(o.stdout.lines().next().unwrap()).unwrap();
    assert_eq!((v["draining"].clone(), v["running"].clone()), (json!(true), Value::Null), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_keeps_waiting_through_an_unknown_count_and_exits_non_zero_at_the_time() {
    let (h, _r, a) = with_a_runner_that_does_not_answer().await;
    // The table has a running sandbox the runner would list; the count is unknown, never 0.
    let o = hs(&h.csock(), &["drain", "--wait", "--for", "3s"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert_eq!(o.stderr.matches("cannot tell what still runs").count(), 1, "said once: {o:?}");
    assert!(o.stderr.contains("the switch is off") && o.stderr.contains("not known") && o.stderr.contains("nothing was stopped"), "{o:?}");
    assert!(!o.stdout.contains("still running") && !o.stdout.contains(&a) && !o.stdout.contains("nothing runs any more"), "names nothing it does not know: {o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_exits_non_zero_when_the_switch_is_off_with_nothing_running() {
    let h = start_ctl().await;
    // Someone turns it off while --wait waits on a sandbox; it then stops: the host was open to boots between.
    let a = h.create("assistant", json!({})).await;
    let mut cmd = command(&["--sock", h.csock().to_str().unwrap(), "drain", "--wait", "--for", "1h"]);
    cmd.stdout(Stdio::piped());
    let child = cmd.spawn().unwrap();
    h.until("the switch to be on", |h| h.sql::<i64>("SELECT COUNT(*) FROM drain") == 1).await;
    h.ctl("DELETE", "/control/v1/drain", None).await;
    h.stop("assistant", &a).await;
    let o = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await.expect("drain --wait ended").unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("the switch is off"), "{stderr}");
}
