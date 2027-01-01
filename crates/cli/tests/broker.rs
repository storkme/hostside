//! `hostside` against the real broker, with the broker's own fake runner and
//! fake guest agent behind it (crates/broker/tests/common): no KVM. Each test
//! runs the built binary as a user would, on the client's socket.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use hostside_proto::proto::ty;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hostside")
}

thread_local! {
    static KEPT: std::cell::RefCell<Vec<tempfile::TempDir>> = const { std::cell::RefCell::new(Vec::new()) };
    static OWN: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Holds `dir` until the thread that asked ends, and removes it then, a failing test's too:
/// each test has a thread of its own. Its path.
fn keep(dir: tempfile::TempDir) -> PathBuf {
    let path = dir.path().to_path_buf();
    KEPT.with(|k| k.borrow_mut().push(dir));
    path
}

/// A configuration and a state directory of this test's own (HS-199): no test reads the caller's
/// capabilities file or writes the trusted-capabilities file of whoever runs them. They are the
/// thread's: a command run from a spawned task may get others, empty, so a test that writes a file
/// there runs its commands from its own thread.
fn own_dirs() -> PathBuf {
    OWN.with(|o| o.borrow_mut().get_or_insert_with(|| keep(tempfile::Builder::new().prefix("xdg-").tempdir().unwrap())).clone())
}

/// The program, with [`own_dirs`] as its XDG configuration and state.
fn hostside_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(bin());
    cmd.env("XDG_CONFIG_HOME", own_dirs().join("config")).env("XDG_STATE_HOME", own_dirs().join("state"));
    // A test that fails must not leave its child running (HS-114): one that serves (`forward`) never
    // ends by itself, and holds the output the test run is read by.
    cmd.kill_on_drop(true);
    cmd
}

/// `hostside --sock SOCK ARGS...`, with `input` on its stdin.
async fn hs_in(sock: &Path, args: &[&str], input: &[u8]) -> Out {
    let mut cmd = hostside_cmd();
    cmd.arg("--sock").arg(sock).args(args).env_remove("HOSTSIDE_SOCK");
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("hostside runs");
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(&input).await;
    });
    let o = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("hostside ended within a minute")
        .unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

async fn hs(sock: &Path, args: &[&str]) -> Out {
    hs_in(sock, args, b"").await
}

/// Seconds in `session ends in …`, as printed with `units::when`.
fn session_secs(stderr: &str) -> u64 {
    let duration = stderr
        .split("session ends in ")
        .nth(1)
        .and_then(|s| s.split("  ·  ").next())
        .unwrap_or_else(|| panic!("{stderr:?}"));
    let (mut n, mut total) = (0u64, 0u64);
    for c in duration.chars() {
        match c {
            '0'..='9' => n = n * 10 + u64::from(c as u8 - b'0'),
            'm' => { total += n * 60; n = 0; }
            's' => { total += n; n = 0; }
            _ => panic!("{duration:?} is not a printed duration"),
        }
    }
    assert_eq!(n, 0, "{duration:?}");
    total
}

fn program(h: &H, argv0: &str, p: Program) {
    h.fake.lock().unwrap().programs.insert(argv0.into(), p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sandboxes_commands_and_refusals() {
    let h = start().await;
    let sock = h.sock("assistant");

    let o = hs(&sock, &["status"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("client") && o.stdout.contains("assistant"), "{o:?}");

    let o = hs(&sock, &["new", "--task", "cli", "--profile", "deps-npm", "--keep", "--vcpus", "1", "--mem", "512M", "--timeout", "10m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    assert!(name.starts_with("assistant-"), "{o:?}");

    let o = hs(&sock, &["ls"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let row = o.stdout.lines().find(|l| l.starts_with(&name)).unwrap_or_else(|| panic!("{o:?}"));
    assert!(row.contains("running") && row.contains("512 MiB") && row.ends_with("cli"), "{o:?}");

    let o = hs(&sock, &["--json", "ls"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["sandboxes"][0]["name"], json!(name));

    let o = hs(&sock, &["show", &name]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("status") && o.stdout.contains("running") && o.stdout.contains("/work/sandbox"), "{o:?}");

    // A command: stdout and stderr where they belong, and its exit status.
    program(&h, "prog", Program::Instant { stderr: vec![b"to stderr\n".to_vec()], stdout: vec![b"to stdout\n".to_vec()], exit: 3 });
    let o = hs(&sock, &["run", &name, "--env", "A=1", "--", "prog", "arg"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (3, "to stdout\n", "to stderr\n"), "{o:?}");
    let exec = h.frames_to("exec");
    let last = exec.last().expect("an exec");
    assert_eq!(last.body["argv"], json!(["prog", "arg"]));
    assert_eq!(last.body["env"]["A"], json!("1"));

    // --json: the lines as they came, the same exit status.
    let o = hs(&sock, &["--json", "run", &name, "prog"]).await;
    assert_eq!(o.code, 3, "{o:?}");
    let lines: Vec<Value> = o.stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.last().unwrap()["exit_code"], json!(3), "{o:?}");

    // Past the stream's byte cap (4 KiB here): a warning and the command's exit.
    program(&h, "loud", Program::Instant { stderr: vec![], stdout: vec![vec![b'x'; 8192]], exit: 0 });
    let o = hs(&sock, &["run", &name, "loud"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    assert!(o.stderr.contains("output past the cap was not kept"), "{o:?}");

    // A command that reaches its timeout: said, and 124.
    program(&h, "forever", Program::Never);
    let o = hs(&sock, &["run", &name, "--timeout", "300ms", "forever"]).await;
    assert_eq!(o.code, 124, "{o:?}");
    assert!(o.stderr.contains("timeout"), "{o:?}");

    // Detached: its id; then the list, the one, its logs, a kill.
    let o = hs(&sock, &["run", &name, "--detach", "prog"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let id = o.stdout.trim().to_string();
    assert!(id.starts_with("c-"), "{o:?}");
    let o = hs(&sock, &["cmds", &name]).await;
    assert!(o.stdout.starts_with("ID") && o.stdout.contains(&id), "{o:?}");
    let o = hs(&sock, &["logs", &name, &id]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (3, "to stdout\n", "to stderr\n"), "{o:?}");
    h.fake.lock().unwrap().capped_next = true;
    let capped = hs(&sock, &["run", &name, "--detach", "prog"]).await;
    let capped_id = capped.stdout.trim();
    let capped_log = hs(&sock, &["logs", &name, capped_id]).await;
    assert_eq!(capped_log.code, 3, "{capped_log:?}");
    assert!(capped_log.stderr.contains("output past the cap was not kept"), "{capped_log:?}");
    let o = hs(&sock, &["cmds", &name, &id]).await;
    assert!(o.stdout.contains("exit code") && o.stdout.contains('3'), "{o:?}");
    let o = hs(&sock, &["run", &name, "--detach", "forever"]).await;
    let long = o.stdout.trim().to_string();
    let o = hs(&sock, &["kill", &name, &long, "--signal", "KILL"]).await;
    assert_eq!(o.code, 0, "{o:?}");

    // Profile (this client only narrows), extend.
    let o = hs(&sock, &["profile", &name, "deny-all"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("profile deny-all"), "{o:?}");
    let o = hs(&sock, &["profile", &name, "deps-npm"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_widen: "), "{o:?}");
    let o = hs(&sock, &["extend", &name, "1m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("session ends in"), "{o:?}");
    let o = hs(&sock, &["extend", &name]).await;
    assert_eq!(o.code, 0, "with no duration, the client's extend cap: {o:?}");

    // A refusal: its code and message on one line, exit 1; --json also prints the body.
    let o = hs(&sock, &["profile", &name, "no-such-profile"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.starts_with("hostside: broker_unknown_profile: ") && o.stderr.lines().count() == 1, "{o:?}");
    let o = hs(&sock, &["--json", "show", "sw-assistant-999"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["error"]["code"], json!("broker_not_found"));
    let o = hs(&sock, &["run", "sw-assistant-999", "prog"]).await;
    assert_eq!(o.code, 255, "a streaming command's own failure is 255: {o:?}");

    // Stop, rm, and gone.
    let o = hs(&sock, &["stop", &name]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with(&format!("{name} stopped")), "{o:?}");
    let o = hs(&sock, &["run", &name, "prog"]).await;
    assert!(o.code == 255 && o.stderr.contains("broker_not_running"), "{o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.contains("workspace"), "a kept sandbox shows its workspace: {o:?}");
    let o = hs(&sock, &["resume", &name]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running")), "{o:?}");
    let o = hs(&sock, &["rm", &name]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.code == 1 && o.stderr.contains("broker_not_found"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keeps_for_one_day_by_default_and_reports_both_effective_times() {
    let h = start().await;
    let sock = h.sock("assistant");

    let o = hs(&sock, &["new"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    assert!(name.starts_with("assistant-"), "{o:?}");
    assert_eq!(o.stdout, format!("{name}\n"), "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    assert!(o.stderr.lines().next().unwrap().contains("kept; workspace expires 1d after it stops"), "{o:?}");
    assert!(o.stderr.contains("session ends in "), "{o:?}");
    let o = hs(&sock, &["--json", "show", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["snapshot_expiry_ms"], json!(86_400_000), "{o:?}");
    let _ = hs(&sock, &["rm", &name]).await;

    // --json: the broker's answer as it came, the expiry in it; nothing added.
    let o = hs(&sock, &["--json", "new", "--task", "hint-json"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.is_empty(), "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert!(v["expires_at"].is_string(), "{o:?}");

    // The timeout is always reported alongside the keep behavior.
    let o = hs(&sock, &["new", "--task", "own-timeout", "--timeout", "10m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    assert!(o.stderr.contains("session ends in "), "{o:?}");
}

/// `new --killed-first` (HS-360) sends `"killed_first": true`, which reaches the runner's create;
/// without the flag nothing is sent, and the client's setting decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_killed_first_reaches_the_runner() {
    let h = start().await;
    h.sweep(0).await; // the broker's first read of its runner's health
    let sock = h.sock("assistant");
    let sent = |h: &H| -> Option<Value> {
        let req = h.reqs_to("POST", "/v1/vms").into_iter().last().unwrap();
        serde_json::from_slice::<Value>(&req.body).unwrap().get("killed_first").cloned()
    };
    let o = hs(&sock, &["new", "--no-keep", "--killed-first"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(sent(&h), Some(json!(true)));
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(sent(&h), None);
    // The client's setting on: every create is killed first, the flag or not.
    let h = start_with(|s| s.replace("[clients.assistant]\n", "[clients.assistant]\nkilled_first = true\n")).await;
    h.sweep(0).await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(sent(&h), Some(json!(true)), "the client's setting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_without_persistence_permission_is_a_throwaway() {
    let h = start_with(|s| s.replace("persistent_allowed = true\nmax_persistent = 2", "persistent_allowed = false\nmax_persistent = 0")).await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    assert!(o.stderr.contains("this client may not keep sandboxes, so it is not kept: deleted when it stops (an idle stop can come before the session ends)"));
    assert!(o.stderr.contains("session ends in "), "{o:?}");
    let name = o.stdout.trim();
    let show = hs(&sock, &["--json", "show", name]).await;
    let v: Value = serde_json::from_str(&show.stdout).unwrap_or_else(|e| panic!("{e}: {show:?}"));
    assert_eq!(v["persistent"], json!(false), "{show:?}");
    assert!(v["snapshot_expiry_ms"].is_null(), "{show:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_env_without_a_keep_default_is_a_throwaway_and_keep_is_refused() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--env", "CI=1"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("not kept (--env is refused on kept sandboxes): deleted when it stops"), "{o:?}");
    let name = o.stdout.trim();
    let show = hs(&sock, &["--json", "show", name]).await;
    let v: Value = serde_json::from_str(&show.stdout).unwrap_or_else(|e| panic!("{e}: {show:?}"));
    assert_eq!(v["persistent"], json!(false), "{show:?}");

    let o = hs(&sock, &["new", "--env", "CI=1", "--keep"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("env is refused on persistent sandboxes"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_persistent_cap_suggests_rm_or_no_keep() {
    let h = start().await;
    let sock = h.sock("assistant");
    for _ in 0..2 {
        let o = hs(&sock, &["new", "--keep"]).await;
        assert_eq!(o.code, 0, "{o:?}");
    }
    let o = hs(&sock, &["new"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    let error_at = o.stderr.find("broker_quota").expect("broker refusal");
    let hint_at = o.stderr.find("hostside: hint: hostside rm a kept sandbox, or retry with --no-keep").expect("persistent cap hint");
    assert!(o.stderr.contains("cap: persistent") && hint_at > error_at, "{o:?}");
    // With --json no hint is printed, this one included: the broker's body is printed as it came.
    let o = hs(&sock, &["--json", "new"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(!o.stderr.contains("hint:"), "{o:?}");
}

/// The hints: one line on stderr after the refusal's own, for the codes that have a next step
/// a person can take, and none with `--json`, where the broker's body is printed as it came.
/// The persistent cap's stays `new`'s own, as above.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn common_refusals_carry_a_hint_and_json_carries_none() {
    let h = start().await;
    let sock = h.sock("assistant");

    // A sandbox that is not there: the list names what this client has.
    let o = hs(&sock, &["show", "sw-assistant-999"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("broker_not_found"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: hostside ls lists this client's sandboxes"), "{o:?}");
    let o = hs(&sock, &["--json", "show", "sw-assistant-999"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(!o.stderr.contains("hint:"), "{o:?}");

    // A stopped kept sandbox: the refusal already names the step (`resume it first`); whether
    // it succeeds (a protected or held one's does not) is the next answer's to say. No hint.
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["run", &name, "prog"]).await;
    assert!(o.stderr.contains("broker_not_running") && o.stderr.contains("is stopped; resume it first"), "{o:?}");
    assert!(!o.stderr.contains("hint:"), "{o:?}");

    // A stopped sandbox that was not kept: another is started.
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    h.sql_exec("UPDATE sandboxes SET persistent = 0 WHERE name = ?1", [&name]);
    let o = hs(&sock, &["run", &name, "prog"]).await;
    assert!(o.stderr.contains("broker_not_running") && o.stderr.contains("was not kept"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: hostside new starts another sandbox"), "{o:?}");

    // A workspace with no room: the hint says only that deleting files frees room, which is
    // true for this throwaway sandbox as for any other.
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let local = h.dir.join("hint-local");
    std::fs::write(&local, b"one\n").unwrap();
    h.fake.lock().unwrap().disk_full = true;
    let o = hs(&sock, &["cp", local.to_str().unwrap(), &format!("{name}:/work/in.txt")]).await;
    h.fake.lock().unwrap().disk_full = false;
    assert!(o.stderr.contains("broker_disk_full"), "{o:?}");
    assert!(o.stderr.contains(
        "hostside: hint: deleting files in it frees room at once",
    ), "{o:?}");
    assert_eq!(hs(&sock, &["rm", &name]).await.code, 0);

    // A workspace that cannot be written, so a detached command cannot keep its log: attached.
    h.fake.lock().unwrap().work = "ro".into();
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    h.fake.lock().unwrap().work = "rw".into();
    let o = hs(&sock, &["run", &name, "--detach", "prog"]).await;
    assert!(o.stderr.contains("broker_workspace_unavailable"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: run the command attached (without --detach)"), "{o:?}");
    // The same code from an upload, whose message has no detached case in it: no hint.
    let o = hs(&sock, &["cp", local.to_str().unwrap(), &format!("{name}:/work/in.txt")]).await;
    assert!(o.stderr.contains("broker_workspace_unavailable"), "{o:?}");
    assert!(!o.stderr.contains("hint:"), "{o:?}");
    assert_eq!(hs(&sock, &["rm", &name]).await.code, 0);

    // A boot that failed on the host: again, then the operator.
    h.fake.lock().unwrap().boot_fail = true;
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert!(o.stderr.contains("broker_upstream") && o.stderr.contains("boot_failed"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: try again; if it refuses again, ask the host's operator"), "{o:?}");
}

/// The budget group's running places: the cap met, and the two waiting-room refusals that share
/// its cap. The cap met: what runs is listed and one of the client's is ended. A call already
/// waiting (or a wait that ran out): the hinted step is waiting, as the broker's own message
/// says, and a place frees when a sandbox of the budget ends — shown here by removing one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_running_cap_hints_at_the_list() {
    let h = start().await;
    let sock = h.sock("assistant");
    for _ in 0..3 {
        let o = hs(&sock, &["new", "--no-keep"]).await;
        assert_eq!(o.code, 0, "{o:?}");
    }
    let first = h.sql::<String>("SELECT name FROM sandboxes WHERE status = 'running' LIMIT 1");
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("broker_quota") && o.stderr.contains("cap: running"), "{o:?}");
    assert!(o.stderr.contains(
        "hostside: hint: the cap is the budget group's; hostside ls lists yours; a place frees when one ends",
    ), "{o:?}");
    let o = hs(&sock, &["--json", "new", "--no-keep"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(!o.stderr.contains("hint:"), "{o:?}");

    // A call already waiting for a running place: the next create is told to wait with them.
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let waiter_sock = sock.clone();
    let waiter = tokio::spawn(async move { hs(&waiter_sock, &["new", "--no-keep", "--wait", "30s"]).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while h.app.waiting_calls() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the waiter joined the queue");
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("other calls are waiting for one of this budget's running places"), "{o:?}");
    assert!(o.stderr.contains(
        "hostside: hint: give --wait DURATION (on new, resume and up) to wait with them; a place frees when a sandbox of the budget ends",
    ), "{o:?}");
    // A place frees (a sandbox of the budget is removed): the waiter boots and completes.
    h.fake.lock().unwrap().hold_create = None;
    assert_eq!(hs(&sock, &["rm", &first]).await.code, 0);
    let waiter = waiter.await.unwrap();
    assert_eq!(waiter.code, 0, "{waiter:?}");
    let booted = waiter.stdout.trim().to_string();
    assert!(!booted.is_empty(), "the waiter's sandbox: {booted}");

    // A wait that ran out: the same hint (the broker's message names the place, not a step).
    // The cap is still full, so a create that waits is queued and its deadline runs out.
    let waiter_sock = sock.clone();
    let out = tokio::spawn(async move { hs(&waiter_sock, &["new", "--no-keep", "--wait", "1s"]).await }).await.unwrap();
    assert_eq!(out.code, 1, "{out:?}");
    assert!(out.stderr.contains("waited 1 s and this budget still has no running place free"), "{out:?}");
    assert!(out.stderr.contains(
        "hostside: hint: give --wait DURATION (on new, resume and up) to wait with them; a place frees when a sandbox of the budget ends",
    ), "{out:?}");
}

/// The workspaces cap: a workspace is a sandbox (running or kept, each holds a disk) or an
/// environment; either is removed by its own command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_workspaces_cap_hints_at_rm() {
    let h = start_with(|s| s.replace("[clients.assistant]\n", "[clients.assistant]\nworkspaces_max = 1\n")).await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("broker_quota") && o.stderr.contains("cap: workspaces"), "{o:?}");
    assert!(o.stderr.contains(
        "hostside: hint: a workspace is a sandbox or an environment; hostside ls and hostside environment ls list yours; removing one frees a place",
    ), "{o:?}");
}

/// A sandbox whose guest the runner no longer has (`gone`), and one whose session ended on its
/// own while the table still has it running: each hint says only what is true whatever the
/// sandbox's state (kept, protected, held — the client cannot see them). For a gone one the
/// hint names `new` alone: `hostside rm` does remove a gone row that carries a guest id (the
/// runner's 404 is taken as done), but a row from before the runner has none and its delete is
/// refused, and the message cannot tell them apart. An ended session is recorded by a stop,
/// asked once more if the guest's halt is still running; what a stop then lets happen is the
/// next answer's to say, not the hint's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gone_sandbox_and_an_ended_session_hint_true_next_steps() {
    let h = start().await;
    let sock = h.sock("assistant");

    // Gone, as the sweep leaves a row whose guest the runner no longer has: the row says so and
    // the runner has no guest of that id any more.
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let gone = o.stdout.trim().to_string();
    let vm = h.vm_id(&gone);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sql_exec("UPDATE sandboxes SET status = 'gone' WHERE name = ?1", [&gone]);
    let o = hs(&sock, &["run", &gone, "prog"]).await;
    assert!(o.stderr.contains("broker_not_running") && o.stderr.contains("is gone"), "{o:?}");
    assert!(
        o.stderr.contains("hostside: hint: it cannot be brought back: hostside new starts another sandbox"),
        "{o:?}"
    );
    // The hinted step works: another sandbox starts.
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let other = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["rm", &other]).await.code, 0);
    // And the gone one (this one carries a guest id) leaves the list at an rm as well.
    assert_eq!(hs(&sock, &["rm", &gone]).await.code, 0);

    // A session that ended on its own (the guest reached `stopped` on the runner, say at its
    // deadline, while the row still says `running` and the sweep has not recorded the end):
    // the refusal, then the hinted step, accepted.
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopped".into();
    let o = hs(&sock, &["extend", &name, "1m"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("broker_not_running") && o.stderr.contains("'s session has ended"), "{o:?}");
    assert!(
        o.stderr.contains("hostside: hint: hostside stop BOX, once the guest's halt is done, records the end"),
        "{o:?}"
    );
    assert!(!o.stderr.contains("resume"), "the hint says nothing of a resume: {o:?}");
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);

    // The same message while the guest's halt is still running (`stopping`): the stop asked
    // now is refused, as the hint's "once the guest's halt is done" says; once it is done,
    // a stop records the end.
    let name2 = {
        let o = hs(&sock, &["new", "--keep"]).await;
        assert_eq!(o.code, 0, "{o:?}");
        o.stdout.trim().to_string()
    };
    let vm2 = h.vm_id(&name2);
    h.fake.lock().unwrap().vms.get_mut(&vm2).unwrap().state = "stopping".into();
    let o = hs(&sock, &["extend", &name2, "1m"]).await;
    assert!(o.stderr.contains("'s session has ended") && o.stderr.contains("once the guest's halt is done"), "{o:?}");
    let o = hs(&sock, &["stop", &name2]).await;
    assert!(o.stderr.contains("broker_internal"), "a stop mid-halt is refused: {o:?}");
    h.fake.lock().unwrap().vms.get_mut(&vm2).unwrap().state = "stopped".into();
    assert_eq!(hs(&sock, &["stop", &name2]).await.code, 0);
    assert_eq!(hs(&sock, &["rm", &name]).await.code, 0);
    assert_eq!(hs(&sock, &["rm", &name2]).await.code, 0);
}

/// A sandbox an operator holds: nothing from the client, ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sandbox_hints_at_the_operator() {
    let h = start_ctl().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let o = hs(&sock, &["resume", &name]).await;
    assert!(o.stderr.contains("broker_held"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: nothing to do from the client: ask the host's operator to release it"), "{o:?}");
}

/// A grant the host has none of: the menus are listed, the host's and the caller's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_the_host_lacks_hints_at_the_menus() {
    let h = start_with(|s| {
        format!(
            "{s}\n[clients.chatbot-a.scopes.repo]\nrepos = [\"example-org/example-repo\"]\n[clients.chatbot-a.grants.\"git.fetch\"]\nscope = \"repo\"\n[clients.chatbot-a.grants.\"git.push\"]\nscope = \"repo\"\n"
        )
    })
    .await;
    h.fake.lock().unwrap().fail_on = Some((
        "POST /v1/vms ".to_string(),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.push", "word": "unknown_capability"}}),
    ));
    let sock = h.sock("chatbot-a");
    let o = hs(&sock, &["new", "--no-keep", "--grant", "git.push"]).await;
    assert!(o.stderr.contains("broker_grant_refused") && o.stderr.contains("unknown_capability"), "{o:?}");
    assert!(o.stderr.contains("hostside: hint: hostside status lists the host's grants; hostside capabilities lists your file's"), "{o:?}");
}

/// `network`: whose session the counts are, then the names and the capabilities as columns;
/// `--json` the broker's JSON; a deleted sandbox's within its time; exit 1 for a refusal.
#[tokio::test]
async fn network_reads_the_sandboxs_counts() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--task", "net"]).await;
    let name = o.stdout.trim().to_string();
    {
        let vm = h.vm_id(&name);
        let mut f = h.fake.lock().unwrap();
        let names = json!({"registry.npmjs.org": {"granted": 41, "refused": {}}, "(others)": {"granted": 0, "refused": {"not_allowed": 12}}});
        f.names = names.clone();
        let vm = f.vms.get_mut(&vm).unwrap();
        vm.next_names = names;
        vm.next_caps = json!({"github.pr": {"granted": 2, "refused": {"too_large": 1}}});
    }
    let o = hs(&sock, &["network", &name]).await;
    assert_eq!(
        (o.code, o.stdout.as_str(), o.stderr.as_str()),
        (
            0,
            "NAME                GRANTED  REFUSED\n\
             (others)            0        not_allowed 12\n\
             registry.npmjs.org  41       -\n\n\
             CAPABILITY  GRANTED  REFUSED\n\
             github.pr   2        too_large 1\n\n\
             the running session, counted now: every count since it started, across any profile changes\n",
            ""
        ),
        "{o:?}"
    );
    let o = hs(&sock, &["--json", "network", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!((o.code, v["live"].as_bool(), v["names"]["registry.npmjs.org"]["granted"].as_u64()), (0, Some(true), Some(41)), "{o:?}");
    // Deleted: the last session's, within its time.
    let o = hs(&sock, &["rm", &name]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", format!("deleted {name}\n").as_str()), "{o:?}");
    let o = hs(&sock, &["network", &name]).await;
    assert!(o.code == 0 && o.stdout.starts_with("NAME") && o.stdout.ends_with("the last session: every count since it started, across any profile changes\n"), "{o:?}");
    let o = hs(&sock, &["network", "sw-assistant-404"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: "), "{o:?}");
}

/// `console`: the text to stdout, a line on stderr when its start is left out, `--tail`,
/// `--json`'s lines as they came, a deleted sandbox's within its time, and exit 1 for a
/// refusal and for a stream that broke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_reads_the_sandboxs_console() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--task", "con"]).await;
    let name = o.stdout.trim().to_string();
    let set = |bytes: &[u8], cut: bool| {
        let vm = h.vm_id(&name);
        let mut f = h.fake.lock().unwrap();
        let v = f.vms.get_mut(&vm).unwrap();
        v.console = bytes.to_vec();
        v.console_cut = cut;
    };
    set("[ 0.5] booted \u{e9}\nKernel panic - not syncing\n".as_bytes(), false);
    h.fake.lock().unwrap().console_piece = 5;
    let o = hs(&sock, &["console", &name]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "[ 0.5] booted \u{e9}\nKernel panic - not syncing\n", ""), "{o:?}");
    // A tail shorter than the console: its start is left out, and said so on stderr alone.
    let o = hs(&sock, &["console", &name, "--tail", "13"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, " not syncing\n"), "{o:?}");
    assert!(o.stderr.starts_with("the console's start is left out"), "{o:?}");
    // --json: the lines as they came, the last one the cut; nothing on stderr.
    let o = hs(&sock, &["--json", "console", &name, "--tail", "13"]).await;
    let lines: Vec<Value> = o.stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{o:?}");
    assert_eq!(lines.last().unwrap(), &json!({"cut": true}), "{o:?}");
    assert!(lines[..lines.len() - 1].iter().all(|l| l["stream"] == "console"), "{o:?}");
    // Deleted: still read, within its time.
    assert_eq!(hs(&sock, &["rm", &name]).await.code, 0);
    let o = hs(&sock, &["console", &name]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, "[ 0.5] booted \u{e9}\nKernel panic - not syncing\n"), "{o:?}");
    // The host dropped it early: refused, 1.
    h.fake.lock().unwrap().kept.clear();
    let o = hs(&sock, &["console", &name]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_logs_gone: "), "{o:?}");
    let o = hs(&sock, &["console", "sw-assistant-404"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: "), "{o:?}");
    // A stream that broke off: what came, then said, and 1.
    let o = hs(&sock, &["new", "--task", "con2"]).await;
    let other = o.stdout.trim().to_string();
    {
        let vm = h.vm_id(&other);
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().console = b"0123456789".to_vec();
        f.console_break = true;
    }
    let o = hs(&sock, &["console", &other]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("the console stream ended without its last line"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_hints_at_the_clients_timeout_default() {
    // This client's timeout_default_ms is 7m30s: the hint names it, not 5m.
    let h = start_with(|s| {
        s.replace(
            "timeout_max_ms = 2700000",
            "timeout_max_ms = 2700000\ntimeout_default_ms = 450000",
        )
    })
    .await;
    let sock = h.sock("assistant");

    let o = hs(&sock, &["new", "--task", "hint-default"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    assert!(o.stderr.contains("session ends in "), "{o:?}");
    assert!((440..=450).contains(&session_secs(&o.stderr)), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_stops_the_command_too() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, "forever", Program::Never);
    // Another command, running from before: not this run's, so not stopped.
    let o = hs(&sock, &["run", &name, "--detach", "forever", "older"]).await;
    let older = o.stdout.trim().to_string();
    assert!(older.starts_with("c-"), "{o:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["run", &name, "--", "forever", "this-run"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let id = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm].ws.cmds.iter().find(|(_, c)| c.argv.get(1).map(String::as_str) == Some("this-run")).map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(130), "{err}");
    assert!(err.contains("interrupted; sent SIGTERM to c-") && err.contains("and it ended"), "{err}");
    assert_eq!(err.lines().filter(|l| !l.is_empty()).count(), 1, "one line: {err}");
    let g = h.fake.lock().unwrap();
    let cmds = &g.vms[&vm].ws.cmds;
    assert!(cmds[&id].killed.is_some(), "this run's command was stopped: {err}");
    let older_killed = cmds.values().find(|c| c.argv.get(1).map(String::as_str) == Some("older")).and_then(|c| c.killed.clone());
    assert!(older_killed.is_none(), "the other command runs on: {older_killed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_before_the_answer_still_stops_the_command() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, "forever", Program::Never);
    // The guest is slow to say the command started: the answer's head is late, and Ctrl-C
    // comes before it, while the command already runs.
    h.fake.lock().unwrap().frame_delay.push(("exec".into(), 1500));
    let t0 = std::time::Instant::now();
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["run", &name, "--", "forever", "slow"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let id = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm].ws.cmds.iter().find(|(_, c)| c.argv.get(1).map(String::as_str) == Some("slow")).map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(130), "{err}");
    assert!(err.contains("interrupted; sent SIGTERM to c-") && err.contains("and it ended"), "{err}");
    assert!(h.fake.lock().unwrap().vms[&vm].ws.cmds[&id].killed.is_some(), "the command was stopped: {err}");
    assert!(t0.elapsed() >= Duration::from_millis(1500), "it waited for the late answer: {:?}", t0.elapsed());
}

/// A tiny Unix-socket HTTP/1.1 proxy in front of the real broker that strips one named response
/// header (simulating an older broker without `Broker-Command-Id`) and counts how many times it
/// stripped it.
fn strip_header_proxy(
    dir: &Path,
    upstream: PathBuf,
    header: &'static str,
) -> (PathBuf, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let path = dir.join(format!("strip-{header}.sock"));
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).expect("bind strip proxy");
    let stripped = Arc::new(AtomicUsize::new(0));
    let stripped_bg = stripped.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let upstream = upstream.clone();
            let stripped = stripped_bg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let upstream = upstream.clone();
                    let stripped = stripped.clone();
                    async move {
                        let up = tokio::net::UnixStream::connect(&upstream).await?;
                        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(up))
                            .await
                            .map_err(std::io::Error::other)?;
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        let mut resp = tx.send_request(req).await.map_err(std::io::Error::other)?;
                        if resp.headers_mut().remove(header).is_some() {
                            stripped.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok::<_, std::io::Error>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (path, stripped)
}

/// With `Broker-Command-Id`, Ctrl-C kills ONLY this run's command even when another command
/// started in the exact same request-to-head window (where the time-match fallback alone would
/// see two commands and stop neither).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_with_header_kills_only_its_own_concurrent_command() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, "forever", Program::Never);

    // Hold `exec`'s `started` frame briefly so a second command starts strictly between
    // hostside's POST and its response head.
    h.fake.lock().unwrap().frame_delay.push(("exec".into(), 400));
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["run", &name, "--", "forever", "this-run"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the broker has recorded `this-run` and handed `exec` to the agent, while
    // `started` is still delayed (so hostside has not received the response head yet).
    let this_id = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm]
                .ws
                .cmds
                .iter()
                .find(|(_, c)| c.argv.get(1).map(String::as_str) == Some("this-run"))
                .map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    // Start a second command right in the middle of `this-run`'s window. The delay stays set:
    // the fake agent reads it only after recording the command, so clearing it here could
    // undo it for `this-run` and let the test pass by the time match alone.
    let o = hs(&sock, &["run", &name, "--detach", "forever", "concurrent"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let other_id = o.stdout.trim().to_string();
    assert_ne!(this_id, other_id);

    // Wait for both commands' `started` frames so hostside has received its response head.
    loop {
        let started_count = {
            let g = h.fake.lock().unwrap();
            g.frames.iter().filter(|f| f.vm == vm && f.ty == "started").count()
        };
        if started_count >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(130), "{err}");
    assert!(
        err.contains(&format!("interrupted; sent SIGTERM to {this_id} in {name}, and it ended")),
        "{err}"
    );

    let g = h.fake.lock().unwrap();
    let cmds = &g.vms[&vm].ws.cmds;
    assert_eq!(cmds[&this_id].killed.as_deref(), Some("SIGTERM"), "this run's command was stopped: {err}");
    assert!(cmds[&other_id].killed.is_none(), "the concurrent command must keep running: {:?}", cmds[&other_id].killed);
}

// Accept a clock refusal only when the independent readings show a sufficiently large step.
fn clock_refusal(err: &str, start: (std::time::SystemTime, std::time::Instant), end: (std::time::SystemTime, std::time::Instant)) -> bool {
    if !err.contains("the clock moved") {
        return false;
    }
    let wall = match end.0.duration_since(start.0) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    let mono = end.1.duration_since(start.1).as_nanos() as i128;
    assert!((wall - mono).abs() > 5_000_000, "unexpected clock refusal: {err}");
    assert!(err.contains("so none was stopped: hostside cmds "), "{err}");
    true
}

/// Against a broker that does not send `Broker-Command-Id`, Ctrl-C falls back to matching
/// `started_at` in `GET …/commands` (stopping the one matching command, and refusing to guess
/// when another command started in the same window). The ambiguous pair runs in a sandbox of
/// its own, so the count is exactly the pair's: the fallback counts the commands of one
/// sandbox, and a command of the part above could otherwise join it — its stamp and the
/// window's start are wall-clock readings taken apart (HS-42), and a step of the clock in
/// between moves the stamp against the start, as a hosted CI run once showed (HS-246).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_without_header_falls_back_to_start_time() {
    use std::sync::atomic::Ordering;
    let h = start().await;
    let real_sock = h.sock("assistant");
    let (proxy_sock, stripped) = strip_header_proxy(&h.dir, real_sock.clone(), "broker-command-id");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, "forever", Program::Never);

    // Older running command: outside the window, must stay running.
    let o = hs(&real_sock, &["run", &name, "--detach", "forever", "older"]).await;
    let older_id = o.stdout.trim().to_string();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Single command through the header-stripping proxy: fallback kills it cleanly.
    let clock_start = (std::time::SystemTime::now(), std::time::Instant::now());
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&proxy_sock)
        .args(["run", &name, "--", "forever", "fallback-one"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let one_id = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm]
                .ws
                .cmds
                .iter()
                .find(|(_, c)| c.argv.get(1).map(String::as_str) == Some("fallback-one"))
                .map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await.unwrap().unwrap();
    let clock_end = (std::time::SystemTime::now(), std::time::Instant::now());
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(130), "{err}");
    let refused = clock_refusal(&err, clock_start, clock_end);
    if !refused {
        assert!(
            err.contains(&format!("interrupted; sent SIGTERM to {one_id} in {name}, and it ended")),
            "{err}"
        );
    }
    assert!(stripped.load(Ordering::SeqCst) >= 1, "proxy actually stripped Broker-Command-Id");
    {
        let g = h.fake.lock().unwrap();
        if refused {
            assert!(g.vms[&vm].ws.cmds[&one_id].killed.is_none());
        } else {
            assert_eq!(g.vms[&vm].ws.cmds[&one_id].killed.as_deref(), Some("SIGTERM"));
        }
        assert!(g.vms[&vm].ws.cmds[&older_id].killed.is_none());
    }

    // 2. Same concurrent-start scenario without the header: fallback sees 2 matches and stops
    // neither. In a sandbox of its own (HS-246, the test's doc above): only the pair can be
    // counted, whatever the wall clock does between the parts.
    h.fake.lock().unwrap().frame_delay.push(("exec".into(), 400));
    let name2 = h.create("assistant", json!({})).await;
    let vm2 = h.vm_id(&name2);
    let clock_start = (std::time::SystemTime::now(), std::time::Instant::now());
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&proxy_sock)
        .args(["run", &name2, "--", "forever", "fallback-ambig"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ambig_id = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm2]
                .ws
                .cmds
                .iter()
                .find(|(_, c)| c.argv.get(1).map(String::as_str) == Some("fallback-ambig"))
                .map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    // The delay stays set, as in the test above.
    let o = hs(&real_sock, &["run", &name2, "--detach", "forever", "fallback-peer"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let peer_id = o.stdout.trim().to_string();
    tokio::time::sleep(Duration::from_millis(500)).await;
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await.unwrap().unwrap();
    let clock_end = (std::time::SystemTime::now(), std::time::Instant::now());
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(130), "{err}");
    if !clock_refusal(&err, clock_start, clock_end) {
        assert!(err.contains("2 commands started at that moment, so none was stopped"), "{err}");
    }
    let g = h.fake.lock().unwrap();
    assert!(g.vms[&vm2].ws.cmds[&ambig_id].killed.is_none());
    assert!(g.vms[&vm2].ws.cmds[&peer_id].killed.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_in_and_out() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    let local = h.dir.join("local");
    std::fs::create_dir_all(local.join("tree/sub")).unwrap();
    std::fs::write(local.join("tree/a.txt"), b"alpha\n").unwrap();
    std::fs::write(local.join("tree/sub/b.txt"), b"beta\n").unwrap();
    std::fs::write(local.join("one.txt"), b"one\n").unwrap();
    let files = |h: &H| h.fake.lock().unwrap().vms[&vm].ws.files.clone();

    // A directory, into a directory.
    let o = hs(&sock, &["cp", local.join("tree").to_str().unwrap(), &format!("{name}:/work/sandbox/")]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let f = files(&h);
    assert_eq!(f.get("/work/sandbox/tree/a.txt").map(Vec::as_slice), Some(&b"alpha\n"[..]), "{f:?}");
    assert_eq!(f.get("/work/sandbox/tree/sub/b.txt").map(Vec::as_slice), Some(&b"beta\n"[..]), "{f:?}");
    assert_eq!((o.stdout.as_str(), o.stderr.as_str()), ("", format!("copied 2 files (11 B) to {name}:/work/sandbox/tree\n").as_str()), "{o:?}");
    // --json: the same copy says nothing.
    let o = hs(&sock, &["--json", "cp", local.join("tree").to_str().unwrap(), &format!("{name}:/work/sandbox/")]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    // A directory of one file, under a new name by a relative path.
    std::fs::create_dir_all(local.join("solo")).unwrap();
    std::fs::write(local.join("solo/x.txt"), b"x").unwrap();
    let o = hs(&sock, &["cp", local.join("solo").to_str().unwrap(), &format!("{name}:renamed")]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, format!("copied 1 file (1 B) to {name}:renamed\n").as_str()), "{o:?}");
    // A file under a new name, by a relative path.
    let o = hs(&sock, &["cp", local.join("one.txt").to_str().unwrap(), &format!("{name}:notes/renamed.txt")]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", format!("copied 1 file (4 B) to {name}:notes/renamed.txt\n").as_str()), "{o:?}");
    assert!(files(&h).contains_key("/work/sandbox/notes/renamed.txt"), "{:?}", files(&h).keys());
    // From stdin.
    let o = hs_in(&sock, &["cp", "-", &format!("{name}:/work/in.txt")], b"from stdin").await;
    assert_eq!((o.code, o.stderr.as_str()), (0, format!("copied 1 file (10 B) to {name}:/work/in.txt\n").as_str()), "{o:?}");
    assert_eq!(files(&h).get("/work/in.txt").map(Vec::as_slice), Some(&b"from stdin"[..]));

    // Out: to a file, into a directory, to stdout.
    let back = local.join("back.txt");
    let o = hs(&sock, &["cp", &format!("{name}:tree/a.txt"), back.to_str().unwrap()]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", format!("copied 1 file (6 B) to {}\n", back.display()).as_str()), "{o:?}");
    let o = hs(&sock, &["--json", "cp", &format!("{name}:tree/a.txt"), back.to_str().unwrap()]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    assert_eq!(std::fs::read(&back).unwrap(), b"alpha\n");
    let o = hs(&sock, &["cp", &format!("{name}:/work/sandbox/tree/sub/b.txt"), local.to_str().unwrap()]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(std::fs::read(local.join("b.txt")).unwrap(), b"beta\n");
    let o = hs(&sock, &["cp", &format!("{name}:/work/in.txt"), "-"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "from stdin", "copied 1 file (10 B) to stdout\n"), "to stdout: {o:?}");
    let o = hs(&sock, &["--json", "cp", &format!("{name}:/work/in.txt"), "-"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "from stdin", ""), "{o:?}");
    // A file that is not there: the broker's word, and no local file.
    let missing = local.join("missing.txt");
    let o = hs(&sock, &["cp", &format!("{name}:/work/nope.txt"), missing.to_str().unwrap()]).await;
    assert!(o.code == 1 && o.stderr.contains("broker_no_such_file"), "{o:?}");
    assert!(!missing.exists());
    let leftovers: Vec<_> = std::fs::read_dir(&local).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
    assert!(!leftovers.iter().any(|n| n.to_string_lossy().contains(".hostside-")), "{leftovers:?}");
}

/// A TCP service on the host's loopback that the fake guest's `connect` reaches:
/// it reads to EOF, then answers with what it read, upper-cased, and closes.
fn echo_service() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let _ = c.read_to_end(&mut got);
                let _ = c.write_all(&got.to_ascii_uppercase());
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_a_port_with_half_close() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let port = echo_service();
    let listen = h.dir.join("fwd.sock");
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["forward", &name, &port.to_string(), "--listen-unix", listen.to_str().unwrap()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if listen.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&listen).unwrap().permissions().mode() & 0o777, 0o600);
    for round in 0..2 {
        let l = listen.clone();
        let got = tokio::task::spawn_blocking(move || {
            // The socket's file is there from its bind, a moment before its listen: a connect between
            // the two is refused (HS-114), and is not a stream.
            let until = std::time::Instant::now() + Duration::from_secs(10);
            let mut s = loop {
                match std::os::unix::net::UnixStream::connect(&l) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && std::time::Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    r => break r.unwrap(),
                }
            };
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.write_all(format!("hello {round}").as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap(); // the service answers only once this travels
            let mut back = String::new();
            s.read_to_string(&mut back).unwrap();
            back
        })
        .await
        .unwrap();
        assert_eq!(got, format!("HELLO {round}"));
    }
    // SIGTERM: it stops, and its socket goes.
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) };
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert!(status.success(), "{status:?} {err}");
    assert!(!listen.exists(), "the listener's socket was removed");
    assert!(err.contains("stream 1: opened") && err.contains("stream 2: closed"), "{err}");
}

use tokio::io::AsyncReadExt as _;

const HELPER_BIN: &str = "/usr/local/bin/hostside-pty";

#[cfg(target_os = "linux")]
fn pty_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hostside-pty")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(target_os = "linux")]
async fn a_shell_through_the_broker() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    // The guest's helper is the fake's: it runs until killed and says nothing. This test plays
    // its part: it finds the helper's command, runs the real hostside-pty binary here on a socket
    // of its own, points the guest's path at it, and then says the ready line in the command's log.
    program(&h, HELPER_BIN, Program::Never);
    let shell = tokio::spawn({
        let sock = sock.clone();
        let name = name.clone();
        async move { hs_in(&sock, &["shell", &name, "--", "sh", "-c", "echo hi; read x; echo got:$x; exit 3"], b"hello\n").await }
    });
    let (id, argv) = loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[&vm].ws.cmds.iter().find(|(_, c)| c.argv.first().map(String::as_str) == Some(HELPER_BIN)).map(|(id, c)| (id.clone(), c.argv.clone()))
        };
        if let Some(f) = found {
            break f;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(argv[1], "--sock");
    let at = argv.iter().position(|a| a == "--sock").unwrap();
    let guest_path = argv[at + 1].clone();
    assert!(
        guest_path.starts_with("/work/") && !guest_path.starts_with("/work/.hostside/") && guest_path.ends_with(".sock"),
        "{guest_path}"
    );
    let host_dir: PathBuf = h.dir.join("helper");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::set_permissions(&host_dir, std::os::unix::fs::PermissionsExt::from_mode(0o1700)).unwrap();
    let host_path = host_dir.join("t.sock");
    let mut args = argv[1..].to_vec();
    args[at] = host_path.to_str().unwrap().to_string();
    let mut helper = std::process::Command::new(pty_bin()).args(&args).stdout(Stdio::piped()).spawn().unwrap();
    let mut out = helper.stdout.take().unwrap();
    let mut line = String::new();
    let mut b = [0u8; 1];
    while !line.ends_with('\n') {
        assert_eq!(out.read(&mut b).unwrap(), 1, "the helper ended before it was ready: {line:?}");
        line.push(b[0] as char);
    }
    let host_actual = PathBuf::from(
        line.trim_end_matches(['\r', '\n'])
            .strip_prefix("hostside-helper ready ")
            .unwrap_or_else(|| panic!("bad ready line: {line:?}")),
    );
    assert_ne!(host_actual, host_path, "helper placed the socket in a private subdirectory");
    let host_priv = host_actual.parent().unwrap();
    assert_eq!(host_priv.parent(), Some(host_dir.as_path()));
    assert!(host_priv.file_name().unwrap().to_str().unwrap().starts_with(".hostside-"));
    // Use a guest socket path inside a private subdir (different from --sock) to prove shell.rs
    // takes the path from the ready line rather than building it.
    let guest_actual = "/work/.hostside-test01/t.sock".to_string();
    assert_ne!(guest_actual, guest_path);
    {
        let mut g = h.fake.lock().unwrap();
        g.unix_targets.insert(guest_actual.clone(), host_actual);
        let c = g.vms.get_mut(&vm).unwrap().ws.cmds.get_mut(&id).unwrap();
        c.log.push((ty::STDOUT, format!("hostside-helper ready {guest_actual}\n").into_bytes()));
        c.wake.1.notify_all();
    }
    let o = tokio::time::timeout(Duration::from_secs(60), shell).await.unwrap().unwrap();
    assert_eq!(o.code, 3, "the shell's exit status: {o:?}");
    assert!(o.stdout.contains("hi") && o.stdout.contains("got:hello"), "{o:?}");
    assert_eq!(helper.wait().unwrap().code(), Some(3));
    // The helper's command carried the terminal's name and size.
    assert!(argv.windows(2).any(|w| w[0] == "--rows") && argv.windows(2).any(|w| w[0] == "--cols"), "{argv:?}");
}

/// The helper's command (/usr/local/bin/hostside-pty in the fake guest), once hostside has started it.
async fn helper_cmd(h: &H, vm: &str) -> String {
    loop {
        let found = {
            let g = h.fake.lock().unwrap();
            g.vms[vm].ws.cmds.iter().find(|(_, c)| c.argv.first().map(String::as_str) == Some(HELPER_BIN)).map(|(id, _)| id.clone())
        };
        if let Some(id) = found {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn killed(h: &H, vm: &str, id: &str) -> Option<String> {
    h.fake.lock().unwrap().vms[vm].ws.cmds[id].killed.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_whose_stream_fails_stops_its_helper() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, HELPER_BIN, Program::Never);
    let shell = tokio::spawn({
        let (sock, name) = (sock.clone(), name.clone());
        async move { hs(&sock, &["shell", &name]).await }
    });
    let id = helper_cmd(&h, &vm).await;
    {
        // Ready, but nothing listens where the stream goes: its open fails.
        let mut g = h.fake.lock().unwrap();
        let c = g.vms.get_mut(&vm).unwrap().ws.cmds.get_mut(&id).unwrap();
        c.log.push((ty::STDOUT, b"hostside-helper ready /work/.hostside-000000/nope.sock\n".to_vec()));
        c.wake.1.notify_all();
    }
    let o = tokio::time::timeout(Duration::from_secs(60), shell).await.unwrap().unwrap();
    assert_eq!(o.code, 255, "{o:?}");
    assert!(killed(&h, &vm, &id).is_some(), "the helper was stopped: {o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_stopped_while_it_starts_stops_its_helper() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    program(&h, HELPER_BIN, Program::Never); // never ready
    let mut child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["shell", &name])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let id = helper_cmd(&h, &vm).await;
    tokio::time::sleep(Duration::from_millis(300)).await; // waiting for the ready line now
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) };
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await.unwrap().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!(status.code(), Some(128 + libc::SIGTERM), "{err}");
    assert!(err.contains("before the session opened"), "{err}");
    assert!(killed(&h, &vm, &id).is_some(), "the helper was stopped: {err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_without_helper_says_so() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    program(
        &h,
        HELPER_BIN,
        Program::Instant {
            stderr: vec![b"hostside-agent: exec /usr/local/bin/hostside-pty: 2\n".to_vec()],
            stdout: vec![],
            exit: 127,
        },
    );
    let o = hs(&sock, &["shell", &name]).await;
    assert_eq!(o.code, 127, "{o:?}");
    assert_eq!(
        o.stderr,
        "hostside: this sandbox's image has no /usr/local/bin/hostside-pty: build the image again (image/build.sh)\n",
        "{o:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_socket_rule_and_usage() {
    let h = start().await;
    let sock = h.sock("assistant");
    // $HOSTSIDE_SOCK when there is no --sock.
    let o = hostside_cmd().arg("ls").env("HOSTSIDE_SOCK", &sock).output().await.unwrap();
    assert!(o.status.success(), "{o:?}");
    assert_eq!(String::from_utf8_lossy(&o.stdout), "no sandboxes\n");
    // Neither, and no socket at the conventional path: one line saying which to set.
    let o = hostside_cmd()
        .arg("ls")
        .env_remove("HOSTSIDE_SOCK")
        .env("USER", "hostside-test-nobody")
        .env("HOME", own_dirs())
        .output()
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    let path = if cfg!(target_os = "macos") { "/.hostside/api.sock" } else { "/run/hostside/hostside-test-nobody/api.sock" };
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("--sock") && err.contains("HOSTSIDE_SOCK") && err.contains(path), "{err}");
    // A socket nobody listens on.
    let o = hs(&h.dir.join("nobody.sock"), &["ls"]).await;
    assert!(o.code == 1 && o.stderr.contains("cannot connect"), "{o:?}");
    // Usage: 2, clap's wording, and the way to the help.
    let o = hs(&sock, &["frob"]).await;
    assert!(o.code == 2 && o.stderr.contains("unrecognized subcommand 'frob'") && o.stderr.contains("try '--help'"), "{o:?}");
    let o = hs(&sock, &["--help"]).await;
    assert!(o.code == 0 && o.stdout.contains("Usage: hostside"), "{o:?}");
    // What the hand-written parser accepted, clap still does: the last of a repeated option, an
    // option's value with a hyphen, and a `--` before the command word refused.
    let o = hs(&sock, &["--sock", "/nonexistent/a.sock", "ls"]).await;
    assert!(o.code == 1 && o.stderr.contains("/nonexistent/a.sock"), "the last --sock wins (hs gives the first): {o:?}");
    let o = hostside_cmd().args(["--sock", "/nonexistent/a.sock", "--sock"]).arg(&sock).arg("ls").env_remove("HOSTSIDE_SOCK").output().await.unwrap();
    assert!(o.status.success(), "the last --sock wins: {o:?}");
    let o = hs(&sock, &["--"]).await;
    assert!(o.code == 2 && o.stderr.contains("unexpected argument '--' found"), "{o:?}");
    let o = hs(&sock, &["new", "--git", "https://example.com/r", "--rev", "main", "--from", "sw-a-1"]).await;
    assert!(o.code == 2 && o.stderr.contains("--rev and --depth go with --git") && o.stderr.contains("Usage: hostside new"), "{o:?}");
    // A task outside the broker's rule is a usage error here, before anything is sent (the
    // broker would refuse it with exit 1): the rule on stderr, exit 2, and no sandbox made.
    let o = hs(&sock, &["new", "--task", "Not OK"]).await;
    assert!(o.code == 2 && o.stderr.contains("--task <TEXT>") && o.stderr.contains("^[a-z0-9-]{1,64}$") && o.stderr.contains("try '--help'"), "{o:?}");
    let o = hs(&sock, &["ls"]).await;
    assert_eq!(o.stdout, "no sandboxes\n", "{o:?}");
}

/// The help in both its forms, the schema, the completions and `ls -q`: none of them needs
/// a broker but the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn help_schema_completions_and_quiet_ls() {
    let h = start().await;
    let sock = h.sock("assistant");

    // Terse by default: one line says what hostside is, the last points at --eli5 and the
    // schema, and every command and flag is one line.
    let o = hs(&sock, &["--help"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("A client for hostsided's /v1 API"), "{o:?}");
    assert!(o.stdout.contains("`hostside CMD --eli5`") && o.stdout.contains("`hostside schema`"), "{o:?}");
    assert!(o.stdout.contains("  help") && o.stdout.contains(" Print this message"), "{}", o.stdout);
    assert!(!o.stdout.contains("Exit status"), "the long form stays behind --eli5: {o:?}");
    let o = hs(&sock, &["run", "-h"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Run a command in the sandbox") && o.stdout.contains("Usage: hostside run [OPTIONS] <BOX> <CMD>..."), "{o:?}");
    assert!(o.stdout.contains("      --json    ") && o.stdout.contains("--eli5"), "the globals on every command: {o:?}");
    assert!(o.stdout.lines().count() < 20, "terse: {o:?}");
    let o = hs(&sock, &["help", "run"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Run a command in the sandbox"), "{}", o.stdout);
    let o = hs(&sock, &["--version"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, concat!("hostside ", env!("CARGO_PKG_VERSION"), "\n")), "{o:?}");
    // The help of new says what a task is, and logs' says how it ends, in both forms.
    let o = hs(&sock, &["new", "--help"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("      --task <TEXT>") && l.contains("1 to 64 of a-z, 0-9 and -")), "{o:?}");
    let o = hs(&sock, &["new", "--eli5"]).await;
    assert!(o.stdout.contains("^[a-z0-9-]{1,64}$"), "{o:?}");
    for args in [vec!["logs", "--help"], vec!["logs", "--eli5"]] {
        let o = hs(&sock, &args).await;
        assert!(o.code == 0 && o.stdout.contains("exits with the command's status when it ends"), "{args:?}: {o:?}");
    }

    // --eli5: the long form, alone and beside --help, for the tool and for a command.
    let o = hs(&sock, &["run", "--eli5"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let run_long = o.stdout.clone();
    assert!(o.stdout.contains("Exit status: the command's own; 124") && o.stdout.contains("npm test"), "{o:?}");
    let o2 = hs(&sock, &["run", "--eli5", "--help"]).await;
    assert_eq!(o.stdout, o2.stdout, "--help beside it changes nothing");
    let o = hs(&sock, &["--eli5"]).await;
    assert!(o.code == 0 && o.stdout.contains("The socket is the identity") && o.stdout.contains("Exit status: 0 done"), "{o:?}");
    assert!(o.stdout.lines().any(|l| l.starts_with("  run ") && l.contains("Run a command in the sandbox")), "one line a command still: {o:?}");
    // Before the command word, and through `help`, it is the command's long help.
    for args in [vec!["--eli5", "run"], vec!["help", "run", "--eli5"], vec!["--eli5", "help", "run"]] {
        let o = hs(&sock, &args).await;
        assert!(o.code == 0 && o.stdout == run_long, "{args:?}: {o:?}");
    }
    let o = hs(&sock, &["help", "--eli5"]).await;
    assert!(o.code == 0 && o.stdout.contains("The socket is the identity"), "{o:?}");
    // A trailing command's own --eli5 is the command's.
    let o = hs(&sock, &["run", "sw-a-1", "ls", "--eli5"]).await;
    assert!(o.code == 255 && o.stderr.contains("broker_not_found") && o.stdout.is_empty(), "the run went out; no help printed: {o:?}");

    // A similar name is suggested, and it is still a usage error.
    let o = hs(&sock, &["sho"]).await;
    assert!(o.code == 2 && o.stderr.contains("'show'"), "{o:?}");
    let o = hs(&sock, &["cp", "a", "b"]).await;
    assert!(o.code == 2 && o.stderr.contains("one side must be BOX:PATH") && o.stderr.contains("Usage: hostside cp"), "{o:?}");

    // The schema: one JSON document, every command with its output and its exits, and every flag.
    let o = hs(&sock, &["schema"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let doc: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(doc["name"], json!("hostside"));
    assert!(doc["socket"]["rule"].as_array().is_some_and(|r| r.len() == 3), "{doc}");
    for c in ["ls", "show", "status", "new", "run", "cmds", "logs", "console", "kill", "cp", "profile", "grants", "renew", "extend", "resume", "protect", "unprotect", "stop",
              "rm", "environment", "forward", "shell", "schema", "completions", "help"] {
        let c = &doc["commands"][c];
        assert!(c["stdout"]["human"].is_string() && c["stdout"]["json"].is_string(), "{c}");
        assert!(c["exit_codes"].as_array().is_some_and(|e| e[0]["code"] == json!(0) || e[0]["code"].is_null()), "{c}");
        // The globals are on every command; the built-in `help` takes none.
        let socks = c["flags"].as_array().unwrap().iter().filter(|f| f["long"] == json!("sock")).count();
        assert_eq!(socks, if c == &doc["commands"]["help"] { 0 } else { 1 }, "{c}");
    }
    let run = &doc["commands"]["run"];
    // The command's own status is null, and the statuses are numbers, in one shape.
    assert_eq!(run["exit_codes"].as_array().unwrap().iter().map(|e| e["code"].clone()).collect::<Vec<_>>(),
               vec![Value::Null, json!(124), json!(127), json!(130), json!(255), json!(2), json!(1), json!(0)]);
    for (name, c) in doc["commands"].as_object().unwrap() {
        for e in c["exit_codes"].as_array().unwrap() {
            assert!(e["code"].is_null() || e["code"].is_u64(), "{name}: {e}");
        }
    }
    let new = &doc["commands"]["new"];
    let flag = |c: &Value, long: &str| c["flags"].as_array().unwrap().iter().find(|f| f["long"] == json!(long)).unwrap().clone();
    assert_eq!(flag(new, "hold")["repeated"], json!(true));
    assert!(doc["commands"]["renew"]["flags"].as_array().unwrap().iter().all(|f| f["long"] != json!("own")), "renew takes no file");
    assert_eq!(flag(new, "rev")["requires"], json!(["git"]));
    assert_eq!(flag(new, "grant")["conflicts"], json!(["grant-set", "no-grants"]));
    assert_eq!(flag(new, "grant")["repeated"], json!(true));
    assert_eq!(flag(new, "task")["default"], Value::Null, "a flag has no default");
    // --keep's default is the CLI's own, with its conditions (HS-136).
    assert!(flag(new, "keep")["default"].as_str().is_some_and(|d| d.starts_with("1d when")), "{}", flag(new, "keep"));
    assert_eq!(flag(&doc["commands"]["kill"], "signal")["default"], json!("TERM"));
    assert_eq!(flag(&doc["commands"]["ls"], "json")["conflicts"], json!(["quiet"]), "a conflict is on both sides");
    assert_eq!(doc["commands"]["completions"]["positionals"][0]["name"], json!("SHELL"));
    assert_eq!(doc["commands"]["completions"]["positionals"][0]["possible_values"], json!(["bash", "zsh", "fish", "elvish", "powershell"]));
    assert_eq!(run["positionals"][1]["trailing"], json!(true));
    assert_eq!(doc["commands"]["grants"]["groups"][0]["required"], json!(true));
    assert_eq!(doc["flags"].as_array().unwrap().iter().map(|f| f["long"].clone()).collect::<Vec<_>>(), vec![json!("version")]);

    // The completions: a script a shell loads.
    for (shell, first) in [("bash", "_hostside() {"), ("zsh", "#compdef hostside"), ("fish", "# Print an optspec"), ("elvish", "use builtin;"),
                           ("powershell", "using namespace System.Management.Automation")] {
        let o = hs(&sock, &["completions", shell]).await;
        assert!(o.code == 0 && o.stdout.trim_start().starts_with(first) && o.stdout.contains("forward") && o.stdout.contains("renew"), "{shell:?}: {o:?}");
    }
    let o = hs(&sock, &["completions", "tcsh"]).await;
    assert!(o.code == 2 && o.stderr.contains("possible values: bash, zsh, fish, elvish, powershell"), "{o:?}");

    // ls -q: the names alone, one per line.
    let o = hs(&sock, &["ls", "-q"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");
    let mut names = Vec::new();
    for _ in 0..2 {
        let o = hs(&sock, &["new", "--task", "q"]).await;
        assert_eq!(o.code, 0, "{o:?}");
        names.push(o.stdout.trim().to_string());
    }
    let o = hs(&sock, &["ls", "-q"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let mut listed: Vec<&str> = o.stdout.lines().collect();
    listed.sort();
    names.sort();
    assert_eq!(listed, names, "{o:?}");
    let o = hs(&sock, &["ls", "-q", "--json"]).await;
    assert!(o.code == 2 && o.stderr.contains("cannot be used with"), "{o:?}");
    for n in names {
        let o = hs(&sock, &["rm", &n]).await;
        assert_eq!(o.code, 0, "{o:?}");
    }
}

/// `protect` and `unprotect`: the one line that changed, `protected` in it, in `ls` and `show`,
/// the limit in `status`; a protected sandbox is refused its `rm`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protect_and_unprotect_read_as_one_line_and_show_in_the_listings() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep", "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["protect", &name]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_refused: "), "running: {o:?}");
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["protect", &name]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, format!("{name} stopped, profile deps-npm, protected\n").as_str()), "{o:?}");
    let o = hs(&sock, &["ls"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with(&name) && l.contains("protected")), "{o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.contains("yes (a persistent workspace), protected"), "{o:?}");
    let o = hs(&sock, &["status"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("protected") && l.contains("1 of 4")), "{o:?}");
    let o = hs(&sock, &["--json", "show", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["protected"], json!(true));
    let o = hs(&sock, &["rm", &name]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_protected: ") && o.stderr.contains("hostside unprotect"), "{o:?}");
    let o = hs(&sock, &["unprotect", &name]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, format!("{name} stopped, profile deps-npm\n").as_str()), "{o:?}");
    let o = hs(&sock, &["ls"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with(&name) && l.contains("yes")) && !o.stdout.contains("protected"), "{o:?}");
    let o = hs(&sock, &["rm", &name]).await;
    assert_eq!(o.code, 0, "{o:?}");
}

/// `hostside status` shows what each profile allows, one line each under `profiles`; `--json` is
/// the broker's answer as it came.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_shows_what_each_profile_allows() {
    let h = start_with(|c| {
        c.replacen("[clients.assistant]\n", "[profiles.slow]\nallow = [\"b.example.com\", \"a.example.com\"]\nopen_secs = 600\n[clients.assistant]\n", 1)
            .replace("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]", "profiles = [\"deps-npm\", \"slow\", \"open\"]")
            .replace("interval_secs = 0", "interval_secs = 3600")
    })
    .await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["status"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<&str> = o.stdout.lines().skip_while(|l| !l.starts_with("profiles")).take(4).collect();
    println!("{}", lines.join("\n"));
    assert_eq!(
        lines,
        [
            "profiles          deny-all  no network",
            "                  deps-npm  registry.npmjs.org (closes after 15m)",
            "                  open      every host (closes after 15m)",
            "                  slow      a.example.com, b.example.com (closes after 10m)",
        ]
    );
    let o = hs(&sock, &["--json", "status"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["profile_networks"]["slow"], json!({"allow": ["a.example.com", "b.example.com"], "open_secs": 600}));
}

/// `start`, with the assistant allowed `n` environments (`environments_max`).
async fn start_with_environments(n: u32) -> H {
    start_with(|c| c.replacen("max_persistent = 2\n", &format!("max_persistent = 2\nenvironments_max = {n}\n"), 1)).await
}

/// A stopped kept sandbox of the client's: what an environment is made from.
async fn stopped_kept(sock: &Path, task: &str) -> String {
    let o = hs(sock, &["new", "--task", task, "--keep", "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(sock, &["stop", &name]).await;
    assert_eq!(o.code, 0, "{o:?}");
    name
}

/// A line's words, one space apart: the columns' padding is not what is tested.
fn words(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Seconds since the epoch of `YYYY-MM-DDTHH:MM:SS[.fff]Z`.
fn utc_secs(t: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| t[r].parse::<i64>().unwrap_or_else(|_| panic!("{t:?}"));
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

/// The build number in `NAME  build N  made|replaced`.
fn saved_build(stdout: &str, name: &str, how: &str) -> u64 {
    stdout
        .strip_prefix(&format!("{name}  build "))
        .and_then(|r| r.strip_suffix(&format!("  {how}\n")))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{stdout:?} is not `{name}  build N  {how}`"))
}

/// `environment save`, `ls`, `show` and `rm`: the one line a save prints, the table, the lines
/// of `show`, `--json` as it came, and the `status` line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environment_save_ls_show_rm() {
    let h = start_with_environments(2).await;
    let sock = h.sock("assistant");

    let o = hs(&sock, &["environment", "ls"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, "no environments\n"), "{o:?}");
    let o = hs(&sock, &["status"]).await;
    assert!(o.stdout.lines().any(|l| words(l) == "environments 0 of 2"), "{o:?}");

    // A save: one line, made; the sandbox is gone.
    let box1 = stopped_kept(&sock, "env-a").await;
    let o = hs(&sock, &["environment", "save", "rust-base", &box1, "--profile", "deps-npm", "--mem", "512M", "--timeout", "10m", "--keep"]).await;
    // Proposal 0016, `R-106`: the one line on stderr says no capability is carried.
    assert_eq!(
        (o.code, o.stderr.as_str()),
        (0, "hostside: capabilities are not carried into a saved environment: a sandbox made from it gets what its start names (--grant NAME, a recipe's lists), or your client's default grant set\n"),
        "{o:?}"
    );
    let build1 = saved_build(&o.stdout, "rust-base", "made");
    let o = hs(&sock, &["ls", "-q"]).await;
    assert!(!o.stdout.lines().any(|l| l == box1), "the sandbox became the environment: {o:?}");

    let o = hs(&sock, &["environment", "ls"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let rows: Vec<String> = o.stdout.lines().map(words).collect();
    assert_eq!(rows.len(), 2, "{o:?}");
    assert_eq!(rows[0], "NAME BUILD DISK STALE BUILT FROM", "{o:?}");
    assert!(rows[1].starts_with(&format!("rust-base {build1} ")), "{o:?}");

    let o = hs(&sock, &["environment", "show", "rust-base"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<String> = o.stdout.lines().map(words).collect();
    for want in [
        "name rust-base".to_string(),
        format!("build {build1}"),
        format!("made from {box1}"),
        "default profile deps-npm".into(),
        "default memory 512 MiB".into(),
        "default kept yes".into(),
        "default timeout 10m".into(),
    ] {
        assert!(lines.contains(&want), "{want:?} in {o:?}");
    }

    // --json: the broker's own object, as it came.
    let o = hs(&sock, &["--json", "environment", "show", "rust-base"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!((v["name"].clone(), v["build"].clone(), v["made_from"].clone()), (json!("rust-base"), json!(build1), json!(box1)), "{o:?}");
    assert_eq!((v["sandbox"]["mem_mib"].clone(), v["sandbox"]["persistent"].clone()), (json!(512), json!(true)), "{o:?}");
    assert!(v["sandbox"].get("grants").is_none(), "a save writes no list: {o:?}");
    assert!(!lines.iter().any(|l| l.starts_with("default grants")), "no list, none shown: {lines:?}");
    let o = hs(&sock, &["--json", "environment", "ls"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["environments"][0]["name"], json!("rust-base"), "{o:?}");

    // The same name again replaces it: a new build, `replaced`, and `--json` has the object.
    let box2 = stopped_kept(&sock, "env-b").await;
    let o = hs(&sock, &["environment", "save", "rust-base", &box2]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let build2 = saved_build(&o.stdout, "rust-base", "replaced");
    assert!(build2 > build1, "{build1} then {build2}");
    let box3 = stopped_kept(&sock, "env-c").await;
    let o = hs(&sock, &["--json", "environment", "save", "second", &box3]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!((o.code, v["name"].clone(), v["made_from"].clone()), (0, json!("second"), json!(box3)), "{o:?}");
    let o = hs(&sock, &["status"]).await;
    assert!(o.stdout.lines().any(|l| words(l) == "environments 2 of 2"), "{o:?}");

    // rm: nothing printed; gone from the list and from show.
    for name in ["rust-base", "second"] {
        let o = hs(&sock, &["environment", "rm", name]).await;
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    }
    let o = hs(&sock, &["environment", "ls"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, "no environments\n"), "{o:?}");
    let o = hs(&sock, &["environment", "show", "rust-base"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: "), "{o:?}");
}

/// `new --environment`: a copy with the environment's defaults, named on its `show`; and
/// `--no-keep`, a `"persistent": false` that is not kept and has no expiry whatever the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_from_an_environment_and_no_keep_over_a_keeping_default() {
    let h = start_with_environments(2).await;
    let sock = h.sock("assistant");
    let src = stopped_kept(&sock, "env-src").await;
    // A default that keeps, with an expiry of two days.
    let o = hs(&sock, &["environment", "save", "keepy", &src, "--profile", "deps-npm", "--keep", "2d"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let build = saved_build(&o.stdout, "keepy", "made");

    // With no flag: kept, by the default, and it says which environment and build it copied.
    let o = hs(&sock, &["new", "--environment", "keepy"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let kept = o.stdout.trim().to_string();
    let o = hs(&sock, &["--json", "show", &kept]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!((v["persistent"].clone(), v["profile"].clone()), (json!(true), json!("deps-npm")), "{o:?}");
    assert_eq!(v["environment"], json!({"name": "keepy", "build": build}), "{o:?}");
    let o = hs(&sock, &["show", &kept]).await;
    assert!(o.stdout.lines().any(|l| words(l) == format!("environment keepy@{build}")), "{o:?}");
    let o = hs(&sock, &["stop", &kept]).await;
    assert_eq!(o.code, 0, "{o:?}");
    // The environment's two days, not the config's own clamp: the workspace's expiry is now + 2d.
    let o = hs(&sock, &["--json", "show", &kept]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    let at = utc_secs(v["snapshot"]["expires_at"].as_str().unwrap_or_else(|| panic!("{o:?}")));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!((at - (now + 2 * 86400)).abs() <= 60, "expires_at {at} is not now {now} + 2d: {o:?}");
    let o = hs(&sock, &["rm", &kept]).await;
    assert_eq!(o.code, 0, "{o:?}");

    // --no-keep: not kept, so nothing is left to expire; the environment is as it was.
    let o = hs(&sock, &["new", "--environment", "keepy", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let plain = o.stdout.trim().to_string();
    let o = hs(&sock, &["--json", "show", &plain]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["persistent"], json!(false), "{o:?}");
    assert_eq!(v["environment"], json!({"name": "keepy", "build": build}), "{o:?}");
    let o = hs(&sock, &["show", &plain]).await;
    assert!(o.stdout.lines().any(|l| words(l) == "kept no"), "{o:?}");
    let o = hs(&sock, &["stop", &plain]).await;
    assert!(o.code == 0 && !o.stdout.contains("workspace kept"), "no workspace, so no expiry: {o:?}");
    assert!(o.stdout.ends_with("; not kept: the host will delete it\n") && o.stdout.contains(", net in "), "{o:?}");

    // A duration on --keep overrides the environment's default.
    let o = hs(&sock, &["new", "--environment", "keepy", "--keep", "1d"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    // An environment that is not there.
    let o = hs(&sock, &["new", "--environment", "nosuch"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: "), "{o:?}");
}

/// A refusal of the environment commands is one line on stderr, `hostside: CODE: message`,
/// exit 1, whatever the code; `--json` adds the broker's body on stdout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environment_refusals_print_one_line() {
    let h = start_with_environments(1).await;
    let sock = h.sock("assistant");
    let one_line = |o: &Out, code: &str| {
        assert!(o.code == 1 && o.stdout.is_empty(), "{o:?}");
        assert!(o.stderr.starts_with(&format!("hostside: {code}: ")) && o.stderr.lines().count() == 1, "{code}: {o:?}");
    };

    // not_found: show and rm of a name that is not there.
    one_line(&hs(&sock, &["environment", "show", "nosuch"]).await, "broker_not_found");
    one_line(&hs(&sock, &["environment", "rm", "nosuch"]).await, "broker_not_found");

    // not_owner: a sandbox that is not there, and one that is another client's.
    one_line(&hs(&sock, &["environment", "save", "e1", "sw-assistant-999"]).await, "broker_not_owner");
    let theirs = stopped_kept(&h.sock("chatbot-a"), "theirs").await;
    one_line(&hs(&sock, &["environment", "save", "e1", &theirs]).await, "broker_not_owner");

    // A sandbox that still runs is refused, and still runs.
    let o = hs(&sock, &["new", "--task", "running", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let running = o.stdout.trim().to_string();
    one_line(&hs(&sock, &["environment", "save", "e1", &running]).await, "broker_refused");
    let o = hs(&sock, &["--json", "show", &running]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["status"], json!("running"), "{o:?}");
    let o = hs(&sock, &["stop", &running]).await;
    assert_eq!(o.code, 0, "{o:?}");

    // quota: the first fits the one environment this client may hold, the second does not.
    let first = stopped_kept(&sock, "first").await;
    let o = hs(&sock, &["environment", "save", "e1", &first]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["environment", "save", "e2", &running]).await;
    one_line(&o, "broker_quota");
    assert!(o.stderr.contains("cap: environments"), "{o:?}");
    // The refused sandbox is as it was: it still resumes.
    let o = hs(&sock, &["resume", &running]).await;
    assert_eq!(o.code, 0, "{o:?}");

    // --json: the one line stays on stderr, the broker's error body is on stdout as well.
    let o = hs(&sock, &["--json", "environment", "show", "nosuch"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: ") && o.stderr.lines().count() == 1, "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["error"]["code"], json!("broker_not_found"), "{o:?}");

    // A name off the rule never leaves hostside: a usage error, 2.
    let o = hs(&sock, &["environment", "show", "Rust_Base"]).await;
    assert!(o.code == 2 && o.stderr.contains("^[a-z0-9][a-z0-9-]{0,39}$"), "{o:?}");
}

/// A sandbox on a list of profiles: `new --profile` repeated, the listings joined by `+`, and
/// `profile BOX NAME...`.
#[tokio::test]
async fn profile_lists_are_sent_and_printed_joined() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep", "--profile", "docs", "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["ls"]).await;
    let row = o.stdout.lines().find(|l| l.starts_with(&name)).unwrap_or_else(|| panic!("{o:?}"));
    assert!(row.contains("deps-npm+docs"), "sorted and joined: {o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("profile") && l.ends_with("deps-npm+docs")), "{o:?}");
    // The same two, named in the other order: allowed, and printed joined.
    let o = hs(&sock, &["profile", &name, "docs", "deps-npm"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile deps-npm+docs, ")), "{o:?}");
    // One name: a list of one, shown as `profile` alone.
    let o = hs(&sock, &["profile", &name, "docs"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile docs, ")), "{o:?}");
    let o = hs(&sock, &["--json", "show", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["profile"], json!("docs"));
    // None is a usage error.
    let o = hs(&sock, &["profile", &name]).await;
    assert_eq!(o.code, 2, "{o:?}");
}

/// A list the broker refuses reaches the person as its own refusal: exit 1, nothing made.
#[tokio::test]
async fn a_list_the_broker_refuses_is_exit_1_with_its_line() {
    let h = start().await;
    let sock = h.sock("assistant");
    for args in [["new", "--profile", "docs", "--profile", "docs"], ["new", "--profile", "deny-all", "--profile", "docs"]] {
        let o = hs(&sock, &args).await;
        assert_eq!(o.code, 1, "{o:?}");
        assert!(o.stderr.starts_with("hostside: broker_bad_request: "), "{o:?}");
        assert_eq!(o.stdout, "");
    }
    assert_eq!(hs(&sock, &["ls"]).await.stdout, "no sandboxes\n");
}

/// No count is checked here: nine `--profile` are sent, and the broker's own line is the answer.
#[tokio::test]
async fn nine_profiles_are_sent_and_the_broker_refuses_them() {
    let h = start().await;
    let sock = h.sock("assistant");
    let mut args = vec!["new"];
    for _ in 0..9 {
        args.extend(["--profile", "docs"]);
    }
    let o = hs(&sock, &args).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.starts_with("hostside: broker_bad_request: ") && o.stderr.contains("names one to eight profiles"), "{o:?}");
    assert_eq!(hs(&sock, &["ls"]).await.stdout, "no sandboxes\n");
}

/// A trusted client that may name its own hosts: `new --allow` and `profile --allow` are sent as
/// `allow`, the listings carry them after the profiles, `show` has an `allow` line, `status`
/// says `own hosts  yes`; a `profile` change that drops some says which.
#[tokio::test]
async fn own_hosts_are_sent_printed_and_a_change_that_drops_them_says_so() {
    let h = start_with(|s| {
        let s = s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1);
        s.replacen("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]\n", "", 1)
    })
    .await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["status"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("own hosts") && l.ends_with("yes")), "{o:?}");
    let o = hs(&sock, &["new", "--keep", "--profile", "docs", "--allow", "api.example.com", "--allow", "B.example.com"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["ls"]).await;
    let row = o.stdout.lines().find(|l| l.starts_with(&name)).unwrap_or_else(|| panic!("{o:?}"));
    assert!(row.contains("docs+api.example.com+b.example.com"), "{o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("allow") && l.ends_with("api.example.com, b.example.com")), "{o:?}");
    assert!(o.stdout.lines().any(|l| l.starts_with("profile") && l.ends_with("docs+api.example.com+b.example.com")), "{o:?}");
    // `--allow` alone is deny-all and those hosts; the line shows the sandbox as it now is.
    let o = hs(&sock, &["profile", &name, "--allow", "c.example.com"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile deny-all+c.example.com, ")), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {name}: taken from its own hosts: api.example.com, b.example.com; --add-allow puts them back\n"), "{o:?}");
    // Another `--allow` takes away what it does not repeat, and says which.
    let o = hs(&sock, &["profile", &name, "--allow", "c.example.com", "--allow", "d.example.com"]).await;
    assert!(o.code == 0 && o.stderr.is_empty(), "{o:?}");
    let o = hs(&sock, &["profile", &name, "--allow", "D.example.com", "--allow", "e.example.com"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {name}: taken from its own hosts: c.example.com; --add-allow puts them back\n"), "{o:?}");
    // All of them repeated, in another case of letters: nothing was taken.
    let o = hs(&sock, &["profile", &name, "--allow", "D.EXAMPLE.COM", "--allow", "E.example.com"]).await;
    assert!(o.code == 0 && o.stderr.is_empty(), "{o:?}");
    // A refused change takes nothing, and says nothing of it.
    let o = hs(&sock, &["profile", &name, "--allow", "localhost"]).await;
    assert!(o.code == 1 && !o.stderr.contains("own hosts"), "{o:?}");
    // A change with no `--allow` takes them away, and says so on a second line on stderr.
    let o = hs(&sock, &["profile", &name, "docs"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile docs, ")), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {name}: taken from its own hosts: d.example.com, e.example.com; --add-allow puts them back\n"), "{o:?}");
    // With none to lose it says nothing.
    let o = hs(&sock, &["profile", &name, "deny-all"]).await;
    assert!(o.code == 0 && o.stderr.is_empty(), "{o:?}");
    // The broker's own refusal reaches the person: a bad entry, exit 1.
    let o = hs(&sock, &["profile", &name, "--allow", "localhost"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.starts_with("hostside: broker_bad_request: ") && o.stderr.contains("(no_dot)"), "{o:?}");
    // `profile BOX` with neither is a usage error.
    assert_eq!(hs(&sock, &["profile", &name]).await.code, 2);
}

/// A client whose profiles are written, or without the key, is refused by the broker, exit 1,
/// and `status` says which.
#[tokio::test]
async fn a_client_that_may_not_name_its_own_is_refused_and_status_says_so() {
    let h = start_with(|s| s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["status"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("own hosts") && l.ends_with("no (profiles written)")), "{o:?}");
    let o = hs(&sock, &["new", "--allow", "api.example.com"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.starts_with("hostside: broker_refused: ") && o.stderr.contains("written in its config"), "{o:?}");
    assert_eq!(hs(&sock, &["ls"]).await.stdout, "no sandboxes\n");
    let h = start().await;
    let o = hs(&h.sock("assistant"), &["status"]).await;
    assert!(o.stdout.lines().all(|l| !l.starts_with("own hosts")), "a client without the key: no line: {o:?}");
    let o = hs(&h.sock("assistant"), &["new", "--allow", "api.example.com"]).await;
    assert!(o.code == 1 && o.stderr.contains("only a trusted client"), "{o:?}");
}

/// `new`'s stdout is the name and a newline, and nothing else: its notes are on stderr (HS-167).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_prints_only_the_name_on_stdout() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--name", "chosen", "--task", "stdout-only", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.strip_suffix('\n').unwrap_or_else(|| panic!("the name ends the line: {o:?}"));
    assert!(name == "chosen" && !name.contains(char::is_whitespace), "{o:?}");
    assert!(o.stderr.contains("not kept") && o.stderr.contains(&format!("sandbox {name}  made")), "the notes are on stderr: {o:?}");
    let _ = hs(&sock, &["rm", name]).await;
}

/// A BOX that is not a sandbox name is a usage error before anything is sent (HS-167): the
/// socket here is nobody's, so a request would have failed with "cannot connect", and does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_box_that_is_not_a_name_is_refused_before_any_call() {
    let h = start().await;
    let nobody = h.dir.join("nobody.sock");
    // The control: a name that is one reaches for the socket, and fails there.
    let o = hs(&nobody, &["show", "sw-ok"]).await;
    assert!(o.code == 1 && o.stderr.contains("cannot connect"), "{o:?}");
    // A newline in it: one line on stderr, the escape shown, the rule and `hostside ls` named.
    let o = hs(&nobody, &["show", "sw\nx"]).await;
    assert!(o.code == 2 && !o.stderr.contains("cannot connect"), "{o:?}");
    assert!(o.stderr.contains(r"'sw\nx' is not a sandbox name") && o.stderr.contains("`hostside ls` lists them"), "{o:?}");
    assert_eq!(o.stderr.lines().next().map(|l| l.starts_with("error: ")), Some(true), "{o:?}");
    // The BOX side of cp is judged too, and a long one is shortened to 40 characters.
    let long = format!("{}!", "y".repeat(50));
    let o = hs(&nobody, &["cp", &format!("{long}:/x"), "./f"]).await;
    assert!(o.code == 2 && o.stderr.contains(&format!("'{}...' is not a sandbox name", "y".repeat(40))), "{o:?}");
    let o = hs(&nobody, &["new", "--from", "a\tb"]).await;
    assert!(o.code == 2 && o.stderr.contains(r"'a\tb' is not"), "{o:?}");
}

/// `start` is `resume`, an alias that the help and the schema name (HS-167).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_resumes_like_resume() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = stopped_kept(&sock, "start-alias").await;
    let o = hs(&sock, &["start", &name]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running")), "{o:?}");
    let o = hs(&sock, &["--json", "schema"]).await;
    let doc: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(doc["commands"]["resume"]["aliases"], json!(["start"]), "{o:?}");
    let o = hs(&sock, &["start", "--eli5"]).await;
    assert!(o.code == 0 && o.stdout.contains("Usage: hostside resume"), "--eli5 after the alias is resume's help: {o:?}");
}

/// `resume --timeout` (and `start --timeout`) gives the new session its length, and the sandbox
/// keeps it (HS-169). A bad duration is a usage error before any call; a running sandbox is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_takes_a_timeout_and_the_sandbox_keeps_it() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = stopped_kept(&sock, "resume-timeout").await;
    let o = hs(&sock, &["resume", &name, "--timeout", "soon"]).await;
    assert!(o.code == 2 && o.stderr.contains("\"soon\" is not a duration"), "{o:?}");
    let o = hs(&sock, &["--json", "resume", &name, "--timeout", "2m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["timeout_ms"], json!(120_000), "{o:?}");
    // Running: refused, as the API refuses it.
    let o = hs(&sock, &["resume", &name, "--timeout", "1m"]).await;
    assert!(o.code == 1 && o.stderr.contains("broker_not_running"), "{o:?}");
    // `start` is the same, and a later resume with none keeps the stored number.
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["--json", "start", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["timeout_ms"], json!(120_000), "{o:?}");
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["--json", "start", &name, "--timeout", "3m"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["timeout_ms"], json!(180_000), "{o:?}");
}

/// `logs --no-follow` prints what there is and exits 0 for a command that still runs (with
/// `--json` the last line is `{"running": true}`), works with `--tail`, and for an ended command
/// is `logs` as it was, its exit status included (HS-169). The command is held, not timed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_no_follow_ends_at_what_there_is() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = stopped_kept(&sock, "no-follow").await;
    assert_eq!(hs(&sock, &["resume", &name]).await.code, 0);
    program(&h, "held", Program::Held { stdout: b"hello\n".to_vec(), exit: 3 });
    let o = hs(&sock, &["run", &name, "--detach", "held"]).await;
    let id = o.stdout.trim().to_string();
    assert!(id.starts_with("c-"), "{o:?}");
    // `--detach` returns once the command has started: its output comes after that.
    h.until("the output is kept", |h| h.fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.get(&id).is_some_and(|c| c.bytes > 0))).await;
    // Running: its output so far, exit 0, nothing on stderr; the command runs on.
    let o = hs(&sock, &["logs", &name, &id, "--no-follow"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "hello\n", ""), "{o:?}");
    let o = hs(&sock, &["logs", &name, &id, "--no-follow", "--tail", "3"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "lo\n", ""), "{o:?}");
    let o = hs(&sock, &["--json", "logs", &name, &id, "--no-follow"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let ls: Vec<Value> = o.stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(ls, vec![json!({"stream": "stdout", "data": "hello\n"}), json!({"running": true})], "{o:?}");
    let o = hs(&sock, &["--json", "cmds", &name, &id]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["status"], json!("running"), "{o:?}");
    // Ended: `logs` as it is without the flag, the command's own exit status.
    h.fake.lock().unwrap().release = true;
    assert_eq!(hs(&sock, &["--json", "cmds", &name, &id]).await.code, 0);
    let o = hs(&sock, &["logs", &name, &id]).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, "hello\n"), "{o:?}");
    let o = hs(&sock, &["logs", &name, &id, "--no-follow"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (3, "hello\n", ""), "{o:?}");
    let o = hs(&sock, &["--json", "logs", &name, &id, "--no-follow"]).await;
    assert_eq!(o.code, 3, "{o:?}");
    assert!(o.stdout.lines().last().unwrap().contains("\"exit_code\":3"), "{o:?}");
}

/// `hostside notices` lists the client's unacked notices and never acks; `notices ack ID...`
/// does, and an unknown id is the broker's refusal (HS-169). A notice here is a detached
/// command's `done`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_list_without_acking_and_ack_by_id() {
    let h = start().await;
    let sock = h.sock("assistant");
    // None: nothing on stdout, exit 0.
    let o = hs(&sock, &["notices"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    let o = hs(&sock, &["--json", "notices"]).await;
    assert_eq!((o.code, serde_json::from_str::<Value>(&o.stdout).unwrap()), (0, json!({"notices": []})), "{o:?}");
    // Two commands end: two notices.
    let name = stopped_kept(&sock, "notices").await;
    assert_eq!(hs(&sock, &["resume", &name]).await.code, 0);
    program(&h, "prog", Program::detached());
    let mut ids = Vec::new();
    for _ in 0..2 {
        let o = hs(&sock, &["run", &name, "--detach", "prog"]).await;
        ids.push(o.stdout.trim().to_string());
    }
    h.until("both notices", |h| h.sql::<i64>("SELECT COUNT(*) FROM notices WHERE acked IS NULL") == 2).await;
    let o = hs(&sock, &["notices"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "a header and one line each: {o:?}");
    assert!(lines[0].starts_with("ID") && lines[0].contains("KIND") && lines[0].contains("SANDBOX"), "{o:?}");
    for (l, c) in lines[1..].iter().zip(&ids) {
        assert!(l.contains("done") && l.contains(&name) && l.contains("cmd_finished") && l.contains(&format!("cmd={c}")), "{l}");
    }
    // Listing again lists again: listing never acks.
    let again = hs(&sock, &["notices"]).await;
    // Without the WHEN column: it is a relative time to a tenth of a second while a notice is
    // young, so two listings a moment apart may differ there and nowhere else.
    let no_when = |t: &str| -> Vec<String> {
        t.lines()
            .map(|l| {
                let id = l.split_whitespace().next().unwrap_or("");
                let rest = l.find("KIND").or_else(|| l.find("done")).map_or(l, |i| &l[i..]);
                format!("{id} {rest}")
            })
            .collect()
    };
    assert_eq!(no_when(&again.stdout), no_when(&o.stdout), "{again:?}");
    assert_eq!(again.stdout.lines().count(), o.stdout.lines().count(), "{again:?}");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM notices WHERE acked IS NULL"), 2);
    // `--json`: the broker's object as it came, oldest first.
    let o = hs(&sock, &["--json", "notices"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    let got: Vec<i64> = v["notices"].as_array().unwrap().iter().map(|n| n["id"].as_i64().unwrap()).collect();
    assert_eq!(got.len(), 2);
    assert!(got[0] < got[1] && v["notices"][0]["action"] == "cmd_finished", "{o:?}");
    // With one there already, `--wait` returns at once with it (the wait is for when there is none).
    let o = hs(&sock, &["notices", "--wait", "100s"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stdout.lines().count(), 3, "{o:?}");
    // A wait past the most is a usage error naming it.
    let o = hs(&sock, &["notices", "--wait", "3m"]).await;
    assert!(o.code == 2 && o.stderr.contains("at most 2m"), "{o:?}");
    // Ack one: it is gone from the list, the other stays; nothing on stdout.
    let o = hs(&sock, &["notices", "ack", &got[0].to_string()]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    let o = hs(&sock, &["--json", "notices"]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["notices"].as_array().unwrap().iter().map(|n| n["id"].as_i64().unwrap()).collect::<Vec<_>>(), vec![got[1]]);
    // An unknown id is the broker's refusal, as any is shown; the notice listed is still there.
    let o = hs(&sock, &["notices", "ack", "999999"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_found: ") && o.stdout.is_empty(), "{o:?}");
    // Several at once; then none left.
    let o = hs(&sock, &["notices", "ack", &got[1].to_string(), &got[0].to_string()]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "an ack is idempotent: {o:?}");
    let o = hs(&sock, &["notices"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");
    // A wait that is ended by a notice that comes while it waits.
    let waiter = {
        let sock = sock.clone();
        tokio::spawn(async move { hs(&sock, &["notices", "--wait", "100s"]).await })
    };
    let o = hs(&sock, &["run", &name, "--detach", "prog"]).await;
    let c = o.stdout.trim().to_string();
    let o = waiter.await.unwrap();
    assert!(o.code == 0 && o.stdout.contains(&format!("cmd={c}")), "{o:?}");
}

/// Named network grants beside `profile`: `--add-allow` changes nothing and says what does, and a
/// profile change says which grants it withdrew and names `default`'s own hosts alone.
#[tokio::test]
async fn profile_on_a_sandbox_with_network_grants() {
    let h = start_with(|s| {
        let s = s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1);
        s.replacen("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]\n", "", 1)
    })
    .await;
    let sock = h.sock("assistant");
    let name = hs(&sock, &["new", "--keep", "--profile", "docs", "--allow", "a.example.com"]).await.stdout.trim().to_string();
    let o = hs(&sock, &["open", &name, "lookup", "--allow", "x.example.com", "--until", "withdrawn"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["profile", &name, "--add-allow", "c.example.com"]).await;
    assert!(o.code == 1 && o.stderr.contains("(lookup)") && o.stderr.contains("hostside open"), "{o:?}");
    let v: Value = serde_json::from_str(&hs(&sock, &["--json", "show", &name]).await.stdout).unwrap();
    assert_eq!((v["network"]["lookup"]["until"].clone(), v["allow"].clone()), (json!("withdrawn"), json!(["a.example.com", "x.example.com"])));
    let o = hs(&sock, &["profile", &name, "docs"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {name}: taken from its own hosts: a.example.com; --add-allow puts them back\nhostside: {name}: its network grants are withdrawn: lookup\n"));
}

/// HS-201: `profile --add-allow` keeps the sandbox's profiles and own hosts and adds to them.
#[tokio::test]
async fn add_allow_keeps_the_network_and_adds_to_it() {
    let h = start_with(|s| {
        let s = s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1);
        s.replacen("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]\n", "", 1)
    })
    .await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep", "--profile", "docs", "--profile", "deps-npm", "--allow", "a.example.com"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let network = || async {
        let o = hs(&sock, &["--json", "show", &name]).await;
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        (v["profiles"].clone(), v["allow"].clone())
    };

    let o = hs(&sock, &["profile", &name, "--add-allow", "c.example.com", "--add-allow", "*.b.example.com"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile deps-npm+docs+*.b.example.com+a.example.com+c.example.com, ")), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {name}: added to its own hosts: *.b.example.com, c.example.com\n"), "{o:?}");
    assert_eq!(network().await, (json!(["deps-npm", "docs"]), json!(["*.b.example.com", "a.example.com", "c.example.com"])));

    // There already, in any case of letters: no error, and it says so; a new one beside it is added.
    let o = hs(&sock, &["profile", &name, "--add-allow", "A.Example.COM", "--add-allow", "D.example.com", "--add-allow", "d.example.com"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        o.stderr,
        format!("hostside: {name}: added to its own hosts: d.example.com\nhostside: {name}: already among its own hosts: a.example.com\n"),
        "{o:?}"
    );
    let now = (json!(["deps-npm", "docs"]), json!(["*.b.example.com", "a.example.com", "c.example.com", "d.example.com"]));
    assert_eq!(network().await, now);

    // The same checks as `--allow`, by the broker; nothing changes.
    for bad in ["localhost", "e.example.com:443"] {
        let o = hs(&sock, &["profile", &name, "--add-allow", bad]).await;
        assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_bad_request: ") && !o.stderr.contains("added"), "{o:?}");
    }
    // Beside a PROFILE or `--allow` it is a usage error, and nothing changes.
    for more in [&["docs"][..], &["--allow", "e.example.com"]] {
        let mut args = vec!["profile", &name, "--add-allow", "e.example.com"];
        args.extend(more);
        let o = hs(&sock, &args).await;
        assert!(o.code == 2 && o.stderr.contains("--add-allow <HOST>' cannot be used with") && o.stdout.is_empty(), "{o:?}");
    }
    assert_eq!(network().await, now);

    // On deny-all with no hosts of its own, only the added one is opened.
    assert_eq!(hs(&sock, &["profile", &name, "deny-all"]).await.code, 0);
    let o = hs(&sock, &["profile", &name, "--add-allow", "e.example.com"]).await;
    assert!(o.code == 0 && o.stdout.starts_with(&format!("{name} running, profile deny-all+e.example.com, ")), "{o:?}");

    // A stopped sandbox is refused as `profile` refuses it, and nothing is said of the hosts.
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["profile", &name, "--add-allow", "f.example.com"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_not_running: ") && !o.stderr.contains("own hosts"), "{o:?}");
}

/// HS-201: adding is judged as `--allow` is: a client whose rule only narrows may not.
#[tokio::test]
async fn add_allow_does_not_get_round_the_rule() {
    let h = start_with(|s| {
        let s = s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\nwiden = \"tighten-only\"\n", 1);
        s.replacen("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]\n", "", 1)
    })
    .await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--profile", "deny-all"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["profile", &name, "--add-allow", "a.example.com"]).await;
    assert!(o.code == 1 && o.stderr.starts_with("hostside: broker_widen: ") && !o.stderr.contains("added"), "{o:?}");
}

/// The usage lines of `profile` and `grants` name the sandbox first, as the commands take it (HS-163).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_and_grants_usage_names_the_sandbox_first() {
    let h = start().await;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["profile", "--help"]).await;
    assert!(o.stdout.contains("Usage: hostside profile [OPTIONS] <BOX> <PROFILE|--allow <HOST>|--add-allow <HOST>>"), "{o:?}");
    let o = hs(&sock, &["grants", "--help"]).await;
    assert!(o.stdout.contains("Usage: hostside grants [OPTIONS] <BOX> <--grant <NAME>|--grant-set <NAME>|--no-grants|--add <NAME>|--remove <NAME>>"), "{o:?}");
    // The usage error of a missing group prints the same line.
    let o = hs(&sock, &["grants", "sw-x"]).await;
    assert!(o.code == 2 && o.stderr.contains("Usage: hostside grants [OPTIONS] <BOX>"), "{o:?}");
}

/// `notices --box NAME` keeps the rows of that sandbox; `--wait` waits for one of its own while
/// the notices of another are held, and the answer of `--json` is the same object with those rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_box_lists_one_sandboxs_rows() {
    let h = start().await;
    let sock = h.sock("assistant");
    let a = h.create("assistant", json!({})).await;
    let b = h.create("assistant", json!({})).await;
    program(&h, "prog", Program::detached());
    let id_a = hs(&sock, &["run", &a, "--detach", "prog"]).await.stdout.trim().to_string();
    h.until("a's notice", |h| h.sql::<i64>("SELECT COUNT(*) FROM notices WHERE acked IS NULL") == 1).await;
    // Only a's rows; a name that has none prints nothing, as an empty list does.
    let o = hs(&sock, &["notices", "--box", &a]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stdout.lines().count(), 2, "a header and one row: {o:?}");
    assert!(o.stdout.contains(&a) && o.stdout.contains(&format!("cmd={id_a}")), "{o:?}");
    let o = hs(&sock, &["notices", "--box", &b]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{o:?}");
    let o = hs(&sock, &["--json", "notices", "--box", &b]).await;
    assert_eq!((o.code, serde_json::from_str::<Value>(&o.stdout).unwrap()), (0, json!({"notices": []})), "{o:?}");
    let o = hs(&sock, &["--json", "notices", "--box", &a]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!((v["notices"].as_array().unwrap().len(), v["notices"][0]["sandbox"].clone()), (1, json!(a)), "{o:?}");
    // Not a sandbox name: a usage error, before any call.
    let o = hs(&sock, &["notices", "--box", "no/such"]).await;
    assert!(o.code == 2 && o.stderr.contains("is not a sandbox name"), "{o:?}");
    // `--wait` for b, with a's notice held: it ends when its time is out, with nothing...
    let t = std::time::Instant::now();
    let o = hs(&sock, &["notices", "--box", &b, "--wait", "2s"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");
    assert!(t.elapsed() >= Duration::from_millis(1900) && t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    // ...and with b's own, as soon as it comes.
    let waiter = {
        let (sock, b) = (sock.clone(), b.clone());
        tokio::spawn(async move { hs(&sock, &["notices", "--box", &b, "--wait", "100s"]).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let id_b = hs(&sock, &["run", &b, "--detach", "prog"]).await.stdout.trim().to_string();
    let o = waiter.await.unwrap();
    assert!(o.code == 0 && o.stdout.contains(&format!("cmd={id_b}")) && !o.stdout.contains(&format!("cmd={id_a}")), "{o:?}");
    // `--wait` with none of the sandbox's own held and a notice already there: at once.
    let o = hs(&sock, &["notices", "--box", &a, "--wait", "100s"]).await;
    assert!(o.code == 0 && o.stdout.contains(&format!("cmd={id_a}")), "{o:?}");
    // `ack` has no `--box`.
    let o = hs(&sock, &["notices", "ack", "1", "--box", &a]).await;
    assert_eq!(o.code, 2, "{o:?}");
}

/// A held command that ends with `exit` while the sandbox's refused connections go from `before`
/// to `after`: what `hostside RUN_ARGS...` prints. The command prints `hello`.
async fn run_while_refused(before: u64, after: u64, exit: i64, global: &[&str], detach: bool) -> (Out, String) {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let names = |n: u64| json!({"pypi.org": {"granted": 1, "refused": if n == 0 { json!({}) } else { json!({"not_allowed": n}) }}});
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&name)).unwrap().next_names = names(before);
    program(&h, "held", Program::Held { stdout: b"hello\n".to_vec(), exit });
    let mut args: Vec<String> = global.iter().map(|s| s.to_string()).collect();
    args.extend(["run".to_string(), name.clone()]);
    if detach {
        args.push("--detach".into());
    }
    args.push("held".into());
    let execs = h.frames_to("exec").len();
    let runner = {
        let sock = sock.clone();
        tokio::spawn(async move {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            hs(&sock, &a).await
        })
    };
    h.until("the command", |h| h.frames_to("exec").len() > execs).await;
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&name)).unwrap().next_names = names(after);
    h.fake.lock().unwrap().release = true;
    (runner.await.unwrap(), name)
}

/// A program the sandbox does not have: the agent's line stays, and when it is all the command
/// printed and its number is 2, `run` adds one line. Nothing else is taken for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_program_is_said_to_be_missing() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let agent = "hostside-agent: exec nosuch: 2\n";
    program(&h, "nosuch", Program::Instant { stderr: vec![agent.as_bytes().to_vec()], stdout: vec![], exit: 127 });
    let o = hs(&sock, &["run", &name, "nosuch"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (127, ""), "{o:?}");
    assert_eq!(o.stderr, format!("{agent}hostside: nosuch was not found in the sandbox\n"), "{o:?}");
    // `logs` reads the same command as any other: the agent's line, nothing added.
    let id = hs(&sock, &["cmds", &name]).await.stdout.lines().nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    let o = hs(&sock, &["logs", &name, &id]).await;
    assert_eq!((o.code, o.stderr.as_str()), (127, agent), "{o:?}");
    // --json: the stream as it came, nothing added.
    let o = hs(&sock, &["--json", "run", &name, "nosuch"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (127, ""), "{o:?}");

    // Any other number: nothing added.
    program(&h, "denied", Program::Instant { stderr: vec![b"hostside-agent: exec denied: 13\n".to_vec()], stdout: vec![], exit: 127 });
    let o = hs(&sock, &["run", &name, "denied"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (127, "hostside-agent: exec denied: 13\n"), "{o:?}");

    // A program that prints the line itself: another exit status, other output with it, the
    // line for another program's name, or the line without its newline.
    // (program, what it prints on stderr, on stdout, its exit status)
    let cases: [(&str, &[&str], &[&str], i64); 5] = [
        ("lookalike1", &["hostside-agent: exec lookalike1: 2\n"], &[], 1),
        ("lookalike2", &["hostside-agent: exec lookalike2: 2\n"], &["out\n"], 127),
        ("lookalike3", &["before\n", "hostside-agent: exec lookalike3: 2\n"], &[], 127),
        ("lookalike4", &["hostside-agent: exec other: 2\n"], &[], 127),
        ("lookalike5", &["hostside-agent: exec lookalike5: 2"], &[], 127),
    ];
    for (prog, stderr, stdout, exit) in cases {
        let said = stderr.concat();
        let bytes = |l: &[&str]| l.iter().map(|x| x.as_bytes().to_vec()).collect::<Vec<_>>();
        program(&h, prog, Program::Instant { stderr: bytes(stderr), stdout: bytes(stdout), exit });
        let o = hs(&sock, &["run", &name, prog]).await;
        assert_eq!((o.code, o.stderr.as_str()), (exit as i32, said.as_str()), "{prog}: {o:?}");
    }
}

/// `run --detach`: stdout is the id and nothing else; one line on stderr says how to follow it,
/// said as the refused-connections line is: not with `--json`, and whether or not stderr is a
/// terminal (these runs are pipes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_run_says_how_to_follow_it() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    program(&h, "prog", Program::detached());
    let o = hs(&sock, &["run", &name, "--detach", "prog"]).await;
    let id = o.stdout.trim().to_string();
    assert!(id.starts_with("c-") && o.stdout == format!("{id}\n"), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {id} runs detached; follow it with: hostside logs {name} {id}\n"), "{o:?}");
    let o = hs(&sock, &["--json", "run", &name, "--detach", "prog"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{o:?}");
    assert!(serde_json::from_str::<Value>(&o.stdout).is_ok_and(|v| v["id"].is_string()), "{o:?}");
}

/// `logs BOX` with no id reads the sandbox's newest command, as if its id were given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_with_no_id_reads_the_newest_command() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    // None yet.
    let o = hs(&sock, &["logs", &name]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (255, "", format!("hostside: {name} has run no command\n").as_str()), "{o:?}");
    program(&h, "first", Program::Instant { stderr: vec![], stdout: vec![b"one\n".to_vec()], exit: 0 });
    program(&h, "second", Program::Instant { stderr: vec![b"two\n".to_vec()], stdout: vec![b"2\n".to_vec()], exit: 3 });
    hs(&sock, &["run", &name, "first"]).await;
    let o = hs(&sock, &["run", &name, "second"]).await;
    assert_eq!(o.code, 3, "{o:?}");
    let list = hs(&sock, &["cmds", &name]).await;
    let newest = list.stdout.lines().nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    // The newest one's output and exit status, and the id on stderr first.
    let o = hs(&sock, &["logs", &name]).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, "2\n"), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: the newest command is {newest}\ntwo\n"), "{o:?}");
    // The same as with its id given, --tail and --no-follow included.
    let given = hs(&sock, &["logs", &name, &newest, "--no-follow", "--tail", "1"]).await;
    let none = hs(&sock, &["logs", &name, "--no-follow", "--tail", "1"]).await;
    assert_eq!((none.code, none.stdout.as_str()), (given.code, given.stdout.as_str()), "{none:?} {given:?}");
    assert!(none.stderr.starts_with(&format!("hostside: the newest command is {newest}\n")), "{none:?}");
}

/// A failed attached `run` that met the wall says so, once, on stderr; nothing else does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_run_says_how_many_connections_were_refused() {
    let (o, name) = run_while_refused(2, 5, 3, &[], false).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, "hello\n"), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: 3 connections were refused while this ran; hostside network {name} lists them\n"), "{o:?}");
    // One: singular.
    let (o, name) = run_while_refused(0, 1, 1, &[], false).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert_eq!(o.stderr, format!("hostside: 1 connection was refused while this ran; hostside network {name} lists them\n"), "{o:?}");
    // Refusals from before the run are not this run's.
    let (o, _) = run_while_refused(4, 4, 3, &[], false).await;
    assert_eq!((o.code, o.stderr.as_str()), (3, ""), "{o:?}");
    // The command succeeded: no hint, whatever was refused.
    let (o, _) = run_while_refused(0, 9, 0, &[], false).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "hello\n", ""), "{o:?}");
    // --json: the stream as it came, nothing added.
    let (o, _) = run_while_refused(0, 9, 3, &["--json"], false).await;
    assert_eq!((o.code, o.stderr.as_str()), (3, ""), "{o:?}");
    assert!(o.stdout.lines().all(|l| serde_json::from_str::<Value>(l).is_ok()), "{o:?}");
    // Detached: the command's own status is not this call's.
    let (o, _) = run_while_refused(0, 9, 3, &[], true).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.starts_with("hostside: c-") && o.stderr.contains(" runs detached; follow it with: hostside logs "), "only the detach line: {o:?}");
}

/// A proxy to `upstream` that never answers a `GET` whose path ends in `suffix` once `skip` of
/// them have been let through: a broker that stalls on one call. Each time a request is
/// stalled, the `Notify` is told once, so a caller can wait for the stall to be on — sure
/// that the request it was meant to catch is in flight, and will never be answered —
/// instead of guessing at a sleep long enough.
fn stall_proxy(dir: &Path, upstream: PathBuf, suffix: &'static str, skip: usize) -> (PathBuf, std::sync::Arc<tokio::sync::Notify>) {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let path = dir.join("stall.sock");
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).expect("bind stall proxy");
    let seen = Arc::new(AtomicUsize::new(0));
    let stalled = Arc::new(tokio::sync::Notify::new());
    let tell = stalled.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (upstream, seen, tell) = (upstream.clone(), seen.clone(), tell.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (upstream, seen, tell) = (upstream.clone(), seen.clone(), tell.clone());
                    async move {
                        if req.method() == hyper::Method::GET && req.uri().path().ends_with(suffix) && seen.fetch_add(1, Ordering::SeqCst) >= skip {
                            // The request is in flight and its answer never comes: say so,
                            // then hold it for as long as the connection stands.
                            tell.notify_one();
                            std::future::pending::<()>().await;
                        }
                        let up = tokio::net::UnixStream::connect(&upstream).await?;
                        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(up)).await.map_err(std::io::Error::other)?;
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        tx.send_request(req).await.map_err(std::io::Error::other)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    (path, stalled)
}

/// SIGINT to a child, as Ctrl-C does, by the `kill` program.
async fn interrupt(child: &tokio::process::Child) {
    let ok = tokio::process::Command::new("kill").args(["-INT", &child.id().unwrap().to_string()]).status().await.unwrap();
    assert!(ok.success());
}

async fn spawn_hs(sock: &Path, args: &[&str]) -> tokio::process::Child {
    hostside_cmd()
        .arg("--sock")
        .arg(sock)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// A Ctrl-C while the hint's second read of the counts stalls ends the run at once, with the
/// command's status and no hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_during_the_hints_second_read_ends_it() {
    let h = start().await;
    let (proxy, stalled) = stall_proxy(&h.dir, h.sock("assistant"), "/network", 1);
    let name = h.create("assistant", json!({})).await;
    program(&h, "fails", Program::Instant { stderr: vec![], stdout: vec![b"x\n".to_vec()], exit: 3 });
    let mut child = spawn_hs(&proxy, &["run", &name, "fails"]).await;
    // The command is over at once; the second read of the counts then stalls, and never
    // answers. Wait for the proxy to say the stall is on, instead of sleeping and hoping:
    // a sleep short of the machine's speed would land the Ctrl-C below in the run itself
    // — before the signal handler is armed, where it kills the process outright — and the
    // run would die by the signal, not end with the command's status. With the stall on,
    // the run is over and the handler armed, so the signal can only ever land in the read.
    tokio::time::timeout(Duration::from_secs(30), stalled.notified()).await.expect("the second read never stalled");
    let t = std::time::Instant::now();
    interrupt(&child).await;
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap();
    // The read gives up by itself after 2 s; ending well inside that says the signal ended
    // it, not the read's own timeout. (A bound this side of the 2 s is the proof; a slow
    // machine only has to deliver one signal and tear one process down.)
    assert!(t.elapsed() < Duration::from_millis(1000), "{:?}", t.elapsed());
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).await.ok();
    assert_eq!((status.code(), err.as_str()), (Some(3), ""), "{err}");
}

/// The hint starts a line of its own when the command's stderr did not end one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hint_does_not_glue_to_the_commands_last_line() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let names = |n: u64| json!({"pypi.org": {"granted": 0, "refused": {"not_allowed": n}}});
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&name)).unwrap().next_names = names(0);
    // `started` is held back, so the counts rise before the command's output comes.
    h.fake.lock().unwrap().frame_delay.push(("exec".into(), 400));
    program(&h, "fails", Program::Instant { stderr: vec![b"error".to_vec()], stdout: vec![], exit: 3 });
    let execs = h.frames_to("exec").len();
    let run = {
        let (sock, name) = (sock.clone(), name.clone());
        tokio::spawn(async move { hs(&sock, &["run", &name, "fails"]).await })
    };
    h.until("the command", |h| h.frames_to("exec").len() > execs).await;
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&name)).unwrap().next_names = names(2);
    let o = run.await.unwrap();
    assert_eq!(o.code, 3, "{o:?}");
    assert_eq!(o.stderr, format!("error\nhostside: 2 connections were refused while this ran; hostside network {name} lists them\n"), "{o:?}");
}

/// `notices --box --wait` keeps to its time: a short one ends soon, a stalled broker ends it at its
/// time with nothing, and Ctrl-C ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_box_wait_keeps_to_its_time() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let t = std::time::Instant::now();
    let o = hs(&sock, &["notices", "--box", &name, "--wait", "100ms"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");
    assert!(t.elapsed() < Duration::from_millis(900), "{:?}", t.elapsed());
    let (proxy, _) = stall_proxy(&h.dir, sock.clone(), "/v1/notices", 0);
    let t = std::time::Instant::now();
    let o = hs(&proxy, &["--json", "notices", "--box", &name, "--wait", "1s"]).await;
    assert_eq!((o.code, serde_json::from_str::<Value>(&o.stdout).unwrap()), (0, json!({"notices": []})), "{o:?}");
    assert!(t.elapsed() >= Duration::from_millis(900) && t.elapsed() < Duration::from_millis(2500), "{:?}", t.elapsed());
    let mut child = spawn_hs(&proxy, &["notices", "--box", &name, "--wait", "100s"]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    interrupt(&child).await;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.expect("Ctrl-C ends it").unwrap();
    assert_eq!(status.code(), None, "ended by the signal");
}

/// What is said after a side effect that succeeded is never a panic: with stderr closed, or a pipe
/// nobody reads, `rm` and `cp` of a directory still exit 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_line_after_the_side_effect_survives_a_closed_stderr() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let tree = h.dir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("a.txt"), b"a").unwrap();
    // fd 2 closed.
    let o = tokio::process::Command::new("sh")
        .arg("-c")
        .arg("exec \"$0\" --sock \"$1\" cp \"$2\" \"$3:/work/sandbox/\" 2>&-")
        .args([bin(), sock.to_str().unwrap(), tree.to_str().unwrap(), &name])
        .output()
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    // A pipe whose reader is gone.
    let mut child = spawn_hs(&sock, &["cp", tree.to_str().unwrap(), &format!("{name}:/work/other/")]).await;
    drop(child.stderr.take());
    let status = child.wait().await.unwrap();
    assert_eq!(status.code(), Some(0), "{status:?}");
    let mut child = spawn_hs(&sock, &["rm", &name]).await;
    drop(child.stderr.take());
    let status = child.wait().await.unwrap();
    assert_eq!(status.code(), Some(0), "{status:?}");
    assert!(!hs(&sock, &["--json", "ls"]).await.stdout.contains(&name));
}

/// Proposal 0016, `R-106`: a saved environment carries no list. The source sandbox here holds two
/// menu grants, a wanted name's and a describe line (it was made from an environment that wrote
/// them); `environment save` of it keeps none of the three, and a client under a `widen` rule that
/// makes a sandbox from the saved environment gets the menu grants the source held and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environment_save_carries_no_list_and_its_source_s_grants_are_the_widen_limit() {
    let h = start_with(|c| {
        let c = c.replacen("max_persistent = 2\n", "max_persistent = 6\nenvironments_max = 3\n", 1);
        format!(
            "{c}\n[clients.assistant.grants.\"git.push\"]\nscope = {{ repos = [\"org/*\"], branch_prefix = \"bot/\" }}\n[clients.assistant.grants.\"git.fetch\"]\nscope = {{ repos = [\"org/*\"] }}\n[clients.assistant.grants.\"github.pr\"]\n"
        )
    })
    .await;
    let sock = h.sock("assistant");
    // An environment that writes a needed name, a wanted one and a line for each.
    let o = hs(&sock, &["new", "--task", "seed", "--keep", "--profile", "deps-npm", "--grant", "git.push", "--grant", "github.pr"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seed = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["stop", &seed]).await.code, 0);
    let defaults = json!({"grants": ["git.push"], "wants": ["github.pr"], "describe": {"git.push": "push the work", "github.pr": "open the pull request"}});
    let put = h.call("assistant", "PUT", "/v1/environments/src", Some(json!({"source": {"sandbox": seed}, "sandbox": defaults}))).await;
    assert_eq!(put.status, 201, "{}", String::from_utf8_lossy(&put.body));
    // The source sandbox: made from it, holding both menu grants and the lines.
    let o = hs(&sock, &["--json", "new", "--environment", "src", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let source = json_name(&o);
    let shown = json_of(&hs(&sock, &["--json", "show", &source]).await);
    assert_eq!(shown["grants"], json!(["git.push", "github.pr"]), "{shown}");
    assert_eq!(shown["describe"], json!({"git.push": "push the work", "github.pr": "open the pull request"}), "{shown}");
    assert_eq!(hs(&sock, &["stop", &source]).await.code, 0);
    let o = hs(&sock, &["environment", "save", "saved", &source]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let env = json_of(&hs(&sock, &["--json", "environment", "show", "saved"]).await);
    for key in ["grants", "wants", "describe"] {
        assert!(env["sandbox"].get(key).is_none(), "a saved environment has no {key}: {env}");
    }
    assert!(env.get("grants").is_none(), "{env}");
    // Under a widen rule: git.push, which the source held, can be had; git.fetch, which it did
    // not, cannot.
    let _ruled = restart(&h, |t| {
        assert_eq!(t.matches("max_persistent = 6\n").count(), 1);
        t.replacen("max_persistent = 6\n", "max_persistent = 6\nwiden = \"tighten-only\"\n", 1)
    })
    .await;
    let held = hs(&sock, &["new", "--environment", "saved", "--grant", "git.push"]).await;
    assert_eq!(held.code, 0, "{held:?}");
    let past = hs(&sock, &["new", "--environment", "saved", "--grant", "git.fetch"]).await;
    assert_eq!(past.code, 1, "{past:?}");
    assert!(past.stderr.contains("broker_widen"), "{past:?}");
}

/// The `name` of a `--json new` answer.
fn json_name(o: &Out) -> String {
    json_of(o)["name"].as_str().unwrap_or_else(|| panic!("{o:?}")).to_string()
}

fn json_of(o: &Out) -> Value {
    serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"))
}

// --- Proposal 0016, stage 4 (`R-101`): `--for` and the limits a grants list carries. A scripted
// broker answers each request and keeps its method, path and body, since the limits are the
// broker's to write (the answers here are the object as the broker will show it, with `until`).

type Sent = std::sync::Arc<std::sync::Mutex<Vec<(String, String, Value)>>>;

/// A socket that answers `answer(method, path)` (a status and a JSON body) and keeps each request.
fn scripted(
    dir: &Path,
    answer: impl Fn(&str, &str) -> (u16, String) + Send + 'static,
) -> (PathBuf, Sent) {
    use std::os::unix::net::UnixListener;
    let sock = dir.join("scripted.sock");
    let listener = UnixListener::bind(&sock).expect("bind the scripted broker");
    let sent: Sent = Default::default();
    let kept = sent.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut all = Vec::new();
            let head = loop {
                let mut b = [0u8; 4096];
                let n = stream.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                all.extend_from_slice(&b[..n]);
                if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(i + 4);
                }
            };
            let Some(head) = head else { continue };
            let text = String::from_utf8_lossy(&all[..head]).to_string();
            let len: usize = text
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|v| v.parse().ok())
                })
                .unwrap_or(0);
            while all.len() < head + len {
                let mut b = [0u8; 4096];
                let n = stream.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&b[..n]);
            }
            let line = text.lines().next().unwrap_or("").to_string();
            let mut words = line.split(' ');
            let (method, path) = (
                words.next().unwrap_or("").to_string(),
                words.next().unwrap_or("").to_string(),
            );
            let body = serde_json::from_slice(&all[head..(head + len).min(all.len())])
                .unwrap_or(Value::Null);
            let (status, reply) = answer(&method, &path);
            kept.lock().unwrap().push((method, path, body));
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
        }
    });
    (sock, sent)
}

/// An RFC 3339 UTC time (whole seconds) of `secs` since the epoch.
fn rfc3339_at(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The sent request to `path` with `method`, as its body (there must be one).
fn sent_to(sent: &Sent, method: &str, path: &str) -> Vec<Value> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|(m, p, _)| m == method && p == path)
        .map(|(_, _, b)| b.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_for_limits_the_added_names_and_is_refused_without_one() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let object =
        r#"{"name":"box","status":"running","grants":["git.fetch","tracker.read"],"own":[]}"#;
    let (sock, sent) = scripted(&dir, move |method, _| match method {
        "GET" => (200, object.into()),
        _ => (
            200,
            r#"{"name":"box","status":"running","grants":["x"]}"#.into(),
        ),
    });
    // `--add` names get the limit, and the list is written whole.
    let o = hs(
        &sock,
        &["grants", "box", "--add", "tracker.write", "--for", "5m"],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        sent_to(&sent, "PUT", "/v1/sandboxes/box/grants"),
        vec![
            json!({"grants": ["git.fetch", "tracker.read", "tracker.write"], "for_ms": {"tracker.write": 300_000}})
        ]
    );
    // `--grant` states the list, and `--for` limits each of its names.
    let o = hs(
        &sock,
        &[
            "grants", "box", "--grant", "x", "--grant", "y", "--for", "2h",
        ],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        sent_to(&sent, "PUT", "/v1/sandboxes/box/grants")[1],
        json!({"grants": ["x", "y"], "for_ms": {"x": 7_200_000, "y": 7_200_000}})
    );
    // Where there is no name to limit: a usage error, nothing asked of the broker.
    let before = sent.lock().unwrap().len();
    for args in [
        vec!["grants", "box", "--remove", "tracker.read", "--for", "5m"],
        vec!["grants", "box", "--grant-set", "work", "--for", "5m"],
        vec!["grants", "box", "--no-grants", "--for", "5m"],
    ] {
        let o = hs(&sock, &args).await;
        assert_eq!(o.code, 2, "{args:?}: {o:?}");
        assert_eq!(
            o.stderr,
            "hostside: --for limits the names of --add or --grant, and this command has none\n",
            "{args:?}"
        );
    }
    assert_eq!(
        sent.lock().unwrap().len(),
        before,
        "a usage error asks the broker nothing"
    );
    // A duration the parser refuses is a usage error, and so is 0.
    let o = hs(&sock, &["grants", "box", "--add", "x", "--for", "0s"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("more than zero"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_carries_the_limits_its_sandbox_has() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let now = now_secs();
    let object = json!({
        "name": "box", "status": "running", "grants": ["old.x", "tracker.read", "tracker.write"], "own": [],
        "until": {"tracker.write": "2100-01-01T00:00:00.123Z", "old.x": rfc3339_at(now - 60)}
    });
    let object = object.to_string();
    let (sock, sent) = scripted(&dir, move |method, _| match method {
        "GET" => (200, object.clone()),
        _ => (
            200,
            r#"{"name":"box","status":"running","grants":[]}"#.into(),
        ),
    });
    // A name already granted, with a limit, and no `--for`: nothing changes, and nothing is sent.
    let o = hs(&sock, &["grants", "box", "--add", "tracker.write"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stderr.contains("tracker.write is already granted"),
        "{o:?}"
    );
    assert!(
        sent_to(&sent, "PUT", "/v1/sandboxes/box/grants").is_empty(),
        "{o:?}"
    );
    // Another name added: each kept limit is sent back as its `until`, exactly as read (one already
    // passed too: the host judges it, the client keeps no clock).
    let o = hs(&sock, &["grants", "box", "--add", "new.one"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let put = sent_to(&sent, "PUT", "/v1/sandboxes/box/grants");
    assert_eq!(put.len(), 1, "{o:?}");
    assert_eq!(
        put[0]["grants"],
        json!(["new.one", "old.x", "tracker.read", "tracker.write"]),
        "{put:?}"
    );
    assert_eq!(
        put[0]["until"],
        json!({"tracker.write": "2100-01-01T00:00:00.123Z", "old.x": rfc3339_at(now - 60)}),
        "{put:?}"
    );
    assert!(put[0].get("for_ms").is_none(), "{put:?}");
    // The same name with `--for`: written again with the new limit, and no line says it is granted.
    let o = hs(
        &sock,
        &["grants", "box", "--add", "tracker.write", "--for", "5m"],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.stderr.contains("already granted"), "{o:?}");
    let put = sent_to(&sent, "PUT", "/v1/sandboxes/box/grants");
    assert_eq!(
        put[1]["for_ms"],
        json!({"tracker.write": 300_000}),
        "{put:?}"
    );
    assert_eq!(put[1]["until"], json!({"old.x": rfc3339_at(now - 60)}), "{put:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_and_up_send_the_limit_of_their_grants() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let (sock, sent) = scripted(&dir, |method, path| {
        match (method, path) {
        ("GET", "/v1/status") => (200, r#"{"trusted":true,"grants":["tracker.read","tracker.write"],"grant_sets":{},"caps":{"persistent_allowed":false}}"#.into()),
        ("POST", "/v1/sandboxes") => (200, r#"{"name":"sw-a-1","status":"running","persistent":false,"grants":["tracker.read"]}"#.into()),
        _ => (404, r#"{"error":{"code":"not_found","message":"no"}}"#.into()),
    }
    });
    let o = hs(&sock, &["new", "--grant", "tracker.read", "--for", "1h"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let body = &sent_to(&sent, "POST", "/v1/sandboxes")[0];
    assert_eq!(body["grants"], json!(["tracker.read"]), "{body}");
    assert_eq!(body["for_ms"], json!({"tracker.read": 3_600_000}), "{body}");
    // A new sandbox with no `--grant` to limit: refused before the broker is asked.
    let o = hs(&sock, &["new", "--for", "1h"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert_eq!(
        sent_to(&sent, "POST", "/v1/sandboxes").len(),
        1,
        "a refused create asks nothing"
    );
    let o = hs(&sock, &["up", "--for", "1h"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(
        o.stderr
            .contains("--for limits the names of --add or --grant, and this command has none"),
        "{o:?}"
    );
}

#[test]
fn a_change_line_shows_the_limit_end_as_a_clock_time() {
    // The zone itself is unit-tested with fixed offsets (show.rs); here only that the line a change
    // prints carries the clock time of the limit's end.
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let object = json!({"name": "box", "status": "running", "grants": ["tracker.read", "tracker.write"], "own": [], "until": {"tracker.write": "2026-12-19T13:07:00Z"}}).to_string();
    let (sock, _sent) = scripted(&dir, move |method, _| match method {
        "PUT" => (200, object.clone()),
        _ => (200, object.clone()),
    });
    let rt = tokio::runtime::Runtime::new().unwrap();
    let o = rt.block_on(hs(
        &sock,
        &[
            "grants",
            "box",
            "--grant",
            "tracker.read",
            "--grant",
            "tracker.write",
            "--for",
            "1h",
        ],
    ));
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout
            .contains("grants tracker.read (host), tracker.write (host) (until "),
        "{o:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_that_writes_grants_out_carries_the_kept_limits() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let object = json!({
        "name": "box", "status": "stopped", "grants": ["tracker.write"], "own": [],
        "until": {"tracker.write": "2100-01-01T00:00:00.123Z"}
    })
    .to_string();
    let (sock, sent) = scripted(&dir, move |method, path| {
        match (method, path) {
        ("GET", "/v1/sandboxes/box") => (200, object.clone()),
        ("GET", "/v1/status") => (200, r#"{"trusted":true,"grants":["tracker.read","tracker.write"],"grant_sets":{},"caps":{}}"#.into()),
        ("POST", "/v1/sandboxes/box/resume") => (200, r#"{"name":"box","status":"running","grants":["tracker.write","tracker.read"]}"#.into()),
        _ => (404, r#"{"error":{"code":"not_found","message":"no"}}"#.into()),
    }
    });
    let o = hs(
        &sock,
        &["resume", "box", "--grant", "tracker.read", "--for", "10m"],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    let body = sent_to(&sent, "POST", "/v1/sandboxes/box/resume");
    assert_eq!(body.len(), 1, "{o:?}");
    assert_eq!(
        body[0]["grants"],
        json!(["tracker.read", "tracker.write"]),
        "{body:?}"
    );
    assert_eq!(
        body[0]["for_ms"]["tracker.read"],
        json!(600_000),
        "{body:?}"
    );
    assert_eq!(body[0]["until"], json!({"tracker.write": "2100-01-01T00:00:00.123Z"}), "{body:?}");
}

/// What each command that is more than one call asks of the broker and in which order, what it
/// prints where, and its exit status, also when the broker refuses everything (HS-292).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_of_several_calls_ask_in_their_order() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    std::fs::create_dir_all(dir.join("no")).unwrap();
    std::fs::write(dir.join("in"), b"x").unwrap();
    let object = r#"{"name":"box","status":"running","profiles":["deps"],"allow":["old.example.com"],"grants":["a","b"]}"#;
    let refusals = std::sync::atomic::AtomicU64::new(0);
    let (sock, sent) = scripted(&dir, move |method, path| {
        let body = match (method, path) {
            ("GET", "/v1/status") => r#"{"caps":{"extend_max_ms":90000}}"#.to_string(),
            ("GET", "/v1/sandboxes/box/commands") => r#"{"commands":[{"id":"c-2"},{"id":"c-1"}]}"#.into(),
            ("GET", "/v1/sandboxes/box/network") => {
                let n = refusals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                format!(r#"{{"names":{{"x.example.com":{{"refused":{{"not_allowed":{n}}}}}}}}}"#)
            }
            // Both kinds of answer: a detached run's object is the stream's last line too.
            ("POST", "/v1/sandboxes/box/commands") => r#"{"id":"c-3","exit_code":3,"duration_ms":1}"#.into(),
            ("GET", p) if p.contains("/logs") => "{\"stream\":\"stdout\",\"data\":\"hi\\n\"}\n{\"exit_code\":0,\"duration_ms\":1}\n".into(),
            ("PUT", "/v1/environments/env") => r#"{"name":"env"}"#.into(),
            _ => object.to_string(),
        };
        (200, body)
    });
    let (no, _) = scripted(&dir.join("no"), |_, _| (500, r#"{"error":{"code":"broker_test","message":"no"}}"#.into()));
    let (show, status, net, cmds) = ("GET /v1/sandboxes/box", "GET /v1/status", "GET /v1/sandboxes/box/network", "/v1/sandboxes/box/commands");
    let (profile, grants) = ("PUT /v1/sandboxes/box/profile", "PUT /v1/sandboxes/box/grants");
    let post = format!("POST {cmds}");
    let changed = "box running, profile deps+old.example.com, grants a (host), b (host)\n";
    type Case<'a> = (&'a [&'a str], Vec<String>, i32, &'a str, &'a str, i32);
    let v = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // The arguments; the requests; the exit, stdout and stderr; the exit when all is refused.
    let cases: Vec<Case> = vec![
        (&["extend", "box"], v(&[status, "POST /v1/sandboxes/box/extend"]), 0, changed, "", 1),
        (&["extend", "box", "1m"], v(&["POST /v1/sandboxes/box/extend"]), 0, changed, "", 1),
        (&["profile", "box", "deps"], v(&[show, profile]), 0, changed, "hostside: box: taken from its own hosts: old.example.com; --add-allow puts them back\n", 1),
        (
            &["profile", "box", "--add-allow", "New.example.com", "--add-allow", "old.example.com"],
            v(&[show, profile]),
            0,
            changed,
            "hostside: box: added to its own hosts: new.example.com\nhostside: box: already among its own hosts: old.example.com\n",
            1,
        ),
        (&["grants", "box", "--add", "c", "--remove", "d"], v(&[show, grants]), 0, changed, "hostside: d is not granted\n", 1),
        (&["grants", "box", "--add", "a", "--remove", "d"], v(&[show]), 0, "", "hostside: d is not granted\nhostside: a is already granted\n", 1),
        (&["resume", "box"], v(&[show, "POST /v1/sandboxes/box/resume"]), 0, changed, "", 1),
        (&["logs", "box"], v(&[&format!("GET {cmds}"), &format!("GET {cmds}/c-2/logs")]), 0, "hi\n", "hostside: the newest command is c-2\n", 255),
        (&["logs", "box", "c-1"], v(&[&format!("GET {cmds}/c-1/logs")]), 0, "hi\n", "", 255),
        (&["run", "box", "--detach", "x"], v(&[&post]), 0, "c-3\n", "hostside: c-3 runs detached; follow it with: hostside logs box c-3\n", 1),
        (&["run", "box", "x"], v(&[net, &post, net]), 3, "", "hostside: 1 connection was refused while this ran; hostside network box lists them\n", 255),
        (&["--json", "run", "box", "x"], v(&[&post]), 3, "{\"id\":\"c-3\",\"exit_code\":3,\"duration_ms\":1}\n", "", 255),
        (&["rm", "box"], v(&["DELETE /v1/sandboxes/box"]), 0, "", "deleted box\n", 1),
        (&["notices", "ack", "2", "1"], v(&["POST /v1/notices/2/ack", "POST /v1/notices/1/ack"]), 0, "", "", 1),
    ];
    for (args, asked, code, stdout, stderr, refused) in cases {
        let from = sent.lock().unwrap().len();
        let o = hs(&sock, args).await;
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (code, stdout, stderr), "{args:?}");
        let got: Vec<String> = sent.lock().unwrap()[from..].iter().map(|(m, p, _)| format!("{m} {}", p.split('?').next().unwrap())).collect();
        assert_eq!(got, asked, "{args:?}");
        let o = hs(&no, args).await;
        assert_eq!(o.code, refused, "{args:?}: {o:?}");
        assert!(o.stderr.contains("hostside: broker_test: no [HTTP 500]\n"), "{args:?}: {o:?}");
    }
    let o = hs(&sock, &["--json", "grants", "box", "--add", "a"]).await;
    assert_eq!((o.code, o.stdout.trim_end(), o.stderr.as_str()), (0, object, "hostside: a is already granted\n"));
    let o = hs(&sock, &["environment", "save", "env", "box"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.lines().count(), 1, "{o:?}");
    let o = hs(&no, &["--json", "environment", "save", "env", "box"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (1, "hostside: broker_test: no [HTTP 500]\n"), "nothing is said of a save that was refused");
}

/// `--timeout none`: a session with no end, for a client whose `timeout_max_ms = "none"` on a
/// runner that allows it. `new`, `ls`, `show`, `resume` and `extend` say `no end`; `--json`
/// passes the object through; another client's ask is refused in the broker's words.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_no_end() {
    let h = start_with(|s| s.replace("timeout_max_ms = 2700000\n", "trusted = true\ntimeout_max_ms = \"none\"\n")).await;
    h.fake.lock().unwrap().limits.no_end = true;
    let sock = h.sock("assistant");
    let o = hs(&sock, &["new", "--keep", "--timeout", "none"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.starts_with(&format!("sandbox {}  made  ·  no end  ·  kept;", o.stdout.trim())), "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["ls"]).await;
    let line = o.stdout.lines().find(|l| l.starts_with(&name)).unwrap_or_else(|| panic!("{o:?}"));
    assert!(line.contains("no end"), "{o:?}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.lines().any(|l| l.contains("expires") && l.ends_with("no end")), "{o:?}");
    let o = hs(&sock, &["--json", "show", &name]).await;
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!((&v["expires_at"], &v["timeout_ms"]), (&json!("none"), &json!("none")), "{o:?}");
    let o = hs(&sock, &["extend", &name, "10m"]).await;
    assert_ne!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("session has no end: there is none to move"), "{o:?}");
    assert_eq!(hs(&sock, &["stop", &name]).await.code, 0);
    let o = hs(&sock, &["resume", &name, "--timeout", "none"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("no end") || o.stderr.contains("no end"), "{o:?}");
    // A word that is neither a duration nor none: refused before anything is sent.
    let o = hs(&sock, &["new", "--timeout", "never"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("is not a duration (examples: 90, 30s, 5m, 1h30m, 500ms), or none for no end"), "{o:?}");
    // A client the operator did not allow: the broker's words.
    let o = hs(&h.sock("chatbot-a"), &["new", "--timeout", "none"]).await;
    assert_ne!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("timeout_ms \"none\" (a session with no end) needs timeout_max_ms = \"none\""), "{o:?}");
}
