//! `hostside new --environment` over a saved `wants` (HS-216) against the real broker, with
//! the broker's own fake runner and fake guest agent behind it (crates/broker/tests/common):
//! what is sent, the line per name the broker left out, `--json`, and a wanted name only the
//! caller's file supplies where the status says this client may not send its own.
//!
//! In this config `chatbot-b` is an own-profiles client that may not send its own, and has
//! `git.push` and `git.fetch` on its menu; it keeps environments.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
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

/// The program, with `xdg` as its XDG configuration and state (HS-199: no test reads the
/// caller's capabilities file or writes the trusted-capabilities file of whoever runs them).
fn hostside_cmd(xdg: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(bin());
    cmd.env("XDG_CONFIG_HOME", xdg.join("config")).env("XDG_STATE_HOME", xdg.join("state"));
    cmd.kill_on_drop(true);
    cmd
}

async fn hs_in(xdg: &Path, sock: &Path, args: &[&str], input: &[u8]) -> Out {
    let mut cmd = hostside_cmd(xdg);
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

async fn hs(xdg: &Path, sock: &Path, args: &[&str]) -> Out {
    hs_in(xdg, sock, args, b"").await
}

/// The configuration of these tests: an environment count for the untrusted bots, and
/// `git.push` and `git.fetch` on chatbot-b's menu. Its `widen` stays: it may not send its own.
fn tweak(s: String) -> String {
    let s = s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 4\n");
    format!(
        "{s}\n[clients.chatbot-b.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n[clients.chatbot-b.grants.\"git.fetch\"]\nscope = {{ repos = [\"org/repo\"] }}\n"
    )
}

/// The caller's capabilities file: `fetch.a`, on one upstream, its key from a helper that is
/// never run here (nothing of the caller's own is ever sent).
const MINE: &str = "[upstreams.a]\nbase='https://a.example.com'\nauth={kind='bearer',helper='marker'}\n[capabilities.'fetch.a']\nupstream='a'\nmethods=['GET']\npath_template='/'\n";

/// [`MINE`] with `git.push` in the file too.
const MINE_AND_MENU: &str = "[upstreams.a]\nbase='https://a.example.com'\nauth={kind='bearer',helper='marker'}\n[capabilities.'fetch.a']\nupstream='a'\nmethods=['GET']\npath_template='/'\n[capabilities.'git.push']\nupstream='a'\nmethods=['POST']\npath_template='/'\n";

/// An XDG directory of this test's own, with the caller's file `mine` and its helper.
fn xdg_of(h: &H, tag: &str, mine: &str) -> PathBuf {
    let xdg = h.dir.join(format!("xdg-{tag}"));
    let config = xdg.join("config/hostside");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("capabilities.toml");
    std::fs::write(&file, mine).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let helper = xdg.join("helper");
    std::fs::write(&helper, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let helpers = config.join("helpers.toml");
    std::fs::write(&helpers, format!("[helpers.marker]\ncommand = ['{}']\n", helper.display())).unwrap();
    std::fs::set_permissions(&helpers, std::fs::Permissions::from_mode(0o600)).unwrap();
    let state = xdg.join("state");
    std::fs::create_dir_all(&state).unwrap();
    xdg
}

/// A kept, stopped sandbox of `chatbot-b` with no grants, and an environment `env` saved from
/// it, with these defaults.
async fn saved(h: &H, env: &str, defaults: Value) {
    let r = h.call("chatbot-b", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let s = r.json()["name"].as_str().unwrap().to_owned();
    let r = h.call("chatbot-b", "POST", &format!("/v1/sandboxes/{s}/stop"), None).await;
    assert_eq!(r.status, 200);
    let r = h.call("chatbot-b", "PUT", &format!("/v1/environments/{env}"), Some(json!({"source": {"sandbox": s}, "sandbox": defaults}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

/// The grants the row of `name` stores.
fn row_grants(h: &H, name: &str) -> Value {
    let s: String = h.sql(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'"));
    serde_json::from_str(&s).unwrap()
}

const NOT_ALLOWED: &str = "not allowed on this sandbox: this client may not widen capability grants on this sandbox";

/// The ticket's case, through the CLI: a wanted name the record refuses is 201, one line on
/// stderr, the sandbox without it. That the name arrived as `wants` (not `grants`) is the
/// answer itself: in `grants` the create would have been refused `broker_widen`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_left_out_wanted_name_prints_its_line() {
    let h = start_with(tweak).await;
    saved(&h, "empty", json!({"wants": ["git.push"]})).await;
    let xdg = xdg_of(&h, "plain", "");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "empty"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_owned();
    assert!(name.starts_with("sw-chatbot-b-"), "{o:?}");
    assert!(
        o.stderr.contains(&format!("hostside: starting without git.push: {NOT_ALLOWED}")),
        "{o:?}"
    );
    assert_eq!(row_grants(&h, &name), json!([]), "nothing granted");
    assert!(
        !h.reqs_with("git.push").iter().any(|r| r.method == "POST" && r.path == "/v1/vms"),
        "nothing granted on the runner: {:?}",
        h.reqs_with("git.push")
    );
}

/// `--json` prints the broker's answer as it is, left_out and all, and no line of ours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_prints_the_answer_as_it_is() {
    let h = start_with(tweak).await;
    saved(&h, "empty", json!({"wants": ["git.push"]})).await;
    let xdg = xdg_of(&h, "json", "");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["--json", "new", "--environment", "empty"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let v: Value = serde_json::from_str(o.stdout.trim()).expect("the broker's answer alone");
    assert_eq!(v["left_out"], json!([{"name": "git.push", "reason": NOT_ALLOWED}]), "{o:?}");
    assert!(!o.stderr.contains("starting without"), "{o:?}");
    assert!(v.get("name").is_some(), "{o:?}");
}

/// A wanted name nobody supplies is not sent, and its list line says so; no left-out line of
/// ours (the broker never saw the name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsupplied_wanted_name_is_not_sent() {
    let h = start_with(tweak).await;
    saved(&h, "lonely", json!({"wants": ["notes.read"]})).await;
    let xdg = xdg_of(&h, "lonely", "");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "lonely"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_owned();
    assert!(o.stderr.contains("nobody supplies it: starting without"), "{o:?}");
    assert!(!o.stderr.contains("starting without notes.read"), "{o:?}");
    assert_eq!(row_grants(&h, &name), json!([]));
    let boot = h.reqs().into_iter().rfind(|r| r.method == "POST" && r.path == "/v1/vms").unwrap().json();
    assert_eq!(boot["grants"], json!({}), "{boot}");
}

/// A wanted name only the caller's file supplies, where the status says this client may not
/// send its own: left out, and the list says why (HS-216), and nothing of the
/// caller's is sent or asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wanted_name_only_the_callers_file_supplies_where_the_client_may_not_send_its_own() {
    let h = start_with(tweak).await;
    saved(&h, "from-file", json!({"wants": ["fetch.a"]})).await;
    let xdg = xdg_of(&h, "own", MINE);
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "from-file"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_owned();
    assert!(o.stderr.contains("fetch.a"), "the list names it: {o:?}");
    assert!(o.stderr.contains("your file, but this client may not send its own: starting without"), "{o:?}");
    assert!(!o.stderr.contains("starting without fetch.a"), "no left-out line: {o:?}");
    assert_eq!(row_grants(&h, &name), json!([]), "nothing sent for it");
    let boot = h.reqs().into_iter().rfind(|r| r.method == "POST" && r.path == "/v1/vms").unwrap().json();
    assert!(boot.get("own_grants").is_none() || boot["own_grants"] == json!([]), "{boot}");
    assert!(boot["grants"] == json!({}), "{boot}");
}

/// The same where the status does not say it — the menu has the name too, so the file's copy
/// would be sent in the caller's own: refused, by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_menu_wanted_name_in_the_callers_file_where_the_client_may_not_send_its_own_is_refused() {
    let h = start_with(tweak).await;
    saved(&h, "on-menu", json!({"wants": ["git.push"]})).await;
    let xdg = xdg_of(&h, "own-menu", MINE_AND_MENU);
    let before: i64 = h.sql("SELECT COUNT(*) FROM sandboxes");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "on-menu"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(
        o.stderr.contains("git.push: your capabilities file ("),
        "{o:?}"
    );
    assert!(
        o.stderr.contains("may not send capabilities of its own; the host's menu has one of that name too"),
        "{o:?}"
    );
    let after: i64 = h.sql("SELECT COUNT(*) FROM sandboxes");
    assert_eq!(before, after, "nothing created");
}

/// A wanted name the caller asks for with `--grant` is the caller's word: sent in `grants`, so a
/// host that does not allow it refuses the start, where a wanted name alone is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wanted_name_granted_by_flag_is_not_optional() {
    let h = start_with(tweak).await;
    saved(&h, "asked", json!({"wants": ["git.push"]})).await;
    let xdg = xdg_of(&h, "asked", "");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "asked"]).await;
    assert_eq!(o.code, 0, "wanted alone, it is left out: {o:?}");
    assert!(o.stderr.contains("starting without git.push: "), "{o:?}");
    let o = hs(&xdg, &h.sock("chatbot-b"), &["new", "--environment", "asked", "--grant", "git.push"]).await;
    assert_ne!(o.code, 0, "asked for by name, it is needed: {o:?}");
    assert!(!o.stderr.contains("starting without git.push: "), "{o:?}");
}
