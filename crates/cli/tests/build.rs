//! `hostside environment build` against the real broker, with the broker's own fake runner and
//! fake guest agent behind it (crates/broker/tests/common): no KVM. Each test runs the built
//! binary on a recipe directory it writes, as a user would.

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

thread_local! {
    static KEPT: std::cell::RefCell<Vec<tempfile::TempDir>> = const { std::cell::RefCell::new(Vec::new()) };
    static OWN_XDG: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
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
    OWN_XDG.with(|o| o.borrow_mut().get_or_insert_with(|| keep(tempfile::Builder::new().prefix("xdg-").tempdir().unwrap())).clone())
}

/// The program, with [`own_dirs`] as its XDG configuration and state.
fn hostside_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(bin());
    isolated(&mut cmd);
    cmd
}

/// `cmd` with [`own_dirs`] as its XDG configuration and state.
fn isolated(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    cmd.env("XDG_CONFIG_HOME", own_dirs().join("config")).env("XDG_STATE_HOME", own_dirs().join("state"))
}

async fn hs(sock: &Path, args: &[&str]) -> Out {
    let mut cmd = hostside_cmd();
    cmd.arg("--sock").arg(sock).args(args).env_remove("HOSTSIDE_SOCK");
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let o = tokio::time::timeout(Duration::from_secs(60), cmd.spawn().expect("hostside runs").wait_with_output())
        .await
        .expect("hostside ended within a minute")
        .unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn program(h: &H, argv0: &str, p: Program) {
    h.fake.lock().unwrap().programs.insert(argv0.into(), p);
}

async fn with_environments(n: u32) -> H {
    with_environments_and(n, |c| c).await
}

/// `with_environments`, with one more change to the config.
async fn with_environments_and(n: u32, more: impl FnOnce(String) -> String) -> H {
    let h = start_with(|c| more(c.replacen("max_persistent = 2\n", &format!("max_persistent = 2\nenvironments_max = {n}\n"), 1))).await;
    // The fake's default program exits 3; the build's `rm` and its script succeed.
    // A health that names an image, so an environment's `stale` is `false`, not `null`.
    h.fake.lock().unwrap().image = Some("a".repeat(64));
    h.sweep(0).await;
    program(&h, "rm", Program::detached());
    program(&h, "/work/.recipe/setup.sh", Program::detached());
    h
}

static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A recipe directory: `recipe.toml` as given, an executable `setup.sh`, and `files`.
fn recipe(toml: &str, files: &[(&str, &str)]) -> PathBuf {
    // Its real path: a recipe directory is not reached through a link, and a Mac's has one.
    let dir = keep(tempfile::Builder::new().prefix("build-").tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap());
    std::fs::write(dir.join("recipe.toml"), toml).unwrap();
    std::fs::write(dir.join("setup.sh"), "#!/bin/sh\nset -e\necho hi\n").unwrap();
    std::fs::set_permissions(dir.join("setup.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    for (p, c) in files {
        std::fs::create_dir_all(dir.join(p).parent().unwrap()).unwrap();
        std::fs::write(dir.join(p), c).unwrap();
        // Not the umask's: a test that changes a file's mode must start from a known one.
        std::fs::set_permissions(dir.join(p), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    dir
}

const SIMPLE: &str = "setup = \"setup.sh\"\nprofile = \"deps-npm\"\n";

fn path(d: &Path) -> &str {
    d.to_str().unwrap()
}

fn json_of(o: &Out) -> Value {
    serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"))
}

/// The one line a build prints on stdout.
fn built(stdout: &str, name: &str, how: &str) -> u64 {
    stdout
        .strip_prefix(&format!("{name}  build "))
        .and_then(|r| r.strip_suffix(&format!("  {how}\n")))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{stdout:?} is not `{name}  build N  {how}`"))
}

/// The commands the broker sent the runner's guests, in order, as argv.
fn commands(h: &H) -> Vec<Vec<String>> {
    let g = h.fake.lock().unwrap();
    let mut all: Vec<(String, Vec<String>)> = g.vms.values().flat_map(|v| v.ws.cmds.iter().map(|(id, c)| (id.clone(), c.argv.clone()))).collect();
    all.sort();
    all.into_iter().map(|(_, a)| a).collect()
}

/// A broker whose status has no `allow_all_profiles` is one from before this build's checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_refuses_what_the_checks_refuse_before_anything_is_made() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let n_before = || h.fake.lock().unwrap().vms.len();

    // A profile that is not yours, one that allows every host, a size over a cap: every line.
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-go\"\nmem = \"900G\"\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("hostside: recipe.toml: profile: deps-go is not one of your profiles ("), "{o:?}");
    assert!(o.stderr.contains("hostside: recipe.toml: mem: 900 GiB is over your mem_mib_max ("), "{o:?}");
    assert_eq!(o.stdout, "");
    assert_eq!(n_before(), 0, "nothing was made");

    let d = recipe("setup = \"setup.sh\"\nprofile = \"open\"\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("hostside: recipe.toml: profile: open allows every host, and the recipe's upload is refused under it"), "{o:?}");
    // With --json: the object, every key, the lines without `hostside: `.
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("checks"), Value::Null), "{o:?}");
    assert_eq!(v["lines"], json!(["recipe.toml: profile: open allows every host, and the recipe's upload is refused under it"]));
    assert_eq!(v.as_object().unwrap().len(), 10);
    assert_eq!(n_before(), 0);

    // A new name with no room: the cap is 1 and the client may hold one.
    let none = start().await;
    let d = recipe(SIMPLE, &[]);
    let o = hs(&none.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("rust-web would be a new environment, and your client may hold none (environments_max is 0)"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_refuses_a_recipe_the_format_refuses_with_exit_2() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nmem = 1536\nfrob = 1\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert_eq!(
        o.stderr,
        "hostside: recipe.toml: frob: not a key of a recipe\nhostside: recipe.toml: mem: a size is a string, such as \"1536M\"\n",
        "{o:?}"
    );
    assert_eq!(o.stdout, "");
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (2, Some("recipe"), Some("recipe")), "{o:?}");
    assert_eq!(v["recipe"], Value::Null);
    assert_eq!(v["lines"].as_array().unwrap().len(), 2);
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0, "nothing asked of the broker that made anything");
    // A directory that is not one.
    let o = hs(&sock, &["environment", "build", "rust-web", "/nonexistent-recipe-dir"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.starts_with("hostside: /nonexistent-recipe-dir: "), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_makes_then_replaces_and_if_changed_skips() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[("files/conf", "x\n")]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![b"warn\n".to_vec()], stdout: vec![b"installing\n".to_vec()], exit: 0 });

    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let b1 = built(&o.stdout, "rust-web", "made");
    // stderr: hostside's lines, the script's output between them, in order.
    let lines: Vec<&str> = o.stderr.lines().collect();
    assert!(lines[0].starts_with("hostside: recipe ") && lines[0].contains(" entries, ") && lines[0].ends_with(" packed"), "{o:?}");
    assert!(lines[1].starts_with("hostside: building rust-web in assistant-"), "{o:?}");
    assert!(lines[2].starts_with("hostside: running setup.sh as root in /work (c-"), "{o:?}");
    assert!(o.stderr.contains("installing\n") && o.stderr.contains("warn\n"), "{o:?}");
    assert!(o.stderr.contains("hostside: setup.sh exited 0\nhostside: stopped assistant-"), "{o:?}");
    let argvs = commands(&h);
    assert!(argvs.iter().any(|a| a.first().map(String::as_str) == Some("/work/.recipe/setup.sh")), "{argvs:?}");
    // The sandbox became the environment, and its recipe is the digest of the directory.
    let o = hs(&sock, &["ls", "-q"]).await;
    assert_eq!(o.stdout, "", "the sandbox is gone: {o:?}");
    let o = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    let env = json_of(&o);
    let digest = env["recipe"].as_str().unwrap().to_string();
    assert_eq!(digest.len(), 64, "{env}");
    assert_eq!(env["build"], json!(b1));

    // The same directory with --if-changed: unchanged, nothing created.
    let before = h.fake.lock().unwrap().vms.len();
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, format!("rust-web  build {b1}  unchanged\n").as_str()), "{o:?}");
    assert_eq!(h.fake.lock().unwrap().vms.len(), before, "no create");
    // --json: the environment as the GET gave it.
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!(json_of(&o)["recipe"], json!(digest), "{o:?}");

    // A changed mode is a changed recipe: built again, replaced.
    std::fs::set_permissions(d.join("files/conf"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let b2 = built(&o.stdout, "rust-web", "replaced");
    assert!(b2 > b1);
    let o = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    assert_ne!(json_of(&o)["recipe"], json!(digest), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_that_fails_keeps_its_sandbox_and_says_how_to_go_on() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nkeep_failed = \"2h\"\n\n[sandbox]\ngrants = []\nmem = \"512M\"\nkeep = \"7d\"\n", &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![b"E: no such package\n".to_vec()], stdout: vec![b"reading\n".to_vec()], exit: 3 });

    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, ""), "{o:?}");
    assert!(o.stderr.contains("hostside: setup.sh exited 3\n"), "{o:?}");
    let name = o.stderr.lines().find_map(|l| l.strip_prefix("hostside: look at it:     hostside resume ")).unwrap_or_else(|| panic!("{o:?}")).trim().to_string();
    assert!(o.stderr.contains(&format!("hostside: the build failed; {name} is kept, stopped (expires ")), "{o:?}");
    assert!(o.stderr.contains(&format!("hostside: its log:        hostside resume {name} && hostside logs {name} c-")), "{o:?}");
    assert!(
        o.stderr.contains(&format!("hostside: finish it:      hostside environment save rust-web {name} --mem 512M --keep 7d\nhostside:                 (it leaves out the recipe's sandbox.grants, grant_set, wants and describe: environment save carries no capabilities; build again to keep them)\n")),
        "the save line has no list, and the line after it says so (proposal 0016, R-106): {o:?}"
    );
    assert!(o.stderr.contains(&format!("hostside: or delete it:   hostside rm {name}")), "{o:?}");
    // It is kept, and stopped; no environment was made.
    let o = hs(&sock, &["ls"]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with(&name) && l.contains("stopped")), "{o:?}");
    let o = hs(&sock, &["environment", "ls"]).await;
    assert_eq!(o.stdout, "no environments\n", "{o:?}");

    // --json: one object, every key, the command's object and the end of the output.
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 3, "{o:?}");
    let v = json_of(&o);
    assert_eq!((v["outcome"].as_str(), v["step"].as_str()), (Some("failed"), Some("setup")), "{o:?}");
    assert_eq!(v["command"]["exit_code"], json!(3));
    assert!(v["kept"].as_str().unwrap().starts_with("assistant-"), "{v}");
    let tail = v["output_tail"].as_str().unwrap();
    assert!(tail.contains("reading") && tail.contains("no such package"), "{v}");
    assert_eq!(v["error"], Value::Null);
    assert_eq!(v["lines"], json!([]));
    assert_eq!(v.as_object().unwrap().len(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_during_the_script_stops_it_and_keeps_the_sandbox() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Never);
    let child = hostside_cmd()
        .arg("--sock")
        .arg(&sock)
        .args(["environment", "build", "rust-web", path(&d)])
        .env_remove("HOSTSIDE_SOCK")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The script is running once the fake has it.
    let t0 = std::time::Instant::now();
    loop {
        let running = {
            let g = h.fake.lock().unwrap();
            g.vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("/work/.recipe/setup.sh")))
        };
        if running {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "the script never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
    let o = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await.unwrap().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(130), "{err}");
    assert!(err.contains("hostside: interrupted; assistant-") && err.contains(" is kept, stopped ("), "{err}");
    assert!(err.contains("hostside: its log:        hostside resume assistant-"), "{err}");
    assert!(err.contains("hostside: finish it:      hostside environment save rust-web assistant-"), "{err}");
    assert!(String::from_utf8_lossy(&o.stdout).is_empty());
    let killed = {
        let g = h.fake.lock().unwrap();
        g.vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("/work/.recipe/setup.sh") && c.killed.is_some()))
    };
    assert!(killed, "the script was sent a signal: {err}");
    let o = hs(&sock, &["environment", "ls"]).await;
    assert_eq!(o.stdout, "no environments\n", "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_on_another_environment_removes_the_recipe_the_disk_holds_first() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let base = recipe(SIMPLE, &[]);
    let o = hs(&sock, &["environment", "build", "rust-base", path(&base)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"rust-base\"\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains(", on rust-base@"), "{o:?}");
    let argvs = commands(&h);
    let rms = argvs.iter().filter(|a| a.first().map(String::as_str) == Some("rm")).count();
    assert!(rms >= 3, "an rm before the upload and one after, for the second build: {argvs:?}");
    let o = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    assert_eq!(json_of(&o)["from"]["name"], json!("rust-base"), "{o:?}");
    // Itself is no base: refused by the format, with nothing asked.
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"rust-web\"\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("recipe.toml: from: an environment is not built on itself"), "{o:?}");
}

/// The broker judges `[sandbox]` again at the `PUT`: a default profile that widens past the
/// build's is refused after the script ran, and the sandbox is kept for the person to finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_put_keeps_the_sandbox_as_it_was() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n\n[sandbox]\nprofile = \"docs\"\ngrants = []\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{o:?}");
    assert!(o.stderr.contains("broker_widen"), "{o:?}");
    let name = o.stderr.lines().find_map(|l| l.strip_prefix("hostside: look at it:     hostside resume ")).unwrap_or_else(|| panic!("{o:?}")).trim().to_string();
    assert!(o.stderr.contains(&format!("hostside: the environment was not saved; {name} is kept, stopped (expires ")), "{o:?}");
    assert!(o.stderr.contains(&format!("hostside: finish it:      hostside environment save rust-web {name} --profile docs")), "{o:?}");
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"]["code"].as_str()), (1, Some("refused"), Some("put"), Some("broker_widen")), "{o:?}");
    assert!(v["kept"].as_str().is_some() && v["expires_at"].as_str().is_some(), "{v}");
    assert_eq!(hs(&sock, &["environment", "ls"]).await.stdout, "no environments\n");
}

/// For a client whose `uploads_secret_check` is on, a file with a secret's shape is refused at
/// the upload, naming it under `.recipe/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_in_the_recipe_is_refused_at_the_upload_and_the_box_is_kept() {
    let h = with_environments_and(1, upload_check_on("assistant")).await;
    let sock = h.sock("assistant");
    // A GitHub token's shape, from pieces.
    let token = format!("{}_{}", "ghp", "a1B2".repeat(9));
    let d = recipe(SIMPLE, &[("files/config.json", &format!("{{\"t\": \"{token}\"}}\n"))]);
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"]["code"].as_str()), (1, Some("refused"), Some("upload"), Some("broker_secret")), "{o:?}");
    assert!(v["error"]["message"].as_str().unwrap().contains(".recipe/files/config.json"), "{v}");
    assert!(v["kept"].as_str().is_some(), "the sandbox is kept: {v}");
    assert!(!o.stderr.contains(&token) && !o.stdout.contains(&token), "the token is never echoed");
}

// ------------------------------------------------------------------ a relay, for lost answers

/// What the relay does to the connection a rule matches.
#[derive(Clone, Copy, Debug)]
enum Do {
    /// The request is forwarded and applied; its answer is dropped: the client sees the connection close.
    DropAnswer,
    /// The request is never forwarded; the connection closes.
    DropBefore,
    /// The request is forwarded after this many ms.
    Hold(u64),
    /// The relay stops listening (its socket goes) as this request is forwarded: the next
    /// connection cannot be made.
    Unlink,
    /// `DropAnswer`, and the relay stops listening too.
    DropAnswerThenUnlink,
    /// The request is forwarded at once and applied; its answer is held this many ms (the
    /// broker acted, the client waits).
    HoldAnswer(u64),
    /// The request is forwarded once the test sets this flag (30 s at most).
    HoldUntil(&'static std::sync::atomic::AtomicBool),
    /// The request is never forwarded: this status and JSON body answer it.
    Canned(u16, &'static str),
    /// The request is forwarded and applied; this status and body answer it instead.
    Replace(u16, &'static str),
}

fn canned_answer(status: u16, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

#[derive(Debug)]
struct Rule {
    method: &'static str,
    /// Contained in the request target (path and query).
    target: &'static str,
    /// The matches let through before this rule acts.
    skip: u32,
    /// The times it acts.
    times: u32,
    what: Do,
    seen: u32,
}

fn rule(method: &'static str, target: &'static str, skip: u32, times: u32, what: Do) -> Rule {
    Rule { method, target, skip, times, what, seen: 0 }
}

/// A listener on a unix socket that forwards to the client's socket, and can hold or drop one
/// answer by method and path. The CLI is pointed at it.
fn relay(h: &H, rules: Vec<Rule>) -> PathBuf {
    relay_rec(h, rules).0
}

/// A request the relay saw: method, target, body.
type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String, Vec<u8>)>>>;

fn relay_rec(h: &H, rules: Vec<Rule>) -> (PathBuf, Seen) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen: Seen = Default::default();
    let seen_out = seen.clone();
    use tokio::net::{UnixListener, UnixStream};
    let up = h.sock("assistant");
    let sock = h.dir.join(format!("relay-{}.sock", N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();
    let rules = std::sync::Arc::new(std::sync::Mutex::new(rules));
    let gone = sock.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else { return };
            let (up, rules, gone, seen) = (up.clone(), rules.clone(), gone.clone(), seen.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                // A JSON body is read whole so the test can see it (an upload's is only counted).
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let want = text.split("content-length:").nth(1).and_then(|r| r.lines().next()).and_then(|n| n.trim().parse::<usize>().ok()).unwrap_or(0);
                let at = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                if text.contains("application/json") {
                    while head.len() - at < want {
                        match c.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                }
                let line = String::from_utf8_lossy(&head[..head.iter().position(|b| *b == b'\r').unwrap()]).into_owned();
                let mut w = line.split(' ');
                let (m, t) = (w.next().unwrap_or("").to_string(), w.next().unwrap_or("").to_string());
                seen.lock().unwrap().push((m.clone(), t.clone(), head[at.min(head.len())..].to_vec()));
                let act = {
                    let mut rs = rules.lock().unwrap();
                    let mut act = None;
                    for r in rs.iter_mut().filter(|r| r.method == m && t.contains(r.target)) {
                        r.seen += 1;
                        if r.seen > r.skip && r.seen <= r.skip + r.times && act.is_none() {
                            act = Some(r.what);
                        }
                    }
                    act
                };
                if let Some(Do::DropBefore) = act {
                    return;
                }
                if let Some(Do::Hold(ms)) = act {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                if let Some(Do::HoldUntil(flag)) = act {
                    for _ in 0..1500 {
                        if flag.load(std::sync::atomic::Ordering::SeqCst) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                if matches!(act, Some(Do::Unlink | Do::DropAnswerThenUnlink)) {
                    let _ = std::fs::remove_file(&gone);
                }
                if let Some(Do::Canned(st, body)) = act {
                    let _ = c.write_all(&canned_answer(st, body)).await;
                    return;
                }
                let Ok(mut u) = UnixStream::connect(&up).await else { return };
                if u.write_all(&head).await.is_err() {
                    return;
                }
                if let Some(Do::HoldAnswer(ms)) = act {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                if let Some(Do::Replace(st, body)) = act {
                    // The broker answers (it has acted); that answer is not passed on.
                    let mut b = [0u8; 1];
                    let _ = u.read(&mut b).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = c.write_all(&canned_answer(st, body)).await;
                    return;
                }
                if matches!(act, Some(Do::DropAnswer | Do::DropAnswerThenUnlink)) {
                    let (mut cr, _cw) = c.split();
                    let (mut ur, mut uw) = u.split();
                    // The request goes up whole; the first byte of the answer ends it.
                    let forward = async { let _ = tokio::io::copy(&mut cr, &mut uw).await; };
                    let first = async { let mut b = [0u8; 1]; let _ = ur.read(&mut b).await; };
                    tokio::select! { _ = forward => { let mut b = [0u8; 1]; let _ = ur.read(&mut b).await; }, _ = first => {} }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
            });
        }
    });
    (sock, seen_out)
}

/// A build through a relay with these rules: `(exit, stdout, stderr)` as `Out`.
async fn via(h: &H, rules: Vec<Rule>, args: &[&str]) -> Out {
    let s = relay(h, rules);
    hs(&s, args).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_answer_lost_once_is_sent_again_and_found_landed() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::DropAnswer)], &["environment", "build", "rust-web", path(&d)]).await;
    // The first landed (and took the sandbox); the second is broker_not_owner; the read finds made_from.
    assert_eq!((o.code, o.stdout.as_str()), (0, "rust-web  build 1  made\n"), "{o:?}");
    let o = hs(&h.sock("assistant"), &["--json", "environment", "show", "rust-web"]).await;
    assert!(json_of(&o)["made_from"].as_str().is_some(), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_answer_lost_and_the_read_does_not_confirm_it_is_exit_4() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    // The first GET of the environment (step 2) passes; the one after the lost answer is dropped.
    let rules = vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::DropAnswer), rule("GET", "/v1/environments/rust-web", 1, 1, Do::DropBefore)];
    let o = via(&h, rules, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"]["code"].as_str()), (4, Some("unknown"), Some("put"), Some("broker_not_owner")), "{o:?}");
    assert!(o.stderr.contains("hostside: the save may have landed (could not confirm it: hostside environment show rust-web)"), "{o:?}");
    assert_eq!(v["kept"], Value::Null);
    assert_eq!(v["expires_at"], Value::Null, "no sandbox is kept, so no expiry: {v}");
    // And a read that answers with another made_from is the same.
    let h = with_environments(1).await;
    let rules = vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::DropAnswer)];
    // Another build lands in between: not reproducible with one client; the dropped read above stands for it.
    let _ = (h, rules);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_not_answered_twice_is_exit_4_with_the_save_line() {
    let h = with_environments(1).await;
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\ngrants = []\nmem = \"512M\"\n", &[]);
    let (o, v, seen) = through(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 2, Do::DropAnswer)], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["kept"].clone(), v["expires_at"].clone()), (4, Some("unknown"), Value::Null, Value::Null), "{o:?}");
    // Exactly one more try, with the same body: never a third.
    let puts: Vec<Vec<u8>> = seen.lock().unwrap().iter().filter(|(m, t, _)| m == "PUT" && t.contains("/v1/environments/rust-web")).map(|r| r.2.clone()).collect();
    assert_eq!(puts.len(), 2, "{puts:?}");
    assert_eq!(puts[0], puts[1], "the same body both times");
    assert!(o.stderr.contains("hostside: the broker did not answer the save twice; it may have landed: hostside environment show rust-web names assistant-"), "{o:?}");
    assert!(o.stderr.contains("hostside: if it did not, finish it: hostside environment save rust-web assistant-") && o.stderr.contains(" --mem 512M"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_not_answered_is_exit_4_and_a_sandbox_may_exist() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("POST", "/v1/sandboxes", 0, 1, Do::DropAnswer)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone(), v["error"].clone()), (4, Some("unknown"), Some("create"), Value::Null, Value::Null), "{o:?}");
    assert!(o.stderr.contains("the create was sent and not answered: a sandbox may have been made (hostside ls"), "{o:?}");
}

/// A call not answered after the create: exit 1, the sandbox stopped and kept, no environment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_not_answered_after_the_create_keep_the_sandbox() {
    for (rules, step, said) in [
        (vec![rule("PUT", "/files", 0, 1, Do::DropBefore)], "upload", "the broker did not answer the upload"),
        (vec![rule("POST", "/commands", 0, 1, Do::DropBefore)], "setup", "the broker did not answer the start of setup.sh"),
        (vec![rule("GET", "/commands/c-1?wait=", 0, 1, Do::DropBefore)], "setup", "the broker did not answer the wait on setup.sh"),
    ] {
        let h = with_environments(1).await;
        let d = recipe(SIMPLE, &[]);
        let o = via(&h, rules, &["--json", "environment", "build", "rust-web", path(&d)]).await;
        let v = json_of(&o);
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"].clone(), v["command"].clone()), (1, Some("refused"), Some(step), Value::Null, Value::Null), "{said}: {o:?}");
        assert!(o.stderr.contains(said), "{said}: {o:?}");
        assert!(v["kept"].as_str().is_some(), "{v}");
        assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n");
    }
}

/// The stop of step 6 not answered: kept, and may still run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_not_answered_leaves_the_sandbox_possibly_running() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("POST", "/stop", 0, 1, Do::DropBefore)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["expires_at"].clone()), (1, Some("refused"), Some("stop"), Value::Null), "{o:?}");
    assert!(o.stderr.contains("hostside: the broker did not answer the stop"), "{o:?}");
    let name = v["kept"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert!(o.stderr.contains(&format!("hostside: the build failed; {name} is kept, and may still run: hostside stop {name}")), "{o:?}");
}

/// The log read ends early: said, and the command's object decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_read_that_ends_early_does_not_decide_the_build() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("GET", "/logs", 0, 1, Do::DropBefore)], &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!((o.code, o.stdout.as_str()), (0, "rust-web  build 1  made\n"), "{o:?}");
    assert!(o.stderr.contains("hostside: the log is no longer followed (") && o.stderr.contains("); waiting for setup.sh to end"), "{o:?}");
}

/// The seal failing at the `PUT`: exit 4 with the may-be-sealed lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_that_may_have_sealed_the_disk_is_exit_4() {
    let h = with_environments(1).await;
    h.fake.lock().unwrap().seal_fails_after_marking = true;
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\ngrants = []\n", &[]);
    let o = hs(&h.sock("assistant"), &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (4, Some("unknown"), Some("put")), "{o:?}");
    assert!(matches!(v["error"]["code"].as_str(), Some("broker_upstream" | "broker_internal")), "{v}");
    h.fake.lock().unwrap().seal_fails_after_marking = true;
    let o = hs(&h.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 4, "{o:?}");
    assert!(o.stderr.contains("hostside: the environment may not be saved; assistant-") && o.stderr.contains("is kept, and its disk may be sealed"), "{o:?}");
    assert!(!o.stderr.contains("look at it:") && !o.stderr.contains("its log:"), "{o:?}");
    assert!(o.stderr.contains("hostside: finish it:      hostside environment save rust-web ") && o.stderr.contains("hostside: or delete it:   hostside rm "), "{o:?}");
}

// ------------------------------------------------------------------ signals

async fn spawn_build(sock: &Path, d: &Path) -> tokio::process::Child {
    hostside_cmd()
        .arg("--sock")
        .arg(sock)
        .args(["--json", "environment", "build", "rust-web", path(d)])
        .env_remove("HOSTSIDE_SOCK")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn sig(child: &tokio::process::Child) {
    unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGINT) };
}

async fn ended(child: tokio::process::Child) -> (Option<i32>, Value, String) {
    let o = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output()).await.unwrap().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    (o.status.code(), serde_json::from_str(&out).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_before_the_create_made_nothing() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![rule("GET", "/v1/status", 0, 1, Do::Hold(3000))]);
    let c = spawn_build(&s, &d).await;
    wait_seen(&seen, "GET", "/v1/status", 1).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert!(err.contains("hostside: interrupted; nothing was made"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["kept"].clone()), (Some("interrupted"), Value::Null), "{v}");
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_with_the_create_in_flight_says_a_sandbox_may_exist() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![rule("POST", "/v1/sandboxes", 0, 1, Do::HoldAnswer(3000))]);
    let c = spawn_build(&s, &d).await;
    wait_seen(&seen, "POST", "/v1/sandboxes", 1).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert!(err.contains("hostside: interrupted; a sandbox may have been made (hostside ls)"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (Some("interrupted"), Some("create"), Value::Null), "{v}");
    // The create was sent and applied: the sandbox exists (its boot may still be under way).
    let t0 = std::time::Instant::now();
    while h.fake.lock().unwrap().vms.len() != 1 {
        assert!(t0.elapsed() < Duration::from_secs(20), "no sandbox was made");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(hs(&h.sock("assistant"), &["ls"]).await.stdout.contains("assistant-"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_with_the_put_in_flight_lets_it_run_to_its_end() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::HoldAnswer(1500))]);
    let c = spawn_build(&s, &d).await;
    wait_seen(&seen, "PUT", "/v1/environments/rust-web", 1).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (Some("interrupted"), Some("put"), Value::Null), "{v}");
    assert!(err.contains("hostside: interrupted during the save, which runs to its end without hostside: hostside environment show rust-web names assistant-"), "{err}");
    // The PUT was sent and applied: the environment exists and its made_from names the sandbox.
    let t0 = std::time::Instant::now();
    let e = loop {
        let o = hs(&h.sock("assistant"), &["--json", "environment", "show", "rust-web"]).await;
        if o.code == 0 {
            break json_of(&o);
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "the save never landed: {o:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(err.contains(e["made_from"].as_str().unwrap_or("(none)")), "{err} / {e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_signal_exits_at_once_with_the_object_as_it_stands() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Never);
    // The stop after the interruption is held, so the second signal comes during it.
    let s = relay(&h, vec![rule("POST", "/stop", 0, 1, Do::Hold(5000))]);
    let c = spawn_build(&s, &d).await;
    let t0 = std::time::Instant::now();
    loop {
        let running = h.fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("/work/.recipe/setup.sh")));
        if running {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    sig(&c);
    tokio::time::sleep(Duration::from_millis(500)).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert!(err.contains("hostside: interrupted again; left as it is"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["expires_at"].clone()), (Some("interrupted"), Some("setup"), Value::Null), "{v}");
    assert!(v["kept"].as_str().is_some(), "{v}");
}

/// The socket cannot be connected to: nothing was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_cannot_be_made_is_exit_1() {
    let d = recipe(SIMPLE, &[]);
    let o = hs(Path::new("/nonexistent/api.sock"), &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("read"), Value::Null), "{o:?}");
    assert!(o.stderr.contains("cannot connect to the broker at /nonexistent/api.sock"), "{o:?}");
}

/// A short directory under /tmp: a socket path is limited to about 100 bytes, and
/// `std::env::temp_dir()` may follow a long `$TMPDIR`. Its real path, as the client says it
/// (`/tmp` is a link on a Mac).
fn short_dir(tag: &str) -> PathBuf {
    keep(tempfile::Builder::new().prefix(&format!("hs-cli-{tag}-")).tempdir_in(std::fs::canonicalize("/tmp").unwrap()).unwrap())
}

/// A socket file that nobody ever listened on. Not a listener bound and dropped: a child that another
/// test starts at that moment holds a copy of it from its fork to its exec, and a connection is still
/// taken until then (HS-298).
fn stale_socket(path: &Path) {
    tokio::net::UnixSocket::new_stream().unwrap().bind(path).unwrap();
}

/// A socket file nobody listens on. The message
/// keeps its exit and its first line, and names both causes of a refused socket file (HS-133).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_socket_names_the_tunnel_and_the_broker() {
    let dir = short_dir("stale");
    let sock = dir.join("api.sock");
    stale_socket(&sock);
    let o = hs(&sock, &["status"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    let lines: Vec<&str> = o.stderr.lines().collect();
    assert_eq!(lines.first().copied().unwrap_or_default(), format!("hostside: cannot connect to the broker at {}: {} (pass --sock PATH or set HOSTSIDE_SOCK)", sock.display(), std::io::Error::from_raw_os_error(libc::ECONNREFUSED)), "{o:?}");
    assert_eq!(lines.get(1).copied().unwrap_or_default(), "  nothing is listening on this socket: if it is forwarded, over SSH or from a virtual machine, the forward is not running (start it again); on the host itself, check that hostsided is running", "{o:?}");
}

/// The path is connected to as given; its printed form has its doubled separators collapsed (HS-133).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_doubled_slash_in_the_socket_path_prints_as_one() {
    let dir = short_dir("slash");
    let sock = dir.join("api.sock");
    stale_socket(&sock);
    let doubled = format!("{}//api.sock", dir.display());
    let o = hs(Path::new(&doubled), &["status"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.lines().next().is_some_and(|l| l.starts_with(&format!("hostside: cannot connect to the broker at {}:", sock.display()))), "{o:?}");
    assert!(!o.stderr.contains("//"), "{o:?}");
}

/// A path that is not there is not a stale socket: the one line, with no hint (HS-133).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socket_path_that_is_not_there_keeps_the_one_line() {
    let o = hs(Path::new("/nonexistent/hs133.sock"), &["status"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("cannot connect to the broker at /nonexistent/hs133.sock"), "{o:?}");
    assert!(!o.stderr.contains("nothing is listening"), "{o:?}");
}

/// A regular file at the path is not a stale socket: the one line, with no hint (HS-133).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_regular_file_at_the_socket_path_keeps_the_one_line() {
    let dir = short_dir("file");
    let sock = dir.join("api.sock");
    std::fs::write(&sock, b"not a socket").unwrap();
    let o = hs(&sock, &["status"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains(&format!("cannot connect to the broker at {}", sock.display())), "{o:?}");
    assert!(!o.stderr.contains("nothing is listening"), "{o:?}");
}

/// The socket is looked for after the recipe: a bad recipe is exit 2 with none, and a good one
/// with none is exit 1 at `read`, the object under --json.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_socket_is_looked_for_after_the_recipe() {
    let run = |args: Vec<String>| async move {
        let mut cmd = hostside_cmd();
        cmd.args(&args).env_remove("HOSTSIDE_SOCK").env("USER", "").env("LOGNAME", "").env("HOME", "/nonexistent").env_remove("SUDO_USER");
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let o = cmd.spawn().unwrap().wait_with_output().await.unwrap();
        Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
    };
    let bad = recipe("frob = 1\n", &[]);
    let o = run(vec!["environment".into(), "build".into(), "rust-web".into(), path(&bad).into()]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(!o.stderr.contains("socket"), "{o:?}");
    // (A good recipe with no socket is the library's `find` failing; a test of it here would read the machine's own sockets.)
}

/// A file of the directory that cannot be read is a problem of the recipe: exit 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_file_is_a_recipe_problem() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root reads anything
    }
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[("files/secret.txt", "x")]);
    std::fs::set_permissions(d.join("files/secret.txt"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let o = hs(&h.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains(&format!("hostside: {}/files/secret.txt: Permission denied (os error 13)", path(&d))), "{o:?}");
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
}

/// A signal once the stop of a failed build is under way ends it at once, as it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_during_the_stop_of_a_failure_exits_at_once() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![b"x\n".to_vec()], exit: 3 });
    let (s, seen) = relay_rec(&h, vec![rule("POST", "/stop", 0, 1, Do::Hold(5000))]);
    let c = spawn_build(&s, &d).await;
    wait_seen(&seen, "POST", "/stop", 1).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert!(err.contains("hostside: interrupted; left as it is"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["expires_at"].clone()), (Some("interrupted"), Some("setup"), Value::Null), "{v}");
    assert_eq!(v["command"]["exit_code"], json!(3), "{v}");
}

/// A failed script whose log read ended early has no `output_tail`: its log is the `its log` line's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_script_with_an_early_log_end_has_a_null_tail() {
    let h = with_environments(1).await;
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![b"x\n".to_vec()], exit: 127 });
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("GET", "/logs", 0, 1, Do::DropBefore)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["output_tail"].clone()), (3, Some("failed"), Value::Null), "{o:?}");
    assert!(o.stderr.contains("hostside: setup.sh exited 127 (it, or a program it ran, could not be run"), "{o:?}");
}

/// Each way the script or the removal can end without success: the line, exit 3, the step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_failure_of_a_command_of_the_build() {
    for (argv0, prog, step, said) in [
        ("/work/.recipe/setup.sh", Program::Signalled { stderr: b"killed\n".to_vec(), signal: "SIGKILL" }, "setup", "setup.sh was ended by SIGKILL"),
        ("/work/.recipe/setup.sh", Program::SpawnFail, "setup", "setup.sh could not be started (the agent could not fork it or open its pipes)"),
        ("rm", Program::Instant { stderr: vec![], stdout: vec![], exit: 1 }, "remove", "removing /work/.recipe exited 1"),
    ] {
        let h = with_environments(1).await;
        program(&h, argv0, prog);
        let d = recipe(SIMPLE, &[]);
        let o = hs(&h.sock("assistant"), &["--json", "environment", "build", "rust-web", path(&d)]).await;
        let v = json_of(&o);
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some(step)), "{said}: {o:?}");
        assert!(o.stderr.contains(&format!("hostside: {said}")), "{said}: {o:?}");
        assert!(v["command"].is_object() && v["kept"].as_str().is_some(), "{v}");
        if step == "remove" {
            assert_eq!(v["output_tail"], Value::Null, "a removal's log is not read: {v}");
        }
        assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n", "no PUT was sent");
    }
}

/// A, then B on A, then A again: B reads stale, and `--if-changed` builds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn if_changed_builds_a_stale_one() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let a = recipe(SIMPLE, &[]);
    let b = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"base\"\n", &[]);
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&a)]).await.code, 0);
    assert_eq!(hs(&sock, &["environment", "build", "top", path(&b)]).await.code, 0);
    let o = hs(&sock, &["environment", "build", "top", path(&b), "--if-changed"]).await;
    assert!(o.stdout.ends_with("  unchanged\n"), "{o:?}");
    // A again (a changed file makes it a new build): B is stale.
    std::fs::write(a.join("extra"), "1").unwrap();
    let o = hs(&sock, &["environment", "build", "base", path(&a)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["--json", "environment", "show", "top"]).await;
    assert_eq!(json_of(&o)["stale"], json!(true), "{o:?}");
    let o = hs(&sock, &["environment", "build", "top", path(&b), "--if-changed"]).await;
    assert!(o.stdout.ends_with("  replaced\n"), "builds it: {o:?}");
    assert!(o.stderr.contains(", on base@"), "{o:?}");
}

/// "X is stale" is a note: said when every check passed, not when one failed, and never one of
/// the failure object's `lines`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stale_note_is_said_only_when_the_checks_pass() {
    let h = with_environments(3).await;
    let sock = h.sock("assistant");
    let a = recipe(SIMPLE, &[]);
    let b = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"base\"\n", &[]);
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&a)]).await.code, 0);
    assert_eq!(hs(&sock, &["environment", "build", "mid", path(&b)]).await.code, 0);
    std::fs::write(a.join("extra"), "1").unwrap();
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&a)]).await.code, 0); // mid is stale now
    let note = "hostside: mid is stale, so top will be too; build mid again, then top, to clear it";
    // Passing checks: the note is said.
    let ok = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"mid\"\n", &[]);
    let o = hs(&sock, &["environment", "build", "top", path(&ok)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains(note), "{o:?}");
    // A failing check: no note, and not in `lines`.
    let bad = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"mid\"\nmem = \"900G\"\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "top2", path(&bad)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["step"].as_str()), (1, Some("checks")), "{o:?}");
    assert!(!o.stderr.contains("is stale"), "{o:?}");
    assert!(!v["lines"].to_string().contains("stale"), "{v}");
}

// ------------------------------------------------------------------ the fake runner's own ends

/// Waits until the fake has a command started with this argv[0] that has not ended.
async fn running(h: &H, argv0: &str) {
    let t0 = std::time::Instant::now();
    loop {
        if h.fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some(argv0) && c.exit.is_none())) {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "{argv0} never ran");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn build_json(h: &H, d: &Path) -> (Out, Value) {
    let o = hs(&h.sock("assistant"), &["--json", "environment", "build", "rust-web", path(d)]).await;
    let v = json_of(&o);
    (o, v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_oom_killer_fails_and_the_log_cap_preserves_the_scripts_exit() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    // The fake's knob marks the command `oom` where its program ends with an exit code.
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 1 });
    h.fake.lock().unwrap().oom_next = true;
    let (o, v) = build_json(&h, &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some("setup")), "{o:?}");
    assert!(o.stderr.lines().any(|l| l.starts_with("hostside: setup.sh ") && l.ends_with("(the guest ran out of memory)")), "{o:?}");
    assert_eq!(v["command"]["oom"], json!(true), "{v}");

    let h = with_environments(1).await;
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 0 });
    h.fake.lock().unwrap().capped_next = true;
    let o = hs(&h.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    built(&o.stdout, "rust-web", "made");
    assert!(o.stderr.contains("setup.sh exited 0"), "{o:?}");
    assert!(o.stderr.contains("output past the cap was not kept"), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_lost_during_the_script_is_lost_and_kept() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Never);
    let hh = h.fake.clone();
    let crasher = tokio::spawn({
        let hs_ = hh.clone();
        async move {
            let t0 = std::time::Instant::now();
            loop {
                let up = hs_.lock().unwrap().vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("/work/.recipe/setup.sh") && c.exit.is_none()));
                if up || t0.elapsed() > Duration::from_secs(20) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut g = hs_.lock().unwrap();
            let id = g.vms.keys().next().cloned().unwrap();
            g.crash(&id);
        }
    });
    let (o, v) = build_json(&h, &d).await;
    crasher.await.unwrap();
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some("setup")), "{o:?}");
    assert_eq!(v["command"]["status"], json!("lost"), "{v}");
    assert!(o.stderr.contains("hostside: setup.sh was lost: the session ended under it (its timeout, a stop, a crash, or the host out of memory: hostside console assistant-"), "{o:?}");
    assert!(v["kept"].as_str().is_some(), "{v}");
    assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n");
}

/// Setup succeeds and the guest is lost before the removal ends: no PUT, the sandbox kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ended_before_the_removal_saves_nothing() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "rm", Program::Never);
    let fake = h.fake.clone();
    let crasher = tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        loop {
            let up = fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("rm") && c.exit.is_none()));
            if up || t0.elapsed() > Duration::from_secs(20) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut g = fake.lock().unwrap();
        let id = g.vms.keys().next().cloned().unwrap();
        g.crash(&id);
    });
    let (o, v) = build_json(&h, &d).await;
    crasher.await.unwrap();
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some("remove")), "{o:?}");
    assert!(o.stderr.contains("hostside: removing /work/.recipe was lost: the session ended under it"), "{o:?}");
    assert!(v["kept"].as_str().is_some(), "{v}");
    assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n", "no PUT was sent");
}

/// The stop of step 6 refused with some other code: kept, may still run, exit 1, no PUT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_refused_with_another_code_keeps_the_sandbox_as_possibly_running() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "boom"}})));
    let (o, v) = build_json(&h, &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (1, Some("refused"), Some("stop")), "{o:?}");
    assert!(v["error"]["code"].as_str().is_some(), "{v}");
    let name = v["kept"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert!(o.stderr.contains(&format!("hostside: the build failed; {name} is kept, and may still run: hostside stop {name}")), "{o:?}");
    assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n");
}

/// The guest lost during the script, and then step 7's stop finds no sandbox: gone, nothing kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_lost_and_then_gone_at_the_failures_stop_keeps_nothing() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Never);
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 404, json!({"error": {"code": "not_found", "message": "no such vm"}})));
    let fake = h.fake.clone();
    let crasher = tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        loop {
            let up = fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.values().any(|c| c.argv.first().map(String::as_str) == Some("/work/.recipe/setup.sh") && c.exit.is_none()));
            if up || t0.elapsed() > Duration::from_secs(20) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut g = fake.lock().unwrap();
        let id = g.vms.keys().next().cloned().unwrap();
        g.crash(&id);
    });
    let (o, v) = build_json(&h, &d).await;
    crasher.await.unwrap();
    assert_eq!((o.code, v["outcome"].as_str(), v["kept"].clone(), v["expires_at"].clone()), (3, Some("failed"), Value::Null, Value::Null), "{o:?}");
    assert!(o.stderr.contains("is gone; nothing is kept"), "{o:?}");
    assert_eq!(v["command"]["status"], json!("lost"), "{v}");
}

// ------------------------------------------------------------------ connections not made

/// A call whose connection could not be made was not sent: exit 1 at any step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_that_cannot_connect_made_nothing() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("GET", "/v1/status", 0, 1, Do::Unlink)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone(), v["error"].clone()), (1, Some("refused"), Some("create"), Value::Null, Value::Null), "{o:?}");
    assert!(o.stderr.contains("hostside: cannot connect to the broker at "), "{o:?}");
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_that_cannot_connect_keeps_the_sandbox_that_may_still_run() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("POST", "/v1/sandboxes", 0, 1, Do::Unlink)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"].clone(), v["command"].clone()), (1, Some("refused"), Some("upload"), Value::Null, Value::Null), "{o:?}");
    let name = v["kept"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert!(o.stderr.contains("hostside: cannot connect to the broker at "), "{o:?}");
    // The stop of step 7 could not connect either: the sandbox may still run.
    assert!(o.stderr.contains(&format!("is kept, and may still run: hostside stop {name}")), "{o:?}");
    assert_eq!(v["expires_at"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_that_cannot_connect_on_either_try_saved_nothing() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("POST", "/stop", 0, 1, Do::Unlink)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["error"].clone()), (1, Some("refused"), Some("put"), Value::Null), "{o:?}");
    let name = v["kept"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert!(v["expires_at"].as_str().is_some(), "from step 6's stop: {v}");
    assert!(o.stderr.contains("hostside: cannot connect to the broker at "), "{o:?}");
    assert!(o.stderr.contains(&format!("hostside: the environment was not saved; {name} is kept, stopped (expires ")), "{o:?}");
    let o = hs(&h.sock("assistant"), &["environment", "ls"]).await;
    assert_eq!(o.stdout, "no environments\n", "{o:?}");
}

/// The first PUT sent and its answer lost, the second not connected: one try was sent, so exit 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_sent_and_lost_then_not_connected_is_exit_4() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let o = via(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::DropAnswerThenUnlink)], &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone(), v["error"].clone()), (4, Some("unknown"), Some("put"), Value::Null, Value::Null), "{o:?}");
    assert!(o.stderr.contains("hostside: the broker did not answer the save twice; it may have landed: hostside environment show rust-web names assistant-"), "{o:?}");
}

/// The first PUT landed, its answer was lost, and another save replaced the environment before
/// the read: a different `made_from`, exit 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_put_answer_and_another_made_from_is_exit_4() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    // The read after the lost answer is held, while the test saves the environment from another sandbox.
    static RELEASE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let rules = vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::DropAnswer), rule("GET", "/v1/environments/rust-web", 1, 1, Do::HoldUntil(&RELEASE))];
    let s = relay(&h, rules);
    let child = spawn_build(&s, &d).await;
    let t0 = std::time::Instant::now();
    loop {
        if hs(&sock, &["environment", "ls"]).await.stdout.contains("rust-web") {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let o = hs(&sock, &["new", "--task", "other", "--keep", "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let other = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["stop", &other]).await.code, 0);
    let o = hs(&sock, &["environment", "save", "rust-web", &other, "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    // The replacement is in: the build's read may go through.
    RELEASE.store(true, std::sync::atomic::Ordering::SeqCst);
    let (code, v, err) = ended(child).await;
    assert_eq!(code, Some(4), "{err}");
    assert!(err.contains("hostside: the save may have landed, and the environment changed since: hostside environment show rust-web"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["error"]["code"].as_str(), v["kept"].clone()), (Some("unknown"), Some("put"), Some("broker_not_owner"), Value::Null), "{v}");
}

/// The script holds while the client's place for environments is filled through the API: the
/// `PUT` is `broker_quota`, nothing is saved, the sandbox is kept and still resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_refused_for_the_quota_keeps_the_sandbox() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Held { stdout: b"working\n".to_vec(), exit: 0 });
    let child = spawn_build(&sock, &d).await;
    running(&h, "/work/.recipe/setup.sh").await;
    // Fill the one place.
    let o = hs(&sock, &["new", "--task", "filler", "--keep", "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let filler = o.stdout.trim().to_string();
    assert_eq!(hs(&sock, &["stop", &filler]).await.code, 0);
    let o = hs(&sock, &["environment", "save", "other", &filler, "--profile", "deps-npm"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    h.fake.lock().unwrap().release = true;
    let (code, v, err) = ended(child).await;
    assert_eq!(code, Some(1), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["error"]["code"].as_str()), (Some("refused"), Some("put"), Some("broker_quota")), "{v}");
    let name = v["kept"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert!(err.contains(&format!("hostside: the environment was not saved; {name} is kept, stopped (expires ")), "{err}");
    let o = hs(&sock, &["resume", &name]).await;
    assert_eq!(o.code, 0, "the sandbox still resumes: {o:?}");
}

// ------------------------------------------------------------------ what a build leaves and sends

/// A failed rebuild leaves the existing environment at its build; the kept sandbox expires after
/// `keep_failed`; and its log reads after a resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_rebuild_keeps_the_build_the_expiry_and_a_log_that_reads_after_resume() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    let b1 = built(&o.stdout, "rust-web", "made");
    let again = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nkeep_failed = \"2h\"\n", &[("more", "1")]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![b"the script said this\n".to_vec()], exit: 3 });
    let o = hs(&sock, &["environment", "build", "rust-web", path(&again)]).await;
    assert_eq!(o.code, 3, "{o:?}");
    // keep_failed: the expiry is about two hours out.
    let line = o.stderr.lines().find(|l| l.starts_with("hostside: the build failed;")).unwrap_or_else(|| panic!("{o:?}"));
    assert!(line.contains("(expires in 1h5") || line.contains("(expires in 2h"), "{line}");
    // The environment is as it was.
    let o2 = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    assert_eq!(json_of(&o2)["build"], json!(b1), "{o2:?}");
    // The kept sandbox resumes, and its log is there.
    let name = o.stderr.lines().find_map(|l| l.strip_prefix("hostside: look at it:     hostside resume ")).unwrap().trim().to_string();
    let id = o.stderr.lines().find_map(|l| l.split(&format!("hostside logs {name} ")).nth(1)).unwrap().trim().to_string();
    assert_eq!(hs(&sock, &["resume", &name]).await.code, 0);
    let o = hs(&sock, &["logs", &name, &id]).await;
    assert!(o.stdout.contains("the script said this"), "{o:?}");
}

/// A build on another environment: the create names it as its source, keeps the sandbox, takes no
/// grants, and the `rm` comes before the upload.
#[allow(clippy::await_holding_lock)] // the guard is dropped before every await; clippy cannot see the drop
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_create_body_of_a_build_on_another_environment() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let base = recipe(SIMPLE, &[]);
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&base)]).await.code, 0);
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"base\"\nkeep_failed = \"3h\"\n", &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "top", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seen = seen.lock().unwrap();
    let create = seen.iter().find(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").unwrap_or_else(|| panic!("{seen:?}"));
    let body: Value = serde_json::from_slice(&create.2).unwrap();
    assert_eq!(body["source"], json!({"environment": "base"}), "{body}");
    assert_eq!(body["persistent"], json!(true));
    assert_eq!(body["grants"], json!([]), "a recipe naming no grant set asks for none (the test config has no default grant set, so this does not show the default is overridden)");
    assert_eq!(body["snapshot_expiry_ms"], json!(10_800_000));
    assert!(body.get("task").is_none() && body.get("env").is_none(), "{body}");
    // The removal of the recipe the disk beneath holds comes before the upload.
    #[allow(clippy::type_complexity)]
    let at = |pred: &dyn Fn(&(String, String, Vec<u8>)) -> bool| seen.iter().position(pred).unwrap_or_else(|| panic!("{seen:?}"));
    let rm1 = at(&|r| r.0 == "POST" && r.1.ends_with("/commands") && String::from_utf8_lossy(&r.2).contains("\"rm\""));
    let up = at(&|r| r.0 == "PUT" && r.1.contains("/files?cwd=/work"));
    assert!(rm1 < up, "{seen:?}");
    drop(seen);
    let o = hs(&sock, &["--json", "environment", "show", "top"]).await;
    assert!(json_of(&o)["made_from"].is_string());
}

/// `--wait` belongs only to the build sandbox's create; an ordinary build remains unchanged.
#[allow(clippy::await_holding_lock)] // the guard is dropped before every await; clippy cannot see the drop
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_wait_is_sent_only_on_its_create() {
    let h = with_environments(2).await;
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "with-wait", path(&d), "--wait", "10m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seen = seen.lock().unwrap();
    let creates = seen.iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").collect::<Vec<_>>();
    assert_eq!(creates.len(), 1, "{seen:?}");
    assert_eq!(serde_json::from_slice::<Value>(&creates[0].2).unwrap()["wait_ms"], json!(600_000));
    assert!(seen.iter().filter(|(m, _, _)| m == "POST").filter_map(|(_, _, b)| serde_json::from_slice::<Value>(b).ok()).skip(1).all(|b| b.get("wait_ms").is_none()), "{seen:?}");
    drop(seen);

    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "without-wait", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seen = seen.lock().unwrap();
    let create = seen.iter().find(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").unwrap_or_else(|| panic!("{seen:?}"));
    assert!(serde_json::from_slice::<Value>(&create.2).unwrap().get("wait_ms").is_none());
}

/// A long-waiting build create says how to inspect its queueing exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_wait_notice_is_delayed_once_and_only_with_wait() {
    const NOTICE: &str = "hostside: this call may be waiting for room; hostside status shows it";
    let notices = |o: &Out| o.stderr.lines().filter(|line| *line == NOTICE).count();
    let h = with_environments(3).await;
    let d = recipe(SIMPLE, &[]);

    let o = via(
        &h,
        vec![rule("POST", "/v1/sandboxes", 0, 1, Do::HoldAnswer(2500))],
        &["environment", "build", "delayed", path(&d), "--wait", "10m"],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(notices(&o), 1, "{o:?}");

    let o = via(&h, vec![], &["environment", "build", "immediate", path(&d), "--wait", "10m"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(notices(&o), 0, "{o:?}");

    let o = via(
        &h,
        vec![rule("POST", "/v1/sandboxes", 0, 1, Do::HoldAnswer(2500))],
        &["environment", "build", "without-wait", path(&d)],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(notices(&o), 0, "{o:?}");
}

/// A signal while the script runs: SIGTERM (15) to it, then a wait of up to 3 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_sends_the_script_signal_15_and_waits_up_to_3_seconds() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Never);
    let (s, seen) = relay_rec(&h, vec![]);
    let c = spawn_build(&s, &d).await;
    running(&h, "/work/.recipe/setup.sh").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    sig(&c);
    let (code, _v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    let seen = seen.lock().unwrap();
    let k = seen.iter().position(|r| r.0 == "POST" && r.1.ends_with("/kill")).unwrap_or_else(|| panic!("{seen:?}"));
    assert_eq!(serde_json::from_slice::<Value>(&seen[k].2).unwrap(), json!({"signal": 15}));
    assert!(seen[k + 1..].iter().any(|r| r.0 == "GET" && r.1.contains("?wait=3")), "{seen:?}");
    let stop = seen.iter().position(|r| r.0 == "POST" && r.1.ends_with("/stop")).unwrap();
    assert!(k < stop, "the stop comes after the kill");
}

// ------------------------------------------------------------------ review 2

/// L1: a signal during step 6's stop is let finish, the `PUT` is not sent, and the build ends
/// as step 7 does: step `stop`, the sandbox kept, the expiry from the stop's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_during_the_stop_of_the_save_ends_as_an_interrupted_failure() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![rule("POST", "/stop", 0, 1, Do::Hold(1500))]);
    let c = spawn_build(&s, &d).await;
    wait_seen(&seen, "POST", "/stop", 1).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str()), (Some("interrupted"), Some("stop")), "{v}");
    assert!(v["kept"].as_str().is_some(), "{v}");
    assert!(v["expires_at"].as_str().is_some(), "{v}");
    assert!(err.contains("interrupted; ") && err.contains("is kept, stopped ("), "{err}");
    assert!(!err.contains("environment show"), "{err}");
    assert!(!seen.lock().unwrap().iter().any(|(m, t, _)| m == "PUT" && t.contains("/environments/")), "the PUT was sent");
    assert!(h.fake.lock().unwrap().vms.len() == 1);
}

/// A signal at the read of the status, during the upload and during the removal: exit 130, the step where
/// it came, and the sandbox kept and stopped once one was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_at_the_read_the_upload_and_the_removal() {
    for (rules, method, target, nth, step, made) in [
        (rule("GET", "/v1/status", 0, 1, Do::Hold(3000)), "GET", "/v1/status", 1, "read", false),
        (rule("PUT", "/files", 0, 1, Do::Hold(3000)), "PUT", "/files", 1, "upload", true),
        (rule("POST", "/commands", 1, 1, Do::Hold(3000)), "POST", "/commands", 2, "remove", true),
    ] {
        let h = with_environments(1).await;
        let d = recipe(SIMPLE, &[]);
        let (s, seen) = relay_rec(&h, vec![rules]);
        let c = spawn_build(&s, &d).await;
        wait_seen(&seen, method, target, nth).await;
        sig(&c);
        let (code, v, err) = ended(c).await;
        assert_eq!(code, Some(130), "{step}: {err}");
        assert_eq!((v["outcome"].as_str(), v["step"].as_str()), (Some("interrupted"), Some(step)), "{step}: {v}");
        assert_eq!(v["kept"].as_str().is_some(), made, "{step}: {v}");
        if made {
            assert!(err.contains("is kept, stopped ("), "{step}: {err}");
        } else {
            assert!(err.contains("interrupted; nothing was made"), "{step}: {err}");
        }
    }
}

// ------------------------------------------------------------------ canned answers

const NO: &str = r#"{"error":{"code":"broker_not_allowed","message":"not for you"}}"#;
const NOT_FOUND: &str = r#"{"error":{"code":"broker_not_found","message":"no such thing"}}"#;
const NOT_OWNER: &str = r#"{"error":{"code":"broker_not_owner","message":"not yours"}}"#;

/// A build under `--json` through a relay with these rules: the output, the object and what
/// the relay saw.
async fn through(h: &H, rules: Vec<Rule>, d: &Path) -> (Out, Value, Seen) {
    let (s, seen) = relay_rec(h, rules);
    let o = hs(&s, &["--json", "environment", "build", "rust-web", path(d)]).await;
    let v = json_of(&o);
    (o, v, seen)
}

/// Waits until the relay has seen the `nth` (1-based) request of this method and target: the
/// build is then in the call, and a signal now lands in it.
async fn wait_seen(seen: &Seen, method: &str, target: &str, nth: usize) {
    let t0 = std::time::Instant::now();
    while saw(seen, method, target) < nth {
        assert!(t0.elapsed() < Duration::from_secs(30), "the relay never saw {method} {target}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn saw(seen: &Seen, method: &str, target: &str) -> usize {
    seen.lock().unwrap().iter().filter(|(m, t, _)| m == method && t.contains(target)).count()
}

/// A status with no `allow_all_profiles`: exit 1 at `checks`, the line in `lines`, nothing made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broker_too_old_is_refused_at_the_checks_and_nothing_is_made() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (o, v, seen) = through(&h, vec![rule("GET", "/v1/status", 0, 1, Do::Canned(200, r#"{"profiles":[],"grants":[],"grant_sets":{},"caps":{},"usage":{}}"#))], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("checks"), Value::Null), "{o:?}");
    assert_eq!(v["lines"], json!(["the broker is too old to build from a recipe (its status has no allow_all_profiles)"]), "{v}");
    assert_eq!(saw(&seen, "POST", "/v1/sandboxes"), 0);
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
}

/// The broker refuses a call: exit 1 at its step, the refusal as `error`, and what is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_at_the_create_the_reads_and_the_stop() {
    // (rule, step, whether a sandbox is kept, whether it may still run)
    let rows: Vec<(Rule, &str, bool)> = vec![
        (rule("POST", "/v1/sandboxes", 0, 1, Do::Canned(403, NO)), "create", false),
        (rule("GET", "/v1/environments/rust-web", 0, 1, Do::Canned(403, NO)), "read", false),
        (rule("GET", "/v1/status", 0, 1, Do::Canned(403, NO)), "read", false),
        (rule("POST", "/stop", 0, 1, Do::Canned(409, r#"{"error":{"code":"broker_busy","message":"busy"}}"#)), "stop", true),
    ];
    for (r, step, kept) in rows {
        let h = with_environments(1).await;
        let d = recipe(SIMPLE, &[]);
        let (o, v, _) = through(&h, vec![r], &d).await;
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (1, Some("refused"), Some(step)), "{step}: {o:?}");
        assert_eq!(v["kept"].as_str().is_some(), kept, "{step}: {v}");
        let code = if step == "stop" { "broker_busy" } else { "broker_not_allowed" };
        assert_eq!(v["error"]["code"], json!(code), "{step}: {v}");
        if !kept {
            assert_eq!(h.fake.lock().unwrap().vms.len(), 0, "{step}");
        }
    }
}

/// The read of the environment `from` names is refused with another code than not_found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_read_of_the_base_is_exit_1_at_read() {
    let h = with_environments(2).await;
    let base = recipe(SIMPLE, &[]);
    assert_eq!(hs(&h.sock("assistant"), &["environment", "build", "rust-base", path(&base)]).await.code, 0);
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"rust-base\"\n", &[]);
    let (o, v, _) = through(&h, vec![rule("GET", "/v1/environments/rust-base", 0, 1, Do::Canned(403, NO))], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("read"), Value::Null), "{o:?}");
    assert_eq!(v["error"]["code"], json!("broker_not_allowed"), "{v}");
}

/// Step 6's stop says `gone`, or `broker_not_found`: one line, nothing kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn step_6s_stop_finding_the_sandbox_gone_keeps_nothing() {
    for (r, error) in [
        (Do::Canned(200, r#"{"status":"gone"}"#), false),
        (Do::Canned(404, NOT_FOUND), true),
    ] {
        let h = with_environments(1).await;
        let d = recipe(SIMPLE, &[]);
        let (o, v, seen) = through(&h, vec![rule("POST", "/stop", 0, 1, r)], &d).await;
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone(), v["expires_at"].clone()), (1, Some("refused"), Some("stop"), Value::Null, Value::Null), "{o:?}");
        assert!(o.stderr.contains("is gone; nothing is kept"), "{o:?}");
        assert_eq!(v["error"].is_object(), error, "{v}");
        assert_eq!(saw(&seen, "PUT", "/v1/environments/"), 0);
    }
}

/// The removal's start and its wait not answered: exit 1 at its step, the sandbox kept (the
/// removal comes before the upload with `from`, after the script without).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_removals_start_and_wait_not_answered() {
    for from in [true, false] {
        for wait in [false, true] {
            let h = with_environments(2).await;
            if from {
                let base = recipe(SIMPLE, &[]);
                assert_eq!(hs(&h.sock("assistant"), &["environment", "build", "rust-base", path(&base)]).await.code, 0);
            }
            let d = recipe(if from { "setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"rust-base\"\n" } else { SIMPLE }, &[]);
            // The base build made two commands (an rm, the script) in its own sandbox: a rule
            // counts the relay's own traffic only, so the removal is its first (with `from`) or
            // second (without) command.
            let (target, skip) = if wait { ("?wait=", if from { 0 } else { 1 }) } else { ("/commands", if from { 0 } else { 1 }) };
            let step = if from { "upload" } else { "remove" };
            let (o, v, _) = through(&h, vec![rule(if wait { "GET" } else { "POST" }, target, skip, 1, Do::DropBefore)], &d).await;
            assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (1, Some("refused"), Some(step)), "from={from} wait={wait}: {o:?}");
            assert!(v["kept"].as_str().is_some(), "{v}");
            assert!(o.stderr.contains("did not answer"), "{o:?}");
        }
    }
}

/// `timed_out` and `capped` end a script with their lines. (A build sends no `timeout_ms` for
/// its commands, so a real broker never reports `timed_out`: the answer is canned.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_ends_the_script_with_its_line() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (o, v, seen) = through(&h, vec![rule("GET", "?wait=", 0, 1, Do::Replace(200, r#"{"id":"c-1","status":"finished","exit_code":137,"timed_out":true,"capped":false}"#))], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some("setup")), "{o:?}");
    assert!(o.stderr.contains("reached its timeout"), "{o:?}");
    assert_eq!(v["command"]["timed_out"], json!(true), "{v}");
    // No command of the build carries a timeout of its own.
    assert!(seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t.ends_with("/commands")).all(|(_, _, b)| !String::from_utf8_lossy(b).contains("timeout_ms")));
}

/// `broker_not_owner` on the first PUT: the sandbox is no longer the client's to keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_owner_on_the_first_put_try_is_exit_1_with_nothing_kept() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (o, v, seen) = through(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::Canned(403, NOT_OWNER))], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("put"), Value::Null), "{o:?}");
    assert!(o.stderr.contains("no longer yours to keep"), "{o:?}");
    assert_eq!(v["error"]["code"], json!("broker_not_owner"), "{v}");
    assert_eq!(v["expires_at"], Value::Null, "no sandbox is kept, so no expiry: {v}");
    assert_eq!(saw(&seen, "PUT", "/v1/environments/rust-web"), 1, "not sent again");
}

/// The keys of a failure object nothing else reads: `recipe` is the directory's digest,
/// `output_tail` is "" for a script that printed nothing, and `expires_at` is null for a kept
/// sandbox with no expiry, said as `no expiry`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failure_object_carries_the_digest_an_empty_tail_and_no_expiry() {
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 3 });
    let (o, v, _) = through(&h, vec![rule("POST", "/stop", 0, 1, Do::Canned(200, r#"{"status":"stopped","snapshot":{"expires_at":null}}"#))], &d).await;
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (3, Some("failed"), Some("setup")), "{o:?}");
    let (_, packed) = hostside_client::recipe::read(&d, "rust-web").unwrap();
    assert_eq!(v["recipe"], json!(hostside_client::recipe::hex(&packed.digest)), "{v}");
    assert_eq!(v["output_tail"], json!(""), "{v}");
    assert_eq!(v["expires_at"], Value::Null, "{v}");
    assert!(v["kept"].as_str().is_some(), "{v}");
    assert!(o.stderr.contains("is kept, stopped (no expiry)"), "{o:?}");
}

/// HS-87: the build's own list of profiles. The create carries `profiles` in the order the
/// recipe gives, and the guest is on the union's names.
#[allow(clippy::await_holding_lock)] // the guard is dropped before every await; clippy cannot see the drop
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_top_list_of_two_is_sent_as_profiles_and_the_guest_gets_the_union() {
    let h = with_environments(1).await;
    let d = recipe("setup = \"setup.sh\"\nprofiles = [\"docs\", \"deps-npm\"]\n", &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seen = seen.lock().unwrap();
    let create = seen.iter().find(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").unwrap_or_else(|| panic!("{seen:?}"));
    let body: Value = serde_json::from_slice(&create.2).unwrap();
    assert_eq!(body["profiles"], json!(["docs", "deps-npm"]), "in the order given: {body}");
    assert!(body.get("profile").is_none(), "{body}");
    drop(seen);
    // The union of both allow lists was the guest's (the fake runner keeps what it was sent).
    let names: Vec<Vec<String>> = h.fake.lock().unwrap().vms.values().map(|v| v.names.clone()).collect();
    assert!(names.iter().any(|n| n == &["docs.rs", "registry.npmjs.org"]), "{names:?}");
    // A list of one is still sent as a list.
    let d = recipe("setup = \"setup.sh\"\nprofiles = [\"deps-npm\"]\n", &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let seen = seen.lock().unwrap();
    let create = seen.iter().find(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").unwrap_or_else(|| panic!("{seen:?}"));
    let body: Value = serde_json::from_slice(&create.2).unwrap();
    assert_eq!(body["profiles"], json!(["deps-npm"]), "{body}");
}

/// HS-87: `[sandbox] profiles`: the environment's defaults hold the list sorted, and a sandbox
/// made from the environment is on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_list_of_two_is_the_environments_default() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofiles = [\"docs\", \"deps-npm\"]\n\n[sandbox]\nprofiles = [\"docs\", \"deps-npm\"]\ngrants = []\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    let env = json_of(&o);
    assert_eq!(env["sandbox"]["profiles"], json!(["deps-npm", "docs"]), "stored sorted: {env}");
    assert!(env["sandbox"].get("profile").is_none(), "{env}");
    let o = hs(&sock, &["environment", "show", "rust-web"]).await;
    assert!(o.stdout.contains("default profile  deps-npm+docs\n"), "{o:?}");
    let o = hs(&sock, &["new", "--environment", "rust-web", "--keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let o = hs(&sock, &["--json", "show", &name]).await;
    let v = json_of(&o);
    assert_eq!(v["profiles"], json!(["deps-npm", "docs"]), "{v}");
    let o = hs(&sock, &["show", &name]).await;
    assert!(o.stdout.lines().any(|l| l.starts_with("profile") && l.ends_with("deps-npm+docs")), "{o:?}");
}

/// HS-87: what the broker judges at the create is its to refuse: exit 1, `refused`, step
/// `create`, nothing made. hostside does not guess.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_the_broker_refuses_at_the_create_made_nothing() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    for list in ["[\"deny-all\", \"docs\"]", "[\"open\", \"docs\"]"] {
        let d = recipe(&format!("setup = \"setup.sh\"\nprofiles = {list}\n"), &[]);
        let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
        let v = json_of(&o);
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (1, Some("refused"), Some("create"), Value::Null), "{list}: {o:?}");
        assert_eq!(v["error"]["code"], json!("broker_bad_request"), "{list}: {v}");
        assert_eq!(v.as_object().unwrap().len(), 10);
        assert_eq!(h.fake.lock().unwrap().vms.len(), 0, "{list}: nothing was made");
        let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
        assert!(o.code == 1 && o.stderr.contains("\nhostside: broker_bad_request: "), "{list}: {o:?}");
    }
    // The preflight refuses an allow-all list of ONE as it does `profile`, before anything.
    let d = recipe("setup = \"setup.sh\"\nprofiles = [\"open\"]\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert!(o.code == 1 && o.stderr.contains("hostside: recipe.toml: profiles: open allows every host, and the recipe's upload is refused under it"), "{o:?}");
    // A name that is not the client's, in a list: the first, at the checks.
    let d = recipe("setup = \"setup.sh\"\nprofiles = [\"docs\", \"nope\", \"nada\"]\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["step"].as_str()), (1, Some("checks")), "{o:?}");
    assert_eq!(v["lines"].as_array().unwrap().len(), 1, "{v}");
    assert!(v["lines"][0].as_str().unwrap().starts_with("recipe.toml: profiles: nope is not one of your profiles ("), "{v}");
}

/// HS-87: a `[sandbox]` list the broker refuses at the `PUT` keeps the build's sandbox, and the
/// finish line names each profile with its own `--profile`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_finish_line_names_each_profile_of_a_list() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n\n[sandbox]\nprofiles = [\"docs\", \"deps-npm\"]\ngrants = []\n", &[]);
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{o:?}");
    assert!(o.stderr.contains("broker_widen"), "{o:?}");
    let name = o.stderr.lines().find_map(|l| l.strip_prefix("hostside: look at it:     hostside resume ")).unwrap_or_else(|| panic!("{o:?}")).trim().to_string();
    assert!(
        o.stderr.contains(&format!("hostside: finish it:      hostside environment save rust-web {name} --profile docs --profile deps-npm")),
        "{o:?}"
    );
}

// ------------------------------------------------------------------ the shell review (N1 to N10)

#[cfg(target_os = "linux")]
fn sparse_recipe(gib: u64) -> PathBuf {
    let d = recipe(SIMPLE, &[]);
    std::fs::File::create(d.join("big")).unwrap().set_len(gib << 30).unwrap();
    d
}

/// The bytes the process has asked `read` for so far (`rchar` of its /proc io file).
#[cfg(target_os = "linux")]
fn rchar(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/io"))
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("rchar: ").and_then(|n| n.trim().parse().ok())))
        .unwrap_or(0)
}

/// Spawns a build of `d` with no broker (the recipe is read first), and waits until it has read
/// a few MiB: no fixed sleep.
#[cfg(target_os = "linux")]
async fn spawn_reading(d: &Path) -> tokio::process::Child {
    let mut cmd = hostside_cmd();
    cmd.arg("--sock").arg("/nonexistent/api.sock").args(["--json", "environment", "build", "rust-web", path(d)]).env_remove("HOSTSIDE_SOCK");
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let c = cmd.spawn().unwrap();
    let pid = c.id().unwrap();
    let t0 = std::time::Instant::now();
    while rchar(pid) < 8 << 20 {
        assert!(t0.elapsed() < Duration::from_secs(30), "the build never began to read the recipe");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    c
}

async fn ended_within(c: tokio::process::Child, secs: u64) -> (Option<i32>, Value, String) {
    let o = tokio::time::timeout(Duration::from_secs(secs), c.wait_with_output()).await.expect("the build ended within the time").unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    (o.status.code(), serde_json::from_str(&out).unwrap_or(Value::Null), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// N1: a signal while the recipe is read ends the build within a piece's time: exit 130, step
/// `recipe`, nothing made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(target_os = "linux")]
async fn a_signal_while_the_recipe_is_read_ends_the_read() {
    let d = sparse_recipe(16);
    let c = spawn_reading(&d).await;
    let t0 = std::time::Instant::now();
    sig(&c);
    let (code, v, err) = ended_within(c, 5).await;
    assert_eq!(code, Some(130), "{err}");
    assert!(err.contains("hostside: interrupted; nothing was made"), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (Some("interrupted"), Some("recipe"), Value::Null), "{v}");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

/// N1: two different signals while it is read (two of one kind can merge into one): it ends,
/// exit 130 at `recipe`. Which line ends it, the first's or the second's, is a race between
/// the read's end and the second signal, and either is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(target_os = "linux")]
async fn a_second_signal_while_the_recipe_is_read_ends_it_at_once() {
    let d = sparse_recipe(16);
    let c = spawn_reading(&d).await;
    let t0 = std::time::Instant::now();
    sig(&c);
    unsafe { libc::kill(c.id().unwrap() as i32, libc::SIGTERM) };
    let (code, v, err) = ended_within(c, 5).await;
    assert_eq!(code, Some(130), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str()), (Some("interrupted"), Some("recipe")), "{v}");
    assert!(err.contains("hostside: interrupted; nothing was made") || err.contains("hostside: interrupted again; left as it is"), "{err}");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

/// N15: the second-signal arm of `build()`, reached each time: both futures become ready once
/// the process has read 8 MiB of the recipe. It answers with `interrupted again`, at `recipe`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(target_os = "linux")]
async fn both_signals_while_the_recipe_is_read_reach_the_second_signals_arm() {
    use hostside_client::build::{self, Outcome, Progress, Step};
    struct Lines(Vec<String>);
    impl Progress for Lines {
        fn line(&mut self, s: &str) {
            self.0.push(s.to_string());
        }
        fn output(&mut self, _: &str, _: &str) {}
    }
    let d = sparse_recipe(16);
    // `stop` is pending, not ready with `again`: with both ready, whether the run's own end (the
    // worker noticing the flag) or the second signal wins is a race inside one poll, so the arm
    // is reached by the second signal alone; the first signal's end is the test above.
    // `again` is ready at 8 MiB read. And when `build()` has returned the read has been told to
    // end: the process's own `rchar` stops growing (two readings 50 ms apart are equal).
    let start = rchar(std::process::id());
    let past = move |mib: u64| async move {
        while rchar(std::process::id()) < start + (mib << 20) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let req = build::Request { name: "rust-web", dir: &d, if_changed: false, wait_ms: None, source: None, replaces: None, supply: None, on_created: None };
    let mut p = Lines(vec![]);
    let t0 = std::time::Instant::now();
    let r = build::build(|| Ok(hostside_client::api::Client::new("/nonexistent/api.sock")), &req, &mut p, std::future::pending(), past(8)).await;
    let f = r.expect_err("it was interrupted");
    assert_eq!((f.outcome, f.step, f.exit()), (Outcome::Interrupted, Step::Recipe, 130), "{:?}", p.0);
    assert!(p.0.iter().any(|l| l == "interrupted again; left as it is"), "{:?}", p.0);
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    // Told to end: readings 50 ms apart stop growing. Reading /proc/self/io is itself a read of a
    // few hundred bytes, so "equal" is "grew by less than 64 KiB"; a live read grows by MiB.
    let mut last = rchar(std::process::id());
    let limit = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = rchar(std::process::id());
        if now - last < (64 << 10) {
            break;
        }
        assert!(std::time::Instant::now() < limit, "the read of the recipe goes on after build() returned: {now} bytes");
        last = now;
    }
}

/// N3: a success answer to the `PUT` that is not the environment is no answer: sent once more,
/// and a second such answer is exit 4 with the unanswered line. Never exit 0 on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_answer_that_is_not_the_environment_is_no_answer() {
    for (status, body) in [(200u16, "{}"), (202, "null"), (200, r#"{"name":"another","recipe":"0"}"#), (200, "[]"), (204, "")] {
        let h = with_environments(1).await;
        let d = recipe(SIMPLE, &[]);
        let (o, v, seen) = through(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 2, Do::Canned(status, body))], &d).await;
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone(), v["expires_at"].clone()), (4, Some("unknown"), Some("put"), Value::Null, Value::Null), "{status} {body}: {o:?}");
        assert!(o.stderr.contains("the broker did not answer the save twice"), "{status} {body}: {o:?}");
        assert_eq!(saw(&seen, "PUT", "/v1/environments/rust-web"), 2, "{status} {body}");
        let o = hs(&h.sock("assistant"), &["environment", "ls"]).await;
        assert_eq!(o.stdout, "no environments\n", "nothing was saved: {o:?}");
    }
    // Once, and the real answer next: the save lands, and that answer is the one printed.
    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    let (o, v, _) = through(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::Canned(200, "{}"))], &d).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(v["name"], json!("rust-web"), "{v}");
}

/// N4: a signal while the removal's wait is read is not a signal in the script: the removal is
/// not killed, and no `its log` line names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_while_the_removal_is_waited_for_names_no_log_and_kills_nothing() {
    let h = with_environments(1).await;
    program(&h, "rm", Program::Never);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 0 });
    let d = recipe(SIMPLE, &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let c = spawn_build(&s, &d).await;
    // The first wait is the script's, the second the removal's.
    wait_seen(&seen, "GET", "?wait=20", 2).await;
    sig(&c);
    let (code, v, err) = ended(c).await;
    assert_eq!(code, Some(130), "{err}");
    assert_eq!((v["outcome"].as_str(), v["step"].as_str()), (Some("interrupted"), Some("remove")), "{v}");
    assert!(!err.contains("its log:"), "{err}");
    assert_eq!(v["command"], Value::Null, "{v}");
    assert_eq!(saw(&seen, "POST", "/kill"), 0, "only the script is sent a signal");
    assert!(v["kept"].as_str().is_some(), "{v}");
}

/// N5: a name with a newline or another control character is one line, escaped, and a backslash
/// is doubled so the text says what the name was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_with_control_characters_is_one_escaped_line() {
    let d = recipe(SIMPLE, &[]);
    for name in ["a\\b", "foo\nbar\x1b[0m", "tab\there\r", "del\x7f"] {
        let c = std::ffi::CString::new(d.join(name).to_str().unwrap().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    }
    let h = with_environments(1).await;
    let o = hs(&h.sock("assistant"), &["--json", "environment", "build", "rust-web", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!(o.code, 2, "{o:?}");
    let dir = path(&d);
    let want: Vec<String> = ["a\\\\b", "del\\x7F", "foo\\nbar\\x1B[0m", "tab\\there\\r"].iter().map(|n| format!("{dir}/{n}: not a file, a directory or a symlink")).collect();
    assert_eq!(v["lines"], json!(want), "{v}");
    assert_eq!(o.stderr.lines().count(), 4, "one physical line each: {o:?}");
    for (l, w) in o.stderr.lines().zip(&want) {
        assert_eq!(l, format!("hostside: {w}"));
    }
}

/// N8: a signal that has come by the end of the checks ends the build there: step `checks`,
/// nothing created. The stop is made ready by the progress line the checks end with (the stale
/// note), so it is ready at that boundary and at no call before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_at_the_end_of_the_checks_ends_there_and_creates_nothing() {
    use hostside_client::build::{self, Outcome, Progress, Step};
    use std::sync::atomic::{AtomicBool, Ordering};
    let h = with_environments(3).await;
    let sock = h.sock("assistant");
    let a = recipe(SIMPLE, &[]);
    let b = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"base\"\n", &[]);
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&a)]).await.code, 0);
    assert_eq!(hs(&sock, &["environment", "build", "mid", path(&b)]).await.code, 0);
    std::fs::write(a.join("extra"), "1").unwrap();
    assert_eq!(hs(&sock, &["environment", "build", "base", path(&a)]).await.code, 0); // mid is stale now

    static NOTE: AtomicBool = AtomicBool::new(false);
    struct Lines(Vec<String>);
    impl Progress for Lines {
        fn line(&mut self, s: &str) {
            if s.contains("is stale") {
                NOTE.store(true, Ordering::SeqCst);
            }
            self.0.push(s.to_string());
        }
        fn output(&mut self, _: &str, _: &str) {}
    }
    let (relay_sock, seen) = relay_rec(&h, vec![]);
    let top = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nfrom = \"mid\"\n", &[]);
    let req = build::Request { name: "top", dir: &top, if_changed: false, wait_ms: None, source: None, replaces: None, supply: None, on_created: None };
    let mut p = Lines(vec![]);
    let stop = std::future::poll_fn(|_| if NOTE.load(Ordering::SeqCst) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending });
    let r = build::build(|| Ok(hostside_client::api::Client::new(&relay_sock)), &req, &mut p, stop, std::future::pending::<()>()).await;
    let f = r.expect_err("a signal ended it");
    assert_eq!((f.outcome, f.step, f.exit()), (Outcome::Interrupted, Step::Checks, 130), "{:?}", p.0);
    assert!(p.0.iter().any(|l| l == "interrupted; nothing was made"), "{:?}", p.0);
    assert_eq!(saw(&seen, "POST", "/v1/sandboxes"), 0, "nothing was created");
}

/// Step 1's `profiles` refusals through the binary: exit 2, one line each in `lines`, nothing
/// asked of the broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_profile_list_is_refused_at_step_1_with_exit_2() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    for (toml, line) in [
        ("setup = \"setup.sh\"\nprofiles = []\n", "recipe.toml: profiles: names one to eight profiles"),
        ("setup = \"setup.sh\"\nprofiles = [\"docs\", \"docs\"]\n", "recipe.toml: profiles: names \"docs\" twice"),
        ("setup = \"setup.sh\"\nprofiles = \"docs\"\n", "recipe.toml: profiles: must be an array of profile names"),
        ("setup = \"setup.sh\"\nprofile = \"docs\"\nprofiles = [\"docs\"]\n", "recipe.toml: profiles: give profile or profiles, not both"),
        ("setup = \"setup.sh\"\nprofile = \"docs\"\n[sandbox]\nprofiles = [\"a\", \"a\"]\n", "recipe.toml: sandbox.profiles: names \"a\" twice"),
    ] {
        let d = recipe(toml, &[]);
        let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
        let v = json_of(&o);
        assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (2, Some("recipe"), Some("recipe")), "{toml}: {o:?}");
        assert_eq!(v["lines"], json!([line]), "{toml}: {v}");
        assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
    }
}

/// N12: a setup path with a newline is escaped in every line that names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_path_with_a_newline_is_one_escaped_line_in_every_progress_line() {
    let h = with_environments(1).await;
    program(&h, "/work/.recipe/setup\n.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 0 });
    let d = recipe("setup = \"setup\\n.sh\"\nprofile = \"deps-npm\"\n", &[]);
    std::fs::rename(d.join("setup.sh"), d.join("setup\n.sh")).unwrap();
    let o = hs(&h.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    for l in o.stderr.lines() {
        assert!(l.starts_with("hostside: "), "a physical line that is not a line of hostside's: {l:?} in {o:?}");
    }
    assert!(o.stderr.contains("hostside: running setup\\n.sh as root in /work (c-"), "{o:?}");
    assert!(o.stderr.contains("hostside: setup\\n.sh exited 0\n"), "{o:?}");
    // A failing one: the verdict line too.
    program(&h, "/work/.recipe/setup\n.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 3 });
    let o = hs(&h.sock("assistant"), &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 3, "{o:?}");
    for l in o.stderr.lines() {
        assert!(l.starts_with("hostside: "), "{l:?} in {o:?}");
    }
    assert!(o.stderr.contains("hostside: setup\\n.sh exited 3"), "{o:?}");
}

// ------------------------------------------------------------------ HS-158: a recipe's own hosts

/// `assistant` trusted, its `profiles` unwritten: it may name its own hosts (`own_hosts`).
fn trusted(c: String) -> String {
    c.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1).replacen("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]\n", "", 1)
}

/// `assistant` trusted with its `profiles` written: the written list is its bound.
fn trusted_written(c: String) -> String {
    c.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)
}

const OWN: &str = "setup = \"setup.sh\"\nallow = [\"index.crates.io\", \"static.crates.io\"]\n\n[sandbox]\nallow = [\"api.example.com\"]\n";

/// `environment show`'s `default allow` line, whatever its padding.
fn has_allow_line(o: &Out, hosts: &str) -> bool {
    o.stdout.lines().any(|l| l.strip_prefix("default allow").is_some_and(|r| r.trim() == hosts))
}

fn body_of(seen: &Seen, method: &str, target: &str) -> Value {
    let seen = seen.lock().unwrap();
    let r = seen.iter().find(|(m, t, _)| m == method && t.starts_with(target)).unwrap_or_else(|| panic!("no {method} {target}: {seen:?}"));
    serde_json::from_slice(&r.2).unwrap()
}

/// `allow` alone at the top and in `[sandbox]`: the create and the `PUT` carry them, the record
/// shows them, the two lines come before the create, and `--json` has `recipe_hosts`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_with_allow_alone_sends_it_and_says_the_hosts_before_the_create() {
    let h = with_environments_and(2, trusted).await;
    let sock = h.sock("assistant");
    let d = recipe(OWN, &[]);
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let build_line = "hostside: the build opens these hosts beside its profiles: index.crates.io, static.crates.io\n";
    let sandbox_line = "hostside: sandboxes made from it open these hosts beside their profiles: api.example.com\n";
    let (a, b) = (o.stderr.find(build_line).unwrap_or_else(|| panic!("{o:?}")), o.stderr.find(sandbox_line).unwrap_or_else(|| panic!("{o:?}")));
    let building = o.stderr.find("hostside: building rust-web in ").unwrap();
    assert!(a < b && b < building, "the two lines, in order, before the create: {o:?}");
    // The create carries `allow` and no profile; the PUT carries `sandbox.allow`.
    let create = body_of(&seen, "POST", "/v1/sandboxes");
    assert_eq!(create["allow"], json!(["index.crates.io", "static.crates.io"]), "{create}");
    assert!(create.get("profile").is_none() && create.get("profiles").is_none(), "{create}");
    let put = body_of(&seen, "PUT", "/v1/environments/rust-web");
    assert_eq!(put["sandbox"]["allow"], json!(["api.example.com"]), "{put}");
    // The record keeps them and `show` prints them.
    let o = hs(&sock, &["--json", "environment", "show", "rust-web"]).await;
    assert_eq!(json_of(&o)["sandbox"]["allow"], json!(["api.example.com"]), "{o:?}");
    let o = hs(&sock, &["environment", "show", "rust-web"]).await;
    assert!(has_allow_line(&o, "api.example.com"), "{o:?}");
    // `--json`: the environment, plus the recipe's own hosts; `unchanged` too.
    let hosts = json!({"build": ["index.crates.io", "static.crates.io"], "sandbox": ["api.example.com"]});
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let v = json_of(&o);
    assert_eq!((v["name"].as_str(), v["recipe_hosts"].clone()), (Some("rust-web"), hosts.clone()), "{o:?}");
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!(json_of(&o)["recipe_hosts"], hosts, "unchanged: {o:?}");
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert!(o.stdout.ends_with("  unchanged\n") && !o.stderr.contains("these hosts"), "unchanged says nothing of hosts: {o:?}");
    // An edit to `allow` is a changed recipe: built again, replaced.
    std::fs::write(d.join("recipe.toml"), OWN.replace("static.crates.io", "other.crates.io")).unwrap();
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    built(&o.stdout, "rust-web", "replaced");
    assert!(o.stderr.contains("these hosts beside its profiles: index.crates.io, other.crates.io\n"), "{o:?}");
}

/// `include`: the files of `--source` go under `deps/`; the progress line counts them, the build's
/// `--json` has no key of this feature's (only `--dry-run --json` lists the files), and the digest follows the files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_with_include_takes_its_files_from_the_source() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let toml = "setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"Cargo.toml\", \"crates/*/Cargo.toml\"]\n";
    let d = recipe(toml, &[]);
    let src = recipe(SIMPLE, &[("Cargo.toml", "[workspace]\n"), ("crates/a/Cargo.toml", "a\n"), ("crates/a/src/lib.rs", "x\n")]);
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d), "--source", path(&src)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let v = json_of(&o);
    assert!(v.get("included").is_none(), "a build's --json is the broker's environment plus recipe_hosts, nothing else of ours: {o:?}");
    assert!(o.stderr.contains("hostside: 2 files of the source directory under deps/ (include)\n"), "{o:?}");
    let first = v["recipe"].as_str().unwrap().to_string();
    // Again, nothing changed: unchanged, and it says the same files.
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d), "--source", path(&src), "--if-changed"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(json_of(&o).get("included").is_none(), "unchanged: {o:?}");
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--source", path(&src), "--if-changed"]).await;
    assert!(o.stdout.ends_with("  unchanged\n"), "{o:?}");
    // A file that is included changes: the digest does, and the build is made again.
    std::fs::write(src.join("crates/a/Cargo.toml"), "changed\n").unwrap();
    let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d), "--source", path(&src), "--if-changed"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_ne!(json_of(&o)["recipe"].as_str().unwrap(), first, "{o:?}");
    // A file that is not included does not: unchanged again.
    std::fs::write(src.join("crates/a/src/lib.rs"), "y\n").unwrap();
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--source", path(&src), "--if-changed"]).await;
    assert!(o.stdout.ends_with("  unchanged\n"), "{o:?}");
    // The upload held them: the script's directory was packed with `deps/` in it.
    // A pattern that matches nothing is a recipe problem: exit 2, the failure object says so.
    let bad = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"vendor/*.toml\"]\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&bad), "--source", path(&src)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str(), v.get("included").is_none()), (2, Some("recipe"), Some("recipe"), true), "{o:?}");
    assert_eq!(v["lines"].as_array().unwrap().len(), 1, "{v}");
    assert!(v["lines"][0].as_str().unwrap().starts_with("recipe.toml: include: \"vendor/*.toml\" matches no file in "), "{v}");
    // `--source` for a recipe with no include is refused, and nothing is made.
    let plain = recipe(SIMPLE, &[]);
    let o = hs(&sock, &["environment", "build", "e", path(&plain), "--source", path(&src)]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("recipe.toml has no include, so no file is read from there"), "{o:?}");
    // A recipe with no include says `[]`.
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&plain)]).await;
    assert!(o.code == 0 && json_of(&o).get("included").is_none(), "{o:?}");
}

/// `hs`, run in `cwd`.
async fn hs_in(sock: &Path, cwd: &Path, args: &[&str]) -> Out {
    hs_in_with(sock, cwd, args, None).await
}

/// `hs_in`, with `xdg` as its configuration and state directories (`config/`, `state/`) in place
/// of the process's own.
async fn hs_in_with(sock: &Path, cwd: &Path, args: &[&str], xdg: Option<&Path>) -> Out {
    let mut cmd = hostside_cmd();
    if let Some(x) = xdg {
        cmd.env("XDG_CONFIG_HOME", x.join("config")).env("XDG_STATE_HOME", x.join("state"));
    }
    cmd.arg("--sock").arg(sock).args(args).env_remove("HOSTSIDE_SOCK").current_dir(cwd);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let o = tokio::time::timeout(Duration::from_secs(60), cmd.spawn().expect("hostside runs").wait_with_output())
        .await
        .expect("hostside ended within a minute")
        .unwrap();
    Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// `hs_in_with`, with `input` on its standard input (a pipe, not a terminal).
async fn hs_in_piped(sock: &Path, cwd: &Path, args: &[&str], xdg: &Path, input: &str) -> Out {
    use tokio::io::AsyncWriteExt;
    let mut cmd = hostside_cmd();
    cmd.env("XDG_CONFIG_HOME", xdg.join("config")).env("XDG_STATE_HOME", xdg.join("state"));
    cmd.arg("--sock").arg(sock).args(args).env_remove("HOSTSIDE_SOCK").current_dir(cwd);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("hostside runs");
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(input.as_bytes()).await;
    drop(stdin);
    let o = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await.expect("hostside ended within a minute").unwrap();
    Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// The key a capability's helper gives in these tests.
const OWN_KEY: &str = "OWN-BUILD-KEY-a1";

/// The caller's own file of these tests: two capabilities on one upstream, its key from a helper.
const OWN_KEYED: &str = "[upstreams.a]\nbase='https://a.example.com'\nauth={kind='bearer',helper='marker'}\n[capabilities.'fetch.a']\nupstream='a'\nmethods=['GET']\npath_template='/'\n[capabilities.'push.a']\nupstream='a'\nmethods=['POST']\npath_template='/'\n";

/// A configuration and state directory for one test: the caller's own file `mine`, and a helper
/// `marker` (in `helpers.toml`) that leaves `helper-ran` in the directory and gives [`OWN_KEY`].
fn own_xdg(h: &H, tag: &str, mine: &str) -> PathBuf {
    let xdg = h.dir.join(format!("xdg-{tag}"));
    let config = xdg.join("config/hostside");
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("capabilities.toml");
    std::fs::write(&file, mine).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let helper = xdg.join("helper");
    std::fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\nprintf {OWN_KEY}\n", xdg.join("helper-ran").display())).unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let helpers = config.join("helpers.toml");
    std::fs::write(&helpers, format!("[helpers.marker]\ncommand = ['{}']\n", helper.display())).unwrap();
    std::fs::set_permissions(&helpers, std::fs::Permissions::from_mode(0o600)).unwrap();
    xdg
}

fn helper_ran(xdg: &Path) -> bool {
    xdg.join("helper-ran").exists()
}

/// The bodies of the creates (`POST /v1/sandboxes`) the relay saw, in order.
fn create_bodies(seen: &Seen) -> Vec<Value> {
    seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").map(|(_, _, b)| serde_json::from_slice(b).unwrap()).collect()
}

/// A create's capabilities of the caller's: their names, and the keys by upstream.
fn own_part(body: &Value) -> (Vec<String>, Value) {
    (body["own"]["capabilities"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default(), body["own"]["keys"].clone())
}

/// A git checkout of the name `dir_name` with `.hostside/env/` holding `toml`, `setup.sh` and
/// one committed file, `VERSION`. `None` when there is no git here.
fn checkout(dir_name: &str, toml: Option<&str>) -> Option<PathBuf> {
    let top = recipe(SIMPLE, &[]).join(dir_name);
    std::fs::create_dir_all(&top).unwrap();
    let git = |args: &[&str]| std::process::Command::new("git").arg("-C").arg(&top).args(args).output().ok().filter(|o| o.status.success());
    git(&["init", "-q", "-b", "main"])?;
    if let Some(toml) = toml {
        let env = top.join(".hostside/env");
        std::fs::create_dir_all(&env).unwrap();
        std::fs::write(env.join("recipe.toml"), toml).unwrap();
        std::fs::write(env.join("setup.sh"), "#!/bin/sh\nset -e\necho hi\n").unwrap();
        std::fs::set_permissions(env.join("setup.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(top.join("VERSION"), "1.0\n").unwrap();
    git(&["add", "-A"])?;
    git(&["-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-q", "-m", "first"])?;
    Some(top)
}

/// A successful up keeps the name alone on stdout and reports every result fact on stderr.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_success_prints_the_name_and_compact_results() {
    let h = with_environments_and(2, trusted).await;
    let sock = h.sock("assistant");
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n";
    let Some(top) = checkout("success-project", Some(toml)) else { return };
    let xdg = own_xdg(&h, "up-success", OWN_KEYED);
    let commit = std::process::Command::new("git").arg("-C").arg(&top).args(["rev-parse", "HEAD"]).output().unwrap();
    assert!(commit.status.success());
    program(&h, "sh", Program::Instant { stderr: vec![], stdout: vec![b"missing\n".to_vec()], exit: 0 });
    program(&h, "git", Program::Instant { stderr: vec![], stdout: vec![b"git version 2.43.0\n".to_vec()], exit: 0 });
    program(&h, "git --no-optional-locks -c core.hooksPath=/dev/null -C /work/sandbox rev-parse", Program::Instant { stderr: vec![], stdout: vec![commit.stdout], exit: 0 });

    let refused = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(refused.code, 1, "{refused:?}");
    assert!(refused.stderr.contains("CAPABILITY  FOR") && refused.stderr.contains("push.a") && refused.stderr.contains("FROM YOUR FILE"), "{refused:?}");
    let digest = refused.stderr.lines().find_map(|line| line.strip_prefix("digest: ").and_then(|s| s.split_whitespace().next())).unwrap();
    let out = hs_in_with(&sock, &top, &["up", "--trust", digest], Some(&xdg)).await;
    assert_eq!(out.code, 0, "{out:?}");
    let name = out.stdout.strip_suffix('\n').unwrap();
    assert!(name == "dev-1" && !name.contains(char::is_whitespace), "{out:?}");
    assert!(out.stderr.contains("hostside: environment dev  build 1  made"), "{out:?}");
    assert!(out.stderr.contains(&format!("sandbox {name}  made  ·  session ends in ")), "{out:?}");
    assert!(out.stderr.contains("kept; workspace expires 1d after it stops"), "{out:?}");
    assert!(out.stderr.contains(&format!("To {name} ·  * [new branch]      HEAD -> main · made a shallow repository in /work/sandbox with 20 commits of history · {name} has main checked out")), "{out:?}");
    assert!(out.stderr.ends_with(&format!("hostside shell {name}\n")), "{out:?}");
    // --json: the object alone on stdout, each step's answer as its own command prints it.
    let refused = hs_in_with(&sock, &top, &["up", "--json"], Some(&xdg)).await;
    assert_eq!(refused.code, 0, "the approval is remembered: {refused:?}");
    let v = json_of(&refused);
    assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), ["environment", "outcome", "push", "sandbox"], "{v}");
    assert_eq!((&v["outcome"], &v["push"]["outcome"], &v["push"]["branch"]), (&json!("done"), &json!("done"), &json!("main")), "{v}");
    let env = json_of(&hs(&sock, &["environment", "show", "dev", "--json"]).await);
    assert_eq!((&v["environment"]["build"], &v["environment"]["recipe"]), (&env["build"], &env["recipe"]), "{v}");
    assert!(v["environment"]["recipe_hosts"].is_object(), "{v}");
    let box2 = v["sandbox"]["name"].as_str().unwrap();
    assert_eq!(v["sandbox"]["created_at"], json_of(&hs(&sock, &["show", box2, "--json"]).await)["created_at"], "{v}");
    assert!(!refused.stderr.contains("hostside shell dev-") || refused.stderr.contains("already has"), "{refused:?}");
    assert!(!refused.stderr.ends_with(&format!("hostside shell {box2}\n")), "{refused:?}");
    println!("json:\n{}", refused.stdout);
    println!("approval:\n{}success stdout:\n{}success stderr:\n{}", refused.stderr, out.stdout, out.stderr);
}

/// `up` that cannot start says why and exits 2, before it asks the broker for anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_refuses_what_it_cannot_start_from() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    // Not in a checkout.
    let plain = recipe(SIMPLE, &[]);
    if std::process::Command::new("git").arg("-C").arg(&*plain).args(["rev-parse", "--show-toplevel"]).output().is_ok_and(|o| o.status.success()) {
        return; // TMPDIR is inside a checkout here
    }
    let o = hs_in(&sock, &plain, &["up"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert_eq!(o.stderr, format!("hostside: {} is not in a git checkout; hostside up is run inside one\n", plain.display()), "{o:?}");
    let Some(top) = checkout("dev", None) else { return };
    // A checkout with no recipe.
    let o = hs_in(&sock, &top, &["up"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert_eq!(
        o.stderr,
        format!("hostside: no .hostside/env/recipe.toml in {}; the smallest has setup = \"setup.sh\" and profile = \"...\" (name = \"...\" when the directory's name is not one): hostside environment build --eli5 explains them\n", top.display()),
        "{o:?}"
    );
    // No `name`, and a directory whose name is not one.
    let bad_dir = checkout("My_Project", Some(SIMPLE)).unwrap();
    let o = hs_in(&sock, &bad_dir, &["up"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert_eq!(o.stderr, "hostside: the checkout's directory name \"My_Project\" is not an environment's name (1 to 40 of a-z, 0-9 and -); add name = \"...\" to .hostside/env/recipe.toml\n", "{o:?}");
    // A `name` that is not one.
    let bad_name = checkout("dev", Some("name = \"Dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")).unwrap();
    let o = hs_in(&sock, &bad_name, &["up"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert_eq!(o.stderr, "hostside: recipe.toml: name: not an environment's name (1 to 40 of a-z, 0-9 and -, starting with a letter or a digit)\n", "{o:?}");
    // A recipe the build refuses: the build's own lines, exit 2, and no sandbox.
    let broken = checkout("dev", Some("name = \"dev\"\nsetup = \"setup.sh\"\n")).unwrap();
    let o = hs_in(&sock, &broken, &["up"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert!(o.stderr.contains("hostside: recipe.toml: profile: required:"), "{o:?}");
    // From a directory under the top, the same checkout is found.
    std::fs::create_dir_all(broken.join("sub/deeper")).unwrap();
    let o = hs_in(&sock, &broken.join("sub/deeper"), &["up"]).await;
    assert!(o.stderr.contains("recipe.toml: profile: required:"), "{o:?}");
    let o = hs_in(&sock, &broken, &["up", "--json"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str(), v["step"].as_str()), (2, Some("recipe"), Some("environment")), "{o:?}");
    assert!(v["environment"]["lines"][0].as_str().unwrap().contains("recipe.toml: profile: required:"), "{o:?}");
    assert_eq!((&v["sandbox"], &v["push"]), (&Value::Null, &Value::Null), "{o:?}");
    // Before any step: the object too, the reason on stderr.
    let o = hs_in(&sock, &plain, &["up", "--json"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert_eq!(json_of(&o), json!({"outcome": "recipe", "step": "checkout", "environment": null, "sandbox": null, "push": null}), "{o:?}");
    assert!(o.stderr.contains("is not in a git checkout"), "{o:?}");
    // A usage error has no object, as for every command.
    let o = hs_in(&sock, &broken, &["up", "--json", "--grant", "x", "--hold", "x"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    // A recipe directory that leads out of the checkout is not read: `.hostside/env`,
    // `.hostside` or `recipe.toml` a symlink (here to another checkout's).
    let other = checkout("dev", Some(SIMPLE)).unwrap();
    std::fs::write(other.join(".hostside/capabilities.toml"), "").unwrap();
    for link in [".hostside/env", ".hostside", ".hostside/env/recipe.toml", ".hostside/capabilities.toml"] {
        let Some(hostile) = checkout("dev", None) else { return };
        std::fs::create_dir_all(hostile.join(".hostside/env")).unwrap();
        let _ = std::fs::remove_dir_all(hostile.join(link));
        std::os::unix::fs::symlink(other.join(link), hostile.join(link)).unwrap();
        let o = hs_in(&sock, &hostile, &["up"]).await;
        assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
        assert!(o.stderr.contains(&format!("{} is a symlink; hostside up reads the recipe directory of the checkout itself", hostile.join(link).display())), "{o:?}");
    }
    // One name both held and granted: a usage error before the recipe or the broker is read.
    let o = hs_in(&sock, &broken, &["up", "--grant", "x", "--hold", "x"]).await;
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (2, "", "hostside: --hold x and --grant x: one or the other\n"), "{o:?}");
    // A recipe's duplicate key reaches the terminal escaped (`up` reads the name before the build).
    let dup = checkout("dev", Some("\"x\u{202e}Y\u{9b}31m\" = 1\n\"x\u{202e}Y\u{9b}31m\" = 2\n")).unwrap();
    let o = hs_in(&sock, &dup, &["up"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains(r"x\u{202e}Y\u{9b}31m") && !o.stderr.contains('\u{202e}') && !o.stderr.contains('\u{9b}'), "{o:?}");
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0, "nothing was made");
}

/// `hostside` run in `cwd` with `env` added to its environment.
async fn hs_in_env(sock: &Path, cwd: &Path, args: &[&str], env: &[(&str, &Path)]) -> Out {
    let mut cmd = hostside_cmd();
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.arg("--sock").arg(sock).args(args).env_remove("HOSTSIDE_SOCK").current_dir(cwd);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let o = tokio::time::timeout(Duration::from_secs(60), cmd.spawn().expect("hostside runs").wait_with_output()).await.expect("hostside ended within a minute").unwrap();
    Out { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).into_owned(), stderr: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// Item 10: the top of a checkout is the nearest directory with a `.git`, and git's answer never
/// moves it. A `.git` file in `inner` naming the enclosing repository, whose `core.worktree` names
/// the enclosing directory, makes git say `outer`: refused, by `environment build` (its include
/// does not reach `outer/secret.txt`) and by `up`, before the broker is asked anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gitfile_naming_the_enclosing_repository_reads_nothing_of_it() {
    let nowhere = Path::new("/nonexistent/api.sock");
    let Some(outer) = checkout("outer", None) else { return };
    let real = std::fs::canonicalize(&outer).unwrap();
    assert!(std::process::Command::new("git").arg("-C").arg(&outer).args(["config", "core.worktree"]).arg(&real).status().unwrap().success());
    std::fs::write(outer.join("secret.txt"), "OUTER-ONLY\n").unwrap();
    let inner = outer.join("inner");
    std::fs::create_dir_all(inner.join(".hostside/env")).unwrap();
    std::fs::write(inner.join(".git"), format!("gitdir: {}\n", real.join(".git").display())).unwrap();
    std::fs::write(inner.join("recipe.toml"), "setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"secret.txt\"]\n").unwrap();
    std::fs::write(inner.join("setup.sh"), "#!/bin/sh\n").unwrap();
    std::fs::write(inner.join(".hostside/env/recipe.toml"), "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"secret.txt\"]\n").unwrap();
    std::fs::write(inner.join(".hostside/env/setup.sh"), "#!/bin/sh\n").unwrap();
    let o = hs(nowhere, &["environment", "build", "x", path(&inner), "--dry-run"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert!(o.stderr.contains("is not in a git checkout of its own: the nearest directory with a .git is"), "{o:?}");
    assert!(!o.stderr.contains("deps/secret.txt"), "{o:?}");
    let o = hs_in(nowhere, &inner, &["up"]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    assert!(o.stderr.contains("is not in a git checkout of its own"), "{o:?}");
}

/// A repository of another user's, which git refuses to read, is said to be that, with git's
/// reason, and not "not a checkout of its own". The refusal is a stand-in `git` on PATH: making
/// a real one needs a second user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_says_that_the_checkout_is_another_users() {
    let Some(dir) = checkout("theirs", None) else { return };
    let real = std::fs::canonicalize(&dir).unwrap();
    let bin = dir.parent().unwrap().join(format!("theirs-bin-{}", std::process::id()));
    std::fs::create_dir_all(&bin).unwrap();
    let git = bin.join("git");
    std::fs::write(&git, format!("#!/bin/sh\necho \"fatal: detected dubious ownership in repository at '{}'\" >&2\necho 'To add an exception for this directory, call:' >&2\nexit 128\n", real.display())).unwrap();
    std::fs::set_permissions(&git, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path_var = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let o = hs_in_env(Path::new("/nonexistent/api.sock"), &dir, &["up"], &[("PATH", Path::new(&path_var))]).await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    let said = format!(
        "is in a git checkout that belongs, in whole or in part, to another user, and git will not read it (git: detected dubious ownership in repository at '{r}'); run hostside as the user who owns {r}, its .git and the git directory it uses, or in a copy of your own",
        r = real.display()
    );
    assert!(o.stderr.contains(&said), "{o:?}");
    assert!(!o.stderr.contains("not in a git checkout") && !o.stderr.contains("--global"), "{o:?}");
}

/// Item 10: `up` finds its checkout from where it runs, the nearest directory with a `.git`: a
/// checkout nested in another is its own, and the caller's `GIT_DIR` and `GIT_WORK_TREE` are not
/// obeyed (another checkout's recipe is never taken for this one's).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_takes_the_nearest_checkout_and_no_git_location_variable() {
    let nowhere = Path::new("/nonexistent/api.sock");
    let Some(outer) = checkout("dev", Some(SIMPLE)) else { return };
    let inner = outer.join("inner");
    std::fs::create_dir_all(inner.join("sub")).unwrap();
    assert!(std::process::Command::new("git").arg("-C").arg(&inner).args(["init", "-q"]).status().unwrap().success());
    let no_recipe = |top: &Path| format!("hostside: no .hostside/env/recipe.toml in {}; the smallest has", std::fs::canonicalize(top).unwrap().display());
    let o = hs_in(nowhere, &inner.join("sub"), &["up"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.starts_with(&no_recipe(&inner)), "{o:?}");
    // GIT_DIR and GIT_WORK_TREE naming the outer checkout, which has a recipe: not obeyed.
    let env = [("GIT_DIR", outer.join(".git")), ("GIT_WORK_TREE", outer.clone())];
    let env: Vec<(&str, &Path)> = env.iter().map(|(k, v)| (*k, v.as_path())).collect();
    let o = hs_in_env(nowhere, &inner.join("sub"), &["up"], &env).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.starts_with(&no_recipe(&inner)), "{o:?}");
    // Outside any checkout, they do not make one.
    let plain = recipe(SIMPLE, &[]);
    if std::process::Command::new("git").arg("-C").arg(&*plain).args(["rev-parse", "--show-toplevel"]).env_remove("GIT_DIR").output().is_ok_and(|o| o.status.success()) {
        return; // TMPDIR is inside a checkout here
    }
    let o = hs_in_env(nowhere, &plain, &["up"], &env).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert!(o.stderr.contains("is not in a git checkout; hostside up is run inside one"), "{o:?}");
}

/// Proposal 0016, `R-95`: a start reads no capabilities file from a checkout, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_reads_no_capabilities_file_from_the_checkout() {
    let h = with_environments(2).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = checkout("own-project", Some("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")) else { return };
    std::fs::write(top.join(".hostside/capabilities.toml"), "[upstreams.a]\nbase='https://example.com'\n[capabilities.'a.read']\nupstream='a'\n").unwrap();
    let o = hs_in(&sock, &top, &["up"]).await;
    assert!(o.stderr.contains("hostside: .hostside/capabilities.toml is not read: a start takes capabilities from your own file and the host's menu"), "{o:?}");
    let records = seen.lock().unwrap();
    let creates: Vec<Value> = records.iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").map(|(_, _, body)| serde_json::from_slice(body).unwrap()).collect();
    assert_eq!(creates.len(), 2, "the build's and the sandbox's: {o:?}");
    assert!(creates.iter().all(|v| v.get("own").is_none()), "{creates:?}");
}

/// Proposal 0016, `R-100`, `R-105`: `up`'s lists, the build's and the sandbox's, are printed and
/// approved once, before anything of the caller's is sent; the build's create carries the build's
/// names alone, the sandbox's create the sandbox's. A trusted client, so it may send its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_approves_its_lists_once_before_the_build() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\", \"ci.read\"]\n[describe]\n\"push.a\" = \"pushes the branch\"\n";
    let Some(top) = checkout("own-lists", Some(toml)) else { return };
    let xdg = h.dir.join("xdg-own-lists");
    std::fs::create_dir_all(xdg.join("config/hostside")).unwrap();
    let mine = xdg.join("config/hostside/capabilities.toml");
    std::fs::write(&mine, "[upstreams.a]\nkind='http'\nbase='https://a.example.com'\n[capabilities.'fetch.a']\nkind='http_route'\nupstream='a'\nmethods=['GET']\npath_template='/'\n[capabilities.'push.a']\nkind='http_route'\nupstream='a'\nmethods=['POST']\npath_template='/'\n").unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o600)).unwrap();
    let creates = |seen: &Seen| -> Vec<Value> {
        seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").map(|(_, _, body)| serde_json::from_slice(body).unwrap()).collect()
    };
    let refused = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(refused.code, 1, "{refused:?}");
    for line in ["fetch.a     the build    needed  you", "push.a      the sandbox  wanted  you                                   pushes the branch", "ci.read     the sandbox  wanted  nobody supplies it: starting without"] {
        assert!(refused.stderr.lines().any(|l| l == line), "{line:?}: {refused:?}");
    }
    assert!(creates(&seen).is_empty(), "nothing is made before the approval");
    let digest = refused.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap().to_string();
    // `up`'s own word for the sandbox is judged with the recipe's lists, before the build: a
    // --hold of a wanted name is a usage error, and nothing is built.
    let held = hs_in_with(&sock, &top, &["up", "--hold", "push.a"], Some(&xdg)).await;
    assert_eq!(held.code, 2, "{held:?}");
    assert!(held.stderr.contains("--hold push.a: the recipe grants or wants it already; one or the other"), "{held:?}");
    // --trust where the build's list asks nothing is a usage error too: exit 2, no object.
    let plain = recipe(SIMPLE, &[]);
    let t = hs_in_with(&sock, &top, &["--json", "environment", "build", "plain", plain.to_str().unwrap(), "--trust", "sha256:00"], Some(&xdg)).await;
    assert_eq!((t.code, t.stdout.as_str()), (2, ""), "{t:?}");
    assert!(t.stderr.contains("so there is nothing to approve"), "{t:?}");
    assert!(creates(&seen).is_empty(), "nothing is made for a usage error");
    let o = hs_in_with(&sock, &top, &["up", "--trust", &digest], Some(&xdg)).await;
    let made = creates(&seen);
    assert_eq!(made.len(), 2, "{o:?}");
    // The build's: its own name, and only it.
    assert_eq!(made[0]["grants"], serde_json::json!(["fetch.a"]), "{o:?}");
    assert_eq!(made[0]["own"]["capabilities"].as_object().unwrap().keys().collect::<Vec<_>>(), ["fetch.a"]);
    // The sandbox's: the wanted name the caller supplies, from the environment's stored lists,
    // in `wants` (HS-216), asked nothing again.
    assert_eq!(made[1]["grants"], serde_json::json!([]), "{o:?}");
    assert_eq!(made[1]["wants"], serde_json::json!(["push.a"]), "{o:?}");
    assert_eq!(made[1]["own"]["capabilities"].as_object().unwrap().keys().collect::<Vec<_>>(), ["push.a"]);
    assert_eq!(o.stderr.matches("digest: ").count(), 1, "printed once: {o:?}");
    // The build path's record (proposal 0016, `R-106`): the recipe's [sandbox] lists, stated in
    // its PUT, and nothing of what the build's sandbox was granted (fetch.a).
    let shown = hs_in_with(&sock, &top, &["--json", "environment", "show", "dev"], Some(&xdg)).await;
    let env: Value = serde_json::from_str(&shown.stdout).unwrap_or_else(|e| panic!("{e}: {shown:?}"));
    assert_eq!(env["sandbox"]["wants"], serde_json::json!(["push.a", "ci.read"]), "{shown:?}");
    assert_eq!(env["sandbox"]["describe"], serde_json::json!({"push.a": "pushes the branch"}), "{shown:?}");
    assert!(env["sandbox"].get("grants").is_none(), "{shown:?}");
    // The environment remembered the lists and the line; `up`'s yes was the checkout's alone
    // (item 11), so `new --environment` asks for the environment's own approval, then starts.
    let again = hs_in_with(&sock, &top, &["new", "--environment", "dev"], Some(&xdg)).await;
    assert_eq!(again.code, 1, "{again:?}");
    let e = again.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("{again:?}")).to_string();
    assert_ne!(e, digest);
    let again = hs_in_with(&sock, &top, &["new", "--environment", "dev", "--trust", &e], Some(&xdg)).await;
    assert_eq!(again.code, 0, "{again:?}");
    assert_eq!(creates(&seen)[2]["grants"], serde_json::json!([]));
    assert_eq!(creates(&seen)[2]["wants"], serde_json::json!(["push.a"]));
}

/// The steps in order, and a failure after the sandbox exists: the environment is built, the
/// sandbox is made from it, the push fails (the fake guest has no git), and `up` names the sandbox,
/// leaves it as it is, prints nothing on stdout and exits with the push's status. A second run
/// builds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_leaves_the_sandbox_when_the_push_fails() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"VERSION\"]\n[sandbox]\nprofile = \"deps-npm\"\n";
    let Some(top) = checkout("dev-project", Some(toml)) else { return };
    let o = hs_in(&sock, &top, &["up", "--task", "try-up"]).await;
    assert_eq!(o.code, 3, "git failed in the sandbox: {o:?}");
    assert_eq!(o.stdout, "", "no name on a failure: {o:?}");
    let lines: Vec<&str> = o.stderr.lines().collect();
    let at = |what: &str| lines.iter().position(|l| l.contains(what)).unwrap_or_else(|| panic!("no `{what}` in {o:?}"));
    assert!(at("1 file of the source directory under deps/ (include)") < at("hostside: environment dev  build 1  made"), "{o:?}");
    assert!(at("hostside: environment dev  build 1  made") < at("sandbox dev-"), "{o:?}");
    assert!(at("sandbox dev-") < at("the push did not end well"), "{o:?}");
    let made = o.stderr.lines().find_map(|l| l.strip_prefix("sandbox ").and_then(|r| r.split_once("  made").map(|(name, _)| name))).unwrap_or_else(|| panic!("{o:?}")).to_string();
    assert!(o.stderr.contains(&format!("hostside: the push did not end well; {made} was made and is left as it is (hostside show {made}; hostside rm {made} deletes it)\n")), "{o:?}");
    assert!(!o.stderr.contains("is up;"), "{o:?}");
    // The sandbox is there, made from the environment, with the task given.
    let o = hs(&sock, &["--json", "show", &made]).await;
    let v = json_of(&o);
    assert_eq!((v["task"].as_str(), v["environment"]["name"].as_str()), (Some("try-up"), Some("dev")), "{o:?}");
    // The environment's second build is not made: `unchanged`.
    let o = hs_in(&sock, &top, &["up"]).await;
    assert!(o.stderr.contains("hostside: environment dev  build 1  unchanged\n"), "{o:?}");
    // --json: the sandbox that was made, and git push's own object for its failure. Same exit.
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let o = hs_in(&sock, &top, &["up", "--json"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, &v["outcome"], &v["step"], &v["push"]["outcome"]), (3, &json!("failed"), &json!("push"), &json!("failed")), "{o:?}");
    let made = v["sandbox"]["name"].as_str().unwrap().to_string();
    assert!(o.stderr.contains(&format!("{made} was made and is left as it is")), "{o:?}");
    let alone = hs_in(&sock, &top, &["git", "push", &made, "--json"]).await;
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&v["push"]), keys(&json_of(&alone)), "{o:?}");
}

/// `up --json` where a step gets no good answer: one object, with the exit and the stderr of `up`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_json_says_which_step_ended_it() {
    let recipe = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n";
    let Some(top) = checkout("dev-project", Some(recipe)) else { return };
    // No broker: the build's own object.
    let o = hs_in(Path::new("/nonexistent/api.sock"), &top, &["up", "--json"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, &v["outcome"], &v["step"], &v["environment"]["outcome"]), (1, &json!("refused"), &json!("environment"), &json!("refused")), "{o:?}");
    assert_eq!((&v["sandbox"], &v["push"]), (&Value::Null, &Value::Null));
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    // A refusal of hostside's own, before the build: said in the build's object.
    let o = hs_in(&sock, &top, &["up", "--json", "--grant", "no.such"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, &v["step"], &v["environment"]["step"]), (1, &json!("environment"), &json!("checks")), "{o:?}");
    assert!(v["environment"]["lines"][0].as_str().unwrap().contains("--grant no.such"), "{o:?}");
    // The environment is there already, so the sandbox's create is the one refused.
    let o = hs_in(&sock, &top, &["environment", "build", "dev", ".hostside/env"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    for _ in 0..2 {
        let o = hs(&sock, &["new", "--json", "--keep", "1h"]).await;
        assert_eq!(o.code, 0, "{o:?}");
        hs(&sock, &["stop", json_of(&o)["name"].as_str().unwrap()]).await;
    }
    let o = hs_in(&sock, &top, &["up", "--json"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, &v["outcome"], &v["step"], &v["sandbox"]["error"]["code"]), (1, &json!("refused"), &json!("sandbox"), &json!("broker_quota")), "{o:?}");
    assert!(o.stderr.contains("hostside: broker_quota") && !o.stderr.contains("hint:"), "{o:?}");
    // Not answered: `unknown`, though the exit is `new`'s 1.
    let h = with_environments(2).await;
    let o = hs_in(&h.sock("assistant"), &top, &["environment", "build", "dev", ".hostside/env"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let (s, _) = relay_rec(&h, vec![rule("POST", "/v1/sandboxes", 0, 1, Do::DropAnswer)]);
    let o = hs_in(&s, &top, &["up", "--json"]).await;
    let v = json_of(&o);
    assert_eq!((o.code, &v["outcome"], &v["step"], &v["sandbox"]), (1, &json!("unknown"), &json!("sandbox"), &Value::Null), "{o:?}");
    assert!(o.stderr.contains("the create was not answered; a sandbox may have been made"), "{o:?}");
}

/// Finding S3-4: what a recipe says reaches the terminal escaped, by one function
/// (`display::escape_display`): no C1 control, bidi or format character raw, nor an ESC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_s_names_reach_the_terminal_escaped() {
    let nowhere = Path::new("/nonexistent/api.sock");
    let toml = "setup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"a\"]\n[describe]\n\"x\\u202eY\\u009b31mZ\\u001b[2J\" = \"line\"\n";
    let o = hs(nowhere, &["environment", "build", "rcp", path(&recipe(toml, &[])), "--dry-run"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    for raw in ['\u{202e}', '\u{9b}', '\u{1b}'] {
        assert!(!o.stderr.contains(raw), "{raw:?} raw in {:?}", o.stderr);
    }
    assert!(o.stderr.contains("describe.x\\u{202e}Y\\u{9b}31mZ\\x1B[2J: is not a capability's name"), "{:?}", o.stderr);
}

/// `--dry-run` asks the broker nothing: no socket is there, and it prints the digest and the files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_resolves_include_and_asks_the_broker_nothing() {
    let nowhere = Path::new("/nonexistent/api.sock");
    let toml = "setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"Cargo.toml\"]\n";
    let d = recipe(toml, &[]);
    let src = recipe(SIMPLE, &[("Cargo.toml", "[workspace]\n")]);
    let o = hs(nowhere, &["environment", "build", "x", path(&d), "--source", path(&src), "--dry-run"]).await;
    let digest = o.stdout.lines().next().unwrap_or("").to_string();
    assert_eq!((o.code, digest.len(), o.stdout.lines().nth(1), o.stdout.lines().count()), (0, 64, Some("deps/Cargo.toml"), 2), "{o:?}");
    let o = hs(nowhere, &["--json", "environment", "build", "x", path(&d), "--source", path(&src), "--dry-run"]).await;
    assert_eq!(json_of(&o), json!({"recipe": digest, "included": ["deps/Cargo.toml"]}), "{o:?}");
    let o = hs(nowhere, &["--json", "environment", "build", "x", path(&recipe(SIMPLE, &[])), "--dry-run"]).await;
    assert_eq!(json_of(&o)["included"], json!([]), "{o:?}");
    // Names that are not UTF-8 are listed by their bytes, so two of them stay two (HS-196). A Mac refuses to make one.
    if !cfg!(target_os = "macos") {
        let odd = recipe(SIMPLE, &[]);
        for name in [&b"a\xfe.lock"[..], b"a\xff.lock"] {
            std::fs::write(odd.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name)), "x").unwrap();
        }
        let all = recipe(&toml.replace("Cargo.toml", "*.lock"), &[]);
        let o = hs(nowhere, &["environment", "build", "x", path(&all), "--source", path(&odd), "--dry-run"]).await;
        assert_eq!(o.stdout.lines().skip(1).collect::<Vec<_>>(), ["deps/a\\xFE.lock", "deps/a\\xFF.lock"], "{o:?}");
    }
    // The refusals of a build, the same, with the same exit.
    let o = hs(nowhere, &["environment", "build", "x", path(&d), "--source", path(&src.join("none")), "--dry-run"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    let o = hs(nowhere, &["environment", "build", "x", path(&recipe(SIMPLE, &[])), "--source", path(&src), "--dry-run"]).await;
    assert!(o.code == 2 && o.stderr.contains("recipe.toml has no include"), "{o:?}");
    // Flags it would ignore.
    for extra in ["--if-changed", "--wait=1m"] {
        let o = hs(nowhere, &["environment", "build", "x", path(&d), "--dry-run", extra]).await;
        assert_eq!(o.code, 2, "{extra}: {o:?}");
    }
}

/// A real build's dry run observes the index, and a plain source still reads its files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn include_from_checkout_is_limited_to_tracked_files() {
    let Some(top) = checkout("include-index", None) else { return };
    let git = |args: &[&str]| assert!(std::process::Command::new("git").arg("-C").arg(&top).args(args).status().unwrap().success());
    std::fs::write(top.join(".gitignore"), ".env\n").unwrap();
    std::fs::write(top.join(".env"), "secret\n").unwrap();
    std::fs::write(top.join("loose.txt"), "loose\n").unwrap();
    std::fs::write(top.join("tracked.txt"), "before\n").unwrap();
    git(&["add", "tracked.txt"]);
    let nowhere = Path::new("/nonexistent/api.sock");
    for name in [".env", "loose.txt"] {
        let d = recipe(&format!("setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [{name:?}]\n"), &[]);
        let o = hs(nowhere, &["environment", "build", "x", path(&d), "--source", path(&top), "--dry-run"]).await;
        assert_eq!(o.code, 2, "{o:?}");
        assert_eq!(o.stderr, format!("hostside: recipe.toml: include: {} exists and git does not track it; a recipe reads only tracked files from a checkout (git add it, or copy it in yourself with hostside cp)\n", top.join(name).display()));
    }
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\ninclude = [\"*.txt\"]\n", &[]);
    let args = ["--json", "environment", "build", "x", path(&d), "--source", path(&top), "--dry-run"];
    let first = hs(nowhere, &args).await;
    assert_eq!(first.code, 0, "{first:?}");
    assert_eq!(first.stderr, "");
    assert_eq!(json_of(&first)["included"], json!(["deps/tracked.txt"]));
    std::fs::write(top.join("tracked.txt"), "after\n").unwrap();
    let edited = hs(nowhere, &args).await;
    assert_ne!(json_of(&first)["recipe"], json_of(&edited)["recipe"]);
    git(&["add", "loose.txt"]);
    assert_eq!(json_of(&hs(nowhere, &args).await)["included"], json!(["deps/loose.txt", "deps/tracked.txt"]));
    let plain = recipe(SIMPLE, &[("loose.txt", "plain\n")]);
    let o = hs(nowhere, &["--json", "environment", "build", "x", path(&d), "--source", path(&plain), "--dry-run"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(json_of(&o)["included"], json!(["deps/loose.txt"]));
}

/// `up` on a recipe with no `include`: the checkout is its implicit source, which says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_builds_a_recipe_without_include() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let Some(top) = checkout("dev-project", Some("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")) else { return };
    let o = hs_in(&sock, &top, &["up"]).await;
    assert!(o.stderr.contains("hostside: environment dev  build 1  made\n"), "{o:?}");
    assert!(!o.stderr.contains("--source"), "{o:?}");
}

/// A signal while `up`'s create is out ends it with 130, says a sandbox may have been made, deletes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_during_ups_create_ends_it_with_130() {
    let h = with_environments(2).await;
    // The build reads the environment once; `up`'s own create reads it again first, and that is held.
    let (s, seen) = relay_rec(&h, vec![rule("GET", "/v1/environments/dev", 1, 1, Do::Hold(20_000))]);
    let Some(top) = checkout("dev-project", Some("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")) else { return };
    let c = hostside_cmd()
        .arg("--sock")
        .arg(&s)
        .args(["up", "--json"])
        .env_remove("HOSTSIDE_SOCK")
        .current_dir(&top)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_seen(&seen, "GET", "/v1/environments/dev", 2).await;
    sig(&c);
    let t0 = std::time::Instant::now();
    let (code, out, err) = ended_within(c, 10).await;
    assert_eq!(code, Some(130), "{err}");
    let v = &out;
    assert_eq!((&v["outcome"], &v["step"], &v["sandbox"], &v["environment"]["name"]), (&json!("interrupted"), &json!("sandbox"), &Value::Null, &json!("dev")), "{out}");
    assert!(err.contains("hostside: interrupted; a sandbox may have been made (hostside ls); nothing was deleted"), "{err}");
    assert!(t0.elapsed() < Duration::from_secs(10));
}

/// `up --no-keep` and `--keep` are `new`'s; a cap that refuses a keep gets `new`'s hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_takes_keep_and_no_keep_as_new_does() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    let Some(top) = checkout("dev-project", Some("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")) else { return };
    // The fake guest has no git, so each `up` ends at its push with its sandbox running: stop it.
    let stop = |o: &Out| {
        let name = o.stderr.lines().find_map(|l| l.strip_prefix("sandbox ").and_then(|r| r.split_once("  made").map(|(name, _)| name))).map(String::from);
        name
    };
    let o = hs_in(&sock, &top, &["up", "--no-keep", "--name", "review"]).await;
    assert_eq!(stop(&o).as_deref(), Some("review"), "{o:?}");
    if let Some(n) = stop(&o) { hs(&sock, &["stop", &n]).await; }
    assert!(o.stderr.contains("not kept; deleted when it stops"), "{o:?}");
    let o = hs_in(&sock, &top, &["up", "--keep", "2h"]).await;
    assert!(o.stderr.contains("kept; workspace expires 2h after it stops"), "{o:?}");
    if let Some(n) = stop(&o) { hs(&sock, &["stop", &n]).await; }
    let o = hs_in(&sock, &top, &["up", "--keep", "--no-keep"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    let o = hs_in(&sock, &top, &["up"]).await;
    assert!(o.stderr.contains("kept; workspace expires 1d after it stops"), "the default is new's 1d: {o:?}");
    if let Some(n) = stop(&o) { hs(&sock, &["stop", &n]).await; }
    // Kept sandboxes are at their cap (2): the next keep is refused with `new`'s hint.
    let o = hs_in(&sock, &top, &["up"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("persistent") && o.stderr.contains("hostside: hint: hostside rm a kept sandbox, or retry with --no-keep\n"), "{o:?}");
}

/// `[sandbox] keep = false`: sandboxes made from the environment are not kept unless the create
/// says so. `new` and `up` do not add their 1d; `--keep` still wins; absent `keep` still gets 1d.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_false_in_a_recipe_means_not_kept() {
    let h = with_environments(3).await;
    let sock = h.sock("assistant");
    let toml = |keep: &str| format!("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\n{keep}");
    let not_kept = "not kept; deleted when it stops";
    // Absent `keep`: no default in the environment, so `new`'s own 1d.
    let none = recipe(&toml("mem = \"512M\"\n"), &[]);
    let o = hs(&sock, &["environment", "build", "none", path(&none)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["--json", "environment", "show", "none"]).await;
    assert!(json_of(&o)["sandbox"].get("persistent").is_none(), "{o:?}");
    // `keep = false`.
    let no = recipe(&toml("keep = false\n"), &[]);
    let o = hs(&sock, &["environment", "build", "no", path(&no)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let o = hs(&sock, &["--json", "environment", "show", "no"]).await;
    assert_eq!(json_of(&o)["sandbox"]["persistent"], json!(false), "{o:?}");
    for args in [&["new", "--environment", "no"][..], &["new", "--environment", "no", "--no-keep"]] {
        let o = hs(&sock, args).await;
        assert!(o.stderr.contains(not_kept) && !o.stderr.contains("expires 1d"), "{args:?}: {o:?}");
        hs(&sock, &["stop", o.stdout.trim()]).await;
    }
    // `up` too.
    let Some(top) = checkout("dev-project", Some(&toml("keep = false\n"))) else { return };
    let o = hs_in(&sock, &top, &["up"]).await;
    assert!(o.stderr.contains(not_kept) && !o.stderr.contains("expires 1d"), "{o:?}");
    let made = o.stderr.lines().find_map(|l| l.strip_prefix("sandbox ").and_then(|r| r.split_once("  made").map(|(name, _)| name))).map(String::from).unwrap();
    hs(&sock, &["stop", &made]).await;
    // The create's own word wins over the environment's `false`.
    let o = hs(&sock, &["new", "--environment", "no", "--keep", "2h"]).await;
    assert!(o.stderr.contains("kept; workspace expires 2h after it stops"), "{o:?}");
    hs(&sock, &["stop", o.stdout.trim()]).await;
    // And without the default, `new`'s 1d.
    let o = hs(&sock, &["new", "--environment", "none"]).await;
    assert!(o.stderr.contains("kept; workspace expires 1d after it stops"), "{o:?}");
}

/// `environment save --no-keep` sends `persistent: false`; the broker stores it; with `--keep` it is
/// a usage error; and a failed build's `finish it:` line for `keep = false` carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environment_save_no_keep_is_a_default_of_not_keeping() {
    let h = with_environments(2).await;
    let sock = h.sock("assistant");
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 3 });
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nkeep = false\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&d)]).await;
    let name = json_of(&o)["kept"].as_str().unwrap_or_else(|| panic!("{o:?}")).to_string();
    let o = hs(&sock, &["environment", "build", "e", path(&d)]).await;
    assert!(o.stderr.lines().any(|l| l.starts_with("hostside: finish it:      hostside environment save e assistant-") && l.ends_with(" --no-keep")), "{o:?}");
    let o = hs(&sock, &["environment", "save", "e", &name, "--keep", "--no-keep"]).await;
    assert_eq!(o.code, 2, "{o:?}");
    let (s, seen) = relay_rec(&h, vec![]);
    let o = hs(&s, &["environment", "save", "e", &name, "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(body_of(&seen, "PUT", "/v1/environments/e")["sandbox"], json!({"persistent": false}));
    let o = hs(&sock, &["--json", "environment", "show", "e"]).await;
    assert_eq!(json_of(&o)["sandbox"]["persistent"], json!(false), "{o:?}");
}

/// `env` is `environment`: the same request, the same exit codes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_is_an_alias_of_environment() {
    let h = with_environments(2).await;
    let (s, seen) = relay_rec(&h, vec![]);
    let long = hs(&s, &["environment", "ls"]).await;
    let short = hs(&s, &["env", "ls"]).await;
    assert_eq!((long.code, &long.stdout), (short.code, &short.stdout));
    assert_eq!(saw(&seen, "GET", "/v1/environments"), 2);
    let sock = h.sock("assistant");
    let (a, b) = (hs(&sock, &["environment"]).await, hs(&sock, &["env"]).await);
    assert_eq!((a.code, b.code), (2, 2), "{a:?} {b:?}");
}

/// A level that lists none says `none`; a recipe that lists none at all says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hosts_lines_say_none_for_a_level_and_nothing_without_allow() {
    let h = with_environments_and(3, trusted).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nallow = [\"a.example.com\"]\n", &[]);
    let o = hs(&sock, &["environment", "build", "e1", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("hostside: the build opens these hosts beside its profiles: a.example.com\nhostside: sandboxes made from it open these hosts beside their profiles: none\n"), "{o:?}");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nallow = [\"b.example.com\"]\n", &[]);
    let o = hs(&sock, &["environment", "build", "e2", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("beside its profiles: none\nhostside: sandboxes made from it open these hosts beside their profiles: b.example.com\n"), "{o:?}");
    let d = recipe(SIMPLE, &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e3", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.stderr.contains("these hosts"), "{o:?}");
    assert_eq!(json_of(&o)["recipe_hosts"], json!({"build": [], "sandbox": []}), "{o:?}");
}

/// `recipe_hosts` on every failure: a refused check, a failed script; `null` where the recipe
/// was not read whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recipe_hosts_is_in_every_failure_and_null_when_the_recipe_was_not_read() {
    let h = with_environments_and(2, trusted).await;
    let sock = h.sock("assistant");
    let hosts = json!({"build": ["index.crates.io", "static.crates.io"], "sandbox": ["api.example.com"]});
    // A check refuses (a size over a cap): hosts of the recipe, and the lines are not said.
    let d = recipe("setup = \"setup.sh\"\nallow = [\"index.crates.io\", \"static.crates.io\"]\nfrom = \"ghost\"\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["step"].as_str()), (1, Some("checks")), "{o:?}");
    assert_eq!(v["recipe_hosts"], json!({"build": ["index.crates.io", "static.crates.io"], "sandbox": []}), "{v}");
    assert_eq!(v.as_object().unwrap().len(), 10);
    assert!(!o.stderr.contains("these hosts"), "a refused check opens nothing: {o:?}");
    // A script that fails.
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 3 });
    let d = recipe(OWN, &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str()), (3, Some("failed")), "{o:?}");
    assert_eq!(v["recipe_hosts"], hosts, "{v}");
    // The finish-it line carries each host of `[sandbox] allow`.
    let name = v["kept"].as_str().unwrap().to_string();
    let o = hs(&sock, &["environment", "build", "e", path(&d)]).await;
    assert!(o.stderr.lines().any(|l| l.starts_with("hostside: finish it:      hostside environment save e assistant-") && l.ends_with(" --allow api.example.com")), "{name}: {o:?}");
    assert!(o.stderr.contains(" --allow api.example.com\n"), "{o:?}");
    // The recipe's own problems: null.
    let d = recipe("setup = \"setup.sh\"\nallow = []\n", &[]);
    let o = hs(&sock, &["--json", "environment", "build", "e", path(&d)]).await;
    let v = json_of(&o);
    assert_eq!((o.code, v["outcome"].as_str()), (2, Some("recipe")), "{o:?}");
    assert_eq!(v["recipe_hosts"], Value::Null, "{v}");
    assert_eq!(v.as_object().unwrap().len(), 10);
}

/// A client that may not name its own hosts: no key at all, and a trusted client with `profiles`
/// written. Refused at step 3 naming the hosts, exit 1, nothing made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_may_not_name_hosts_is_refused_before_a_guest_boots() {
    for (tag, h) in [("no key", with_environments(2).await), ("profiles written", with_environments_and(2, trusted_written).await)] {
        let sock = h.sock("assistant");
        let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\nallow = [\"index.crates.io\", \"static.crates.io\"]\n[sandbox]\nallow = [\"api.example.com\"]\n", &[]);
        let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
        assert_eq!(o.code, 1, "{tag}: {o:?}");
        let lines: Vec<&str> = o.stderr.lines().filter(|l| !l.starts_with("hostside: recipe ")).collect();
        assert_eq!(
            lines,
            [
                "hostside: recipe.toml: allow: your client may not name its own hosts (index.crates.io, static.crates.io); a profile from the operator that allows them would do",
                "hostside: recipe.toml: sandbox.allow: your client may not name its own hosts (api.example.com); a profile from the operator that allows them would do",
            ],
            "{tag}"
        );
        assert_eq!(h.fake.lock().unwrap().vms.len(), 0, "{tag}: nothing was made");
        let o = hs(&sock, &["--json", "environment", "build", "rust-web", path(&d)]).await;
        let v = json_of(&o);
        assert_eq!((v["outcome"].as_str(), v["step"].as_str(), v["kept"].clone()), (Some("refused"), Some("checks"), Value::Null), "{tag}: {o:?}");
        assert_eq!(v["lines"].as_array().unwrap().len(), 2, "{v}");
        assert_eq!(v["recipe_hosts"]["build"], json!(["index.crates.io", "static.crates.io"]), "{v}");
        // The same recipe without `allow` builds.
        let d = recipe(SIMPLE, &[]);
        let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
        assert_eq!(o.code, 0, "{tag}: {o:?}");
    }
}

/// Each shape the format refuses, exit 2, nothing asked of the broker that makes anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipe_whose_allow_has_the_wrong_shape_is_exit_2() {
    let h = with_environments_and(1, trusted).await;
    let sock = h.sock("assistant");
    for (toml, want) in [
        ("setup = \"setup.sh\"\nallow = \"a.example.com\"\n", "recipe.toml: allow: must be an array of one or more host names"),
        ("setup = \"setup.sh\"\nallow = []\n", "recipe.toml: allow: must be an array of one or more host names"),
        ("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nallow = []\n", "recipe.toml: sandbox.allow: must be an array of one or more host names"),
        ("setup = \"setup.sh\"\nallow = [\"localhost\"]\n", "recipe.toml: allow: \"localhost\" is not a host name or a *. entry (no_dot)"),
        ("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nallow = [\"a.example.com\", \"*.*.x.com\"]\n", "recipe.toml: sandbox.allow: \"*.*.x.com\" is not a host name or a *. entry (wildcard)"),
        ("setup = \"setup.sh\"\n", "recipe.toml: profile: required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)"),
    ] {
        let d = recipe(toml, &[]);
        let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
        assert_eq!((o.code, o.stderr.as_str()), (2, format!("hostside: {want}\n").as_str()), "{toml}: {o:?}");
    }
    assert_eq!(h.fake.lock().unwrap().vms.len(), 0);
}

/// `environment save --allow`: sent as `sandbox.allow`; the broker's refusal for a client without
/// the key; the finish-it line of a failed build carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn environment_save_allow_is_sent_and_refused_for_a_client_without_the_key() {
    for own in [true, false] {
        let h = if own { with_environments_and(2, trusted).await } else { with_environments(2).await };
        let sock = h.sock("assistant");
        // A failed build keeps a stopped sandbox to save by hand.
        program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![], stdout: vec![], exit: 3 });
        let d = recipe(SIMPLE, &[]);
        let o = hs(&sock, &["--json", "environment", "build", "e", path(&d)]).await;
        let name = json_of(&o)["kept"].as_str().unwrap_or_else(|| panic!("{o:?}")).to_string();
        let (s, seen) = relay_rec(&h, vec![]);
        let o = hs(&s, &["environment", "save", "e", &name, "--profile", "deps-npm", "--allow", "a.example.com", "--allow", "b.example.com"]).await;
        let sent = body_of(&seen, "PUT", "/v1/environments/e");
        assert_eq!(sent["sandbox"]["allow"], json!(["a.example.com", "b.example.com"]), "{sent}");
        if own {
            assert_eq!(o.code, 0, "{o:?}");
            let o = hs(&sock, &["environment", "show", "e"]).await;
            assert!(has_allow_line(&o, "a.example.com, b.example.com"), "{o:?}");
        } else {
            assert_eq!(o.code, 1, "{o:?}");
            assert!(o.stderr.contains("broker_refused"), "{o:?}");
            let o = hs(&sock, &["environment", "ls"]).await;
            assert_eq!(o.stdout, "no environments\n", "a refusal makes nothing: {o:?}");
        }
    }
}

/// A create from the built environment: stating a profile states the whole network and takes none
/// of the environment's names; stating nothing takes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_from_the_environment_takes_its_names_whole_or_not_at_all() {
    let h = with_environments_and(2, trusted).await;
    let sock = h.sock("assistant");
    let d = recipe("setup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nallow = [\"api.example.com\"]\n", &[]);
    assert_eq!(hs(&sock, &["environment", "build", "e", path(&d)]).await.code, 0);
    let o = hs(&sock, &["--json", "new", "--environment", "e"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(json_of(&o)["allow"], json!(["api.example.com"]), "states nothing: the names of the defaults {o:?}");
    let o = hs(&sock, &["--json", "new", "--environment", "e", "--profile", "deny-all"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let v = json_of(&o);
    assert!(v.get("allow").is_none_or(|a| a.as_array().is_some_and(|a| a.is_empty())), "deny-all gets no names: {v}");
    assert_eq!(v["profile"], json!("deny-all"), "{v}");
}

/// `up --trust DIGEST` names the digest the first run printed (the build's and the sandbox's
/// lists together). When the next run's build is skipped as unchanged, the sandbox's list is
/// the same and was remembered with the whole (`R-100`): the run must go on and make its
/// sandbox, asking nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_s_trust_survives_a_build_skipped_as_unchanged() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n";
    let Some(top) = checkout("own-keep-trust", Some(toml)) else { return };
    let xdg = own_xdg(&h, "keep-trust", OWN_KEYED);
    let refused = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    let digest = refused.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {refused:?}")).to_string();
    assert_eq!(create_bodies(&seen).len(), 0, "{refused:?}");
    assert!(!helper_ran(&xdg), "{refused:?}");
    let first = hs_in_with(&sock, &top, &["up", "--trust", &digest], Some(&xdg)).await;
    assert_eq!(create_bodies(&seen).len(), 2, "the build's and the sandbox's: {first:?}");
    // (The fake guest has no git: the push fails after the sandbox is made, exit 3.)
    assert_eq!(first.code, 3, "{first:?}");
    // The same run again: the build is unchanged, so it is skipped, and --trust carries the
    // digest of the whole list, which the sandbox's part was remembered with.
    std::fs::remove_file(xdg.join("helper-ran")).unwrap();
    let second = hs_in_with(&sock, &top, &["up", "--trust", &digest], Some(&xdg)).await;
    assert!(!second.stderr.contains("not the one --trust gives"), "{second:?}");
    assert_eq!(second.code, first.code, "it got as far as the push, as the first run did: {second:?}");
    assert!(second.stderr.contains("hostside: environment dev  build 1  unchanged"), "{second:?}");
    let bodies = create_bodies(&seen);
    assert_eq!(bodies.len(), 3, "the second run must still make its sandbox: {second:?}");
    // The build's create carried the build's name and its key; the sandbox's creates, the
    // approved list's wanted name and its key, the second read from the helper again.
    assert_eq!(bodies[0]["grants"], json!(["fetch.a"]));
    assert_eq!(own_part(&bodies[0]), (vec!["fetch.a".to_string()], json!({"a": OWN_KEY})));
    for (i, which) in [(1, "first"), (2, "second")] {
        assert_eq!(bodies[i]["grants"], json!([]), "{which} sandbox: {:?}", bodies[i]);
        assert_eq!(bodies[i]["wants"], json!(["push.a"]), "{which} sandbox");
        assert_eq!(own_part(&bodies[i]), (vec!["push.a".to_string()], json!({"a": OWN_KEY})), "{which} sandbox");
        assert_eq!(bodies[i]["source"], json!({"environment": "dev"}), "{which} sandbox");
    }
    assert!(helper_ran(&xdg), "the second run read its key again");
}

/// A recipe changed after its approval asks again (`H-67`): a wanted name added, a name moved
/// from the sandbox's list to the build's; nothing is made for either. And `environment build
/// --if-changed --trust D` of an unchanged environment judges D (finding S3-10): a wrong one is
/// refused, one where nothing is asked is a usage error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_recipe_asks_again_and_a_skipped_build_judges_trust() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let base = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n";
    let Some(top) = checkout("own-recipe-change", Some(&format!("{base}[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n"))) else { return };
    let xdg = h.dir.join("xdg-recipe-change");
    std::fs::create_dir_all(xdg.join("config/hostside")).unwrap();
    let mine = xdg.join("config/hostside/capabilities.toml");
    std::fs::write(&mine, "[upstreams.a]\nbase='https://a.example.com'\n[capabilities.'push.a']\nupstream='a'\nmethods=['POST']\npath_template='/'\n[capabilities.'fetch.a']\nupstream='a'\nmethods=['GET']\npath_template='/'\n").unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o600)).unwrap();
    let creates = |seen: &Seen| -> usize { seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").count() };
    let digest_of = |o: &Out| o.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {o:?}")).to_string();
    let d = digest_of(&hs_in_with(&sock, &top, &["up"], Some(&xdg)).await);
    hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    let made = creates(&seen);
    assert_eq!(made, 2);
    let recipe = top.join(".hostside/env/recipe.toml");
    for (changed, why) in [
        (format!("{base}[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\", \"fetch.a\"]\n"), "a wanted name added"),
        (format!("{base}grants = [\"push.a\"]\n[sandbox]\nprofile = \"deps-npm\"\nwants = []\n"), "a name moved to the build's list"),
    ] {
        std::fs::write(&recipe, changed).unwrap();
        let o = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
        assert_eq!(o.code, 1, "{why}: {o:?}");
        assert!(o.stderr.contains("not the one --trust gives"), "{why}: {o:?}");
        assert_eq!(creates(&seen), made, "{why}: nothing made");
    }
    // `environment build --if-changed` of the unchanged environment (the recipe as built), whose
    // build draws nothing from the caller's file: --trust is a usage error, and nothing is made.
    let env_dir = top.join(".hostside/env");
    std::fs::write(&recipe, format!("{base}[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n")).unwrap();
    let o = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--if-changed", "--trust", &d], Some(&xdg)).await;
    assert_eq!(o.code, 2, "{o:?}");
    assert_eq!(creates(&seen), made, "nothing made");
    // A build that draws on it, built; then skipped as unchanged: a wrong --trust is refused,
    // the right one is taken.
    std::fs::write(&recipe, format!("{base}grants = [\"push.a\"]\n")).unwrap();
    let b = digest_of(&hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir)], Some(&xdg)).await);
    let built = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--trust", &b], Some(&xdg)).await;
    assert_eq!(built.code, 0, "{built:?}");
    let made = creates(&seen);
    let o = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--if-changed", "--trust", "sha256:wrong"], Some(&xdg)).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("not the one --trust gives"), "{o:?}");
    let o = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--if-changed", "--trust", &b], Some(&xdg)).await;
    assert!(o.code == 0 && o.stdout.contains("unchanged"), "{o:?}");
    assert_eq!(creates(&seen), made, "nothing made by a skipped build");
}

/// An approval is of one project (`R-100` as amended, finding S3-1, item 11): `up`'s is of the
/// checkout (its top, canonical) on its host, and of nothing else: a later start from the
/// environment asks with its own digest; another checkout with the same recipe asks, and so does
/// the same checkout moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_up_approval_is_of_its_checkout_and_its_environment() {
    // Room for the repeated `up`'s sandbox.
    let h = with_environments_and(2, |c| trusted(c).replacen("max_persistent = 2\n", "max_persistent = 6\n", 1).replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 6")).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n";
    let Some(top) = checkout("own-project-a", Some(toml)) else { return };
    let Some(other) = checkout("own-project-b", Some(toml)) else { return };
    let xdg = own_xdg(&h, "project", OWN_KEYED);
    let creates = |seen: &Seen| -> usize { seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").count() };
    let digest_of = |o: &Out| o.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {o:?}")).to_string();
    let refused = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    let d = digest_of(&refused);
    let first = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    // (The fake guest's push fails after the sandbox is made: the exit is not this test's.)
    assert_eq!(creates(&seen), 2, "the build's and the sandbox's: {first:?}");
    // One yes, one project: the trust file has the checkout's line alone.
    let trusted_lines = std::fs::read_to_string(xdg.join("state/hostside/trusted-capabilities")).unwrap();
    assert_eq!(trusted_lines.lines().count(), 1, "{trusted_lines}");
    assert!(trusted_lines.contains(&format!(" the checkout {} ", std::fs::canonicalize(&top).unwrap().display())), "{trusted_lines}");
    assert!(!first.stderr.contains("remembered at the same yes"), "{first:?}");
    // The same list again, approved already.
    let before = creates(&seen);
    let again = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    assert!(creates(&seen) > before, "the sandbox is made again (its environment is built already): {again:?}");
    // ... and without `--trust`, remembered: no digest, no question, nothing said of an approval.
    let before = creates(&seen);
    let plain = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert!(creates(&seen) > before, "{plain:?}");
    assert!(!plain.stderr.contains("digest:") && !plain.stderr.contains("approved for") && !plain.stderr.contains("approve this list"), "{plain:?}");
    let made = creates(&seen);
    // The environment's list is not approved by `up`'s yes: a start from it, with no terminal
    // and no `--trust`, asks with its own digest and sends nothing ...
    let from_env = hs_in_with(&sock, &top, &["new", "--environment", "dev"], Some(&xdg)).await;
    assert_eq!(from_env.code, 1, "{from_env:?}");
    assert!(from_env.stderr.contains("approve this list with --trust"), "{from_env:?}");
    let e = digest_of(&from_env);
    assert_ne!(e, d, "the environment's digest is its own");
    assert_eq!(creates(&seen), made, "nothing sent before the environment's approval");
    // ... and with that digest it starts.
    let from_env = hs_in_with(&sock, &top, &["new", "--environment", "dev", "--trust", &e], Some(&xdg)).await;
    assert_eq!(from_env.code, 0, "{from_env:?}");
    assert_eq!(creates(&seen), made + 1);
    // ... and its create carries the approved list: the wanted name in `wants` (HS-216), the
    // capability and its key in `own`.
    let bodies = create_bodies(&seen);
    let last = &bodies[made];
    assert_eq!(last["grants"], json!([]), "{last:?}");
    assert_eq!(last["wants"], json!(["push.a"]), "{last:?}");
    assert_eq!(own_part(last), (vec!["push.a".to_string()], json!({"a": OWN_KEY})), "{last:?}");
    assert_eq!(last["source"], json!({"environment": "dev"}));
    assert!(helper_ran(&xdg));
    let made = creates(&seen);
    // The same socket by another path (a link to it) is the same host: asked nothing.
    let alias = h.dir.join(format!("alias-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&alias);
    std::os::unix::fs::symlink(&sock, &alias).unwrap();
    let via_alias = hs_in_with(&alias, &top, &["new", "--environment", "dev"], Some(&xdg)).await;
    assert!(via_alias.code == 0 && !via_alias.stderr.contains("digest:"), "{via_alias:?}");
    let made = made + 1;
    assert_eq!(creates(&seen), made);
    // Another host (another broker socket): the same checkout asks again, and so does an
    // environment of the same name and list; nothing is sent there.
    let (other_sock, other_seen) = relay_rec(&h, vec![]);
    let elsewhere = hs_in_with(&other_sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(elsewhere.code, 1, "{elsewhere:?}");
    assert!(elsewhere.stderr.contains("approve this list with --trust"), "{elsewhere:?}");
    assert_ne!(digest_of(&elsewhere), d);
    let env_elsewhere = hs_in_with(&other_sock, &top, &["new", "--environment", "dev"], Some(&xdg)).await;
    assert_eq!(env_elsewhere.code, 1, "{env_elsewhere:?}");
    assert_ne!(digest_of(&env_elsewhere), e);
    assert_eq!(creates(&other_seen), 0, "nothing made on the other host");
    // Another checkout with the same recipe: another approval.
    let second = hs_in_with(&sock, &other, &["up"], Some(&xdg)).await;
    assert_eq!(second.code, 1, "{second:?}");
    assert_ne!(digest_of(&second), d, "{second:?}");
    assert!(second.stderr.contains("approve this list with --trust"), "{second:?}");
    // The same checkout, moved: another approval.
    let moved = top.with_file_name("own-project-a-moved");
    std::fs::rename(&top, &moved).unwrap();
    let after = hs_in_with(&sock, &moved, &["up"], Some(&xdg)).await;
    assert_eq!(after.code, 1, "{after:?}");
    assert_ne!(digest_of(&after), d, "{after:?}");
    assert_eq!(creates(&seen), made, "nothing made for a list not approved");
}

/// Item 11: `up`'s create sends only what its own yes approved. Here the key helper, run for the
/// build's capability, rewrites the caller's file, so that the sandbox's list as approved is not
/// what would be sent: the create sends nothing, says to run `up` again, and nothing is
/// remembered for the environment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_s_create_sends_nothing_when_its_list_changed_during_the_build() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = checkout("own-changed", Some(OWN_RECIPE)) else { return };
    let xdg = own_xdg(&h, "changed", OWN_KEYED);
    let file = xdg.join("config/hostside/capabilities.toml");
    let changed = OWN_KEYED.replace("methods=['POST']\npath_template='/'", "methods=['POST']\npath_template='/changed'");
    assert_ne!(changed, OWN_KEYED);
    let helper = xdg.join("helper");
    std::fs::write(&helper, format!("#!/bin/sh\ncat > '{}' <<'EOF'\n{changed}EOF\nprintf {OWN_KEY}\n", file.display())).unwrap();
    let d = digest_of(&hs_in_with(&sock, &top, &["up"], Some(&xdg)).await);
    let o = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("hostside: the sandbox's list changed during the build (your capabilities file or the environment's stored list); nothing was sent; run hostside up again"), "{o:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), changed, "the helper ran at the build");
    let bodies = create_bodies(&seen);
    assert_eq!(bodies.len(), 1, "the build's create alone: {bodies:?}");
    assert_eq!(bodies[0]["grants"], json!(["fetch.a"]));
    let trusted_lines = std::fs::read_to_string(xdg.join("state/hostside/trusted-capabilities")).unwrap();
    assert_eq!(trusted_lines.lines().count(), 1, "the checkout's line alone: {trusted_lines}");
    assert!(!trusted_lines.contains("the environment"), "{trusted_lines}");
    // A change that leaves the list drawing on nothing of the caller's (push.a gone from the
    // file, so nobody supplies it) is a changed list too: nothing is sent.
    // (Another environment's name: `dev` is built already, and an unchanged build runs no helper.)
    let Some(top2) = checkout("own-changed-gone", Some(&OWN_RECIPE.replace("name = \"dev\"", "name = \"dev2\""))) else { return };
    let gone = OWN_KEYED.split("[capabilities.'push.a']").next().unwrap().to_string();
    std::fs::write(&file, OWN_KEYED).unwrap();
    std::fs::write(&helper, format!("#!/bin/sh\ncat > '{}' <<'EOF'\n{gone}EOF\nprintf {OWN_KEY}\n", file.display())).unwrap();
    let d2 = digest_of(&hs_in_with(&sock, &top2, &["up"], Some(&xdg)).await);
    let before = create_bodies(&seen).len();
    let o = hs_in_with(&sock, &top2, &["up", "--trust", &d2], Some(&xdg)).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("the sandbox's list changed during the build"), "{o:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), gone);
    assert_eq!(create_bodies(&seen).len(), before + 1, "the build's create alone");
}

/// A remembered approval is of its project, not of the bytes alone (an outside security
/// review's H2): the same recipe, byte for byte, in a second checkout asks again, and the first
/// checkout's `--trust` is refused there; nothing of the caller's is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_byte_identical_project_in_a_second_checkout_asks_again_and_an_old_trust_is_refused() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n";
    let Some(first) = checkout("own-bytes-a", Some(toml)) else { return };
    let Some(second) = checkout("own-bytes-b", Some(toml)) else { return };
    assert_eq!(std::fs::read(first.join(".hostside/env/recipe.toml")).unwrap(), std::fs::read(second.join(".hostside/env/recipe.toml")).unwrap());
    let xdg = own_xdg(&h, "bytes", OWN_KEYED);
    let creates = |seen: &Seen| -> usize { seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").count() };
    let digest_of = |o: &Out| o.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {o:?}")).to_string();
    let d = digest_of(&hs_in_with(&sock, &first, &["up"], Some(&xdg)).await);
    let approved = hs_in_with(&sock, &first, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(creates(&seen), 2, "{approved:?}");
    let asked = hs_in_with(&sock, &second, &["up"], Some(&xdg)).await;
    assert_eq!(asked.code, 1, "{asked:?}");
    assert!(asked.stderr.contains("approve this list with --trust"), "{asked:?}");
    assert_ne!(digest_of(&asked), d);
    let old = hs_in_with(&sock, &second, &["up", "--trust", &d], Some(&xdg)).await;
    assert_ne!(old.code, 0, "{old:?}");
    assert_eq!(creates(&seen), 2, "nothing made in the second checkout: {old:?}");
}

/// `environment build`'s approval is of the checkout too (finding S3-1): the same recipe in
/// another checkout, or in the same checkout moved, gives another digest, and the first's
/// `--trust` is refused there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_environment_build_approval_is_of_its_checkout() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"push.a\"]\n";
    let Some(top) = checkout("own-build-a", Some(toml)) else { return };
    let Some(other) = checkout("own-build-b", Some(toml)) else { return };
    let xdg = h.dir.join("xdg-build-checkout");
    std::fs::create_dir_all(xdg.join("config/hostside")).unwrap();
    let mine = xdg.join("config/hostside/capabilities.toml");
    std::fs::write(&mine, "[upstreams.a]\nbase='https://a.example.com'\n[capabilities.'push.a']\nupstream='a'\nmethods=['POST']\npath_template='/'\n").unwrap();
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o600)).unwrap();
    let creates = |seen: &Seen| -> usize { seen.lock().unwrap().iter().filter(|(m, t, _)| m == "POST" && t == "/v1/sandboxes").count() };
    let digest_of = |o: &Out| o.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {o:?}")).to_string();
    let build = |dir: PathBuf, trust: Option<String>| {
        let (sock, xdg) = (sock.clone(), xdg.clone());
        async move {
            let env_dir = dir.join(".hostside/env");
            let mut args = vec!["environment".to_string(), "build".into(), "dev".into(), path(&env_dir).to_string()];
            if let Some(t) = trust {
                args.extend(["--trust".to_string(), t]);
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            hs_in_with(&sock, &dir, &args, Some(&xdg)).await
        }
    };
    let d = digest_of(&build(top.clone(), None).await);
    let there = build(other.clone(), None).await;
    assert_ne!(digest_of(&there), d, "{there:?}");
    let refused = build(other.clone(), Some(d.clone())).await;
    assert!(refused.code == 1 && refused.stderr.contains("not the one --trust gives"), "{refused:?}");
    let moved = top.with_file_name("own-build-a-moved");
    std::fs::rename(&top, &moved).unwrap();
    let after = build(moved, Some(d.clone())).await;
    assert!(after.code == 1 && after.stderr.contains("not the one --trust gives"), "{after:?}");
    assert_eq!(creates(&seen), 0, "nothing made for a list not approved");
    // A recipe directory outside any checkout is its own project, by its path; named through a
    // symbolic link it is refused (a recipe directory is not reached through a link).
    let plain = h.dir.join("own-build-plain");
    let env_dir = plain.join(".hostside/env");
    std::fs::create_dir_all(&env_dir).unwrap();
    if std::process::Command::new("git").arg("-C").arg(&*plain).args(["rev-parse", "--show-toplevel"]).output().is_ok_and(|o| o.status.success()) {
        return; // TMPDIR is inside a checkout here
    }
    std::fs::write(env_dir.join("recipe.toml"), toml).unwrap();
    std::fs::write(env_dir.join("setup.sh"), "#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(env_dir.join("setup.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = h.dir.join("own-build-plain-link");
    std::os::unix::fs::symlink(&plain, &link).unwrap();
    let real = digest_of(&build(plain.clone(), None).await);
    assert_ne!(real, d);
    let via = build(link.clone(), None).await;
    assert!(via.code == 2 && via.stderr.contains("own-build-plain-link is a symbolic link; a recipe directory is not reached through a symbolic link"), "{via:?}");
    assert_eq!(creates(&seen), 0, "nothing made for a list not approved");
}

/// The recipe of the approval tests below: the build needs `fetch.a`, the sandbox wants `push.a`
/// (with a line); both are the caller's own, with a key from a helper.
const OWN_RECIPE: &str = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n[describe]\n\"push.a\" = \"pushes the branch\"\n";

fn digest_of(o: &Out) -> String {
    o.stderr.lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {o:?}")).to_string()
}

/// A recipe's `[describe]` line changed after the approval, or its checkout nested inside the
/// approved one, or reached through a symbolic link: `up --trust` with the old digest is refused
/// where the project is another, and taken where it is the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_up_approval_follows_the_recipe_and_the_checkout_s_real_path() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = checkout("own-scope-outer", Some(OWN_RECIPE)) else { return };
    let xdg = own_xdg(&h, "scope", OWN_KEYED);
    let d = digest_of(&hs_in_with(&sock, &top, &["up"], Some(&xdg)).await);
    // A nested checkout with the same recipe is another project: refused, nothing made.
    let inner0 = checkout("own-scope-inner", Some(OWN_RECIPE)).unwrap();
    let inner = top.join("inner");
    std::fs::rename(&inner0, &inner).unwrap();
    let nested = hs_in_with(&sock, &inner, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(nested.code, 1, "{nested:?}");
    assert!(nested.stderr.contains("not the one --trust gives"), "{nested:?}");
    assert_ne!(digest_of(&hs_in_with(&sock, &inner, &["up"], Some(&xdg)).await), d);
    assert!(create_bodies(&seen).is_empty() && !helper_ran(&xdg), "nothing made, no key read");
    // Through a symbolic link to the checkout it is the same project: the same digest, and its
    // --trust is taken.
    let link = top.with_file_name("own-scope-link");
    std::os::unix::fs::symlink(&top, &link).unwrap();
    assert_eq!(digest_of(&hs_in_with(&sock, &link, &["up"], Some(&xdg)).await), d, "the canonical path is the project");
    let through = hs_in_with(&sock, &link, &["up", "--trust", &d], Some(&xdg)).await;
    assert!(!through.stderr.contains("not the one --trust gives") && through.code == 3, "{through:?}");
    assert_eq!(create_bodies(&seen).len(), 2, "{through:?}");
    // The nested one is still not approved by the outer's.
    let again = hs_in_with(&sock, &inner, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(again.code, 1, "{again:?}");
    assert_eq!(create_bodies(&seen).len(), 2, "nothing more made");
    // A `[describe]` line changed after the approval: the old digest is refused, nothing made.
    let recipe_toml = top.join(".hostside/env/recipe.toml");
    std::fs::write(&recipe_toml, OWN_RECIPE.replace("pushes the branch", "pushes the branch somewhere else")).unwrap();
    let changed = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(changed.code, 1, "{changed:?}");
    assert!(changed.stderr.contains("not the one --trust gives"), "{changed:?}");
    assert_eq!(create_bodies(&seen).len(), 2, "nothing made for a list not approved");
}

/// No `yes` on a pipe, and no key read, for a build or `up` whose list draws on the caller's
/// file and is not approved: refused, no create, the helper's marker absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unapproved_list_with_a_helper_key_reads_no_key_and_makes_nothing() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = checkout("own-unapproved", Some(OWN_RECIPE)) else { return };
    let xdg = own_xdg(&h, "unapproved", OWN_KEYED);
    let env_dir = top.join(".hostside/env");
    // `environment build`: its top-level grants name a capability of the caller's file; stdin is
    // not a terminal and there is no --trust.
    let build = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir)], Some(&xdg)).await;
    assert_eq!(build.code, 1, "{build:?}");
    assert!(build.stderr.contains("approve this list with --trust sha256:"), "{build:?}");
    // The same with a "yes" on a pipe, for the build and for up.
    let piped = hs_in_piped(&sock, &top, &["environment", "build", "dev", path(&env_dir)], &xdg, "yes\n").await;
    assert_eq!(piped.code, 1, "{piped:?}");
    let up = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(up.code, 1, "{up:?}");
    let up_piped = hs_in_piped(&sock, &top, &["up"], &xdg, "yes\n").await;
    assert_eq!(up_piped.code, 1, "{up_piped:?}");
    assert!(up_piped.stderr.contains("approve this list with --trust sha256:"), "{up_piped:?}");
    assert!(create_bodies(&seen).is_empty(), "no create");
    assert!(!helper_ran(&xdg), "the helper's marker is absent");
    let trusted_file = std::fs::read_to_string(xdg.join("state/hostside/trusted-capabilities")).unwrap_or_default();
    assert_eq!(trusted_file, "", "nothing was remembered");
}

/// A description the broker stored, read by `up`'s create (the build skipped as unchanged), is
/// printed escaped: no raw C1, bidirectional or escape character reaches the terminal, and the
/// list, changed by it, is asked about again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_stored_description_is_escaped_in_up_s_list() {
    let h = with_environments_and(2, trusted).await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = checkout("own-hostile", Some(OWN_RECIPE)) else { return };
    let xdg = own_xdg(&h, "hostile", OWN_KEYED);
    let d = digest_of(&hs_in_with(&sock, &top, &["up"], Some(&xdg)).await);
    let first = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(first.code, 3, "{first:?}");
    // The second `up`: the build reads the environment (unchanged); the create's read of it is
    // answered with an environment whose stored line for push.a is hostile.
    let ch = |c: u32| char::from_u32(c).unwrap();
    let line = format!("safe {}txt {}31m {}[2J", ch(0x202e), ch(0x9b), ch(0x1b));
    let body: &'static str = Box::leak(json!({"name": "dev", "sandbox": {"profile": "deps-npm", "wants": ["push.a"], "describe": {"push.a": line}}}).to_string().into_boxed_str());
    // Another socket is another host (item 11): the list is approved there first (a refused
    // `up` reads the environment once), then the trusted run's create reads the hostile one.
    let (sock2, seen2) = relay_rec(&h, vec![rule("GET", "/v1/environments/dev", 2, 1, Do::Canned(200, body))]);
    let d2 = digest_of(&hs_in_with(&sock2, &top, &["up"], Some(&xdg)).await);
    assert_ne!(d2, d, "the digest takes in the host");
    let before = create_bodies(&seen).len();
    let second = hs_in_with(&sock2, &top, &["up", "--trust", &d2], Some(&xdg)).await;
    for raw in [ch(0x202e), ch(0x9b), ch(0x1b)] {
        assert!(!second.stderr.contains(raw) && !second.stdout.contains(raw), "{raw:?} raw in {second:?}");
    }
    // `up`'s create takes only what its yes approved (item 11): the changed line is a changed
    // list, refused before anything is printed or sent.
    assert_eq!(second.code, 1, "the changed line is a changed list, not approved: {second:?}");
    assert!(second.stderr.contains("the sandbox's list changed during the build"), "{second:?}");
    assert_eq!(create_bodies(&seen).len(), before, "no create");
    assert!(create_bodies(&seen2).is_empty());
    // A start from the environment prints the stored line, escaped.
    let (sock3, _) = relay_rec(&h, vec![rule("GET", "/v1/environments/dev", 0, 1, Do::Canned(200, body))]);
    let third = hs_in_with(&sock3, &top, &["new", "--environment", "dev"], Some(&xdg)).await;
    for raw in [ch(0x202e), ch(0x9b), ch(0x1b)] {
        assert!(!third.stderr.contains(raw) && !third.stdout.contains(raw), "{raw:?} raw in {third:?}");
    }
    assert!(third.stderr.contains("safe \\u{202e}txt \\u{9b}31m \\x1B[2J"), "{third:?}");
    assert_eq!(third.code, 1, "not approved on this host: {third:?}");
}

// ------------------------------------------------------------------ HS-221: what a build shows while it runs

/// HS-221: on a pipe, a build prints today's lines, one by one, and a first build says so once,
/// the line before the status would start. A second build of the same name does not say it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_on_a_pipe_prints_todays_lines() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![b"warn\n".to_vec()], stdout: vec![b"installing\n".to_vec()], exit: 0 });

    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<&str> = o.stderr.lines().collect();
    assert!(lines[0].starts_with("hostside: recipe ") && lines[0].ends_with(" packed"), "{o:?}");
    let boxn = lines[1].strip_prefix("hostside: building rust-web in ").unwrap().to_string();
    assert!(lines[2].starts_with("hostside: running setup.sh as root in /work (c-") && lines[2].ends_with(")"), "{o:?}");
    assert_eq!(lines[3], "hostside: first build of this environment; later starts reuse it until the recipe changes", "{o:?}");
    assert_eq!(lines[4], "warn");
    assert_eq!(lines[5], "installing");
    assert_eq!(lines[6], "hostside: setup.sh exited 0");
    assert_eq!(lines[7], format!("hostside: stopped {boxn}"));
    assert_eq!(lines.len(), 8, "{o:?}");

    // It existed now: replaced, and no first-build line again.
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.stderr.contains("first build of this environment"), "{o:?}");
    // A build skipped as unchanged says nothing either.
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d), "--if-changed"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.stderr.contains("first build of this environment"), "{o:?}");
}

/// HS-221: a pipe's failure is today's: the script's output passed through once, in order, and
/// the tail of it is not said again before the failure's lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failure_on_a_pipe_says_the_output_once() {
    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    program(&h, "/work/.recipe/setup.sh", Program::Slow { every_ms: 5, lines: 25, exit: 3 });
    let o = hs(&sock, &["environment", "build", "rust-web", path(&d)]).await;
    assert_eq!(o.code, 3, "{o:?}");
    let nums: Vec<&str> = o.stderr.lines().filter(|l| l.parse::<u32>().is_ok()).collect();
    let want: Vec<String> = (0..25).map(|i| i.to_string()).collect();
    assert_eq!(nums, want, "each line of the script's output once, in order: {o:?}");
    assert!(o.stderr.contains("hostside: setup.sh exited 3\n"), "{o:?}");
    assert!(o.stderr.contains("hostside: its log:        hostside resume "), "{o:?}");
}

/// A new pseudo-terminal for the build's stderr (HS-221): the master, read for what was drawn,
/// and the slave, given to the child. The three tests that draw on a terminal share it, so the
/// tree holds these three `unsafe` sites once.
fn pty() -> (std::fs::File, std::fs::File) {
    use std::os::unix::io::FromRawFd;
    let (mut master, mut slave): (i32, i32) = (0, 0);
    // SAFETY: openpty writes one descriptor into each of the two i32s it is given, and is given
    // null for the name buffer, the termios and the window size, which it then does not read.
    let opened = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
    assert_eq!(opened, 0, "a pty");
    // SAFETY: openpty answered 0, so `master` is an open descriptor that nothing else in this
    // process owns, and it is wrapped here once.
    let master = unsafe { std::fs::File::from_raw_fd(master) };
    // SAFETY: as for `master`: open, owned by nothing else, wrapped once.
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    (master, slave)
}

/// HS-221: on a terminal, the script's output does not pass through: the status is drawn in
/// place, erased and redrawn, and a failure brings it down and says the last 20 lines of what
/// the script printed, escaped, then the failure's lines. Run with stderr on a pty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failure_on_a_terminal_draws_the_status_and_says_the_tail() {
    use std::io::Read as _;

    let h = with_environments(1).await;
    let sock = h.sock("assistant");
    let d = recipe(SIMPLE, &[]);
    // 30 lines, a hundredth of a second apart, then exit 3: the status is drawn while it runs,
    // and the failure's tail is its last 20 lines (10 to 29).
    program(&h, "/work/.recipe/setup.sh", Program::Slow { every_ms: 10, lines: 30, exit: 3 });

    let (master, slave) = pty();
    // The command (and with it the parent's own copy of the slave) is dropped once spawned, so
    // that the master's read ends when the build does.
    let mut child = {
        let mut cmd = hostside_cmd();
        cmd.arg("--sock").arg(&sock).args(["environment", "build", "rust-web", path(&d)])
            .env_remove("HOSTSIDE_SOCK").env_remove("NO_COLOR").env("TERM", "xterm");
        cmd.stdin(Stdio::null()).stdout(Stdio::piped())
            .stderr(Stdio::from(slave));
        cmd.spawn().unwrap()
    };
    // The master is read beside the child: a full pty's buffer would stop the build's drawing.
    let drawn = tokio::task::spawn_blocking(move || {
        let mut f = master;
        let mut all = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            match f.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&b[..n]),
            }
        }
        all
    });
    let status = tokio::time::timeout(Duration::from_secs(60), child.wait()).await.unwrap().unwrap();
    let drawn = tokio::time::timeout(Duration::from_secs(30), drawn).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(3));
    // The pty makes a written \n a \r\n; the drawing's own \r (never before a \n) stays.
    let text = String::from_utf8_lossy(&drawn).replace("\r\n", "\n");
    // The status was drawn in place, and erased and redrawn.
    assert!(text.contains("building rust-web"), "{text:?}");
    assert!(text.contains("· setup.sh"), "{text:?}");
    assert!(text.contains("\x1b[2K") && text.contains("\x1b[1A"), "{text:?}");
    // The failure's tail, after the last erase: the script's last 20 lines, in order, and
    // nothing of the first 10 anywhere as a line of its own.
    let after = &text[text.rfind("\x1b[2K").map(|i| i + "\x1b[2K".len()).unwrap_or(0)..];
    let lines: Vec<&str> = after.lines().collect();
    assert!(lines.len() >= 20, "{text:?}");
    for (i, l) in lines.iter().take(20).enumerate() {
        assert_eq!(l.parse::<u32>().ok(), Some(10 + i as u32), "tail line {i}: {text:?}");
    }
    assert!(!text.lines().any(|l| l == "9"), "no line before the tail: {text:?}");
    // Then the failure's lines, as on a pipe.
    assert!(after.contains("hostside: setup.sh exited 3\n"), "{text:?}");
    assert!(after.contains("hostside: the build failed; "), "{text:?}");
    assert!(after.contains("hostside: its log:        hostside resume "), "{text:?}");
}

/// HS-221: a failure after the script ended well — the save refused — brings the status down
/// too: the script's output is said (the tail), then the refusal's lines, and no status is
/// drawn after them. Run with stderr on a pty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_save_on_a_terminal_says_the_tail_then_the_refusal_and_no_status_after() {
    use std::io::Read as _;

    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    // The script runs, prints two lines, and ends well; the save's `PUT` is refused, and never
    // reaches the broker, so it cannot have landed.
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stderr: vec![b"compiling\n".to_vec()], stdout: vec![b"linking\n".to_vec()], exit: 0 });
    let (s, _seen) = relay_rec(&h, vec![rule("PUT", "/v1/environments/rust-web", 0, 1, Do::Canned(403, r#"{"error":{"code":"broker_no_room","message":"no room"}}"#))]);

    let (master, slave) = pty();
    // The command (and with it the parent's own copy of the slave) is dropped once spawned, so
    // that the master's read ends when the build does.
    let mut child = {
        let mut cmd = hostside_cmd();
        cmd.arg("--sock").arg(&s).args(["environment", "build", "rust-web", path(&d)])
            .env_remove("HOSTSIDE_SOCK").env_remove("NO_COLOR").env("TERM", "xterm");
        cmd.stdin(Stdio::null()).stdout(Stdio::piped())
            .stderr(Stdio::from(slave));
        cmd.spawn().unwrap()
    };
    let drawn = tokio::task::spawn_blocking(move || {
        let mut f = master;
        let mut all = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            match f.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&b[..n]),
            }
        }
        all
    });
    let status = tokio::time::timeout(Duration::from_secs(60), child.wait()).await.unwrap().unwrap();
    let drawn = tokio::time::timeout(Duration::from_secs(30), drawn).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(1), "a refusal of the save");
    let text = String::from_utf8_lossy(&drawn).replace("\r\n", "\n");
    // The status was up while the script ran, and came down for the refusal.
    assert!(text.contains("building rust-web"), "{text:?}");
    assert!(text.contains("hostside: setup.sh exited 0\n"), "{text:?}");
    // After the last erase: the script's output as the tail, then the refusal's lines, and no
    // status drawn again.
    let after = &text[text.rfind("\x1b[2K").map(|i| i + "\x1b[2K".len()).unwrap_or(0)..];
    assert!(after.contains("compiling\n") && after.contains("linking\n"), "the script's output as the tail: {text:?}");
    assert!(after.contains("hostside: broker_no_room: no room"), "{text:?}");
    assert!(after.contains("hostside: the environment was not saved; "), "{text:?}");
    assert!(!after.contains("building rust-web"), "no status after it came down: {text:?}");
    // The save never landed: no environment.
    assert_eq!(hs(&h.sock("assistant"), &["environment", "ls"]).await.stdout, "no environments\n");
}

/// HS-221: an interrupt on a terminal: the status comes down before the interrupt's first
/// line, and is not drawn again, and the script's output is not said. Run with stderr on a
/// pty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupt_on_a_terminal_leaves_no_status_after_its_first_line() {
    use std::io::Read as _;
    use std::sync::atomic::Ordering as At;

    let h = with_environments(1).await;
    let d = recipe(SIMPLE, &[]);
    // The script runs for a while; the signal lands while the build waits for it.
    program(&h, "/work/.recipe/setup.sh", Program::Slow { every_ms: 50, lines: 100, exit: 0 });
    // The wait on the script is held once it is in flight: the status is up, the script runs.
    static HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let (s, seen) = relay_rec(&h, vec![rule("GET", "/commands/c-1?wait=", 0, 1, Do::HoldUntil(&HELD))]);

    let (master, slave) = pty();
    let mut child = {
        let mut cmd = hostside_cmd();
        cmd.arg("--sock").arg(&s).args(["environment", "build", "rust-web", path(&d)])
            .env_remove("HOSTSIDE_SOCK").env_remove("NO_COLOR").env("TERM", "xterm");
        cmd.stdin(Stdio::null()).stdout(Stdio::piped())
            .stderr(Stdio::from(slave));
        cmd.spawn().unwrap()
    };
    let drawn = tokio::task::spawn_blocking(move || {
        let mut f = master;
        let mut all = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            match f.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&b[..n]),
            }
        }
        all
    });
    // In the script's wait: the status has been drawn (it starts when the script does).
    wait_seen(&seen, "GET", "/commands/c-1?wait=", 1).await;
    sig(&child);
    let status = tokio::time::timeout(Duration::from_secs(60), child.wait()).await.unwrap().unwrap();
    let drawn = tokio::time::timeout(Duration::from_secs(30), drawn).await.unwrap().unwrap();
    HELD.store(true, At::SeqCst);
    assert_eq!(status.code(), Some(130));
    let text = String::from_utf8_lossy(&drawn).replace("\r\n", "\n");
    // The status was drawn, and came down before the interrupt's first line.
    assert!(text.contains("building rust-web"), "{text:?}");
    let after = &text[text.rfind("\x1b[2K").map(|i| i + "\x1b[2K".len()).unwrap_or(0)..];
    assert!(after.contains("hostside: interrupted; "), "{text:?}");
    assert!(!after.contains("building rust-web"), "no status after the interrupt's first line: {text:?}");
    // No line of the script's output passed through as a line of its own (the status had it).
    assert!(!text.lines().any(|l| l.parse::<u32>().is_ok()), "a script line on the terminal: {text:?}");
}

// ------------------------------------------------------------------ HS-199: deferred approval, status line, disallowed clients

/// HS-199: a build whose create is refused remembers nothing and asks again; a build whose create
/// is accepted remembers it even when `setup.sh` then fails; in `up`, when only the sandbox uses
/// own capabilities, remembering waits for the sandbox create (not the build create, and also when
/// the environment is already built); a symlink trust file still refuses before any POST.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_and_up_remember_approval_only_once_accepted_by_host() {
    use common::fake_runner::Own;
    let h = with_environments_and(3, |c| {
        trusted(c)
            .replacen("max_persistent = 2\n", "max_persistent = 6\n", 1)
            .replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 6")
    })
    .await;
    // 1. `environment build`: refused create leaves file without digest and asks again;
    //    accepted create followed by failed setup keeps it; symlink refuses before any POST.
    let toml_build = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n";
    let Some(top) = checkout("hs199-build", Some(toml_build)) else { return };
    let env_dir = top.join(".hostside/env");
    let xdg = own_xdg(&h, "hs199-build", OWN_KEYED);
    let trust_path = xdg.join("state/hostside/trusted-capabilities");

    // Host refuses the own part on any create carrying `own`.
    let (sock, seen) = relay_rec(&h, vec![]);
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability fetch.a".into(), word: "address".into() };
    let d = digest_of(&hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir)], Some(&xdg)).await);
    let refused = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--trust", &d], Some(&xdg)).await;
    assert_eq!(refused.code, 1, "{refused:?}");
    assert!(refused.stderr.contains("broker_own_refused"), "{refused:?}");
    assert_eq!(std::fs::read_to_string(&trust_path).unwrap_or_default(), "", "refused build create must not remember");
    let before = create_bodies(&seen).len();
    let asks = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir)], Some(&xdg)).await;
    assert_eq!(asks.code, 1, "{asks:?}");
    assert!(asks.stderr.contains(&format!("approve this list with --trust {d}")), "{asks:?}");
    assert_eq!(create_bodies(&seen).len(), before, "re-prompt sent no POST");

    // Host accepts the build's create, then setup.sh fails: approval IS remembered.
    h.fake.lock().unwrap().own = Own::Take;
    program(&h, "/work/.recipe/setup.sh", Program::Instant { stdout: vec![], stderr: vec![b"setup failed\n".to_vec()], exit: 1 });
    let failed_setup = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--trust", &d], Some(&xdg)).await;
    assert_eq!(failed_setup.code, 3, "{failed_setup:?}");
    let remembered = std::fs::read_to_string(&trust_path).unwrap_or_default();
    assert_eq!(remembered.lines().filter(|l| l.starts_with(&d)).count(), 1, "failed setup after accepted create must keep approval: {remembered}");

    // Fix setup.sh: next build does NOT ask again, and does not write a duplicate line.
    program(&h, "/work/.recipe/setup.sh", Program::detached());
    let ok = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir)], Some(&xdg)).await;
    assert_eq!(ok.code, 0, "{ok:?}");
    assert!(!ok.stderr.contains("digest:"), "{ok:?}");
    assert_eq!(std::fs::read_to_string(&trust_path).unwrap().lines().count(), 1);

    // Symlink trust file with --trust still refuses before any POST.
    let target = xdg.join("link-target");
    std::fs::write(&target, "").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&trust_path).unwrap();
    std::os::unix::fs::symlink(&target, &trust_path).unwrap();
    let before = create_bodies(&seen).len();
    let linked = hs_in_with(&sock, &top, &["environment", "build", "dev", path(&env_dir), "--trust", &d], Some(&xdg)).await;
    assert_eq!(linked.code, 1, "{linked:?}");
    assert!(linked.stderr.contains("cannot open"), "{linked:?}");
    assert_eq!(create_bodies(&seen).len(), before, "symlink trust file must refuse before POST");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "");

    // 2. `up` where only `[sandbox]` uses own capabilities (build carries none):
    //    build create succeeds, sandbox create is refused -> nothing remembered;
    //    next `up` (env is now unchanged!) asks again; when accepted, writes once.
    let toml_up = "name = \"dev-up\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n";
    let Some(top_up) = checkout("hs199-up", Some(toml_up)) else { return };
    let xdg_up = own_xdg(&h, "hs199-up", OWN_KEYED);
    let trust_up = xdg_up.join("state/hostside/trusted-capabilities");
    let (sock_up, seen_up) = relay_rec(&h, vec![]);
    // Refuse creates carrying `own`: build create carries none (succeeds), sandbox create carries `own` (refused).
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability push.a".into(), word: "address".into() };
    let d_up = digest_of(&hs_in_with(&sock_up, &top_up, &["up"], Some(&xdg_up)).await);
    let refused_up = hs_in_with(&sock_up, &top_up, &["up", "--trust", &d_up], Some(&xdg_up)).await;
    assert_eq!(refused_up.code, 1, "{refused_up:?}");
    assert!(refused_up.stderr.contains("broker_own_refused"), "{refused_up:?}");
    assert_eq!(create_bodies(&seen_up).len(), 2, "build create + refused sandbox create");
    assert!(create_bodies(&seen_up)[0].get("own").is_none(), "build create carried no own");
    assert!(create_bodies(&seen_up)[1].get("own").is_some(), "sandbox create carried own");
    assert_eq!(std::fs::read_to_string(&trust_up).unwrap_or_default(), "", "sandbox create was refused: nothing remembered");

    // Environment is already built now (unchanged): next `up` without --trust still asks!
    let asks_up = hs_in_with(&sock_up, &top_up, &["up"], Some(&xdg_up)).await;
    assert_eq!(asks_up.code, 1, "{asks_up:?}");
    assert!(asks_up.stderr.contains(&format!("approve this list with --trust {d_up}")), "{asks_up:?}");
    assert_eq!(create_bodies(&seen_up).len(), 2, "nothing posted while unapproved");

    // Accepted sandbox create (build skipped as unchanged) remembers it once.
    h.fake.lock().unwrap().own = Own::Take;
    let accepted_up = hs_in_with(&sock_up, &top_up, &["up", "--trust", &d_up], Some(&xdg_up)).await;
    // (Fake guest has no git: push fails exit 3 after sandbox is made.)
    assert_eq!(accepted_up.code, 3, "{accepted_up:?}");
    assert!(accepted_up.stderr.contains("hostside: environment dev-up  build ") && accepted_up.stderr.contains("  unchanged\n"), "{accepted_up:?}");
    assert_eq!(create_bodies(&seen_up).len(), 3);
    assert_eq!(std::fs::read_to_string(&trust_up).unwrap().lines().filter(|l| l.starts_with(&d_up)).count(), 1);
    // Next `up` without --trust does not ask again.
    let plain_up = hs_in_with(&sock_up, &top_up, &["up"], Some(&xdg_up)).await;
    assert_eq!(plain_up.code, 3, "{plain_up:?}");
    assert!(!plain_up.stderr.contains("digest:"), "{plain_up:?}");
    assert_eq!(std::fs::read_to_string(&trust_up).unwrap().lines().count(), 1);
}

/// HS-199: `up` on an environment that is already built, whose build's list alone draws on the
/// caller's file, sends nothing of the caller's: it does not ask, as the answer could never be
/// remembered (no call carries the list) and every start would ask again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_does_not_ask_about_a_builds_list_it_does_not_send() {
    let h = with_environments_and(3, trusted).await;
    let toml = "name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n";
    let Some(top) = checkout("hs199-unsent", Some(toml)) else { return };
    let xdg = own_xdg(&h, "hs199-unsent", OWN_KEYED);
    let trust = xdg.join("state/hostside/trusted-capabilities");
    let (sock, seen) = relay_rec(&h, vec![]);
    let d = digest_of(&hs_in_with(&sock, &top, &["up"], Some(&xdg)).await);
    // (Fake guest has no git: push fails exit 3 after the sandbox is made.)
    let built = hs_in_with(&sock, &top, &["up", "--trust", &d], Some(&xdg)).await;
    assert_eq!(built.code, 3, "{built:?}");
    assert_eq!(create_bodies(&seen).len(), 2, "the build's create and the sandbox's");
    assert!(std::fs::read_to_string(&trust).unwrap().starts_with(&d), "the build's create carried the list");
    // The approval unknown again (another state directory, an edited capability).
    std::fs::write(&trust, "").unwrap();
    let again = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(again.code, 3, "{again:?}");
    assert!(again.stderr.contains("  unchanged\n") && again.stderr.contains("fetch.a") && !again.stderr.contains("digest:"), "listed, not asked: {again:?}");
    let bodies = create_bodies(&seen);
    assert_eq!(bodies.len(), 3, "the sandbox's create alone");
    assert!(bodies[2].get("own").is_none(), "nothing of the caller's was sent");
    assert_eq!(std::fs::read_to_string(&trust).unwrap(), "", "nothing sent, nothing remembered");
}

/// HS-199: `up` and `environment build` by a client that may not send its own capabilities are
/// refused before any build or create (no POST reaches the host), `hostside status` says so from
/// the same rule, and nothing on stderr claims capabilities are being sent on a run that sends
/// nothing. HS-216 (item 9) left one case out of the refusals: a `wants` name only the caller's
/// file supplies is left out, the list says why, and the start goes without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_and_build_by_disallowed_client_refuse_before_any_post_and_never_claim_sending() {
    let add_menu_grant = |c: String| {
        format!("{c}\n[clients.assistant.grants.\"menu.cap\"]\n")
    };
    // Both a name only in the caller's file and one that shadows a menu grant (so preflight lets
    // it through and `supply::lookup` refuses it before any POST).
    let mine = format!(
        "{OWN_KEYED}[capabilities.'menu.cap']\nupstream='a'\nmethods=['GET']\npath_template='/'\n"
    );
    type Cfg = fn(String) -> String;
    let cases: [(&str, Cfg, &str); 3] = [
        ("untrusted", |c| c, "own capabilities  no (not trusted)"),
        ("profiles", trusted_written, "own capabilities  no (profiles written)"),
        (
            "widen",
            |c| trusted(c).replacen("trusted = true\n", "trusted = true\nwiden = \"tighten-only\"\n", 1),
            "own capabilities  no (widen written)",
        ),
    ];

    for (tag, cfg, expected_status_line) in cases {
        let h = with_environments_and(2, move |c| cfg(add_menu_grant(c))).await;
        let (sock, seen) = relay_rec(&h, vec![]);
        let xdg = own_xdg(&h, &format!("disallowed-{tag}"), &mine);

        // `hostside status` reports that this client may not send own capabilities.
        let st = hs(&sock, &["status"]).await;
        assert_eq!(st.code, 0, "{tag}: {st:?}");
        assert!(
            st.stdout.lines().any(|l| l == expected_status_line),
            "{tag}: expected {expected_status_line:?} in:\n{}",
            st.stdout
        );

        let recipes = [
            ("build-only-own", "name = \"d1\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"fetch.a\"]\n"),
            ("build-shadows-menu", "name = \"d2\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\ngrants = [\"menu.cap\"]\n"),
            ("sandbox-wants-own", "name = \"d3\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\nwants = [\"push.a\"]\n"),
            ("sandbox-shadows-menu", "name = \"d4\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n[sandbox]\nprofile = \"deps-npm\"\ngrants = [\"menu.cap\"]\n"),
        ];
        for (rtag, toml) in recipes {
            let Some(top) = checkout(&format!("hs199-{tag}-{rtag}"), Some(toml)) else { return };
            let env_dir = top.join(".hostside/env");
            let n0 = seen.lock().unwrap().len();
            let up = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
            if rtag == "sandbox-wants-own" {
                // HS-216 (item 9): the wanted name only the caller's file supplies is left out
                // where the status says this client may not send its own — the list says so,
                // the start goes without it, and the helper is never read. It gets as far as its push, as any run here does.
                assert!(up.stderr.contains("your file, but this client may not send its own: starting without"), "{tag}/{rtag} up: {up:?}");
                assert!(!up.stderr.contains("starting without push.a"), "{tag}/{rtag} up: {up:?}");
                let recorded = seen.lock().unwrap()[n0..].to_vec();
                let posts: Vec<&(String, String, Vec<u8>)> = recorded.iter().filter(|(m, _, _)| m == "POST").collect();
                assert!(!posts.is_empty(), "{tag}/{rtag}: the run made its build and its sandbox");
                for (_, _, body) in posts {
                    assert!(!std::str::from_utf8(body).unwrap().contains("push.a"), "{tag}/{rtag} sent push.a: {:?}", std::str::from_utf8(body));
                }
                assert!(!helper_ran(&xdg), "{tag}/{rtag} up ran helper");
                continue;
            }
            assert_eq!(up.code, 1, "{tag}/{rtag} up: {up:?}");
            assert!(!up.stderr.to_ascii_lowercase().contains("sending"), "{tag}/{rtag} up claimed sending: {up:?}");
            assert!(!up.stderr.contains("FROM YOUR FILE"), "{tag}/{rtag} up printed FROM YOUR FILE: {up:?}");
            assert!(
                seen.lock().unwrap()[n0..].iter().all(|(m, _, _)| m != "POST"),
                "{tag}/{rtag} up sent a POST: {:?}",
                &seen.lock().unwrap()[n0..]
            );
            assert!(!helper_ran(&xdg), "{tag}/{rtag} up ran helper");

            if rtag.starts_with("build-") {
                let n0 = seen.lock().unwrap().len();
                let b = hs_in_with(&sock, &top, &["environment", "build", rtag, path(&env_dir)], Some(&xdg)).await;
                assert_eq!(b.code, 1, "{tag}/{rtag} build: {b:?}");
                assert!(!b.stderr.to_ascii_lowercase().contains("sending"), "{tag}/{rtag} build claimed sending: {b:?}");
                assert!(!b.stderr.contains("FROM YOUR FILE"), "{tag}/{rtag} build printed FROM YOUR FILE: {b:?}");
                assert!(
                    seen.lock().unwrap()[n0..].iter().all(|(m, _, _)| m != "POST"),
                    "{tag}/{rtag} build sent a POST: {:?}",
                    &seen.lock().unwrap()[n0..]
                );
                assert!(!helper_ran(&xdg), "{tag}/{rtag} build ran helper");
            }
        }
        assert_eq!(std::fs::read_to_string(xdg.join("state/hostside/trusted-capabilities")).unwrap_or_default(), "");

        // A run that sends no own capabilities succeeds and never claims capabilities are being sent.
        let Some(plain_top) = checkout(&format!("hs199-{tag}-plain"), Some("name = \"plain\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n")) else { return };
        let plain_dir = plain_top.join(".hostside/env");
        let built = hs_in_with(&sock, &plain_top, &["environment", "build", "plain", path(&plain_dir)], Some(&xdg)).await;
        assert_eq!(built.code, 0, "{tag} plain build: {built:?}");
        assert!(!built.stderr.to_ascii_lowercase().contains("sending") && !built.stderr.contains("FROM YOUR FILE"), "{tag} plain build: {built:?}");
        let unchanged = hs_in_with(&sock, &plain_top, &["environment", "build", "plain", path(&plain_dir), "--if-changed"], Some(&xdg)).await;
        assert_eq!(unchanged.code, 0, "{tag} unchanged: {unchanged:?}");
        assert!(!unchanged.stderr.to_ascii_lowercase().contains("sending") && !unchanged.stderr.contains("FROM YOUR FILE"), "{tag} unchanged: {unchanged:?}");
    }

    // A trusted client with neither `profiles` nor `widen` MAY send own capabilities: no line in `status`.
    let h = with_environments_and(2, trusted).await;
    let st = hs(&h.sock("assistant"), &["status"]).await;
    assert_eq!(st.code, 0, "{st:?}");
    assert!(!st.stdout.contains("own capabilities"), "client that may own should have no own capabilities line:\n{}", st.stdout);
}

// HS-284: a second `up` in a checkout says that a sandbox made there exists already.

/// A checkout `up` goes through to its end: the fake guest answers as its git would.
fn pushable(h: &H, dir_name: &str) -> Option<PathBuf> {
    let top = checkout(dir_name, Some("name = \"dev\"\nsetup = \"setup.sh\"\nprofile = \"deps-npm\"\n"))?;
    let head = std::process::Command::new("git").arg("-C").arg(&top).args(["rev-parse", "HEAD"]).output().unwrap().stdout;
    program(h, "sh", Program::Instant { stderr: vec![], stdout: vec![b"missing\n".to_vec()], exit: 0 });
    program(h, "git", Program::Instant { stderr: vec![], stdout: vec![b"git version 2.43.0\n".to_vec()], exit: 0 });
    program(h, "git --no-optional-locks -c core.hooksPath=/dev/null -C /work/sandbox rev-parse", Program::Instant { stderr: vec![], stdout: vec![head], exit: 0 });
    program(h, "/usr/local/bin/hostside-pty", Program::Never);
    Some(top)
}

async fn several() -> H {
    with_environments_and(2, |c| c.replacen("max_persistent = 2\n", "max_persistent = 9\n", 1).replacen("[budgets.assistant]\nmax_running = 3\n", "[budgets.assistant]\nmax_running = 9\n", 1)).await
}

/// `up` that succeeded: the sandbox's name, and the line about an earlier one, if any.
async fn up_in(sock: &Path, top: &Path, xdg: &Path) -> (String, Option<String>) {
    let o = hs_in_with(sock, top, &["up"], Some(xdg)).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.strip_suffix('\n').expect("the name alone on stdout").to_string();
    assert!(o.stderr.ends_with(&format!("hostside shell {name}\n")), "{o:?}");
    let lines: Vec<&str> = o.stderr.lines().collect();
    let said = lines.iter().position(|l| l.contains(" already has ")).map(|at| {
        assert_eq!(at, lines.len() - 2, "just before the last line: {o:?}");
        lines[at].to_string()
    });
    println!("{}", o.stderr);
    (name, said)
}

fn state_of(h: &H, tag: &str) -> PathBuf {
    let xdg = h.dir.join(format!("made-{tag}"));
    std::fs::create_dir_all(&xdg).unwrap();
    xdg
}

fn record_of(xdg: &Path) -> String {
    std::fs::read_to_string(xdg.join("state/hostside/sandboxes-made")).unwrap()
}

/// Runs a printed command as printed: `resume` to its end; `shell` until its helper is started
/// in the sandbox it names (the fake guest has no terminal to give), and then ends it.
async fn run_printed(h: &H, command: &str) {
    for one in command.split(" && ") {
        let words: Vec<&str> = one.split(' ').collect();
        assert_eq!(words[0], "hostside", "{command}");
        let name = words.last().unwrap();
        if words[words.len() - 2] == "shell" {
            let helpers = |h: &H| commands(h).iter().filter(|a| a[0] == "/usr/local/bin/hostside-pty").count();
            let before = helpers(h);
            let mut c = hostside_cmd().args(&words[1..]).env_remove("HOSTSIDE_SOCK").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
            let vm = h.vm_id(name);
            tokio::time::timeout(Duration::from_secs(20), async {
                while helpers(h) == before {
                    assert!(c.try_wait().unwrap().is_none(), "`{one}` ended before it reached the sandbox");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("`{one}` started nothing in {name}"));
            assert!(h.fake.lock().unwrap().vms[&vm].ws.cmds.values().any(|c| c.argv[0] == "/usr/local/bin/hostside-pty"), "{one}");
            sig(&c);
            let _ = tokio::time::timeout(Duration::from_secs(20), c.wait()).await;
        } else {
            let o = tokio::time::timeout(Duration::from_secs(30), hostside_cmd().args(&words[1..]).env_remove("HOSTSIDE_SOCK").output()).await.unwrap().unwrap();
            assert!(o.status.success(), "`{one}`: {}", String::from_utf8_lossy(&o.stderr));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_up_names_the_sandbox_there_is_and_its_command_works() {
    let h = several().await;
    let sock = h.sock("assistant");
    let s = sock.display().to_string();
    let Some(top) = pushable(&h, "app") else { return };
    let xdg = state_of(&h, "second");
    let (a, said) = up_in(&sock, &top, &xdg).await;
    assert_eq!(said, None);
    let (b, said) = up_in(&sock, &top, &xdg).await;
    let running = format!("hostside --sock {s} shell {a}");
    assert_eq!(said.unwrap(), format!("hostside: this checkout already has {a} (running): {running}"));
    run_printed(&h, &running).await;
    // Stopped, and more than one: the newest is named.
    for n in [&a, &b] {
        assert_eq!(hs(&sock, &["stop", n]).await.code, 0);
    }
    let (c, said) = up_in(&sock, &top, &xdg).await;
    let resume = format!("hostside --sock {s} resume {b} && hostside --sock {s} shell {b}");
    assert_eq!(said.unwrap(), format!("hostside: this checkout already has {b} (stopped) and 1 other: {resume}"));
    run_printed(&h, &resume).await;
    let (_, said) = up_in(&sock, &top, &xdg).await;
    assert_eq!(said.unwrap(), format!("hostside: this checkout already has {c} (running) and 2 others: hostside --sock {s} shell {c}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_says_nothing_of_another_checkout_another_host_or_a_sandbox_gone() {
    let h = several().await;
    let sock = h.sock("assistant");
    let Some(one) = pushable(&h, "app") else { return };
    let xdg = state_of(&h, "false");
    let (a, _) = up_in(&sock, &one, &xdg).await;
    // Another project in a directory of the same name, with the same environment's name.
    let Some(two) = pushable(&h, "app") else { return };
    assert_eq!(up_in(&sock, &two, &xdg).await.1, None);
    // Another socket is another host, whatever is behind it.
    let _ = pushable(&h, "app");
    program(&h, "git --no-optional-locks -c core.hooksPath=/dev/null -C /work/sandbox rev-parse", Program::Instant { stderr: vec![], stdout: vec![std::process::Command::new("git").arg("-C").arg(&one).args(["rev-parse", "HEAD"]).output().unwrap().stdout], exit: 0 });
    let other = relay(&h, vec![]);
    assert_eq!(up_in(&other, &one, &xdg).await.1, None);
    // A sandbox deleted is not named, and its line goes.
    assert!(record_of(&xdg).contains(&format!("\"{a}\"")));
    let listed = json_of(&hs(&sock, &["--json", "ls"]).await);
    for b in listed["sandboxes"].as_array().unwrap() {
        let _ = hs(&sock, &["stop", b["name"].as_str().unwrap()]).await;
    }
    let o = hs(&sock, &["rm", &a]).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(up_in(&sock, &one, &xdg).await.1, None);
    assert!(!record_of(&xdg).contains(&format!("\"{a}\"")), "{}", record_of(&xdg));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_goes_on_without_the_list_or_the_record() {
    let h = several().await;
    let sock = h.sock("assistant");
    let Some(top) = pushable(&h, "app") else { return };
    let xdg = state_of(&h, "failing");
    // Built first: the rule below also matches the build's reads of its own sandbox.
    up_in(&sock, &top, &xdg).await;
    // The list fails: nothing is said, and the sandbox is remembered all the same.
    let failing = relay(&h, vec![rule("GET", "/v1/sandboxes", 0, 99, Do::Canned(500, "{}"))]);
    let (a, said) = up_in(&failing, &top, &xdg).await;
    assert_eq!(said, None);
    assert_eq!(up_in(&failing, &top, &xdg).await.1, None);
    assert!(record_of(&xdg).contains(&format!("\"{a}\"")));
    // A record that is not one, and one that cannot be written.
    let record = xdg.join("state/hostside/sandboxes-made");
    std::fs::write(&record, "nonsense\n").unwrap();
    assert_eq!(up_in(&sock, &top, &xdg).await.1, None);
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    assert_eq!(up_in(&sock, &top, &xdg).await.1, None);
    assert_eq!(up_in(&sock, &top, &xdg).await.1, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_ups_at_once_are_both_remembered() {
    let h = several().await;
    let sock = h.sock("assistant");
    let Some(top) = pushable(&h, "app") else { return };
    let xdg = state_of(&h, "at-once");
    // The environment first, so that the two do not build it at once.
    up_in(&sock, &top, &xdg).await;
    let ((a, _), (b, _)) = tokio::join!(up_in(&sock, &top, &xdg), up_in(&sock, &top, &xdg));
    let record = record_of(&xdg);
    assert!(record.contains(&format!("\"{a}\"")) && record.contains(&format!("\"{b}\"")), "{record}");
}

// HS-295: `up` does not build over the environment of another project that took its name.

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let o = std::process::Command::new("git").arg("-C").arg(dir).args(["-c", "user.name=dev", "-c", "user.email=dev@example.com"]).args(args).output().unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim_end().to_string()
}

/// `up` in `top`, whose recipe's script first becomes one that prints `says`: the fake guest
/// answers for this checkout's commit.
async fn up_saying(h: &H, sock: &Path, top: &Path, xdg: &Path, says: &str) -> Out {
    std::fs::write(top.join(".hostside/env/setup.sh"), format!("#!/bin/sh\necho {says}\n")).unwrap();
    program(h, "git --no-optional-locks -c core.hooksPath=/dev/null -C /work/sandbox rev-parse", Program::Instant { stderr: vec![], stdout: vec![format!("{}\n", git_ok(top, &["rev-parse", "HEAD"])).into_bytes()], exit: 0 });
    let o = hs_in_with(sock, top, &["up"], Some(xdg)).await;
    println!("{}", o.stderr);
    o
}

/// The environment `dev`: its build.
async fn dev_build(h: &H) -> u64 {
    json_of(&hs(&h.sock("assistant"), &["--json", "environment", "show", "dev"]).await)["build"].as_u64().unwrap()
}

/// A project of its own history (two checkouts made in one second have the same commit).
fn project(h: &H, dir_name: &str, readme: &str) -> Option<PathBuf> {
    let top = pushable(h, dir_name)?;
    std::fs::write(top.join("README"), readme).unwrap();
    git_ok(&top, &["add", "-A"]);
    git_ok(&top, &["commit", "-q", "--amend", "-m", readme]);
    Some(std::fs::canonicalize(top).unwrap())
}

fn built_line(o: &Out, how: &str) -> bool {
    o.code == 0 && o.stderr.lines().any(|l| l.starts_with("hostside: environment dev  build ") && l.ends_with(how))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_refuses_to_build_over_another_project_s_environment() {
    let h = several().await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let (Some(one), Some(two)) = (project(&h, "app", "one"), project(&h, "app", "two")) else { return };
    let xdg = state_of(&h, "other");
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "one").await, "made"));
    let build = dev_build(&h).await;
    seen.lock().unwrap().clear();
    let o = up_saying(&h, &sock, &two, &xdg, "two").await;
    assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{o:?}");
    let replace = format!("hostside --sock {} environment build dev {}/.hostside/env", sock.display(), two.display());
    let line = format!("hostside: the environment dev was built by another project, {}: nothing was replaced; give this project's a name of its own (name = \"...\" in .hostside/env/recipe.toml), or replace that one on purpose: {replace}", one.display());
    assert_eq!(o.stderr.lines().last().unwrap(), line, "{o:?}");
    let sent: Vec<String> = seen.lock().unwrap().iter().map(|(m, t, _)| format!("{m} {t}")).collect();
    assert_eq!(sent, ["GET /v1/environments/dev"]);
    assert_eq!(dev_build(&h).await, build);
    // Its own project still builds it again.
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "one-more").await, "replaced"));
    // The printed command replaces it; `up` then goes on there, and it is that project's.
    let words: Vec<&str> = replace.split(' ').collect();
    let o = hostside_cmd().args(&words[1..]).env_remove("HOSTSIDE_SOCK").output().await.unwrap();
    assert!(o.status.success(), "{o:?}");
    assert!(built_line(&up_saying(&h, &sock, &two, &xdg, "two").await, "unchanged"));
    let o = up_saying(&h, &sock, &one, &xdg, "one").await;
    assert!(o.code == 2 && o.stderr.contains(&format!("another project, {}: ", two.display())), "{o:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_takes_worktrees_clones_and_a_moved_checkout_for_one_project() {
    let h = several().await;
    let sock = h.sock("assistant");
    let Some(one) = project(&h, "app", "one") else { return };
    let xdg = state_of(&h, "same");
    let beside = |n: &str| one.with_file_name(n);
    git_ok(&one, &["worktree", "add", "-q", "-b", "side", path(&beside("tree"))]);
    git_ok(&one, &["clone", "-q", ".", path(&beside("clone"))]);
    git_ok(&beside("clone"), &["commit", "-q", "--allow-empty", "-m", "more"]);
    git_ok(&beside("clone"), &["clone", "-q", "--depth", "1", &format!("file://{}", beside("clone").display()), path(&beside("shallow"))]);
    for (i, dir) in ["app", "tree", "clone", "shallow"].iter().enumerate() {
        let o = up_saying(&h, &sock, &beside(dir), &xdg, dir).await;
        assert!(built_line(&o, if i == 0 { "made" } else { "replaced" }), "{dir}: {o:?}");
        for b in json_of(&hs(&sock, &["--json", "ls"]).await)["sandboxes"].as_array().unwrap() {
            let _ = hs(&sock, &["rm", b["name"].as_str().unwrap()]).await;
        }
    }
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "again").await, "replaced"));
    std::fs::rename(&one, beside("moved")).unwrap();
    assert!(built_line(&up_saying(&h, &sock, &beside("moved"), &xdg, "moved").await, "replaced"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_goes_on_where_the_record_does_not_tell() {
    let h = several().await;
    let sock = h.sock("assistant");
    let (Some(one), Some(two)) = (project(&h, "app", "one"), project(&h, "app", "two")) else { return };
    let xdg = state_of(&h, "stale");
    let record = xdg.join("state/hostside/environments-built");
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "one").await, "made"));
    // Deleted since: the record is of an environment that is no more.
    assert_eq!(hs(&sock, &["environment", "rm", "dev"]).await.code, 0);
    assert!(built_line(&up_saying(&h, &sock, &two, &xdg, "two").await, "made"));
    // No record: as before, and recorded.
    std::fs::remove_file(&record).unwrap();
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "one").await, "replaced"));
    assert_eq!(up_saying(&h, &sock, &two, &xdg, "two").await.code, 2);
    // One that is not a record.
    std::fs::write(&record, "nonsense\n").unwrap();
    assert!(built_line(&up_saying(&h, &sock, &two, &xdg, "two").await, "replaced"));
    // The same recipe in another project replaces nothing: it goes on, and the environment
    // stays its builder's.
    assert!(built_line(&up_saying(&h, &sock, &one, &xdg, "two").await, "unchanged"));
    assert_eq!(up_saying(&h, &sock, &one, &xdg, "one").await.code, 2);
    // Unchanged with no record: it is recorded.
    std::fs::remove_file(&record).unwrap();
    assert!(built_line(&up_saying(&h, &sock, &two, &xdg, "two").await, "unchanged"));
    assert_eq!(up_saying(&h, &sock, &one, &xdg, "one").await.code, 2);
}

/// A `HEAD` that names more than one ref, which the push refuses: `up` refuses it with the push's
/// own line, before the broker is asked for anything (HS-303).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_refuses_a_head_the_push_would_refuse() {
    let h = several().await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = pushable(&h, "app") else { return };
    let xdg = state_of(&h, "ambiguous");
    git_ok(&top, &["update-ref", "refs/tags/HEAD", "HEAD"]);
    git_ok(&top, &["update-ref", "refs/remotes/HEAD/HEAD", "HEAD"]);
    let o = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    let line = "hostside: `HEAD` matches more than one ref (refs/tags/HEAD, refs/remotes/HEAD/HEAD)\n";
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (2, "", line), "{o:?}");
    assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
}

/// `up` where `HEAD` has no commit has nothing to push: it is refused before the broker is asked
/// for anything (HS-301). A detached `HEAD` has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_refuses_a_head_with_no_commit() {
    let h = several().await;
    let (sock, seen) = relay_rec(&h, vec![]);
    let Some(top) = pushable(&h, "app") else { return };
    let top = std::fs::canonicalize(top).unwrap();
    let xdg = state_of(&h, "unborn");
    let line = format!("hostside: HEAD in {} has no commit yet, so there is nothing to push; make a first commit on this branch, then run hostside up again\n", top.display());
    // A branch not yet born, in a repository with commits on another.
    git_ok(&top, &["checkout", "-q", "--orphan", "fresh"]);
    let elsewhere = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    // No commit at all.
    git_ok(&top, &["update-ref", "-d", "refs/heads/main"]);
    let none = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    for o in [elsewhere, none] {
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (2, "", line.as_str()), "{o:?}");
    }
    assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
    // The first commit, then detached: `up` goes on, to `main`.
    git_ok(&top, &["commit", "-q", "-m", "first"]);
    git_ok(&top, &["checkout", "-q", "--detach"]);
    program(&h, "git --no-optional-locks -c core.hooksPath=/dev/null -C /work/sandbox rev-parse", Program::Instant { stderr: vec![], stdout: vec![format!("{}\n", git_ok(&top, &["rev-parse", "HEAD"])).into_bytes()], exit: 0 });
    let o = hs_in_with(&sock, &top, &["up"], Some(&xdg)).await;
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stderr.contains("HEAD -> main"), "{o:?}");
}
