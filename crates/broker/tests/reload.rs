//! The broker's reload (proposal 0020; docs/config-cookbook.md, *Changing the config without a restart*):
//! `hostsided --reload`'s side and the broker's, in this process. The broker's reload task runs
//! on a channel in place of SIGHUP (the real signal: `reload_binary.rs`), and `--reload` reaches
//! it through a stand-in for the pidfd. What a reload applies is whole or nothing, what it does to
//! a running sandbox is what a restart on the same file does, and it cuts no open call.

mod common;
use common::*;
use hostsided::reload::{self, InForce, Reloader, Said, Signaller, Target};
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A broker that answers reloads: its lock held as the broker holds it, and its reload task fed
/// by a channel where the real one is fed by SIGHUP.
struct R {
    h: Arc<H>,
    sig: InProcess,
}

/// `--reload`'s way to the broker of this process: opening its pid, and a SIGHUP sent on the
/// reload task's channel, after `before`.
#[derive(Clone)]
struct InProcess {
    tx: tokio::sync::mpsc::UnboundedSender<()>,
    hups: Arc<AtomicUsize>,
    uid: u32,
    before: Arc<dyn Fn() + Send + Sync>,
    /// The broker's lock, held as the broker holds it: `None` once the broker "ended".
    lock: Arc<Mutex<Option<std::fs::File>>>,
    /// Set: a SIGHUP ends the broker (its lock let go) before it answers.
    ends: bool,
}

impl Signaller for InProcess {
    fn open(&self, pid: u32) -> Result<Box<dyn Target>, String> {
        if pid != std::process::id() {
            return Err("No such process (os error 3)".into());
        }
        Ok(Box::new(self.clone()))
    }
}

impl Target for InProcess {
    fn hangup(&self) -> Result<(), String> {
        self.hups.fetch_add(1, Ordering::SeqCst);
        (self.before)();
        if self.ends {
            self.lock.lock().unwrap().take();
            return Ok(());
        }
        self.tx.send(()).map_err(|e| e.to_string())
    }
    fn started(&self) -> Result<(u64, u32), String> {
        Ok((reload::process_start(std::process::id()).map_err(|e| e.to_string())?, self.uid))
    }
    fn alive(&self) -> bool {
        self.lock.lock().unwrap().is_some()
    }
}

/// A change made to the config's text.
type Tweak<'a> = Box<dyn Fn(String) -> String + 'a>;

/// A broker started on the config as `tweak` makes it, answering reloads.
async fn reloading(tweak: impl FnOnce(String) -> String) -> R {
    reloading_of(start_with(tweak).await, Duration::from_secs(5)).await
}

async fn reloading_of(h: H, send_wait: Duration) -> R {
    reloading_with(h, send_wait, reload::load).await
}

/// The same, the broker reading its file by `load`.
async fn reloading_with(h: H, send_wait: Duration, load: reload::Loader) -> R {
    let h = Arc::new(h);
    let at = reload::in_force_path(&h.app.cfg());
    let lock = reload::take_lock(&reload::lock_path(&at), Duration::ZERO).unwrap();
    let sha = reload::sha256_hex(&std::fs::read(&h.config).unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(reload::serve(Reloader::new(h.app.clone(), h.config.clone(), sha).with_send_wait(send_wait).with_loader(load), rx));
    h.until("the in-force file", |_| at.exists()).await;
    let uid = std::fs::metadata(&h.dir).unwrap().uid();
    let sig = InProcess { tx, hups: Default::default(), uid, before: Arc::new(|| {}), lock: Arc::new(Mutex::new(Some(lock))), ends: false };
    R { h, sig }
}

impl R {
    /// The config file as `tweak` makes it of the one the broker started on.
    fn write(&self, tweak: impl FnOnce(String) -> String) {
        let text = std::fs::read_to_string(&self.h.config).unwrap();
        std::fs::write(&self.h.config, tweak(text)).unwrap();
    }

    fn at(&self) -> PathBuf {
        self.h.dir.join(reload::IN_FORCE_NAME)
    }

    fn in_force(&self) -> InForce {
        reload::read(&self.at()).unwrap()
    }

    fn sha(&self) -> String {
        reload::sha256_hex(&std::fs::read(&self.h.config).unwrap())
    }

    /// `hostsided --reload --config <the file>`, through `sig`.
    async fn reload_by(&self, sig: &InProcess) -> Said {
        let (path, sig) = (self.h.config.clone(), sig.clone());
        tokio::task::spawn_blocking(move || reload::cli_with(&path, None, &sig, Duration::from_secs(20), reload::load)).await.unwrap()
    }

    async fn reload(&self) -> Said {
        self.reload_by(&self.sig).await
    }

    fn hups(&self) -> usize {
        self.sig.hups.load(Ordering::SeqCst)
    }

    /// The `config` audit rows, in order.
    fn audit(&self) -> Vec<Value> {
        let db = self.h.db();
        let mut st = db.prepare("SELECT agent, details FROM audit WHERE kind = 'config' ORDER BY id").unwrap();
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap();
        rows.map(|r| {
            let (agent, d) = r.unwrap();
            assert_eq!(agent, "(config)");
            serde_json::from_str(&d).unwrap()
        })
        .collect()
    }
}

fn idle(s: String) -> String {
    s.replace("idle_secs = 600\n", "idle_secs = 300\n")
}

/// The line `--reload` ends a refusal with, of the file at `r`'s path.
fn refused_line(r: &R, not_applied: &str) -> String {
    let f = r.in_force();
    format!("{}: refused, nothing changed ({not_applied} not applied either); in force: generation {} (sha256 {})", r.h.config.display(), f.generation, f.sha256)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_live_group_is_put_in_force_and_said() {
    let r = reloading(|s| s).await;
    let start_sha = r.sha();
    r.write(|s| {
        let s = idle(s)
            .replace("stream_byte_cap = 4096\n", "stream_byte_cap = 8192\n")
            .replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 3\n")
            .replace("[profiles.github]\nallow = [\"github.com\"]\n", "[profiles.github]\nallow = [\"github.com\", \"api.github.com\"]\nopen_secs = 600\n")
            .replace("extend_max_ms = 600000\n", "extend_max_ms = 300000\n")
            .replacen("widen = \"own-profiles\"\n", "widen = \"own-profiles\"\nlong_calls_max = 4\n", 1);
        format!("{s}\n[audit]\nretention_days = 10\n\n[logs]\nretention_secs = 3600\n")
    });
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert_eq!(said.out, vec![
        format!("{} is in force (generation 2, sha256 {})", r.h.config.display(), r.sha()),
        "  limits.stream_byte_cap: 4096 -> 8192".to_string(),
        "  sweep.idle_secs: 600 -> 300".into(),
        "  audit.retention_days: 30 -> 10".into(),
        "  logs.retention_secs: 86400 -> 3600".into(),
        "  budgets.bot.max_running: 2 -> 3".into(),
        "  profiles.github.open_secs: none -> 600".into(),
        "  profiles.github: hosts added api.github.com".into(),
        "  clients.assistant.extend_max_ms: 600000 -> 300000".into(),
        "  clients.chatbot-a.long_calls_max: 24 -> 4".into(),
        "  the next sweep, by this file: stops 0, deletes 0, cuts the network of 0 (by the file before: 0, 0, 0)".into(),
        "  0 running, no open call cut".into(),
        format!("  warning: {}: profile github: open_secs does nothing with sweep.interval_secs = 0: no sweep runs to cut a network", r.h.config.display()),
    ]);
    assert!(said.err.is_empty());
    let cfg = r.h.app.cfg();
    assert_eq!((cfg.sweep.idle_secs, cfg.limits.stream_byte_cap, cfg.budgets["bot"].max_running, cfg.audit.retention_days, cfg.logs.retention_secs), (300, 8192, Some(3), 10, 3600));
    assert_eq!((cfg.clients["assistant"].extend_max_ms, cfg.clients["chatbot-a"].long_calls_max), (300_000, 4));
    let f = r.in_force();
    assert_eq!((f.generation, f.sha256.clone(), f.attempts), (2, r.sha(), 1));
    assert_eq!(f.last.unwrap().outcome, reload::Outcome::Applied);
    // A status reads the new limits at once.
    assert_eq!(r.h.call("assistant", "GET", "/v1/status", None).await.json()["caps"]["stream_byte_cap"], 8192);
    // One audit row, with the keys' names alone.
    let rows = r.audit();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["by"], "reload");
    assert_eq!((rows[0]["from"].as_str(), rows[0]["to"].as_str()), (Some(start_sha.as_str()), Some(r.sha().as_str())));
    assert_eq!(rows[0]["keys"], json!(["limits.stream_byte_cap", "sweep.idle_secs", "audit.retention_days", "logs.retention_secs", "budgets.bot.max_running", "profiles.github.open_secs", "profiles.github", "clients.assistant.extend_max_ms", "clients.chatbot-a.long_calls_max"]));
    // The same file again: applied, nothing changed, a row all the same.
    let said = r.reload().await;
    assert_eq!(said.out[1], "  no key changed");
    assert_eq!(r.in_force().generation, 3);
    assert_eq!(r.audit()[1]["keys"], json!([]));
}

/// A second fake runner's socket, for the tweaks below.
fn a_second_runner(socket: &str) -> impl Fn(String) -> String + '_ {
    move |s: String| s.replacen("[budgets.assistant]", &format!("[runners.host2]\nsocket = \"{socket}\"\n\n[budgets.assistant]"), 1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_restart_key_refuses_the_whole_file_and_is_named() {
    let (_f2, socket2) = start_fake().await;
    let socket2 = socket2.to_str().unwrap().to_string();
    let r = reloading(|s| s.replacen("profiles = [\"deps-npm\"", "runner = \"host1\"\nprofiles = [\"deps-npm\"", 1)).await;
    let dir = r.h.dir.to_str().unwrap().to_string();
    let uid = r.sig.uid;
    let cases: Vec<(Vec<&str>, Tweak)> = vec![
        (vec!["db_path"], Box::new(|s: String| s.replace("/broker.db\"", "/other.db\""))),
        (vec!["metrics_listen"], Box::new(|s: String| s.replace("metrics_listen = \"127.0.0.1:0\"", "metrics_listen = \"127.0.0.1:1\""))),
        (vec!["runners.host1.socket"], Box::new(|s: String| s.replacen("[runners.host1]\nsocket = \"", "[runners.host1]\nsocket = \"/nowhere", 1))),
        (vec!["runners.host2"], Box::new(a_second_runner(&socket2))),
        (vec!["runners.host2", "clients.chatbot-b.runner"], Box::new(|s: String| a_second_runner(&socket2)(s).replace("path = \"DIR/chatbot-b/api.sock\", uid = UID }\nrunner = \"host1\"".replace("DIR", &dir).replace("UID", &uid.to_string()).as_str(), &format!("path = \"{dir}/chatbot-b/api.sock\", uid = {uid} }}\nrunner = \"host2\"")))),
        (vec!["secret_patterns_extra"], Box::new(|s: String| format!("secret_patterns_extra = [\"zz+\"]\n{s}"))),
        (vec!["sweep.interval_secs"], Box::new(|s: String| s.replace("interval_secs = 0\n", "interval_secs = 60\n"))),
        (vec!["control"], Box::new(|s: String| format!("{s}\n[control]\nlisten = {{ path = \"{dir}/control.sock\", uid = {uid} }}\nshare_client_uid = true\n"))),
        (vec!["clients.chatbot-b"], Box::new(|s: String| s[..s.find("\n[clients.chatbot-b]").unwrap()].to_string() + "\n")),
        (vec!["clients.extra"], Box::new(|s: String| format!("{s}\n[clients.extra]\nlisten = {{ path = \"{dir}/extra/api.sock\", uid = {uid} }}\n"))),
        (vec!["clients.assistant.listen"], Box::new(|s: String| s.replace("/assistant/api.sock\"", "/assistant/other.sock\""))),
    ];
    let base = std::fs::read_to_string(&r.h.config).unwrap();
    for (keys, tweak) in cases {
        std::fs::write(&r.h.config, idle(tweak(base.clone()))).unwrap();
        let said = r.reload().await;
        assert_eq!(said.code, 1, "{keys:?}: {said:?}");
        assert_eq!(said.err.len(), keys.len() + 1, "{keys:?}: {said:?}");
        for (line, key) in said.err.iter().zip(&keys) {
            assert!(line.starts_with(&format!("{key}: ")) && line.contains(", needs a restart (") && line.ends_with("; a restart cuts every open call"), "{key}: {line}");
        }
        assert_eq!(said.err.last().unwrap(), &refused_line(&r, "sweep.idle_secs: 600 -> 300"), "{keys:?}");
        assert_eq!(r.h.app.cfg().sweep.idle_secs, 600, "{keys:?}: the live key is not applied either");
        assert_eq!(r.in_force().generation, 1);
    }
    assert_eq!(r.hups(), 11, "each was checked whole by the broker too");
    assert!(r.audit().is_empty(), "a refusal writes no audit row");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_file_is_refused_with_the_checks_lines_and_the_broker_is_never_asked() {
    let r = reloading(|s| s).await;
    let sha = r.in_force().sha256;
    let base = std::fs::read_to_string(&r.h.config).unwrap();
    let uid = r.sig.uid;
    let cases: Vec<(Tweak, &str)> = vec![
        (Box::new(|s: String| idle(s) + "\nbogus = 1\n"), "TOML parse error"),
        (Box::new(|s: String| s.replace("idle_secs = 600\n", "idle_secs = \"soon\"\n")), "TOML parse error"),
        (Box::new(|s: String| idle(s).replacen("[clients.assistant]\nbudget = \"assistant\"\n", "[clients.assistant]\nbudget = \"nobody\"\n", 1)), "client assistant"),
        (Box::new(move |s: String| idle(s).replace(&format!("/assistant/api.sock\", uid = {uid} }}"), "/assistant/api.sock\", uid = \"no-such-user-hs355\" }")), "client assistant: no such user \"no-such-user-hs355\" (listen.uid)"),
    ];
    for (tweak, first) in cases {
        std::fs::write(&r.h.config, tweak(base.clone())).unwrap();
        let said = r.reload().await;
        assert_eq!(said.code, 1, "{said:?}");
        assert!(said.err[0].starts_with(first), "{said:?}");
        assert_eq!(said.err.last().unwrap(), &format!("{}: refused, nothing changed, the broker was not asked; in force: generation 1 (sha256 {sha})", r.h.config.display()));
    }
    std::fs::write(&r.h.config, &base).unwrap();
    assert_eq!(r.hups(), 0, "never signalled");
    // Signalled all the same (a bare HUP): the broker's own check refuses it.
    r.write(|s| idle(s) + "\nbogus = 1\n");
    r.sig.tx.send(()).unwrap();
    r.h.until("the broker's answer", |_| r.in_force().attempts == 1).await;
    let last = r.in_force().last.unwrap();
    assert_eq!(last.outcome, reload::Outcome::Refused);
    assert!(last.problems[0].starts_with("TOML parse error"), "{last:?}");
    assert_eq!(last.sha256, Some(r.sha()));
    assert_eq!(r.h.app.cfg().sweep.idle_secs, 600);
    assert_eq!(r.in_force().generation, 1);
}

/// The bot's clients on two runners (chatbot-b on the second), each may give named grants, and
/// room for them. The second runner's directory lasts as long as the third value.
async fn two_runners() -> (R, FakeRef, common::RunnerSock) {
    let (f2, sock2) = start_fake().await;
    let socket2 = sock2.to_str().unwrap().to_string();
    let h = start_with(|s| {
        let s = a_second_runner(&socket2)(s).replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 10\n").replace("idle_secs = 600\n", "idle_secs = 99999\n");
        let at = s.find("[clients.chatbot-b]").unwrap();
        let (a, b) = s.split_at(at);
        format!("{}{}", a.replacen("profiles = [\"deps-npm\"", "runner = \"host1\"\nprofiles = [\"deps-npm\"", 1), b.replacen("runner = \"host1\"", "runner = \"host2\"", 1))
    })
    .await;
    (reloading_of(h, Duration::from_secs(1)).await, f2, sock2)
}

/// The github profile's hosts, whatever they were, as `allow`.
fn github(allow: &str) -> impl FnOnce(String) -> String + '_ {
    move |s| {
        let head = "[profiles.github]\nallow = [";
        let at = s.find(head).unwrap() + head.len();
        let end = at + s[at..].find("]\n").unwrap();
        format!("{}{allow}{}", &s[..at], &s[end..])
    }
}

async fn give(h: &H, client: &str, name: &str) {
    let r = h.call(client, "PUT", &format!("/v1/sandboxes/{name}/network/grants/g"), Some(json!({"profile": "github", "until": "withdrawn"}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

fn names_on(f: &FakeRef, h: &H, name: &str) -> Vec<String> {
    f.lock().unwrap().vms[&h.vm_id(name)].names.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_hosts_reach_running_sandboxes_with_named_grants_at_once() {
    let (r, f2, _sock2) = two_runners().await;
    let h = &r.h;
    let granted = h.create("chatbot-a", json!({})).await;
    give(h, "chatbot-a", &granted).await;
    let kept = h.create("chatbot-a", json!({"profile": "github"})).await;
    let away = h.create("chatbot-b", json!({})).await;
    give(h, "chatbot-b", &away).await;
    let gh = vec!["github.com".to_string()];
    assert_eq!((h.on_runner(&granted).1, h.on_runner(&kept).1, names_on(&f2, h, &away)), (gh.clone(), gh.clone(), gh.clone()));

    // A create admitted on the old version, held at its boot (its row `starting`, its lock held).
    let hold = Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(hold.clone());
    let starting = {
        let h = h.clone();
        tokio::spawn(async move { h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"network": {"g": {"profile": "github", "until": "withdrawn"}}}))).await })
    };
    h.until("the create held at its boot", |h| h.fake.lock().unwrap().creates_held == 1).await;
    // The second runner answers nothing the broker can read.
    f2.lock().unwrap().away = true;

    // github.com out of the profile, api.github.com in.
    r.write(github("\"api.github.com\""));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out.contains(&"  profiles.github: hosts added api.github.com; removed github.com".to_string()), "{said:?}");
    assert!(said.out.contains(&"  1 running without named network grants keep a host this file no longer gives, until their next change of network, resume or end of window".to_string()), "{said:?}");
    assert!(said.out.contains(&"  named network grants: new hosts sent to 1 running, 2 still to come (busy, starting, or its runner not answering): the broker goes on trying".to_string()), "{said:?}");
    let api = vec!["api.github.com".to_string()];
    assert_eq!(h.on_runner(&granted).1, api, "at once, before the answer");
    assert_eq!(h.on_runner(&kept).1, gh, "without named grants it keeps its hosts, as after a restart");

    // The held create boots on the old hosts, then is sent the new ones under its lock.
    hold.notify_one();
    let made = starting.await.unwrap();
    assert_eq!(made.status, 201, "{}", String::from_utf8_lossy(&made.body));
    let s = made.json()["name"].as_str().unwrap().to_string();
    h.until("the started one sent the new hosts", |h| h.on_runner(&s).1 == api).await;
    // The runner that was away is tried again, and its sandbox served when it answers.
    f2.lock().unwrap().away = false;
    h.until("the one on the runner that was away sent the new hosts", |h| names_on(&f2, h, &away) == api).await;
    assert_eq!(h.status_of(&away), "running", "not stopped for it");
    assert_eq!(h.on_runner(&kept).1, gh);

    // And a host taken back out closes at once on those with named grants.
    r.write(github("\"docs.github.com\""));
    let said = r.reload().await;
    assert!(said.out.contains(&"  named network grants: new hosts sent to 3 running".to_string()), "{said:?}");
    let docs = vec!["docs.github.com".to_string()];
    assert_eq!((h.on_runner(&granted).1, h.on_runner(&s).1, names_on(&f2, h, &away)), (docs.clone(), docs.clone(), docs));
}

/// A call that read the old version under a sandbox's lock, and writes after the swap: the new
/// hosts come after its write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_given_on_the_old_version_across_the_swap_is_sent_the_new_hosts() {
    let (r, _f2, _sock2) = two_runners().await;
    let h = &r.h;
    let name = h.create("chatbot-a", json!({})).await;
    // The grant's swap at the runner held: the call holds the sandbox's lock, with the old hosts.
    let held = Hold::new("/names");
    h.fake.lock().unwrap().holds.push(held.clone());
    let giving = {
        let (h, name) = (h.clone(), name.clone());
        tokio::spawn(async move { give(&h, "chatbot-a", &name).await })
    };
    held.reached.notified().await;
    r.write(github("\"api.github.com\""));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out.iter().any(|l| l.contains("1 still to come")), "{said:?}");
    held.open.notify_one();
    giving.await.unwrap();
    h.until("the new hosts after the old version's write", |h| h.on_runner(&name).1 == ["api.github.com"]).await;
}

/// The same for a sandbox not running at the swap: a resume of a stopped one with named grants,
/// which boots it on the old version's hosts while it holds its lock. Only the lock names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_on_the_old_version_across_the_swap_is_sent_the_new_hosts() {
    let (r, _f2, _sock2) = two_runners().await;
    let h = &r.h;
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    give(h, "chatbot-a", &name).await;
    assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
    // The resume's boot held at the runner: the call holds the sandbox's lock.
    let held = Hold::new("/start");
    h.fake.lock().unwrap().holds.push(held.clone());
    let resuming = {
        let (h, name) = (h.clone(), name.clone());
        tokio::spawn(async move { h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await })
    };
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the resume at the runner");
    assert_eq!(h.on_runner(&name).1, ["github.com"], "booted on the old hosts");
    r.write(github("\"api.github.com\""));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out.iter().any(|l| l.contains("1 still to come")), "{said:?}");
    held.open.notify_one();
    assert_eq!(resuming.await.unwrap().status, 200);
    h.until("the new hosts after the old version's boot", |h| h.on_runner(&name).1 == ["api.github.com"]).await;
}

/// An attached command that runs until it is killed: a long call held open.
async fn hold_stream(h: &Arc<H>, name: &str) -> tokio::task::JoinHandle<Resp> {
    let execs = h.frames_to("exec").len();
    let (h2, p) = (h.clone(), format!("/v1/sandboxes/{name}/commands"));
    let s = tokio::spawn(async move { h2.call("assistant", "POST", &p, Some(json!({"command": "yes"}))).await });
    h.until("the command at the agent", |h| h.frames_to("exec").len() > execs).await;
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_stream_an_upload_and_a_queued_create_go_on_across_a_reload() {
    let r = reloading(|s| s).await;
    let h = r.h.clone();
    let name = h.create("assistant", json!({})).await;
    let stream = hold_stream(&h, &name).await;
    // An upload whose body is half sent.
    let body = targz(&[("f.txt", b"abcd")]);
    let (first, rest) = body.split_at(body.len() / 2);
    let mut up = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    let head = format!("PUT /v1/sandboxes/{name}/files HTTP/1.1\r\nhost: broker\r\ncontent-type: application/gzip\r\ncontent-length: {}\r\n\r\n", body.len());
    up.write_all(head.as_bytes()).await.unwrap();
    up.write_all(first).await.unwrap();
    // The bot's budget full, and a create waiting for room.
    let _a = h.create("chatbot-a", json!({})).await;
    let _b = h.create("chatbot-b", json!({})).await;
    let waiting = {
        let h = h.clone();
        tokio::spawn(async move { h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"wait_ms": 20000}))).await })
    };
    h.until("the create to wait", |h| h.app.waiting_calls() == 1).await;

    r.write(|s| s.replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 3\n").replace("stream_byte_cap = 4096\n", "stream_byte_cap = 8192\n"));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out.contains(&"  3 running, no open call cut".to_string()), "{said:?}");
    let made = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("admitted by the new room").unwrap();
    assert_eq!(made.status, 201, "{}", String::from_utf8_lossy(&made.body));
    assert!(!stream.is_finished(), "the stream open across the reload goes on");
    up.write_all(rest).await.unwrap();
    let mut got = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(10), up.read(&mut got)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&got[..n]).starts_with("HTTP/1.1 204"), "{}", String::from_utf8_lossy(&got[..n]));
    let id: String = h.sql("SELECT id FROM commands WHERE status = 'running'");
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/commands/{id}/kill"), None).await.status, 204);
    assert_eq!(stream.await.unwrap().status, 200, "ended as its command did");
}

async fn metric(h: &H, line: &str) -> i64 {
    h.metrics().await.lines().find_map(|l| l.strip_prefix(line).and_then(|v| v.trim().parse().ok())).unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answers_numbers_are_what_the_next_sweep_does() {
    let r = reloading(|s| s.replace("[budgets.bot]\nmax_running = 2\n", "[budgets.bot]\nmax_running = 10\n")).await;
    let h = r.h.clone();
    let now = hostsided::now();
    // Idle 400 s: stopped under an idle time of 300 s, not of 600 s.
    let quiet = h.create("chatbot-a", json!({})).await;
    let quiet2 = h.create("chatbot-b", json!({})).await;
    // Open 400 s and in use: cut under an open time of 300 s.
    let open = h.create("assistant", json!({"profile": "deps-npm"})).await;
    // Kept, unused three days, its deletion warned of: deleted under one day, not under seven.
    let kept = h.create("chatbot-a", json!({"persistent": true})).await;
    assert_eq!(h.stop("chatbot-a", &kept).await.status, 200);
    // In use: neither stopped nor cut.
    let _used = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name IN (?2, ?3)", rusqlite::params![now - 400, quiet, quiet2]);
    h.sql_exec("UPDATE sandboxes SET net_since = ?1 WHERE name = ?2", rusqlite::params![now - 400, open]);
    h.sql_exec("UPDATE sandboxes SET last_used = ?1, delete_warned = ?2 WHERE name = ?3", rusqlite::params![now - 3 * 86_400, now - 1, kept]);

    r.write(|s| {
        idle(s)
            .replace("network_open_secs = 900\nnetwork_warn_secs = 300\n", "network_open_secs = 300\nnetwork_warn_secs = 60\n")
            .replace("persistent_unused_secs = 604800\n", "persistent_unused_secs = 86400\n")
    });
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    let f = r.in_force().last.unwrap();
    let (due, before) = (f.due.unwrap(), f.due_before.unwrap());
    assert_eq!((due.stop, due.delete, due.cut), (2, 1, 1), "{said:?}");
    assert_eq!((before.stop, before.delete, before.cut), (0, 0, 0));
    assert!(said.out.contains(&"  the next sweep, by this file: stops 2, deletes 1, cuts the network of 1 (by the file before: 0, 0, 0)".to_string()), "{said:?}");

    h.sweep(0).await;
    let did = (
        metric(&h, "hostside_sweep_actions_total{action=\"idle_stop\"}").await,
        metric(&h, "hostside_sweep_actions_total{action=\"persistent_delete\"}").await,
        metric(&h, "hostside_sweep_actions_total{action=\"cut_network\"}").await,
    );
    assert_eq!(did, (due.stop as i64, due.delete as i64, due.cut as i64));
    assert_eq!(h.status_of(&kept), "deleted");
    assert_eq!(h.on_runner(&open).1, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_row_at_each_reload_applied_and_at_a_start_on_other_bytes() {
    let r = reloading(|s| s).await;
    let first = r.sha();
    // The first start: no row before it.
    reload::note_start(&r.h.app, &first);
    reload::note_start(&r.h.app, &first);
    assert_eq!(r.audit(), vec![json!({"by": "start", "from": null, "to": first})], "a start on the same bytes writes none");
    r.write(idle);
    assert_eq!(r.reload().await.code, 0);
    let second = r.sha();
    r.write(|s| s.replace("interval_secs = 0\n", "interval_secs = 60\n"));
    assert_eq!(r.reload().await.code, 1);
    let rows = r.audit();
    assert_eq!(rows.len(), 2, "a refusal writes none: {rows:?}");
    assert_eq!(rows[1], json!({"by": "reload", "from": first, "to": second, "keys": ["sweep.idle_secs"]}));
    // A restart on what the reload put in force writes none; on other bytes, one, whose keys
    // cannot be known.
    reload::note_start(&r.h.app, &second);
    assert_eq!(r.audit().len(), 2);
    reload::note_start(&r.h.app, "ab12");
    assert_eq!(r.audit()[2], json!({"by": "start", "from": second, "to": "ab12"}));
    // `hostsided audit --kind config` shows them.
    let out = hostsided::admin::audit(&["--config".into(), r.h.config.to_str().unwrap().into(), "--kind".into(), "config".into()], hostsided::now_ms()).unwrap();
    assert!(out.contains(&format!("config {} -> {} (by reload), keys sweep.idle_secs", &first[..12], &second[..12])), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_in_force_file_is_the_brokers_alone_and_a_planted_one_is_not_signalled() {
    let r = reloading(|s| s).await;
    let at = r.at();
    let m = std::fs::metadata(&at).unwrap();
    assert_eq!((m.permissions().mode() & 0o777, m.uid()), (0o600, r.sig.uid));
    let f = r.in_force();
    assert_eq!((f.pid, f.generation, f.attempts, f.last.clone()), (std::process::id(), 1, 0, None));
    assert_eq!((f.path.clone(), f.boot.clone()), (r.h.config.clone(), reload::boot_id()));
    r.write(idle);
    let kept = r.h.dir.join("kept.json");
    std::fs::rename(&at, &kept).unwrap();
    // Open to others, a link, another pid, a process that started at another time.
    let plant = |how: &str| {
        let _ = std::fs::remove_file(&at);
        match how {
            "mode" => {
                std::fs::copy(&kept, &at).unwrap();
                std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "link" => std::os::unix::fs::symlink(&kept, &at).unwrap(),
            "pid" => reload::write(&at, &InForce { pid: std::process::id() + 1, ..reload::read(&kept).unwrap() }).unwrap(),
            _ => reload::write(&at, &InForce { started: 1, ..reload::read(&kept).unwrap() }).unwrap(),
        }
    };
    for (how, said_) in [
        ("mode", "open to group or others (mode 644), where the broker writes its own 0600: not taken"),
        ("link", "Too many levels of symbolic links"),
        ("pid", "No such process"),
        ("start", "is not the process"),
    ] {
        plant(how);
        let said = r.reload().await;
        assert_eq!(said.code, 1, "{how}: {said:?}");
        assert!(said.err.last().unwrap().contains(said_) && said.err.last().unwrap().ends_with("nothing was signalled"), "{how}: {said:?}");
    }
    assert_eq!(r.hups(), 0);
    std::fs::remove_file(&at).unwrap();
    std::fs::rename(&kept, &at).unwrap();
    assert_eq!(r.reload().await.code, 0, "as it was: taken");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_while_the_broker_starts_or_after_it_ended_signals_nothing() {
    let r = reloading(|s| s).await;
    r.write(idle);
    // systemd's $MAINPID is another pid: that broker is still starting, and the record is its
    // predecessor's.
    let (path, sig) = (r.h.config.clone(), r.sig.clone());
    let said = tokio::task::spawn_blocking(move || reload::cli_with(&path, Some(std::process::id() + 1), &sig, Duration::from_secs(2), reload::load)).await.unwrap();
    assert!(said.err[0].contains("is still starting"), "{said:?}");
    // No record yet.
    let kept = r.h.dir.join("kept.json");
    std::fs::rename(r.at(), &kept).unwrap();
    let said = r.reload().await;
    assert!(said.err[0].contains("the broker is still starting, is not running, or is older than --reload"), "{said:?}");
    std::fs::rename(&kept, r.at()).unwrap();
    // A record whose broker is gone: nobody holds its lock.
    let lock_at = r.h.dir.join(reload::LOCK_NAME);
    drop(r.sig.lock.lock().unwrap().take());
    let said = r.reload().await;
    assert!(said.err[0].contains(&format!("nobody holds {}", lock_at.display())), "{said:?}");
    assert_eq!(r.hups(), 0);
    *r.sig.lock.lock().unwrap() = Some(reload::take_lock(&lock_at, Duration::ZERO).unwrap());
    // A broker that ends under the reload, before it answers (a stop, a crash).
    let mut ends = r.sig.clone();
    ends.ends = true;
    let said = r.reload_by(&ends).await;
    assert_eq!(said.code, 1);
    assert!(said.err[0].ends_with("ended before it answered: whether it applied the file is not known; the next start reads the file"), "{said:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_reloads_at_once_each_get_a_true_answer() {
    let r = reloading(|s| s).await;
    r.write(idle);
    let (a, b) = tokio::join!(r.reload(), r.reload());
    for said in [&a, &b] {
        assert_eq!(said.code, 0, "{said:?}");
        assert!(said.out[0].contains(&format!("sha256 {}", r.sha())), "{said:?}");
    }
    // One attempt of the file may answer both; the second SIGHUP is a reload too.
    r.h.until("the second reload", |_| r.in_force().attempts == 2).await;
    assert_eq!(r.h.app.cfg().sweep.idle_secs, 300);
    assert_eq!(r.in_force().last.unwrap().outcome, reload::Outcome::Applied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_written_again_between_the_check_and_the_brokers_read_is_said() {
    let r = reloading(|s| s).await;
    r.write(idle);
    let mut sig = r.sig.clone();
    let file = r.h.config.clone();
    sig.before = Arc::new(move || {
        let s = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, s.replace("idle_secs = 300\n", "idle_secs = 200\n")).unwrap();
    });
    let said = r.reload_by(&sig).await;
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err[0].ends_with("the file changed again under this reload; what the broker said of the newer file:"), "{said:?}");
    assert_eq!(r.h.app.cfg().sweep.idle_secs, 200, "what the broker read is in force");
}

/// The broker reads the file, and it is written again before the broker answers.
fn load_then_rewrite(path: &Path) -> reload::Loaded {
    let loaded = reload::load(path);
    let s = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, s.replace("idle_secs = 300\n", "idle_secs = 200\n")).unwrap();
    loaded
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_written_again_after_the_brokers_read_is_said() {
    let r = reloading_with(start_with(|s| s).await, Duration::from_secs(5), load_then_rewrite).await;
    r.write(idle);
    let said = r.reload().await;
    assert_eq!(said.code, 1, "{said:?}");
    assert!(said.err[0].ends_with("the file changed again after the broker read it: reload again; what the broker said of the file before:"), "{said:?}");
    assert!(said.out[0].contains(" is in force (generation 2,"), "{said:?}");
    assert_eq!(r.h.app.cfg().sweep.idle_secs, 300, "what the broker read is in force");
}

static LOADS: AtomicUsize = AtomicUsize::new(0);

/// The first read refused, as a host check that later passes would be; the next ones as `load`.
fn refuse_once(path: &Path) -> reload::Loaded {
    let loaded = reload::load(path);
    match (LOADS.fetch_add(1, Ordering::SeqCst), loaded) {
        (0, Ok((_, _, sha))) => Err((vec!["refused once, for the test".into()], Some(sha))),
        (_, loaded) => loaded,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_bytes_again_get_this_reloads_answer_not_the_last_ones() {
    let r = reloading_with(start_with(|s| s).await, Duration::from_secs(5), refuse_once).await;
    r.write(idle);
    let first = r.reload().await;
    assert_eq!((first.code, first.err[0].as_str()), (1, "refused once, for the test"), "{first:?}");
    let second = r.reload().await;
    assert_eq!(second.code, 0, "{second:?}");
    assert!(second.out[0].contains(" is in force (generation 2,"), "{second:?}");
}

/// A row a create has written `starting` and not yet taken the lock of when the swap comes: the
/// timer gets its lock, sees `starting`, and keeps it for when the create has made it `running`
/// on the old hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_still_starting_with_its_lock_free_is_sent_the_new_hosts_once_it_runs() {
    let (r, _f2, _sock2) = two_runners().await;
    let h = &r.h;
    let name = h.create("chatbot-a", json!({})).await;
    give(h, "chatbot-a", &name).await;
    assert_eq!(h.on_runner(&name).1, ["github.com"]);
    let grants: String = h.sql(&format!("SELECT net_grants FROM sandboxes WHERE name = '{name}'"));
    h.sql_exec("UPDATE sandboxes SET status = 'starting', net_grants = NULL WHERE name = ?1", rusqlite::params![name]);
    r.write(github("\"api.github.com\""));
    let new = hostsided::config::Config::parse(&std::fs::read_to_string(&h.config).unwrap()).unwrap();
    h.app.put_in_force_for_tests(new);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(h.on_runner(&name).1, ["github.com"], "nothing is sent to a starting one");
    h.sql_exec("UPDATE sandboxes SET status = 'running', net_grants = ?1 WHERE name = ?2", rusqlite::params![grants, name]);
    h.until("the new hosts once it runs", |h| h.on_runner(&name).1 == ["api.github.com"]).await;
}

/// A second reload while the first one's hosts are on their way to the runner: the sandbox gets
/// the second's too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_during_the_send_of_the_one_before_is_not_forgotten() {
    let (r, _f2, _sock2) = two_runners().await;
    let h = &r.h;
    let name = h.create("chatbot-a", json!({})).await;
    give(h, "chatbot-a", &name).await;
    let held = Hold::new("/names");
    h.fake.lock().unwrap().holds.push(held.clone());
    r.write(github("\"api.github.com\""));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    tokio::time::timeout(Duration::from_secs(5), held.reached.notified()).await.expect("the send reached the runner");
    r.write(github("\"docs.github.com\""));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert!(said.out.iter().any(|l| l.contains("1 still to come")), "{said:?}");
    held.open.notify_one();
    h.until("the second reload's hosts", |h| h.on_runner(&name).1 == ["docs.github.com"]).await;
}

/// `killed_first` (HS-360) is live, read at each boot: a reload that turns it on says so, sends
/// nothing to a sandbox that runs, and the sandbox's next boot carries it; turned off, the next
/// boot does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_first_reaches_a_running_sandbox_at_its_next_boot() {
    let r = reloading(|s| s).await;
    let h = &r.h;
    h.sweep(0).await; // the broker's first read of its runner's health
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    let first = |path: &str| {
        let req = h.reqs_to("POST", path).into_iter().last().unwrap();
        serde_json::from_slice::<Value>(&req.body).unwrap().get("killed_first").cloned()
    };
    assert_eq!(first("/v1/vms"), None);
    let before = h.reqs().len();
    r.write(|s| s.replace("[clients.chatbot-a]\n", "[clients.chatbot-a]\nkilled_first = true\n"));
    let said = r.reload().await;
    assert_eq!(said.code, 0, "{said:?}");
    assert_eq!(said.out[1], "  clients.chatbot-a.killed_first: false -> true");
    let vm = h.vm_id(&name);
    assert!(h.reqs()[before..].iter().all(|q| !q.path.contains(&vm)), "nothing is sent to the running sandbox");
    assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
    assert_eq!(h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 200);
    assert_eq!(first("/start"), Some(json!(true)), "from its next boot");
    // Off again: the sandbox's create asked nothing, so its next boot is at the default level.
    r.write(|s| s.replace("killed_first = true\n", ""));
    assert_eq!(r.reload().await.out[1], "  clients.chatbot-a.killed_first: true -> false");
    assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
    assert_eq!(h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 200);
    assert_eq!(first("/start"), None);
}
