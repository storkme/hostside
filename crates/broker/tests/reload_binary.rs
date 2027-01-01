//! `hostsided --reload` against the real binary (proposal 0020): a broker started as a process,
//! a HUP in its first moments and a bare one later that end nothing, and `--reload` with its
//! answer and its exit status for a file applied, one refused and one with a mistake. The broker
//! has no runner here: it serves, and its sweep says the runner is away.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hostsided")
}

fn config(dir: &Path, idle: u32, scope: &str, socket: &str) -> String {
    let uid = std::fs::metadata(dir).map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap();
    let d = dir.display();
    format!(
        "db_path = \"{d}/broker.db\"\n[runners.host1]\nsocket = \"{d}/{socket}\"\n[sweep]\ninterval_secs = 0\nidle_secs = {idle}\n[profiles.web]\nallow = [\"a.example\"]\n[clients.bot]\nlisten = {{ path = \"{d}/bot/api.sock\", uid = {uid} }}\nprofiles = [\"web\"]\n[clients.bot.scopes.repo]\nrepo = \"{scope}\"\n[clients.bot.grants.git]\nscope = \"repo\"\n"
    )
}

/// `hostsided --reload --config PATH --pid PID`: its exit status, stdout and stderr.
fn reload(path: &Path, pid: u32) -> (i32, String, String) {
    let out = Command::new(bin()).args(["--reload", "--config", path.to_str().unwrap(), "--pid", &pid.to_string()]).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code().unwrap_or(-1), text(&out.stdout), text(&out.stderr))
}

fn hup(pid: u32) {
    assert!(Command::new("kill").args(["-s", "HUP", &pid.to_string()]).status().unwrap().success());
}

fn until(what: &str, f: impl Fn() -> bool) {
    let by = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < by, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The broker's process, killed when the test ends however it ends.
struct Broker(Child);

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_binary_reloads_at_sighup_and_a_hup_never_ends_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bot")).unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config(dir.path(), 600, "secret-scope-one", "runner.sock")).unwrap();
    let log = std::fs::File::create(dir.path().join("log")).unwrap();
    let mut b = Broker(Command::new(bin()).args(["--config", path.to_str().unwrap()]).env("RUST_LOG", "info").stdin(Stdio::null()).stdout(Stdio::null()).stderr(log).spawn().unwrap());
    let pid = b.0.id();
    // A HUP while it starts: ignored from main's first line (one before that instant is the
    // signal's default, as for any process).
    std::thread::sleep(Duration::from_millis(100));
    hup(pid);
    let at = dir.path().join("in-force.json");
    until("the in-force file", || at.exists());
    assert!(b.0.try_wait().unwrap().is_none(), "a HUP during the start ended it");
    // A HUP caught before the broker served is acted on once it does: let it be.
    std::thread::sleep(Duration::from_millis(500));
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(&at).unwrap()).unwrap();
    assert_eq!(record["pid"], pid);

    // Applied.
    std::fs::write(&path, config(dir.path(), 300, "secret-scope-two", "runner.sock")).unwrap();
    let sha = hostsided::reload::sha256_hex(&std::fs::read(&path).unwrap());
    let (code, out, err) = reload(&path, pid);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let generation = record["attempts"].as_u64().unwrap() + 2;
    assert_eq!(out, format!(
        "hostsided: {} is in force (generation {generation}, sha256 {sha})\nhostsided:   sweep.idle_secs: 600 -> 300\nhostsided:   clients.bot.scopes.repo: changed\nhostsided:   clients.bot.grants.git.scope: changed\nhostsided:   the next sweep, by this file: stops 0, deletes 0, cuts the network of 0 (by the file before: 0, 0, 0)\nhostsided:   0 running, no open call cut\n",
        path.display()
    ));

    // Refused: a key that needs a restart, and the live one beside it not applied.
    std::fs::write(&path, config(dir.path(), 200, "secret-scope-two", "other.sock")).unwrap();
    let (code, out, err) = reload(&path, pid);
    assert_eq!((code, out.as_str()), (1, ""));
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err}");
    assert_eq!(lines[0], "hostsided: runners.host1.socket: changed, needs a restart (the broker's way to each runner is made at the start); a restart cuts every open call");
    assert!(lines[1].ends_with(&format!("refused, nothing changed (sweep.idle_secs: 300 -> 200 not applied either); in force: generation {generation} (sha256 {sha})")), "{err}");

    // A mistake: refused by --reload itself, the broker not asked.
    std::fs::write(&path, config(dir.path(), 200, "secret-scope-two", "runner.sock") + "bogus = 1\n").unwrap();
    let (code, _, err) = reload(&path, pid);
    assert_eq!(code, 1);
    assert!(err.lines().last().unwrap().ends_with(&format!("refused, nothing changed, the broker was not asked; in force: generation {generation} (sha256 {sha})")), "{err}");
    // Another pid than the record's (systemd's $MAINPID of a broker still starting).
    std::fs::write(&path, config(dir.path(), 300, "secret-scope-two", "runner.sock")).unwrap();
    let (code, _, err) = reload(&path, pid + 1);
    assert_eq!(code, 1);
    assert!(err.contains("is still starting") && err.contains("nothing was signalled"), "{err}");

    // A bare HUP, as `systemctl kill -s HUP` sends: a reload, never an end.
    let attempts = |at: &Path| serde_json::from_slice::<serde_json::Value>(&std::fs::read(at).unwrap()).unwrap()["attempts"].as_u64().unwrap();
    let before = attempts(&at);
    hup(pid);
    until("the bare HUP's reload", || attempts(&at) == before + 1);
    assert!(b.0.try_wait().unwrap().is_none(), "a HUP ended the broker");

    // The service's log names keys, never a value of the file that is not a plain limit.
    let logged = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(logged.contains("reload: ") && logged.contains("\"clients.bot.scopes.repo\""), "{logged}");
    assert!(logged.contains("restart_keys=[\"runners.host1.socket\"]"), "{logged}");
    for secret in ["secret-scope-one", "secret-scope-two", "a.example"] {
        assert!(!logged.contains(secret), "{secret} in the log: {logged}");
    }
    let record = std::fs::read_to_string(&at).unwrap();
    assert!(!record.contains("secret-scope"), "{record}");
}
