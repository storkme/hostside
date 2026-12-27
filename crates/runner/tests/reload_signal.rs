//! SIGHUP, as the runner takes it: a process that ignores it from its first line is not ended by
//! it, and the reload task acts on a HUP that came before it served. Real signals, so one test
//! of its own in this binary: a HUP to this process reaches every stream of it.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hostside_runner::config::{Config, Hashed, OffHost};
use hostside_runner::launcher::FakeLauncher;
use hostside_runner::reload::{self, Kill, Outcome, Reloader, Signaller};
use hostside_runner::runtime::Runtime;

/// The child: ignores SIGHUP as the runner's first line does (or not, with `HUP_DEFAULT`),
/// says so, and lives until its stdin ends.
#[test]
#[ignore]
fn child_that_ignores_hangup_until_its_stdin_ends() {
    if std::env::var_os("HUP_DEFAULT").is_none() {
        reload::ignore_hangup();
    }
    // Not `println!`, which the test harness captures.
    let mut out = std::io::stdout();
    out.write_all(b"ready\n").unwrap();
    out.flush().unwrap();
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("stdin is read");
}

/// A child of this binary, sent SIGHUP once it is ready: how it ended.
fn hangup_a_child(ignores: bool) -> std::process::ExitStatus {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_that_ignores_hangup_until_its_stdin_ends", "--ignored", "--nocapture", "--test-threads", "1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !ignores {
        cmd.env("HUP_DEFAULT", "1");
    }
    let mut child = cmd.spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    // The harness's `test … ... ` comes first on the same line.
    while !line.trim_end().ends_with("ready") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "the child ended before it was ready");
    }
    Kill.open(child.id()).unwrap().hangup().unwrap();
    // A signal that ends it has ended it by the time this has run its course: the stdin's end
    // is what ends one that lives.
    std::thread::sleep(Duration::from_millis(200));
    drop(child.stdin.take());
    child.wait().unwrap()
}

fn off_host(path: &Path) -> Hashed {
    let sha = std::fs::read(path).ok().map(|b| hostside_runner::config::sha256_hex(&b));
    let user = |name: &str| name.parse::<u32>().or(Ok(4242));
    let off = OffHost { user: &user, unlooked: Default::default() };
    match Config::load_and_check_off_host(path, Path::new("/opt/hostside-runner"), &off) {
        Ok((cfg, report)) => Ok((cfg, report, sha.expect("read"))),
        Err(problems) => Err((problems, sha)),
    }
}

/// The programs that run a guest, as this system's file names them.
#[cfg(target_os = "linux")]
const VMM: &str = "jailer = \"/opt/fc/jailer\"\nfirecracker = \"/opt/fc/firecracker\"\n";
#[cfg(target_os = "macos")]
const VMM: &str = "vm_helper = \"/opt/hostside-runner/hostside-vm\"\n";

fn text(dir: &Path, slots: u16) -> String {
    format!(
        "listen = {{ path = {:?}, uid = \"0\" }}\nstate_dir = {:?}\n{VMM}proxy = \"/opt/hostside-runner/hostside-proxy\"\nkernel = \"/var/lib/hostside/vmlinux\"\nimage = \"/var/lib/hostside/sandbox-base.ext4\"\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = {slots}\n[limits]\ndisks_max_bytes = 1048576\nstate_reserve_bytes = 1\n",
        dir.join("run").join("api.sock"),
        dir.join("state"),
    )
}

/// Waits for the in-force file to show `attempts`.
async fn attempts(at: &Path, n: u64) -> reload::InForce {
    let t0 = Instant::now();
    loop {
        if let Ok(f) = reload::read(at) {
            if f.attempts >= n {
                return f;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "no attempt {n} within 20 s");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn sighup_never_ends_the_runner_and_is_a_reload_once_it_serves() {
    // Ignored from the first line: the HUP ends nothing. Without it, the same child is ended
    // by it, so this shows the line is what holds.
    use std::os::unix::process::ExitStatusExt;
    let ignored = hangup_a_child(true);
    assert!(ignored.success(), "a child that ignores SIGHUP ended with {ignored:?}");
    let defaulted = hangup_a_child(false);
    assert_eq!(defaulted.signal(), Some(libc::SIGHUP), "a child that does not ignore it is ended by it");

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("run")).unwrap();
        std::fs::create_dir_all(dir.path().join("state").join("vms")).unwrap();
        std::fs::create_dir_all(dir.path().join("host")).unwrap();
        let file = dir.path().join("runner.toml");
        std::fs::write(&file, text(dir.path(), 2)).unwrap();
        let (cfg, _, sha) = off_host(&file).unwrap();
        let runtime = Runtime::new(Arc::new(cfg), Arc::new(FakeLauncher::new()));
        let at = reload::in_force_path(&runtime.cfg());
        // Caught first, as `serve`'s first line catches it; a HUP while the runner starts waits.
        let hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
        std::fs::write(&file, text(dir.path(), 3)).unwrap();
        Kill.open(std::process::id()).unwrap().hangup().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!at.exists(), "nothing is answered before the runner serves");
        let reloader = Reloader::new(runtime.clone(), file.clone(), sha, dir.path().join("host")).with_loader(off_host);
        tokio::spawn(reload::serve(reloader, hup));
        let f = attempts(&at, 1).await;
        assert_eq!(f.last.as_ref().unwrap().outcome, Outcome::Applied, "{f:?}");
        assert_eq!(runtime.cfg().slots, 3, "the HUP that came while it started was acted on");
        // Two at once: one reload or two, and the process lives.
        std::fs::write(&file, text(dir.path(), 4)).unwrap();
        Kill.open(std::process::id()).unwrap().hangup().unwrap();
        Kill.open(std::process::id()).unwrap().hangup().unwrap();
        attempts(&at, 2).await;
        let t0 = Instant::now();
        while runtime.cfg().slots != 4 {
            assert!(t0.elapsed() < Duration::from_secs(20));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // While the runner stops: refused, and still caught.
        let before = reload::read(&at).unwrap().attempts;
        runtime.stop_all(Duration::from_secs(1)).await;
        std::fs::write(&file, text(dir.path(), 2)).unwrap();
        Kill.open(std::process::id()).unwrap().hangup().unwrap();
        let f = attempts(&at, before + 1).await;
        let last = f.last.unwrap();
        assert_eq!((last.outcome, last.problems), (Outcome::Refused, vec!["the runner is stopping".to_string()]));
        assert_eq!(runtime.cfg().slots, 4);
    });
}
