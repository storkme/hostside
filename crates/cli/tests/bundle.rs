//! Integration tests for `hostside export` and `hostside import` against the real broker
//! and its fake runner/agent (`crates/broker/tests/common`), with a fake `hostside-bundle`
//! helper backed by `hostside_agent::bundle_write`.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use hostside_agent::bundle_entry::{Entry, Kind};
use hostside_agent::bundle_write::Writer;
use hostside_proto::proto::ty;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IMG_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const IMG_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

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

fn hostside_cmd(sock: &Path, args: &[&str]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(bin());
    cmd.env("XDG_CONFIG_HOME", own_dirs().join("config"))
        .env("XDG_STATE_HOME", own_dirs().join("state"))
        .env("NO_COLOR", "1")
        .env_remove("HOSTSIDE_SOCK")
        .arg("--sock")
        .arg(sock)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn hs(sock: &Path, args: &[&str]) -> Out {
    let child = hostside_cmd(sock, args).spawn().expect("hostside runs");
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

async fn start_ready() -> H {
    start_ready_with(|s| s).await
}

async fn start_ready_with(tweak: impl FnOnce(String) -> String) -> H {
    let h = start_with(tweak).await;
    {
        let mut g = h.fake.lock().unwrap();
        g.arch = Some("x86_64".into());
        g.image = Some(IMG_A.into());
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;
    h
}

/// Build a real `.hsb` bundle using `hostside_agent::bundle_write::Writer`.
fn build_bundle(manifest: &Value, payload: &[u8]) -> (Vec<u8>, String, u64) {
    let mut out = Vec::new();
    let manifest_bytes = serde_json::to_vec(manifest).unwrap();
    let mut w = Writer::new(&mut out, &manifest_bytes).unwrap();
    let root_dir = Entry {
        path: b"root".to_vec(),
        kind: Kind::Dir,
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: (1_700_000_000, 0),
        xattrs: vec![],
    };
    w.append(&root_dir, &mut std::io::empty()).unwrap();
    let work_dir = Entry {
        path: b"work".to_vec(),
        kind: Kind::Dir,
        mode: 0o1777,
        uid: 0,
        gid: 0,
        mtime: (1_700_000_000, 0),
        xattrs: vec![],
    };
    w.append(&work_dir, &mut std::io::empty()).unwrap();
    let file_entry = Entry {
        path: b"work/hello.txt".to_vec(),
        kind: Kind::File { size: payload.len() as u64, data: if payload.is_empty() { vec![] } else { vec![(0, payload.len() as u64)] } },
        mode: 0o644,
        uid: 1000,
        gid: 1000,
        mtime: (1_700_000_000, 0),
        xattrs: vec![],
    };
    let mut cur = std::io::Cursor::new(payload);
    w.append(&file_entry, &mut cur).unwrap();
    let done = w.finish().unwrap();
    let hex: String = done.sha256.iter().map(|b| format!("{b:02x}")).collect();
    (out, hex, done.entries)
}

fn sample_manifest(sandbox: &str, arch: &str, base: &str, disk_mib: u64) -> Value {
    json!({
        "format": 1,
        "recorded": {
            "exported_at": "2026-12-22T21:00:00Z",
            "sandbox": sandbox,
            "hostside": "0.4.0",
            "arch": arch,
            "base": base,
            "disk_mib": disk_mib,
            "contents": "no-caches",
            "bundle_disk": false,
            "left_out": [{"path": "/work/.cargo/registry", "bytes": 4096}],
            "used": {"profiles": ["deps-npm"], "allow": [], "grants": ["gh.read"]}
        },
        "labels": {"why": "before the trip"}
    })
}

fn arg_value(argv: &[String], flag: &str) -> Option<String> {
    argv.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// Wait until any VM in `fake` has a running `/usr/local/bin/hostside-bundle` command whose
/// subcommand matches `sub`, returning `(vm_id, cmd_id, argv, uid)`.
async fn wait_bundle_cmd(fake: FakeRef, sub: &str) -> (String, String, Vec<String>, u32) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        {
            let g = fake.lock().unwrap();
            for (vm_id, vm) in &g.vms {
                for (cid, cmd) in &vm.ws.cmds {
                    if cmd.running()
                        && cmd.argv.first().map(String::as_str) == Some("/usr/local/bin/hostside-bundle")
                        && cmd.argv.get(1).map(String::as_str) == Some(sub)
                    {
                        return (vm_id.clone(), cid.clone(), cmd.argv.clone(), cmd.uid);
                    }
                }
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for hostside-bundle {sub}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn finish_cmd(fake: &FakeRef, vm_id: &str, cid: &str, stdout: Option<&str>, stderr: Option<&str>, exit: i64) {
    let mut g = fake.lock().unwrap();
    if let Some(cmd) = g.vms.get_mut(vm_id).and_then(|v| v.ws.cmds.get_mut(cid)) {
        if let Some(s) = stdout {
            cmd.log.push((ty::STDOUT, s.as_bytes().to_vec()));
            cmd.bytes += s.len() as u64;
        }
        if let Some(s) = stderr {
            cmd.log.push((ty::STDERR, s.as_bytes().to_vec()));
            cmd.bytes += s.len() as u64;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        cmd.exit = Some(json!({"exit_code": exit, "code": exit, "ended_ms": now}));
        cmd.wake.1.notify_all();
    }
}

async fn make_stopped_kept(h: &H, sock: &Path, extra: &[&str]) -> String {
    let mut args = vec!["new", "--keep", "--profile", "deps-npm"];
    args.extend_from_slice(extra);
    let o = hs(sock, &args).await;
    assert_eq!(o.code, 0, "{o:?}");
    let name = o.stdout.trim().to_string();
    let stop = hs(sock, &["stop", &name]).await;
    assert_eq!(stop.code, 0, "{stop:?}");
    let _ = h;
    name
}

/// Start a tiny fake HTTP-over-Unix-socket server that answers `/v1/status` without `arch`/`base`,
/// simulating a broker older than 0.4.0.
async fn start_old_broker(dir: &Path) -> PathBuf {
    let sock = dir.join("old-broker.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = r#"{"version":"0.3.0","client":"assistant","profiles":[],"usage":{},"caps":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    sock
}

// ------------------------------------------------------------------ export refusals

fn ctrl_c(child: &tokio::process::Child) {
    let pid = rustix::process::Pid::from_raw(child.id().unwrap() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_refuses_preconditions_before_starting_anything() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let kept = make_stopped_kept(&h, &sock, &[]).await;
    let reqs_before = h.reqs().len();

    // 1. Existing FILE without --force.
    let existing = h.dir.join("exists.hsb");
    std::fs::write(&existing, b"old").unwrap();
    let o = hs(&sock, &["export", &kept, existing.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("already exists") && o.stderr.contains("--force"), "{o:?}");
    assert_eq!(h.reqs().len(), reqs_before, "broker was not even called");
    assert_eq!(std::fs::read(&existing).unwrap(), b"old");

    // 2. Unwritable parent directory.
    let ro_dir = h.dir.join("ro-dir");
    std::fs::create_dir(&ro_dir).unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let ro_out = ro_dir.join("out.hsb");
    let o = hs(&sock, &["export", &kept, ro_out.to_str().unwrap()]).await;
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("not writable"), "{o:?}");
    assert_eq!(h.reqs().len(), reqs_before, "nothing resumed");

    // 3. Broker older than 0.4.0 (status has no arch/base).
    let old_sock = start_old_broker(&h.dir).await;
    let out_file = h.dir.join("old.hsb");
    let o = hs(&old_sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("0.4.0") && o.stderr.contains("arch"), "{o:?}");

    // 4. Broker status has null arch or null base.
    {
        let mut g = h.fake.lock().unwrap();
        g.arch = None;
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("arch") && o.stderr.contains("null"), "{o:?}");
    {
        let mut g = h.fake.lock().unwrap();
        g.arch = Some("x86_64".into());
        g.image = None;
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("base") && o.stderr.contains("null"), "{o:?}");
    {
        let mut g = h.fake.lock().unwrap();
        g.image = Some(IMG_A.into());
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;

    // 5. Running kept sandbox -> "stop it first".
    assert_eq!(hs(&sock, &["resume", &kept]).await.code, 0);
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("running") && o.stderr.contains("stop it first"), "{o:?}");
    assert_eq!(hs(&sock, &["stop", &kept]).await.code, 0);

    // 6. Not kept sandbox (throwaway, running or stopped).
    let o = hs(&sock, &["new", "--no-keep"]).await;
    assert_eq!(o.code, 0, "{o:?}");
    let throwaway = o.stdout.trim().to_string();
    let o = hs(&sock, &["export", &throwaway, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("not a kept sandbox"), "{o:?}");
    assert_eq!(hs(&sock, &["rm", &throwaway]).await.code, 0);

    // 7. Protected sandbox.
    assert_eq!(hs(&sock, &["protect", &kept]).await.code, 0);
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("protected"), "{o:?}");
    assert_eq!(hs(&sock, &["unprotect", &kept]).await.code, 0);

    // 8. Held sandbox.
    h.sql_exec("UPDATE sandboxes SET held = 1 WHERE name = ?1", [&kept]);
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("held"), "{o:?}");
    h.sql_exec("UPDATE sandboxes SET held = 0 WHERE name = ?1", [&kept]);

    // 9. Sandbox with null `base`: exact message and no resume.
    h.sql_exec("UPDATE sandboxes SET base = NULL WHERE name = ?1", [&kept]);
    let starts_before = h.reqs_to("POST", "/start").len();
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(
        o.stderr.contains("it has not run since the host was upgraded; run it once, stop it, and export again"),
        "{o:?}"
    );
    assert_eq!(h.reqs_to("POST", "/start").len(), starts_before, "must not resume when base is null");
    assert!(!out_file.exists() && !h.dir.join("old.hsb.part").exists());
}

// ------------------------------------------------------------------ good export & --json

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn good_export_human_and_json_and_part_handling() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let kept = make_stopped_kept(&h, &sock, &[]).await;

    // Change the host's current image to IMG_B while the sandbox's last-used base stays IMG_A:
    // export MUST record IMG_A (from before resume), NOT IMG_B (from the export's resume)!
    {
        let mut g = h.fake.lock().unwrap();
        g.image = Some(IMG_B.into());
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;

    let out_file = h.dir.join("dev.hsb");
    let part_file = h.dir.join("dev.hsb.part");

    // A symlink at FILE.part is NOT ours and must be refused before resuming.
    let victim = h.dir.join("victim.txt");
    std::fs::write(&victim, b"safe").unwrap();
    symlink(&victim, &part_file).unwrap();
    let starts_before = h.reqs_to("POST", "/start").len();
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("partial file"), "{o:?}");
    assert_eq!(h.reqs_to("POST", "/start").len(), starts_before);
    assert_eq!(std::fs::read(&victim).unwrap(), b"safe");
    std::fs::remove_file(&part_file).unwrap();

    // An old 0600 regular FILE.part owned by us IS replaced cleanly.
    std::fs::write(&part_file, b"stale partial").unwrap();
    std::fs::set_permissions(&part_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let fake = h.fake.clone();
    let host_sock_path = h.dir.join("helper-pack.sock");
    let client_kept_half_open = Arc::new(AtomicBool::new(false));
    let half_open_flag = client_kept_half_open.clone();
    let fake_task = tokio::spawn(async move {
        let (vm_id, cid, argv, uid) = wait_bundle_cmd(fake.clone(), "pack").await;
        assert_eq!(uid, 0, "helper must run as root");
        assert!(argv.contains(&"--with-caches".to_string()), "{argv:?}");
        assert!(argv.windows(2).any(|w| w == ["--exclude", "/work/tmp"]), "{argv:?}");
        let guest_sock = arg_value(&argv, "--socket").expect("--socket");
        assert!(guest_sock.starts_with("/run/bundle-") && guest_sock.ends_with("/s"), "{guest_sock}");
        let manifest_str = arg_value(&argv, "--manifest").expect("--manifest");
        let mut manifest: Value = serde_json::from_str(&manifest_str).unwrap();
        assert_eq!(manifest["recorded"]["base"], json!(IMG_A), "must record pre-resume base");
        assert_eq!(manifest["recorded"]["contents"], json!("with-caches"));
        assert_eq!(manifest["labels"]["why"], json!("trip"));
        manifest["recorded"]["bundle_disk"] = json!(false);
        manifest["recorded"]["left_out"] = json!([{"path": "/work/tmp", "bytes": 2048}]);

        // Delay socket binding slightly to exercise the CLI's socket retry loop.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = std::fs::remove_file(&host_sock_path);
        let listener = UnixListener::bind(&host_sock_path).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock_path.clone());

        let (bundle, sha, entries) = build_bundle(&manifest, b"hello portable workspace\n");
        let bundle_len = bundle.len() as u64;
        let fake2 = fake.clone();
        let vm2 = vm_id.clone();
        let cid2 = cid.clone();
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&bundle).unwrap();
            s.flush().unwrap();
            // Verify CLI has NOT closed its half before the guest ends its half.
            s.set_nonblocking(true).unwrap();
            let mut probe = [0u8; 1];
            match s.read(&mut probe) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    half_open_flag.store(true, Ordering::SeqCst);
                }
                other => panic!("CLI closed its half early: {other:?}"),
            }
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let line = json!({
                "bytes": bundle_len,
                "sha256": sha,
                "entries": entries,
                "unpacked_bytes": 1024,
                "sockets": 1,
                "changed": 0,
                "left_out": [{"path": "/work/tmp", "bytes": 2048}],
                "largest": [{"path": "/work/sandbox", "bytes": 700}]
            });
            finish_cmd(&fake2, &vm2, &cid2, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });

    let o = hs(
        &sock,
        &[
            "export",
            &kept,
            out_file.to_str().unwrap(),
            "--with-caches",
            "--exclude",
            "/work/tmp",
            "--label",
            "why=trip",
        ],
    )
    .await;
    assert_eq!(o.code, 0, "{o:?}");
    fake_task.await.unwrap();
    assert!(client_kept_half_open.load(Ordering::SeqCst));
    assert!(o.stdout.contains(&kept) && o.stdout.contains("largest: /work/sandbox") && o.stdout.contains("keep it private"), "{o:?}");
    assert!(out_file.exists() && !part_file.exists());
    assert_eq!(std::fs::symlink_metadata(&out_file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(h.status_of(&kept), "stopped", "sandbox stopped again after export");
    // Ensure no command had timeout_ms or shell.
    let execs = h.frames_to("exec");
    assert!(execs.iter().all(|e| e.body["argv"][0] != "sh" && e.body["argv"][0] != "bash"));

    // Now test --force + --json shape.
    let fake = h.fake.clone();
    let host_sock2 = h.dir.join("helper-pack-json.sock");
    let fake_task2 = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let manifest: Value = serde_json::from_str(&arg_value(&argv, "--manifest").unwrap()).unwrap();
        let _ = std::fs::remove_file(&host_sock2);
        let listener = UnixListener::bind(&host_sock2).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock2.clone());
        let (bundle, sha, entries) = build_bundle(&manifest, b"second export");
        let len = bundle.len() as u64;
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&bundle).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let line = json!({
                "bytes": len, "sha256": sha, "entries": entries, "unpacked_bytes": 512,
                "sockets": 0, "changed": 0, "left_out": [], "largest": []
            });
            finish_cmd(&fake, &vm_id, &cid, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap(), "--force", "--json"]).await;
    fake_task2.await.unwrap();
    assert_eq!(o.code, 0, "{o:?}");
    let v: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(v["sandbox"], json!(kept));
    assert!(v["bytes"].as_u64().unwrap() > 0);
    assert_eq!(v["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(v["manifest"]["format"], json!(1));
    assert_eq!(h.status_of(&kept), "stopped");
}

// ------------------------------------------------------------------ export failures: cut stream, wrong hash, max-size, helper fails, missing helper

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_cut_stream_wrong_hash_max_size_and_helper_failures() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let kept = make_stopped_kept(&h, &sock, &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);

    // 1. Cut stream (helper says 500 bytes, stream only delivers 100).
    let out_file = h.dir.join("cut.hsb");
    std::fs::write(&out_file, b"original-untouched").unwrap();
    let fake = h.fake.clone();
    let sock_host = h.dir.join("cut.sock");
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&sock_host).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, sock_host);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let partial = vec![b'a'; 100];
            s.write_all(&partial).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let sha: String = Sha256::digest(&partial).iter().map(|b| format!("{b:02x}")).collect();
            let line = json!({
                "bytes": 500, "sha256": sha, "entries": 1, "unpacked_bytes": 100,
                "sockets": 0, "changed": 0, "left_out": [], "largest": []
            });
            finish_cmd(&fake, &vm_id, &cid, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap(), "--force"]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("100") && o.stderr.contains("500"), "{o:?}");
    assert_eq!(std::fs::read(&out_file).unwrap(), b"original-untouched", "existing file untouched on failure");
    assert!(!h.dir.join("cut.hsb.part").exists(), "no FILE.part left");
    assert_eq!(h.status_of(&kept), "stopped", "sandbox stopped again");

    // 2. Wrong SHA-256 hash.
    let hash_file = h.dir.join("badhash.hsb");
    let fake = h.fake.clone();
    let sock_host = h.dir.join("hash.sock");
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&sock_host).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, sock_host);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"0123456789").unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let line = json!({
                "bytes": 10, "sha256": "0".repeat(64), "entries": 1, "unpacked_bytes": 10,
                "sockets": 0, "changed": 0, "left_out": [], "largest": []
            });
            finish_cmd(&fake, &vm_id, &cid, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["export", &kept, hash_file.to_str().unwrap()]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("SHA-256 mismatch"), "{o:?}");
    assert!(!hash_file.exists() && !h.dir.join("badhash.hsb.part").exists());
    assert_eq!(h.status_of(&kept), "stopped");

    // 3. Exceeds --max-size -> stops and names --max-size.
    let big_file = h.dir.join("big.hsb");
    let fake = h.fake.clone();
    let sock_host = h.dir.join("big.sock");
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&sock_host).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, sock_host);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(&vec![b'z'; 4096]);
            let _ = s.shutdown(std::net::Shutdown::Write);
            // The fake drops what it has not forwarded when the command ends; a guest does not.
            std::thread::sleep(Duration::from_millis(300));
            finish_cmd(&fake, &vm_id, &cid, None, Some("broken pipe\n"), 1);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["export", &kept, big_file.to_str().unwrap(), "--max-size", "100"]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("--max-size"), "{o:?}");
    assert!(!big_file.exists() && !h.dir.join("big.hsb.part").exists());
    assert_eq!(h.status_of(&kept), "stopped");

    // 4. Helper fails immediately before binding socket -> ends socket wait promptly with stderr.
    h.fake.lock().unwrap().programs.insert(
        "/usr/local/bin/hostside-bundle".into(),
        Program::Instant { stderr: vec![b"excluded path /work/nope does not exist\n".to_vec()], stdout: vec![], exit: 1 },
    );
    let fail_file = h.dir.join("fail.hsb");
    let t0 = Instant::now();
    let o = hs(&sock, &["export", &kept, fail_file.to_str().unwrap(), "--exclude", "/work/nope"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(t0.elapsed() < Duration::from_secs(5), "ended promptly on early helper exit: {:?}", t0.elapsed());
    assert!(o.stderr.contains("excluded path /work/nope does not exist"), "{o:?}");
    assert!(!fail_file.exists() && !h.dir.join("fail.hsb.part").exists());
    assert_eq!(h.status_of(&kept), "stopped");

    // 5. Missing helper (exit 127 + ENOENT) -> says image lacks hostside-bundle (0.4.0).
    h.fake.lock().unwrap().programs.insert(
        "/usr/local/bin/hostside-bundle".into(),
        Program::Instant {
            stderr: vec![format!("hostside-agent: exec /usr/local/bin/hostside-bundle: {}\n", libc::ENOENT).into_bytes()],
            stdout: vec![],
            exit: 127,
        },
    );
    let o = hs(&sock, &["export", &kept, fail_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("/usr/local/bin/hostside-bundle") && o.stderr.contains("0.4.0"), "{o:?}");
    assert_eq!(h.status_of(&kept), "stopped");
}

// ------------------------------------------------------------------ import refusals & manifest checks

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_refuses_bad_manifest_arch_base_and_old_broker() {
    let h = start_ready().await;
    let sock = h.sock("assistant");

    // 1. Not a valid gzip/tar bundle.
    let bad = h.dir.join("bad.hsb");
    std::fs::write(&bad, b"not a gzip").unwrap();
    let o = hs(&sock, &["import", bad.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("bundle header"), "{o:?}");

    // 2. Unsupported format version.
    let mut m_fmt = sample_manifest("sw-old-1", "x86_64", IMG_A, 2048);
    m_fmt["format"] = json!(2);
    let (bytes, _, _) = build_bundle(&m_fmt, b"hi");
    let fmt_file = h.dir.join("fmt2.hsb");
    std::fs::write(&fmt_file, &bytes).unwrap();
    let o = hs(&sock, &["import", fmt_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("format 2"), "{o:?}");

    // 3. Wrong arch (no override).
    let m_arm = sample_manifest("sw-old-1", "aarch64", IMG_A, 2048);
    let (bytes, _, _) = build_bundle(&m_arm, b"hi");
    let arm_file = h.dir.join("arm.hsb");
    std::fs::write(&arm_file, &bytes).unwrap();
    let o = hs(&sock, &["import", arm_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("architecture mismatch") && o.stderr.contains("aarch64") && o.stderr.contains("x86_64"), "{o:?}");
    // What to do instead, whole: without the switch, `up` would send the branch without the work.
    assert!(o.stderr.contains("git fetch sw-old-1 --uncommitted\n    git switch hostside/sw-old-1\n") && o.stderr.contains(" up\n"), "{o:?}");
    // The name is the file's word: one that a shell would read as more is not put into a command.
    let (bytes, _, _) = build_bundle(&sample_manifest("x;id", "aarch64", IMG_A, 2048), b"hi");
    std::fs::write(&arm_file, &bytes).unwrap();
    let o = hs(&sock, &["import", arm_file.to_str().unwrap()]).await;
    assert!(o.stderr.contains("git fetch BOX --uncommitted") && !o.stderr.contains(";id"), "{o:?}");

    // A copy that stopped half way.
    std::fs::write(&arm_file, &bytes[..40]).unwrap();
    let o = hs(&sock, &["import", arm_file.to_str().unwrap()]).await;
    assert!(o.code == 1 && o.stderr.contains("an incomplete export file") && !o.stderr.contains("deflate"), "{o:?}");

    // 4. Broker older than 0.4.0 (no arch/base in status).
    let m_ok = sample_manifest("sw-old-1", "x86_64", IMG_A, 2048);
    let (bytes, _, _) = build_bundle(&m_ok, b"hi");
    let ok_file = h.dir.join("ok.hsb");
    std::fs::write(&ok_file, &bytes).unwrap();
    let old_sock = start_old_broker(&h.dir).await;
    let o = hs(&old_sock, &["import", ok_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("0.4.0"), "{o:?}");

    // 5. Broker status has null base.
    {
        h.fake.lock().unwrap().image = None;
    }
    hostsided::sweep::run(&h.app, hostsided::now()).await;
    let o = hs(&sock, &["import", ok_file.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("base") && o.stderr.contains("null"), "{o:?}");
}

// ------------------------------------------------------------------ good import, escaping, another base image, --json

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn good_import_round_trip_escaping_another_base_and_json() {
    let h = start_ready().await;
    let sock = h.sock("assistant");

    // Include hostile ANSI/bidi characters in old sandbox name & label, plus bundle_disk = true
    // and missing grants/profiles, to verify display escaping and advisory lines.
    let hostile_name = "sw-old-\x1b[31m\u{202e}4";
    let mut manifest = sample_manifest(hostile_name, "x86_64", IMG_B, 1024);
    manifest["recorded"]["os"] = json!("ubuntu \x1b[1m22.04");
    manifest["recorded"]["bundle_disk"] = json!(true);
    manifest["labels"] = json!({"note": "hi\x1b[0m\nthere"});
    let (bundle, _, _) = build_bundle(&manifest, b"imported workspace content");
    let bundle_path = h.dir.join("in.hsb");
    std::fs::write(&bundle_path, &bundle).unwrap();
    let expected_len = bundle.len();

    {
        let mut g = h.fake.lock().unwrap();
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
        g.programs.insert(
            "cat".into(),
            Program::Instant {
                stderr: vec![],
                stdout: vec![json!({"sandbox": hostile_name, "exported_at": "2026-12-22T21:00:00Z"}).to_string().into_bytes()],
                exit: 0,
            },
        );
        g.programs.insert(
            "mountpoint".into(),
            Program::Instant { stderr: vec![], stdout: vec![], exit: 1 },
        );
    }

    let fake = h.fake.clone();
    let host_sock = h.dir.join("unpack.sock");
    let expected_bundle = bundle.clone();
    let kept_open_during_sync = Arc::new(AtomicBool::new(false));
    let kept_open_flag = kept_open_during_sync.clone();
    let helper_task = tokio::spawn(async move {
        let (vm_id, cid, argv, uid) = wait_bundle_cmd(fake.clone(), "unpack").await;
        assert_eq!(uid, 0, "unpack helper must run as root");
        assert_eq!(arg_value(&argv, "--into").as_deref(), Some("/work/.sb/import"));
        assert_eq!(arg_value(&argv, "--size").as_deref(), Some(expected_len.to_string().as_str()));
        let guest_sock = arg_value(&argv, "--socket").expect("--socket");
        assert!(guest_sock.starts_with("/run/bundle-") && guest_sock.ends_with("/s"));
        let listener = UnixListener::bind(&host_sock).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock);

        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; expected_len];
            s.read_exact(&mut got).unwrap();
            assert_eq!(got, expected_bundle, "CLI sent exact bundle bytes");
            // Simulate a slow sync: verify the CLI keeps its write half open until helper exits!
            std::thread::sleep(Duration::from_millis(120));
            s.set_nonblocking(true).unwrap();
            let mut probe = [0u8; 1];
            match s.read(&mut probe) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    kept_open_flag.store(true, Ordering::SeqCst);
                }
                other => panic!("CLI closed its write half before helper ended: {other:?}"),
            }
            let line = json!({"entries": 3, "unpacked_bytes": 2048, "os": "ubuntu 24.04"});
            finish_cmd(&fake, &vm_id, &cid, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });

    // Import from another base image (IMG_B -> host IMG_A), --profile docs, --disk 2G, --keep 2d.
    let o = hs(
        &sock,
        &[
            "import",
            bundle_path.to_str().unwrap(),
            "--profile",
            "docs",
            "--disk",
            "2G",
            "--keep",
            "2d",
        ],
    )
    .await;
    helper_task.await.unwrap();
    assert_eq!(o.code, 0, "{o:?}");
    assert!(kept_open_during_sync.load(Ordering::SeqCst));

    // Another base image and another release are each said once, and stop nothing.
    assert_eq!(o.stderr.matches("base image").count(), 1, "{o:?}");
    assert!(o.stderr.contains(&IMG_B[..12]) && o.stderr.contains(&IMG_A[..12]), "{o:?}");
    assert!(o.stderr.contains("the bundle comes from ubuntu \\x1B[1m22.04 and this host's sandboxes run ubuntu 24.04"), "{o:?}");
    assert!(!o.stderr.contains('\x1b'), "{o:?}");

    // Escaped output, no raw ESC or bidi override.
    assert!(!o.stdout.contains('\x1b') && !o.stdout.contains('\u{202e}'), "escaped: {o:?}");
    assert!(o.stdout.contains("sw-old-\\x1B[31m\\u{202e}4"), "{o:?}");
    assert!(o.stdout.contains("labels: note=hi\\x1B[0m\\nthere"), "{o:?}");
    assert!(o.stdout.contains("exported 2026-12-22, hostside 0.4.0, x86_64"), "{o:?}");
    assert!(o.stdout.contains("it was used with the grant gh.read, which this sandbox does not have"), "{o:?}");
    assert!(o.stdout.contains("it was used with the profile deps-npm, which this sandbox does not have"), "{o:?}");
    assert!(o.stdout.contains("mounted at /opt/bundle, and this host has none"), "{o:?}");
    assert!(o.stdout.contains("stopped; start it with: hostside resume assistant-"), "{o:?}");

    // Verify sandbox is stopped, kept, task=import, disk=2048, and NO `own` was sent on create/start.
    let name = o.stdout.split(':').next().unwrap().trim().to_string();
    assert_eq!(h.status_of(&name), "stopped");
    let show = hs(&sock, &["--json", "show", &name]).await;
    let sv: Value = serde_json::from_str(&show.stdout).unwrap();
    assert_eq!(sv["task"], json!("import"));
    assert_eq!(sv["persistent"], json!(true));
    assert_eq!(sv["disk_mib"], json!(2048));
    assert_eq!(sv["snapshot_expiry_ms"], json!(172_800_000));
    for r in h.reqs() {
        if r.method == "POST" && (r.path == "/v1/vms" || r.path.ends_with("/start")) {
            let j = r.json();
            assert!(j.get("own").is_none() || j["own"].is_null(), "import must send no own: {j}");
        }
    }
    // Verify `cat /work/.sb/imported` ran as root (uid 0).
    let cat_exec = h.frames_to("exec").into_iter().find(|e| e.body["argv"][0] == "cat").expect("cat ran");
    assert_eq!(cat_exec.body["uid"], json!(0));
    assert_eq!(cat_exec.body["argv"], json!(["cat", "/work/.sb/imported"]));

    // Also test --json shape on import.
    assert_eq!(hs(&sock, &["rm", &name]).await.code, 0);
    let fake = h.fake.clone();
    let host_sock2 = h.dir.join("unpack2.sock");
    let helper_task2 = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "unpack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&host_sock2).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock2);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; expected_len];
            s.read_exact(&mut got).unwrap();
            finish_cmd(&fake, &vm_id, &cid, Some("{\"entries\":3,\"unpacked_bytes\":2048}\n"), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap(), "--json"]).await;
    helper_task2.await.unwrap();
    assert_eq!(o.code, 0, "{o:?}");
    // The helper named no release: nothing is said of one.
    assert!(o.stderr.contains("base image") && !o.stderr.contains("the bundle comes from"), "{o:?}");
    let jv: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(jv["sandbox"]["task"], json!("import"));
    assert_eq!(jv["sandbox"]["status"], json!("stopped"));
    assert_eq!(jv["entries"], json!(3));
    assert_eq!(jv["unpacked_bytes"], json!(2048));
    assert_eq!(jv["missing_grants"], json!(["gh.read"]));
    assert_eq!(jv["missing_bundle_disk"], json!(true));
    assert_eq!(jv["manifest"]["format"], json!(1));
}

// ------------------------------------------------------------------ import failures: helper fails, bad marker, failed delete, file size changed

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_helper_failure_marker_mismatch_and_failed_delete() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let manifest = sample_manifest("sw-src-1", "x86_64", IMG_A, 1024);
    let (bundle, _, _) = build_bundle(&manifest, b"payload");
    let bundle_path = h.dir.join("imp.hsb");
    std::fs::write(&bundle_path, &bundle).unwrap();

    // 1. Helper fails with stderr -> deletes created sandbox and says so.
    h.fake.lock().unwrap().programs.insert(
        "/usr/local/bin/hostside-bundle".into(),
        Program::Instant { stderr: vec![b"hostile path work/.sb/x refused\n".to_vec()], stdout: vec![], exit: 1 },
    );
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("hostile path work/.sb/x refused"), "{o:?}");
    assert!(o.stderr.contains("deleted assistant-"), "{o:?}");
    assert!(hs(&sock, &["ls", "-q"]).await.stdout.trim().is_empty());

    // 2. Helper fails AND delete fails -> names the sandbox that could not be deleted!
    h.fake.lock().unwrap().fail_on = Some(("DELETE /v1/vms/".into(), 500, json!({"code": "internal", "message": "disk busy"})));
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap()]).await;
    assert_eq!(o.code, 1, "{o:?}");
    assert!(
        o.stderr.contains("could not delete assistant-") && o.stderr.contains("hostside rm assistant-"),
        "{o:?}"
    );
    let leftover = hs(&sock, &["ls", "-q"]).await.stdout.trim().to_string();
    assert!(leftover.starts_with("assistant-"), "{leftover:?}");
    assert_eq!(hs(&sock, &["rm", &leftover]).await.code, 0);

    // 3. `/work/.sb/imported` mismatch -> deletes created sandbox.
    {
        let mut g = h.fake.lock().unwrap();
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
        g.programs.insert(
            "cat".into(),
            Program::Instant {
                stderr: vec![],
                stdout: vec![json!({"sandbox": "wrong-box", "exported_at": "2026-12-22T21:00:00Z"}).to_string().into_bytes()],
                exit: 0,
            },
        );
    }
    let fake = h.fake.clone();
    let host_sock = h.dir.join("unpack-mismatch.sock");
    let blen = bundle.len();
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "unpack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&host_sock).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; blen];
            s.read_exact(&mut got).unwrap();
            finish_cmd(&fake, &vm_id, &cid, Some("{\"entries\":1,\"unpacked_bytes\":10}\n"), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap()]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("does not match") && o.stderr.contains("deleted assistant-"), "{o:?}");
    assert!(hs(&sock, &["ls", "-q"]).await.stdout.trim().is_empty());

    // 4. File size changes while importing (grows between manifest read and stream send).
    let fake = h.fake.clone();
    let host_sock = h.dir.join("unpack-grow.sock");
    let grow_path = bundle_path.clone();
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "unpack").await;
        // Append extra bytes to the bundle file before binding the socket.
        let mut f = std::fs::OpenOptions::new().append(true).open(&grow_path).unwrap();
        f.write_all(b"EXTRA").unwrap();
        drop(f);
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&host_sock).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock);
        tokio::task::spawn_blocking(move || {
            // Until the client has found the change and hung up: a helper that ends before that is
            // what the client would report.
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let _ = s.read_to_end(&mut Vec::new());
            finish_cmd(&fake, &vm_id, &cid, None, Some("aborted\n"), 1);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap()]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.contains("file size changed") && o.stderr.contains("deleted assistant-"), "{o:?}");
    assert!(hs(&sock, &["ls", "-q"]).await.stdout.trim().is_empty());
}

// ------------------------------------------------------------------ Ctrl-C on export and import

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_cleans_up_on_export_and_import() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let kept = make_stopped_kept(&h, &sock, &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);

    // 1. Ctrl-C during export: removes FILE.part, stops sandbox, exits 130.
    let exp_file = h.dir.join("ctrlc.hsb");
    let exp_part = h.dir.join("ctrlc.hsb.part");
    let child = hostside_cmd(&sock, &["export", &kept, exp_file.to_str().unwrap()]).spawn().unwrap();
    let fake = h.fake.clone();
    let _ = wait_bundle_cmd(fake.clone(), "pack").await;
    assert!(exp_part.exists(), "FILE.part exists while running");
    ctrl_c(&child);
    let o = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.unwrap().unwrap();
    assert_eq!(o.status.code(), Some(130), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!exp_file.exists() && !exp_part.exists(), "partial file cleaned up");
    assert_eq!(h.status_of(&kept), "stopped", "sandbox stopped on Ctrl-C");

    // 2. Ctrl-C during import after create: deletes the new sandbox and says so, exits 130.
    let manifest = sample_manifest("sw-src-1", "x86_64", IMG_A, 1024);
    let (bundle, _, _) = build_bundle(&manifest, b"data");
    let imp_file = h.dir.join("ctrlc-in.hsb");
    std::fs::write(&imp_file, &bundle).unwrap();
    let child = hostside_cmd(&sock, &["import", imp_file.to_str().unwrap()]).spawn().unwrap();
    let _ = wait_bundle_cmd(fake.clone(), "unpack").await;
    ctrl_c(&child);
    let o = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.unwrap().unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(130), "{stderr}");
    assert!(stderr.contains("deleted assistant-"), "{stderr}");
    let names = hs(&sock, &["ls", "-q"]).await.stdout;
    assert_eq!(names.trim(), kept, "only the original sandbox remains: {names:?}");

    // 3. Ctrl-C while the broker is still booting it: the answer is waited for, and undone.
    fake.lock().unwrap().boot_ms = 1500;
    for args in [["export", &kept, exp_file.to_str().unwrap()].as_slice(), ["import", imp_file.to_str().unwrap()].as_slice()] {
        let calls = fake.lock().unwrap().requests.len();
        let child = hostside_cmd(&sock, args).spawn().unwrap();
        while !fake.lock().unwrap().requests[calls..].iter().any(|r| r.method == "POST") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ctrl_c(&child);
        let o = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.unwrap().unwrap();
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(130), "{stderr}");
        assert!(stderr.contains("to undo it"), "{stderr}");
        assert!(!exp_file.exists() && !exp_part.exists(), "{stderr}");
        assert_eq!(h.status_of(&kept), "stopped", "{stderr}");
        assert_eq!(hs(&sock, &["ls", "-q"]).await.stdout.trim(), kept, "{stderr}");
    }
}

// ------------------------------------------------------------------ extend asked and refused

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extend_asked_when_under_five_minutes_and_refusal_is_named() {
    // Configure timeout_max_ms = 120s (< 5 minutes) so when the sandbox starts with 2m,
    // remaining time is immediately under 5 minutes and lifetime_left == 0, causing
    // POST .../extend (10m) and fallback POST .../extend (1m) to both be refused!
    let h = start_ready_with(|s| {
        s.replace("timeout_max_ms = 2700000\nextend_max_ms = 600000", "timeout_max_ms = 120000\nextend_max_ms = 600000")
    })
    .await;
    let sock = h.sock("assistant");
    let kept = make_stopped_kept(&h, &sock, &["--timeout", "2m"]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);

    let out_file = h.dir.join("ext.hsb");
    let fake = h.fake.clone();
    let sock_host = h.dir.join("ext.sock");
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&sock_host).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, sock_host);
        tokio::task::spawn_blocking(move || {
            let (s, _) = listener.accept().unwrap();
            // Give the extender task a moment to ask 10m and fallback 1m and see the refusal.
            std::thread::sleep(Duration::from_millis(250));
            // Simulate session ending / stream breaking with helper failing.
            let _ = s.shutdown(std::net::Shutdown::Both);
            finish_cmd(&fake, &vm_id, &cid, None, Some("session ended\n"), 1);
        })
        .await
        .unwrap();
    });

    let o = hs(&sock, &["export", &kept, out_file.to_str().unwrap()]).await;
    t.await.unwrap();
    assert_eq!(o.code, 1, "{o:?}");
    assert!(
        o.stderr.contains("extend limit") && o.stderr.contains("broker_quota"),
        "failure must name the extend limit: {o:?}"
    );
    assert!(!out_file.exists() && !h.dir.join("ext.hsb.part").exists());
    assert_eq!(h.status_of(&kept), "stopped");

    // Verify the broker audit recorded both refused extend attempts (10m and 1m fallback).
    let extend_rows: i64 = h.sql("SELECT COUNT(*) FROM audit WHERE kind = 'extend'");
    assert_eq!(extend_rows, 2, "both 10m and 1m extends were asked and refused");

    // Now test the fallback: when 10m is refused (runner max_lifetime_secs = 200s, sandbox has 120s),
    // 1m succeeds!
    let h2 = start_ready_with(|s| {
        s.replace("timeout_max_ms = 2700000\nextend_max_ms = 600000", "timeout_max_ms = 900000\nextend_max_ms = 600000")
    })
    .await;
    {
        let mut g = h2.fake.lock().unwrap();
        g.limits.max_lifetime_secs = 200;
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    }
    let sock2 = h2.sock("assistant");
    let kept2 = make_stopped_kept(&h2, &sock2, &["--timeout", "2m"]).await;
    let out2 = h2.dir.join("ext-ok.hsb");
    let fake2 = h2.fake.clone();
    let sock_host2 = h2.dir.join("ext-ok.sock");
    let t2 = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake2.clone(), "pack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let manifest: Value = serde_json::from_str(&arg_value(&argv, "--manifest").unwrap()).unwrap();
        let listener = UnixListener::bind(&sock_host2).unwrap();
        fake2.lock().unwrap().unix_targets.insert(guest_sock, sock_host2);
        let (bundle, sha, entries) = build_bundle(&manifest, b"extended ok");
        let len = bundle.len() as u64;
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(250));
            s.write_all(&bundle).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let line = json!({
                "bytes": len, "sha256": sha, "entries": entries, "unpacked_bytes": 11,
                "sockets": 0, "changed": 0, "left_out": [], "largest": []
            });
            finish_cmd(&fake2, &vm_id, &cid, Some(&format!("{line}\n")), None, 0);
        })
        .await
        .unwrap();
    });
    let o2 = hs(&sock2, &["export", &kept2, out2.to_str().unwrap()]).await;
    t2.await.unwrap();
    assert_eq!(o2.code, 0, "{o2:?}");
    let deadline_reqs = h2.reqs_to("POST", "/deadline");
    assert!(deadline_reqs.len() >= 2, "extender asked 10m (refused) then 1m (succeeded): {deadline_reqs:?}");
    let extend_ok: i64 = h2.sql("SELECT COUNT(*) FROM audit WHERE kind = 'extend'");
    assert!(extend_ok >= 1, "1m fallback extend succeeded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_onto_an_image_that_changes_meanwhile_and_json_broker_refusal() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let manifest = sample_manifest("sw-src-1", "x86_64", IMG_A, 1024);
    let (bundle, _, _) = build_bundle(&manifest, b"payload");
    let bundle_path = h.dir.join("post-resume.hsb");
    std::fs::write(&bundle_path, &bundle).unwrap();

    // 1. Broker refusal with --json prints the broker's error JSON on stdout.
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap(), "--profile", "no-such-profile", "--json"]).await;
    assert_eq!(o.code, 1, "{o:?}");
    let ev: Value = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"));
    assert_eq!(ev["error"]["code"], json!("broker_unknown_profile"));

    // 2. The status and the create have IMG_A, and the boot that applies the import has IMG_B.
    {
        let mut g = h.fake.lock().unwrap();
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
        let marker = json!({"sandbox": "sw-src-1", "exported_at": "2026-12-22T21:00:00Z"}).to_string().into_bytes();
        g.programs.insert("cat".into(), Program::Instant { stderr: vec![], stdout: vec![marker], exit: 0 });
    }
    let fake = h.fake.clone();
    let host_sock = h.dir.join("post-resume.sock");
    let blen = bundle.len();
    let t = tokio::spawn(async move {
        let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "unpack").await;
        let guest_sock = arg_value(&argv, "--socket").unwrap();
        let listener = UnixListener::bind(&host_sock).unwrap();
        fake.lock().unwrap().unix_targets.insert(guest_sock, host_sock);
        tokio::task::spawn_blocking(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; blen];
            s.read_exact(&mut got).unwrap();
            // Switch runner image to IMG_B right before the apply-boot resume.
            fake.lock().unwrap().image = Some(IMG_B.into());
            finish_cmd(&fake, &vm_id, &cid, Some("{\"entries\":1,\"unpacked_bytes\":7}\n"), None, 0);
        })
        .await
        .unwrap();
    });
    let o = hs(&sock, &["import", bundle_path.to_str().unwrap()]).await;
    t.await.unwrap();
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stderr.matches("base image").count(), 1, "{o:?}");
    assert!(o.stderr.contains(&IMG_B[..12]), "{o:?}");
}

// ------------------------------------------------------------------ every way an export ends (HS-292)

/// What [`watched`] does with a request.
enum Act {
    /// The real broker answers it, this many ms later.
    Pass(u64),
    /// This status and body, and the broker never hears of it.
    Answer(u16, String),
    /// No answer ever comes.
    Hold,
    /// The connection closes with no answer, as when the link to the host is down.
    Cut,
    /// A stream opened, these bytes on it, and then a connection that breaks; the flag is set once
    /// it has. A write then fails everywhere; a read fails on Linux alone, where closing a socket
    /// with bytes unread resets it (a Mac's reader sees an end).
    Break(Vec<u8>, Arc<AtomicBool>),
    /// That, this many ms later.
    After(u64, Box<Act>),
}

/// One request as it arrived: `METHOD /path` (`BOX` for the sandbox, no query), whether `FILE.part`
/// and FILE were there at that moment.
type Arrived = (String, bool, bool);

/// A socket in front of the real broker that keeps every request of an export to `file`.
fn watched(upstream: PathBuf, file: &Path, kept: &str, act: impl Fn(&str) -> Act + Send + Sync + 'static) -> (PathBuf, Arc<std::sync::Mutex<Vec<Arrived>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sock = file.with_extension("w");
    let _ = std::fs::remove_file(&sock);
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let seen: Arc<std::sync::Mutex<Vec<Arrived>>> = Default::default();
    let (kept_seen, act, file, kept) = (seen.clone(), Arc::new(act), file.to_path_buf(), kept.to_string());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (upstream, seen, act, file, kept) = (upstream.clone(), kept_seen.clone(), act.clone(), file.clone(), kept.clone());
            tokio::spawn(async move {
                // All of the head but its last byte: a socket closed with a byte unread is a reset.
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r") {
                    let Ok(b) = s.read_u8().await else { return };
                    head.push(b);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let line = text.lines().next().unwrap().rsplit_once(' ').unwrap().0.split('?').next().unwrap().replace(&kept, "BOX");
                let mut what = act(&line);
                let mut part = file.clone().into_os_string();
                part.push(".part");
                let there = |p: &Path| std::fs::symlink_metadata(p).is_ok();
                seen.lock().unwrap().push((line, there(Path::new(&part)), there(&file)));
                while let Act::After(ms, then) = what {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    what = *then;
                }
                if !matches!(what, Act::Break(..)) {
                    let Ok(b) = s.read_u8().await else { return };
                    head.push(b);
                }
                match what {
                    Act::Pass(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        let Ok(mut up) = tokio::net::UnixStream::connect(&upstream).await else { return };
                        if up.write_all(&head).await.is_ok() {
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                        }
                    }
                    Act::Answer(status, body) => {
                        let _ = s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                    }
                    Act::Hold => std::future::pending().await,
                    Act::Cut => {}
                    Act::Break(send, broken) => {
                        let _ = s.write_all(b"HTTP/1.1 101 X\r\nConnection: upgrade\r\nUpgrade: hostside-stream\r\n\r\n").await;
                        let _ = s.write_all(&send).await;
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        drop(s);
                        broken.store(true, Ordering::SeqCst);
                    }
                    Act::After(..) => unreachable!("taken apart above"),
                }
            });
        }
    });
    (sock, seen)
}

/// The requests seen, a repeated one (the tries for the helper's socket) once, and without the
/// extender's: it asks beside the others, at no fixed place among them.
fn asked(seen: &Arc<std::sync::Mutex<Vec<Arrived>>>) -> Vec<String> {
    let mut lines: Vec<String> = seen.lock().unwrap().iter().map(|(l, ..)| l.clone()).filter(|l| !l.ends_with("/extend")).collect();
    lines.dedup();
    lines
}

const READS: [&str; 2] = ["GET /v1/status", "GET /v1/sandboxes/BOX"];
const RESUME: &str = "POST /v1/sandboxes/BOX/resume";
const STOP: &str = "POST /v1/sandboxes/BOX/stop";
const TO_THE_END: [&str; 6] = [READS[0], READS[1], RESUME, "POST /v1/sandboxes/BOX/commands", "POST /v1/sandboxes/BOX/stream", STOP];
const BY_ITSELF: &str = "it stops by itself once idle, or when its session ends; to stop it now";

fn refused() -> Act {
    Act::Answer(500, json!({"error": {"code": "broker_test", "message": "no"}}).to_string())
}

/// The fake helper: it sends `send`, ends its half if `ends`, and exits with `stdout` and `exit` if
/// that is given. Otherwise it stays.
async fn helper_sends(fake: FakeRef, sock: PathBuf, send: Vec<u8>, ends: bool, exit: Option<(String, i64)>) {
    let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "pack").await;
    let listener = UnixListener::bind(&sock).unwrap();
    fake.lock().unwrap().unix_targets.insert(arg_value(&argv, "--socket").unwrap(), sock);
    tokio::task::spawn_blocking(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.write_all(&send).unwrap();
        if ends {
            s.shutdown(std::net::Shutdown::Write).unwrap();
        }
        if let Some((stdout, code)) = exit {
            // The fake drops what it has not forwarded when the command ends; a guest does not.
            std::thread::sleep(Duration::from_millis(200));
            finish_cmd(&fake, &vm_id, &cid, Some(&stdout), None, code);
        }
        // Until the client goes: `s` closed sooner would end the stream.
        let _ = s.read(&mut [0u8; 1]);
    })
    .await
    .unwrap();
}

fn summary(sent: &[u8]) -> String {
    let sha: String = Sha256::digest(sent).iter().map(|b| format!("{b:02x}")).collect();
    let line = json!({
        "bytes": sent.len(), "sha256": sha, "entries": 1234, "unpacked_bytes": 2048, "sockets": 1, "changed": 2,
        "left_out": [{"path": "/work/a\u{1b}", "bytes": 1024}, {"path": "/work/b", "bytes": 1024}],
        "largest": [{"path": "/work/big", "bytes": 700}, {"path": "/work/c\u{1b}", "bytes": 1024}]
    });
    format!("{line}\n")
}

async fn ended(child: tokio::process::Child) -> Out {
    let o = tokio::time::timeout(Duration::from_secs(40), child.wait_with_output()).await.expect("the export ended").unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(20), "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Up to the resume nothing is started: each refusal's exit, its line, how much the broker was asked,
/// and what is on the disk after it. Where several refusals hold, the first of the order here is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_ends_before_the_resume_with_nothing_asked_but_reads() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    let file = h.dir.join("e.hsb");
    let part = h.dir.join("e.hsb.part");
    let shown = file.display().to_string();

    // The arguments and the disk: the broker is asked nothing.
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, |_| Act::Pass(0));
    let slash = format!("{}/new/", h.dir.display());
    let lost = format!("{}/lost/e.hsb", h.dir.display());
    let under = h.dir.join("plain");
    std::fs::write(&under, b"").unwrap();
    let under_file = format!("{}/e.hsb", under.display());
    for (path, code, line) in [
        (slash.as_str(), 2, format!("{slash}: must name a file, not a directory")),
        (h.dir.to_str().unwrap(), 1, format!("{}: is a directory", h.dir.display())),
        (lost.as_str(), 1, format!("{}/lost: No such file or directory (os error 2)", h.dir.display())),
        (under_file.as_str(), 1, format!("{}: not a directory", under.display())),
    ] {
        let o = hs(&sock, &["export", &kept, path, "--force"]).await;
        assert_eq!((o.code, o.stdout.as_str()), (code, ""), "{path}: {o:?}");
        assert!(o.stderr.contains(&line), "{path}: {o:?}");
    }
    assert_eq!(asked(&seen), Vec::<String>::new());

    // The status, then the sandbox: what each answer alone refuses, in this order.
    let whole = |more: Value| {
        let mut v = json!({"persistent": true, "status": "stopped", "base": IMG_A, "disk_mib": 1024});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        Act::Answer(200, v.to_string())
    };
    type Case = (&'static str, fn(&dyn Fn(Value) -> Act) -> Act, usize, &'static str);
    let cases: [Case; 9] = [
        ("GET /v1/status", |_| refused(), 1, "hostside: broker_test: no [HTTP 500]\n"),
        ("GET /v1/sandboxes/BOX", |_| refused(), 2, "hostside: broker_test: no [HTTP 500]\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"persistent": false, "status": "running"})), 2, "hostside: BOX is not a kept sandbox: only a kept sandbox can be exported\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"status": "running", "protected": true, "held": true})), 2, "hostside: BOX is running; stop it first (hostside stop BOX)\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"status": "lo\u{1b}st", "protected": true})), 2, "hostside: BOX is lo\\x1Bst (must be stopped to export)\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"protected": true, "held": true})), 2, "hostside: BOX is protected; unprotect it first (hostside unprotect BOX)\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"held": true, "base": null})), 2, "hostside: BOX is held by an operator and cannot be exported\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"base": "", "disk_mib": 0})), 2, "hostside: BOX: it has not run since the host was upgraded; run it once, stop it, and export again\n"),
        ("GET /v1/sandboxes/BOX", |w| w(json!({"disk_mib": 0})), 2, "hostside: BOX: broker did not report disk size\n"),
    ];
    for (at, answer, reads, line) in cases {
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| if l == at { answer(&whole) } else { Act::Pass(0) });
        let o = hs(&sock, &["export", &kept, &shown]).await;
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.replace(&kept, "BOX").as_str()), (1, "", line), "{o:?}");
        assert_eq!(asked(&seen), READS[..reads], "{line}");
        assert!(!file.exists() && !part.exists(), "{line}");
    }

    // A FILE.part another could read is not an old one of ours: refused after the reads, and kept.
    std::fs::write(&part, b"theirs").unwrap();
    std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, |_| Act::Pass(0));
    let o = hs(&sock, &["export", &kept, &shown]).await;
    assert_eq!((o.code, o.stderr), (1, format!("hostside: {shown}.part: partial file already exists and is not an old partial file of ours\n")));
    assert_eq!(asked(&seen), READS);
    assert_eq!(std::fs::read(&part).unwrap(), b"theirs");
}

/// The resume refused, and the resume unanswered at a Ctrl-C: FILE.part is gone each time, and only
/// a resume that may still start the sandbox is followed by a stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_ends_at_the_resume() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    let all = |more: &[&str]| READS.iter().chain([&RESUME]).chain(more).map(|s| s.to_string()).collect::<Vec<_>>();

    let file = h.dir.join("refused.hsb");
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, |l| if l == RESUME { refused() } else { Act::Pass(0) });
    let o = hs(&sock, &["--json", "export", &kept, file.to_str().unwrap()]).await;
    assert_eq!((o.code, o.stderr.as_str()), (1, "hostside: broker_test: no [HTTP 500]\n"), "{o:?}");
    assert_eq!(serde_json::from_str::<Value>(&o.stdout).unwrap()["error"]["code"], "broker_test");
    assert_eq!(asked(&seen), all(&[]), "nothing runs, so nothing is stopped");
    let at_resume = seen.lock().unwrap()[2].clone();
    assert_eq!(at_resume, (RESUME.to_string(), true, false), "FILE.part is made before the resume is asked");
    assert!(!file.exists() && !h.dir.join("refused.hsb.part").exists());

    // One Ctrl-C: the answer is waited for 20 s, then the sandbox is asked to stop, or cannot be.
    // Two: it leaves at once. All three wait at the same time.
    let waiting = "hostside: interrupted; waiting for the broker's answer, to undo it (Ctrl-C again leaves now)\n";
    let one = |tag: &'static str, twice: bool, stop: fn() -> Act| {
        let file = h.dir.join(format!("{tag}.hsb"));
        let part = h.dir.join(format!("{tag}.hsb.part"));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| match l {
            RESUME => Act::Hold,
            STOP => stop(),
            _ => Act::Pass(0),
        });
        let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
        async move {
            until("the resume", || asked(&seen).iter().any(|l| l == RESUME)).await;
            ctrl_c(&child);
            if twice {
                tokio::time::sleep(Duration::from_millis(500)).await;
                ctrl_c(&child);
            }
            let t = Instant::now();
            let o = ended(child).await;
            assert!(!file.exists() && !part.exists(), "{o:?}");
            (o, t.elapsed(), seen)
        }
    };
    let ((stopped, waited, seen_stopped), (unstopped, _, seen_unstopped), (left, soon, _)) =
        tokio::join!(one("once", false, || Act::Pass(0)), one("deaf", false, refused), one("twice", true, || Act::Hold));
    let may = format!("{waiting}hostside: interrupted; {kept} may have started (check with hostside show {kept})\n");
    assert_eq!((stopped.code, stopped.stdout.as_str()), (130, ""), "{stopped:?}");
    assert_eq!(stopped.stderr, format!("{waiting}hostside: interrupted; asked {kept} to stop (check with hostside show {kept})\n"));
    assert!(waited >= Duration::from_secs(18), "{waited:?}");
    assert_eq!((unstopped.code, unstopped.stderr.as_str()), (130, may.as_str()));
    for seen in [seen_stopped, seen_unstopped] {
        assert_eq!(asked(&seen), all(&[STOP]));
        assert_eq!(seen.lock().unwrap()[3], (STOP.to_string(), false, false), "FILE.part goes before the stop is asked");
    }
    assert_eq!((left.code, left.stderr.as_str()), (130, may.as_str()));
    assert!(soon < Duration::from_secs(5), "{soon:?}");
}

/// Once the sandbox runs, a Ctrl-C at each wait of the transfer: FILE.part goes first, then the stop
/// is asked, and the line says whether it was done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_interrupted_while_the_sandbox_runs() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    let gone = |why: &str| format!("hostside: interrupted; removed partial file, but could not stop {kept}: {why} ({BY_ITSELF}: hostside stop {kept})\n");
    let done = format!("hostside: interrupted; removed partial file and stopped {kept}\n");
    type Case = (&'static str, bool, fn() -> Act, String);
    let cases: [Case; 4] = [
        // In the middle of the stream, and after its end while the helper has not exited.
        ("read", false, || Act::Pass(0), done.clone()),
        ("exit", true, || Act::Pass(0), done),
        ("deaf", false, refused, gone("broker_test: no [HTTP 500]")),
        // A second Ctrl-C while the stop is unanswered.
        ("twice", false, || Act::Hold, gone("interrupted again while stopping the sandbox")),
    ];
    for (tag, ends, stop, line) in cases {
        let file = h.dir.join(format!("{tag}.hsb"));
        let part = h.dir.join(format!("{tag}.hsb.part"));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| if l == STOP { stop() } else { Act::Pass(0) });
        let helper = tokio::spawn(helper_sends(h.fake.clone(), h.dir.join(format!("{tag}.s")), vec![b'q'; 3000], ends, None));
        let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
        until("the bytes", || std::fs::metadata(&part).is_ok_and(|m| m.len() == 3000)).await;
        // The end of the stream leaves no trace here: time for it to be read.
        tokio::time::sleep(Duration::from_millis(300)).await;
        ctrl_c(&child);
        if tag == "twice" {
            until("the stop", || asked(&seen).iter().any(|l| l == STOP)).await;
            ctrl_c(&child);
        }
        let o = ended(child).await;
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (130, "", line.as_str()), "{tag}");
        assert_eq!(asked(&seen), TO_THE_END, "{tag}");
        assert_eq!(seen.lock().unwrap().last().unwrap(), &(STOP.to_string(), false, false), "{tag}: FILE.part goes before the stop is asked");
        assert!(!file.exists() && !part.exists(), "{tag}");
        // Where the stop never reached the broker, the next case needs it stopped.
        assert_eq!(hs(&h.sock("assistant"), &["stop", &kept]).await.code, 0, "{tag}");
        helper.await.unwrap();
    }
}

/// The transfer's failures, the rename's, and the good end, each with the stop done and refused: what
/// is said and in which order, what is on the disk, and when the stop is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_ends_after_the_transfer() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    let sent = vec![b'q'; 3000];
    let failed = "the bundle helper failed (exit 1)";
    let silent = "the bundle helper printed no summary line";
    for (tag, exit, why) in [("exit1", (summary(&sent), 1), failed), ("mute", (String::new(), 0), silent), ("late", (summary(&sent), 0), "already exists (pass --force to replace)")] {
        for deaf in [false, true] {
            let file = h.dir.join(format!("{tag}{deaf}.hsb"));
            let late = tag == "late";
            let to = file.clone();
            let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| match l {
                STOP if deaf => refused(),
                // A file of that name appears during the transfer.
                l if late && l.ends_with("/stream") => {
                    std::fs::write(&to, b"another's").unwrap();
                    Act::Pass(0)
                }
                _ => Act::Pass(0),
            });
            let helper = tokio::spawn(helper_sends(h.fake.clone(), h.dir.join(format!("{tag}{deaf}.s")), sent.clone(), true, Some(exit.clone())));
            let o = hs(&sock, &["export", &kept, file.to_str().unwrap()]).await;
            helper.await.unwrap();
            let why = if late { format!("{}: {why}", file.display()) } else { why.to_string() };
            let warning = if deaf { format!("hostside: warning: could not stop {kept} after failed export: broker_test: no [HTTP 500] ({BY_ITSELF}: hostside stop {kept})\n") } else { String::new() };
            assert_eq!((o.code, o.stdout.as_str(), o.stderr), (1, "", format!("{warning}hostside: {why}\n")), "{tag}");
            assert_eq!(asked(&seen), TO_THE_END, "{tag}");
            assert_eq!(seen.lock().unwrap().last().unwrap(), &(STOP.to_string(), false, late), "{tag}: FILE.part goes before the stop is asked");
            assert!(!h.dir.join(format!("{tag}{deaf}.hsb.part")).exists(), "{tag}");
            assert_eq!(std::fs::read(&file).ok(), late.then(|| b"another's".to_vec()), "{tag}");
            assert_eq!(hs(&h.sock("assistant"), &["stop", &kept]).await.code, 0, "{tag}");
        }
    }

    // Good: the stop done, refused, and a Ctrl-C while it is asked. The file is whole, so it is 0.
    type Case = (&'static str, bool, fn() -> Act);
    let cases: [Case; 4] = [("good", false, || Act::Pass(0)), ("json", true, || Act::Pass(0)), ("unstopped", false, refused), ("slow", false, || Act::Pass(1000))];
    for (tag, json_out, stop) in cases {
        let file = h.dir.join(format!("{tag}.hsb"));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| if l == STOP { stop() } else { Act::Pass(0) });
        let helper = tokio::spawn(helper_sends(h.fake.clone(), h.dir.join(format!("{tag}.s")), sent.clone(), true, Some((summary(&sent), 0))));
        let mut args = vec!["export", &kept, file.to_str().unwrap(), "--label", "why=trip", "--exclude", "/work/b"];
        if json_out {
            args.push("--json");
        }
        let child = hostside_cmd(&sock, &args).spawn().unwrap();
        if tag == "slow" {
            until("the stop", || asked(&seen).iter().any(|l| l == STOP)).await;
            ctrl_c(&child);
        }
        let o = ended(child).await;
        helper.await.unwrap();
        let warning = if tag == "unstopped" { format!("hostside: warning: could not stop {kept} after export: broker_test: no [HTTP 500] ({BY_ITSELF}: hostside stop {kept})\n") } else { String::new() };
        assert_eq!((o.code, o.stderr.as_str()), (0, warning.as_str()), "{tag}: {o:?}");
        assert_eq!(asked(&seen), TO_THE_END, "{tag}");
        assert_eq!(seen.lock().unwrap().last().unwrap(), &(STOP.to_string(), false, true), "{tag}: the file has its name before the stop is asked");
        assert_eq!(std::fs::read(&file).unwrap(), sent, "{tag}");
        assert!(!h.dir.join(format!("{tag}.hsb.part")).exists(), "{tag}");
        if json_out {
            let mut v: Value = serde_json::from_str(&o.stdout).unwrap();
            let left = json!([{"path": "/work/a\u{1b}", "bytes": 1024}, {"path": "/work/b", "bytes": 1024}]);
            let recorded = v["manifest"]["recorded"].take();
            let report: Value = serde_json::from_str(&summary(&sent)).unwrap();
            assert_eq!(
                v,
                json!({
                    "file": file.to_str().unwrap(), "sandbox": kept, "bytes": 3000, "sha256": report["sha256"], "entries": 1234,
                    "unpacked_bytes": 2048, "sockets": 1, "changed": 2, "left_out": left, "largest": report["largest"],
                    "manifest": {"format": 1, "recorded": null, "labels": {"why": "trip"}},
                })
            );
            assert_eq!((&recorded["left_out"], &recorded["base"], &recorded["contents"]), (&left, &json!(IMG_A), &json!("no-caches")));
            assert_eq!(recorded["used"], json!({"profiles": ["deps-npm"], "allow": [], "grants": []}));
        } else {
            assert_eq!(
                o.stdout,
                format!(
                    "{kept}: 2 KiB in 1,234 files; left out 2 KiB (/work/a\\x1B, /work/b); skipped 1 socket; 2 files changed while packing\n\
                     largest: /work/big 700 B, /work/c\\x1B 1 KiB\n\
                     wrote {}, 2.9 KiB. It holds this sandbox's files and agent logs: keep it private.\n",
                    file.display()
                ),
                "{tag}"
            );
        }
        assert_eq!(hs(&h.sock("assistant"), &["stop", &kept]).await.code, 0, "{tag}");
    }
}

// ------------------------------------------------------------------ the label of an import (HS-275)

/// The fake helper of an import that takes the whole bundle.
async fn helper_unpacks(fake: FakeRef, sock: PathBuf, len: usize) {
    let (vm_id, cid, argv, _) = wait_bundle_cmd(fake.clone(), "unpack").await;
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();
    fake.lock().unwrap().unix_targets.insert(arg_value(&argv, "--socket").unwrap(), sock);
    tokio::task::spawn_blocking(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.read_exact(&mut vec![0u8; len]).unwrap();
        finish_cmd(&fake, &vm_id, &cid, Some("{\"entries\":1,\"unpacked_bytes\":7}\n"), None, 0);
    })
    .await
    .unwrap();
}

/// A sandbox an import could not delete is told from a finished one by its label: `import` is set by
/// the resume that applies the bundle. A host whose release has no such field is sent none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_that_did_not_finish_says_so_in_its_label() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let (bundle, _, _) = build_bundle(&sample_manifest("sw-src-1", "x86_64", IMG_A, 1024), b"payload");
    let file = h.dir.join("label.hsb");
    std::fs::write(&file, &bundle).unwrap();
    {
        let mut g = h.fake.lock().unwrap();
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
        let marker = json!({"sandbox": "sw-src-1", "exported_at": "2026-12-22T21:00:00Z"}).to_string().into_bytes();
        g.programs.insert("cat".into(), Program::Instant { stderr: vec![], stdout: vec![marker], exit: 0 });
    }
    let status: Value = serde_json::from_str(&hs(&sock, &["--json", "status"]).await.stdout).unwrap();

    // The host's version; the first request at which the link goes, for good; the import's exit, and
    // the label at the create, after it, and in the resume.
    for (version, cut_at, exit, first, last, sent) in [
        ("0.5.0", "", 0, "import-unfinished", "import", Some("import")),
        ("0.5.0", "/commands", 1, "import-unfinished", "import-unfinished", None),
        ("0.5.0", "/commands after the resume", 1, "import-unfinished", "import", Some("import")),
        ("0.4.0", "", 0, "import", "import", None),
        ("0.4.0", "/commands", 1, "import", "import", None),
    ] {
        let case = format!("{version}, cut at {cut_at:?}");
        let (at, after) = cut_at.split_once(" after").map_or((cut_at, false), |(at, _)| (at.to_string().leak() as &str, true));
        let mut answer = status.clone();
        answer["version"] = json!(version);
        let (down, resumed) = (AtomicBool::new(false), AtomicBool::new(false));
        let (front, _) = watched(sock.clone(), &file, "no-box", move |line| {
            if line.ends_with("/resume") {
                resumed.store(true, Ordering::SeqCst);
            }
            if !at.is_empty() && line.ends_with(at) && resumed.load(Ordering::SeqCst) == after {
                down.store(true, Ordering::SeqCst);
            }
            match line {
                _ if down.load(Ordering::SeqCst) => Act::Cut,
                "GET /v1/status" => Act::Answer(200, answer.to_string()),
                _ => Act::Pass(0),
            }
        });
        let helper = (cut_at != "/commands").then(|| tokio::spawn(helper_unpacks(h.fake.clone(), h.dir.join("label.sock"), bundle.len())));
        let o = ended(hostside_cmd(&front, &["import", file.to_str().unwrap()]).spawn().unwrap()).await;
        if let Some(t) = helper {
            t.await.unwrap();
        }
        assert_eq!(o.code, exit, "{case}: {o:?}");
        assert_eq!(o.stderr.contains("could not delete assistant-"), exit != 0, "{case}: {o:?}");
        let name = hs(&sock, &["ls", "-q"]).await.stdout.trim().to_string();
        let shown: Value = serde_json::from_str(&hs(&sock, &["--json", "show", &name]).await.stdout).unwrap();
        assert_eq!(shown["task"], json!(last), "{case}: {shown}");
        let audited = |kind: &str| {
            let row = h.sql::<Option<String>>(&format!("SELECT (SELECT details FROM audit WHERE kind = '{kind}' AND sandbox = '{name}' ORDER BY rowid DESC LIMIT 1)"));
            row.and_then(|d| serde_json::from_str::<Value>(&d).unwrap().get("task").and_then(Value::as_str).map(String::from))
        };
        assert_eq!((audited("create").as_deref(), audited("resume").as_deref()), (Some(first), sent), "{case}");
        assert_eq!(hs(&sock, &["rm", &name]).await.code, 0, "{case}");
    }
}

/// Either stop of an import ends its guest but leaves the disk unwritten (HS-316): the import has
/// failed, says so, names no sandbox as made, and takes the half-made one away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_whose_disk_is_not_on_the_drive_has_failed() {
    let h = start_ready().await;
    let sock = h.sock("assistant");
    let (bundle, _, _) = build_bundle(&sample_manifest("sw-src-1", "x86_64", IMG_A, 1024), b"payload");
    let file = h.dir.join("unwritten.hsb");
    std::fs::write(&file, &bundle).unwrap();
    {
        let mut g = h.fake.lock().unwrap();
        g.programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
        let marker = json!({"sandbox": "sw-src-1", "exported_at": "2026-12-22T21:00:00Z"}).to_string().into_bytes();
        g.programs.insert("cat".into(), Program::Instant { stderr: vec![], stdout: vec![marker], exit: 0 });
    }
    for good_stops in [0, 1] {
        for args in [&["import"][..], &["--json", "import"]] {
            h.fake.lock().unwrap().unwritten_stops_after = Some(good_stops);
            let helper = tokio::spawn(helper_unpacks(h.fake.clone(), h.dir.join("unwritten.sock"), bundle.len()));
            let o = hs(&sock, &[args, &[file.to_str().unwrap()]].concat()).await;
            helper.await.unwrap();
            assert_ne!(o.code, 0, "{good_stops} {args:?}: {o:?}");
            // Without --json stdout is what a script takes the new sandbox's name from.
            match serde_json::from_str::<Value>(&o.stdout) {
                Ok(v) => assert!(args[0] == "--json" && v["error"]["code"] == "broker_upstream" && v.get("sandbox").is_none(), "{good_stops}: {o:?}"),
                Err(_) => assert_eq!((args[0], o.stdout.as_str()), ("import", ""), "{good_stops}: {o:?}"),
            }
            assert!((o.stderr.clone() + &o.stdout).contains("disk may not be on the host's drive"), "{good_stops} {args:?}: {o:?}");
            assert_eq!(hs(&sock, &["ls", "-q"]).await.stdout, "", "{good_stops} {args:?}");
        }
    }
}

// ------------------------------------------------------------------ a Ctrl-C beside a failure (HS-297)

/// The stream breaks and the helper has not ended: its reason is waited for, and a Ctrl-C in that
/// wait is an interrupt (130), with the same clean-up and lines as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_after_the_stream_broke_is_an_interrupt() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    let breaks = |broken: &Arc<AtomicBool>| {
        let broken = broken.clone();
        move |l: &str| if l.ends_with("/stream") { Act::Break(vec![b'q'; 3000], broken.clone()) } else { Act::Pass(0) }
    };

    if cfg!(target_os = "linux") {
        let file = h.dir.join("broke.hsb");
        let broken = Arc::new(AtomicBool::new(false));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, breaks(&broken));
        let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
        until("the break", || broken.load(Ordering::SeqCst)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        ctrl_c(&child);
        let o = ended(child).await;
        assert_eq!((o.code, o.stdout.as_str(), o.stderr), (130, "", format!("hostside: interrupted; removed partial file and stopped {kept}\n")));
        assert_eq!(asked(&seen), TO_THE_END);
        assert_eq!(seen.lock().unwrap().last().unwrap(), &(STOP.to_string(), false, false));
        assert!(!file.exists() && !h.dir.join("broke.hsb.part").exists());
    }

    // More than the socket holds, so that the import is still sending when it breaks.
    let mut x = 1u64;
    let noise: Vec<u8> = std::iter::repeat_with(|| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (x >> 56) as u8
    })
    .take(2 << 20)
    .collect();
    let (bundle, _, _) = build_bundle(&sample_manifest("sw-src-1", "x86_64", IMG_A, 1024), &noise);
    let file = h.dir.join("broke-in.hsb");
    std::fs::write(&file, &bundle).unwrap();
    let broken = Arc::new(AtomicBool::new(false));
    let (sock, _) = watched(h.sock("assistant"), &file, &kept, breaks(&broken));
    let child = hostside_cmd(&sock, &["import", file.to_str().unwrap()]).spawn().unwrap();
    until("the break", || broken.load(Ordering::SeqCst)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    ctrl_c(&child);
    let o = ended(child).await;
    assert_eq!((o.code, o.stdout.as_str()), (130, ""), "{o:?}");
    assert!(o.stderr.starts_with("hostside: interrupted\nhostside: deleted assistant-"), "{o:?}");
    assert_eq!(hs(&h.sock("assistant"), &["ls", "-q"]).await.stdout.trim(), kept);
}

/// The helper has ended well before its stream is open, and the stream then breaks: there is no
/// more to wait for, and the export fails as any other does.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_breaks_after_the_helper_ended_is_a_failure() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    let file = h.dir.join("early.hsb");
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, |l| {
        if l.ends_with("/stream") { Act::After(1500, Box::new(Act::Break(vec![b'q'; 3000], Default::default()))) } else { Act::Pass(0) }
    });
    let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
    let (vm_id, cid, ..) = wait_bundle_cmd(h.fake.clone(), "pack").await;
    finish_cmd(&h.fake, &vm_id, &cid, Some(&summary(&[b'q'; 3000])), None, 0);
    let o = ended(child).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{o:?}");
    assert!(o.stderr.starts_with("hostside: the bundle stream broke: "), "{o:?}");
    assert_eq!(asked(&seen), TO_THE_END);
    assert!(!file.exists() && !h.dir.join("early.hsb.part").exists());
}

/// A call that is refused after a Ctrl-C: the interrupt is the exit, and the refusal is still said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_c_before_a_refusal_is_an_interrupt() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    h.fake.lock().unwrap().programs.insert("/usr/local/bin/hostside-bundle".into(), Program::Never);
    let late = || Act::After(1500, Box::new(refused()));
    let waiting = "hostside: interrupted; waiting for the broker's answer, to undo it (Ctrl-C again leaves now)\n";
    const CREATE: &str = "POST /v1/sandboxes";

    let file = h.dir.join("no.hsb");
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| if l == RESUME { late() } else { Act::Pass(0) });
    let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
    until("the resume", || asked(&seen).iter().any(|l| l == RESUME)).await;
    ctrl_c(&child);
    let o = ended(child).await;
    assert_eq!((o.code, o.stderr), (130, format!("{waiting}hostside: interrupted; the resume of {kept} failed: broker_test: no [HTTP 500]\n")));
    assert!(!file.exists() && !h.dir.join("no.hsb.part").exists());

    let (bundle, _, _) = build_bundle(&sample_manifest("sw-src-1", "x86_64", IMG_A, 1024), b"data");
    let file = h.dir.join("no-in.hsb");
    std::fs::write(&file, &bundle).unwrap();
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| if l == CREATE { late() } else { Act::Pass(0) });
    let child = hostside_cmd(&sock, &["import", file.to_str().unwrap()]).spawn().unwrap();
    until("the create", || asked(&seen).iter().any(|l| l == CREATE)).await;
    ctrl_c(&child);
    let o = ended(child).await;
    assert_eq!((o.code, o.stderr), (130, format!("{waiting}hostside: interrupted; the create failed: broker_test: no [HTTP 500]\n")));

    // The command that reads the marker, after the boot that applied the import.
    let commands = std::sync::atomic::AtomicU32::new(0);
    let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| {
        if l.ends_with("/commands") && commands.fetch_add(1, Ordering::SeqCst) == 1 { late() } else { Act::Pass(0) }
    });
    let helper = tokio::spawn(helper_unpacks(h.fake.clone(), h.dir.join("no-in.s"), bundle.len()));
    let child = hostside_cmd(&sock, &["import", file.to_str().unwrap()]).spawn().unwrap();
    until("the marker's read", || seen.lock().unwrap().iter().filter(|(l, ..)| l.ends_with("/commands")).count() == 2).await;
    ctrl_c(&child);
    let o = ended(child).await;
    helper.await.unwrap();
    assert_eq!(o.code, 130, "{o:?}");
    assert!(o.stderr.starts_with("hostside: interrupted\nhostside: deleted assistant-"), "{o:?}");
    assert_eq!(hs(&h.sock("assistant"), &["ls", "-q"]).await.stdout.trim(), kept);
}

// ------------------------------------------------------------------ a start with no answer (HS-308)

/// The link goes while a call that starts a sandbox is out: it may have been done, and that is said,
/// with what shows it. An export tries the stop as well: the link may be back. A Ctrl-C before the
/// loss changes the exit alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_is_not_answered_may_have_been_done() {
    let h = start_ready().await;
    let kept = make_stopped_kept(&h, &h.sock("assistant"), &[]).await;
    const CREATE: &str = "POST /v1/sandboxes";
    const LOST: &str = "hostside: the broker did not answer: ";
    let waiting = "hostside: interrupted; waiting for the broker's answer, to undo it (Ctrl-C again leaves now)\n";
    let garbled = || Act::Answer(502, "bad gateway".into());

    let asked_to_stop = format!("hostside: the resume was not answered; asked {kept} to stop (check with hostside show {kept})\n");
    let may_run = format!("hostside: the resume was not answered; {kept} may have started (check with hostside show {kept})\n");
    type Case<'a> = (&'static str, fn() -> Act, fn() -> Act, &'a str, &'static str);
    let cases: [Case; 3] = [
        ("back", || Act::Cut, || Act::Pass(0), &asked_to_stop, LOST),
        ("gone", || Act::Cut, || Act::Cut, &may_run, LOST),
        ("proxy", garbled, || Act::Pass(0), &asked_to_stop, "hostside: the broker answered HTTP 502: bad gateway"),
    ];
    for (tag, resume, stop, line, why) in cases {
        let file = h.dir.join(format!("{tag}.hsb"));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, move |l| match l {
            RESUME => resume(),
            STOP => stop(),
            _ => Act::Pass(0),
        });
        let o = hs(&sock, &["export", &kept, file.to_str().unwrap()]).await;
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{tag}: {o:?}");
        assert!(o.stderr.strip_prefix(line).is_some_and(|rest| rest.starts_with(why)), "{tag}: {o:?}");
        assert_eq!(asked(&seen), [READS[0], READS[1], RESUME, STOP], "{tag}");
        assert_eq!(seen.lock().unwrap().last().unwrap(), &(STOP.to_string(), false, false), "{tag}: FILE.part goes before the stop is asked");
        assert!(!file.exists(), "{tag}");
    }

    // The stop hangs: it is waited for 20 s, or until a Ctrl-C.
    let hung = |tag: &'static str, interrupt: bool| {
        let file = h.dir.join(format!("{tag}.hsb"));
        let (sock, seen) = watched(h.sock("assistant"), &file, &kept, |l| match l {
            RESUME => Act::Cut,
            STOP => Act::Hold,
            _ => Act::Pass(0),
        });
        let child = hostside_cmd(&sock, &["export", &kept, file.to_str().unwrap()]).spawn().unwrap();
        async move {
            until("the stop", || asked(&seen).iter().any(|l| l == STOP)).await;
            if interrupt {
                ctrl_c(&child);
            }
            let t = Instant::now();
            (ended(child).await, t.elapsed())
        }
    };
    let ((left, soon), (waited, long)) = tokio::join!(hung("left", true), hung("waited", false));
    assert_eq!(left.code, 130, "{left:?}");
    assert!(left.stderr.starts_with(&format!("hostside: interrupted; the resume of {kept} failed: the broker did not answer: ")) && left.stderr.ends_with(&may_run), "{left:?}");
    assert!(soon < Duration::from_secs(5), "{soon:?}");
    assert_eq!(waited.code, 1, "{waited:?}");
    assert!(waited.stderr.strip_prefix(&may_run).is_some_and(|rest| rest.starts_with(LOST)), "{waited:?}");
    assert!(long >= Duration::from_secs(18), "{long:?}");

    let (bundle, _, _) = build_bundle(&sample_manifest("sw-src-1", "x86_64", IMG_A, 1024), b"data");
    let file = h.dir.join("in.hsb");
    std::fs::write(&file, &bundle).unwrap();
    let made = "hostside: the create was not answered; a sandbox may have been made (check with hostside ls)\n";
    let show = format!("hostside: the resume was not answered; {kept} may have started (check with hostside show {kept})\n");
    // The same of the commands that start a sandbox by themselves.
    for (args, line) in [
        (vec!["import", file.to_str().unwrap()], made),
        (vec!["new"], made),
        (vec!["resume", &kept], show.as_str()),
    ] {
        let (sock, _) = watched(h.sock("assistant"), &file, &kept, |l| if l == CREATE || l == RESUME { Act::Cut } else { Act::Pass(0) });
        let o = hs(&sock, &args).await;
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{args:?}: {o:?}");
        assert!(o.stderr.strip_prefix(line).is_some_and(|rest| rest.starts_with(LOST)), "{args:?}: {o:?}");
        // A refusal is an answer: nothing was started.
        let (sock, _) = watched(h.sock("assistant"), &file, &kept, |l| if l == CREATE || l == RESUME { refused() } else { Act::Pass(0) });
        let o = hs(&sock, &args).await;
        assert_eq!((o.code, o.stderr.as_str()), (1, "hostside: broker_test: no [HTTP 500]\n"), "{args:?}: {o:?}");
    }

    let late = || Act::After(1500, Box::new(Act::Cut));
    for (args, at, first, last) in [
        (vec!["export", &kept, "OUT"], RESUME, format!("hostside: interrupted; the resume of {kept} failed: the broker did not answer: "), asked_to_stop.as_str()),
        (vec!["import", file.to_str().unwrap()], CREATE, "hostside: interrupted; the create failed: the broker did not answer: ".to_string(), made),
    ] {
        let out = h.dir.join("late.hsb");
        let args: Vec<&str> = args.into_iter().map(|a| if a == "OUT" { out.to_str().unwrap() } else { a }).collect();
        let (sock, seen) = watched(h.sock("assistant"), &out, &kept, move |l| if l == at { late() } else { Act::Pass(0) });
        let child = hostside_cmd(&sock, &args).spawn().unwrap();
        until("the start", || asked(&seen).iter().any(|l| l == at)).await;
        ctrl_c(&child);
        let o = ended(child).await;
        assert_eq!(o.code, 130, "{args:?}: {o:?}");
        assert!(o.stderr.starts_with(&format!("{waiting}{first}")) && o.stderr.ends_with(last), "{args:?}: {o:?}");
    }
}
