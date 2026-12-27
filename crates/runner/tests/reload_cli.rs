//! `hostside-runner --reload`, the program: a file that fails the check exits 1 with the check's
//! lines and signals nobody. The in-force file names a stand-in that a SIGHUP would end.

use std::path::Path;
use std::process::{Command, Stdio};

fn reload(file: &Path, more: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hostside-runner")).arg("--reload").arg("--config").arg(file).args(more).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The programs that run a guest, as this system's file names them.
#[cfg(target_os = "linux")]
const VMM: &str = "jailer = \"/opt/fc/jailer\"\nfirecracker = \"/opt/fc/firecracker\"\n";
#[cfg(target_os = "macos")]
const VMM: &str = "vm_helper = \"/opt/hostside-runner/hostside-vm\"\n";

#[test]
fn a_bad_file_exits_1_and_signals_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    // The stand-in: `sleep`, which SIGHUP ends.
    let mut stand_in = Command::new("sleep").arg("60").stdin(Stdio::null()).spawn().unwrap();
    let record = serde_json::json!({
        "pid": stand_in.id(), "started": 0, "boot": "", "generation": 4, "path": dir.path().join("runner.toml"), "sha256": "ab".repeat(32),
        "since_ms": 0, "slots": 8, "limits": {}, "attempts": 3, "last": null
    });
    std::fs::write(run.join("in-force.json"), record.to_string()).unwrap();
    let file = dir.path().join("runner.toml");
    std::fs::write(
        &file,
        format!(
            "listen = {{ path = {:?}, uid = \"0\" }}\nstate_dir = \"/var/lib/hostside-runner\"\n{VMM}proxy = \"/opt/hostside-runner/hostside-proxy\"\nkernel = \"/var/lib/hostside/vmlinux\"\nimage = \"/var/lib/hostside/sandbox-base.ext4\"\nvm_uid_base = 900000\nproxy_uid_base = 910000\nslots = 2000\n",
            run.join("api.sock")
        ),
    )
    .unwrap();
    let (code, out, err) = reload(&file, &[]);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(err.contains("hostside-runner: slots: 2000 (1 to 1024)\n"), "{err}");
    assert!(err.contains(&format!("{}: refused, nothing changed, the runner was not asked; in force: generation 4 (sha256 {})", file.display(), "ab".repeat(32))), "{err}");
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(stand_in.try_wait().unwrap().is_none(), "the stand-in was signalled");
    // `--pid` given, the same: nothing is signalled before the file passes.
    let (code, _, _) = reload(&file, &["--pid", &stand_in.id().to_string()]);
    assert_eq!(code, Some(1));
    assert!(stand_in.try_wait().unwrap().is_none(), "the stand-in was signalled");
    let _ = stand_in.kill();
    let _ = stand_in.wait();
}

#[test]
fn the_words_go_together_or_are_refused() {
    let bin = env!("CARGO_BIN_EXE_hostside-runner");
    let out = Command::new(bin).args(["--pid", "1"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--pid goes with --reload"));
    let out = Command::new(bin).args(["--reload", "--check-config"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(bin).args(["--reload", "--pid", "x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
