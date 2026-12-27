//! A side process the runner starts runs at `oom_score_adj` 0, whatever the runner's own is.
//! A file of its own: the test raises this process's value, and no other test shares it.
#![cfg(target_os = "linux")]

use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

use hostside_runner::proxy::{Policy, ProxyProcess, ProxySpec};

/// Raises this process's `oom_score_adj` to 100. A raise needs no privilege. False where the
/// value could not be set, or could not be lowered to 0 again (a floor above 0): there a
/// child would not reach 0 either, and the test says so and is skipped.
fn raise_self() -> bool {
    let path = "/proc/self/oom_score_adj";
    if std::fs::write(path, "0\n").is_err() || std::fs::write(path, "100\n").is_err() {
        return false;
    }
    std::fs::read_to_string(path).map(|t| t.trim() == "100").unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_starts_at_oom_score_adj_zero() {
    if !raise_self() {
        eprintln!("skipping: this process's oom_score_adj cannot be moved between 0 and 100 here");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (spawner, _thread) = hostside_runner::spawner::Spawner::new();
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("v.sock_1080")).unwrap();
    let cgroup = dir.path().join("cgroup.procs");
    std::fs::write(&cgroup, "").unwrap();
    let spec = ProxySpec {
        path: PathBuf::from(env!("CARGO_BIN_EXE_hostside-fake-proxy")),
        own: vec![],
        tls_name_check: Default::default(),
        uid: nix_uid(),
        gid: nix_gid(),
        listener: listener.as_raw_fd(),
        bounds: hostside_runner::os::Bounds { cgroup_procs: std::ffi::CString::new(cgroup.as_os_str().as_encoded_bytes()).unwrap() },
    };
    let p = ProxyProcess::start(&spawner, spec, &Policy::default()).await.expect("the fake proxy starts");
    let adj = std::fs::read_to_string(format!("/proc/{}/oom_score_adj", p.pid())).unwrap();
    assert_eq!(std::fs::read_to_string("/proc/self/oom_score_adj").unwrap().trim(), "100", "the runner's own is left");
    assert_eq!(adj.trim(), "0", "the proxy is at 0, not at what it inherited");
    p.shutdown().await;
}

/// This process's uid and gid, from `/proc`: no `unsafe` for a test.
fn nix_uid() -> u32 {
    status_field("Uid:")
}

fn nix_gid() -> u32 {
    status_field("Gid:")
}

fn status_field(name: &str) -> u32 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = text.lines().find(|l| l.starts_with(name)).unwrap();
    line[name.len()..].split_whitespace().next().unwrap().parse().unwrap()
}
