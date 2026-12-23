//! Direct integration tests for the `hostside-pty` binary: PTY shell relay,
//! window resize, exit status, letting go of the terminal, timeouts, and stop
//! signals. The helper runs in the Linux sandbox image, so these tests are Linux-only.

#![cfg(target_os = "linux")]

#[path = "../src/frame.rs"]
mod frame;
mod retry;

use frame::{exit_status, frame as encode_frame, parse_ready, winch, Frames, DATA, EXIT};
use std::fs::Permissions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn pty_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hostside-pty")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hs-pty-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    // Sticky 01700 works regardless of ambient umask and whether tests run as root or non-root.
    std::fs::set_permissions(&dir, Permissions::from_mode(0o1700)).unwrap();
    dir
}

/// Reads the ready line (`hostside-helper ready <PATH>\n`) and returns `<PATH>`.
fn wait_ready(child: &mut Child) -> PathBuf {
    let mut line = String::new();
    let mut so = child.stdout.take().unwrap();
    let mut b = [0u8; 1];
    while !line.ends_with('\n') {
        assert_eq!(so.read(&mut b).unwrap(), 1, "the helper ended before it was ready: {line:?}");
        line.push(b[0] as char);
    }
    let path = parse_ready(&line).unwrap_or_else(|| panic!("bad ready line: {line:?}"));
    PathBuf::from(path)
}

/// The helper itself: a shell on its pseudo-terminal, a resize, the exit status,
/// private directory and socket permissions, and cleanup of both.
#[test]
fn the_helper_runs_a_shell() {
    let dir = temp_dir("shell");
    let sock = dir.join("t.sock");
    let mut child = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--rows", "30", "--cols", "100", "--wait", "20", "--"])
        .args(["sh", "-c", "stty size; read line; stty size; echo got:$line; exit 3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let actual_sock = wait_ready(&mut child);
    let priv_dir = actual_sock.parent().unwrap().to_path_buf();
    assert_eq!(priv_dir.parent(), Some(dir.as_path()), "socket lives in a private dir under base dir");
    let priv_name = priv_dir.file_name().unwrap().to_str().unwrap();
    assert!(
        priv_name.starts_with(".hostside-") && priv_name.len() == ".hostside-".len() + 6,
        "unexpected private dir name: {priv_name}"
    );

    let priv_meta = std::fs::symlink_metadata(&priv_dir).unwrap();
    assert!(priv_meta.file_type().is_dir() && !priv_meta.file_type().is_symlink());
    assert_eq!(priv_meta.permissions().mode() & 0o7777, 0o700);
    assert_eq!(priv_meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(std::fs::symlink_metadata(&actual_sock).unwrap().permissions().mode() & 0o777, 0o600);

    let mut s = UnixStream::connect(&actual_sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut frames = Frames::default();
    let mut text = String::new();
    let mut status = None;
    let mut sent = false;
    let mut chunk = [0u8; 4096];
    while status.is_none() {
        let n = retry::read(&mut s, &mut chunk).unwrap();
        assert!(n > 0, "the helper closed without a status: {text:?}");
        for (k, p) in frames.push(&chunk[..n]).unwrap() {
            match k {
                DATA => text.push_str(&String::from_utf8_lossy(&p)),
                EXIT => status = exit_status(&p),
                _ => {}
            }
        }
        if !sent && text.contains("30 100") {
            s.write_all(&winch(50, 132)).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            s.write_all(&encode_frame(DATA, b"hello\r")).unwrap();
            sent = true;
        }
    }
    assert_eq!(status, Some(3), "{text:?}");
    assert!(text.contains("30 100") && text.contains("50 132") && text.contains("got:hello"), "{text:?}");
    assert_eq!(child.wait().unwrap().code(), Some(3));
    assert!(!actual_sock.exists(), "the helper removed its socket");
    assert!(!priv_dir.exists(), "the helper removed its private dir");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A shell that lets go of its terminal and runs on: the helper stays running while
/// the client is there, and once the client goes it hangs the shell up and ends at once.
#[test]
fn a_shell_that_lets_go_of_its_terminal() {
    let dir = temp_dir("letgo");
    let sock = dir.join("t.sock");
    let mut child = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "20", "--"])
        .args(["sh", "-c", "echo letting-go; exec >/dev/null 2>&1 </dev/null; sleep 60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let actual_sock = wait_ready(&mut child);
    let priv_dir = actual_sock.parent().unwrap().to_path_buf();

    let mut s = UnixStream::connect(&actual_sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut frames = Frames::default();
    let mut text = String::new();
    let mut chunk = [0u8; 4096];
    while !text.contains("letting-go") {
        let n = retry::read(&mut s, &mut chunk).unwrap();
        assert!(n > 0, "the helper closed early: {text:?}");
        for (k, p) in frames.push(&chunk[..n]).unwrap() {
            if k == DATA {
                text.push_str(&String::from_utf8_lossy(&p));
            }
        }
    }
    std::thread::sleep(Duration::from_millis(500)); // the terminal is let go of by now
    assert!(child.try_wait().unwrap().is_none(), "helper must still be running after the pty is let go");
    let gone = Instant::now();
    drop(s);
    let status = child.wait().unwrap();
    assert!(gone.elapsed() < Duration::from_secs(5), "the helper waited for the shell: {:?}", gone.elapsed());
    assert_eq!(status.code(), Some(128 + libc::SIGHUP), "shell should be hung up with SIGHUP: {status:?}");
    assert!(!actual_sock.exists());
    assert!(!priv_dir.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sigterm_before_connect_exits_cleanly_and_unlinks() {
    let dir = temp_dir("sigwait");
    let sock = dir.join("t.sock");
    let mut child = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "20"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let actual_sock = wait_ready(&mut child);
    let priv_dir = actual_sock.parent().unwrap().to_path_buf();

    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(128 + libc::SIGTERM), "{err}");
    assert!(err.contains("stopped by signal") && err.contains("before anyone connected"), "{err}");
    assert!(!actual_sock.exists(), "socket removed after SIGTERM while waiting");
    assert!(!priv_dir.exists(), "private dir removed after SIGTERM while waiting");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sigterm_during_session_hangs_up_shell() {
    let dir = temp_dir("sigrun");
    let sock = dir.join("t.sock");
    let mut child = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "20", "--", "sh", "-c", "echo ready-shell; sleep 60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let actual_sock = wait_ready(&mut child);
    let priv_dir = actual_sock.parent().unwrap().to_path_buf();

    let mut s = UnixStream::connect(&actual_sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut frames = Frames::default();
    let mut text = String::new();
    let mut chunk = [0u8; 4096];
    while !text.contains("ready-shell") {
        let n = retry::read(&mut s, &mut chunk).unwrap();
        assert!(n > 0, "the helper closed early: {text:?}");
        for (k, p) in frames.push(&chunk[..n]).unwrap() {
            if k == DATA {
                text.push_str(&String::from_utf8_lossy(&p));
            }
        }
    }
    let t0 = Instant::now();
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(t0.elapsed() < Duration::from_secs(5), "hung up promptly: {:?}", t0.elapsed());
    assert!(err.contains("stopped by signal"), "{err}");
    assert_eq!(out.status.code(), Some(128 + libc::SIGHUP), "{out:?}");
    assert!(!actual_sock.exists());
    assert!(!priv_dir.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn accept_timeout_exits_124_and_unlinks() {
    let dir = temp_dir("timeout");
    let sock = dir.join("t.sock");
    let out = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "0.1"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(124), "{err}");
    assert!(err.contains("nobody connected"), "{err}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "socket and private dir removed on accept timeout");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_command_exits_127_on_pty() {
    let dir = temp_dir("nocmd");
    let sock = dir.join("t.sock");
    let mut child = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "20", "--", "/nonexistent/hostside-no-such-bin"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let actual_sock = wait_ready(&mut child);
    let priv_dir = actual_sock.parent().unwrap().to_path_buf();

    let mut s = UnixStream::connect(&actual_sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut frames = Frames::default();
    let mut text = String::new();
    let mut status = None;
    let mut chunk = [0u8; 4096];
    while status.is_none() {
        let n = retry::read(&mut s, &mut chunk).unwrap();
        assert!(n > 0, "the helper closed without a status: {text:?}");
        for (k, p) in frames.push(&chunk[..n]).unwrap() {
            match k {
                DATA => text.push_str(&String::from_utf8_lossy(&p)),
                EXIT => status = exit_status(&p),
                _ => {}
            }
        }
    }
    assert_eq!(status, Some(127), "{text:?}");
    assert!(text.contains("hostside-helper: cannot run /nonexistent/hostside-no-such-bin"), "{text:?}");
    assert_eq!(child.wait().unwrap().code(), Some(127));
    assert!(!priv_dir.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refuses_symlink_socket_parent() {
    let dir = temp_dir("symlink");
    let real = dir.join("real");
    let link = dir.join("link");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let sock = link.join("t.sock");
    let out = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "5"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(err.lines().count(), 1, "expected one line on stderr: {err:?}");
    assert!(err.contains("symlink"), "{err}");
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0, "nothing created through symlink");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refuses_non_sticky_socket_parent() {
    let dir = temp_dir("nosticky");
    // A /work-like world-writable directory without the sticky bit must be refused.
    std::fs::set_permissions(&dir, Permissions::from_mode(0o777)).unwrap();
    let sock = dir.join("t.sock");
    let out = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "5"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(err.lines().count(), 1, "expected one line on stderr: {err:?}");
    assert!(err.contains("sticky"), "{err}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "nothing created in unsafe parent");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refuses_foreign_owner_and_non_sticky_root_parent() {
    if unsafe { libc::geteuid() } != 0 {
        return; // chown to another uid / root-owned temp dir requires root
    }
    let dir = temp_dir("rootparent");
    // 1. Root-owned directory without sticky bit (even if not world-writable).
    std::fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    let sock = dir.join("t.sock");
    let out = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "5"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(err.lines().count(), 1, "expected one line on stderr: {err:?}");
    assert!(err.contains("sticky"), "{err}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    // 2. Sticky directory owned by another uid.
    let foreign = dir.join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    std::fs::set_permissions(&foreign, Permissions::from_mode(0o1777)).unwrap();
    let c_foreign = std::ffi::CString::new(foreign.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::chown(c_foreign.as_ptr(), 65534, 65534) }, 0);
    let sock = foreign.join("t.sock");
    let out = Command::new(pty_bin())
        .args(["--sock", sock.to_str().unwrap(), "--wait", "5"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert_eq!(err.lines().count(), 1, "expected one line on stderr: {err:?}");
    assert!(err.contains("owned by uid 65534"), "{err}");
    assert_eq!(std::fs::read_dir(&foreign).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn child_inherits_empty_signal_mask() {
    let dir = temp_dir("sigmask");
    let sock = dir.join("t.sock");
    let mut cmd = Command::new(pty_bin());
    cmd.args(["--sock", sock.to_str().unwrap(), "--wait", "20", "--", "sh", "-c", "grep ^SigBlk /proc/self/status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Block SIGUSR1 in the helper; the spawned shell must still start with an empty mask.
    unsafe {
        cmd.pre_exec(|| {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let actual_sock = wait_ready(&mut child);
    let mut s = UnixStream::connect(&actual_sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut frames = Frames::default();
    let mut text = String::new();
    let mut status = None;
    let mut chunk = [0u8; 4096];
    while status.is_none() {
        let n = retry::read(&mut s, &mut chunk).unwrap();
        assert!(n > 0, "the helper closed without a status: {text:?}");
        for (k, p) in frames.push(&chunk[..n]).unwrap() {
            match k {
                DATA => text.push_str(&String::from_utf8_lossy(&p)),
                EXIT => status = exit_status(&p),
                _ => {}
            }
        }
    }
    assert_eq!(status, Some(0), "{text:?}");
    assert!(text.contains("0000000000000000"), "expected empty SigBlk in child: {text:?}");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}
