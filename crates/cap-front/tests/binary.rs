//! Binary integration tests for `hostside-gateway-front` (`fd 3`, stdin/stdout JSON-line control,
//! `revoke`, `counters`, `shutdown`, bad lines, missing `--front`, and `uid 0` check).

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hostside-gateway-front"))
}

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 || libc::geteuid() == 0 }
}

fn temp_dir(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "hostside-gateway-front-bin-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_with_fd3(listener: &StdUnixListener, front_sock: &std::path::Path) -> std::process::Child {
    let raw = listener.as_raw_fd();
    let mut cmd = Command::new(bin_path());
    cmd.arg("--front")
        .arg(front_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if raw == 3 {
                if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn().unwrap()
}

#[tokio::test]
async fn binary_control_protocol_revoke_counters_and_shutdown() {
    if is_root() {
        eprintln!("skipping: hostside-gateway-front refuses uid 0");
        return;
    }
    let dir = temp_dir("ctrl");
    let guest_sock = dir.join("v.sock_1081");
    let front_sock = dir.join("front.sock");

    let upstream_listener = UnixListener::bind(&front_sock).unwrap();
    let started = Arc::new(Notify::new());
    let s2 = Arc::clone(&started);
    let dropped = Arc::new(Notify::new());
    let d2 = Arc::clone(&dropped);
    let srv = tokio::spawn(async move {
        // 1st connection: quick HTTP 200 response.
        let (mut c1, _) = upstream_listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = c1.read(&mut buf).await;
        c1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        drop(c1);

        // 2nd connection: hangs until client drops on revoke.
        let (mut c2, _) = upstream_listener.accept().await.unwrap();
        let _ = c2.read(&mut buf).await;
        s2.notify_one();
        while let Ok(n) = c2.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        d2.notify_one();
    });

    let listener = StdUnixListener::bind(&guest_sock).unwrap();
    let mut child = spawn_with_fd3(&listener, &front_sock);
    drop(listener);

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(ready, serde_json::json!({"ready": true}));

    // 1. Normal request over guest socket.
    let mut g1 = UnixStream::connect(&guest_sock).await.unwrap();
    let req = b"GET /_grants HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n";
    g1.write_all(&hostside_frame::head(req.len() + 1)).await.unwrap();
    g1.write_all(&[hostside_frame::ty::TUNNEL_DATA]).await.unwrap();
    g1.write_all(req).await.unwrap();
    g1.write_all(&[0, 0, 0, 1, hostside_frame::ty::TUNNEL_FIN]).await.unwrap();

    let mut resp = Vec::new();
    loop {
        let mut h = [0u8; 5];
        g1.read_exact(&mut h).await.unwrap();
        let len = hostside_frame::length(h[..4].try_into().unwrap()).unwrap();
        let mut p = vec![0u8; len - 1];
        g1.read_exact(&mut p).await.unwrap();
        if h[4] == hostside_frame::ty::TUNNEL_DATA {
            resp.extend_from_slice(&p);
        } else if h[4] == hostside_frame::ty::TUNNEL_FIN {
            break;
        }
    }
    let resp = String::from_utf8(resp).unwrap();
    assert!(resp.ends_with("ok"), "{resp:?}");

    // 2. Counters op after g1 closed: tunnels_open returned to 0, requests == 1.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        writeln!(stdin, r#"{{"op":"counters"}}"#).unwrap();
        stdin.flush().unwrap();
        line.clear();
        stdout.read_line(&mut line).unwrap();
        let c: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(c["counters"]["requests"], 1);
        if c["counters"]["tunnels_open"] == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "tunnels_open did not return to 0: {c}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. Hanging request + counters shows tunnels_open == 1 + revoke op.
    let mut g2 = UnixStream::connect(&guest_sock).await.unwrap();
    let req2 = b"POST /call/hang HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n";
    g2.write_all(&hostside_frame::head(req2.len() + 1)).await.unwrap();
    g2.write_all(&[hostside_frame::ty::TUNNEL_DATA]).await.unwrap();
    g2.write_all(req2).await.unwrap();
    started.notified().await;

    writeln!(stdin, r#"{{"op":"counters"}}"#).unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let c_open: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(c_open["counters"]["tunnels_open"], 1);
    assert_eq!(c_open["counters"]["requests"], 2);

    writeln!(stdin, r#"{{"op":"revoke"}}"#).unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&line).unwrap(), serde_json::json!({"ok": true}));

    let mut h = [0u8; 5];
    g2.read_exact(&mut h).await.unwrap();
    assert_eq!(h, [0, 0, 0, 1, hostside_frame::ty::TUNNEL_RST]);
    tokio::time::timeout(Duration::from_secs(2), dropped.notified())
        .await
        .expect("upstream dropped on revoke");

    // 4. Shutdown op -> final counters, exit 0.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while {
        writeln!(stdin, r#"{{"op":"counters"}}"#).unwrap();
        stdin.flush().unwrap();
        line.clear();
        stdout.read_line(&mut line).unwrap();
        let c: serde_json::Value = serde_json::from_str(&line).unwrap();
        c["counters"]["tunnels_open"] != 0
    } {
        assert!(tokio::time::Instant::now() < deadline, "tunnels_open did not return to 0 after revoke");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    writeln!(stdin, r#"{{"op":"shutdown"}}"#).unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let final_c: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(final_c["counters"]["tunnels_open"], 0);
    assert_eq!(final_c["counters"]["requests"], 2);

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_refuses_bad_line_with_exit_2_and_missing_args_with_exit_1() {
    let out = Command::new(bin_path()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));

    if is_root() {
        let dir = temp_dir("uid0");
        let guest_sock = dir.join("v.sock_1081");
        let front_sock = dir.join("front.sock");
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let mut child = spawn_with_fd3(&listener, &front_sock);
        drop(listener);
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(1));
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    let dir = temp_dir("badline");
    let guest_sock = dir.join("v.sock_1081");
    let front_sock = dir.join("front.sock");
    let listener = StdUnixListener::bind(&guest_sock).unwrap();
    let mut child = spawn_with_fd3(&listener, &front_sock);
    drop(listener);

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert!(line.contains("ready"));

    writeln!(stdin, "not valid json").unwrap();
    stdin.flush().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(2));

    // Stdin EOF triggers clean shutdown with exit 0.
    let listener2 = StdUnixListener::bind(dir.join("v2.sock_1081")).unwrap();
    let mut child2 = spawn_with_fd3(&listener2, &front_sock);
    drop(listener2);
    let mut stdout2 = BufReader::new(child2.stdout.take().unwrap());
    let mut line2 = String::new();
    stdout2.read_line(&mut line2).unwrap();
    assert!(line2.contains("ready"));
    drop(child2.stdin.take());
    let status2 = child2.wait().unwrap();
    assert_eq!(status2.code(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}
