//! Inbound persistent `/v1/sandboxes/{name}/stream` tests (`R-12`, `H-13`, `Q-35`):
//! upgrade handshake, Unix & loopback TCP round-trip + half-close, `H-13`
//! refusals, `long_calls_max` accounting, `stream_byte_cap` exemption,
//! non-busy + throttled `last_used` + clean idle-stop EOF, and audit rows.

mod common;
use common::*;

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn upgrade_req(path: &str) -> Req<'_> {
    let mut r = Req::new("POST", path);
    r.headers.push(("connection", "upgrade".into()));
    r.headers.push(("upgrade", "sb-stream".into()));
    r
}

/// A port of this host's loopback where nothing listens, for as long as
/// this lives: a socket bound to it and never listening. A connection to
/// it is refused, and no other test in this binary can be given the port
/// meanwhile. (A listener bound to port 0 and dropped frees its port at
/// once for the next binder, which under `cargo test` is now and then
/// another test's server, and the request meant to meet nothing is answered
/// by it.)
///
/// The socket is left without `SO_REUSEADDR`, as `TcpSocket` makes it:
/// with that option on two sockets, Linux lets a listener bind the very
/// same address while the other is bound and not listening.
struct ClosedPort(tokio::net::TcpSocket);

impl ClosedPort {
    fn new() -> ClosedPort {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        ClosedPort(socket)
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }
}

async fn open_stream(h: &H, client: &str, path: &str) -> UnixStream {
    open_stream_as(h, client, path, "sb-stream").await
}

async fn open_stream_as(h: &H, client: &str, path: &str, token: &str) -> UnixStream {
    let mut s = UnixStream::connect(h.sock(client)).await.unwrap();
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: broker\r\nConnection: upgrade\r\nUpgrade: {token}\r\nContent-Length: 0\r\n\r\n"
    );
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        s.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("connection: upgrade"), "{head}");
    assert!(head.to_ascii_lowercase().contains(&format!("upgrade: {token}")), "{head}");
    s
}

#[tokio::test]
async fn handshake_validation_and_not_running() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;

    // Missing Upgrade / Connection headers -> 400.
    let r = h.call("assistant", "POST", &sb(&name, "/stream?port=8080"), None).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));

    // Wrong Upgrade token -> 400.
    let path = sb(&name, "/stream?port=8080");
    let mut bad = Req::new("POST", &path);
    bad.headers.push(("connection", "upgrade".into()));
    bad.headers.push(("upgrade", "websocket".into()));
    let r = h.send("assistant", &bad).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));

    // Missing or conflicting query targets -> 400.
    let r = h.send("assistant", &upgrade_req(&sb(&name, "/stream"))).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, "/stream?unix=/run/bot/a.sock&port=8080")))
        .await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, "/stream?port=notaport")))
        .await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));

    // Stopped sandbox -> 409 broker_not_running.
    h.stop("assistant", &name).await;
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, "/stream?port=8080")))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"));
}

#[tokio::test]
async fn non_empty_body_and_missing_or_closed_targets() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;

    // Non-empty body on /stream -> 400 broker_bad_request before opening agent.
    let connects_before = h.frames_to("connect").len();
    let path = sb(&name, "/stream?port=8080");
    let mut with_body = upgrade_req(&path).json(&json!({"hello": "world"}));
    with_body.body = b"abc".to_vec();
    let r = h.send("assistant", &with_body).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    assert_eq!(h.frames_to("connect").len(), connects_before);

    // Missing Unix socket -> 404 broker_no_such_file (not 500).
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, "/stream?unix=/run/bot/missing.sock")))
        .await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_no_such_file"));

    // Closed loopback TCP port -> 502 broker_upstream (not 500).
    let closed = ClosedPort::new();
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, &format!("/stream?port={}", closed.port()))))
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
}

#[tokio::test]
async fn guest_half_close_then_idle_stop_releases_long_call_slot() {
    let h = start_with(|s| {
        s.replace(
            "extend_max_ms = 600000\n",
            "extend_max_ms = 600000\nlong_calls_max = 1\n",
        )
    })
    .await;
    let name = h.create("assistant", json!({"persistent": true})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        s.write_all(b"hi").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let _ = done_rx.recv();
    });

    let mut s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hi");

    // Client stays quiet (write half still open); VM is idle-stopped.
    h.sweep(700).await;
    assert_eq!(h.status_of(&name), "stopped");

    // Stream task must notice agent EOF even after TUNNEL_FIN and release its long_calls_max permit.
    let want0 = "hostside_long_calls{client=\"assistant\"} 0\n";
    for _ in 0..200 {
        if h.metrics().await.contains(want0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want0), "{}", h.metrics().await);

    let _ = done_tx.send(());
    srv.join().unwrap();
}

#[tokio::test]
async fn unix_and_tcp_round_trip_half_close_and_audit() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;

    // 1. Unix socket target with multi-message RPC + clean half-close.
    let host_sock = h.dir.join("bot-rpc.sock");
    let unix_listener = UnixListener::bind(&host_sock).unwrap();
    h.fake
        .lock()
        .unwrap()
        .unix_targets
        .insert("/run/bot/rpc.sock".into(), host_sock);
    let unix_srv = std::thread::spawn(move || {
        let (mut s, _) = unix_listener.accept().unwrap();
        let mut buf = [0u8; 64];
        for _ in 0..2 {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0);
            s.write_all(b"ack:").unwrap();
            s.write_all(&buf[..n]).unwrap();
        }
        // Wait for client half-close EOF, then send final trailer before closing.
        assert_eq!(s.read(&mut buf).unwrap(), 0);
        s.write_all(b"bye").unwrap();
    });

    let mut s = open_stream(&h, "assistant", &sb(&name, "/stream?unix=/run/bot/rpc.sock")).await;
    for msg in [&b"one"[..], &b"two"[..]] {
        s.write_all(msg).await.unwrap();
        let mut got = vec![0u8; 4 + msg.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..4], b"ack:");
        assert_eq!(&got[4..], msg);
    }
    s.shutdown().await.unwrap();
    let mut tail = Vec::new();
    s.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"bye");
    unix_srv.join().unwrap();

    // 2. Loopback TCP target echo + half-close.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let tcp_srv = std::thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        let mut buf = [0u8; 128];
        let mut total = Vec::new();
        loop {
            let n = s.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            total.extend_from_slice(&buf[..n]);
        }
        s.write_all(&total).unwrap();
    });

    let mut s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    s.write_all(b"hello-tcp").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hello-tcp");
    tcp_srv.join().unwrap();

    // Verify audit rows recorded with kind "stream" and bounded target details.
    let db = h.db();
    let mut st = db
        .prepare("SELECT details FROM audit WHERE kind = 'stream' ORDER BY id")
        .unwrap();
    let rows: Vec<Value> = st
        .query_map([], |r| {
            let s: String = r.get(0)?;
            Ok(serde_json::from_str(&s).unwrap())
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0], json!({"unix": "/run/bot/rpc.sock"}));
    assert_eq!(rows[1], json!({"port": port}));
}

#[tokio::test]
async fn h13_refusals_return_403_broker_refused() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;

    let connects_before = h.frames_to("connect").len();
    for query in [
        "unix=/run/hostside/cap.sock",
        "unix=/run/hostside",
        "unix=/run/sb/cap.sock",
        "unix=/run/sb",
        "unix=/work/.sb/x",
        "unix=/work/.sb",
        "unix=/etc/passwd",
        "unix=/tmp/foo.sock",
        "unix=/run/bot/../sb/cap.sock",
        "port=0",
        "port=1080",
        "port=2500",
    ] {
        let r = h
            .send("assistant", &upgrade_req(&sb(&name, &format!("/stream?{query}"))))
            .await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (403, "broker_refused"),
            "{query}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }
    assert_eq!(
        h.frames_to("connect").len(),
        connects_before,
        "broker pre-checks refused before touching the guest"
    );

    // Also verify guest-side `code::REFUSED` (e.g. symlink escape caught by hostside-agent)
    // maps to 403 broker_refused and leaves only {"refused":"broker_refused"} in audit.
    h.fake.lock().unwrap().refuse_next_connect = true;
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, "/stream?unix=/run/bot/symlink.sock")))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"));
    assert_eq!(h.frames_to("connect").len(), connects_before + 1);

    let details: String = h.sql("SELECT details FROM audit WHERE kind = 'stream' ORDER BY id DESC LIMIT 1");
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap(), json!({"refused": "broker_refused"}));
}

#[tokio::test]
async fn long_calls_cap_enforced_and_released_on_close() {
    let h = Arc::new(
        start_with(|s| {
            s.replace(
                "extend_max_ms = 600000\n",
                "extend_max_ms = 600000\nlong_calls_max = 2\n",
            )
        })
        .await,
    );
    let name = h.create("assistant", json!({})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let _srv = std::thread::spawn(move || {
        while let Ok((mut s, _)) = tcp_listener.accept() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let s1 = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    let s2 = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;

    let want = "hostside_long_calls{client=\"assistant\"} 2\n";
    for _ in 0..100 {
        if h.metrics().await.contains(want) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want), "{}", h.metrics().await);

    // A 3rd /stream is refused at once with broker_quota (cap: long_calls).
    let r = h
        .send("assistant", &upgrade_req(&sb(&name, &format!("/stream?port={port}"))))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "long_calls");

    // Closing one stream frees its slot.
    drop(s1);
    let want1 = "hostside_long_calls{client=\"assistant\"} 1\n";
    for _ in 0..200 {
        if h.metrics().await.contains(want1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want1), "{}", h.metrics().await);

    let s3 = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    drop(s2);
    drop(s3);
}

#[tokio::test]
async fn exempt_from_stream_byte_cap() {
    let h = start().await;
    // base_config sets stream_byte_cap = 4096.
    assert_eq!(h.app.cfg.limits.stream_byte_cap, 4096);
    let name = h.create("assistant", json!({})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = s.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            s.write_all(&buf[..n]).unwrap();
        }
    });

    let s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    let payload = vec![b'A'; 65536];
    let mut s_read = tokio::io::split(s);
    let send_len = payload.len();
    let write_task = tokio::spawn(async move {
        s_read.1.write_all(&payload).await.unwrap();
        s_read.1.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    s_read.0.read_to_end(&mut echoed).await.unwrap();
    write_task.await.unwrap();
    assert_eq!(echoed.len(), send_len);
    assert!(echoed.iter().all(|&b| b == b'A'));
    srv.join().unwrap();
}

#[tokio::test]
async fn non_busy_throttled_last_used_and_idle_stop_eof() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;

    let host_sock = h.dir.join("daemon.sock");
    let listener = UnixListener::bind(&host_sock).unwrap();
    h.fake
        .lock()
        .unwrap()
        .unix_targets
        .insert("/run/bot/daemon.sock".into(), host_sock);
    let _srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 64];
        while let Ok(n) = s.read(&mut buf) {
            if n == 0 || s.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });

    let mut s = open_stream(&h, "assistant", &sb(&name, "/stream?unix=/run/bot/daemon.sock")).await;
    let opened_at: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert!(opened_at > 0);

    // Move last_used back 500s; first active I/O bumps last_used immediately.
    let stale = hostsided::now() - 500;
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![stale, &name]);
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    let bumped: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert!(bumped > stale, "expected active I/O to bump last_used ({bumped} > {stale})");

    // Within 30s, further I/O is throttled and does not rewrite last_used.
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![stale, &name]);
    s.write_all(b"pong").await.unwrap();
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    let throttled: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(throttled, stale, "touch should be throttled within 30s");

    // Silent /stream does NOT hold busy(), so sweep past idle_secs (600s) stops the VM
    // and delivers clean EOF on the open stream.
    h.sweep(700).await;
    assert_eq!(h.status_of(&name), "stopped");
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut rest))
        .await
        .expect("stream should hit EOF when VM stops")
        .unwrap();
    assert_eq!(n, 0);
}

/// F-8: Once the client closes a `/stream`, a silent guest cannot hold the
/// `long_calls_max` permit indefinitely; after the linger timeout, the broker
/// sends `TUNNEL_RST` and ends both halves, releasing the permit.
#[tokio::test]
async fn client_closed_stream_with_silent_guest_releases_long_call_slot() {
    let h = start_with(|s| {
        s.replace(
            "extend_max_ms = 600000\n",
            "extend_max_ms = 600000\nlong_calls_max = 1\n",
        )
    })
    .await;
    h.app.set_stream_linger(Duration::from_millis(100));
    let name = h.create("assistant", json!({})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let srv = std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((s, _)) = tcp_listener.accept() {
            held.push(s);
            if done_rx.try_recv().is_ok() {
                break;
            }
        }
    });

    let s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    let want1 = "hostside_long_calls{client=\"assistant\"} 1\n";
    for _ in 0..100 {
        if h.metrics().await.contains(want1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want1), "{}", h.metrics().await);

    // Client drops/closes the stream completely while the guest stays silent.
    drop(s);

    // Linger expires promptly (~100ms), sends TUNNEL_RST, and releases the permit.
    let want0 = "hostside_long_calls{client=\"assistant\"} 0\n";
    for _ in 0..100 {
        if h.metrics().await.contains(want0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want0), "{}", h.metrics().await);

    // The permit is truly free: a second stream opens cleanly.
    let s2 = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    drop(s2);
    for _ in 0..100 {
        if h.metrics().await.contains(want0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(h.metrics().await.contains(want0), "{}", h.metrics().await);

    let _ = done_tx.send(());
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    srv.join().unwrap();
}

/// HS-140: guest→client bytes on `/stream` refresh `last_used` too, under the relay's one
/// 30 s throttle (F-9, which kept them from it, is taken back): the broker does not see what
/// crosses a stream, so a stream that moves is use, whichever way the bytes go.
#[tokio::test]
async fn guest_bytes_refresh_last_used_too() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let (send_tx, send_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        for _ in 0..2 {
            let _ = send_rx.recv();
            let _ = s.write_all(b"noisy-guest");
        }
        let _ = done_rx.recv();
    });

    let mut s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    let mut buf = [0u8; 11];

    // Backdate last_used by 500s, then have the guest push bytes with zero client writes.
    let stale = hostsided::now() - 500;
    h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![stale, &name],
    );
    send_tx.send(()).unwrap();
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"noisy-guest");
    let after_guest_bytes: i64 =
        h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert!(
        after_guest_bytes > stale,
        "guest→client bytes refresh last_used ({after_guest_bytes} > {stale})"
    );

    // So a stream whose guest sends is use: nine minutes on the sandbox is not idle, where
    // the backdated row would have had it stopped.
    h.sweep(9 * 60).await;
    assert_eq!(h.status_of(&name), "running", "not idle since the guest's bytes");

    // Within 30 s, more guest bytes are throttled, as the client's are: one touch a stream,
    // whichever way the bytes went.
    h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![stale, &name],
    );
    send_tx.send(()).unwrap();
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"noisy-guest");
    let throttled: i64 =
        h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(throttled, stale, "the same 30 s throttle");

    let _ = done_tx.send(());
    srv.join().unwrap();
}

/// The sweep decides an idle stop on the row as it stands once its read of the runner's counts
/// is over, not on the row it listed before (HS-140, round 3): a `/stream`'s touch takes no lock
/// (Q-35), so bytes that cross while the read waits move `last_used` before the sweep takes the
/// row's lock, and the row it reads under it is no longer idle: not stopped (round 5: the read
/// is made under no row lock, before the loop that holds each row).
#[tokio::test]
async fn guest_bytes_during_the_sweeps_network_read_keep_an_idle_sandbox_running() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp_listener.local_addr().unwrap().port();
    let (send_tx, send_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let srv = std::thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        let _ = send_rx.recv();
        let _ = s.write_all(b"noisy-guest");
        let _ = done_rx.recv();
    });
    let mut s = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;

    // Idle by its row, 700 s unused; the sweep's read of its counts is held at the runner until
    // the guest has sent.
    h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![hostsided::now() - 700, &name],
    );
    let held = Hold::new(format!("GET /v1/vms/{}/network", h.vm_id(&name)));
    h.fake.lock().unwrap().holds.push(held.clone());
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now()).await });
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the sweep's read of the counts");

    // The guest sends while the sweep waits on the runner: a touch that takes no lock.
    send_tx.send(()).unwrap();
    let mut buf = [0u8; 11];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"noisy-guest");
    let last: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert!(hostsided::now() - last < 600, "touched while the sweep waits on the runner: no lock");

    // The read answers (nothing crossed the proxy: no keep for activity), and the sweep takes
    // the row's lock and reads it as it stands now: not idle, so not stopped.
    held.open.notify_one();
    tokio::time::timeout(Duration::from_secs(10), sweep).await.unwrap().unwrap();
    assert_eq!(h.status_of(&name), "running", "not stopped on the stale row");
    assert!(h.notices("assistant").await.is_empty(), "no idle stop");

    let _ = done_tx.send(());
    srv.join().unwrap();
}

/// A stream of one long-call slot, toward a guest that takes the tunnel and reads nothing of it.
async fn deaf_stream(h: &H, linger_ms: u64) -> UnixStream {
    h.app.set_stream_linger(Duration::from_millis(linger_ms));
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().deaf_tunnel = true;
    let s = open_stream(h, "assistant", &sb(&name, "/stream?port=8080")).await;
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n"));
    s
}

async fn one_long_call() -> H {
    start_with(|s| s.replacen("extend_max_ms = 600000\n", "extend_max_ms = 600000\nlong_calls_max = 1\n", 1)).await
}

/// Whether the client's long-call slot comes back within five seconds.
async fn slot_back(h: &H) -> bool {
    for _ in 0..100 {
        if h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 0\n") {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// More than the buffers between the broker and a guest's agent hold, so the broker's write
/// toward a guest that reads nothing blocks; less than those and what the broker reads ahead
/// of a blocked write (1 MiB) hold together, so the client is still being read.
const BLOCKS_A_WRITE: usize = 960 << 10;

/// A reader in the guest may pause for longer than the linger while its client is there: the
/// stream waits for it, and what the client sent arrives when the reader goes on.
#[tokio::test]
async fn a_guest_whose_reader_pauses_keeps_its_stream_while_the_client_is_there() {
    let h = one_long_call().await;
    let mut s = deaf_stream(&h, 300).await;
    tokio::time::timeout(Duration::from_secs(10), s.write_all(&vec![7u8; BLOCKS_A_WRITE]))
        .await
        .expect("the client's bytes were not read ahead of the guest")
        .unwrap();
    // Five lingers on, the stream is still there.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n"), "a paused reader lost its stream");
    h.fake.lock().unwrap().deaf_tunnel = false;
    for _ in 0..500 {
        if h.fake.lock().unwrap().tunnel_taken == BLOCKS_A_WRITE {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(h.fake.lock().unwrap().tunnel_taken, BLOCKS_A_WRITE, "what the client sent did not all arrive");
    drop(s);
    assert!(slot_back(&h).await);
}

/// The audit's case: the guest stops reading and the client goes. The broker's write toward
/// the guest is blocked, and the client's going is seen all the same: its slot is back.
#[tokio::test]
async fn a_guest_that_stops_reading_does_not_keep_the_slot_of_a_client_that_went() {
    let h = one_long_call().await;
    let mut s = deaf_stream(&h, 300).await;
    tokio::time::timeout(Duration::from_secs(10), s.write_all(&vec![7u8; BLOCKS_A_WRITE])).await.expect("not read ahead").unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(h.metrics().await.contains("hostside_long_calls{client=\"assistant\"} 1\n"));
    drop(s);
    assert!(slot_back(&h).await, "the slot of a stream whose client went and whose guest reads nothing was not given back");
    h.fake.lock().unwrap().deaf_tunnel = false;
}

/// A client that sends more than is read ahead of a blocked write is read no more, so its
/// going would not be seen: from there a frame the guest does not take within the linger ends
/// the stream, client or no client, and its `long_calls_max` slot is back.
#[tokio::test]
async fn a_guest_that_stops_reading_a_stream_does_not_keep_its_slot() {
    let h = start_with(|s| {
        s.replacen(
            "extend_max_ms = 600000\n",
            "extend_max_ms = 600000\nlong_calls_max = 1\n",
            1,
        )
    })
    .await;
    h.app.set_stream_linger(Duration::from_millis(300));
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().deaf_tunnel = true;
    let mut s = open_stream(&h, "assistant", &sb(&name, "/stream?port=8080")).await;
    let want1 = "hostside_long_calls{client=\"assistant\"} 1\n";
    assert!(h.metrics().await.contains(want1));
    // More than the buffers on the way hold: the broker's write to the agent cannot finish.
    let big = vec![0u8; 8 << 20];
    let _ = tokio::time::timeout(Duration::from_secs(3), s.write_all(&big)).await;
    let want0 = "hostside_long_calls{client=\"assistant\"} 0\n";
    let mut back = false;
    for _ in 0..100 {
        if h.metrics().await.contains(want0) {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(back, "the slot of a stream whose guest reads nothing was not given back");
    h.fake.lock().unwrap().deaf_tunnel = false;
}

/// compat(HS-36): both names of the stream token upgrade, and the 101 answers with the one sent.
#[tokio::test]
async fn both_stream_tokens_upgrade_and_are_answered_alike() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    for token in ["hostside-stream", "sb-stream"] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"hi").unwrap();
        });
        let mut s = open_stream_as(&h, "assistant", &sb(&name, &format!("/stream?port={port}")), token).await;
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got).await;
        assert_eq!(got, b"hi", "{token}");
        srv.join().unwrap();
    }
}

#[tokio::test]
async fn broker_sends_hostside_agent_upgrade_to_runner() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (_socket, _) = listener.accept().unwrap();
    });
    let _stream = open_stream(&h, "assistant", &sb(&name, &format!("/stream?port={port}"))).await;
    server.join().unwrap();
    let requests = h.fake.lock().unwrap().requests.clone();
    let opens: Vec<_> = requests.iter().filter(|r| r.path.ends_with("/open")).collect();
    assert!(!opens.is_empty(), "broker did not open a runner connection");
    for open in opens {
        assert_eq!(open.upgrade.as_deref(), Some("hostside-agent"), "{open:?}");
    }
}
