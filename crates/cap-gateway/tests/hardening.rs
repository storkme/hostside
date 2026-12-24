//! Regression tests for the reviews of Stages 2 to 4
//! (two reviews, 2026-12-02): each
//! was written by a review to show a defect, and now holds the fix.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use hostside_gateway::config::Config;
use hostside_gateway::{start, Running};
use hostside_runner::cap::{CapRegistry, Principal};

mod common;
use common::{call, request, uid, until};

static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static FLOOD_OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An answer that never ends.
struct Flood;
impl Body for Flood {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'f'; 64 << 10])))))
    }
}
impl Drop for Flood {
    fn drop(&mut self) {
        FLOOD_OPEN.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

async fn tool(req: Request<Incoming>) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let path = req.uri().path().to_string();
    SEEN.lock().unwrap().push(path.clone());
    if path.starts_with("/hang") {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if path.starts_with("/flood") {
        FLOOD_OPEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return Ok(Response::new(Flood.boxed()));
    }
    Ok(Response::new(Full::new(Bytes::from_static(b"done")).boxed()))
}

fn spawn_tool(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(tool)).await;
            });
        }
    });
}

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    running: Running,
    reg: Arc<CapRegistry>,
}

fn principal() -> Principal {
    Principal { client: "agent-a".into(), sandbox: "sw-a-1".into(), session: "s-1".into(), trusted: false }
}

impl Rig {
    async fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        let text = format!(
            r#"db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
runner_uid = {u}
[upstreams.tool]
kind = "unix"
socket = "{d}/tool.sock"
timeout_secs = 10
[capabilities."t.c"]
kind = "backend"
upstream = "tool"
methods = ["GET", "POST"]
allow_prefixes = ["/"]
ceiling = {{ per_day = 100, per_minute = 600, concurrent = 4, body_max_bytes = 1024, response_max_bytes = 1073741824 }}
[capabilities."t.big"]
kind = "backend"
upstream = "tool"
methods = ["POST"]
allow_prefixes = ["/"]
ceiling = {{ per_day = 100, per_minute = 600, concurrent = 4, body_max_bytes = 16777216, response_max_bytes = 1024 }}
[host_callers.helper]
listen = {{ path = "{d}/helper.sock", uid = {u} }}
grants = {{ "t.c" = {{}} }}
"#,
            u = uid()
        );
        let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e:?}"));
        spawn_tool(&dir.path().join("tool.sock"));
        let running = start(&cfg).await.unwrap();
        let reg = CapRegistry::new(dir.path().join("register.sock"), Some(uid()));
        reg.set_menu(3, uid(), principal(), json!({"t.c": {}})).await.unwrap();
        Rig { dir, cfg, running, reg }
    }

    fn front(&self) -> PathBuf {
        self.dir.path().join("front.sock")
    }

    async fn rows(&self) -> Vec<hostside_gateway::store::AuditRow> {
        self.running.gateway.store.flush().await;
        hostside_gateway::store::read(&self.cfg.db_path, &hostside_gateway::store::Query { limit: 100, ..Default::default() }).unwrap()
    }
}

/// A caller that hangs up while the gateway waits for the tool's answer: the
/// tool acted and the day was spent, so the call is counted as granted and
/// kept in the audit, with `end = "error"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_hangs_up_mid_call_is_still_audited_and_counted() {
    let rig = Rig::new().await;
    let mut s = UnixStream::connect(rig.front()).await.unwrap();
    s.write_all(&request("POST", "/call/t.c/hang/audited", &[], b"do-it")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(s);
    until("the tool saw the call", || SEEN.lock().unwrap().iter().any(|p| p == "/hang/audited")).await;
    assert_eq!(call(&rig.front(), &request("GET", "/call/t.c/normal", &[], b"")).await.status, 200);
    let mut rows = rig.rows().await;
    for _ in 0..20 {
        if rows.iter().any(|r| r.target == "/hang/audited") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        rows = rig.rows().await;
    }
    let hung = rows.iter().find(|r| r.target == "/hang/audited").unwrap_or_else(|| panic!("no row for the hung-up call: {rows:?}"));
    assert_eq!((hung.outcome.as_str(), hung.end), ("granted", "error"));
    let page = call(&rig.front(), &request("GET", "/_grants", &[], b"")).await.json();
    assert_eq!(page["capabilities"]["t.c"]["used_today"], 2, "the day counted both");
    // HS-59: the counts so far, read over register.sock, leave the slot held.
    let so_far = rig.reg.counts(3).await.expect("the gateway gives its counts");
    assert_eq!(so_far["t.c"].granted, 2);
    assert_eq!(rig.reg.counts(3).await.expect("again")["t.c"].granted, 2);
    assert_eq!(rig.reg.counts(4).await, Some(Default::default()), "a slot not registered has none");
    assert_eq!(call(&rig.front(), &request("GET", "/call/t.c/normal", &[], b"")).await.status, 200, "still granted");
    let caps = rig.reg.clear(3).await;
    assert_eq!(caps["t.c"].granted, 3, "the session's counters count all three");
}

/// A caller that stops reading its answer is cut when its grant goes, even
/// though nothing polls the answer's body any more: the call's in-flight place
/// and its tool's connection are freed, and its row says `revoked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_stops_reading_is_cut_by_its_revoke() {
    let rig = Rig::new().await;
    let mut s = UnixStream::connect(rig.front()).await.unwrap();
    s.write_all(&request("GET", "/call/t.c/flood", &[], b"")).await.unwrap();
    let mut head = [0u8; 64];
    let _ = s.read(&mut head).await.unwrap();
    assert!(head.starts_with(b"HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rig.running.gateway.quotas.inflight(), 1);

    rig.reg.set_menu(3, uid(), principal(), json!({})).await.unwrap();
    until("the revoked call ends without its caller reading", || rig.running.gateway.quotas.inflight() == 0).await;
    until("the tool's answer is dropped", || FLOOD_OPEN.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
    let rows = rig.rows().await;
    let flood = rows.iter().find(|r| r.target == "/flood").unwrap_or_else(|| panic!("{rows:?}"));
    assert_eq!(flood.end, "revoked");
    drop(s);
}

/// A method is a caller's token of any length its head allows: an audit row
/// keeps one of the six methods by name and any other as `(other)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusals_row_never_keeps_a_callers_long_method() {
    let rig = Rig::new().await;
    let method = "M".repeat(15_000);
    let req = format!("{method} /call/t.c/x HTTP/1.1\r\nHost: cap\r\n\r\n");
    assert_eq!(call(&rig.front(), req.as_bytes()).await.status, 405);
    let req = format!("{method} /nowhere HTTP/1.1\r\nHost: cap\r\n\r\n");
    assert_eq!(call(&rig.front(), req.as_bytes()).await.status, 404);
    let rows = rig.rows().await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.method == "(other)"), "{:?}", rows.iter().map(|r| r.method.len()).collect::<Vec<_>>());
}

/// `..;` and `.;…` are not plain segments: some servers read them as `..`
/// and `.`, and would walk out of a prefix.
#[test]
fn a_dot_dot_semicolon_segment_is_not_plain() {
    let prefixes = vec!["/public".to_string()];
    for p in ["/public/..;/admin", "/public/.;/x", "/public/..;x=1/admin", "/public/.;"] {
        assert!(!hostside_gateway::path::canonical(p), "{p}");
    }
    for p in ["/public/a;b", "/public/...;x", "/public/x..;"] {
        assert!(hostside_gateway::path::canonical(p), "{p}");
        assert!(hostside_gateway::path::prefix_allows(&prefixes, p), "{p}");
    }
}

/// One caller cannot hold all the room for request bodies read whole: four
/// uploads that say no length and then send nothing each ask for their
/// capability's full `body_max_bytes`, and together that was the whole budget,
/// so every other caller's body was refused for as long as they stalled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_caller_cannot_hold_all_the_room_for_request_bodies() {
    let rig = Rig::new().await;
    rig.reg.set_menu(3, uid(), principal(), json!({"t.c": {}, "t.big": {}})).await.unwrap();
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut s = UnixStream::connect(rig.front()).await.unwrap();
        s.write_all(b"POST /call/t.big/stall HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        stalled.push(s);
    }
    until("a stalled upload is in flight", || rig.running.gateway.quotas.inflight() >= 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The stalling caller holds its own share and no more: its later uploads are refused.
    let mut refused = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), stalled[3].read(&mut refused)).await.expect("the fourth upload was not answered").unwrap();
    let refused = String::from_utf8_lossy(&refused[..n]).to_string();
    assert!(refused.starts_with("HTTP/1.1 429") && refused.contains("this caller is holding too many request bodies"), "{refused}");
    // Another caller (a client on the host), with a small body of no stated length.
    let helper = rig.dir.path().join("helper.sock");
    let reply = call(&helper, &request("POST", "/call/t.c/small", &[("Transfer-Encoding", "chunked"), ("Connection", "close")], b"2\r\nhi\r\n0\r\n\r\n")).await;
    assert_eq!(reply.refusal(), (200, "-"), "{}", reply.text());
    drop(stalled);
}

/// A port for the gateway's metrics listener, kept from every other test in
/// this binary until the gateway has it: a socket bound to it, with
/// `SO_REUSEADDR`, and never listening.
///
/// The port has to be the gateway's to bind, so a socket that merely holds
/// it (as the `ClosedPort` of `src/outbound.rs` holds one a test connects
/// to) would stand in its way; and a listener bound to port 0 and dropped
/// leaves the port free for the next binder, which under `cargo test` is
/// now and then another test's server (`start` then fails with
/// `AddrInUse`). So the port is held here with `SO_REUSEADDR` on both
/// sides: the kernel gives a port that any socket holds to no `bind(0)`
/// (`inet_csk_find_open_port` looks without `relax`), and a listener that
/// sets `SO_REUSEADDR`, as the gateway's does (mio, as tokio's
/// `TcpListener::bind` makes one), may bind the very address while this one
/// is bound and not listening. Once the gateway listens there nothing else
/// can bind it, so the holder is dropped then.
#[cfg(target_os = "linux")]
fn metrics_port() -> (u16, Option<tokio::net::TcpSocket>) {
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.set_reuseaddr(true).unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    (held.local_addr().unwrap().port(), Some(held))
}

/// macOS gives an address that a socket holds to no other, whatever its `SO_REUSEADDR`, so
/// nothing can hold the port for the gateway there. Instead it is one below those that the
/// system gives to a `bind(0)` (49152 and up), where the other tests' servers are; each
/// call starts after the last one's.
#[cfg(not(target_os = "linux"))]
fn metrics_port() -> (u16, Option<tokio::net::TcpSocket>) {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + (std::process::id() % 20_000) as u16;
    let free = |port: &u16| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok();
    let port = (0..1000).map(|_| first + NEXT.fetch_add(1, Ordering::Relaxed)).find(free).expect("no free port");
    (port, None)
}

/// What `metrics_port` counts on, so that a kernel that does not honour it
/// fails here, not as an `AddrInUse` out of the gateway: while the holder
/// lives, a listener that sets `SO_REUSEADDR`, as the gateway's does, binds
/// the very address; and once it listens, no second listener has the port,
/// holder or no holder. (On macOS there is no holder, and the second half is what is tested.)
#[tokio::test]
async fn a_held_metrics_port_is_still_the_gateway_s_to_bind() {
    use std::net::{Ipv4Addr, SocketAddr};
    let (port, held) = metrics_port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    drop(held);
    assert!(tokio::net::TcpListener::bind(addr).await.is_err(), "a second listener bound the port");
    drop(listener);
}

/// The metrics listener is on loopback, where anything on the host can
/// connect. Connections that say nothing do not pile up there: past a few
/// they are closed unread, the rest are closed after a few seconds, and a
/// scrape is answered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_connections_do_not_pile_up_on_the_metrics_listener() {
    use tokio::net::TcpStream;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let (port, held) = metrics_port();
    let text = format!(
        "db_path = \"{d}/audit.db\"\nmetrics_listen = \"127.0.0.1:{port}\"\n[listen]\nfront_sock = \"{d}/front.sock\"\nregister_sock = \"{d}/register.sock\"\nrunner_uid = {u}\n",
        u = uid()
    );
    let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e:?}"));
    let _running = start(&cfg).await.unwrap();
    // The gateway listens on the port now, so nothing else can bind it: the holder's work is done.
    drop(held);

    let mut idle = Vec::new();
    for _ in 0..48 {
        idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    // Those over the count are closed at once, unread.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut kept = Vec::new();
    for mut s in idle {
        let mut buf = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(20), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("an idle connection was answered"),
            Err(_) => kept.push(s),
        }
    }
    assert!(kept.len() <= hostside_gateway::METRICS_CONNS, "{} idle connections are still open", kept.len());
    // And the ones that were let in are closed after the listener's few seconds.
    for mut s in kept {
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(hostside_gateway::METRICS_CONN_TIME + Duration::from_secs(5), s.read(&mut buf)).await.expect("an idle connection was kept open");
        assert!(matches!(n, Ok(0) | Err(_)), "an idle connection was answered");
    }
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await.expect("no answer to a scrape");
    assert!(String::from_utf8_lossy(&raw).contains("hostside_gateway_active_slots"), "{}", String::from_utf8_lossy(&raw));
}
