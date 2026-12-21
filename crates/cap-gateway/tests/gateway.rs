//! The gateway, end to end: a real `hostside-gateway` on sockets in a temporary
//! directory, the runner's own registration client (`hostside_runner::cap::
//! CapRegistry`) on `register.sock`, a caller on `front.sock` speaking the
//! bytes a capability front would, and a tool behind it.
//!
//! One thing these cannot show: two uids. Every connection a test makes is
//! this process's uid, so the slot it registers is registered under that.
//! That one uid's grants are not another's is the table's own test
//! (`table::tests::a_uid_holds_its_own_slots_grants_and_no_others`), and the
//! live proof under Firecracker has real slot uids.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use hostside_gateway::config::Config;
use hostside_gateway::{start, Running};
use hostside_runner::cap::{CapRegistry, Principal, SetError};

mod common;
use common::{call, parse, raw, request, uid, until, Reply};

// ------------------------------------------------------------------ the tool

/// A body of `count` chunks of `size` bytes, `every` apart, sent chunked.
struct Chunks {
    left: usize,
    size: usize,
    tick: Option<tokio::time::Interval>,
}

impl Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        if let Some(tick) = self.tick.as_mut() {
            std::task::ready!(tick.poll_tick(cx));
        }
        self.left -= 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b't'; self.size])))))
    }
}

/// Every path the tool was asked for, by any test: a test looks for a path only it uses.
static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn tool_saw(path: &str) -> bool {
    SEEN.lock().unwrap().iter().any(|p| p == path)
}

async fn tool_answer(req: Request<Incoming>) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let path = req.uri().path().to_string();
    SEEN.lock().unwrap().push(path.clone());
    let chunks = |left, size, every: Option<Duration>| {
        Response::new(Chunks { left, size, tick: every.map(tokio::time::interval) }.boxed())
    };
    if path == "/slow" {
        return Ok(chunks(600, 5, Some(Duration::from_millis(50))));
    }
    if path == "/very_slow" {
        return Ok(chunks(1400, 5, Some(Duration::from_millis(500))));
    }
    if path == "/big/chunked" {
        return Ok(chunks(64, 1024, None));
    }
    if path == "/big/sized" {
        return Ok(Response::new(Full::new(Bytes::from(vec![b'b'; 64 << 10])).boxed()));
    }
    if path == "/hang" || path.starts_with("/hang/") {
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    // A body that fits a limit of 4096 by itself, and not with the head it comes in.
    if path == "/big/near/sized" {
        return Ok(Response::new(Full::new(Bytes::from(vec![b'n'; 4090])).boxed()));
    }
    if path == "/big/near/chunked" {
        return Ok(chunks(1, 4090, None));
    }
    if path == "/big/head" {
        let mut r = Response::new(Full::new(Bytes::from_static(b"small")).boxed());
        r.headers_mut().insert("x-long", "h".repeat(5000).parse().unwrap());
        return Ok(r);
    }
    if path == "/forge" {
        let mut r = Response::new(Full::new(Bytes::from_static(b"forged")).boxed());
        let h = r.headers_mut();
        h.insert("set-cookie", "session=1".parse().unwrap());
        h.insert("capability-refusal", "quota".parse().unwrap());
        h.insert("capability_client", "someone-else".parse().unwrap());
        h.insert("connection", "x-internal".parse().unwrap());
        h.insert("x-internal", "1".parse().unwrap());
        h.insert("authorization", "Bearer echoed".parse().unwrap());
        h.insert("proxy-authorization", "Basic echoed".parse().unwrap());
        h.insert("x-kept", "1".parse().unwrap());
        return Ok(r);
    }
    let method = req.method().to_string();
    let target = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default();
    let mut headers = serde_json::Map::new();
    for (name, value) in req.headers() {
        headers.insert(name.to_string(), json!(value.to_str().unwrap_or("?")));
    }
    let lengths = req.headers().get_all("content-length").iter().count();
    let body = req.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    let answer = json!({ "method": method, "target": target, "headers": headers, "content_lengths": lengths, "body": String::from_utf8_lossy(&body) });
    Ok(Response::new(Full::new(Bytes::from(answer.to_string())).boxed()))
}

fn spawn_tool(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(tool_answer)).await;
            });
        }
    });
}

/// A tool that answers with these bytes and closes: as HTTP/1.0 does, with a
/// body that ends when the connection does.
fn spawn_old_tool(path: &Path, answer: &'static [u8]) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(answer).await;
            });
        }
    });
}

// ------------------------------------------------------------------ the gateway

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    running: Option<Running>,
    reg: Option<Arc<CapRegistry>>,
}

const MENU: &str = r#"
# Every ceiling but tool.small's says per_minute: the tests call in bursts. One left out is the
# backend's default (10 a minute) in a ceiling that leaves another key out, and none in one
# written whole as before 2026-12-06 (docs/cap.md, Each kind's default ceiling).
[upstreams.tool]
kind = "unix"
socket = "DIR/tool.sock"
timeout_secs = 1

[upstreams.old]
kind = "unix"
socket = "DIR/old.sock"

[upstreams.odd]
kind = "unix"
socket = "DIR/odd.sock"

[upstreams.absent]
kind = "unix"
socket = "DIR/absent.sock"

[upstreams.nohead]
kind = "unix"
socket = "DIR/tool.sock"
timeout_secs = 60

[upstreams.both]
kind = "unix"
socket = "DIR/both.sock"

[capabilities."tool.echo"]
kind = "backend"
upstream = "tool"
description = "Says back what it was asked."
methods = ["GET", "POST"]
allow_prefixes = ["/echo", "/forge", "/hang", "/big"]
allow_query_keys = ["q"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 1024, response_max_bytes = 1048576 }

# HS-159: no `per_day` written, so the kind's default (200 a day) applies, except to a trusted client.
[capabilities."tool.nodday"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_minute = 100000, concurrent = 4 }

[capabilities."tool.slow"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/slow"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1048576 }

[capabilities."tool.small"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_day = 3, per_minute = 2, concurrent = 4, body_max_bytes = 1, response_max_bytes = 8192 }

[capabilities."tool.old"]
kind = "backend"
upstream = "old"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_day = 10, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100 }

[capabilities."tool.odd"]
kind = "backend"
upstream = "odd"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_day = 10, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100 }

[capabilities."tool.absent"]
kind = "backend"
upstream = "absent"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_day = 10, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100 }

[capabilities."tool.cut"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/slow"]
ceiling = { per_day = 100, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100000, max_secs = 2 }

[capabilities."tool.whole"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/slow"]
ceiling = { per_day = 100, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100000, max_secs = 40 }

[capabilities."tool.defaulted"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/very_slow"]
ceiling = { per_day = 100, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100000 }

[capabilities."tool.nohead"]
kind = "backend"
upstream = "nohead"
methods = ["GET"]
allow_prefixes = ["/hang"]
ceiling = { per_day = 100, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1000, max_secs = 2 }

[capabilities."tool.both"]
kind = "backend"
upstream = "both"
methods = ["GET", "HEAD"]
allow_prefixes = ["/"]
ceiling = { per_day = 10, per_minute = 1000, concurrent = 1, body_max_bytes = 1, response_max_bytes = 100 }
"#;

impl Rig {
    async fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        let text = format!(
            "db_path = \"{d}/audit.db\"\n[listen]\nfront_sock = \"{d}/front.sock\"\nregister_sock = \"{d}/register.sock\"\nrunner_uid = {}\n{}\n[host_callers.agent-h]\nlisten = {{ path = \"{d}/agent-h.sock\", uid = {} }}\n[host_callers.agent-h.grants.\"tool.echo\"]\nlimits = {{ per_day = 5 }}\n",
            uid(),
            MENU.replace("DIR", d),
            uid(),
        );
        let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e:?}"));
        spawn_tool(&dir.path().join("tool.sock"));
        spawn_old_tool(&dir.path().join("old.sock"), b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhalf an ans");
        // `chunked` that is not the last coding: an HTTP client reads such a body to the connection's end.
        spawn_old_tool(&dir.path().join("odd.sock"), b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked, identity\r\n\r\nhalf an ans");
        // Framed two ways at once (`SEC-BOUND-03`): the gateway's client reads the ten chunked bytes and
        // ignores the length.
        spawn_old_tool(&dir.path().join("both.sock"), b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\na\r\n0123456789\r\n0\r\n\r\n");
        let running = start(&cfg).await.unwrap();
        let reg = CapRegistry::new(dir.path().join("register.sock"), Some(uid()));
        Rig { dir, cfg, running: Some(running), reg: Some(reg) }
    }

    fn front(&self) -> PathBuf {
        self.dir.path().join("front.sock")
    }

    fn principal() -> Principal {
        Principal { client: "agent-a".into(), sandbox: "sw-agent-a-7".into(), session: "s-41".into(), trusted: false }
    }

    /// Registers this process's uid as slot 3 for a sandbox of a TRUSTED client.
    async fn grant_trusted(&self, grants: Value) -> Result<u64, SetError> {
        self.reg.as_ref().unwrap().set_menu(3, uid(), Principal { trusted: true, ..Rig::principal() }, grants).await
    }

    /// Registers this process's uid as slot 3, as the runner would a guest's front.
    async fn grant(&self, grants: Value) -> Result<u64, SetError> {
        self.reg.as_ref().unwrap().set_menu(3, uid(), Rig::principal(), grants).await
    }

    async fn get(&self, path: &str) -> Reply {
        call(&self.front(), &request("GET", path, &[], b"")).await
    }

    fn gateway(&self) -> &hostside_gateway::serve::Gateway {
        &self.running.as_ref().unwrap().gateway
    }
}

// ------------------------------------------------------------------ the tests

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_reaches_its_tool_as_the_gateway_says_who_it_is() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {"scope": {"repos": ["example-org/thing"], "note": "naïve"}}})).await.unwrap();

    let r = call(
        &rig.front(),
        &request(
            "POST",
            "/call/tool.echo/echo/a/b?q=two%20words",
            &[
                ("Authorization", "Bearer the-guests-own"),
                ("Cookie", "c=1"),
                ("X-Forwarded-For", "192.0.2.1"),
                ("Forwarded", "for=192.0.2.1"),
                ("Proxy-Authorization", "Basic eA=="),
                ("Connection", "x-hop"),
                ("X-Hop", "1"),
                ("X-Request-Id", "r-1"),
                ("Content-Type", "application/json"),
            ],
            b"{\"hello\":1}",
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.whole);
    let seen = r.json();
    assert_eq!(seen["method"], "POST");
    assert_eq!(seen["target"], "/echo/a/b?q=two%20words", "the path under the capability, and the query as it came");
    assert_eq!(seen["body"], "{\"hello\":1}");
    let h = &seen["headers"];
    assert_eq!(h["capability-client"], "agent-a");
    assert_eq!(h["capability-caller"], "vm");
    assert_eq!(h["capability-name"], "tool.echo");
    assert_eq!(h["capability-sandbox"], "sw-agent-a-7");
    assert_eq!(h["capability-session"], "s-41");
    // The scope travels as ASCII: what is not is escaped, as JSON allows.
    assert_eq!(h["capability-scope"], format!("{{\"note\":\"na{}u00efve\",\"repos\":[\"example-org/thing\"]}}", '\\'));
    assert_eq!(h["host"], "hostside-gateway");
    assert_eq!(h["x-request-id"], "r-1");
    assert_eq!(h["content-type"], "application/json");
    for gone in ["authorization", "cookie", "x-forwarded-for", "forwarded", "proxy-authorization", "x-hop", "connection"] {
        assert!(h.get(gone).is_none(), "{gone} went on to the tool");
    }

    // A tool cannot set a cookie on the caller, pass on its own hop's headers, or forge the gateway's word.
    let r = rig.get("/call/tool.echo/forge").await;
    assert_eq!((r.status, r.body.as_slice()), (200, b"forged".as_slice()));
    assert_eq!(r.header("x-kept"), Some("1"));
    for gone in ["set-cookie", "capability-refusal", "capability_client", "x-internal", "authorization", "proxy-authorization"] {
        assert!(r.header(gone).is_none(), "{gone} came back to the caller");
    }

    // A capability with no path of its own is asked for "/".
    rig.grant(json!({"tool.small": {}})).await.unwrap();
    assert_eq!(rig.get("/call/tool.small").await.json()["target"], "/");
    assert!(rig.get("/call/tool.small").await.json()["headers"].get("capability-scope").is_none(), "an empty scope sends no header");
}

async fn call_without_test_timeout(sock: &Path, req: &[u8]) -> Reply {
    let mut stream = UnixStream::connect(sock).await.unwrap();
    stream.write_all(req).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    parse(&raw)
}

async fn call_streaming_without_test_timeout(sock: &Path, req: &[u8], chunks: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) -> Reply {
    let mut stream = UnixStream::connect(sock).await.unwrap();
    stream.write_all(req).await.unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => { raw.extend_from_slice(&buf[..n]); let _ = chunks.send(buf[..n].to_vec()); }
        }
    }
    parse(&raw)
}

async fn wait_for_response_body(chunks: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    // Busy-yield, never park: a parked test task lets paused time jump to the next timer while the
    // real socket I/O is still on its way, which would fire the deadline under test too early.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut raw = Vec::new();
    loop {
        while let Ok(chunk) = chunks.try_recv() { raw.extend_from_slice(&chunk); }
        if let Some(head_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            if raw.len() > head_end + 4 { return; }
        }
        assert!(Instant::now() < deadline, "never: the response body bytes");
        tokio::task::yield_now().await;
    }
}

async fn until_real(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ok() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn capability_call_deadlines_cut_streams_at_the_ceiling_and_default_to_600() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "tool.cut": {}, "tool.whole": {}, "tool.defaulted": {}, "tool.nohead": {}
    })).await.unwrap();
    let front = rig.front();

    let baseline = SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/slow").count();
    let (short_tx, mut short_rx) = tokio::sync::mpsc::unbounded_channel();
    let short = tokio::spawn({ let front = front.clone(); async move {
        call_streaming_without_test_timeout(&front, &request("GET", "/call/tool.cut/slow", &[], b""), short_tx).await
    }});
    until_real("the short capability reached its streaming tool", || SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/slow").count() > baseline).await;
    wait_for_response_body(&mut short_rx).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let cut = short.await.unwrap();
    assert_eq!(cut.status, 200);
    assert!(!cut.whole, "the small ceiling must break the active stream");
    assert!(!cut.body.is_empty(), "the ceiling must cut after delivering stream bytes");

    let baseline = SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/slow").count();
    let (long_tx, mut long_rx) = tokio::sync::mpsc::unbounded_channel();
    let long = tokio::spawn({ let front = front.clone(); async move {
        call_streaming_without_test_timeout(&front, &request("GET", "/call/tool.whole/slow", &[], b""), long_tx).await
    }});
    until_real("the larger capability reached its streaming tool", || SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/slow").count() > baseline).await;
    wait_for_response_body(&mut long_rx).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    let whole = long.await.unwrap();
    assert_eq!(whole.status, 200);
    assert!(whole.whole, "the larger ceiling must deliver the whole same stream");

    let baseline = SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/hang").count();
    let no_head = tokio::spawn({ let front = front.clone(); async move {
        call_without_test_timeout(&front, &request("GET", "/call/tool.nohead/hang", &[], b"")).await
    }});
    until_real("the no-head capability reached /hang", || SEEN.lock().unwrap().iter().filter(|p| p.as_str() == "/hang").count() > baseline).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let no_head = no_head.await.unwrap();
    assert_eq!(no_head.refusal(), (504, "upstream_timeout"));

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let defaulted = tokio::spawn({ let front = front.clone(); async move {
        call_streaming_without_test_timeout(&front, &request("GET", "/call/tool.defaulted/very_slow", &[], b""), tx).await
    }});
    until_real("the defaulted capability reached its streaming tool", || tool_saw("/very_slow")).await;
    wait_for_response_body(&mut rx).await;
    tokio::time::advance(Duration::from_secs(300)).await;
    for _ in 0..5 { tokio::task::yield_now().await; }
    while rx.try_recv().is_ok() {}
    assert!(!defaulted.is_finished(), "a capability without the key must run past 300 seconds");
    tokio::time::advance(Duration::from_secs(1)).await;
    let mut bytes_after_300 = 0;
    for _ in 0..5 { tokio::task::yield_now().await; }
    while let Ok(chunk) = rx.try_recv() { bytes_after_300 += chunk.len(); }
    assert!(bytes_after_300 > 0, "the stream must deliver bytes after 300 seconds");
    assert!(!defaulted.is_finished(), "the defaulted stream must still be live before 600 seconds");
    tokio::time::advance(Duration::from_secs(299)).await;
    let default_cut = defaulted.await.unwrap();
    assert_eq!(default_cut.status, 200);
    assert!(!default_cut.whole, "the absent key cuts at 600 seconds while streaming");

    rig.gateway().store.flush().await;
    let rows = hostside_gateway::store::read(&rig.cfg.db_path, &hostside_gateway::store::Query { limit: 100, ..Default::default() }).unwrap();
    let cut_row = rows.iter().find(|row| row.capability == "tool.cut").unwrap();
    assert_eq!((cut_row.outcome.as_str(), cut_row.end), ("granted", "timeout"));
    let default_row = rows.iter().find(|row| row.capability == "tool.defaulted").unwrap();
    assert_eq!((default_row.outcome.as_str(), default_row.end), ("granted", "timeout"));
    let timeout_row = rows.iter().find(|row| row.capability == "tool.nohead").unwrap();
    assert_eq!(timeout_row.outcome, "refused:upstream_timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_refusal_has_its_word_and_the_counters_keep_them() {
    let rig = Rig::new().await;
    // Before any slot is registered, this uid is nobody: closed unread, with no answer at all.
    assert!(raw(&rig.front(), &request("GET", "/call/tool.echo/echo", &[], b"")).await.is_empty());

    rig.grant(json!({"tool.echo": {"limits": {"body_max_bytes": 16}}})).await.unwrap();
    let front = rig.front();
    let cases: Vec<(Vec<u8>, (u16, &str))> = vec![
        (request("GET", "/call/tool.echo/echo", &[], b""), (200, "-")),
        (request("GET", "/call/no.such.thing/x", &[], b""), (403, "not_granted")),
        (request("GET", "/call/Guest-Chosen-Name-1/x", &[], b""), (403, "not_granted")),
        (request("GET", "/call/tool.slow/slow", &[], b""), (403, "not_granted")),
        (request("DELETE", "/call/tool.echo/echo", &[], b""), (405, "bad_request")),
        (request("GET", "/call/tool.echo/echo_secret", &[], b""), (403, "scope")),
        (request("GET", "/call/tool.echo/other", &[], b""), (403, "scope")),
        (request("GET", "/call/tool.echo", &[], b""), (403, "scope")),
        (request("GET", "/call/tool.echo/echo/..%2f..%2fadmin", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/echo/../admin", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/%65cho", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo//echo", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/echo/", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/echo\\x", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/echo?admin=1", &[], b""), (400, "bad_request")),
        (request("GET", "/call/tool.echo/echo?q=1&admin=1", &[], b""), (400, "bad_request")),
        (request("GET", "/elsewhere", &[], b""), (404, "bad_request")),
        (request("POST", "/_grants", &[], b""), (405, "bad_request")),
        (request("GET", "/call/tool.echo/echo", &[("Capability-Client", "admin")], b""), (500, "other")),
        // The old header name is refused as the new one is (HS-86): the check is by the `capability` prefix.
        (request("GET", "/call/tool.echo/echo", &[("Capability-Agent", "admin")], b""), (500, "other")),
        (request("GET", "/call/tool.echo/echo", &[("Capability_Sandbox", "sw-other-1")], b""), (500, "other")),
        (request("POST", "/call/tool.echo/echo", &[], &[b'x'; 17]), (413, "too_large")),
        (request("POST", "/call/tool.echo/echo", &[("Transfer-Encoding", "chunked")], b"11\r\nxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n"), (413, "too_large")),
        (request("POST", "/call/tool.echo/echo/over-in-two", &[("Transfer-Encoding", "chunked")], b"8\r\n12345678\r\n9\r\n123456789\r\n0\r\n\r\n"), (413, "too_large")),
        (b"OPTIONS * HTTP/1.1\r\nHost: cap\r\n\r\n".to_vec(), (400, "bad_request")),
        (b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n".to_vec(), (400, "bad_request")),
        (request("POST", "/call/tool.echo/echo", &[], &[b'x'; 16]), (200, "-")),
        (b"GET /call/tool.echo/echo HTTP/1.0\r\n\r\n".to_vec(), (400, "bad_request")),
    ];
    for (req, want) in &cases {
        let r = call(&front, req).await;
        assert_eq!(r.refusal(), *want, "{}", String::from_utf8_lossy(&req[..req.len().min(80)]));
        if want.1 != "-" {
            assert_eq!(r.json()["error"], want.1);
            assert!(r.whole);
        }
    }

    // What the runner gets at the slot's end is what the broker's audit keeps:
    // menu names and "(others)" alone, whatever names the guest made up.
    let caps = rig.reg.as_ref().unwrap().clear(3).await;
    let as_json = serde_json::to_value(&caps).unwrap();
    assert_eq!(
        as_json,
        json!({
            "tool.echo": {"granted": 2, "refused": {"bad_request": 3, "scope": 3, "too_large": 3}, "supplier": "host"},
            "tool.slow": {"granted": 0, "refused": {"not_granted": 1}, "supplier": "host"},
            "(others)": {"granted": 0, "refused": {"not_granted": 2, "bad_request": 11, "other": 3}},
        })
    );
    let (kept, _) = hostsided::audit::caps(&as_json);
    assert_eq!(kept, as_json, "the broker's audit drops nothing the gateway counted");
    for word in hostside_gateway::table::WORDS {
        assert!(hostsided::audit::CAP_WORDS.contains(&word), "{word} is not a word the broker keeps");
    }
    for name in ["web.fetch", "a", "a_b-c.d", "Bad", "-x", ""] {
        assert_eq!(hostside_gateway::config::valid_cap_name(name), hostsided::config::valid_cap_name(name), "{name:?}");
    }
    // A body over the limit, sent in pieces that each fit, never reached the tool in part.
    assert!(tool_saw("/echo") && !tool_saw("/echo/over-in-two"));
    // And the cleared slot is nobody again.
    assert!(raw(&rig.front(), &request("GET", "/call/tool.echo/echo", &[], b"")).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_is_sent_one_framing_and_it_is_the_gateways() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {}})).await.unwrap();
    let front = rig.front();

    // A chunked body arrives at the tool whole, with a length and no encoding.
    let r = call(&front, &request("POST", "/call/tool.echo/echo/chunked", &[("Transfer-Encoding", "chunked")], b"5\r\nhello\r\n4\r\n you\r\n0\r\n\r\n")).await;
    let seen = r.json();
    assert_eq!((r.status, seen["body"].as_str()), (200, Some("hello you")));
    assert_eq!((seen["headers"]["content-length"].as_str(), seen["content_lengths"].as_u64()), (Some("9"), Some(1)));
    assert!(seen["headers"].get("transfer-encoding").is_none());

    // Two Content-Length headers that agree: refused by the parser, or passed on as one. Never as two.
    let r = call(&front, b"POST /call/tool.echo/echo/twice HTTP/1.1\r\nHost: cap\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello").await;
    if r.status == 200 {
        assert_eq!((r.json()["content_lengths"].as_u64(), r.json()["body"].as_str()), (Some(1), Some("hello")));
    } else {
        assert!(r.status == 400 && !tool_saw("/echo/twice"), "{}", r.status);
    }
    // Two that disagree, and a length beside an encoding, are not a request at all.
    for bad in [
        &b"POST /call/tool.echo/echo/disagree HTTP/1.1\r\nHost: cap\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"[..],
        &b"POST /call/tool.echo/echo/disagree HTTP/1.1\r\nHost: cap\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"[..],
    ] {
        let answer = raw(&front, bad).await;
        let seen = tool_saw("/echo/disagree");
        // Hyper may take the encoding over the length, as the RFC allows; what must not
        // happen is the tool reading a different body than the gateway did.
        assert!(answer.starts_with(b"HTTP/1.1 400") || !seen || parse(&answer).json()["body"] == "hello", "{}", String::from_utf8_lossy(&answer));
    }

    // A request in absolute form names no host the gateway will follow: the path is all that is read.
    let r = call(&front, b"GET http://elsewhere.example/call/tool.echo/echo/abs HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n").await;
    let seen = r.json();
    assert_eq!((r.status, seen["target"].as_str(), seen["headers"]["host"].as_str()), (200, Some("/echo/abs"), Some("hostside-gateway")));

    // An empty POST still says its length; a GET says none.
    let r = call(&front, &request("POST", "/call/tool.echo/echo/empty", &[], b"")).await;
    assert_eq!(r.json()["headers"]["content-length"], "0");
    assert!(rig.get("/call/tool.echo/echo/get").await.json()["headers"].get("content-length").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clear_ends_a_call_in_flight() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.slow": {}})).await.unwrap();
    let mut slow = UnixStream::connect(rig.front()).await.unwrap();
    slow.write_all(&request("GET", "/call/tool.slow/slow", &[], b"")).await.unwrap();
    let mut first = [0u8; 512];
    let _ = slow.read(&mut first).await.unwrap();
    let cut = Instant::now();
    let caps = rig.reg.as_ref().unwrap().clear(3).await;
    assert_eq!(caps["tool.slow"].granted, 1);
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut rest)).await.expect("the stream outlived its slot");
    assert!(cut.elapsed() < Duration::from_millis(500), "the cut took {:?}", cut.elapsed());
    assert!(!String::from_utf8_lossy(&rest).ends_with("0\r\n\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limits_hold() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.small": {}, "tool.slow": {}})).await.unwrap();

    // Two a minute.
    assert_eq!(rig.get("/call/tool.small/a").await.status, 200);
    assert_eq!(rig.get("/call/tool.small/b").await.status, 200);
    assert_eq!(rig.get("/call/tool.small/c").await.refusal(), (429, "rate_limit"));

    // Three a day, for the client: a narrower grant, with no minute of its own
    // to stand in the way. Two are spent already.
    rig.grant(json!({"tool.small": {"limits": {"per_minute": 2}}, "tool.slow": {}})).await.unwrap();
    assert_eq!(rig.get("/call/tool.small/c").await.refusal(), (429, "rate_limit"), "a new grant is not a new minute");
    let holds = rig.get("/_grants").await.json();
    assert_eq!(holds["capabilities"]["tool.small"]["used_today"], 2);
    assert_eq!(holds["capabilities"]["tool.small"]["limits"]["per_day"], 3);

    // One in flight.
    let mut slow = UnixStream::connect(rig.front()).await.unwrap();
    slow.write_all(&request("GET", "/call/tool.slow/slow", &[], b"")).await.unwrap();
    let mut first = [0u8; 512];
    let n = slow.read(&mut first).await.unwrap();
    assert!(String::from_utf8_lossy(&first[..n]).starts_with("HTTP/1.1 200"));
    assert_eq!(rig.get("/call/tool.slow/slow").await.refusal(), (429, "concurrency"));
    drop(slow);
    until("the dropped call frees its place", || rig.gateway().quotas.inflight() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_day_is_the_clients_and_outlives_a_restart() {
    let mut rig = Rig::new().await;
    rig.grant(json!({"tool.small": {"limits": {"per_minute": 100}}})).await.unwrap_err();
    // (per_minute 100 is over the menu's 2: refused whole, and nothing is held.)
    assert!(raw(&rig.front(), &request("GET", "/call/tool.small/a", &[], b"")).await.is_empty());

    rig.grant(json!({"tool.small": {}})).await.unwrap();
    assert_eq!(rig.get("/call/tool.small/a").await.status, 200);
    assert_eq!(rig.get("/call/tool.small/b").await.status, 200);

    // The gateway goes away and comes back: the minute is forgotten (K-22),
    // the day is not, and the runner's reconnect (a claim, then a set) gives
    // the slot its grants again.
    drop(rig.running.take());
    let register = rig.dir.path().join("register.sock");
    until("the gateway's listeners are closed", || std::os::unix::net::UnixStream::connect(&register).is_err()).await;
    rig.running = Some(start(&rig.cfg).await.unwrap());
    until("the runner has registered its slot again", || rig.gateway().table.len() == 1).await;
    assert_eq!(rig.get("/call/tool.small/c").await.status, 200);
    assert_eq!(rig.get("/call/tool.small/d").await.refusal(), (429, "quota"));
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["tool.small"]["used_today"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_a_call_in_flight() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.slow": {}, "tool.echo": {}})).await.unwrap();

    let mut slow = UnixStream::connect(rig.front()).await.unwrap();
    slow.write_all(&request("GET", "/call/tool.slow/slow", &[], b"")).await.unwrap();
    let mut raw = vec![0u8; 4096];
    let mut got = 0;
    while !String::from_utf8_lossy(&raw[..got]).contains("ttttt") {
        got += slow.read(&mut raw[got..]).await.unwrap();
    }

    // What `control revoke` becomes at the gateway: the slot's grants set to none.
    let cut = Instant::now();
    rig.grant(json!({})).await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut rest)).await.expect("the stream went on after the revoke");
    assert!(cut.elapsed() < Duration::from_millis(500), "the cut took {:?}", cut.elapsed());
    raw.truncate(got);
    raw.extend_from_slice(&rest);
    let r = parse(&raw);
    assert_eq!(r.status, 200);
    assert!(!r.whole, "a cut answer must not read as a whole one");
    assert_eq!(rig.get("/call/tool.slow/slow").await.refusal(), (403, "not_granted"));
    assert_eq!(rig.get("/call/tool.echo/echo").await.refusal(), (403, "not_granted"));
}

/// Proposal 0016 stage 4, part A: the gateway is what ends calls when grants change. Two calls
/// stream, one under each of two capabilities; removing one grant, or changing its limits, ends
/// that capability's call and the other streams on. (The runner no longer resets the guest's
/// front for such a change, so this is the whole of what ends.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_to_one_grant_ends_its_call_and_the_other_streams_on() {
    let rig = Rig::new().await;
    async fn streaming(rig: &Rig, cap: &str) -> UnixStream {
        let mut s = UnixStream::connect(rig.front()).await.unwrap();
        s.write_all(&request("GET", &format!("/call/{cap}/slow"), &[], b"")).await.unwrap();
        let mut raw = vec![0u8; 4096];
        let mut got = 0;
        while !String::from_utf8_lossy(&raw[..got]).contains("ttttt") {
            got += s.read(&mut raw[got..]).await.unwrap();
        }
        s
    }
    /// The call goes on: more of its answer arrives, and the connection stays open, for 600 ms.
    async fn goes_on(s: &mut UnixStream, what: &str) {
        let until = Instant::now() + Duration::from_millis(600);
        let mut more = 0usize;
        let mut buf = [0u8; 1024];
        while Instant::now() < until {
            match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => panic!("{what}: its call ended"),
                Ok(Ok(n)) => more += n,
                Err(_) => {}
            }
        }
        assert!(more > 0, "{what}: nothing more arrived");
    }
    async fn ended(s: &mut UnixStream, what: &str) {
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut rest)).await.unwrap_or_else(|_| panic!("{what}: its call went on"));
    }

    // Removed.
    rig.grant(json!({"tool.slow": {}, "tool.whole": {}})).await.unwrap();
    let mut slow = streaming(&rig, "tool.slow").await;
    let mut whole = streaming(&rig, "tool.whole").await;
    rig.grant(json!({"tool.slow": {}})).await.unwrap();
    ended(&mut whole, "tool.whole, removed").await;
    goes_on(&mut slow, "tool.slow, kept").await;
    assert_eq!(rig.get("/call/tool.whole/slow").await.refusal(), (403, "not_granted"));

    // Changed: its limits, as a broker's `limits` sends them.
    rig.grant(json!({"tool.slow": {}, "tool.whole": {}})).await.unwrap();
    let mut whole = streaming(&rig, "tool.whole").await;
    rig.grant(json!({"tool.slow": {}, "tool.whole": {"limits": {"per_minute": 10}}})).await.unwrap();
    ended(&mut whole, "tool.whole, changed").await;
    goes_on(&mut slow, "tool.slow, unchanged").await;
    drop(slow);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runners_end_is_the_end_of_its_slots() {
    let mut rig = Rig::new().await;
    rig.grant(json!({"tool.slow": {}})).await.unwrap();
    let mut slow = UnixStream::connect(rig.front()).await.unwrap();
    slow.write_all(&request("GET", "/call/tool.slow/slow", &[], b"")).await.unwrap();
    let mut first = [0u8; 512];
    let _ = slow.read(&mut first).await.unwrap();

    // The runner dies: its registration connection closes.
    drop(rig.reg.take());
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut rest)).await.expect("the stream outlived the runner");
    until("the table is empty", || rig.gateway().table.is_empty()).await;
    assert!(raw(&rig.front(), &request("GET", "/call/tool.slow/slow", &[], b"")).await.is_empty());
}

/// One runner process at a time (docs/cap.md, *`register.sock`*). Every runner numbers its
/// slots from the same base, so a second runner process on the gateway would register its
/// grants under the uids the first's guests run as, and a sandbox of the first would be served
/// them. While the first's registration connection stands, the second's claim is refused: the
/// first's slot is served as it was, the first can still change its grants, and nothing of the
/// second's is registered. The first's connection ends (its process is gone, as far as the
/// gateway can know), and the second's claim is taken: its slot is set, and the uid the first
/// had registered is served the second's grants alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_runner_process_is_refused_until_the_firsts_connection_has_ended() {
    let mut rig = Rig::new().await;
    // Runner A: the rig's registry, whose claim was taken when it connected.
    rig.grant(json!({"tool.echo": {}})).await.unwrap();
    assert_eq!(rig.get("/call/tool.echo/echo/a").await.status, 200);

    // Runner B: another registry, which is another process as far as the gateway can tell.
    let b = CapRegistry::new(rig.dir.path().join("register.sock"), Some(uid()));
    let e = b.set_menu(3, uid(), Rig::principal(), json!({"tool.small": {}})).await.unwrap_err();
    assert_eq!(e.to_string(), "the gateway refused the claim: claim: another runner holds the registration");
    assert_eq!(rig.gateway().table.len(), 1, "nothing of B's is registered");
    assert_eq!(rig.get("/call/tool.small/x").await.refusal(), (403, "not_granted"), "A holds tool.echo alone");
    assert_eq!(rig.get("/call/tool.echo/echo/b").await.status, 200, "A's call is served as it was");
    // A still holds the registration: its set is taken.
    rig.grant(json!({"tool.echo": {}, "tool.small": {}})).await.unwrap();
    assert_eq!(rig.get("/call/tool.small/x").await.status, 200);

    // A's process ends. Its connection's end, seen by the gateway, takes its slot and its
    // claim, and B's next claim is taken: its set under the uid A had registered stands.
    drop(rig.reg.take());
    until("A's slot went with its connection", || rig.gateway().table.is_empty()).await;
    b.set_menu(3, uid(), Rig::principal(), json!({"tool.small": {}})).await.unwrap();
    assert_eq!(rig.gateway().table.len(), 1);
    assert_eq!(rig.get("/call/tool.small/y").await.status, 200, "B's grant is served under the uid A had registered");
    assert_eq!(rig.get("/call/tool.echo/echo/c").await.refusal(), (403, "not_granted"), "and A's grant is gone");
    drop(b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_that_misbehaves_is_an_upstream_error_and_never_a_short_answer() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {"limits": {"response_max_bytes": 4096}}, "tool.old": {}, "tool.odd": {}, "tool.absent": {}})).await.unwrap();

    // An answer that would end with its connection: refused, not relayed.
    assert_eq!(rig.get("/call/tool.old/x").await.refusal(), (502, "upstream_error"));
    // So is one that says `chunked` and then another coding: it too is read to the
    // connection's end, and would have gone on to the caller as a whole chunked answer.
    assert_eq!(rig.get("/call/tool.odd/x").await.refusal(), (502, "upstream_error"));
    // No tool listening.
    assert_eq!(rig.get("/call/tool.absent/x").await.refusal(), (502, "upstream_error"));
    // A tool that does not answer within its second.
    assert_eq!(rig.get("/call/tool.echo/hang").await.refusal(), (504, "upstream_timeout"));
    // An answer that says it is over the limit is refused before a byte of it.
    assert_eq!(rig.get("/call/tool.echo/big/sized").await.refusal(), (502, "too_large"));
    // One that does not say is cut at the limit, and the cut shows.
    let r = rig.get("/call/tool.echo/big/chunked").await;
    assert_eq!(r.status, 200);
    assert!(!r.whole && r.body.len() <= 4096, "{} bytes, whole: {}", r.body.len(), r.whole);

    // The limit is the answer's, head and body: a head over it is refused whole,
    // and a body that fits only without its head is refused where it says its
    // length and cut where it does not.
    assert_eq!(rig.get("/call/tool.echo/big/head").await.refusal(), (502, "too_large"));
    assert_eq!(rig.get("/call/tool.echo/big/near/sized").await.refusal(), (502, "too_large"));
    // (Cut at its first piece, it may be broken off before its head is written.)
    let cut = raw(&rig.front(), &request("GET", "/call/tool.echo/big/near/chunked", &[], b"")).await;
    assert!(cut.is_empty() || !parse(&cut).whole, "{}", String::from_utf8_lossy(&cut));
    // What a caller is sent of an answer that passes is within the limit, head and all.
    let r = rig.get("/call/tool.echo/echo").await;
    let head: usize = r.headers.iter().map(|(n, v)| n.len() + v.len()).sum();
    assert!(r.status == 200 && r.whole && head + r.body.len() <= 4096, "{}", r.text());
}

/// An upstream that frames its answer two ways at once, `Transfer-Encoding: chunked` beside
/// `Content-Length: 2` (`SEC-BOUND-03`): the gateway's client reads the ten chunked bytes, and the
/// gateway used to pass the length on alone (the encoding is hop-by-hop), so the caller's client cut
/// the body to `01` and the answer read as a whole `200`. Such an answer is refused: a caller never
/// gets a short body that looks whole, on a `GET` or a `HEAD`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_framed_two_ways_at_once_is_refused_never_relayed_short() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.both": {}})).await.unwrap();
    for method in ["GET", "HEAD"] {
        let r = call(&rig.front(), &request(method, "/call/tool.both/x", &[], b"")).await;
        assert_eq!(r.refusal(), (502, "upstream_error"), "{method}: {}", r.text());
        // The gateway's own refusal, never the tool's `200` with its body cut to the two bytes the length said.
        assert_ne!(r.status, 200, "{method}: {}", r.text());
        if method == "GET" {
            assert_eq!((r.json()["error"].as_str(), r.whole), (Some("upstream_error"), true), "{method}");
        } else {
            assert!(r.body.is_empty(), "a HEAD's refusal carries its header and no body: {method}");
        }
    }
    rig.gateway().store.flush().await;
    let rows = hostside_gateway::store::read(&rig.cfg.db_path, &hostside_gateway::store::Query { limit: 1000, ..Default::default() }).unwrap();
    let both: Vec<_> = rows.iter().filter(|r| r.capability == "tool.both").map(|r| (r.outcome.as_str(), r.end, r.status)).collect();
    assert_eq!(both, vec![("refused:upstream_error", "refused", 502), ("refused:upstream_error", "refused", 502)]);
}

/// A call the gateway sent and then refused its caller the answer of (too
/// large, too late) may have been carried out. Its row is kept, with its
/// day's unit, however many refusals that cost nothing its caller made in
/// the same minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_refused_after_it_was_sent_keeps_its_row_whatever_else_its_caller_was_refused() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {"limits": {"response_max_bytes": 4096}}})).await.unwrap();
    for _ in 0..(hostside_gateway::store::REFUSAL_ROWS_PER_MINUTE + 5) {
        assert_eq!(rig.get("/call/no.such.thing/x").await.refusal(), (403, "not_granted"));
    }
    assert_eq!(rig.get("/call/tool.echo/big/sized").await.refusal(), (502, "too_large"));
    assert_eq!(rig.get("/call/tool.echo/hang/late").await.refusal(), (504, "upstream_timeout"));
    assert!(tool_saw("/big/sized") && tool_saw("/hang/late"), "the tool was asked both");

    rig.gateway().store.flush().await;
    let rows = hostside_gateway::store::read(&rig.cfg.db_path, &hostside_gateway::store::Query { limit: 1000, ..Default::default() }).unwrap();
    let of = |target: &str| rows.iter().filter(|r| r.target == target).map(|r| (r.capability.as_str(), r.outcome.as_str(), r.end, r.status)).collect::<Vec<_>>();
    assert_eq!(of("/big/sized"), vec![("tool.echo", "refused:too_large", "refused", 502)]);
    assert_eq!(of("/hang/late"), vec![("tool.echo", "refused:upstream_timeout", "refused", 504)]);
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["tool.echo"]["used_today"], 2, "each took its unit");
}

/// The gateway is stopped (`SIGTERM`) with calls in flight: each had taken
/// its day's unit and reached its tool, so each is a row. This is the real
/// binary, since the order of its last steps is what is shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_in_flight_when_the_gateway_is_stopped_keep_their_rows() {
    use std::os::unix::fs::OpenOptionsExt;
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
timeout_secs = 60
[capabilities."tool.echo"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/hang"]
ceiling = {{ per_day = 100, concurrent = 8, body_max_bytes = 1, response_max_bytes = 4096 }}
# Under the old name of the table, still read (docs/cap.md, *The menu*): this caller is served
# as one under `[host_callers.agent-h]` is, and the binary logs the warning at its start.
[agents.agent-h]
listen = {{ path = "{d}/agent-h.sock", uid = {u} }}
grants = {{ "tool.echo" = {{}} }}
"#,
        u = uid()
    );
    let config = dir.path().join("hostside-gateway.toml");
    {
        use std::io::Write;
        std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&config).unwrap().write_all(text.as_bytes()).unwrap();
    }
    spawn_tool(&dir.path().join("tool.sock"));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_hostside-gateway"))
        .arg("--config")
        .arg(&config)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let sock = dir.path().join("agent-h.sock");
    until("the gateway is listening", || std::os::unix::net::UnixStream::connect(&sock).is_ok()).await;

    const CALLS: usize = 8;
    let mut held = Vec::new();
    for n in 0..CALLS {
        let mut s = UnixStream::connect(&sock).await.unwrap();
        s.write_all(&request("GET", &format!("/call/tool.echo/hang/stop-{n}"), &[], b"")).await.unwrap();
        held.push(s);
    }
    until("the tool has every call", || (0..CALLS).all(|n| tool_saw(&format!("/hang/stop-{n}")))).await;

    // The store is kept from writing while the gateway is told to stop (another
    // connection holds the database's write lock), so the rows of the calls in
    // flight are still to be written when everything else has ended. The
    // gateway waits for them: it is still there until the lock is let go.
    let db = dir.path().join("audit.db");
    let lock = rusqlite::Connection::open(&db).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }, 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(child.try_wait().unwrap().is_none(), "the gateway exited with rows unwritten");
    lock.execute_batch("COMMIT").unwrap();
    drop(lock);
    let mut status = None;
    until("the gateway has stopped", || {
        status = child.try_wait().unwrap();
        status.is_some()
    })
    .await;
    assert!(status.unwrap().success(), "{status:?}");

    let rows = hostside_gateway::store::read(&db, &hostside_gateway::store::Query { limit: 100, ..Default::default() }).unwrap();
    let mut targets: Vec<&str> = rows.iter().map(|r| r.target.as_str()).collect();
    targets.sort();
    assert_eq!(targets, (0..CALLS).map(|n| format!("/hang/stop-{n}")).collect::<Vec<_>>(), "a row a call: {rows:?}");
    // Each as a call cut short: its caller's side ended first (`granted`, `error`), or
    // its connection to the tool did (`refused:upstream_error`). Which is the order the
    // runtime happened to end things in.
    for r in &rows {
        let how = (r.outcome.as_str(), r.end, r.status);
        assert!((r.caller, r.client.as_str()) == ("host", "agent-h") && (how == ("granted", "error", 0) || how == ("refused:upstream_error", "refused", 502)), "{r:?}");
    }
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_shows_the_capabilitys_max_secs_with_the_key_set_and_left_out() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {}, "tool.cut": {}})).await.unwrap();
    let page = rig.get("/_grants").await.json();
    assert_eq!(page["capabilities"]["tool.echo"]["limits"]["max_secs"], 600, "left out: the kind's default");
    assert_eq!(page["capabilities"]["tool.cut"]["limits"]["max_secs"], 2, "set: the ceiling's number");
    assert!(rig.grant(json!({"tool.echo": {"limits": {"max_secs": 5}}})).await.is_err(), "shown, not settable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_can_ask_what_it_holds() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {"scope": {"repos": ["a/b"]}, "limits": {"per_day": 7}}})).await.unwrap();
    let page = rig.get("/_grants").await.json();
    assert_eq!(page["caller"], "vm");
    assert_eq!(page["client"], "agent-a");
    assert_eq!(page["sandbox"], "sw-agent-a-7");
    let cap = &page["capabilities"]["tool.echo"];
    assert_eq!(cap["description"], "Says back what it was asked.");
    assert_eq!(cap["call"], "/call/tool.echo");
    assert_eq!(cap["methods"], json!(["GET", "POST"]));
    assert_eq!(cap["paths"], json!(["/echo", "/forge", "/hang", "/big"]));
    assert_eq!(cap["query"], json!(["q"]));
    // The grant sets the day; the rest is the ceiling's.
    assert_eq!(cap["limits"], json!({"per_day": 7, "per_minute": 1000, "concurrent": 8, "body_max_bytes": 1024, "response_max_bytes": 1048576, "max_secs": 600}));
    assert_eq!(cap["scope"], json!({"repos": ["a/b"]}));
    assert_eq!(page["capabilities"].as_object().unwrap().len(), 1, "what it holds, not the menu");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_on_the_host_calls_on_its_own_socket() {
    let rig = Rig::new().await;
    let sock = rig.dir.path().join("agent-h.sock");
    // No slot is registered: the client's grants are config's, by its socket.
    let r = call(&sock, &request("GET", "/call/tool.echo/echo", &[("Connection", "close")], b"")).await;
    assert_eq!(r.status, 200);
    let h = &r.json()["headers"];
    assert_eq!((h["capability-client"].as_str(), h["capability-caller"].as_str()), (Some("agent-h"), Some("host")));
    assert!(h.get("capability-sandbox").is_none() && h.get("capability-session").is_none());

    assert_eq!(call(&sock, &request("GET", "/call/tool.small/x", &[("Connection", "close")], b"")).await.refusal(), (403, "not_granted"));
    assert_eq!(
        call(&sock, &request("GET", "/call/tool.echo/echo", &[("Connection", "close"), ("Capability-Client", "agent-a")], b"")).await.refusal(),
        (400, "bad_request")
    );
    let page = call(&sock, &request("GET", "/_grants", &[("Connection", "close")], b"")).await.json();
    assert_eq!((page["caller"].as_str(), page["client"].as_str()), (Some("host"), Some("agent-h")));
    assert_eq!(page["capabilities"]["tool.echo"]["limits"]["per_day"], 5);
    assert!(page.get("sandbox").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_keeps_a_row_a_call_and_no_query() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {}})).await.unwrap();
    assert_eq!(call(&rig.front(), &request("POST", "/call/tool.echo/echo/x?q=a-secret-word", &[], b"12345")).await.status, 200);
    assert_eq!(rig.get("/call/tool.echo/nope").await.refusal(), (403, "scope"));
    let r = rig.get("/call/made-up-by-the-guest/x").await;
    assert_eq!(r.refusal(), (403, "not_granted"));
    let message = r.json()["message"].as_str().unwrap().to_string();
    for want in ["the capability made-up-by-the-guest", "GET /_grants", "retrying will not help"] {
        assert!(message.contains(want), "{message:?} lacks {want:?}");
    }
    assert!(message.len() < 300 && message.is_ascii(), "{message:?}");
    let store = &rig.gateway().store;
    until("the granted call's row is written at its end", || {
        let q = hostside_gateway::store::Query { limit: 100, ..Default::default() };
        hostside_gateway::store::read(&rig.cfg.db_path, &q).map(|rows| rows.len() == 3).unwrap_or(false)
    })
    .await;
    store.flush().await;
    let rows = hostside_gateway::store::read(&rig.cfg.db_path, &hostside_gateway::store::Query { limit: 100, ..Default::default() }).unwrap();
    let granted = rows.iter().find(|r| r.outcome == "granted").unwrap();
    assert_eq!((granted.caller, granted.client.as_str(), granted.sandbox.as_str(), granted.session.as_str()), ("vm", "agent-a", "sw-agent-a-7", "s-41"));
    assert_eq!((granted.capability.as_str(), granted.method.as_str(), granted.target.as_str()), ("tool.echo", "POST", "/echo/x"));
    assert_eq!((granted.end, granted.status, granted.req_bytes), ("ok", 200, 5));
    assert!(granted.resp_bytes > 0);
    let scope = rows.iter().find(|r| r.outcome == "refused:scope").unwrap();
    assert_eq!((scope.capability.as_str(), scope.target.as_str(), scope.status), ("tool.echo", "/nope", 403));
    let unknown = rows.iter().find(|r| r.outcome == "refused:not_granted").unwrap();
    assert_eq!((unknown.capability.as_str(), unknown.target.as_str()), ("(others)", ""), "a made-up name is kept nowhere");
    let all = format!("{rows:?}");
    assert!(!all.contains("a-secret-word") && !all.contains("made-up"), "{all}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_body_does_not_spend_the_day() {
    let rig = Rig::new().await;
    rig.grant(json!({"tool.echo": {"limits": {"per_day": 2, "body_max_bytes": 16}}})).await.unwrap();
    let front = rig.front();
    let used = || async { rig.get("/_grants").await.json()["capabilities"]["tool.echo"]["used_today"].as_u64() };

    // Over the limit in pieces that each fit, over it in one piece, and over it with a
    // length that says so: five bodies, where the day holds two calls.
    for _ in 0..2 {
        let r = call(&front, &request("POST", "/call/tool.echo/echo/day", &[("Transfer-Encoding", "chunked")], b"8\r\n12345678\r\n9\r\n123456789\r\n0\r\n\r\n")).await;
        assert_eq!(r.refusal(), (413, "too_large"));
        let r = call(&front, &request("POST", "/call/tool.echo/echo/day", &[("Transfer-Encoding", "chunked")], b"11\r\nxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n")).await;
        assert_eq!(r.refusal(), (413, "too_large"));
    }
    assert_eq!(call(&front, &request("POST", "/call/tool.echo/echo/day", &[], &[b'x'; 17])).await.refusal(), (413, "too_large"));
    assert_eq!(rig.get("/call/tool.echo/elsewhere").await.refusal(), (403, "scope"));
    assert_eq!(used().await, Some(0));
    assert!(!tool_saw("/echo/day"));

    // The two it holds are there to be spent, and the third is the day's end.
    assert_eq!(call(&front, &request("POST", "/call/tool.echo/echo/day", &[("Transfer-Encoding", "chunked")], b"5\r\nhello\r\n0\r\n\r\n")).await.status, 200);
    assert_eq!(rig.get("/call/tool.echo/echo/day").await.status, 200);
    assert_eq!(rig.get("/call/tool.echo/echo/day").await.refusal(), (429, "quota"));
    assert_eq!(used().await, Some(2));
}

// HS-159 (`R-77`): a trusted client has no default daily count.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_clients_day_has_no_default_and_anyone_elses_does() {
    // Anyone else: the backend's default, 200 a day, and a grant over it refused.
    let rig = Rig::new().await;
    assert!(matches!(rig.grant(json!({"tool.nodday": {"limits": {"per_day": 1000000}}})).await, Err(SetError::Grant { word: "over_ceiling", .. })));
    rig.grant(json!({"tool.nodday": {}})).await.unwrap();
    for i in 0..200 {
        assert_eq!(rig.get(&format!("/call/tool.nodday/a{i}")).await.status, 200, "call {i}");
    }
    assert_eq!(rig.get("/call/tool.nodday/over").await.refusal(), (429, "quota"));
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["tool.nodday"]["limits"]["per_day"], 200);

    // A trusted client: the same menu, more than the default, every call counted, none refused.
    let rig = Rig::new().await;
    rig.grant_trusted(json!({"tool.nodday": {}})).await.unwrap();
    for i in 0..205 {
        assert_eq!(rig.get(&format!("/call/tool.nodday/a{i}")).await.status, 200, "call {i}");
    }
    let page = rig.get("/_grants").await.json();
    let cap = &page["capabilities"]["tool.nodday"];
    assert_eq!(cap["used_today"], 205, "counted though there is no limit");
    assert!(cap["limits"].get("per_day").is_none(), "{cap}");
    assert_eq!(cap["limits"]["per_minute"], 100000, "the other keys are as for anyone");
    assert_eq!(cap["limits"]["concurrent"], 4);
    // A grant's own daily number is still taken, and held.
    rig.grant_trusted(json!({"tool.nodday": {"limits": {"per_day": 206}}})).await.unwrap();
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["tool.nodday"]["limits"]["per_day"], 206);
    assert_eq!(rig.get("/call/tool.nodday/last").await.status, 200);
    assert_eq!(rig.get("/call/tool.nodday/over").await.refusal(), (429, "quota"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_written_daily_ceiling_holds_a_trusted_client() {
    let rig = Rig::new().await;
    // tool.small writes per_day = 3.
    assert!(matches!(rig.grant_trusted(json!({"tool.small": {"limits": {"per_day": 4}}})).await, Err(SetError::Grant { word: "over_ceiling", .. })));
    assert!(matches!(rig.grant_trusted(json!({"tool.small": {"limits": {"per_day": 0}}})).await, Err(SetError::Grant { word: "bad_limits", .. })));
    rig.grant_trusted(json!({"tool.small": {"limits": {"per_minute": 2}}})).await.unwrap();
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["tool.small"]["limits"]["per_day"], 3);
}
