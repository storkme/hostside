//! `POST …/stream`: a persistent stream into a guest, from the request to the relay's end.

use super::command::runs_in;
use super::{audit, on_guest, open_agent_raw, session, unless_gone, Ctx, Meta, Query, Streamed, LOG};
use crate::agent::{self, Agent, AgentError, AgentIo};
use crate::audit::kind;
use crate::db::Row;
use crate::error::BrokerError;
use crate::App;
use axum::body::Body;
use axum::http::header;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::BytesMut;
use hostside_proto::proto::{self, ty};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{watch, Notify};
use tracing::warn;

/// Maximum `sun_path` length on Linux (`sizeof(sockaddr_un.sun_path) - 1`).
const UNIX_PATH_MAX: usize = 107;
/// Minimum interval between `last_used` database updates driven by `/stream` I/O, either way
/// (`Q-35`; guest→client bytes count too since HS-140, which took back `F-9`).
const STREAM_TOUCH_INTERVAL: Duration = Duration::from_secs(30);
/// Default half-close linger timeout (ms) for `/stream` once the client closes (`F-8`).
pub(crate) const STREAM_LINGER_MS: u64 = 30_000;
/// Host-bridge HTTP proxy TCP port inside the guest (`H-13`, `Q-4`).
const BRIDGE_PORT: u16 = 1080;
/// Guest agent vsock control port (`H-13`, `Q-4`).
const AGENT_PORT: u16 = 2500;
/// The capability gateway's port in the guest (`HOSTSIDE_CAP_URL`, the runner's `cap.sock`):
/// the broker's own clients' calls go to it with their grants judged; a stream to it would be
/// a way around the judgment (H-13, SEC-VM-07).
const CAP_PORT: u16 = 18787;

/// Whether the request upgrades to the stream's token, `hostside-stream`.
fn wants_stream(headers: &HeaderMap) -> bool {
    let has = |name: header::HeaderName, want: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(want)))
    };
    has(header::CONNECTION, "upgrade") && has(header::UPGRADE, "hostside-stream")
}

fn parse_stream_target(q: &Query) -> Result<proto::Connect, BrokerError> {
    let unix = q.text("unix")?;
    let port_str = q.text("port")?;
    match (unix, port_str) {
        (Some(path), None) => {
            if path.len() > UNIX_PATH_MAX || !path.starts_with('/') || path.ends_with('/') {
                return Err(BrokerError::bad(
                    "unix must be an absolute socket path of at most 107 bytes",
                ));
            }
            for seg in path[1..].split('/') {
                if seg.is_empty() || seg == "." {
                    return Err(BrokerError::bad(
                        "unix path contains empty or '.' component",
                    ));
                }
                if seg == ".." {
                    return Err(BrokerError::refused("unix path must not contain '..'"));
                }
            }
            if !(path.starts_with("/run/") || path.starts_with("/work/")) {
                return Err(BrokerError::refused(
                    "unix socket path must be under /run/ or /work/",
                ));
            }
            if path == "/run/hostside"
                || path.starts_with("/run/hostside/")
                || path == "/work/.sb"
                || path.starts_with("/work/.sb/")
            {
                return Err(BrokerError::refused("reserved unix socket path"));
            }
            Ok(proto::Connect { unix: Some(path.to_string()), tcp_port: None })
        }
        (None, Some(p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| BrokerError::bad("port must be an integer 1..=65535"))?;
            if matches!(port, 0 | BRIDGE_PORT | AGENT_PORT | CAP_PORT) {
                return Err(BrokerError::refused(format!("guest port {port} is refused")));
            }
            Ok(proto::Connect { unix: None, tcp_port: Some(port) })
        }
        _ => Err(BrokerError::bad("stream requires exactly one of unix or port")),
    }
}

/// `POST /v1/sandboxes/{name}/stream`: persistent bidirectional stream into a
/// guest Unix socket or loopback TCP port (`R-12`, `H-13`, `Q-35`).
pub(super) async fn stream(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    headers: &HeaderMap,
    q: &Query,
    body: Body,
    on_upgrade: Option<OnUpgrade>,
) -> Result<Response, BrokerError> {
    if !wants_stream(headers) {
        return Err(BrokerError::bad(
            "stream needs `Connection: upgrade` and `Upgrade: hostside-stream`",
        ));
    }
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(BrokerError::bad("stream does not accept a request body"));
    }
    for cl in headers.get_all(header::CONTENT_LENGTH) {
        let n: u64 = cl
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| BrokerError::bad("invalid Content-Length"))?;
        if n > 0 {
            return Err(BrokerError::bad("stream does not accept a request body"));
        }
    }
    let connect_req = parse_stream_target(q)?;
    let on_upgrade = on_upgrade.ok_or_else(|| {
        BrokerError::bad("stream requires an HTTP/1.1 upgradeable connection")
    })?;
    let app = &ctx.app;
    let sid = session(row)?;
    let slot = app.long_call(&ctx.client)?;
    let app2 = app.clone();
    let row2 = row.clone();
    let req2 = connect_req.clone();
    let opened = async move {
        let opened = open_agent_raw(&app2, &row2).await;
        // The guest's id is kept by a resume: a stream asked for in one session connects to
        // nothing in the next. The connection is to the guest that ran when it was made, so one
        // made while the sandbox runs this session still is this session's (SEC-STATE-01).
        if !runs_in(&app2.db(), row2.id, &sid)? {
            return Err(BrokerError::not_running(&row2));
        }
        let mut ag = opened.map_err(|e| on_guest(&app2, e, &row2, "a stream"))?;
        match ag.roundtrip::<_, proto::Ok>(ty::CONNECT, &req2, ty::OK).await {
            Ok(_) => Ok(ag),
            Err(AgentError::Refused { code, .. }) if code == proto::code::IO_ERROR => {
                Err(BrokerError::upstream("could not connect to the guest target"))
            }
            Err(e) => Err(on_guest(&app2, e, &row2, "a stream")),
        }
    };
    let ag = match meta
        .timings
        .timed("stream", async { unless_gone(&meta.hangup, opened).await })
        .await
    {
        Some(r) => r?,
        None => return Err(BrokerError::client_gone()),
    };
    if meta.gone.load(Ordering::SeqCst) {
        return Err(BrokerError::client_gone());
    }

    let mut details = Map::new();
    if let Some(u) = &connect_req.unix {
        crate::audit::put(&mut details, "unix", u);
    }
    if let Some(p) = connect_req.tcp_port {
        details.insert("port".into(), json!(p));
    }
    audit(ctx, meta, kind::STREAM, None, Value::Object(details));
    // Q-35: touch on open, never hold busy() (`begin_use`), never cap bytes. Bytes either way
    // touch too, in the relay (`maybe_touch`): HS-140.
    app.touch(row.id);
    drop(body);

    let app_relay = app.clone();
    let client_name = ctx.client.clone();
    let sandbox_name = row.name.clone();
    let row_id = row.id;
    tokio::spawn(async move {
        relay_stream(on_upgrade, ag, app_relay, client_name, sandbox_name, row_id, slot).await;
    });

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    resp.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static("hostside-stream"));
    resp.extensions_mut().insert(Streamed);
    Ok(resp)
}

struct StreamFinish {
    app: Arc<App>,
    client: Arc<str>,
    sandbox: String,
    bytes_in: Arc<AtomicU64>,
    bytes_out: Arc<AtomicU64>,
    upgraded: bool,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for StreamFinish {
    fn drop(&mut self) {
        let status = if self.upgraded { 101 } else { 502 };
        self.app.event(
            &self.client,
            "stream",
            Some(&self.sandbox),
            status,
            None,
            self.bytes_in.load(Ordering::Relaxed),
            self.bytes_out.load(Ordering::Relaxed),
        );
    }
}

/// A `/stream`'s I/O touches the row's `last_used`, at most once every `STREAM_TOUCH_INTERVAL`
/// whichever way the bytes went (HS-140): a stream that moves is use, as a client that sends
/// is, and a guest that keeps sending keeps its sandbox from the idle stop.
fn maybe_touch(app: &App, row_id: i64, last_touch: &std::sync::Mutex<Option<Instant>>) {
    let now = Instant::now();
    let should_touch = {
        let mut g = last_touch.lock().unwrap_or_else(|e| e.into_inner());
        match *g {
            Some(prev) if now.duration_since(prev) < STREAM_TOUCH_INTERVAL => false,
            _ => {
                *g = Some(now);
                true
            }
        }
    };
    if should_touch {
        app.touch(row_id);
    }
}

/// What a stream's two halves share: they run in one task, and each may end the other.
struct Relay {
    app: Arc<App>,
    row_id: i64,
    /// The last touch of the row's `last_used`, whichever way the bytes went.
    last_touch: std::sync::Mutex<Option<Instant>>,
    linger: Duration,
    bytes_in: Arc<AtomicU64>,
    bytes_out: Arc<AtomicU64>,
    /// Ends the client's half; with `want_rst`, after a `rst` toward the guest.
    kill_up: Notify,
    /// Ends the guest's half.
    kill_down: Notify,
    want_rst: AtomicBool,
}

impl Relay {
    /// The guest is to be reset: by the client's half, which holds the way to it, and ends.
    fn reset_guest(&self) {
        self.want_rst.store(true, Ordering::SeqCst);
        self.kill_up.notify_one();
    }

    async fn rst_if_wanted(&self, agent_w: &mut AgentWrite) {
        if self.want_rst.load(Ordering::SeqCst) {
            send_rst(agent_w).await;
        }
    }
}

type AgentWrite = WriteHalf<Box<dyn AgentIo>>;

struct SendTrueOnDrop(watch::Sender<bool>);
impl Drop for SendTrueOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// The most of a client's bytes held for a guest that is not taking them, a stream: the
/// frame being written and what is read ahead of it, sixteen frames (1 MiB) in all.
const AHEAD_MAX: usize = 16 * hostside_proto::frame::DATA_MAX;

/// The client's `fin` toward the guest, taken within the stream's linger: the client has
/// closed its side, and a guest that takes no frame would keep the stream otherwise.
async fn tunnel_write<W: tokio::io::AsyncWrite + Unpin>(within: Duration, w: &mut W, t: u8, payload: &[u8]) -> Result<(), AgentError> {
    tokio::time::timeout(within, agent::write_frame(w, t, payload))
        .await
        .map_err(|_| AgentError::TimedOut("a tunnel frame the agent did not take"))?
}

async fn send_rst<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) {
    let _ = tokio::time::timeout(
        Duration::from_millis(100),
        agent::write_frame(w, ty::TUNNEL_RST, &[]),
    )
    .await;
}

/// The client's bytes read ahead of a frame the guest has not taken yet ([`Up::write`]).
struct Ahead {
    chunks: VecDeque<Vec<u8>>,
    /// Their count, the frame being written included.
    bytes: usize,
    /// The client closed its side: what was read ahead is still owed to the guest, then
    /// the `fin`.
    closed: bool,
}

impl Ahead {
    /// What a read of the client brought. `false`: the client is gone.
    fn take(&mut self, relay: &Relay, read: std::io::Result<usize>, buf: &[u8]) -> bool {
        match read {
            Ok(0) => self.closed = true,
            Ok(n) => {
                relay.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                maybe_touch(&relay.app, relay.row_id, &relay.last_touch);
                self.bytes += n;
                self.chunks.push_back(buf[..n].to_vec());
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
        true
    }
}

/// The client's half: its bytes to the guest, then its `fin`, and any `rst`.
struct Up {
    client_r: ReadHalf<TokioIo<Upgraded>>,
    agent_w: AgentWrite,
    buf: Vec<u8>,
    ahead: Ahead,
}

impl Up {
    fn new(client_r: ReadHalf<TokioIo<Upgraded>>, agent_w: AgentWrite) -> Self {
        Up {
            client_r,
            agent_w,
            buf: vec![0u8; hostside_proto::frame::DATA_MAX],
            ahead: Ahead { chunks: VecDeque::new(), bytes: 0, closed: false },
        }
    }

    async fn run(mut self, relay: &Relay, up_done: watch::Sender<bool>, down_done: watch::Receiver<bool>) {
        loop {
            let goes_on = match self.ahead.chunks.pop_front() {
                Some(chunk) => self.write(relay, chunk).await,
                None if self.ahead.closed => return self.finish(relay, up_done, down_done).await,
                None => self.read(relay).await,
            };
            if !goes_on {
                return;
            }
        }
    }

    /// The client's next bytes, with nothing owed to the guest. `false` ends the half.
    async fn read(&mut self, relay: &Relay) -> bool {
        let read = tokio::select! {
            r = self.client_r.read(&mut self.buf) => r,
            _ = relay.kill_up.notified() => {
                relay.rst_if_wanted(&mut self.agent_w).await;
                return false;
            }
        };
        if !self.ahead.take(relay, read, &self.buf) {
            send_rst(&mut self.agent_w).await;
            relay.kill_down.notify_one();
            return false;
        }
        true
    }

    /// One frame toward the guest. While the client is there, a guest that is slow
    /// to take it is waited for (its reader may honestly pause), and the client is
    /// read on meanwhile for one reason: to see it go. A client that hangs up ends
    /// the stream at once. One that closes its side leaves the guest the linger to
    /// take each frame owed. And once no further read fits in `AHEAD_MAX` (this frame
    /// counted) the client is read no more, so its going would not be seen: from
    /// then the guest has the linger to take a frame. Without these a guest that stops reading would keep the
    /// stream, and its long-call slot, with nobody attached. `false` ends the half, with
    /// nothing more written: the frame may be half taken.
    async fn write(&mut self, relay: &Relay, chunk: Vec<u8>) -> bool {
        // How long the guest has to take this frame: a frame taken is a guest that reads, and
        // the next has its own time.
        let mut owed: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let wrote = {
            let write = agent::write_frame(&mut self.agent_w, ty::TUNNEL_DATA, &chunk);
            tokio::pin!(write);
            loop {
                let room = self.ahead.bytes + hostside_proto::frame::DATA_MAX <= AHEAD_MAX;
                if owed.is_none() && (self.ahead.closed || !room) {
                    owed = Some(Box::pin(tokio::time::sleep(relay.linger)));
                }
                tokio::select! {
                    r = &mut write => break r.is_ok(),
                    _ = relay.kill_up.notified() => return false,
                    r = self.client_r.read(&mut self.buf), if !self.ahead.closed && room => {
                        if !self.ahead.take(relay, r, &self.buf) {
                            break false;
                        }
                    }
                    _ = async { owed.as_mut().expect("armed").await }, if owed.is_some() => break false,
                }
            }
        };
        self.ahead.bytes -= chunk.len();
        if !wrote {
            relay.kill_down.notify_one();
        }
        wrote
    }

    /// The client closed its side and nothing is owed: the `fin`, then the guest's own end.
    async fn finish(&mut self, relay: &Relay, up_done: watch::Sender<bool>, mut down_done: watch::Receiver<bool>) {
        let wrote = tokio::select! {
            r = tunnel_write(relay.linger, &mut self.agent_w, ty::TUNNEL_FIN, &[]) => r,
            _ = relay.kill_up.notified() => return,
        };
        if wrote.is_err() {
            relay.kill_down.notify_one();
            return;
        }
        let _ = up_done.send(true);
        // F-8: linger for a bounded duration waiting for the guest to finish
        // sending or close; if the guest stays silent, send TUNNEL_RST and
        // tear down both halves so the long_calls_max permit is never leaked.
        if *down_done.borrow() {
            return relay.rst_if_wanted(&mut self.agent_w).await;
        }
        let sleep = tokio::time::sleep(relay.linger);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = relay.kill_up.notified() => {
                    return relay.rst_if_wanted(&mut self.agent_w).await;
                }
                res = down_done.changed() => {
                    if res.is_err() || *down_done.borrow() {
                        return relay.rst_if_wanted(&mut self.agent_w).await;
                    }
                }
                _ = &mut sleep => {
                    send_rst(&mut self.agent_w).await;
                    relay.kill_down.notify_one();
                    return;
                }
            }
        }
    }
}

/// The guest's half: its bytes to the client, until its `fin` and the client's, a `rst`, or
/// either side's going. `agent_buf` is what the framed reader had already read from the
/// connection: read first, and what a read brings past the frame it completes stays for the
/// next one (`recv_frame` is cancel-safe on this buffer: this select's losing arm drops it
/// mid-frame when the relay is killed after `fin`, and the loop reads on after an `up_done`).
async fn down(
    relay: &Relay,
    mut client_w: WriteHalf<TokioIo<Upgraded>>,
    mut agent_r: ReadHalf<Box<dyn AgentIo>>,
    mut agent_buf: BytesMut,
    down_done: watch::Sender<bool>,
    mut up_done: watch::Receiver<bool>,
) {
    let _down_done = SendTrueOnDrop(down_done);
    enum Ev {
        Frame(Result<Option<(u8, Vec<u8>)>, AgentError>),
        UpDone,
        Kill,
    }
    let mut fin_seen = false;
    loop {
        if fin_seen && *up_done.borrow() {
            return;
        }
        let ev = tokio::select! {
            f = agent::recv_frame(&mut agent_r, &mut agent_buf) => Ev::Frame(f),
            res = up_done.changed(), if fin_seen => {
                match res {
                    Ok(()) => Ev::UpDone,
                    Err(_) => Ev::Kill,
                }
            }
            _ = relay.kill_down.notified() => Ev::Kill,
        };
        match ev {
            Ev::UpDone => {
                if *up_done.borrow() {
                    return;
                }
            }
            Ev::Kill => return,
            Ev::Frame(Ok(Some((ty::TUNNEL_DATA | ty::TUNNEL_FIN, _)))) if fin_seen => {
                return relay.reset_guest();
            }
            Ev::Frame(Ok(Some((ty::TUNNEL_DATA, payload)))) => {
                relay.bytes_out.fetch_add(payload.len() as u64, Ordering::Relaxed);
                // The guest's bytes are use too (HS-140), under the relay's one throttle.
                maybe_touch(&relay.app, relay.row_id, &relay.last_touch);
                let written = tokio::select! {
                    r = client_w.write_all(&payload) => r,
                    _ = relay.kill_down.notified() => return,
                };
                if written.is_err() {
                    return relay.reset_guest();
                }
            }
            Ev::Frame(Ok(Some((ty::TUNNEL_FIN, _)))) => {
                fin_seen = true;
                let _ = tokio::select! {
                    r = client_w.shutdown() => r,
                    _ = relay.kill_down.notified() => return,
                };
            }
            // A `rst`, the connection's end, a frame a tunnel does not have, or a bad one.
            Ev::Frame(_) => {
                let _ = tokio::select! {
                    r = client_w.shutdown() => r,
                    _ = relay.kill_down.notified() => return,
                };
                relay.kill_up.notify_one();
                return;
            }
        }
    }
}

async fn relay_stream(
    on_upgrade: OnUpgrade,
    ag: Agent,
    app: Arc<App>,
    client_name: Arc<str>,
    sandbox: String,
    row_id: i64,
    slot: tokio::sync::OwnedSemaphorePermit,
) {
    let bytes_in = Arc::new(AtomicU64::new(0));
    let bytes_out = Arc::new(AtomicU64::new(0));
    let mut fin = StreamFinish {
        app: app.clone(),
        client: client_name,
        sandbox,
        bytes_in: bytes_in.clone(),
        bytes_out: bytes_out.clone(),
        upgraded: false,
        _slot: slot,
    };
    let upgraded = match tokio::time::timeout(crate::runner::OPEN_TIMEOUT, on_upgrade).await {
        Ok(Ok(u)) => u,
        Ok(Err(e)) => {
            warn!(target: LOG, client = %fin.client, sandbox = %fin.sandbox, error = %e, "stream upgrade failed");
            return;
        }
        Err(_) => {
            warn!(target: LOG, client = %fin.client, sandbox = %fin.sandbox, "stream upgrade timed out");
            return;
        }
    };
    fin.upgraded = true;
    let relay = Relay {
        linger: app.stream_linger(),
        app,
        row_id,
        last_touch: std::sync::Mutex::new(None),
        bytes_in,
        bytes_out,
        kill_up: Notify::new(),
        kill_down: Notify::new(),
        want_rst: AtomicBool::new(false),
    };
    let (client_r, client_w) = tokio::io::split(TokioIo::new(upgraded));
    // The framed reader hands the connection over with what it had already read from it
    // buffered (`into_io`): the down half reads its frames through those bytes first, or a
    // frame would begin where another ended.
    let (io, agent_handover) = ag.into_io();
    let (agent_r, agent_w) = tokio::io::split(io);
    let (up_done_tx, up_done_rx) = watch::channel(false);
    let (down_done_tx, down_done_rx) = watch::channel(false);
    tokio::join!(
        Up::new(client_r, agent_w).run(&relay, up_done_tx, down_done_rx),
        down(&relay, client_w, agent_r, agent_handover, down_done_tx, up_done_rx),
    );
}
