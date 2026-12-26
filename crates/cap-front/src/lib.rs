//! `hostside-gateway-front`: per-guest outbound capability front (`R-9`, `P-12`).
//!
//! Serves `fd 3` (`v.sock_1081`), unwraps framed guest tunnels
//! (`hostside_frame::ty::TUNNEL_DATA`/`FIN`/`RST`), parses and bounds HTTP/1.1
//! (`max_headers = 64`, `max_buf_size = 16 KiB`, `header_read_timeout = 30 s`,
//! `BODY_MAX = 16 MiB`, `REQ_TIMEOUT = 3630 s`; the gateway's ceiling decides
//! the call's actual maximum), strips every guest-supplied header with
//! `capability` anywhere in its name, and forwards each request over a fresh Unix socket
//! connection to `--front` so `SO_PEERCRED.uid` is checked on every call.
//!
//! What the guest is told: the gateway's own answer, refusals included (`Capability-Refusal`
//! and its sentence), is relayed as it comes, an HTTP/1.0 answer that states its length
//! too. The front's own failures (`502` no gateway to reach, a handshake that failed, or
//! a connection that ended before a whole answer; `503` the front shutting down or a
//! revoked tunnel; `504` the request past the front's time limit; `413` a request body
//! over the front's limit) are answered in the gateway's refusal shape too: the JSON body
//! `{"error":"<word>","message":"<sentence>"}`, `Content-Type: application/json` and
//! `Capability-Refusal: <word>`, each site's status as it was. The words are `too_large`,
//! `upstream_timeout` and `revoked` (the gateway's words for the same shapes) and
//! `gateway_unavailable`, the front's own, for every other failure of the path; each
//! stands in one constant in this file, and every sentence is fixed. These are failures
//! of the path, not refusals the gateway counted: none of them is counted per capability
//! (the front's counters are transport-level, `G-9`). The one refusal the front makes in
//! the gateway's own words beside them is a guest request cut short of its
//! `Content-Length`: `400` `bad_request` with the gateway's header and sentence, as
//! before. Once an answer's head has been sent on, a failure can carry no header and no
//! word: the body then breaks where it is (the deadline inside [`GuardedBody`], an
//! upstream body that fails mid-transfer, a write to the guest that fails).
//!
//! Logs and counters are transport-level only (`G-9`): never capability names,
//! request paths, headers, or bodies.

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
#[cfg(test)]
use http_body_util::Empty;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use hostside_frame::ty;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

/// Maximum concurrent framed guest tunnels accepted on `fd 3`.
pub const CONNECTIONS: usize = 64;
/// Maximum concurrent upstream HTTP requests in flight per guest.
pub const INFLIGHT_MAX: usize = 16;
/// Maximum HTTP/1.1 headers accepted per request.
pub const HEADERS_MAX: usize = 64;
/// Maximum HTTP/1.1 header buffer size (16 KiB).
pub const HEADER_BUF_MAX: usize = 16 * 1024;
/// Timeout for reading an HTTP/1.1 request head.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum HTTP request body size (16 MiB).
pub const BODY_MAX: usize = 16 << 20;
/// Maximum wall-clock duration of one capability HTTP request (head + body).
pub const REQ_TIMEOUT: Duration = Duration::from_secs(3630);
/// Connect timeout to `--front`.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Write-idle timeout when writing response frames to the guest tunnel.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Linger timeout waiting for the guest to close or send `TUNNEL_FIN`/`TUNNEL_RST`.
pub const LINGER_TIMEOUT: Duration = Duration::from_secs(30);

const FRAME_HEADER: usize = 5;
const DATA_FRAME_MAX: usize = hostside_frame::DATA_MAX + 1;
const RST_FRAME: [u8; FRAME_HEADER] = [0, 0, 0, 1, ty::TUNNEL_RST];
const FIN_FRAME: [u8; FRAME_HEADER] = [0, 0, 0, 1, ty::TUNNEL_FIN];

/// Transport-level counters returned by `counters` and `shutdown` (`G-9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Counters {
    pub tunnels_open: u64,
    pub requests: u64,
    pub egress_bytes: u64,
    pub ingress_bytes: u64,
    pub bad_frame: u64,
    pub bad_http: u64,
    pub upstream_err: u64,
}

#[derive(Default)]
struct Counts {
    tunnels_open: AtomicU64,
    requests: AtomicU64,
    egress_bytes: AtomicU64,
    ingress_bytes: AtomicU64,
    bad_frame: AtomicU64,
    bad_http: AtomicU64,
    upstream_err: AtomicU64,
}

impl Counts {
    fn snapshot(&self) -> Counters {
        Counters {
            tunnels_open: self.tunnels_open.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            egress_bytes: self.egress_bytes.load(Ordering::Relaxed),
            ingress_bytes: self.ingress_bytes.load(Ordering::Relaxed),
            bad_frame: self.bad_frame.load(Ordering::Relaxed),
            bad_http: self.bad_http.load(Ordering::Relaxed),
            upstream_err: self.upstream_err.load(Ordering::Relaxed),
        }
    }
}

struct TunnelHandle {
    stop_tx: watch::Sender<bool>,
    done: watch::Sender<bool>,
}

struct Shared {
    front: PathBuf,
    counts: Arc<Counts>,
    cap: Arc<Semaphore>,
    inflight: Arc<Semaphore>,
    tunnels: Mutex<TunnelTable>,
    stopping: AtomicBool,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    /// How long a finished exchange waits for the guest's end ([`LINGER_TIMEOUT`]; a test shortens it).
    linger: Duration,
}

struct TunnelTable {
    next_id: u64,
    live: HashMap<u64, Arc<TunnelHandle>>,
}

impl Shared {
    fn new(front: PathBuf, linger: Duration) -> Arc<Self> {
        let (stop_tx, stop_rx) = watch::channel(false);
        Arc::new(Shared {
            front,
            counts: Arc::new(Counts::default()),
            cap: Arc::new(Semaphore::new(CONNECTIONS)),
            inflight: Arc::new(Semaphore::new(INFLIGHT_MAX)),
            tunnels: Mutex::new(TunnelTable { next_id: 0, live: HashMap::new() }),
            stopping: AtomicBool::new(false),
            stop_tx,
            stop_rx,
            linger,
        })
    }

    fn register(&self) -> Option<(u64, Arc<TunnelHandle>)> {
        let mut table = self.tunnels.lock().unwrap();
        if self.stopping.load(Ordering::SeqCst) {
            return None;
        }
        let id = table.next_id;
        table.next_id += 1;
        let (stop_tx, _) = watch::channel(false);
        let (done, _) = watch::channel(false);
        let handle = Arc::new(TunnelHandle { stop_tx, done });
        table.live.insert(id, Arc::clone(&handle));
        Some((id, handle))
    }

    fn unregister(&self, id: u64, handle: &TunnelHandle) {
        handle.done.send_replace(true);
        self.tunnels.lock().unwrap().live.remove(&id);
    }

    async fn abort_all(&self) {
        let handles: Vec<Arc<TunnelHandle>> = {
            let table = self.tunnels.lock().unwrap();
            table.live.values().cloned().collect()
        };
        for h in &handles {
            h.stop_tx.send_replace(true);
        }
        let mut set = tokio::task::JoinSet::new();
        for h in handles {
            let mut rx = h.done.subscribe();
            set.spawn(async move {
                let _ = rx.wait_for(|d| *d).await;
            });
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while set.join_next().await.is_some() {}
        })
        .await;
    }
}

/// Running `hostside-gateway-front` instance serving a listener socket.
pub struct CapFront {
    shared: Arc<Shared>,
    accept_task: JoinHandle<()>,
}

impl CapFront {
    /// Starts serving `listener` (`fd 3` in production) forwarding requests to `front`.
    pub fn from_listener(listener: StdUnixListener, front: PathBuf) -> io::Result<Self> {
        Self::from_listener_with_linger(listener, front, LINGER_TIMEOUT)
    }

    fn from_listener_with_linger(listener: StdUnixListener, front: PathBuf, linger: Duration) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;
        let shared = Shared::new(front, linger);
        let s2 = Arc::clone(&shared);
        let accept_task = tokio::spawn(accept_loop(listener, s2));
        Ok(CapFront { shared, accept_task })
    }

    /// Aborts all active guest tunnels (`TUNNEL_RST`) and cancels in-flight upstream requests.
    pub async fn revoke(&self) {
        self.shared.abort_all().await;
        tracing::info!("revoked");
    }

    pub fn counters(&self) -> Counters {
        self.shared.counts.snapshot()
    }

    /// Shuts down the accept loop and aborts all active tunnels.
    pub async fn shutdown(self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.stop_tx.send_replace(true);
        let _ = self.accept_task.await;
        self.shared.abort_all().await;
        tracing::info!("shutdown");
    }
}

async fn accept_loop(listener: UnixListener, shared: Arc<Shared>) {
    let mut stop = shared.stop_rx.clone();
    loop {
        if *stop.borrow() {
            return;
        }
        let accepted = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => r,
        };
        let (stream, _) = match accepted {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "accept");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let Ok(permit) = shared.cap.clone().try_acquire_owned() else {
            tracing::info!("cap");
            drop(stream);
            continue;
        };
        let Some((id, handle)) = shared.register() else {
            drop(stream);
            continue;
        };
        let open_guard = OpenGuard::new(Arc::clone(&shared.counts));
        let s = Arc::clone(&shared);
        tokio::spawn(async move {
            let _permit = permit;
            let _unregister_guard = UnregisterGuard {
                shared: Arc::clone(&s),
                id,
                handle: Arc::clone(&handle),
            };
            let _open_guard = open_guard;
            run_tunnel(stream, &s, &handle).await;
        });
    }
}

struct UnregisterGuard {
    shared: Arc<Shared>,
    id: u64,
    handle: Arc<TunnelHandle>,
}

impl Drop for UnregisterGuard {
    fn drop(&mut self) {
        self.shared.unregister(self.id, &self.handle);
    }
}

struct OpenGuard(Arc<Counts>);

impl OpenGuard {
    fn new(counts: Arc<Counts>) -> Self {
        counts.tunnels_open.fetch_add(1, Ordering::Relaxed);
        Self(counts)
    }
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.tunnels_open.fetch_sub(1, Ordering::Relaxed);
    }
}

struct FrameWriter {
    stream: UnixStream,
    mid_frame: bool,
}

impl FrameWriter {
    fn new(stream: UnixStream) -> Self {
        Self { stream, mid_frame: false }
    }

    async fn write_frame(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut written = 0;
        while written < buf.len() {
            let n = self.stream.write(&buf[written..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
            }
            written += n;
            if written < buf.len() {
                self.mid_frame = true;
            }
        }
        self.mid_frame = false;
        Ok(())
    }
}

async fn run_tunnel(guest: UnixStream, shared: &Arc<Shared>, handle: &Arc<TunnelHandle>) {
    let Ok(guest_r) = dup_unix(&guest) else {
        let _ = guest.try_write(&RST_FRAME);
        return;
    };
    let guest_w = Arc::new(tokio::sync::Mutex::new(FrameWriter::new(guest)));
    let (bridge_io, server_io) = tokio::io::duplex(64 * 1024);
    let (bridge_r, bridge_w) = tokio::io::split(bridge_io);

    let (down_stop_tx, down_stop_rx) = watch::channel(false);
    let mut up: Option<UpFut> = Some(Box::pin(uplink(guest_r, bridge_w, Arc::clone(&shared.counts))));
    let mut down: Option<DownFut> = Some(Box::pin(downlink(
        bridge_r,
        Arc::clone(&guest_w),
        Arc::clone(&shared.counts),
        down_stop_rx,
    )));

    let svc_shared = Arc::clone(shared);
    let svc_handle = Arc::clone(handle);
    let service = service_fn(move |req| {
        let s = Arc::clone(&svc_shared);
        let h = Arc::clone(&svc_handle);
        async move { Ok::<_, std::convert::Infallible>(handle_http(req, s, h).await) }
    });

    let mut http_fut: Option<HttpFut> = Some(Box::pin(async move {
        hyper::server::conn::http1::Builder::new()
            .half_close(true)
            .max_headers(HEADERS_MAX)
            .max_buf_size(HEADER_BUF_MAX)
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .serve_connection(TokioIo::new(server_io), service)
            .await
    }));

    let mut stop_rx = handle.stop_tx.subscribe();
    let mut stop = Box::pin(async move {
        let _ = stop_rx.wait_for(|v| *v).await;
    });
    let mut linger: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut guest_fin = false;
    let mut bad_frame = false;
    let mut guest_rst = false;
    let mut stopped = false;
    let mut http_err = false;

    loop {
        if down.is_none() && (guest_fin || http_fut.is_none()) && up.is_none() {
            break;
        }
        if down.is_none() && http_fut.is_none() && linger.is_none() {
            linger = Some(Box::pin(tokio::time::sleep(shared.linger)));
        }
        let next = PollTunnel {
            stop: &mut stop,
            up: up.as_mut(),
            down: down.as_mut(),
            http: http_fut.as_mut(),
            linger: linger.as_mut(),
        }
        .await;
        match next {
            TunnelNext::Stop => {
                stopped = true;
                break;
            }
            TunnelNext::Linger => {
                break;
            }
            TunnelNext::Http(res) => {
                http_fut = None;
                if let Err(e) = res {
                    tracing::warn!(error = %e, "hyper server error");
                    if e.is_parse() || e.is_parse_too_large() || e.is_timeout() || e.is_incomplete_message() {
                        http_err = true;
                    }
                }
                if down.is_none() && up.is_none() {
                    break;
                }
            }
            TunnelNext::Up((end, reader)) => match end {
                UpEnd::FinSent => {
                    guest_fin = true;
                    up = Some(Box::pin(watch_guest_eof(reader)));
                    if down.is_none() && http_fut.is_none() {
                        break;
                    }
                }
                UpEnd::Closed => {
                    up = None;
                    if down.is_none() && http_fut.is_none() {
                        break;
                    }
                    if !guest_fin && http_fut.is_some() {
                        // Guest dropped without FIN while HTTP was in progress.
                        break;
                    }
                }
                UpEnd::Rst => {
                    guest_rst = true;
                    break;
                }
                UpEnd::BadFrame => {
                    bad_frame = true;
                    break;
                }
                UpEnd::BridgeClosed => {
                    // The exchange is over on this side (hyper closed its end) but the guest may
                    // still be sending the body it was refused. Go on reading and dropping it, until
                    // the guest's own end (or the linger bound): closing the socket now, with the
                    // guest's frames unread, resets the guest's side of the hop, and an answer still
                    // in transit to it can be lost (HS-82).
                    up = Some(Box::pin(drain_guest_frames(reader)));
                }
            },
            TunnelNext::Down(end) => {
                down = None;
                match end {
                    DownEnd::FinSent => {
                        if guest_fin || up.is_none() {
                            break;
                        }
                    }
                    DownEnd::Error => {
                        bad_frame = false;
                        stopped = true;
                        break;
                    }
                    DownEnd::Stopped => {
                        stopped = true;
                        break;
                    }
                }
            }
        }
    }

    drop(http_fut);
    drop(up);
    if bad_frame || stopped {
        down_stop_tx.send_replace(true);
        if let Some(d) = down.take() {
            let _ = tokio::time::timeout(Duration::from_millis(200), d).await;
        }
    } else {
        drop(down);
    }

    if bad_frame {
        shared.counts.bad_frame.fetch_add(1, Ordering::Relaxed);
        tracing::info!("bad_frame");
    } else if http_err && !guest_rst && !stopped {
        shared.counts.bad_http.fetch_add(1, Ordering::Relaxed);
        tracing::info!("bad_http");
    }
    if bad_frame || stopped {
        let mut w = guest_w.lock().await;
        if !w.mid_frame {
            let _ = tokio::time::timeout(Duration::from_millis(200), w.write_frame(&RST_FRAME)).await;
        }
    }
    drop(guest_w);
}

type UpFut = Pin<Box<dyn Future<Output = (UpEnd, UnixStream)> + Send>>;
type DownFut = Pin<Box<dyn Future<Output = DownEnd> + Send>>;
type HttpFut = Pin<Box<dyn Future<Output = Result<(), hyper::Error>> + Send>>;

enum UpEnd {
    FinSent,
    Closed,
    Rst,
    BadFrame,
    BridgeClosed,
}

enum DownEnd {
    FinSent,
    Error,
    Stopped,
}

enum TunnelNext {
    Stop,
    Linger,
    Up((UpEnd, UnixStream)),
    Down(DownEnd),
    Http(Result<(), hyper::Error>),
}

struct PollTunnel<'a, S: Future<Output = ()>> {
    stop: &'a mut Pin<Box<S>>,
    up: Option<&'a mut UpFut>,
    down: Option<&'a mut DownFut>,
    http: Option<&'a mut HttpFut>,
    linger: Option<&'a mut Pin<Box<tokio::time::Sleep>>>,
}

impl<S: Future<Output = ()>> Future for PollTunnel<'_, S> {
    type Output = TunnelNext;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TunnelNext> {
        let this = self.get_mut();
        if this.stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(TunnelNext::Stop);
        }
        // The linger is polled before the work that can spend tokio's cooperative budget (a guest flooding
        // frames keeps `up` ready at every poll): a timer polled after it would be starved past its deadline.
        if let Some(linger) = this.linger.as_mut() {
            if linger.as_mut().poll(cx).is_ready() {
                return Poll::Ready(TunnelNext::Linger);
            }
        }
        if let Some(http) = this.http.as_mut() {
            if let Poll::Ready(res) = http.as_mut().poll(cx) {
                return Poll::Ready(TunnelNext::Http(res));
            }
        }
        // `down` before `up`: a guest flooding frames keeps `up` ready, and `down` polled after it would be
        // starved, the exchange never finished and the linger never armed.
        if let Some(down) = this.down.as_mut() {
            if let Poll::Ready(x) = down.as_mut().poll(cx) {
                return Poll::Ready(TunnelNext::Down(x));
            }
        }
        if let Some(up) = this.up.as_mut() {
            if let Poll::Ready(x) = up.as_mut().poll(cx) {
                return Poll::Ready(TunnelNext::Up(x));
            }
        }
        Poll::Pending
    }
}

enum GotFrame {
    Data(usize),
    Fin,
    Rst,
}

async fn read_tunnel_frame(guest: &mut UnixStream, buf: &mut [u8]) -> Result<Option<GotFrame>, ()> {
    let mut read = 0;
    while read < FRAME_HEADER {
        match guest.read(&mut buf[read..FRAME_HEADER]).await {
            Ok(0) => {
                return if read == 0 { Ok(None) } else { Err(()) };
            }
            Ok(n) => read += n,
            Err(_) => return Err(()),
        }
    }
    let head: [u8; 4] = buf[..4].try_into().expect("4 header bytes");
    let len = hostside_frame::length(head).map_err(|_| ())?;
    if len > DATA_FRAME_MAX {
        return Err(());
    }
    let frame_ty = buf[4];
    match frame_ty {
        ty::TUNNEL_DATA => {
            let n = len - 1;
            if guest.read_exact(&mut buf[..n]).await.is_err() {
                return Err(());
            }
            Ok(Some(GotFrame::Data(n)))
        }
        ty::TUNNEL_FIN if len == 1 => Ok(Some(GotFrame::Fin)),
        ty::TUNNEL_RST if len == 1 => Ok(Some(GotFrame::Rst)),
        _ => Err(()),
    }
}

async fn uplink(
    mut guest: UnixStream,
    mut bridge_w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    counts: Arc<Counts>,
) -> (UpEnd, UnixStream) {
    let mut buf = vec![0u8; hostside_frame::DATA_MAX];
    loop {
        match read_tunnel_frame(&mut guest, &mut buf).await {
            Ok(None) => return (UpEnd::Closed, guest),
            Err(()) => return (UpEnd::BadFrame, guest),
            Ok(Some(GotFrame::Fin)) => {
                let _ = bridge_w.shutdown().await;
                return (UpEnd::FinSent, guest);
            }
            Ok(Some(GotFrame::Rst)) => return (UpEnd::Rst, guest),
            Ok(Some(GotFrame::Data(n))) => {
                counts.egress_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if bridge_w.write_all(&buf[..n]).await.is_err() {
                    return (UpEnd::BridgeClosed, guest);
                }
            }
        }
    }
}

/// Drains valid `TUNNEL_DATA` frames sent by a guest after `hyper` already closed
/// `server_io` (for example on an early `413`/`4xx` response to a `> 64 KiB` upload),
/// so `downlink` can finish delivering the error response without tripping `BadFrame`.
/// It also goes on after `downlink` has finished: until the guest's FIN, close or reset, or
/// the `LINGER_TIMEOUT` bound, so the front never closes on a guest with frames unread (HS-82).
async fn drain_guest_frames(mut guest: UnixStream) -> (UpEnd, UnixStream) {
    let mut buf = vec![0u8; hostside_frame::DATA_MAX];
    loop {
        match read_tunnel_frame(&mut guest, &mut buf).await {
            Ok(None) => return (UpEnd::Closed, guest),
            Err(()) => return (UpEnd::BadFrame, guest),
            Ok(Some(GotFrame::Fin)) => return (UpEnd::FinSent, guest),
            Ok(Some(GotFrame::Rst)) => return (UpEnd::Rst, guest),
            Ok(Some(GotFrame::Data(_))) => {}
        }
    }
}

async fn watch_guest_eof(guest: UnixStream) -> (UpEnd, UnixStream) {
    watch_guest_eof_with(guest, None).await
}

async fn watch_guest_eof_with(mut guest: UnixStream, linger: Option<Duration>) -> (UpEnd, UnixStream) {
    let mut hdr = [0u8; FRAME_HEADER];
    let mut read = 0;
    let read_hdr = async {
        while read < FRAME_HEADER {
            match guest.read(&mut hdr[read..]).await {
                Ok(0) => return if read == 0 { Ok(None) } else { Err(()) },
                Ok(n) => read += n,
                Err(_) => return Err(()),
            }
        }
        Ok(Some(hdr))
    };
    let res = match linger {
        Some(limit) => tokio::time::timeout(limit, read_hdr).await,
        None => Ok(read_hdr.await),
    };
    match res {
        Ok(Ok(None)) | Err(_) => (UpEnd::Closed, guest),
        Ok(Ok(Some(h))) if h == RST_FRAME => (UpEnd::Rst, guest),
        Ok(Ok(Some(_))) | Ok(Err(())) => (UpEnd::BadFrame, guest),
    }
}

async fn downlink(
    bridge_r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    guest_w: Arc<tokio::sync::Mutex<FrameWriter>>,
    counts: Arc<Counts>,
    stop_rx: watch::Receiver<bool>,
) -> DownEnd {
    downlink_with(bridge_r, guest_w, counts, stop_rx, WRITE_TIMEOUT).await
}

async fn downlink_with(
    mut bridge_r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    guest_w: Arc<tokio::sync::Mutex<FrameWriter>>,
    counts: Arc<Counts>,
    mut stop_rx: watch::Receiver<bool>,
    write_timeout: Duration,
) -> DownEnd {
    let mut buf = vec![0u8; FRAME_HEADER + hostside_frame::DATA_MAX];
    loop {
        let read_res = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|v| *v) => return DownEnd::Stopped,
            r = bridge_r.read(&mut buf[FRAME_HEADER..]) => r,
        };
        match read_res {
            Ok(0) => {
                if *stop_rx.borrow() {
                    return DownEnd::Stopped;
                }
                let mut w = guest_w.lock().await;
                return match tokio::time::timeout(write_timeout, w.write_frame(&FIN_FRAME)).await {
                    Ok(Ok(())) => DownEnd::FinSent,
                    Ok(Err(_)) | Err(_) => DownEnd::Error,
                };
            }
            Ok(n) => {
                if *stop_rx.borrow() {
                    return DownEnd::Stopped;
                }
                buf[..4].copy_from_slice(&hostside_frame::head(n + 1));
                buf[4] = ty::TUNNEL_DATA;
                let mut w = guest_w.lock().await;
                match tokio::time::timeout(write_timeout, w.write_frame(&buf[..FRAME_HEADER + n])).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return DownEnd::Error,
                }
                counts.ingress_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(_) => return DownEnd::Error,
        }
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn handle_http(
    req: Request<Incoming>,
    shared: Arc<Shared>,
    tunnel: Arc<TunnelHandle>,
) -> Response<BoxBody<Bytes, BoxError>> {
    shared.counts.requests.fetch_add(1, Ordering::Relaxed);

    for val in req.headers().get_all(hyper::header::CONTENT_LENGTH) {
        if let Some(cl) = val
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            if cl > BODY_MAX as u64 {
                shared.counts.bad_http.fetch_add(1, Ordering::Relaxed);
                return refusal_response(TOO_LARGE, StatusCode::PAYLOAD_TOO_LARGE, BODY_TOO_LARGE_MSG);
            }
        }
    }

    let deadline = tokio::time::Instant::now() + REQ_TIMEOUT;
    let fut = forward_request(req, Arc::clone(&shared), Arc::clone(&tunnel), deadline);
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(resp) => resp,
        Err(_) => {
            shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
            tracing::info!("upstream_timeout");
            refusal_response(UPSTREAM_TIMEOUT, StatusCode::GATEWAY_TIMEOUT, REQ_TIMED_OUT_MSG)
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Whether the answer's end is told only by the connection closing, which a relay cannot tell
/// from a cut. An HTTP/1.0 answer is not one of these by its version: the gateway answers a
/// guest's HTTP/1.0 request (which it refuses, `bad_request`) in 1.0 and with a length, and that
/// refusal must reach the guest. A 1.0 answer is taken only if it says its length.
fn is_close_delimited(resp: &Response<Incoming>, is_head: bool) -> bool {
    let status = resp.status();
    if is_head
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return false;
    }
    let has_cl = resp.headers().contains_key(hyper::header::CONTENT_LENGTH);
    let has_chunked = resp
        .headers()
        .get_all(hyper::header::TRANSFER_ENCODING)
        .iter()
        .any(|v| {
            v.to_str()
                .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")))
                .unwrap_or(false)
        });
    !has_cl && !has_chunked
}

async fn forward_request(
    req: Request<Incoming>,
    shared: Arc<Shared>,
    tunnel: Arc<TunnelHandle>,
    deadline: tokio::time::Instant,
) -> Response<BoxBody<Bytes, BoxError>> {
    let permit = match shared.inflight.clone().acquire_owned().await {
        Ok(p) => p,
        // The front is shutting down: the call was never sent on, so saying so is safe.
        Err(_) => {
            shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
            return refusal_response(GATEWAY_UNAVAILABLE, StatusCode::SERVICE_UNAVAILABLE, GATEWAY_NOT_SENT_MSG);
        }
    };

    let mut stop_rx = tunnel.stop_tx.subscribe();
    if *stop_rx.borrow() {
        return refusal_response(REVOKED, StatusCode::SERVICE_UNAVAILABLE, TUNNEL_REVOKED_MSG);
    }

    let upstream = match tokio::select! {
        _ = stop_rx.wait_for(|v| *v) => return refusal_response(REVOKED, StatusCode::SERVICE_UNAVAILABLE, TUNNEL_REVOKED_MSG),
        r = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&shared.front)) => r,
    } {
        Ok(Ok(s)) => s,
        // No gateway to reach: the call was never sent on, so saying so is safe.
        Ok(Err(_)) | Err(_) => {
            shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
            tracing::info!("upstream_connect");
            return refusal_response(GATEWAY_UNAVAILABLE, StatusCode::BAD_GATEWAY, GATEWAY_NOT_SENT_MSG);
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(EarlyAnswerIo::new(upstream))).await {
        Ok(x) => x,
        // The handshake failed before anything was sent on it: the call was never sent
        // on, so saying so is safe.
        Err(_) => {
            shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
            tracing::info!("upstream_handshake");
            return refusal_response(GATEWAY_UNAVAILABLE, StatusCode::BAD_GATEWAY, GATEWAY_NOT_SENT_MSG);
        }
    };
    let conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let is_head = req.method() == hyper::Method::HEAD;
    let exceeded = Arc::new(AtomicBool::new(false));
    let cut = Arc::new(AtomicBool::new(false));
    let out_req = sanitize_request(req, Arc::clone(&exceeded), Arc::clone(&cut));

    let resp = tokio::select! {
        _ = stop_rx.wait_for(|v| *v) => {
            return refusal_response(REVOKED, StatusCode::SERVICE_UNAVAILABLE, TUNNEL_REVOKED_MSG);
        }
        r = sender.send_request(out_req) => r,
    };

    let body_stop_rx = tunnel.stop_tx.subscribe();
    match resp {
        Ok(r) => {
            if is_close_delimited(&r, is_head) {
                shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
                tracing::info!("upstream_close_delimited");
                // The gateway took the request and began an answer, so whether the tool
                // heard the call is not known: said so, not as one that was never sent.
                return refusal_response(GATEWAY_UNAVAILABLE, StatusCode::BAD_GATEWAY, GATEWAY_MAYBE_SENT_MSG);
            }
            r.map(|inner| {
                GuardedBody::new(
                    inner,
                    conn_guard,
                    permit,
                    body_stop_rx,
                    deadline,
                    Arc::clone(&shared.counts),
                )
                .boxed()
            })
        }
        Err(_) => {
            if exceeded.load(Ordering::SeqCst) {
                shared.counts.bad_http.fetch_add(1, Ordering::Relaxed);
                tracing::info!("bad_http");
                refusal_response(TOO_LARGE, StatusCode::PAYLOAD_TOO_LARGE, BODY_TOO_LARGE_MSG)
            } else if cut.load(Ordering::SeqCst) {
                // The guest's own request ended before its body did: the call is the guest's
                // to mend, said as the gateway says it (the gateway, handed half a body, says
                // the same), not as a failure of the path.
                shared.counts.bad_http.fetch_add(1, Ordering::Relaxed);
                tracing::info!("bad_http");
                bad_request_response()
            } else {
                // The exchange with the gateway had begun, so whether the tool heard the
                // call is not known: said so, not as one that was never sent.
                shared.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
                tracing::info!("upstream_err");
                refusal_response(GATEWAY_UNAVAILABLE, StatusCode::BAD_GATEWAY, GATEWAY_MAYBE_SENT_MSG)
            }
        }
    }
}

/// The upstream's stream, for a gateway that answers early. The gateway answers a body over
/// a route's ceiling from the head (a `413`, its refusal word and sentence) and closes
/// without reading the rest; on a unix socket the front's next write then fails with
/// `EPIPE`/`ECONNRESET` (on macOS also `ENOTCONN`: [`upstream_closed`]) while the answer is
/// already queued to be read. hyper turns that
/// write error into the exchange's error, drops the answer, and the guest got a `502` of the
/// front's instead (HS-27). So once the upstream has refused writes, further writes are
/// discarded (reported as written) and reads go on: an answer that was sent is still read
/// whole, and an upstream that sent none ends the read in a reset or EOF, which is still the
/// exchange's error and still a `502`. Nothing more is sent upstream than before, and the
/// body is still bounded by `LimitedBody`.
struct EarlyAnswerIo<T> {
    inner: T,
    write_refused: bool,
}

impl<T> EarlyAnswerIo<T> {
    fn new(inner: T) -> Self {
        Self { inner, write_refused: false }
    }
}

/// Whether a write failed because the upstream has hung up. macOS says `ENOTCONN` when that
/// happens within the write, between the kernel's two looks at the connection (xnu's
/// `sosendcheck` and `uipc_send`), and keeps what was queued to be read (HS-328).
fn upstream_closed(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
    matches!(e.kind(), BrokenPipe | ConnectionReset | NotConnected)
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for EarlyAnswerIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for EarlyAnswerIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.write_refused {
            return Poll::Ready(Ok(buf.len()));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Err(e)) if upstream_closed(&e) => {
                self.write_refused = true;
                Poll::Ready(Ok(buf.len()))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_refused {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(e)) if upstream_closed(&e) => {
                self.write_refused = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_refused {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(Err(e)) if upstream_closed(&e) => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

#[derive(Debug)]
struct ExchangeTimeout;

impl std::fmt::Display for ExchangeTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("capability request timed out")
    }
}

impl std::error::Error for ExchangeTimeout {}

/// Response body wrapper that keeps the upstream HTTP/1.1 connection task and the
/// concurrency semaphore permit alive until the full streaming body finishes or is
/// dropped, enforces the whole-exchange deadline, and checks `stop_rx` on every frame
/// poll so `revoke` aborts streaming responses cleanly (`run_tunnel` wakes concurrently
/// on `stop_tx` and drops `http_fut`).
struct GuardedBody {
    inner: Incoming,
    _conn_guard: AbortOnDrop,
    _permit: OwnedSemaphorePermit,
    stop_rx: watch::Receiver<bool>,
    deadline_sleep: Pin<Box<tokio::time::Sleep>>,
    counts: Arc<Counts>,
    timed_out: bool,
}

impl GuardedBody {
    fn new(
        inner: Incoming,
        conn_guard: AbortOnDrop,
        permit: OwnedSemaphorePermit,
        stop_rx: watch::Receiver<bool>,
        deadline: tokio::time::Instant,
        counts: Arc<Counts>,
    ) -> Self {
        Self {
            inner,
            _conn_guard: conn_guard,
            _permit: permit,
            stop_rx,
            deadline_sleep: Box::pin(tokio::time::sleep_until(deadline)),
            counts,
            timed_out: false,
        }
    }
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if *self.stop_rx.borrow() {
            return Poll::Pending;
        }
        if self.deadline_sleep.as_mut().poll(cx).is_ready() {
            if !self.timed_out {
                self.timed_out = true;
                self.counts.upstream_err.fetch_add(1, Ordering::Relaxed);
                tracing::info!("upstream_timeout");
            }
            return Poll::Ready(Some(Err(Box::new(ExchangeTimeout))));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Strips every guest-supplied `Capability-*` header (case-insensitive) and hop-by-hop headers
/// (including comma-separated tokens named in any `Connection` header, never stripping `host`),
/// normalizes the request URI to origin-form, and wraps the body in [`LimitedBody`].
///
/// A body that came in chunked goes on chunked: the guest's `Transfer-Encoding` is stripped
/// with the other hop-by-hop headers and `Transfer-Encoding: chunked` is written in its place
/// (`SEC-BOUND-03`). Without it hyper sends a `GET` or a `HEAD` that names no framing as
/// bodyless: it never polls the body, so `LimitedBody` would not be watching `BODY_MAX`, and
/// the gateway would be asked with nothing to refuse, where it refuses a body on a `GET` or a
/// `HEAD` from any other caller. Framed as chunked, the body is bounded here and refused there.
fn sanitize_request(
    req: Request<Incoming>,
    exceeded: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
) -> Request<LimitedBody<Incoming>> {
    let (mut parts, body) = req.into_parts();
    let had_host = parts.headers.contains_key(hyper::header::HOST);
    let authority_host = parts.uri.authority().map(|a| a.to_string());
    // Said by the guest's own framing, or by the body having no length of its own: the
    // server read it as chunked, whatever the guest wrote.
    let chunked = parts.headers.contains_key(hyper::header::TRANSFER_ENCODING) || body.size_hint().exact().is_none();

    let pq = parts
        .uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/");
    if let Ok(origin) = Uri::builder().path_and_query(pq).build() {
        parts.uri = origin;
    }

    let mut conn_tokens: Vec<String> = Vec::new();
    for val in parts.headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() && t != "host" {
                    conn_tokens.push(t);
                }
            }
        }
    }

    let to_remove: Vec<hyper::header::HeaderName> = parts
        .headers
        .keys()
        .filter(|name| {
            let s = name.as_str();
            // Any header whose name has `capability` in it, in any position and any
            // separator (`Capability.Client`, `Capability2-Client`, `X-Capability-Client`):
            // a tool's stack may fold or match them as the gateway's own identity headers.
            s.to_ascii_lowercase().contains("capability")
                || matches!(
                    s,
                    "connection"
                        | "proxy-connection"
                        | "proxy-authorization"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "upgrade"
                )
                || conn_tokens.iter().any(|t| t == s)
        })
        .cloned()
        .collect();
    for name in to_remove {
        parts.headers.remove(&name);
    }
    if chunked {
        parts.headers.insert(hyper::header::TRANSFER_ENCODING, hyper::header::HeaderValue::from_static("chunked"));
    }

    if !had_host {
        if let Some(auth) = authority_host {
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&auth) {
                parts.headers.insert(hyper::header::HOST, hv);
            }
        }
    }

    Request::from_parts(parts, LimitedBody::new(body, BODY_MAX, exceeded, cut))
}

/// The words the front answers its own failures with, in the gateway's refusal shape (the
/// module comment has the rule). Each word stands in this one constant, so a rename
/// touches one place. `too_large`, `upstream_timeout` and `revoked` are the gateway's
/// words for the same shapes; `gateway_unavailable` is the front's own, new with this;
/// `bad_request` keeps the gateway's word for a guest request cut short of its length.
const BAD_REQUEST: &str = "bad_request";
const TOO_LARGE: &str = "too_large";
const UPSTREAM_TIMEOUT: &str = "upstream_timeout";
const REVOKED: &str = "revoked";
const GATEWAY_UNAVAILABLE: &str = "gateway_unavailable";

/// The sentences, all fixed (`G-9`: nothing of the call, the capability, the path, the
/// host or the exchange in any of them). One constant each, so the sites that say the
/// same thing say the same sentence. The `gateway_unavailable` pair says what is known:
/// [`GATEWAY_NOT_SENT_MSG`] where the call was certainly not sent on, and
/// [`GATEWAY_MAYBE_SENT_MSG`] where the exchange had begun.
const BAD_REQUEST_MSG: &str = "the request body did not arrive whole";
const BODY_TOO_LARGE_MSG: &str = "the request body is over the front's limit";
const REQ_TIMED_OUT_MSG: &str = "the capability request did not get a whole answer within the front's time limit";
const TUNNEL_REVOKED_MSG: &str = "the capability tunnel was revoked";
const GATEWAY_NOT_SENT_MSG: &str = "the gateway could not be reached, so the call was not sent on to the tool; it may be tried again shortly";
const GATEWAY_MAYBE_SENT_MSG: &str = "the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool";

/// The gateway's refusal shape for a failure the front answers itself: the JSON body
/// `{"error":word,"message":msg}`, `Content-Type: application/json`, and
/// `Capability-Refusal: word`. The same shape as the gateway's `refuse`, and as the
/// front's `bad_request`, which this now builds too. The words and sentences above are
/// fixed ASCII with no `"` or `\\` in them, so the body needs no escaping.
fn refusal_response(word: &'static str, status: StatusCode, msg: &'static str) -> Response<BoxBody<Bytes, BoxError>> {
    let body = format!("{{\"error\":\"{word}\",\"message\":\"{msg}\"}}");
    let mut resp = Response::new(Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(hyper::header::CONTENT_TYPE, hyper::header::HeaderValue::from_static("application/json"));
    resp.headers_mut().insert("capability-refusal", hyper::header::HeaderValue::from_static(word));
    resp
}

/// The gateway's own shape for a `bad_request`, for the one refusal the front can make as well
/// as the gateway can: the guest's request was cut. Same word, status, header and sentence.
fn bad_request_response() -> Response<BoxBody<Bytes, BoxError>> {
    refusal_response(BAD_REQUEST, StatusCode::BAD_REQUEST, BAD_REQUEST_MSG)
}

#[derive(Debug)]
struct BodyLimitExceeded;

impl std::fmt::Display for BodyLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body exceeds limit")
    }
}

impl std::error::Error for BodyLimitExceeded {}

struct LimitedBody<B> {
    inner: B,
    remaining: usize,
    exceeded: Arc<AtomicBool>,
    /// Set when the guest's body itself failed (the request ended before its length).
    cut: Arc<AtomicBool>,
}

impl<B> LimitedBody<B> {
    fn new(inner: B, limit: usize, exceeded: Arc<AtomicBool>, cut: Arc<AtomicBool>) -> Self {
        Self { inner, remaining: limit, exceeded, cut }
    }
}

impl<B> Body for LimitedBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(e))) => {
                self.cut.store(true, Ordering::SeqCst);
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > self.remaining {
                        self.exceeded.store(true, Ordering::SeqCst);
                        return Poll::Ready(Some(Err(Box::new(BodyLimitExceeded))));
                    }
                    self.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn dup_unix(s: &UnixStream) -> io::Result<UnixStream> {
    use std::os::fd::AsFd;
    let std_stream = std::os::unix::net::UnixStream::from(s.as_fd().try_clone_to_owned()?);
    std_stream.set_nonblocking(true)?;
    UnixStream::from_std(std_stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use hyper::body::Incoming;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hostside-gateway-front-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn write_frame(s: &mut UnixStream, frame_ty: u8, payload: &[u8]) {
        let len = payload.len() + 1;
        s.write_all(&hostside_frame::head(len)).await.unwrap();
        s.write_all(&[frame_ty]).await.unwrap();
        s.write_all(payload).await.unwrap();
    }

    /// A frame sent by a guest that does not mind the front hanging up on it.
    async fn try_frame(s: &mut UnixStream, frame_ty: u8, payload: &[u8]) -> bool {
        let len = payload.len() + 1;
        s.write_all(&hostside_frame::head(len)).await.is_ok() && s.write_all(&[frame_ty]).await.is_ok() && s.write_all(payload).await.is_ok()
    }

    async fn read_frame(s: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        if s.read_exact(&mut head).await.is_err() {
            return None;
        }
        let len = hostside_frame::length(head[..4].try_into().unwrap()).unwrap();
        let mut payload = vec![0u8; len - 1];
        s.read_exact(&mut payload).await.unwrap();
        Some((head[4], payload))
    }

    async fn read_all_frames(s: &mut UnixStream) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut got_fin = false;
        while let Some((t, p)) = read_frame(s).await {
            match t {
                ty::TUNNEL_DATA => out.extend_from_slice(&p),
                ty::TUNNEL_FIN => {
                    assert!(p.is_empty());
                    got_fin = true;
                    break;
                }
                ty::TUNNEL_RST => panic!("unexpected TUNNEL_RST"),
                other => panic!("unexpected frame {other}"),
            }
        }
        (out, got_fin)
    }

    type SeenHeaders = Arc<Mutex<Vec<Vec<(String, String)>>>>;

    async fn spawn_echo_front(
        sock_path: PathBuf,
        seen_headers: SeenHeaders,
    ) -> JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = Arc::clone(&seen_headers);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            let hdrs: Vec<(String, String)> = req
                                .headers()
                                .iter()
                                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                                .collect();
                            seen.lock().unwrap().push(hdrs);
                            let method = req.method().as_str().to_string();
                            let uri = req.uri().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let reply = format!("{method} {uri} len={}", body.len());
                            Ok::<_, hyper::Error>(Response::new(
                                Full::new(Bytes::from(reply)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        })
    }

    #[tokio::test]
    async fn round_trip_get_post_chunked_and_strips_capability_headers() {
        let dir = temp_dir("roundtrip");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        // 1. GET with spoofed Capability-* headers (mixed case), hop-by-hop Connection tokens
        //    (including `host`, which must be preserved), and Proxy-Authorization + TUNNEL_FIN.
        let mut g1 = UnixStream::connect(&guest_sock).await.unwrap();
        let req1 = b"GET /_grants HTTP/1.1\r\nHost: cap\r\nCapability-Principal-Client: evil\r\ncapability-principal-sandbox: evil-sb\r\nCapability-Foo: bar\r\nConnection: close, x-hop-secret, host\r\nX-Hop-Secret: leak\r\nProxy-Authorization: secret\r\nX-Custom: ok\r\n\r\n";
        write_frame(&mut g1, ty::TUNNEL_DATA, req1).await;
        write_frame(&mut g1, ty::TUNNEL_FIN, &[]).await;
        let (resp1, fin1) = read_all_frames(&mut g1).await;
        assert!(fin1);
        let text1 = String::from_utf8(resp1).unwrap();
        assert!(text1.starts_with("HTTP/1.1 200 OK\r\n"), "{text1}");
        assert!(text1.ends_with("GET /_grants len=0"), "{text1}");

        // 2. Chunked POST.
        let mut g2 = UnixStream::connect(&guest_sock).await.unwrap();
        let req2 = b"POST /call/llm.complete HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        write_frame(&mut g2, ty::TUNNEL_DATA, req2).await;
        write_frame(&mut g2, ty::TUNNEL_FIN, &[]).await;
        let (resp2, fin2) = read_all_frames(&mut g2).await;
        assert!(fin2);
        let text2 = String::from_utf8(resp2).unwrap();
        assert!(text2.ends_with("POST /call/llm.complete len=11"), "{text2}");

        let hdrs = seen.lock().unwrap().clone();
        assert_eq!(hdrs.len(), 2);
        for h in &hdrs[0] {
            assert!(!h.0.starts_with("capability-"), "leaked capability-* header: {h:?}");
            assert_ne!(h.0, "x-hop-secret", "leaked Connection hop-by-hop header");
            assert_ne!(h.0, "proxy-authorization", "leaked Proxy-Authorization header");
        }
        assert!(hdrs[0].iter().any(|(k, v)| k == "host" && v == "cap"));
        assert!(hdrs[0].iter().any(|(k, v)| k == "x-custom" && v == "ok"));

        // tunnels_open returns to 0 once tunnels close (F-3).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while front.counters().tunnels_open != 0 {
            assert!(tokio::time::Instant::now() < deadline, "tunnels_open did not return to 0");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let c = front.counters();
        assert_eq!(c.tunnels_open, 0);
        assert_eq!(c.requests, 2);
        assert_eq!(c.bad_frame, 0);
        assert_eq!(c.bad_http, 0);
        assert_eq!(c.upstream_err, 0);
        assert!(c.egress_bytes > 0 && c.ingress_bytes > 0);

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A gateway that answers from the head, as the gateway does a `GET` or a `HEAD` that names a
    /// body (`plan`'s `NO_BODY`): its refusal, and not a byte of the body read. It keeps what it was
    /// asked: the method, and whether the request came framed (`framed`) or bodyless (`bodyless`).
    async fn spawn_refusing_front(sock_path: PathBuf, seen: Arc<Mutex<Vec<(String, String)>>>) -> JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seen = Arc::clone(&seen);
                        async move {
                            let bodiless = matches!(*req.method(), hyper::Method::GET | hyper::Method::HEAD);
                            let framed = req.headers().contains_key("transfer-encoding") || req.headers().get(hyper::header::CONTENT_LENGTH).is_some_and(|v| v.as_bytes() != b"0");
                            seen.lock().unwrap().push((req.method().to_string(), if framed { "framed".into() } else { "bodyless".into() }));
                            if bodiless && framed {
                                return Ok::<_, hyper::Error>(refusal_response(BAD_REQUEST, StatusCode::BAD_REQUEST, "a GET or a HEAD is asked with no body"));
                            }
                            let method = req.method().to_string();
                            let reply = format!("{method} len={}", req.into_body().collect().await.unwrap().to_bytes().len());
                            Ok(Response::new(Full::new(Bytes::from(reply)).map_err(|never| match never {}).boxed()))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(stream), svc).await;
                });
            }
        })
    }

    /// A request of a guest on a tunnel of its own: the front's whole answer, as text.
    async fn ask(sock: &std::path::Path, req: &[u8]) -> String {
        let mut g = UnixStream::connect(sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, req).await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, fin) = tokio::time::timeout(Duration::from_secs(20), read_all_frames(&mut g)).await.expect("the front answered");
        assert!(fin, "the answer ended cleanly: {}", String::from_utf8_lossy(&resp));
        String::from_utf8_lossy(&resp).to_string()
    }

    /// `SEC-BOUND-03`: a body on a `GET` or a `HEAD` keeps its chunked framing on the way to the gateway.
    /// Stripped and not replaced, hyper sent such a request as bodyless: the body was never polled, so
    /// `LimitedBody` was not watching `BODY_MAX`, and the gateway saw nothing to refuse, where it
    /// refuses the same request from a client on the host. Bodyless `GET`s and `HEAD`s and a chunked
    /// `POST` go on as before.
    #[tokio::test]
    async fn a_chunked_get_or_head_keeps_its_framing_on_to_the_gateway() {
        let dir = temp_dir("chunked-get");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let text = ask(&guest_sock, b"HEAD /call/x/0 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        let text = ask(&guest_sock, b"GET /call/x/1 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("GET /call/x/1 len=0"), "{text}");
        let text = ask(&guest_sock, b"GET /call/x/2 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("GET /call/x/2 len=5"), "the body reached the gateway: {text}");
        let text = ask(&guest_sock, b"HEAD /call/x/3 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        let text = ask(&guest_sock, b"POST /call/x/4 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("POST /call/x/4 len=11"), "{text}");

        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 5);
        let get = |i: usize, name: &str| seen[i].iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        // A bodyless `GET` or `HEAD` still goes on with no framing, and a bodied one with the gateway's own `chunked`.
        for i in [0, 1] {
            assert!(get(i, "transfer-encoding").is_none() && get(i, "content-length").is_none(), "{i}: {:?}", seen[i]);
        }
        for i in [2, 3, 4] {
            assert_eq!(get(i, "transfer-encoding"), Some("chunked"), "{i}: {:?}", seen[i]);
        }
        let c = front.counters();
        assert_eq!((c.bad_frame, c.bad_http, c.upstream_err), (0, 0, 0));
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `SEC-BOUND-03`: a chunked body on a `GET` is the front's to bound as a `POST`'s is. Never
    /// polled, it went past `BODY_MAX` uncounted; polled now, one over the limit is the front's `413`.
    #[tokio::test]
    async fn an_oversized_chunked_get_is_cut_at_body_max() {
        let dir = temp_dir("chunked-get-max");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, b"GET /call/x HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await;
        let chunk = vec![b'a'; 64 * 1024];
        let chunk_hdr = format!("{:x}\r\n", chunk.len());
        for _ in 0..257 {
            let mut frame_bytes = Vec::with_capacity(chunk_hdr.len() + chunk.len() + 2);
            frame_bytes.extend_from_slice(chunk_hdr.as_bytes());
            frame_bytes.extend_from_slice(&chunk);
            frame_bytes.extend_from_slice(b"\r\n");
            for part in frame_bytes.chunks(hostside_frame::DATA_MAX) {
                write_frame(&mut g, ty::TUNNEL_DATA, part).await;
            }
        }
        let mut got = String::new();
        while let Some((t, p)) = read_frame(&mut g).await {
            if t == ty::TUNNEL_DATA {
                got.push_str(&String::from_utf8_lossy(&p));
            }
            if t == ty::TUNNEL_FIN || t == ty::TUNNEL_RST {
                break;
            }
        }
        assert!(got.starts_with("HTTP/1.1 413 "), "{got}");
        assert!(got.to_ascii_lowercase().contains("capability-refusal: too_large\r\n"), "{got}");
        assert!(got.ends_with("{\"error\":\"too_large\",\"message\":\"the request body is over the front's limit\"}"), "{got}");
        assert_eq!(front.counters().bad_http, 1, "the front's own 413, not the gateway's answer to a bodyless GET");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].iter().find(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()), Some("chunked"), "framed as chunked, so the body was polled: {:?}", seen[0]);
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `SEC-BOUND-03`: the gateway refuses a `GET` or a `HEAD` that names a body from the head, as it
    /// does for a client on the host. Framed as chunked, the request reaches it with its body, is
    /// refused, and the refusal (not a `502` of the front's, with the exchange cut by the unread body)
    /// is the guest's.
    #[tokio::test]
    async fn a_bodied_get_or_head_is_refused_by_the_gateway_from_the_head() {
        let dir = temp_dir("refused-get");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_refusing_front(front_sock.clone(), Arc::clone(&seen)).await;
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        for (i, method) in ["GET", "HEAD"].into_iter().enumerate() {
            let req = format!("{method} /call/x/{i} HTTP/1.1\r\nHost: cap\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
            let text = ask(&guest_sock, req.as_bytes()).await;
            assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{method}: {text}");
            assert!(text.to_ascii_lowercase().contains("capability-refusal: bad_request\r\n"), "{method}: {text}");
            if method == "GET" {
                assert!(text.ends_with("{\"error\":\"bad_request\",\"message\":\"a GET or a HEAD is asked with no body\"}"), "{method}: {text}");
            }
        }
        let text = ask(&guest_sock, b"GET /call/x/2 HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n") && text.ends_with("GET len=0"), "{text}");
        assert_eq!(*seen.lock().unwrap(), vec![("GET".to_string(), "framed".to_string()), ("HEAD".to_string(), "framed".to_string()), ("GET".to_string(), "bodyless".to_string())]);
        let c = front.counters();
        assert_eq!((c.bad_frame, c.bad_http, c.upstream_err), (0, 0, 0), "the gateway's refusals, whole");
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oversized_body_and_bad_http_increment_bad_http() {
        let dir = temp_dir("oversized");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), seen).await;

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        // 1. Declared Content-Length > BODY_MAX (16 MiB) -> 413, bad_http += 1.
        let mut g1 = UnixStream::connect(&guest_sock).await.unwrap();
        let req = format!(
            "POST /call/x HTTP/1.1\r\nHost: cap\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            BODY_MAX + 1
        );
        write_frame(&mut g1, ty::TUNNEL_DATA, req.as_bytes()).await;
        write_frame(&mut g1, ty::TUNNEL_FIN, &[]).await;
        let (resp1, _) = read_all_frames(&mut g1).await;
        let text1 = String::from_utf8(resp1).unwrap();
        assert!(text1.starts_with("HTTP/1.1 413 "), "{text1}");
        // The front's own 413 is in the gateway's shape: its word and sentence.
        assert!(text1.to_ascii_lowercase().contains("capability-refusal: too_large\r\n"), "{text1}");
        assert!(text1.ends_with("{\"error\":\"too_large\",\"message\":\"the request body is over the front's limit\"}"), "{text1}");

        // 2. Chunked body exceeding BODY_MAX -> 413, bad_http += 1.
        let mut g2 = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g2,
            ty::TUNNEL_DATA,
            b"POST /call/x HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await;
        let chunk = vec![b'a'; 64 * 1024];
        let chunk_hdr = format!("{:x}\r\n", chunk.len());
        // Send 257 * 64 KiB (> 16 MiB).
        for _ in 0..257 {
            let mut frame_bytes = Vec::with_capacity(chunk_hdr.len() + chunk.len() + 2);
            frame_bytes.extend_from_slice(chunk_hdr.as_bytes());
            frame_bytes.extend_from_slice(&chunk);
            frame_bytes.extend_from_slice(b"\r\n");
            // Split across <= 64 KiB frames.
            for part in frame_bytes.chunks(hostside_frame::DATA_MAX) {
                write_frame(&mut g2, ty::TUNNEL_DATA, part).await;
            }
        }
        let mut got_413 = false;
        while let Some((t, p)) = read_frame(&mut g2).await {
            if t == ty::TUNNEL_DATA && String::from_utf8_lossy(&p).starts_with("HTTP/1.1 413 ") {
                got_413 = true;
            }
            if t == ty::TUNNEL_FIN || t == ty::TUNNEL_RST {
                break;
            }
        }
        assert!(got_413);
        assert_eq!(front.counters().bad_http, 2);

        // 3. Malformed HTTP request head -> 400 and bad_http += 1.
        let mut g3 = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g3, ty::TUNNEL_DATA, b"NOT A VALID HTTP REQUEST\r\n\r\n").await;
        write_frame(&mut g3, ty::TUNNEL_FIN, &[]).await;
        let (resp3, _) = read_all_frames(&mut g3).await;
        let text3 = String::from_utf8(resp3).unwrap();
        assert!(text3.starts_with("HTTP/1.1 400 "), "{text3}");
        assert_eq!(front.counters().bad_http, 3);

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_sends_tunnel_rst_and_cancels_hanging_upstream() {
        let dir = temp_dir("revoke");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let upstream_dropped = Arc::new(Notify::new());
        let ud2 = Arc::clone(&upstream_dropped);
        let upstream_started = Arc::new(Notify::new());
        let us2 = Arc::clone(&upstream_started);

        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            us2.notify_one();
            // Hang until client drops connection.
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            ud2.notify_one();
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g,
            ty::TUNNEL_DATA,
            b"GET /call/slow HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;

        upstream_started.notified().await;
        front.revoke().await;

        // Guest immediately receives TUNNEL_RST.
        let got = read_frame(&mut g).await;
        assert_eq!(got, Some((ty::TUNNEL_RST, vec![])));
        tokio::time::timeout(Duration::from_secs(2), upstream_dropped.notified())
            .await
            .expect("upstream socket should be closed immediately on revoke");

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bad_frame_sends_tunnel_rst_and_counts() {
        let dir = temp_dir("badframe");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        // Zero-length frame header -> bad_frame.
        g.write_all(&[0, 0, 0, 0, 0]).await.unwrap();
        let got = read_frame(&mut g).await;
        assert_eq!(got, Some((ty::TUNNEL_RST, vec![])));
        assert_eq!(front.counters().bad_frame, 1);

        front.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delayed_multi_chunk_streaming_response_completes_cleanly() {
        let dir = temp_dir("stream-ok");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(b"6\r\nchunk1\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(b"7\r\n-chunk2\r\n0\r\n\r\n").await.unwrap();
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g,
            ty::TUNNEL_DATA,
            b"GET /call/stream HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;

        let (resp, got_fin) = read_all_frames(&mut g).await;
        assert!(got_fin);
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("chunk1") && text.contains("-chunk2"), "{text}");
        assert_eq!(front.counters().upstream_err, 0);

        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_longer_than_300_seconds_is_not_cut_by_the_front() {
        let dir = temp_dir("long-call");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let started = Arc::new(Notify::new());
        let started_server = Arc::clone(&started);
        let release = Arc::new(Notify::new());
        let release_server = Arc::clone(&release);
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            started_server.notify_one();
            release_server.notified().await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();
        let mut guest = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut guest, ty::TUNNEL_DATA, b"GET /call/long HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        write_frame(&mut guest, ty::TUNNEL_FIN, &[]).await;
        started.notified().await;
        let response = tokio::spawn(async move { read_all_frames(&mut guest).await });
        tokio::time::advance(Duration::from_secs(301)).await;
        for _ in 0..5 { tokio::task::yield_now().await; }
        assert!(!response.is_finished(), "the front must not time out a call at 300 seconds");
        release.notify_one();
        let (bytes, got_fin) = response.await.unwrap();
        assert!(got_fin);
        assert!(String::from_utf8(bytes).unwrap().starts_with("HTTP/1.1 200 OK\r\n"));
        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_mid_streaming_response_aborts_immediately_and_sends_tunnel_rst() {
        let dir = temp_dir("stream-revoke");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let mid_stream = Arc::new(Notify::new());
        let ms2 = Arc::clone(&mid_stream);
        let upstream_dropped = Arc::new(Notify::new());
        let ud2 = Arc::clone(&upstream_dropped);

        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nfirst-\r\n")
                .await
                .unwrap();
            ms2.notify_one();
            // Pause mid-body until client drops.
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            ud2.notify_one();
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g,
            ty::TUNNEL_DATA,
            b"GET /call/stream HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;

        mid_stream.notified().await;
        // Read at least the initial headers/chunk so we know the response is mid-body.
        let mut saw_data = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_data {
            assert!(tokio::time::Instant::now() < deadline);
            if let Some((ty::TUNNEL_DATA, p)) = read_frame(&mut g).await {
                if String::from_utf8_lossy(&p).contains("200 OK") {
                    saw_data = true;
                }
            }
        }

        front.revoke().await;

        // Guest receives TUNNEL_RST (possibly after an already-queued chunk frame).
        let mut got_rst = false;
        while let Some((t, _)) = read_frame(&mut g).await {
            if t == ty::TUNNEL_RST {
                got_rst = true;
                break;
            }
        }
        assert!(got_rst, "expected TUNNEL_RST when revoked mid-stream");
        tokio::time::timeout(Duration::from_secs(2), upstream_dropped.notified())
            .await
            .expect("upstream stream should drop on revoke");

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Proposal 0016 stage 4, part A: the front knows no capability. Two calls in flight, one
    /// under each of two capabilities, on two tunnels: a revoke (what the runner sends when one
    /// grant is removed) ends both.
    #[tokio::test]
    async fn a_revoke_ends_the_calls_of_every_capability() {
        let dir = temp_dir("revoke-two-caps");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let s2 = Arc::clone(&started);
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream_listener.accept().await {
                let s3 = Arc::clone(&s2);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    s3.add_permits(1);
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();
        let mut a = UnixStream::connect(&guest_sock).await.unwrap();
        let mut b = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut a, ty::TUNNEL_DATA, b"GET /call/dev.read/slow HTTP/1.1\r\nHost: cap\r\n\r\n").await;
        write_frame(&mut b, ty::TUNNEL_DATA, b"GET /call/dev.write/slow HTTP/1.1\r\nHost: cap\r\n\r\n").await;
        let _ = tokio::time::timeout(Duration::from_secs(5), started.acquire_many(2)).await.expect("both calls reach the gateway");

        front.revoke().await;
        assert_eq!(read_frame(&mut a).await, Some((ty::TUNNEL_RST, vec![])), "dev.read's call");
        assert_eq!(read_frame(&mut b).await, Some((ty::TUNNEL_RST, vec![])), "dev.write's call");

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_with_four_tunnels_completes_quickly() {
        let dir = temp_dir("revoke-four");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut guests = Vec::new();
        for _ in 0..4 {
            guests.push(UnixStream::connect(&guest_sock).await.unwrap());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while front.counters().tunnels_open < 4 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let t0 = tokio::time::Instant::now();
        front.revoke().await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "revoke with 4 idle tunnels took {elapsed:?}"
        );

        for mut g in guests {
            assert_eq!(read_frame(&mut g).await, Some((ty::TUNNEL_RST, vec![])));
        }
        assert_eq!(front.counters().tunnels_open, 0);

        front.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_sent_before_first_poll_is_observed() {
        let dir = temp_dir("stop-before-poll");
        let front_sock = dir.join("front.sock");
        let upstream_hit = Arc::new(AtomicBool::new(false));
        let hit2 = Arc::clone(&upstream_hit);

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((_s, _)) = upstream_listener.accept().await {
                hit2.store(true, Ordering::SeqCst);
            }
        });

        let shared = Shared::new(front_sock, LINGER_TIMEOUT);
        let (mut guest_client, guest_server) = UnixStream::pair().unwrap();
        write_frame(
            &mut guest_client,
            ty::TUNNEL_DATA,
            b"GET /_grants HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;

        let (id, handle) = shared.register().unwrap();
        let open_guard = OpenGuard::new(Arc::clone(&shared.counts));
        let s2 = Arc::clone(&shared);
        let h2 = Arc::clone(&handle);
        let tunnel_task = tokio::spawn(async move {
            let _unregister = UnregisterGuard {
                shared: Arc::clone(&s2),
                id,
                handle: Arc::clone(&h2),
            };
            let _open = open_guard;
            run_tunnel(guest_server, &s2, &h2).await;
        });

        // `tunnel_task` has not been polled yet (`stop_tx` has 0 receivers).
        let t0 = tokio::time::Instant::now();
        shared.abort_all().await;
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "abort_all took {:?}",
            t0.elapsed()
        );
        tunnel_task.await.unwrap();

        assert_eq!(
            read_frame(&mut guest_client).await,
            Some((ty::TUNNEL_RST, vec![]))
        );
        assert!(
            !upstream_hit.load(Ordering::SeqCst),
            "stopped tunnel must not reach upstream"
        );
        assert!(shared.tunnels.lock().unwrap().live.is_empty());

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn data_after_fin_returns_bad_frame_and_unregisters() {
        let dir = temp_dir("data-after-fin");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream_listener.accept().await {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g,
            ty::TUNNEL_DATA,
            b"GET /call/slow HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        // 64-byte DATA frame after FIN: exceeds the 5-byte header buffer if passed to read_tunnel_frame.
        write_frame(&mut g, ty::TUNNEL_DATA, &[b'x'; 64]).await;

        let got = read_frame(&mut g).await;
        assert_eq!(got, Some((ty::TUNNEL_RST, vec![])));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while front.counters().tunnels_open != 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(front.counters().bad_frame, 1);

        let t0 = tokio::time::Instant::now();
        front.revoke().await;
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "subsequent revoke should be instant, took {:?}",
            t0.elapsed()
        );

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn guarded_body_whole_exchange_deadline_times_out() {
        let dir = temp_dir("body-deadline");
        let front_sock = dir.join("front.sock");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let upstream_closed = Arc::new(Notify::new());
        let uc2 = Arc::clone(&upstream_closed);
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")
                .await
                .unwrap();
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            uc2.notify_one();
        });

        let stream = UnixStream::connect(&front_sock).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.acquire_owned().await.unwrap();
        let (_stop_tx, stop_rx) = watch::channel(false);
        let counts = Arc::new(Counts::default());

        let req = Request::new(Empty::<Bytes>::new());
        let resp = sender.send_request(req).await.unwrap();
        let mut body = GuardedBody::new(
            resp.into_body(),
            conn_guard,
            permit,
            stop_rx,
            tokio::time::Instant::now() + Duration::from_millis(50),
            Arc::clone(&counts),
        );

        let first = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"hello"));

        let second = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .expect("deadline should fire")
            .expect("frame option");
        assert!(second.is_err(), "expected ExchangeTimeout error");
        assert_eq!(counts.upstream_err.load(Ordering::Relaxed), 1);

        drop(body);
        tokio::time::timeout(Duration::from_secs(1), upstream_closed.notified())
            .await
            .expect("upstream socket should close when GuardedBody drops");
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn downlink_write_timeout_and_linger_timeout_expire_cleanly() {
        // 1. Stalled guest write hits WRITE_TIMEOUT.
        let (_guest_r, guest_w) = UnixStream::pair().unwrap();
        let (bridge_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let (bridge_r, _bridge_w) = tokio::io::split(bridge_io);
        let writer = Arc::new(tokio::sync::Mutex::new(FrameWriter::new(guest_w)));
        let counts = Arc::new(Counts::default());
        let (_stop_tx, stop_rx) = watch::channel(false);

        let down_task = tokio::spawn(downlink_with(
            bridge_r,
            writer,
            counts,
            stop_rx,
            Duration::from_millis(50),
        ));
        let feeder = tokio::spawn(async move {
            let chunk = vec![b'a'; 32 * 1024];
            while server_io.write_all(&chunk).await.is_ok() {}
        });
        let down_end = tokio::time::timeout(Duration::from_secs(2), down_task)
            .await
            .expect("downlink write timeout should fire")
            .unwrap();
        assert!(matches!(down_end, DownEnd::Error));
        feeder.abort();

        // 2. Silent guest in watch_guest_eof_with hits explicit linger timeout.
        let (_linger_w, linger_r) = UnixStream::pair().unwrap();
        let (up_end, _) = tokio::time::timeout(
            Duration::from_secs(1),
            watch_guest_eof_with(linger_r, Some(Duration::from_millis(50))),
        )
        .await
        .expect("linger timeout should fire");
        assert!(matches!(up_end, UpEnd::Closed));
    }

    #[tokio::test]
    async fn early_413_on_large_streaming_upload_delivers_response_without_bad_frame() {
        let dir = temp_dir("early-413");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        let head = format!(
            "POST /call/git.push/a/b/git-receive-pack HTTP/1.1\r\nHost: cap\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            BODY_MAX + 1024
        );
        write_frame(&mut g, ty::TUNNEL_DATA, head.as_bytes()).await;
        // Stream > 64 KiB (more than duplex capacity) so hyper drops server_io while
        // guest TUNNEL_DATA frames are still arriving (M-1).
        let chunk = vec![b'x'; 32 * 1024];
        for _ in 0..8 {
            write_frame(&mut g, ty::TUNNEL_DATA, &chunk).await;
        }
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;

        let (resp, fin) = read_all_frames(&mut g).await;
        assert!(fin, "expected clean TUNNEL_FIN after 413 response");
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "got: {text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: too_large\r\n"), "got: {text}");
        assert!(text.ends_with("{\"error\":\"too_large\",\"message\":\"the request body is over the front's limit\"}"), "got: {text}");
        assert_eq!(front.counters().bad_frame, 0, "early 413 must not count as bad_frame");
        assert_eq!(front.counters().bad_http, 1);

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn head_response_without_content_length_is_allowed() {
        let dir = temp_dir("head-ok");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await;
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(
            &mut g,
            ty::TUNNEL_DATA,
            b"HEAD /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
        )
        .await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, fin) = read_all_frames(&mut g).await;
        assert!(fin);
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "got: {text}");
        assert_eq!(front.counters().upstream_err, 0);

        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_close_delimited_upstream_responses_and_takes_a_framed_http10_one() {
        let dir = temp_dir("close-delim");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");

        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let replies: [&[u8]; 4] = [
                b"HTTP/1.0 400 Bad Request\r\nCapability-Refusal: bad_request\r\nContent-Length: 2\r\n\r\nok",
                b"HTTP/1.0 200 OK\r\n\r\nno length: ends when the connection does",
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
                b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            ];
            for reply in replies {
                let (mut s, _) = upstream_listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(reply).await;
            }
        });

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        for (i, expected_prefix) in [
            "HTTP/1.0 400 Bad Request\r\n",
            "HTTP/1.1 502 Bad Gateway\r\n",
            "HTTP/1.1 502 Bad Gateway\r\n",
            "HTTP/1.1 204 No Content\r\n",
        ]
        .into_iter()
        .enumerate()
        {
            let mut g = UnixStream::connect(&guest_sock).await.unwrap();
            write_frame(
                &mut g,
                ty::TUNNEL_DATA,
                b"GET /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n",
            )
            .await;
            write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
            let (resp, fin) = read_all_frames(&mut g).await;
            assert!(fin, "case {i}");
            let text = String::from_utf8(resp).unwrap();
            assert!(text.starts_with(expected_prefix), "case {i}: {text}");
            if i == 0 {
                assert!(text.to_ascii_lowercase().contains("capability-refusal: bad_request\r\n"), "the refusal header reaches the guest: {text}");
            }
            if i == 1 || i == 2 {
                // The close-delimited answer is the front's own gateway_unavailable, in the
                // gateway's shape: the exchange had begun, and the sentence says it may or
                // may not have reached the tool.
                assert!(text.to_ascii_lowercase().contains("capability-refusal: gateway_unavailable\r\n"), "case {i}: {text}");
                assert!(text.contains("application/json"), "case {i}: {text}");
                assert!(text.ends_with("{\"error\":\"gateway_unavailable\",\"message\":\"the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool\"}"), "case {i}: {text}");
            }
        }
        assert_eq!(front.counters().upstream_err, 2);

        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn strips_capability_underscore_and_hyphen_headers() {
        let dir = temp_dir("strip-underscore");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;

        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        let req = b"GET /_grants HTTP/1.1\r\nHost: cap\r\nCapability-Client: evil1\r\nCapability-Agent: evil0\r\nCapability_Client: evil2\r\ncapability_slot: evil3\r\nCapability.Client: evil4\r\nCapability2-Client: evil5\r\nX-Capability-Client: evil6\r\nxCAPABILITYx: evil7\r\nX-Normal: ok\r\nConnection: close\r\n\r\n";
        write_frame(&mut g, ty::TUNNEL_DATA, req).await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, fin) = read_all_frames(&mut g).await;
        assert!(fin);
        assert!(String::from_utf8(resp).unwrap().starts_with("HTTP/1.1 200 OK\r\n"));

        let hdrs = seen.lock().unwrap().clone();
        assert_eq!(hdrs.len(), 1);
        for (k, _) in &hdrs[0] {
            assert!(!k.to_ascii_lowercase().contains("capability"), "leaked header: {k}");
        }
        assert!(hdrs[0].iter().any(|(k, v)| k == "x-normal" && v == "ok"));

        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A gateway that answers at once and closes while the guest is still sending (what the
    /// gateway does for a body over a route's limit): the guest gets that answer, its
    /// `Capability-Refusal` and sentence with it, not a 502 of the front's own. A regression
    /// guard only: this passes on the front as it was too (the pen test's 502 for this shape
    /// was not reproduced), it guards no changed path.
    #[tokio::test]
    async fn an_early_answer_from_the_gateway_reaches_the_guest_with_its_refusal() {
        for (name, slow, immediate) in [("early-whole", false, false), ("early-slow", true, false), ("early-immediate", false, true)] {
            let dir = temp_dir(name);
            let front_sock = dir.join("front.sock");
            let guest_sock = dir.join("v.sock_1081");
            let upstream_listener = UnixListener::bind(&front_sock).unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = upstream_listener.accept().await.unwrap();
                // As the gateway does: the answer is made from the head, at once; the rest of
                // the body arrives afterwards and is never read, and the close leaves it unread.
                if !immediate {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                }
                let body = "the body is over this route's limit";
                let reply = format!(
                    "HTTP/1.1 413 Payload Too Large\r\nCapability-Refusal: too_large\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
                tokio::time::sleep(Duration::from_millis(if immediate { 0 } else { 300 })).await;
            });
            let listener = StdUnixListener::bind(&guest_sock).unwrap();
            let front = CapFront::from_listener(listener, front_sock).unwrap();

            let mut g = UnixStream::connect(&guest_sock).await.unwrap();
            let len = 65537;
            let head = format!("POST /call/github.pr/a/b/pulls HTTP/1.1\r\nHost: cap\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
            try_frame(&mut g, ty::TUNNEL_DATA, head.as_bytes()).await;
            let chunk = vec![b'x'; 16 * 1024];
            for _ in 0..(len / chunk.len()) {
                if !try_frame(&mut g, ty::TUNNEL_DATA, &chunk).await {
                    break;
                }
                if slow {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
            try_frame(&mut g, ty::TUNNEL_DATA, &vec![b'x'; len % chunk.len()]).await;
            try_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
            let (resp, _) = read_all_frames(&mut g).await;
            let text = String::from_utf8_lossy(&resp).to_string();
            assert!(text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "{name}: {text}");
            assert!(text.to_ascii_lowercase().contains("capability-refusal: too_large\r\n"), "{name}: {text}");
            assert!(text.contains("the body is over this route's limit"), "{name}: {text}");
            front.shutdown().await;
            srv.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The gateway's real shape: a hyper server (keep-alive off) that answers `413` from the
    /// head at once, never reads the body and drops the connection. The guest sends a body far
    /// over what the socket buffers hold. It gets the gateway's `413` with its refusal word,
    /// every time, not a 502 of the front's. (HS-27.)
    #[tokio::test]
    async fn a_large_body_over_the_ceiling_gets_the_gateways_413_every_time() {
        let rounds: usize = std::env::var("HS27_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(15);
        for round in 0..rounds {
            let slow = round % 4 == 3;
            let dir = temp_dir("hs27");
            let front_sock = dir.join("front.sock");
            let guest_sock = dir.join("v.sock_1081");
            let upstream_listener = UnixListener::bind(&front_sock).unwrap();
            let srv = tokio::spawn(async move {
                let (s, _) = upstream_listener.accept().await.unwrap();
                let service = service_fn(|_req: Request<Incoming>| async {
                    let body = "the request body is over this capability's limit (65536 bytes: this capability's ceiling on the host's menu)";
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .header("capability-refusal", "too_large")
                            .header("content-length", body.len())
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(s), service).await;
            });
            let listener = StdUnixListener::bind(&guest_sock).unwrap();
            let front = CapFront::from_listener(listener, front_sock).unwrap();

            let mut g = UnixStream::connect(&guest_sock).await.unwrap();
            let len = 8 << 20;
            let head = format!("POST /call/tool.echo/echo HTTP/1.1\r\nHost: cap\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
            try_frame(&mut g, ty::TUNNEL_DATA, head.as_bytes()).await;
            let chunk = vec![b'x'; 16 * 1024];
            for _ in 0..(len / chunk.len()) {
                if !try_frame(&mut g, ty::TUNNEL_DATA, &chunk).await {
                    break;
                }
                if slow {
                    tokio::task::yield_now().await;
                }
            }
            try_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
            let (resp, fin) = tokio::time::timeout(Duration::from_secs(60), read_all_frames(&mut g)).await.expect("the front answered within 60 s");
            let text = String::from_utf8_lossy(&resp).to_string();
            assert!(text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"), "round {round}: {text}");
            assert!(text.to_ascii_lowercase().contains("capability-refusal: too_large\r\n"), "round {round}: {text}");
            // The whole answer, not a head cut short: its sentence, then the tunnel's end.
            assert!(text.ends_with("the request body is over this capability's limit (65536 bytes: this capability's ceiling on the host's menu)"), "round {round}: {text}");
            assert!(fin, "round {round}: the answer was cut, not ended");
            front.shutdown().await;
            srv.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// An upstream that answers and hangs up at the first write: every write fails as `error`, the answer is there to read.
    struct HungUp {
        error: std::io::ErrorKind,
        written: bool,
        reader: Option<std::task::Waker>,
        answer: &'static [u8],
    }

    impl tokio::io::AsyncRead for HungUp {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            if !self.written {
                self.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            buf.put_slice(std::mem::take(&mut self.answer));
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for HungUp {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
            self.written = true;
            self.reader.take().into_iter().for_each(std::task::Waker::wake);
            Poll::Ready(Err(self.error.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(if self.written { Err(self.error.into()) } else { Ok(()) })
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(self.error.into()))
        }
    }

    /// HS-328: each error a write may meet once the gateway has answered and hung up leaves its
    /// answer to be read; any other is still the exchange's error.
    #[tokio::test]
    async fn an_answer_is_read_whichever_way_the_write_says_the_gateway_hung_up() {
        use std::io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected, PermissionDenied};
        for (error, answered) in [(BrokenPipe, true), (ConnectionReset, true), (NotConnected, true), (PermissionDenied, false)] {
            let io = EarlyAnswerIo::new(HungUp { error, written: false, reader: None, answer: b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 2\r\nconnection: close\r\n\r\nno" });
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
            let conn = tokio::spawn(conn);
            let req = Request::builder().method("POST").uri("/x").header("host", "cap").body(Full::new(Bytes::from(vec![0u8; 1 << 20]))).unwrap();
            let got = sender.send_request(req).await;
            assert_eq!(got.is_ok(), answered, "{error:?}: {got:?}");
            if let Ok(resp) = got {
                assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
                assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "no", "{error:?}");
            }
            let _ = conn.await;
        }
    }

    /// HS-82: the front has answered early (the whole answer and its FIN are with the guest) while the
    /// guest is still sending the body it was refused. The front must not hang up on the guest then: it
    /// keeps reading and dropping what the guest sends until the guest's FIN, so that closing its end
    /// never resets the guest while the answer may still be unread in transit (the vsock hop). Seen in the
    /// KVM proof as `curl: (52) Empty reply`: every failing tunnel had ended with the answer sent and the
    /// guest still sending.
    #[tokio::test]
    async fn the_front_does_not_hang_up_on_a_guest_still_sending_after_an_early_answer() {
        let dir = temp_dir("hs82-keep");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = upstream_listener.accept().await.unwrap();
            let service = service_fn(|_req: Request<Incoming>| async {
                let body = "the request body is over this capability's limit (65536 bytes: this capability's ceiling on the host's menu)";
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::PAYLOAD_TOO_LARGE)
                        .header("capability-refusal", "too_large")
                        .header("content-length", body.len())
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(s), service).await;
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();
        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        let len = 70000;
        let head = format!("POST /call/github.pr/a/b/pulls HTTP/1.1\r\nHost: cap\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
        write_frame(&mut g, ty::TUNNEL_DATA, head.as_bytes()).await;
        write_frame(&mut g, ty::TUNNEL_DATA, &vec![b'x'; 16 * 1024]).await;
        // The whole answer and the front's end arrive while the guest has more to send.
        let (resp, fin) = tokio::time::timeout(Duration::from_secs(20), read_all_frames(&mut g)).await.expect("answered");
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 413") && fin, "{text}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The rest of the body, then the guest's own end: the front must still be listening to all of it.
        for i in 0..3 {
            assert!(try_frame(&mut g, ty::TUNNEL_DATA, &vec![b'x'; 16 * 1024]).await, "chunk {i}: the front hung up on a guest still sending");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(try_frame(&mut g, ty::TUNNEL_FIN, &[]).await, "the guest's FIN: the front hung up");
        // After the guest's FIN the front ends it: the stream is at its end, with nothing left to read.
        let mut rest = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(10), g.read_to_end(&mut rest)).await.expect("the front closed after the guest's FIN");
        assert!(r.is_ok() && rest.is_empty(), "{r:?} {rest:?}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while front.counters().tunnels_open != 0 {
            assert!(tokio::time::Instant::now() < deadline, "tunnels_open did not return to 0");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(front.counters().bad_frame, 0, "a drained upload is not a bad frame");
        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HS-82: a guest that floods valid `TUNNEL_DATA` frames, many to a write, after the early answer and
    /// its FIN, and never sends its own FIN, must still be let go at the linger bound. Under such a flood
    /// the drain is ready at every poll and spends tokio's whole cooperative budget, so a linger timer
    /// polled after it never fires: the front polls it first.
    #[tokio::test]
    async fn a_guest_flooding_batched_frames_after_an_early_answer_is_let_go_at_the_linger_bound() {
        use std::io::{Read as _, Write as _};
        let dir = temp_dir("hs82-batch");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = upstream_listener.accept().await.unwrap();
            let service = service_fn(|_req: Request<Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    Response::builder().status(StatusCode::PAYLOAD_TOO_LARGE).header("capability-refusal", "too_large").header("content-length", 2).body(Full::new(Bytes::from("no"))).unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(s), service).await;
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let linger = Duration::from_secs(1);
        let front = CapFront::from_listener_with_linger(listener, front_sock, linger).unwrap();
        let gs = guest_sock.clone();
        // The guest is a thread of its own on a blocking socket, as a guest is a process of its own.
        let guest = std::thread::spawn(move || {
            let mut g = std::os::unix::net::UnixStream::connect(&gs).unwrap();
            g.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
            let head = "POST /call/x/y HTTP/1.1\r\nHost: cap\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n";
            let mut v = hostside_frame::head(head.len() + 1).to_vec();
            v.push(ty::TUNNEL_DATA);
            v.extend_from_slice(head.as_bytes());
            g.write_all(&v).unwrap();
            let mut buf = [0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(5).any(|w| w == [0, 0, 0, 1, ty::TUNNEL_FIN]) {
                let n = g.read(&mut buf).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            let t0 = std::time::Instant::now();
            // 8192 valid frames of one byte to a write, and never a FIN.
            let one = [0u8, 0, 0, 2, ty::TUNNEL_DATA, b'x'];
            let batch: Vec<u8> = one.iter().copied().cycle().take(one.len() * 8192).collect();
            loop {
                if g.write_all(&batch).is_err() {
                    return Some(t0.elapsed());
                }
                if t0.elapsed() > Duration::from_secs(10) {
                    return None;
                }
            }
        });
        let let_go = tokio::task::spawn_blocking(move || guest.join().unwrap()).await.unwrap();
        let after = let_go.expect("the front never let the flooding guest go (10 s, a linger of 1 s)");
        assert!(after + Duration::from_millis(200) >= linger && after < Duration::from_secs(5), "let go after {after:?}, the linger is {linger:?}");
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// HS-82: the same flood, started at once after the request head, before the answer is read. The
    /// answer is still being delivered while the guest floods, so `up` must not starve `down`: if it
    /// did, the exchange would never be finished and the linger never armed.
    #[tokio::test]
    async fn a_guest_flooding_from_the_request_head_is_let_go_at_the_linger_bound() {
        use std::io::Write as _;
        let dir = temp_dir("hs82-imm");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = upstream_listener.accept().await.unwrap();
            let service = service_fn(|_req: Request<Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    Response::builder().status(StatusCode::PAYLOAD_TOO_LARGE).header("capability-refusal", "too_large").header("content-length", 2).body(Full::new(Bytes::from("no"))).unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(s), service).await;
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let linger = Duration::from_secs(1);
        let front = CapFront::from_listener_with_linger(listener, front_sock, linger).unwrap();
        let gs = guest_sock.clone();
        let guest = std::thread::spawn(move || {
            let mut g = std::os::unix::net::UnixStream::connect(&gs).unwrap();
            g.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
            let head = "POST /call/x/y HTTP/1.1\r\nHost: cap\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n";
            let mut v = hostside_frame::head(head.len() + 1).to_vec();
            v.push(ty::TUNNEL_DATA);
            v.extend_from_slice(head.as_bytes());
            let t0 = std::time::Instant::now();
            g.write_all(&v).unwrap();
            // At once, with 8192 valid frames of one byte to a write, never reading and never a FIN.
            let one = [0u8, 0, 0, 2, ty::TUNNEL_DATA, b'x'];
            let batch: Vec<u8> = one.iter().copied().cycle().take(one.len() * 8192).collect();
            loop {
                if g.write_all(&batch).is_err() {
                    return Some(t0.elapsed());
                }
                if t0.elapsed() > Duration::from_secs(10) {
                    return None;
                }
            }
        });
        let let_go = tokio::task::spawn_blocking(move || guest.join().unwrap()).await.unwrap();
        let after = let_go.expect("the front never let the flooding guest go (10 s, a linger of 1 s)");
        assert!(after + Duration::from_millis(200) >= linger && after < Duration::from_secs(5), "let go after {after:?}, the linger is {linger:?}");
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The early-answer allowance is for an answer that was sent: a gateway that takes the
    /// head and drops the connection without answering is still a `502` of the front's.
    #[tokio::test]
    async fn an_upstream_that_closes_without_answering_is_still_a_bad_gateway() {
        let dir = temp_dir("hs27-none");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();
        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        let len = 4 << 20;
        let head = format!("POST /call/tool.echo/echo HTTP/1.1\r\nHost: cap\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
        try_frame(&mut g, ty::TUNNEL_DATA, head.as_bytes()).await;
        let chunk = vec![b'x'; 16 * 1024];
        for _ in 0..(len / chunk.len()) {
            if !try_frame(&mut g, ty::TUNNEL_DATA, &chunk).await {
                break;
            }
        }
        try_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, _) = tokio::time::timeout(Duration::from_secs(60), read_all_frames(&mut g)).await.expect("the front answered within 60 s");
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: gateway_unavailable\r\n"), "{text}");
        assert!(text.ends_with("{\"error\":\"gateway_unavailable\",\"message\":\"the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool\"}"), "{text}");
        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A guest whose request ends before its body does is told so as the gateway tells it
    /// (`bad_request` 400, its word and sentence), not by a 502 of the front's.
    #[tokio::test]
    async fn a_request_cut_short_is_a_bad_request_not_a_bad_gateway() {
        let dir = temp_dir("cut-body");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let srv = spawn_echo_front(front_sock.clone(), Arc::clone(&seen)).await;
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, b"POST /call/git.push/a/b/git-receive-pack HTTP/1.1\r\nHost: cap\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n").await;
        write_frame(&mut g, ty::TUNNEL_DATA, &[b'y'; 4000]).await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, _) = read_all_frames(&mut g).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: bad_request\r\n"), "{text}");
        assert!(text.contains("the request body did not arrive whole"), "{text}");
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request the front cannot send on because nothing listens where it forwards
    /// (`--front`) is its own `gateway_unavailable` `502`, in the gateway's shape. The
    /// call was certainly not sent on, so the sentence says it may be tried again.
    #[tokio::test]
    async fn a_request_with_no_gateway_to_reach_is_the_fronts_gateway_unavailable() {
        let dir = temp_dir("no-gateway");
        let front_sock = dir.join("front.sock"); // nothing binds it
        let guest_sock = dir.join("v.sock_1081");
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, b"GET /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, _) = tokio::time::timeout(Duration::from_secs(20), read_all_frames(&mut g)).await.expect("answered");
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: gateway_unavailable\r\n"), "{text}");
        assert!(text.contains("application/json"), "{text}");
        assert!(text.ends_with("{\"error\":\"gateway_unavailable\",\"message\":\"the gateway could not be reached, so the call was not sent on to the tool; it may be tried again shortly\"}"), "{text}");
        assert_eq!(front.counters().upstream_err, 1);
        front.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A gateway that takes the connection and sends bytes that are no HTTP/1.1 answer, or
    /// hangs up without one, is the front's `gateway_unavailable` `502`, in the gateway's
    /// shape. hyper reports such a failure of the handshake at the request it was to carry
    /// (the front's `upstream error` site): the exchange had begun, so the sentence says
    /// the call may or may not have reached the tool.
    #[tokio::test]
    async fn a_gateway_that_is_no_gateway_is_gateway_unavailable() {
        for (name, reply) in [("garbage", Some(b"this is not an http/1.1 answer\r\n\r\n" as &[u8])), ("silent", None)] {
            let dir = temp_dir(name);
            let front_sock = dir.join("front.sock");
            let guest_sock = dir.join("v.sock_1081");
            let upstream_listener = UnixListener::bind(&front_sock).unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = upstream_listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                if let Some(reply) = reply {
                    let _ = s.write_all(reply).await;
                }
                drop(s);
            });
            let listener = StdUnixListener::bind(&guest_sock).unwrap();
            let front = CapFront::from_listener(listener, front_sock).unwrap();

            let mut g = UnixStream::connect(&guest_sock).await.unwrap();
            write_frame(&mut g, ty::TUNNEL_DATA, b"GET /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
            write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
            let (resp, _) = tokio::time::timeout(Duration::from_secs(20), read_all_frames(&mut g)).await.expect("answered");
            let text = String::from_utf8_lossy(&resp).to_string();
            assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{name}: {text}");
            assert!(text.to_ascii_lowercase().contains("capability-refusal: gateway_unavailable\r\n"), "{name}: {text}");
            assert!(text.ends_with("{\"error\":\"gateway_unavailable\",\"message\":\"the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool\"}"), "{name}: {text}");
            front.shutdown().await;
            srv.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A gateway that takes the request head and hangs up without an answer is still the
    /// front's `gateway_unavailable` `502`: the exchange had begun, so the sentence says
    /// the call may or may not have reached the tool.
    #[tokio::test]
    async fn a_gateway_that_takes_the_request_and_hangs_up_is_gateway_unavailable() {
        let dir = temp_dir("took-request");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            // Read the request head, then hang up without an answer.
            let _ = s.read(&mut buf).await;
            drop(s);
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();

        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, b"GET /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let (resp, _) = tokio::time::timeout(Duration::from_secs(20), read_all_frames(&mut g)).await.expect("answered");
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: gateway_unavailable\r\n"), "{text}");
        assert!(text.ends_with("{\"error\":\"gateway_unavailable\",\"message\":\"the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool\"}"), "{text}");
        front.shutdown().await;
        srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request past the front's whole-exchange time limit is its own `upstream_timeout`
    /// `504`, in the gateway's shape. The clock is the test's: nothing waits the real 3630 s.
    #[tokio::test(start_paused = true)]
    async fn a_request_past_the_fronts_time_limit_is_its_own_upstream_timeout() {
        let dir = temp_dir("req-timeout");
        let front_sock = dir.join("front.sock");
        let guest_sock = dir.join("v.sock_1081");
        let upstream_listener = UnixListener::bind(&front_sock).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            // And never an answer: held without a timer, so the test's clock moves only
            // when the test advances it.
            std::future::pending::<()>().await;
        });
        let listener = StdUnixListener::bind(&guest_sock).unwrap();
        let front = CapFront::from_listener(listener, front_sock).unwrap();
        let mut g = UnixStream::connect(&guest_sock).await.unwrap();
        write_frame(&mut g, ty::TUNNEL_DATA, b"GET /call/slow HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n").await;
        write_frame(&mut g, ty::TUNNEL_FIN, &[]).await;
        let reader = tokio::spawn(async move { read_all_frames(&mut g).await });
        tokio::time::advance(REQ_TIMEOUT + Duration::from_secs(30)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let (resp, _) = reader.await.expect("answered");
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"), "{text}");
        assert!(text.to_ascii_lowercase().contains("capability-refusal: upstream_timeout\r\n"), "{text}");
        assert!(text.ends_with("{\"error\":\"upstream_timeout\",\"message\":\"the capability request did not get a whole answer within the front's time limit\"}"), "{text}");
        front.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The two failures the front answers before anything is sent on, at the unit boundary:
    /// the tunnel already revoked (`revoked`), and the front's in-flight room closed because
    /// it is shutting down (`gateway_unavailable`). Both in the gateway's shape, with the
    /// statuses they always had.
    #[tokio::test]
    async fn a_revoked_tunnel_and_a_front_shutting_down_answer_in_the_gateways_shape() {
        let front_path = PathBuf::from("/nonexistent/front.sock");

        // A tunnel whose stop has fired: the request is its `revoked` `503`.
        let shared = Shared::new(front_path.clone(), LINGER_TIMEOUT);
        let (id, handle) = shared.register().unwrap();
        handle.stop_tx.send_replace(true);
        let (status, word, content_type, body) = answered_by_front(&shared, &handle).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(word, REVOKED);
        assert_eq!(content_type, "application/json");
        assert_eq!(body, format!("{{\"error\":\"{REVOKED}\",\"message\":\"{TUNNEL_REVOKED_MSG}\"}}"));
        shared.unregister(id, &handle);

        // The front's in-flight room closed (it is shutting down): `gateway_unavailable`
        // `503`, the sentence that says the call was not sent on.
        let shared = Shared::new(front_path.clone(), LINGER_TIMEOUT);
        let (id, handle) = shared.register().unwrap();
        shared.inflight.close();
        let (status, word, content_type, body) = answered_by_front(&shared, &handle).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(word, GATEWAY_UNAVAILABLE);
        assert_eq!(content_type, "application/json");
        assert_eq!(body, format!("{{\"error\":\"{GATEWAY_UNAVAILABLE}\",\"message\":\"{GATEWAY_NOT_SENT_MSG}\"}}"));
        shared.unregister(id, &handle);
    }

    /// A request carried to [`handle_http`] over a real HTTP/1.1 connection, as hyper
    /// serves one in the tunnel: the front's answer as (status, refusal word,
    /// `Content-Type`, whole body), the body read before the connection is dropped.
    async fn answered_by_front(
        shared: &Arc<Shared>,
        handle: &Arc<TunnelHandle>,
    ) -> (StatusCode, String, String, String) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let s2 = Arc::clone(shared);
        let h2 = Arc::clone(handle);
        let server = tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let s = Arc::clone(&s2);
                let h = Arc::clone(&h2);
                async move { Ok::<_, std::convert::Infallible>(handle_http(req, s, h).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .half_close(true)
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder().method(hyper::Method::GET).uri("http://cap/call/test").body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.expect("the front answered");
        let status = resp.status();
        let word = resp.headers().get("capability-refusal").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        let content_type = resp.headers().get(hyper::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        server.abort();
        (status, word, content_type, body)
    }
}
